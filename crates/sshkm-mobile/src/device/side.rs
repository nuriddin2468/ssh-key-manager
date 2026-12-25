//! The conversation's [`Side`] on the phone: the user through the app's
//! [`ConversationUi`] (pairing) or [`SyncUi`] (a sync), and the device
//! through the phone's vault, its host files and what sync keeps.
//!
//! What a sync must do here, as [`SyncStore`]'s documentation lists it:
//! host files written only if they are as the sync read them, with a kept
//! backup before deletions ([`HostStore::replace`]); the vault read again before
//! planning, the computer's copy kept open until the sync ends, a kept
//! backup before deletions or moves to the recycle bin, nothing kept of an
//! apply that fails halfway, and a save after a backup
//! ([`PhoneVault::change_when`]); the deletions made without asking in one
//! list for the phone, apart from each device's state ([`store`]).
//!
//! [`Side`]: sshkm_core::p2p::conversation::Side
//! [`SyncStore`]: sshkm_core::p2p::conversation::SyncStore
//! [`PhoneVault::change_when`]: crate::PhoneVault
//! [`HostStore::replace`]: crate::HostStore::replace

use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::KnownHosts;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::losses::{Heard, Told};
use sshkm_core::p2p::conversation::recovery::WAITING_LABEL;
use sshkm_core::p2p::conversation::sync::deletes;
use sshkm_core::p2p::conversation::{
    Device, PairingFailure, PairingPhase, RiskyChange, RiskyVariables, Stored, SyncDecisions,
    SyncLocal, SyncState, SyncStore, SyncWrite, User, VaultHere, VaultItems, Wrote, store,
};
use sshkm_core::p2p::protocol::{EntrySync, Intent, Item, SecretText};
use sshkm_core::sync::Hasher;
use sshkm_core::sync::history::{self, SyncRecord};
use sshkm_core::sync::host_keys::ServerKey;
use sshkm_core::vault::sync::{
    ENTRY_SYNC_VERSION, Pairs, VaultApplied, VaultBase, VaultChoices, VaultPlan, digests,
};
use sshkm_core::vault::{KeyTold, RecoveryTold, Vault};
use sshkm_core::{ExposeSecret, SecretString, fsutil};
use zeroize::Zeroizing;

use super::sync::{RiskyEnvironment, RiskyHost, RiskyVariable, SyncChoices, SyncUi};
use super::{Answer, Authorization, ConversationUi, PhoneDevice, Step};
use crate::hosts::HostsWrite;
use crate::vault::lock;

/// Who answers for the user, by what the conversation is for.
enum Asks<'a> {
    /// Being added by the computer whose QR code the phone scanned.
    Pairing(&'a dyn ConversationUi),
    /// Giving the vault to the computer without one whose join code the
    /// phone scanned.
    Giving(&'a dyn ConversationUi),
    /// A sync with one of the user's devices.
    Sync(Arc<dyn SyncUi>),
}

/// The phone's side of one conversation.
pub(crate) struct PhoneSide<'a> {
    device: &'a PhoneDevice,
    asks: Asks<'a>,
    /// The computer, by the name shown for it.
    peer: Mutex<Option<String>>,
    /// The code both users compared, for the confirmation after it.
    code: Mutex<Option<String>>,
    /// The user's decisions on the sync's review, once they come.
    decided: Mutex<Option<Receiver<Option<SyncChoices>>>>,
}

impl<'a> PhoneSide<'a> {
    /// The side of a phone being added by the computer that showed the code.
    pub(crate) fn adding(device: &'a PhoneDevice, ui: &'a dyn ConversationUi) -> Self {
        Self::new(device, Asks::Pairing(ui))
    }

    /// The side of a phone giving its vault to the computer that showed the
    /// join code.
    pub(crate) fn giving(device: &'a PhoneDevice, ui: &'a dyn ConversationUi) -> Self {
        Self::new(device, Asks::Giving(ui))
    }

    /// The side of a phone syncing with one of the user's devices.
    pub(crate) fn syncing(device: &'a PhoneDevice, ui: Arc<dyn SyncUi>) -> Self {
        Self::new(device, Asks::Sync(ui))
    }

    fn new(device: &'a PhoneDevice, asks: Asks<'a>) -> Self {
        Self {
            device,
            asks,
            peer: Mutex::new(None),
            code: Mutex::new(None),
            decided: Mutex::new(None),
        }
    }

    /// The computer, by the name shown for it, once it said who it is.
    pub(crate) fn peer(&self) -> Option<String> {
        lock(&self.peer).clone()
    }

    /// Reads the open vault: `None` while it is locked or missing.
    fn read<T>(&self, work: impl FnOnce(&Vault) -> T) -> Option<T> {
        self.device.vault.read(|vault| Ok(work(vault))).ok()
    }

    /// Reads the open vault, for a sync: it fails while the vault is locked.
    fn vault<T>(&self, work: impl FnOnce(&Vault) -> T) -> Result<T, PairingFailure> {
        self.read(work).ok_or(PairingFailure::VaultLocked)
    }

    /// What this phone keys the vault's snapshots with.
    fn vault_hasher(&self) -> Hasher {
        Hasher::new(self.device.identity.derive_key(store::VAULT_BASE_LABEL))
    }

    fn sync_ui(&self) -> Option<&Arc<dyn SyncUi>> {
        match &self.asks {
            Asks::Sync(ui) => Some(ui),
            Asks::Pairing(_) | Asks::Giving(_) => None,
        }
    }

    /// Asks the user to decide on `review`, on a thread of its own: the
    /// conversation keeps watching the connection meanwhile
    /// ([`User::decisions`]).
    fn ask_to_decide(&self, review: &sshkm_core::p2p::conversation::Review) {
        let Some(ui) = self.sync_ui() else {
            return;
        };
        if let Some(current) = lock(&self.device.current).as_mut() {
            current.review = Some(review.clone());
        }
        let (sender, receiver) = mpsc::channel();
        *lock(&self.decided) = Some(receiver);
        let ui = Arc::clone(ui);
        let peer = self.peer().unwrap_or_default();
        let review = super::sync::review(review);
        std::thread::spawn(move || {
            let _ = sender.send(ui.decide(peer, review));
        });
    }
}

impl User for PhoneSide<'_> {
    fn show(&self, peer: Option<&str>, phase: &PairingPhase) {
        if let Some(peer) = peer {
            *lock(&self.peer) = Some(peer.to_owned());
        }
        if let PairingPhase::Decide { review } = phase {
            self.ask_to_decide(review);
            return;
        }
        let (Asks::Pairing(ui) | Asks::Giving(ui)) = &self.asks else {
            return;
        };
        let step = match phase {
            PairingPhase::Connecting => Step::Connecting,
            PairingPhase::Authorize { .. } => Step::Authorize { wrong: false },
            PairingPhase::Compare { code } => {
                *lock(&self.code) = Some(code.clone());
                Step::Compare { code: code.clone() }
            }
            PairingPhase::Waiting { code } => Step::Waiting { code: code.clone() },
            PairingPhase::Approving => Step::Approving,
            PairingPhase::Transfer { done, total } => Step::Transfer {
                done: *done,
                total: *total,
            },
            // How it ended goes back to the app as the call's result.
            _ => return,
        };
        ui.show(self.peer(), step);
    }

    fn answer(&self, wait: Duration) -> Result<Option<bool>, PairingFailure> {
        let (Asks::Pairing(ui) | Asks::Giving(ui)) = &self.asks else {
            return Err(PairingFailure::Cancelled);
        };
        let wait = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
        match ui.answer(wait) {
            Answer::Matches => Ok(Some(true)),
            Answer::Differs => Ok(Some(false)),
            Answer::NotYet => Ok(None),
            Answer::Cancel => Err(PairingFailure::Cancelled),
        }
    }

    /// The user's yes to giving the vault: what the fingerprint released, or
    /// the master password, checked against the vault here. One that
    /// doesn't check out is no yes: the user is told, and tries again.
    fn authorized(&self, wait: Duration) -> Result<bool, PairingFailure> {
        let Asks::Giving(ui) = &self.asks else {
            return Err(PairingFailure::Cancelled);
        };
        let wait = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
        let checked = match ui.authorization(wait) {
            Authorization::NotYet => return Ok(false),
            Authorization::Cancel => return Err(PairingFailure::Cancelled),
            Authorization::DeviceKey { slot_id, key } => {
                self.device.vault.verify_device_unlock(&slot_id, key)
            }
            Authorization::MasterPassword { password } => {
                self.device.vault.verify_master_password(password)
            }
        };
        if checked.is_ok() {
            return Ok(true);
        }
        ui.show(self.peer(), Step::Authorize { wrong: true });
        Ok(false)
    }

    fn allow_added(&self) -> bool {
        let Asks::Pairing(ui) = &self.asks else {
            return false;
        };
        ui.allow_added(
            self.peer().unwrap_or_default(),
            lock(&self.code).clone().unwrap_or_default(),
        )
    }

    fn decisions(&self, wait: Duration) -> Result<Option<SyncDecisions>, PairingFailure> {
        let decided = lock(&self.decided);
        let Some(receiver) = decided.as_ref() else {
            return Err(PairingFailure::Cancelled);
        };
        match receiver.recv_timeout(wait) {
            Ok(Some(choices)) => Ok(Some(choices.into())),
            Ok(None) | Err(RecvTimeoutError::Disconnected) => Err(PairingFailure::Cancelled),
            Err(RecvTimeoutError::Timeout) => Ok(None),
        }
    }

    fn allow_risky(&self, changes: &[RiskyChange]) -> bool {
        let Some(ui) = self.sync_ui() else {
            return false;
        };
        let hosts = changes
            .iter()
            .map(|change| RiskyHost {
                host: change.id.clone(),
                lines: change
                    .lines
                    .iter()
                    .map(|line| format!("{} {}", line.key, line.value))
                    .collect(),
            })
            .collect();
        ui.allow_risky_hosts(self.peer().unwrap_or_default(), hosts)
    }

    fn allow_risky_variables(&self, changes: &[RiskyVariables]) -> bool {
        let Some(ui) = self.sync_ui() else {
            return false;
        };
        let copy = lock(&self.device.current)
            .as_ref()
            .and_then(|current| current.peer_vault.clone());
        let environments = changes
            .iter()
            .map(|change| RiskyEnvironment {
                environment: change.environment.clone(),
                variables: change
                    .names
                    .iter()
                    .map(|name| RiskyVariable {
                        name: name.clone(),
                        // The value as the other device's copy has it.
                        value: copy
                            .as_ref()
                            .and_then(|copy| copy.variable(&change.id, name))
                            .map(|value| value.expose_secret().to_owned())
                            .unwrap_or_default(),
                    })
                    .collect(),
            })
            .collect();
        ui.allow_risky_variables(self.peer().unwrap_or_default(), environments)
    }
}

impl Device for PhoneSide<'_> {
    fn name(&self) -> String {
        self.device.name()
    }

    fn knows(&self, peer: PeerKey) -> Result<Option<String>, PairingFailure> {
        Ok(self.read(|vault| vault.known_name(&peer)).flatten())
    }

    fn save(&self, _peer: PeerKey, _name: &str) -> Result<(), PairingFailure> {
        // The phone pairs only as one of the user's devices: no contacts.
        Err(PairingFailure::Unsupported)
    }

    fn store(&self, _item: &Item) -> Result<Stored, PairingFailure> {
        Err(PairingFailure::Unsupported)
    }

    fn takes(&self, intent: Option<Intent>) -> Result<(), PairingFailure> {
        match (&self.asks, intent) {
            (Asks::Pairing(_) | Asks::Giving(_), Some(Intent::AddDevice))
            | (Asks::Sync(_), Some(Intent::Sync)) => Ok(()),
            _ => Err(PairingFailure::Unsupported),
        }
    }

    fn vault(&self) -> Option<VaultHere> {
        let vault = &self.device.vault;
        if let Some(keys) = self.read(Vault::own_keys) {
            return Some(VaultHere::Open(keys));
        }
        // One here but locked, or one that came and waits for its master
        // password: not another one on top.
        let here = vault
            .info()
            .is_ok_and(|info| info.status != crate::VaultStatus::Missing);
        Some(if here || vault.has_received() {
            VaultHere::Locked
        } else {
            VaultHere::Missing
        })
    }

    fn is_own(&self, peer: PeerKey) -> bool {
        self.read(|vault| vault.is_own_device(&peer))
            .unwrap_or(false)
    }

    fn removed(&self, peer: PeerKey) -> bool {
        self.read(|vault| vault.is_removed_device(&peer))
            .unwrap_or(true)
    }

    fn entry_sync(&self) -> Option<EntrySync> {
        // The phone's vault is never in a cloud folder.
        self.read(|_| EntrySync::On {
            version: ENTRY_SYNC_VERSION,
        })
    }

    fn auto_sync(&self) -> bool {
        self.device.auto.on()
    }

    /// The vault file and its secret, for a new computer: from the open
    /// vault, not compressed, so the computer reads it within bounds. They
    /// go from here to the session, never to the app. The new computer gets
    /// no shared key that a lost device may have.
    fn share_vault(&self) -> Result<(Zeroizing<Vec<u8>>, SecretText), PairingFailure> {
        self.device
            .vault
            .change_when(|vault| Ok(((), self.device.here().renew_overdue(vault)?)))
            .map_err(|_| PairingFailure::NotSaved)?;
        self.vault(|vault| {
            let secret = vault.share_secret();
            vault
                .moved_copy()
                .map(|file| (file, SecretText::new(secret.expose_secret())))
        })?
        .map_err(|_| PairingFailure::NotSaved)
    }

    fn add_device(&self, peer: PeerKey, name: &str) -> Result<(), PairingFailure> {
        let me = self.device.identity.public();
        let my_name = self.device.name();
        self.device
            .vault
            .change(|vault| {
                let mine = vault.add_own_phone(&me, &my_name)?;
                Ok(vault.add_own_device(&peer, name)? || mine)
            })
            .map_err(|_| PairingFailure::NotSaved)?;
        // Its date counts as the user's from now on: best effort, as it is
        // one of theirs already.
        if let Some(devices) = self.read(Vault::own_devices) {
            let _ = store::note_added(&self.device.folder, &devices, &peer, name);
        }
        Ok(())
    }

    fn take_vault(
        &self,
        peer: PeerKey,
        file: Zeroizing<Vec<u8>>,
        secret: SecretText,
    ) -> Result<(), PairingFailure> {
        // Checked already by the conversation (`check_moved`); kept in
        // memory until this phone's master password is set.
        let secret = SecretString::from(secret.expose().to_owned());
        let (devices, has) = self
            .device
            .vault
            .receive_from(file, secret, self.peer())
            .map_err(|_| PairingFailure::NotSaved)?;
        // Best effort, as the vault isn't kept before the master password.
        let _ = store::note_joined(&self.device.folder, &devices);
        if let Some(has) = has {
            let _ = store::note_giver(&self.device.folder, &peer, has);
        }
        Ok(())
    }
}

impl SyncStore for PhoneSide<'_> {
    fn losses(&self) -> Result<Told, PairingFailure> {
        self.vault(|vault| self.device.here().told(vault))
    }

    fn hear_losses(&self, peer: PeerKey, told: &Told) -> Result<Heard, PairingFailure> {
        // The app reads the questions once the sync ended.
        self.device
            .vault
            .change_when_as(true, |vault| {
                let hearing = self.device.here().hear(vault, &peer, told)?;
                Ok((hearing.heard, hearing.changed))
            })
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn give_own_key(
        &self,
        peer: PeerKey,
        name: &str,
    ) -> Result<Option<SecretText>, PairingFailure> {
        self.vault(|vault| self.device.here().give(vault, &peer, name))?
            .map_err(|_| PairingFailure::NotOwn)
    }

    fn take_own_key(
        &self,
        peer: PeerKey,
        told: &KeyTold,
        seed: &SecretText,
    ) -> Result<(), PairingFailure> {
        self.device
            .vault
            .change_when_as(true, |vault| {
                self.device.here().take(vault, &peer, told, seed)?;
                Ok(((), true))
            })
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn give_recovery_key(
        &self,
        peer: PeerKey,
        on: &str,
        id: &str,
    ) -> Result<Option<SecretText>, PairingFailure> {
        // Not one made here until the user saved it, or no key they have
        // would open the other's vault.
        if self.device.vault.is_recovery_key_unsaved().unwrap_or(true) {
            return Ok(None);
        }
        self.vault(|vault| self.device.here().give_recovery(vault, &peer, on, id))?
            .map_err(|_| PairingFailure::NotOwn)
    }

    fn take_recovery_key(
        &self,
        peer: PeerKey,
        told: &RecoveryTold,
        key: &SecretText,
    ) -> Result<(), PairingFailure> {
        // Kept until this phone's master password is typed.
        let seal = self.device.identity.derive_key(WAITING_LABEL);
        self.vault(|vault| {
            let here = self.device.here();
            here.take_recovery(vault, &peer, told, key, &seal)
        })?
        .map_err(|_| PairingFailure::NotSaved)
    }

    fn sync_load(&self, peer: PeerKey) -> Result<SyncLocal, PairingFailure> {
        // Marked lost, or removed, since it was met.
        if !self.vault(|vault| vault.is_own_device(&peer))? {
            return Err(PairingFailure::NotOwn);
        }
        let hosts = self
            .device
            .hosts
            .read()
            .map_err(|_| PairingFailure::NotSaved)?;
        Ok(SyncLocal {
            config: SshConfig::parse(&hosts.config),
            known: KnownHosts::parse(&hosts.known_hosts),
            devices: self.vault(Vault::device_records)?,
            projects: self.vault(Vault::project_records)?,
            contacts: self.vault(Vault::contact_records)?,
            state: store::load(&self.device.folder, &peer),
            hasher: Hasher::new(self.device.identity.derive_key(store::BASE_LABEL)),
        })
    }

    fn sync_write(
        &self,
        peer: PeerKey,
        write: &SyncWrite,
        done: &mut Wrote,
    ) -> Result<(), PairingFailure> {
        // Each file only if it is as the sync read it: a server key the
        // terminal trusted meanwhile is never overwritten.
        self.device
            .hosts
            .replace(&HostsWrite {
                config: write.config.as_ref().map(ToString::to_string),
                config_revision: write.config_revision.clone(),
                known_hosts: write.known.as_ref().map(ToString::to_string),
                known_revision: write.known_revision.clone(),
                keep_config_backup: write.deletes,
                keep_known_backup: false,
                auto: write.auto,
            })
            .map_err(|_| PairingFailure::NotSaved)?;
        // Both files go in one change.
        done.config = write.config.is_some();
        done.known = write.known.is_some();
        // The other device's records, saved as one change.
        let from = self.peer().unwrap_or_default();
        self.device
            .vault
            .change_when_as(write.auto, |vault| {
                let here = self.device.here();
                let (devices, _) = here.merge(vault, (&peer, &from), &write.devices)?;
                let projects = vault.merge_projects(&write.projects)?;
                let contacts = vault.merge_contacts(&write.contacts)?;
                Ok(((), devices || projects || contacts))
            })
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn sync_keep(&self, peer: PeerKey, state: &SyncState) -> Result<(), PairingFailure> {
        store::save(&self.device.folder, &peer, state).map_err(|_| PairingFailure::NotSaved)
    }

    fn sync_unasked(&self, unasked: &[(i64, u32)]) -> Result<(), PairingFailure> {
        store::save_unasked(&self.device.folder, unasked).map_err(|_| PairingFailure::NotSaved)
    }

    fn unasked(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        store::load_unasked(&self.device.folder).ok_or(PairingFailure::NotSaved)
    }

    fn sync_unattended(&self, unattended: &[(i64, u32)]) -> Result<(), PairingFailure> {
        store::save_unattended(&self.device.folder, unattended)
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn unattended(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        store::load_unattended(&self.device.folder).ok_or(PairingFailure::NotSaved)
    }

    fn vault_copy(&self, key: Option<&SecretString>) -> Result<Zeroizing<Vec<u8>>, PairingFailure> {
        self.vault(|vault| vault.sync_copy_under(key))?
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn vault_plan(
        &self,
        copy: &[u8],
        key: Option<&SecretString>,
        base: &VaultBase,
    ) -> Result<VaultPlan, PairingFailure> {
        let hasher = self.vault_hasher();
        // The file is read again first, as before any change.
        let (plan, peer) = self
            .device
            .vault
            .work(|vault| {
                vault.refresh()?;
                let peer = vault.open_sync_copy_under(copy, key)?;
                Ok((vault.plan_sync(&peer, base, &hasher), peer))
            })
            .map_err(|_| PairingFailure::Broken)?;
        if let Some(current) = lock(&self.device.current).as_mut() {
            current.peer_vault = Some(Arc::new(peer));
        }
        Ok(plan)
    }

    fn vault_apply(
        &self,
        plan: &VaultPlan,
        choices: &VaultChoices,
        auto: bool,
    ) -> Result<VaultApplied, PairingFailure> {
        let hasher = self.vault_hasher();
        let peer = lock(&self.device.current)
            .as_ref()
            .and_then(|current| current.peer_vault.clone())
            .ok_or(PairingFailure::Broken)?;
        // The vault as it was before the day's first sync deletions
        // outlives the rotation of backups.
        if deletes(plan, choices) {
            let (database, backups) = self.device.vault.files();
            fsutil::keep_backup(database, backups).map_err(|_| PairingFailure::NotSaved)?;
        }
        // An automatic sync's backup goes in the rotation of automatic
        // syncs', so the user's own reach as far back as without them.
        self.device
            .vault
            .change_when_as(auto, |vault| {
                let applied = vault.apply_sync(&peer, plan, &hasher, choices)?;
                // A version kept in history changes the vault too.
                let changed = applied.changed();
                Ok((applied, changed))
            })
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn keep_record(&self, record: &SyncRecord, copy: Option<&[u8]>) -> bool {
        // In `noBackupFilesDir`, beside the sync's snapshots: never in a
        // backup of the phone, never sent.
        let key = self.device.identity.derive_key(history::HISTORY_LABEL);
        history::keep(&self.device.folder, &key, record, copy).is_ok()
    }

    fn undone_keys(&self, known: &KnownHosts) -> Vec<ServerKey> {
        history::settle_undone_keys(&self.device.folder, known)
    }

    fn vault_items(&self, pairs: &Pairs, shared: &Hasher) -> Result<VaultItems, PairingFailure> {
        let hasher = self.vault_hasher();
        self.vault(|vault| VaultItems {
            snapshots: vault.sync_items(pairs, &hasher),
            digests: digests(&vault.sync_items(pairs, shared)),
        })
    }
}
