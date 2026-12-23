//! A scripted [`Side`](super::Side) and two sides talking over an
//! in-memory [`pipe`], for the tests of [`conversation`](super),
//! [`transfer`](super::transfer), [`own`](super::own) and
//! [`sync`](super::sync).

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::losses::{Here, LossQuestion};
use super::store;
use super::sync::{
    RiskyChange, RiskyVariables, SyncDecisions, SyncLocal, SyncState, SyncWrite, Wrote,
};
use super::{
    Device, Heard, PairingFailure, PairingPhase, Purpose, Stored, SyncStore, Told, User, VaultHere,
    VaultItems, conversation, conversation_after,
};
use crate::config::SshConfig;
use crate::known_hosts::KnownHosts;
use crate::p2p::connection::{Connection, pipe};
use crate::p2p::own::OwnKey;
use crate::p2p::protocol::{EntrySync, Intent, Item, ItemSummary, SecretText};
use crate::p2p::{Identity, PeerKey, accept, accept_own, connect, connect_own};
use crate::sync::Hasher;
use crate::vault::projects::ProjectRecord;
use crate::vault::sync::{
    Pairs, PeerVault, VaultApplied, VaultBase, VaultChoices, VaultPlan, digests,
};
use crate::vault::{ContactRecord, DeviceRecord, KeyTold, RecoveryTold};

/// The vault a script has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vault {
    /// A version before own devices: its `Hello` says nothing of them.
    Unknown,
    /// None yet: it waits to be given one.
    Missing,
    Locked,
    /// Unlocked, with this secret; `""`: one with no key for own devices
    /// yet.
    Open(&'static str),
}

/// What a script seals a waiting recovery key with.
pub const SEAL: [u8; 32] = [9; 32];

/// The file a script without a real vault gives a new device.
pub const VAULT_FILE: &[u8] = b"the vault file";

/// A side whose user gives `answers` in turn (`None`: cancels), each after
/// `delay`, then repeats the last one.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one thing the scripted user or computer does"
)]
pub struct Script {
    pub name: &'static str,
    /// The other side is a contact (or one of the user's devices) here,
    /// kept as `known_as`.
    pub knows: bool,
    pub known_as: &'static str,
    /// Contacts here by device key, for a test that knows the keys.
    pub contacts: Vec<(PeerKey, &'static str)>,
    pub delay: Duration,
    /// `store` fails with this.
    pub store_fails: Option<PairingFailure>,
    answers: Mutex<VecDeque<Option<bool>>>,
    last: Mutex<Option<bool>>,
    asked: Mutex<Option<Instant>>,
    pub shown: Mutex<Vec<(Option<String>, PairingPhase)>>,
    pub saved: Mutex<Vec<String>>,
    pub stored: Mutex<Vec<Item>>,

    pub vault: Vault,
    /// This user confirms adding a device (Touch ID or the master
    /// password); `false`: cancels instead.
    pub authorizes: bool,
    /// How many times this side asked its user to confirm adding a device.
    pub asked_to_authorize: Mutex<u32>,
    /// This user allows the risky changes of a sync in the system dialog.
    pub allows_risky: bool,
    /// The risky changes the system dialog asked about.
    pub asked_risky: Mutex<Vec<RiskyChange>>,
    /// The other side is one of the user's devices here.
    pub own_peer: bool,
    /// Announced to own devices: only a sync is taken.
    pub only_sync: bool,
    /// What this user decides on a sync's review.
    pub decisions: SyncDecisions,
    /// Devices added, by name.
    pub added: Mutex<Vec<String>>,
    /// The vault this side was given.
    pub taken: Mutex<Option<(Vec<u8>, String)>>,
    pub config: Mutex<SshConfig>,
    pub known: Mutex<KnownHosts>,
    pub sync_state: Mutex<SyncState>,
    /// Device records the other side sent in a sync.
    pub devices: Mutex<Vec<DeviceRecord>>,
    /// The project records this side sends, and then the other side's.
    pub projects: Mutex<Vec<ProjectRecord>>,
    /// This user allows sending a secret in the system dialog.
    pub allows_send: bool,
    /// The secrets the system dialog asked about sending.
    pub asked_to_send: Mutex<Vec<ItemSummary>>,
    /// For each of them, the variables it named as staying here.
    pub asked_left_out: Mutex<Vec<Vec<String>>>,
    /// How many times the other side hung up before this one showed a code
    /// it could already work out.
    pub broken_off: Mutex<u32>,
    /// The other side was one of the user's devices and was removed.
    pub removed: bool,
    /// This user allows, in the system dialog, this computer to be added.
    pub allows_added: bool,
    /// How many times the system dialog asked that.
    pub asked_added: Mutex<u32>,
    /// The contact records this side sends, and then the other side's.
    pub contact_records: Mutex<Vec<ContactRecord>>,
    /// What its `Hello` says about syncing the vault's entries.
    pub entries: Option<EntrySync>,
    /// A real vault whose entries sync, with its backups' folder.
    pub real: Option<(Mutex<crate::vault::Vault>, PathBuf)>,
    /// The other side's copy during a sync.
    pub peer_vault: Mutex<Option<PeerVault>>,
    /// This user allows variables that load code in the system dialog.
    pub allows_variables: bool,
    /// The variables the system dialog asked about.
    pub asked_variables: Mutex<Vec<RiskyVariables>>,
    /// Hangs up after applying a sync, before saying what it has.
    pub hangs_up: bool,
    /// Writing a sync's hosts fails.
    pub write_fails: bool,
    /// Taking the other side's records fails, once the files are written.
    pub records_fail: bool,
    /// Writing a sync's vault entries fails.
    pub vault_write_fails: bool,
    /// The records of the user's devices this side sends.
    pub device_records: Vec<DeviceRecord>,
    /// The deletions made without asking were kept but can't be read.
    pub unasked_unreadable: bool,
    /// What syncs wrote without the user was kept but can't be read.
    pub unattended_unreadable: bool,
    /// Automatic sync is on here.
    pub auto_on: bool,
    /// How many times this side made its copy of the vault for a sync.
    pub vault_copies: Mutex<u32>,
    /// Whether each vault save a sync made was an automatic sync's.
    pub vault_saves: Mutex<Vec<bool>>,
    /// Gives a new device its vault as the saved, compressed file, as
    /// versions before the moved-vault check did.
    pub sends_compressed: bool,
    /// The folder of a real vault made for the script, kept as long as it.
    pub folder: Option<tempfile::TempDir>,
    /// The sync history's records this side kept, and their copies by id.
    pub records: Mutex<Vec<crate::sync::history::SyncRecord>>,
    pub record_copies: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Server keys undone here.
    pub undone_keys: Vec<crate::sync::host_keys::ServerKey>,
    /// This side's own key and data folder, for one that tells losses and
    /// renews the key with its real vault, as the apps do.
    pub here: Option<(PeerKey, PathBuf)>,
    /// The questions it asked its user.
    pub asked_lost: Mutex<Vec<LossQuestion>>,
    /// Its vault is in a shared folder.
    pub shared_folder: bool,
}

impl Script {
    pub fn new(name: &'static str, answer: Option<bool>) -> Self {
        Self::answering(name, &[answer])
    }

    pub fn answering(name: &'static str, answers: &[Option<bool>]) -> Self {
        Self {
            name,
            knows: false,
            known_as: "a contact",
            contacts: Vec::new(),
            delay: Duration::ZERO,
            store_fails: None,
            answers: Mutex::new(answers.iter().copied().collect()),
            last: Mutex::new(Some(true)),
            asked: Mutex::default(),
            shown: Mutex::default(),
            saved: Mutex::default(),
            stored: Mutex::default(),
            vault: Vault::Unknown,
            authorizes: true,
            asked_to_authorize: Mutex::default(),
            allows_risky: true,
            asked_risky: Mutex::default(),
            own_peer: false,
            only_sync: false,
            decisions: SyncDecisions::default(),
            added: Mutex::default(),
            taken: Mutex::default(),
            config: Mutex::default(),
            known: Mutex::default(),
            sync_state: Mutex::default(),
            devices: Mutex::default(),
            projects: Mutex::default(),
            allows_send: true,
            asked_to_send: Mutex::default(),
            asked_left_out: Mutex::default(),
            broken_off: Mutex::default(),
            removed: false,
            allows_added: true,
            asked_added: Mutex::default(),
            contact_records: Mutex::default(),
            entries: None,
            real: None,
            peer_vault: Mutex::default(),
            allows_variables: true,
            asked_variables: Mutex::default(),
            hangs_up: false,
            write_fails: false,
            records_fail: false,
            vault_write_fails: false,
            device_records: Vec::new(),
            unasked_unreadable: false,
            unattended_unreadable: false,
            auto_on: false,
            vault_copies: Mutex::default(),
            vault_saves: Mutex::default(),
            sends_compressed: false,
            folder: None,
            records: Mutex::default(),
            record_copies: Mutex::default(),
            undone_keys: Vec::new(),
            here: None,
            asked_lost: Mutex::default(),
            shared_folder: false,
        }
    }

    /// What this side does about losses, when it does.
    pub fn losses_here(&self) -> Option<Here<'_>> {
        self.here.as_ref().map(|(me, data_dir)| Here {
            data_dir,
            me: *me,
            renews: !self.shared_folder,
            synced_folder: self.shared_folder,
        })
    }

    /// A computer with a real vault (the key own devices share, and a
    /// login `Mail`) in a folder of its own, to give a new device.
    pub fn giving(name: &'static str) -> Self {
        use crate::vault::{EntryInput, VaultPaths};

        let folder = tempfile::tempdir().unwrap();
        let backups = folder.path().join("backups");
        let paths = VaultPaths::new(folder.path().join("vault.kdbx"));
        let (mut vault, _) =
            crate::vault::Vault::create(&paths, &SecretString::from("master")).unwrap();
        vault.make_own_key(&backups).unwrap();
        vault
            .add_entry(&EntryInput {
                title: "Mail".into(),
                password: Some(SecretString::from("p1")),
                ..EntryInput::default()
            })
            .unwrap();
        vault.save(&backups).unwrap();
        let mut script = Self::new(name, Some(true));
        script.vault = Vault::Open("the secret");
        script.real = Some((Mutex::new(vault), backups));
        script.folder = Some(folder);
        script
    }

    /// [`Self::own`], whose entries sync with the real vault `vault`.
    pub fn with_vault(
        name: &'static str,
        config: &str,
        vault: crate::vault::Vault,
        backups: PathBuf,
    ) -> Self {
        let mut script = Self::own(name, "s", config);
        script.entries = Some(EntrySync::On { version: 1 });
        script.real = Some((Mutex::new(vault), backups));
        script
    }

    /// The real vault, for a test to look at or change.
    pub fn real_vault(&self) -> std::sync::MutexGuard<'_, crate::vault::Vault> {
        self.real
            .as_ref()
            .expect("a script with a vault")
            .0
            .lock()
            .unwrap()
    }

    /// The key this side hashes its vault's items with.
    pub fn vault_hasher(&self) -> Hasher {
        Hasher::new(Zeroizing::new(
            [u8::try_from(self.name.len()).unwrap() + 100; 32],
        ))
    }

    /// One of the user's devices with the vault `secret` and this config.
    pub fn own(name: &'static str, secret: &'static str, config: &str) -> Self {
        let mut script = Self::new(name, Some(true));
        script.vault = Vault::Open(secret);
        script.own_peer = true;
        *script.config.get_mut().unwrap() = SshConfig::parse(config);
        script
    }

    pub fn config_text(&self) -> String {
        self.config.lock().unwrap().to_string()
    }

    /// The keys of the vault: the real one's for a side that renews them;
    /// otherwise one per secret, as if each vault had made its own.
    pub fn own_keys(&self) -> Vec<OwnKey> {
        if self.here.is_some() {
            return self.real_vault().own_keys();
        }
        match self.vault {
            Vault::Open(secret) if !secret.is_empty() => {
                vec![OwnKey::from_seed(&Sha256::digest(secret).into())]
            }
            _ => Vec::new(),
        }
    }
}

impl User for Script {
    fn show(&self, peer: Option<&str>, phase: &PairingPhase) {
        self.shown
            .lock()
            .unwrap()
            .push((peer.map(str::to_owned), phase.clone()));
    }

    fn answer(&self, wait: Duration) -> Result<Option<bool>, PairingFailure> {
        let first = *self.asked.lock().unwrap().get_or_insert_with(Instant::now);
        if first.elapsed() < self.delay {
            thread::sleep(wait);
            return Ok(None);
        }
        *self.asked.lock().unwrap() = None;
        let mut last = self.last.lock().unwrap();
        let answer = self.answers.lock().unwrap().pop_front().unwrap_or(*last);
        *last = answer;
        answer.map(Some).ok_or(PairingFailure::Cancelled)
    }

    fn authorized(&self, _: Duration) -> Result<bool, PairingFailure> {
        *self.asked_to_authorize.lock().unwrap() += 1;
        if self.authorizes {
            Ok(true)
        } else {
            Err(PairingFailure::Cancelled)
        }
    }

    fn decisions(&self, _: Duration) -> Result<Option<SyncDecisions>, PairingFailure> {
        Ok(Some(self.decisions.clone()))
    }

    fn allow_risky(&self, changes: &[RiskyChange]) -> bool {
        self.asked_risky.lock().unwrap().extend_from_slice(changes);
        self.allows_risky
    }

    fn allow_send(&self, item: &Item, left_out: &[String]) -> bool {
        self.asked_to_send.lock().unwrap().push(item.summary());
        self.asked_left_out.lock().unwrap().push(left_out.to_vec());
        self.allows_send
    }

    fn allow_added(&self) -> bool {
        *self.asked_added.lock().unwrap() += 1;
        self.allows_added
    }

    fn allow_risky_variables(&self, changes: &[RiskyVariables]) -> bool {
        self.asked_variables
            .lock()
            .unwrap()
            .extend_from_slice(changes);
        self.allows_variables
    }
}

impl Device for Script {
    fn name(&self) -> String {
        self.name.into()
    }

    fn knows(&self, peer: PeerKey) -> Result<Option<String>, PairingFailure> {
        if let Some((_, name)) = self.contacts.iter().find(|(key, _)| *key == peer) {
            return Ok(Some((*name).to_owned()));
        }
        Ok(self.knows.then(|| self.known_as.to_owned()))
    }

    fn save(&self, _: PeerKey, name: &str) -> Result<(), PairingFailure> {
        self.saved.lock().unwrap().push(name.into());
        Ok(())
    }

    fn store(&self, item: &Item) -> Result<Stored, PairingFailure> {
        if let Some(failure) = self.store_fails {
            return Err(failure);
        }
        self.stored.lock().unwrap().push(item.clone());
        let name = match item {
            Item::Password { title, .. } => title.clone(),
            Item::Host { alias, .. } => alias.clone(),
            Item::HostsGroup { name, .. }
            | Item::PublicKey { name, .. }
            | Item::Environment { name, .. } => name.clone(),
            Item::Unknown => return Err(PairingFailure::Unsupported),
        };
        // As the app: an environment's variables that run code stay out.
        Ok(Stored {
            left_out: item.code_running(),
            ..Stored::named(name)
        })
    }

    fn vault(&self) -> Option<VaultHere> {
        match self.vault {
            Vault::Unknown => None,
            Vault::Missing => Some(VaultHere::Missing),
            Vault::Locked => Some(VaultHere::Locked),
            Vault::Open(_) => Some(VaultHere::Open(self.own_keys())),
        }
    }

    fn is_own(&self, peer: PeerKey) -> bool {
        if self.here.is_some() {
            return self.real_vault().is_own_device(&peer);
        }
        self.own_peer
    }

    fn takes(&self, intent: Option<Intent>) -> Result<(), PairingFailure> {
        if self.only_sync && intent != Some(Intent::Sync) {
            return Err(PairingFailure::NotOwn);
        }
        if self.vault == Vault::Missing && intent != Some(Intent::AddDevice) {
            return Err(PairingFailure::VaultLocked);
        }
        Ok(())
    }

    fn add_device(&self, _: PeerKey, name: &str) -> Result<(), PairingFailure> {
        self.added.lock().unwrap().push(name.into());
        Ok(())
    }

    fn share_vault(&self) -> Result<(Zeroizing<Vec<u8>>, SecretText), PairingFailure> {
        let Vault::Open(secret) = self.vault else {
            return Err(PairingFailure::Broken);
        };
        // A real vault goes as the app sends it.
        if let Some((vault, _)) = &self.real {
            let vault = vault.lock().unwrap();
            let file = if self.sends_compressed {
                vault.saved_bytes()
            } else {
                vault.moved_copy()
            }
            .map_err(|_| PairingFailure::NotSaved)?;
            return Ok((file, SecretText::new(vault.share_secret().expose_secret())));
        }
        Ok((Zeroizing::new(VAULT_FILE.to_vec()), SecretText::new(secret)))
    }

    fn take_vault(
        &self,
        _: PeerKey,
        file: Zeroizing<Vec<u8>>,
        secret: SecretText,
    ) -> Result<(), PairingFailure> {
        *self.taken.lock().unwrap() = Some((file.to_vec(), secret.expose().to_owned()));
        Ok(())
    }

    fn broke_off(&self) {
        *self.broken_off.lock().unwrap() += 1;
    }

    fn removed(&self, _: PeerKey) -> bool {
        self.removed
    }

    fn entry_sync(&self) -> Option<EntrySync> {
        self.entries
    }

    fn auto_sync(&self) -> bool {
        self.auto_on
    }
}

impl SyncStore for Script {
    fn sync_load(&self, peer: PeerKey) -> Result<SyncLocal, PairingFailure> {
        // As a state kept per device with serde: without the deletions made
        // without asking, which `unasked` gives, and what syncs wrote
        // without the user, which `unattended` gives.
        let state = match &self.here {
            Some((_, data_dir)) => store::load(data_dir, &peer),
            None => SyncState {
                unasked: Vec::new(),
                unattended: Vec::new(),
                ..self.sync_state.lock().unwrap().clone()
            },
        };
        // A sync of its own, as a conversation's slot in the app: no copy
        // of the other side's yet.
        *self.peer_vault.lock().unwrap() = None;
        Ok(SyncLocal {
            config: self.config.lock().unwrap().clone(),
            known: self.known.lock().unwrap().clone(),
            devices: match self.here {
                Some(_) => self.real_vault().device_records(),
                None => self.device_records.clone(),
            },
            projects: self.projects.lock().unwrap().clone(),
            contacts: self.contact_records.lock().unwrap().clone(),
            state,
            hasher: Hasher::new(Zeroizing::new([u8::try_from(self.name.len()).unwrap(); 32])),
        })
    }

    fn sync_write(
        &self,
        peer: PeerKey,
        write: &SyncWrite,
        done: &mut Wrote,
    ) -> Result<(), PairingFailure> {
        if self.write_fails {
            return Err(PairingFailure::NotSaved);
        }
        if let Some(config) = &write.config {
            *self.config.lock().unwrap() = config.clone();
            done.config = true;
        }
        if let Some(known) = &write.known {
            *self.known.lock().unwrap() = known.clone();
            done.known = true;
        }
        if self.records_fail {
            return Err(PairingFailure::NotSaved);
        }
        if let Some(here) = self.losses_here() {
            here.merge(&mut self.real_vault(), (&peer, "peer"), &write.devices)
                .map_err(|_| PairingFailure::NotSaved)?;
        }
        self.devices.lock().unwrap().clone_from(&write.devices);
        self.projects.lock().unwrap().clone_from(&write.projects);
        self.contact_records
            .lock()
            .unwrap()
            .clone_from(&write.contacts);
        Ok(())
    }

    fn sync_keep(&self, peer: PeerKey, state: &SyncState) -> Result<(), PairingFailure> {
        if let Some((_, data_dir)) = &self.here {
            return store::save(data_dir, &peer, state).map_err(|_| PairingFailure::NotSaved);
        }
        // As a state kept with serde: without the deletions made without
        // asking, which only `sync_unasked` keeps.
        let mut kept = self.sync_state.lock().unwrap();
        let unasked = std::mem::take(&mut kept.unasked);
        let unattended = std::mem::take(&mut kept.unattended);
        *kept = SyncState {
            unasked,
            unattended,
            ..state.clone()
        };
        Ok(())
    }

    fn sync_unasked(&self, unasked: &[(i64, u32)]) -> Result<(), PairingFailure> {
        self.sync_state.lock().unwrap().unasked = unasked.to_vec();
        Ok(())
    }

    fn unasked(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        if self.unasked_unreadable {
            return Err(PairingFailure::NotSaved);
        }
        Ok(self.sync_state.lock().unwrap().unasked.clone())
    }

    fn sync_unattended(&self, unattended: &[(i64, u32)]) -> Result<(), PairingFailure> {
        self.sync_state.lock().unwrap().unattended = unattended.to_vec();
        Ok(())
    }

    fn unattended(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        if self.unattended_unreadable {
            return Err(PairingFailure::NotSaved);
        }
        Ok(self.sync_state.lock().unwrap().unattended.clone())
    }

    fn vault_copy(&self, key: Option<&SecretString>) -> Result<Zeroizing<Vec<u8>>, PairingFailure> {
        *self.vault_copies.lock().unwrap() += 1;
        self.real_vault()
            .sync_copy_under(key)
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn vault_plan(
        &self,
        copy: &[u8],
        key: Option<&SecretString>,
        base: &VaultBase,
    ) -> Result<VaultPlan, PairingFailure> {
        let vault = self.real_vault();
        let peer = vault
            .open_sync_copy_under(copy, key)
            .map_err(|_| PairingFailure::Broken)?;
        let plan = vault.plan_sync(&peer, base, &self.vault_hasher());
        *self.peer_vault.lock().unwrap() = Some(peer);
        Ok(plan)
    }

    fn vault_apply(
        &self,
        plan: &VaultPlan,
        choices: &VaultChoices,
        auto: bool,
    ) -> Result<VaultApplied, PairingFailure> {
        if self.vault_write_fails {
            return Err(PairingFailure::NotSaved);
        }
        let peer = self.peer_vault.lock().unwrap();
        let peer = peer.as_ref().ok_or(PairingFailure::Broken)?;
        let mut vault = self.real_vault();
        let applied = vault
            .apply_sync(peer, plan, &self.vault_hasher(), choices)
            .map_err(|_| PairingFailure::NotSaved)?;
        // Saved when the app saves: something counted, or a version kept.
        if applied.changed() {
            let backups = &self.real.as_ref().expect("a script with a vault").1;
            if auto {
                vault.save_auto(backups)
            } else {
                vault.save(backups)
            }
            .map_err(|_| PairingFailure::NotSaved)?;
            self.vault_saves.lock().unwrap().push(auto);
        }
        Ok(applied)
    }

    fn keep_record(&self, record: &crate::sync::history::SyncRecord, copy: Option<&[u8]>) -> bool {
        let mut records = self.records.lock().unwrap();
        records.retain(|kept| kept.id != record.id);
        records.push(record.clone());
        if let Some(copy) = copy {
            self.record_copies
                .lock()
                .unwrap()
                .insert(record.id.clone(), copy.to_vec());
        }
        true
    }

    fn undone_keys(&self, known: &KnownHosts) -> Vec<crate::sync::host_keys::ServerKey> {
        self.undone_keys
            .iter()
            .filter(|key| !key.is_in(known))
            .cloned()
            .collect()
    }

    fn losses(&self) -> Result<Told, PairingFailure> {
        Ok(self
            .losses_here()
            .map(|here| here.told(&self.real_vault()))
            .unwrap_or_default())
    }

    fn hear_losses(&self, peer: PeerKey, told: &Told) -> Result<Heard, PairingFailure> {
        let Some(here) = self.losses_here() else {
            return Ok(Heard::default());
        };
        let hearing = here
            .hear(&mut self.real_vault(), &peer, told)
            .map_err(|_| PairingFailure::NotSaved)?;
        self.asked_lost.lock().unwrap().extend(hearing.asked);
        Ok(hearing.heard)
    }

    fn give_own_key(
        &self,
        peer: PeerKey,
        name: &str,
    ) -> Result<Option<SecretText>, PairingFailure> {
        let here = self.losses_here().ok_or(PairingFailure::Broken)?;
        here.give(&self.real_vault(), &peer, name)
            .map_err(|_| PairingFailure::NotOwn)
    }

    fn take_own_key(
        &self,
        peer: PeerKey,
        told: &KeyTold,
        seed: &SecretText,
    ) -> Result<(), PairingFailure> {
        let here = self.losses_here().ok_or(PairingFailure::Broken)?;
        here.take(&mut self.real_vault(), &peer, told, seed)
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn give_recovery_key(
        &self,
        peer: PeerKey,
        on: &str,
        id: &str,
    ) -> Result<Option<SecretText>, PairingFailure> {
        let here = self.losses_here().ok_or(PairingFailure::Broken)?;
        here.give_recovery(&self.real_vault(), &peer, on, id)
            .map_err(|_| PairingFailure::NotOwn)
    }

    fn take_recovery_key(
        &self,
        peer: PeerKey,
        told: &RecoveryTold,
        key: &SecretText,
    ) -> Result<(), PairingFailure> {
        let here = self.losses_here().ok_or(PairingFailure::Broken)?;
        here.take_recovery(&self.real_vault(), &peer, told, key, &SEAL)
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn vault_items(&self, pairs: &Pairs, shared: &Hasher) -> Result<VaultItems, PairingFailure> {
        // After the other side's copy was opened: the items once the sync
        // applied it, not those for the manifest.
        if self.hangs_up && self.peer_vault.lock().unwrap().is_some() {
            return Err(PairingFailure::Broken);
        }
        let vault = self.real_vault();
        Ok(VaultItems {
            snapshots: vault.sync_items(pairs, &self.vault_hasher()),
            digests: digests(&vault.sync_items(pairs, shared)),
        })
    }
}

/// Runs `left` as the side that connects, for `purpose`, and `right` as
/// the other; returns how each ended.
pub fn talk(
    left: Script,
    right: Script,
    purpose: Purpose<'_>,
) -> ((PairingPhase, Script), (PairingPhase, Script)) {
    talk_as(
        (left, Identity::generate().unwrap()),
        (right, Identity::generate().unwrap()),
        purpose,
    )
}

/// [`talk`], each side with the device key given. As in the app, the side
/// connected to reads the other's `Hello` before the conversation; a sync
/// between two sides of one vault opens with the key own devices mix into
/// their handshake.
pub fn talk_as(
    left: (Script, Identity),
    right: (Script, Identity),
    purpose: Purpose<'_>,
) -> ((PairingPhase, Script), (PairingPhase, Script)) {
    talk_on(pipe(), left, right, purpose)
}

/// [`talk_as`] over `ends`: the left side's end of a connection, and the
/// right side's.
pub fn talk_on<C: Connection + Send + 'static>(
    (stream, theirs): (C, C),
    (left, left_key): (Script, Identity),
    (right, right_key): (Script, Identity),
    purpose: Purpose<'_>,
) -> ((PairingPhase, Script), (PairingPhase, Script)) {
    let own = own_session_key(&left, &right, &purpose);
    let (under_own, right_device) = (own.is_some(), right_key.public());
    let other = thread::spawn(move || {
        let stream = theirs;
        let mut session = if under_own {
            accept_own(stream, &right_key, &right.own_keys()).unwrap()
        } else {
            accept(stream, &right_key).unwrap()
        };
        let hello = session.recv().ok();
        (conversation_after(&mut session, &right, None, hello), right)
    });
    let mut session = match own {
        Some(key) => connect_own(stream, &left_key, &key, right_device).unwrap(),
        None => connect(stream, &left_key).unwrap(),
    };
    let mine = (conversation(&mut session, &left, Some(purpose)), left);
    drop(session);
    (mine, other.join().unwrap())
}

/// The key both sides mix into the handshake of a sync, as own devices do,
/// when both have the same vault: the latest of the left side's that the
/// right one has. A sync with any other side opens without one, so it can
/// fail in the conversation instead.
fn own_session_key(left: &Script, right: &Script, purpose: &Purpose<'_>) -> Option<OwnKey> {
    if !matches!(purpose, Purpose::Sync | Purpose::AutoSync) {
        return None;
    }
    let theirs: Vec<String> = right.own_keys().iter().map(OwnKey::name).collect();
    left.own_keys()
        .into_iter()
        .find(|key| theirs.contains(&key.name()))
}

/// Whether `talk` ran a sync between `left` and `right` over the handshake
/// own devices use.
pub fn over_own_handshake(left: &Script, right: &Script) -> bool {
    own_session_key(left, right, &Purpose::Sync).is_some()
}

/// The names a side showed for the other device.
pub fn peers(side: &Script) -> Vec<String> {
    let mut peers: Vec<String> = side
        .shown
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(peer, _)| peer.clone())
        .collect();
    peers.dedup();
    peers
}

/// Runs `left` as the side that connects, sending `item` if there is one
/// (to a device reached by its address), and `right` as the other; returns
/// how each ended.
pub fn run(
    left: Script,
    right: Script,
    item: Option<&Item>,
) -> ((PairingPhase, Script), (PairingPhase, Script)) {
    talk(
        left,
        right,
        item.map_or(Purpose::Pair, |item| Purpose::Send { item, to: None }),
    )
}

/// Runs `left` against `right`, pairing only.
pub fn pair(left: Script, right: Script) -> ((PairingPhase, Script), (PairingPhase, Script)) {
    run(left, right, None)
}

/// The pairing codes a side showed.
pub fn codes(side: &Script) -> Vec<String> {
    side.shown
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(_, phase)| match phase {
            PairingPhase::Compare { code } => Some(code.clone()),
            _ => None,
        })
        .collect()
}
