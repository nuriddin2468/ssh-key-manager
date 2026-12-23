//! Handing a new recovery key on to the user's other devices.
//!
//! The recovery key is what the vault's file is encrypted with, and each
//! device has a file of its own: a key made anew on one puts only that
//! device's file under it. Before a sync, once both know the same losses
//! ([`super::losses`]), the two tell which key they are under
//! ([`RecoveryTold`]), and one that takes the other's
//! ([`Vault::takes_recovery`]) gets it. It isn't under it yet then: the key
//! waits, sealed with a key derived from the device's own
//! ([`WAITING_LABEL`]), until this device's user types its master password,
//! which the vault's key slots need. Then the file and the copies the app
//! keeps of it go over at once ([`Here::switch`]).
//!
//! Sync goes on meanwhile: the copies of the vault that cross are encrypted
//! for the session ([`crate::p2p::own::OwnKey::copy_secret`]). A version
//! before this encrypts them with the recovery key, so its entries sync only
//! with a device under the same one ([`PairingFailure::OldRecoveryKey`]).
//!
//! A vault in a folder known to be shared takes no key: the file would change
//! under whoever else has the folder. Its own goes to the others, but never as
//! one made without a lost device, which may have that folder too
//! ([`Here::told`]). A folder that Syncthing or a network drive shares looks
//! like any other: there one is taken, and the key before it stays in the slots
//! for a computer that saves the vault late ([`KeptCopies::synced_folder`]).

use std::path::Path;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::losses::Here;
use super::store;
use super::sync::OnKey;
use super::{PairingFailure, Side, broken};
use crate::p2p::connection::Connection;
use crate::p2p::protocol::SecretText;
use crate::p2p::{Message, PeerKey, Session};
use crate::vault::{
    KeptCopies, RecoveryMaking, RecoveryTold, Sealed, Settled, Vault, canonical_recovery_key,
    open_sealed, seal,
};
use crate::{Error, Result};

/// What the key that waits is sealed with, derived from the device key
/// ([`crate::p2p::Identity::derive_key`]).
pub const WAITING_LABEL: &[u8] = b"sshkm waiting recovery key";
/// What the seal is for, before what was told of the key.
const PURPOSE: &[u8] = b"waiting recovery key ";

/// The key that waits, and what the last one taken replaced.
const RECOVERY: &str = "recovery.json";
const MAX_RECOVERY: u64 = 1024 * 1024;

/// Hands the recovery key on, if one side takes the other's: `mine` and
/// `theirs`, what each told of its key and whether it takes the other's;
/// `on`, the shared key the peer is on by now.
pub(super) fn hand_over(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    on: &OnKey,
    (mine, takes): (&RecoveryTold, bool),
    (theirs, gives): (&RecoveryTold, bool),
) -> std::result::Result<(), PairingFailure> {
    let (takes, gives) = match (takes, gives) {
        (false, false) => return Ok(()),
        // Each side's user knows of a loss the other's key was made after and
        // its own wasn't: both go by the same order, for one of the two to
        // cross in this sync and not both.
        (true, true) => {
            let mine_stays = mine.order() > theirs.order();
            (!mine_stays, mine_stays)
        }
        one => one,
    };
    if gives {
        let key = side.give_recovery_key(peer, &on.name, &mine.id)?;
        session
            .send(&Message::RecoveryKey { key })
            .map_err(broken)?;
        return match session.recv().map_err(broken)? {
            Message::Received { .. } => Ok(()),
            _ => Err(PairingFailure::Broken),
        };
    }
    debug_assert!(takes, "one of the two takes the other's");
    let Message::RecoveryKey { key } = session.recv().map_err(broken)? else {
        return Err(PairingFailure::Broken);
    };
    // One that isn't kept comes again with the next sync.
    let saved = key.is_some_and(|key| side.take_recovery_key(peer, theirs, &key).is_ok());
    session.send(&Message::Received { saved }).map_err(broken)
}

/// What a device keeps about a recovery key it was given.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Kept {
    waiting: Option<Waiting>,
    switched: Option<RecoverySwitch>,
}

/// A recovery key given to this device, until its master password is typed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Waiting {
    told: RecoveryTold,
    /// The device that gave it, by device key.
    from: String,
    /// The vault it is for ([`Vault::root_id`]).
    vault: String,
    key: Sealed,
}

impl Waiting {
    /// What the key is sealed for: with anything else said of it, it
    /// doesn't open.
    fn purpose(told: &RecoveryTold, from: &str, vault: &str) -> Result<Vec<u8>> {
        let mut purpose = PURPOSE.to_vec();
        serde_json::to_writer(&mut purpose, &(told, from, vault))
            .map_err(|e| Error::Parse(e.to_string()))?;
        Ok(purpose)
    }

    /// Whether `vault` still goes over to it: not once the device that gave
    /// it is no device of the user's any more.
    fn holds(&self, vault: &Vault) -> bool {
        self.vault == vault.root_id()
            && PeerKey::from_base64(&self.from).is_ok_and(|from| vault.is_own_device(&from))
            && vault.takes_recovery(&self.told)
    }
}

impl Kept {
    fn load(data_dir: &Path) -> Self {
        store::read(&store::file(data_dir, RECOVERY), MAX_RECOVERY).unwrap_or_default()
    }

    fn save(&self, data_dir: &Path) -> Result<()> {
        let path = store::file(data_dir, RECOVERY);
        if self.waiting.is_none() && self.switched.is_none() {
            return match std::fs::remove_file(&path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    Err(Error::io(error, &path))
                }
                _ => Ok(()),
            };
        }
        store::write(&path, self)
    }
}

/// This device's vault went over to a recovery key made on another of the
/// user's devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct RecoverySwitch {
    /// The device it came from.
    pub from: String,
    /// When this one went over: RFC 3339, UTC.
    pub at: String,
    /// Device unlock was on, and went off with the key before.
    #[serde(default)]
    pub device_unlock: bool,
}

/// What [`Here::switch`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Switched {
    /// Nothing.
    No,
    /// It finished the change to a key made here, which was cut short: the
    /// user may not have seen that key.
    Finished,
    /// The vault is under the key that waited.
    Taken(RecoverySwitch),
}

impl From<Settled> for Switched {
    fn from(settled: Settled) -> Self {
        match settled {
            Settled::Nothing => Self::No,
            Settled::Finished => Self::Finished,
        }
    }
}

/// Whether anything waits for the master password in `data_dir`, or in
/// `vault`: otherwise [`Here::switch`] does nothing.
pub fn waits(data_dir: &Path, vault: &Vault) -> bool {
    vault.recovery_unsettled() || Kept::load(data_dir).waiting.is_some()
}

/// Whether a newer recovery key waits in `data_dir` for the master password:
/// the vault, which may be locked, is still under the one before.
pub fn newer_waits(data_dir: &Path) -> bool {
    Kept::load(data_dir).waiting.is_some()
}

/// The recovery key this device's vault went over to, until the user has
/// read that ([`forget_switch`]).
pub fn last_switch(data_dir: &Path) -> Option<RecoverySwitch> {
    Kept::load(data_dir).switched
}

/// The user has read of the change to another recovery key.
pub fn forget_switch(data_dir: &Path) -> Result<()> {
    let kept = Kept::load(data_dir);
    if kept.switched.is_none() {
        return Ok(());
    }
    Kept {
        switched: None,
        ..kept
    }
    .save(data_dir)
}

impl Here<'_> {
    /// Whether this device takes the key `told` of: not one that waits here
    /// already, nor one that comes before that.
    pub(super) fn takes_recovery(&self, vault: &Vault, told: &RecoveryTold) -> bool {
        let told = &self.as_all_told(vault, told);
        self.renews
            && vault.takes_recovery(told)
            && self
                .waiting(vault)
                .is_none_or(|waiting| vault.recovery_beats(told, &waiting.told))
    }

    /// `told` of a recovery key, less what another of the user's devices last
    /// told of the same one: the one that tells now may not have heard yet
    /// that a device it was made without has it.
    fn as_all_told(&self, vault: &Vault, told: &RecoveryTold) -> RecoveryTold {
        let mut told = told.clone();
        for device in vault.own_devices() {
            if told.after.is_empty() {
                break;
            }
            let last = PeerKey::from_base64(&device.key)
                .ok()
                .and_then(|key| store::load(self.data_dir, &key).recovery)
                .filter(|last| last.id == told.id);
            if let Some(last) = last {
                told.after.retain(|device| last.after.contains(device));
            }
        }
        told
    }

    /// Another device told `theirs` of its recovery key. Of the same one, here
    /// or waiting, it may know that a device this one counts it as made
    /// without has it by now. Returns whether the vault needs saving.
    pub(super) fn hear_recovery(&self, vault: &mut Vault, theirs: &RecoveryTold) -> Result<bool> {
        let mut kept = Kept::load(self.data_dir);
        if kept.waiting.as_ref().is_some_and(|waiting| {
            waiting.told.id == theirs.id && !waiting.told.after.is_subset(&theirs.after)
        }) {
            // Still taken, it comes again, with what was told now.
            kept.waiting = None;
            kept.save(self.data_dir)?;
        }
        vault.recovery_known_to(theirs)
    }

    /// The key that waits for this device's master password, if `vault` still
    /// goes over to it.
    fn waiting(&self, vault: &Vault) -> Option<Waiting> {
        Kept::load(self.data_dir)
            .waiting
            .filter(|waiting| waiting.holds(vault))
    }

    /// What was told of the recovery key that waits for this device's master
    /// password, if one does: typing it puts the vault under that key.
    pub fn recovery_waits(&self, vault: &Vault) -> Option<RecoveryTold> {
        self.waiting(vault)
            .filter(|waiting| self.renews && !self.asked_about(vault, &waiting.from))
            .map(|waiting| waiting.told)
    }

    /// The recovery key `id`, for `peer`, which takes it and is `on` that
    /// shared key; `None` when this device has another of either by now.
    /// Fails when `peer` is no device of the user's any more.
    pub fn give_recovery(
        &self,
        vault: &Vault,
        peer: &PeerKey,
        on: &str,
        id: &str,
    ) -> Result<Option<SecretText>> {
        if !vault.is_own_device(peer) {
            return Err(Error::NotFound("that device".into()));
        }
        if vault.own_key().is_none_or(|key| key.name() != on) || vault.recovery_told().id != id {
            return Ok(None);
        }
        Ok(canonical_recovery_key(&vault.share_secret())
            .map(|key| SecretText::new(key.expose_secret())))
    }

    /// Keeps the recovery key `peer` told of and gave until this device's
    /// user types the master password; `seal`, the key derived for that
    /// ([`WAITING_LABEL`]). Fails when `peer` is no device of the user's any
    /// more, or when this device wouldn't take the key now.
    pub fn take_recovery(
        &self,
        vault: &Vault,
        peer: &PeerKey,
        told: &RecoveryTold,
        key: &SecretText,
        seal_with: &[u8; 32],
    ) -> Result<()> {
        if !vault.is_own_device(peer) || !self.takes_recovery(vault, told) {
            return Err(Error::NotFound("that recovery key".into()));
        }
        let key = canonical_recovery_key(&SecretString::from(key.expose().to_owned()))
            .filter(|key| told.is_of(key))
            .ok_or_else(|| Error::invalid("not that recovery key"))?;
        let told = self.as_all_told(vault, told);
        let (from, id) = (peer.to_string(), vault.root_id());
        let sealed = seal(seal_with, &key, &Waiting::purpose(&told, &from, &id)?)?;
        Kept {
            waiting: Some(Waiting {
                told,
                from,
                vault: id,
                key: sealed,
            }),
            ..Kept::load(self.data_dir)
        }
        .save(self.data_dir)
    }

    /// Right after `master` opened `vault`, before anything else has it:
    /// finishes a change of the recovery key that was cut short
    /// ([`Vault::settle_recovery_key`]), and goes over to the key that waits,
    /// with the copies in `backup_dir` and in the sync history. Device unlock is off then ([`Vault::take_recovery_key`]).
    /// The key stays waiting while this user has to answer about the device
    /// that gave it, and is dropped once this device wouldn't take it.
    pub fn switch(
        &self,
        vault: &mut Vault,
        master: &SecretString,
        backup_dir: &Path,
        seal_with: &Zeroizing<[u8; 32]>,
    ) -> Result<Switched> {
        let copies = self.copies(backup_dir);
        let device_unlock = !vault.device_slots().is_empty();
        let otherwise = Switched::from(vault.settle_recovery_key(master, copies)?);
        let mut kept = Kept::load(self.data_dir);
        let Some(waiting) = kept.waiting.take() else {
            return Ok(otherwise);
        };
        if waiting.told.id == vault.recovery_told().id {
            // Cut short after the vault went over.
            return Ok(self.switched(vault, kept, &waiting, device_unlock));
        }
        if !waiting.holds(vault) {
            kept.save(self.data_dir)?;
            return Ok(otherwise);
        }
        if !self.renews || self.asked_about(vault, &waiting.from) {
            return Ok(otherwise);
        }
        let purpose = Waiting::purpose(&waiting.told, &waiting.from, &waiting.vault)?;
        let key = open_sealed(seal_with, &waiting.key, &purpose).ok();
        let Some(key) = key.filter(|key| waiting.told.is_of(key)) else {
            // Another device key by now: the next sync brings it again.
            kept.save(self.data_dir)?;
            return Ok(otherwise);
        };
        self.note_recovery(vault);
        if !vault.take_recovery_key(&waiting.told, &key, master, copies)? {
            return Ok(otherwise);
        }
        Ok(self.switched(vault, kept, &waiting, device_unlock))
    }

    /// Notes that `vault` is under the key that waited, for the user to read.
    fn switched(
        &self,
        vault: &Vault,
        mut kept: Kept,
        waiting: &Waiting,
        device_unlock: bool,
    ) -> Switched {
        // The device that gave it is under it, even if the sync that brought
        // it broke before that was kept.
        if let Ok(giver) = PeerKey::from_base64(&waiting.from) {
            let mut state = store::load(self.data_dir, &giver);
            state.recovery = Some(waiting.told.clone());
            let _ = store::save(self.data_dir, &giver, &state);
        }
        let from = vault
            .own_devices()
            .into_iter()
            .find(|device| device.key == waiting.from)
            .map_or_else(String::new, |device| device.name);
        let switch = RecoverySwitch {
            from,
            at: store::now(),
            device_unlock,
        };
        kept.switched = Some(switch.clone());
        // The vault went over either way: the next unlock notes it again.
        let _ = kept.save(self.data_dir);
        Switched::Taken(switch)
    }

    /// Replaces the recovery key with a new one, which the user's other
    /// devices then take rather than theirs
    /// ([`Vault::new_recovery_key_with`]).
    pub fn new_recovery_key(
        &self,
        vault: &mut Vault,
        master: &SecretString,
        backup_dir: &Path,
    ) -> Result<SecretString> {
        let waiting = self.waiting(vault).map(|waiting| waiting.told);
        self.note_recovery(vault);
        let on = self.keys_on(vault);
        let making = RecoveryMaking {
            waiting: waiting.as_ref(),
            on: &on,
            shared_folder: !self.renews,
        };
        let key = vault.new_recovery_key_with(master, self.copies(backup_dir), making)?;
        // One that waited comes before this one: it isn't taken any more
        // either way.
        let _ = Kept::default().save(self.data_dir);
        Ok(key)
    }

    /// Before this device's recovery key changes: the user's devices whose
    /// key it never heard of are under this one, as they could sync.
    fn note_recovery(&self, vault: &Vault) {
        if !self.renews {
            return;
        }
        let told = vault.recovery_told();
        for device in vault.own_devices() {
            let Ok(key) = PeerKey::from_base64(&device.key) else {
                continue;
            };
            let mut state = store::load(self.data_dir, &key);
            if key != self.me && state.recovery.is_none() {
                state.recovery = Some(told.clone());
                // Best effort: without it a sync only fails less clearly.
                let _ = store::save(self.data_dir, &key, &state);
            }
        }
    }

    fn copies<'a>(&'a self, backup_dir: &'a Path) -> KeptCopies<'a> {
        KeptCopies {
            backup_dir,
            data_dir: Some(self.data_dir),
            synced_folder: self.synced_folder,
        }
    }
}

#[cfg(test)]
mod tests;
