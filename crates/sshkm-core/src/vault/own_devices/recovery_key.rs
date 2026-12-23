//! Which recovery key the vault is under, as the user's devices tell each
//! other, so that a new one made on one of them reaches the others.
//!
//! `sshkm.recovery.key` in the vault's custom data keeps what goes with a
//! key made anew ([`RecoveryTold`]), never the key itself. A vault without it
//! is still under the key it was made with. One that names another key than the
//! vault is under went over since without the app writing that down: version
//! 0.13.0 did.
//!
//! Of two keys, devices that know the same losses end on one
//! ([`Vault::takes_recovery`]). Any of the devices can write what it likes
//! there, so the devices this device's own user says are lost count first,
//! whatever else a key names. Two keys each made without a lost device that
//! may have the other both stay, until the user makes one more without
//! either; but a device whose own user marked only the loss the other's key
//! was made after goes over.

use std::collections::BTreeSet;

use hkdf::Hkdf;
use keepass::Database;
use keepass::db::{CustomDataItem, CustomDataValue, Times};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::MAX_RECORDS;
use crate::vault::{Vault, recovery};
use crate::{Error, Result};

const RECOVERY_KEY: &str = "sshkm.recovery.key";
/// Hex digits of a key's id.
const ID_LEN: usize = 32;
/// What a key's id is derived for.
const ID_LABEL: &[u8] = b"sshkm recovery key id";
/// How many keys ahead of this device's another's may be: more is no count.
const MAX_AHEAD: u32 = 1000;

/// A recovery key, as one of the user's devices tells another of it: never
/// the key itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryTold {
    /// Derived from the key, which is random, so it tells nothing of that
    /// ([`Self::id_of`]); empty for the one the vault was made with.
    #[serde(default)]
    pub id: String,
    /// The devices marked lost when it was made, by device key: none of
    /// them has it.
    #[serde(default)]
    pub after: BTreeSet<String>,
    /// How many new ones were made before it, and it.
    #[serde(default)]
    pub made: u32,
    /// Its vault is or was in a folder that a lost device may have too, and
    /// the key with it: none of `after` counts ([`Vault::recovery_told`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_folder: bool,
    /// The id of the key it took the place of in this vault: which of the two
    /// is the newer, where the vault's files come from different computers.
    /// Never in what the other devices are told ([`Vault::recovery_told`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub replaced: String,
    /// It was made without a lost device that has that one: a file under that
    /// one may be the lost device's, so it is no late save to go on with. Kept
    /// to this vault as well.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cuts_off: bool,
}

/// What a recovery key is made with where the user has other devices
/// ([`Vault::new_recovery_key_with`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct RecoveryMaking<'a> {
    /// One this device was about to take: the new one goes before it.
    pub waiting: Option<&'a RecoveryTold>,
    /// As for [`Vault::own_keys_for`].
    pub on: &'a [Option<String>],
    /// The vault is in a folder that a lost device may have too.
    pub shared_folder: bool,
}

impl RecoveryTold {
    /// What goes with `secret`, the key `db` is under.
    pub(in crate::vault) fn read(db: &Database, secret: &SecretString) -> Self {
        let Some(CustomDataValue::String(json)) = db
            .meta
            .custom_data
            .get(RECOVERY_KEY)
            .and_then(|item| item.value.as_ref())
        else {
            return Self::default();
        };
        let told: Self = serde_json::from_str(json).unwrap_or_default();
        match Self::id_of(secret) {
            Some(id) if id == told.id => told,
            Some(id) if !told.id.is_empty() => Self::only_later_than(&told, id),
            _ => Self::default(),
        }
    }

    /// The id of a recovery key; `None` for a KeePass file's own password,
    /// which may be one to guess.
    pub(in crate::vault) fn id_of(secret: &SecretString) -> Option<String> {
        let key = recovery::normalize(secret)?;
        let hkdf = Hkdf::<Sha256>::new(None, key.expose_secret().as_bytes());
        let mut id = [0; ID_LEN / 2];
        hkdf.expand(ID_LABEL, &mut id)
            .unwrap_or_else(|_| unreachable!("16 bytes is a valid length"));
        Some(uuid::Uuid::from_bytes(id).simple().to_string())
    }

    /// The key `id`, of which only that it came after the one `before` tells
    /// of is known: not which devices it was made without.
    pub(in crate::vault) fn only_later_than(before: &Self, id: String) -> Self {
        Self {
            id,
            made: before.made.saturating_add(1),
            ..Self::default()
        }
    }

    /// Whether it is told of `key`.
    pub(crate) fn is_of(&self, key: &SecretString) -> bool {
        Self::id_of(key).is_some_and(|id| id == self.id)
    }

    /// As it is written down where the key takes the place of `before`, a
    /// device having been told `mine` of the one its vault was under.
    pub(in crate::vault) fn in_place_of(self, before: &SecretString, mine: &Self) -> Self {
        Self {
            replaced: Self::id_of(before).unwrap_or_default(),
            cuts_off: !self.after.is_subset(&mine.after),
            ..self
        }
    }

    /// Whether the key took the place of `other` here.
    pub(in crate::vault) fn replaces(&self, other: &SecretString) -> bool {
        Self::id_of(other).is_some_and(|id| id == self.replaced)
    }

    pub(in crate::vault) fn write(&self, db: &mut Database) -> Result<()> {
        let json = serde_json::to_string(self).map_err(|e| Error::Parse(e.to_string()))?;
        db.meta.custom_data.insert(
            RECOVERY_KEY.to_owned(),
            CustomDataItem {
                value: Some(CustomDataValue::String(json)),
                last_modification_time: Some(Times::now()),
            },
        );
        Ok(())
    }

    /// Whether it stays where there is `other` too. The devices this device's
    /// user says are `lost` decide, then those it only heard are: the one
    /// made without every one of them that the other was made without, and
    /// more, stays. How many each was made without says nothing: a lost
    /// device may have the one made without more others. Where neither covers
    /// the other, none beats the other. Alike in that, the one made later
    /// stays, then the one whose id sorts last. The same key never beats
    /// itself, whatever is told of it.
    pub fn beats(&self, other: &Self, lost: &LostHere) -> bool {
        if self.id == other.id {
            return false;
        }
        for devices in [&lost.confirmed, &lost.heard] {
            let (more, less) = (
                self.without_one_of(devices, other),
                other.without_one_of(devices, self),
            );
            if more || less {
                return more && !less;
            }
        }
        (self.made, &self.id) > (other.made, &other.id)
    }

    /// Whether a device under `other` takes this one, as far as can be told
    /// from here: it [`beats`](Self::beats) that, and was made without every
    /// device `other` was. The user there may have marked those lost, whatever
    /// this one's says of them.
    pub(crate) fn reaches(&self, other: &Self, lost: &LostHere) -> bool {
        self.beats(other, lost) && other.after.is_subset(&self.after)
    }

    /// Whether it was made without one of `devices` that `other` wasn't made
    /// without.
    fn without_one_of(&self, devices: &BTreeSet<String>, other: &Self) -> bool {
        self.after
            .intersection(devices)
            .any(|device| !other.after.contains(device))
    }

    /// The same whatever is lost: for two devices that don't agree on that.
    pub(crate) fn order(&self) -> (usize, u32, &str) {
        (self.after.len(), self.made, &self.id)
    }

    /// Whether it says no more than a device with `mine` can hear.
    fn sane(&self, mine: &Self) -> bool {
        self.id.len() == ID_LEN
            && self.id.bytes().all(|b| b.is_ascii_hexdigit())
            && self.after.len() <= MAX_RECORDS
            && !self.shared_folder
            && self.replaced.is_empty()
            && !self.cuts_off
            && self.made <= mine.made.saturating_add(MAX_AHEAD)
    }
}

/// The lost devices, as this device knows them, by device key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LostHere {
    /// This device's user marked or confirmed them lost.
    pub confirmed: BTreeSet<String>,
    /// Another device said so, of one that isn't the user's here: there was
    /// nothing to ask.
    pub heard: BTreeSet<String>,
}

impl Vault {
    /// What this device tells the others of its recovery key. One from a
    /// folder that a lost device may have too counts as made without none.
    pub fn recovery_told(&self) -> RecoveryTold {
        let mut told = self.recovery_made();
        if std::mem::take(&mut told.shared_folder) {
            told.after.clear();
        }
        told.replaced.clear();
        told.cuts_off = false;
        told
    }

    /// What goes with the recovery key as it was made.
    pub fn recovery_made(&self) -> RecoveryTold {
        RecoveryTold::read(&self.db, &self.secret)
    }

    /// Whether this device goes over to the key `theirs` tells of: not to one
    /// made without a device that is the user's here, nor to one that comes
    /// before its own ([`Self::recovery_beats`]).
    pub fn takes_recovery(&self, theirs: &RecoveryTold) -> bool {
        let mine = self.recovery_told();
        theirs.sane(&mine)
            && !theirs
                .after
                .iter()
                .any(|device| self.is_live_device(device))
            && self.recovery_beats(theirs, &mine)
    }

    /// Whether the key `one` stays where there is `other` too, by what this
    /// device's user knows is lost ([`RecoveryTold::beats`]).
    pub fn recovery_beats(&self, one: &RecoveryTold, other: &RecoveryTold) -> bool {
        one.beats(other, &self.lost_here())
    }

    /// What goes with `key`, a recovery key made now, in the place of this
    /// vault's and of the one that waits.
    pub(in crate::vault) fn next_recovery(
        &self,
        key: &SecretString,
        making: RecoveryMaking<'_>,
    ) -> RecoveryTold {
        let made = making.waiting.map_or(0, |key| key.made);
        RecoveryTold {
            id: RecoveryTold::id_of(key).unwrap_or_default(),
            after: self.lost_keys(),
            made: self.recovery_told().made.max(made).saturating_add(1),
            shared_folder: making.shared_folder,
            ..RecoveryTold::default()
        }
    }

    /// `device` is one of the user's now, and has or gets the vault: the
    /// recovery key wasn't made without it any more.
    pub(super) fn recovery_found(&mut self, device: &str) -> Result<()> {
        let mut told = self.recovery_made();
        if told.after.remove(device) {
            told.write(&mut self.db)?;
        }
        Ok(())
    }

    /// Another device told `theirs` of the key it is under: when that is this
    /// vault's too, a device it was made without there no more has it by now.
    /// One from a shared folder counts for none of the others as it is.
    /// Returns whether the vault changed.
    pub(crate) fn recovery_known_to(&mut self, theirs: &RecoveryTold) -> Result<bool> {
        let mut told = self.recovery_made();
        if told.shared_folder || told.id != theirs.id || told.after.is_subset(&theirs.after) {
            return Ok(false);
        }
        told.after.retain(|device| theirs.after.contains(device));
        told.write(&mut self.db)?;
        Ok(true)
    }

    /// The vault is in a folder that a lost device may have too: it may have
    /// the key by now, wherever that was made. Returns whether the vault
    /// changed.
    pub(crate) fn recovery_in_shared_folder(&mut self) -> Result<bool> {
        let mut told = self.recovery_made();
        if told.after.is_empty() || told.shared_folder {
            return Ok(false);
        }
        told.shared_folder = true;
        told.write(&mut self.db)?;
        Ok(true)
    }

    /// The lost devices, as this one knows them.
    pub fn lost_here(&self) -> LostHere {
        let (heard, confirmed) = self
            .lost_keys()
            .into_iter()
            .partition(|key| self.record(key).is_none_or(|stored| stored.only_heard()));
        LostHere { confirmed, heard }
    }
}

#[cfg(test)]
mod tests;
