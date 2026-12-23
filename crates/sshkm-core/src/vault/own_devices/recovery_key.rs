//! Which recovery key the vault is under, as the user's devices tell each
//! other, so that a new one made on one of them reaches the others.
//!
//! `sshkm.recovery.key` in the vault's custom data keeps what goes with a
//! key made anew ([`RecoveryTold`]), never the key itself. A vault without it
//! is still under the key it was made with.
//!
//! Of two keys, devices that know the same losses end on one
//! ([`Vault::takes_recovery`]). Any of the devices can write what it likes
//! there, so the devices this device's own user says are lost count first,
//! whatever else a key names. Two keys each made without a device that the
//! other's side only heard is lost both stay, until the user makes one more:
//! either may be known to the device the other was made without.

use std::collections::BTreeSet;

use keepass::Database;
use keepass::db::{CustomDataItem, CustomDataValue, Times};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use super::MAX_RECORDS;
use crate::vault::Vault;
use crate::{Error, Result};

const RECOVERY_KEY: &str = "sshkm.recovery.key";
/// Hex digits of a key's id.
const ID_LEN: usize = 32;
/// How many keys ahead of this device's another's may be: more is no count.
const MAX_AHEAD: u32 = 1000;

/// A recovery key, as one of the user's devices tells another of it: never
/// the key itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryTold {
    /// Random, and nothing of the key; empty for the one the vault was made
    /// with.
    #[serde(default)]
    pub id: String,
    /// The devices marked lost when it was made, by device key: none of
    /// them has it.
    #[serde(default)]
    pub after: BTreeSet<String>,
    /// How many new ones were made before it, and it.
    #[serde(default)]
    pub made: u32,
}

impl RecoveryTold {
    /// What goes with the key `db` is under.
    pub(in crate::vault) fn read(db: &Database) -> Self {
        let Some(CustomDataValue::String(json)) = db
            .meta
            .custom_data
            .get(RECOVERY_KEY)
            .and_then(|item| item.value.as_ref())
        else {
            return Self::default();
        };
        serde_json::from_str(json).unwrap_or_default()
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

    /// Whether it stays where there is `other` too: the one made without more
    /// of the devices this device's user says are `lost`, then of those it
    /// heard are, then the one made later, then the one whose id sorts last.
    /// The same key never beats itself, whatever is told of it.
    pub fn beats(&self, other: &Self, lost: &LostHere) -> bool {
        let rank = |key: &Self| {
            (
                key.after.intersection(&lost.confirmed).count(),
                key.after.intersection(&lost.heard).count(),
                key.made,
            )
        };
        self.id != other.id && (rank(self), &self.id) > (rank(other), &other.id)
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
    /// What this device tells the others of its recovery key.
    pub fn recovery_told(&self) -> RecoveryTold {
        RecoveryTold::read(&self.db)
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

    /// What goes with a recovery key made now, in the place of this vault's
    /// and of `waiting`, one this device was about to take.
    pub(in crate::vault) fn next_recovery(&self, waiting: Option<&RecoveryTold>) -> RecoveryTold {
        let made = waiting.map_or(0, |key| key.made);
        RecoveryTold {
            id: new_id(),
            after: self.lost_keys(),
            made: self.recovery_told().made.max(made).saturating_add(1),
        }
    }

    /// `device` is one of the user's now, and has or gets the vault: the
    /// recovery key wasn't made without it any more.
    pub(super) fn recovery_found(&mut self, device: &str) -> Result<()> {
        let mut told = self.recovery_told();
        if told.after.remove(device) {
            told.write(&mut self.db)?;
        }
        Ok(())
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

fn new_id() -> String {
    let mut bytes = [0; ID_LEN / 2];
    OsRng.fill_bytes(&mut bytes);
    uuid::Uuid::from_bytes(bytes).simple().to_string()
}

#[cfg(test)]
mod tests;
