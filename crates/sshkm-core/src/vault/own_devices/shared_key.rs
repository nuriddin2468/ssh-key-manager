//! Renewing the key the user's own devices share ([`OwnKey`]), once one of
//! them is lost: it still has the old one.
//!
//! The current key stays where every version reads it (`sshkm.own.key`).
//! Next to it, `sshkm.own.keys` keeps which devices were lost when it was
//! made, and the earlier keys: a device that hasn't got the new one yet is
//! still met under the one it has. The copies of the vault two devices
//! exchange in a sync have neither.
//!
//! A key goes from one device to another ([`super::super::super::p2p`]'s
//! conversation) only when none of the devices it was made without is one
//! of the user's here ([`Vault::own_key_step`]).

use std::collections::BTreeSet;

use base64ct::{Base64, Encoding};
use keepass::Database;
use keepass::db::{CustomDataItem, CustomDataValue, Times};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{MAX_RECORDS, OWN_KEY, own_seed, put_own_seed};
use crate::p2p::own::{OwnKey, SEED_LEN, Seed, new_seed};
use crate::vault::Vault;
use crate::{Error, Result};

/// Where what goes with the key own devices share is kept.
const OWN_KEYS: &str = "sshkm.own.keys";
/// Earlier keys kept in any case; more only while a device is on one, or
/// may be.
const EARLIER_KEPT: usize = 8;
/// Most keys tried for one that sorts before another
/// ([`Vault::renew_own_key_over`]).
const MAX_TRIES: u32 = 1 << 16;
/// Of how many that do, the last is taken. The first one found would halve
/// the room before it, or worse, each time a device is found and lost again,
/// and after some ten times none would be found.
const CANDIDATES: usize = 32;

/// A key own devices share, as one of them tells another of it: never the
/// key itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyTold {
    /// [`OwnKey::name`].
    pub name: String,
    /// The devices marked lost when it was made, by device key: none of
    /// them has it.
    #[serde(default)]
    pub after: BTreeSet<String>,
}

/// What to do about the key another of the user's devices has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStep {
    /// Nothing: this device's stays.
    Keep,
    /// Take the other's.
    Take,
    /// Neither will do for both: make a fresh one here
    /// ([`Vault::renew_own_key_over`]).
    Renew,
}

/// What the vault keeps next to the current key.
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kept {
    /// The key it is about: another one means that a version before this
    /// replaced the key.
    #[serde(default)]
    key: String,
    #[serde(default)]
    after: BTreeSet<String>,
    /// The earlier keys' random values, in base64, the latest first.
    #[serde(default)]
    earlier: Vec<String>,
}

impl Drop for Kept {
    fn drop(&mut self) {
        for seed in &mut self.earlier {
            seed.zeroize();
        }
    }
}

impl Kept {
    /// What goes with the current key; nothing when a version before this
    /// replaced it. That was for a new recovery key, so none of the earlier
    /// ones is taken any more either.
    fn read(db: &Database) -> Self {
        let Some(CustomDataValue::String(json)) = db
            .meta
            .custom_data
            .get(OWN_KEYS)
            .and_then(|item| item.value.as_ref())
        else {
            return Self::default();
        };
        serde_json::from_str(json)
            .ok()
            .filter(|kept: &Self| {
                own_seed(db).is_some_and(|seed| OwnKey::from_seed(&seed).name() == kept.key)
            })
            .unwrap_or_default()
    }

    fn write(&self, db: &mut Database) -> Result<()> {
        let json = serde_json::to_string(self).map_err(|e| Error::Parse(e.to_string()))?;
        db.meta.custom_data.insert(
            OWN_KEYS.to_owned(),
            CustomDataItem {
                value: Some(CustomDataValue::String(json)),
                last_modification_time: Some(Times::now()),
            },
        );
        Ok(())
    }

    fn earlier(&self) -> impl Iterator<Item = OwnKey> + '_ {
        self.earlier
            .iter()
            .filter_map(|seed| decode(seed))
            .map(|seed| OwnKey::from_seed(&seed))
    }

    /// Puts the key of `seed`, the current one until now, first among the
    /// earlier ones, and drops those past [`EARLIER_KEPT`] that no device is
    /// `on`. While that isn't known of one, the oldest stays too: it is the
    /// one a device not met since this version has.
    fn shelve(&mut self, seed: &Seed, on: &[Option<String>]) {
        self.earlier.insert(0, encode(seed));
        let any = on.iter().any(Option::is_none);
        let oldest = self.earlier.len();
        let mut at = 0;
        self.earlier.retain(|seed| {
            at += 1;
            at <= EARLIER_KEPT
                || any && at == oldest
                || decode(seed).is_some_and(|seed| {
                    let name = OwnKey::from_seed(&seed).name();
                    on.iter().flatten().any(|on| *on == name)
                })
        });
    }
}

/// A new key whose name sorts before `name`, though not by much
/// ([`CANDIDATES`]); `None` when none is found.
fn new_seed_before(name: &str) -> Option<Seed> {
    let mut last: Option<(String, Seed)> = None;
    let mut found = 0;
    for _ in 0..MAX_TRIES {
        let seed = new_seed();
        let this = OwnKey::from_seed(&seed).name();
        if this.as_str() >= name {
            continue;
        }
        if last.as_ref().is_none_or(|(last, _)| *last < this) {
            last = Some((this, seed));
        }
        found += 1;
        if found == CANDIDATES {
            break;
        }
    }
    last.map(|(_, seed)| seed)
}

fn encode(seed: &Seed) -> String {
    Base64::encode_string(seed.as_ref())
}

fn decode(text: &str) -> Option<Seed> {
    let bytes = Zeroizing::new(Base64::decode_vec(text).ok()?);
    let mut seed = Zeroizing::new([0; SEED_LEN]);
    if bytes.len() != SEED_LEN {
        return None;
    }
    seed.copy_from_slice(&bytes);
    Some(seed)
}

impl KeyTold {
    /// Whether it says no more than a vault can have.
    fn sane(&self) -> bool {
        !self.name.is_empty() && self.after.len() <= MAX_RECORDS
    }
}

impl Vault {
    /// The keys own devices share that this vault keeps: the current one
    /// ([`Self::own_key`]) first, then the earlier ones, the latest first.
    pub fn own_keys(&self) -> Vec<OwnKey> {
        self.own_key()
            .into_iter()
            .chain(Kept::read(&self.db).earlier())
            .collect()
    }

    /// The keys to meet the user's other devices under, the current one
    /// first: `on` has the name of the key each of them was last on, `None`
    /// when that isn't known (then it may be any).
    pub fn own_keys_for(&self, on: &[Option<String>]) -> Vec<OwnKey> {
        let any = on.iter().any(Option::is_none);
        let mut keys = self.own_keys();
        let mut first = true;
        keys.retain(|key| {
            std::mem::take(&mut first) || any || on.iter().flatten().any(|name| *name == key.name())
        });
        keys
    }

    /// What this device tells the others of its key; `None` while the vault
    /// has none.
    pub fn own_key_told(&self) -> Option<KeyTold> {
        let name = self.own_key()?.name();
        let after = std::mem::take(&mut Kept::read(&self.db).after);
        Some(KeyTold { name, after })
    }

    /// What to do about `theirs`, the key another of the user's devices
    /// has.
    ///
    /// A key made without a device that is the user's here is never taken,
    /// nor is one with no loss behind it. Of two made after the same
    /// losses, the one whose name sorts first stays, so all the devices end
    /// on one. An earlier key isn't taken either: the device it was made
    /// without may have been found, given it and lost again. Where that one
    /// would stay, a fresh one takes the place of both.
    pub fn own_key_step(&self, theirs: &KeyTold) -> KeyStep {
        let Some(mine) = self.own_key_told() else {
            return KeyStep::Keep;
        };
        if !theirs.sane()
            || theirs.name == mine.name
            || theirs
                .after
                .iter()
                .any(|device| self.is_live_device(device))
        {
            return KeyStep::Keep;
        }
        if mine.after.is_superset(&theirs.after) && mine.after != theirs.after {
            return KeyStep::Keep;
        }
        if !theirs.after.is_superset(&mine.after) {
            return KeyStep::Renew;
        }
        let same = theirs.after == mine.after;
        if same && (theirs.after.is_empty() || theirs.name > mine.name) {
            return KeyStep::Keep;
        }
        let known = Kept::read(&self.db)
            .earlier()
            .any(|key| key.name() == theirs.name);
        if known { KeyStep::Renew } else { KeyStep::Take }
    }

    /// Whether a device marked lost here may have the current key, as that
    /// one wasn't made after its loss: a version before this marked it, the
    /// vault's file was in a shared folder then, or an older file was put
    /// back.
    pub fn own_key_overdue(&self) -> bool {
        self.own_key_told()
            .is_some_and(|mine| !mine.after.is_superset(&self.lost_keys()))
    }

    /// Makes a new key for own devices to share, after the losses this
    /// vault has: for a device marked lost, which knows the old one. That
    /// one stays among the earlier keys, for the devices still on it (`on`
    /// as for [`Self::own_keys_for`]). Returns whether it made one (then the
    /// vault needs saving): not for a vault that has none, which makes its
    /// first with [`Self::make_own_key`].
    pub fn renew_own_key(&mut self, on: &[Option<String>]) -> Result<bool> {
        self.replace_own_key(&new_seed(), self.lost_keys(), on)
    }

    /// [`Self::renew_own_key`] for a key that stays where a device with
    /// `theirs` is told of it: made after its losses too, as none of those
    /// devices is the user's here ([`Self::own_key_step`]), and, after the
    /// same ones, sorting before that one. Makes none when it finds none
    /// that does: one that doesn't would only be replaced again at the next
    /// sync.
    pub fn renew_own_key_over(&mut self, theirs: &KeyTold, on: &[Option<String>]) -> Result<bool> {
        let mut after = self.lost_keys();
        after.extend(theirs.after.iter().cloned());
        let seed = if after == theirs.after {
            let Some(seed) = new_seed_before(&theirs.name) else {
                return Ok(false);
            };
            seed
        } else {
            new_seed()
        };
        self.replace_own_key(&seed, after, on)
    }

    /// The random value of the current key, for another of the user's
    /// devices that takes it.
    pub fn share_own_key(&self) -> Option<Seed> {
        own_seed(&self.db)
    }

    /// Takes the key `told` tells of, whose random value is `seed`, from
    /// another of the user's devices, if this device still would
    /// ([`Self::own_key_step`]). Returns whether it did (then the vault
    /// needs saving).
    pub fn take_own_key(
        &mut self,
        told: &KeyTold,
        seed: &Seed,
        on: &[Option<String>],
    ) -> Result<bool> {
        if OwnKey::from_seed(seed).name() != told.name {
            return Err(Error::invalid("not the key the other device told of"));
        }
        if self.own_key_step(told) != KeyStep::Take {
            return Ok(false);
        }
        self.replace_own_key(seed, told.after.clone(), on)
    }

    fn replace_own_key(
        &mut self,
        seed: &Seed,
        after: BTreeSet<String>,
        on: &[Option<String>],
    ) -> Result<bool> {
        let Some(old) = own_seed(&self.db) else {
            return Ok(false);
        };
        let mut kept = Kept::read(&self.db);
        kept.shelve(&old, on);
        kept.key = OwnKey::from_seed(seed).name();
        kept.after = after;
        kept.write(&mut self.db)?;
        put_own_seed(&mut self.db, seed);
        Ok(true)
    }

    /// `device` is one of the user's now ([`Self::found`]): the current key
    /// wasn't made without it any more.
    pub(super) fn own_key_found(&mut self, device: &str) -> Result<()> {
        let mut kept = Kept::read(&self.db);
        if kept.after.remove(device) {
            kept.write(&mut self.db)?;
        }
        Ok(())
    }

    /// The devices marked lost here, by device key.
    pub(super) fn lost_keys(&self) -> BTreeSet<String> {
        self.lost_devices()
            .into_iter()
            .map(|device| device.key)
            .collect()
    }

    /// The shared key once the vault has a new recovery key: a device marked
    /// lost that may have it doesn't keep it, wherever the vault's file is
    /// ([`Self::renew_own_key`]). Where the user has no other device, no
    /// earlier key stays either, so one that is gone fails their check.
    pub(in crate::vault) fn own_key_for_recovery(&mut self, on: &[Option<String>]) -> Result<()> {
        if self.own_devices().len() > 1 {
            if self.own_key_overdue() {
                self.renew_own_key(on)?;
            }
            return Ok(());
        }
        if own_seed(&self.db).is_none() {
            return Ok(());
        }
        let seed = new_seed();
        Kept {
            key: OwnKey::from_seed(&seed).name(),
            after: self.lost_keys(),
            earlier: Vec::new(),
        }
        .write(&mut self.db)?;
        put_own_seed(&mut self.db, &seed);
        Ok(())
    }
}

/// Drops the key and all that goes with it, as a vault that has none.
pub(super) fn forget(db: &mut Database) {
    db.meta.custom_data.remove(OWN_KEY);
    db.meta.custom_data.remove(OWN_KEYS);
}

#[cfg(test)]
mod tests;
