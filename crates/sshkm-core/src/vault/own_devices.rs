//! The user's own devices, computers and phones: a separate, higher level
//! of trust than a contact. An own device has the vault, gets synced with, and a later
//! version lets it install this computer's key on servers.
//!
//! Each is kept in the database's custom data as `sshkm.device.<device
//! key>`, this computer included, so every copy of the vault knows all of
//! them. Records go to the other devices as they are stored, fields of
//! later versions included, and the one changed last wins. Their times are
//! RFC 3339 in UTC, to the second; a record from another device dated more
//! than [`MAX_AHEAD`] ahead of this computer's clock is not taken.
//!
//! A removed device stays as a tombstone, and a tombstone is final here: a
//! sync never brings the device back, whatever the other computer's record
//! says. Only adding it again on this computer does
//! ([`Vault::add_own_device`], which the app calls only after "Add device":
//! the code compared, and the adding user's Touch ID or master password).
//! A tombstone from another device removes one here unless this device's
//! own user added it after that removal ([`UserAdded`]): a date that came
//! with a record says nothing, as any of the devices can write any date. A
//! tombstone of a device marked lost doesn't remove one here by itself: this
//! device's user is asked first ([`Vault::losses_told`]).
//!
//! Any of the devices can write another's record too. So a device's name
//! and kind change only by its own word ([`Vault::merge_own_devices`]), and
//! nothing new is learned from a device that still has as the user's one
//! that is lost here.
//!
//! The key own devices share ([`OwnKey`]) comes from 32 random bytes kept
//! next to the records, as `sshkm.own.key`; it is renewed once a device is
//! lost ([`shared_key`]). What goes with the vault's recovery key is kept
//! there too ([`recovery_key`]).
//!
//! A record may carry the device's SSH key or, for a computer, its keys
//! ([`computer_keys`]), and a tombstone whether the device was lost
//! ([`keys`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use keepass::Database;
use keepass::db::{CustomDataItem, CustomDataValue, Times};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use super::{Vault, check_field, rfc3339};
use crate::p2p::PeerKey;
use crate::p2p::own::{OwnKey, SEED_LEN, Seed, new_seed};
use crate::p2p::protocol::clean_name;
use crate::{Error, Result};

mod computer_keys;
mod keys;
mod recovery_key;
mod shared_key;
pub use computer_keys::{ComputerKey, ComputerKeys, MAX_COMPUTER_KEYS, told_keys};
pub use keys::{DeviceSshKey, LostDevice, ssh_key};
pub use recovery_key::{LostHere, RecoveryMaking, RecoveryTold};
pub use shared_key::{KeyStep, KeyTold};

const DEVICE_PREFIX: &str = "sshkm.device.";
/// Where the random value of the key own devices share is kept.
const OWN_KEY: &str = "sshkm.own.key";
/// Most records a sync takes, and the longest one.
pub const MAX_RECORDS: usize = 256;
/// Records here past which a sync adds no other device: the rest are for
/// this device's own user, so none of the others can fill the list.
const LEARN_RECORDS: usize = 224;
const MAX_RECORD: usize = 16 * 1024;
const MAX_KIND: usize = 32;
/// How far ahead of this computer's clock a record from another device may
/// be dated, for clocks a little apart.
const MAX_AHEAD: Duration = Duration::minutes(5);

/// One of the user's own computers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnDevice {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    /// When it became one of the user's devices: RFC 3339, UTC.
    pub added: String,
    /// What it is, as the computer that added it wrote.
    pub kind: DeviceKind,
    /// Its SSH key, if its record carries one (a phone writes its own).
    pub ssh_key: Option<DeviceSshKey>,
    /// The SSH keys a computer has, as its record tells; `None` when it
    /// never told, and for a phone.
    pub ssh_keys: Option<ComputerKeys>,
}

/// What one of the user's devices is: a phone, as the computer that added
/// it wrote (`kind: "phone"` in its record), or else a computer. Versions
/// before kinds write none and keep the field when they pass a record on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceKind {
    #[default]
    Computer,
    Phone,
}

/// The devices this device's own user added here, by device key, and when
/// (RFC 3339, UTC): kept outside the vault, by this device alone.
pub type UserAdded = BTreeMap<String, String>;

/// What a phone's record says it is.
const PHONE: &str = "phone";

/// A device's record as it goes to the user's other devices: the stored
/// JSON as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRecord {
    pub key: String,
    pub record: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    added: String,
    /// RFC 3339, UTC, to the second: the newer record wins.
    modified: String,
    /// When it was removed, for a tombstone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removed: Option<String>,
    /// `phone` for a phone; none for a computer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    /// Whatever a later version keeps here.
    #[serde(flatten)]
    rest: Map<String, Value>,
}

impl Vault {
    /// The key the user's own devices share (see [`crate::p2p::own`]), once
    /// this vault has one ([`Self::make_own_key`]).
    pub fn own_key(&self) -> Option<OwnKey> {
        own_key_in(&self.db)
    }

    /// Makes the key the user's own devices share and saves the vault,
    /// unless it has one already; returns whether it made one. A key that
    /// isn't saved is not kept: what goes to a new device is the file. Of
    /// two computers that share the vault file and make one each, the first
    /// to save wins; the other's write fails with [`Error::Conflict`], and
    /// it reads the key from the file once it re-reads it.
    pub fn make_own_key(&mut self, backup_dir: &Path) -> Result<bool> {
        if own_seed(&self.db).is_some() {
            return Ok(false);
        }
        put_own_seed(&mut self.db, &new_seed());
        if let Err(error) = self.save(backup_dir) {
            shared_key::forget(&mut self.db);
            return Err(error);
        }
        Ok(true)
    }

    /// The user's own devices, by name.
    pub fn own_devices(&self) -> Vec<OwnDevice> {
        devices_in(&self.db)
    }

    /// Whether `key` is one of the user's own devices.
    pub fn is_own_device(&self, key: &PeerKey) -> bool {
        self.record(&key.to_string())
            .is_some_and(|stored| stored.removed.is_none())
    }

    /// Whether `key` was one of the user's devices and was removed: its
    /// tombstone is final, so it never adds this computer as a device of
    /// the user's (only "Add device" on a computer that still is one adds
    /// it again).
    pub fn is_removed_device(&self, key: &PeerKey) -> bool {
        self.record(&key.to_string())
            .is_some_and(|stored| stored.removed.is_some())
    }

    /// Records `key` as one of the user's devices named `name`; returns
    /// whether anything changed (then the vault needs saving). A device that
    /// was removed comes back: the app calls this for the computer the user
    /// adds after "Add device" and the user's own confirmation, and on the
    /// computer being added, only for one that is not
    /// [removed](Self::is_removed_device). A device recorded already keeps
    /// its kind.
    pub fn add_own_device(&mut self, key: &PeerKey, name: &str) -> Result<bool> {
        self.add_device(key, name, None)
    }

    /// [`Self::add_own_device`] for a phone, which the app adds after the
    /// phone scanned this computer's QR code.
    pub fn add_own_phone(&mut self, key: &PeerKey, name: &str) -> Result<bool> {
        self.add_device(key, name, Some(DeviceKind::Phone))
    }

    fn add_device(&mut self, key: &PeerKey, name: &str, kind: Option<DeviceKind>) -> Result<bool> {
        let name = clean_name(name);
        if name.is_empty() {
            return Err(Error::invalid("a device needs a name"));
        }
        check_field(&name)?;
        let key = key.to_string();
        let now = rfc3339(Times::now());
        let before = self.record(&key);
        if before.is_none() {
            self.make_room()?;
        }
        self.found(&key)?;
        let mut stored = match before {
            Some(stored)
                if stored.removed.is_none()
                    && stored.name == name
                    && kind.is_none_or(|kind| kind == stored.kind()) =>
            {
                return Ok(false);
            }
            Some(stored) if stored.removed.is_none() => stored,
            _ => Stored {
                name: String::new(),
                added: now.clone(),
                modified: String::new(),
                removed: None,
                kind: None,
                rest: Map::new(),
            },
        };
        stored.name = name;
        stored.modified = now;
        if let Some(kind) = kind {
            stored.kind = (kind == DeviceKind::Phone).then(|| PHONE.to_owned());
        }
        self.put(&key, &stored)?;
        Ok(true)
    }

    /// `device` is one of the user's now, maybe marked lost before: no key
    /// it has or gets was made without it any more.
    fn found(&mut self, device: &str) -> Result<()> {
        self.own_key_found(device)?;
        self.recovery_found(device)
    }

    /// Removes one of the user's devices, leaving a tombstone that keeps its
    /// name, kind and SSH keys (so it can still be [marked
    /// lost](Self::mark_lost)). Returns whether it was one.
    pub fn remove_own_device(&mut self, key: &str) -> Result<bool> {
        if PeerKey::from_base64(key).is_err() {
            return Ok(false);
        }
        let Some(stored) = self.record(key).filter(|s| s.removed.is_none()) else {
            return Ok(false);
        };
        let now = stored.gone_at();
        self.put(key, &stored.tombstone(now, None))?;
        Ok(true)
    }

    /// The devices removed and not marked lost, which still can be: those
    /// whose tombstone kept their name (older versions keep none).
    pub fn removed_devices(&self) -> Vec<OwnDevice> {
        devices_that(&self.db, |stored| {
            stored.removed.is_some() && stored.lost().is_none() && !stored.name.is_empty()
        })
    }

    /// The records to send to another own device, tombstones too: no more
    /// than it takes ([`MAX_RECORDS`]), the lost devices first, then the
    /// user's devices, then the removed ones, the latest first.
    pub fn device_records(&self) -> Vec<DeviceRecord> {
        let mut records: Vec<(u8, std::cmp::Reverse<String>, DeviceRecord)> = self
            .db
            .meta
            .custom_data
            .iter()
            .filter_map(|(key, item)| {
                let key = key.strip_prefix(DEVICE_PREFIX)?;
                let stored = stored(key, item)?;
                let Some(CustomDataValue::String(json)) = &item.value else {
                    return None;
                };
                let rank = match (&stored.removed, stored.lost()) {
                    (_, Some(_)) => 0,
                    (None, _) => 1,
                    (Some(_), None) => 2,
                };
                Some((
                    rank,
                    std::cmp::Reverse(stored.removed.unwrap_or_default()),
                    DeviceRecord {
                        key: key.to_owned(),
                        record: json.clone(),
                    },
                ))
            })
            .collect();
        records.sort_by(|a, b| (a.0, &a.1, &a.2.key).cmp(&(b.0, &b.1, &b.2.key)));
        records.truncate(MAX_RECORDS);
        records.into_iter().map(|(_, _, record)| record).collect()
    }

    /// Takes the records another own device, `from`, sent that change this
    /// vault's ([`taken`]), but none dated more than [`MAX_AHEAD`] from now;
    /// returns whether anything changed. `added`: the devices this device's
    /// own user added.
    ///
    /// The loss of a device that is one of the user's here isn't taken: ask
    /// about it first ([`Self::losses_told`]). A device this vault doesn't
    /// know becomes one of the user's only as [`learned_devices`] says.
    pub fn merge_own_devices(
        &mut self,
        theirs: &[DeviceRecord],
        from: &PeerKey,
        added: &UserAdded,
    ) -> Result<bool> {
        let latest = OffsetDateTime::now_utc() + MAX_AHEAD;
        let mine = self.device_records();
        let learned: BTreeSet<String> = learned_devices(&mine, theirs)
            .into_iter()
            .map(|device| device.key)
            .collect();
        let from = from.to_string();
        let mut room = MAX_RECORDS.saturating_sub(self.record_count());
        let mut changed = false;
        for record in theirs.iter().take(MAX_RECORDS) {
            let Some(incoming) = parse(&record.key, &record.record) else {
                continue;
            };
            if incoming.times().any(|time| time > latest) || !incoming.fits()? {
                continue;
            }
            let Some(mine) = self.record(&record.key) else {
                // A tombstone of an unknown device keeps it from coming in
                // later. The last places are this user's own.
                if (incoming.removed.is_some() && room > MAX_RECORDS - LEARN_RECORDS)
                    || learned.contains(&record.key)
                {
                    if incoming.removed.is_none() {
                        self.found(&record.key)?;
                    }
                    self.put(&record.key, &incoming.heard())?;
                    room = room.saturating_sub(1);
                    changed = true;
                }
                continue;
            };
            let itself = record.key == from;
            let added = added.get(&record.key).map(String::as_str);
            let Some(next) = taken(incoming, &record.record, &mine, itself, added) else {
                continue;
            };
            if next != mine {
                self.put(&record.key, &next)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// The losses among the records another own device sent that this
    /// device's user has to be asked about: of devices that are the user's
    /// here, unless the user added one here after it was lost (`added`). One
    /// the other device only heard of itself isn't its word, and asks
    /// nothing.
    pub fn losses_told(&self, theirs: &[DeviceRecord], added: &UserAdded) -> Vec<LostDevice> {
        let latest = OffsetDateTime::now_utc() + MAX_AHEAD;
        theirs
            .iter()
            .take(MAX_RECORDS)
            .filter_map(|record| {
                let incoming = parse(&record.key, &record.record)?;
                let lost = incoming.lost()?.to_owned();
                if incoming.only_heard() || incoming.times().any(|time| time > latest) {
                    return None;
                }
                let mine = self.record(&record.key).filter(|s| s.removed.is_none())?;
                if added
                    .get(&record.key)
                    .is_some_and(|added| time(added) > time(&lost))
                {
                    return None;
                }
                // What this device knows of it, not what the other says.
                Some(LostDevice::of(&record.key, &mine, lost))
            })
            .collect()
    }

    /// Whether the device `key` is one of the user's now.
    pub(super) fn is_live_device(&self, key: &str) -> bool {
        self.record(key)
            .is_some_and(|stored| stored.removed.is_none())
    }

    fn record_count(&self) -> usize {
        self.db
            .meta
            .custom_data
            .keys()
            .filter(|name| name.starts_with(DEVICE_PREFIX))
            .count()
    }

    /// Makes room for one more record when there are as many as a sync
    /// takes: the device removed longest ago is forgotten, never one of the
    /// user's, nor a lost one unless this device only heard of it.
    fn make_room(&mut self) -> Result<()> {
        if self.record_count() < MAX_RECORDS {
            return Ok(());
        }
        let oldest = self
            .db
            .meta
            .custom_data
            .keys()
            .filter_map(|name| name.strip_prefix(DEVICE_PREFIX))
            .filter_map(|key| {
                let stored = self
                    .record(key)
                    .filter(|s| s.lost().is_none() || s.only_heard())?;
                Some((stored.removed?, key.to_owned()))
            })
            .min();
        let Some((_, key)) = oldest else {
            return Err(Error::invalid("too many devices"));
        };
        self.db
            .meta
            .custom_data
            .remove(&format!("{DEVICE_PREFIX}{key}"));
        Ok(())
    }

    fn record(&self, key: &str) -> Option<Stored> {
        let item = self
            .db
            .meta
            .custom_data
            .get(&format!("{DEVICE_PREFIX}{key}"))?;
        stored(key, item)
    }

    /// Writes the record of `key`. One longer than a sync takes, which this
    /// computer couldn't read again either, is written with only what this
    /// version knows of it.
    fn put(&mut self, key: &str, stored: &Stored) -> Result<()> {
        let mut json = stored.json()?;
        if json.len() > MAX_RECORD {
            json = stored.known().json()?;
        }
        if json.len() > MAX_RECORD {
            return Err(Error::invalid("the device record is too long"));
        }
        self.db.meta.custom_data.insert(
            format!("{DEVICE_PREFIX}{key}"),
            CustomDataItem {
                value: Some(CustomDataValue::String(json)),
                last_modification_time: Some(Times::now()),
            },
        );
        Ok(())
    }
}

/// [`Vault::own_devices`] of the vault in `db`.
pub(super) fn devices_in(db: &Database) -> Vec<OwnDevice> {
    devices_that(db, |stored| stored.removed.is_none())
}

/// The devices of `db` whose record is as `wanted`, by name.
fn devices_that(db: &Database, wanted: impl Fn(&Stored) -> bool) -> Vec<OwnDevice> {
    let mut devices: Vec<OwnDevice> = db
        .meta
        .custom_data
        .iter()
        .filter_map(|(key, item)| {
            let key = key.strip_prefix(DEVICE_PREFIX)?;
            let stored = stored(key, item)?;
            wanted(&stored).then(|| OwnDevice {
                key: key.to_owned(),
                kind: stored.kind(),
                ssh_key: stored.ssh_key(),
                ssh_keys: stored.ssh_keys(),
                name: stored.name,
                added: stored.added,
            })
        })
        .collect();
    devices.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.key.cmp(&b.key))
    });
    devices
}

/// The key own devices share, in `db`.
pub(super) fn own_key_in(db: &Database) -> Option<OwnKey> {
    own_seed(db).map(|seed| OwnKey::from_seed(&seed))
}

fn own_seed(db: &Database) -> Option<Seed> {
    // Kept as binary, which KeePass writes in base64; the reader takes any
    // value that reads as base64 for binary.
    let Some(CustomDataValue::Binary(bytes)) = &db.meta.custom_data.get(OWN_KEY)?.value else {
        return None;
    };
    if bytes.len() != SEED_LEN {
        return None;
    }
    let mut seed = Zeroizing::new([0; SEED_LEN]);
    seed.copy_from_slice(bytes);
    Some(seed)
}

fn put_own_seed(db: &mut Database, seed: &Seed) {
    db.meta.custom_data.insert(
        OWN_KEY.to_owned(),
        CustomDataItem {
            value: Some(CustomDataValue::Binary(seed.to_vec())),
            last_modification_time: Some(Times::now()),
        },
    );
}

/// Those of `records` that say a device was lost.
pub fn lost_records(records: &[DeviceRecord]) -> Vec<DeviceRecord> {
    records
        .iter()
        .filter(|record| {
            parse(&record.key, &record.record).is_some_and(|stored| stored.lost().is_some())
        })
        .cloned()
        .collect()
}

/// `records` without the plain removals of the devices `kept`, by device
/// key.
pub fn without_removals(records: &[DeviceRecord], kept: &BTreeSet<String>) -> Vec<DeviceRecord> {
    records
        .iter()
        .filter(|record| {
            !kept.contains(&record.key)
                || parse(&record.key, &record.record)
                    .is_none_or(|stored| stored.removed.is_none() || stored.lost().is_some())
        })
        .cloned()
        .collect()
}

/// Fails unless the records are ones a sync may take.
pub fn check_records(records: &[DeviceRecord]) -> Result<()> {
    if records.len() > MAX_RECORDS {
        return Err(Error::invalid("too many devices"));
    }
    for record in records {
        if parse(&record.key, &record.record).is_none() {
            return Err(Error::invalid("not a device record"));
        }
    }
    Ok(())
}

fn stored(key: &str, item: &CustomDataItem) -> Option<Stored> {
    let Some(CustomDataValue::String(json)) = &item.value else {
        return None;
    };
    parse(key, json)
}

/// A record, if it is one: a device key, the time it changed, and either a
/// name and when it was added or, for a tombstone, when it was removed.
fn parse(key: &str, json: &str) -> Option<Stored> {
    if json.len() > MAX_RECORD {
        return None;
    }
    PeerKey::from_base64(key).ok()?;
    let stored: Stored = serde_json::from_str(json).ok()?;
    time(&stored.modified)?;
    let fine = match &stored.removed {
        Some(removed) => time(removed).is_some(),
        None => {
            time(&stored.added).is_some()
                && !stored.name.is_empty()
                && clean_name(&stored.name) == stored.name
        }
    };
    fine.then_some(stored)
}

/// A time as the records keep it: RFC 3339 in UTC, to the second, as
/// `2026-11-04T10:30:00Z`, and nothing else the parser takes, so that two
/// of them sort as text.
pub(super) fn time(text: &str) -> Option<OffsetDateTime> {
    if text.len() != 20 || text.as_bytes()[10] != b'T' || !text.ends_with('Z') {
        return None;
    }
    OffsetDateTime::parse(text, &Rfc3339).ok()
}

impl Stored {
    fn kind(&self) -> DeviceKind {
        if self.kind.as_deref() == Some(PHONE) {
            DeviceKind::Phone
        } else {
            DeviceKind::Computer
        }
    }

    fn json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| Error::Parse(format!("device: {e}")))
    }

    /// Whether a sync takes the record as it is.
    fn fits(&self) -> Result<bool> {
        Ok(self.json()?.len() <= MAX_RECORD)
    }

    /// The record with only what this version knows of it.
    fn known(&self) -> Self {
        let mut rest = self.known_keys();
        if let Some(lost) = self.lost() {
            rest.insert(keys::LOST.to_owned(), lost.into());
        }
        if self.only_heard() {
            rest.insert(keys::HEARD.to_owned(), true.into());
        }
        Self {
            name: clean_name(&self.name),
            kind: self.known_kind(),
            rest,
            ..self.clone()
        }
    }

    /// Its kind as the record says it, a later version's too, if that is a
    /// word and not a text that fills the record.
    fn known_kind(&self) -> Option<String> {
        self.kind.clone().filter(|kind| kind.len() <= MAX_KIND)
    }

    /// Every time the record has; each was checked by [`parse`].
    fn times(&self) -> impl Iterator<Item = OffsetDateTime> + '_ {
        [
            Some(self.modified.as_str()),
            Some(self.added.as_str()),
            self.removed.as_deref(),
            self.lost(),
        ]
        .into_iter()
        .flatten()
        .filter_map(time)
    }
}

/// The devices that records from another own device (`theirs`) would make
/// the user's here, as [`Vault::merge_own_devices`] takes them: live ones
/// this computer (whose records are `mine`) has no record of. A sync tells
/// the user of each.
///
/// None while the other device still has as the user's one that is lost
/// here: it may have learned of them from that one. Nor more than fill
/// [`LEARN_RECORDS`].
pub fn learned_devices(mine: &[DeviceRecord], theirs: &[DeviceRecord]) -> Vec<OwnDevice> {
    let latest = OffsetDateTime::now_utc() + MAX_AHEAD;
    let here: BTreeMap<&str, Stored> = mine
        .iter()
        .filter_map(|record| Some((record.key.as_str(), parse(&record.key, &record.record)?)))
        .collect();
    let room = LEARN_RECORDS.saturating_sub(here.len());
    let mut learned: BTreeMap<&str, OwnDevice> = BTreeMap::new();
    for record in theirs.iter().take(MAX_RECORDS) {
        let Some(incoming) = parse(&record.key, &record.record) else {
            continue;
        };
        if incoming.removed.is_some() {
            continue;
        }
        if let Some(mine) = here.get(record.key.as_str()) {
            if mine.lost().is_some() {
                return Vec::new();
            }
            continue;
        }
        if incoming.times().any(|time| time > latest) || learned.len() >= room {
            continue;
        }
        learned.insert(
            &record.key,
            OwnDevice {
                key: record.key.clone(),
                kind: incoming.kind(),
                ssh_key: incoming.ssh_key(),
                ssh_keys: incoming.ssh_keys(),
                name: incoming.name,
                added: incoming.added,
            },
        );
    }
    learned.into_values().collect()
}

/// The record that takes the place of `mine` once another device sent
/// `incoming` (stored as `json`); `None` when nothing does. `itself`: the
/// record is of the device that sent it; `added`: when this device's own
/// user added the device, if they did.
///
/// - A tombstone here is final: nothing from a sync replaces it, but for a
///   device marked lost elsewhere taking the place of a plain removal (the
///   same device stays removed; the loss tells of its key).
/// - The loss of a device that is the user's here waits for the user.
/// - A plain tombstone removes a device here unless this device's user
///   added it after that removal (it was added again). Another device's
///   changes neither its name nor its kind, and older versions keep none of
///   its SSH keys: it may be in use all the same, so they stay known.
/// - Of a device's records, the one changed later wins; at the same second
///   its own, or else the greater JSON, so both computers pick the same. Its
///   name and kind change only when it sent the record itself.
fn taken(
    mut incoming: Stored,
    json: &str,
    mine: &Stored,
    itself: bool,
    added: Option<&str>,
) -> Option<Stored> {
    if mine.removed.is_some() {
        // Only a loss replaces a plain removal: it carries the key to take
        // off servers.
        return (incoming.lost().is_some() && mine.lost().is_none()).then(|| incoming.heard());
    }
    if incoming.lost().is_some() {
        return None;
    }
    if let Some(removed) = &incoming.removed {
        if added.is_some_and(|added| time(removed) < time(added)) {
            return None;
        }
        // No tombstone of the app's has it, and what is added below has to fit.
        incoming.added.clear();
        if !itself {
            incoming.name.clone_from(&mine.name);
            incoming.kind.clone_from(&mine.kind);
        }
        let told = incoming
            .ssh_keys()
            .is_some_and(|told| !told.keys.is_empty());
        if !told && incoming.ssh_key().is_none() {
            incoming.rest.extend(mine.known_keys());
        }
        return Some(incoming);
    }
    let later = match time(&incoming.modified).cmp(&time(&mine.modified)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            itself || serde_json::to_string(mine).is_ok_and(|mine| json > mine.as_str())
        }
    };
    if !later {
        return None;
    }
    if !itself {
        incoming.name.clone_from(&mine.name);
        incoming.kind.clone_from(&mine.kind);
    }
    Some(incoming)
}

#[cfg(test)]
impl Vault {
    /// [`Self::merge_own_devices`], each record sent by the device it is
    /// of, and none of the devices added by this device's own user.
    fn merge_as_sent(&mut self, theirs: &[DeviceRecord]) -> Result<bool> {
        let mut changed = false;
        for record in theirs {
            let from = PeerKey::from_base64(&record.key)?;
            changed |=
                self.merge_own_devices(std::slice::from_ref(record), &from, &UserAdded::new())?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::Identity;
    use crate::vault::VaultPaths;

    fn s(text: &str) -> secrecy::SecretString {
        secrecy::SecretString::from(text)
    }

    fn vault(dir: &tempfile::TempDir, name: &str) -> Vault {
        let paths = VaultPaths::new(dir.path().join(format!("{name}.kdbx")));
        Vault::create(&paths, &s("master")).unwrap().0
    }

    fn record(key: &PeerKey, json: &str) -> DeviceRecord {
        DeviceRecord {
            key: key.to_string(),
            record: json.into(),
        }
    }

    #[test]
    fn own_devices_are_kept_with_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir, "vault");
        let (laptop, desktop) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        assert!(!vault.is_own_device(&laptop));
        assert!(vault.add_own_device(&laptop, " MacBook\n Air ").unwrap());
        assert!(!vault.add_own_device(&laptop, "MacBook Air").unwrap());
        assert!(vault.add_own_device(&desktop, "Desktop").unwrap());
        assert!(vault.is_own_device(&laptop));
        let names: Vec<_> = vault.own_devices().into_iter().map(|d| d.name).collect();
        assert_eq!(names, ["Desktop", "MacBook Air"]);
        assert!(vault.add_own_device(&laptop, " ").is_err());

        vault.save(&dir.path().join("backups")).unwrap();
        let mut vault = Vault::unlock(vault.paths(), &s("master")).unwrap();
        assert_eq!(vault.own_devices().len(), 2);

        assert!(!vault.is_removed_device(&laptop));
        assert!(vault.remove_own_device(&laptop.to_string()).unwrap());
        assert!(!vault.remove_own_device(&laptop.to_string()).unwrap());
        assert!(!vault.is_own_device(&laptop));
        assert!(vault.is_removed_device(&laptop));
        assert!(!vault.is_removed_device(&desktop));
        assert_eq!(vault.own_devices().len(), 1);
        // The tombstone goes along to the other devices.
        assert_eq!(vault.device_records().len(), 2);
    }

    #[test]
    fn a_phone_is_recorded_as_one_and_its_kind_travels() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let (phone, laptop) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        assert!(here.add_own_phone(&phone, "Galaxy A56").unwrap());
        assert!(!here.add_own_phone(&phone, "Galaxy A56").unwrap());
        // Recorded again as a plain device, it stays a phone.
        assert!(!here.add_own_device(&phone, "Galaxy A56").unwrap());
        assert!(here.add_own_device(&laptop, "MacBook").unwrap());
        let kinds: Vec<_> = here
            .own_devices()
            .into_iter()
            .map(|d| (d.name, d.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("Galaxy A56".to_owned(), DeviceKind::Phone),
                ("MacBook".to_owned(), DeviceKind::Computer)
            ]
        );
        let records = here.device_records();
        let phone_record = records.iter().find(|r| r.key == phone.to_string()).unwrap();
        assert!(
            phone_record.record.contains(r#""kind":"phone""#),
            "{}",
            phone_record.record
        );

        // Another vault takes the record with its kind; one of a kind this
        // version doesn't know is a computer here, and travels on as it is.
        let mut there = vault(&dir, "there");
        assert!(there.merge_as_sent(&records).unwrap());
        assert_eq!(there.own_devices()[0].kind, DeviceKind::Phone);
        let now = from_now(0);
        let watch =
            format!(r#"{{"name":"Watch","added":"{now}","modified":"{now}","kind":"watch"}}"#);
        let watch_key = Identity::generate().unwrap().public();
        assert!(there.merge_as_sent(&[record(&watch_key, &watch)]).unwrap());
        let watch = there
            .own_devices()
            .into_iter()
            .find(|d| d.name == "Watch")
            .unwrap();
        assert_eq!(watch.kind, DeviceKind::Computer);
        assert!(
            there
                .device_records()
                .iter()
                .any(|r| r.record.contains(r#""kind":"watch""#))
        );
    }

    #[test]
    fn the_record_changed_last_wins_and_tombstones_stay() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let laptop = Identity::generate().unwrap().public();
        let newer = r#"{"name":"New name","added":"2026-01-01T00:00:00Z","modified":"2026-06-01T00:00:00Z","keys":["ssh-ed25519 AAAA"]}"#;
        let older = r#"{"name":"Old name","added":"2026-01-01T00:00:00Z","modified":"2026-01-01T00:00:00Z"}"#;
        assert!(here.merge_as_sent(&[record(&laptop, older)]).unwrap());
        assert!(here.merge_as_sent(&[record(&laptop, newer)]).unwrap());
        assert!(!here.merge_as_sent(&[record(&laptop, older)]).unwrap());
        assert_eq!(here.own_devices()[0].name, "New name");
        // A field this version doesn't know travels on as it is.
        assert!(here.device_records()[0].record.contains("ssh-ed25519 AAAA"));

        // A tombstone wins over the record, even of an earlier change; and
        // nothing from a sync brings the device back.
        let removed = r#"{"modified":"2026-03-01T00:00:00Z","removed":"2026-03-01T00:00:00Z"}"#;
        assert!(here.merge_as_sent(&[record(&laptop, removed)]).unwrap());
        assert!(!here.is_own_device(&laptop));
        assert!(!here.merge_as_sent(&[record(&laptop, newer)]).unwrap());
        let now = from_now(0);
        let fresh = dated("Back", &now, &now);
        assert!(!here.merge_as_sent(&[record(&laptop, &fresh)]).unwrap());
        assert!(!here.is_own_device(&laptop));
    }

    #[test]
    fn a_device_only_the_other_side_knows_is_learned() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let (known, new, gone) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        let now = from_now(0);
        let live = |name: &str| dated(name, &now, &now);
        let removed = format!(r#"{{"modified":"{now}","removed":"{now}"}}"#);
        assert!(
            here.merge_as_sent(&[record(&known, &live("Known"))])
                .unwrap()
        );
        assert!(here.merge_as_sent(&[record(&gone, &removed)]).unwrap());
        let theirs = [
            record(&known, &live("Known, renamed")),
            record(&new, &live("New")),
            record(&gone, &live("Back")),
            record(&Identity::generate().unwrap().public(), &removed),
        ];
        let learned = learned_devices(&here.device_records(), &theirs);
        assert_eq!(
            learned.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            ["New"]
        );
        assert_eq!(learned[0].key, new.to_string());
    }

    /// A record of a device added at `added` and changed at `modified`.
    fn dated(name: &str, added: &str, modified: &str) -> String {
        format!(r#"{{"name":"{name}","added":"{added}","modified":"{modified}"}}"#)
    }

    fn tombstone(removed: &str) -> String {
        format!(r#"{{"modified":"{removed}","removed":"{removed}"}}"#)
    }

    /// `seconds` from now, as records keep times.
    fn from_now(seconds: i64) -> String {
        let time = (OffsetDateTime::now_utc() + Duration::seconds(seconds))
            .replace_nanosecond(0)
            .unwrap();
        time.format(&Rfc3339).unwrap()
    }

    #[test]
    fn a_record_dated_ahead_is_not_taken() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let (laptop, phone) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        assert_eq!(from_now(0).len(), 20);
        let past = "2026-01-01T00:00:00Z";
        let first = dated("Laptop", past, past);
        assert!(here.merge_as_sent(&[record(&laptop, &first)]).unwrap());
        // Far ahead, it wins nothing: neither a change nor a removal.
        let far = "9999-12-31T23:59:59Z";
        for ahead in [
            dated("Renamed", past, far),
            dated("Renamed", far, far),
            tombstone(far),
            dated("Renamed", past, &from_now(MAX_AHEAD.whole_seconds() + 60)),
        ] {
            assert!(check_records(&[record(&laptop, &ahead)]).is_ok());
            let taken = here.merge_as_sent(&[record(&laptop, &ahead)]).unwrap();
            assert!(!taken, "{ahead}");
            assert!(!here.merge_as_sent(&[record(&phone, &ahead)]).unwrap());
        }
        assert_eq!(here.own_devices()[0].name, "Laptop");
        // A clock a little ahead is fine.
        let soon = dated("Renamed", past, &from_now(60));
        assert!(here.merge_as_sent(&[record(&laptop, &soon)]).unwrap());
        assert_eq!(here.own_devices()[0].name, "Renamed");
    }

    #[test]
    fn a_removed_device_comes_back_only_by_being_added_here() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let laptop = Identity::generate().unwrap().public();
        here.add_own_device(&laptop, "Laptop").unwrap();
        let removed_before = tombstone(&from_now(-60));
        assert!(here.remove_own_device(&laptop.to_string()).unwrap());
        let mine = here.device_records();

        // A later record from a sync, of the same device, changes nothing.
        let later = dated("Laptop", &from_now(-30), &from_now(0));
        assert!(!here.merge_as_sent(&[record(&laptop, &later)]).unwrap());
        assert!(!here.is_own_device(&laptop));
        assert_eq!(here.device_records(), mine);

        // Added again here: a tombstone from before doesn't remove it, one
        // from after does.
        assert!(here.add_own_device(&laptop, "Laptop").unwrap());
        assert!(here.is_own_device(&laptop));
        let other = Identity::generate().unwrap().public();
        let added = UserAdded::from([(laptop.to_string(), from_now(0))]);
        let taken = here.merge_own_devices(&[record(&laptop, &removed_before)], &other, &added);
        assert!(!taken.unwrap());
        assert!(here.is_own_device(&laptop));
        let removed_after = tombstone(&from_now(1));
        assert!(
            here.merge_own_devices(&[record(&laptop, &removed_after)], &other, &added)
                .unwrap()
        );
        assert!(!here.is_own_device(&laptop));
    }

    #[test]
    fn a_removed_device_can_still_be_marked_lost_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let (laptop, old) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        here.add_own_device(&laptop, "Laptop").unwrap();
        assert_eq!(here.removed_devices().len(), 0);
        here.remove_own_device(&laptop.to_string()).unwrap();
        // An older version's says nothing but that it was removed.
        let nameless = tombstone(&from_now(-60));
        assert!(here.merge_as_sent(&[record(&old, &nameless)]).unwrap());
        let removed = here.removed_devices();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].name, "Laptop");

        assert!(here.mark_lost(&laptop.to_string()).unwrap().is_some());
        assert_eq!(here.removed_devices().len(), 0);
        assert_eq!(here.lost_devices()[0].name, "Laptop");
    }

    #[test]
    fn a_removal_another_device_sends_keeps_the_name_and_keys_known_here() {
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let other = Identity::generate().unwrap().public();
        let past = from_now(-600);
        let keys = format!(r#""sshKeys":[{{"key":"{KEY}","name":"id_work"}}]"#);
        let now = from_now(0);
        let renamed = format!(
            r#"{{"name":"Laptop","kind":"phone","modified":"{now}","removed":"{now}","sshKeys":[]}}"#
        );
        for sent in [tombstone(&now), renamed] {
            let desktop = Identity::generate().unwrap().public();
            let told =
                format!(r#"{{"name":"Desktop","added":"{past}","modified":"{past}",{keys}}}"#);
            assert!(here.merge_as_sent(&[record(&desktop, &told)]).unwrap());
            let records = [record(&desktop, &sent)];
            assert!(
                here.merge_own_devices(&records, &other, &UserAdded::new())
                    .unwrap()
            );
            let removed = here.removed_devices();
            let gone = removed.iter().find(|gone| gone.key == desktop.to_string());
            let gone = gone.unwrap();
            assert_eq!(
                (gone.name.as_str(), gone.kind),
                ("Desktop", DeviceKind::Computer)
            );
            let told = gone.ssh_keys.as_ref().unwrap();
            assert_eq!(told.keys[0].public_key, KEY);
        }
    }

    #[test]
    fn a_removal_as_long_as_a_record_may_be_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let (desktop, other) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        let now = from_now(0);
        for field in ["added", "later"] {
            here.add_own_device(&desktop, "Desktop").unwrap();
            let record_of = |filler: &str| {
                let json =
                    format!(r#"{{"{field}":"{filler}","modified":"{now}","removed":"{now}"}}"#);
                record(&desktop, &json)
            };
            let room = MAX_RECORD - record_of("").record.len();
            let full = [record_of(&"x".repeat(room))];
            assert!(check_records(&full).is_ok());
            let taken = here.merge_own_devices(&full, &other, &UserAdded::new());
            assert!(taken.unwrap(), "{field}");
            assert_eq!(here.removed_devices()[0].name, "Desktop");
            assert!(check_records(&here.device_records()).is_ok());
        }
    }

    #[test]
    fn a_date_a_sync_brought_does_not_stand_against_a_removal() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let laptop = Identity::generate().unwrap().public();
        let first = dated("Laptop", &from_now(-600), &from_now(-600));
        assert!(here.merge_as_sent(&[record(&laptop, &first)]).unwrap());
        // Removed elsewhere five minutes ago, its own record is dated since.
        let again = dated("Laptop", &from_now(60), &from_now(60));
        assert!(here.merge_as_sent(&[record(&laptop, &again)]).unwrap());
        let removed = tombstone(&from_now(-300));
        assert!(here.merge_as_sent(&[record(&laptop, &removed)]).unwrap());
        assert!(!here.is_own_device(&laptop));
    }

    #[test]
    fn a_removal_is_dated_no_earlier_than_the_device_was_added() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let (laptop, phone) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        let ahead = from_now(240);
        let record_ahead = dated("Laptop", &ahead, &ahead);
        for device in [&laptop, &phone] {
            assert!(
                here.merge_as_sent(&[record(device, &record_ahead)])
                    .unwrap()
            );
        }
        assert!(here.remove_own_device(&laptop.to_string()).unwrap());
        let lost = here.mark_lost(&phone.to_string()).unwrap().unwrap();
        assert_eq!(lost.lost, ahead);
        // A version before this one takes a removal no earlier than that.
        for device in here.device_records() {
            let stored = parse(&device.key, &device.record).unwrap();
            assert_eq!(stored.removed.as_deref(), Some(ahead.as_str()));
        }
        // Put back from an older file, it is marked lost with the same date.
        let mut older = vault(&dir, "older");
        assert!(
            older
                .merge_as_sent(&[record(&phone, &record_ahead)])
                .unwrap()
        );
        assert!(older.mark_lost_again(&phone.to_string(), &ahead).unwrap());
        assert_eq!(older.lost_devices()[0].lost, ahead);
    }

    #[test]
    fn a_device_takes_its_name_and_kind_only_from_itself() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let (laptop, desktop) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        let past = from_now(-600);
        here.merge_as_sent(&[
            record(&laptop, &dated("Laptop", &past, &past)),
            record(&desktop, &dated("Desktop", &past, &past)),
        ])
        .unwrap();
        // The laptop swaps the two names, and says the other is a phone.
        let now = from_now(0);
        let phone = format!(
            r#"{{"name":"Laptop","added":"{past}","modified":"{now}","kind":"phone","note":"new"}}"#
        );
        let swapped = [
            record(&laptop, &dated("Desktop", &past, &now)),
            record(&desktop, &phone),
        ];
        assert!(
            here.merge_own_devices(&swapped, &laptop, &UserAdded::new())
                .unwrap()
        );
        let desktop_here = |here: &Vault| {
            here.own_devices()
                .into_iter()
                .find(|device| device.key == desktop.to_string())
                .unwrap()
        };
        assert_eq!(desktop_here(&here).name, "Desktop");
        assert_eq!(desktop_here(&here).kind, DeviceKind::Computer);
        // The rest of the record comes along.
        assert!(
            here.device_records()
                .iter()
                .any(|r| r.key == desktop.to_string() && r.record.contains(r#""note":"new""#))
        );
        // The same again changes nothing, whatever order the two sort in.
        assert!(
            !here
                .merge_own_devices(&swapped, &laptop, &UserAdded::new())
                .unwrap()
        );
        // The desktop's own word counts, at the same second too.
        let renamed = record(&desktop, &dated("Aaa", &past, &now));
        assert!(
            here.merge_own_devices(&[renamed], &desktop, &UserAdded::new())
                .unwrap()
        );
        assert_eq!(desktop_here(&here).name, "Aaa");
    }

    #[test]
    fn a_device_that_has_a_lost_one_as_the_users_brings_no_others() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let [laptop, desktop, new, gone] = [(); 4].map(|()| Identity::generate().unwrap().public());
        let now = from_now(0);
        here.add_own_device(&laptop, "Laptop").unwrap();
        here.add_own_device(&desktop, "Desktop").unwrap();
        here.mark_lost(&laptop.to_string()).unwrap().unwrap();
        let live = |key: &PeerKey, name: &str| record(key, &dated(name, &now, &now));
        let theirs = [
            live(&new, "Helper"),
            live(&laptop, "Laptop"),
            record(&gone, &tombstone(&now)),
        ];
        assert_eq!(learned_devices(&here.device_records(), &theirs), []);
        here.merge_own_devices(&theirs, &desktop, &UserAdded::new())
            .unwrap();
        assert!(!here.is_own_device(&new));
        // A removal says nothing new is the user's: it is taken.
        assert!(here.is_removed_device(&gone));
        // Once the desktop has heard, its devices are taken.
        here.merge_own_devices(&theirs[..1], &desktop, &UserAdded::new())
            .unwrap();
        assert!(here.is_own_device(&new));
    }

    #[test]
    fn a_sync_never_fills_the_list_of_devices() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let from = Identity::generate().unwrap().public();
        let now = from_now(0);
        let flood = |json: &str| -> Vec<DeviceRecord> {
            (0..MAX_RECORDS)
                .map(|_| record(&Identity::generate().unwrap().public(), json))
                .collect()
        };
        for json in [
            dated("Flood", &now, &now),
            tombstone(&now),
            tombstone(&now).replace('}', &format!(r#","lost":"{now}"}}"#)),
        ] {
            here.merge_own_devices(&flood(&json), &from, &UserAdded::new())
                .unwrap();
            assert_eq!(here.record_count(), LEARN_RECORDS);
        }
        // This device's own user still adds some, also past what a sync
        // takes, in the place of one removed.
        let removed = here.own_devices()[0].key.clone();
        for _ in LEARN_RECORDS..MAX_RECORDS {
            let key = Identity::generate().unwrap().public();
            here.add_own_device(&key, "Mine").unwrap();
        }
        let one_more = Identity::generate().unwrap().public();
        assert!(here.add_own_device(&one_more, "One more").is_err());
        assert!(here.remove_own_device(&removed).unwrap());
        assert!(here.add_own_device(&one_more, "One more").unwrap());
        assert!(here.is_own_device(&one_more));
        assert_eq!(here.record_count(), MAX_RECORDS);
        assert!(check_records(&here.device_records()).is_ok());
    }

    #[test]
    fn what_is_sent_is_never_more_than_a_sync_takes_and_has_the_losses_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let now = from_now(0);
        // A version before this one took any number.
        for n in 0..MAX_RECORDS + 10 {
            let key = Identity::generate().unwrap().public().to_string();
            let json = if n < 5 {
                dated("Live", &now, &now)
            } else {
                tombstone(&from_now(-i64::try_from(n).unwrap()))
            };
            here.put(&key, &parse(&key, &json).unwrap()).unwrap();
        }
        let lost = here.own_devices()[0].key.clone();
        here.mark_lost(&lost).unwrap().unwrap();
        let sent = here.device_records();
        assert_eq!(sent.len(), MAX_RECORDS);
        assert_eq!(sent[0].key, lost);
        assert!(sent[1..5].iter().all(|r| r.record.contains("Live")));
        // Of the removed ones, the oldest stay out.
        let removed = |r: &DeviceRecord| parse(&r.key, &r.record).unwrap().removed.unwrap();
        assert!(
            sent[5..]
                .windows(2)
                .all(|w| removed(&w[0]) >= removed(&w[1]))
        );
    }

    #[test]
    fn a_new_device_takes_the_file_and_secret_and_sets_its_own_master_password() {
        let dir = tempfile::tempdir().unwrap();
        let mut here = vault(&dir, "here");
        let laptop = Identity::generate().unwrap().public();
        here.add_own_device(&laptop, "Laptop").unwrap();
        assert!(here.make_own_key(&dir.path().join("backups")).unwrap());
        let (bytes, secret) = (here.saved_bytes().unwrap(), here.share_secret());
        assert!(crate::vault::check_shared(&bytes, &secret).is_ok());
        assert!(crate::vault::check_shared(&bytes, &s("not the secret")).is_err());

        let there = VaultPaths::new(dir.path().join("there").join("vault.kdbx"));
        std::fs::create_dir_all(there.database.parent().unwrap()).unwrap();
        let joined = Vault::join(&there, &bytes, &secret, &s("another master")).unwrap();
        assert!(joined.is_own_device(&laptop));
        assert_ne!(joined.vault_id(), here.vault_id());
        assert!(Vault::unlock(&there, &s("another master")).is_ok());
        assert!(Vault::unlock(&there, &s("master")).is_err());
        // Both hold the same vault, so both prove it alike.
        let hash = [5; 32];
        let proof = here.own_key().unwrap().proof(&hash, true);
        assert!(joined.own_key().unwrap().verify(&hash, true, &proof));
        // Never over a vault that is there.
        assert!(Vault::join(&there, &bytes, &secret, &s("x")).is_err());

        // A change on disk since it was read: not sent.
        std::fs::write(&here.paths().database, b"changed").unwrap();
        assert!(here.saved_bytes().is_err());
    }

    #[test]
    fn the_key_own_devices_share_is_random_and_kept_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let backups = dir.path().join("backups");
        let mut here = vault(&dir, "here");
        assert!(here.own_key().is_none());
        assert!(here.make_own_key(&backups).unwrap());
        assert!(!here.make_own_key(&backups).unwrap());
        let hash = [3; 32];
        let proof = here.own_key().unwrap().proof(&hash, false);

        // Another computer that opens the same file has it too.
        let mut there = Vault::unlock(here.paths(), &s("master")).unwrap();
        assert!(there.own_key().unwrap().verify(&hash, false, &proof));
        assert!(!there.make_own_key(&backups).unwrap());

        // It isn't made from the secret or the password: another vault of
        // the same password has another one.
        let mut other = vault(&dir, "other");
        other.make_own_key(&backups).unwrap();
        assert!(!other.own_key().unwrap().verify(&hash, false, &proof));

        // Two that share the file and both make one: the second to save
        // keeps none of its own, and finds the first one's in the file.
        let mut first = vault(&dir, "shared");
        let mut second = Vault::unlock(first.paths(), &s("master")).unwrap();
        assert!(first.make_own_key(&backups).unwrap());
        let error = second.make_own_key(&backups).unwrap_err();
        assert!(matches!(error, Error::Conflict(_)), "{error:?}");
        assert!(second.own_key().is_none());
        second.refresh().unwrap();
        let proof_of_first = first.own_key().unwrap().proof(&hash, true);
        assert!(
            second
                .own_key()
                .unwrap()
                .verify(&hash, true, &proof_of_first)
        );

        // A new recovery key makes a new one where no other device has it.
        here.new_recovery_key(&s("master"), &backups).unwrap();
        let renewed = here.own_key().unwrap();
        assert!(!renewed.verify(&hash, false, &proof));
        let reopened = Vault::unlock(here.paths(), &s("master")).unwrap();
        assert!(
            reopened
                .own_key()
                .unwrap()
                .verify(&hash, false, &renewed.proof(&hash, false))
        );
        // A vault without one gets none from it.
        let mut plain = vault(&dir, "plain");
        plain.new_recovery_key(&s("master"), &backups).unwrap();
        assert!(plain.own_key().is_none());
    }

    #[test]
    fn records_that_are_not_ones_are_refused() {
        let laptop = Identity::generate().unwrap().public();
        let fine =
            r#"{"name":"Laptop","added":"2026-01-01T00:00:00Z","modified":"2026-01-01T00:00:00Z"}"#;
        assert!(check_records(&[record(&laptop, fine)]).is_ok());
        let tombstone = r#"{"modified":"2026-01-01T00:00:00Z","removed":"2026-01-01T00:00:00Z"}"#;
        assert!(check_records(&[record(&laptop, tombstone)]).is_ok());
        let day = r#""added":"2026-01-01T00:00:00Z""#;
        for bad in [
            r#"{"name":"Laptop"}"#.to_owned(),
            format!(r#"{{"name":"",{day},"modified":"2026-01-01T00:00:00Z"}}"#),
            format!(r#"{{"name":"two\nlines",{day},"modified":"2026-01-01T00:00:00Z"}}"#),
            format!(r#"{{"name":"Laptop",{day},"modified":"yesterday"}}"#),
            r#"{"name":"Laptop","modified":"2026-01-01T00:00:00Z"}"#.to_owned(),
            format!(r#"{{"name":"Laptop",{day},"modified":"~~~~~~~~~~~~~~~~~~~Z"}}"#),
            format!(r#"{{"name":"Laptop",{day},"modified":"2026-13-01T00:00:00Z"}}"#),
            format!(r#"{{"name":"Laptop",{day},"modified":"2026-01-01T00:00:00+05:00"}}"#),
            format!(r#"{{"name":"Laptop",{day},"modified":"2026-01-01T00:00:00.5Z"}}"#),
            r#"{"modified":"2026-01-01T00:00:00Z","removed":"soon"}"#.to_owned(),
            "not json".to_owned(),
        ] {
            assert!(check_records(&[record(&laptop, &bad)]).is_err(), "{bad}");
        }
        let bad_key = DeviceRecord {
            key: "not a key".into(),
            record: fine.into(),
        };
        assert!(check_records(&[bad_key]).is_err());
    }
}
