//! What a device keeps about each of the user's other devices: the
//! snapshot of its last sync and the changes its user turned down, in
//! `sync/<device>.json` in the app's data folder. And for all of them
//! together: the deletions made from them without asking, in
//! `sync/unasked.json`, what syncs wrote without this device's user, in
//! `sync/unattended.json`, how each device came to be the user's here, in
//! `sync/known.json`, and the losses other devices told of, in
//! `sync/losses.json` ([`super::losses`]). Hashes, counts and names only, no
//! values. The desktop app and the phone keep them alike.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{OnKey, SyncState};
use crate::p2p::PeerKey;
use crate::vault::{OwnDevice, RecoveryTold, UserAdded};
use crate::{Error, Result, fsutil};

/// What the hashes of a sync's snapshots are keyed with, derived from the
/// device key ([`crate::p2p::Identity::derive_key`]).
pub const BASE_LABEL: &[u8] = b"sshkm sync base";
/// The same for the vault's snapshots.
pub const VAULT_BASE_LABEL: &[u8] = b"sshkm sync vault base";

const DIR: &str = "sync";
/// Largest state file read: the vault's snapshot is the bulk of it.
const MAX_STATE: u64 = 64 * 1024 * 1024;
/// Largest file of deletions read: a few entries a day.
const MAX_UNASKED: u64 = 64 * 1024;
/// The deletions made without asking, for this computer.
const UNASKED: &str = "unasked.json";
/// What syncs wrote without this device's user, for this computer.
const UNATTENDED: &str = "unattended.json";
/// Largest file of what syncs wrote without the user read: an entry for
/// each such sync, at most one an item.
const MAX_UNATTENDED: u64 = 64 * 1024;
/// How each device came to be the user's here.
const KNOWN: &str = "known.json";
/// The devices learned of through a sync, as 0.13.0 kept them.
const LEARNED: &str = "learned.json";
/// Largest file of either read.
const MAX_KNOWN: u64 = 1024 * 1024;
/// Most devices remembered: those still the user's, and the newest.
const KNOWN_KEPT: usize = 1024;

fn path(data_dir: &Path, peer: &PeerKey, suffix: &str) -> PathBuf {
    let name = peer.as_bytes().iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    });
    data_dir.join(DIR).join(format!("{name}{suffix}"))
}

/// `path` as JSON, if it is at most `max` bytes and reads.
pub(super) fn read<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> Option<T> {
    std::fs::metadata(path)
        .ok()
        .filter(|meta| meta.len() <= max)
        .and_then(|_| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

pub(super) fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(dir) = path.parent() {
        fsutil::ensure_private_dir(dir)?;
    }
    let json = serde_json::to_vec_pretty(value).map_err(|e| Error::Parse(e.to_string()))?;
    fsutil::atomic_write(path, &json, 0o600)?;
    Ok(())
}

pub(super) fn file(data_dir: &Path, name: &str) -> PathBuf {
    data_dir.join(DIR).join(name)
}

/// The state of the last sync with `peer`; empty if there was none or
/// the file can't be read (the next sync then asks about differences).
/// The deletions made without asking are this computer's, from all the
/// user's devices, apart from it ([`load_unasked`]).
pub fn load(data_dir: &Path, peer: &PeerKey) -> SyncState {
    read(&path(data_dir, peer, ".json"), MAX_STATE).unwrap_or_default()
}

/// The deletions this computer made from the user's devices without
/// asking: none if the file isn't there, `None` if it is but can't be read
/// or is too large. The conversation then counts them at the limit, never
/// as none, and keeps that ([`save_unasked`]), to count for a day from
/// now.
pub fn load_unasked(data_dir: &Path) -> Option<Vec<(i64, u32)>> {
    load_counts(&file(data_dir, UNASKED), MAX_UNASKED)
}

/// What syncs wrote here without this device's user: as
/// [`load_unasked`], from its own file ([`save_unattended`]).
pub fn load_unattended(data_dir: &Path) -> Option<Vec<(i64, u32)>> {
    load_counts(&file(data_dir, UNATTENDED), MAX_UNATTENDED)
}

/// Counts by time in `path`: none if it isn't there, `None` if it is but
/// can't be read or is over `max` bytes.
fn load_counts(path: &Path, max: u64) -> Option<Vec<(i64, u32)>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
        _ => read(path, max),
    }
}

/// Keeps `state`, but for [`SyncState::unasked`] ([`save_unasked`]) and
/// [`SyncState::unattended`] ([`save_unattended`]).
pub fn save(data_dir: &Path, peer: &PeerKey, state: &SyncState) -> Result<()> {
    write(&path(data_dir, peer, ".json"), state)
}

/// Keeps the deletions this computer made without asking.
pub fn save_unasked(data_dir: &Path, unasked: &[(i64, u32)]) -> Result<()> {
    write(&file(data_dir, UNASKED), &unasked)
}

/// Keeps what syncs wrote here without this device's user.
pub fn save_unattended(data_dir: &Path, unattended: &[(i64, u32)]) -> Result<()> {
    write(&file(data_dir, UNATTENDED), &unattended)
}

/// How a device came to be one of the user's on this one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    /// Its name then: it may take another later.
    #[serde(default)]
    pub name: String,
    /// When: RFC 3339, UTC.
    pub at: String,
    /// The device a sync with which brought it, by its name then; `None`
    /// when this device's own user added it, or it came with the vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The device key of that one, since this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// When this device's own user added it: only that date counts against
    /// a removal ([`UserAdded`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<String>,
    /// That date was noted here as the user added it, and not taken from
    /// the device's record: it counts against a loss too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub noted: bool,
    /// This device's user said that it is theirs, though a sync brought it
    /// ([`note_mine`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mine: bool,
}

/// How each device came to be the user's here, by device key.
pub type KnownDevices = BTreeMap<String, Known>;

pub(super) fn now() -> String {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| OffsetDateTime::now_utc())
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// How each of `devices`, the user's now, came here. One nothing is known
/// of wasn't brought by a sync, which notes it first ([`note_learned`]), nor
/// did it come with the vault ([`note_joined`]): it was added before this
/// version, so its record's date counts as the user's against a removal.
/// When the file is there but can't be read, no date does.
pub fn known(data_dir: &Path, devices: &[OwnDevice]) -> KnownDevices {
    let path = file(data_dir, KNOWN);
    let there = std::fs::symlink_metadata(&path).is_ok();
    let kept: Option<KnownDevices> = read(&path, MAX_KNOWN);
    let lost = there && kept.is_none();
    let mut known = kept.unwrap_or_default();
    let missing: Vec<&OwnDevice> = devices
        .iter()
        .filter(|device| !known.contains_key(&device.key))
        .collect();
    if missing.is_empty() {
        return known;
    }
    let mut learned: KnownDevices = read(&file(data_dir, LEARNED), MAX_KNOWN).unwrap_or_default();
    for device in missing {
        let entry = match learned.remove(&device.key) {
            Some(learned) => Known {
                name: device.name.clone(),
                added: None,
                ..learned
            },
            None => Known {
                name: device.name.clone(),
                at: device.added.clone(),
                added: (!lost).then(|| device.added.clone()),
                ..Known::default()
            },
        };
        known.insert(device.key.clone(), entry);
    }
    // Worked out the same way the next time, if it can't be kept.
    let _ = keep_known(data_dir, &mut known, devices);
    known
}

/// The devices this device's own user added, from what is `known`, with the
/// dates that count against a removal.
pub fn user_added(known: &KnownDevices) -> UserAdded {
    known
        .iter()
        .filter_map(|(key, known)| Some((key.clone(), known.added.clone()?)))
        .collect()
}

/// [`user_added`], for a loss: only the dates noted as the user added one.
/// Any other may be a date a sync brought before this version, and then the
/// user is asked.
pub fn noted_added(known: &KnownDevices) -> UserAdded {
    let mut added = user_added(known);
    added.retain(|key, _| known.get(key).is_some_and(|known| known.noted));
    added
}

/// Remembers `devices` as the user's in the vault this device was just
/// given, in place of what was known before: none was added by the user
/// here, whatever the records say.
pub fn note_joined(data_dir: &Path, devices: &[OwnDevice]) -> Result<()> {
    let mut all = devices
        .iter()
        .map(|device| {
            let known = Known {
                name: device.name.clone(),
                at: device.added.clone(),
                ..Known::default()
            };
            (device.key.clone(), known)
        })
        .collect();
    keep_known(data_dir, &mut all, devices)
}

/// Remembers that a sync with `by`, named `from`, makes `learned` the
/// user's here next to `devices`: before the vault has them, so that what a
/// sync brought never counts as added by the user.
pub fn note_learned(
    data_dir: &Path,
    devices: &[OwnDevice],
    learned: &[OwnDevice],
    (by, from): (&PeerKey, &str),
) -> Result<()> {
    if learned.is_empty() {
        return Ok(());
    }
    let mut all = known(data_dir, devices);
    for device in learned {
        all.insert(
            device.key.clone(),
            Known {
                name: device.name.clone(),
                at: now(),
                from: Some(from.to_owned()),
                by: Some(by.to_string()),
                ..Known::default()
            },
        );
    }
    let live: Vec<OwnDevice> = devices.iter().chain(learned).cloned().collect();
    keep_known(data_dir, &mut all, &live)
}

/// Remembers that `giver`, which gave this device the vault, has the shared
/// key named `key` and the `recovery` key as this one does: until their
/// first sync it would look like one that missed them.
pub fn note_giver(
    data_dir: &Path,
    giver: &PeerKey,
    (key, recovery): (String, RecoveryTold),
) -> Result<()> {
    let state = SyncState {
        own_key: Some(OnKey::new(key)),
        recovery: Some(recovery),
        ..load(data_dir, giver)
    };
    save(data_dir, giver, &state)
}

/// Remembers that this device's own user added `device`, named `name`,
/// next to `devices`.
pub fn note_added(
    data_dir: &Path,
    devices: &[OwnDevice],
    device: &PeerKey,
    name: &str,
) -> Result<()> {
    let mut all = known(data_dir, devices);
    let at = now();
    all.insert(
        device.to_string(),
        Known {
            name: name.to_owned(),
            added: Some(at.clone()),
            noted: true,
            at,
            ..Known::default()
        },
    );
    keep_known(data_dir, &mut all, devices)
}

/// Remembers that the user knows `mine`, device keys of theirs among
/// `devices` that syncs brought. Their dates still don't count as the
/// user's: a sync brought those too.
pub fn note_mine(data_dir: &Path, devices: &[OwnDevice], mine: &[&str]) -> Result<()> {
    let mut all = known(data_dir, devices);
    for (key, known) in &mut all {
        known.mine |= known.from.is_some() && mine.contains(&key.as_str());
    }
    keep_known(data_dir, &mut all, devices)
}

fn keep_known(data_dir: &Path, all: &mut KnownDevices, live: &[OwnDevice]) -> Result<()> {
    if all.len() > KNOWN_KEPT {
        let live: BTreeSet<&str> = live.iter().map(|device| device.key.as_str()).collect();
        let mut gone: Vec<(String, String)> = all
            .iter()
            .filter(|(key, _)| !live.contains(key.as_str()))
            .map(|(key, known)| (known.at.clone(), key.clone()))
            .collect();
        gone.sort();
        for (_, key) in gone.into_iter().take(all.len() - KNOWN_KEPT) {
            all.remove(&key);
        }
    }
    write(&file(data_dir, KNOWN), all)
}

/// The key own devices share that each of the user's `devices` but `me` was
/// last on, by name; `None` for one that hasn't synced since this version.
pub fn keys_on(data_dir: &Path, devices: &[OwnDevice], me: &PeerKey) -> Vec<Option<String>> {
    devices
        .iter()
        .filter_map(|device| PeerKey::from_base64(&device.key).ok())
        .filter(|key| key != me)
        .map(|key| load(data_dir, &key).own_key.map(|on| on.name))
        .collect()
}

/// Forgets a device that is no longer one of the user's.
pub fn forget(data_dir: &Path, peer: &PeerKey) {
    let _ = std::fs::remove_file(path(data_dir, peer, ".json"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::Identity;
    use crate::vault::DeviceKind;

    #[test]
    fn states_are_kept_per_device() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        assert_eq!(load(dir.path(), &a), SyncState::default());
        let state = SyncState {
            synced: Some("2026-11-04T12:00:00Z".into()),
            ..SyncState::default()
        };
        save(dir.path(), &a, &state).unwrap();
        assert_eq!(load(dir.path(), &a), state);
        assert_eq!(load(dir.path(), &b), SyncState::default());
        forget(dir.path(), &a);
        assert_eq!(load(dir.path(), &a), SyncState::default());
    }

    #[test]
    fn deletions_are_this_computers_outlive_a_bad_state_and_never_read_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        assert_eq!(load_unasked(dir.path()), Some(Vec::new()));
        save_unasked(dir.path(), &[(1_000, 3)]).unwrap();
        // Kept apart from each device's state, whose file never has them.
        save(dir.path(), &a, &SyncState::default()).unwrap();
        assert_eq!(load(dir.path(), &a).unasked, []);
        assert_eq!(load_unasked(dir.path()), Some(vec![(1_000, 3)]));
        // A state file that doesn't read leaves them as they are.
        std::fs::write(path(dir.path(), &a, ".json"), "{ not json").unwrap();
        forget(dir.path(), &a);
        forget(dir.path(), &b);
        assert_eq!(load_unasked(dir.path()), Some(vec![(1_000, 3)]));
        // Their own file unreadable or too large: not none, but unreadable
        // (the conversation counts them at the limit and keeps that).
        let unasked = file(dir.path(), UNASKED);
        for bad in [b"[[1".to_vec(), vec![b' '; 65 * 1024]] {
            std::fs::write(&unasked, bad).unwrap();
            assert_eq!(load_unasked(dir.path()), None);
        }
    }

    #[test]
    fn what_was_written_without_the_user_is_kept_apart_and_never_reads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let a = Identity::generate().unwrap().public();
        assert_eq!(load_unattended(dir.path()), Some(Vec::new()));
        save_unattended(dir.path(), &[(1_000, 40)]).unwrap();
        save_unasked(dir.path(), &[(1_000, 3)]).unwrap();
        save(dir.path(), &a, &SyncState::default()).unwrap();
        assert_eq!(load(dir.path(), &a).unattended, []);
        assert_eq!(load_unattended(dir.path()), Some(vec![(1_000, 40)]));
        assert_eq!(load_unasked(dir.path()), Some(vec![(1_000, 3)]));
        for bad in [b"{".to_vec(), vec![b' '; 65 * 1024]] {
            std::fs::write(file(dir.path(), UNATTENDED), bad).unwrap();
            assert_eq!(load_unattended(dir.path()), None);
        }
    }

    fn device(key: &str, name: &str) -> OwnDevice {
        OwnDevice {
            key: key.into(),
            name: name.into(),
            added: "2026-12-01T10:00:00Z".into(),
            kind: DeviceKind::Computer,
            ssh_key: None,
            ssh_keys: None,
        }
    }

    #[test]
    fn devices_learned_of_are_remembered_with_whom_from() {
        let dir = tempfile::tempdir().unwrap();
        let by = Identity::generate().unwrap().public();
        let (mine, phone) = (device("k1", "Mine"), device("k2", "Phone"));
        note_learned(
            dir.path(),
            std::slice::from_ref(&mine),
            std::slice::from_ref(&phone),
            (&by, "MacBook"),
        )
        .unwrap();
        // Renamed since: the first name stays.
        let all = known(dir.path(), &[mine.clone(), device("k2", "Desktop")]);
        assert_eq!(all["k2"].name, "Phone");
        assert_eq!(all["k2"].from.as_deref(), Some("MacBook"));
        assert_eq!(all["k2"].by, Some(by.to_string()));
        // Its date is no word of this device's user; that of one added here
        // before this version is.
        assert_eq!(
            user_added(&all),
            UserAdded::from([("k1".to_owned(), mine.added.clone())])
        );
        // Added here after all: now it is.
        let key = Identity::generate().unwrap().public();
        note_added(dir.path(), &[mine], &key, "Laptop").unwrap();
        let all = known(dir.path(), &[]);
        assert_eq!(all[&key.to_string()].from, None);
        assert_eq!(user_added(&all).len(), 2);
        // A loss is asked about unless that was noted as it happened.
        let noted: Vec<String> = noted_added(&all).into_keys().collect();
        assert_eq!(noted, [key.to_string()]);
        // The one that gave this device the vault has its key; what else is
        // known of it stays.
        let synced = SyncState {
            synced: Some("2026-11-04T12:00:00Z".into()),
            ..SyncState::default()
        };
        save(dir.path(), &key, &synced).unwrap();
        note_giver(dir.path(), &key, ("k".into(), RecoveryTold::default())).unwrap();
        let on = Some(OnKey::new("k".into()));
        let state = load(dir.path(), &key);
        assert_eq!((state.synced, state.own_key), (synced.synced, on));
        // With another vault, given to this device, nothing of it stays.
        note_joined(dir.path(), &[device("k3", "Given")]).unwrap();
        let all = known(dir.path(), &[device("k3", "Renamed")]);
        assert_eq!(all.len(), 1);
        assert_eq!(all["k3"].name, "Given");
        assert_eq!(all["k3"].from, None);
        assert_eq!(user_added(&all), UserAdded::new());

        let many: Vec<OwnDevice> = (0..=KNOWN_KEPT)
            .map(|n| device(&format!("m{n:05}"), "Many"))
            .collect();
        note_learned(dir.path(), &[], &many[..KNOWN_KEPT], (&by, "Other")).unwrap();
        assert_eq!(known(dir.path(), &[]).len(), KNOWN_KEPT);
    }

    #[test]
    fn what_an_earlier_version_learned_of_stays_learned() {
        let dir = tempfile::tempdir().unwrap();
        write(
            &file(dir.path(), LEARNED),
            &serde_json::json!({"k2": {"from": "MacBook", "at": "2026-12-02T10:00:00Z"}}),
        )
        .unwrap();
        let devices = [device("k1", "Mine"), device("k2", "Phone")];
        let all = known(dir.path(), &devices);
        assert_eq!(all["k2"].from.as_deref(), Some("MacBook"));
        assert_eq!(all["k2"].name, "Phone");
        assert_eq!(all["k2"].at, "2026-12-02T10:00:00Z");
        assert_eq!(
            user_added(&all)
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["k1"]
        );
        // What is kept can't be read: no date counts as the user's.
        std::fs::write(file(dir.path(), KNOWN), "{ not json").unwrap();
        assert_eq!(user_added(&known(dir.path(), &devices)), UserAdded::new());
    }

    #[test]
    fn a_device_the_user_says_is_theirs_keeps_how_it_came() {
        let dir = tempfile::tempdir().unwrap();
        let key = || Identity::generate().unwrap().public();
        let own = |key: &PeerKey| OwnDevice {
            key: key.to_string(),
            name: "iMac".into(),
            added: "2026-12-01T08:00:00Z".into(),
            kind: DeviceKind::Computer,
            ssh_key: None,
            ssh_keys: None,
        };
        let (by, mine, other) = (key(), key(), key());
        let brought = [own(&mine), own(&other)];
        note_learned(dir.path(), &[own(&by)], &brought, (&by, "Desktop")).unwrap();
        let devices = [own(&by), own(&mine), own(&other)];
        let ids = [mine.to_string(), by.to_string()];
        note_mine(dir.path(), &devices, &ids.each_ref().map(String::as_str)).unwrap();

        let known = known(dir.path(), &devices);
        let of = |key: &PeerKey| &known[&key.to_string()];
        assert!(of(&mine).mine && !of(&other).mine);
        assert_eq!(of(&mine).from.as_deref(), Some("Desktop"));
        // A sync gave it its date, so that still doesn't count as the user's.
        assert!(!user_added(&known).contains_key(&mine.to_string()));
        // One no sync brought is the user's anyway.
        assert!(!of(&by).mine);
    }
}
