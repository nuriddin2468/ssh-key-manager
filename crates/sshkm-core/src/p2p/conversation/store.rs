//! What a device keeps about each of the user's other devices: the
//! snapshot of its last sync and the changes its user turned down, in
//! `sync/<device>.json` in the app's data folder. And for all of them
//! together: the deletions made from them without asking, in
//! `sync/unasked.json`, what syncs wrote without this device's user, in
//! `sync/unattended.json`, and the devices learned of through a sync, in
//! `sync/learned.json`. Hashes, counts and names only, no values. The
//! desktop app and the phone keep them alike.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::SyncState;
use crate::p2p::PeerKey;
use crate::vault::OwnDevice;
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
/// The devices learned of through a sync.
const LEARNED: &str = "learned.json";
/// Largest file of devices learned read.
const MAX_LEARNED: u64 = 1024 * 1024;
/// Most devices learned of that are remembered: the newest.
const LEARNED_KEPT: usize = 1024;

fn path(data_dir: &Path, peer: &PeerKey, suffix: &str) -> PathBuf {
    let name = peer.as_bytes().iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    });
    data_dir.join(DIR).join(format!("{name}{suffix}"))
}

/// `path` as JSON, if it is at most `max` bytes and reads.
fn read<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> Option<T> {
    std::fs::metadata(path)
        .ok()
        .filter(|meta| meta.len() <= max)
        .and_then(|_| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(dir) = path.parent() {
        fsutil::ensure_private_dir(dir)?;
    }
    let json = serde_json::to_vec_pretty(value).map_err(|e| Error::Parse(e.to_string()))?;
    fsutil::atomic_write(path, &json, 0o600)?;
    Ok(())
}

fn file(data_dir: &Path, name: &str) -> PathBuf {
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

/// A device this computer learned of through a sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Learned {
    /// The device the sync was with, by its name then.
    pub from: String,
    /// When: RFC 3339, UTC.
    pub at: String,
}

/// The devices this computer learned of through a sync, by device key.
pub fn learned(data_dir: &Path) -> BTreeMap<String, Learned> {
    read(&file(data_dir, LEARNED), MAX_LEARNED).unwrap_or_default()
}

/// Remembers that a sync with `from` made `devices` the user's here; the
/// [`LEARNED_KEPT`] newest are kept.
pub fn note_learned(data_dir: &Path, devices: &[OwnDevice], from: &str) -> Result<()> {
    if devices.is_empty() {
        return Ok(());
    }
    let mut all = learned(data_dir);
    let at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default();
    for device in devices {
        all.insert(
            device.key.clone(),
            Learned {
                from: from.to_owned(),
                at: at.clone(),
            },
        );
    }
    if all.len() > LEARNED_KEPT {
        let mut by_time: Vec<(String, String)> = all
            .iter()
            .map(|(key, learned)| (learned.at.clone(), key.clone()))
            .collect();
        by_time.sort();
        for (_, key) in by_time.into_iter().take(all.len() - LEARNED_KEPT) {
            all.remove(&key);
        }
    }
    write(&file(data_dir, LEARNED), &all)
}

/// Forgets a device that is no longer one of the user's.
pub fn forget(data_dir: &Path, peer: &PeerKey) {
    let _ = std::fs::remove_file(path(data_dir, peer, ".json"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::Identity;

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

    #[test]
    fn devices_learned_of_are_remembered_with_whom_from() {
        let dir = tempfile::tempdir().unwrap();
        let device = |key: &str, name: &str| OwnDevice {
            key: key.into(),
            name: name.into(),
            added: String::new(),
            kind: crate::vault::DeviceKind::Computer,
            ssh_key: None,
            ssh_keys: None,
        };
        assert!(learned(dir.path()).is_empty());
        note_learned(dir.path(), &[device("k2", "Phone")], "MacBook").unwrap();
        let all = learned(dir.path());
        assert_eq!(all["k2"].from, "MacBook");
        let many: Vec<OwnDevice> = (0..=LEARNED_KEPT)
            .map(|n| device(&format!("m{n:05}"), "Many"))
            .collect();
        note_learned(dir.path(), &many, "Other").unwrap();
        assert_eq!(learned(dir.path()).len(), LEARNED_KEPT);
    }
}
