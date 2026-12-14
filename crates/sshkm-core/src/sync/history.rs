//! The sync history (`docs/sync-history.md`): each device keeps a record of
//! the syncs it took part in, what each changed here, and how its conflicts
//! were settled, so the user can see one and undo it.
//!
//! A record holds no value of the vault: ids, field names and keyed hashes,
//! plus host blocks (which `~/.ssh/config` holds in plain text anyway) and
//! public server keys. It is sealed with a key derived from this device's
//! key ([`HISTORY_LABEL`]), so one edited or planted can't make an Undo
//! write anything. The values an Undo puts back into the vault come from
//! the record's copy: the vault as the sync found it, cut down to what it
//! changed or removed, encrypted with the vault's secret
//! ([`crate::vault::sync::VaultHistory`]).
//!
//! Records live in `sync/history/<id>.json` in the app's data folder, the
//! copy beside it as `<id>.kdbx`; for [`fsutil::KEPT_DAYS`], at most
//! [`KEPT_RECORDS`], their copies at most [`MAX_COPIES`] together. Never in
//! the vault, never synced, never sent. What reads or changes the folder
//! holds one lock for this process ([`lock`]), so keeping a record and its
//! copy is never pruned halfway.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64ct::{Base64, Encoding};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use super::host_keys::ServerKey;
use super::{Base, Change, Conflict, Hasher, Item, Plan, hosts, plan};
use crate::config::SshConfig;
use crate::known_hosts::KnownHosts;
use crate::p2p::conversation::{SyncSummary, Took, Wrote};
use crate::vault::sync::{
    Counts, ItemKind, Party, PeerVault, TouchOp, Touched, UndoOf, VaultCounts, VaultHistory,
    VaultUndoPlan,
};
use crate::vault::{MAX_DATABASE_SIZE, Vault};
use crate::{Error, Result, fsutil};

/// What a record's seal is keyed with, derived from the device key
/// ([`crate::p2p::Identity::derive_key`]).
pub const HISTORY_LABEL: &[u8] = b"sshkm sync history";
/// The format of the records this version writes; a later one is skipped
/// (listed as if it weren't there, kept on disk). 2: parts undone on their
/// own ([`UndoneParts`]), which a version of format 1 would read past and
/// undo again.
pub const FORMAT: u32 = 2;
/// Most records kept: the newest. Automatic syncs keep one only when they
/// changed something here, so the [`fsutil::KEPT_DAYS`] bind first, up to
/// about 33 a day.
pub const KEPT_RECORDS: usize = 1000;
/// Most bytes the records' copies take together. Past it, copies go and
/// their records stay ([`prune`]).
pub const MAX_COPIES: u64 = MAX_DATABASE_SIZE;
/// Largest record read.
const MAX_RECORD: u64 = 16 * 1024 * 1024;
/// Largest file of undone server keys read: over it, none.
const MAX_UNDONE_KEYS: u64 = 1024 * 1024;
/// Most undone server keys remembered: the newest.
const KEPT_UNDONE_KEYS: usize = 4096;
/// The server keys undone here, in the `sync/` folder.
const UNDONE_KEYS: &str = "undone-keys.json";
/// What the seal's MAC starts with, so it is a record's and nothing else's.
const SEAL_CONTEXT: &[u8] = b"sshkm sync record\0";

/// Held while the history's files are read or changed: keeping a record
/// writes its copy first, and a pruning in between would take the copy
/// for one left behind.
static STORE: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    STORE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A sync as this device keeps it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRecord {
    /// [`FORMAT`] when written.
    pub format: u32,
    /// [`new_id`]: sorts by time.
    pub id: String,
    /// When: RFC 3339, UTC.
    pub at: String,
    /// The other device's key, and its name then.
    pub peer: String,
    pub peer_name: String,
    /// This device connected.
    pub initiator: bool,
    /// An automatic sync: nobody started it. Versions before automatic
    /// sync read past it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
    /// The vault the sync's vault part was of: its root group's UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_root: Option<String>,
    /// The hosts it added, changed or deleted here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<HostTouched>,
    /// The server keys it added to `known_hosts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<ServerKey>,
    /// The vault's entries and groups it touched here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault: Vec<Touched>,
    /// Its conflicts, hosts' and the vault's, and how each was settled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<SettledConflict>,
    pub counts: RecordCounts,
    /// The name of the copy beside the record, when the vault's part has
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy: Option<String>,
    /// When it was undone, every part of it: RFC 3339, UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undone: Option<String>,
    /// The parts an Undo settled so far, each when: a later Undo of the
    /// record does only the rest.
    #[serde(default, skip_serializing_if = "UndoneParts::is_empty")]
    pub undone_parts: UndoneParts,
}

/// When each part of a record was undone: RFC 3339, UTC. Only a part the
/// record has is marked; one it hasn't counts as undone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoneParts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// When an Undo of the record last changed something here, or settled
    /// a part of it: undone in part, until the record is undone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
}

impl UndoneParts {
    pub fn is_empty(&self) -> bool {
        self.hosts.is_none() && self.keys.is_none() && self.vault.is_none() && self.last.is_none()
    }

    /// When an Undo last changed or settled something of the record.
    pub fn last(&self) -> Option<&str> {
        [&self.hosts, &self.keys, &self.vault, &self.last]
            .into_iter()
            .filter_map(Option::as_deref)
            .max()
    }
}

/// What an Undo did to a record's parts ([`mark_undone`]). A part is done
/// when every item of it was written, was back already, or was kept by
/// the user's choice; one with an item skipped (changed since the
/// preview) or failed stays to undo, as does one that couldn't be
/// written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Parts {
    pub hosts: bool,
    pub keys: bool,
    pub vault: bool,
}

impl Parts {
    /// Every part done.
    pub const ALL: Self = Self {
        hosts: true,
        keys: true,
        vault: true,
    };

    pub fn any(self) -> bool {
        self.hosts || self.keys || self.vault
    }
}

/// A host a sync added, changed or deleted here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostTouched {
    /// Its patterns, as hosts sync by ([`hosts::portable`]).
    pub id: String,
    /// Added, changed or removed.
    pub op: TouchOp,
    /// The options that changed, in lower case; none for one added or
    /// deleted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// The whole block before, this computer's own options included; `None`
    /// for one added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Item>,
    /// As it goes to other devices after; `None` for one deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Item>,
}

/// A conflict of a sync and how it was settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettledConflict {
    /// A host's id, or the vault item's.
    pub id: String,
    /// What the vault item is; `None` for a host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ItemKind>,
    pub here: Party,
    pub there: Party,
    /// The fields that differed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    pub settled: Settled,
}

/// How a conflict was settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    feature = "ts",
    derive(ts_rs::TS),
    ts(export, export_to = crate::TS_DIR, rename = "SyncSettled")
)]
pub enum Settled {
    /// This device's version kept.
    Mine,
    /// The other device's taken.
    Theirs,
    /// Left for a later sync.
    Later,
    /// The other device's chosen, but put off for this device's user.
    Waits,
}

/// What a sync counted, here and there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
#[cfg_attr(
    feature = "ts",
    derive(ts_rs::TS),
    ts(export, export_to = crate::TS_DIR, rename = "SyncRecordCounts")
)]
pub struct RecordCounts {
    pub hosts: Counts,
    pub keys_added: u32,
    pub vault: VaultCounts,
    /// Changes put off for this device's user, and for the other's.
    pub deferred: u32,
    pub deferred_there: u32,
    /// Conflicts left for a later sync.
    pub conflicts: u32,
    /// Devices learned of, by name.
    pub devices_added: Vec<String>,
    /// What the other device said it changed there; `None` when it didn't.
    pub there: Option<Took>,
}

impl SyncRecord {
    /// A record of a sync with `peer` (named `peer_name` here) starting
    /// now, with a new id.
    pub fn new(peer: String, peer_name: String, initiator: bool) -> Self {
        let now = OffsetDateTime::now_utc();
        Self {
            format: FORMAT,
            id: new_id(now),
            at: now.format(&Rfc3339).unwrap_or_default(),
            peer,
            peer_name,
            initiator,
            ..Self::default()
        }
    }

    /// Notes what the sync did to the vault's items, and returns the copy
    /// Undo needs, if it needs one, under the name the record gives it.
    pub fn took_vault(&mut self, applied: &VaultHistory) -> Option<Zeroizing<Vec<u8>>> {
        self.vault.clone_from(&applied.touched);
        self.vault_root = Some(applied.root.clone());
        self.copy = applied.copy.is_some().then(|| format!("{}.kdbx", self.id));
        applied.copy.clone()
    }

    /// Notes what the sync wrote to the host files: the hosts it touched
    /// (from the config `before` and `after` it) and the server `keys` it
    /// added, each only if its file is as the sync wrote it (`on_disk`).
    pub fn took_files(
        &mut self,
        on_disk: Wrote,
        (before, after): (&SshConfig, &SshConfig),
        keys: Vec<ServerKey>,
    ) {
        if on_disk.config {
            self.hosts = touched_hosts(before, after);
        }
        if on_disk.known {
            self.keys = keys;
        }
    }

    /// Notes the sync's counts from its `summary` (the hosts' and the
    /// server keys' only when their file was written) and how its
    /// conflicts were `settled`.
    pub fn count(&mut self, summary: &SyncSummary, on_disk: Wrote, settled: Vec<SettledConflict>) {
        if on_disk.config {
            self.counts.hosts = Counts {
                added: summary.added,
                changed: summary.changed,
                removed: summary.removed,
            };
        }
        if on_disk.known {
            self.counts.keys_added = summary.keys_added;
        }
        self.counts.vault = summary.vault;
        self.counts.deferred = summary.deferred;
        self.counts.conflicts = summary.conflicts;
        self.conflicts = settled;
    }

    /// Whether the sync changed something here.
    pub fn changed_here(&self) -> bool {
        !self.hosts.is_empty()
            || !self.keys.is_empty()
            || !self.vault.is_empty()
            || !self.counts.devices_added.is_empty()
    }

    /// Whether Undo has something to put back here: hosts, server keys or
    /// the vault's items, of a part not undone yet.
    pub fn undoable(&self) -> bool {
        (!self.hosts.is_empty() && !self.hosts_undone())
            || (!self.keys.is_empty() && !self.keys_undone())
            || (!self.vault.is_empty() && !self.vault_undone())
    }

    /// When part of it was undone, while the rest can still be: "Partly
    /// undone".
    pub fn undone_in_part(&self) -> Option<&str> {
        self.undone
            .is_none()
            .then(|| self.undone_parts.last())
            .flatten()
    }

    /// Whether its hosts were undone.
    pub fn hosts_undone(&self) -> bool {
        self.undone.is_some() || self.undone_parts.hosts.is_some()
    }

    /// Whether its server keys were undone.
    pub fn keys_undone(&self) -> bool {
        self.undone.is_some() || self.undone_parts.keys.is_some()
    }

    /// Whether the vault's part was undone.
    pub fn vault_undone(&self) -> bool {
        self.undone.is_some() || self.undone_parts.vault.is_some()
    }

    /// Whether it is worth keeping: something changed on either side, or
    /// something waits. An automatic sync's only when something changed
    /// here: there is nothing to undo here otherwise, and the other device
    /// keeps its own record; what waits is in the device's state
    /// ([`crate::p2p::conversation::SyncState::waits`]), so tries that find
    /// the same still waiting don't fill the history.
    pub fn worth_keeping(&self) -> bool {
        if self.auto {
            return self.changed_here();
        }
        let c = &self.counts;
        self.changed_here()
            || c.there.is_some_and(|there| there != Took::default())
            || c.deferred > 0
            || c.deferred_there > 0
            || c.conflicts > 0
    }
}

/// A new record's id: the time in milliseconds, then 64 random bits, so
/// ids sort by time.
pub fn new_id(now: OffsetDateTime) -> String {
    let ms = now.unix_timestamp_nanos() / 1_000_000;
    format!("{ms:013}-{:016x}", OsRng.next_u64())
}

/// Whether `id` is one [`new_id`] makes: it names files.
pub fn is_id(id: &str) -> bool {
    let Some((ms, random)) = id.split_once('-') else {
        return false;
    };
    ms.len() == 13
        && ms.bytes().all(|b| b.is_ascii_digit())
        && random.len() == 16
        && random
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The folder records are kept in, in the app's data folder.
pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("sync").join("history")
}

fn record_path(data_dir: &Path, id: &str) -> PathBuf {
    dir(data_dir).join(format!("{id}.json"))
}

fn copy_path(data_dir: &Path, id: &str) -> PathBuf {
    dir(data_dir).join(format!("{id}.kdbx"))
}

/// A record as it is on disk: its JSON as text, and the seal over it.
#[derive(Serialize, Deserialize)]
struct Sealed {
    record: String,
    seal: String,
}

fn mac(key: &[u8; 32], text: &str) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    mac.update(SEAL_CONTEXT);
    mac.update(text.as_bytes());
    mac
}

fn seal(key: &[u8; 32], record: &SyncRecord) -> Result<Vec<u8>> {
    let text = serde_json::to_string(record).map_err(|e| Error::Parse(e.to_string()))?;
    let seal = Base64::encode_string(&mac(key, &text).finalize().into_bytes());
    serde_json::to_vec(&Sealed { record: text, seal }).map_err(|e| Error::Parse(e.to_string()))
}

/// What a record file holds, once its seal is checked.
enum Opened {
    Record(Box<SyncRecord>),
    /// Sealed with this key, in a later format.
    Later,
    /// Doesn't read, or doesn't verify.
    Unreadable,
}

fn open(key: &[u8; 32], path: &Path) -> Opened {
    let Ok(bytes) = fsutil::read_limited(path, MAX_RECORD) else {
        return Opened::Unreadable;
    };
    let Ok(sealed) = serde_json::from_slice::<Sealed>(&bytes) else {
        return Opened::Unreadable;
    };
    let Ok(tag) = Base64::decode_vec(&sealed.seal) else {
        return Opened::Unreadable;
    };
    if mac(key, &sealed.record).verify_slice(&tag).is_err() {
        return Opened::Unreadable;
    }
    let format = serde_json::from_str::<serde_json::Value>(&sealed.record)
        .ok()
        .and_then(|value| value.get("format")?.as_u64());
    match format {
        Some(format) if format > u64::from(FORMAT) => Opened::Later,
        Some(_) => match serde_json::from_str::<SyncRecord>(&sealed.record) {
            Ok(record) => Opened::Record(Box::new(record)),
            Err(_) => Opened::Unreadable,
        },
        None => Opened::Unreadable,
    }
}

/// A record as the history lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    Record(Box<SyncRecord>),
    /// One that doesn't read or doesn't verify (edited, planted, or sealed
    /// under a device key this device no longer has): it can't be undone.
    Unreadable {
        id: String,
    },
}

impl Listed {
    pub fn id(&self) -> &str {
        match self {
            Self::Record(record) => &record.id,
            Self::Unreadable { id } => id,
        }
    }
}

/// Keeps `record`, sealed with `key`, and its vault's `copy` (when given;
/// one kept before stays), then prunes the history ([`prune`]).
pub fn keep(
    data_dir: &Path,
    key: &[u8; 32],
    record: &SyncRecord,
    copy: Option<&[u8]>,
) -> Result<()> {
    if !is_id(&record.id) {
        return Err(Error::invalid("not a record's id"));
    }
    let _store = lock();
    fsutil::ensure_private_dir(&data_dir.join("sync"))?;
    fsutil::ensure_private_dir(&dir(data_dir))?;
    // The copy first: a record never names one that isn't there, and a
    // copy left without its record goes with the next pruning.
    if let Some(copy) = copy {
        fsutil::atomic_write(&copy_path(data_dir, &record.id), copy, 0o600)?;
    }
    fsutil::atomic_write(
        &record_path(data_dir, &record.id),
        &seal(key, record)?,
        0o600,
    )?;
    prune_within(
        data_dir,
        key,
        OffsetDateTime::now_utc(),
        KEPT_RECORDS,
        MAX_COPIES,
    );
    Ok(())
}

/// The records, newest first, after pruning; a later format's are left
/// out.
pub fn list(data_dir: &Path, key: &[u8; 32]) -> Vec<Listed> {
    let _store = lock();
    prune_within(
        data_dir,
        key,
        OffsetDateTime::now_utc(),
        KEPT_RECORDS,
        MAX_COPIES,
    );
    let mut listed: Vec<Listed> = files(data_dir)
        .into_iter()
        .filter_map(|(id, path)| match open(key, &path) {
            Opened::Record(record) if record.id == id => Some(Listed::Record(record)),
            Opened::Later => None,
            _ => Some(Listed::Unreadable { id }),
        })
        .collect();
    listed.sort_by(|a, b| b.id().cmp(a.id()));
    listed
}

/// The record `id`, if it is there and verifies.
pub fn load(data_dir: &Path, key: &[u8; 32], id: &str) -> Result<SyncRecord> {
    let _store = lock();
    load_locked(data_dir, key, id)
}

fn load_locked(data_dir: &Path, key: &[u8; 32], id: &str) -> Result<SyncRecord> {
    if !is_id(id) {
        return Err(Error::NotFound(format!("record {id}")));
    }
    let path = record_path(data_dir, id);
    if !path.exists() {
        return Err(Error::NotFound(format!("record {id}")));
    }
    match open(key, &path) {
        Opened::Record(record) if record.id == id => Ok(*record),
        _ => Err(Error::invalid("the record can't be read")),
    }
}

/// The copy of the vault `record` names, as it is on disk: at most
/// [`MAX_DATABASE_SIZE`] bytes. `None` when there is none, or it is gone.
pub fn read_copy(data_dir: &Path, record: &SyncRecord) -> Option<Zeroizing<Vec<u8>>> {
    let name = record.copy.as_deref()?;
    if !is_id(&record.id) || name != format!("{}.kdbx", record.id) {
        return None;
    }
    let _store = lock();
    fsutil::read_limited(&copy_path(data_dir, &record.id), MAX_DATABASE_SIZE)
        .ok()
        .map(Zeroizing::new)
}

/// Rewrites each copy the history keeps with `rewrite`, for a new recovery
/// key (each re-encrypted with the new secret, or deleted), holding the
/// history's lock from listing them to the last rewrite: no copy is kept,
/// pruned or read in between. Returns how many `rewrite` says it handled.
pub fn reencrypt(data_dir: &Path, mut rewrite: impl FnMut(&Path) -> bool) -> usize {
    let _store = lock();
    copies(data_dir).iter().filter(|copy| rewrite(copy)).count()
}

/// The copies the history keeps; called with the lock held.
fn copies(data_dir: &Path) -> Vec<PathBuf> {
    let Ok(read) = std::fs::read_dir(dir(data_dir)) else {
        return Vec::new();
    };
    let mut copies: Vec<PathBuf> = read
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "kdbx")
                && path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .is_some_and(is_id)
        })
        .collect();
    copies.sort();
    copies
}

/// Marks the `parts` of the record `id` done at `at` (those it has, not
/// marked yet), and the record undone once no part is left to undo, even
/// when nothing was written. Something `wrote` with no part done leaves it
/// undone in part. The record as it is then; it is rewritten in this
/// version's format, so an older one doesn't read past its parts.
pub fn mark_undone(
    data_dir: &Path,
    key: &[u8; 32],
    id: &str,
    at: &str,
    parts: Parts,
    wrote: bool,
) -> Result<SyncRecord> {
    let _store = lock();
    let mut record = load_locked(data_dir, key, id)?;
    if record.undone.is_some() {
        return Ok(record);
    }
    let (hosts, keys, vault) = (
        !record.hosts.is_empty(),
        !record.keys.is_empty(),
        !record.vault.is_empty(),
    );
    let done = &mut record.undone_parts;
    let mut settled = false;
    for (slot, has, on) in [
        (&mut done.hosts, hosts, parts.hosts),
        (&mut done.keys, keys, parts.keys),
        (&mut done.vault, vault, parts.vault),
    ] {
        if has && on && slot.is_none() {
            *slot = Some(at.to_owned());
            settled = true;
        }
    }
    if !record.undoable() {
        record.undone = Some(at.to_owned());
    } else if settled || wrote {
        record.undone_parts.last = Some(at.to_owned());
    } else {
        return Ok(record);
    }
    record.format = FORMAT;
    fsutil::atomic_write(&record_path(data_dir, id), &seal(key, &record)?, 0o600)?;
    Ok(record)
}

/// Removes the record `id` and its copy.
pub fn remove(data_dir: &Path, id: &str) {
    let _store = lock();
    remove_locked(data_dir, id);
}

fn remove_locked(data_dir: &Path, id: &str) {
    if !is_id(id) {
        return;
    }
    let _ = std::fs::remove_file(record_path(data_dir, id));
    let _ = std::fs::remove_file(copy_path(data_dir, id));
}

/// Removes the whole history, copies included, and the undone server keys:
/// for the vault removed from this device.
pub fn remove_all(data_dir: &Path) {
    let _store = lock();
    let _ = std::fs::remove_dir_all(dir(data_dir));
    let _ = std::fs::remove_file(data_dir.join("sync").join(UNDONE_KEYS));
}

/// The record files by id.
fn files(data_dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(read) = std::fs::read_dir(dir(data_dir)) else {
        return Vec::new();
    };
    read.filter_map(|entry| {
        let path = entry.ok()?.path();
        let id = path
            .file_name()?
            .to_str()?
            .strip_suffix(".json")?
            .to_owned();
        is_id(&id).then_some((id, path))
    })
    .collect()
}

/// Forgets what is past keeping: records older than [`fsutil::KEPT_DAYS`]
/// (by their time, or the file's for one that doesn't read) and past
/// [`KEPT_RECORDS`], each with its copy; copies past [`MAX_COPIES`],
/// whose records stay (Undo then puts back all but the vault's changes
/// and removals: [`VaultUndoOff::NoCopy`]); and every copy whose record is
/// missing or doesn't verify. Records that don't verify count apart, so
/// planted ones can't push out real ones.
///
/// Copies thin by day: the day whose copies take the most bytes gives up
/// its oldest first, while it has more than one, so a busy day thins
/// itself instead of pushing out the days before it; when each day has
/// one, the oldest day's goes.
pub fn prune(data_dir: &Path, key: &[u8; 32], now: OffsetDateTime) {
    let _store = lock();
    prune_within(data_dir, key, now, KEPT_RECORDS, MAX_COPIES);
}

/// [`prune`] with other bounds than the history's, for tests; the caller
/// holds the [`lock`].
fn prune_within(
    data_dir: &Path,
    key: &[u8; 32],
    now: OffsetDateTime,
    max_records: usize,
    max_copies: u64,
) {
    let oldest = now - time::Duration::days(fsutil::KEPT_DAYS);
    // Each record: its id, when, and whether its copy may stay.
    let mut records: Vec<(String, OffsetDateTime, bool)> = files(data_dir)
        .into_iter()
        .map(|(id, path)| {
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .map_or(now, OffsetDateTime::from);
            match open(key, &path) {
                Opened::Record(record) if record.id == id => {
                    let at = OffsetDateTime::parse(&record.at, &Rfc3339).unwrap_or(modified);
                    (id, at, true)
                }
                Opened::Later => (id, modified, true),
                _ => (id, modified, false),
            }
        })
        .collect();
    // Newest first, those that verify and those that don't each up to
    // the limit.
    records.sort_by(|a, b| b.0.cmp(&a.0));
    let mut kept: Vec<(String, OffsetDateTime, bool)> = Vec::new();
    let (mut good, mut bad) = (0, 0);
    for (id, at, verified) in records {
        let count = if verified { &mut good } else { &mut bad };
        if at < oldest || *count >= max_records {
            remove_locked(data_dir, &id);
        } else {
            *count += 1;
            kept.push((id, at, verified));
        }
    }
    thin_copies(data_dir, &kept, max_copies);
    let keep: BTreeSet<&str> = kept
        .iter()
        .filter(|(_, _, verified)| *verified)
        .map(|(id, _, _)| id.as_str())
        .collect();
    for path in copies(data_dir) {
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if !keep.contains(id) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Removes copies of the `kept` records (by id, when, whether it verifies)
/// until those left take at most `max_copies` bytes, as [`prune`] says;
/// the records stay.
fn thin_copies(data_dir: &Path, kept: &[(String, OffsetDateTime, bool)], max_copies: u64) {
    let size = |id: &str| std::fs::metadata(copy_path(data_dir, id)).map_or(0, |meta| meta.len());
    // Each copy: its day, its record's id (which sorts by time), its bytes.
    let mut copies: Vec<(time::Date, &str, u64)> = kept
        .iter()
        .filter(|(_, _, verified)| *verified)
        .map(|(id, at, _)| (at.date(), id.as_str(), size(id)))
        .filter(|(_, _, bytes)| *bytes > 0)
        .collect();
    let mut total = copies
        .iter()
        .map(|(_, _, bytes)| *bytes)
        .fold(0, u64::saturating_add);
    while total > max_copies && !copies.is_empty() {
        let mut days: BTreeMap<time::Date, (u64, usize)> = BTreeMap::new();
        for (day, _, bytes) in &copies {
            let (sum, count) = days.entry(*day).or_default();
            *sum = sum.saturating_add(*bytes);
            *count += 1;
        }
        // The busiest day with more than one copy, the earlier of two alike;
        // else the oldest day.
        let day = days
            .iter()
            .filter(|(_, (_, count))| *count > 1)
            .max_by(|a, b| a.1.0.cmp(&b.1.0).then(b.0.cmp(a.0)))
            .or_else(|| days.iter().next())
            .map(|(day, _)| *day);
        let Some(oldest) = copies
            .iter()
            .enumerate()
            .filter(|(_, (of, _, _))| Some(*of) == day)
            .min_by(|a, b| a.1.1.cmp(b.1.1))
            .map(|(i, _)| i)
        else {
            break;
        };
        let (_, id, bytes) = copies.swap_remove(oldest);
        // Best effort: one that can't be removed still counts as gone, so
        // the loop ends.
        let _ = std::fs::remove_file(copy_path(data_dir, id));
        total = total.saturating_sub(bytes);
    }
}

/// The server keys undone here: a sync doesn't add them again. None when
/// the file isn't there, is too large or doesn't read: it only ever holds a
/// key back, so nothing is lost by reading it as empty, and nothing needs
/// sealing (`docs/sync-history.md`).
pub fn undone_keys(data_dir: &Path) -> Vec<ServerKey> {
    let _store = lock();
    undone_keys_locked(data_dir)
}

fn undone_keys_locked(data_dir: &Path) -> Vec<ServerKey> {
    let path = data_dir.join("sync").join(UNDONE_KEYS);
    fsutil::read_limited(&path, MAX_UNDONE_KEYS)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_undone_keys(data_dir: &Path, keys: &[ServerKey]) -> Result<()> {
    let sync = data_dir.join("sync");
    fsutil::ensure_private_dir(&sync)?;
    let json = serde_json::to_vec(keys).map_err(|e| Error::Parse(e.to_string()))?;
    fsutil::atomic_write(&sync.join(UNDONE_KEYS), &json, 0o600)
}

/// Remembers `keys` as undone here; the [`KEPT_UNDONE_KEYS`] newest stay.
pub fn note_undone_keys(data_dir: &Path, keys: &[ServerKey]) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let _store = lock();
    let mut all = undone_keys_locked(data_dir);
    all.retain(|key| !keys.contains(key));
    all.extend(keys.iter().cloned());
    let excess = all.len().saturating_sub(KEPT_UNDONE_KEYS);
    all.drain(..excess);
    save_undone_keys(data_dir, &all)
}

/// The server keys undone here, less those `known` trusts again (the user
/// accepted one when `ssh` asked): those are theirs again, and forgotten.
pub fn settle_undone_keys(data_dir: &Path, known: &KnownHosts) -> Vec<ServerKey> {
    let _store = lock();
    let mut all = undone_keys_locked(data_dir);
    let before = all.len();
    all.retain(|key| !key.is_in(known));
    if all.len() != before {
        // Best effort: unkept, a key accepted by hand stays held back.
        let _ = save_undone_keys(data_dir, &all);
    }
    all
}

/// What later syncs touched again of what a record's sync touched: those
/// items are the user's choice in its Undo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Later {
    /// Hosts, by id.
    pub hosts: BTreeSet<String>,
    /// The vault's entries and groups, by id.
    pub vault: BTreeSet<String>,
}

/// What the records in `listed` newer than `record` touched. One that
/// doesn't read says nothing.
pub fn touched_later(listed: &[Listed], record: &SyncRecord) -> Later {
    let mut later = Later::default();
    for newer in listed {
        if let Listed::Record(newer) = newer
            && newer.id > record.id
        {
            later
                .hosts
                .extend(newer.hosts.iter().map(|host| host.id.clone()));
            later
                .vault
                .extend(newer.vault.iter().map(|item| item.id.clone()));
        }
    }
    later
}

/// What undoing the hosts of `record` would do to `config` now: the sync's
/// three-way merge again, against how it left them, with the blocks from
/// before it as the other side. What nobody changed since goes back, what
/// changed since in other options is merged, and the rest is a conflict
/// for the user: so is a host a `later` sync touched, and one the sync
/// added that has options of this computer's own now. A deleted host comes
/// back whole, this computer's own options included. Nothing once its hosts
/// were undone.
pub fn undo_hosts(record: &SyncRecord, config: &SshConfig, later: &BTreeSet<String>) -> Plan {
    if record.hosts_undone() {
        return Plan::default();
    }
    // Nothing hashed here is kept: any key does.
    let hasher = Hasher::new(Zeroizing::new([0; 32]));
    let base = Base {
        items: record
            .hosts
            .iter()
            .filter_map(|host| Some((host.id.clone(), hasher.snapshot(host.after.as_ref()?))))
            .collect(),
    };
    let ids: BTreeSet<&str> = record.hosts.iter().map(|host| host.id.as_str()).collect();
    let mine: Vec<Item> = hosts::portable(config)
        .into_iter()
        .filter(|item| ids.contains(item.id.as_str()))
        .collect();
    let theirs: Vec<Item> = record
        .hosts
        .iter()
        .filter_map(|host| host.before.as_ref().map(hosts::without_local))
        .collect();
    let whole: BTreeMap<&str, &Item> = record
        .hosts
        .iter()
        .filter(|host| host.op == TouchOp::Removed)
        .filter_map(|host| Some((host.id.as_str(), host.before.as_ref()?)))
        .collect();
    // Asked even where it would merge: touched by a later sync, or added
    // by this one and given options of this computer's own since.
    let ask: BTreeSet<&str> = record
        .hosts
        .iter()
        .filter(|host| {
            later.contains(&host.id)
                || (host.op == TouchOp::Added
                    && hosts::whole(config, &host.id)
                        .is_some_and(|now| now != hosts::without_local(&now)))
        })
        .map(|host| host.id.as_str())
        .collect();
    let mut plan = plan(&base, &hasher, &mine, &theirs);
    let (asked, changes): (Vec<Change>, Vec<Change>) = std::mem::take(&mut plan.changes)
        .into_iter()
        .partition(|change| ask.contains(change.id()));
    plan.changes = changes;
    for change in asked {
        let id = change.id().to_owned();
        let (theirs, mine) = match change {
            // Undo would delete the block whole, this computer's own
            // options with it: shown whole.
            Change::Delete(_) => (None, hosts::whole(config, &id)),
            // The rest keeps them: shown as the merge compares it.
            Change::Add(_) | Change::Update(_) => (
                theirs.iter().find(|item| item.id == id).cloned(),
                mine.iter().find(|item| item.id == id).cloned(),
            ),
        };
        plan.conflicts.push(Conflict { id, mine, theirs });
    }
    for change in &mut plan.changes {
        if let Change::Add(item) = change
            && let Some(before) = whole.get(item.id.as_str())
        {
            *item = (*before).clone();
        }
    }
    for conflict in &mut plan.conflicts {
        if conflict.mine.is_none()
            && let Some(before) = whole.get(conflict.id.as_str())
        {
            conflict.theirs = Some((*before).clone());
        }
    }
    plan
}

/// The server keys `record` added that `known` still trusts: what its Undo
/// takes out (and notes as undone, [`note_undone_keys`]).
pub fn undo_keys(record: &SyncRecord, known: &KnownHosts) -> Vec<ServerKey> {
    if record.keys_undone() {
        return Vec::new();
    }
    record
        .keys
        .iter()
        .filter(|key| {
            // Only the line the sync added: another that trusts the key
            // too (for more hosts, or a pattern) is the user's.
            known.has_key_line(&key.host, key.port, &key.key_type, &key.key)
        })
        .cloned()
        .collect()
}

/// Takes `keys` out of `known`; the lines removed.
pub fn remove_keys(known: &mut KnownHosts, keys: &[ServerKey]) -> usize {
    keys.iter()
        .map(|key| known.remove_key(&key.host, key.port, &key.key_type, &key.key))
        .sum()
}

/// Why the vault's part of a record can't be undone, or only in part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    feature = "ts",
    derive(ts_rs::TS),
    ts(export, export_to = crate::TS_DIR, rename = "SyncUndoVaultOff")
)]
pub enum VaultUndoOff {
    /// The vault's part was undone already: nothing of it is undone again.
    Undone,
    /// The record is of another vault: nothing of it is undone.
    OtherVault,
    /// Its copy is gone or doesn't open: what the sync changed or removed
    /// stays; what it added can still go.
    NoCopy,
}

/// The vault's part of undoing `record` ([`Vault::undo_plan`]): its copy
/// opened, when it has one and it opens, and the plan; and why it can't be
/// undone, or only in part. The items in `later` (touched by a later sync,
/// [`touched_later`]) are the user's choice.
pub fn vault_undo(
    vault: &Vault,
    record: &SyncRecord,
    copy: Option<&[u8]>,
    later: &BTreeSet<String>,
    hasher: &Hasher,
) -> (Option<PeerVault>, VaultUndoPlan, Option<VaultUndoOff>) {
    if record.vault.is_empty() {
        return (None, VaultUndoPlan::default(), None);
    }
    let off = if record.vault_undone() {
        Some(VaultUndoOff::Undone)
    } else if record.vault_root.as_deref() != Some(vault.sync_root().as_str()) {
        Some(VaultUndoOff::OtherVault)
    } else {
        None
    };
    if off.is_some() {
        return (None, VaultUndoPlan::default(), off);
    }
    let needs_copy = record.vault.iter().any(|item| item.op != TouchOp::Added);
    let peer = copy.and_then(|bytes| vault.open_undo_copy(bytes).ok());
    let off = (needs_copy && peer.is_none()).then_some(VaultUndoOff::NoCopy);
    let undo = UndoOf {
        record: &record.id,
        touched: &record.vault,
        later,
    };
    let plan = vault.undo_plan(peer.as_ref(), &undo, hasher);
    (peer, plan, off)
}

/// The hosts `config` holds now that `before` and `after` differ in: what
/// a sync did to them, for its record.
pub fn touched_hosts(before: &SshConfig, after: &SshConfig) -> Vec<HostTouched> {
    let index = |config: &SshConfig| -> BTreeMap<String, Item> {
        hosts::portable(config)
            .into_iter()
            .map(|item| (item.id.clone(), item))
            .collect()
    };
    let (old, new) = (index(before), index(after));
    let ids: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    ids.into_iter()
        .filter_map(|id| {
            let (b, a) = (old.get(id), new.get(id));
            let op = match (b, a) {
                (None, Some(_)) => TouchOp::Added,
                (Some(_), None) => TouchOp::Removed,
                (Some(b), Some(a)) if b != a => TouchOp::Changed,
                _ => return None,
            };
            let fields = match (b, a) {
                (Some(b), Some(a)) => changed_options(b, a),
                _ => Vec::new(),
            };
            Some(HostTouched {
                id: id.clone(),
                op,
                fields,
                before: b.and_then(|_| hosts::whole(before, id)),
                after: a.cloned(),
            })
        })
        .collect()
}

/// The options, in lower case, whose values differ between two versions of
/// a host.
pub(crate) fn changed_options(before: &Item, after: &Item) -> Vec<String> {
    let keys: BTreeSet<String> = before
        .fields
        .iter()
        .chain(&after.fields)
        .map(|field| field.key.to_ascii_lowercase())
        .collect();
    keys.into_iter()
        .filter(|key| before.field(key).map(|f| &f.values) != after.field(key).map(|f| &f.values))
        .collect()
}

pub mod undo;

#[cfg(test)]
mod tests;
