//! The sync history on this phone (`docs/sync-history.md`): the records its
//! syncs kept, one of them opened, and Undo of one, previewed first. The
//! same core calls as a computer's ([`sshkm_core::sync::history::undo`]),
//! by the same rule for when a part is done: the vault's part in the phone's
//! vault, the hosts' and the server keys' in the hosts it carries
//! ([`HostStore`]), each written only if it is as the preview read it.
//!
//! An Undo takes the conversation's turn: no sync while it is worked out or
//! written, and none of it while a sync goes on. The preview is kept with
//! the open vault ([`PhoneVault`]), which drops it when it locks.

use std::collections::{BTreeMap, BTreeSet};

use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::{self, KnownHosts};
use sshkm_core::p2p::conversation::sync::deletes;
use sshkm_core::sync::history::undo::{self, Choices, Ended, Pending, Writers};
use sshkm_core::sync::history::{self, Listed, RecordCounts, Settled, SyncRecord, VaultUndoOff};
use sshkm_core::sync::host_keys::ServerKey;
use sshkm_core::sync::{Change, Hasher, Item, hosts};
use sshkm_core::vault::sync::{
    ChangeOp, ItemKind, Party, TouchOp, Touched, VaultChoices, VaultCounts,
};
use sshkm_core::{ErrorCode, fsutil};
use zeroize::Zeroizing;

use super::sync::{Counts, ThereReport, VaultItemKind, counts, kind};
use super::{PhoneDevice, failed};
use crate::CoreError;
use crate::hosts::HostsWrite;

/// What a sync did to an item here, as its record says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HistoryOp {
    Added,
    /// Changed in the fields it names.
    Changed,
    /// Moved to the recycle bin.
    Binned,
    /// Taken out of the recycle bin.
    Unbinned,
    /// Deleted for good.
    Removed,
}

/// How a conflict of a sync was settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HistorySettled {
    /// This phone's version kept.
    Mine,
    /// The other device's taken.
    Theirs,
    /// Left for a later sync.
    Later,
    /// The other device's chosen, but put off for this phone's user.
    Waits,
}

/// What a sync changed, here and on the other device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryCounts {
    pub hosts: Counts,
    pub keys_added: u32,
    pub logins: Counts,
    pub environments: Counts,
    pub shared: Counts,
    pub folders: Counts,
    /// Changes put off for this phone's user, and for the other's.
    pub deferred: u32,
    pub deferred_there: u32,
    /// Conflicts left for a later sync.
    pub conflicts: u32,
    /// Devices learned of, by name.
    pub devices_added: Vec<String>,
    /// What the other device said it changed there; `None` when it didn't.
    pub there: Option<ThereReport>,
}

/// A record as the history lists it.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each says one thing of the record, as the list shows it"
)]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncHistoryItem {
    pub id: String,
    /// When: RFC 3339, UTC; for one that can't be read, from its id.
    pub at: String,
    /// The other device's name then; empty for one that can't be read.
    pub peer_name: String,
    /// This phone started it.
    pub initiator: bool,
    /// Nobody started it: an automatic sync, whichever side connected.
    #[uniffi(default = false)]
    pub auto: bool,
    /// It doesn't read or doesn't verify: it can't be opened or undone.
    pub unreadable: bool,
    /// When it was undone, every part of it: RFC 3339, UTC.
    pub undone: Option<String>,
    /// When part of it was undone, while the rest can still be.
    pub undone_in_part: Option<String>,
    /// Undo has something to put back here, of a part not undone yet.
    pub undoable: bool,
    /// What it changed; `None` for one that can't be read.
    pub counts: Option<HistoryCounts>,
}

/// A host a sync added, changed or deleted here.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryHost {
    pub id: String,
    pub op: HistoryOp,
    /// The options that changed, in lower case.
    pub fields: Vec<String>,
}

/// A server key a sync added, or one Undo takes out.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryKey {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    /// `SHA256:…`, as `ssh` shows it; empty if the key doesn't decode.
    pub fingerprint: String,
}

/// One of the vault's items a sync touched here, or one Undo can't put
/// back.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryVaultItem {
    pub id: String,
    pub kind: VaultItemKind,
    pub op: HistoryOp,
    /// The fields that changed, named as a sync compares them.
    pub fields: Vec<String>,
    /// Its title, from the vault or from the copy kept of it; empty when
    /// neither has it.
    pub label: String,
}

/// A conflict of a sync, and how it was settled.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryConflict {
    pub id: String,
    /// What the vault item is; `None` for a host.
    pub kind: Option<VaultItemKind>,
    /// A vault item's title; empty for a host (its id names it).
    pub label: String,
    /// This phone deleted it, and the other device did.
    pub deleted_here: bool,
    pub deleted_there: bool,
    pub fields: Vec<String>,
    pub settled: HistorySettled,
}

/// One record opened: what the sync did here, item by item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncHistoryRecord {
    pub item: SyncHistoryItem,
    pub hosts: Vec<HistoryHost>,
    pub keys: Vec<HistoryKey>,
    pub items: Vec<HistoryVaultItem>,
    pub conflicts: Vec<HistoryConflict>,
}

/// What Undo does to an item without asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UndoOp {
    /// Puts it back.
    Add,
    /// Changes it back.
    Update,
    /// Deletes it: a host, a folder; an entry goes to the recycle bin.
    Delete,
}

/// A host Undo changes without asking.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UndoHost {
    pub id: String,
    pub op: UndoOp,
}

/// One of the vault's items Undo changes without asking.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UndoVaultItem {
    pub id: String,
    pub kind: VaultItemKind,
    pub label: String,
    pub op: UndoOp,
    /// It goes to the recycle bin (or leaves the vault, a folder).
    pub removal: bool,
    /// It comes out of the recycle bin.
    pub from_bin: bool,
}

/// A host changed since the sync: the user's choice. `now` and `before`
/// are its options as lines (`HostName 10.0.0.2`); `None` when it isn't
/// there.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UndoHostConflict {
    pub id: String,
    pub now: Option<Vec<String>>,
    pub before: Option<Vec<String>>,
}

/// One of the vault's items changed since the sync: the user's choice.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UndoVaultConflict {
    pub id: String,
    pub kind: VaultItemKind,
    pub label: String,
    /// It was deleted since the sync, and it isn't there before it.
    pub deleted_now: bool,
    pub deleted_before: bool,
    /// The fields that differ.
    pub fields: Vec<String>,
}

/// Why the vault's part of a record can't be undone, or only in part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UndoVaultOff {
    /// Undone already.
    Undone,
    /// The record is of another vault: it stays to undo, for when that
    /// vault is open again.
    OtherVault,
    /// Its copy is gone or doesn't open (a new recovery key on a computer
    /// since): what the sync changed or removed stays; what it added goes.
    NoCopy,
}

/// An entry that comes back under a new id, and where.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UndoReturn {
    /// Its id before, as the preview names it.
    pub id: String,
    /// The projects it goes back into, by name.
    pub projects: Vec<String>,
    /// The projects that held it and were removed since.
    pub lost: Vec<String>,
}

/// What undoing a record would do here, for the user to look at first.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UndoPreview {
    pub id: String,
    pub at: String,
    pub peer_name: String,
    pub hosts: Vec<UndoHost>,
    /// Server keys taken out.
    pub keys: Vec<HistoryKey>,
    pub vault: Vec<UndoVaultItem>,
    pub host_conflicts: Vec<UndoHostConflict>,
    pub vault_conflicts: Vec<UndoVaultConflict>,
    /// The vault's items whose earlier version isn't kept: they stay.
    pub unavailable: Vec<HistoryVaultItem>,
    pub vault_off: Option<UndoVaultOff>,
    pub returns: Vec<UndoReturn>,
    /// Nothing was left to undo here, so the record was marked undone.
    pub settled: bool,
}

/// The conflicts of a preview the user puts back as before the sync, by
/// id; the rest stay as they are now.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct UndoChoices {
    pub hosts: Vec<String>,
    pub vault: Vec<String>,
}

/// An entry back in Personal, not in a project that held it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UndoNotBack {
    pub item: String,
    pub project: String,
}

/// What an Undo did.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a note of its own on the result"
)]
pub struct UndoResult {
    /// Hosts put back, changed back and deleted.
    pub hosts: Counts,
    pub keys_removed: u32,
    pub logins: Counts,
    pub environments: Counts,
    pub shared: Counts,
    pub folders: Counts,
    /// The vault's items left alone because they changed after the
    /// preview, by title.
    pub skipped: Vec<String>,
    /// The vault's items that couldn't be put back, by title.
    pub failed: Vec<String>,
    /// Folders kept because something is in them, and shared values kept
    /// because an entry still uses them.
    pub kept: u32,
    pub not_back: Vec<UndoNotBack>,
    /// The hosts changed after the preview, or couldn't be written.
    pub hosts_left: bool,
    /// The same for the server keys.
    pub keys_left: bool,
    /// The vault's part couldn't be made or saved: none of its items were
    /// undone.
    pub vault_left: bool,
    /// Something of the record is left to undo after this Undo: "Partly
    /// undone", as its list says.
    pub partly: bool,
}

#[uniffi::export]
impl PhoneDevice {
    /// The records of this phone's syncs, newest first.
    pub fn sync_history(&self) -> Vec<SyncHistoryItem> {
        history::list(&self.folder, &self.history_key())
            .iter()
            .map(item_of)
            .collect()
    }

    /// The record `id`, its vault items named from the vault or the copy.
    pub fn sync_history_record(&self, id: &str) -> Result<SyncHistoryRecord, CoreError> {
        let record = history::load(&self.folder, &self.history_key(), id)?;
        let ids = undo::named_ids(&record);
        let labels = if ids.is_empty() {
            BTreeMap::new()
        } else {
            let hasher = self.vault_hasher();
            let copy = history::read_copy(&self.folder, &record);
            self.vault.read(|vault| {
                let copy = copy.and_then(|bytes| vault.open_undo_copy(bytes.as_slice()).ok());
                Ok(vault.history_labels(copy.as_ref(), &record.vault, &ids, &hasher))
            })?
        };
        Ok(record_of(&record, &labels))
    }

    /// What undoing the record `id` would do now; kept for [`Self::undo`]
    /// until the vault locks. A record with nothing left is marked undone
    /// here (`settled`).
    pub fn undo_preview(&self, id: &str) -> Result<UndoPreview, CoreError> {
        let _turn = self.turn().ok_or_else(busy)?;
        // A lock or the screen closed meanwhile: this preview isn't kept.
        let session = self.vault.undo_session();
        let key = self.history_key();
        let hasher = self.vault_hasher();
        let listed = history::list(&self.folder, &key);
        let record = listed
            .iter()
            .find_map(|listed| match listed {
                Listed::Record(record) if record.id == id => Some(record.as_ref().clone()),
                _ => None,
            })
            .ok_or_else(|| failed(ErrorCode::NotFound, "that sync isn't in the history"))?;
        if record.undone.is_some() {
            return Err(undone_already());
        }
        let later = history::touched_later(&listed, &record);
        let carried = self.hosts.read()?;
        let config = SshConfig::parse(&carried.config);
        let known = KnownHosts::parse(&carried.known_hosts);
        let copy = history::read_copy(&self.folder, &record);
        let (pending, labels) = self.vault.work(|vault| {
            let copy = copy.as_deref().map(Vec::as_slice);
            undo::preview(vault, &record, &later, &config, &known, copy, &hasher)
        })?;
        let mut preview = preview_of(&record, &pending, &labels);
        // Nothing left to write or to choose: as Undo would, the record is
        // marked undone, so it doesn't stay to undo with nothing to do.
        if pending.nothing_left() {
            preview.settled =
                undo::settle(&self.folder, &key, &record.id).unwrap_or_else(|error| {
                    log::warn!(
                        "sync history: a record with nothing left wasn't marked undone: {error}"
                    );
                    false
                });
            if preview.settled {
                return Ok(preview);
            }
        }
        self.vault.keep_undo(pending, session)?;
        Ok(preview)
    }

    /// Drops the preview kept, when the user leaves it.
    pub fn undo_close(&self) {
        self.vault.drop_undo();
    }

    /// Undoes the record `id` as its preview showed, with the conflicts in
    /// `choices` put back as before the sync.
    // UniFFI hands arguments over as owned values.
    #[allow(clippy::needless_pass_by_value)]
    pub fn undo(&self, id: &str, choices: UndoChoices) -> Result<UndoResult, CoreError> {
        let _turn = self.turn().ok_or_else(busy)?;
        let pending = self
            .vault
            .take_undo(id)
            .ok_or_else(|| failed(ErrorCode::Conflict, "look at what Undo does again"))?;
        let key = self.history_key();
        let hasher = self.vault_hasher();
        let record = history::load(&self.folder, &key, id)?;
        if record.undone.is_some() {
            return Err(undone_already());
        }
        let mut result = UndoResult::default();
        let ran = undo::run(
            &self.folder,
            &key,
            &pending,
            Choices {
                hosts: &choices.hosts,
                vault: &choices.vault,
            },
            // What failed is said in the result (`vaultLeft`, `hostsLeft`,
            // `keysLeft`) and logged, as on a computer.
            Writers {
                vault: |put_back: &BTreeSet<String>| {
                    self.undo_vault(&pending, &record.vault, put_back, &hasher, &mut result)
                        .map_err(|error| {
                            log::warn!(
                                "sync history: an Undo's vault part wasn't written: {error}"
                            );
                        })
                        .ok()
                },
                config: |changes: &[Change]| {
                    self.undo_hosts(&pending, changes)
                        .map_err(|error| {
                            log::warn!("sync history: an Undo's hosts weren't written: {error}");
                        })
                        .is_ok()
                },
                known: |keys: &[ServerKey]| {
                    self.undo_keys(&pending, keys)
                        .map_err(|error| {
                            log::warn!(
                                "sync history: an Undo's server keys weren't taken out: {error}"
                            );
                        })
                        .ok()
                },
            },
        );
        if let Some(error) = &ran.unmarked {
            log::warn!("sync history: an Undo wasn't marked on its record: {error}");
        }
        result.hosts = counts(ran.hosts);
        result.keys_removed = ran.keys_removed;
        result.hosts_left = ran.hosts_left;
        result.keys_left = ran.keys_left;
        result.vault_left = ran.vault_left;
        result.partly = ran.partly;
        Ok(result)
    }
}

impl PhoneDevice {
    /// The key records are sealed with on this phone.
    fn history_key(&self) -> Zeroizing<[u8; 32]> {
        self.identity.derive_key(history::HISTORY_LABEL)
    }

    fn vault_hasher(&self) -> Hasher {
        Hasher::new(
            self.identity
                .derive_key(sshkm_core::p2p::conversation::store::VAULT_BASE_LABEL),
        )
    }

    /// The vault's part of an Undo, made and saved as one change (nothing
    /// of it stays when the save fails), after a kept backup when it moves
    /// entries to the recycle bin or deletes folders.
    fn undo_vault(
        &self,
        pending: &Pending,
        touched: &[Touched],
        put_back: &BTreeSet<String>,
        hasher: &Hasher,
        result: &mut UndoResult,
    ) -> Result<Ended, CoreError> {
        // Nothing to write: what changed since kept by the user's choice,
        // or nothing at all.
        if !pending.vault_writes(put_back) {
            return Ok(Ended::DONE);
        }
        let plan = &pending.vault;
        let choices = VaultChoices {
            make: plan.plan.changes.iter().map(|c| c.id.clone()).collect(),
            theirs: put_back.clone(),
            kept: BTreeSet::new(),
        };
        if deletes(&plan.plan, &choices) {
            let (database, backups) = self.vault.files();
            fsutil::keep_backup(database, backups)?;
        }
        let copy = pending.copy.as_deref();
        let (undone, labels) = self.vault.change_when(|vault| {
            let undone = vault.undo_sync(copy, plan, hasher, put_back)?;
            let ids: Vec<&str> = undone
                .skipped
                .iter()
                .chain(&undone.failed)
                .map(String::as_str)
                .chain(undone.not_back.iter().map(|(id, _)| id.as_str()))
                .collect();
            let labels = vault.history_labels(copy, touched, &ids, hasher);
            let changed = undone.changed();
            Ok(((undone, labels), changed))
        })?;
        let named = |id: &String| labels.get(id).cloned().unwrap_or_else(|| id.clone());
        let VaultCounts {
            logins,
            environments,
            shared,
            folders,
        } = undone.counts;
        result.logins = counts(logins);
        result.environments = counts(environments);
        result.shared = counts(shared);
        result.folders = counts(folders);
        result.skipped = undone.skipped.iter().map(named).collect();
        result.failed = undone.failed.iter().map(named).collect();
        result.kept = undone.kept;
        result.not_back = undone
            .not_back
            .iter()
            .map(|(id, project)| UndoNotBack {
                item: named(id),
                project: project.clone(),
            })
            .collect();
        Ok(Ended::of_vault(&undone))
    }

    /// The hosts' part of an Undo, written to the carried hosts if they are
    /// as the preview read them; a kept backup first when a host goes.
    fn undo_hosts(&self, pending: &Pending, changes: &[Change]) -> Result<(), CoreError> {
        let carried = self.hosts.read()?;
        let mut config = SshConfig::parse(&carried.config);
        for change in changes {
            hosts::apply(&mut config, change)?;
        }
        self.hosts.replace(&HostsWrite {
            config: Some(config.to_string()),
            config_revision: pending.config_revision.clone(),
            known_hosts: None,
            known_revision: String::new(),
            keep_config_backup: changes
                .iter()
                .any(|change| matches!(change, Change::Delete(_))),
            keep_known_backup: false,
            auto: false,
        })?;
        Ok(())
    }

    /// Takes the record's server keys out of the carried ones, if they are
    /// as the preview read them, after a kept backup; notes them undone so
    /// no sync adds them here again. The lines taken out.
    fn undo_keys(&self, pending: &Pending, keys: &[ServerKey]) -> Result<u32, CoreError> {
        let carried = self.hosts.read()?;
        if carried.known_revision() != pending.known_revision {
            return Err(failed(
                ErrorCode::Conflict,
                "the server keys changed after the preview",
            ));
        }
        let mut known = KnownHosts::parse(&carried.known_hosts);
        let removed = history::remove_keys(&mut known, keys);
        if removed > 0 {
            self.hosts.replace(&HostsWrite {
                config: None,
                config_revision: String::new(),
                known_hosts: Some(known.to_string()),
                known_revision: pending.known_revision.clone(),
                keep_config_backup: false,
                keep_known_backup: true,
                auto: false,
            })?;
        }
        // The lines are out: a note that wasn't written lets a later sync
        // add them back, which it says.
        if let Err(error) = history::note_undone_keys(&self.folder, keys) {
            log::warn!("sync history: undone server keys weren't noted: {error}");
        }
        Ok(u32::try_from(removed).unwrap_or(u32::MAX))
    }
}

/// Refused: a sync or another Undo goes on.
fn busy() -> CoreError {
    failed(ErrorCode::Busy, "a sync or an Undo is under way")
}

/// Refused: the record was undone, every part of it.
fn undone_already() -> CoreError {
    failed(ErrorCode::AlreadyExists, "that sync was undone already")
}

fn op_of(op: TouchOp) -> HistoryOp {
    match op {
        TouchOp::Added => HistoryOp::Added,
        TouchOp::Changed => HistoryOp::Changed,
        TouchOp::Binned => HistoryOp::Binned,
        TouchOp::Unbinned => HistoryOp::Unbinned,
        TouchOp::Removed => HistoryOp::Removed,
    }
}

fn undo_op(op: ChangeOp) -> UndoOp {
    match op {
        ChangeOp::Add => UndoOp::Add,
        ChangeOp::Update => UndoOp::Update,
        ChangeOp::Delete => UndoOp::Delete,
    }
}

fn kind_of(item: ItemKind) -> VaultItemKind {
    kind(item)
}

fn counts_of(counts: &RecordCounts) -> HistoryCounts {
    HistoryCounts {
        hosts: self::counts(counts.hosts),
        keys_added: counts.keys_added,
        logins: self::counts(counts.vault.logins),
        environments: self::counts(counts.vault.environments),
        shared: self::counts(counts.vault.shared),
        folders: self::counts(counts.vault.folders),
        deferred: counts.deferred,
        deferred_there: counts.deferred_there,
        conflicts: counts.conflicts,
        devices_added: counts.devices_added.clone(),
        there: counts.there.map(|there| ThereReport {
            hosts: self::counts(there.hosts),
            keys_added: there.keys_added,
            logins: self::counts(there.vault.logins),
            environments: self::counts(there.vault.environments),
            shared: self::counts(there.vault.shared),
            folders: self::counts(there.vault.folders),
        }),
    }
}

fn item_of(listed: &Listed) -> SyncHistoryItem {
    match listed {
        Listed::Record(record) => SyncHistoryItem {
            id: record.id.clone(),
            at: record.at.clone(),
            peer_name: record.peer_name.clone(),
            initiator: record.initiator,
            auto: record.auto,
            unreadable: false,
            undone: record.undone.clone(),
            undone_in_part: record.undone_in_part().map(str::to_owned),
            undoable: record.undoable(),
            counts: Some(counts_of(&record.counts)),
        },
        Listed::Unreadable { id } => SyncHistoryItem {
            id: id.clone(),
            at: undo::kept_at(id),
            peer_name: String::new(),
            initiator: false,
            auto: false,
            unreadable: true,
            undone: None,
            undone_in_part: None,
            undoable: false,
            counts: None,
        },
    }
}

fn key_of(key: &ServerKey) -> HistoryKey {
    HistoryKey {
        host: key.host.clone(),
        port: key.port,
        key_type: key.key_type.clone(),
        fingerprint: known_hosts::fingerprint(&key.key).unwrap_or_default(),
    }
}

fn settled_of(settled: Settled) -> HistorySettled {
    match settled {
        Settled::Mine => HistorySettled::Mine,
        Settled::Theirs => HistorySettled::Theirs,
        Settled::Later => HistorySettled::Later,
        Settled::Waits => HistorySettled::Waits,
    }
}

fn record_of(record: &SyncRecord, labels: &BTreeMap<String, String>) -> SyncHistoryRecord {
    let label = |id: &str| labels.get(id).cloned().unwrap_or_default();
    SyncHistoryRecord {
        item: item_of(&Listed::Record(Box::new(record.clone()))),
        hosts: record
            .hosts
            .iter()
            .map(|host| HistoryHost {
                id: host.id.clone(),
                op: op_of(host.op),
                fields: host.fields.clone(),
            })
            .collect(),
        keys: record.keys.iter().map(key_of).collect(),
        items: record
            .vault
            .iter()
            .map(|item| HistoryVaultItem {
                id: item.id.clone(),
                kind: kind_of(item.kind),
                op: op_of(item.op),
                fields: field_names(&item.fields),
                label: label(&item.id),
            })
            .collect(),
        conflicts: record
            .conflicts
            .iter()
            .map(|conflict| HistoryConflict {
                id: conflict.id.clone(),
                kind: conflict.kind.map(kind_of),
                label: conflict
                    .kind
                    .map(|_| label(&conflict.id))
                    .unwrap_or_default(),
                deleted_here: conflict.here == Party::Deleted,
                deleted_there: conflict.there == Party::Deleted,
                fields: field_names(&conflict.fields),
                settled: settled_of(conflict.settled),
            })
            .collect(),
    }
}

/// A vault item's fields as the sync review names them, each once: `Password`, `API_KEY`.
fn field_names(fields: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::with_capacity(fields.len());
    for name in fields.iter().map(|field| super::sync::field_name(field)) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// A host's options as lines: `HostName 10.0.0.2`.
fn lines_of(item: &Item) -> Vec<String> {
    item.fields
        .iter()
        .map(|field| format!("{} {}", field.key, field.values.join(" ")))
        .collect()
}

fn preview_of(
    record: &SyncRecord,
    pending: &Pending,
    labels: &BTreeMap<String, String>,
) -> UndoPreview {
    let plan = &pending.vault;
    UndoPreview {
        id: record.id.clone(),
        at: record.at.clone(),
        peer_name: record.peer_name.clone(),
        hosts: pending
            .hosts
            .changes
            .iter()
            .map(|change| UndoHost {
                id: change.id().to_owned(),
                op: match change {
                    Change::Add(_) => UndoOp::Add,
                    Change::Update(_) => UndoOp::Update,
                    Change::Delete(_) => UndoOp::Delete,
                },
            })
            .collect(),
        keys: pending.keys.iter().map(key_of).collect(),
        vault: plan
            .plan
            .changes
            .iter()
            .map(|change| UndoVaultItem {
                id: change.id.clone(),
                kind: kind_of(change.kind),
                label: change.label.clone(),
                op: undo_op(change.op),
                removal: change.removal,
                from_bin: change.from_bin,
            })
            .collect(),
        host_conflicts: pending
            .hosts
            .conflicts
            .iter()
            .map(|conflict| UndoHostConflict {
                id: conflict.id.clone(),
                now: conflict.mine.as_ref().map(lines_of),
                before: conflict.theirs.as_ref().map(lines_of),
            })
            .collect(),
        vault_conflicts: plan
            .plan
            .conflicts
            .iter()
            .map(|conflict| UndoVaultConflict {
                id: conflict.id.clone(),
                kind: kind_of(conflict.kind),
                label: conflict.label.clone(),
                deleted_now: conflict.here == Party::Deleted,
                deleted_before: conflict.there == Party::Deleted,
                fields: field_names(&conflict.fields),
            })
            .collect(),
        unavailable: record
            .vault
            .iter()
            .filter(|item| plan.unavailable.contains(&item.id))
            .map(|item| HistoryVaultItem {
                id: item.id.clone(),
                kind: kind_of(item.kind),
                op: op_of(item.op),
                fields: field_names(&item.fields),
                label: labels.get(&item.id).cloned().unwrap_or_default(),
            })
            .collect(),
        vault_off: pending.vault_off.map(|off| match off {
            VaultUndoOff::Undone => UndoVaultOff::Undone,
            VaultUndoOff::OtherVault => UndoVaultOff::OtherVault,
            VaultUndoOff::NoCopy => UndoVaultOff::NoCopy,
        }),
        returns: plan
            .returns
            .iter()
            .map(|back| UndoReturn {
                id: back.id.clone(),
                projects: back.projects.clone(),
                lost: back.lost.clone(),
            })
            .collect(),
        settled: false,
    }
}
