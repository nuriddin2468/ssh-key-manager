//! The sync history on this computer (`sshkm_core::sync::history`): the
//! records its syncs kept, one of them opened, and Undo of one, previewed
//! first. One Undo at a time, and none while a conversation runs: an Undo
//! holds conversations off ([`Nearby::hold`]) as a new recovery key does.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::{self, KnownHosts};
use sshkm_core::p2p::conversation;
use sshkm_core::sync::history::undo::{self, Choices, Ended, Pending, Writers};
use sshkm_core::sync::history::{self, Listed, RecordCounts, Settled, SyncRecord, VaultUndoOff};
use sshkm_core::sync::host_keys::ServerKey;
use sshkm_core::sync::{Change, Conflict, Hasher, hosts};
use sshkm_core::vault::Vault;
use sshkm_core::vault::sync::{
    ChangeOp, Counts, ItemKind, Party, PeerVault, Return, TouchOp, Touched, VaultChange,
    VaultChoices, VaultConflict, VaultCounts, VaultUndoPlan, VaultUndone,
};
use sshkm_core::{ErrorCode, fsutil};
use tauri::{Emitter, Manager};

use super::{Busy, Nearby, VAULT_BASE_LABEL};
use crate::error::{AppError, AppResult};

/// Tells the UI the history changed: a record kept, or one undone.
pub const HISTORY_EVENT: &str = "sync-history-changed";

/// A record as the history lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncHistoryItem")
)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the record's own flags, as the page shows them"
)]
pub struct HistoryItem {
    pub id: String,
    /// When: RFC 3339, UTC; for one that can't be read, from its id.
    pub at: String,
    /// The other device's name then; empty for one that can't be read.
    pub peer_name: String,
    /// This computer started it.
    pub initiator: bool,
    /// An automatic sync, which nobody started.
    pub auto: bool,
    /// It doesn't read or doesn't verify: it can't be opened or undone.
    pub unreadable: bool,
    /// When it was undone, every part of it: RFC 3339, UTC.
    pub undone: Option<String>,
    /// When part of it was undone, while the rest can still be.
    pub undone_in_part: Option<String>,
    /// Undo has something to put back here, of a part not undone yet.
    pub undoable: bool,
    /// What it changed, here and there; `None` for one that can't be read.
    pub counts: Option<RecordCounts>,
}

/// One record opened: what the sync did here, item by item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncHistoryRecord")
)]
pub struct RecordView {
    #[serde(flatten)]
    #[cfg_attr(test, ts(flatten))]
    pub item: HistoryItem,
    pub hosts: Vec<RecordHost>,
    pub keys: Vec<RecordKey>,
    pub items: Vec<RecordItem>,
    pub conflicts: Vec<RecordConflict>,
}

/// A host a sync added, changed or deleted here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncHistoryHost")
)]
pub struct RecordHost {
    pub id: String,
    pub op: TouchOp,
    /// The options that changed, in lower case.
    pub fields: Vec<String>,
}

/// A server key a sync added to `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncHistoryKey")
)]
pub struct RecordKey {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    /// `SHA256:…`, as `ssh` shows it; empty if the key doesn't decode.
    pub fingerprint: String,
}

/// One of the vault's items a sync touched here, or one Undo can't put
/// back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncHistoryVaultItem")
)]
pub struct RecordItem {
    pub id: String,
    pub kind: ItemKind,
    pub op: TouchOp,
    /// The fields that changed, named as a sync compares them.
    pub fields: Vec<String>,
    /// Its title, from the vault or from the copy kept of it; empty when
    /// neither has it.
    pub label: String,
}

/// A conflict of a sync, and how it was settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncHistoryConflict")
)]
pub struct RecordConflict {
    pub id: String,
    /// What the vault item is; `None` for a host.
    pub kind: Option<ItemKind>,
    /// A vault item's title; empty for a host (its id names it).
    pub label: String,
    pub here: Party,
    pub there: Party,
    pub fields: Vec<String>,
    pub settled: Settled,
}

/// What undoing a record would do here, for the user to look at first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncUndoPreview")
)]
pub struct UndoPreview {
    pub id: String,
    pub at: String,
    pub peer_name: String,
    /// Hosts that go back without asking, and what Undo does to each.
    pub hosts: Vec<UndoHost>,
    /// Server keys taken out of `known_hosts`.
    pub keys: Vec<RecordKey>,
    /// The vault's items that go back without asking.
    pub vault: Vec<VaultChange>,
    /// Hosts changed since the sync: the user's choice. `mine` is now,
    /// `theirs` before the sync.
    pub host_conflicts: Vec<Conflict>,
    /// The vault's items changed since: the user's choice. "Here" is now,
    /// "there" before the sync.
    pub vault_conflicts: Vec<VaultConflict>,
    /// The vault's items whose earlier version isn't kept: they stay.
    pub unavailable: Vec<RecordItem>,
    /// Why the vault's part can't be undone, or only in part.
    pub vault_off: Option<VaultUndoOff>,
    /// Entries that come back under a new id, and their projects.
    pub returns: Vec<Return>,
    /// Nothing was left to undo here, so the record was marked undone.
    pub settled: bool,
}

/// A host Undo changes without asking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncUndoHost")
)]
pub struct UndoHost {
    pub id: String,
    /// Puts it back, changes it back, or deletes it.
    pub op: ChangeOp,
}

/// The conflicts of a preview the user puts back as before the sync; the
/// rest stay as they are now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncUndoChoices")
)]
pub struct UndoChoices {
    pub hosts: Vec<String>,
    pub vault: Vec<String>,
}

/// What an Undo did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncUndone")
)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a note of its own on the result"
)]
pub struct UndoDone {
    /// Hosts put back, changed back and deleted.
    pub hosts: Counts,
    pub keys_removed: u32,
    pub vault: VaultCounts,
    /// The vault's items left alone because they changed after the
    /// preview, by title.
    pub skipped: Vec<String>,
    /// The vault's items that couldn't be put back, by title.
    pub failed: Vec<String>,
    /// Folders kept because something is in them, and shared values kept
    /// because an entry still uses them.
    pub kept: u32,
    /// Projects an entry that came back couldn't go back into.
    pub not_back: Vec<NotBack>,
    /// `~/.ssh/config` changed after the preview, or couldn't be written:
    /// its hosts weren't undone.
    pub hosts_left: bool,
    /// The same for `known_hosts` and the server keys.
    pub keys_left: bool,
    /// The vault's part couldn't be made or saved: none of its items were
    /// undone.
    pub vault_left: bool,
    /// Something of the record is left to undo after this Undo, which
    /// changed or settled part of it: "Partly undone", as its list says.
    pub partly: bool,
}

/// An entry back in Personal, not in a project that held it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    test,
    derive(ts_rs::TS),
    ts(export, export_to = crate::types::BINDINGS, rename = "SyncNotBack")
)]
pub struct NotBack {
    pub item: String,
    pub project: String,
}

impl Nearby {
    /// The key records are sealed with on this computer.
    fn history_key(&self) -> AppResult<zeroize::Zeroizing<[u8; 32]>> {
        Ok(self.identity()?.derive_key(history::HISTORY_LABEL))
    }

    fn vault_key(&self) -> AppResult<Hasher> {
        Ok(Hasher::new(self.identity()?.derive_key(VAULT_BASE_LABEL)))
    }

    /// The records, newest first.
    pub fn history(&self) -> AppResult<Vec<HistoryItem>> {
        let key = self.history_key()?;
        Ok(history::list(&self.data_dir, &key)
            .iter()
            .map(item_of)
            .collect())
    }

    /// The record `id`, its vault items and conflicts named from the vault
    /// or the copy.
    pub fn history_record(&self, id: &str) -> AppResult<RecordView> {
        let key = self.history_key()?;
        let hasher = self.vault_key()?;
        let record = history::load(&self.data_dir, &key, id)?;
        let ids = undo::named_ids(&record);
        let labels = if ids.is_empty() {
            BTreeMap::new()
        } else {
            let copy = history::read_copy(&self.data_dir, &record);
            let (state, app) = (self.state()?, self.app()?);
            state.vault.with(app, |vault| {
                let copy = copy.and_then(|bytes| vault.open_undo_copy(bytes.as_slice()).ok());
                Ok(vault.history_labels(copy.as_ref(), &record.vault, &ids, &hasher))
            })?
        };
        Ok(record_view(&record, &labels))
    }

    /// What undoing the record `id` would do now; kept for [`Self::undo`].
    pub fn undo_preview(&self, id: &str) -> AppResult<UndoPreview> {
        let _hold = self.hold(Busy::Undo)?;
        let key = self.history_key()?;
        let hasher = self.vault_key()?;
        let (state, app) = (self.state()?, self.app()?);
        let listed = history::list(&self.data_dir, &key);
        let record = listed
            .iter()
            .find_map(|listed| match listed {
                Listed::Record(record) if record.id == id => Some(record.as_ref().clone()),
                _ => None,
            })
            .ok_or_else(|| AppError::not_found("that sync isn't in the history"))?;
        if record.undone.is_some() {
            return Err(undone_already());
        }
        let later = history::touched_later(&listed, &record);
        let config = SshConfig::load(&state.paths.config)?;
        let known = KnownHosts::load(&state.paths.known_hosts)?;
        let copy = history::read_copy(&self.data_dir, &record);
        let (pending, labels) = state.vault.with(app, |vault| {
            let copy = copy.as_deref().map(Vec::as_slice);
            Ok(undo::preview(
                vault, &record, &later, &config, &known, copy, &hasher,
            )?)
        })?;
        let mut preview = preview_of(&record, &pending, &labels);
        // Nothing left to write or to choose: as Undo would, the record is
        // marked undone, so it doesn't stay to undo with nothing to do.
        if pending.nothing_left() {
            preview.settled = settle(&self.data_dir, &key, &record.id);
            if preview.settled {
                let _ = app.emit(HISTORY_EVENT, ());
                return Ok(preview);
            }
        }
        self.lock().undo = Some(pending);
        // The vault locked while this was worked out: the copy it opened
        // goes, as the lock drops a preview kept before. (The lock's event
        // comes after the vault is gone, so one of the two drops it.)
        if !state.vault.is_unlocked() {
            self.undo_close();
            return Err(AppError::new(ErrorCode::VaultLocked, "the vault is locked"));
        }
        Ok(preview)
    }

    /// Drops the preview kept, when the user closes it.
    pub fn undo_close(&self) {
        self.lock().undo = None;
    }

    /// Undoes the record `id` as its preview showed, with the conflicts in
    /// `choices` put back as before the sync ([`undo_parts`]). A preview of
    /// another record stays.
    pub fn undo(&self, id: &str, choices: &UndoChoices) -> AppResult<UndoDone> {
        let _hold = self.hold(Busy::Undo)?;
        let pending = self
            .lock()
            .undo
            .take_if(|pending| pending.id == id)
            .ok_or_else(|| AppError::new(ErrorCode::Conflict, "look at what Undo does again"))?;
        let key = self.history_key()?;
        let hasher = self.vault_key()?;
        let (state, app) = (self.state()?, self.app()?);
        let record = history::load(&self.data_dir, &key, id)?;
        if record.undone.is_some() {
            return Err(undone_already());
        }
        let files = Files {
            data_dir: &self.data_dir,
            key: &key,
            config: &state.paths.config,
            known: &state.paths.known_hosts,
            backup_dir: &state.backup_dir,
        };
        let done = undo_parts(&files, &pending, choices, |done| {
            let put_back = pending.vault_put_back(&choices.vault);
            self.undo_vault(&pending, &record.vault, &put_back, &hasher, done)
        });
        let _ = app.emit(HISTORY_EVENT, ());
        // An Undo is a change here: the user's devices get it too.
        self.auto_changed();
        Ok(done)
    }

    /// The vault's part of [`Self::undo`]: how it ended.
    fn undo_vault(
        &self,
        pending: &Pending,
        touched: &[Touched],
        put_back: &BTreeSet<String>,
        hasher: &Hasher,
        done: &mut UndoDone,
    ) -> AppResult<Ended> {
        let plan = &pending.vault;
        // Nothing to write: what changed since kept by the user's choice,
        // or nothing at all.
        if !pending.vault_writes(put_back) {
            return Ok(Ended::DONE);
        }
        let (state, app) = (self.state()?, self.app()?);
        // The vault as it was before outlives the rotation of backups when
        // Undo moves entries to the bin or deletes folders.
        let choices = VaultChoices {
            make: plan.plan.changes.iter().map(|c| c.id.clone()).collect(),
            theirs: put_back.clone(),
            kept: BTreeSet::new(),
        };
        if conversation::sync::deletes(&plan.plan, &choices) {
            let database = state.vault.paths().database;
            fsutil::keep_backup(&database, &state.backup_dir)?;
        }
        let copy = pending.copy.as_deref();
        let work = || {
            state.vault.with(app, |vault| {
                let undone = undo_in_vault(vault, &state.backup_dir, copy, plan, hasher, put_back)?;
                if undone.changed() {
                    state.vault.remember_projects(vault);
                }
                let labels = {
                    let ids: Vec<&str> = undone
                        .skipped
                        .iter()
                        .chain(&undone.failed)
                        .map(String::as_str)
                        .chain(undone.not_back.iter().map(|(id, _)| id.as_str()))
                        .collect();
                    vault.history_labels(copy, touched, &ids, hasher)
                };
                Ok((undone, labels))
            })
        };
        // What refers to an entry back under a new id follows it: where the
        // environments' files stand moves in the same step, before a round
        // of them could take the new id for a new environment.
        let env_files = app.try_state::<Arc<crate::env_files::EnvFiles>>();
        let (undone, labels) = match &env_files {
            Some(files) => files.renewing(|| {
                let (undone, labels) = work()?;
                let renewed = undone.renewed.clone();
                Ok(((undone, labels), renewed))
            })?,
            None => work()?,
        };
        let named = |id: &String| labels.get(id).cloned().unwrap_or_else(|| id.clone());
        done.vault = undone.counts;
        done.skipped = undone.skipped.iter().map(named).collect();
        done.failed = undone.failed.iter().map(named).collect();
        done.kept = undone.kept;
        done.not_back = undone
            .not_back
            .iter()
            .map(|(id, project)| NotBack {
                item: named(id),
                project: project.clone(),
            })
            .collect();
        let ended = Ended::of_vault(&undone);
        if undone.changed() {
            if let Some(files) = env_files {
                files.request();
            }
            let _ = app.emit(crate::vault_watcher::EVENT, ());
            let _ = app.emit(crate::commands::projects::CHANGED_EVENT, ());
        }
        Ok(ended)
    }
}

/// Refused: the record was undone, every part of it.
fn undone_already() -> AppError {
    AppError::new(ErrorCode::AlreadyExists, "that sync was undone already")
}

/// Marks every part of the record `id` done: whether it is undone now.
fn settle(data_dir: &Path, key: &[u8; 32], id: &str) -> bool {
    undo::settle(data_dir, key, id).unwrap_or_else(|error| {
        log::warn!("sync history: a record with nothing left wasn't marked undone: {error}");
        false
    })
}

/// The vault's part of an Undo made on `vault` and saved. Nothing of it
/// stays in memory when it isn't saved: a save that fails without touching
/// the file (a backup folder that can't be written, a full disk) would
/// otherwise leave it for the next ordinary save to write.
fn undo_in_vault(
    vault: &mut Vault,
    backup_dir: &Path,
    copy: Option<&PeerVault>,
    plan: &VaultUndoPlan,
    hasher: &Hasher,
    put_back: &BTreeSet<String>,
) -> AppResult<VaultUndone> {
    let before = vault.snapshot();
    let undone = vault.undo_sync(copy, plan, hasher, put_back)?;
    if undone.changed()
        && let Err(error) = vault.save(backup_dir)
    {
        vault.restore(before);
        // The file itself, if it changed after all.
        let _ = vault.refresh();
        return Err(error.into());
    }
    Ok(undone)
}

/// Where an Undo writes, besides the vault, and keeps its record.
struct Files<'a> {
    data_dir: &'a Path,
    key: &'a [u8; 32],
    config: &'a Path,
    known: &'a Path,
    backup_dir: &'a Path,
}

/// An Undo as previewed in `pending`, by the rule all devices share
/// ([`undo::run`]): the vault's part (by `vault`), then the hosts and the
/// server keys, each written only if its file is as the preview read it.
fn undo_parts(
    files: &Files<'_>,
    pending: &Pending,
    choices: &UndoChoices,
    vault: impl FnOnce(&mut UndoDone) -> AppResult<Ended>,
) -> UndoDone {
    let mut done = UndoDone::default();
    let ran = undo::run(
        files.data_dir,
        files.key,
        pending,
        Choices {
            hosts: &choices.hosts,
            vault: &choices.vault,
        },
        Writers {
            vault: |_: &BTreeSet<String>| {
                vault(&mut done)
                    .map_err(|error| {
                        log::warn!("sync history: an Undo's vault part wasn't written: {error}");
                    })
                    .ok()
            },
            config: |changes: &[Change]| {
                write_config(files.config, files.backup_dir, pending, changes)
                    .map_err(|error| {
                        log::warn!("sync history: an Undo's hosts weren't written: {error}");
                    })
                    .is_ok()
            },
            known: |_: &[ServerKey]| {
                write_known(files, pending)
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
    done.hosts = ran.hosts;
    done.keys_removed = ran.keys_removed;
    done.hosts_left = ran.hosts_left;
    done.keys_left = ran.keys_left;
    done.vault_left = ran.vault_left;
    done.partly = ran.partly;
    done
}

/// Takes the record's server keys out of `known_hosts`, if it is as the
/// preview read it, after a kept backup; notes them undone so no sync adds
/// them here again. The lines taken out.
fn write_known(files: &Files<'_>, pending: &Pending) -> AppResult<u32> {
    let mut known = KnownHosts::load(files.known)?;
    fsutil::ensure_revision(files.known, &known.revision(), &pending.known_revision)?;
    let removed = history::remove_keys(&mut known, &pending.keys);
    if removed > 0 {
        // The file as it was outlives the rotation of backups.
        fsutil::keep_backup(files.known, files.backup_dir)?;
        known.save(files.known, files.backup_dir)?;
    }
    // The lines are out: a note that wasn't written lets a later sync add
    // them back, which is said, not taken for a failed Undo.
    if let Err(error) = history::note_undone_keys(files.data_dir, &pending.keys) {
        log::warn!("sync history: undone server keys weren't noted: {error}");
    }
    Ok(u32::try_from(removed).unwrap_or(u32::MAX))
}

/// Writes the hosts' part of an Undo to `~/.ssh/config`, if it is as the
/// preview read it; a kept backup first when a host goes.
fn write_config(
    path: &Path,
    backup_dir: &Path,
    pending: &Pending,
    changes: &[Change],
) -> AppResult<()> {
    let mut config = SshConfig::load(path)?;
    fsutil::ensure_revision(path, &config.revision(), &pending.config_revision)?;
    if changes
        .iter()
        .any(|change| matches!(change, Change::Delete(_)))
    {
        fsutil::keep_backup(path, backup_dir)?;
    }
    for change in changes {
        hosts::apply(&mut config, change)?;
    }
    config.save(path, backup_dir)?;
    Ok(())
}

fn item_of(listed: &Listed) -> HistoryItem {
    match listed {
        Listed::Record(record) => HistoryItem {
            id: record.id.clone(),
            at: record.at.clone(),
            peer_name: record.peer_name.clone(),
            initiator: record.initiator,
            auto: record.auto,
            unreadable: false,
            undone: record.undone.clone(),
            undone_in_part: record.undone_in_part().map(str::to_owned),
            undoable: record.undoable(),
            counts: Some(record.counts.clone()),
        },
        Listed::Unreadable { id } => HistoryItem {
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

fn key_of(key: &ServerKey) -> RecordKey {
    RecordKey {
        host: key.host.clone(),
        port: key.port,
        key_type: key.key_type.clone(),
        fingerprint: known_hosts::fingerprint(&key.key).unwrap_or_default(),
    }
}

fn record_view(record: &SyncRecord, labels: &BTreeMap<String, String>) -> RecordView {
    let label = |id: &str| labels.get(id).cloned().unwrap_or_default();
    RecordView {
        item: item_of(&Listed::Record(Box::new(record.clone()))),
        hosts: record
            .hosts
            .iter()
            .map(|host| RecordHost {
                id: host.id.clone(),
                op: host.op,
                fields: host.fields.clone(),
            })
            .collect(),
        keys: record.keys.iter().map(key_of).collect(),
        items: record
            .vault
            .iter()
            .map(|item| RecordItem {
                id: item.id.clone(),
                kind: item.kind,
                op: item.op,
                fields: item.fields.clone(),
                label: label(&item.id),
            })
            .collect(),
        conflicts: record
            .conflicts
            .iter()
            .map(|conflict| RecordConflict {
                id: conflict.id.clone(),
                kind: conflict.kind,
                label: conflict
                    .kind
                    .map(|_| label(&conflict.id))
                    .unwrap_or_default(),
                here: conflict.here,
                there: conflict.there,
                fields: conflict.fields.clone(),
                settled: conflict.settled,
            })
            .collect(),
    }
}

fn preview_of(
    record: &SyncRecord,
    pending: &Pending,
    labels: &BTreeMap<String, String>,
) -> UndoPreview {
    let (hosts_plan, plan) = (&pending.hosts, &pending.vault);
    UndoPreview {
        id: record.id.clone(),
        at: record.at.clone(),
        peer_name: record.peer_name.clone(),
        hosts: hosts_plan
            .changes
            .iter()
            .map(|change| UndoHost {
                id: change.id().to_owned(),
                op: match change {
                    Change::Add(_) => ChangeOp::Add,
                    Change::Update(_) => ChangeOp::Update,
                    Change::Delete(_) => ChangeOp::Delete,
                },
            })
            .collect(),
        keys: pending.keys.iter().map(key_of).collect(),
        vault: plan.plan.changes.clone(),
        host_conflicts: hosts_plan.conflicts.clone(),
        vault_conflicts: plan.plan.conflicts.clone(),
        unavailable: record
            .vault
            .iter()
            .filter(|item| plan.unavailable.contains(&item.id))
            .map(|item| RecordItem {
                id: item.id.clone(),
                kind: item.kind,
                op: item.op,
                fields: item.fields.clone(),
                label: labels.get(&item.id).cloned().unwrap_or_default(),
            })
            .collect(),
        vault_off: pending.vault_off,
        returns: plan.returns.clone(),
        settled: false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sshkm_core::SecretString;
    use sshkm_core::sync::history::UndoneParts;
    use sshkm_core::vault::sync::UndoOf;
    use sshkm_core::vault::{EntryInput, VaultPaths};

    use super::*;

    const KEY: [u8; 32] = [9; 32];
    const SERVER_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// A sync kept in a data folder, and the files as it left them: it
    /// changed the host `web`, trusted a server key for `db`, and added an
    /// entry.
    struct Synced {
        dir: tempfile::TempDir,
        id: String,
        config: PathBuf,
        known: PathBuf,
        backups: PathBuf,
    }

    fn synced() -> Synced {
        let dir = tempfile::tempdir().unwrap();
        let after = "Host web\n  HostName 10.0.0.2\n";
        let mut record = SyncRecord::new("peer".into(), "MacBook".into(), true);
        record.hosts = history::touched_hosts(
            &SshConfig::parse("Host web\n  HostName 10.0.0.1\n"),
            &SshConfig::parse(after),
        );
        record.keys = vec![ServerKey {
            host: "db".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            key: SERVER_KEY.into(),
        }];
        record.vault = vec![Touched {
            id: "entry".into(),
            kind: ItemKind::Login,
            op: TouchOp::Added,
            fields: Vec::new(),
            before: None,
            after: Some(BTreeMap::new()),
            in_bin: false,
        }];
        history::keep(dir.path(), &KEY, &record, None).unwrap();
        let (config, known) = (dir.path().join("config"), dir.path().join("known_hosts"));
        std::fs::write(&config, after).unwrap();
        std::fs::write(&known, format!("db ssh-ed25519 {SERVER_KEY}\n")).unwrap();
        Synced {
            id: record.id,
            backups: dir.path().join("backups"),
            dir,
            config,
            known,
        }
    }

    impl Synced {
        fn files(&self) -> Files<'_> {
            Files {
                data_dir: self.dir.path(),
                key: &KEY,
                config: &self.config,
                known: &self.known,
                backup_dir: &self.backups,
            }
        }

        fn record(&self) -> SyncRecord {
            history::load(self.dir.path(), &KEY, &self.id).unwrap()
        }

        /// Its Undo's preview as `undo_preview` keeps it, the vault's part
        /// aside.
        fn preview(&self) -> Pending {
            let record = self.record();
            let config = SshConfig::load(&self.config).unwrap();
            let known = KnownHosts::load(&self.known).unwrap();
            Pending {
                id: record.id.clone(),
                vault: VaultUndoPlan::default(),
                copy: None,
                vault_off: None,
                hosts: history::undo_hosts(&record, &config, &BTreeSet::new()),
                keys: history::undo_keys(&record, &known),
                config_revision: config.revision(),
                known_revision: known.revision(),
            }
        }
    }

    fn append(path: &Path, text: &str) {
        let mut all = std::fs::read_to_string(path).unwrap();
        all.push_str(text);
        std::fs::write(path, all).unwrap();
    }

    #[test]
    fn an_undo_marks_the_parts_done_and_a_later_one_does_the_rest() {
        let synced = synced();
        let none = UndoChoices::default();
        // Both files changed while the preview was open, and the vault's
        // part had an item skipped: nothing is undone, nothing marked.
        let pending = synced.preview();
        append(&synced.config, "# edited\n");
        append(&synced.known, "# edited\n");
        let done = undo_parts(&synced.files(), &pending, &none, |_| Ok(Ended::OPEN));
        assert!(done.hosts_left && done.keys_left && !done.partly);
        assert_eq!(synced.record().undone_parts, UndoneParts::default());
        // The vault's part written, the server key taken out, the hosts
        // left: their file changed again.
        let pending = synced.preview();
        append(&synced.config, "# again\n");
        let done = undo_parts(&synced.files(), &pending, &none, |_| Ok(Ended::WROTE));
        assert!(done.hosts_left && !done.keys_left && done.partly);
        assert_eq!(done.keys_removed, 1);
        assert!(
            !std::fs::read_to_string(&synced.known)
                .unwrap()
                .contains(SERVER_KEY)
        );
        let record = synced.record();
        assert!(record.vault_undone() && record.keys_undone() && !record.hosts_undone());
        let item = item_of(&Listed::Record(Box::new(record)));
        assert!(item.undoable && item.undone.is_none() && item.undone_in_part.is_some());
        // A later Undo does only what is left: the hosts.
        let pending = synced.preview();
        assert_eq!(pending.keys, []);
        let done = undo_parts(&synced.files(), &pending, &none, |_| Ok(Ended::DONE));
        assert_eq!(done.hosts.changed, 1);
        assert!(!done.partly, "undone, every part");
        assert!(
            std::fs::read_to_string(&synced.config)
                .unwrap()
                .contains("10.0.0.1")
        );
        let item = item_of(&Listed::Record(Box::new(synced.record())));
        assert!(!item.undoable && item.undone.is_some() && item.undone_in_part.is_none());
    }

    #[test]
    fn a_part_with_an_item_skipped_or_failed_stays_open_and_a_second_undo_does_it() {
        let changed = VaultCounts {
            logins: Counts {
                changed: 1,
                ..Counts::default()
            },
            ..VaultCounts::default()
        };
        let written = VaultUndone {
            counts: changed,
            ..VaultUndone::default()
        };
        assert_eq!(Ended::of_vault(&written), Ended::WROTE);
        let skipped = VaultUndone {
            skipped: BTreeSet::from(["entry".to_owned()]),
            ..written.clone()
        };
        let failed = VaultUndone {
            failed: BTreeSet::from(["entry".to_owned()]),
            ..VaultUndone::default()
        };
        assert_eq!(
            Ended::of_vault(&skipped),
            Ended {
                wrote: true,
                done: false
            }
        );
        assert_eq!(Ended::of_vault(&failed), Ended::OPEN);
        // The vault's part wrote one item and skipped another: the hosts
        // and keys are done, the vault's part stays, and the record is
        // undone in part.
        let synced = synced();
        let none = UndoChoices::default();
        let done = undo_parts(&synced.files(), &synced.preview(), &none, |_| {
            Ok(Ended::of_vault(&skipped))
        });
        assert!(done.partly);
        let record = synced.record();
        assert!(record.hosts_undone() && record.keys_undone() && !record.vault_undone());
        assert!(record.undoable());
        // A second Undo puts the skipped item back: the record is undone.
        let done = undo_parts(&synced.files(), &synced.preview(), &none, |_| {
            Ok(Ended::of_vault(&written))
        });
        assert!(!done.partly);
        assert!(synced.record().undone.is_some());
    }

    #[test]
    fn conflicts_all_kept_leave_the_part_done_and_the_record_undone() {
        let synced = synced();
        // The host changed since the sync: the user's choice.
        std::fs::write(&synced.config, "Host web\n  HostName 10.0.0.3\n").unwrap();
        let pending = synced.preview();
        assert_eq!(pending.hosts.changes, []);
        assert_eq!(pending.hosts.conflicts.len(), 1);
        // Kept as it is now, the vault's conflicts too.
        let done = undo_parts(&synced.files(), &pending, &UndoChoices::default(), |_| {
            Ok(Ended::DONE)
        });
        assert!(!done.partly, "the result says Undone");
        assert_eq!(done.keys_removed, 1);
        assert!(synced.record().undone.is_some());
        assert!(
            std::fs::read_to_string(&synced.config)
                .unwrap()
                .contains("10.0.0.3")
        );
    }

    #[test]
    fn a_record_with_nothing_left_is_marked_undone() {
        // Put back by hand: the host as before, the server key gone.
        let by_hand = |synced: &Synced| {
            std::fs::write(&synced.config, "Host web\n  HostName 10.0.0.1\n").unwrap();
            std::fs::write(&synced.known, "").unwrap();
        };
        // Its preview finds nothing to write or choose: it settles the
        // record.
        let synced = synced();
        by_hand(&synced);
        let pending = synced.preview();
        assert!(pending.nothing_left());
        assert!(settle(synced.dir.path(), &KEY, &synced.id));
        assert!(synced.record().undone.is_some());
        // An Undo that writes nothing (a replay after a crash) does too.
        let synced = self::synced();
        by_hand(&synced);
        let done = undo_parts(
            &synced.files(),
            &synced.preview(),
            &UndoChoices::default(),
            |_| Ok(Ended::DONE),
        );
        assert_eq!(done, UndoDone::default());
        assert!(synced.record().undone.is_some());
        let item = item_of(&Listed::Record(Box::new(synced.record())));
        assert!(!item.undoable);
    }

    #[test]
    fn a_vault_part_of_another_vault_stays_to_undo() {
        let synced = synced();
        let mut pending = synced.preview();
        pending.vault_off = Some(VaultUndoOff::OtherVault);
        let done = undo_parts(&synced.files(), &pending, &UndoChoices::default(), |_| {
            panic!("another vault's part is never undone here")
        });
        assert!(done.partly && !done.vault_left);
        let record = synced.record();
        assert!(record.hosts_undone() && record.keys_undone() && !record.vault_undone());
        // With nothing else left, its preview doesn't settle it either.
        let mut pending = synced.preview();
        pending.vault_off = Some(VaultUndoOff::OtherVault);
        assert!(!pending.nothing_left());
    }

    #[test]
    fn a_record_names_the_items_it_touched_and_its_vaults_conflicts() {
        let mut record = SyncRecord::new("peer".into(), "MacBook".into(), true);
        for id in ["b", "a"] {
            record.vault.push(Touched {
                id: id.into(),
                kind: ItemKind::Login,
                op: TouchOp::Changed,
                fields: Vec::new(),
                before: None,
                after: None,
                in_bin: false,
            });
        }
        let conflict = |id: &str, kind: Option<ItemKind>| history::SettledConflict {
            id: id.into(),
            kind,
            here: Party::Changed,
            there: Party::Changed,
            fields: Vec::new(),
            settled: Settled::Mine,
        };
        record.conflicts = vec![
            // A vault item only in a conflict (left for later): named.
            conflict("c", Some(ItemKind::Environment)),
            conflict("a", Some(ItemKind::Login)),
            // A host's: not the vault's to name.
            conflict("web", None),
        ];
        assert_eq!(undo::named_ids(&record), ["a", "b", "c"]);
    }

    #[test]
    fn a_vault_part_that_fails_lets_the_rest_go_and_stays_to_undo() {
        let synced = synced();
        let pending = synced.preview();
        let done = undo_parts(&synced.files(), &pending, &UndoChoices::default(), |_| {
            Err(AppError::new(ErrorCode::Io, "the disk is full"))
        });
        assert!(done.vault_left && !done.hosts_left && !done.keys_left);
        assert_eq!((done.hosts.changed, done.keys_removed), (1, 1));
        let record = synced.record();
        assert!(record.hosts_undone() && record.keys_undone() && !record.vault_undone());
        assert!(record.undoable());
    }

    #[test]
    fn an_undo_waits_for_the_hold_and_leaves_another_syncs_preview() {
        let dir = tempfile::tempdir().unwrap();
        let nearby = Nearby::new(dir.path().to_path_buf());
        let hold = nearby.hold(Busy::RecoveryKey).unwrap();
        let none = UndoChoices::default();
        for error in [
            nearby.undo_preview("a").unwrap_err(),
            nearby.undo("a", &none).unwrap_err(),
            nearby.hold(Busy::Undo).err().unwrap(),
        ] {
            assert_eq!(error.code(), ErrorCode::Busy, "{error}");
        }
        drop(hold);
        let synced = synced();
        nearby.lock().undo = Some(synced.preview());
        let error = nearby.undo("another", &none).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Conflict);
        assert!(nearby.lock().undo.is_some(), "the preview stays");
        nearby.undo_close();
        assert!(nearby.lock().undo.is_none());
    }

    #[test]
    fn an_undo_the_vault_couldnt_save_leaves_nothing_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let (mut vault, _) = Vault::create(&paths, &SecretString::from("m")).unwrap();
        let backups = dir.path().join("backups");
        let input = EntryInput {
            title: "Added by a sync".into(),
            ..EntryInput::default()
        };
        let id = vault.add_entry(&input).unwrap();
        vault.save(&backups).unwrap();
        let hasher = Hasher::new(zeroize::Zeroizing::new([3; 32]));
        let after = vault
            .sync_items(&BTreeMap::new(), &hasher)
            .remove(&id)
            .expect("the entry");
        let touched = [Touched {
            id: id.clone(),
            kind: ItemKind::Login,
            op: TouchOp::Added,
            fields: Vec::new(),
            before: None,
            after: Some(after),
            in_bin: false,
        }];
        let later = BTreeSet::new();
        let undo = UndoOf {
            record: "record",
            touched: &touched,
            later: &later,
        };
        let plan = vault.undo_plan(None, &undo, &hasher);
        assert_eq!(plan.plan.changes.len(), 1);
        let in_bin = |vault: &Vault| {
            vault
                .entries()
                .iter()
                .any(|entry| entry.id == id && entry.in_trash)
        };
        // A backup folder that can't be made: the save fails before the
        // file is touched, and the entry stays where it is, in memory too,
        // so the next ordinary save doesn't write the Undo.
        let blocked = dir.path().join("blocked");
        std::fs::write(&blocked, "a file, not a folder").unwrap();
        assert!(
            undo_in_vault(&mut vault, &blocked, None, &plan, &hasher, &BTreeSet::new()).is_err()
        );
        assert!(!in_bin(&vault));
        // Saved, it goes to the bin.
        let undone = undo_in_vault(&mut vault, &backups, None, &plan, &hasher, &BTreeSet::new());
        assert!(undone.unwrap().changed());
        assert!(in_bin(&vault));
    }

    #[test]
    fn an_unreadable_record_says_when_it_was_kept_by_its_id() {
        let item = item_of(&Listed::Unreadable {
            id: "1765450000000-00000000000000aa".into(),
        });
        assert!(item.unreadable);
        assert!(!item.undoable);
        assert_eq!(item.at, "2025-12-11T10:46:40Z");
        assert_eq!(undo::kept_at("not an id"), "");
    }

    #[test]
    fn a_record_opened_names_its_items_and_how_its_conflicts_were_settled() {
        let mut record = SyncRecord::new("peer".into(), "MacBook".into(), true);
        record.keys = vec![ServerKey {
            host: "db".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            key: "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl".into(),
        }];
        record.conflicts = vec![history::SettledConflict {
            id: "web".into(),
            kind: None,
            here: Party::Changed,
            there: Party::Changed,
            fields: vec!["hostname".into()],
            settled: Settled::Theirs,
        }];
        let view = record_view(&record, &BTreeMap::new());
        assert!(view.item.undoable);
        assert!(view.keys[0].fingerprint.starts_with("SHA256:"));
        assert_eq!(view.conflicts[0].label, "");
        assert_eq!(view.conflicts[0].settled, Settled::Theirs);
    }
}
