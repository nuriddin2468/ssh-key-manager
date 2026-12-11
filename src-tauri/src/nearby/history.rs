//! The sync history on this computer (`sshkm_core::sync::history`): the
//! records its syncs kept, one of them opened, and Undo of one, previewed
//! first. One Undo at a time, and none while a conversation runs: an Undo
//! holds conversations off ([`Nearby::hold`]) as a new recovery key does.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::{self, KnownHosts};
use sshkm_core::p2p::conversation;
use sshkm_core::sync::history::{self, Listed, RecordCounts, Settled, SyncRecord, VaultUndoOff};
use sshkm_core::sync::host_keys::ServerKey;
use sshkm_core::sync::{Change, Conflict, Hasher, Plan, hosts};
use sshkm_core::vault::sync::{
    ChangeOp, Counts, ItemKind, Party, PeerVault, Return, TouchOp, VaultChange, VaultChoices,
    VaultConflict, VaultCounts, VaultUndoPlan,
};
use sshkm_core::{ErrorCode, fsutil};
use tauri::{Emitter, Manager};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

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
pub struct HistoryItem {
    pub id: String,
    /// When: RFC 3339, UTC; for one that can't be read, from its id.
    pub at: String,
    /// The other device's name then; empty for one that can't be read.
    pub peer_name: String,
    /// This computer started it.
    pub initiator: bool,
    /// It doesn't read or doesn't verify: it can't be opened or undone.
    pub unreadable: bool,
    /// When it was undone: RFC 3339, UTC.
    pub undone: Option<String>,
    /// Undo has something to put back here.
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

/// A preview the user looks at: what [`Nearby::undo`] makes, as it was
/// worked out, so the Undo does what was shown and no more.
pub(super) struct PendingUndo {
    id: String,
    vault: VaultUndoPlan,
    /// The copy, opened: dropped when the vault locks.
    copy: Option<Arc<PeerVault>>,
    hosts: Plan,
    keys: Vec<ServerKey>,
    config_revision: String,
    known_revision: String,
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

    /// The record `id`, its vault items named from the vault or the copy.
    pub fn history_record(&self, id: &str) -> AppResult<RecordView> {
        let key = self.history_key()?;
        let hasher = self.vault_key()?;
        let record = history::load(&self.data_dir, &key, id)?;
        let copy = history::read_copy(&self.data_dir, &record);
        let (state, app) = (self.state()?, self.app()?);
        let ids: Vec<&str> = record.vault.iter().map(|item| item.id.as_str()).collect();
        let labels = if ids.is_empty() {
            BTreeMap::new()
        } else {
            state.vault.with(app, |vault| {
                let copy = copy.and_then(|bytes| vault.open_undo_copy(bytes.as_slice()).ok());
                Ok(vault.history_labels(copy.as_ref(), &ids, &hasher))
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
            return Err(AppError::new(
                ErrorCode::Conflict,
                "that sync was undone already",
            ));
        }
        let later = history::touched_later(&listed, &record);
        let config = SshConfig::load(&state.paths.config)?;
        let known = KnownHosts::load(&state.paths.known_hosts)?;
        let hosts_plan = history::undo_hosts(&record, &config, &later.hosts);
        let keys = history::undo_keys(&record, &known);
        let copy = history::read_copy(&self.data_dir, &record);
        let (peer, plan, off, labels) = state.vault.with(app, |vault| {
            // As before any change: the file as it is now.
            vault.refresh()?;
            let (peer, plan, off) = history::vault_undo(
                vault,
                &record,
                copy.as_deref().map(Vec::as_slice),
                &later.vault,
                &hasher,
            );
            let ids: Vec<&str> = plan.unavailable.iter().map(String::as_str).collect();
            let labels = vault.history_labels(peer.as_ref(), &ids, &hasher);
            Ok((peer, plan, off, labels))
        })?;
        let preview = preview_of(&record, &hosts_plan, &keys, &plan, off, &labels);
        self.lock().undo = Some(PendingUndo {
            id: record.id.clone(),
            vault: plan,
            copy: peer.map(Arc::new),
            hosts: hosts_plan,
            keys,
            config_revision: config.revision(),
            known_revision: known.revision(),
        });
        Ok(preview)
    }

    /// Drops the preview kept, when the user closes it.
    pub fn undo_close(&self) {
        self.lock().undo = None;
    }

    /// Undoes the record `id` as its preview showed, with the conflicts in
    /// `choices` put back as before the sync. Each file is written only if
    /// it is as the preview read it; the record is marked undone once
    /// something was written.
    pub fn undo(&self, id: &str, choices: &UndoChoices) -> AppResult<UndoDone> {
        let _hold = self.hold(Busy::Undo)?;
        let pending = self
            .lock()
            .undo
            .take()
            .filter(|pending| pending.id == id)
            .ok_or_else(|| AppError::new(ErrorCode::Conflict, "look at what Undo does again"))?;
        let key = self.history_key()?;
        let hasher = self.vault_key()?;
        let (state, app) = (self.state()?, self.app()?);
        let record = history::load(&self.data_dir, &key, id)?;
        if record.undone.is_some() {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "that sync was undone already",
            ));
        }
        let mut done = UndoDone::default();
        let mut wrote = self.undo_vault(&pending, choices, &hasher, &mut done)?;

        let changes = host_changes(&pending.hosts, &choices.hosts);
        if !changes.is_empty() {
            match write_config(&state.paths.config, &state.backup_dir, &pending, &changes) {
                Ok(()) => {
                    done.hosts = host_counts(&changes);
                    wrote = true;
                }
                Err(error) => {
                    log::warn!("sync history: an Undo's hosts weren't written: {error}");
                    done.hosts_left = true;
                }
            }
        }
        if !pending.keys.is_empty() {
            match self.write_known(&state.paths.known_hosts, &state.backup_dir, &pending) {
                Ok(removed) => {
                    done.keys_removed = removed;
                    wrote = true;
                }
                Err(error) => {
                    log::warn!("sync history: an Undo's server keys weren't taken out: {error}");
                    done.keys_left = true;
                }
            }
        }
        if wrote {
            let now = OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default();
            // What was written stays written: a record left unmarked undoes
            // nothing twice (ids derived, hashes compared), so this is only said.
            if let Err(error) = history::mark_undone(&self.data_dir, &key, id, &now) {
                log::warn!("sync history: an Undo wasn't marked on its record: {error}");
            }
        }
        let _ = app.emit(HISTORY_EVENT, ());
        Ok(done)
    }

    /// The vault's part of [`Self::undo`]: whether it changed the vault.
    fn undo_vault(
        &self,
        pending: &PendingUndo,
        choices: &UndoChoices,
        hasher: &Hasher,
        done: &mut UndoDone,
    ) -> AppResult<bool> {
        let plan = &pending.vault;
        let put_back: BTreeSet<String> = choices
            .vault
            .iter()
            .filter(|id| plan.plan.conflicts.iter().any(|c| &c.id == *id))
            .cloned()
            .collect();
        if plan.plan.changes.is_empty() && put_back.is_empty() {
            return Ok(false);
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
        let (undone, labels) = state.vault.with(app, |vault| {
            let undone = vault.undo_sync(copy, plan, hasher, &put_back)?;
            if undone.changed() {
                if let Err(error) = vault.save(&state.backup_dir) {
                    // Nothing of an Undo that wasn't saved stays.
                    let _ = vault.refresh();
                    return Err(error.into());
                }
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
                vault.history_labels(copy, &ids, hasher)
            };
            Ok((undone, labels))
        })?;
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
        if !undone.changed() {
            return Ok(false);
        }
        // What refers to an entry back under a new id follows it: the
        // environments' files too, before their next round.
        if let Some(files) = app.try_state::<Arc<crate::env_files::EnvFiles>>() {
            files.renew(&undone.renewed);
            files.request();
        }
        let _ = app.emit(crate::vault_watcher::EVENT, ());
        let _ = app.emit(crate::commands::projects::CHANGED_EVENT, ());
        Ok(true)
    }

    /// Takes the record's server keys out of `known_hosts`, and notes them
    /// undone so no sync adds them here again; the lines taken out.
    fn write_known(
        &self,
        path: &std::path::Path,
        backup_dir: &std::path::Path,
        pending: &PendingUndo,
    ) -> AppResult<u32> {
        let mut known = KnownHosts::load(path)?;
        fsutil::ensure_revision(path, &known.revision(), &pending.known_revision)?;
        let removed = history::remove_keys(&mut known, &pending.keys);
        if removed > 0 {
            known.save(path, backup_dir)?;
        }
        // The lines are out: a note that wasn't written lets a later sync add
        // them back, which is said, not taken for a failed Undo.
        if let Err(error) = history::note_undone_keys(&self.data_dir, &pending.keys) {
            log::warn!("sync history: undone server keys weren't noted: {error}");
        }
        Ok(u32::try_from(removed).unwrap_or(u32::MAX))
    }
}

/// Writes the hosts' part of an Undo to `~/.ssh/config`, if it is as the
/// preview read it; a kept backup first when a host goes.
fn write_config(
    path: &std::path::Path,
    backup_dir: &std::path::Path,
    pending: &PendingUndo,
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

/// The hosts' changes of an Undo: those that go without asking, and the
/// conflicts the user puts back (`put_back`).
fn host_changes(plan: &Plan, put_back: &[String]) -> Vec<Change> {
    plan.changes
        .iter()
        .cloned()
        .chain(
            plan.conflicts
                .iter()
                .filter(|conflict| put_back.contains(&conflict.id))
                .map(Conflict::take_theirs),
        )
        .collect()
}

/// Hosts put back, changed back and deleted.
fn host_counts(changes: &[Change]) -> Counts {
    let mut counts = Counts::default();
    for change in changes {
        match change {
            Change::Add(_) => counts.added += 1,
            Change::Update(_) => counts.changed += 1,
            Change::Delete(_) => counts.removed += 1,
        }
    }
    counts
}

/// A record's id names when it was kept: its first part is milliseconds.
fn at_of(id: &str) -> String {
    id.split_once('-')
        .and_then(|(ms, _)| ms.parse::<i128>().ok())
        .and_then(|ms| OffsetDateTime::from_unix_timestamp_nanos(ms * 1_000_000).ok())
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_default()
}

fn item_of(listed: &Listed) -> HistoryItem {
    match listed {
        Listed::Record(record) => HistoryItem {
            id: record.id.clone(),
            at: record.at.clone(),
            peer_name: record.peer_name.clone(),
            initiator: record.initiator,
            unreadable: false,
            undone: record.undone.clone(),
            undoable: record.undoable(),
            counts: Some(record.counts.clone()),
        },
        Listed::Unreadable { id } => HistoryItem {
            id: id.clone(),
            at: at_of(id),
            peer_name: String::new(),
            initiator: false,
            unreadable: true,
            undone: None,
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
    hosts_plan: &Plan,
    keys: &[ServerKey],
    plan: &VaultUndoPlan,
    vault_off: Option<VaultUndoOff>,
    labels: &BTreeMap<String, String>,
) -> UndoPreview {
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
        keys: keys.iter().map(key_of).collect(),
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
        vault_off,
        returns: plan.returns.clone(),
    }
}

#[cfg(test)]
mod tests {
    use sshkm_core::sync::Item;

    use super::*;

    fn host(id: &str) -> Item {
        Item {
            id: id.into(),
            fields: Vec::new(),
        }
    }

    #[test]
    fn an_unreadable_record_says_when_it_was_kept_by_its_id() {
        let item = item_of(&Listed::Unreadable {
            id: "1765450000000-00000000000000aa".into(),
        });
        assert!(item.unreadable);
        assert!(!item.undoable);
        assert_eq!(item.at, "2025-12-11T10:46:40Z");
        assert_eq!(at_of("not an id"), "");
    }

    #[test]
    fn conflicts_put_back_join_the_hosts_changes() {
        let plan = Plan {
            changes: vec![Change::Delete("new".into())],
            conflicts: vec![
                Conflict {
                    id: "keep".into(),
                    mine: Some(host("keep")),
                    theirs: Some(host("keep")),
                },
                Conflict {
                    id: "gone".into(),
                    mine: None,
                    theirs: Some(host("gone")),
                },
                Conflict {
                    id: "left".into(),
                    mine: Some(host("left")),
                    theirs: None,
                },
            ],
        };
        let changes = host_changes(&plan, &["gone".into(), "keep".into()]);
        assert_eq!(
            changes,
            [
                Change::Delete("new".into()),
                Change::Update(host("keep")),
                Change::Add(host("gone")),
            ]
        );
        let counts = host_counts(&changes);
        assert_eq!((counts.added, counts.changed, counts.removed), (1, 1, 1));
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
