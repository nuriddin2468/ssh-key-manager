//! An Undo of a record as a device makes it, the same on every device: a
//! preview worked out first ([`preview`]), kept for the Undo that follows
//! ([`Pending`]), then each part written ([`run`]) and the record marked by
//! one rule.
//!
//! A part is done when every item of it was written, was back already, or
//! was kept by the user's choice; a part with nothing to do is done. It
//! stays to undo when an item of it was skipped (changed while the user
//! looked) or failed, when it couldn't be written, or when the record is of
//! another vault (for when that vault is open again). After every Undo the
//! record is marked for the parts done, even when nothing was written, and
//! it is undone once no part is left. A preview with nothing left to write
//! or to choose marks the record undone ([`settle`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{
    Later, Parts, SyncRecord, VaultUndoOff, mark_undone, undo_hosts, undo_keys, vault_undo,
};
use crate::config::SshConfig;
use crate::known_hosts::KnownHosts;
use crate::sync::host_keys::ServerKey;
use crate::sync::{Change, Conflict, Hasher, Plan};
use crate::vault::Vault;
use crate::vault::sync::{Counts, PeerVault, VaultUndoPlan, VaultUndone};
use crate::{Error, Result};

/// A preview as it was worked out: what the Undo that follows does, and no
/// more.
pub struct Pending {
    pub id: String,
    pub vault: VaultUndoPlan,
    /// The record's copy, opened: dropped when the vault locks.
    pub copy: Option<Arc<PeerVault>>,
    /// Why the vault's part can't be undone, or only in part.
    pub vault_off: Option<VaultUndoOff>,
    pub hosts: Plan,
    /// The server keys taken out.
    pub keys: Vec<ServerKey>,
    /// The host blocks' and the server keys' revisions as the preview read
    /// them: each is written only if it is so still.
    pub config_revision: String,
    pub known_revision: String,
}

impl Pending {
    /// The record is of another vault: its vault's part stays to undo, for
    /// when that vault is open again.
    pub fn other_vault(&self) -> bool {
        self.vault_off == Some(VaultUndoOff::OtherVault)
    }

    /// Nothing is left to write or to choose, and the vault's part isn't of
    /// another vault: every part is done already.
    pub fn nothing_left(&self) -> bool {
        self.hosts.changes.is_empty()
            && self.hosts.conflicts.is_empty()
            && self.keys.is_empty()
            && self.vault.plan.changes.is_empty()
            && self.vault.plan.conflicts.is_empty()
            && !self.other_vault()
    }

    /// The hosts' changes: those that go without asking, and the conflicts
    /// the user puts back (`put_back`); the rest are kept by the user's
    /// choice.
    pub fn host_changes(&self, put_back: &[String]) -> Vec<Change> {
        self.hosts
            .changes
            .iter()
            .cloned()
            .chain(
                self.hosts
                    .conflicts
                    .iter()
                    .filter(|conflict| put_back.contains(&conflict.id))
                    .map(Conflict::take_theirs),
            )
            .collect()
    }

    /// The vault's conflicts the user puts back, of those the preview has.
    pub fn vault_put_back(&self, chosen: &[String]) -> BTreeSet<String> {
        chosen
            .iter()
            .filter(|id| self.vault.plan.conflicts.iter().any(|c| &c.id == *id))
            .cloned()
            .collect()
    }

    /// The vault's part has something to write: an item that goes back
    /// without asking, or a conflict put back. Without, it is done
    /// ([`Ended::DONE`]).
    pub fn vault_writes(&self, put_back: &BTreeSet<String>) -> bool {
        !self.vault.plan.changes.is_empty() || !put_back.is_empty()
    }
}

/// What undoing `record` would do now, as a preview shows it: the vault
/// read again first, as before any change, and the host blocks and server
/// keys as they are (`config`, `known`); what records newer than it touched
/// (`later`) is the user's choice. With it, the names of the vault's items
/// it can't put back, from the vault or the `copy`.
///
/// # Errors
///
/// The vault can't be read again.
pub fn preview(
    vault: &mut Vault,
    record: &SyncRecord,
    later: &Later,
    config: &SshConfig,
    known: &KnownHosts,
    copy: Option<&[u8]>,
    hasher: &Hasher,
) -> Result<(Pending, BTreeMap<String, String>)> {
    vault.refresh()?;
    let (peer, plan, vault_off) = vault_undo(vault, record, copy, &later.vault, hasher);
    let ids: Vec<&str> = plan.unavailable.iter().map(String::as_str).collect();
    let labels = vault.history_labels(peer.as_ref(), &record.vault, &ids, hasher);
    let pending = Pending {
        id: record.id.clone(),
        vault: plan,
        copy: peer.map(Arc::new),
        vault_off,
        hosts: undo_hosts(record, config, &later.hosts),
        keys: undo_keys(record, known),
        config_revision: config.revision(),
        known_revision: known.revision(),
    };
    Ok((pending, labels))
}

/// How a part of an Undo ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// Something of it was written.
    pub wrote: bool,
    /// Nothing of it is left to undo: every item was written, was back
    /// already, or was kept by the user's choice. A part with an item
    /// skipped or failed, or that couldn't be written, stays open.
    pub done: bool,
}

impl Ended {
    /// Done with nothing to write.
    pub const DONE: Self = Self {
        wrote: false,
        done: true,
    };
    /// Written, every item of it.
    pub const WROTE: Self = Self {
        wrote: true,
        done: true,
    };
    /// Left to undo, nothing written.
    pub const OPEN: Self = Self {
        wrote: false,
        done: false,
    };

    /// How the vault's part ended: done unless an item was skipped (changed
    /// while the user looked) or failed, which a later Undo tries again.
    pub fn of_vault(undone: &VaultUndone) -> Self {
        Self {
            wrote: undone.changed(),
            done: undone.skipped.is_empty() && undone.failed.is_empty(),
        }
    }
}

/// The conflicts of a preview the user puts back as before the sync, by
/// id; the rest stay as they are now.
#[derive(Debug, Clone, Copy, Default)]
pub struct Choices<'a> {
    pub hosts: &'a [String],
    pub vault: &'a [String],
}

/// What writes each part of an Undo on a device ([`run`]):
///
/// - `vault` the vault's part, with the conflicts put back: how it ended,
///   or `None` when it couldn't be made or saved (nothing of it stays);
/// - `config` the hosts' changes, if the host blocks are at the preview's
///   revision, with a kept backup first when a host goes: whether written;
/// - `known` takes the server keys out, if they are at the preview's
///   revision, with a kept backup first, and notes them undone
///   ([`super::note_undone_keys`]): the lines taken out, or `None`.
pub struct Writers<V, C, K> {
    pub vault: V,
    pub config: C,
    pub known: K,
}

/// What an Undo's parts did, besides the vault's items.
#[derive(Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "what the result says: each part left on its own, and undone in part"
)]
pub struct Ran {
    /// Hosts put back, changed back and deleted.
    pub hosts: Counts,
    pub keys_removed: u32,
    /// The host blocks changed after the preview, or couldn't be written:
    /// the hosts weren't undone.
    pub hosts_left: bool,
    /// The same for the server keys.
    pub keys_left: bool,
    /// The vault's part couldn't be made or saved: none of its items were
    /// undone.
    pub vault_left: bool,
    /// Something of the record is left to undo after this Undo, which
    /// changed or settled part of it: "Partly undone", as the record says.
    pub partly: bool,
    /// The record couldn't be marked. What was written stays written: a
    /// part left unmarked undoes nothing twice (ids derived, hashes
    /// compared), so this is only said.
    pub unmarked: Option<Error>,
}

/// An Undo as `pending` previewed it, of the record kept in `data_dir`
/// (sealed with `key`): the vault's part, then the hosts and the server
/// keys, each by its writer. A part that fails leaves the others to go, and
/// says so. Then the record is marked for the parts done, even when nothing
/// was written, so a later Undo of it does only the rest, and a record with
/// nothing left is undone.
pub fn run<V, C, K>(
    data_dir: &Path,
    key: &[u8; 32],
    pending: &Pending,
    choices: Choices<'_>,
    writers: Writers<V, C, K>,
) -> Ran
where
    V: FnOnce(&BTreeSet<String>) -> Option<Ended>,
    C: FnOnce(&[Change]) -> bool,
    K: FnOnce(&[ServerKey]) -> Option<u32>,
{
    let mut ran = Ran::default();
    // Of another vault: nothing of it is undone here.
    let vault = if pending.other_vault() {
        Ended::OPEN
    } else {
        (writers.vault)(&pending.vault_put_back(choices.vault)).unwrap_or_else(|| {
            ran.vault_left = true;
            Ended::OPEN
        })
    };
    let changes = pending.host_changes(choices.hosts);
    let hosts = if changes.is_empty() {
        Ended::DONE
    } else if (writers.config)(&changes) {
        ran.hosts = host_counts(&changes);
        Ended::WROTE
    } else {
        ran.hosts_left = true;
        Ended::OPEN
    };
    let keys = if pending.keys.is_empty() {
        Ended::DONE
    } else if let Some(removed) = (writers.known)(&pending.keys) {
        ran.keys_removed = removed;
        Ended {
            wrote: removed > 0,
            done: true,
        }
    } else {
        ran.keys_left = true;
        Ended::OPEN
    };
    let parts = Parts {
        hosts: hosts.done,
        keys: keys.done,
        vault: vault.done,
    };
    let wrote = hosts.wrote || keys.wrote || vault.wrote;
    if parts.any() || wrote {
        match mark_undone(data_dir, key, &pending.id, &now(), parts, wrote) {
            Ok(record) => ran.partly = record.undone.is_none() && record.undone_in_part().is_some(),
            Err(error) => {
                ran.partly = wrote && parts != Parts::ALL;
                ran.unmarked = Some(error);
            }
        }
    }
    ran
}

/// Marks every part of the record `id` done, for a preview with nothing
/// left: whether it is undone now.
///
/// # Errors
///
/// The record can't be read or written.
pub fn settle(data_dir: &Path, key: &[u8; 32], id: &str) -> Result<bool> {
    Ok(mark_undone(data_dir, key, id, &now(), Parts::ALL, false)?
        .undone
        .is_some())
}

/// Hosts put back, changed back and deleted.
pub fn host_counts(changes: &[Change]) -> Counts {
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

/// The vault's items a record names: those it touched, and those of its
/// conflicts.
pub fn named_ids(record: &SyncRecord) -> Vec<&str> {
    let mut ids: Vec<&str> = record
        .vault
        .iter()
        .map(|item| item.id.as_str())
        .chain(
            record
                .conflicts
                .iter()
                .filter(|conflict| conflict.kind.is_some())
                .map(|conflict| conflict.id.as_str()),
        )
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// When a record was kept, by its id (its first part is milliseconds):
/// RFC 3339, UTC; empty for an id that doesn't say.
pub fn kept_at(id: &str) -> String {
    id.split_once('-')
        .and_then(|(ms, _)| ms.parse::<i128>().ok())
        .and_then(|ms| OffsetDateTime::from_unix_timestamp_nanos(ms * 1_000_000).ok())
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_default()
}

fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
