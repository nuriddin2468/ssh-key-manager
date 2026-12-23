//! The vault's part of the sync history and its Undo
//! (`docs/sync-history.md`).
//!
//! [`Vault::apply_sync`] says what it did to each item here ([`Touched`]):
//! added, changed (and which fields), moved into or out of the recycle bin,
//! or removed, with the item's keyed hashes as the sync found it and as it
//! left it, by this vault's own ids. No value. Next to that goes the vault
//! as the sync found it, cut down to the items it changed or removed and
//! the groups around them: a KDBX file encrypted with the vault's secret,
//! written as a sync's own copy is, so it is read back with the same
//! bounded reader ([`Vault::open_sync_copy`]).
//!
//! Undo is the sync's three-way merge again, on this vault alone: what is
//! here now against what the sync left, with the copy's version as the
//! other side ([`Vault::undo_plan`]). Only a copy's item whose hashes are
//! the record's "before" is used: the record is sealed, the copy isn't, so
//! that is what ties the two. What nobody touched since goes back, what the
//! user changed since only in other fields is merged, and the rest (a field
//! changed since, the item moved or binned since, or touched by a later
//! sync) is the user's choice. Making it ([`Vault::undo_sync`]) goes through
//! the sync's own apply: an entry the sync added goes to the recycle bin,
//! one that comes back where this vault keeps a removal record gets a new
//! id ([`renewed_id`]), and what refers to the old id here (a project, a
//! variable that uses a shared value) follows it.
//!
//! [`Vault::apply_sync`]: crate::vault::Vault::apply_sync

use std::collections::{BTreeMap, BTreeSet, HashSet};

use keepass::Database;
use keepass::config::CompressionConfig;
use keepass::db::{EntryId, GroupId};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::apply::{Mode, VaultChoices, VaultCounts};
use super::model::{GROUP, Item, Side, kind_of};
use super::plan::{ItemKind, Labels, References, VaultPlan, differing};
use super::{MAX_DEPTH, Pairs, PeerVault};
use crate::Result;
use crate::sync::{Base, Hasher, Hashes, Outcome, plan_hashed};
use crate::vault::{Snapshot, Vault, serialize};

/// What a sync did to an item here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    feature = "ts",
    derive(ts_rs::TS),
    ts(export, export_to = crate::TS_DIR, rename = "SyncTouchOp")
)]
pub enum TouchOp {
    Added,
    /// Changed in the fields it names, the place included.
    Changed,
    /// Moved to the recycle bin.
    Binned,
    /// Taken out of the recycle bin.
    Unbinned,
    /// Deleted for good.
    Removed,
}

/// An item a sync touched here, as the sync history keeps it: ids, field
/// names and keyed hashes, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Touched {
    /// The entry's UUID, or the group's.
    pub id: String,
    pub kind: ItemKind,
    pub op: TouchOp,
    /// The fields that changed, by the names a sync compares them by
    /// (`s:Password`, `group`); none for an item added or removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Its fields' hashes, keyed with this device's key, as the sync found
    /// it: what the copy's version must be for an Undo to use it. `None`
    /// for an item it added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Hashes>,
    /// Its fields' hashes as the sync left it: what an Undo compares
    /// against. `None` for an item it removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Hashes>,
    /// Whether the sync left it in the recycle bin, itself or through a
    /// folder: one put in or taken out of the bin since is asked about.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_bin: bool,
}

/// The vault's part of a sync history record, for its Undo.
#[derive(Debug, Clone, Copy)]
pub struct UndoOf<'a> {
    /// The record's id: what the new id of each item brought back is
    /// derived from ([`renewed_id`]).
    pub record: &'a str,
    pub touched: &'a [Touched],
    /// The items a later sync touched again: each is the user's choice.
    pub later: &'a BTreeSet<String>,
}

/// What a sync did to the vault here, for the sync history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultHistory {
    /// The vault's root group's UUID ([`Vault::sync_root`]).
    pub root: String,
    pub touched: Vec<Touched>,
    /// The items it changed or removed, as they were before it, in a KDBX
    /// file encrypted with the vault's secret: `None` when it only added,
    /// or the copy couldn't be made (then the vault's part can't be undone).
    pub copy: Option<Zeroizing<Vec<u8>>>,
}

/// What Undo of a sync would do to the vault.
#[derive(Debug, Clone, Default)]
pub struct VaultUndoPlan {
    /// The record it undoes ([`UndoOf::record`]).
    pub record: String,
    /// What goes back without asking ([`VaultPlan::changes`]) and what
    /// changed since in a way that needs the user's choice
    /// ([`VaultPlan::conflicts`]: "here" is now, "there" is before the
    /// sync).
    pub plan: VaultPlan,
    /// Items the sync touched whose earlier version isn't in the copy (it
    /// is gone, doesn't open, or holds another version than the record
    /// says): they stay as they are.
    pub unavailable: Vec<String>,
    /// Entries that come back from a deletion for good under a new id, and
    /// the projects they go back into or can't.
    pub returns: Vec<Return>,
}

/// An entry an Undo brings back under a new id, and its projects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(
    feature = "ts",
    derive(ts_rs::TS),
    ts(export, export_to = crate::TS_DIR, rename = "SyncReturn")
)]
pub struct Return {
    /// Its id before: the one the plan names it by.
    pub id: String,
    /// The projects it goes back into, by name.
    pub projects: Vec<String>,
    /// The projects that held it and were removed since, by name: it
    /// doesn't go back into those.
    pub lost: Vec<String>,
}

/// What an Undo did to the vault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultUndone {
    pub counts: VaultCounts,
    /// Items left alone: they changed while the user looked at the plan.
    pub skipped: BTreeSet<String>,
    /// Items that couldn't be put back: there was no room in the vault, or
    /// nowhere to put them.
    pub failed: BTreeSet<String>,
    /// Groups kept because something is in them, and shared values kept
    /// because an entry still uses them.
    pub kept: u32,
    /// Entries and groups that came back under a new id: old id, new id.
    pub renewed: BTreeMap<String, String>,
    /// Projects an entry that came back couldn't go back into: the entry's
    /// new id and the project's name.
    pub not_back: Vec<(String, String)>,
}

impl VaultUndone {
    /// Whether the vault changed and must be saved.
    pub fn changed(&self) -> bool {
        !self.counts.is_empty()
    }
}

/// The items that differ between `before` and `after`, a vault's own items
/// before and after a sync, and how.
pub(super) fn touched(
    before: &BTreeMap<String, Item>,
    after: &BTreeMap<String, Item>,
) -> Vec<Touched> {
    let ids: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    ids.into_iter()
        .filter_map(|id| {
            let (b, a) = (before.get(id), after.get(id));
            let (kind, op, fields) = match (b, a) {
                (None, Some(a)) => (a.kind, TouchOp::Added, Vec::new()),
                (Some(b), None) => (b.kind, TouchOp::Removed, Vec::new()),
                (Some(b), Some(a)) if b.hashes != a.hashes => {
                    let op = match (b.in_bin, a.in_bin) {
                        (false, true) => TouchOp::Binned,
                        (true, false) => TouchOp::Unbinned,
                        _ => TouchOp::Changed,
                    };
                    (a.kind, op, differing(b, a))
                }
                _ => return None,
            };
            Some(Touched {
                id: id.clone(),
                kind,
                op,
                fields,
                before: b.map(|b| b.hashes.clone()),
                after: a.map(|a| a.hashes.clone()),
                in_bin: a.is_some_and(|a| a.in_bin),
            })
        })
        .collect()
}

/// `before`, a vault as a sync found it, cut down to the items in
/// `touched` that it changed or removed, the groups they are in, and
/// nothing else: no other entry, no removal record, no database custom
/// data. Encrypted with `secret`, not compressed, as a sync's copy is.
/// `None` when the sync only added.
pub(super) fn undo_copy(
    before: &Database,
    touched: &[Touched],
    secret: &SecretString,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let wanted: HashSet<Uuid> = touched
        .iter()
        .filter(|item| item.op != TouchOp::Added)
        .filter_map(|item| Uuid::parse_str(&item.id).ok())
        .collect();
    if wanted.is_empty() {
        return Ok(None);
    }
    let mut db = before.clone();
    let doomed: Vec<EntryId> = db
        .iter_all_entries()
        .map(|entry| entry.id())
        .filter(|id| !wanted.contains(&id.uuid()))
        .collect();
    for id in doomed {
        if let Some(entry) = db.entry_mut(id) {
            entry.remove();
        }
    }
    let mut keep: HashSet<GroupId> = HashSet::from([db.root().id()]);
    let up = |db: &Database, from: GroupId, keep: &mut HashSet<GroupId>| {
        let mut current = Some(from);
        let mut steps = 0;
        while let Some(id) = current {
            if !keep.insert(id) || steps > MAX_DEPTH * 2 {
                break;
            }
            current = db.group(id).and_then(|g| g.parent().map(|p| p.id()));
            steps += 1;
        }
    };
    for entry in db.iter_all_entries() {
        up(&db, entry.parent().id(), &mut keep);
    }
    for uuid in &wanted {
        let id = GroupId::from_uuid(*uuid);
        if db.group(id).is_some() {
            up(&db, id, &mut keep);
        }
    }
    let doomed: Vec<GroupId> = db
        .iter_all_groups()
        .map(|group| group.id())
        .filter(|id| !keep.contains(id))
        .collect();
    for id in doomed {
        // One inside another that went is gone already.
        if let Some(group) = db.group_mut(id) {
            group.remove();
        }
    }
    db.deleted_objects.clear();
    super::copy::strip(&mut db);
    db.remove_unused_attachments();
    db.config.compression_config = CompressionConfig::None;
    serialize(&db, secret).map(|bytes| Some(Zeroizing::new(bytes)))
}

#[cfg(test)]
thread_local! {
    /// Makes this thread's next Undo fail once all its changes are made:
    /// for the test of what a failure leaves.
    pub(super) static FAIL_UNDO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The id an item deleted for good gets back by undoing `record`: derived
/// from the record's id and the item's old one with this device's key, so
/// an Undo made again (after a crash, or of the same record twice) finds it
/// back instead of making another.
pub(super) fn renewed_id(hasher: &Hasher, record: &str, old: Uuid) -> Uuid {
    let bytes = hasher.derive(record, "undo:renewed", &[old.as_bytes()]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

impl PeerVault {
    /// A copy with nothing in it: the other side of an Undo that only
    /// takes away what a sync added.
    fn empty() -> Self {
        Self {
            db: Database::new(),
            local: HashSet::new(),
        }
    }
}

impl Vault {
    /// What a sync did here, from this vault's own items `before` it
    /// (the database as `snapshot` holds it) and now.
    pub(super) fn history_of(
        &self,
        snapshot: &Snapshot,
        before: &BTreeMap<String, Item>,
        hasher: &Hasher,
    ) -> VaultHistory {
        let touched = touched(before, &self.own_items(hasher));
        // Without a copy the history still says what happened; only the
        // vault's part of an Undo is lost.
        let copy = undo_copy(&snapshot.0, &touched, &self.secret)
            .ok()
            .flatten();
        VaultHistory {
            root: self.sync_root(),
            touched,
            copy,
        }
    }

    /// The id a sync knows this vault by: its root group's UUID, the same
    /// on every device that has it.
    pub fn sync_root(&self) -> String {
        self.db.root().id().uuid().to_string()
    }

    /// Opens the copy a sync history record keeps: it must be this vault's
    /// (it opens with this secret, or with the one before it where the change
    /// was made on another computer with the same folder, and has this root)
    /// and within the bounds a sync's copy is held to.
    pub fn open_undo_copy(&self, bytes: &[u8]) -> Result<PeerVault> {
        self.open_sync_copy(bytes).or_else(|error| {
            let Some(beside) = &self.beside else {
                return Err(error);
            };
            self.open_sync_copy_under(bytes, Some(&beside.secret))
        })
    }

    /// What undoing a sync would do here: the items it touched, now,
    /// against how it left them, with `copy`'s version (as before it) as
    /// the other side. Without a copy, only what it added can be taken
    /// away. A copy's item is used only if its hashes are the record's
    /// "before", and then it is this device's own earlier state: nothing in
    /// it is risky. An item moved since, put in or taken out of the bin
    /// (itself or through a folder), or that a later sync touched, is the
    /// user's choice even where the fields would merge.
    pub fn undo_plan(
        &self,
        copy: Option<&PeerVault>,
        undo: &UndoOf<'_>,
        hasher: &Hasher,
    ) -> VaultUndoPlan {
        let none = HashSet::new();
        let pairs = Pairs::default();
        let mine = Side::new(&self.db, &pairs, true, &none);
        let m_items = mine.items(hasher);
        let theirs = copy.map(|copy| Side::new(&copy.db, &pairs, false, &none));
        let t_items = theirs
            .as_ref()
            .map(|side| side.items(hasher))
            .unwrap_or_default();
        let mut out = VaultUndoPlan {
            record: undo.record.to_owned(),
            ..VaultUndoPlan::default()
        };
        let mut base = Base::default();
        let (mut m_hashes, mut t_hashes) = (BTreeMap::new(), BTreeMap::new());
        // Asked even where the fields would merge.
        let mut ask = BTreeSet::new();
        for item in undo.touched {
            let from_copy = item.op != TouchOp::Added;
            let t = t_items.get(&item.id).filter(|_| from_copy);
            if from_copy && (t.is_none() || t.map(|t| &t.hashes) != item.before.as_ref()) {
                out.unavailable.push(item.id.clone());
                continue;
            }
            if from_copy && self.back_already(undo.record, &item.id, hasher) {
                continue;
            }
            if let Some(after) = &item.after {
                base.items.insert(item.id.clone(), after.clone());
            }
            let m = m_items.get(&item.id);
            let moved = m.zip(item.after.as_ref()).is_some_and(|(m, after)| {
                m.hashes.get(GROUP) != after.get(GROUP) || m.in_bin != item.in_bin
            });
            let odd = m.zip(t).is_some_and(|(m, t)| m.kind != t.kind);
            if moved || odd || undo.later.contains(&item.id) {
                ask.insert(item.id.clone());
            }
            if let Some(m) = m {
                m_hashes.insert(item.id.clone(), m.hashes.clone());
            }
            if let Some(t) = t {
                t_hashes.insert(item.id.clone(), t.hashes.clone());
            }
        }
        let labels = Labels::new(self);
        let refs = References::new();
        for (id, outcome) in plan_hashed(&base, &m_hashes, &t_hashes) {
            let outcome = if ask.contains(&id) {
                Outcome::Conflict
            } else {
                outcome
            };
            let m = m_hashes
                .contains_key(&id)
                .then(|| m_items.get(&id))
                .flatten();
            let t = t_hashes
                .contains_key(&id)
                .then(|| t_items.get(&id))
                .flatten();
            let label = match (m, t, copy, &theirs) {
                (Some(m), ..) => labels.of(&self.db, &mine, m),
                (None, Some(t), Some(copy), Some(side)) => labels.of(&copy.db, side, t),
                _ => continue,
            };
            out.plan
                .found
                .insert(id.clone(), m.map(|m| m.hashes.clone()));
            out.plan.record(id, label, outcome, (m, t), &refs);
        }
        // What comes from the copy is, as checked above, what this vault
        // had: nothing in it is another device's, so nothing is risky. An
        // entry put back is a change made now.
        for change in &mut out.plan.changes {
            change.whole = false;
            change.risky.clear();
        }
        for conflict in &mut out.plan.conflicts {
            conflict.risky.clear();
        }
        out.returns = self.returns(&out.plan, copy);
        out
    }

    /// The items `ids` as the sync history names them: from the vault now,
    /// else from `copy` (as they were before the sync), where the copy's
    /// item has the hashes `touched` says it had before (the copy isn't
    /// sealed, the record is); one in neither is left out.
    pub fn history_labels(
        &self,
        copy: Option<&PeerVault>,
        touched: &[Touched],
        ids: &[&str],
        hasher: &Hasher,
    ) -> BTreeMap<String, String> {
        let before: BTreeMap<&str, &BTreeMap<String, String>> = touched
            .iter()
            .filter_map(|item| Some((item.id.as_str(), item.before.as_ref()?)))
            .collect();
        let none = HashSet::new();
        let pairs = Pairs::default();
        let mine = Side::new(&self.db, &pairs, true, &none);
        let m_items = mine.items(hasher);
        let theirs = copy.map(|copy| (copy, Side::new(&copy.db, &pairs, false, &none)));
        let t_items = theirs
            .as_ref()
            .map(|(_, side)| side.items(hasher))
            .unwrap_or_default();
        let labels = Labels::new(self);
        ids.iter()
            .filter_map(|&id| {
                let label = match (m_items.get(id), t_items.get(id), &theirs) {
                    (Some(m), ..) => labels.of(&self.db, &mine, m),
                    (None, Some(t), Some((copy, side)))
                        if before.get(id).is_some_and(|before| **before == t.hashes) =>
                    {
                        labels.of(&copy.db, side, t)
                    }
                    _ => return None,
                };
                Some((id.to_owned(), label))
            })
            .collect()
    }

    /// Whether the item `id` came back already from an earlier Undo of
    /// `record`: deleted for good here, and its renewed id is here, or was
    /// and has a removal record of its own (deleted for good since).
    fn back_already(&self, record: &str, id: &str, hasher: &Hasher) -> bool {
        Uuid::parse_str(id).is_ok_and(|uuid| {
            self.db.deleted_objects.contains_key(&uuid) && {
                let renewed = renewed_id(hasher, record, uuid);
                self.db.entry(EntryId::from_uuid(renewed)).is_some()
                    || self.db.group(GroupId::from_uuid(renewed)).is_some()
                    || self.db.deleted_objects.contains_key(&renewed)
            }
        })
    }

    /// The entries `plan` brings back where this vault keeps a removal
    /// record, so under a new id, with the projects that hold their old
    /// ones.
    fn returns(&self, plan: &VaultPlan, copy: Option<&PeerVault>) -> Vec<Return> {
        let Some(copy) = copy else {
            return Vec::new();
        };
        let comes_back = |id: &String, kind: ItemKind| {
            kind != ItemKind::Folder
                && Uuid::parse_str(id).is_ok_and(|uuid| {
                    self.db.deleted_objects.contains_key(&uuid)
                        && copy.db.entry(EntryId::from_uuid(uuid)).is_some()
                })
        };
        let mut ids: Vec<(&String, ItemKind)> = plan
            .changes
            .iter()
            .filter(|change| change.op == super::ChangeOp::Add)
            .map(|change| (&change.id, change.kind))
            .chain(plan.conflicts.iter().map(|c| (&c.id, c.kind)))
            .filter(|(id, kind)| comes_back(id, *kind))
            .collect();
        ids.dedup();
        ids.into_iter()
            .map(|(id, kind)| {
                // A server's password or a key's passphrase is in no project
                // of its own: it comes back with its server or key.
                let hidden = kind == ItemKind::Login
                    && Uuid::parse_str(id).is_ok_and(|uuid| {
                        copy.db
                            .entry(EntryId::from_uuid(uuid))
                            .is_some_and(|entry| !crate::vault::is_site_login(&entry))
                    });
                let (projects, lost) = if hidden {
                    (Vec::new(), Vec::new())
                } else {
                    self.projects_of_entry(id, kind == ItemKind::Environment)
                };
                Return {
                    id: id.clone(),
                    projects: projects.into_iter().map(|(_, name)| name).collect(),
                    lost,
                }
            })
            .collect()
    }

    /// Undoes a sync as `plan` says: its changes, and the conflicts named
    /// in `put_back` settled for the version from before the sync (the
    /// others stay as they are now). An item that changed since the plan
    /// is left alone. What came back under a new id is pointed at by the
    /// projects and the shared-value references that named the old one.
    /// All in memory: on an error nothing is changed, and the caller saves.
    pub fn undo_sync(
        &mut self,
        copy: Option<&PeerVault>,
        plan: &VaultUndoPlan,
        hasher: &Hasher,
        put_back: &BTreeSet<String>,
    ) -> Result<VaultUndone> {
        let snapshot = self.snapshot();
        match self.undo_inner(copy, plan, hasher, put_back) {
            Ok(undone) => Ok(undone),
            Err(error) => {
                self.restore(snapshot);
                Err(error)
            }
        }
    }

    fn undo_inner(
        &mut self,
        copy: Option<&PeerVault>,
        plan: &VaultUndoPlan,
        hasher: &Hasher,
        put_back: &BTreeSet<String>,
    ) -> Result<VaultUndone> {
        let empty;
        let peer = if let Some(copy) = copy {
            copy
        } else {
            empty = PeerVault::empty();
            &empty
        };
        let choices = VaultChoices {
            make: plan.plan.changes.iter().map(|c| c.id.clone()).collect(),
            theirs: put_back.clone(),
            kept: BTreeSet::new(),
        };
        let mode = Mode::Undo {
            record: &plan.record,
        };
        let applied = self.apply_inner(peer, &plan.plan, hasher, &choices, mode)?;
        let mut undone = VaultUndone {
            counts: applied.counts,
            skipped: applied.skipped,
            failed: applied.failed,
            kept: applied.kept,
            renewed: applied.renewed,
            not_back: Vec::new(),
        };
        for (old, new) in &undone.renewed {
            let (Ok(old_uuid), Ok(new_uuid)) = (Uuid::parse_str(old), Uuid::parse_str(new)) else {
                continue;
            };
            let Some(kind) = self
                .db
                .entry(EntryId::from_uuid(new_uuid))
                .map(|entry| kind_of(&entry))
            else {
                continue;
            };
            match kind {
                ItemKind::Shared => {
                    self.repoint_shared(old_uuid, new_uuid);
                }
                ItemKind::Login | ItemKind::Environment => {
                    let environment = kind == ItemKind::Environment;
                    for project in self.renew_in_projects(old, new, environment) {
                        undone.not_back.push((new.clone(), project));
                    }
                }
                ItemKind::Folder => {}
            }
        }
        #[cfg(test)]
        if FAIL_UNDO.with(|fail| fail.replace(false)) {
            return Err(crate::Error::invalid("an Undo failed for a test"));
        }
        Ok(undone)
    }
}
