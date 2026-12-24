//! What of the vault none of the user's other devices has as it is here:
//! what goes for good when the vault does ([`crate::p2p::conversation::start_over`]).
//!
//! Entries are compared with the snapshots of the last syncs
//! ([`VaultBase`]): one that some device had alike then is there still, or
//! its user changed or deleted it there since. Projects and contacts have no
//! snapshot, so they go by when they last changed.

use std::collections::HashSet;

use serde::Serialize;
use time::OffsetDateTime;

use super::VaultBase;
use super::model::{Item, Side, kind_of};
use super::plan::{ItemKind, Labels};
use crate::sync::{Hasher, Hashes};
use crate::vault::Vault;

/// What an [`OnlyHere`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub enum OnlyHereKind {
    /// A password, a host's or a key's included.
    Login,
    Environment,
    /// A value environments share.
    Shared,
    Project,
    /// Someone paired with, to send to.
    Contact,
}

/// Something of the vault that no other device has as it is here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct OnlyHere {
    pub kind: OnlyHereKind,
    /// Its title, an environment as `Shop · backend · prod`.
    pub title: String,
    /// Another device has it as it was before a change made here.
    pub changed: bool,
}

/// What this device keeps of its last sync with another of the user's.
#[derive(Debug, Clone, Copy)]
pub struct LastSync<'a> {
    pub vault: &'a VaultBase,
    pub at: Option<OffsetDateTime>,
}

impl Vault {
    /// What none of `others`, the user's other devices, has as it is here:
    /// by kind, then by title. `hasher` is what the snapshots were made
    /// with. What is in the recycle bin isn't in it, nor are folders.
    pub fn only_here(&self, others: &[LastSync<'_>], hasher: &Hasher) -> Vec<OnlyHere> {
        let labels = Labels::new(self);
        let sides: Vec<_> = others
            .iter()
            .map(|other| {
                let side = Side::new(&self.db, &other.vault.pairs, true, &HashSet::new());
                (side.items(hasher), &other.vault.base)
            })
            .collect();
        let nothing = VaultBase::default();
        let here = Side::new(&self.db, &nothing.pairs, true, &HashSet::new());
        let mut only: Vec<OnlyHere> = here
            .items(hasher)
            .into_iter()
            .filter(|(_, item)| !item.in_bin && item.kind != ItemKind::Folder)
            .filter_map(|(id, item)| {
                let mut changed = false;
                for (items, base) in &sides {
                    let Some(there) = base.items.get(&id) else {
                        continue;
                    };
                    if items.get(&id).is_some_and(|here| here.hashes == *there) {
                        return None;
                    }
                    changed = true;
                }
                Some(OnlyHere {
                    kind: item.kind.into(),
                    title: labels.of(&self.db, &here, &item),
                    changed,
                })
            })
            .collect();
        // Kept on this device by the user: in no sync.
        only.extend(
            self.db
                .iter_all_entries()
                .filter(|entry| here.is_local(entry.id().uuid()))
                .filter(|entry| !here.is_binned(entry.parent().id().uuid()))
                .map(|entry| {
                    let item = Item {
                        kind: kind_of(&entry),
                        uuid: entry.id().uuid(),
                        hashes: Hashes::new(),
                        modified: None,
                        in_bin: false,
                    };
                    OnlyHere {
                        kind: item.kind.into(),
                        title: labels.of(&self.db, &here, &item),
                        changed: false,
                    }
                }),
        );
        let last = others.iter().filter_map(|other| other.at).max();
        only.extend(
            self.projects_since(last)
                .into_iter()
                .map(|(title, new)| OnlyHere {
                    kind: OnlyHereKind::Project,
                    title,
                    changed: !new,
                }),
        );
        only.extend(self.contacts_since(last).into_iter().map(|title| OnlyHere {
            kind: OnlyHereKind::Contact,
            title,
            changed: false,
        }));
        only.sort_by_cached_key(|item| (item.kind, item.title.to_lowercase(), item.changed));
        only
    }
}

impl From<ItemKind> for OnlyHereKind {
    fn from(kind: ItemKind) -> Self {
        match kind {
            ItemKind::Environment => Self::Environment,
            ItemKind::Shared => Self::Shared,
            ItemKind::Login | ItemKind::Folder => Self::Login,
        }
    }
}
