//! What of the vault none of the user's other devices has as it is here:
//! what goes for good when the vault does ([`crate::p2p::conversation::start_over`]).
//!
//! Entries are compared with the snapshots of the last syncs
//! ([`VaultBase`]): one that some device had alike then is there still, or
//! its user changed or deleted it there since, which nobody here can know.
//! What a sync showed to be otherwise there ([`LastSync::apart`]) isn't
//! taken for alike. Projects and contacts have no snapshot, so they go by
//! when they last changed.

use std::collections::{BTreeMap, HashSet};

use serde::Serialize;
use time::OffsetDateTime;

use super::VaultBase;
use super::model::{Item, Side, kind_of};
use super::plan::{ItemKind, Labels};
use crate::sync::{Hasher, Hashes};
use crate::vault::projects::ProjectRecord;
use crate::vault::{ContactRecord, Vault};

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
    /// Another device has it, but not as it is here.
    pub changed: bool,
}

/// What this device keeps of its last sync with another of the user's.
#[derive(Debug, Clone, Copy)]
pub struct LastSync<'a> {
    pub vault: &'a VaultBase,
    /// Items of `vault` that weren't alike when the sync ended: whether that
    /// device had another version (`true`) or none.
    pub apart: &'a BTreeMap<String, bool>,
    /// The projects and contacts both had then ([`record_times`]).
    pub records: Option<&'a BTreeMap<String, i64>>,
    /// When it was, for projects and contacts where `records` isn't known.
    pub at: Option<OffsetDateTime>,
}

impl LastSync<'_> {
    /// Whether that device had the record `id` as it is here, and whether it
    /// had it at all.
    fn has(&self, id: &str, times: &RecordTimes) -> (bool, bool) {
        if let Some(records) = self.records {
            let had = records.get(id);
            (had.is_some_and(|at| *at >= times.changed), had.is_some())
        } else {
            let at = self.at.map_or(i64::MIN, millis);
            (at >= times.changed, at >= times.made)
        }
    }
}

/// A project or a contact by its times, in milliseconds since 1970.
#[derive(Debug)]
pub(in crate::vault) struct RecordTimes {
    pub id: String,
    pub title: String,
    pub made: i64,
    pub changed: i64,
}

pub(in crate::vault) fn millis(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

fn project_id(id: &str) -> String {
    format!("project:{id}")
}

fn contact_id(key: &str) -> String {
    format!("contact:{key}")
}

/// When each of a device's projects and contacts last changed, for
/// [`LastSync::records`].
pub fn record_times(
    projects: &[ProjectRecord],
    contacts: &[ContactRecord],
) -> BTreeMap<String, i64> {
    let projects = projects
        .iter()
        .filter_map(|record| Some((project_id(&record.id), record.changed()?)));
    let contacts = contacts
        .iter()
        .filter_map(|record| Some((contact_id(&record.key), record.changed()?)));
    projects.chain(contacts).collect()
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
                (side.items(hasher), &other.vault.base, other.apart)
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
                for (items, base, apart) in &sides {
                    let Some(there) = base.items.get(&id) else {
                        continue;
                    };
                    match apart.get(&id) {
                        Some(other_version) => changed |= *other_version,
                        None if items.get(&id).is_some_and(|here| here.hashes == *there) => {
                            return None;
                        }
                        None => changed = true,
                    }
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
        let mut records = |kind, id: String, times: RecordTimes| {
            let there: Vec<_> = others.iter().map(|other| other.has(&id, &times)).collect();
            if !there.iter().any(|(alike, _)| *alike) {
                only.push(OnlyHere {
                    kind,
                    title: times.title,
                    changed: there.iter().any(|(_, had)| *had),
                });
            }
        };
        for project in self.project_times() {
            records(OnlyHereKind::Project, project_id(&project.id), project);
        }
        for contact in self.contact_times() {
            records(OnlyHereKind::Contact, contact_id(&contact.id), contact);
        }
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
