use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::sync::Item;
use crate::sync::history::{self, SyncRecord, UndoneParts};
use crate::vault::sync::{ItemKind, TouchOp, Touched};

const KEY: [u8; 32] = [5; 32];
const SERVER_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const BEFORE: &str = "Host web\n  HostName 10.0.0.1\n";
const AFTER: &str = "Host web\n  HostName 10.0.0.2\n";

/// A sync kept in a data folder: it changed the host `web`, trusted a
/// server key for `db`, and added an entry.
struct Kept {
    dir: tempfile::TempDir,
    id: String,
}

fn kept() -> Kept {
    let dir = tempfile::tempdir().unwrap();
    let mut record = SyncRecord::new("peer".into(), "MacBook".into(), true);
    record.hosts = history::touched_hosts(&SshConfig::parse(BEFORE), &SshConfig::parse(AFTER));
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
    Kept { dir, id: record.id }
}

impl Kept {
    fn record(&self) -> SyncRecord {
        history::load(self.dir.path(), &KEY, &self.id).unwrap()
    }

    /// Its Undo's preview, the host files as the sync left them and the
    /// hosts in `later` touched by a newer sync; the vault's part aside.
    fn pending(&self, later: &[&str]) -> Pending {
        let record = self.record();
        let config = SshConfig::parse(AFTER);
        let known = KnownHosts::parse(&format!("db ssh-ed25519 {SERVER_KEY}\n"));
        let later: BTreeSet<String> = later.iter().map(|id| (*id).to_owned()).collect();
        Pending {
            id: record.id.clone(),
            vault: VaultUndoPlan::default(),
            copy: None,
            vault_off: None,
            hosts: undo_hosts(&record, &config, &later),
            keys: undo_keys(&record, &known),
            config_revision: config.revision(),
            known_revision: known.revision(),
        }
    }

    /// An Undo of `pending` whose parts end as given.
    fn run(
        &self,
        pending: &Pending,
        vault: Option<Ended>,
        config: bool,
        known: Option<u32>,
    ) -> Ran {
        run(
            self.dir.path(),
            &KEY,
            pending,
            Choices::default(),
            Writers {
                vault: |_: &BTreeSet<String>| vault,
                config: |_: &[Change]| config,
                known: |_: &[ServerKey]| known,
            },
        )
    }
}

#[test]
fn parts_not_written_stay_open_and_a_later_undo_does_the_rest() {
    let kept = kept();
    // Nothing written: nothing is marked, and nothing is undone in part.
    let ran = kept.run(&kept.pending(&[]), None, false, None);
    assert!(ran.vault_left && ran.hosts_left && ran.keys_left && !ran.partly);
    assert!(ran.unmarked.is_none());
    assert_eq!(kept.record().undone_parts, UndoneParts::default());
    // The vault and the server keys written, the hosts left.
    let ran = kept.run(&kept.pending(&[]), Some(Ended::WROTE), false, Some(1));
    assert!(ran.hosts_left && !ran.keys_left && ran.partly);
    assert_eq!(ran.keys_removed, 1);
    let record = kept.record();
    assert!(record.vault_undone() && record.keys_undone() && !record.hosts_undone());
    assert!(record.undoable() && record.undone_in_part().is_some());
    // A later Undo plans only the hosts, and undoes the record.
    let pending = kept.pending(&[]);
    assert_eq!(pending.keys.len(), 0);
    let ran = kept.run(&pending, Some(Ended::DONE), true, None);
    assert_eq!(ran.hosts.changed, 1);
    assert!(!ran.partly, "undone, every part");
    let record = kept.record();
    assert!(record.undone.is_some() && record.undone_in_part().is_none());
}

#[test]
fn an_item_skipped_or_failed_leaves_the_vault_part_open() {
    let written = VaultUndone {
        counts: crate::vault::sync::VaultCounts {
            logins: Counts {
                changed: 1,
                ..Counts::default()
            },
            ..Default::default()
        },
        ..VaultUndone::default()
    };
    assert_eq!(Ended::of_vault(&written), Ended::WROTE);
    let skipped = VaultUndone {
        skipped: BTreeSet::from(["entry".to_owned()]),
        ..written.clone()
    };
    let ended = Ended::of_vault(&skipped);
    assert!(ended.wrote && !ended.done);
    let failed = VaultUndone {
        failed: BTreeSet::from(["entry".to_owned()]),
        ..VaultUndone::default()
    };
    assert_eq!(Ended::of_vault(&failed), Ended::OPEN);
    assert_eq!(Ended::of_vault(&VaultUndone::default()), Ended::DONE);
    // The rest written: the record is undone in part, its vault part open.
    let kept = kept();
    let ran = kept.run(
        &kept.pending(&[]),
        Some(Ended::of_vault(&skipped)),
        true,
        Some(1),
    );
    assert!(ran.partly);
    assert!(!kept.record().vault_undone());
    // A second Undo, with the item put back, undoes the record.
    let ran = kept.run(
        &kept.pending(&[]),
        Some(Ended::of_vault(&written)),
        true,
        None,
    );
    assert!(!ran.partly);
    assert!(kept.record().undone.is_some());
}

#[test]
fn conflicts_all_kept_leave_the_part_done_and_nothing_written_still_marks() {
    let kept = kept();
    // A newer sync touched `web`: the user's choice, kept as it is now.
    let pending = kept.pending(&["web"]);
    assert_eq!(pending.hosts.changes.len(), 0);
    assert_eq!(pending.hosts.conflicts.len(), 1);
    assert_eq!(pending.host_changes(&[]).len(), 0);
    assert_eq!(pending.host_changes(&["web".to_owned()]).len(), 1);
    let ran = run(
        kept.dir.path(),
        &KEY,
        &pending,
        Choices::default(),
        Writers {
            vault: |_: &BTreeSet<String>| Some(Ended::DONE),
            config: |_: &[Change]| -> bool { panic!("nothing to write") },
            known: |_: &[ServerKey]| Some(0),
        },
    );
    // Nothing written at all, every part done: undone, not "partly".
    assert!(!ran.partly && !ran.hosts_left);
    assert!(kept.record().undone.is_some());
}

#[test]
fn another_vaults_part_stays_open_and_isnt_written() {
    let kept = kept();
    let mut pending = kept.pending(&[]);
    pending.vault_off = Some(VaultUndoOff::OtherVault);
    let ran = run(
        kept.dir.path(),
        &KEY,
        &pending,
        Choices::default(),
        Writers {
            vault: |_: &BTreeSet<String>| -> Option<Ended> { panic!("another vault") },
            config: |_: &[Change]| true,
            known: |_: &[ServerKey]| Some(1),
        },
    );
    assert!(ran.partly && !ran.vault_left);
    let record = kept.record();
    assert!(!record.vault_undone() && record.hosts_undone() && record.keys_undone());
    // Nothing else left, yet not settled: the vault's part waits.
    let mut pending = kept.pending(&[]);
    pending.vault_off = Some(VaultUndoOff::OtherVault);
    assert!(!pending.nothing_left());
}

#[test]
fn a_preview_with_nothing_left_settles_the_record() {
    let kept = kept();
    let mut pending = kept.pending(&[]);
    assert!(!pending.nothing_left());
    pending.hosts = Plan::default();
    pending.keys.clear();
    assert!(pending.nothing_left());
    assert!(settle(kept.dir.path(), &KEY, &kept.id).unwrap());
    assert!(kept.record().undone.is_some());
    // Undone already: settled stays so.
    assert!(settle(kept.dir.path(), &KEY, &kept.id).unwrap());
}

#[test]
fn a_record_names_its_items_and_says_when_it_was_kept() {
    let kept = kept();
    assert_eq!(named_ids(&kept.record()), ["entry"]);
    let at = kept_at(&kept.id);
    assert!(at.ends_with('Z') && at.len() >= 20, "{at}");
    assert_eq!(kept_at("not-an-id"), "");
}

fn host(id: &str) -> Item {
    Item {
        id: id.into(),
        fields: Vec::new(),
    }
}

#[test]
fn conflicts_put_back_join_the_hosts_changes() {
    let kept = kept();
    let mut pending = kept.pending(&[]);
    pending.hosts = Plan {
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
    let changes = pending.host_changes(&["gone".into(), "keep".into()]);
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
