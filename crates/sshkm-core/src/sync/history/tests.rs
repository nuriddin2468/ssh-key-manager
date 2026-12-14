//! The sync history's store, seal, server keys and hosts' Undo.

use super::*;
use crate::sync::Field;

const KEY: [u8; 32] = [7; 32];

/// A record of a sync `days_ago`, `ms` apart from others of that day.
fn record_at(days_ago: i64, ms: i64) -> SyncRecord {
    let at = OffsetDateTime::now_utc() - time::Duration::days(days_ago)
        + time::Duration::milliseconds(ms);
    SyncRecord {
        format: FORMAT,
        id: new_id(at),
        at: at.format(&Rfc3339).unwrap(),
        peer: "peer-key".into(),
        peer_name: "Laptop".into(),
        initiator: true,
        counts: RecordCounts {
            conflicts: 1,
            ..RecordCounts::default()
        },
        ..SyncRecord::default()
    }
}

fn with_copy(mut record: SyncRecord) -> SyncRecord {
    record.copy = Some(format!("{}.kdbx", record.id));
    record
}

fn ids(data_dir: &Path) -> Vec<String> {
    list(data_dir, &KEY)
        .iter()
        .map(|listed| listed.id().to_owned())
        .collect()
}

#[test]
fn ids_sort_by_time_and_name_nothing_else() {
    let now = OffsetDateTime::now_utc();
    let (a, b) = (new_id(now), new_id(now + time::Duration::seconds(1)));
    assert!(is_id(&a) && is_id(&b));
    assert!(a < b);
    for bad in [
        "",
        "../x",
        "1234567890123-0123456789abcdeg",
        "123-0123456789abcdef",
    ] {
        assert!(!is_id(bad), "{bad}");
    }
}

#[test]
fn a_record_is_kept_listed_loaded_and_marked_undone() {
    let dir = tempfile::tempdir().unwrap();
    let older = record_at(1, 0);
    let record = with_copy(record_at(0, 0));
    keep(dir.path(), &KEY, &older, None).unwrap();
    keep(dir.path(), &KEY, &record, Some(b"the copy")).unwrap();
    assert_eq!(ids(dir.path()), [record.id.clone(), older.id.clone()]);
    assert_eq!(load(dir.path(), &KEY, &record.id).unwrap(), record);
    assert_eq!(
        read_copy(dir.path(), &record).unwrap().as_slice(),
        b"the copy"
    );
    assert!(read_copy(dir.path(), &older).is_none());
    // Kept again (with what the other side said): the copy stays.
    keep(dir.path(), &KEY, &record, None).unwrap();
    assert!(read_copy(dir.path(), &record).is_some());
    mark_undone(
        dir.path(),
        &KEY,
        &record.id,
        "2026-12-11T12:00:00Z",
        Parts::default(),
        false,
    )
    .unwrap();
    let undone = load(dir.path(), &KEY, &record.id).unwrap();
    assert_eq!(undone.undone.as_deref(), Some("2026-12-11T12:00:00Z"));
    // An undone record stays until it ages out.
    assert_eq!(ids(dir.path()).len(), 2);
    assert!(matches!(
        load(dir.path(), &KEY, "../../etc"),
        Err(Error::NotFound(_))
    ));
    let files: Vec<String> = std::fs::read_dir(super::dir(dir.path()))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files.len(), 3, "{files:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in files {
            let mode = std::fs::metadata(super::dir(dir.path()).join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }
}

#[test]
fn an_edited_record_or_one_of_another_device_key_cant_be_read_and_loses_its_copy() {
    let dir = tempfile::tempdir().unwrap();
    let record = with_copy(record_at(0, 0));
    keep(dir.path(), &KEY, &record, Some(b"copy")).unwrap();
    // Another device key: not readable, its copy goes.
    assert_eq!(
        list(dir.path(), &[8; 32]),
        [Listed::Unreadable {
            id: record.id.clone()
        }]
    );
    assert!(read_copy(dir.path(), &record).is_none());
    // Edited: the same.
    let other = with_copy(record_at(0, 5));
    keep(dir.path(), &KEY, &other, Some(b"copy")).unwrap();
    let path = record_path(dir.path(), &other.id);
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("Laptop", "Planted");
    std::fs::write(&path, text).unwrap();
    assert!(load(dir.path(), &KEY, &other.id).is_err());
    assert!(list(dir.path(), &KEY).contains(&Listed::Unreadable {
        id: other.id.clone()
    }));
    assert!(read_copy(dir.path(), &other).is_none());
    // A record that names another file's copy isn't given it.
    let mut odd = record_at(0, 9);
    odd.copy = Some(format!("{}.kdbx", other.id));
    assert!(read_copy(dir.path(), &odd).is_none());
}

#[test]
fn a_copy_without_its_record_goes_with_the_next_pruning() {
    let dir = tempfile::tempdir().unwrap();
    let record = with_copy(record_at(0, 0));
    keep(dir.path(), &KEY, &record, Some(b"copy")).unwrap();
    let orphan = new_id(OffsetDateTime::now_utc());
    std::fs::write(copy_path(dir.path(), &orphan), b"left behind").unwrap();
    std::fs::remove_file(record_path(dir.path(), &record.id)).unwrap();
    prune(dir.path(), &KEY, OffsetDateTime::now_utc());
    assert_eq!(copies(dir.path()), Vec::<PathBuf>::new());
}

/// Writes `record` sealed, and its `copy`, without the pruning [`keep`]
/// does each time.
fn put(data_dir: &Path, record: &SyncRecord, copy: Option<&[u8]>) {
    fsutil::ensure_private_dir(&data_dir.join("sync")).unwrap();
    fsutil::ensure_private_dir(&dir(data_dir)).unwrap();
    if let Some(copy) = copy {
        std::fs::write(copy_path(data_dir, &record.id), copy).unwrap();
    }
    let sealed = seal(&KEY, record).unwrap();
    std::fs::write(record_path(data_dir, &record.id), sealed).unwrap();
}

#[test]
fn records_are_kept_thirty_days_and_a_thousand_at_most() {
    let dir = tempfile::tempdir().unwrap();
    let old = with_copy(record_at(fsutil::KEPT_DAYS + 1, 0));
    let recent = record_at(fsutil::KEPT_DAYS - 1, 0);
    keep(dir.path(), &KEY, &old, Some(b"old copy")).unwrap();
    keep(dir.path(), &KEY, &recent, None).unwrap();
    assert_eq!(ids(dir.path()), [recent.id.as_str()]);
    assert_eq!(copies(dir.path()), Vec::<PathBuf>::new());
    assert_eq!(KEPT_RECORDS, 1000);
    for n in 0..KEPT_RECORDS {
        let ms = i64::try_from(n).unwrap();
        put(dir.path(), &record_at(0, ms), None);
    }
    let kept = ids(dir.path());
    assert_eq!(kept.len(), KEPT_RECORDS);
    assert!(!kept.contains(&recent.id));
}

#[test]
fn an_automatic_syncs_record_says_so_and_one_from_before_reads() {
    let dir = tempfile::tempdir().unwrap();
    let mut record = record_at(0, 0);
    let before = serde_json::to_string(&record).unwrap();
    assert!(!before.contains("auto"));
    record.auto = true;
    keep(dir.path(), &KEY, &record, None).unwrap();
    assert!(load(dir.path(), &KEY, &record.id).unwrap().auto);
    // A record from before automatic sync reads as one by hand.
    let old: SyncRecord = serde_json::from_str(&before).unwrap();
    assert!(!old.auto);
    // An automatic one is kept only when it changed something here: one
    // that left a conflict waiting isn't.
    assert!(old.worth_keeping());
    assert!(!record.worth_keeping());
    record.keys = vec![server_key("a")];
    assert!(record.worth_keeping());
}

#[test]
fn copies_past_their_budget_go_and_their_records_stay() {
    let dir = tempfile::tempdir().unwrap();
    let records: Vec<SyncRecord> = (0..3).map(|n| with_copy(record_at(0, n))).collect();
    for record in &records {
        keep(dir.path(), &KEY, record, Some(&[0; 10])).unwrap();
    }
    prune_within(dir.path(), &KEY, OffsetDateTime::now_utc(), 100, 25);
    // Every record stays; the oldest's copy is gone, so Undo puts back all
    // but its vault's changes and removals (`VaultUndoOff::NoCopy`).
    assert_eq!(
        ids(dir.path()),
        [
            records[2].id.clone(),
            records[1].id.clone(),
            records[0].id.clone()
        ]
    );
    assert_eq!(copies(dir.path()).len(), 2);
    let oldest = load(dir.path(), &KEY, &records[0].id).unwrap();
    assert_eq!(read_copy(dir.path(), &oldest), None);
    assert!(read_copy(dir.path(), &records[1]).is_some());
}

#[test]
fn a_busy_day_thins_its_own_copies_and_leaves_the_days_before() {
    let dir = tempfile::tempdir().unwrap();
    let before = with_copy(record_at(2, 0));
    let yesterday = with_copy(record_at(1, 0));
    // Today's, well after midnight whenever the test runs.
    let midnight = OffsetDateTime::now_utc().replace_time(time::Time::MIDNIGHT);
    let today: Vec<SyncRecord> = (0..4)
        .map(|n| {
            let at = midnight + time::Duration::minutes(n);
            with_copy(SyncRecord {
                id: new_id(at),
                at: at.format(&Rfc3339).unwrap(),
                ..record_at(0, 0)
            })
        })
        .collect();
    for record in [&before, &yesterday].into_iter().chain(&today) {
        put(dir.path(), record, Some(&[0; 10]));
    }
    let now = midnight + time::Duration::hours(1);
    let has_copy = |record: &SyncRecord| read_copy(dir.path(), record).is_some();
    // 60 bytes in 45: today gives up its two oldest.
    prune_within(dir.path(), &KEY, now, 1000, 45);
    assert!(has_copy(&before) && has_copy(&yesterday));
    assert_eq!(
        today.iter().map(has_copy).collect::<Vec<_>>(),
        [false, false, true, true]
    );
    // In 15: today keeps its newest, then the oldest days go first.
    prune_within(dir.path(), &KEY, now, 1000, 15);
    assert!(!has_copy(&before) && !has_copy(&yesterday));
    assert_eq!(
        today.iter().map(has_copy).collect::<Vec<_>>(),
        [false, false, false, true]
    );
    // The records all stay.
    assert_eq!(ids(dir.path()).len(), 6);
}

#[test]
fn a_record_of_a_later_format_is_skipped_but_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut later = with_copy(record_at(0, 0));
    later.format = FORMAT + 1;
    keep(dir.path(), &KEY, &later, Some(b"copy")).unwrap();
    assert_eq!(ids(dir.path()), Vec::<String>::new());
    assert!(load(dir.path(), &KEY, &later.id).is_err());
    assert_eq!(copies(dir.path()).len(), 1);
}

#[test]
fn removing_the_history_takes_the_copies_and_undone_keys() {
    let dir = tempfile::tempdir().unwrap();
    let record = with_copy(record_at(0, 0));
    keep(dir.path(), &KEY, &record, Some(b"copy")).unwrap();
    note_undone_keys(dir.path(), &[server_key("a")]).unwrap();
    remove(dir.path(), &record.id);
    assert_eq!(copies(dir.path()), Vec::<PathBuf>::new());
    keep(dir.path(), &KEY, &record, Some(b"copy")).unwrap();
    remove_all(dir.path());
    assert!(!super::dir(dir.path()).exists());
    assert_eq!(undone_keys(dir.path()), []);
    // The snapshots beside it stay.
    assert!(dir.path().join("sync").exists());
}

#[test]
fn worth_keeping_and_undoable() {
    let mut record = SyncRecord::new("peer".into(), "Laptop".into(), true);
    assert!(!record.worth_keeping());
    record.counts.there = Some(Took::default());
    assert!(!record.worth_keeping());
    record.counts.there = Some(Took {
        keys_added: 1,
        ..Took::default()
    });
    assert!(record.worth_keeping());
    assert!(!record.undoable());
    record.keys.push(server_key("a"));
    assert!(record.undoable());
}

const KEY_A: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const KEY_B: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGNvbXBsZXRlbHkgZGlmZmVyZW50IGtleSBoZXJlIQ";

fn server_key(host: &str) -> ServerKey {
    ServerKey {
        host: host.into(),
        port: 22,
        key_type: "ssh-ed25519".into(),
        key: KEY_A.into(),
    }
}

#[test]
fn undone_server_keys_are_kept_until_accepted_by_hand() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(undone_keys(dir.path()), []);
    note_undone_keys(dir.path(), &[server_key("a"), server_key("b")]).unwrap();
    note_undone_keys(dir.path(), &[server_key("a")]).unwrap();
    assert_eq!(undone_keys(dir.path()).len(), 2);
    // The user accepted `a`'s when `ssh` asked: it is theirs again.
    let known = KnownHosts::parse(&format!("a ssh-ed25519 {KEY_A}\n"));
    assert_eq!(settle_undone_keys(dir.path(), &known), [server_key("b")]);
    assert_eq!(undone_keys(dir.path()), [server_key("b")]);
    // Too large or unreadable: none, never more than held back.
    let path = dir.path().join("sync").join(UNDONE_KEYS);
    std::fs::write(&path, vec![b' '; 1024 * 1024 + 1]).unwrap();
    assert_eq!(undone_keys(dir.path()), []);
    std::fs::write(&path, b"[{").unwrap();
    assert_eq!(undone_keys(dir.path()), []);
}

#[test]
fn a_records_server_keys_are_taken_out_and_not_added_again() {
    let mut record = SyncRecord::new("peer".into(), "Laptop".into(), true);
    record.keys = vec![server_key("a"), server_key("b")];
    let mut known = KnownHosts::parse(&format!(
        "a ssh-ed25519 {KEY_A}\nb ssh-ed25519 {KEY_B}\nc ssh-ed25519 {KEY_A}\n"
    ));
    // `b`'s line has another key now: not the one the sync added.
    let keys = undo_keys(&record, &known);
    assert_eq!(keys, [server_key("a")]);
    assert_eq!(remove_keys(&mut known, &keys), 1);
    assert_eq!(known.keys_for("a", 22), []);
    assert_eq!(known.keys_for("c", 22).len(), 1);
    // The next sync doesn't add it here again.
    let theirs = [super::super::HostKeys {
        host: "a".into(),
        port: 22,
        keys: vec![crate::p2p::protocol::HostKey {
            key_type: "ssh-ed25519".into(),
            key: KEY_A.into(),
        }],
    }];
    let merged = super::super::host_keys::merge(&mut known, &theirs, &keys);
    assert_eq!(merged.added, 0);
    assert_eq!(merged.differ, []);
    let merged = super::super::host_keys::merge(&mut known, &theirs, &[]);
    assert_eq!(merged.keys, [server_key("a")]);
}

const BEFORE: &str = "\
Host keep
    HostName 10.0.0.1
    IdentityFile ~/.ssh/id_keep

Host gone
    HostName 10.0.0.2
    User root
    IdentityFile ~/.ssh/id_gone

Host *
    ServerAliveInterval 30
";

fn item(id: &str, fields: &[(&str, &str)]) -> Item {
    Item {
        id: id.into(),
        fields: fields
            .iter()
            .map(|(key, value)| Field {
                key: (*key).into(),
                values: vec![(*value).into()],
            })
            .collect(),
    }
}

/// `BEFORE` after a sync that changed `keep`'s address, deleted `gone` and
/// added `new`; and its record.
fn synced_hosts() -> (SshConfig, SshConfig, SyncRecord) {
    let before = SshConfig::parse(BEFORE);
    let mut after = before.clone();
    for change in [
        Change::Update(item("keep", &[("HostName", "10.0.0.9")])),
        Change::Delete("gone".into()),
        Change::Add(item("new", &[("HostName", "10.0.0.3")])),
    ] {
        hosts::apply(&mut after, &change).unwrap();
    }
    let mut record = SyncRecord::new("peer".into(), "Laptop".into(), true);
    record.hosts = touched_hosts(&before, &after);
    (before, after, record)
}

fn undo_all(config: &mut SshConfig, plan: &Plan) {
    for change in &plan.changes {
        hosts::apply(config, change).unwrap();
    }
}

#[test]
fn a_sync_says_what_it_did_to_each_host() {
    let (_, _, record) = synced_hosts();
    let by_id: BTreeMap<&str, &HostTouched> =
        record.hosts.iter().map(|h| (h.id.as_str(), h)).collect();
    assert_eq!(by_id.len(), 3);
    assert_eq!(by_id["keep"].op, TouchOp::Changed);
    assert_eq!(by_id["keep"].fields, ["hostname"]);
    assert_eq!(by_id["gone"].op, TouchOp::Removed);
    // The whole block, this computer's own options too.
    let gone = by_id["gone"].before.as_ref().unwrap();
    assert_eq!(gone.value("IdentityFile"), Some("~/.ssh/id_gone"));
    assert!(by_id["gone"].after.is_none());
    assert_eq!(by_id["new"].op, TouchOp::Added);
    assert!(by_id["new"].before.is_none());
}

#[test]
fn undoing_hosts_puts_back_what_the_sync_did_and_keeps_later_edits() {
    let (before, after, record) = synced_hosts();
    // A later edit to another option of `keep`.
    let mut now = after.clone();
    hosts::apply(
        &mut now,
        &Change::Update(item("keep", &[("HostName", "10.0.0.9"), ("Port", "2222")])),
    )
    .unwrap();
    let plan = undo_hosts(&record, &now, &BTreeSet::new());
    assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
    undo_all(&mut now, &plan);
    let keep = hosts::whole(&now, "keep").unwrap();
    assert_eq!(keep.value("HostName"), Some("10.0.0.1"));
    assert_eq!(keep.value("Port"), Some("2222"));
    assert_eq!(keep.value("IdentityFile"), Some("~/.ssh/id_keep"));
    assert_eq!(hosts::whole(&now, "gone"), hosts::whole(&before, "gone"));
    assert!(hosts::whole(&now, "new").is_none());
    // Back before `Host *`.
    let text = now.to_string();
    assert!(text.find("Host gone").unwrap() < text.find("Host *").unwrap());
}

#[test]
fn a_host_changed_since_in_the_same_option_is_the_users_choice() {
    let (_, after, record) = synced_hosts();
    let mut now = after.clone();
    hosts::apply(
        &mut now,
        &Change::Update(item("keep", &[("HostName", "10.0.0.7")])),
    )
    .unwrap();
    // And `gone` made again by hand, differently.
    hosts::apply(
        &mut now,
        &Change::Add(item("gone", &[("HostName", "10.0.0.8")])),
    )
    .unwrap();
    let plan = undo_hosts(&record, &now, &BTreeSet::new());
    let conflicts: BTreeSet<&str> = plan.conflicts.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(conflicts, BTreeSet::from(["gone", "keep"]));
    // Putting `gone` back takes its options from before the sync; this
    // computer's own ones stay as they are now.
    let gone = plan.conflicts.iter().find(|c| c.id == "gone").unwrap();
    assert_eq!(
        gone.theirs.as_ref().unwrap().value("HostName"),
        Some("10.0.0.2")
    );
}

#[test]
fn an_added_host_given_options_of_this_computer_is_the_users_choice() {
    let (_, after, record) = synced_hosts();
    let text = after.to_string();
    let edited = text.replace(
        "    HostName 10.0.0.3\n",
        "    HostName 10.0.0.3\n    IdentityFile ~/.ssh/id_new\n",
    );
    assert_ne!(edited, text);
    let now = SshConfig::parse(&edited);
    let plan = undo_hosts(&record, &now, &BTreeSet::new());
    assert!(
        !plan.changes.iter().any(|c| c.id() == "new"),
        "{:?}",
        plan.changes
    );
    let new = plan
        .conflicts
        .iter()
        .find(|c| c.id == "new")
        .expect("asked");
    assert_eq!(
        new.mine.as_ref().unwrap().value("IdentityFile"),
        Some("~/.ssh/id_new")
    );
    assert!(new.theirs.is_none());
    // As the sync left it, it goes without asking.
    let plan = undo_hosts(&record, &after, &BTreeSet::new());
    assert!(plan.changes.contains(&Change::Delete("new".into())));
}

#[test]
fn a_host_a_later_sync_touched_is_the_users_choice() {
    let (_, after, record) = synced_hosts();
    let plan = undo_hosts(&record, &after, &BTreeSet::from(["keep".to_owned()]));
    assert!(!plan.changes.iter().any(|c| c.id() == "keep"));
    let keep = plan
        .conflicts
        .iter()
        .find(|c| c.id == "keep")
        .expect("asked");
    assert_eq!(
        keep.theirs.as_ref().unwrap().value("HostName"),
        Some("10.0.0.1")
    );
    // Undo keeps this computer's own options: they aren't in the choice.
    let mine = keep.mine.as_ref().unwrap();
    assert_eq!(mine.value("HostName"), Some("10.0.0.9"));
    assert_eq!(mine.value("IdentityFile"), None);
}

#[test]
fn a_record_undone_undoes_nothing_again() {
    let (_, after, mut record) = synced_hosts();
    record.keys = vec![server_key("a")];
    record.undone = Some("2026-12-11T12:00:00Z".into());
    assert_eq!(
        undo_hosts(&record, &after, &BTreeSet::new()),
        Plan::default()
    );
    let known = KnownHosts::parse(&format!("a ssh-ed25519 {KEY_A}\n"));
    assert_eq!(undo_keys(&record, &known), []);
}

#[test]
fn an_undo_in_part_leaves_the_rest_to_a_later_one() {
    let dir = tempfile::tempdir().unwrap();
    let (_, after, mut record) = synced_hosts();
    record.keys = vec![server_key("a")];
    record.vault = vec![Touched {
        id: "entry".into(),
        kind: ItemKind::Login,
        op: TouchOp::Added,
        fields: Vec::new(),
        before: None,
        after: Some(BTreeMap::new()),
        in_bin: false,
    }];
    keep(dir.path(), &KEY, &record, None).unwrap();
    let known = KnownHosts::parse(&format!("a ssh-ed25519 {KEY_A}\n"));
    let none = BTreeSet::new();
    // The vault's part and the server keys written; the hosts left, their
    // file changed while the preview was open.
    let (first, second) = ("2026-12-11T12:00:00Z", "2026-12-11T13:00:00Z");
    let vault_and_keys = Parts {
        vault: true,
        keys: true,
        ..Parts::default()
    };
    mark_undone(dir.path(), &KEY, &record.id, first, vault_and_keys, true).unwrap();
    let partly = load(dir.path(), &KEY, &record.id).unwrap();
    assert_eq!(partly.undone, None);
    assert!(partly.vault_undone() && partly.keys_undone() && !partly.hosts_undone());
    assert!(partly.undoable());
    assert_eq!(partly.undone_parts.last(), Some(first));
    assert_eq!(undo_keys(&partly, &known), []);
    let hosts = undo_hosts(&partly, &after, &none);
    assert_eq!(hosts.changes.len(), 3);
    // A later Undo does the hosts: the record is undone, and the parts
    // done before keep their time.
    let only_hosts = Parts {
        hosts: true,
        ..Parts::default()
    };
    mark_undone(dir.path(), &KEY, &record.id, second, only_hosts, true).unwrap();
    let undone = load(dir.path(), &KEY, &record.id).unwrap();
    assert_eq!(undone.undone.as_deref(), Some(second));
    assert_eq!(undone.undone_parts.vault.as_deref(), Some(first));
    assert!(!undone.undoable());
    assert_eq!(undo_hosts(&undone, &after, &none), Plan::default());
}

#[test]
fn only_the_parts_a_record_has_are_marked_and_a_write_alone_says_in_part() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _, mut record) = synced_hosts();
    record.keys = vec![server_key("a")];
    // Written by a version of format 1, which knew no parts.
    record.format = 1;
    keep(dir.path(), &KEY, &record, None).unwrap();
    let at = "2026-12-11T12:00:00Z";
    // Nothing done or written: the record stays as it is.
    let none = Parts::default();
    let untouched = mark_undone(dir.path(), &KEY, &record.id, at, none, false).unwrap();
    assert_eq!(untouched.format, 1);
    assert_eq!(untouched.undone_parts, UndoneParts::default());
    // Something written, no part done (an item skipped): undone in part.
    let partly = mark_undone(dir.path(), &KEY, &record.id, at, none, true).unwrap();
    assert_eq!(partly.undone, None);
    assert_eq!(partly.undone_parts.last(), Some(at));
    assert!(!partly.hosts_undone() && !partly.keys_undone());
    // Rewritten in this format: an older version skips it.
    assert_eq!(load(dir.path(), &KEY, &record.id).unwrap().format, FORMAT);
    // The vault part it hasn't isn't marked; its keys done, hosts left.
    let keys_and_vault = Parts {
        keys: true,
        vault: true,
        ..Parts::default()
    };
    let later = "2026-12-11T13:00:00Z";
    let keys = mark_undone(dir.path(), &KEY, &record.id, later, keys_and_vault, false).unwrap();
    assert_eq!(keys.undone_parts.vault, None);
    assert_eq!(keys.undone_parts.keys.as_deref(), Some(later));
    assert!(keys.undoable());
    // Every part done, nothing written (all already back): undone.
    let done = mark_undone(dir.path(), &KEY, &record.id, later, Parts::ALL, false).unwrap();
    assert_eq!(done.undone.as_deref(), Some(later));
    assert_eq!(load(dir.path(), &KEY, &record.id).unwrap(), done);
}

#[test]
fn what_later_syncs_touched_is_known_by_their_records() {
    let mut older = record_at(1, 0);
    older.hosts = synced_hosts().2.hosts;
    let mut newer = record_at(0, 0);
    newer.hosts.retain(|_| false);
    newer.hosts.push(HostTouched {
        id: "keep".into(),
        op: TouchOp::Changed,
        fields: vec!["port".into()],
        before: None,
        after: None,
    });
    newer.vault.push(Touched {
        id: "entry-id".into(),
        kind: ItemKind::Login,
        op: TouchOp::Changed,
        fields: vec!["s:Password".into()],
        before: None,
        after: None,
        in_bin: false,
    });
    let listed = [
        Listed::Unreadable {
            id: new_id(OffsetDateTime::now_utc()),
        },
        Listed::Record(Box::new(newer.clone())),
        Listed::Record(Box::new(older.clone())),
    ];
    let later = touched_later(&listed, &older);
    assert_eq!(later.hosts, BTreeSet::from(["keep".to_owned()]));
    assert_eq!(later.vault, BTreeSet::from(["entry-id".to_owned()]));
    assert_eq!(touched_later(&listed, &newer), Later::default());
}

#[test]
fn only_the_line_a_sync_added_is_taken_out() {
    let key = ServerKey {
        host: "db.example.com".into(),
        ..server_key("a")
    };
    let mut record = SyncRecord::new("peer".into(), "Laptop".into(), true);
    record.keys = vec![key.clone()];
    // The user's own lines trust the same key: for more hosts, by pattern.
    let users = format!(
        "db.example.com,web.example.com ssh-ed25519 {KEY_A}\n*.example.com ssh-ed25519 {KEY_A}\n"
    );
    let mut known = KnownHosts::parse(&format!("{users}db.example.com ssh-ed25519 {KEY_A}\n"));
    let keys = undo_keys(&record, &known);
    assert_eq!(keys, std::slice::from_ref(&key));
    assert_eq!(remove_keys(&mut known, &keys), 1);
    assert_eq!(known.to_string(), users);
    // With only the user's lines, there is nothing to take out.
    assert_eq!(undo_keys(&record, &known), []);
}

#[test]
fn keeping_while_the_history_is_listed_loses_no_copy() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let done = Arc::new(AtomicBool::new(false));
    let lister = {
        let (path, done) = (path.clone(), Arc::clone(&done));
        std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                list(&path, &KEY);
            }
        })
    };
    let records: Vec<SyncRecord> = (0..40).map(|n| with_copy(record_at(0, n))).collect();
    for record in &records {
        keep(&path, &KEY, record, Some(b"copy")).unwrap();
    }
    done.store(true, Ordering::Relaxed);
    lister.join().unwrap();
    for record in &records {
        assert!(read_copy(&path, record).is_some(), "{}", record.id);
    }
}

#[test]
fn planted_records_dont_push_out_real_ones() {
    let dir = tempfile::tempdir().unwrap();
    let real = record_at(1, 0);
    keep(dir.path(), &KEY, &real, None).unwrap();
    // Newer files that don't verify, more than the limit.
    for n in 0..KEPT_RECORDS + 5 {
        let at =
            OffsetDateTime::now_utc() + time::Duration::milliseconds(i64::try_from(n).unwrap());
        std::fs::write(record_path(dir.path(), &new_id(at)), b"{}").unwrap();
    }
    let listed = list(dir.path(), &KEY);
    assert!(listed.contains(&Listed::Record(Box::new(real))));
    let unreadable = listed
        .iter()
        .filter(|listed| matches!(listed, Listed::Unreadable { .. }))
        .count();
    assert_eq!(unreadable, KEPT_RECORDS);
}

#[test]
fn a_copy_is_read_only_for_a_record_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut odd = record_at(0, 0);
    odd.id = "../outside".into();
    odd.copy = Some("../outside.kdbx".into());
    std::fs::create_dir_all(super::dir(dir.path())).unwrap();
    std::fs::write(dir.path().join("sync").join("outside.kdbx"), b"x").unwrap();
    assert!(read_copy(dir.path(), &odd).is_none());
}

#[test]
fn a_new_recovery_key_rewrites_the_copies_under_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let records: Vec<SyncRecord> = (0..3).map(|n| with_copy(record_at(0, n))).collect();
    for record in &records {
        keep(dir.path(), &KEY, record, Some(b"copy")).unwrap();
    }
    let mut seen = Vec::new();
    let rewritten = reencrypt(dir.path(), |copy| {
        // Nothing else reaches the history meanwhile.
        assert!(STORE.try_lock().is_err());
        seen.push(copy.to_path_buf());
        std::fs::write(copy, b"rewritten").is_ok()
    });
    assert_eq!(rewritten, 3);
    assert_eq!(seen.len(), 3);
    for record in &records {
        assert_eq!(
            read_copy(dir.path(), record).unwrap().as_slice(),
            b"rewritten"
        );
    }
}
