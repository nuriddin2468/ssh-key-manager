//! The sync history's vault part and its Undo (`docs/sync-history.md`).

use super::*;
use crate::sync::history::{self, SyncRecord, VaultUndoOff};
use crate::vault::sync::{TouchOp, Touched, UndoOf, VaultHistory, VaultUndoPlan, VaultUndone};
use keepass::db::GroupId;

/// The record id the tests undo by.
const RECORD: &str = "1765450000000-00000000000000aa";
/// No item touched by a later sync.
static NO_LATER: BTreeSet<String> = BTreeSet::new();

/// The vault's part of a record of `history`, nothing touched since.
fn undo_of(history: &VaultHistory) -> UndoOf<'_> {
    UndoOf {
        record: RECORD,
        touched: &history.touched,
        later: &NO_LATER,
    }
}

/// Undoes on `device` what a sync did there, as `history` says, putting
/// back the conflicts `put_back` says yes to; saved.
fn undo(
    device: &mut Device,
    history: &VaultHistory,
    put_back: impl Fn(&VaultConflict) -> bool,
) -> (VaultUndoPlan, VaultUndone) {
    let copy = history.copy.as_deref().map(Vec::as_slice);
    undo_as(device, copy, &undo_of(history), put_back)
}

/// [`undo`] with the record's copy and its vault part given apart.
fn undo_as(
    device: &mut Device,
    copy: Option<&[u8]>,
    of: &UndoOf<'_>,
    put_back: impl Fn(&VaultConflict) -> bool,
) -> (VaultUndoPlan, VaultUndone) {
    let copy = copy.map(|bytes| device.vault.open_undo_copy(bytes).unwrap());
    let plan = device.vault.undo_plan(copy.as_ref(), of, &device.hasher);
    let chosen: BTreeSet<String> = plan
        .plan
        .conflicts
        .iter()
        .filter(|c| put_back(c))
        .map(|c| c.id.clone())
        .collect();
    let undone = device
        .vault
        .undo_sync(copy.as_ref(), &plan, &device.hasher, &chosen)
        .unwrap();
    device.save();
    (plan, undone)
}

fn touched<'a>(history: &'a VaultHistory, id: &str) -> &'a Touched {
    history
        .touched
        .iter()
        .find(|item| item.id == id)
        .unwrap_or_else(|| panic!("{id} not touched: {:?}", history.touched))
}

fn in_trash(device: &Device, id: &str) -> bool {
    device.vault.entry(id).unwrap().summary.in_trash
}

fn title_of(device: &Device, id: &str) -> String {
    device.vault.entry(id).unwrap().summary.title
}

/// Deletes the entry `id` for good, as the recycle bin's Delete does.
fn delete_for_good(device: &mut Device, id: &str) {
    device.vault.trash_entry(id).unwrap();
    device.vault.delete_entry(id).unwrap();
    device.save();
}

const BANK_BEFORE: &str = "bank-password-before-the-sync";
const BANK_AFTER: &str = "bank-password-from-the-other-device";

/// `a` and `b` share Bank, Mail and Gone; then `a` changes Bank's password,
/// moves Mail to the bin, adds New and deletes Gone for good, and the two
/// sync. What `b`'s sync did is returned with the ids.
fn a_sync_with_every_kind_of_change()
-> (tempfile::TempDir, Device, Device, VaultHistory, [String; 4]) {
    let (dir, mut a, mut b) = two();
    let bank = a.login("Bank", BANK_BEFORE);
    let mail = a.login("Mail", "mail-password-kept-in-the-bin");
    let gone = a.login("Gone", "gone-password-deleted-for-good");
    sync(&mut a, &mut b);
    a.edit(&bank, |input| input.password = Some(s(BANK_AFTER)));
    a.vault.trash_entry(&mail).unwrap();
    a.save();
    let new = a.login("New", "new-password-added-by-the-sync");
    delete_for_good(&mut a, &gone);
    let synced = sync(&mut a, &mut b);
    (dir, a, b, synced.b.history, [bank, mail, gone, new])
}

#[test]
fn a_sync_says_what_it_did_to_each_item_and_keeps_no_value() {
    let (_dir, _a, b, history, [bank, mail, gone, new]) = a_sync_with_every_kind_of_change();
    let bank_touched = touched(&history, &bank);
    assert_eq!(bank_touched.op, TouchOp::Changed);
    assert!(
        bank_touched.fields.iter().any(|f| f == "s:Password"),
        "{:?}",
        bank_touched.fields
    );
    assert_eq!(touched(&history, &mail).op, TouchOp::Binned);
    assert_eq!(touched(&history, &new).op, TouchOp::Added);
    assert_eq!(touched(&history, &gone).op, TouchOp::Removed);
    assert!(touched(&history, &gone).after.is_none());
    assert_eq!(history.root, b.vault.sync_root());
    // Ids, field names and keyed hashes: no value, no title.
    let json = serde_json::to_string(&history.touched).unwrap();
    for value in [
        BANK_BEFORE,
        BANK_AFTER,
        "mail-password",
        "gone-password",
        "new-password",
        "\"Bank\"",
        "\"Gone\"",
    ] {
        assert!(!json.contains(value), "{value} in {json}");
    }
    // The copy holds what the sync changed or removed, as it was, and
    // nothing it added.
    let copy = b
        .vault
        .open_undo_copy(history.copy.as_ref().unwrap())
        .unwrap();
    let titles: BTreeSet<String> = copy
        .db
        .iter_all_entries()
        .map(|entry| entry.get(fields::TITLE).unwrap_or_default().to_owned())
        .collect();
    assert_eq!(
        titles,
        BTreeSet::from(["Bank".into(), "Gone".into(), "Mail".into()])
    );
    let bank_then = copy
        .db
        .entry(EntryId::from_uuid(bank.parse().unwrap()))
        .unwrap()
        .get(fields::PASSWORD)
        .unwrap()
        .to_owned();
    assert_eq!(bank_then, BANK_BEFORE);
    assert!(copy.db.deleted_objects.is_empty());
}

#[test]
fn a_sync_that_only_adds_keeps_no_copy_and_one_that_changes_nothing_touches_nothing() {
    let (_dir, mut a, mut b) = two();
    a.login("Fresh", "fresh-password");
    let synced = sync(&mut a, &mut b);
    assert_eq!(synced.b.history.touched.len(), 1);
    assert!(synced.b.history.copy.is_none());
    let again = sync(&mut a, &mut b);
    assert_eq!(again.a.history.touched, []);
    assert_eq!(again.b.history.touched, []);
}

#[test]
fn undo_brings_back_no_lost_device_and_no_earlier_key() {
    let (_dir, _a, mut b, history, _) = a_sync_with_every_kind_of_change();
    let backups = b.backups.clone();
    b.vault.make_own_key(&backups).unwrap();
    let laptop = crate::p2p::Identity::generate().unwrap().public();
    b.vault.add_own_device(&laptop, "Laptop").unwrap();
    b.vault.mark_lost(&laptop.to_string()).unwrap().unwrap();
    b.vault.renew_own_key(&[]).unwrap();
    b.save();
    let before = b.vault.db.meta.custom_data.clone();
    undo(&mut b, &history, |_| true);
    b.reopen();
    assert_eq!(b.vault.db.meta.custom_data, before);
}

#[test]
fn undo_puts_back_what_the_sync_did_and_keeps_later_edits() {
    let (_dir, _a, mut b, history, [bank, mail, gone, new]) = a_sync_with_every_kind_of_change();
    // After the sync, another field of Bank changes here.
    b.edit(&bank, |input| input.username = "me@bank".into());
    let (plan, undone) = undo(&mut b, &history, |_| false);
    assert!(plan.plan.conflicts.is_empty(), "{:?}", plan.plan.conflicts);
    assert_eq!(plan.unavailable, Vec::<String>::new());
    assert!(undone.skipped.is_empty());
    b.reopen();
    // Changed: back as before, the later edit kept, the sync's version
    // among the earlier ones.
    assert_eq!(b.password(&bank), BANK_BEFORE);
    assert_eq!(b.vault.entry(&bank).unwrap().summary.username, "me@bank");
    let entry = b
        .vault
        .db
        .entry(EntryId::from_uuid(bank.parse().unwrap()))
        .unwrap();
    let count = entry.history.as_ref().map_or(0, |h| h.get_entries().len());
    let earlier: Vec<String> = (0..count)
        .filter_map(|i| entry.historical(i))
        .map(|version| version.get(fields::PASSWORD).unwrap_or_default().to_owned())
        .collect();
    assert!(earlier.iter().any(|p| p == BANK_AFTER), "{earlier:?}");
    // Moved to the bin: out of it.
    assert!(!in_trash(&b, &mail));
    // Added: to the bin, not deleted.
    assert!(in_trash(&b, &new));
    // Deleted for good: back, under a new id.
    assert!(b.vault.entry(&gone).is_err());
    let returned = undone.renewed.get(&gone).expect("a new id");
    assert_eq!(title_of(&b, returned), "Gone");
    assert_eq!(
        b.vault
            .secret(returned, SecretField::Password)
            .unwrap()
            .expose_secret(),
        "gone-password-deleted-for-good"
    );
    assert!(!in_trash(&b, returned));
}

/// The entries titled `title`, in the bin or not.
fn entries_titled(device: &Device, title: &str) -> Vec<String> {
    device
        .vault
        .db
        .iter_all_entries()
        .filter(|entry| entry.get(fields::TITLE) == Some(title))
        .map(|entry| entry.id().uuid().to_string())
        .collect()
}

#[test]
fn a_copy_from_another_record_is_refused() {
    let (_dir, mut a, mut b, first, [bank, ..]) = a_sync_with_every_kind_of_change();
    a.edit(&bank, |input| {
        input.password = Some(s("bank-password-of-the-second-sync"));
    });
    let second = sync(&mut a, &mut b).b.history;
    // The second sync's record with the first's copy: Bank there isn't as
    // the second sync found it, so it isn't used.
    let copy = first.copy.as_deref().map(Vec::as_slice);
    let (plan, undone) = undo_as(&mut b, copy, &undo_of(&second), |_| true);
    assert_eq!(plan.unavailable, std::slice::from_ref(&bank));
    assert_eq!(plan.plan.changes, []);
    assert!(undone.counts.is_empty());
    assert_eq!(b.password(&bank), "bank-password-of-the-second-sync");
}

#[test]
fn a_title_is_taken_from_the_copy_only_as_the_record_knew_the_item() {
    let (_dir, _a, b, history, [_, _, gone, _]) = a_sync_with_every_kind_of_change();
    let bytes = history.copy.as_deref().expect("a copy");
    let copy = b.vault.open_undo_copy(bytes).unwrap();
    let ids = [gone.as_str()];
    let labels = b
        .vault
        .history_labels(Some(&copy), &history.touched, &ids, &b.hasher);
    assert!(labels[&gone].contains("Gone"), "{labels:?}");
    // The copy isn't sealed: an item in it the record's hashes don't
    // match names nothing.
    let mut touched = history.touched.clone();
    for item in &mut touched {
        if let Some(before) = &mut item.before {
            before.insert("planted".into(), "x".into());
        }
    }
    let labels = b
        .vault
        .history_labels(Some(&copy), &touched, &ids, &b.hasher);
    assert!(labels.is_empty(), "{labels:?}");
}

#[test]
fn undoing_a_record_again_brings_nothing_back_twice() {
    let (_dir, _a, mut b, history, [_, _, gone, _]) = a_sync_with_every_kind_of_change();
    let (_, first) = undo(&mut b, &history, |_| false);
    let returned = first.renewed[&gone].clone();
    // Again, as after a crash before the record was marked undone, or a
    // record file put back from before.
    let (plan, again) = undo(&mut b, &history, |_| true);
    assert!(
        !plan.plan.changes.iter().any(|c| c.id == gone),
        "{:?}",
        plan.plan.changes
    );
    assert!(!plan.plan.conflicts.iter().any(|c| c.id == gone));
    assert_eq!(again.renewed, BTreeMap::new());
    b.reopen();
    assert_eq!(entries_titled(&b, "Gone"), [returned]);
    // A record marked undone isn't undone again at all.
    let mut record = SyncRecord::new("peer".into(), "Laptop".into(), true);
    record.vault.clone_from(&history.touched);
    record.vault_root = Some(b.vault.sync_root());
    record.undone = Some("2026-12-11T12:00:00Z".into());
    let copy = history.copy.as_deref().map(Vec::as_slice);
    let (peer, plan, off) = history::vault_undo(&b.vault, &record, copy, &NO_LATER, &b.hasher);
    assert!(peer.is_none());
    assert_eq!(off, Some(VaultUndoOff::Undone));
    assert_eq!(plan.plan.changes, []);
    // Nor is its vault part once that part alone was; its hosts' part
    // alone leaves the vault's to do.
    record.undone = None;
    record.undone_parts.hosts = Some("2026-12-11T12:00:00Z".into());
    let (_, _, off) = history::vault_undo(&b.vault, &record, copy, &NO_LATER, &b.hasher);
    assert_eq!(off, None);
    record.undone_parts.vault = Some("2026-12-11T12:00:00Z".into());
    let (_, _, off) = history::vault_undo(&b.vault, &record, copy, &NO_LATER, &b.hasher);
    assert_eq!(off, Some(VaultUndoOff::Undone));
}

#[test]
fn a_folder_undone_twice_comes_back_once() {
    let (_dir, mut a, mut b) = two();
    let old = add_group(&mut a.vault, "Old");
    add_entry_in(&mut a.vault, old, "In old");
    a.save();
    sync(&mut a, &mut b);
    delete_group(&mut a.vault, old);
    a.save();
    let synced = sync(&mut a, &mut b);
    undo(&mut b, &synced.b.history, |_| false);
    undo(&mut b, &synced.b.history, |_| true);
    b.reopen();
    assert_eq!(group_named(&b.vault, "Old").len(), 1);
    assert_eq!(entries_titled(&b, "In old").len(), 1);
}

#[test]
fn two_undos_at_once_bring_it_back_once_and_say_the_second_failed() {
    let (_dir, _a, mut b, history, [_, _, gone, _]) = a_sync_with_every_kind_of_change();
    let copy = b
        .vault
        .open_undo_copy(history.copy.as_ref().unwrap())
        .unwrap();
    let first = b
        .vault
        .undo_plan(Some(&copy), &undo_of(&history), &b.hasher);
    let second = first.clone();
    let none = BTreeSet::new();
    b.vault
        .undo_sync(Some(&copy), &first, &b.hasher, &none)
        .unwrap();
    let undone = b
        .vault
        .undo_sync(Some(&copy), &second, &b.hasher, &none)
        .unwrap();
    // Not "changed while the preview was open": it couldn't be made.
    assert!(undone.failed.contains(&gone), "{undone:?}");
    assert!(!undone.skipped.contains(&gone));
    assert_eq!(entries_titled(&b, "Gone").len(), 1);
}

#[test]
fn an_item_a_later_sync_changed_is_the_users_choice() {
    let (_dir, mut a, mut b, history, [bank, ..]) = a_sync_with_every_kind_of_change();
    a.edit(&bank, |input| input.username = "later@bank".into());
    let later_sync = sync(&mut a, &mut b).b.history;
    let later: BTreeSet<String> = later_sync.touched.iter().map(|t| t.id.clone()).collect();
    assert!(later.contains(&bank));
    let of = UndoOf {
        record: RECORD,
        touched: &history.touched,
        later: &later,
    };
    // Only another field changed since, which would merge: asked anyway.
    let copy = history.copy.as_deref().map(Vec::as_slice);
    let (plan, _) = undo_as(&mut b, copy, &of, |_| false);
    assert!(plan.plan.conflicts.iter().any(|c| c.id == bank));
    assert!(!plan.plan.changes.iter().any(|c| c.id == bank));
    assert_eq!(b.password(&bank), BANK_AFTER);
}

#[test]
fn an_item_binned_since_is_the_users_choice() {
    let (_dir, _a, mut b, history, [bank, ..]) = a_sync_with_every_kind_of_change();
    b.vault.trash_entry(&bank).unwrap();
    b.save();
    let (plan, _) = undo(&mut b, &history, |_| false);
    assert!(
        plan.plan.conflicts.iter().any(|c| c.id == bank),
        "{:?}",
        plan.plan.changes
    );
    // Kept as it is now: still in the bin, with the sync's password.
    assert!(in_trash(&b, &bank));
    assert_eq!(b.password(&bank), BANK_AFTER);
}

/// `a` and `b` share Bank in a folder, Work, in the bin or not; then `a`
/// changes Bank's password and they sync. What `b`'s sync did, Bank's id,
/// and Work on `b`.
fn bank_in_a_folder(
    work_in_bin: bool,
) -> (tempfile::TempDir, Device, VaultHistory, String, GroupId) {
    let (dir, mut a, mut b) = two();
    let work = add_group(&mut a.vault, "Work");
    if work_in_bin {
        let bin = a.vault.recycle_bin();
        a.vault.db.group_mut(work).unwrap().move_to(bin).unwrap();
    }
    let bank = add_entry_in(&mut a.vault, work, "Bank").uuid().to_string();
    a.save();
    a.edit(&bank, |input| input.password = Some(s(BANK_BEFORE)));
    sync(&mut a, &mut b);
    a.edit(&bank, |input| input.password = Some(s(BANK_AFTER)));
    let history = sync(&mut a, &mut b).b.history;
    assert_eq!(b.password(&bank), BANK_AFTER);
    assert_eq!(touched(&history, &bank).in_bin, work_in_bin);
    let work = group_named(&b.vault, "Work")[0];
    (dir, b, history, bank, work)
}

fn move_group(device: &mut Device, group: GroupId, to: GroupId) {
    device
        .vault
        .db
        .group_mut(group)
        .unwrap()
        .move_to(to)
        .unwrap();
    device.save();
}

#[test]
fn an_entry_binned_through_its_folder_since_is_the_users_choice() {
    let (_dir, mut b, history, bank, work) = bank_in_a_folder(false);
    let bin = b.vault.recycle_bin();
    move_group(&mut b, work, bin);
    let (plan, _) = undo(&mut b, &history, |_| false);
    assert!(plan.plan.conflicts.iter().any(|c| c.id == bank));
    assert!(!plan.plan.changes.iter().any(|c| c.id == bank));
    assert_eq!(b.password(&bank), BANK_AFTER);
    // Taken back out, it is as the sync left it: it goes back.
    let root = b.vault.db.root().id();
    move_group(&mut b, work, root);
    let (plan, _) = undo(&mut b, &history, |_| false);
    assert_eq!(plan.plan.conflicts, []);
    assert_eq!(b.password(&bank), BANK_BEFORE);
}

#[test]
fn an_entry_taken_out_of_the_bin_with_its_folder_since_is_the_users_choice() {
    let (_dir, mut b, history, bank, work) = bank_in_a_folder(true);
    let root = b.vault.db.root().id();
    move_group(&mut b, work, root);
    let (plan, _) = undo(&mut b, &history, |_| false);
    assert!(plan.plan.conflicts.iter().any(|c| c.id == bank));
    assert_eq!(b.password(&bank), BANK_AFTER);
}

#[test]
fn what_came_back_and_was_deleted_for_good_since_isnt_brought_back_again() {
    let (_dir, _a, mut b, history, [_, _, gone, _]) = a_sync_with_every_kind_of_change();
    let (_, first) = undo(&mut b, &history, |_| false);
    let returned = first.renewed[&gone].clone();
    delete_for_good(&mut b, &returned);
    let (plan, again) = undo(&mut b, &history, |_| true);
    assert!(!plan.plan.changes.iter().any(|c| c.id == gone));
    assert_eq!(again.renewed, BTreeMap::new());
    b.reopen();
    assert_eq!(entries_titled(&b, "Gone"), Vec::<String>::new());
}

#[test]
fn an_undo_that_fails_halfway_changes_nothing() {
    let (_dir, _a, mut b, history, _) = a_sync_with_every_kind_of_change();
    let state = |b: &Device| -> BTreeMap<String, (Hashes, bool)> {
        b.vault
            .own_items(&b.hasher)
            .into_iter()
            .map(|(id, item)| (id, (item.hashes, item.in_bin)))
            .collect()
    };
    let before = (state(&b), b.vault.db.deleted_objects.len());
    let copy = b
        .vault
        .open_undo_copy(history.copy.as_ref().unwrap())
        .unwrap();
    let plan = b
        .vault
        .undo_plan(Some(&copy), &undo_of(&history), &b.hasher);
    super::super::undo::FAIL_UNDO.with(|fail| fail.set(true));
    let undone = b
        .vault
        .undo_sync(Some(&copy), &plan, &b.hasher, &BTreeSet::new());
    assert!(undone.is_err());
    assert_eq!((state(&b), b.vault.db.deleted_objects.len()), before);
    // And once it doesn't fail, it does what it says.
    assert!(
        b.vault
            .undo_sync(Some(&copy), &plan, &b.hasher, &BTreeSet::new())
            .unwrap()
            .changed()
    );
}

#[test]
fn a_field_changed_since_is_the_users_choice() {
    for put_back in [false, true] {
        let (_dir, _a, mut b, history, [bank, ..]) = a_sync_with_every_kind_of_change();
        b.edit(&bank, |input| {
            input.password = Some(s("changed-here-since"));
        });
        let (plan, _) = undo(&mut b, &history, |_| put_back);
        let conflict = plan
            .plan
            .conflicts
            .iter()
            .find(|c| c.id == bank)
            .expect("asked");
        assert!(conflict.fields.iter().any(|f| f == "s:Password"));
        let expected = if put_back {
            BANK_BEFORE
        } else {
            "changed-here-since"
        };
        assert_eq!(b.password(&bank), expected);
    }
}

#[test]
fn an_item_changed_while_the_preview_is_open_is_left_alone() {
    let (_dir, _a, mut b, history, [bank, ..]) = a_sync_with_every_kind_of_change();
    let copy = b
        .vault
        .open_undo_copy(history.copy.as_ref().unwrap())
        .unwrap();
    let plan = b
        .vault
        .undo_plan(Some(&copy), &undo_of(&history), &b.hasher);
    b.edit(&bank, |input| {
        input.password = Some(s("changed-during-preview"));
    });
    let undone = b
        .vault
        .undo_sync(Some(&copy), &plan, &b.hasher, &BTreeSet::new())
        .unwrap();
    assert!(undone.skipped.contains(&bank));
    assert_eq!(b.password(&bank), "changed-during-preview");
    // The vault's part stays to undo: planned again, the item is the
    // user's choice, and a second Undo puts it back.
    let again = b
        .vault
        .undo_plan(Some(&copy), &undo_of(&history), &b.hasher);
    assert!(again.plan.conflicts.iter().any(|c| c.id == bank));
    let put_back = BTreeSet::from([bank.clone()]);
    let undone = b
        .vault
        .undo_sync(Some(&copy), &again, &b.hasher, &put_back)
        .unwrap();
    assert!(undone.skipped.is_empty() && undone.failed.is_empty());
    assert_eq!(b.password(&bank), BANK_BEFORE);
}

#[test]
fn an_undo_spreads_with_the_next_sync_and_doesnt_come_back() {
    let (_dir, mut a, mut b, history, [bank, mail, gone, new]) = a_sync_with_every_kind_of_change();
    let (_, undone) = undo(&mut b, &history, |_| false);
    let returned = undone.renewed[&gone].clone();
    let synced = sync(&mut a, &mut b);
    // What Undo brought back under a new id is an added item there, with
    // nothing to ask.
    assert!(
        synced.a_plan.conflicts.is_empty(),
        "{:?}",
        synced.a_plan.conflicts
    );
    assert!(
        synced
            .a_plan
            .changes
            .iter()
            .any(|c| c.id == returned && c.op == ChangeOp::Add)
    );
    a.reopen();
    b.reopen();
    assert_eq!(a.password(&bank), BANK_BEFORE);
    assert!(!in_trash(&a, &mail));
    assert!(in_trash(&a, &new));
    assert_eq!(title_of(&a, &returned), "Gone");
    // Both files reopened, a second sync changes nothing.
    nothing_left(&mut a, &mut b);
}

#[test]
fn moves_to_the_bin_an_undo_makes_are_deletions_on_the_other_device() {
    let (_dir, mut a, mut b) = two();
    for n in 0..6 {
        a.login(&format!("Added {n}"), "added-password");
    }
    let synced = sync(&mut a, &mut b);
    undo(&mut b, &synced.b.history, |_| false);
    let next = sync(&mut a, &mut b);
    let removals = next.a_plan.changes.iter().filter(|c| c.removal).count();
    // Past `MASS_DELETE`: the conversation asks for a yes there.
    assert_eq!(removals, 6);
}

#[test]
fn a_shared_value_deleted_for_good_comes_back_with_the_environments_using_it() {
    let (_dir, mut a, mut b) = two();
    let api = a.env("api", &[("TOKEN", "shared-token-value")]);
    let web = a.env("web", &[("TOKEN", "shared-token-value")]);
    let shared_id = a
        .vault
        .share_env_variable(&api, "TOKEN", std::slice::from_ref(&web))
        .unwrap();
    a.save();
    sync(&mut a, &mut b);
    a.vault.delete_shared_value(&shared_id).unwrap();
    a.vault.empty_trash().unwrap();
    a.save();
    let synced = sync(&mut a, &mut b);
    assert_eq!(b.vault.shared_values(), []);
    let (_, undone) = undo(&mut b, &synced.b.history, |_| false);
    let back = undone.renewed.get(&shared_id).expect("a new id").clone();
    let values = b.vault.shared_values();
    assert_eq!(values.len(), 1, "{values:?}");
    assert_eq!(values[0].id, back);
    let users: BTreeSet<&str> = values[0].users.iter().map(|u| u.env_id.as_str()).collect();
    assert_eq!(users, BTreeSet::from([api.as_str(), web.as_str()]));
    for env in [&api, &web] {
        assert_eq!(b.value(env, "TOKEN"), "shared-token-value");
        let info = b.vault.environment(env).unwrap();
        assert_eq!(info.variables[0].shared.as_deref(), Some(back.as_str()));
    }
    // The other device takes it all as changes made here.
    let spread = sync(&mut a, &mut b);
    assert!(
        spread.a_plan.conflicts.is_empty(),
        "{:?}",
        spread.a_plan.conflicts
    );
    for env in [&api, &web] {
        assert_eq!(a.value(env, "TOKEN"), "shared-token-value");
        let info = a.vault.environment(env).unwrap();
        assert_eq!(info.variables[0].shared.as_deref(), Some(back.as_str()));
    }
    nothing_left(&mut a, &mut b);
}

#[test]
fn an_added_shared_value_an_environment_undo_leaves_still_uses_stays() {
    let (_dir, mut a, mut b) = two();
    let api = a.env("api", &[("TOKEN", "t1")]);
    sync(&mut a, &mut b);
    let web = a.env("web", &[("TOKEN", "t1")]);
    let shared_id = a
        .vault
        .share_env_variable(&api, "TOKEN", std::slice::from_ref(&web))
        .unwrap();
    a.save();
    let synced = sync(&mut a, &mut b);
    // Here, a new environment uses the shared value the sync added.
    let jobs = b.env("jobs", &[("TOKEN", "x")]);
    b.vault
        .share_env_variable(&api, "TOKEN", std::slice::from_ref(&jobs))
        .unwrap();
    b.save();
    let (_, undone) = undo(&mut b, &synced.b.history, |_| false);
    assert!(undone.kept >= 1);
    assert!(
        b.vault
            .shared_values()
            .iter()
            .any(|value| value.id == shared_id && !value.in_trash)
    );
    assert_eq!(b.value(&jobs, "TOKEN"), "t1");
}

#[test]
fn folders_go_back_as_they_were() {
    let (_dir, mut a, mut b) = two();
    let team = add_group(&mut a.vault, "Team");
    add_entry_in(&mut a.vault, team, "In team");
    let old = add_group(&mut a.vault, "Old");
    let in_old = add_entry_in(&mut a.vault, old, "In old");
    a.save();
    sync(&mut a, &mut b);
    // Added with an entry, renamed, deleted for good with its entry.
    let work = add_group(&mut a.vault, "Work");
    let in_work = add_entry_in(&mut a.vault, work, "In work");
    a.vault.db.group_mut(team).unwrap().name = "Crew".into();
    delete_group(&mut a.vault, old);
    a.save();
    let synced = sync(&mut a, &mut b);
    assert_eq!(group_named(&b.vault, "Crew").len(), 1);
    let (_, undone) = undo(&mut b, &synced.b.history, |_| false);
    b.reopen();
    // Added: its entry to the bin, then the folder, empty, deleted.
    assert!(in_trash(&b, &in_work.uuid().to_string()));
    assert_eq!(group_named(&b.vault, "Work"), []);
    // Renamed: its name back.
    assert_eq!(group_named(&b.vault, "Team"), [team]);
    // Deleted for good: back with a new id, its entry in it.
    let back = group_named(&b.vault, "Old");
    assert_eq!(back.len(), 1);
    assert_ne!(back[0], old);
    assert_eq!(
        undone.renewed[&old.uuid().to_string()],
        back[0].uuid().to_string()
    );
    let entry = &undone.renewed[&in_old.uuid().to_string()];
    let parent = b
        .vault
        .db
        .entry(EntryId::from_uuid(entry.parse().unwrap()))
        .unwrap()
        .parent()
        .id();
    assert_eq!(parent, back[0]);
    let spread = sync(&mut a, &mut b);
    assert!(
        spread.a_plan.conflicts.is_empty(),
        "{:?}",
        spread.a_plan.conflicts
    );
    assert_eq!(group_named(&a.vault, "Team"), [team]);
    assert_eq!(group_named(&a.vault, "Work"), []);
    assert_eq!(group_named(&a.vault, "Old"), back);
    nothing_left(&mut a, &mut b);
}

#[test]
fn an_added_folder_with_something_new_in_it_stays() {
    let (_dir, mut a, mut b) = two();
    let work = add_group(&mut a.vault, "Work");
    add_entry_in(&mut a.vault, work, "In work");
    a.save();
    let synced = sync(&mut a, &mut b);
    add_entry_in(&mut b.vault, work, "Mine");
    b.save();
    let (_, undone) = undo(&mut b, &synced.b.history, |_| false);
    assert_eq!(group_named(&b.vault, "Work"), [work]);
    assert!(undone.kept >= 1);
}

#[test]
fn without_its_copy_only_what_the_sync_added_goes() {
    let (_dir, _a, mut b, history, [bank, _, _, new]) = a_sync_with_every_kind_of_change();
    let plan = b.vault.undo_plan(None, &undo_of(&history), &b.hasher);
    assert_eq!(plan.unavailable.len(), 3, "{:?}", plan.unavailable);
    b.vault
        .undo_sync(None, &plan, &b.hasher, &BTreeSet::new())
        .unwrap();
    assert!(in_trash(&b, &new));
    assert_eq!(b.password(&bank), BANK_AFTER);
}

#[test]
fn another_vaults_record_is_refused_and_a_lost_copy_said() {
    let (_dir, _a, b, history, _) = a_sync_with_every_kind_of_change();
    let mut record = SyncRecord::new("peer".into(), "Laptop".into(), true);
    record.vault.clone_from(&history.touched);
    record.vault_root = Some(uuid::Uuid::new_v4().to_string());
    let copy = history.copy.as_deref().map(Vec::as_slice);
    let (peer, plan, off) = history::vault_undo(&b.vault, &record, copy, &NO_LATER, &b.hasher);
    assert!(peer.is_none());
    assert_eq!(plan.plan.changes, []);
    assert_eq!(off, Some(VaultUndoOff::OtherVault));
    record.vault_root = Some(b.vault.sync_root());
    let (_, plan, off) = history::vault_undo(&b.vault, &record, None, &NO_LATER, &b.hasher);
    assert_eq!(off, Some(VaultUndoOff::NoCopy));
    assert_ne!(plan.plan.changes, []);
    let (peer, _, off) = history::vault_undo(&b.vault, &record, copy, &NO_LATER, &b.hasher);
    assert!(peer.is_some());
    assert_eq!(off, None);
}

#[test]
fn a_copy_of_another_vault_doesnt_open() {
    let (_dir, _a, b, history, _) = a_sync_with_every_kind_of_change();
    let (_other_dir, other, _) = two();
    assert!(
        other
            .vault
            .open_undo_copy(history.copy.as_ref().unwrap())
            .is_err()
    );
    assert!(b.vault.open_undo_copy(b"not a vault").is_err());
}

#[test]
fn a_new_recovery_key_reencrypts_the_copies() {
    let (dir, _a, mut b, history, _) = a_sync_with_every_kind_of_change();
    let data = dir.path().join("data");
    let key = [7; 32];
    let mut record = SyncRecord::new("peer".into(), "Laptop".into(), true);
    record.copy = Some(format!("{}.kdbx", record.id));
    history::keep(
        &data,
        &key,
        &record,
        history.copy.as_deref().map(Vec::as_slice),
    )
    .unwrap();
    let old = b.vault.share_secret();
    b.vault
        .new_recovery_key_with(
            &s("master"),
            crate::vault::KeptCopies {
                backup_dir: &b.backups,
                data_dir: Some(&data),
                synced_folder: false,
            },
            crate::vault::RecoveryMaking::default(),
        )
        .unwrap();
    let bytes = history::read_copy(&data, &record).unwrap();
    assert!(crate::vault::parse_database(&bytes, &old).is_err());
    let copy = b.vault.open_undo_copy(&bytes).unwrap();
    assert_eq!(copy.db.iter_all_entries().count(), 3);
}

/// The other computer with the folder made it: this one's history, in its own
/// data folder, is still under the key before.
#[test]
fn a_new_recovery_key_made_elsewhere_leaves_the_copies_open() {
    let (_dir, _a, mut b, history, _) = a_sync_with_every_kind_of_change();
    let paths = b.vault.paths().clone();
    let kept = crate::vault::KeptCopies {
        backup_dir: &b.backups,
        data_dir: None,
        synced_folder: true,
    };
    Vault::unlock(&paths, &s("master"))
        .unwrap()
        .new_recovery_key_with(&s("master"), kept, crate::vault::RecoveryMaking::default())
        .unwrap();
    b.vault = Vault::unlock(&paths, &s("master")).unwrap();
    let copy = b
        .vault
        .open_undo_copy(history.copy.as_ref().unwrap())
        .unwrap();
    assert_eq!(copy.db.iter_all_entries().count(), 3);
}

#[cfg(feature = "env-files")]
mod projects_and_files {
    use super::*;
    use crate::vault::envs::files::{FileLevel, SyncState};

    /// A round of `.env` files on `device`, with `state` kept between
    /// rounds as the app keeps it.
    fn round_with(
        device: &mut Device,
        dir: &std::path::Path,
        state: &mut SyncState,
    ) -> Vec<FileState> {
        let ctx = ctx(dir);
        let pulled = device.vault.env_files_pull(&ctx, state, None).unwrap();
        if pulled.vault_changed {
            device.save();
        }
        device.vault.env_files_push(&ctx, state, pulled, None);
        device
            .vault
            .env_files_status(&ctx, state)
            .into_iter()
            .map(|status| status.state)
            .collect()
    }

    /// The test the review asked for: an environment in a project, with a
    /// bound `.env` file and a variable that uses a shared value, deleted
    /// for good by a sync and then undone, is back in the same project with
    /// its binding, its file's state and its reference.
    #[test]
    fn an_environment_deleted_for_good_comes_back_into_its_project_with_its_file() {
        let (dir, mut a, mut b) = two();
        let (env, file) = project_with_env(dir.path(), &mut a, &mut b);
        let project = a.vault.environment(&env).unwrap().summary.project.unwrap();
        let other = a
            .vault
            .add_environment(&EnvInput {
                project: Some(project.clone()),
                part: String::new(),
                name: "prod".into(),
                notes: String::new(),
            })
            .unwrap();
        a.set_var(&env, "TOKEN", "shared-token-value");
        a.vault
            .share_env_variable(&env, "TOKEN", std::slice::from_ref(&other))
            .unwrap();
        a.vault
            .bind_env_file_at(&env, &file, FileLevel::Always, &ctx(dir.path()))
            .unwrap();
        a.save();
        sync(&mut a, &mut b);
        b.vault.merge_projects(&a.vault.project_records()).unwrap();
        b.save();
        let mut state = SyncState::default();
        assert_eq!(
            round_with(&mut b, dir.path(), &mut state),
            [FileState::InSync]
        );

        // Deleted for good on `a`; the sync deletes it on `b`.
        a.vault.trash_entry(&env).unwrap();
        a.vault.delete_environment(&env).unwrap();
        a.save();
        let synced = sync(&mut a, &mut b);
        assert!(b.vault.environment(&env).is_err());
        // Meanwhile the file changed on disk.
        let path = dir.path().join("shop").join(".env");
        let text = fs::read_to_string(&path).unwrap().replace("3000", "4000");
        fs::write(&path, text).unwrap();

        let (plan, undone) = undo(&mut b, &synced.b.history, |_| false);
        assert_eq!(plan.returns.len(), 1, "{:?}", plan.returns);
        assert_eq!(plan.returns[0].id, env);
        assert_eq!(plan.returns[0].projects, ["Shop"]);
        assert_eq!(plan.returns[0].lost, Vec::<String>::new());
        assert!(undone.not_back.is_empty(), "{:?}", undone.not_back);
        let back = undone.renewed[&env].clone();
        // The app moves the files' state to the new id.
        assert!(state.renew(&env, &back));

        let detail = b.vault.environment(&back).unwrap();
        assert_eq!(detail.summary.project.as_deref(), Some(project.as_str()));
        assert_eq!(detail.files, std::slice::from_ref(&file));
        let token = detail.variables.iter().find(|v| v.name == "TOKEN").unwrap();
        assert!(token.shared.is_some());
        assert_eq!(b.value(&back, "TOKEN"), "shared-token-value");
        assert!(
            b.vault
                .project(&project)
                .unwrap()
                .environments
                .contains(&back)
        );
        // The file's change goes to the vault, as it would have.
        assert_eq!(
            round_with(&mut b, dir.path(), &mut state),
            [FileState::InSync]
        );
        assert_eq!(b.value(&back, "PORT"), "4000");

        // The project's record syncs as any change to a project.
        a.vault.merge_projects(&b.vault.project_records()).unwrap();
        a.save();
        sync(&mut a, &mut b);
        assert_eq!(
            a.vault
                .environment(&back)
                .unwrap()
                .summary
                .project
                .as_deref(),
            Some(project.as_str())
        );
    }

    #[test]
    fn a_project_removed_since_is_said_and_the_environment_lands_in_personal() {
        let (dir, mut a, mut b) = two();
        let (env, _) = project_with_env(dir.path(), &mut a, &mut b);
        let project = a.vault.environment(&env).unwrap().summary.project.unwrap();
        sync(&mut a, &mut b);
        b.vault.merge_projects(&a.vault.project_records()).unwrap();
        b.save();
        a.vault.trash_entry(&env).unwrap();
        a.vault.delete_environment(&env).unwrap();
        a.save();
        let synced = sync(&mut a, &mut b);
        b.vault.remove_project(&project).unwrap();
        b.save();
        let (plan, undone) = undo(&mut b, &synced.b.history, |_| false);
        assert_eq!(plan.returns[0].lost, ["Shop"]);
        assert_eq!(plan.returns[0].projects, Vec::<String>::new());
        let back = &undone.renewed[&env];
        assert_eq!(b.vault.environment(back).unwrap().summary.project, None);
    }

    #[test]
    fn a_server_password_an_older_version_put_in_a_project_comes_back_hidden() {
        let (dir, mut a, mut b) = two();
        let (env, _) = project_with_env(dir.path(), &mut a, &mut b);
        let project = a.vault.environment(&env).unwrap().summary.project.unwrap();
        let password = a
            .vault
            .add_entry(&EntryInput {
                title: "prod".into(),
                kind: crate::vault::EntryKind::Host,
                host: Some("prod".into()),
                ..EntryInput::default()
            })
            .unwrap();
        let member = ProjectMember::Login {
            id: password.clone(),
        };
        a.vault.put_member_unchecked(&project, &member);
        a.save();
        sync(&mut a, &mut b);
        b.vault.merge_projects(&a.vault.project_records()).unwrap();
        b.save();
        delete_for_good(&mut a, &password);
        let synced = sync(&mut a, &mut b);
        let (plan, undone) = undo(&mut b, &synced.b.history, |_| false);
        // Neither the preview nor the result names the project.
        let back_plan = plan.returns.iter().find(|r| r.id == password).unwrap();
        assert_eq!(back_plan.projects, Vec::<String>::new());
        assert!(undone.not_back.is_empty(), "{:?}", undone.not_back);
        // Its new id is held, present (not written as taken out), hidden,
        // so older versions still show it there; the old one is taken out.
        let back = &undone.renewed[&password];
        let record = b
            .vault
            .project_records()
            .into_iter()
            .find(|r| r.id == project)
            .unwrap()
            .record;
        let json: serde_json::Value = serde_json::from_str(&record).unwrap();
        let presence = |id: &str| json["members"][format!("login:{id}")].clone();
        assert!(presence(back)["a"].is_number(), "{record}");
        assert!(presence(back)["r"].is_null(), "{record}");
        assert!(presence(&password)["r"].is_number(), "{record}");
        assert!(!b.vault.project(&project).unwrap().logins.contains(back));
    }

    #[test]
    fn a_login_deleted_for_good_goes_back_into_its_projects() {
        let (dir, mut a, mut b) = two();
        let (env, _) = project_with_env(dir.path(), &mut a, &mut b);
        let project = a.vault.environment(&env).unwrap().summary.project.unwrap();
        let login = a.login("Deploy", "deploy-password");
        a.vault
            .set_project_member(&project, &ProjectMember::Login { id: login.clone() }, true)
            .unwrap();
        a.save();
        sync(&mut a, &mut b);
        b.vault.merge_projects(&a.vault.project_records()).unwrap();
        b.save();
        delete_for_good(&mut a, &login);
        let synced = sync(&mut a, &mut b);
        let (_, undone) = undo(&mut b, &synced.b.history, |_| false);
        let back = &undone.renewed[&login];
        let logins = b.vault.project(&project).unwrap().logins;
        assert!(logins.contains(back), "{logins:?}");
        assert!(!logins.contains(&login));
    }
}
