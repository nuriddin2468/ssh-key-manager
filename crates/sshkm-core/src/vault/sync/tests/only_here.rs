use std::collections::BTreeMap;

use super::*;
use crate::p2p::Identity;
use crate::vault::projects::{ProjectColor, ProjectInput};

static ALIKE: BTreeMap<String, bool> = BTreeMap::new();

fn last(vault: &VaultBase) -> LastSync<'_> {
    LastSync {
        vault,
        apart: &ALIKE,
        records: None,
    }
}

fn only(device: &Device) -> Vec<(OnlyHereKind, String, bool)> {
    let last = last(&device.base);
    device
        .vault
        .only_here(&[last], &device.hasher)
        .into_iter()
        .map(|item| (item.kind, item.title, item.changed))
        .collect()
}

#[test]
fn new_and_changed_entries_are_only_here() {
    let (_dir, mut a, mut b) = two();
    let mail = a.login("Mail", "one");
    a.login("Wiki", "one");
    a.env("prod", &[("TOKEN", "1")]);
    // Before any sync, all of it.
    assert_eq!(only(&a).len(), 3);

    sync(&mut a, &mut b);
    assert_eq!(only(&a), []);
    assert_eq!(only(&b), []);

    a.edit(&mail, |input| input.password = Some(s("two")));
    a.login("Bank", "one");
    let staging = a.env("staging", &[("TOKEN", "2")]);
    assert_eq!(
        only(&a),
        [
            (OnlyHereKind::Login, "Bank".into(), false),
            (OnlyHereKind::Login, "Mail".into(), true),
            (OnlyHereKind::Environment, "staging".into(), false),
        ]
    );
    // A value alone is a change, too.
    sync(&mut a, &mut b);
    a.set_var(&staging, "TOKEN", "3");
    assert_eq!(
        only(&a),
        [(OnlyHereKind::Environment, "staging".into(), true)]
    );
    // What the other device changed since is there: nothing of it is only
    // here.
    b.edit(&mail, |input| input.password = Some(s("three")));
    assert_eq!(only(&a).len(), 1);
}

#[test]
fn one_device_that_has_it_is_enough() {
    let (_dir, mut a, mut b) = two();
    a.login("Mail", "one");
    sync(&mut a, &mut b);
    let had = a.base.clone();
    a.login("Bank", "one");
    let never = VaultBase::default();
    let both = [last(&never), last(&had)];
    let only = a.vault.only_here(&both, &a.hasher);
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].title, "Bank");
}

#[test]
fn what_a_sync_left_apart_is_only_here() {
    let (_dir, mut a, mut b) = two();
    let gone = a.login("Gone there", "one");
    let other = a.login("Other there", "one");
    a.login("Mail", "one");
    sync(&mut a, &mut b);
    let apart = BTreeMap::from([(gone, false), (other, true)]);
    assert!(apart.keys().all(|id| a.base.base.items.contains_key(id)));
    let left = LastSync {
        apart: &apart,
        ..last(&a.base)
    };
    let only = |others: &[LastSync<'_>]| -> Vec<(String, bool)> {
        a.vault
            .only_here(others, &a.hasher)
            .into_iter()
            .map(|item| (item.title, item.changed))
            .collect()
    };
    assert_eq!(
        only(&[left]),
        [("Gone there".into(), false), ("Other there".into(), true)]
    );
    // Another device that has them alike is enough still.
    let left = LastSync {
        apart: &apart,
        ..last(&a.base)
    };
    assert_eq!(only(&[left, last(&a.base)]), []);
}

#[test]
fn deleted_entries_do_not_count() {
    let (_dir, mut a, _b) = two();
    let old = a.login("Old", "one");
    a.vault.trash_entry(&old).unwrap();
    a.vault.delete_entry(&old).unwrap();
    a.save();
    assert_eq!(only(&a), []);
    let gone = a.login("Gone", "one");
    a.vault.trash_entry(&gone).unwrap();
    assert_eq!(only(&a), []);
}

#[test]
fn what_is_kept_on_this_computer_is_only_here() {
    let (_dir, mut a, mut b) = two();
    let mail = a.login("Mail", "one");
    sync(&mut a, &mut b);
    let uuid = EntryId::from_uuid(mail.parse().unwrap());
    a.vault
        .db
        .entry_mut(uuid)
        .unwrap()
        .custom_data
        .insert(LOCAL.into(), CustomDataItem::default());
    assert_eq!(only(&a), [(OnlyHereKind::Login, "Mail".into(), false)]);
}

#[test]
fn projects_and_contacts_go_by_what_each_device_had() {
    let (_dir, mut a, _b) = two();
    a.vault
        .add_project(&ProjectInput {
            name: "Shop".into(),
            color: ProjectColor::default(),
        })
        .unwrap();
    let ann = Identity::generate().unwrap().public();
    a.vault.add_contact(&ann, "Ann").unwrap();
    let had = record_times(&a.vault.project_records(), &a.vault.contact_records());
    assert_eq!(had.len(), 2);
    let none = BTreeMap::new();
    let only = |records: &[&BTreeMap<String, i64>]| -> Vec<(String, bool)> {
        let others: Vec<LastSync<'_>> = records
            .iter()
            .map(|records| LastSync {
                records: Some(records),
                ..last(&a.base)
            })
            .collect();
        a.vault
            .only_here(&others, &a.hasher)
            .into_iter()
            .map(|item| (item.title, item.changed))
            .collect()
    };
    let all = [("Shop".into(), false), ("Ann".into(), false)];
    assert_eq!(only(&[&none]), all);
    assert_eq!(only(&[&none, &had]), []);
    // A device whose sync doesn't say which it has may have none of them.
    let unknown: Vec<_> = self::only(&a)
        .into_iter()
        .map(|(_, title, changed)| (title, changed))
        .collect();
    assert_eq!(unknown, all);
    let older: BTreeMap<String, i64> = had.iter().map(|(id, at)| (id.clone(), at - 1)).collect();
    assert_eq!(
        only(&[&older]),
        [("Shop".into(), true), ("Ann".into(), true)]
    );
    // One the user removed is nothing to lose.
    a.vault.remove_contact(&ann.to_string());
    let left = LastSync {
        records: Some(&none),
        ..last(&a.base)
    };
    assert_eq!(a.vault.only_here(&[left], &a.hasher).len(), 1);
}
