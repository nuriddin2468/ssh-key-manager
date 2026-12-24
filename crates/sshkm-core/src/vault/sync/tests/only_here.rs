use time::{Duration, OffsetDateTime};

use super::*;
use crate::p2p::Identity;
use crate::vault::projects::{ProjectColor, ProjectInput};

fn only(device: &Device, at: Option<OffsetDateTime>) -> Vec<(OnlyHereKind, String, bool)> {
    let last = LastSync {
        vault: &device.base,
        at,
    };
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
    assert_eq!(only(&a, None).len(), 3);

    sync(&mut a, &mut b);
    assert_eq!(only(&a, None), []);
    assert_eq!(only(&b, None), []);

    a.edit(&mail, |input| input.password = Some(s("two")));
    a.login("Bank", "one");
    let staging = a.env("staging", &[("TOKEN", "2")]);
    assert_eq!(
        only(&a, None),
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
        only(&a, None),
        [(OnlyHereKind::Environment, "staging".into(), true)]
    );
    // What the other device changed since is there: nothing of it is only
    // here.
    b.edit(&mail, |input| input.password = Some(s("three")));
    assert_eq!(only(&a, None).len(), 1);
}

#[test]
fn one_device_that_has_it_is_enough() {
    let (_dir, mut a, mut b) = two();
    a.login("Mail", "one");
    sync(&mut a, &mut b);
    let had = a.base.clone();
    a.login("Bank", "one");
    let both = [
        LastSync {
            vault: &VaultBase::default(),
            at: None,
        },
        LastSync {
            vault: &had,
            at: None,
        },
    ];
    let only = a.vault.only_here(&both, &a.hasher);
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].title, "Bank");
}

#[test]
fn deleted_entries_do_not_count() {
    let (_dir, mut a, _b) = two();
    let old = a.login("Old", "one");
    a.vault.trash_entry(&old).unwrap();
    a.vault.delete_entry(&old).unwrap();
    a.save();
    assert_eq!(only(&a, None), []);
    let gone = a.login("Gone", "one");
    a.vault.trash_entry(&gone).unwrap();
    assert_eq!(only(&a, None), []);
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
    assert_eq!(
        only(&a, None),
        [(OnlyHereKind::Login, "Mail".into(), false)]
    );
}

#[test]
fn projects_and_contacts_go_by_when_they_changed() {
    let (_dir, mut a, _b) = two();
    a.vault
        .add_project(&ProjectInput {
            name: "Shop".into(),
            color: ProjectColor::default(),
        })
        .unwrap();
    let ann = Identity::generate().unwrap().public();
    a.vault.add_contact(&ann, "Ann").unwrap();
    let now = OffsetDateTime::now_utc();
    let before = Some(now - Duration::hours(1));
    let after = Some(now + Duration::hours(1));
    let all = [
        (OnlyHereKind::Project, "Shop".to_owned(), false),
        (OnlyHereKind::Contact, "Ann".to_owned(), false),
    ];
    assert_eq!(only(&a, None), all);
    assert_eq!(only(&a, before), all);
    assert_eq!(only(&a, after), []);
    a.vault.remove_contact(&ann.to_string());
    assert_eq!(only(&a, before).len(), 1);
}
