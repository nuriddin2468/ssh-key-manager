//! A device that is lost, as the phone hears of it from a computer: the
//! question, its answers, and the key the user's devices share after it.

use std::sync::Arc;

use sshkm_core::p2p::Identity;
use sshkm_core::p2p::conversation::Device as _;
use sshkm_core::p2p::conversation::losses::Here;

use super::side::PhoneSide;
use super::sync_tests::{MASTER, Pair, paired, report, sync};
use super::tests::PhoneUser;
use super::*;

/// The computer marks `device` lost, as its app does.
pub(super) fn marks_lost(computer: &PhoneDevice, device: &str) {
    let here: Here<'_> = computer.here();
    computer
        .vault
        .change(|vault| here.mark_lost(vault, &[device]))
        .unwrap();
}

/// The phone and the computer, both with a laptop of the user's, and the
/// laptop's key.
pub(super) fn with_laptop() -> (Pair, String) {
    let pair = paired();
    let laptop = Identity::generate().unwrap().public();
    pair.computer
        .vault
        .change(|vault| vault.add_own_device(&laptop, "Laptop"))
        .unwrap();
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    assert!(row(&pair.phone, &laptop.to_string()).is_some());
    (pair, laptop.to_string())
}

pub(super) fn row(device: &PhoneDevice, key: &str) -> Option<MyDevice> {
    device
        .my_devices(Vec::new())
        .unwrap()
        .into_iter()
        .find(|device| device.key == key)
}

pub(super) fn reason(end: &SyncEnd) -> Failure {
    match end {
        SyncEnd::Failed { reason, .. } => *reason,
        SyncEnd::Synced { .. } => panic!("synced"),
    }
}

pub(super) fn password(password: &str) -> Authorization {
    Authorization::MasterPassword {
        password: password.into(),
    }
}

#[test]
fn a_new_computer_gets_no_key_a_lost_device_may_have() {
    let (pair, laptop) = with_laptop();
    let first = pair.phone.own_keys()[0].name();
    // As a version before this marked it: the key stays.
    pair.phone
        .vault
        .change(|vault| vault.mark_lost(&laptop))
        .unwrap();
    assert_eq!(pair.phone.own_keys()[0].name(), first);
    let user = PhoneUser::new(Answer::Matches);
    let side = PhoneSide::adding(&pair.phone, &user);
    let _given = side.share_vault().unwrap();
    assert_ne!(pair.phone.own_keys()[0].name(), first);
}

/// The phone and the computer sync, the computer connecting: how it ended
/// on the phone, and on the computer.
pub(super) fn sync_from_computer(pair: &Pair) -> (SyncEnd, SyncEnd) {
    let (computer, phone) = sync(&pair.computer, Arc::default(), &pair.phone, Arc::default());
    (phone, computer)
}

#[test]
fn the_phone_asks_its_user_and_then_both_are_on_one_new_key() {
    let (pair, laptop) = with_laptop();
    let first = pair.phone.own_keys()[0].name();
    marks_lost(&pair.computer, &laptop);
    let renewed = pair.computer.own_keys()[0].name();

    // Whoever connects, the sync ends on the question.
    let (phone, computer) = sync_from_computer(&pair);
    assert_eq!(
        (reason(&phone), reason(&computer)),
        (Failure::LossAsked, Failure::PeerLossAsked)
    );
    let [question] = pair.phone.loss_questions().unwrap().try_into().unwrap();
    assert_eq!(question.device.name, "Laptop");
    assert_eq!(question.device.from.as_deref(), Some("MacBook Pro"));
    assert_eq!(question.by.key, pair.computer.key());
    assert_eq!(question.by.from, None);
    // The computer is met under the key both have, and the phone's own
    // names say nothing of a new one yet.
    assert_eq!(pair.phone.presence_names().len(), 1);
    assert_eq!(pair.computer.presence_names().len(), 2);
    assert_eq!(
        row(&pair.computer, &pair.phone.key()).unwrap().key_note,
        Some(KeyNote::Behind)
    );

    // A yes needs the user's own.
    let answer = |yes| {
        pair.phone
            .answer_loss(&laptop, &pair.computer.key(), LossAnswer::Device, yes)
    };
    assert!(answer(None).is_err());
    assert!(answer(Some(Authorization::NotYet)).is_err());
    assert!(answer(Some(password("wrong"))).is_err());
    assert!(row(&pair.phone, &laptop).is_some());
    assert_eq!(pair.phone.loss_questions().unwrap().len(), 1);
    answer(Some(password(MASTER))).unwrap();
    assert_eq!(pair.phone.loss_questions().unwrap(), []);
    assert!(row(&pair.phone, &laptop).is_none());
    // Answered: it isn't answered twice.
    assert!(answer(Some(password(MASTER))).is_err());

    // The phone made a key too, and the next sync leaves both on one of the
    // two.
    let own = pair.phone.own_keys()[0].name();
    assert!(own != first && own != renewed);
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    let shared = pair.phone.own_keys()[0].name();
    assert!([own, renewed].contains(&shared));
    assert_eq!(pair.computer.own_keys()[0].name(), shared);
    let computer = row(&pair.phone, &pair.computer.key()).unwrap();
    assert_eq!((computer.key_note, computer.through_lost), (None, false));
    report(&sync_from_computer(&pair).0);
}

#[test]
fn the_phone_can_say_that_the_sender_is_the_lost_one() {
    let (pair, laptop) = with_laptop();
    marks_lost(&pair.computer, &laptop);
    sync_from_computer(&pair);
    let theirs = pair.computer.own_keys()[0].name();
    let slot = pair.phone.vault.enable_device_unlock().unwrap();
    pair.phone
        .answer_loss(
            &laptop,
            &pair.computer.key(),
            LossAnswer::By,
            Some(Authorization::DeviceKey {
                slot_id: slot.slot_id,
                key: slot.key,
            }),
        )
        .unwrap();
    assert!(row(&pair.phone, &pair.computer.key()).is_none());
    // The laptop stays, and says that it came through the lost computer
    // until the user says that it is theirs.
    assert!(row(&pair.phone, &laptop).unwrap().through_lost);
    pair.phone.are_mine(vec![laptop.clone()]).unwrap();
    let after = row(&pair.phone, &laptop).unwrap();
    assert!(!after.through_lost);
    assert_eq!(after.key_note, Some(KeyNote::Behind));
    // The phone made a key of its own, not the computer's, and the computer
    // gets no further.
    assert_ne!(pair.phone.own_keys()[0].name(), theirs);
    assert_eq!(reason(&sync_from_computer(&pair).0), Failure::NotOwn);
}

#[test]
fn neither_needs_no_password_and_the_syncs_go_on() {
    let (pair, laptop) = with_laptop();
    marks_lost(&pair.computer, &laptop);
    sync_from_computer(&pair);
    pair.phone
        .answer_loss(&laptop, &pair.computer.key(), LossAnswer::Neither, None)
        .unwrap();
    assert_eq!(pair.phone.loss_questions().unwrap(), []);
    report(&sync_from_computer(&pair).0);
    assert!(row(&pair.phone, &laptop).is_some());
}

#[test]
fn a_device_under_two_names_is_met_under_the_latest_key_the_phone_has() {
    let (pair, laptop) = with_laptop();
    marks_lost(&pair.computer, &laptop);
    let [new, old] = pair.computer.presence_names().try_into().unwrap();
    let service = |name: &str, address: &str| FoundService {
        name: name.into(),
        addresses: vec![address.into()],
        port: 4000,
        version: Some("2".into()),
    };
    let both = |new: &str| vec![service(&old, "192.168.1.24"), service(new, "192.168.1.25")];
    let home = || {
        vec![LocalNetwork {
            address: "192.168.1.40".into(),
            prefix: 24,
        }]
    };
    // Without the new key, only the name under the one it has says anything.
    let [found] = pair.phone.recognize(both(&new), home()).try_into().unwrap();
    assert_eq!(found.addresses, ["192.168.1.24:4000"]);
    assert_eq!(found.under, Some(pair.phone.own_keys()[0].name()));

    sync_from_computer(&pair);
    pair.phone
        .answer_loss(
            &laptop,
            &pair.computer.key(),
            LossAnswer::Device,
            Some(password(MASTER)),
        )
        .unwrap();
    report(&sync_from_computer(&pair).0);
    // Of the two new keys one stayed: the computer's name under that one.
    let new = pair.computer.presence_names().swap_remove(0);
    for services in [both(&new), both(&new).into_iter().rev().collect()] {
        let [found] = pair.phone.recognize(services, home()).try_into().unwrap();
        assert_eq!(found.addresses, ["192.168.1.25:4000"]);
        assert_eq!(found.under, Some(pair.computer.own_keys()[0].name()));
    }
}
