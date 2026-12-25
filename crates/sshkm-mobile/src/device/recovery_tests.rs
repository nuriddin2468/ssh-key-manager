//! A new recovery key made on a computer, on its way to the phone.

use std::sync::Arc;

use sshkm_core::p2p::invite::{Invite, InviteKind};
use sshkm_core::{ExposeSecret, SecretString};

use super::sync_tests::{MASTER, Pair, add_login, paired, report, sync, titles};
use super::tests::PhoneUser;
use super::*;

/// The computer's user makes a new recovery key.
fn renew(computer: &PhoneDevice) -> SecretString {
    computer
        .vault
        .rekey(|vault, backups| {
            computer
                .here()
                .new_recovery_key(vault, &SecretString::from(MASTER), backups)
        })
        .unwrap()
}

fn sync_both(pair: &Pair) {
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
}

/// The phone's vault is under the recovery key `key`.
fn is_under(device: &PhoneDevice, key: &SecretString) -> bool {
    let secret = device.vault.read(|vault| Ok(vault.share_secret())).unwrap();
    secret.expose_secret().replace('-', "") == key.expose_secret().replace('-', "")
}

fn note(device: &PhoneDevice, of: &PhoneDevice) -> Option<KeyNote> {
    device
        .my_devices(Vec::new())
        .unwrap()
        .into_iter()
        .find(|row| row.key == of.key())
        .unwrap()
        .key_note
}

fn waits(device: &PhoneDevice) -> bool {
    device.vault.recovery_waits(device.folder.to_str().unwrap())
}

#[test]
fn the_phone_goes_over_to_a_new_recovery_key_with_its_master_password() {
    let pair = paired();
    sync_both(&pair);
    let slot = pair.phone.vault.enable_device_unlock().unwrap();
    assert!(!waits(&pair.phone));
    let new = renew(&pair.computer);
    assert_eq!(note(&pair.computer, &pair.phone), Some(KeyNote::Recovery));

    // It comes with a sync, and nothing changes until the password is typed.
    sync_both(&pair);
    assert!(waits(&pair.phone));
    assert!(!is_under(&pair.phone, &new));
    pair.phone.vault.lock();
    assert!(!waits(&pair.phone), "locked");
    pair.phone
        .vault
        .unlock_with_device(&slot.slot_id, slot.key.clone())
        .unwrap();
    assert!(waits(&pair.phone), "the fingerprint isn't enough");
    // Entries sync meanwhile.
    add_login(&pair.computer, "Mail", "p1");
    sync_both(&pair);
    assert_eq!(titles(&pair.phone), titles(&pair.computer));

    pair.phone.vault.lock();
    pair.phone.vault.unlock(MASTER.into()).unwrap();
    assert!(pair.phone.use_recovery_key("wrong".into()).is_err());
    assert!(!is_under(&pair.phone, &new));
    // Not in the middle of a conversation.
    let turn = pair.phone.turn();
    assert!(!pair.phone.use_recovery_key(MASTER.into()).unwrap());
    drop(turn);
    assert!(pair.phone.use_recovery_key(MASTER.into()).unwrap());
    assert!(is_under(&pair.phone, &new));
    assert_eq!(
        pair.phone.vault.info().unwrap().device_slots,
        Vec::<String>::new()
    );
    assert!(!waits(&pair.phone));
    assert!(!pair.phone.use_recovery_key(MASTER.into()).unwrap());

    // What is on disk opens the same, and the computer hears of it.
    pair.phone.vault.lock();
    pair.phone.vault.unlock(MASTER.into()).unwrap();
    assert!(is_under(&pair.phone, &new));
    sync_both(&pair);
    assert_eq!(note(&pair.computer, &pair.phone), None);
    assert_eq!(note(&pair.phone, &pair.computer), None);
}

#[test]
fn a_forgotten_master_password_doesnt_keep_the_phone_from_a_new_recovery_key() {
    let pair = paired();
    sync_both(&pair);
    let old = pair
        .phone
        .vault
        .read(|vault| Ok(vault.share_secret()))
        .unwrap();
    let newer = || {
        let folder = pair.phone.folder.to_str().unwrap();
        pair.phone.vault.newer_recovery_key_waits(folder)
    };
    let new = renew(&pair.computer);
    assert!(!newer());
    sync_both(&pair);
    assert!(waits(&pair.phone));
    pair.phone.vault.lock();

    // Its vault is still under the one before.
    assert!(newer());
    let open = |key: &SecretString| {
        pair.phone
            .vault
            .recover(key.expose_secret().into(), "new master".into())
    };
    assert!(open(&new).is_err());
    open(&old).unwrap();
    assert!(waits(&pair.phone));
    assert!(pair.phone.use_recovery_key("new master".into()).unwrap());
    assert!(is_under(&pair.phone, &new));

    pair.phone.vault.lock();
    assert!(!newer());
    assert!(open(&old).is_err());
    pair.phone.vault.unlock("new master".into()).unwrap();
}

#[test]
fn a_key_the_user_has_not_saved_goes_to_no_other_device() {
    let pair = paired();
    sync_both(&pair);
    renew(&pair.computer);
    let here = &pair.computer.vault;
    here.read(|vault| here.unsaved_key().note(vault)).unwrap();

    // Neither with a sync, whoever starts it,
    sync_both(&pair);
    sync(&pair.computer, Arc::default(), &pair.phone, Arc::default());
    assert!(!waits(&pair.phone));
    // nor with the vault itself, to a new computer. Nothing is connected to.
    let user = Arc::new(PhoneUser::new(Answer::Matches));
    let ui = Arc::clone(&user) as Arc<dyn ConversationUi>;
    assert_eq!(
        pair.computer.give(join_code(), ui),
        PairingEnd::Failed {
            reason: Failure::RecoveryKeyUnsaved
        }
    );
    assert!(user.steps.lock().unwrap().is_empty());

    here.recovery_key_saved().unwrap();
    sync_both(&pair);
    assert!(waits(&pair.phone));
}

/// A new computer's code; nobody listens there.
fn join_code() -> Arc<ScannedCode> {
    let key = Identity::generate().unwrap().public();
    let invite = Invite::new(
        InviteKind::Join,
        key,
        9,
        &["169.254.0.1".parse().unwrap()],
        &[],
    )
    .unwrap();
    read_code(&invite.text(), Vec::new()).unwrap()
}

#[test]
fn a_phone_added_later_has_the_key_already() {
    // The computer's vault was given under its first key: as told by both.
    let pair = paired();
    assert_eq!(note(&pair.phone, &pair.computer), None);
    sync_both(&pair);
    assert!(!waits(&pair.phone));
    assert_eq!(note(&pair.computer, &pair.phone), None);
}
