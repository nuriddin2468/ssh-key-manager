//! "Lost…" on the phone: marking a device lost here, who hears of it, and
//! what is left to do.

use std::sync::Arc;

use sshkm_core::ErrorCode;
use sshkm_core::p2p::{Identity, PeerKey};
use sshkm_core::vault::{ComputerKey, ComputerKeys};

use super::losses_tests::{marks_lost, password, reason, row, sync_from_computer, with_laptop};
use super::sync_tests::{MASTER, Pair, paired, report, sync};
use super::*;

const ED25519: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNpUlCmc71TvkrCE07soVdo7+tyEZwe3P1W0f4j58mS";
const ECDSA: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG5UkNGj+AKNaf1uJGD3gkKZtbiE8z351Z/68UZ5AivZAs/Ljeyfbcx6ahrRs8lqSAR0hKErjdCcorQ7pg34Vto=";

fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> ErrorCode {
    let CoreError::Failed { code, .. } = result.unwrap_err();
    code
}

/// The names of what is left to do on `device`.
fn left(device: &PhoneDevice) -> Vec<String> {
    let lost = device.lost_devices().unwrap();
    lost.into_iter().map(|lost| lost.name).collect()
}

fn syncs(pair: &Pair) {
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
}

#[test]
fn a_device_marked_lost_here_is_out_and_the_others_hear_of_it() {
    let (pair, laptop) = with_laptop();
    let before = pair.phone.own_keys()[0].name();
    let mark = |yes| pair.phone.mark_lost(&laptop, Vec::new(), yes);
    // Only with the user's own yes.
    assert_eq!(code(mark(password("wrong"))), ErrorCode::WrongPassphrase);
    assert_eq!(code(mark(Authorization::NotYet)), ErrorCode::InvalidInput);
    assert!(row(&pair.phone, &laptop).is_some());
    assert_eq!(pair.phone.own_keys()[0].name(), before);
    assert_eq!(pair.phone.lost_device(&laptop).unwrap(), None);
    assert_eq!(left(&pair.phone), [""; 0]);

    mark(password(MASTER)).unwrap();
    assert!(row(&pair.phone, &laptop).is_none());
    let own = pair.phone.own_keys()[0].name();
    assert_ne!(own, before);
    let lost = pair.phone.lost_device(&laptop).unwrap().unwrap();
    assert_eq!((lost.name.as_str(), lost.phone), ("Laptop", false));
    assert!(!lost.told && lost.keys.is_empty() && !lost.recovery_renewed);
    // The computer isn't on the new key: it may not have heard.
    assert_eq!(lost.unheard, ["MacBook Pro"]);
    assert_eq!(left(&pair.phone), ["Laptop"]);
    // Marked once.
    assert_eq!(code(mark(password(MASTER))), ErrorCode::NotFound);

    // The computer asks its own user, and then both are on one key.
    let (phone, computer) = sync_from_computer(&pair);
    assert_eq!(
        (reason(&phone), reason(&computer)),
        (Failure::PeerLossAsked, Failure::LossAsked)
    );
    pair.computer
        .answer_loss(
            &laptop,
            &pair.phone.key(),
            LossAnswer::Device,
            Some(password(MASTER)),
        )
        .unwrap();
    // Answered there: the rest is left to the device it was marked on.
    assert_eq!(left(&pair.computer), [""; 0]);
    syncs(&pair);
    assert_eq!(
        pair.computer.own_keys()[0].name(),
        pair.phone.own_keys()[0].name()
    );
    let lost = pair.phone.lost_device(&laptop).unwrap().unwrap();
    assert_eq!(lost.unheard, [""; 0]);

    // Another loss of it isn't this one.
    pair.phone
        .lost_handled(&laptop, "2026-01-01T00:00:00Z")
        .unwrap();
    assert_eq!(left(&pair.phone), ["Laptop"]);
    pair.phone.lost_handled(&laptop, &lost.lost).unwrap();
    assert_eq!(left(&pair.phone), [""; 0]);
    // It stays lost.
    assert!(pair.phone.lost_device(&laptop).unwrap().is_some());
}

#[test]
fn a_device_that_a_sync_brought_can_be_marked_lost_along() {
    let (pair, laptop) = with_laptop();
    let computer = pair.computer.key();
    let brought = || {
        let ahead = pair.phone.loss_ahead(&computer).unwrap();
        assert_eq!(ahead.device.name, "MacBook Pro");
        ahead.brought
    };
    let [other] = brought().try_into().unwrap();
    assert_eq!(
        (other.key.as_str(), other.name.as_str()),
        (laptop.as_str(), "Laptop")
    );
    assert_eq!(other.from.as_deref(), Some("MacBook Pro"));
    // The lost one itself isn't among them.
    assert_eq!(pair.phone.loss_ahead(&laptop).unwrap().brought, []);
    pair.phone.are_mine(vec![laptop.clone()]).unwrap();
    assert_eq!(brought(), []);

    // One this user added goes only by itself, and this phone never.
    let mark = |device: &str, also: &[&str]| {
        let also = also.iter().map(|key| (*key).to_owned()).collect();
        pair.phone.mark_lost(device, also, password(MASTER))
    };
    let me = pair.phone.key();
    assert_eq!(code(mark(&laptop, &[&computer])), ErrorCode::NotFound);
    assert_eq!(code(mark(&computer, &[&me])), ErrorCode::NotFound);
    assert_eq!(code(mark(&me, &[])), ErrorCode::NotFound);
    assert_eq!(code(pair.phone.loss_ahead(&me)), ErrorCode::NotFound);
    assert_eq!(left(&pair.phone), [""; 0]);
    assert!(row(&pair.phone, &computer).is_some() && row(&pair.phone, &laptop).is_some());

    mark(&computer, &[&laptop]).unwrap();
    assert!(row(&pair.phone, &computer).is_none() && row(&pair.phone, &laptop).is_none());
    let mut names = left(&pair.phone);
    names.sort();
    assert_eq!(names, ["Laptop", "MacBook Pro"]);
    // Neither gets in any more.
    assert_eq!(reason(&sync_from_computer(&pair).0), Failure::NotOwn);
}

#[test]
fn a_device_removed_before_can_still_be_marked_lost() {
    let (pair, laptop) = with_laptop();
    assert_eq!(pair.phone.removed_devices().unwrap(), []);
    pair.phone
        .vault
        .change(|vault| vault.remove_own_device(&laptop))
        .unwrap();
    let [removed] = pair.phone.removed_devices().unwrap().try_into().unwrap();
    assert_eq!((removed.name.as_str(), removed.phone), ("Laptop", false));
    assert_eq!(
        pair.phone.loss_ahead(&laptop).unwrap().device.name,
        "Laptop"
    );
    pair.phone
        .mark_lost(&laptop, Vec::new(), password(MASTER))
        .unwrap();
    assert_eq!(pair.phone.removed_devices().unwrap(), []);
    assert_eq!(left(&pair.phone), ["Laptop"]);

    // Found and added again: nothing is left of that loss.
    let key = PeerKey::from_base64(&laptop).unwrap();
    pair.phone
        .vault
        .change(|vault| vault.add_own_device(&key, "Laptop"))
        .unwrap();
    assert_eq!(left(&pair.phone), [""; 0]);
    assert_eq!(pair.phone.lost_device(&laptop).unwrap(), None);
}

#[test]
fn a_device_removed_here_syncs_no_more_and_the_others_hear_of_it() {
    let (pair, laptop) = with_laptop();
    let (me, computer) = (pair.phone.key(), pair.computer.key());
    for other in [me.as_str(), "", "not a key"] {
        assert_eq!(code(pair.phone.remove_device(other)), ErrorCode::NotFound);
    }
    pair.phone.remove_device(&laptop).unwrap();
    assert!(row(&pair.phone, &laptop).is_none());
    assert_eq!(code(pair.phone.remove_device(&laptop)), ErrorCode::NotFound);
    let [removed] = pair.phone.removed_devices().unwrap().try_into().unwrap();
    assert_eq!(removed.name, "Laptop");
    // It wasn't lost: the key the others share stays, and nobody is asked.
    let own = pair.phone.own_keys()[0].name();
    syncs(&pair);
    assert!(row(&pair.computer, &laptop).is_none());
    assert_eq!(pair.phone.own_keys()[0].name(), own);

    assert!(row(&pair.phone, &computer).unwrap().last_sync.is_some());
    pair.phone.remove_device(&computer).unwrap();
    assert_eq!(reason(&sync_from_computer(&pair).0), Failure::NotOwn);
    // Added again, it starts anew.
    let key = PeerKey::from_base64(&computer).unwrap();
    pair.phone
        .vault
        .change(|vault| vault.add_own_device(&key, "MacBook Pro"))
        .unwrap();
    assert_eq!(row(&pair.phone, &computer).unwrap().last_sync, None);
}

#[test]
fn a_lost_devices_keys_are_named_and_who_else_may_need_one() {
    let pair = paired();
    let [laptop, mini] = [0, 1].map(|_| Identity::generate().unwrap());
    let keys = |lines: &[(&str, &str)], more| ComputerKeys {
        keys: lines
            .iter()
            .map(|(line, name)| ComputerKey::of_file(line, name).unwrap())
            .collect(),
        more,
    };
    pair.phone
        .vault
        .change(|vault| {
            vault.add_own_device(&laptop.public(), "Laptop")?;
            vault.add_own_device(&mini.public(), "Mac mini")?;
            let told = keys(&[(ED25519, "id_ed25519"), (ECDSA, "work")], true);
            vault.set_own_ssh_keys(&laptop, &told)?;
            vault.set_own_ssh_keys(&mini, &keys(&[(ECDSA, "copied")], false))
        })
        .unwrap();
    let laptop = laptop.public().to_string();
    pair.phone
        .mark_lost(&laptop, Vec::new(), password(MASTER))
        .unwrap();
    let lost = pair.phone.lost_device(&laptop).unwrap().unwrap();
    assert!(lost.told && lost.more);
    let [first, second] = lost.keys.try_into().unwrap();
    assert_eq!(
        (first.name.as_deref(), first.kind.as_str()),
        (Some("id_ed25519"), "Ed25519")
    );
    assert!(first.fingerprint.starts_with("SHA256:"));
    assert_eq!((first.maybe, first.agent), (vec![], false));
    assert_eq!(second.kind, "ECDSA P-256");
    assert_eq!(second.maybe, ["Mac mini"]);
}

#[test]
fn a_lost_phone_has_the_one_key_it_told() {
    let (pair, _) = with_laptop();
    // The other end of the pair is a phone too, by this one's record.
    let other = Identity::generate().unwrap();
    pair.phone
        .vault
        .change(|vault| {
            vault.add_own_phone(&other.public(), "Pixel")?;
            vault.set_own_ssh_key(&other, &format!("{ECDSA} pixel"))
        })
        .unwrap();
    let key = other.public().to_string();
    pair.phone
        .mark_lost(&key, Vec::new(), password(MASTER))
        .unwrap();
    let lost = pair.phone.lost_device(&key).unwrap().unwrap();
    assert!(lost.phone && lost.told && !lost.more);
    let [only] = lost.keys.try_into().unwrap();
    assert_eq!((only.name, only.kind.as_str()), (None, "ECDSA P-256"));
}

#[test]
fn marking_it_here_answers_the_question_about_it() {
    let (pair, laptop) = with_laptop();
    marks_lost(&pair.computer, &laptop);
    sync_from_computer(&pair);
    assert_eq!(pair.phone.loss_questions().unwrap().len(), 1);
    pair.phone
        .mark_lost(&laptop, Vec::new(), password(MASTER))
        .unwrap();
    assert_eq!(pair.phone.loss_questions().unwrap(), []);
    syncs(&pair);
}

#[cfg(unix)]
#[test]
fn a_loss_that_cant_be_saved_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;

    let (pair, laptop) = with_laptop();
    let before = pair.phone.own_keys()[0].name();
    let vault = pair.phone.folder.with_file_name("vault");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&vault, mode(0o500)).unwrap();
    let marked = pair.phone.mark_lost(&laptop, Vec::new(), password(MASTER));
    std::fs::set_permissions(&vault, mode(0o700)).unwrap();
    assert!(marked.is_err());
    assert!(row(&pair.phone, &laptop).is_some());
    assert_eq!(pair.phone.own_keys()[0].name(), before);
    assert_eq!(left(&pair.phone), [""; 0]);
    pair.phone
        .mark_lost(&laptop, Vec::new(), password(MASTER))
        .unwrap();
}

#[test]
fn what_is_left_survives_a_lock_and_a_broken_list_loses_only_the_reminder() {
    let (pair, laptop) = with_laptop();
    pair.phone
        .mark_lost(&laptop, Vec::new(), password(MASTER))
        .unwrap();
    let losses = pair.phone.vault.read(|vault| Ok(vault.lost_devices()));
    let list = pair.phone.folder.join("lost.json");
    std::fs::write(&list, "not it").unwrap();
    assert_eq!(left(&pair.phone), [""; 0]);
    assert!(pair.phone.lost_device(&laptop).unwrap().is_some());

    // The vault locks right after the loss is saved.
    pair.phone.vault.lock();
    pair.phone.marked_lost(&losses.unwrap(), true);
    assert!(pair.phone.lost_devices().is_err());
    pair.phone.vault.unlock(MASTER.to_owned()).unwrap();
    assert_eq!(left(&pair.phone), ["Laptop"]);
}

#[test]
fn two_done_with_at_once_are_both_done_with() {
    let (pair, laptop) = with_laptop();
    pair.phone
        .mark_lost(&pair.computer.key(), vec![laptop], password(MASTER))
        .unwrap();
    let lost = pair.phone.lost_devices().unwrap();
    assert_eq!(lost.len(), 2);
    std::thread::scope(|scope| {
        // A save holds the vault while both wait for it.
        let done = |_: &sshkm_core::vault::Vault| {
            for device in &lost {
                scope.spawn(|| {
                    let handled = pair.phone.lost_handled(&device.key, &device.lost);
                    handled.unwrap();
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            Ok(())
        };
        pair.phone.vault.read(done).unwrap();
    });
    assert_eq!(left(&pair.phone), [""; 0]);
}

#[test]
fn a_false_word_leaves_its_sender_to_deal_with_here() {
    let (pair, laptop) = with_laptop();
    marks_lost(&pair.computer, &laptop);
    sync_from_computer(&pair);
    pair.phone
        .answer_loss(
            &laptop,
            &pair.computer.key(),
            LossAnswer::By,
            Some(password(MASTER)),
        )
        .unwrap();
    assert_eq!(left(&pair.phone), ["MacBook Pro"]);
}
