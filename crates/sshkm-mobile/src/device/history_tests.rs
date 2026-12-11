//! The sync history on the phone: a sync with the scripted computer side
//! kept as a record, listed, opened and undone, part by part, by the rule
//! all devices share.

use std::sync::Arc;

use sshkm_core::ErrorCode;
use sshkm_core::sync::history;
use sshkm_core::vault::{EntryInput, SecretField};
use sshkm_core::{ExposeSecret as _, SecretString};

use super::history::{UndoChoices, UndoOp, UndoVaultOff};
use super::sync_tests::{
    MASTER, Pair, add_login, host_config, paired, report, sync, titles, write_hosts,
};
use crate::{CoreError, HostsWrite};

const SERVER_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// The computer has a login, a host and a server key, and syncs them to the
/// phone: the id of the record the phone kept, and the login's.
fn synced() -> (Pair, String, String) {
    let pair = paired();
    let bank = add_login(&pair.computer, "Bank", "b1");
    write_hosts(&pair.computer, "Host web\n  HostName 10.0.0.2\n");
    let known = pair.computer.hosts.read().unwrap();
    pair.computer
        .hosts
        .replace(&HostsWrite {
            known_hosts: Some(format!("db ssh-ed25519 {SERVER_KEY}\n")),
            known_revision: known.known_revision(),
            ..HostsWrite::default()
        })
        .unwrap();
    let (phone, _) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let record = report(&phone).record.clone().expect("a record to undo");
    (pair, record, bank)
}

fn code(error: &CoreError) -> ErrorCode {
    let CoreError::Failed { code, .. } = error;
    *code
}

fn set_password(pair: &Pair, id: &str, password: &str) {
    pair.phone
        .vault
        .change(|vault| {
            let entry = vault.entry(id)?;
            vault.update_entry(
                id,
                &EntryInput {
                    title: entry.summary.title.clone(),
                    password: Some(SecretString::from(password)),
                    ..EntryInput::default()
                },
            )
        })
        .unwrap();
}

fn password(pair: &Pair, id: &str) -> String {
    pair.phone
        .vault
        .read(|vault| {
            Ok(vault
                .secret(id, SecretField::Password)?
                .expose_secret()
                .to_owned())
        })
        .unwrap()
}

#[test]
fn a_sync_is_listed_opened_and_undone_every_part() {
    let (pair, id, bank) = synced();
    let listed = pair.phone.sync_history();
    assert_eq!(listed.len(), 1);
    let item = &listed[0];
    assert_eq!(item.id, id);
    assert!(item.undoable && item.undone.is_none() && item.undone_in_part.is_none());
    let counts = item.counts.as_ref().unwrap();
    assert_eq!(
        (counts.logins.added, counts.hosts.added, counts.keys_added),
        (1, 1, 1)
    );

    let record = pair.phone.sync_history_record(&id).unwrap();
    assert_eq!(record.items.len(), 1);
    assert_eq!(record.items[0].label, "Bank");
    assert_eq!(record.hosts[0].id, "web");
    assert!(record.keys[0].fingerprint.starts_with("SHA256:"));

    let preview = pair.phone.undo_preview(&id).unwrap();
    assert_eq!(preview.vault.len(), 1);
    assert_eq!(preview.vault[0].op, UndoOp::Delete);
    assert_eq!(preview.hosts[0].op, UndoOp::Delete);
    assert_eq!(preview.keys.len(), 1);
    assert!(!preview.settled && preview.vault_off.is_none());

    let done = pair.phone.undo(&id, UndoChoices::default()).unwrap();
    assert_eq!(
        (done.logins.removed, done.hosts.removed, done.keys_removed),
        (1, 1, 1)
    );
    assert!(!done.partly && !done.hosts_left && !done.keys_left && !done.vault_left);
    assert!(!titles(&pair.phone).contains(&"Bank".to_owned()));
    assert!(!host_config(&pair.phone).contains("web"));
    assert!(
        !pair
            .phone
            .hosts
            .read()
            .unwrap()
            .known_hosts
            .contains(SERVER_KEY)
    );
    // A kept backup of each file that lost lines: the host blocks and the
    // server keys.
    let kept = |file: &str| {
        std::fs::read_dir(pair.phone.hosts.backups())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(file) && name.ends_with(".kept.bak"))
            .count()
    };
    assert_eq!((kept("config."), kept("known_hosts.")), (1, 1));
    let item = &pair.phone.sync_history()[0];
    assert!(item.undone.is_some() && !item.undoable);
    // Undone: a second Undo is refused.
    assert_eq!(
        code(&pair.phone.undo_preview(&id).unwrap_err()),
        ErrorCode::AlreadyExists
    );
    // The login went to the recycle bin, not for good.
    assert!(pair.phone.vault.read(|vault| vault.entry(&bank)).is_ok());
}

#[test]
fn an_item_changed_while_the_preview_is_open_stays_and_a_second_undo_does_it() {
    let (pair, id, bank) = synced();
    pair.phone.undo_preview(&id).unwrap();
    set_password(&pair, &bank, "changed while you looked");
    let done = pair.phone.undo(&id, UndoChoices::default()).unwrap();
    assert_eq!(done.skipped, ["Bank"]);
    assert!(
        done.partly,
        "the hosts and keys went, the vault's part waits"
    );
    let item = &pair.phone.sync_history()[0];
    assert!(item.undone.is_none() && item.undone_in_part.is_some() && item.undoable);
    // The next preview asks about it; put back, it goes, and the sync is
    // undone.
    let preview = pair.phone.undo_preview(&id).unwrap();
    assert!(preview.hosts.is_empty() && preview.keys.is_empty());
    assert_eq!(preview.vault_conflicts.len(), 1);
    assert_eq!(preview.vault_conflicts[0].label, "Bank");
    let choices = UndoChoices {
        vault: vec![bank.clone()],
        ..UndoChoices::default()
    };
    let done = pair.phone.undo(&id, choices).unwrap();
    assert!(done.skipped.is_empty() && !done.partly);
    assert!(pair.phone.sync_history()[0].undone.is_some());
    assert!(!titles(&pair.phone).contains(&"Bank".to_owned()));
}

#[test]
fn conflicts_all_kept_leave_the_sync_undone() {
    let (pair, id, bank) = synced();
    // Changed since the sync: the user's choice, kept as it is now.
    set_password(&pair, &bank, "mine now");
    let preview = pair.phone.undo_preview(&id).unwrap();
    assert_eq!(preview.vault_conflicts.len(), 1);
    let done = pair.phone.undo(&id, UndoChoices::default()).unwrap();
    assert!(!done.partly);
    assert!(pair.phone.sync_history()[0].undone.is_some());
    assert_eq!(password(&pair, &bank), "mine now");
}

#[test]
fn hosts_changed_after_the_preview_stay_to_undo() {
    let (pair, id, _) = synced();
    pair.phone.undo_preview(&id).unwrap();
    write_hosts(&pair.phone, "Host web\n  HostName 10.0.0.9\n");
    let done = pair.phone.undo(&id, UndoChoices::default()).unwrap();
    assert!(done.hosts_left && !done.keys_left && done.partly);
    assert!(host_config(&pair.phone).contains("10.0.0.9"));
    // The next Undo does the hosts only: changed since, so asked.
    let preview = pair.phone.undo_preview(&id).unwrap();
    assert!(preview.vault.is_empty() && preview.keys.is_empty());
    assert_eq!(preview.host_conflicts.len(), 1);
    let conflict = &preview.host_conflicts[0];
    assert_eq!(
        conflict.now.as_deref(),
        Some(&["HostName 10.0.0.9".to_owned()][..])
    );
    assert_eq!(conflict.before, None);
    let choices = UndoChoices {
        hosts: vec!["web".into()],
        ..UndoChoices::default()
    };
    let done = pair.phone.undo(&id, choices).unwrap();
    assert_eq!(done.hosts.removed, 1);
    assert!(!done.partly);
    assert!(!host_config(&pair.phone).contains("web"));
}

#[test]
fn a_sync_with_nothing_left_is_settled_by_its_preview() {
    let pair = paired();
    write_hosts(&pair.computer, "Host web\n  HostName 10.0.0.2\n");
    let (phone, _) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let id = report(&phone).record.clone().unwrap();
    // Taken back by hand.
    write_hosts(&pair.phone, "");
    let preview = pair.phone.undo_preview(&id).unwrap();
    assert!(preview.settled && preview.hosts.is_empty());
    assert!(pair.phone.sync_history()[0].undone.is_some());
    // Nothing kept for an Undo.
    assert_eq!(
        code(&pair.phone.undo(&id, UndoChoices::default()).unwrap_err()),
        ErrorCode::Conflict
    );
}

#[test]
fn without_its_copy_the_vault_part_says_why_and_the_hosts_still_go() {
    let pair = paired();
    let bank = add_login(&pair.computer, "Bank", "b1");
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    set_password_on(&pair.computer, &bank, "b2");
    write_hosts(&pair.computer, "Host web\n  HostName 10.0.0.2\n");
    let (phone, _) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let id = report(&phone).record.clone().unwrap();
    // As after a new recovery key on a computer: the copy doesn't open.
    std::fs::remove_file(history::dir(&pair.phone.folder).join(format!("{id}.kdbx"))).unwrap();
    let preview = pair.phone.undo_preview(&id).unwrap();
    assert_eq!(preview.vault_off, Some(UndoVaultOff::NoCopy));
    assert_eq!(preview.unavailable.len(), 1);
    assert_eq!(preview.unavailable[0].label, "Bank");
    let done = pair.phone.undo(&id, UndoChoices::default()).unwrap();
    assert_eq!(done.hosts.removed, 1);
    assert_eq!(password(&pair, &bank), "b2");
    // What can't be undone stays as it is: nothing is left.
    assert!(pair.phone.sync_history()[0].undone.is_some());
}

fn set_password_on(device: &super::PhoneDevice, id: &str, password: &str) {
    device
        .vault
        .change(|vault| {
            let entry = vault.entry(id)?;
            vault.update_entry(
                id,
                &EntryInput {
                    title: entry.summary.title.clone(),
                    password: Some(SecretString::from(password)),
                    ..EntryInput::default()
                },
            )
        })
        .unwrap();
}

#[test]
fn one_at_a_time_and_the_preview_goes_with_the_lock() {
    let (pair, id, _) = synced();
    {
        let _sync = pair.phone.turn().unwrap();
        assert_eq!(
            code(&pair.phone.undo_preview(&id).unwrap_err()),
            ErrorCode::Busy
        );
    }
    pair.phone.undo_preview(&id).unwrap();
    pair.phone.vault.lock();
    pair.phone.vault.unlock(MASTER.into()).unwrap();
    assert_eq!(
        code(&pair.phone.undo(&id, UndoChoices::default()).unwrap_err()),
        ErrorCode::Conflict
    );
    // Closed: the same.
    pair.phone.undo_preview(&id).unwrap();
    pair.phone.undo_close();
    assert_eq!(
        code(&pair.phone.undo(&id, UndoChoices::default()).unwrap_err()),
        ErrorCode::Conflict
    );
    // A locked vault has no preview to give.
    pair.phone.vault.lock();
    assert_eq!(
        code(&pair.phone.undo_preview(&id).unwrap_err()),
        ErrorCode::VaultLocked
    );
}

#[test]
fn a_preview_worked_out_across_a_lock_or_a_close_isn_t_kept() {
    let (pair, id, _) = synced();
    let vault = &pair.phone.vault;
    pair.phone.undo_preview(&id).unwrap();
    let pending = vault.take_undo(&id).unwrap();

    // Nothing ended previews: kept.
    let session = vault.undo_session();
    vault.keep_undo(pending, session).unwrap();
    let pending = vault.take_undo(&id).unwrap();

    // Locked and unlocked while it was worked out: refused, look again.
    let session = vault.undo_session();
    vault.lock();
    vault.unlock(MASTER.into()).unwrap();
    let Err(error) = vault.keep_undo(pending, session) else {
        panic!("a preview from before the lock was kept");
    };
    assert_eq!(code(&error), ErrorCode::Conflict);

    // The screen closed while it was worked out: the same.
    pair.phone.undo_preview(&id).unwrap();
    let pending = vault.take_undo(&id).unwrap();
    let session = vault.undo_session();
    pair.phone.undo_close();
    assert!(vault.keep_undo(pending, session).is_err());
    assert_eq!(
        code(&pair.phone.undo(&id, UndoChoices::default()).unwrap_err()),
        ErrorCode::Conflict
    );
}

#[test]
fn closing_a_preview_waits_for_no_vault_work() {
    let (pair, id, _) = synced();
    pair.phone.undo_preview(&id).unwrap();
    let (closed, done) = std::sync::mpsc::channel();
    // The vault is held, as a save holds it; the screen closes meanwhile.
    pair.phone
        .vault
        .change(|_| {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    pair.phone.undo_close();
                    closed.send(()).unwrap();
                });
                done.recv_timeout(std::time::Duration::from_secs(5))
                    .expect("closing waited for the vault");
            });
            Ok(())
        })
        .unwrap();
    assert_eq!(
        code(&pair.phone.undo(&id, UndoChoices::default()).unwrap_err()),
        ErrorCode::Conflict
    );
}
