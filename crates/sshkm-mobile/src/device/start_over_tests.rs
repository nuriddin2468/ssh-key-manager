//! "Start over on this phone": what only the phone has, and the vault gone
//! in one step.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sshkm_core::ErrorCode;

use super::losses_tests::password;
use super::sync_tests::{MASTER, add_login, paired, report, sync, titles};
use super::*;
use crate::VaultStatus;

fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> ErrorCode {
    let CoreError::Failed { code, .. } = result.unwrap_err();
    code
}

fn vault_folder(device: &PhoneDevice) -> PathBuf {
    device.vault.files().0.parent().unwrap().to_path_buf()
}

/// Where the app has the phone's vault moved.
fn aside(device: &PhoneDevice) -> PathBuf {
    vault_folder(device).with_file_name("vault.deleting")
}

fn start_over(device: &PhoneDevice, yes: Authorization) -> Result<(), CoreError> {
    device.start_over(&aside(device).to_string_lossy(), yes)
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn what_no_other_device_has_is_listed() {
    let pair = paired();
    let only = || -> Vec<(OnlyHereKind, String, bool)> {
        let ahead = pair.phone.start_over_ahead().unwrap();
        ahead
            .only_here
            .into_iter()
            .map(|item| (item.kind, item.title, item.changed))
            .collect()
    };
    add_login(&pair.phone, "Bank", "one");
    // Never synced: all of it.
    assert!(only().contains(&(OnlyHereKind::Login, "Bank".into(), false)));
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    assert_eq!(only(), []);
    // The computer is what that rests on.
    let elsewhere = pair.phone.start_over_ahead().unwrap().elsewhere;
    assert_eq!(elsewhere.len(), 1);
    assert!(!elsewhere[0].name.is_empty() && !elsewhere[0].synced.is_empty());
    add_login(&pair.phone, "Mail", "two");
    assert_eq!(only(), [(OnlyHereKind::Login, "Mail".into(), false)]);
    pair.phone.vault.lock();
    assert_eq!(code(pair.phone.start_over_ahead()), ErrorCode::VaultLocked);
}

#[test]
fn starting_over_takes_the_users_yes() {
    let pair = paired();
    add_login(&pair.phone, "Bank", "one");
    let start = |yes| code(start_over(&pair.phone, yes));
    assert_eq!(start(password("wrong")), ErrorCode::WrongPassphrase);
    assert_eq!(start(Authorization::NotYet), ErrorCode::InvalidInput);
    assert_eq!(start(Authorization::Cancel), ErrorCode::InvalidInput);
    assert!(titles(&pair.phone).contains(&"Bank".to_owned()));
    assert!(!aside(&pair.phone).exists());
    pair.phone.vault.lock();
    assert_eq!(start(password(MASTER)), ErrorCode::VaultLocked);
    assert!(!aside(&pair.phone).exists());
}

#[test]
fn the_vault_goes_in_one_step_with_its_keys_and_backups() {
    let pair = paired();
    // Twice: the second save backs the first up.
    add_login(&pair.phone, "Bank", "one");
    add_login(&pair.phone, "Mail", "two");
    let folder = vault_folder(&pair.phone);
    let before = names(&folder);
    assert_eq!(before, ["backups", "vault.kdbx", "vault.keys"]);
    // Something an interrupted one left goes first.
    fs::create_dir(aside(&pair.phone)).unwrap();
    fs::write(aside(&pair.phone).join("old"), "x").unwrap();
    fs::write(aside(&pair.phone).join("ssh-key.noted"), "").unwrap();

    start_over(&pair.phone, password(MASTER)).unwrap();
    assert!(!folder.exists());
    assert_eq!(names(&aside(&pair.phone)), before);
    let vault = &pair.phone.vault;
    assert_eq!(vault.info().unwrap().status, VaultStatus::Missing);
    // Nothing writes to it any more, nor makes the folder anew.
    assert_eq!(
        code(vault.change(|vault| vault.add_entry(&sshkm_core::vault::EntryInput::default()))),
        ErrorCode::VaultLocked
    );
    assert_eq!(code(vault.unlock(MASTER.into())), ErrorCode::NotFound);
    assert!(!folder.exists());
    // The other device has its own copy still.
    assert!(pair.computer.vault.is_unlocked());
}

#[cfg(unix)]
#[test]
fn a_start_over_that_fails_leaves_the_vault_open_and_whole() {
    use std::os::unix::fs::PermissionsExt;

    let pair = paired();
    add_login(&pair.phone, "Bank", "one");
    let parent = vault_folder(&pair.phone).parent().unwrap().to_path_buf();
    let mode = |mode| fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let failed = start_over(&pair.phone, password(MASTER));
    mode(0o700);
    failed.unwrap_err();
    add_login(&pair.phone, "Mail", "two");
    pair.phone.vault.lock();
    pair.phone.vault.unlock(MASTER.into()).unwrap();
    let titles = titles(&pair.phone);
    assert!(titles.contains(&"Bank".to_owned()) && titles.contains(&"Mail".to_owned()));
}

/// What says that the phone's SSH key is a new one goes last: a start over
/// that can't delete what is left of an earlier one leaves the key as it was.
#[cfg(unix)]
#[test]
fn what_cannot_be_deleted_of_an_earlier_one_keeps_its_note() {
    use std::os::unix::fs::PermissionsExt;
    let pair = paired();
    let before = aside(&pair.phone);
    fs::create_dir_all(before.join("a stuck folder")).unwrap();
    fs::write(before.join("a stuck folder/old"), "x").unwrap();
    fs::write(before.join("ssh-key.noted"), "").unwrap();
    let mode = |mode| {
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(before.join("a stuck folder"), mode).unwrap();
    };
    mode(0o500);
    let result = start_over(&pair.phone, password(MASTER));
    mode(0o700);
    assert!(result.is_err());
    assert!(before.join("ssh-key.noted").exists());
    // The vault is as it was, and the next try goes through.
    assert!(vault_folder(&pair.phone).join("vault.kdbx").exists());
    start_over(&pair.phone, password(MASTER)).unwrap();
    assert!(!before.join("ssh-key.noted").exists());
}
