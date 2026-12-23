//! A new recovery key on its way to the user's other devices, each with a
//! real vault file and data folder.

use std::collections::BTreeSet;

use super::*;
use crate::p2p::conversation::PairingPhase;
use crate::p2p::conversation::losses::tests::{Device, devices, sync, sync_as_older_with, synced};
use crate::p2p::conversation::losses::{KeyNote, LossAnswer};
use crate::p2p::conversation::script::SEAL;
use crate::p2p::protocol::EntrySync;
use crate::vault::{EntryInput, LostHere, VaultPaths};

fn master() -> SecretString {
    SecretString::from("master")
}

/// [`devices`] whose entries sync.
fn with_entries<const N: usize>(names: [&'static str; N]) -> [Device; N] {
    devices(names).map(|mut device| {
        device.script.as_mut().unwrap().entries = Some(EntrySync::On { version: 1 });
        device
    })
}

fn backups(device: &Device) -> std::path::PathBuf {
    device.data_dir().with_file_name("backups")
}

fn paths(device: &Device) -> VaultPaths {
    device.vault().paths().clone()
}

/// The device's user makes a new recovery key.
fn renew(device: &Device) -> SecretString {
    device
        .here()
        .new_recovery_key(&mut device.vault(), &master(), &backups(device))
        .unwrap()
}

/// The device's vault locks, saved, and `password` opens it.
fn lock_and_unlock(device: &Device, password: &SecretString) -> Result<Switched> {
    let paths = paths(device);
    device.vault().save(&backups(device)).unwrap();
    let mut vault = Vault::unlock(&paths, password)?;
    let switched = device.here().switch(
        &mut vault,
        password,
        &backups(device),
        &Zeroizing::new(SEAL),
    );
    *device.vault() = vault;
    switched
}

/// The recovery key opens the file of the device's vault.
fn opens(device: &Device, key: &SecretString) -> bool {
    let copy = device.data_dir().with_file_name("copy.kdbx");
    std::fs::copy(&paths(device).database, &copy).unwrap();
    let opened = Vault::recover(&VaultPaths::new(copy.clone()), key, &master());
    let _ = std::fs::remove_file(copy.with_extension("keys"));
    opened.is_ok()
}

fn add(device: &Device, title: &str) {
    let mut vault = device.vault();
    vault
        .add_entry(&EntryInput {
            title: title.into(),
            password: Some(SecretString::from("p1")),
            ..EntryInput::default()
        })
        .unwrap();
    vault.save(&backups(device)).unwrap();
}

fn titles(device: &Device) -> Vec<String> {
    let mut titles: Vec<String> = device
        .vault()
        .entries()
        .into_iter()
        .map(|entry| entry.title)
        .collect();
    titles.sort();
    titles
}

fn note(device: &Device, of: &Device) -> Option<KeyNote> {
    let state = store::load(&device.data_dir(), &of.key);
    device.here().keys(&device.vault()).note(&state)
}

fn taken(from: &str, switched: Result<Switched>) -> bool {
    matches!(switched, Ok(Switched::Taken(switch)) if switch.from == from)
}

#[test]
fn a_new_recovery_key_reaches_the_others_and_waits_for_their_password() {
    let [mut desktop, mut mini, mut laptop] = with_entries(["Desktop", "Mini", "Laptop"]);
    add(&desktop, "One");
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(note(&desktop, &mini), None);
    let old = desktop.vault().share_secret();
    let shared = desktop.own_key();
    let new = renew(&desktop);
    // Nothing was lost: they still meet under the key they share.
    assert_eq!(desktop.own_key(), shared);
    assert_eq!(note(&desktop, &mini), Some(KeyNote::Recovery));
    assert_eq!(note(&desktop, &laptop), Some(KeyNote::Recovery));

    // Mini gets it with the next sync, whoever starts, and entries sync
    // though the two files are under different keys.
    add(&mini, "Two");
    assert!(synced(&sync(&mut mini, &mut desktop)));
    assert_eq!(titles(&desktop), ["One", "Two"]);
    assert!(mini.here().recovery_waits(&mini.vault()).is_some());
    assert!(waits(&mini.data_dir(), &mini.vault()));
    assert!(opens(&mini, &old), "it waits");
    assert_eq!(note(&mini, &desktop), None, "Mini is the one behind");
    // The key is nowhere in what Mini keeps.
    let kept = std::fs::read_to_string(store::file(&mini.data_dir(), RECOVERY)).unwrap();
    assert!(!kept.contains(new.expose_secret()));
    // It doesn't cross again, and Mini doesn't pass it on yet.
    let before = std::fs::read(store::file(&mini.data_dir(), RECOVERY)).unwrap();
    add(&desktop, "Three");
    assert!(synced(&sync(&mut desktop, &mut mini)));
    let after = std::fs::read(store::file(&mini.data_dir(), RECOVERY)).unwrap();
    assert_eq!(before, after);
    assert!(synced(&sync(&mut mini, &mut laptop)));
    assert!(!waits(&laptop.data_dir(), &laptop.vault()));

    // Its master password puts it under the new one, once.
    assert!(lock_and_unlock(&mini, &SecretString::from("wrong")).is_err());
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    assert!(opens(&mini, &new));
    assert!(!opens(&mini, &old));
    assert_eq!(titles(&mini), ["One", "Three", "Two"]);
    assert!(matches!(
        lock_and_unlock(&mini, &master()),
        Ok(Switched::No)
    ));
    let switch = last_switch(&mini.data_dir()).unwrap();
    assert_eq!(switch.from, "Desktop");
    forget_switch(&mini.data_dir()).unwrap();
    assert_eq!(last_switch(&mini.data_dir()), None);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(note(&desktop, &mini), None);

    // From Mini it reaches the laptop.
    assert_eq!(note(&mini, &laptop), Some(KeyNote::Recovery));
    assert!(synced(&sync(&mut mini, &mut laptop)));
    assert!(taken("Mini", lock_and_unlock(&laptop, &master())));
    assert!(opens(&laptop, &new));
    assert!(synced(&sync(&mut desktop, &mut laptop)));
    assert_eq!(titles(&laptop), ["One", "Three", "Two"]);
}

#[test]
fn a_new_recovery_key_without_a_lost_device_goes_only_to_those_that_know() {
    let [mut desktop, mut mini, mut laptop] = with_entries(["Desktop", "Mini", "Laptop"]);
    desktop.mark_lost(&laptop);
    let new = renew(&desktop);
    assert!(desktop.vault().recovery_told().after.contains(&laptop.id()));
    // Mini's user answers first; then it gets both keys at once.
    sync(&mut desktop, &mut mini);
    assert!(!waits(&mini.data_dir(), &mini.vault()));
    mini.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(mini.own_key(), desktop.own_key());
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    assert!(opens(&mini, &new));
    // The laptop gets nothing from either.
    sync(&mut laptop, &mut mini);
    sync(&mut laptop, &mut desktop);
    assert!(!waits(&laptop.data_dir(), &laptop.vault()));
}

#[test]
fn of_two_new_recovery_keys_one_stays() {
    let [mut desktop, mut mini] = with_entries(["Desktop", "Mini"]);
    let keys = [renew(&desktop), renew(&mini)];
    assert!(synced(&sync(&mut desktop, &mut mini)));
    let waiting = [&desktop, &mini].map(|device| waits(&device.data_dir(), &device.vault()));
    assert_ne!(waiting[0], waiting[1]);
    let (behind, ahead, stays) = if waiting[0] {
        (&desktop, &mini, &keys[1])
    } else {
        (&mini, &desktop, &keys[0])
    };
    assert!(matches!(
        lock_and_unlock(behind, &master()),
        Ok(Switched::Taken(_))
    ));
    assert!(opens(behind, stays));
    assert!(opens(ahead, stays));

    // One made while another waits goes before it.
    renew(ahead);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    let behind = if waiting[0] { &desktop } else { &mini };
    assert!(waits(&behind.data_dir(), &behind.vault()));
    let last = renew(behind);
    assert!(!waits(&behind.data_dir(), &behind.vault()));
    assert!(synced(&sync(&mut desktop, &mut mini)));
    let other = if waiting[0] { &mini } else { &desktop };
    assert!(matches!(
        lock_and_unlock(other, &master()),
        Ok(Switched::Taken(_))
    ));
    assert!(opens(other, &last));
}

#[test]
fn a_key_made_after_a_loss_reaches_a_device_that_only_hears_of_it() {
    let [mut desktop, mut mini, laptop] = with_entries(["Desktop", "Mini", "Laptop"]);
    // Mini's user removed the laptop, and made two keys since.
    mini.vault().remove_own_device(&laptop.id()).unwrap();
    renew(&mini);
    renew(&mini);
    desktop.mark_lost(&laptop);
    let new = renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(!waits(&desktop.data_dir(), &desktop.vault()));
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    assert!(opens(&mini, &new));
}

#[test]
fn keys_made_after_different_losses_both_stay_until_the_next() {
    let [mut desktop, mut mini, laptop, phone] =
        with_entries(["Desktop", "Mini", "Laptop", "Phone"]);
    mini.mark_lost(&phone);
    renew(&mini);
    // Laptop could still get that one before it is lost.
    let known_to_laptop = renew(&mini);
    desktop.mark_lost(&laptop);
    let safe = renew(&desktop);
    desktop.mark_lost(&phone);
    mini.mark_lost(&laptop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    for (device, of) in [(&desktop, &mini), (&mini, &desktop)] {
        assert!(!waits(&device.data_dir(), &device.vault()));
        // Typing the master password there would change nothing.
        assert_eq!(note(device, of), None);
    }
    assert!(opens(&desktop, &safe));
    assert!(opens(&mini, &known_to_laptop));

    let last = renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(note(&desktop, &mini), Some(KeyNote::Recovery));
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    assert!(opens(&mini, &last));
}

#[test]
fn of_two_devices_that_want_each_others_key_one_goes_over() {
    let [mut desktop, mut mini, mut imac, mut studio, laptop, phone] =
        with_entries(["Desktop", "Mini", "iMac", "Studio", "Laptop", "Phone"]);
    // Each makes its key after a loss it only heard of.
    desktop.vault().remove_own_device(&laptop.id()).unwrap();
    imac.mark_lost(&laptop);
    assert!(synced(&sync(&mut imac, &mut desktop)));
    let desktops = renew(&desktop);
    mini.vault().remove_own_device(&phone.id()).unwrap();
    studio.mark_lost(&phone);
    assert!(synced(&sync(&mut studio, &mut mini)));
    let minis = renew(&mini);
    // Its own user says so only of the other's.
    desktop.mark_lost(&phone);
    mini.mark_lost(&laptop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    let waiting = |device: &Device| waits(&device.data_dir(), &device.vault());
    let (goes, stays, key) = if waiting(&desktop) {
        (&desktop, &mini, minis)
    } else {
        (&mini, &desktop, desktops)
    };
    assert!(waiting(goes) && !waiting(stays));
    assert!(matches!(
        lock_and_unlock(goes, &master()),
        Ok(Switched::Taken(_))
    ));
    assert!(opens(goes, &key) && opens(stays, &key));
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(!waiting(&desktop) && !waiting(&mini));
}

#[test]
fn a_key_a_found_device_has_counts_as_made_without_it_nowhere() {
    let [mut desktop, mut mini, mut imac, laptop] =
        with_entries(["Desktop", "Mini", "iMac", "Laptop"]);
    for device in [&desktop, &mini, &imac] {
        device.mark_lost(&laptop);
    }
    let own = renew(&imac);
    renew(&desktop);
    renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    // The laptop is found, and gets the vault from Mini.
    let known = RecoveryTold {
        after: BTreeSet::new(),
        ..mini.vault().recovery_told()
    };
    assert!(mini.vault().recovery_known_to(&known).unwrap());
    // Desktop doesn't know, so iMac would go over to a key the laptop has.
    assert!(synced(&sync(&mut desktop, &mut imac)));
    assert!(waits(&imac.data_dir(), &imac.vault()));
    assert!(synced(&sync(&mut mini, &mut imac)));
    assert!(!waits(&imac.data_dir(), &imac.vault()));
    // Nor does it come again from Desktop.
    assert!(synced(&sync(&mut desktop, &mut imac)));
    assert!(!waits(&imac.data_dir(), &imac.vault()));
    assert!(opens(&imac, &own));

    assert_eq!(desktop.vault().recovery_told().after.len(), 1);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(desktop.vault().recovery_told(), known);
    assert_eq!(mini.vault().recovery_told(), known);
}

#[test]
fn a_device_this_user_is_asked_about_has_no_say_on_the_recovery_key() {
    let [mut desktop, mut mini, laptop, phone] =
        with_entries(["Desktop", "Mini", "Laptop", "Phone"]);
    desktop.mark_lost(&phone);
    mini.mark_lost(&phone);
    renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    let known = RecoveryTold {
        after: BTreeSet::new(),
        ..mini.vault().recovery_told()
    };
    assert!(mini.vault().recovery_known_to(&known).unwrap());
    mini.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    assert_eq!(desktop.vault().recovery_told().after.len(), 1);
    desktop.answer(&laptop, &mini, LossAnswer::Device).unwrap();
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(desktop.vault().recovery_told(), known);
}

#[test]
fn a_key_from_a_vault_that_was_in_a_shared_folder_counts_as_made_after_no_loss() {
    let [mut desktop, mut mini, laptop] = with_entries(["Desktop", "Mini", "Laptop"]);
    mini.mark_lost(&laptop);
    desktop.mark_lost(&laptop);
    renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(synced(&sync(&mut desktop, &mut mini)));
    renew(&mini);
    assert_eq!(note(&mini, &desktop), Some(KeyNote::Recovery));
    mini.script.as_mut().unwrap().shared_folder = true;
    assert_eq!(note(&mini, &desktop), None);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    // Desktop doesn't take the later one, and My devices doesn't say it would.
    assert!(!waits(&desktop.data_dir(), &desktop.vault()));
    assert_ne!(note(&mini, &desktop), Some(KeyNote::Recovery));
    mini.script.as_mut().unwrap().shared_folder = false;
    let told = mini.here().told(&mini.vault()).recovery.unwrap();
    assert!(told.after.is_empty());
}

#[test]
fn a_device_that_may_know_of_another_loss_isnt_told_to_take_the_key() {
    let [mut desktop, mut mini, laptop, phone] =
        with_entries(["Desktop", "Mini", "Laptop", "Phone"]);
    // Each marks one lost that the other had only removed.
    desktop.vault().remove_own_device(&phone.id()).unwrap();
    mini.vault().remove_own_device(&laptop.id()).unwrap();
    desktop.mark_lost(&laptop);
    mini.mark_lost(&phone);
    renew(&desktop);
    renew(&mini);
    // The second one settles the key they share.
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(!waits(&desktop.data_dir(), &desktop.vault()));
    assert!(!waits(&mini.data_dir(), &mini.vault()));
    assert_eq!(note(&desktop, &mini), None);
    assert_eq!(note(&mini, &desktop), None);
    // Nor when it isn't lost here at all.
    let (one, two) = (
        desktop.vault().recovery_told(),
        mini.vault().recovery_told(),
    );
    let later = RecoveryTold {
        made: two.made + 1,
        ..one
    };
    assert!(later.beats(&two, &LostHere::default()));
    assert!(!later.reaches(&two, &LostHere::default()));
}

#[test]
fn after_the_switch_the_giver_counts_as_under_the_same_key() {
    let [mut desktop, mut mini] = with_entries(["Desktop", "Mini"]);
    renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    // The sync that brought it broke before that was kept.
    let mut state = store::load(&mini.data_dir(), &desktop.key);
    state.recovery = None;
    store::save(&mini.data_dir(), &desktop.key, &state).unwrap();
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    assert_eq!(note(&mini, &desktop), None);
}

#[test]
fn a_waiting_key_goes_with_the_device_that_gave_it() {
    let [mut desktop, mut mini, mut laptop] = with_entries(["Desktop", "Mini", "Laptop"]);
    let old = mini.vault().share_secret();
    renew(&laptop);
    assert!(synced(&sync(&mut laptop, &mut mini)));
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    // Which of them is lost is open: it stays, and isn't taken.
    assert!(mini.here().recovery_waits(&mini.vault()).is_none());
    assert!(matches!(
        lock_and_unlock(&mini, &master()),
        Ok(Switched::No)
    ));
    assert!(waits(&mini.data_dir(), &mini.vault()));
    mini.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
    assert!(matches!(
        lock_and_unlock(&mini, &master()),
        Ok(Switched::No)
    ));
    assert!(opens(&mini, &old));
    assert!(!waits(&mini.data_dir(), &mini.vault()));
}

#[test]
fn a_vault_in_a_shared_folder_gives_its_recovery_key_and_takes_none() {
    let [mut desktop, mut mini] = with_entries(["Desktop", "Mini"]);
    mini.script.as_mut().unwrap().shared_folder = true;
    renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(!waits(&mini.data_dir(), &mini.vault()));
    renew(&mini);
    renew(&mini);
    let last = mini.vault().share_secret();
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(taken("Mini", lock_and_unlock(&desktop, &master())));
    assert!(opens(&desktop, &last));

    // Mini won't take another, so Desktop doesn't say that it is behind.
    renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(!waits(&mini.data_dir(), &mini.vault()));
    assert_eq!(note(&desktop, &mini), None);
}

#[test]
fn a_key_from_a_shared_folder_doesnt_count_as_made_after_a_loss() {
    let [desktop, mut mini, laptop] = with_entries(["Desktop", "Mini", "Laptop"]);
    mini.script.as_mut().unwrap().shared_folder = true;
    mini.mark_lost(&laptop);
    desktop.mark_lost(&laptop);
    let told = |device: &Device| device.here().told(&device.vault()).recovery.unwrap();
    let takes = |theirs: &RecoveryTold| desktop.here().takes_recovery(&desktop.vault(), theirs);

    // Laptop may have it: no better than Desktop's, but later.
    renew(&mini);
    let marked = BTreeSet::from([laptop.key.to_string()]);
    assert_eq!(mini.vault().recovery_made().after, marked);
    assert!(told(&mini).after.is_empty());
    assert!(takes(&told(&mini)));
    // Another computer with the folder tells the same: this one's user isn't
    // asked for one more.
    let theirs = told(&mini);
    let changed = mini.here().hear_recovery(&mut mini.vault(), &theirs);
    assert!(!changed.unwrap());
    assert_eq!(mini.vault().recovery_made().after, marked);
    // Nor once the vault is moved out of there, wherever a key was made.
    mini.script.as_mut().unwrap().shared_folder = false;
    assert!(told(&mini).after.is_empty());
    mini.script.as_mut().unwrap().shared_folder = true;

    // One made on Desktop isn't replaced by a later one from the folder.
    renew(&desktop);
    assert_eq!(told(&desktop).after.len(), 1);
    renew(&mini);
    renew(&mini);
    assert!(told(&mini).made > told(&desktop).made);
    assert!(!takes(&told(&mini)));
}

#[test]
fn a_waiting_key_with_anything_else_said_of_it_isnt_taken() {
    let [mut desktop, mut mini] = with_entries(["Desktop", "Mini"]);
    renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    let old = mini.vault().share_secret();
    let mut kept = Kept::load(&mini.data_dir());
    kept.waiting.as_mut().unwrap().told.made += 1;
    kept.save(&mini.data_dir()).unwrap();
    assert!(matches!(
        lock_and_unlock(&mini, &master()),
        Ok(Switched::No)
    ));
    assert!(opens(&mini, &old));
    // The next sync brings it again.
    assert!(!waits(&mini.data_dir(), &mini.vault()));
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
}

#[test]
fn a_key_that_isnt_the_one_told_of_isnt_kept() {
    let [desktop, mini] = with_entries(["Desktop", "Mini"]);
    let new = renew(&desktop);
    let told = desktop.vault().recovery_told();
    let take = |key: &str| {
        let key = SecretText::new(key);
        mini.here()
            .take_recovery(&mini.vault(), &desktop.key, &told, &key, &SEAL)
    };
    let other = mini.vault().share_secret();
    assert!(take(other.expose_secret()).is_err());
    assert!(!waits(&mini.data_dir(), &mini.vault()));
    assert!(take(new.expose_secret()).is_ok());
    assert!(waits(&mini.data_dir(), &mini.vault()));
}

#[test]
fn a_switch_cut_short_is_told_of_all_the_same() {
    let [mut desktop, mut mini] = with_entries(["Desktop", "Mini"]);
    let new = renew(&desktop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    let file = store::file(&mini.data_dir(), RECOVERY);
    let waiting = std::fs::read(&file).unwrap();
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    // The vault went over, and the note of it was lost.
    std::fs::write(&file, waiting).unwrap();
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));
    assert!(opens(&mini, &new));
    assert!(!waits(&mini.data_dir(), &mini.vault()));
}

#[test]
fn a_version_before_it_syncs_entries_only_under_the_same_key() {
    let [desktop, mini] = with_entries(["Desktop", "Mini"]);
    let entries = Some(EntrySync::On { version: 1 });
    let ended = |entries| match sync_as_older_with(&mini, &desktop, entries) {
        (said, PairingPhase::Failed { reason }) => (said.is_some(), reason),
        other => panic!("{other:?}"),
    };
    // The same key as far as anyone knows: the desktop says what it has.
    assert!(ended(entries).0);
    renew(&desktop);
    assert_eq!(ended(entries), (false, PairingFailure::OldRecoveryKey));
    // Hosts and the rest go on without entries.
    assert!(ended(None).0);
}

#[test]
fn a_vault_saved_late_goes_on_under_the_key_the_others_have() {
    let [mut desktop, mut mini] = with_entries(["Desktop", "Mini"]);
    let paths = paths(&desktop);
    let backups = backups(&desktop);
    desktop.vault().save(&backups).unwrap();
    let late = std::fs::read(&paths.database).unwrap();
    // Another computer may have the folder: the app can't tell.
    let new = Here {
        synced_folder: true,
        ..desktop.here()
    }
    .new_recovery_key(&mut desktop.vault(), &master(), &backups)
    .unwrap();
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(taken("Desktop", lock_and_unlock(&mini, &master())));

    std::fs::write(&paths.database, late).unwrap();
    let vault = Vault::unlock(&paths, &master()).unwrap();
    assert!(!waits(&desktop.data_dir(), &vault));
    *desktop.vault() = vault;
    assert!(!opens(&desktop, &new), "nothing is written yet");
    // It is the key Mini is under: nothing goes over again.
    assert!(synced(&sync(&mut desktop, &mut mini)));
    desktop.vault().save(&backups).unwrap();
    assert!(opens(&desktop, &new));
    for (one, other) in [(&desktop, &mini), (&mini, &desktop)] {
        assert!(!waits(&one.data_dir(), &one.vault()));
        assert_eq!(note(one, other), None);
    }
}
