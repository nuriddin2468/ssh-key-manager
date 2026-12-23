use super::*;
use crate::SecretString;
use crate::p2p::{Identity, PeerKey};
use crate::vault::own_devices::UserAdded;
use crate::vault::{DeviceRecord, KeptCopies, VaultPaths};

fn vault(dir: &tempfile::TempDir, name: &str) -> Vault {
    let paths = VaultPaths::new(dir.path().join(format!("{name}.kdbx")));
    Vault::create(&paths, &SecretString::from("master"))
        .unwrap()
        .0
}

fn device() -> PeerKey {
    Identity::generate().unwrap().public()
}

fn lose(vault: &mut Vault, device: &PeerKey) {
    vault.add_own_device(device, "Lost").unwrap();
    vault.mark_lost(&device.to_string()).unwrap().unwrap();
}

/// A key as another device could tell of it.
fn told(id: char, after: &[&PeerKey], made: u32) -> RecoveryTold {
    RecoveryTold {
        id: id.to_string().repeat(ID_LEN),
        after: after.iter().map(ToString::to_string).collect(),
        made,
        ..RecoveryTold::default()
    }
}

#[test]
fn a_new_key_is_told_of_by_an_id_and_goes_before_the_last() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join("backups");
    let master = SecretString::from("master");
    let mut here = vault(&dir, "here");
    let there = vault(&dir, "there");
    assert_eq!(here.recovery_told(), RecoveryTold::default());
    // The one a vault was made with is nobody's to take.
    assert!(!there.takes_recovery(&here.recovery_told()));

    here.new_recovery_key(&master, &backups).unwrap();
    let first = here.recovery_told();
    assert_eq!((first.made, first.id.len()), (1, ID_LEN));
    assert!(there.takes_recovery(&first));
    assert!(!here.takes_recovery(&first), "it has it");
    // It is in the file, and in no copy a sync sends.
    let again = Vault::unlock(here.paths(), &master).unwrap();
    assert_eq!(again.recovery_told(), first);
    let copy = here.sync_copy().unwrap();
    let copy = crate::vault::parse_database(&copy, &here.secret).unwrap();
    assert_eq!(
        RecoveryTold::read(&copy, &here.secret),
        RecoveryTold::default()
    );

    here.new_recovery_key(&master, &backups).unwrap();
    assert!(here.recovery_beats(&here.recovery_told(), &first));
    // One made here goes before one that waited to be taken here.
    let kept = KeptCopies {
        backup_dir: &backups,
        data_dir: None,
        synced_folder: false,
    };
    let waiting = told('f', &[], 7);
    let making = RecoveryMaking {
        waiting: Some(&waiting),
        ..RecoveryMaking::default()
    };
    here.new_recovery_key_with(&master, kept, making).unwrap();
    assert!(here.recovery_beats(&here.recovery_told(), &waiting));
    assert!(!here.takes_recovery(&waiting));
}

#[test]
fn devices_end_on_the_same_of_two_keys() {
    let dir = tempfile::tempdir().unwrap();
    let laptop = device();
    let mut here = vault(&dir, "here");
    lose(&mut here, &laptop);
    // Made without the lost laptop, then later, then by the id.
    for (one, other) in [
        (told('1', &[&laptop], 1), told('2', &[], 9)),
        (told('1', &[], 2), told('2', &[], 1)),
        (told('2', &[&laptop], 3), told('1', &[&laptop], 3)),
    ] {
        assert!(here.recovery_beats(&one, &other));
        assert!(!here.recovery_beats(&other, &one));
    }
    // The same one, whatever is told of it.
    assert!(!here.recovery_beats(&told('1', &[&laptop], 1), &told('1', &[], 1)));
}

#[test]
fn a_key_made_without_other_lost_devices_replaces_none() {
    let dir = tempfile::tempdir().unwrap();
    let (laptop, phone, tablet, peer) = (device(), device(), device(), device());
    let mut here = vault(&dir, "here");
    lose(&mut here, &laptop);
    lose(&mut here, &phone);
    lose(&mut here, &tablet);
    // The laptop may have the other, however many more that was made without.
    let mine = told('1', &[&laptop], 1);
    for theirs in [
        told('2', &[&phone], 2),
        told('2', &[&phone, &tablet], 2),
        told('0', &[&phone], 1),
    ] {
        assert!(!here.recovery_beats(&theirs, &mine));
        assert!(!here.recovery_beats(&mine, &theirs));
    }
    // One made now is made without all of them.
    let next = here.next_recovery(&recovery::generate(), RecoveryMaking::default());
    assert!(here.recovery_beats(&next, &mine));
    assert!(here.recovery_beats(&next, &told('2', &[&phone], 9)));

    // The same for losses only heard of.
    let mut heard = vault(&dir, "heard");
    heard
        .merge_own_devices(&here.device_records(), &peer, &UserAdded::new())
        .unwrap();
    assert_eq!(heard.lost_here().heard.len(), 3);
    assert!(!heard.recovery_beats(&told('2', &[&phone, &tablet], 2), &mine));
}

#[test]
fn a_lost_devices_word_moves_nobody_to_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let (laptop, unknown) = (device(), device());
    let mut here = vault(&dir, "here");
    here.add_own_device(&laptop, "Laptop").unwrap();
    // It names itself, to seem made without it.
    assert!(!here.takes_recovery(&told('1', &[&laptop], 5)));
    // It names devices nobody lost: they count for nothing, even once this
    // device heard of their losses.
    let theirs = told('1', &[&unknown], 5);
    assert!(here.takes_recovery(&theirs));
    let at = "2026-12-22T10:00:00Z";
    let record = serde_json::json!({"modified": at, "removed": at, "lost": at});
    let heard = DeviceRecord {
        key: unknown.to_string(),
        record: record.to_string(),
    };
    here.merge_own_devices(&[heard], &laptop, &UserAdded::new())
        .unwrap();
    assert_eq!(here.lost_devices().len(), 1);
    here.mark_lost(&laptop.to_string()).unwrap().unwrap();
    let mine = told('0', &[&laptop], 1);
    assert!(here.recovery_beats(&mine, &theirs));
    // Nor does a count so far ahead that nothing could follow it.
    assert!(!here.takes_recovery(&told('1', &[&laptop], u32::MAX)));
    assert!(!here.takes_recovery(&RecoveryTold {
        id: "../1".into(),
        ..mine.clone()
    }));
    // Which key it took the place of is for the vault's own files to say.
    assert!(here.takes_recovery(&mine));
    assert!(!here.takes_recovery(&RecoveryTold {
        replaced: "2".repeat(ID_LEN),
        ..mine.clone()
    }));
    assert!(!here.takes_recovery(&RecoveryTold {
        cuts_off: true,
        ..mine
    }));
}

#[test]
fn a_loss_heard_of_decides_where_the_users_own_word_doesnt() {
    let dir = tempfile::tempdir().unwrap();
    let (laptop, phone) = (device(), device());
    let mut marked = vault(&dir, "marked");
    lose(&mut marked, &laptop);
    // Here the laptop was never known, or removed before: nothing to ask.
    let mut heard = vault(&dir, "heard");
    let records: Vec<DeviceRecord> = marked.device_records();
    heard
        .merge_own_devices(&records, &phone, &UserAdded::new())
        .unwrap();
    let lost = heard.lost_here();
    assert!(lost.confirmed.is_empty());
    assert_eq!(lost.heard, BTreeSet::from([laptop.to_string()]));

    // Both end on the one the laptop doesn't have, though the other is later.
    let without = told('1', &[&laptop], 1);
    let later = told('2', &[], 9);
    for vault in [&marked, &heard] {
        assert!(vault.recovery_beats(&without, &later));
        assert!(!vault.recovery_beats(&later, &without));
    }
}

#[test]
fn a_new_key_is_made_without_the_lost_until_they_are_found() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join("backups");
    let master = SecretString::from("master");
    let laptop = device();
    let mut here = vault(&dir, "here");
    lose(&mut here, &laptop);
    here.new_recovery_key(&master, &backups).unwrap();
    assert!(here.recovery_told().after.contains(&laptop.to_string()));
    // Found and added again, it gets the vault with this key.
    here.add_own_device(&laptop, "Laptop").unwrap();
    assert!(here.recovery_told().after.is_empty());
}

/// Puts the vault's database under `secret` as version 0.13.0 does with a new
/// recovery key: nothing is written down of that.
fn as_an_older_version(vault: &Vault, secret: &SecretString) -> Vault {
    let bytes = crate::vault::serialize(&vault.db, secret).unwrap();
    std::fs::write(&vault.paths().database, bytes).unwrap();
    Vault::recover(vault.paths(), secret, &SecretString::from("master")).unwrap()
}

#[test]
fn a_key_an_older_version_made_since_goes_to_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join("backups");
    let laptop = device();
    let here = vault(&dir, "here");
    // Nothing tells the one a vault was made with from a later one, if none
    // was ever written down.
    let mut here = as_an_older_version(&here, &recovery::generate());
    assert_eq!(here.recovery_told(), RecoveryTold::default());

    lose(&mut here, &laptop);
    here.new_recovery_key(&SecretString::from("master"), &backups)
        .unwrap();
    let noted = here.recovery_told();
    assert_eq!((noted.made, noted.after.len()), (1, 1));
    let next = recovery::generate();
    let mut here = as_an_older_version(&here, &next);
    let told = here.recovery_told();
    assert_eq!(Some(&told.id), RecoveryTold::id_of(&next).as_ref());
    // Who has it isn't known.
    assert_eq!((told.made, told.after.len()), (2, 0));
    let there = vault(&dir, "there");
    assert!(there.takes_recovery(&told) && there.recovery_beats(&told, &noted));
    // The next one made says again what it was made without.
    here.new_recovery_key(&SecretString::from("master"), &backups)
        .unwrap();
    let told = here.recovery_told();
    assert_eq!((told.made, told.after.len()), (3, 1));

    // A password the user gave the file elsewhere is no key to hand on.
    let here = as_an_older_version(&here, &SecretString::from("my own words"));
    assert_eq!(here.recovery_told(), RecoveryTold::default());
}

#[test]
fn a_key_is_taken_only_as_the_one_told_of() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join("backups");
    let master = SecretString::from("master");
    let mut here = vault(&dir, "here");
    let kept = KeptCopies {
        backup_dir: &backups,
        data_dir: None,
        synced_folder: false,
    };
    let key = recovery::generate();
    let mut theirs = told('1', &[], 1);
    assert!(
        here.take_recovery_key(&theirs, &key, &master, kept)
            .is_err()
    );
    theirs.id = RecoveryTold::id_of(&key).unwrap();
    assert!(
        here.take_recovery_key(&theirs, &key, &master, kept)
            .unwrap()
    );
    assert_eq!(here.recovery_told(), theirs);
}
