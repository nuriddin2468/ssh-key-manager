use super::*;
use crate::SecretString;
use crate::p2p::{Identity, PeerKey};
use crate::vault::VaultPaths;

fn vault(dir: &tempfile::TempDir, name: &str) -> Vault {
    let paths = VaultPaths::new(dir.path().join(format!("{name}.kdbx")));
    let mut vault = Vault::create(&paths, &SecretString::from("master"))
        .unwrap()
        .0;
    vault.make_own_key(&dir.path().join("backups")).unwrap();
    vault
}

/// `vault` with the key of `other`, as two devices with one vault.
fn alike(vault: &mut Vault, other: &Vault) {
    let seed = other.share_own_key().unwrap();
    put_own_seed(&mut vault.db, &seed);
}

fn device() -> PeerKey {
    Identity::generate().unwrap().public()
}

fn none() -> BTreeSet<String> {
    BTreeSet::new()
}

fn names(vault: &Vault) -> Vec<String> {
    vault.own_keys().iter().map(OwnKey::name).collect()
}

#[test]
fn a_renewed_key_keeps_the_earlier_ones_and_says_which_losses_it_knows() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join("backups");
    let mut here = vault(&dir, "here");
    let first = here.own_key().unwrap().name();
    assert_eq!(
        here.own_key_told().unwrap(),
        KeyTold {
            name: first.clone(),
            after: none()
        }
    );
    let laptop = device();
    here.add_own_device(&laptop, "Laptop").unwrap();
    here.mark_lost(&laptop.to_string()).unwrap().unwrap();
    assert!(here.renew_own_key(&[]).unwrap());
    let told = here.own_key_told().unwrap();
    assert_ne!(told.name, first);
    assert_eq!(told.after, BTreeSet::from([laptop.to_string()]));
    assert_eq!(names(&here), [told.name.clone(), first.clone()]);

    // It is in the file, and in no copy a sync sends.
    here.save(&backups).unwrap();
    let again = Vault::unlock(here.paths(), &SecretString::from("master")).unwrap();
    assert_eq!(names(&again), names(&here));
    let copy = here.sync_copy().unwrap();
    let copy = crate::vault::parse_database(&copy, &here.secret).unwrap();
    assert_eq!(Kept::read(&copy).earlier.len(), 0);
    assert!(own_seed(&copy).is_none());

    // The laptop found and added again: the key wasn't made without it.
    here.add_own_device(&laptop, "Laptop").unwrap();
    assert_eq!(here.own_key_told().unwrap().after, none());

    // A new recovery key leaves none of the earlier ones.
    here.mark_lost(&laptop.to_string()).unwrap().unwrap();
    here.new_recovery_key(&SecretString::from("master"), &backups)
        .unwrap();
    assert_eq!(names(&here).len(), 1);
    assert!(!names(&here).contains(&first));
    assert_eq!(
        here.own_key_told().unwrap().after,
        BTreeSet::from([laptop.to_string()])
    );

    // A key put there by a version before this one: nothing is known of it,
    // and the earlier ones went with the recovery key.
    here.renew_own_key(&[]).unwrap();
    assert_eq!(names(&here).len(), 2);
    put_own_seed(&mut here.db, &new_seed());
    assert_eq!(here.own_key_told().unwrap().after, none());
    assert_eq!(names(&here).len(), 1);
}

#[test]
fn an_earlier_key_stays_while_a_device_is_on_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    let first = here.own_key().unwrap().name();
    // Known to be on the first, or on none that is known: it stays.
    for on in [Some(first.clone()), None] {
        for _ in 0..EARLIER_KEPT + 3 {
            here.renew_own_key(std::slice::from_ref(&on)).unwrap();
        }
        assert_eq!(names(&here).len(), 1 + EARLIER_KEPT + 1);
        assert_eq!(names(&here).last(), Some(&first));
    }
    here.renew_own_key(&[]).unwrap();
    assert_eq!(names(&here).len(), 1 + EARLIER_KEPT);
    assert!(!names(&here).contains(&first));

    // Met under the current one, those the others are on, and any while it
    // isn't known.
    let all = names(&here);
    let met = |on: &[Option<String>]| -> Vec<String> {
        here.own_keys_for(on).iter().map(OwnKey::name).collect()
    };
    assert_eq!(met(&[]), all[..1]);
    assert_eq!(
        met(&[Some(all[2].clone()), Some(all[0].clone())]),
        [all[0].clone(), all[2].clone()]
    );
    assert_eq!(met(&[Some(all[2].clone()), None]), all);
}

/// Two devices with one vault, and `lost` marked lost on each.
fn two(dir: &tempfile::TempDir, lost_a: &[&PeerKey], lost_b: &[&PeerKey]) -> (Vault, Vault) {
    let mut a = vault(dir, "a");
    let mut b = vault(dir, "b");
    alike(&mut b, &a);
    for (vault, lost) in [(&mut a, lost_a), (&mut b, lost_b)] {
        for device in lost {
            vault.add_own_device(device, "Lost").unwrap();
            vault.mark_lost(&device.to_string()).unwrap().unwrap();
        }
    }
    (a, b)
}

/// Whether `to` takes the key `from` has now.
fn hand_on(from: &Vault, to: &mut Vault) -> bool {
    let told = from.own_key_told().unwrap();
    to.take_own_key(&told, &from.share_own_key().unwrap(), &[])
        .unwrap()
}

#[test]
fn a_key_made_without_a_device_of_the_users_here_is_not_taken() {
    let dir = tempfile::tempdir().unwrap();
    let (laptop, phone) = (device(), device());
    let (mut a, mut b) = two(&dir, &[&laptop, &phone], &[&laptop]);
    // No loss behind it: never.
    let other = vault(&dir, "other");
    assert_eq!(
        b.own_key_step(&other.own_key_told().unwrap()),
        KeyStep::Keep
    );
    a.renew_own_key(&[]).unwrap();
    let told = a.own_key_told().unwrap();
    // The phone is one of the user's on B still.
    b.add_own_device(&phone, "Phone").unwrap();
    assert_eq!(b.own_key_step(&told), KeyStep::Keep);
    assert!(!hand_on(&a, &mut b));
    b.remove_own_device(&phone.to_string()).unwrap();
    assert_eq!(b.own_key_step(&told), KeyStep::Take);
    // Nor does a device this vault never knew stand against it.
    let mut unknown = told.clone();
    unknown.after.insert(device().to_string());
    assert_eq!(b.own_key_step(&unknown), KeyStep::Take);
    // Another value than the one told of.
    assert!(b.take_own_key(&told, &new_seed(), &[]).is_err());
    let old = b.own_key().unwrap().name();
    assert!(hand_on(&a, &mut b));
    assert_eq!(b.own_key_told(), Some(told.clone()));
    assert_eq!(names(&b), [told.name.clone(), old]);
    assert_eq!(b.own_key_step(&told), KeyStep::Keep);
}

#[test]
fn a_fresh_key_takes_the_place_of_an_earlier_one_that_would_stay() {
    let dir = tempfile::tempdir().unwrap();
    let laptop = device();
    let (mut a, mut b) = two(&dir, &[&laptop], &[&laptop]);
    a.renew_own_key(&[]).unwrap();
    let first = a.own_key_told().unwrap();
    assert!(hand_on(&a, &mut b));
    // On A the laptop was found, and is lost again.
    a.add_own_device(&laptop, "Laptop").unwrap();
    a.mark_lost(&laptop.to_string()).unwrap().unwrap();
    // B is still on the first.
    let on = [Some(first.name.clone())];
    for _ in 0..8 {
        a.renew_own_key(&on).unwrap();
        let mine = a.own_key_told().unwrap();
        assert_eq!(mine.after, first.after);
        if mine.name > first.name {
            assert_eq!(a.own_key_step(&first), KeyStep::Renew);
            assert_eq!(b.own_key_step(&mine), KeyStep::Keep);
            assert!(a.renew_own_key_over(&first, &on).unwrap());
        }
        // A keeps it, and B takes it.
        assert_eq!(a.own_key_step(&first), KeyStep::Keep);
        assert_eq!(b.own_key_step(&a.own_key_told().unwrap()), KeyStep::Take);
    }
    // None sorts before this one: A's stays as it is, however often it is
    // told of it.
    let lowest = KeyTold {
        name: "0".repeat(32),
        after: first.after,
    };
    let before = names(&a);
    assert!(!a.renew_own_key_over(&lowest, &on).unwrap());
    assert_eq!(names(&a), before);
}

#[test]
fn a_device_found_and_lost_again_many_times_leaves_room_for_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    // Each time the earlier key would stay, so a fresh one sorts before it.
    for time in 0..60 {
        let earlier = here.own_key_told().unwrap();
        assert!(here.renew_own_key_over(&earlier, &[]).unwrap(), "{time}");
        assert!(here.own_key().unwrap().name() < earlier.name);
    }
}

#[test]
fn two_new_keys_end_as_one() {
    let dir = tempfile::tempdir().unwrap();
    let (laptop, phone) = (device(), device());
    // The same loss marked on both.
    let (mut a, mut b) = two(&dir, &[&laptop], &[&laptop]);
    a.renew_own_key(&[]).unwrap();
    b.renew_own_key(&[]).unwrap();
    let steps = (
        a.own_key_step(&b.own_key_told().unwrap()),
        b.own_key_step(&a.own_key_told().unwrap()),
    );
    let (from, to) = match steps {
        (KeyStep::Take, KeyStep::Keep) => (&b, &mut a),
        (KeyStep::Keep, KeyStep::Take) => (&a, &mut b),
        steps => panic!("{steps:?}"),
    };
    assert!(hand_on(from, to));
    assert_eq!(names(from)[0], names(to)[0]);

    // One lost here, another there: neither key is safe for both. A fresh
    // one after both losses is, once neither is the user's on either.
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(&dir, &[&laptop], &[&phone]);
    a.renew_own_key(&[]).unwrap();
    b.renew_own_key(&[]).unwrap();
    a.add_own_device(&phone, "Phone").unwrap();
    let theirs = b.own_key_told().unwrap();
    assert_eq!(a.own_key_step(&theirs), KeyStep::Keep);
    a.remove_own_device(&phone.to_string()).unwrap();
    assert_eq!(a.own_key_step(&theirs), KeyStep::Renew);
    a.renew_own_key_over(&theirs, &[]).unwrap();
    let both = BTreeSet::from([laptop.to_string(), phone.to_string()]);
    assert_eq!(a.own_key_told().unwrap().after, both);
    assert_eq!(a.own_key_step(&theirs), KeyStep::Keep);
    // B doesn't know the laptop at all.
    assert!(hand_on(&a, &mut b));
    assert_eq!(names(&a)[0], names(&b)[0]);
    // Added there, it gets the vault, and that key with it.
    b.add_own_device(&laptop, "Laptop").unwrap();
    let after = b.own_key_told().unwrap().after;
    assert_eq!(after, BTreeSet::from([phone.to_string()]));
}

#[test]
fn a_key_that_says_too_much_is_not_taken() {
    let dir = tempfile::tempdir().unwrap();
    let laptop = device();
    let (_, b) = two(&dir, &[], &[&laptop]);
    let many: BTreeSet<String> = (0..=MAX_RECORDS).map(|n| n.to_string()).collect();
    for told in [
        KeyTold {
            name: String::new(),
            after: BTreeSet::from([laptop.to_string()]),
        },
        KeyTold {
            name: "k".into(),
            after: many,
        },
    ] {
        assert_eq!(b.own_key_step(&told), KeyStep::Keep);
    }
}
