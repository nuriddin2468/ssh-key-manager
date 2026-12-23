use serde_json::{Value, json};

use super::*;
use crate::vault::own_devices::{MAX_RECORD, check_records};
use crate::vault::{DeviceRecord, VaultPaths};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W";
const OTHER: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

fn vault(dir: &tempfile::TempDir, name: &str) -> Vault {
    let paths = VaultPaths::new(dir.path().join(format!("{name}.kdbx")));
    Vault::create(&paths, &secrecy::SecretString::from("master"))
        .unwrap()
        .0
}

fn record(vault: &Vault, me: &Identity) -> Value {
    let key = me.public().to_string();
    let record = vault
        .device_records()
        .into_iter()
        .find(|record| record.key == key)
        .unwrap();
    serde_json::from_str(&record.record).unwrap()
}

fn file(line: &str, name: &str) -> ComputerKey {
    ComputerKey::of_file(line, name).unwrap()
}

/// A made up RSA key of about 8192 bits, different for each `seed`.
fn long_key(seed: u8) -> String {
    use base64ct::Encoding as _;
    let mut blob = Vec::new();
    for part in [b"ssh-rsa".to_vec(), vec![1, 0, 1], {
        let mut modulus = vec![seed | 1; 1025];
        modulus[0] = 0;
        modulus[1] = 0x80 | seed;
        modulus
    }] {
        blob.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
        blob.extend(part);
    }
    format!("ssh-rsa {}", base64ct::Base64::encode_string(&blob))
}

#[test]
fn a_computer_tells_its_keys_and_nothing_private_of_them() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    let keys = ComputerKeys::new(
        vec![
            ComputerKey::of_agent(&format!("{OTHER} someone@work-laptop")).unwrap(),
            file(&format!("{KEY} someone@macbook"), "id_ed25519"),
        ],
        false,
    );
    // Not one of the user's devices yet: nothing to write it in.
    assert!(!mine.set_own_ssh_keys(&me, &keys).unwrap());

    mine.add_own_device(&me.public(), "MacBook").unwrap();
    assert_eq!(mine.own_devices()[0].ssh_keys, None);
    assert!(mine.set_own_ssh_keys(&me, &keys).unwrap());
    let stored = record(&mine, &me);
    assert_eq!(
        stored["sshKeys"],
        json!([{ "key": KEY, "name": "id_ed25519" }, { "key": OTHER, "agent": true }])
    );
    assert!(stored.get("sshKeysMore").is_none());
    assert!(!stored.to_string().contains("someone"));
    assert_eq!(mine.own_devices()[0].ssh_keys.as_ref(), Some(&keys));

    // The same keys in another order change nothing.
    let again = ComputerKeys {
        keys: keys.keys.iter().rev().cloned().collect(),
        more: false,
    };
    assert!(!mine.set_own_ssh_keys(&me, &again).unwrap());
    assert_eq!(record(&mine, &me), stored);
}

#[test]
fn a_changed_list_reaches_the_others_and_having_none_is_told_too() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    let mut other = vault(&dir, "other");
    mine.add_own_device(&me.public(), "MacBook").unwrap();
    other.merge_own_devices(&mine.device_records()).unwrap();

    let one = ComputerKeys::new(vec![file(KEY, "id_ed25519")], false);
    assert!(mine.set_own_ssh_keys(&me, &one).unwrap());
    assert!(other.merge_own_devices(&mine.device_records()).unwrap());
    assert_eq!(other.own_devices()[0].ssh_keys, Some(one));

    // Within the same second, the later list still wins.
    let none = ComputerKeys::default();
    assert!(mine.set_own_ssh_keys(&me, &none).unwrap());
    assert!(other.merge_own_devices(&mine.device_records()).unwrap());
    assert_eq!(other.own_devices()[0].ssh_keys, Some(none));
}

#[test]
fn a_key_in_a_file_and_in_the_agent_is_told_once_as_the_file() {
    let keys = ComputerKeys::new(
        vec![
            ComputerKey::of_agent(KEY).unwrap(),
            file(KEY, "work"),
            file(KEY, "copy"),
        ],
        false,
    );
    assert_eq!(keys.keys.len(), 1);
    assert_eq!(keys.keys[0].name.as_deref(), Some("work"));
    assert!(!keys.keys[0].agent && !keys.keys[0].hardware);
    assert!(!keys.more);
}

#[test]
fn what_doesnt_fit_is_left_out_and_said() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    mine.add_own_device(&me.public(), "MacBook").unwrap();
    let found: Vec<ComputerKey> = (0..40)
        .map(|n| file(&long_key(n * 2), &format!("key-{n:02}")))
        .collect();
    let keys = ComputerKeys::new(found, false);
    assert!(keys.more && !keys.keys.is_empty() && keys.keys.len() < MAX_COMPUTER_KEYS);
    // A short key later in the list still goes in.
    let with_short = ComputerKeys::new(
        keys.keys
            .iter()
            .cloned()
            .chain([file(&long_key(98), "x"), file(KEY, "z")])
            .collect(),
        false,
    );
    assert!(with_short.more);
    assert_eq!(with_short.keys.last().unwrap().name.as_deref(), Some("z"));

    assert!(mine.set_own_ssh_keys(&me, &with_short).unwrap());
    check_records(&mine.device_records()).unwrap();
    assert_eq!(record(&mine, &me)["sshKeysMore"], json!(true));
    assert_eq!(mine.own_devices()[0].ssh_keys, Some(with_short));
}

#[test]
fn a_record_with_much_else_in_it_stays_one_a_sync_takes() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    mine.add_own_device(&me.public(), "MacBook").unwrap();
    let key = me.public().to_string();
    let mut stored = mine.record(&key).unwrap();
    stored.rest.insert("later".to_owned(), "x".into());
    mine.put(&key, &stored).unwrap();
    let keys = ComputerKeys::new(vec![file(KEY, "a"), file(OTHER, "b")], false);
    assert!(mine.set_own_ssh_keys(&me, &keys).unwrap());
    // What a later version wrote there stays, unless the keys don't fit: any
    // of the user's devices could have filled the record.
    let mut stored = mine.record(&key).unwrap();
    assert_eq!(stored.rest["later"], "x");
    stored.rest.remove(SSH_KEYS);
    stored
        .rest
        .insert("later".to_owned(), "x".repeat(MAX_RECORD - 200).into());
    mine.put(&key, &stored).unwrap();
    check_records(&mine.device_records()).unwrap();
    assert!(mine.set_own_ssh_keys(&me, &keys).unwrap());
    check_records(&mine.device_records()).unwrap();
    assert_eq!(mine.own_devices()[0].ssh_keys.as_ref(), Some(&keys));
    assert_eq!(mine.own_devices()[0].name, "MacBook");
    // The same keys again: nothing to write.
    assert!(!mine.set_own_ssh_keys(&me, &keys).unwrap());
}

#[test]
fn a_record_filled_to_the_limit_can_still_be_written_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (me, other) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let key = other.public().to_string();
    let keys = ComputerKeys::new(vec![file(KEY, "id_ed25519")], false);
    let full = |field: &str| {
        let mut record = json!({
            "name": "MacBook",
            "added": "2026-12-01T10:00:00Z",
            "modified": "2026-12-01T10:00:00Z",
        });
        keys.write(record.as_object_mut().unwrap());
        record[field] = "".into();
        let room = MAX_RECORD - record.to_string().len();
        record[field] = "x".repeat(room).into();
        vec![DeviceRecord {
            key: key.clone(),
            record: record.to_string(),
        }]
    };
    for (n, field) in ["kind", "later"].into_iter().enumerate() {
        let filled = |name: &str| {
            let mut vault = vault(&dir, &format!("{name}{n}"));
            vault.add_own_device(&me.public(), "Desktop").unwrap();
            assert!(vault.merge_own_devices(&full(field)).unwrap());
            assert!(vault.is_own_device(&other.public()));
            vault
        };
        let mut removed = filled("removed");
        assert!(removed.remove_own_device(&key).unwrap());
        let mut lost = filled("lost");
        assert_eq!(
            lost.mark_lost(&key).unwrap().unwrap().ssh_keys.as_ref(),
            Some(&keys)
        );
        for mut vault in [removed, lost] {
            assert!(vault.is_removed_device(&other.public()));
            // It goes to the others, and nothing brings the device back.
            assert_eq!(vault.device_records().len(), 2);
            check_records(&vault.device_records()).unwrap();
            vault.merge_own_devices(&full(field)).unwrap();
            assert!(vault.is_removed_device(&other.public()));
        }
        // Its own keys, and a new name for it.
        let mut theirs = filled("theirs");
        let none = ComputerKeys::default();
        assert!(theirs.set_own_ssh_keys(&other, &none).unwrap());
        assert!(!theirs.set_own_ssh_keys(&other, &none).unwrap());
        let mut renamed = filled("renamed");
        renamed
            .add_own_device(&other.public(), "MacBook in the office")
            .unwrap();
        assert!(renamed.is_own_device(&other.public()));
    }
}

#[test]
fn a_record_full_of_keys_can_be_removed_too() {
    let dir = tempfile::tempdir().unwrap();
    let other = Identity::generate().unwrap();
    let key = other.public().to_string();
    let long: Vec<ComputerKey> = (0..4)
        .map(|n| file(&long_key(n * 2), &format!("key-{n}")))
        .collect();
    let keys = ComputerKeys::new(long, false);
    for kind in [None, Some("phone")] {
        let mut full = json!({
            "name": "MacBook",
            "added": "2026-12-01T10:00:00Z",
            "modified": "2026-12-01T10:00:00Z",
            "sshKey": format!("{KEY} "),
        });
        keys.write(full.as_object_mut().unwrap());
        if let Some(kind) = kind {
            full["kind"] = kind.into();
        }
        // Each of these takes six bytes in the record, and one in the line.
        let room = MAX_RECORD - full.to_string().len();
        let comment = "\u{1}".repeat(room / 6) + &"x".repeat(room % 6);
        full["sshKey"] = format!("{KEY} {comment}").into();
        let full = [DeviceRecord {
            key: key.clone(),
            record: full.to_string(),
        }];
        assert_eq!(full[0].record.len(), MAX_RECORD);
        for lost in [false, true] {
            let mut mine = vault(&dir, &format!("{}-{lost}", kind.unwrap_or("computer")));
            assert!(mine.merge_own_devices(&full).unwrap());
            assert!(mine.own_devices()[0].ssh_key.is_some());
            // Renamed, then gone.
            mine.add_own_device(&other.public(), "MacBook at work")
                .unwrap();
            if lost {
                assert!(mine.mark_lost(&key).unwrap().is_some());
            } else {
                assert!(mine.remove_own_device(&key).unwrap());
            }
            assert!(mine.is_removed_device(&other.public()));
            mine.merge_own_devices(&full).unwrap();
            assert!(mine.is_removed_device(&other.public()));
        }
    }
}

#[test]
fn the_first_keys_found_are_told_when_not_all_fit() {
    let long = (0..40).map(|n| file(&long_key(n * 2), &format!("a{n:02}")));
    let found = [
        file(KEY, "id_ed25519"),
        ComputerKey::of_agent(OTHER).unwrap(),
    ];
    let keys = ComputerKeys::new(found.iter().cloned().chain(long).collect(), false);
    assert!(keys.more);
    assert!(found.iter().all(|key| keys.keys.contains(key)));
}

#[test]
fn a_record_that_grows_when_written_is_not_taken() {
    let dir = tempfile::tempdir().unwrap();
    let other = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    mine.add_own_device(&other.public(), "MacBook").unwrap();
    let numbers = vec!["1E9"; 3000].join(",");
    let grows = DeviceRecord {
        key: other.public().to_string(),
        record: format!(
            r#"{{"name":"MacBook","added":"2026-12-01T10:00:00Z","modified":"{}","later":[{numbers}]}}"#,
            after("2026-12-01T10:00:00Z"),
        ),
    };
    assert!(grows.record.len() <= MAX_RECORD);
    mine.merge_own_devices(&[grows]).unwrap();
    assert!(mine.is_own_device(&other.public()));
}

#[test]
fn a_computer_another_device_wrote_down_as_a_phone_is_one_again() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    mine.add_own_device(&me.public(), "MacBook").unwrap();
    let key = me.public().to_string();
    let mut stored = mine.record(&key).unwrap();
    stored.kind = Some("phone".to_owned());
    stored.rest.insert(SSH_KEY.to_owned(), OTHER.into());
    mine.put(&key, &stored).unwrap();
    assert_eq!(mine.own_devices()[0].kind, DeviceKind::Phone);
    let keys = ComputerKeys::new(vec![file(KEY, "id_ed25519")], false);
    assert!(mine.set_own_ssh_keys(&me, &keys).unwrap());
    let device = &mine.own_devices()[0];
    assert_eq!(device.kind, DeviceKind::Computer);
    assert_eq!(device.ssh_keys.as_ref(), Some(&keys));
    assert_eq!(device.ssh_key, None);
}

#[test]
fn a_name_that_changes_when_cleaned_is_written_once() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    mine.add_own_device(&me.public(), "MacBook").unwrap();
    for name in [
        format!("{} key", "x".repeat(63)),
        "my \u{200B} key".to_owned(),
        " \u{200B}".to_owned(),
    ] {
        let keys = ComputerKeys::new(vec![file(KEY, &name)], false);
        assert!(mine.set_own_ssh_keys(&me, &keys).unwrap(), "{name:?}");
        assert!(!mine.set_own_ssh_keys(&me, &keys).unwrap(), "{name:?}");
    }
}

#[test]
fn an_entry_that_isnt_a_key_is_skipped_and_the_record_still_taken() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let mut mine = vault(&dir, "mine");
    mine.add_own_device(&me.public(), "MacBook").unwrap();
    let told = |keys: Value| {
        let mut stored = record(&mine, &me);
        stored["sshKeys"] = keys;
        let records = [DeviceRecord {
            key: me.public().to_string(),
            record: stored.to_string(),
        }];
        check_records(&records).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut other = vault(&dir, "other");
        other.merge_own_devices(&records).unwrap();
        // It travels on as it came.
        assert_eq!(record(&other, &me), stored);
        other.own_devices()[0].ssh_keys.clone()
    };
    let keys = told(json!([
        { "key": KEY, "name": "id\u{202e}_ed25519\n", "later": 1 },
        { "key": "ssh-ed25519 nonsense" },
        { "key": format!("command=\"rm\" {OTHER}") },
        "ssh-ed25519",
    ]))
    .unwrap();
    assert_eq!(keys.keys, [file(KEY, "id_ed25519")]);
    assert!(keys.more, "what it can't read may be a key");
    assert_eq!(told(json!([])), Some(ComputerKeys::default()));
    assert_eq!(told(json!("none")), None);
}

#[test]
fn what_a_computer_told_is_read_from_its_own_record_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (me, other) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let mut mine = vault(&dir, "mine");
    mine.add_own_device(&me.public(), "MacBook").unwrap();
    mine.add_own_device(&other.public(), "Desktop").unwrap();
    let told = |vault: &Vault, who: &Identity| told_keys(&vault.device_records(), &who.public());
    assert_eq!(told(&mine, &me), None);
    let keys = ComputerKeys::new(vec![file(KEY, "id_ed25519")], false);
    mine.set_own_ssh_keys(&me, &keys).unwrap();
    assert_eq!(told(&mine, &me), Some(keys));
    assert_eq!(told(&mine, &other), None);
    // Not from its tombstone: that is another device's word.
    mine.remove_own_device(&me.public().to_string()).unwrap();
    assert_eq!(told(&mine, &me), None);
}

#[test]
fn a_removed_or_lost_computer_keeps_its_keys_in_its_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let (me, laptop) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let key = laptop.public().to_string();
    let mut mine = vault(&dir, "mine");
    let mut other = vault(&dir, "other");
    mine.add_own_device(&me.public(), "Desktop").unwrap();
    mine.add_own_device(&laptop.public(), "MacBook Air")
        .unwrap();
    let keys = ComputerKeys::new(vec![file(KEY, "id_ed25519")], true);
    assert!(mine.set_own_ssh_keys(&laptop, &keys).unwrap());

    assert!(mine.remove_own_device(&key).unwrap());
    assert!(!mine.set_own_ssh_keys(&laptop, &keys).unwrap());
    assert_eq!(mine.lost_devices(), []);
    // Removed first, marked lost after: the tombstone still tells the keys.
    let lost = mine.mark_lost(&key).unwrap().unwrap();
    assert_eq!(lost.kind, DeviceKind::Computer);
    assert_eq!(lost.name, "MacBook Air");
    assert_eq!(
        (lost.ssh_key.clone(), lost.ssh_keys.as_ref()),
        (None, Some(&keys))
    );
    assert_eq!(mine.mark_lost(&key).unwrap(), None);

    other.merge_own_devices(&mine.device_records()).unwrap();
    assert_eq!(other.lost_devices(), [lost]);
    assert_eq!(other.own_devices().len(), 1);
}

#[test]
fn a_phones_list_and_a_computers_single_key_count_for_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (phone, computer) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let mut mine = vault(&dir, "mine");
    mine.add_own_phone(&phone.public(), "Pixel").unwrap();
    mine.add_own_device(&computer.public(), "MacBook").unwrap();
    let key = phone.public().to_string();
    let mut stored = mine.record(&key).unwrap();
    ComputerKeys::new(vec![file(KEY, "id_ed25519")], false).write(&mut stored.rest);
    mine.put(&key, &stored).unwrap();
    assert!(mine.own_devices().iter().all(|d| d.ssh_keys.is_none()));
    assert!(!mine.set_own_ssh_key(&computer, KEY).unwrap());
}
