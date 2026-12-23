use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use super::super::UserAdded;
use super::*;
use crate::p2p::Identity;
use crate::vault::{DeviceRecord, VaultPaths};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W Galaxy A56";
const NEW_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl Galaxy A56";

fn vault(dir: &tempfile::TempDir, name: &str) -> Vault {
    let paths = VaultPaths::new(dir.path().join(format!("{name}.kdbx")));
    Vault::create(&paths, &secrecy::SecretString::from("master"))
        .unwrap()
        .0
}

fn record_of(vault: &Vault, key: &PeerKey) -> Option<String> {
    vault
        .device_records()
        .into_iter()
        .find(|r| r.key == key.to_string())
        .map(|r| r.record)
}

/// `seconds` from now, as records keep times.
fn from_now(seconds: i64) -> String {
    (OffsetDateTime::now_utc() + Duration::seconds(seconds))
        .replace_nanosecond(0)
        .unwrap()
        .format(&Rfc3339)
        .unwrap()
}

#[test]
fn a_phone_puts_its_key_in_its_record_and_the_key_travels() {
    let dir = tempfile::tempdir().unwrap();
    let mut phone_vault = vault(&dir, "phone");
    let me = Identity::generate().unwrap();
    let laptop_id = Identity::generate().unwrap();
    let (phone, laptop) = (me.public(), laptop_id.public());
    // Not one of the user's devices yet: nothing to write it in.
    assert!(!phone_vault.set_own_ssh_key(&me, KEY).unwrap());

    phone_vault.add_own_phone(&phone, "Galaxy A56").unwrap();
    phone_vault.add_own_device(&laptop, "MacBook").unwrap();
    // A computer has the phone's record without a key, from a sync.
    let mut computer_vault = vault(&dir, "computer");
    computer_vault
        .merge_as_sent(&phone_vault.device_records())
        .unwrap();
    assert!(phone_vault.set_own_ssh_key(&me, KEY).unwrap());
    assert!(
        !phone_vault
            .set_own_ssh_key(&me, &format!("  {KEY}\n"))
            .unwrap()
    );
    assert!(phone_vault.set_own_ssh_key(&me, "not a key").is_err());
    // Only a phone puts a key in its record.
    assert!(!phone_vault.set_own_ssh_key(&laptop_id, KEY).unwrap());

    let mine = phone_vault
        .own_devices()
        .into_iter()
        .find(|d| d.key == phone.to_string())
        .unwrap();
    let key = mine.ssh_key.unwrap();
    assert_eq!(key.line, KEY);
    assert_eq!(
        key.public_key,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W"
    );
    assert!(key.fingerprint.starts_with("SHA256:"), "{key:?}");
    let computer = phone_vault
        .own_devices()
        .into_iter()
        .find(|d| d.key == laptop.to_string())
        .unwrap();
    assert_eq!(computer.ssh_key, None);

    // It takes the record with the key: changed after the one it has, even
    // within the same second.
    assert!(
        computer_vault
            .merge_as_sent(&phone_vault.device_records())
            .unwrap()
    );
    let theirs = computer_vault.own_devices();
    assert_eq!(theirs[0].ssh_key.as_ref().unwrap().line, KEY);

    // A new key replaces it.
    assert!(phone_vault.set_own_ssh_key(&me, NEW_KEY).unwrap());
    assert!(
        computer_vault
            .merge_as_sent(&phone_vault.device_records())
            .unwrap()
    );
    assert_eq!(
        computer_vault.own_devices()[0]
            .ssh_key
            .as_ref()
            .unwrap()
            .line,
        NEW_KEY
    );
}

#[test]
fn the_record_with_the_key_wins_even_over_one_dated_a_little_ahead() {
    let dir = tempfile::tempdir().unwrap();
    let mut computer_vault = vault(&dir, "computer");
    let me = Identity::generate().unwrap();
    let phone = me.public();
    // The computer that added the phone has a clock a minute ahead.
    let ahead = from_now(60);
    let record =
        format!(r#"{{"name":"Pixel","added":"{ahead}","modified":"{ahead}","kind":"phone"}}"#);
    let added = [DeviceRecord {
        key: phone.to_string(),
        record,
    }];
    computer_vault.merge_as_sent(&added).unwrap();
    let mut phone_vault = vault(&dir, "phone");
    phone_vault.merge_as_sent(&added).unwrap();

    assert!(phone_vault.set_own_ssh_key(&me, KEY).unwrap());
    assert!(
        computer_vault
            .merge_as_sent(&phone_vault.device_records())
            .unwrap()
    );
    assert_eq!(
        computer_vault.own_devices()[0]
            .ssh_key
            .as_ref()
            .unwrap()
            .line,
        KEY
    );
}

#[test]
fn a_key_that_isnt_one_is_as_good_as_none_and_travels_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    let now = from_now(0);
    for odd in [
        Value::from(42),
        Value::from("not a key"),
        Value::from("ssh-ed25519 AAAA"),
        Value::from(format!(r#"command="/bin/true" {KEY}"#)),
        Value::from(format!("cert-authority {KEY}")),
        Value::from(format!("{KEY}\n{NEW_KEY}")),
        Value::from(format!("{KEY} {}", "x".repeat(MAX_SSH_KEY))),
        Value::from(vec![KEY]),
    ] {
        let phone = Identity::generate().unwrap().public();
        let record = serde_json::json!({
            "name": "Pixel", "added": now, "modified": now, "kind": "phone", "sshKey": odd,
        })
        .to_string();
        let records = [DeviceRecord {
            key: phone.to_string(),
            record: record.clone(),
        }];
        assert!(crate::vault::check_records(&records).is_ok(), "{record}");
        assert!(here.merge_as_sent(&records).unwrap(), "{record}");
        let device = here
            .own_devices()
            .into_iter()
            .find(|d| d.key == phone.to_string())
            .unwrap();
        assert_eq!(device.ssh_key, None, "{record}");
        let kept: Value = serde_json::from_str(&record_of(&here, &phone).unwrap()).unwrap();
        assert_eq!(kept["sshKey"], odd);
    }
}

#[test]
fn a_lost_phone_is_removed_and_its_tombstone_keeps_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    let me = Identity::generate().unwrap();
    let (phone, keyless, laptop) = (
        me.public(),
        Identity::generate().unwrap().public(),
        Identity::generate().unwrap().public(),
    );
    here.add_own_phone(&phone, "Galaxy A56").unwrap();
    here.add_own_phone(&keyless, "Old phone").unwrap();
    here.add_own_device(&laptop, "MacBook").unwrap();
    here.set_own_ssh_key(&me, KEY).unwrap();
    let mut there = vault(&dir, "there");
    there.merge_as_sent(&here.device_records()).unwrap();

    // Only a device of the user's.
    assert_eq!(here.mark_lost("not a key").unwrap(), None);
    assert_eq!(
        here.mark_lost(&Identity::generate().unwrap().public().to_string())
            .unwrap(),
        None
    );
    assert!(here.is_own_device(&laptop));

    let lost = here.mark_lost(&phone.to_string()).unwrap().unwrap();
    assert_eq!(lost.name, "Galaxy A56");
    assert_eq!(lost.kind, DeviceKind::Phone);
    assert_eq!(lost.ssh_key.as_ref().unwrap().line, KEY);
    assert!(!here.is_own_device(&phone));
    assert!(here.is_removed_device(&phone));
    assert_eq!(here.lost_devices(), std::slice::from_ref(&lost));
    // Once is enough.
    assert_eq!(here.mark_lost(&phone.to_string()).unwrap(), None);

    // A phone with no key yet can be lost too: there's just no key to take
    // off servers.
    let keyless_lost = here.mark_lost(&keyless.to_string()).unwrap().unwrap();
    assert_eq!(keyless_lost.ssh_key, None);
    assert!(!here.is_own_device(&keyless));

    // The other computers hear of it, and their user is asked first.
    assert!(!there.merge_as_sent(&here.device_records()).unwrap());
    assert!(there.is_own_device(&phone));
    let told = there.losses_told(&here.device_records(), &UserAdded::new());
    assert_eq!(told.len(), 2);
    for told in told {
        there
            .mark_lost_since(&told.key, &told.lost)
            .unwrap()
            .unwrap();
    }
    assert!(!there.is_own_device(&phone));
    let learned = there.lost_devices();
    assert_eq!(learned.len(), 2);
    assert_eq!(
        learned.iter().find(|d| d.key == phone.to_string()),
        Some(&lost)
    );
    assert_eq!(
        there.losses_told(&here.device_records(), &UserAdded::new()),
        []
    );
    assert_eq!(
        there
            .own_devices()
            .into_iter()
            .map(|d| d.name)
            .collect::<Vec<_>>(),
        ["MacBook"]
    );
}

#[test]
fn a_plain_removal_marks_nothing_lost_and_adding_a_lost_phone_again_starts_afresh() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    let me = Identity::generate().unwrap();
    let (phone, other) = (me.public(), Identity::generate().unwrap().public());
    here.add_own_phone(&phone, "Galaxy A56").unwrap();
    here.add_own_phone(&other, "Pixel").unwrap();
    here.set_own_ssh_key(&me, KEY).unwrap();
    here.remove_own_device(&other.to_string()).unwrap();
    assert_eq!(here.lost_devices(), []);

    here.mark_lost(&phone.to_string()).unwrap().unwrap();
    // Found again and added on this computer: a record of its own, which
    // its key goes into again from the phone.
    assert!(here.add_own_phone(&phone, "Galaxy A56").unwrap());
    assert!(here.is_own_device(&phone));
    assert_eq!(here.own_devices()[0].ssh_key, None);
    assert_eq!(here.lost_devices(), []);
    assert!(here.set_own_ssh_key(&me, KEY).unwrap());
}

/// A record as 0.11.0 keeps it: it knows neither kinds, keys nor lost
/// devices, and keeps whatever else the record has.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OldStored {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    added: String,
    modified: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removed: Option<String>,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

#[test]
fn a_computer_on_0_11_0_passes_the_key_and_the_loss_on() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    let (me, lost_me) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let (phone, lost_phone) = (me.public(), lost_me.public());
    here.add_own_phone(&phone, "Galaxy A56").unwrap();
    here.add_own_phone(&lost_phone, "Pixel").unwrap();
    here.set_own_ssh_key(&me, KEY).unwrap();
    here.set_own_ssh_key(&lost_me, NEW_KEY).unwrap();
    let lost = here.mark_lost(&lost_phone.to_string()).unwrap().unwrap();

    // Through an old computer, which stores each record as it reads it.
    let through_old: Vec<DeviceRecord> = here
        .device_records()
        .into_iter()
        .map(|record| {
            let old: OldStored = serde_json::from_str(&record.record).unwrap();
            DeviceRecord {
                key: record.key,
                record: serde_json::to_string(&old).unwrap(),
            }
        })
        .collect();
    let mut there = vault(&dir, "there");
    there.merge_as_sent(&through_old).unwrap();
    let devices = there.own_devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].kind, DeviceKind::Phone);
    assert_eq!(devices[0].ssh_key.as_ref().unwrap().line, KEY);
    assert_eq!(there.lost_devices(), [lost]);
}

#[test]
fn a_removed_phone_writes_no_key_into_its_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    let me = Identity::generate().unwrap();
    here.add_own_phone(&me.public(), "Galaxy A56").unwrap();
    here.remove_own_device(&me.public().to_string()).unwrap();
    let tombstone = record_of(&here, &me.public()).unwrap();

    assert!(!here.set_own_ssh_key(&me, KEY).unwrap());
    assert_eq!(record_of(&here, &me.public()).unwrap(), tombstone);
    assert!(here.is_removed_device(&me.public()));
}

#[test]
fn a_loss_takes_the_place_of_a_plain_removal_and_carries_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let me = Identity::generate().unwrap();
    let phone = me.public();
    let mut a = vault(&dir, "a");
    a.add_own_phone(&phone, "Galaxy A56").unwrap();
    a.set_own_ssh_key(&me, KEY).unwrap();
    let mut b = vault(&dir, "b");
    b.merge_as_sent(&a.device_records()).unwrap();

    // Removed plainly on B, marked lost on A.
    assert!(b.remove_own_device(&phone.to_string()).unwrap());
    let lost = a.mark_lost(&phone.to_string()).unwrap().unwrap();
    assert!(b.merge_as_sent(&a.device_records()).unwrap());
    assert_eq!(b.lost_devices(), std::slice::from_ref(&lost));
    // A plain removal never replaces the loss, nor a loss another one.
    assert!(!a.merge_as_sent(&b.device_records()).unwrap());
    assert!(!b.merge_as_sent(&a.device_records()).unwrap());

    // A phone removed first can still be marked lost: its tombstone kept
    // the key.
    let mut c = vault(&dir, "c");
    let other = Identity::generate().unwrap();
    c.add_own_phone(&other.public(), "Pixel").unwrap();
    c.set_own_ssh_key(&other, NEW_KEY).unwrap();
    c.remove_own_device(&other.public().to_string()).unwrap();
    assert_eq!(c.lost_devices(), []);
    let later = c.mark_lost(&other.public().to_string()).unwrap().unwrap();
    assert_eq!(later.name, "Pixel");
    assert_eq!(later.ssh_key.unwrap().line, NEW_KEY);
    assert!(c.is_removed_device(&other.public()));
}

#[test]
fn a_lost_device_an_older_file_brings_back_is_marked_lost_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut here = vault(&dir, "here");
    let laptop = Identity::generate().unwrap().public();
    let key = laptop.to_string();
    here.add_own_device(&laptop, "MacBook Air").unwrap();
    let before = here.device_records();
    let lost = here.mark_lost(&key).unwrap().unwrap();
    // Lost already, or never one of the user's: nothing to do.
    assert!(!here.mark_lost_again(&key, &lost.lost).unwrap());
    let other = Identity::generate().unwrap().public().to_string();
    assert!(!here.mark_lost_again(&other, &lost.lost).unwrap());

    let mut older = vault(&dir, "older");
    older.merge_as_sent(&before).unwrap();
    assert!(!older.mark_lost_again(&key, "yesterday").unwrap());
    // Lost before it was added: the user added it again since.
    assert!(!older.mark_lost_again(&key, "2026-12-01T10:00:00Z").unwrap());
    assert!(older.is_own_device(&laptop));
    assert!(older.mark_lost_again(&key, &lost.lost).unwrap());
    assert!(older.is_removed_device(&laptop));
    assert_eq!(older.lost_devices()[0].lost, lost.lost);

    // A date still to come: the others take the loss all the same.
    let mut ahead = vault(&dir, "ahead");
    ahead.merge_as_sent(&before).unwrap();
    let mut third = vault(&dir, "third");
    third.merge_as_sent(&before).unwrap();
    assert!(ahead.mark_lost_again(&key, "2099-12-01T10:00:00Z").unwrap());
    let told = third.losses_told(&ahead.device_records(), &UserAdded::new());
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].key, key);
}

#[test]
fn a_device_marked_lost_again_stays_where_it_was_added_again() {
    let dir = tempfile::tempdir().unwrap();
    let phone = Identity::generate().unwrap().public();
    let key = phone.to_string();
    let live = |added: &str| {
        vec![DeviceRecord {
            key: key.clone(),
            record: format!(
                r#"{{"name":"Pixel","added":"{added}","modified":"{added}","kind":"phone"}}"#
            ),
        }]
    };
    // Lost on the 2nd, added again elsewhere on the 3rd; then an older file
    // is put back here.
    let mut elsewhere = vault(&dir, "elsewhere");
    elsewhere
        .merge_as_sent(&live("2026-12-03T10:00:00Z"))
        .unwrap();
    let added = UserAdded::from([(key.clone(), "2026-12-03T10:00:00Z".to_owned())]);
    let mut older = vault(&dir, "older");
    older.merge_as_sent(&live("2026-12-01T10:00:00Z")).unwrap();
    assert!(older.mark_lost_again(&key, "2026-12-02T10:00:00Z").unwrap());
    assert_eq!(elsewhere.losses_told(&older.device_records(), &added), []);
    assert!(elsewhere.is_own_device(&phone));
    // Where its user didn't add it again they are asked, whatever date a
    // sync brought.
    assert_eq!(
        elsewhere
            .losses_told(&older.device_records(), &UserAdded::new())
            .len(),
        1
    );
    let mut third = vault(&dir, "third");
    third.merge_as_sent(&live("2026-12-01T10:00:00Z")).unwrap();
    let told = third.losses_told(&older.device_records(), &UserAdded::new());
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].lost, "2026-12-02T10:00:00Z");
}
