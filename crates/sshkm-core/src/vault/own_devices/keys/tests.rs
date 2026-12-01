use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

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
    let (phone, laptop) = (
        Identity::generate().unwrap().public(),
        Identity::generate().unwrap().public(),
    );
    // Not one of the user's devices yet: nothing to write it in.
    assert!(!phone_vault.set_own_ssh_key(&phone, KEY).unwrap());

    phone_vault.add_own_phone(&phone, "Galaxy A56").unwrap();
    phone_vault.add_own_device(&laptop, "MacBook").unwrap();
    assert!(phone_vault.set_own_ssh_key(&phone, KEY).unwrap());
    assert!(
        !phone_vault
            .set_own_ssh_key(&phone, &format!("  {KEY}\n"))
            .unwrap()
    );
    assert!(phone_vault.set_own_ssh_key(&phone, "not a key").is_err());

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

    // A computer that had the record without the key takes the one with it.
    let mut computer_vault = vault(&dir, "computer");
    computer_vault.add_own_phone(&phone, "Galaxy A56").unwrap();
    assert!(
        computer_vault
            .merge_own_devices(&phone_vault.device_records())
            .unwrap()
    );
    let theirs = computer_vault.own_devices();
    assert_eq!(theirs[0].ssh_key.as_ref().unwrap().line, KEY);

    // A new key replaces it.
    assert!(phone_vault.set_own_ssh_key(&phone, NEW_KEY).unwrap());
    assert!(
        computer_vault
            .merge_own_devices(&phone_vault.device_records())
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
    let phone = Identity::generate().unwrap().public();
    // The computer that added the phone has a clock a minute ahead.
    let ahead = from_now(60);
    let record =
        format!(r#"{{"name":"Pixel","added":"{ahead}","modified":"{ahead}","kind":"phone"}}"#);
    let added = [DeviceRecord {
        key: phone.to_string(),
        record,
    }];
    computer_vault.merge_own_devices(&added).unwrap();
    let mut phone_vault = vault(&dir, "phone");
    phone_vault.merge_own_devices(&added).unwrap();

    assert!(phone_vault.set_own_ssh_key(&phone, KEY).unwrap());
    assert!(
        computer_vault
            .merge_own_devices(&phone_vault.device_records())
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
        assert!(here.merge_own_devices(&records).unwrap(), "{record}");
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
    let (phone, keyless, laptop) = (
        Identity::generate().unwrap().public(),
        Identity::generate().unwrap().public(),
        Identity::generate().unwrap().public(),
    );
    here.add_own_phone(&phone, "Galaxy A56").unwrap();
    here.add_own_phone(&keyless, "Old phone").unwrap();
    here.add_own_device(&laptop, "MacBook").unwrap();
    here.set_own_ssh_key(&phone, KEY).unwrap();
    let mut there = vault(&dir, "there");
    there.merge_own_devices(&here.device_records()).unwrap();

    // Only a phone of the user's.
    assert_eq!(here.mark_lost(&laptop.to_string()).unwrap(), None);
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

    // The other computers learn of it, key and all, and stop syncing with it.
    assert!(there.merge_own_devices(&here.device_records()).unwrap());
    assert!(!there.is_own_device(&phone));
    let learned = there.lost_devices();
    assert_eq!(learned.len(), 2);
    assert_eq!(
        learned.iter().find(|d| d.key == phone.to_string()),
        Some(&lost)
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
    let (phone, other) = (
        Identity::generate().unwrap().public(),
        Identity::generate().unwrap().public(),
    );
    here.add_own_phone(&phone, "Galaxy A56").unwrap();
    here.add_own_phone(&other, "Pixel").unwrap();
    here.set_own_ssh_key(&phone, KEY).unwrap();
    here.remove_own_device(&other.to_string()).unwrap();
    assert_eq!(here.lost_devices(), []);

    here.mark_lost(&phone.to_string()).unwrap().unwrap();
    // Found again and added on this computer: a record of its own, which
    // its key goes into again from the phone.
    assert!(here.add_own_phone(&phone, "Galaxy A56").unwrap());
    assert!(here.is_own_device(&phone));
    assert_eq!(here.own_devices()[0].ssh_key, None);
    assert_eq!(here.lost_devices(), []);
    assert!(here.set_own_ssh_key(&phone, KEY).unwrap());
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
    let (phone, lost_phone) = (
        Identity::generate().unwrap().public(),
        Identity::generate().unwrap().public(),
    );
    here.add_own_phone(&phone, "Galaxy A56").unwrap();
    here.add_own_phone(&lost_phone, "Pixel").unwrap();
    here.set_own_ssh_key(&phone, KEY).unwrap();
    here.set_own_ssh_key(&lost_phone, NEW_KEY).unwrap();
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
    there.merge_own_devices(&through_old).unwrap();
    let devices = there.own_devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].kind, DeviceKind::Phone);
    assert_eq!(devices[0].ssh_key.as_ref().unwrap().line, KEY);
    assert_eq!(there.lost_devices(), [lost]);
}
