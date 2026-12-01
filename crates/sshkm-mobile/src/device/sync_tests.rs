//! A sync between the phone and one of the user's computers, over
//! in-memory pipes, through the core's conversation: the phone paired by a
//! computer's code first (as in `tests.rs`), then both sides with real
//! vaults, host files and sync state. The computer here is a second
//! [`PhoneDevice`] holding the computer's key and vault: the phone's side and
//! the computer's run the same conversation, so what the phone does on
//! either end is what a computer meets.

use std::sync::{Arc, Mutex};
use std::thread;

use base64ct::{Base64, Encoding};
use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::KnownHosts;
use sshkm_core::p2p::Identity;
use sshkm_core::p2p::connection::pipe;
use sshkm_core::p2p::conversation::{SyncStore, SyncWrite};
use sshkm_core::p2p::{Message, accept_own, connect_own};
use sshkm_core::vault::EntryInput;
use sshkm_core::{ExposeSecret, SecretString};
use tempfile::TempDir;

use super::side::PhoneSide;
use super::tests::{Computer, PhoneUser, add, phone};
use super::*;
use crate::HostsWrite;

const MASTER: &str = "phone master password";

/// A user deciding a sync's review as told, and allowing what is risky.
#[derive(Default)]
struct SyncUser {
    choices: Mutex<Option<SyncChoices>>,
    reviews: Mutex<Vec<SyncReview>>,
    started: Mutex<Vec<(Option<String>, bool)>>,
    asked_hosts: Mutex<Vec<RiskyHost>>,
}

impl SyncUi for SyncUser {
    fn started(&self, peer: Option<String>, incoming: bool) {
        self.started.lock().unwrap().push((peer, incoming));
    }

    fn decide(&self, _peer: String, review: SyncReview) -> Option<SyncChoices> {
        self.reviews.lock().unwrap().push(review);
        Some(self.choices.lock().unwrap().clone().unwrap_or_default())
    }

    fn allow_risky_hosts(&self, _peer: String, hosts: Vec<RiskyHost>) -> bool {
        self.asked_hosts.lock().unwrap().extend(hosts);
        true
    }

    fn allow_risky_variables(&self, _peer: String, _environments: Vec<RiskyEnvironment>) -> bool {
        true
    }

    fn ended(&self, _end: SyncEnd) {}
}

/// The phone, added by the computer and with the vault open, and the
/// computer as a device of its own (its key and its vault), in folders of
/// their own.
struct Pair {
    _dirs: (TempDir, TempDir),
    phone: Arc<PhoneDevice>,
    computer: Arc<PhoneDevice>,
}

fn paired() -> Pair {
    let phone_dir = TempDir::new().unwrap();
    let phone = phone(phone_dir.path());
    let computer = Arc::new(Computer::new());
    let (_, end) = add(&computer, &phone, &PhoneUser::new(Answer::Matches));
    assert!(matches!(end, PairingEnd::Received { .. }));
    phone.vault.set_master_password(MASTER.into()).unwrap();

    // The computer, with the key and the vault it paired with.
    let computer_dir = TempDir::new().unwrap();
    let vault = PhoneVault::new(
        computer_dir
            .path()
            .join("vault")
            .to_string_lossy()
            .into_owned(),
    );
    let (file, secret) = computer.shared();
    vault.receive(file, secret).unwrap();
    vault.set_master_password(MASTER.into()).unwrap();
    let key = Base64::decode_vec(computer.identity.to_secret().expose_secret()).unwrap();
    let as_device = PhoneDevice::new(
        computer_dir
            .path()
            .join("device")
            .to_string_lossy()
            .into_owned(),
        key,
        "MacBook Pro",
        vault,
        HostStore::new(
            computer_dir
                .path()
                .join("hosts")
                .to_string_lossy()
                .into_owned(),
        ),
    )
    .unwrap();
    Pair {
        _dirs: (phone_dir, computer_dir),
        phone,
        computer: as_device,
    }
}

/// `connects` syncs with `answers`, over a pipe: how it ended on each side.
fn sync(
    connects: &PhoneDevice,
    connects_ui: Arc<SyncUser>,
    answers: &PhoneDevice,
    answers_ui: Arc<SyncUser>,
) -> (SyncEnd, SyncEnd) {
    let key = connects.session_key().unwrap();
    let (near, far) = pipe();
    thread::scope(|scope| {
        let other = scope.spawn(|| {
            let mut session =
                accept_own(far, &answers.identity, &answers.session_key().unwrap()).unwrap();
            let hello: Message = session.recv().unwrap();
            answers.synced_after(session, answers_ui, hello)
        });
        let session = connect_own(near, &connects.identity, &key).unwrap();
        let mine = connects.synced(session, connects_ui, true);
        (mine, other.join().unwrap())
    })
}

fn add_login(device: &PhoneDevice, title: &str, password: &str) -> String {
    device
        .vault
        .change(|vault| {
            vault.add_entry(&EntryInput {
                title: title.into(),
                password: Some(SecretString::from(password)),
                ..EntryInput::default()
            })
        })
        .unwrap()
}

fn titles(device: &PhoneDevice) -> Vec<String> {
    let mut titles: Vec<String> = device
        .vault
        .logins()
        .unwrap()
        .into_iter()
        .filter(|login| !login.in_trash)
        .map(|login| login.title)
        .collect();
    titles.sort();
    titles
}

fn host_config(device: &PhoneDevice) -> String {
    device.hosts.read().unwrap().config
}

fn write_hosts(device: &PhoneDevice, config: &str) {
    let current = device.hosts.read().unwrap();
    device
        .hosts
        .replace(&HostsWrite {
            config: Some(config.into()),
            config_revision: current.config_revision(),
            ..HostsWrite::default()
        })
        .unwrap();
}

fn report(end: &SyncEnd) -> &SyncReport {
    match end {
        SyncEnd::Synced { report, .. } => report,
        SyncEnd::Failed { reason, .. } => panic!("the sync failed: {reason:?}"),
    }
}

#[test]
fn a_sync_both_ways_brings_logins_hosts_and_devices() {
    let pair = paired();
    add_login(&pair.computer, "Bank", "b1");
    add_login(&pair.phone, "Phone-made", "p1");
    write_hosts(
        &pair.computer,
        "Host prod\n  HostName 10.0.4.12\n  User deploy\n",
    );

    let (on_phone, on_computer) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let phone_report = report(&on_phone);
    assert_eq!(phone_report.logins.added, 1);
    assert_eq!(phone_report.hosts.added, 1);
    assert_eq!(report(&on_computer).logins.added, 1);
    let expected = ["Bank", "Mail", "Phone-made", "prod"];
    assert_eq!(titles(&pair.phone), expected);
    assert_eq!(titles(&pair.computer), expected);
    assert!(
        host_config(&pair.phone).contains("Host prod"),
        "{}",
        host_config(&pair.phone)
    );

    // Each knows when it last synced with the other.
    let devices = pair.phone.my_devices().unwrap();
    let computer = devices.iter().find(|d| d.name == "MacBook Pro").unwrap();
    assert!(computer.last_sync.is_some() && !computer.phone && !computer.this);
    let me = devices.iter().find(|d| d.this).unwrap();
    assert!(me.phone);

    // A second sync changes nothing.
    let (again, _) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let again = report(&again);
    assert_eq!(
        (again.logins, again.hosts),
        (Counts::default(), Counts::default())
    );
}

#[test]
fn a_conflict_is_decided_on_the_phone_when_it_connects() {
    let pair = paired();
    // Both sync once, then change the same login differently.
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let id = pair
        .phone
        .vault
        .logins()
        .unwrap()
        .into_iter()
        .find(|l| l.title == "Mail")
        .unwrap()
        .id;
    for (device, password) in [
        (&pair.phone, "on the phone"),
        (&pair.computer, "on the computer"),
    ] {
        device
            .vault
            .change(|vault| {
                vault.update_entry(
                    &id,
                    &EntryInput {
                        title: "Mail".into(),
                        password: Some(SecretString::from(password)),
                        ..EntryInput::default()
                    },
                )
            })
            .unwrap();
    }
    let user = Arc::new(SyncUser::default());
    *user.choices.lock().unwrap() = Some(SyncChoices {
        vault_theirs: vec![id.clone()],
        ..SyncChoices::default()
    });
    let (on_phone, _) = sync(
        &pair.phone,
        Arc::clone(&user),
        &pair.computer,
        Arc::default(),
    );
    report(&on_phone);
    let reviews = user.reviews.lock().unwrap().clone();
    assert_eq!(reviews.len(), 1);
    let conflict = &reviews[0].vault_conflicts[0];
    assert_eq!(conflict.label, "Mail");
    assert_eq!(conflict.fields, ["Password"]);
    assert_eq!(conflict.fields_shown, ["Password"]);
    // Both took the computer's version.
    for device in [&pair.phone, &pair.computer] {
        assert_eq!(device.vault.password(&id).unwrap(), "on the computer");
    }
}

#[test]
fn many_deletions_from_a_computer_wait_for_the_phone_s_user() {
    let pair = paired();
    let ids: Vec<String> = (0..7)
        .map(|n| add_login(&pair.computer, &format!("Old {n}"), "x"))
        .collect();
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    assert_eq!(titles(&pair.phone).len(), 9);
    for id in &ids {
        pair.computer
            .vault
            .change(|vault| vault.trash_entry(id))
            .unwrap();
    }
    // The computer connects: its user decides for the computer, and the
    // phone puts off what passes the day's limit for its own user.
    let computer_user = Arc::new(SyncUser::default());
    *computer_user.choices.lock().unwrap() = Some(SyncChoices {
        delete: true,
        ..SyncChoices::default()
    });
    let (_, on_phone) = sync(&pair.computer, computer_user, &pair.phone, Arc::default());
    assert!(report(&on_phone).deferred >= 7, "{:?}", report(&on_phone));
    assert_eq!(titles(&pair.phone).len(), 9);

    // When the phone's user syncs and says yes, they go.
    let user = Arc::new(SyncUser::default());
    *user.choices.lock().unwrap() = Some(SyncChoices {
        delete: true,
        ..SyncChoices::default()
    });
    let (on_phone, _) = sync(
        &pair.phone,
        Arc::clone(&user),
        &pair.computer,
        Arc::default(),
    );
    report(&on_phone);
    assert_eq!(user.reviews.lock().unwrap()[0].vault_deletions.len(), 7);
    assert_eq!(titles(&pair.phone), ["Mail", "prod"]);
}

#[test]
fn a_risky_host_needs_the_phone_s_user() {
    let pair = paired();
    write_hosts(
        &pair.computer,
        "Host jump\n  HostName 10.0.0.9\n  ProxyCommand nc %h %p\n",
    );
    let user = Arc::new(SyncUser::default());
    *user.choices.lock().unwrap() = Some(SyncChoices {
        apply: vec!["jump".into()],
        ..SyncChoices::default()
    });
    let (on_phone, _) = sync(
        &pair.phone,
        Arc::clone(&user),
        &pair.computer,
        Arc::default(),
    );
    report(&on_phone);
    let review = &user.reviews.lock().unwrap()[0];
    assert_eq!(review.risky_hosts[0].host, "jump");
    assert_eq!(review.risky_hosts[0].lines, ["ProxyCommand nc %h %p"]);
    assert_eq!(user.asked_hosts.lock().unwrap().len(), 1);
    assert!(host_config(&pair.phone).contains("ProxyCommand"));
}

#[test]
fn only_the_user_s_devices_are_recognised_by_their_presence_names() {
    let pair = paired();
    let name = pair.computer.presence_name().unwrap();
    assert_ne!(name, pair.phone.presence_name().unwrap());
    let home = vec![LocalNetwork {
        address: "192.168.1.40".into(),
        prefix: 24,
    }];
    let found = pair.phone.recognize(
        vec![
            FoundService {
                name: name.clone(),
                addresses: vec!["192.168.1.24".into(), "8.8.8.8".into(), "fe80::1".into()],
                port: 4000,
                version: Some("2".into()),
            },
            // Someone else's device, and one of an older version.
            FoundService {
                name: "0123456789abcdef".into(),
                addresses: vec!["192.168.1.30".into()],
                port: 4000,
                version: Some("2".into()),
            },
            FoundService {
                name,
                addresses: vec!["192.168.1.31".into()],
                port: 4000,
                version: Some("1".into()),
            },
        ],
        home,
    );
    assert_eq!(
        found,
        [FoundDevice {
            key: pair.computer.key(),
            addresses: vec!["192.168.1.24:4000".into(), "[fe80::1]:4000".into()],
        }]
    );
    // A phone whose vault is locked recognises nobody and isn't announced.
    pair.phone.vault.lock();
    assert_eq!(pair.phone.presence_name(), None);
}

#[test]
fn a_device_with_another_vault_fails_the_handshake() {
    let pair = paired();
    let stranger = paired();
    let (near, far) = pipe();
    let key = stranger.computer.session_key().unwrap();
    let other =
        thread::spawn(move || connect_own(near, &Identity::generate().unwrap(), &key).is_err());
    assert!(
        accept_own(
            far,
            &pair.phone.identity,
            &pair.phone.session_key().unwrap()
        )
        .is_err()
    );
    assert!(other.join().unwrap());
}

#[test]
fn a_server_key_the_terminal_trusts_during_a_sync_is_kept() {
    const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILNpUlCmc71TvkrCE07soVdo7+tyEZwe3P1W0f4j58mS";
    let pair = paired();
    let side = PhoneSide::syncing(&pair.phone, Arc::new(SyncUser::default()));
    let read = side.sync_load(pair.computer.identity.public()).unwrap();

    // The terminal trusts a server key while the sync runs.
    let mut trusted = KnownHosts::default();
    assert!(
        trusted
            .add_key("web.example.com", 22, "ssh-ed25519", KEY)
            .unwrap()
    );
    let line = trusted.to_string();
    assert!(
        pair.phone
            .hosts
            .add_known_host(line.trim_end().to_owned())
            .unwrap()
    );

    // The sync's write, made from what it read, doesn't replace it.
    let mut theirs = KnownHosts::default();
    assert!(
        theirs
            .add_key("db.example.com", 22, "ssh-ed25519", KEY)
            .unwrap()
    );
    let write = SyncWrite {
        config: Some(SshConfig::parse("Host db\n  HostName db.example.com\n")),
        config_revision: read.config.revision(),
        known: Some(theirs),
        known_revision: read.known.revision(),
        devices: Vec::new(),
        projects: Vec::new(),
        contacts: Vec::new(),
        deletes: false,
    };
    assert_eq!(
        side.sync_write(pair.computer.identity.public(), &write)
            .err(),
        Some(PairingFailure::NotSaved)
    );
    let now = pair.phone.hosts.read().unwrap();
    assert_eq!(now.known_hosts, line);
    assert_eq!(now.config, "");
}
