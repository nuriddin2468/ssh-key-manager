//! A sync between the phone and one of the user's computers, over
//! in-memory pipes, through the core's conversation: the phone paired by a
//! computer's code first (as in `tests.rs`), then both sides with real
//! vaults, host files and sync state. The computer here is a second
//! [`PhoneDevice`] holding the computer's key and vault: the phone's side and
//! the computer's run the same conversation, so what the phone does on
//! either end is what a computer meets.

use std::io::Read as _;
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::KnownHosts;
use sshkm_core::p2p::Identity;
use sshkm_core::p2p::connection::pipe;
use sshkm_core::p2p::conversation::losses::{Heard, Told};
use sshkm_core::p2p::conversation::{
    Device, PairingFailure, PairingPhase, SyncLocal, SyncStore, SyncWrite, VaultHere, Wrote,
};
use sshkm_core::p2p::protocol::SecretText;
use sshkm_core::p2p::{Message, PeerKey, accept_own, connect_own};
use sshkm_core::vault::envs::{EnvInput, EnvVarInput};
use sshkm_core::vault::{EntryInput, KeyTold, RecoveryTold, Vault};
use sshkm_core::{ExposeSecret, SecretString};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::side::PhoneSide;
use super::sync::Goal;
use super::tests::{Computer, PhoneUser, add, only_adds_devices, phone};
use super::*;
use super::{pairing, sync};
use crate::HostsWrite;
use crate::vault::lock;

pub(super) const MASTER: &str = "phone master password";

/// What a [`SyncUser`] does with a review before deciding.
type OnReview = Box<dyn FnMut(&SyncReview) + Send>;

/// What a [`SyncUser`] does as it says it takes an automatic sync.
type OnTake = Box<dyn Fn() + Send>;

/// A user deciding a sync's review as told, and allowing what is risky
/// (variables unless `refuses_variables`).
#[derive(Default)]
pub(super) struct SyncUser {
    choices: Mutex<Option<SyncChoices>>,
    pub(super) reviews: Mutex<Vec<SyncReview>>,
    pub(super) started: Mutex<Vec<(Option<String>, bool)>>,
    asked_hosts: Mutex<Vec<RiskyHost>>,
    asked_variables: Mutex<Vec<RiskyEnvironment>>,
    refuses_variables: bool,
    on_review: Mutex<Option<OnReview>>,
    /// Runs as risky hosts are asked about.
    on_hosts: Mutex<Option<OnTake>>,
    /// Looks at something: an automatic sync a computer starts is hung up
    /// on.
    pub(super) looking: AtomicBool,
    /// Runs as it says it takes an automatic sync: what happens just after.
    pub(super) on_take: Mutex<Option<OnTake>>,
    /// How the automatic syncs a computer started ended.
    pub(super) auto_ended: Mutex<Vec<SyncEnd>>,
}

impl SyncUi for SyncUser {
    fn started(&self, peer: Option<String>, incoming: bool) {
        self.started.lock().unwrap().push((peer, incoming));
    }

    fn decide(&self, _peer: String, review: SyncReview) -> Option<SyncChoices> {
        if let Some(look) = self.on_review.lock().unwrap().as_mut() {
            look(&review);
        }
        self.reviews.lock().unwrap().push(review);
        Some(self.choices.lock().unwrap().clone().unwrap_or_default())
    }

    fn allow_risky_hosts(&self, _peer: String, hosts: Vec<RiskyHost>) -> bool {
        self.asked_hosts.lock().unwrap().extend(hosts);
        if let Some(on_hosts) = lock(&self.on_hosts).as_ref() {
            on_hosts();
        }
        true
    }

    fn allow_risky_variables(&self, _peer: String, environments: Vec<RiskyEnvironment>) -> bool {
        self.asked_variables.lock().unwrap().extend(environments);
        !self.refuses_variables
    }

    fn ended(&self, _end: SyncEnd) {}

    fn takes_auto(&self) -> bool {
        let takes = !self.looking.load(Ordering::SeqCst);
        if let Some(on_take) = lock(&self.on_take).as_ref() {
            on_take();
        }
        takes
    }

    fn auto_ended(&self, end: SyncEnd) {
        self.auto_ended.lock().unwrap().push(end);
    }
}

/// The phone, added by the computer and with the vault open, and the
/// computer as a device of its own (its key and its vault), in folders of
/// their own.
pub(super) struct Pair {
    _dirs: (TempDir, TempDir),
    pub(super) phone: Arc<PhoneDevice>,
    pub(super) computer: Arc<PhoneDevice>,
    /// The computer that added the phone, with the vault they share.
    adder: Arc<Computer>,
}

pub(super) fn paired() -> Pair {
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
        adder: computer,
    }
}

/// `connects` syncs with `answers`, over a pipe: how it ended on each side.
pub(super) fn sync(
    connects: &PhoneDevice,
    connects_ui: Arc<SyncUser>,
    answers: &PhoneDevice,
    answers_ui: Arc<SyncUser>,
) -> (SyncEnd, SyncEnd) {
    sync_for(Goal::ByHand, connects, connects_ui, answers, answers_ui)
}

/// [`sync`], for `goal`.
pub(super) fn sync_for(
    goal: Goal,
    connects: &PhoneDevice,
    connects_ui: Arc<SyncUser>,
    answers: &PhoneDevice,
    answers_ui: Arc<SyncUser>,
) -> (SyncEnd, SyncEnd) {
    // The latest key both have: what the one connected to is announced under.
    let keys = answers.own_keys();
    let key = connects
        .own_keys()
        .into_iter()
        .find(|key| keys.iter().any(|other| other.name() == key.name()))
        .unwrap();
    let (near, far) = pipe();
    thread::scope(|scope| {
        let other = scope.spawn(|| {
            let mut session = accept_own(far, &answers.identity, &keys).unwrap();
            let hello: Message = session.recv().unwrap();
            answers.synced_after(session, answers_ui, hello)
        });
        let session =
            connect_own(near, &connects.identity, &key, answers.identity.public()).unwrap();
        let mine = connects.synced(session, connects_ui, goal);
        (mine, other.join().unwrap())
    })
}

pub(super) fn add_login(device: &PhoneDevice, title: &str, password: &str) -> String {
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

pub(super) fn titles(device: &PhoneDevice) -> Vec<String> {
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

pub(super) fn host_config(device: &PhoneDevice) -> String {
    device.hosts.read().unwrap().config
}

pub(super) fn write_hosts(device: &PhoneDevice, config: &str) {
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

pub(super) fn report(end: &SyncEnd) -> &SyncReport {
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
    // Each side says what the other changed there too.
    let there = phone_report.there.unwrap();
    assert_eq!((there.logins.added, there.hosts.added), (1, 0));
    assert_eq!(report(&on_computer).there.unwrap().hosts.added, 1);
    // Each side says which device it synced with by its key: a name can be
    // any device's.
    assert!(
        matches!(&on_phone, SyncEnd::Synced { peer_key, .. } if *peer_key == pair.computer.key())
    );
    assert!(
        matches!(&on_computer, SyncEnd::Synced { peer_key, .. } if *peer_key == pair.phone.key())
    );
    let expected = ["Bank", "Mail", "Phone-made", "prod"];
    assert_eq!(titles(&pair.phone), expected);
    assert_eq!(titles(&pair.computer), expected);
    assert!(
        host_config(&pair.phone).contains("Host prod"),
        "{}",
        host_config(&pair.phone)
    );

    // This phone goes by the name its user gave it.
    pair.phone.set_name("Work phone");
    assert!(
        pair.phone
            .my_devices(Vec::new())
            .unwrap()
            .iter()
            .any(|d| d.this && d.name == "Work phone")
    );
    // Each knows when it last synced with the other.
    let devices = pair.phone.my_devices(Vec::new()).unwrap();
    let computer = devices.iter().find(|d| d.name == "MacBook Pro").unwrap();
    assert!(computer.last_sync.is_some() && !computer.phone && !computer.this);
    let me = devices.iter().find(|d| d.this).unwrap();
    assert!(me.phone);

    // A second sync changes nothing, but tells the computer the new name.
    let (again, _) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let again = report(&again);
    assert_eq!(
        (again.logins, again.hosts),
        (Counts::default(), Counts::default())
    );
    let devices = pair.computer.my_devices(Vec::new()).unwrap();
    let phone = devices.iter().find(|d| d.key == pair.phone.key()).unwrap();
    assert_eq!((phone.name.as_str(), phone.phone), ("Work phone", true));
}

#[test]
fn a_new_name_adds_no_removed_phone_again() {
    let pair = paired();
    pair.computer.remove_device(&pair.phone.key()).unwrap();
    // The phone hears of it from another computer, say.
    let me = pair.phone.key();
    pair.phone
        .vault
        .change(|vault| vault.remove_own_device(&me))
        .unwrap();
    pair.phone.set_name("Work phone");
    assert_eq!(pair.phone.name(), "Work phone");
    assert!(
        !pair
            .phone
            .my_devices(Vec::new())
            .unwrap()
            .iter()
            .any(|d| d.this)
    );
}

/// Gives the login both have another password; returns its id.
fn change_mail(device: &PhoneDevice, password: &str) -> String {
    let logins = device.vault.logins().unwrap();
    let mail = logins.into_iter().find(|l| l.title == "Mail").unwrap();
    let input = EntryInput {
        title: mail.title,
        password: Some(SecretString::from(password)),
        ..EntryInput::default()
    };
    device
        .vault
        .change(|vault| vault.update_entry(&mail.id, &input))
        .unwrap();
    mail.id
}

#[test]
fn a_device_removed_and_added_again_syncs_from_the_start() {
    let pair = paired();
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    // What changed on one side only comes without a question.
    let id = change_mail(&pair.computer, "the first");
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    assert_eq!(pair.phone.vault.password(&id).unwrap(), "the first");

    let computer = pair.computer.identity.public();
    pair.phone.remove_device(&computer.to_string()).unwrap();
    change_mail(&pair.computer, "the second");
    pair.phone
        .vault
        .change(|vault| vault.add_own_device(&computer, "MacBook Pro"))
        .unwrap();
    // The phone knows no more what both had, so its user is asked.
    let user = Arc::new(SyncUser::default());
    let (end, _) = sync(
        &pair.phone,
        Arc::clone(&user),
        &pair.computer,
        Arc::default(),
    );
    assert_eq!(report(&end).conflicts, 1);
    let [review] = lock(&user.reviews).clone().try_into().unwrap();
    assert_eq!(review.vault_conflicts[0].label, "Mail");
    assert_eq!(pair.phone.vault.password(&id).unwrap(), "the first");
}

#[test]
fn removing_a_device_ends_the_sync_with_it() {
    let pair = paired();
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    let id = change_mail(&pair.phone, "on the phone");
    change_mail(&pair.computer, "on the computer");
    add_login(&pair.computer, "Bank", "b1");
    let laptop = Identity::generate().unwrap().public();
    pair.phone
        .vault
        .change(|vault| vault.add_own_device(&laptop, "Laptop"))
        .unwrap();
    // While the phone's user decides about the conflict.
    let removing = |device: PeerKey| {
        let user = Arc::new(SyncUser::default());
        let phone = Arc::clone(&pair.phone);
        let ended = Arc::new(Mutex::new(None));
        let at_once = Arc::clone(&ended);
        *lock(&user.on_review) = Some(Box::new(move |_| {
            phone.remove_device(&device.to_string()).unwrap();
            *lock(&at_once) = Some(phone.is_cancelled());
        }));
        let ends = sync(&pair.phone, user, &pair.computer, Arc::default());
        (ends, *lock(&ended))
    };
    // Another one's removal lets it go on.
    let ((on_phone, _), ended) = removing(laptop);
    assert_eq!((report(&on_phone).logins.added, ended), (1, Some(false)));

    // Its own ends it at once, not when the other side says something next.
    add_login(&pair.computer, "Forge", "f1");
    let ((on_phone, on_computer), ended) = removing(pair.computer.identity.public());
    assert_eq!(ended, Some(true));
    for end in [on_phone, on_computer] {
        assert!(matches!(end, SyncEnd::Failed { .. }), "it went on: {end:?}");
    }
    assert_eq!(titles(&pair.phone), ["Bank", "Mail", "prod"]);
    assert_eq!(pair.phone.vault.password(&id).unwrap(), "on the phone");
}

#[test]
fn a_conflict_is_decided_on_the_phone_when_it_connects() {
    let pair = paired();
    // Both sync once, then change the same login differently.
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let id = change_mail(&pair.phone, "on the phone");
    change_mail(&pair.computer, "on the computer");
    let user = Arc::new(SyncUser::default());
    *user.choices.lock().unwrap() = Some(SyncChoices {
        vault_theirs: vec![id.clone()],
        ..SyncChoices::default()
    });
    // The user asks to see both values, and one of a field not in conflict.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (phone, values) = (Arc::clone(&pair.phone), Arc::clone(&seen));
    *user.on_review.lock().unwrap() = Some(Box::new(move |review| {
        let conflict = &review.vault_conflicts[0];
        for theirs in [false, true] {
            let value = phone.sync_value(&conflict.id, &conflict.fields[0].id, theirs);
            values.lock().unwrap().push(value.unwrap());
        }
        assert!(phone.sync_value(&conflict.id, "s:UserName", true).is_err());
        assert!(
            phone
                .sync_value("another", &conflict.fields[0].id, true)
                .is_err()
        );
    }));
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
    assert_eq!(
        conflict.fields,
        [ConflictField {
            id: "s:Password".into(),
            label: "Password".into(),
            may_show: true,
        }]
    );
    assert_eq!(*seen.lock().unwrap(), ["on the phone", "on the computer"]);
    // Once the sync is over, no value is shown.
    assert!(pair.phone.sync_value(&id, "s:Password", true).is_err());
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
fn a_risky_host_is_asked_about_until_the_user_turns_it_down() {
    let pair = paired();
    write_hosts(
        &pair.computer,
        "Host jump\n  HostName 10.0.0.9\n  ProxyCommand nc %h %p\n",
    );
    let asked = |choices: SyncChoices| {
        let user = Arc::new(SyncUser::default());
        *lock(&user.choices) = Some(choices);
        let (end, _) = sync(
            &pair.phone,
            Arc::clone(&user),
            &pair.computer,
            Arc::default(),
        );
        report(&end);
        assert!(!host_config(&pair.phone).contains("ProxyCommand"));
        let reviews = lock(&user.reviews);
        reviews.iter().any(|review| !review.risky_hosts.is_empty())
    };
    // Left unchosen it waits, however often.
    assert!(asked(SyncChoices::default()));
    assert!(asked(SyncChoices::default()));
    let turned_down = SyncChoices {
        decline: vec!["jump".into()],
        ..SyncChoices::default()
    };
    assert!(asked(turned_down));
    assert!(!asked(SyncChoices::default()));
    // Until it changes.
    write_hosts(
        &pair.computer,
        "Host jump\n  HostName 10.0.0.9\n  ProxyCommand ncat %h %p\n",
    );
    assert!(asked(SyncChoices::default()));
}

#[test]
fn a_sync_cancelled_at_a_question_changes_nothing() {
    let pair = paired();
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    let id = change_mail(&pair.phone, "on the phone");
    change_mail(&pair.computer, "on the computer");
    // These would go without a question.
    add_login(&pair.computer, "Bank", "b1");
    add_login(&pair.phone, "Forge", "f1");
    write_hosts(
        &pair.computer,
        "Host jump\n  HostName 10.0.0.9\n  ProxyCommand nc %h %p\n",
    );
    let before = [titles(&pair.phone), titles(&pair.computer)];
    // Over a real connection, which a cancel closes.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let at = listener.local_addr().unwrap();
    for at_the_review in [true, false] {
        let user = Arc::new(SyncUser::default());
        *lock(&user.choices) = Some(SyncChoices {
            vault_theirs: vec![id.clone()],
            apply: vec!["jump".into()],
            ..SyncChoices::default()
        });
        // The app leaves the screen, and what the user had chosen comes
        // through all the same.
        let phone = Arc::clone(&pair.phone);
        if at_the_review {
            *lock(&user.on_review) = Some(Box::new(move |_| phone.cancel()));
        } else {
            *lock(&user.on_hosts) = Some(Box::new(move || phone.cancel()));
        }
        let ui: Arc<dyn SyncUi> = Arc::clone(&user) as _;
        let computer = pair.computer.identity.public();
        let (on_phone, on_computer) = thread::scope(|scope| {
            let other = scope.spawn(|| {
                let (stream, _) = listener.accept().unwrap();
                let keys = pair.computer.own_keys();
                let mut session = accept_own(stream, &pair.computer.identity, &keys).unwrap();
                let hello: Message = session.recv().unwrap();
                pair.computer
                    .synced_after(session, Arc::new(SyncUser::default()), hello)
            });
            let end = pair
                .phone
                .sync_at(&[at], Some(computer), None, &ui, Goal::ByHand);
            (end, other.join().unwrap())
        });
        assert_eq!(lock(&user.reviews).len(), 1);
        assert!(at_the_review || !lock(&user.asked_hosts).is_empty());
        assert!(
            matches!(
                on_phone,
                SyncEnd::Failed {
                    reason: Failure::Cancelled,
                    ..
                }
            ),
            "{on_phone:?}"
        );
        assert!(
            matches!(on_computer, SyncEnd::Failed { .. }),
            "{on_computer:?}"
        );
        assert_eq!([titles(&pair.phone), titles(&pair.computer)], before);
        for (device, password) in [
            (&pair.phone, "on the phone"),
            (&pair.computer, "on the computer"),
        ] {
            assert_eq!(device.vault.password(&id).unwrap(), password);
        }
        assert!(!host_config(&pair.phone).contains("ProxyCommand"));
    }
}

#[test]
fn only_the_user_s_devices_are_recognised_by_their_presence_names() {
    let pair = paired();
    let [name] = pair.computer.presence_names().try_into().unwrap();
    assert_ne!([name.as_str()], *pair.phone.presence_names());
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
            under: Some(pair.phone.own_keys()[0].name()),
        }]
    );
    // A phone whose vault is locked recognises nobody and isn't announced.
    pair.phone.vault.lock();
    assert_eq!(pair.phone.presence_names(), Vec::<String>::new());
}

#[test]
fn a_device_with_another_vault_fails_the_handshake() {
    let pair = paired();
    let stranger = paired();
    let (near, far) = pipe();
    let key = stranger.computer.own_keys().swap_remove(0);
    let phone = pair.phone.identity.public();
    let other = thread::spawn(move || {
        connect_own(near, &Identity::generate().unwrap(), &key, phone).is_err()
    });
    assert!(accept_own(far, &pair.phone.identity, &pair.phone.own_keys()).is_err());
    assert!(other.join().unwrap());
}

const ED25519: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILNpUlCmc71TvkrCE07soVdo7+tyEZwe3P1W0f4j58mS";

#[test]
fn a_server_key_the_terminal_trusts_during_a_sync_is_kept() {
    const KEY: &str = ED25519;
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
        auto: false,
    };
    assert_eq!(
        side.sync_write(
            pair.computer.identity.public(),
            &write,
            &mut Wrote::default()
        )
        .err(),
        Some(PairingFailure::NotSaved)
    );
    let now = pair.phone.hosts.read().unwrap();
    assert_eq!(now.known_hosts, line);
    assert_eq!(now.config, "");
}

#[test]
fn a_server_s_new_key_comes_once_the_phone_forgot_the_old_one() {
    const NEW: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
    let trust = |device: &PhoneDevice, key: &str| {
        let mut known = KnownHosts::default();
        assert!(
            known
                .add_key("web.example.com", 22, "ssh-ed25519", key)
                .unwrap()
        );
        let line = known.to_string();
        device
            .hosts
            .add_known_host(line.trim_end().to_owned())
            .unwrap();
        line
    };
    let pair = paired();
    write_hosts(
        &pair.computer,
        "Host web\n  HostName web.example.com\n  User deploy\n",
    );
    let old = trust(&pair.phone, ED25519);
    let new = trust(&pair.computer, NEW);

    // The server got a new key, which the computer trusts: a sync only says so.
    for _ in 0..2 {
        let (on_phone, on_computer) =
            sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
        assert_eq!(report(&on_phone).keys_differ, ["web.example.com"]);
        assert_eq!(report(&on_computer).keys_differ, ["web.example.com"]);
        assert_eq!(pair.phone.hosts.read().unwrap().known_hosts, old);
    }

    // Forgotten on the phone, the next sync brings the computer's.
    assert!(
        pair.phone
            .hosts
            .forget_server_keys("web.example.com".into(), 22)
            .unwrap()
    );
    let (on_phone, on_computer) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    assert_eq!(report(&on_phone).keys_differ, Vec::<String>::new());
    assert_eq!(report(&on_computer).keys_differ, Vec::<String>::new());
    assert_eq!(report(&on_phone).keys_added, 1);
    assert_eq!(pair.phone.hosts.read().unwrap().known_hosts, new);
    assert_eq!(pair.computer.hosts.read().unwrap().known_hosts, new);
}

fn add_env(device: &PhoneDevice, name: &str, vars: &[(&str, &str)]) -> String {
    device
        .vault
        .change(|vault| {
            let id = vault.add_environment(&EnvInput {
                project: None,
                part: String::new(),
                name: name.into(),
                notes: String::new(),
            })?;
            for (var, value) in vars {
                set_variable(vault, &id, var, value)?;
            }
            Ok(id)
        })
        .unwrap()
}

fn set_variable(vault: &mut Vault, env: &str, name: &str, value: &str) -> sshkm_core::Result<()> {
    let previous = vault
        .environment(env)?
        .variables
        .iter()
        .any(|var| var.name == name)
        .then_some(name);
    vault.set_env_variable(
        env,
        previous,
        &EnvVarInput {
            name: name.into(),
            value: Some(SecretString::from(value)),
            secret: true,
            note: String::new(),
        },
    )
}

fn env_value(device: &PhoneDevice, env: &str, name: &str) -> Option<String> {
    device
        .vault
        .read(|vault| vault.env_value(env, name))
        .ok()
        .map(|value| value.expose_secret().to_owned())
}

/// The kept backups (`*.kept.bak`) in `folder`.
fn kept(folder: &std::path::Path) -> usize {
    std::fs::read_dir(folder).map_or(0, |entries| {
        entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".kept.bak"))
            .count()
    })
}

#[test]
fn a_variable_named_like_a_login_field_shows_its_values() {
    let pair = paired();
    let env = add_env(&pair.computer, "prod", &[("URL", "a"), ("DB_URL", "a")]);
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    pair.phone
        .vault
        .change(|vault| {
            set_variable(vault, &env, "URL", "phone")?;
            set_variable(vault, &env, "DB_URL", "phone db")
        })
        .unwrap();
    pair.computer
        .vault
        .change(|vault| {
            set_variable(vault, &env, "URL", "computer")?;
            set_variable(vault, &env, "DB_URL", "computer db")
        })
        .unwrap();
    let user = Arc::new(SyncUser::default());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (phone, values) = (Arc::clone(&pair.phone), Arc::clone(&seen));
    *user.on_review.lock().unwrap() = Some(Box::new(move |review| {
        let conflict = &review.vault_conflicts[0];
        for field in &conflict.fields {
            let value = phone.sync_value(&conflict.id, &field.id, true).unwrap();
            values.lock().unwrap().push((field.label.clone(), value));
        }
    }));
    let (on_phone, _) = sync(
        &pair.phone,
        Arc::clone(&user),
        &pair.computer,
        Arc::default(),
    );
    report(&on_phone);
    let mut seen = seen.lock().unwrap().clone();
    seen.sort();
    assert_eq!(
        seen,
        [
            ("DB_URL".to_owned(), "computer db".to_owned()),
            ("URL".to_owned(), "computer".to_owned()),
        ]
    );
    let fields = &user.reviews.lock().unwrap()[0].vault_conflicts[0].fields;
    assert!(fields.iter().all(|field| field.may_show));
    assert!(fields.iter().any(|field| field.id == "s:env.URL"));
}

#[test]
fn a_risky_variable_is_asked_about_with_its_value() {
    let pair = paired();
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let env = add_env(&pair.computer, "ops", &[("LD_PRELOAD", "/tmp/x.so")]);
    // Turned down: the environment comes without it... or not at all.
    let refuses = Arc::new(SyncUser {
        refuses_variables: true,
        ..SyncUser::default()
    });
    *refuses.choices.lock().unwrap() = Some(SyncChoices {
        vault_apply: vec![env.clone()],
        ..SyncChoices::default()
    });
    sync(
        &pair.phone,
        Arc::clone(&refuses),
        &pair.computer,
        Arc::default(),
    );
    let asked = refuses.asked_variables.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(
        asked[0].variables,
        [RiskyVariable {
            name: "LD_PRELOAD".into(),
            value: "/tmp/x.so".into(),
        }]
    );
    assert_eq!(env_value(&pair.phone, &env, "LD_PRELOAD"), None);

    // Allowed: it comes.
    let allows = Arc::new(SyncUser::default());
    *allows.choices.lock().unwrap() = Some(SyncChoices {
        vault_apply: vec![env.clone()],
        ..SyncChoices::default()
    });
    sync(
        &pair.phone,
        Arc::clone(&allows),
        &pair.computer,
        Arc::default(),
    );
    assert_eq!(allows.asked_variables.lock().unwrap().len(), 1);
    assert_eq!(
        env_value(&pair.phone, &env, "LD_PRELOAD").as_deref(),
        Some("/tmp/x.so")
    );
}

#[test]
fn deletions_wait_for_the_user_when_the_day_s_count_can_t_be_read() {
    let pair = paired();
    let id = add_login(&pair.computer, "Old", "x");
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    pair.computer
        .vault
        .change(|vault| vault.trash_entry(&id))
        .unwrap();
    // The phone's count of the day's deletions made without asking is
    // damaged: it counts as the day's limit reached.
    let unasked = pair.phone.folder.join("sync").join("unasked.json");
    std::fs::create_dir_all(unasked.parent().unwrap()).unwrap();
    std::fs::write(&unasked, "not json").unwrap();
    let computer_user = Arc::new(SyncUser::default());
    *computer_user.choices.lock().unwrap() = Some(SyncChoices {
        delete: true,
        ..SyncChoices::default()
    });
    let (_, on_phone) = sync(&pair.computer, computer_user, &pair.phone, Arc::default());
    assert!(report(&on_phone).deferred >= 1, "{:?}", report(&on_phone));
    assert!(titles(&pair.phone).contains(&"Old".to_owned()));
}

#[test]
fn deletions_in_the_vault_keep_a_backup_first() {
    let pair = paired();
    let id = add_login(&pair.computer, "Old", "x");
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    pair.computer
        .vault
        .change(|vault| vault.trash_entry(&id))
        .unwrap();
    let (_, backups) = pair.phone.vault.files();
    let before = kept(backups);
    let user = Arc::new(SyncUser::default());
    *user.choices.lock().unwrap() = Some(SyncChoices {
        delete: true,
        ..SyncChoices::default()
    });
    let (on_phone, _) = sync(&pair.phone, user, &pair.computer, Arc::default());
    report(&on_phone);
    assert!(!titles(&pair.phone).contains(&"Old".to_owned()));
    assert_eq!(kept(backups), before + 1);
}

#[cfg(unix)]
#[test]
fn nothing_of_an_apply_that_can_t_be_saved_is_kept() {
    use std::os::unix::fs::PermissionsExt;

    let pair = paired();
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    add_login(&pair.computer, "New", "x");
    let (database, _) = pair.phone.vault.files();
    let folder = database.parent().unwrap().to_owned();
    let before = std::fs::read(database).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (on_phone, _) = sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(
            on_phone,
            SyncEnd::Failed {
                reason: Failure::NotSaved,
                ..
            }
        ),
        "{on_phone:?}"
    );
    assert!(!titles(&pair.phone).contains(&"New".to_owned()));
    assert_eq!(std::fs::read(database).unwrap(), before);
    // The next sync brings it.
    report(&sync(&pair.phone, Arc::default(), &pair.computer, Arc::default()).0);
    assert!(titles(&pair.phone).contains(&"New".to_owned()));
}

#[test]
fn a_locked_vault_counts_every_device_as_removed() {
    let pair = paired();
    let side = PhoneSide::syncing(&pair.phone, Arc::new(SyncUser::default()));
    let computer = pair.computer.identity.public();
    assert!(!Device::removed(&side, computer));
    pair.phone.vault.lock();
    assert!(Device::removed(&side, computer));
}

#[test]
fn host_files_changed_since_the_sync_read_them_are_not_overwritten() {
    let pair = paired();
    let side = PhoneSide::syncing(&pair.phone, Arc::new(SyncUser::default()));
    let peer = pair.computer.identity.public();
    let write = |read: &SyncLocal, config: bool, known: bool| SyncWrite {
        config: config.then(|| SshConfig::parse("Host db\n  HostName db.example.com\n")),
        config_revision: read.config.revision(),
        known: known.then(KnownHosts::default),
        known_revision: read.known.revision(),
        devices: Vec::new(),
        projects: Vec::new(),
        contacts: Vec::new(),
        deletes: false,
        auto: false,
    };
    // The host blocks changed meanwhile.
    let read = side.sync_load(peer).unwrap();
    write_hosts(&pair.phone, "Host web\n  HostName web.example.com\n");
    assert_eq!(
        side.sync_write(peer, &write(&read, true, false), &mut Wrote::default())
            .err(),
        Some(PairingFailure::NotSaved)
    );
    assert!(host_config(&pair.phone).contains("Host web"));
    // The server keys changed meanwhile (the terminal trusted one).
    let read = side.sync_load(peer).unwrap();
    let mut trusted = KnownHosts::default();
    trusted
        .add_key("web.example.com", 22, "ssh-ed25519", ED25519)
        .unwrap();
    pair.phone
        .hosts
        .add_known_host(trusted.to_string().trim_end().to_owned())
        .unwrap();
    assert_eq!(
        side.sync_write(peer, &write(&read, false, true), &mut Wrote::default())
            .err(),
        Some(PairingFailure::NotSaved)
    );
    assert_eq!(
        pair.phone.hosts.read().unwrap().known_hosts,
        trusted.to_string()
    );
    // As read, it is written.
    let read = side.sync_load(peer).unwrap();
    side.sync_write(peer, &write(&read, true, true), &mut Wrote::default())
        .unwrap();
    assert!(host_config(&pair.phone).contains("Host db"));
}

#[test]
fn deleting_hosts_keeps_a_backup_first() {
    let pair = paired();
    write_hosts(
        &pair.phone,
        "Host web\n  HostName web.example.com\nHost db\n  HostName db.example.com\n",
    );
    let side = PhoneSide::syncing(&pair.phone, Arc::new(SyncUser::default()));
    let peer = pair.computer.identity.public();
    let read = side.sync_load(peer).unwrap();
    let backups = pair
        .phone
        .folder
        .parent()
        .unwrap()
        .join("hosts")
        .join("backups");
    assert_eq!(kept(&backups), 0);
    side.sync_write(
        peer,
        &SyncWrite {
            config: Some(SshConfig::parse("Host db\n  HostName db.example.com\n")),
            config_revision: read.config.revision(),
            known: None,
            known_revision: read.known.revision(),
            devices: Vec::new(),
            projects: Vec::new(),
            contacts: Vec::new(),
            deletes: true,
            auto: false,
        },
        &mut Wrote::default(),
    )
    .unwrap();
    assert!(!host_config(&pair.phone).contains("Host web"));
    assert_eq!(kept(&backups), 1);
}

/// A connection to the phone's port, as `from`: the phone's end goes to
/// [`PhoneDevice::incoming`]; returns the other end.
fn call(phone: &Arc<PhoneDevice>, from: &str, subnets: &[(std::net::IpAddr, u8)]) -> TcpStream {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let caller = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, _) = listener.accept().unwrap();
    let ui: Arc<dyn SyncUi> = Arc::new(SyncUser::default());
    phone.incoming(stream, from.parse().unwrap(), subnets, &ui);
    caller
}

/// Whether the phone hung up on `caller` at once.
fn hung_up(caller: &mut TcpStream) -> bool {
    caller
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    matches!(caller.read(&mut [0; 1]), Ok(0) | Err(_))
        && !matches!(caller.read(&mut [0; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

#[test]
fn only_local_callers_wait_for_a_handshake_and_not_while_busy() {
    let pair = paired();
    let home = [("192.168.1.40".parse().unwrap(), 24)];
    // From beyond the local network: closed at once, no place taken.
    let mut stranger = call(&pair.phone, "8.8.8.8:5000", &home);
    assert!(hung_up(&mut stranger));
    assert_eq!(lock(&pair.phone.pending).waiting(), 0);
    // While another conversation goes on: the same.
    let turn = pair.phone.turn().unwrap();
    let mut busy = call(&pair.phone, "192.168.1.24:5000", &home);
    assert!(hung_up(&mut busy));
    assert_eq!(lock(&pair.phone.pending).waiting(), 0);
    drop(turn);
    // From the local network: it waits for the handshake.
    let _neighbour = call(&pair.phone, "192.168.1.24:5000", &home);
    assert_eq!(lock(&pair.phone.pending).waiting(), 1);
}

#[test]
fn at_most_four_wait_for_a_handshake_two_from_one_address() {
    let pending = Arc::new(Mutex::new(sync::Pending::default()));
    let a: std::net::IpAddr = "192.168.1.24".parse().unwrap();
    let b: std::net::IpAddr = "192.168.1.25".parse().unwrap();
    let c: std::net::IpAddr = "192.168.1.26".parse().unwrap();
    let first = sync::Place::take(&pending, a).unwrap();
    let _second = sync::Place::take(&pending, a).unwrap();
    assert!(sync::Place::take(&pending, a).is_none());
    let _third = sync::Place::take(&pending, b).unwrap();
    let _fourth = sync::Place::take(&pending, b).unwrap();
    assert!(sync::Place::take(&pending, c).is_none());
    // One done with its handshake gives its place back.
    drop(first);
    let _fifth = sync::Place::take(&pending, c).unwrap();
    assert_eq!(lock(&pending).waiting(), 4);
}

#[test]
fn listening_needs_the_open_vault_and_this_phone_among_the_devices() {
    let pair = paired();
    let ui: Arc<dyn SyncUi> = Arc::new(SyncUser::default());
    let port = Arc::clone(&pair.phone)
        .listen(Vec::new(), Arc::clone(&ui))
        .unwrap();
    assert_eq!(pair.phone.listening_port(), Some(port));
    // Listening again replaces the port.
    let again = Arc::clone(&pair.phone)
        .listen(Vec::new(), Arc::clone(&ui))
        .unwrap();
    assert_eq!(pair.phone.listening_port(), Some(again));
    pair.phone.stop_listening();
    assert_eq!(pair.phone.listening_port(), None);

    pair.phone.vault.lock();
    let locked = Arc::clone(&pair.phone).listen(Vec::new(), Arc::clone(&ui));
    assert!(matches!(
        locked,
        Err(CoreError::Failed {
            code: ErrorCode::VaultLocked,
            ..
        })
    ));
    assert_eq!(pair.phone.listening_port(), None);

    // A phone with the vault that isn't one of the user's devices.
    let (_dir, stranger) = with_the_vault_only(&pair);
    assert!(matches!(
        Arc::clone(&stranger).listen(Vec::new(), ui),
        Err(CoreError::Failed {
            code: ErrorCode::NotFound,
            ..
        })
    ));
}

/// A phone with the computer's vault, open, that was never added: not one
/// of the user's devices.
fn with_the_vault_only(pair: &Pair) -> (TempDir, Arc<PhoneDevice>) {
    let dir = TempDir::new().unwrap();
    let stranger = phone(dir.path());
    let (file, secret) = pair.adder.shared();
    stranger.vault.receive(file, secret).unwrap();
    stranger.vault.set_master_password(MASTER.into()).unwrap();
    (dir, stranger)
}

#[test]
fn a_sync_says_why_it_could_not_begin() {
    let pair = paired();
    let nobody_asks = || -> Arc<dyn SyncUi> { Arc::new(SyncUser::default()) };
    let failed = |end: SyncEnd| match end {
        SyncEnd::Failed { reason, .. } => reason,
        SyncEnd::Synced { .. } => panic!("synced"),
    };
    // Addresses beyond the local network are never tried.
    let away = FoundDevice {
        key: pair.computer.key(),
        addresses: vec!["127.0.0.1:4000".into(), "8.8.8.8:4000".into()],
        under: None,
    };
    let computer = Some(pair.computer.identity.public());
    assert_eq!(
        failed(pair.phone.sync(away, nobody_asks())),
        Failure::NotReached
    );
    // Nobody at the address.
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let nobody = closed.local_addr().unwrap();
    drop(closed);
    assert_eq!(
        failed(
            pair.phone
                .sync_at(&[nobody], computer, None, &nobody_asks(), Goal::ByHand)
        ),
        Failure::NotReached
    );
    // The device hangs up before the handshake: busy, or turning the phone
    // away.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let at = listener.local_addr().unwrap();
    // It closes its side at once, then reads all the phone sends till the
    // phone hangs up too: what the phone meets is the close, whatever the
    // timing. Closing with the phone's bytes unread would reset the
    // connection, which shows as a broken pipe, or on macOS as an invalid
    // argument when the next timeout is set.
    let hangs_up = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.shutdown(Shutdown::Write);
        let _ = stream.read_to_end(&mut Vec::new());
    });
    assert_eq!(
        failed(
            pair.phone
                .sync_at(&[at], computer, None, &nobody_asks(), Goal::ByHand)
        ),
        Failure::PeerLeft
    );
    hangs_up.join().unwrap();
    // Not one of the user's devices; the vault locked.
    let (_dir, stranger) = with_the_vault_only(&pair);
    assert_eq!(
        failed(stranger.sync_at(&[at], computer, None, &nobody_asks(), Goal::ByHand)),
        Failure::NotOwn
    );
    pair.phone.vault.lock();
    assert_eq!(
        failed(
            pair.phone
                .sync_at(&[at], computer, None, &nobody_asks(), Goal::ByHand)
        ),
        Failure::VaultLocked
    );
}

#[test]
fn handshake_failures_are_told_apart() {
    use sshkm_core::Error;
    use std::io::{self, ErrorKind};

    let io = |kind: ErrorKind| Error::Io {
        context: "handshake".into(),
        source: io::Error::from(kind),
    };
    let by_hand = |error: &Error| Failure::from(sync::hung_up(error, false));
    let auto = |error: &Error| Failure::from(sync::hung_up(error, true));
    for kind in [
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::BrokenPipe,
        ErrorKind::NotConnected,
        ErrorKind::UnexpectedEof,
    ] {
        assert_eq!(by_hand(&io(kind)), Failure::PeerLeft);
        assert_eq!(auto(&io(kind)), Failure::PeerLeft);
        assert_eq!(pairing::handshake_failure(io(kind)), Failure::CodeClosed);
    }
    for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
        assert_eq!(by_hand(&io(kind)), Failure::TimedOut);
        assert_eq!(auto(&io(kind)), Failure::TimedOut);
        assert_eq!(pairing::handshake_failure(io(kind)), Failure::NotReached);
    }
    // An automatic sync takes any other hang-up for the other being busy,
    // however it shows; one by hand says the connection broke.
    assert_eq!(by_hand(&io(ErrorKind::InvalidInput)), Failure::Broken);
    assert_eq!(auto(&io(ErrorKind::InvalidInput)), Failure::PeerLeft);
    let broken = || Error::Parse("noise".into());
    assert_eq!(by_hand(&broken()), Failure::Broken);
    assert_eq!(auto(&broken()), Failure::Broken);
    assert_eq!(pairing::handshake_failure(broken()), Failure::WrongComputer);
}

#[test]
fn a_phone_with_a_new_key_retires_its_old_record_once_it_is_added_again() {
    let pair = paired();
    let old = pair.phone.key();
    // The same phone, its device key made anew: not one of the devices yet.
    let renewed = PhoneDevice::new(
        pair.phone.folder.to_string_lossy().into_owned(),
        new_device_key().unwrap(),
        "Galaxy A56",
        Arc::clone(&pair.phone.vault),
        Arc::clone(&pair.phone.hosts),
    )
    .unwrap();
    assert_eq!(renewed.retire(&old).unwrap(), Retirement::NotYet);
    // Added again from a computer.
    let key = renewed.identity.public();
    pair.phone
        .vault
        .change(|vault| vault.add_own_phone(&key, "Galaxy A56"))
        .unwrap();
    // Never a computer's record, nor its own.
    assert_eq!(
        renewed.retire(&pair.computer.key()).unwrap(),
        Retirement::NotNeeded
    );
    assert_eq!(
        renewed.retire(&renewed.key()).unwrap(),
        Retirement::NotNeeded
    );
    assert_eq!(renewed.retire(&old).unwrap(), Retirement::Retired);
    let keys: Vec<String> = renewed
        .my_devices(Vec::new())
        .unwrap()
        .into_iter()
        .map(|device| device.key)
        .collect();
    assert!(!keys.contains(&old));
    assert!(keys.contains(&renewed.key()));
    assert!(keys.contains(&pair.computer.key()));
    // Once is enough.
    assert_eq!(renewed.retire(&old).unwrap(), Retirement::NotNeeded);
}

/// A computer without a vault, being given one as the desktop app is: it
/// answers the code compare, and keeps what came.
#[derive(Default)]
struct NewComputer {
    took: Mutex<Option<(Vec<u8>, SecretString)>>,
}

impl sshkm_core::p2p::conversation::User for NewComputer {
    fn show(&self, _peer: Option<&str>, _phase: &PairingPhase) {}

    fn answer(&self, _wait: Duration) -> Result<Option<bool>, PairingFailure> {
        Ok(Some(true))
    }
}

impl Device for NewComputer {
    fn name(&self) -> String {
        "Mac mini".into()
    }

    fn knows(&self, _peer: PeerKey) -> Result<Option<String>, PairingFailure> {
        Ok(None)
    }

    fn save(&self, _peer: PeerKey, _name: &str) -> Result<(), PairingFailure> {
        Err(PairingFailure::Broken)
    }

    fn store(
        &self,
        _item: &sshkm_core::p2p::protocol::Item,
    ) -> Result<sshkm_core::p2p::conversation::Stored, PairingFailure> {
        Err(PairingFailure::Broken)
    }

    fn takes(
        &self,
        intent: Option<sshkm_core::p2p::protocol::Intent>,
    ) -> Result<(), PairingFailure> {
        // Without a vault, only being given one.
        match intent {
            Some(sshkm_core::p2p::protocol::Intent::AddDevice) => Ok(()),
            _ => Err(PairingFailure::VaultLocked),
        }
    }

    fn removed(&self, _peer: PeerKey) -> bool {
        false
    }

    fn vault(&self) -> Option<VaultHere> {
        Some(VaultHere::Missing)
    }

    fn take_vault(
        &self,
        _: PeerKey,
        file: Zeroizing<Vec<u8>>,
        secret: SecretText,
    ) -> Result<(), PairingFailure> {
        *self.took.lock().unwrap() = Some((
            file.to_vec(),
            SecretString::from(secret.expose().to_owned()),
        ));
        Ok(())
    }
}

impl SyncStore for NewComputer {
    fn unasked(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        Ok(Vec::new())
    }

    fn unattended(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        Ok(Vec::new())
    }

    only_adds_devices!();
}

/// The phone gives its vault to `computer` over a pipe, its user answering
/// as `user` says: how it ended on each side.
fn give_to(
    phone: &PhoneDevice,
    user: &PhoneUser,
    computer: &Arc<NewComputer>,
) -> (PairingEnd, PairingPhase) {
    let identity = Identity::generate().unwrap();
    let named = identity.public();
    let key = [11; 32];
    let (at_phone, at_computer) = pipe();
    let taker = Arc::clone(computer);
    let computer_side = thread::spawn(move || {
        let Ok(mut session) = sshkm_core::p2p::accept_joining(at_computer, &identity, &key) else {
            return PairingPhase::Failed {
                reason: PairingFailure::Broken,
            };
        };
        sshkm_core::p2p::conversation::conversation(&mut session, taker.as_ref(), None)
    });
    let end = match sshkm_core::p2p::connect_joining(at_phone, &phone.identity, &key, named) {
        Ok(session) => phone.given(session, user),
        Err(_) => PairingEnd::Failed {
            reason: Failure::WrongComputer,
        },
    };
    (end, computer_side.join().unwrap())
}

#[test]
fn the_phone_gives_a_new_computer_its_vault_on_its_user_s_master_password() {
    let pair = paired();
    let user = PhoneUser::new(Answer::Matches);
    // A wrong master password first: no yes, the user is told, and tries again.
    user.authorizations.lock().unwrap().extend([
        Authorization::MasterPassword {
            password: "not it".into(),
        },
        Authorization::MasterPassword {
            password: MASTER.into(),
        },
    ]);
    let computer = Arc::new(NewComputer::default());
    let (end, there) = give_to(&pair.phone, &user, &computer);
    assert_eq!(
        end,
        PairingEnd::Added {
            computer: "Mac mini".into()
        }
    );
    assert_eq!(there, PairingPhase::SetMaster);
    let steps = shown(&user);
    assert!(
        steps
            .iter()
            .any(|step| matches!(step, Step::Compare { .. }))
    );
    assert!(steps.contains(&Step::Authorize { wrong: false }));
    assert!(steps.contains(&Step::Authorize { wrong: true }));
    // What came is this phone's vault, whole.
    let (file, secret) = computer.took.lock().unwrap().take().unwrap();
    let came = sshkm_core::vault::describe_shared(&file, &secret).unwrap();
    assert_eq!(came.logins, 1);
    assert_eq!(came.servers, 1);
    // The computer is one of the user's devices now.
    let devices = pair.phone.my_devices(Vec::new()).unwrap();
    assert!(
        devices
            .iter()
            .any(|device| device.name == "Mac mini" && !device.phone)
    );
}

/// The steps a phone's user was shown.
fn shown(user: &PhoneUser) -> Vec<Step> {
    user.steps
        .lock()
        .unwrap()
        .iter()
        .map(|(_, step)| step.clone())
        .collect()
}

#[test]
fn the_fingerprint_s_key_confirms_giving() {
    let pair = paired();
    let slot = pair.phone.vault.enable_device_unlock().unwrap();
    let user = PhoneUser::new(Answer::Matches);
    user.authorizations
        .lock()
        .unwrap()
        .push_back(Authorization::DeviceKey {
            slot_id: slot.slot_id.clone(),
            key: slot.key.clone(),
        });
    let computer = Arc::new(NewComputer::default());
    let (end, there) = give_to(&pair.phone, &user, &computer);
    assert!(matches!(end, PairingEnd::Added { .. }), "{end:?}");
    assert_eq!(there, PairingPhase::SetMaster);
    assert!(computer.took.lock().unwrap().is_some());
    assert!(!shown(&user).contains(&Step::Authorize { wrong: true }));
}

#[test]
fn a_key_that_isn_t_the_fingerprint_slot_s_gives_nothing() {
    let pair = paired();
    let slot = pair.phone.vault.enable_device_unlock().unwrap();
    let mut wrong = slot.key.clone();
    wrong[0] ^= 1;
    let user = PhoneUser::new(Answer::Matches);
    // Only keys that aren't the slot's, then the user gives up.
    user.authorizations.lock().unwrap().extend([
        Authorization::DeviceKey {
            slot_id: slot.slot_id.clone(),
            key: wrong,
        },
        Authorization::DeviceKey {
            slot_id: "no such slot".into(),
            key: slot.key.clone(),
        },
    ]);
    let computer = Arc::new(NewComputer::default());
    let (end, there) = give_to(&pair.phone, &user, &computer);
    assert_eq!(
        end,
        PairingEnd::Failed {
            reason: Failure::Cancelled
        }
    );
    assert!(matches!(there, PairingPhase::Failed { .. }));
    assert!(computer.took.lock().unwrap().is_none());
    let steps = shown(&user);
    assert_eq!(
        steps
            .iter()
            .filter(|step| **step == Step::Authorize { wrong: true })
            .count(),
        2
    );
}

#[test]
fn a_phone_whose_user_doesn_t_give_it_gives_nothing() {
    let pair = paired();
    let user = PhoneUser::new(Answer::Matches);
    let computer = Arc::new(NewComputer::default());
    let (end, there) = give_to(&pair.phone, &user, &computer);
    assert_eq!(
        end,
        PairingEnd::Failed {
            reason: Failure::Cancelled
        }
    );
    assert!(matches!(there, PairingPhase::Failed { .. }));
    assert!(computer.took.lock().unwrap().is_none());
    assert!(!shown(&user).contains(&Step::Authorize { wrong: true }));
}

#[test]
fn a_code_s_kind_decides_what_the_phone_does_with_it() {
    let pair = paired();
    let key = Identity::generate().unwrap().public();
    let home = vec![LocalNetwork {
        address: "192.168.1.40".into(),
        prefix: 24,
    }];
    let code = |kind| {
        let invite = sshkm_core::p2p::invite::Invite::new(
            kind,
            key,
            4000,
            &["192.168.1.24".parse().unwrap()],
            &[],
        )
        .unwrap();
        read_code(&invite.text(), home.clone()).unwrap()
    };
    let add = code(sshkm_core::p2p::invite::InviteKind::Add);
    let join = code(sshkm_core::p2p::invite::InviteKind::Join);
    assert_eq!(add.kind(), CodeKind::Add);
    assert_eq!(join.kind(), CodeKind::Join);
    // The computer's device key, by which the phone knows it afterwards.
    assert_eq!(join.key(), key.to_string());
    let user = || Arc::new(PhoneUser::new(Answer::Matches));
    // Neither conversation takes the other kind's code.
    assert_eq!(
        pair.phone.give(add, user()),
        PairingEnd::Failed {
            reason: Failure::AddCode
        }
    );
    assert_eq!(
        pair.phone.pair(Arc::clone(&join), user()),
        PairingEnd::Failed {
            reason: Failure::JoinCode
        }
    );
    // Only one of the user's devices, with its vault open, gives it.
    pair.phone.vault.lock();
    assert_eq!(
        pair.phone.give(Arc::clone(&join), user()),
        PairingEnd::Failed {
            reason: Failure::VaultLocked
        }
    );
    let (_dir, stranger) = with_the_vault_only(&pair);
    assert_eq!(
        stranger.give(join, user()),
        PairingEnd::Failed {
            reason: Failure::NotOwn
        }
    );
}

#[test]
fn the_phone_s_ssh_key_reaches_the_computer_with_its_record() {
    const KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG5UkNGj+AKNaf1uJGD3gkKZtbiE8z351Z/68UZ5AivZAs/Ljeyfbcx6ahrRs8lqSAR0hKErjdCcorQ7pg34Vto= Galaxy A56";
    let pair = paired();
    assert!(pair.phone.put_ssh_key(KEY).unwrap());
    assert!(!pair.phone.put_ssh_key(KEY).unwrap());
    assert!(pair.phone.put_ssh_key("not a key").is_err());

    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let me = pair.phone.key();
    let on_computer = pair
        .computer
        .vault
        .read(|vault| Ok(vault.own_devices()))
        .unwrap()
        .into_iter()
        .find(|device| device.key == me)
        .unwrap();
    assert_eq!(on_computer.ssh_key.unwrap().line, KEY);

    // A phone that isn't one of the devices has no record to put it in.
    let (_dir, other) = with_the_vault_only(&pair);
    assert!(!other.put_ssh_key(KEY).unwrap());
}

#[test]
fn each_side_keeps_a_record_of_a_sync_sealed_with_its_own_key() {
    use sshkm_core::sync::history::{self, HISTORY_LABEL, Listed};
    use sshkm_core::vault::sync::TouchOp;

    let pair = paired();
    add_login(&pair.computer, "Bank", "b1");
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    for device in [&pair.phone, &pair.computer] {
        let key = device.identity.derive_key(HISTORY_LABEL);
        assert_eq!(history::list(&device.folder, &key).len(), 1);
    }
    let key = pair.phone.identity.derive_key(HISTORY_LABEL);
    let listed = history::list(&pair.phone.folder, &key);
    let Listed::Record(record) = &listed[0] else {
        panic!("not readable: {listed:?}");
    };
    assert!(record.vault.iter().any(|item| item.op == TouchOp::Added));
    // In the phone's own folder, beside the sync's snapshots; sealed with
    // its key, so the other device's doesn't read it.
    assert!(
        history::dir(&pair.phone.folder)
            .join(format!("{}.json", record.id))
            .exists()
    );
    let other = pair.computer.identity.derive_key(HISTORY_LABEL);
    assert!(history::load(&pair.phone.folder, &other, &record.id).is_err());
    // A sync that changes nothing keeps none.
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    assert_eq!(history::list(&pair.phone.folder, &key).len(), 1);
}
