//! The phone's side of pairing against a computer's, over in-memory pipes:
//! the computer here does what the desktop app's side does when it adds a
//! device (its real vault, the own-device proof, `moved_copy` and the
//! secret, recording both devices), so the phone meets what it meets on a
//! real computer, through the core's conversation.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use sshkm_core::p2p::connection::{Connection, pipe};
use sshkm_core::p2p::conversation::losses::{Heard, Told};
use sshkm_core::p2p::conversation::{
    Device, PairingFailure, PairingPhase, Purpose, Stored, SyncStore, User, VaultHere,
    conversation, store,
};
use sshkm_core::p2p::invite::{Invite, InviteKind};
use sshkm_core::p2p::protocol::{Item, SecretText};
use sshkm_core::p2p::{Identity, PeerKey, accept_invited, connect_invited};
use sshkm_core::vault::{DeviceKind, EntryInput, KeyTold, RecoveryTold, Vault, VaultPaths};
use sshkm_core::{ExposeSecret, SecretString};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::*;
use crate::VaultStatus;
use sshkm_core::ErrorCode;

const PHONE_MASTER: &str = "phone master password";

/// A side that only adds devices: it hears of no loss.
macro_rules! only_adds_devices {
    () => {
        fn losses(&self) -> Result<Told, PairingFailure> {
            Err(PairingFailure::Unsupported)
        }

        fn hear_losses(&self, _peer: PeerKey, _told: &Told) -> Result<Heard, PairingFailure> {
            Err(PairingFailure::Unsupported)
        }

        fn give_own_key(
            &self,
            _peer: PeerKey,
            _name: &str,
        ) -> Result<Option<SecretText>, PairingFailure> {
            Err(PairingFailure::Unsupported)
        }

        fn take_own_key(
            &self,
            _peer: PeerKey,
            _told: &KeyTold,
            _seed: &SecretText,
        ) -> Result<(), PairingFailure> {
            Err(PairingFailure::Unsupported)
        }

        fn give_recovery_key(
            &self,
            _peer: PeerKey,
            _on: &str,
            _id: &str,
        ) -> Result<Option<SecretText>, PairingFailure> {
            Err(PairingFailure::Unsupported)
        }

        fn take_recovery_key(
            &self,
            _peer: PeerKey,
            _told: &RecoveryTold,
            _key: &SecretText,
        ) -> Result<(), PairingFailure> {
            Err(PairingFailure::Unsupported)
        }
    };
}
pub(super) use only_adds_devices;

/// A computer with a vault (the key own devices share, a login and a
/// server's password), adding a device as the desktop app does.
pub(super) struct Computer {
    _dir: TempDir,
    pub(super) identity: Identity,
    vault: Mutex<Vault>,
    backups: PathBuf,
    /// Its user's answer to the code compare.
    matches: bool,
    /// Its user confirms with Touch ID or the master password; else cancels.
    authorizes: bool,
    /// Its user takes their time to confirm: no answer comes.
    hesitates: bool,
    shown: Mutex<Vec<PairingPhase>>,
}

impl Computer {
    pub(super) fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let backups = dir.path().join("backups");
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let (mut vault, _) = Vault::create(&paths, &SecretString::from("computer")).unwrap();
        vault.make_own_key(&backups).unwrap();
        vault
            .add_entry(&EntryInput {
                title: "Mail".into(),
                password: Some(SecretString::from("p1")),
                ..EntryInput::default()
            })
            .unwrap();
        vault
            .add_entry(&EntryInput {
                title: "prod".into(),
                password: Some(SecretString::from("p2")),
                kind: sshkm_core::vault::EntryKind::Host,
                host: Some("prod".into()),
                ..EntryInput::default()
            })
            .unwrap();
        vault.save(&backups).unwrap();
        Self {
            _dir: dir,
            identity: Identity::generate().unwrap(),
            vault: Mutex::new(vault),
            backups,
            matches: true,
            authorizes: true,
            hesitates: false,
            shown: Mutex::default(),
        }
    }

    /// The vault file and secret, as a computer gives them.
    pub(super) fn shared(&self) -> (Vec<u8>, SecretString) {
        let vault = self.vault.lock().unwrap();
        (vault.saved_bytes().unwrap().to_vec(), vault.share_secret())
    }

    fn devices(&self) -> Vec<(String, DeviceKind)> {
        self.vault
            .lock()
            .unwrap()
            .own_devices()
            .into_iter()
            .map(|d| (d.name, d.kind))
            .collect()
    }
}

impl User for Computer {
    fn show(&self, _peer: Option<&str>, phase: &PairingPhase) {
        self.shown.lock().unwrap().push(phase.clone());
    }

    fn answer(&self, _wait: Duration) -> Result<Option<bool>, PairingFailure> {
        Ok(Some(self.matches))
    }

    fn authorized(&self, wait: Duration) -> Result<bool, PairingFailure> {
        if self.hesitates {
            thread::sleep(wait);
            return Ok(false);
        }
        if self.authorizes {
            Ok(true)
        } else {
            Err(PairingFailure::Cancelled)
        }
    }
}

impl Device for Computer {
    fn name(&self) -> String {
        "MacBook Pro".into()
    }

    fn knows(&self, peer: PeerKey) -> Result<Option<String>, PairingFailure> {
        Ok(self.vault.lock().unwrap().known_name(&peer))
    }

    fn save(&self, _peer: PeerKey, _name: &str) -> Result<(), PairingFailure> {
        Err(PairingFailure::Broken)
    }

    fn store(&self, _item: &Item) -> Result<Stored, PairingFailure> {
        Err(PairingFailure::Broken)
    }

    fn vault(&self) -> Option<VaultHere> {
        Some(VaultHere::Open(self.vault.lock().unwrap().own_keys()))
    }

    fn is_own(&self, peer: PeerKey) -> bool {
        self.vault.lock().unwrap().is_own_device(&peer)
    }

    fn removed(&self, peer: PeerKey) -> bool {
        self.vault.lock().unwrap().is_removed_device(&peer)
    }

    /// As the desktop app does for a phone that scanned its code.
    fn add_device(&self, peer: PeerKey, name: &str) -> Result<(), PairingFailure> {
        let me = self.identity.public();
        let mut vault = self.vault.lock().unwrap();
        vault.add_own_device(&me, &self.name()).unwrap();
        vault.add_own_phone(&peer, name).unwrap();
        vault.save(&self.backups).unwrap();
        Ok(())
    }

    fn share_vault(&self) -> Result<(Zeroizing<Vec<u8>>, SecretText), PairingFailure> {
        let vault = self.vault.lock().unwrap();
        let secret = vault.share_secret();
        Ok((
            vault.moved_copy().unwrap(),
            SecretText::new(secret.expose_secret()),
        ))
    }
}

impl SyncStore for Computer {
    fn unasked(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        Ok(Vec::new())
    }

    fn unattended(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        Ok(Vec::new())
    }

    only_adds_devices!();
}

/// The phone's user, as the app answers for them.
pub(super) struct PhoneUser {
    answer: Answer,
    allows_added: bool,
    pub(super) steps: Mutex<Vec<(Option<String>, Step)>>,
    asked_added: Mutex<Vec<(String, String)>>,
    /// What the user gives, one each time the core asks, to confirm giving
    /// the vault; none left is a cancel.
    pub(super) authorizations: Mutex<std::collections::VecDeque<Authorization>>,
}

impl PhoneUser {
    pub(super) fn new(answer: Answer) -> Self {
        Self {
            answer,
            allows_added: true,
            steps: Mutex::default(),
            asked_added: Mutex::default(),
            authorizations: Mutex::default(),
        }
    }

    fn codes(&self) -> Vec<String> {
        self.steps
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, step)| match step {
                Step::Compare { code } => Some(code.clone()),
                _ => None,
            })
            .collect()
    }
}

impl ConversationUi for PhoneUser {
    fn show(&self, peer: Option<String>, step: Step) {
        self.steps.lock().unwrap().push((peer, step));
    }

    fn answer(&self, _wait_ms: u32) -> Answer {
        self.answer
    }

    fn allow_added(&self, computer: String, code: String) -> bool {
        self.asked_added.lock().unwrap().push((computer, code));
        self.allows_added
    }

    fn authorization(&self, _wait_ms: u32) -> Authorization {
        self.authorizations
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Authorization::Cancel)
    }
}

/// A phone without a vault yet, in a folder of its own.
pub(super) fn phone(dir: &Path) -> Arc<PhoneDevice> {
    let vault = PhoneVault::new(dir.join("vault").to_string_lossy().into_owned());
    PhoneDevice::new(
        dir.join("device").to_string_lossy().into_owned(),
        new_device_key().unwrap(),
        "Galaxy A56",
        vault,
        HostStore::new(dir.join("hosts").to_string_lossy().into_owned()),
    )
    .unwrap()
}

/// The computer shows a code; the phone that read it connects (here over a
/// pipe), the computer starts the handshake and adds the phone. Returns how
/// it ended on each side.
pub(super) fn add(
    computer: &Arc<Computer>,
    phone: &PhoneDevice,
    user: &PhoneUser,
) -> (PairingPhase, PairingEnd) {
    add_with(computer, phone, user, &computer.identity.public())
}

/// [`add`], the phone checking the computer's key is `named`.
fn add_with(
    computer: &Arc<Computer>,
    phone: &PhoneDevice,
    user: &PhoneUser,
    named: &PeerKey,
) -> (PairingPhase, PairingEnd) {
    let key = [7; 32];
    let (at_computer, at_phone) = pipe();
    let other = Arc::clone(computer);
    let computer_side = thread::spawn(move || {
        let Ok(mut session) = connect_invited(at_computer, &other.identity, &key) else {
            return PairingPhase::Failed {
                reason: PairingFailure::Broken,
            };
        };
        conversation(&mut session, other.as_ref(), Some(Purpose::AddDevice))
    });
    let end = match accept_invited(at_phone, &phone.identity, &key, *named) {
        Ok(session) => {
            let _ = session
                .stream()
                .set_read_timeout(Some(Duration::from_secs(10)));
            phone.added(session, user)
        }
        Err(_) => PairingEnd::Failed {
            reason: Failure::WrongComputer,
        },
    };
    (computer_side.join().unwrap(), end)
}

#[test]
fn a_phone_without_a_vault_gets_it_and_sets_its_own_master_password() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let computer = Arc::new(Computer::new());
    let user = PhoneUser::new(Answer::Matches);
    let (there, here) = add(&computer, &phone, &user);
    assert_eq!(there, PairingPhase::Added { vault: true });
    assert_eq!(
        here,
        PairingEnd::Received {
            computer: "MacBook Pro".into()
        }
    );
    // Both screens showed one code; the phone showed the computer's name
    // with it, then waited for the computer's user and took the vault.
    let shown = computer.shown.lock().unwrap().clone();
    let computer_code = shown
        .iter()
        .find_map(|phase| match phase {
            PairingPhase::Compare { code } => Some(code.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(user.codes(), [computer_code]);
    let steps = user.steps.lock().unwrap().clone();
    assert!(
        steps
            .iter()
            .any(|(peer, step)| peer.as_deref() == Some("MacBook Pro")
                && matches!(step, Step::Compare { .. }))
    );
    assert!(steps.iter().any(|(_, step)| *step == Step::Approving));
    assert!(
        steps
            .iter()
            .any(|(_, step)| matches!(step, Step::Transfer { .. }))
    );

    // What came, before this phone keeps it.
    let vault = &phone.vault;
    assert_eq!(vault.info().unwrap().status, VaultStatus::Received);
    assert_eq!(
        vault.received(),
        Some(crate::ReceivedVault {
            from: Some("MacBook Pro".into()),
            logins: 1,
            servers: 1,
        })
    );
    vault.set_master_password(PHONE_MASTER.into()).unwrap();
    let titles: Vec<String> = vault
        .logins()
        .unwrap()
        .into_iter()
        .map(|l| l.title)
        .collect();
    assert_eq!(titles, ["Mail", "prod"]);
    // Their dates came with the vault: this phone's user added neither.
    let folder = dir.path().join("device");
    assert!(folder.join("sync/known.json").is_file());
    let known = vault
        .read(|vault| Ok(store::known(&folder, &vault.own_devices())))
        .unwrap();
    assert_eq!(known.len(), 2);
    assert!(store::user_added(&known).is_empty());
    // The computer recorded both before it sent the vault: the phone as one.
    let expected = vec![
        ("Galaxy A56".to_owned(), DeviceKind::Phone),
        ("MacBook Pro".to_owned(), DeviceKind::Computer),
    ];
    assert_eq!(computer.devices(), expected);
    let on_the_phone = vault
        .read(|vault| {
            Ok(vault
                .own_devices()
                .into_iter()
                .map(|d| (d.name, d.kind))
                .collect::<Vec<_>>())
        })
        .unwrap();
    assert_eq!(on_the_phone, expected);
}

#[test]
fn this_isn_t_my_vault_throws_away_what_came() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let computer = Arc::new(Computer::new());
    let (_, here) = add(&computer, &phone, &PhoneUser::new(Answer::Matches));
    assert!(matches!(here, PairingEnd::Received { .. }));
    phone.vault.discard_received();
    assert_eq!(phone.vault.received(), None);
    assert_eq!(phone.vault.info().unwrap().status, VaultStatus::Missing);
    assert!(!dir.path().join("vault").join("vault.kdbx").exists());
}

#[test]
fn a_no_on_either_side_gives_nothing() {
    // The phone's user says the codes differ.
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let computer = Arc::new(Computer::new());
    let (there, here) = add(&computer, &phone, &PhoneUser::new(Answer::Differs));
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::Declined
        }
    );
    assert!(matches!(there, PairingPhase::Failed { .. }));
    assert_eq!(phone.vault.received(), None);

    // The computer's user doesn't confirm.
    let mut computer = Computer::new();
    computer.authorizes = false;
    let computer = Arc::new(computer);
    let (there, here) = add(&computer, &phone, &PhoneUser::new(Answer::Matches));
    assert_eq!(
        there,
        PairingPhase::Failed {
            reason: PairingFailure::Cancelled
        }
    );
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::PeerDeclined
        }
    );
    assert_eq!(phone.vault.received(), None);
    assert_eq!(computer.devices(), Vec::new());

    // The phone's user cancels.
    let computer = Arc::new(Computer::new());
    let (_, here) = add(&computer, &phone, &PhoneUser::new(Answer::Cancel));
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::Cancelled
        }
    );
}

#[test]
fn a_phone_with_another_vault_refuses_it_before_any_code() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let (file, secret) = Computer::new().shared();
    phone.vault.receive(file, secret).unwrap();
    phone
        .vault
        .set_master_password(PHONE_MASTER.into())
        .unwrap();

    let computer = Arc::new(Computer::new());
    let user = PhoneUser::new(Answer::Matches);
    let (there, here) = add(&computer, &phone, &user);
    assert_eq!(
        there,
        PairingPhase::Failed {
            reason: PairingFailure::OtherVault
        }
    );
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::OtherVault
        }
    );
    assert_eq!(user.codes(), Vec::<String>::new());
}

#[test]
fn a_vault_made_on_the_phone_stays_there_with_its_unsaved_key() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    phone.vault.create(PHONE_MASTER.into()).unwrap();
    let computer = Arc::new(Computer::new());
    let there_before = computer.shared().0;

    let user = PhoneUser::new(Answer::Matches);
    let (there, here) = add(&computer, &phone, &user);
    assert_eq!(
        there,
        PairingPhase::Failed {
            reason: PairingFailure::OtherVault
        }
    );
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::OtherVault
        }
    );
    assert_eq!(user.codes(), Vec::<String>::new());
    assert_eq!(computer.devices(), Vec::new());
    assert_eq!(computer.shared().0, there_before);
    assert!(phone.vault.is_recovery_key_unsaved().unwrap());
    assert_eq!(phone.vault.received(), None);
}

#[test]
fn a_phone_with_the_same_vault_is_added_on_its_user_s_yes() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let computer = Arc::new(Computer::new());
    let (file, secret) = computer.shared();
    phone.vault.receive(file, secret).unwrap();
    phone
        .vault
        .set_master_password(PHONE_MASTER.into())
        .unwrap();

    // Its user says no.
    let mut user = PhoneUser::new(Answer::Matches);
    user.allows_added = false;
    let (_, here) = add(&computer, &phone, &user);
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::Cancelled
        }
    );
    let asked = user.asked_added.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, "MacBook Pro");
    assert_eq!(user.codes(), [asked[0].1.clone()]);
    assert_eq!(computer.devices(), Vec::new());

    // And yes.
    let (there, here) = add(&computer, &phone, &PhoneUser::new(Answer::Matches));
    assert_eq!(there, PairingPhase::Added { vault: false });
    assert_eq!(
        here,
        PairingEnd::Added {
            computer: "MacBook Pro".into()
        }
    );
    assert!(
        phone
            .vault
            .read(|vault| Ok(vault.is_own_device(&computer.identity.public())))
            .unwrap()
    );
    assert!(
        computer
            .devices()
            .contains(&("Galaxy A56".to_owned(), DeviceKind::Phone))
    );
}

#[test]
fn a_computer_the_user_removed_is_turned_away() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let computer = Arc::new(Computer::new());
    let (file, secret) = computer.shared();
    phone.vault.receive(file, secret).unwrap();
    phone
        .vault
        .set_master_password(PHONE_MASTER.into())
        .unwrap();
    let key = computer.identity.public();
    phone
        .vault
        .change(|vault| {
            vault.add_own_device(&key, "MacBook Pro")?;
            vault.remove_own_device(&key.to_string())
        })
        .unwrap();
    let user = PhoneUser::new(Answer::Matches);
    let (_, here) = add(&computer, &phone, &user);
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::NotOwn
        }
    );
    assert!(user.asked_added.lock().unwrap().is_empty());
}

#[test]
fn a_vault_that_waits_for_its_password_is_not_replaced() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let (file, secret) = Computer::new().shared();
    phone.vault.receive(file, secret).unwrap();
    let computer = Arc::new(Computer::new());
    let (_, here) = add(&computer, &phone, &PhoneUser::new(Answer::Matches));
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::VaultLocked
        }
    );
}

#[test]
fn only_the_computer_the_code_names_is_paired_with() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let computer = Arc::new(Computer::new());
    let someone_else = Identity::generate().unwrap().public();
    let user = PhoneUser::new(Answer::Matches);
    let (_, here) = add_with(&computer, &phone, &user, &someone_else);
    assert_eq!(
        here,
        PairingEnd::Failed {
            reason: Failure::WrongComputer
        }
    );
    assert!(user.steps.lock().unwrap().is_empty());
    assert_eq!(phone.vault.received(), None);
}

#[test]
fn one_conversation_at_a_time() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let turn = phone.turn().unwrap();
    assert!(phone.turn().is_none());
    let code = read_code(
        &Invite::new(
            InviteKind::Add,
            Identity::generate().unwrap().public(),
            4000,
            &["192.168.1.24".parse().unwrap()],
            &[],
        )
        .unwrap()
        .text(),
        vec![],
    )
    .unwrap();
    assert_eq!(
        phone.pair(code, Arc::new(PhoneUser::new(Answer::Matches))),
        PairingEnd::Failed {
            reason: Failure::Busy
        }
    );
    drop(turn);
    assert!(phone.turn().is_some());
}

#[test]
fn a_new_computer_s_code_is_named_as_such_not_tried() {
    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let join = Invite::new(
        InviteKind::Join,
        Identity::generate().unwrap().public(),
        4000,
        &["192.168.1.24".parse().unwrap()],
        &[],
    )
    .unwrap();
    let home = vec![LocalNetwork {
        address: "192.168.1.40".into(),
        prefix: 24,
    }];
    let code = read_code(&join.text(), home).unwrap();
    let user = Arc::new(PhoneUser::new(Answer::Matches));
    assert_eq!(
        phone.pair(code, Arc::clone(&user) as Arc<dyn ConversationUi>),
        PairingEnd::Failed {
            reason: Failure::JoinCode
        }
    );
    // Nothing was tried.
    assert!(user.steps.lock().unwrap().is_empty());
}

#[test]
fn a_code_is_read_strictly_and_its_own_network_s_address_first() {
    let key = Identity::generate().unwrap().public();
    let invite = Invite::new(
        InviteKind::Add,
        key,
        51234,
        &["10.0.0.5".parse().unwrap(), "192.168.1.24".parse().unwrap()],
        &[],
    )
    .unwrap();
    let home = vec![LocalNetwork {
        address: "192.168.1.40".into(),
        prefix: 24,
    }];
    let code = read_code(&format!("{}\n", *invite.text()), home.clone()).unwrap();
    assert!(code.invite().same(&invite));
    for text in ["https://example.com", "sshkm:add?v=1", ""] {
        let error = read_code(text, home.clone()).unwrap_err();
        assert!(matches!(
            error,
            CoreError::Failed {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }
    // A computer (of an older version, say) lists a Tailscale address the
    // phone can't reach: the code reads, and the phone keeps only the one on
    // its Wi-Fi.
    let text = |addresses: &str| {
        let made = invite.text();
        let (head, _) = made.split_once("&a=").unwrap();
        format!("{head}&a={addresses}")
    };
    let code = read_code(&text("100.101.102.103,192.168.1.24"), home.clone()).unwrap();
    assert_eq!(
        code.reachable,
        ["192.168.1.24:51234"
            .parse::<std::net::SocketAddr>()
            .unwrap()]
    );
    // None on the phone's network: the code is refused.
    assert!(matches!(
        read_code(&text("100.101.102.103,8.8.8.8"), home.clone()).unwrap_err(),
        CoreError::Failed {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
    let newer = read_code("sshkm:add?v=2&x=1", home).unwrap_err();
    assert!(matches!(
        newer,
        CoreError::Failed {
            code: ErrorCode::Unsupported,
            ..
        }
    ));
}

#[test]
fn the_device_key_and_name() {
    let dir = TempDir::new().unwrap();
    let key = new_device_key().unwrap();
    assert_eq!(key.len(), 64);
    let vault = PhoneVault::new(dir.path().join("vault").to_string_lossy().into_owned());
    let hosts = HostStore::new(dir.path().join("hosts").to_string_lossy().into_owned());
    let phone = PhoneDevice::new(
        dir.path().to_string_lossy().into_owned(),
        key.clone(),
        " \n",
        Arc::clone(&vault),
        Arc::clone(&hosts),
    )
    .unwrap();
    assert_eq!(phone.name(), "Phone");
    phone.set_name("Galaxy\nA56");
    assert_eq!(phone.name(), "Galaxy A56");
    phone.set_name("\u{200b}");
    assert_eq!(phone.name(), "Galaxy A56");
    // The same key, the same device.
    let again = PhoneDevice::new(String::new(), key, "x", vault.clone(), hosts.clone()).unwrap();
    assert_eq!(again.key(), phone.key());
    assert!(PhoneDevice::new(String::new(), vec![1; 10], "x", vault, hosts).is_err());
}

#[test]
fn cancelling_hangs_up_whatever_the_conversation_waits_for() {
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    let dir = TempDir::new().unwrap();
    let phone = phone(dir.path());
    let mut computer = Computer::new();
    computer.hesitates = true;
    let computer = Arc::new(computer);
    let key = [8; 32];
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let at_phone = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (at_computer, _) = listener.accept().unwrap();
    let other = Arc::clone(&computer);
    let computer_side = thread::spawn(move || {
        let mut session = connect_invited(at_computer, &other.identity, &key).unwrap();
        conversation(&mut session, other.as_ref(), Some(Purpose::AddDevice))
    });
    let user = Arc::new(PhoneUser::new(Answer::Matches));
    let (device, waiting) = (Arc::clone(&phone), Arc::clone(&user));
    let named = computer.identity.public();
    let phone_side = thread::spawn(move || {
        let _turn = device.turn().unwrap();
        device.hold(&at_phone);
        let session = accept_invited(at_phone, &device.identity, &key, named).unwrap();
        device.settle(device.added(session, waiting.as_ref()))
    });
    // The phone waits for the computer's user to confirm, then its user
    // cancels.
    for _ in 0..100 {
        if user
            .steps
            .lock()
            .unwrap()
            .iter()
            .any(|(_, step)| *step == Step::Approving)
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    phone.cancel();
    assert_eq!(
        phone_side.join().unwrap(),
        PairingEnd::Failed {
            reason: Failure::Cancelled
        }
    );
    assert!(matches!(
        computer_side.join().unwrap(),
        PairingPhase::Failed { .. }
    ));
    assert_eq!(phone.vault.received(), None);
    // The next conversation isn't cancelled already.
    let turn = phone.turn().unwrap();
    assert!(!phone.is_cancelled());
    drop(turn);
}

#[test]
fn an_automatic_sync_turned_away_tells_this_phones_user_nothing() {
    // The phone answers one before anything is written: as a sync called
    // off, which its screens leave unsaid.
    assert_eq!(Failure::from(PairingFailure::AutoOff), Failure::Cancelled);
}
