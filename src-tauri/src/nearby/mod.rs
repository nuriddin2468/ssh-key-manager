//! Nearby: other copies of the app on the local network.
//!
//! - **Visible.** For ten minutes after the user asks, the app listens on a
//!   TCP port and announces it with mDNS as `_sshkm._tcp`, under a random
//!   instance name with the device name in the TXT record. A computer
//!   without a vault can be visible to get one (`join=1` in the record).
//!   It announces nothing otherwise, but to the user's own devices
//!   ([`presence`]).
//! - **Looking.** While the Nearby page is open, the app browses for others.
//! - **Adding a phone.** While the "Add a phone" dialog is open, a QR code
//!   names a port of its own, which serves one phone ([`invite`]).
//! - **Chats.** While Nearby is open, with contacts and the user's devices
//!   online too ([`chat`]); outside the one conversation at a time below.
//! - **Conversations.** One at a time, started from either side: a Noise
//!   session ([`sshkm_core::p2p`]), then [`conversation`]: pairing and
//!   sending, adding one of the user's devices, or a sync, the same as on
//!   the phone. This app is the conversation's [`Side`] (`AppSide`): the
//!   Nearby page and the system dialogs, the vault, `~/.ssh` and the sync
//!   state in the app's data folder ([`store`]). Contacts and devices are
//!   kept in the vault, so all of them need it unlocked, but for a computer
//!   being given one.
//!
//! The device key lives in the system's credential store; the device name,
//! and the fingerprints of public keys received from others, in
//! `nearby.json` in the app's data folder. The UI follows [`CHANGED_EVENT`],
//! which carries the whole [`NearbyStatus`].
//!
//! [`conversation`]: sshkm_core::p2p::conversation
//! [`Side`]: sshkm_core::p2p::conversation::Side
//!
//! Nearby stays on the local network: it connects only to addresses there
//! and takes connections only from there ([`on_local_network`]). A
//! connection gets a conversation only once its handshake is done, which
//! has a deadline; until then it holds up no other.

mod auto;
pub mod chat;
mod computer_keys;
mod get_app;
pub mod history;
mod invite;
pub mod items;
mod losses;
mod lost_keys;
mod phone_keys;
mod presence;
pub mod prompt;
pub mod recovery;
pub mod start_over;
pub mod sync_prompt;

pub use self::auto::AutoNote;
use self::computer_keys::{AgentKeys, ComputerKeysSeen, LossKept};
pub use self::lost_keys::{LostKeys, MyLostDevice, RemovedDevice};
use self::phone_keys::PhoneKeySeen;
pub use self::phone_keys::PhoneKeyState;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::KnownHosts;
use sshkm_core::p2p::conversation::losses::{Heard, KeyNote, Told, came_through};
use sshkm_core::p2p::conversation::recovery::WAITING_LABEL;
use sshkm_core::p2p::conversation::store;
use sshkm_core::p2p::conversation::{
    self, Device, IO_TIMEOUT, PairingFailure, PairingPhase, Purpose, RiskyChange, RiskyVariables,
    Stored, SyncDecisions, SyncLocal, SyncState, SyncStore, SyncWrite, User, VaultHere, VaultItems,
    Wrote, broken, conversation_after, says_auto,
};
use sshkm_core::p2p::deadline::Deadline;
use sshkm_core::p2p::net::on_local_network;
use sshkm_core::p2p::own::OwnKey;
use sshkm_core::p2p::protocol::{EntrySync, Intent, Item, SecretText, clean_name};
use sshkm_core::p2p::{self, Identity, Message, PeerKey, Session};
use sshkm_core::paths::home_dir;
use sshkm_core::sync::Hasher;
use sshkm_core::sync::history::SyncRecord;
use sshkm_core::sync::host_keys::{self, ServerKey};
use sshkm_core::vault::envs::files::{CloudRoots, CloudService};
use sshkm_core::vault::sync::{
    ENTRY_SYNC_VERSION, Pairs, PeerVault, VaultApplied, VaultBase, VaultChoices, VaultPlan, digests,
};
use sshkm_core::vault::{self, KeyTold, RecoveryTold, Vault};
use sshkm_core::{ErrorCode, ExposeSecret, SecretString, fsutil};
use tauri::{AppHandle, Emitter, Listener, Manager};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

pub use self::get_app::{GetApp, get_app};
pub use self::invite::InviteCode;
use self::items::{ReceivedGroup, SendRequest};
pub use self::presence::OWN_SERVICE_TYPE;
use self::presence::{OwnFound, Presence};
use crate::commands::Shared;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::vault::VaultRuntime;

/// Emitted with the [`NearbyStatus`] whenever it changes.
pub const CHANGED_EVENT: &str = "nearby-changed";
/// Emitted when a contact was added.
pub const CONTACTS_EVENT: &str = "nearby-contacts";
/// Emitted when the user's devices changed.
pub const DEVICES_EVENT: &str = "nearby-devices";

/// The mDNS service type the app announces and looks for.
pub const SERVICE_TYPE: &str = "_sshkm._tcp.local.";
const VISIBLE_FOR: Duration = Duration::from_secs(10 * 60);
/// How long a computer given the vault by a phone looks for it, for the
/// first sync that brings the hosts and server keys.
const FIRST_SYNC_FOR: Duration = Duration::from_secs(5 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connection has for its first steps (the handshake and, on
/// the side connected to, the other's `Hello`), however slowly its bytes
/// come.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most connections in their first steps at once, on each port this
/// computer listens on; more are closed at once.
const MAX_HANDSHAKES: usize = 4;
/// Most of those from one address, so one computer can't take them all.
const MAX_HANDSHAKES_PER_ADDRESS: usize = 2;
/// How many times, while this computer is visible, others may hang up
/// after they could work out the code it would show and before it showed
/// it, before it hides: someone may be trying until the code is one they
/// want.
const MAX_BROKEN_OFF: u32 = 3;
/// Most values the user may see in one sync's review, both sides' counted.
const MAX_VALUES_SHOWN: u32 = 200;
const KEY_SERVICE: &str = "SSH Key Manager nearby";
const KEY_ACCOUNT: &str = "device";
const SETTINGS_FILE: &str = "nearby.json";
pub use sshkm_core::p2p::conversation::store::{BASE_LABEL, VAULT_BASE_LABEL};

/// What the Nearby page shows.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one thing the page shows on its own"
)]
pub struct NearbyStatus {
    /// This device's name, as others see it.
    pub name: String,
    /// Visible to others until then (RFC 3339), if it is.
    pub visible_until: Option<String>,
    /// While visible: where others can reach it by address, `ip:port`.
    pub address: Option<String>,
    /// Visible to be given a vault by another of the user's computers.
    pub joining: bool,
    /// It stopped being visible early: other devices broke off pairing
    /// with it too many times before a code showed.
    pub hidden_after_attempts: bool,
    /// While a QR code for a phone shows: until when (RFC 3339).
    pub invite_until: Option<String>,
    /// Given the vault by this phone, by its name: this computer looks for
    /// it, for the first sync, which brings the hosts and server keys.
    pub first_sync: Option<String>,
    /// Reachable by the user's devices while the vault is unlocked: the
    /// setting.
    pub reachable: bool,
    /// Syncs automatically with the user's devices that do too, while the
    /// vault is unlocked: the setting.
    pub auto: bool,
    /// Announced to the user's devices now.
    pub present: bool,
    /// The user's devices found on the network now, by device key.
    pub own_found: Vec<String>,
    /// Devices found on the network, by name.
    pub devices: Vec<NearbyDevice>,
    /// The conversation going on, or just over.
    pub pairing: Option<Pairing>,
}

/// Another copy of the app, visible on the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct NearbyDevice {
    /// What `nearby_pair` takes to reach it.
    pub id: String,
    pub name: String,
    /// It has no vault and waits to be given one.
    pub joining: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct Pairing {
    pub id: u32,
    /// The other device's name once it said who it is: for a contact or
    /// one of the user's devices the one the vault keeps for it, else the
    /// one it gave.
    pub peer: Option<String>,
    /// This side connected.
    pub outgoing: bool,
    pub kind: ConversationKind,
    /// The other device is a phone that scanned this computer's QR code.
    pub phone: bool,
    /// An automatic sync, which nobody started: the page shows nothing of
    /// it but, once it changed something here, a word.
    pub auto: bool,
    pub phase: PairingPhase,
    /// A vault that came and waits for this computer's master password:
    /// what it holds, for the user to tell it is theirs.
    pub received: Option<ReceivedVault>,
}

/// What a vault that came holds, by count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct ReceivedVault {
    pub logins: u32,
    pub servers: u32,
}

/// What a conversation is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub enum ConversationKind {
    /// Pairing, and maybe sending an item.
    Pair,
    /// Adding one of the user's devices.
    Device,
    Sync,
}

impl ConversationKind {
    fn of(intent: Option<Intent>) -> Self {
        match intent {
            Some(Intent::AddDevice) => Self::Device,
            Some(Intent::Sync) => Self::Sync,
            _ => Self::Pair,
        }
    }
}

/// One of the user's devices, as the Nearby page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct MyDevice {
    pub key: String,
    pub name: String,
    /// RFC 3339, UTC.
    pub added: String,
    /// It is this computer.
    pub this: bool,
    /// It is a phone.
    pub phone: bool,
    /// When this computer last synced with it: RFC 3339, UTC.
    pub last_sync: Option<String>,
    /// Found on the network now.
    pub reachable: bool,
    /// How a sync made it one of the user's on this computer; `None` when
    /// it was added here.
    pub learned: Option<Learned>,
    /// Why it isn't on the key the user's devices share since one was
    /// marked lost.
    pub key_note: Option<KeyNote>,
    /// Its SSH key, as its record carries it (a phone writes its own).
    pub ssh_key: Option<vault::DeviceSshKey>,
    /// Where that key stands on this computer, for another of the user's
    /// phones.
    pub key_state: Option<PhoneKeyState>,
    /// The SSH keys a computer has, as its record tells; `None` for a phone
    /// and for one that hasn't told.
    pub ssh_keys: Option<vault::ComputerKeys>,
    /// What the last sync with it left for this computer's user: changes
    /// put off and conflicts, for a sync by hand to review.
    pub waits: Option<DeviceWaits>,
    /// What automatic syncs with it say, while they are on here.
    pub auto: Option<AutoNote>,
}

/// How this computer came to know a device from another one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct Learned {
    /// The device it synced with, by its name then.
    pub from: String,
    /// When: RFC 3339, UTC.
    pub at: String,
    /// It came through a device marked lost since: the user may not know it.
    pub through_lost: bool,
    /// The user said since that it is theirs.
    pub mine: bool,
}

/// What waits for this computer's user from one of their devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct DeviceWaits {
    /// Changes put off for the user: risky ones, deletions and changes past
    /// the day's limits.
    pub changes: u32,
    /// Conflicts left for a later sync.
    pub conflicts: u32,
}

/// What `nearby.json` holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    /// The device name the user chose.
    name: Option<String>,
    /// Fingerprints of public keys received from others, which the audit
    /// knows have no private key here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    received_keys: Vec<String>,
    /// `false`: not announced to the user's devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reachable: Option<bool>,
    /// `true`: syncs automatically with the user's devices that do too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto: Option<bool>,
    /// The SSH key this computer last saw for each of the user's phones
    /// (see `phone_keys`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    phone_keys: Vec<PhoneKeySeen>,
    /// The losses of devices whose SSH keys this computer took off the
    /// servers it reaches, or that the user set aside here: device key and
    /// when it was lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    handled_lost: Vec<String>,
    /// The SSH keys this computer saw for each of the user's others (see
    /// `computer_keys`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    computer_keys: Vec<ComputerKeysSeen>,
    /// What this computer's SSH agents held when they last said.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    agent_keys: Vec<AgentKeys>,
    /// The devices marked lost here, kept outside the vault: an older vault
    /// file put back doesn't make them the user's again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lost: Vec<LossKept>,
    /// The vault's file, while the user says that a lost device has its
    /// folder too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_vault: Option<PathBuf>,
    /// The devices a notification said today that changes wait from: key
    /// and local date, today's only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    notified: BTreeMap<String, String>,
}

pub type SharedNearby = Arc<Nearby>;

pub struct Nearby {
    data_dir: PathBuf,
    app: OnceLock<AppHandle>,
    next_id: AtomicU32,
    /// Connections in their handshake (see [`MAX_HANDSHAKES`]).
    handshakes: Mutex<Pending>,
    inner: Mutex<Inner>,
    /// Whether a code for a phone shows ([`Inner::invite`]), set with it
    /// under the lock: the main thread reads it without the lock.
    code_shown: AtomicBool,
    chats: chat::Chats,
    auto: auto::Auto,
    records: computer_keys::Records,
    /// The settings' `shared_vault`, read while the vault is in use.
    shared_vault: Mutex<Option<PathBuf>>,
    /// The user's devices, or the keys they share, may be others than those
    /// this computer is announced to ([`Nearby::presence_due`]).
    presence_due: AtomicBool,
    /// The credential store still has the device key from before this
    /// computer started over: another takes its place.
    old_key: AtomicBool,
    /// Starting over ended as the app started, and the page hasn't asked
    /// yet.
    just_started_over: AtomicBool,
    /// Tests: whether a vault is open, and one on disk, in place of the
    /// app's.
    #[cfg(test)]
    test_vault: Mutex<Option<(bool, bool)>>,
    /// In tests: the keys own devices share, and the user's devices, as the
    /// vault would give them.
    #[cfg(test)]
    test_own: Mutex<Option<(Vec<OwnKey>, Vec<PeerKey>)>>,
}

#[derive(Default)]
struct Inner {
    name: String,
    settings: Settings,
    /// The last hosts file group received, until another one comes.
    received_group: Option<ReceivedGroup>,
    identity: Option<Arc<Identity>>,
    mdns: Option<ServiceDaemon>,
    visible: Option<Visible>,
    looking: bool,
    devices: BTreeMap<String, Found>,
    presence: Option<Presence>,
    /// The QR code a phone may scan, while it shows.
    invite: Option<invite::Invited>,
    /// Counts the calls to show or stop showing a code: one that a later
    /// call overtook while it made its code doesn't show it.
    invite_generation: u64,
    /// The phone that gave this computer the vault, until the first sync
    /// with it started or its time is up.
    first_sync: Option<FirstSync>,
    /// The user's devices found, by mDNS name.
    own_found: BTreeMap<String, OwnFound>,
    /// Where the announcements of own devices are that are none of the
    /// user's (yet), by mDNS name.
    own_seen: BTreeMap<String, Vec<SocketAddr>>,
    pairing: Option<Slot>,
    /// Conversations broken off since this computer was made visible (see
    /// [`MAX_BROKEN_OFF`]).
    broken_off: u32,
    /// What holds conversations off now ([`Nearby::hold`]).
    busy: Option<Busy>,
    /// Conversations the user started, or holds, that wait for an
    /// automatic sync to end: none starts meanwhile.
    waiting: u32,
    /// The Undo of a sync the user looks at, as previewed.
    undo: Option<sshkm_core::sync::history::undo::Pending>,
    /// Visibility ended because of them.
    hidden_after_attempts: bool,
}

/// The phone a first sync is to be with.
struct FirstSync {
    key: PeerKey,
    name: String,
    /// The sync started with it last: the user closing that one stops
    /// looking for the phone.
    sync: Option<u32>,
}

/// How a first sync with the phone that gave the vault ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tried {
    Synced,
    /// A failure that can pass on another try: the phone wasn't reached, the
    /// connection broke, or nobody answered in time.
    Again,
    /// Cancelled, declined or refused, closed by the user, or out of time:
    /// no new try.
    Stop,
}

impl Tried {
    fn after(phase: &PairingPhase) -> Self {
        match phase {
            PairingPhase::Synced { .. } => Self::Synced,
            PairingPhase::Failed {
                reason:
                    PairingFailure::Unreachable | PairingFailure::Broken | PairingFailure::TimedOut,
            } => Self::Again,
            _ => Self::Stop,
        }
    }
}

struct Visible {
    until: OffsetDateTime,
    port: u16,
    /// Visible to be given a vault.
    join: bool,
    /// The mDNS name it is announced under.
    fullname: String,
    stop: Arc<AtomicBool>,
}

struct Found {
    name: String,
    joining: bool,
    addresses: Vec<SocketAddr>,
}

/// What the user answered a conversation, and the step it was asked at: an
/// answer meant for an earlier step (a second click on "Codes match") is
/// dropped, never taken for the next question.
struct Answer {
    at: PairingPhase,
    said: Said,
}

enum Said {
    /// Yes or no to the question shown: the codes match, the item is
    /// welcome.
    Yes(bool),
    /// The user confirmed adding the device with Touch ID / Windows Hello
    /// or the master password. Only [`Nearby::authorize`] says it, after
    /// checking; the page can't.
    Authorized,
    /// What to do with the changes of a sync.
    Decided(SyncDecisions),
}

impl Said {
    /// Whether this answers what `phase` asks.
    fn fits(&self, phase: &PairingPhase) -> bool {
        match self {
            Self::Yes(_) => matches!(
                phase,
                PairingPhase::Compare { .. }
                    | PairingPhase::Offered { .. }
                    | PairingPhase::NameMismatch { .. }
            ),
            Self::Authorized => matches!(phase, PairingPhase::Authorize { .. }),
            Self::Decided(_) => matches!(phase, PairingPhase::Decide { .. }),
        }
    }
}

/// A vault another computer gave, until the user sets its master password.
struct PendingVault {
    file: Zeroizing<Vec<u8>>,
    secret: SecretString,
}

struct Slot {
    view: Pairing,
    /// Gives the user's answers to the conversation's thread.
    answer: Option<Sender<Answer>>,
    /// The connection, to end it when the user cancels.
    socket: Option<TcpStream>,
    cancelled: Arc<AtomicBool>,
    pending: Option<PendingVault>,
    /// The name this vault keeps for the other device, if it knows it.
    known: Option<String>,
    /// The code both users compared, for the system dialogs after it.
    code: Option<String>,
    /// The other device's copy of the vault during a sync, for the values
    /// of a conflict the user asks to see; dropped when the sync ends or
    /// the vault locks.
    peer_vault: Option<Arc<PeerVault>>,
    /// How many values the user asked to see in this sync's review.
    values_shown: u32,
    /// The conversation of a join code: this computer, without a vault, is
    /// given one.
    joining: bool,
    /// The other device's key, once the handshake proved it, or the one
    /// an automatic sync was started with.
    peer_key: Option<PeerKey>,
    /// When it began, for the automatic syncs' schedule.
    began: Instant,
}

impl Inner {
    /// Whether an automatic sync, started here or by the other device, may
    /// take the slot: nothing is in it the user looks at, nothing the user
    /// started waits for it, and no QR code or visibility is on, whose
    /// conversation it would turn away.
    fn free_for_auto(&self) -> bool {
        self.waiting == 0
            && !self.pairing.as_ref().is_some_and(Slot::shown)
            && self.invite.is_none()
            && self.visible.is_none()
    }

    /// Stops a running automatic sync at its next step on the connection,
    /// for a QR code or visibility the user just turned on: its
    /// conversation would otherwise be turned away. Called under the same
    /// lock that sets them, so no automatic sync starts in between.
    fn stop_auto(&self) {
        if let Some(slot) = self.pairing.as_ref().filter(|slot| slot.auto_running()) {
            slot.stop();
        }
    }
}

impl Slot {
    fn active(&self) -> bool {
        !self.view.phase.is_over()
    }

    /// The page shows it to the user, over or not: an automatic sync and a
    /// sync another device started only end in a word.
    fn shown(&self) -> bool {
        !self.view.auto && (self.view.kind != ConversationKind::Sync || self.view.outgoing)
    }

    /// An automatic sync going on: a conversation the user starts waits for
    /// it to end.
    fn auto_running(&self) -> bool {
        self.view.auto && self.active()
    }

    /// Asks the conversation to stop, as the user's cancel does: it ends at
    /// its next step on the connection.
    fn stop(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(socket) = &self.socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Nearby {
    pub fn new(data_dir: PathBuf) -> Self {
        let settings: Settings = std::fs::read(data_dir.join(SETTINGS_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let name = settings
            .name
            .as_deref()
            .map(clean_name)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(default_name);
        Self {
            shared_vault: Mutex::new(settings.shared_vault.clone()),
            old_key: AtomicBool::new(start_over::has_old_key(&data_dir)),
            just_started_over: AtomicBool::new(false),
            data_dir,
            app: OnceLock::new(),
            next_id: AtomicU32::new(1),
            handshakes: Mutex::default(),
            inner: Mutex::new(Inner {
                name,
                settings,
                ..Inner::default()
            }),
            code_shown: AtomicBool::new(false),
            chats: chat::Chats::default(),
            auto: auto::Auto::default(),
            records: computer_keys::Records::default(),
            presence_due: AtomicBool::new(false),
            #[cfg(test)]
            test_vault: Mutex::new(None),
            #[cfg(test)]
            test_own: Mutex::new(None),
        }
    }

    /// Starting over ended as the app started: the page says so at once.
    pub fn just_started_over(&self) {
        self.just_started_over.store(true, Ordering::SeqCst);
    }

    /// Hands over the app, for events, and its vault, and starts keeping
    /// this computer announced to the user's devices. Called once at start,
    /// before the app manages its state: hence the vault.
    pub fn attach(self: &Arc<Self>, app: AppHandle, vault: &VaultRuntime) {
        self.hear_saves(vault);
        // The other device's copy of the vault goes when the vault locks,
        // as the vault itself does.
        let nearby = Arc::downgrade(self);
        app.listen_any(crate::vault::LOCKED_EVENT, move |_| {
            if let Some(nearby) = nearby.upgrade() {
                nearby.forget_peer_vault();
                // A code for a phone shows only while the vault is open.
                nearby.end_invite();
                nearby.changed();
            }
        });
        // A file in ~/.ssh changed: the user's devices may be due.
        let nearby = Arc::downgrade(self);
        app.listen_any(crate::watcher::EVENT, move |_| {
            if let Some(nearby) = nearby.upgrade() {
                nearby.auto_files();
                nearby.records_due(true);
            }
        });
        // The vault opened, or its file changed: what it says of the user's
        // devices may be out of date.
        for (event, keys) in [
            (crate::vault::UNLOCKED_EVENT, true),
            (crate::vault_watcher::EVENT, false),
        ] {
            let nearby = Arc::downgrade(self);
            app.listen_any(event, move |_| {
                if let Some(nearby) = nearby.upgrade() {
                    nearby.records_due(keys);
                    nearby.presence_due();
                }
            });
        }
        let _ = self.app.set(app);
        Arc::clone(self).watch_presence();
        Arc::clone(self).watch_chats();
        Arc::clone(self).watch_auto();
        Arc::clone(self).watch_records();
    }

    /// From now on, what the user changes in `vault` makes their devices
    /// due for a sync.
    fn hear_saves(self: &Arc<Self>, vault: &VaultRuntime) {
        let nearby = Arc::downgrade(self);
        vault.on_save(move || {
            if let Some(nearby) = nearby.upgrade() {
                nearby.auto_changed();
                nearby.presence_due();
            }
        });
    }

    /// Drops the other device's copy of the vault, if a sync holds one,
    /// and the copy an Undo's preview opened.
    fn forget_peer_vault(&self) {
        let mut inner = self.lock();
        if let Some(slot) = inner.pairing.as_mut() {
            slot.peer_vault = None;
        }
        inner.undo = None;
    }

    /// Holds conversations off while `busy` goes on: none starts, from
    /// either side, until the hold is dropped. Refused while one runs, or
    /// while something else holds them off.
    pub fn hold(&self, busy: Busy) -> AppResult<Hold<'_>> {
        self.hold_in(self.after_auto()?, busy)
    }

    /// [`Self::hold`], refused at once while an automatic sync goes on too.
    fn hold_now(&self, busy: Busy) -> AppResult<Hold<'_>> {
        self.hold_in(self.lock(), busy)
    }

    fn hold_in(&self, mut inner: MutexGuard<'_, Inner>, busy: Busy) -> AppResult<Hold<'_>> {
        if inner.pairing.as_ref().is_some_and(Slot::active) {
            return Err(AppError::new(
                ErrorCode::Busy,
                "wait for the sync with your device to end",
            ));
        }
        if let Some(other) = inner.busy {
            return Err(AppError::new(ErrorCode::Busy, other.going_on()));
        }
        inner.busy = Some(busy);
        Ok(Hold { nearby: self })
    }

    pub fn status(&self) -> NearbyStatus {
        let inner = self.lock();
        let mut own_found: Vec<String> = inner
            .own_found
            .values()
            .map(|found| found.meets.peer.to_string())
            .collect();
        own_found.sort();
        own_found.dedup();
        NearbyStatus {
            name: inner.name.clone(),
            visible_until: inner
                .visible
                .as_ref()
                .and_then(|visible| visible.until.format(&Rfc3339).ok()),
            address: inner
                .visible
                .as_ref()
                .and_then(|visible| Some(SocketAddr::new(local_ip()?, visible.port).to_string())),
            joining: inner.visible.as_ref().is_some_and(|visible| visible.join),
            hidden_after_attempts: inner.hidden_after_attempts,
            invite_until: inner
                .invite
                .as_ref()
                .and_then(|invited| invited.until.format(&Rfc3339).ok()),
            first_sync: inner.first_sync.as_ref().map(|first| first.name.clone()),
            reachable: inner.settings.reachable != Some(false),
            auto: inner.settings.auto == Some(true),
            present: inner
                .presence
                .as_ref()
                .is_some_and(|presence| presence.announced.is_some()),
            own_found,
            devices: {
                let mut devices: Vec<NearbyDevice> = inner
                    .devices
                    .iter()
                    .map(|(id, found)| NearbyDevice {
                        id: id.clone(),
                        name: found.name.clone(),
                        joining: found.joining,
                    })
                    .collect();
                devices.sort_by_key(|device| device.name.to_lowercase());
                devices
            },
            pairing: inner.pairing.as_ref().map(|slot| slot.view.clone()),
        }
    }

    pub fn set_name(&self, name: &str) -> AppResult<NearbyStatus> {
        let name = clean_name(name);
        if name.is_empty() {
            return Err(AppError::invalid("a device needs a name"));
        }
        let visible = {
            let mut inner = self.lock();
            let settings = Settings {
                name: Some(name.clone()),
                ..inner.settings.clone()
            };
            self.save(&mut inner, settings)?;
            inner.name = name;
            inner.visible.is_some()
        };
        // Others see the new name once it is announced again.
        if visible {
            self.announce()?;
        }
        Ok(self.changed())
    }

    /// Whether this computer is announced to the user's devices while the
    /// vault is unlocked.
    pub fn set_reachable(self: &Arc<Self>, on: bool) -> AppResult<NearbyStatus> {
        {
            let mut inner = self.lock();
            let settings = Settings {
                reachable: (!on).then_some(false),
                ..inner.settings.clone()
            };
            self.save(&mut inner, settings)?;
        }
        self.reconcile_presence();
        Ok(self.changed())
    }

    /// Fingerprints of the public keys received from others.
    pub fn received_keys(&self) -> Vec<String> {
        self.lock().settings.received_keys.clone()
    }

    /// Remembers a public key received from someone else.
    fn remember_key(&self, fingerprint: &str) -> AppResult<()> {
        let mut inner = self.lock();
        if inner
            .settings
            .received_keys
            .iter()
            .any(|known| known == fingerprint)
        {
            return Ok(());
        }
        let mut settings = inner.settings.clone();
        settings.received_keys.push(fingerprint.to_owned());
        self.save(&mut inner, settings)
    }

    /// The hosts file group that came with pairing `id`, if it is the last
    /// one received.
    pub fn received_group(&self, id: u32) -> Option<ReceivedGroup> {
        self.lock()
            .received_group
            .clone()
            .filter(|group| group.id == id)
    }

    fn keep_group(&self, group: ReceivedGroup) {
        self.lock().received_group = Some(group);
    }

    /// Writes `settings` to `nearby.json`, with the lock held so that two
    /// writes never cross, and keeps them.
    fn save(&self, inner: &mut Inner, settings: Settings) -> AppResult<()> {
        let json = serde_json::to_vec_pretty(&settings)
            .map_err(|e| AppError::new(ErrorCode::Io, e.to_string()))?;
        fsutil::ensure_private_dir(&self.data_dir)?;
        fsutil::atomic_write(&self.data_dir.join(SETTINGS_FILE), &json, 0o600)?;
        inner.settings = settings;
        Ok(())
    }

    /// Makes this device visible for ten minutes, or hides it.
    pub fn set_visible(self: &Arc<Self>, on: bool) -> AppResult<NearbyStatus> {
        self.show(on, false)
    }

    /// Makes this computer, which has no vault, visible for ten minutes to
    /// be given the vault by another of the user's computers; or hides it.
    pub fn join(self: &Arc<Self>, on: bool) -> AppResult<NearbyStatus> {
        self.show(on, true)
    }

    fn show(self: &Arc<Self>, on: bool, join: bool) -> AppResult<NearbyStatus> {
        self.hide();
        {
            let mut inner = self.lock();
            inner.broken_off = 0;
            inner.hidden_after_attempts = false;
        }
        if !on {
            return Ok(self.changed());
        }
        self.identity()?;
        if join {
            let state = self.state()?;
            if state.vault.is_unlocked() || state.vault.paths().database.exists() {
                return Err(AppError::new(
                    ErrorCode::AlreadyExists,
                    "this computer has a vault already",
                ));
            }
        } else {
            self.require_vault()?;
        }
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + VISIBLE_FOR;
        {
            let mut inner = self.lock();
            inner.stop_auto();
            inner.visible = Some(Visible {
                until: OffsetDateTime::now_utc() + VISIBLE_FOR,
                port,
                join,
                fullname: String::new(),
                stop: Arc::clone(&stop),
            });
        }
        if let Err(error) = self.announce() {
            self.hide();
            return Err(error);
        }
        let nearby = Arc::clone(self);
        thread::spawn(move || nearby.listen(&listener, &stop, deadline));
        Ok(self.changed())
    }

    /// Starts or stops looking for others; the Nearby page looks while open.
    pub fn set_looking(self: &Arc<Self>, on: bool) -> AppResult<NearbyStatus> {
        let mut inner = self.lock();
        if on == inner.looking {
            drop(inner);
            return Ok(self.status());
        }
        let daemon = mdns(&mut inner)?;
        if on {
            let events = daemon.browse(SERVICE_TYPE).map_err(mdns_error)?;
            inner.looking = true;
            drop(inner);
            let nearby = Arc::clone(self);
            thread::spawn(move || {
                while let Ok(event) = events.recv() {
                    if !nearby.found(event) {
                        break;
                    }
                }
            });
        } else {
            let _ = daemon.stop_browse(SERVICE_TYPE);
            inner.looking = false;
            inner.devices.clear();
            drop(inner);
        }
        Ok(self.changed())
    }

    /// Pairs with a device found on the network (its id) or at an address
    /// (`host:port`). The result comes as events.
    pub fn pair(self: &Arc<Self>, target: &str) -> AppResult<u32> {
        self.start(target, Goal::Pair)
    }

    /// Sends what `request` names to a device found on the network, pairing
    /// first if the two don't know each other. The result comes as events.
    pub fn send(self: &Arc<Self>, target: &str, request: &SendRequest) -> AppResult<u32> {
        let state = self.state()?;
        let item = items::build(&state, self.app()?, request)?;
        // The name it was picked under, to hold against the one the vault
        // keeps for the device that answers.
        let to = self
            .lock()
            .devices
            .get(target)
            .map(|found| found.name.clone());
        self.start(
            target,
            Goal::Send {
                item: Box::new(item),
                to,
            },
        )
    }

    /// Makes a device found on the network (or at an address) one of the
    /// user's devices, giving it the vault if it has none. The result comes
    /// as events.
    pub fn add_device(self: &Arc<Self>, target: &str) -> AppResult<u32> {
        // The other computer gets the key own devices share with the vault
        // file, or reads it from the file the two already share.
        self.ensure_own_key()?;
        self.start(target, Goal::AddDevice)
    }

    /// Syncs with one of the user's devices found on the network (`key`),
    /// or with each found, one after another. The results come as events.
    pub fn sync(self: &Arc<Self>, key: Option<&str>) -> AppResult<()> {
        self.start_sync(key).map(|_| ())
    }

    /// [`Self::sync`]: the id of the (first) sync it started.
    fn start_sync(self: &Arc<Self>, key: Option<&str>) -> AppResult<u32> {
        let identity = self.identity()?;
        self.require_vault()?;
        let only = key.map(PeerKey::from_base64).transpose()?;
        let targets = self.lock().own_targets(only.as_ref());
        if targets.is_empty() {
            return Err(AppError::not_found("no device of yours is reachable"));
        }
        let (id, answers, cancelled) = self.claim(true, ConversationKind::Sync)?;
        let nearby = Arc::clone(self);
        thread::spawn(move || {
            let mut slot = Some((id, answers, cancelled));
            for (meets, addresses) in targets {
                let Some((id, answers, cancelled)) = slot
                    .take()
                    .or_else(|| nearby.claim(true, ConversationKind::Sync).ok())
                else {
                    break;
                };
                let goal = Goal::Sync(meets);
                nearby.connect_and_run(id, &addresses, &identity, goal, answers, &cancelled);
            }
        });
        Ok(id)
    }

    fn start(self: &Arc<Self>, target: &str, goal: Goal) -> AppResult<u32> {
        let identity = self.identity()?;
        self.require_vault()?;
        let found = self
            .lock()
            .devices
            .get(target)
            .map(|found| found.addresses.clone());
        let addresses = match found {
            Some(addresses) => addresses,
            None => target
                .trim()
                .to_socket_addrs()
                .map_err(|_| AppError::invalid("not an address: host:port"))?
                .collect(),
        };
        // Only ever to another computer on this network, whatever a name
        // resolves to or a device announces.
        let subnets = local_subnets();
        let addresses: Vec<SocketAddr> = addresses
            .into_iter()
            .filter(|address| on_local_network(address.ip(), &subnets))
            .collect();
        if addresses.is_empty() {
            return Err(AppError::invalid(
                "Nearby reaches only computers on the local network",
            ));
        }
        let (id, answers, cancelled) = self.claim(true, goal.kind())?;
        let nearby = Arc::clone(self);
        thread::spawn(move || {
            nearby.connect_and_run(id, &addresses, &identity, goal, answers, &cancelled);
        });
        Ok(id)
    }

    fn connect_and_run(
        self: &Arc<Self>,
        id: u32,
        addresses: &[SocketAddr],
        identity: &Identity,
        goal: Goal,
        answers: Receiver<Answer>,
        cancelled: &Arc<AtomicBool>,
    ) {
        let Some(stream) = addresses
            .iter()
            .take_while(|_| !cancelled.load(Ordering::SeqCst))
            .find_map(|address| TcpStream::connect_timeout(address, CONNECT_TIMEOUT).ok())
        else {
            let reason = if cancelled.load(Ordering::SeqCst) {
                PairingFailure::Cancelled
            } else {
                PairingFailure::Unreachable
            };
            self.finish(id, PairingPhase::Failed { reason });
            return;
        };
        self.run(
            id,
            stream,
            identity,
            &Role::Connects(goal),
            answers,
            cancelled,
        );
    }

    /// The user's answer: whether the codes match, or whether to accept an
    /// item. Taken only while the conversation asks one of those.
    pub fn answer(&self, id: u32, matched: bool) -> AppResult<()> {
        self.tell(id, Said::Yes(matched))
    }

    /// The user's decisions on what a sync brings.
    pub fn decide(&self, id: u32, decisions: SyncDecisions) -> AppResult<()> {
        self.tell(id, Said::Decided(decisions))
    }

    /// The user's yes to making the other computer one of their devices,
    /// with the master password or, without one, Touch ID / Windows Hello.
    /// Either names the computer by the code both screens show (and by the
    /// name this vault keeps for it, if it knows it), never by the name it
    /// gives itself; after the master password, which can be typed into
    /// the page, a system dialog asks too.
    pub fn authorize(&self, id: u32, master: Option<&SecretString>) -> AppResult<()> {
        let (known, code, vault) = {
            let mut slot = self.slot(id);
            slot.as_mut()
                .and_then(|slot| match slot.view.phase {
                    PairingPhase::Authorize { vault } => Some((
                        slot.known.clone(),
                        slot.code.clone().unwrap_or_default(),
                        vault,
                    )),
                    _ => None,
                })
                .ok_or_else(|| AppError::not_found("nothing to confirm"))?
        };
        let state = self.state()?;
        let app = self.app()?;
        match master {
            Some(master) => {
                state
                    .vault
                    .with(app, |vault| Ok(vault.verify_master_password(master)?))?;
                let prompt = prompt::add(known.as_deref(), &code, vault);
                crate::confirm::require(app, &prompt.title, &prompt.body, &prompt.approve)?;
            }
            None => crate::device_unlock::authenticate(&prompt::add_reason(
                known.as_deref(),
                &code,
                vault,
            ))?,
        }
        self.tell(id, Said::Authorized)
    }

    /// Sets up the vault another of the user's computers gave, with this
    /// master password, and unlocks it.
    pub fn finish_join(self: &Arc<Self>, id: u32, master: &SecretString) -> AppResult<()> {
        let state = self.state()?;
        let pending = self
            .slot(id)
            .as_mut()
            .filter(|slot| slot.view.phase == PairingPhase::SetMaster)
            .and_then(|slot| slot.pending.take())
            .ok_or_else(|| AppError::not_found("no vault waits here"))?;
        let paths = state.vault.paths();
        let joined = paths
            .database
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .map_err(AppError::from)
            .and_then(|()| Ok(Vault::join(&paths, &pending.file, &pending.secret, master)?));
        match joined {
            Ok(mut vault) => {
                if store::note_joined(&self.data_dir, &vault.own_devices()).is_err() {
                    log::warn!("nearby: the devices in the vault given here were not noted");
                }
                let giver = self.slot(id).as_mut().and_then(|slot| slot.peer_key);
                if let (Some(giver), Some(key)) = (giver, vault.own_key()) {
                    // Best effort: their first sync notes it too.
                    let has = (key.name(), vault.recovery_told());
                    let _ = store::note_giver(&self.data_dir, &giver, has);
                }
                crate::device_unlock::after_other_unlock(state.vault.data_dir(), &mut vault);
                state.vault.set_unlocked(vault);
                self.hide();
                let phone = self.slot(id).as_mut().and_then(|slot| {
                    slot.view.phase = PairingPhase::Joined;
                    slot.view.received = None;
                    let peer = slot.view.peer.clone().unwrap_or_default();
                    slot.view
                        .phone
                        .then_some(slot.peer_key.map(|key| (key, peer)))
                        .flatten()
                });
                // A phone gave it: the hosts and server keys come with the
                // first sync with it, which this computer starts.
                if let Some((key, name)) = phone {
                    self.first_sync_with(key, name);
                }
                self.changed();
                if let Some(app) = self.app.get() {
                    let _ = app.emit(DEVICES_EVENT, ());
                }
                self.reconcile_presence();
                Ok(())
            }
            Err(error) => {
                // A master password it didn't take: the user tries another.
                if let Some(slot) = self.slot(id).as_mut() {
                    slot.pending = Some(pending);
                }
                Err(error)
            }
        }
    }

    /// Looks for the phone of `key`, which gave this computer the vault,
    /// among the user's devices on the network, for [`FIRST_SYNC_FOR`], and
    /// syncs with it once found: the first sync brings the hosts and server
    /// keys. The phone stays reachable for as long after it gave the vault.
    fn first_sync_with(self: &Arc<Self>, key: PeerKey, name: String) {
        self.lock().first_sync = Some(FirstSync {
            key,
            name,
            sync: None,
        });
        self.changed();
        let nearby = Arc::clone(self);
        thread::spawn(move || {
            let until = Instant::now() + FIRST_SYNC_FOR;
            let target = key.to_string();
            while Instant::now() < until {
                let (wanted, found) = {
                    let inner = nearby.lock();
                    (
                        inner
                            .first_sync
                            .as_ref()
                            .is_some_and(|first| first.key == key),
                        inner
                            .own_found
                            .values()
                            .any(|found| found.meets.peer == key),
                    )
                };
                if !wanted {
                    break;
                }
                // Found: a sync. One that failed in a way that can pass is
                // tried again, while there is time; one the user cancelled,
                // declined or closed, or the phone refused, isn't.
                if found && let Ok(id) = nearby.start_sync(Some(&target)) {
                    if let Some(first) = nearby
                        .lock()
                        .first_sync
                        .as_mut()
                        .filter(|first| first.key == key)
                    {
                        first.sync = Some(id);
                    }
                    if nearby.first_sync_ended(id, until) != Tried::Again {
                        break;
                    }
                }
                thread::sleep(Duration::from_secs(2));
            }
            let mut inner = nearby.lock();
            if inner
                .first_sync
                .as_ref()
                .is_some_and(|first| first.key == key)
            {
                inner.first_sync = None;
            }
            drop(inner);
            nearby.changed();
        });
    }

    /// Waits for sync `id` to end, or for `until`: how it ended. One the
    /// user closed (gone), or still going at `until`, stops the tries.
    fn first_sync_ended(&self, id: u32, until: Instant) -> Tried {
        loop {
            let sync = self
                .lock()
                .pairing
                .as_ref()
                .filter(|slot| slot.view.id == id)
                .map(|slot| (slot.active(), Tried::after(&slot.view.phase)));
            match sync {
                Some((true, _)) if Instant::now() < until => thread::sleep(Duration::from_secs(1)),
                Some((false, tried)) => return tried,
                Some((true, _)) | None => return Tried::Stop,
            }
        }
    }

    /// Gives the conversation an answer to the step it is at. One that
    /// doesn't fit the step (a click that came late) is dropped.
    fn tell(&self, id: u32, said: Said) -> AppResult<()> {
        let inner = self.lock();
        let slot = inner
            .pairing
            .as_ref()
            .filter(|slot| slot.view.id == id)
            .ok_or_else(|| AppError::not_found("the pairing has ended"))?;
        let sender = slot
            .answer
            .as_ref()
            .ok_or_else(|| AppError::not_found("the pairing has ended"))?;
        if !said.fits(&slot.view.phase) {
            return Ok(());
        }
        sender
            .send(Answer {
                at: slot.view.phase.clone(),
                said,
            })
            .map_err(|_| AppError::not_found("the pairing has ended"))
    }

    /// Cancels a conversation that is going on, or forgets one that is over.
    pub fn close(&self, id: u32) {
        let mut inner = self.lock();
        // The first sync with the phone that gave the vault, closed: the
        // user stops it, and this computer looks for the phone no more.
        let first = inner
            .first_sync
            .as_ref()
            .is_some_and(|first| first.sync == Some(id));
        if first {
            inner.first_sync = None;
        }
        let Some(slot) = inner.pairing.as_ref().filter(|slot| slot.view.id == id) else {
            drop(inner);
            if first {
                self.changed();
            }
            return;
        };
        if slot.active() && slot.view.phase != PairingPhase::SetMaster {
            slot.cancelled.store(true, Ordering::SeqCst);
            if let Some(socket) = &slot.socket {
                let _ = socket.shutdown(std::net::Shutdown::Both);
                drop(inner);
                if first {
                    self.changed();
                }
            } else {
                // Still connecting: nothing to hang up yet, and connecting
                // can take a while. It ends here; the thread stops once
                // connected (see `run`) and finds the slot no longer its own.
                if let Some(slot) = inner.pairing.as_mut() {
                    slot.view.phase = PairingPhase::Failed {
                        reason: PairingFailure::Cancelled,
                    };
                    slot.answer = None;
                }
                drop(inner);
                self.changed();
            }
        } else {
            // A vault given but not set up yet goes with it.
            inner.pairing = None;
            drop(inner);
            self.changed();
        }
    }

    /// The user's devices, this computer among them.
    pub fn my_devices(&self) -> AppResult<Vec<MyDevice>> {
        let state = self.state()?;
        let me = self.identity()?.public();
        let found = self.status().own_found;
        let (devices, lost, keys, unsaved) = state.vault.with_quietly(self.app()?, |vault| {
            Ok((
                vault.own_devices(),
                vault.lost_devices(),
                self.here(me, vault).keys(vault),
                state.vault.is_recovery_key_unsaved(vault),
            ))
        })?;
        // One not saved yet goes to none of them, so a sync wouldn't help.
        let key_note = |sync: &SyncState| {
            keys.note(sync)
                .filter(|note| !unsaved || *note != KeyNote::Recovery)
        };
        let known = store::known(&self.data_dir, &devices);
        let lost: BTreeSet<String> = lost.into_iter().map(|device| device.key).collect();
        let seen = self.phone_keys_seen();
        Ok(devices
            .into_iter()
            .map(|device| {
                let key = PeerKey::from_base64(&device.key).ok();
                let sync = key
                    .as_ref()
                    .map(|key| store::load(&self.data_dir, key))
                    .unwrap_or_default();
                let reachable = found.contains(&device.key);
                let mine = key.as_ref() == Some(&me);
                let phone = device.kind == vault::DeviceKind::Phone;
                let waits = sync
                    .waits
                    .as_ref()
                    .filter(|waits| waits.here > 0 || waits.conflicts > 0)
                    .map(|waits| DeviceWaits {
                        changes: waits.here,
                        conflicts: waits.conflicts,
                    });
                let learned = known.get(&device.key).and_then(|known_here| {
                    Some(Learned {
                        from: known_here.from.clone()?,
                        at: known_here.at.clone(),
                        through_lost: came_through(&known, &lost, &device.key),
                        mine: known_here.mine,
                    })
                });
                let auto = key
                    .as_ref()
                    .filter(|_| !mine)
                    .and_then(|key| self.auto_note(key, sync.knows_auto, reachable));
                MyDevice {
                    this: mine,
                    phone,
                    key_state: device
                        .ssh_key
                        .as_ref()
                        .filter(|_| phone && !mine)
                        .map(|key| phone_keys::key_state(&seen, &device.key, &key.fingerprint)),
                    ssh_key: device.ssh_key,
                    ssh_keys: device.ssh_keys,
                    reachable,
                    learned,
                    key_note: key_note(&sync).filter(|_| !mine),
                    key: device.key,
                    name: device.name,
                    added: device.added,
                    last_sync: sync.synced,
                    waits,
                    auto,
                }
            })
            .collect())
    }

    /// The names of the user's devices whose changes wait for this
    /// computer's user, for the tray; none while the vault is locked.
    pub fn waiting_from(&self) -> Vec<String> {
        let Ok(devices) = self.my_devices() else {
            return Vec::new();
        };
        devices
            .into_iter()
            .filter(|device| device.waits.is_some())
            .map(|device| device.name)
            .collect()
    }

    /// Removes one of the user's devices: it is not synced with any more,
    /// and the others learn of it at their next sync.
    pub fn remove_device(self: &Arc<Self>, key: &str) -> AppResult<()> {
        let peer = PeerKey::from_base64(key)?;
        if peer == self.identity()?.public() {
            return Err(AppError::invalid("this computer can't remove itself"));
        }
        let state = self.state()?;
        let removed = state
            .vault
            .change(self.app()?, &state.backup_dir, |vault| {
                Ok(vault.remove_own_device(key)?)
            })?;
        if !removed {
            return Err(AppError::not_found("that device is not one of yours"));
        }
        store::forget(&self.data_dir, &peer);
        self.hang_up_on(&peer);
        self.devices_changed();
        self.reconcile_presence();
        Ok(())
    }

    /// Ends a sync going on with `peer`, no device of the user's any more.
    fn hang_up_on(&self, peer: &PeerKey) {
        let inner = self.lock();
        let running = inner.pairing.as_ref().filter(|slot| {
            slot.active()
                && slot.view.kind == ConversationKind::Sync
                && slot.peer_key.as_ref() == Some(peer)
        });
        if let Some(slot) = running {
            slot.stop();
        }
    }

    /// Stops announcing and listening.
    fn hide(&self) {
        let mut inner = self.lock();
        if let Some(visible) = inner.visible.take() {
            visible.stop.store(true, Ordering::SeqCst);
            if let Some(daemon) = &inner.mdns {
                let _ = daemon.unregister(&visible.fullname);
            }
        }
    }

    /// Announces this device under a new random instance name, replacing
    /// the last announcement.
    fn announce(&self) -> AppResult<()> {
        let mut inner = self.lock();
        let daemon = mdns(&mut inner)?;
        let name = inner.name.clone();
        let Some(visible) = inner.visible.as_mut() else {
            return Ok(());
        };
        if !visible.fullname.is_empty() {
            let _ = daemon.unregister(&visible.fullname);
        }
        let instance = random_hex();
        let mut properties = vec![("v", "1"), ("name", name.as_str())];
        if visible.join {
            properties.push(("join", "1"));
        }
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            &instance,
            &format!("{instance}.local."),
            (),
            visible.port,
            &properties[..],
        )
        .map_err(mdns_error)?
        .enable_addr_auto();
        info.get_fullname().clone_into(&mut visible.fullname);
        daemon.register(info).map_err(mdns_error)
    }

    fn listen(self: Arc<Self>, listener: &TcpListener, stop: &AtomicBool, deadline: Instant) {
        while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, from)) => self.incoming(stream, from, false),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(150));
                }
                Err(error) => {
                    log::warn!("nearby: accept failed: {error}");
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
        if !stop.load(Ordering::SeqCst) {
            self.hide();
            self.changed();
        }
    }

    /// Someone connected from `from`: talk, unless it is not on the local
    /// network or a conversation is going on (then the connection just
    /// closes). With `only_sync`, only a sync is taken.
    fn incoming(self: &Arc<Self>, stream: TcpStream, from: SocketAddr, only_sync: bool) {
        if from_local_network(from) {
            self.take_call(stream, from.ip(), only_sync);
        }
    }

    /// Takes a connection someone made from `from`, and gives it the slot
    /// only once its first steps are done: the handshake and the other's
    /// `Hello`, in [`HANDSHAKE_TIMEOUT`] in all, with at most
    /// [`MAX_HANDSHAKES`] at once on each port and
    /// [`MAX_HANDSHAKES_PER_ADDRESS`] from one address. With `only_sync`,
    /// only one of the user's devices gets that far: anyone else fails the
    /// handshake, which needs the vault. So a connection that says nothing,
    /// a stranger, or one computer opening many holds up no conversation.
    fn take_call(self: &Arc<Self>, stream: TcpStream, from: IpAddr, only_sync: bool) {
        if self.lock().pairing.as_ref().is_some_and(Slot::active) {
            return;
        }
        let port = if only_sync { Port::Own } else { Port::Visible };
        let Some(handshaking) = self.handshaking(port, from) else {
            return;
        };
        let nearby = Arc::clone(self);
        thread::spawn(move || {
            // A listener's socket hands on its non-blocking mode on some
            // systems.
            let _ = stream.set_nonblocking(false);
            let Ok(identity) = nearby.identity() else {
                return;
            };
            let role = Role::Answers { only_sync };
            let own = if only_sync {
                nearby.own_keys()
            } else {
                Vec::new()
            };
            let first = Some(own)
                .filter(|own| !only_sync || !own.is_empty())
                .ok_or(PairingFailure::NotOwn);
            let first = first.and_then(|own| {
                handshake_within(
                    stream,
                    &identity,
                    &role,
                    Mixed::Own(&own),
                    HANDSHAKE_TIMEOUT,
                    |session| {
                        if only_sync && !nearby.is_own(session.remote()) {
                            return Err(PairingFailure::NotOwn);
                        }
                        session.recv().map_err(broken)
                    },
                )
            });
            drop(handshaking);
            let Ok((session, hello)) = first else {
                return;
            };
            let kind = if only_sync {
                ConversationKind::Sync
            } else {
                ConversationKind::Pair
            };
            // An automatic sync says so in its `Hello`: the page shows
            // nothing of it.
            let claim = Claim {
                auto: only_sync && says_auto(&hello),
                ..Claim::new(false, kind)
            };
            // Nor does it take the slot from the user: hung up on, the other
            // device takes this one for busy and tries again later.
            let inner = nearby.lock();
            if claim.auto && !inner.free_for_auto() {
                return;
            }
            let Ok((id, answers, cancelled)) = nearby.claim_in(inner, claim, || true) else {
                return;
            };
            if let Ok(socket) = session.stream().try_clone()
                && let Some(slot) = nearby.slot(id).as_mut()
            {
                slot.socket = Some(socket);
            }
            nearby.talk(id, session, &role, answers, &cancelled, Some(hello));
        });
    }

    /// A place for a connection from `from` in its first steps on `port`,
    /// if one is free.
    fn handshaking(self: &Arc<Self>, port: Port, from: IpAddr) -> Option<Handshaking> {
        self.handshakes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(port, from)
            .then(|| Handshaking {
                nearby: Arc::clone(self),
                port,
                from,
            })
    }

    /// The keys own devices share, from the vault, the current one first:
    /// one of them is mixed into each handshake between two.
    fn own_keys(&self) -> Vec<OwnKey> {
        #[cfg(test)]
        if let Some((keys, _)) = &*self.test_own.lock().unwrap_or_else(PoisonError::into_inner) {
            return keys.clone();
        }
        let (Ok(state), Ok(app)) = (self.state(), self.app()) else {
            return Vec::new();
        };
        state
            .vault
            .with_quietly(app, |vault| Ok(vault.own_keys()))
            .unwrap_or_default()
    }

    /// Whether `peer` is one of the user's devices.
    fn is_own(&self, peer: PeerKey) -> bool {
        #[cfg(test)]
        if let Some((_, devices)) = &*self.test_own.lock().unwrap_or_else(PoisonError::into_inner) {
            return devices.contains(&peer);
        }
        let (Ok(state), Ok(app)) = (self.state(), self.app()) else {
            return false;
        };
        state
            .vault
            .with_quietly(app, |vault| Ok(vault.is_own_device(&peer)))
            .unwrap_or(false)
    }

    /// Another computer hung up after it could work out the code this one
    /// would show, before this one showed it. After [`MAX_BROKEN_OFF`] of
    /// them, this computer stops being visible and says why.
    fn broke_off(&self) {
        let hide = {
            let mut inner = self.lock();
            inner.broken_off += 1;
            inner.broken_off >= MAX_BROKEN_OFF && inner.visible.is_some()
        };
        if hide {
            log::warn!("nearby: pairing was broken off too often; no longer visible");
            self.hide();
            self.lock().hidden_after_attempts = true;
            self.changed();
        }
    }

    /// Takes the slot for a new conversation; fails if one is going on.
    /// One this side starts waits for an automatic sync to end first.
    fn claim(
        &self,
        outgoing: bool,
        kind: ConversationKind,
    ) -> AppResult<(u32, Receiver<Answer>, Arc<AtomicBool>)> {
        let inner = if outgoing {
            self.after_auto()?
        } else {
            self.lock()
        };
        self.claim_in(inner, Claim::new(outgoing, kind), || true)
    }

    /// Takes the slot for an automatic sync with `peer`, if nothing is in
    /// it the user looks at or waits for.
    fn claim_auto(&self, peer: PeerKey) -> AppResult<(u32, Receiver<Answer>, Arc<AtomicBool>)> {
        let inner = self.lock();
        if !inner.free_for_auto() {
            return Err(AppError::new(
                ErrorCode::Busy,
                "the user is in a conversation",
            ));
        }
        let claim = Claim {
            auto: true,
            peer: Some(peer),
            ..Claim::new(true, ConversationKind::Sync)
        };
        self.claim_in(inner, claim, || true)
    }

    /// The lock, once no automatic sync goes on: what the user starts waits
    /// for one to end rather than fail, and none starts while it waits.
    fn after_auto(&self) -> AppResult<MutexGuard<'_, Inner>> {
        self.after_auto_within(auto::AUTO_WAIT, auto::AUTO_STOP)
    }

    /// [`Self::after_auto`]: one still going after `wait` is stopped as a
    /// cancel stops one, at its next step on the connection. A write never
    /// stops halfway: it happens here, under the vault's lock or in the
    /// `ssh` files, apart from the connection. One not over `stop` after
    /// that fails as busy.
    fn after_auto_within(
        &self,
        wait: Duration,
        stop: Duration,
    ) -> AppResult<MutexGuard<'_, Inner>> {
        let started = Instant::now();
        let mut inner = self.lock();
        let mut waited = false;
        let mut stopped = false;
        let over = loop {
            if !inner.pairing.as_ref().is_some_and(Slot::auto_running) {
                break true;
            }
            if !waited {
                inner.waiting += 1;
                waited = true;
            }
            let elapsed = started.elapsed();
            if elapsed >= wait + stop {
                break false;
            }
            if elapsed >= wait
                && !stopped
                && let Some(slot) = inner.pairing.as_ref()
            {
                stopped = true;
                slot.stop();
            }
            drop(inner);
            thread::sleep(Duration::from_millis(100));
            inner = self.lock();
        };
        if waited {
            inner.waiting -= 1;
        }
        if over {
            Ok(inner)
        } else {
            Err(AppError::new(
                ErrorCode::Busy,
                "an automatic sync with one of your devices is still ending",
            ))
        }
    }

    /// [`Self::claim`] for a conversation with a phone (`phone`), and only if
    /// `admit` says so, under the same lock: whatever it marks (a code used)
    /// it marks only for a conversation that gets the slot.
    /// With `joining`, it is a join code's: this computer, without a vault,
    /// is being given one.
    fn claim_with(
        &self,
        outgoing: bool,
        kind: ConversationKind,
        phone: bool,
        joining: bool,
        admit: impl FnOnce() -> bool,
    ) -> AppResult<(u32, Receiver<Answer>, Arc<AtomicBool>)> {
        let claim = Claim {
            phone,
            joining,
            ..Claim::new(outgoing, kind)
        };
        self.claim_in(self.lock(), claim, admit)
    }

    /// [`Self::claim_with`], under the lock held.
    fn claim_in(
        &self,
        mut inner: MutexGuard<'_, Inner>,
        claim: Claim,
        admit: impl FnOnce() -> bool,
    ) -> AppResult<(u32, Receiver<Answer>, Arc<AtomicBool>)> {
        let Claim {
            outgoing,
            kind,
            phone,
            joining,
            auto,
            peer,
        } = claim;
        if inner.pairing.as_ref().is_some_and(Slot::active) {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "another pairing is going on",
            ));
        }
        if let Some(busy) = inner.busy {
            return Err(AppError::new(ErrorCode::Busy, busy.going_on()));
        }
        if !admit() {
            return Err(AppError::new(ErrorCode::Conflict, "not admitted"));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (sender, receiver) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        inner.pairing = Some(Slot {
            view: Pairing {
                id,
                peer: None,
                outgoing,
                kind,
                phone,
                auto,
                phase: PairingPhase::Connecting,
                received: None,
            },
            answer: Some(sender),
            socket: None,
            cancelled: Arc::clone(&cancelled),
            pending: None,
            known: None,
            code: None,
            peer_vault: None,
            values_shown: 0,
            joining,
            peer_key: peer,
            began: Instant::now(),
        });
        drop(inner);
        self.changed();
        Ok((id, receiver, cancelled))
    }

    /// The conversation `id` this side started, on the connection it made.
    fn run(
        self: &Arc<Self>,
        id: u32,
        stream: TcpStream,
        identity: &Identity,
        role: &Role,
        answers: Receiver<Answer>,
        cancelled: &Arc<AtomicBool>,
    ) {
        if let Ok(socket) = stream.try_clone()
            && let Some(slot) = self.slot(id).as_mut()
        {
            slot.socket = Some(socket);
        }
        // Cancelled while connecting, before there was a socket to hang up:
        // stop before saying anything, let alone sending an item. Checked
        // after the socket is in the slot, so a cancel either finds it there
        // or is seen here.
        if cancelled.load(Ordering::SeqCst) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            self.finish(
                id,
                PairingPhase::Failed {
                    reason: PairingFailure::Cancelled,
                },
            );
            return;
        }
        match handshake(stream, identity, role) {
            Ok(session) => self.talk(id, session, role, answers, cancelled, None),
            Err(reason) => {
                let reason = if cancelled.load(Ordering::SeqCst) {
                    PairingFailure::Cancelled
                } else {
                    reason
                };
                self.finish(id, PairingPhase::Failed { reason });
            }
        }
    }

    /// Conversation `id`, on an open session.
    fn talk(
        self: &Arc<Self>,
        id: u32,
        mut session: Session<TcpStream>,
        role: &Role,
        answers: Receiver<Answer>,
        cancelled: &Arc<AtomicBool>,
        hello: Option<Message>,
    ) {
        if let Some(slot) = self.slot(id).as_mut() {
            slot.peer_key = Some(session.remote());
        }
        let end = {
            let side = AppSide {
                nearby: self,
                id,
                answers: Mutex::new(answers),
                cancelled,
                only_sync: matches!(role, Role::Answers { only_sync: true }),
            };
            // A sync is only ever with one of the user's devices: anyone
            // else is turned away before the `Hello`, which would carry
            // this vault's proof. The conversation checks the device this
            // side connects to for a sync; this, one that connects to the
            // port announced to own devices.
            match role {
                _ if side.only_sync && !side.is_own(session.remote()) => PairingPhase::Failed {
                    reason: PairingFailure::NotOwn,
                },
                Role::Connects(goal) => {
                    conversation_after(&mut session, &side, Some(goal.purpose()), hello)
                }
                Role::Answers { .. } => conversation_after(&mut session, &side, None, hello),
                // The one conversation the invite's port serves.
                Role::Invited => {
                    conversation_after(&mut session, &side, Some(Purpose::AddDevice), None)
                }
                // The phone says what it came for; a computer without a
                // vault takes only being given one (`Device::check_intent`).
                Role::Joined => conversation_after(&mut session, &side, None, None),
            }
        };
        let end = if cancelled.load(Ordering::SeqCst) && matches!(end, PairingPhase::Failed { .. })
        {
            PairingPhase::Failed {
                reason: PairingFailure::Cancelled,
            }
        } else {
            end
        };
        self.finish(id, end);
    }

    fn finish(&self, id: u32, end: PairingPhase) {
        let done = self.slot(id).as_mut().and_then(|slot| {
            slot.view.phase = end.clone();
            slot.answer = None;
            slot.socket = None;
            // The other device's copy of the vault goes once the sync ends.
            slot.peer_vault = None;
            let sync = slot.view.kind == ConversationKind::Sync;
            slot.peer_key.filter(|_| sync).map(|peer| auto::Done {
                peer,
                name: slot.view.peer.clone(),
                began: slot.began,
                outgoing: slot.view.outgoing,
                auto: slot.view.auto,
                end,
                locked_here: false,
            })
        });
        self.changed();
        // Every sync with one of the user's devices tells the automatic
        // syncs' schedule how it went.
        if let Some(mut done) = done {
            done.locked_here = !self.unlocked();
            self.auto_ended(done);
        }
    }

    /// One text field of a conflict in the sync `id` under review, as this
    /// computer (`theirs` false) or the other one has it: for the user who
    /// asked to see it.
    pub fn sync_value(
        &self,
        id: u32,
        item: &str,
        field: &str,
        theirs: bool,
    ) -> AppResult<SecretString> {
        let (peer, label) = self.shown_from(id, item, field)?;
        let state = self.state()?;
        let app = self.app()?;
        // A secret goes as anywhere else in the app: past a few a minute,
        // each is asked for in a native dialog, before it is read.
        let secret = state
            .vault
            .with_quietly(app, |vault| Ok(vault.sync_value_secret(&peer, item, field)))?;
        if secret {
            let name = field.strip_prefix("s:").unwrap_or(field);
            let name = name.strip_prefix("env.").unwrap_or(name);
            crate::secret_gate::take_secret(
                app,
                crate::secret_gate::Taking::Show,
                &crate::secret_gate::sync_value(name, &label, theirs),
            )?;
        }
        state.vault.with(app, |vault| {
            Ok(vault.sync_value(&peer, item, field, theirs)?)
        })
    }

    /// The other device's copy, to show `field` of `item` from, and the
    /// item's label: only a field [`Review::may_show`] allows in the
    /// review open in the sync `id`, and at most [`MAX_VALUES_SHOWN`] in one
    /// sync.
    ///
    /// [`Review::may_show`]: sshkm_core::p2p::conversation::Review::may_show
    fn shown_from(&self, id: u32, item: &str, field: &str) -> AppResult<(Arc<PeerVault>, String)> {
        let mut slot = self.slot(id);
        let slot = slot
            .as_mut()
            .ok_or_else(|| AppError::invalid("no sync under review"))?;
        let PairingPhase::Decide { review } = &slot.view.phase else {
            return Err(AppError::invalid("no sync under review"));
        };
        let Some(label) = review
            .may_show(item, field)
            .then(|| review.vault.conflicts.iter().find(|c| c.id == item))
            .flatten()
            .map(|conflict| conflict.label.clone())
        else {
            return Err(AppError::invalid("not a field of a conflict under review"));
        };
        if slot.values_shown >= MAX_VALUES_SHOWN {
            return Err(AppError::invalid("no more values in this sync"));
        }
        slot.values_shown += 1;
        let peer = slot
            .peer_vault
            .clone()
            .ok_or_else(|| AppError::invalid("no sync under review"))?;
        Ok((peer, label))
    }

    /// The cloud service whose folder holds the unlocked vault, if one does:
    /// then its entries don't sync with the user's devices here.
    pub fn vault_cloud(&self) -> AppResult<Option<CloudService>> {
        let state = self.state()?;
        let app = self.app()?;
        let paths = state
            .vault
            .with_quietly(app, |vault| Ok(vault.paths().clone()))?;
        Ok(vault_cloud(&paths))
    }

    /// The pairing slot, if it holds pairing `id`.
    fn slot(&self, id: u32) -> SlotGuard<'_> {
        SlotGuard {
            inner: self.lock(),
            id,
        }
    }

    /// An mDNS event while looking; `false` once looking stopped.
    fn found(&self, event: ServiceEvent) -> bool {
        let mut inner = self.lock();
        match event {
            ServiceEvent::ServiceResolved(service) => {
                let own = inner
                    .visible
                    .as_ref()
                    .is_some_and(|visible| visible.fullname == service.fullname);
                let name = service
                    .get_property_val_str("name")
                    .map(clean_name)
                    .filter(|name| !name.is_empty());
                if own || service.get_property_val_str("v") != Some("1") {
                    return true;
                }
                let Some(name) = name else {
                    return true;
                };
                let addresses = addresses_of(&service);
                if addresses.is_empty() {
                    return true;
                }
                let joining = service.get_property_val_str("join") == Some("1");
                inner.devices.insert(
                    service.fullname.clone(),
                    Found {
                        name,
                        joining,
                        addresses,
                    },
                );
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                inner.devices.remove(&fullname);
            }
            ServiceEvent::SearchStopped(_) => return false,
            _ => return true,
        }
        drop(inner);
        self.changed();
        true
    }

    /// This device's key: from the credential store, or a new one kept there.
    fn identity(&self) -> AppResult<Arc<Identity>> {
        if let Some(identity) = &self.lock().identity {
            return Ok(Arc::clone(identity));
        }
        let service = crate::profile::keychain_service(KEY_SERVICE);
        // One from before this computer started over is never used again.
        let renew = self.old_key.load(Ordering::SeqCst);
        let stored = if renew {
            None
        } else {
            sshkm_os::secret_store::get(&service, KEY_ACCOUNT).map_err(store_error)?
        };
        let identity = if let Some(secret) = stored {
            Identity::from_secret(&secret)?
        } else {
            let identity = Identity::generate()?;
            sshkm_os::secret_store::set(&service, KEY_ACCOUNT, &identity.to_secret())
                .map_err(store_error)?;
            if renew {
                self.has_new_key();
            }
            identity
        };
        let identity = Arc::new(identity);
        self.lock().identity = Some(Arc::clone(&identity));
        Ok(identity)
    }

    fn require_vault(&self) -> AppResult<()> {
        let state = self.state()?;
        if state.vault.is_unlocked() {
            Ok(())
        } else {
            Err(AppError::new(ErrorCode::VaultLocked, "the vault is locked"))
        }
    }

    /// For being given the vault: this computer has none, open or on disk.
    fn require_no_vault(&self) -> AppResult<()> {
        if self.vault_here() {
            return Err(AppError::new(
                ErrorCode::AlreadyExists,
                "this computer has a vault already",
            ));
        }
        Ok(())
    }

    /// Whether this computer has a vault: open, or on disk (locked, or put
    /// there another way, by a cloud folder say). Asked again each time a
    /// join code's conversation might start: one that appears ends the code.
    fn vault_here(&self) -> bool {
        #[cfg(test)]
        if let Some((open, on_disk)) = *self
            .test_vault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return open || on_disk;
        }
        self.state()
            .is_ok_and(|state| state.vault.is_unlocked() || state.vault.paths().database.exists())
    }

    fn state(&self) -> AppResult<Shared> {
        let app = self.app()?;
        app.try_state::<Shared>()
            .map(|state| Arc::clone(&state))
            .ok_or_else(|| AppError::new(ErrorCode::Io, "the app is starting"))
    }

    fn app(&self) -> AppResult<&AppHandle> {
        self.app
            .get()
            .ok_or_else(|| AppError::new(ErrorCode::Io, "the app is starting"))
    }

    /// Tells the UI and returns the new status.
    fn changed(&self) -> NearbyStatus {
        let status = self.status();
        if let Some(app) = self.app.get() {
            let _ = app.emit(CHANGED_EVENT, &status);
        }
        status
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the side that connects came for.
enum Goal {
    Pair,
    /// Send `item` to the device picked under the name `to`, or reached by
    /// its address.
    Send {
        item: Box<Item>,
        to: Option<String>,
    },
    AddDevice,
    Sync(Meets),
    /// A sync nobody started ([`auto`]).
    AutoSync(Meets),
}

/// One of the user's devices to sync with, and the key to meet it under:
/// the handshake mixes it in, so a computer without it learns nothing, and
/// any other device that has it is hung up on before this one says who it
/// is.
#[derive(Clone)]
struct Meets {
    peer: PeerKey,
    under: OwnKey,
}

impl Goal {
    fn kind(&self) -> ConversationKind {
        match self {
            Self::Pair | Self::Send { .. } => ConversationKind::Pair,
            Self::AddDevice => ConversationKind::Device,
            Self::Sync(_) | Self::AutoSync(_) => ConversationKind::Sync,
        }
    }

    fn purpose(&self) -> Purpose<'_> {
        match self {
            Self::Pair => Purpose::Pair,
            Self::Send { item, to } => Purpose::Send {
                item,
                to: to.as_deref(),
            },
            Self::AddDevice => Purpose::AddDevice,
            Self::Sync(_) => Purpose::Sync,
            Self::AutoSync(_) => Purpose::AutoSync,
        }
    }
}

/// What a conversation that takes the slot is.
#[derive(Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each says one thing of the conversation, as the slot's view does"
)]
struct Claim {
    outgoing: bool,
    kind: ConversationKind,
    /// With a phone that scanned this computer's QR code.
    phone: bool,
    /// A join code's: this computer, without a vault, is given one.
    joining: bool,
    /// An automatic sync.
    auto: bool,
    /// The other device, when it is known before the handshake.
    peer: Option<PeerKey>,
}

impl Claim {
    fn new(outgoing: bool, kind: ConversationKind) -> Self {
        Self {
            outgoing,
            kind,
            phone: false,
            joining: false,
            auto: false,
            peer: None,
        }
    }
}

/// Which side of a session this computer is.
enum Role {
    Connects(Goal),
    /// It was connected to; with `only_sync`, on the port announced to the
    /// user's devices.
    Answers {
        only_sync: bool,
    },
    /// A phone that scanned this computer's QR code connected to it; this
    /// computer starts the handshake, then adds the phone
    /// ([`invite`]).
    Invited,
    /// A phone that scanned this computer's join code connected to it, to
    /// give this computer, which has no vault, the vault: the phone starts
    /// the handshake and the conversation ([`invite`]).
    Joined,
}

/// The ports this computer listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Port {
    /// The one others reach while this computer is visible.
    Visible,
    /// The one the user's devices reach it on.
    Own,
    /// The one a QR code names, for a phone.
    Invite,
}

/// The connections in their first steps: on each port, and from each
/// address.
#[derive(Default)]
struct Pending {
    /// On each [`Port`], in its order.
    ports: [usize; 3],
    addresses: HashMap<IpAddr, usize>,
}

impl Pending {
    /// Counts one more from `from` on `port`, if neither that port nor that
    /// address has all it may.
    fn take(&mut self, port: Port, from: IpAddr) -> bool {
        let port = &mut self.ports[port as usize];
        let address = self.addresses.entry(from).or_default();
        if *port >= MAX_HANDSHAKES || *address >= MAX_HANDSHAKES_PER_ADDRESS {
            if *address == 0 {
                self.addresses.remove(&from);
            }
            return false;
        }
        *port += 1;
        *address += 1;
        true
    }

    /// One fewer, of those [`Self::take`] counted.
    fn release(&mut self, port: Port, from: IpAddr) {
        let port = &mut self.ports[port as usize];
        *port = port.saturating_sub(1);
        if let Some(address) = self.addresses.get_mut(&from) {
            *address = address.saturating_sub(1);
            if *address == 0 {
                self.addresses.remove(&from);
            }
        }
    }
}

/// A connection in its first steps, counted while this lives.
struct Handshaking {
    nearby: Arc<Nearby>,
    port: Port,
    from: IpAddr,
}

impl Drop for Handshaking {
    fn drop(&mut self) {
        self.nearby
            .handshakes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .release(self.port, self.from);
    }
}

/// Whether a connection from `from` is from the local network (see
/// [`on_local_network`]): any other is closed at once.
fn from_local_network(from: SocketAddr) -> bool {
    on_local_network(from.ip(), &local_subnets())
}

/// What the side connected to mixes into the handshake.
#[derive(Clone, Copy)]
enum Mixed<'a> {
    Nothing,
    /// One of the keys the user's own devices share, whichever the other
    /// side used.
    Own(&'a [OwnKey]),
    /// The key of the code shown here.
    Code(&'a [u8; 32]),
}

/// Opens the session on a connection this side made, as `role` says, in at
/// most [`HANDSHAKE_TIMEOUT`].
fn handshake(
    stream: TcpStream,
    identity: &Identity,
    role: &Role,
) -> Result<Session<TcpStream>, PairingFailure> {
    let mixed = Mixed::Nothing;
    handshake_within(stream, identity, role, mixed, HANDSHAKE_TIMEOUT, |_| Ok(()))
        .map(|(session, ())| session)
}

/// Opens the session on `stream` as `role` says, mixing in what `mixed` or
/// the goal says, and takes the next step (`then`, such as reading the
/// other's `Hello`); all of it within `limit` ([`Deadline`]), so a peer that
/// sends a byte now and then can't keep it going, as it could a read with a
/// timeout of its own.
fn handshake_within<T>(
    stream: TcpStream,
    identity: &Identity,
    role: &Role,
    mixed: Mixed<'_>,
    limit: Duration,
    then: impl FnOnce(&mut Session<Deadline>) -> Result<T, PairingFailure>,
) -> Result<(Session<TcpStream>, T), PairingFailure> {
    let stream = Deadline::new(stream, limit);
    let mut session = match (role, mixed) {
        (Role::Connects(Goal::Sync(meets) | Goal::AutoSync(meets)), _) => {
            p2p::connect_own(stream, identity, &meets.under, meets.peer)
        }
        (Role::Connects(_), _) => p2p::connect(stream, identity),
        (Role::Answers { only_sync: true }, Mixed::Own(keys)) => {
            p2p::accept_own(stream, identity, keys)
        }
        (Role::Answers { only_sync: false }, _) => p2p::accept(stream, identity),
        (Role::Invited, Mixed::Code(key)) => p2p::connect_invited(stream, identity, key),
        (Role::Joined, Mixed::Code(key)) => p2p::accept_joining(stream, identity, key),
        _ => return Err(PairingFailure::Broken),
    }
    // Hung up on before the handshake: a device in another conversation
    // does, and so does one whose vault key differs (left behind by a new
    // recovery key), which this side can't tell apart. Busy for an
    // automatic sync, to try again soon; for anything the user started, the
    // connection broke, as it may be the key.
    .map_err(|error| match role {
        Role::Connects(Goal::AutoSync(_)) => hung_up(error),
        _ => PairingFailure::Broken,
    })?;
    let next = then(&mut session)?;
    let session = session.map_stream(Deadline::into_inner);
    // The deadline left the timeouts of its last step: the usual ones now.
    let _ = session.stream().set_read_timeout(Some(IO_TIMEOUT));
    let _ = session.stream().set_write_timeout(Some(IO_TIMEOUT));
    Ok((session, next))
}

/// How an automatic sync's dial reads a handshake that failed: anything on
/// the connection but a timeout is the other device hanging up, which it
/// takes for busy. Which error a hang-up gives is a race: the end of the
/// stream or a reset when reading, a broken pipe when the reset comes
/// between a frame's two writes, and on macOS an invalid argument when the
/// next timeout is set on the reset socket.
fn hung_up(error: sshkm_core::Error) -> PairingFailure {
    match &error {
        sshkm_core::Error::Io { source, .. }
            if !matches!(source.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
        {
            PairingFailure::PeerLeft
        }
        _ => broken(error),
    }
}

/// What holds conversations off: one at a time, and none meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// An Undo of a sync, previewed or made.
    Undo,
    /// A new recovery key, which re-encrypts the history's copies: a
    /// sync's copy made under the old secret and kept after would stay
    /// readable with it.
    RecoveryKey,
    /// Starting over on this computer: its vault goes, and the app
    /// restarts.
    StartOver,
}

impl Busy {
    fn going_on(self) -> &'static str {
        match self {
            Self::Undo => "wait for the Undo of a sync to end",
            Self::RecoveryKey => "wait for the new recovery key to be made",
            Self::StartOver => "this computer is starting over",
        }
    }
}

/// Conversations held off ([`Nearby::hold`]) until this is dropped.
pub struct Hold<'a> {
    nearby: &'a Nearby,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.nearby.lock().busy = None;
    }
}

/// The pairing slot while it holds one pairing; empty for any other.
struct SlotGuard<'a> {
    inner: MutexGuard<'a, Inner>,
    id: u32,
}

impl SlotGuard<'_> {
    fn as_mut(&mut self) -> Option<&mut Slot> {
        let id = self.id;
        self.inner
            .pairing
            .as_mut()
            .filter(|slot| slot.view.id == id)
    }
}

/// The conversation's [`Side`] in the app: the device name, the vault,
/// `~/.ssh`, the sync state in the app's data folder, and the user's
/// answers on the Nearby page and in system dialogs.
///
/// [`Side`]: sshkm_core::p2p::conversation::Side
struct AppSide<'a> {
    nearby: &'a Nearby,
    id: u32,
    answers: Mutex<Receiver<Answer>>,
    cancelled: &'a AtomicBool,
    only_sync: bool,
}

impl AppSide<'_> {
    fn context(&self) -> Result<(Shared, &AppHandle), PairingFailure> {
        let state = self.nearby.state().map_err(|_| PairingFailure::Broken)?;
        let app = self.nearby.app().map_err(|_| PairingFailure::Broken)?;
        Ok((state, app))
    }

    /// Reads the unlocked vault without counting as the user's activity.
    fn read<T>(&self, work: impl FnOnce(&Vault) -> T) -> Result<T, PairingFailure> {
        let (state, app) = self.context()?;
        state
            .vault
            .with_quietly(app, |vault| Ok(work(vault)))
            .map_err(|_| PairingFailure::VaultLocked)
    }

    /// Changes the vault and saves it if `work` says something changed.
    fn write(
        &self,
        work: impl FnOnce(&mut Vault) -> sshkm_core::Result<bool>,
    ) -> Result<bool, PairingFailure> {
        self.write_as(false, work)
    }

    /// [`Self::write`]; for an automatic sync (`auto`), the backup of the
    /// file goes in the rotation of automatic syncs' ([`Vault::save_auto`]).
    fn write_as(
        &self,
        auto: bool,
        work: impl FnOnce(&mut Vault) -> sshkm_core::Result<bool>,
    ) -> Result<bool, PairingFailure> {
        let (state, app) = self.context()?;
        let backup_dir = state.backup_dir.clone();
        state
            .vault
            .with_quietly(app, |vault| {
                let before = vault.snapshot();
                let changed = match work(vault) {
                    Ok(changed) => changed,
                    Err(error) => {
                        // Nothing of a merge that failed halfway is kept.
                        vault.restore(before);
                        return Err(error.into());
                    }
                };
                if changed {
                    let saved = if auto {
                        vault.save_auto(&backup_dir)
                    } else {
                        vault.save(&backup_dir)
                    };
                    if let Err(error) = saved {
                        // Nor what isn't saved.
                        vault.restore(before);
                        let _ = vault.refresh();
                        return Err(error.into());
                    }
                    state.vault.remember_projects(vault);
                }
                Ok(changed)
            })
            .map_err(|error| match error.code() {
                ErrorCode::VaultLocked => PairingFailure::VaultLocked,
                _ => PairingFailure::NotSaved,
            })
    }

    /// This computer's own key.
    fn me(&self) -> Result<PeerKey, PairingFailure> {
        let identity = self.nearby.identity().map_err(|_| PairingFailure::Broken)?;
        Ok(identity.public())
    }

    /// What this computer keys the vault's snapshots with.
    fn vault_hasher(&self) -> Result<Hasher, PairingFailure> {
        let identity = self.nearby.identity().map_err(|_| PairingFailure::Broken)?;
        Ok(Hasher::new(identity.derive_key(VAULT_BASE_LABEL)))
    }

    /// This computer, without a vault, is being given one: visible to be
    /// given it, or by a phone through a join code.
    fn joining(&self) -> bool {
        let inner = self.nearby.lock();
        inner.visible.as_ref().is_some_and(|visible| visible.join)
            || inner
                .pairing
                .as_ref()
                .is_some_and(|slot| slot.view.id == self.id && slot.joining)
    }

    /// The user's answer to the step the conversation is at, if one comes
    /// within `wait`; one given at another step is dropped.
    fn receive(&self, wait: Duration) -> Result<Option<Said>, PairingFailure> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(PairingFailure::Cancelled);
        }
        let answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = match answers.recv_timeout(wait) {
            Ok(answer) => answer,
            Err(RecvTimeoutError::Timeout) => return Ok(None),
            Err(RecvTimeoutError::Disconnected) => return Err(PairingFailure::Cancelled),
        };
        let now = self
            .nearby
            .slot(self.id)
            .as_mut()
            .map(|slot| slot.view.phase.clone());
        Ok((now.as_ref() == Some(&answer.at)).then_some(answer.said))
    }
}

impl User for AppSide<'_> {
    fn show(&self, peer: Option<&str>, phase: &PairingPhase) {
        if let Some(slot) = self.nearby.slot(self.id).as_mut() {
            if peer.is_some() {
                slot.view.peer = peer.map(str::to_owned);
            }
            if let PairingPhase::Compare { code } = phase {
                slot.code = Some(code.clone());
            }
            slot.view.phase = phase.clone();
        }
        self.nearby.changed();
    }

    fn answer(&self, wait: Duration) -> Result<Option<bool>, PairingFailure> {
        Ok(match self.receive(wait)? {
            Some(Said::Yes(yes)) => Some(yes),
            Some(Said::Authorized | Said::Decided(_)) | None => None,
        })
    }

    fn authorized(&self, wait: Duration) -> Result<bool, PairingFailure> {
        Ok(matches!(self.receive(wait)?, Some(Said::Authorized)))
    }

    fn allow_send(&self, item: &Item, left_out: &[String]) -> bool {
        let Ok((_, app)) = self.context() else {
            return false;
        };
        let peer = self
            .nearby
            .slot(self.id)
            .as_mut()
            .and_then(|slot| slot.view.peer.clone())
            .unwrap_or_default();
        // The dialog a chat asks in before the same item leaves.
        prompt::send_item(&peer, item, left_out).is_none_or(|prompt| {
            crate::confirm::require(app, &prompt.title, &prompt.body, &prompt.approve).is_ok()
        })
    }

    fn allow_added(&self) -> bool {
        let Ok((_, app)) = self.context() else {
            return false;
        };
        let Some((known, code)) = self
            .nearby
            .slot(self.id)
            .as_mut()
            .map(|slot| (slot.known.clone(), slot.code.clone().unwrap_or_default()))
        else {
            return false;
        };
        let prompt = prompt::added(known.as_deref(), &code);
        crate::confirm::require(app, &prompt.title, &prompt.body, &prompt.approve).is_ok()
    }

    fn allow_risky_variables(&self, changes: &[RiskyVariables]) -> bool {
        let Ok((_, app)) = self.context() else {
            return false;
        };
        let (peer, copy) = self
            .nearby
            .slot(self.id)
            .as_mut()
            .map(|slot| (slot.view.peer.clone(), slot.peer_vault.clone()))
            .unwrap_or_default();
        // The values as the other device's copy has them.
        let value = |change: &RiskyVariables, name: &str| {
            copy.as_ref()?
                .variable(&change.id, name)
                .map(|value| value.expose_secret().to_owned())
        };
        let (title, body, approve) =
            sync_prompt::variables_prompt(&peer.unwrap_or_default(), changes, &value);
        crate::confirm::require(app, &title, &body, &approve).is_ok()
    }

    fn allow_risky(&self, changes: &[RiskyChange]) -> bool {
        let Ok((state, app)) = self.context() else {
            return false;
        };
        let peer = self
            .nearby
            .slot(self.id)
            .as_mut()
            .and_then(|slot| slot.view.peer.clone())
            .unwrap_or_default();
        let file = state.paths.config.display().to_string();
        let (title, body, approve) = sync_prompt::risky_prompt(&peer, &file, changes);
        crate::confirm::require(app, &title, &body, &approve).is_ok()
    }

    fn decisions(&self, wait: Duration) -> Result<Option<SyncDecisions>, PairingFailure> {
        Ok(match self.receive(wait)? {
            Some(Said::Decided(decisions)) => Some(decisions),
            Some(Said::Yes(_) | Said::Authorized) | None => None,
        })
    }
}

impl Device for AppSide<'_> {
    fn name(&self) -> String {
        self.nearby.lock().name.clone()
    }

    fn knows(&self, peer: PeerKey) -> Result<Option<String>, PairingFailure> {
        if self.joining() {
            return Ok(None);
        }
        let known = self.read(|vault| vault.known_name(&peer))?;
        if let Some(slot) = self.nearby.slot(self.id).as_mut() {
            slot.known.clone_from(&known);
        }
        Ok(known)
    }

    fn save(&self, peer: PeerKey, name: &str) -> Result<(), PairingFailure> {
        let (state, app) = self.context()?;
        state
            .vault
            .change(app, &state.backup_dir, |vault| {
                Ok(vault.add_contact(&peer, name)?)
            })
            .map_err(|error| match error.code() {
                ErrorCode::VaultLocked => PairingFailure::VaultLocked,
                _ => PairingFailure::Broken,
            })?;
        let _ = app.emit(CONTACTS_EVENT, ());
        Ok(())
    }

    fn store(&self, item: &Item) -> Result<Stored, PairingFailure> {
        let peer = self
            .nearby
            .slot(self.id)
            .as_mut()
            .and_then(|slot| slot.view.peer.clone());
        items::store(self.nearby, self.id, peer.as_deref(), item)
    }

    fn vault(&self) -> Option<VaultHere> {
        // Being given one, as long as there is none: one that appeared
        // meanwhile is what the other side hears of, so it never sends a
        // vault this computer can't take.
        if self.joining() && !self.nearby.vault_here() {
            return Some(VaultHere::Missing);
        }
        Some(
            self.read(Vault::own_keys)
                .map_or(VaultHere::Locked, VaultHere::Open),
        )
    }

    fn is_own(&self, peer: PeerKey) -> bool {
        self.nearby.is_own(peer)
    }

    fn removed(&self, peer: PeerKey) -> bool {
        self.read(|vault| vault.is_removed_device(&peer))
            .unwrap_or(true)
    }

    fn broke_off(&self) {
        self.nearby.broke_off();
    }

    fn takes(&self, intent: Option<Intent>) -> Result<(), PairingFailure> {
        if let Some(slot) = self.nearby.slot(self.id).as_mut() {
            slot.view.kind = ConversationKind::of(intent);
        }
        if self.only_sync && intent != Some(Intent::Sync) {
            return Err(PairingFailure::NotOwn);
        }
        if self.joining() && intent != Some(Intent::AddDevice) {
            return Err(PairingFailure::VaultLocked);
        }
        Ok(())
    }

    fn add_device(&self, peer: PeerKey, name: &str) -> Result<(), PairingFailure> {
        let me = self
            .nearby
            .identity()
            .map_err(|_| PairingFailure::Broken)?
            .public();
        let my_name = self.name();
        let phone = self
            .nearby
            .slot(self.id)
            .as_mut()
            .is_some_and(|slot| slot.view.phone);
        // Before it is written: a look at the records in between would mark
        // it lost again.
        let loss = self
            .nearby
            .forget_loss(&peer)
            .map_err(|_| PairingFailure::NotSaved)?;
        let written = self.write(|vault| {
            let mine = vault.add_own_device(&me, &my_name)?;
            let theirs = if phone {
                vault.add_own_phone(&peer, name)?
            } else {
                vault.add_own_device(&peer, name)?
            };
            Ok(theirs || mine)
        });
        if let Err(error) = written {
            // It is still lost.
            if let Some(loss) = loss {
                self.nearby.keep_loss(loss);
            }
            return Err(error);
        }
        // Its date counts as the user's from now on.
        let noted = self.read(Vault::own_devices).and_then(|devices| {
            store::note_added(&self.nearby.data_dir, &devices, &peer, name)
                .map_err(|_| PairingFailure::NotSaved)
        });
        if noted.is_err() {
            log::warn!("nearby: a device added here was not noted");
        }
        self.nearby.devices_changed();
        Ok(())
    }

    fn share_vault(&self) -> Result<(Zeroizing<Vec<u8>>, SecretText), PairingFailure> {
        let (state, app) = self.context()?;
        state
            .vault
            .with(app, |vault| {
                let secret = vault.share_secret();
                // Not compressed: the new computer reads it within bounds.
                Ok((vault.moved_copy()?, SecretText::new(secret.expose_secret())))
            })
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn take_vault(
        &self,
        _: PeerKey,
        file: Zeroizing<Vec<u8>>,
        secret: SecretText,
    ) -> Result<(), PairingFailure> {
        // Checked already by the conversation (`check_moved`).
        let secret = SecretString::from(secret.expose().to_owned());
        // What it holds, for the user to tell it is theirs before it is
        // kept: someone who read the code first could give their own.
        let received =
            vault::describe_shared(&file, &secret).map_err(|_| PairingFailure::NotSaved)?;
        let mut slot = self.nearby.slot(self.id);
        let slot = slot.as_mut().ok_or(PairingFailure::Cancelled)?;
        slot.view.received = Some(ReceivedVault {
            logins: received.logins,
            servers: received.servers,
        });
        slot.pending = Some(PendingVault { file, secret });
        Ok(())
    }

    fn auto_sync(&self) -> bool {
        self.nearby.auto_on()
    }

    fn entry_sync(&self) -> Option<EntrySync> {
        if self.joining() {
            return None;
        }
        let paths = self.read(|vault| vault.paths().clone()).ok()?;
        Some(match vault_cloud(&paths) {
            Some(service) => EntrySync::Cloud { service },
            None => EntrySync::On {
                version: ENTRY_SYNC_VERSION,
            },
        })
    }
}

impl SyncStore for AppSide<'_> {
    fn losses(&self) -> Result<Told, PairingFailure> {
        self.nearby.tend_for_sync();
        self.nearby.told_losses()
    }

    fn hear_losses(&self, peer: PeerKey, told: &Told) -> Result<Heard, PairingFailure> {
        let me = self.me()?;
        let mut hearing = None;
        let changed = self.write_as(true, |vault| {
            let heard = self.nearby.here(me, vault).hear(vault, &peer, told)?;
            let changed = heard.changed;
            hearing = Some(heard);
            Ok(changed)
        });
        // Asked also when the vault couldn't be saved: the questions are
        // kept outside it, and none counts as new again.
        if let Some(hearing) = &hearing {
            self.nearby
                .heard_losses(hearing, matches!(changed, Ok(true)));
        }
        changed?;
        Ok(hearing.ok_or(PairingFailure::Broken)?.heard)
    }

    fn give_own_key(
        &self,
        peer: PeerKey,
        name: &str,
    ) -> Result<Option<SecretText>, PairingFailure> {
        let me = self.me()?;
        self.read(|vault| self.nearby.here(me, vault).give(vault, &peer, name))?
            .map_err(|_| PairingFailure::NotOwn)
    }

    fn take_own_key(
        &self,
        peer: PeerKey,
        told: &KeyTold,
        seed: &SecretText,
    ) -> Result<(), PairingFailure> {
        let me = self.me()?;
        self.write_as(true, |vault| {
            self.nearby.here(me, vault).take(vault, &peer, told, seed)?;
            Ok(true)
        })?;
        self.nearby.devices_changed();
        Ok(())
    }

    fn give_recovery_key(
        &self,
        peer: PeerKey,
        on: &str,
        id: &str,
    ) -> Result<Option<SecretText>, PairingFailure> {
        let me = self.me()?;
        let (state, _) = self.context()?;
        self.read(|vault| self.nearby.give_recovery(&state, vault, (me, peer), on, id))?
            .map_err(|_| PairingFailure::NotOwn)
    }

    fn take_recovery_key(
        &self,
        peer: PeerKey,
        told: &RecoveryTold,
        key: &SecretText,
    ) -> Result<(), PairingFailure> {
        let identity = self.nearby.identity().map_err(|_| PairingFailure::Broken)?;
        let seal = identity.derive_key(WAITING_LABEL);
        self.read(|vault| {
            let here = self.nearby.here(identity.public(), vault);
            here.take_recovery(vault, &peer, told, key, &seal)
        })?
        .map_err(|_| PairingFailure::NotSaved)?;
        self.nearby.devices_changed();
        Ok(())
    }

    fn sync_load(&self, peer: PeerKey) -> Result<SyncLocal, PairingFailure> {
        self.nearby.tend_for_sync();
        // Marked lost, or removed, since it was met.
        if !self.read(|vault| vault.is_own_device(&peer))? {
            return Err(PairingFailure::NotOwn);
        }
        let (state, _) = self.context()?;
        let identity = self.nearby.identity().map_err(|_| PairingFailure::Broken)?;
        let config = SshConfig::load(&state.paths.config).map_err(|_| PairingFailure::NotSaved)?;
        let known =
            KnownHosts::load(&state.paths.known_hosts).map_err(|_| PairingFailure::NotSaved)?;
        Ok(SyncLocal {
            config,
            known,
            devices: self.read(Vault::device_records)?,
            projects: self.read(Vault::project_records)?,
            contacts: self.read(Vault::contact_records)?,
            state: store::load(&self.nearby.data_dir, &peer),
            hasher: Hasher::new(identity.derive_key(BASE_LABEL)),
        })
    }

    fn sync_write(
        &self,
        peer: PeerKey,
        write: &SyncWrite,
        done: &mut Wrote,
    ) -> Result<(), PairingFailure> {
        let (state, _) = self.context()?;
        let written = write_files(&state, write, done).map_err(|error| {
            log::warn!("nearby: a sync was not saved: {error}");
            PairingFailure::NotSaved
        })?;
        // The watcher's word of these is no change of the user's.
        self.nearby.auto_wrote(written);
        // The other device's records, saved as one change.
        let (mut devices, mut projects) = (false, false);
        let me = self.me()?;
        let from = self
            .nearby
            .slot(self.id)
            .as_mut()
            .and_then(|slot| slot.view.peer.clone())
            .unwrap_or_default();
        self.write_as(write.auto, |vault| {
            let here = self.nearby.here(me, vault);
            devices = here.merge(vault, (&peer, &from), &write.devices)?.0;
            projects = vault.merge_projects(&write.projects)?;
            let contacts = vault.merge_contacts(&write.contacts)?;
            Ok(devices || projects || contacts)
        })?;
        if let Some(keys) = vault::told_keys(&write.devices, &peer) {
            self.nearby.heard_keys(&peer, &keys);
        }
        self.nearby.records_due(false);
        if devices {
            self.nearby.devices_changed();
        }
        if projects && let Some(app) = self.nearby.app.get() {
            let _ = app.emit(crate::commands::projects::CHANGED_EVENT, ());
        }
        Ok(())
    }

    fn sync_keep(&self, peer: PeerKey, state: &SyncState) -> Result<(), PairingFailure> {
        store::save(&self.nearby.data_dir, &peer, state).map_err(|_| PairingFailure::NotSaved)
    }

    fn sync_unasked(&self, unasked: &[(i64, u32)]) -> Result<(), PairingFailure> {
        store::save_unasked(&self.nearby.data_dir, unasked).map_err(|_| PairingFailure::NotSaved)
    }

    fn unasked(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        store::load_unasked(&self.nearby.data_dir).ok_or(PairingFailure::NotSaved)
    }

    fn sync_unattended(&self, unattended: &[(i64, u32)]) -> Result<(), PairingFailure> {
        store::save_unattended(&self.nearby.data_dir, unattended)
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn unattended(&self) -> Result<Vec<(i64, u32)>, PairingFailure> {
        store::load_unattended(&self.nearby.data_dir).ok_or(PairingFailure::NotSaved)
    }

    fn keep_record(&self, record: &SyncRecord, copy: Option<&[u8]>) -> bool {
        let Ok(identity) = self.nearby.identity() else {
            return false;
        };
        let key = identity.derive_key(sshkm_core::sync::history::HISTORY_LABEL);
        match sshkm_core::sync::history::keep(&self.nearby.data_dir, &key, record, copy) {
            Ok(()) => {
                if let Some(app) = self.nearby.app.get() {
                    let _ = app.emit(history::HISTORY_EVENT, ());
                }
                true
            }
            Err(error) => {
                log::warn!("nearby: a sync's record was not kept: {error}");
                false
            }
        }
    }

    fn undone_keys(&self, known: &KnownHosts) -> Vec<ServerKey> {
        sshkm_core::sync::history::settle_undone_keys(&self.nearby.data_dir, known)
    }

    fn vault_copy(&self, key: Option<&SecretString>) -> Result<Zeroizing<Vec<u8>>, PairingFailure> {
        self.read(|vault| vault.sync_copy_under(key))?
            .map_err(|_| PairingFailure::NotSaved)
    }

    fn vault_plan(
        &self,
        copy: &[u8],
        key: Option<&SecretString>,
        base: &VaultBase,
    ) -> Result<VaultPlan, PairingFailure> {
        let hasher = self.vault_hasher()?;
        let mut planned = None;
        // Changed: the file is read again first, as before any change.
        self.write(|vault| {
            vault.refresh()?;
            let peer = vault.open_sync_copy_under(copy, key)?;
            planned = Some((vault.plan_sync(&peer, base, &hasher), peer));
            Ok(false)
        })
        .map_err(|_| PairingFailure::Broken)?;
        let (plan, peer) = planned.ok_or(PairingFailure::Broken)?;
        if let Some(slot) = self.nearby.slot(self.id).as_mut() {
            slot.peer_vault = Some(Arc::new(peer));
        }
        Ok(plan)
    }

    fn vault_apply(
        &self,
        plan: &VaultPlan,
        choices: &VaultChoices,
        auto: bool,
    ) -> Result<VaultApplied, PairingFailure> {
        let hasher = self.vault_hasher()?;
        let peer = self
            .nearby
            .slot(self.id)
            .as_mut()
            .and_then(|slot| slot.peer_vault.clone())
            .ok_or(PairingFailure::Broken)?;
        // The vault as it was before the day's first sync deletions
        // outlives the rotation of backups.
        if conversation::sync::deletes(plan, choices) {
            let (state, _) = self.context()?;
            let database = self.read(|vault| vault.paths().database.clone())?;
            fsutil::keep_backup(&database, &state.backup_dir)
                .map_err(|_| PairingFailure::NotSaved)?;
        }
        let mut applied = VaultApplied::default();
        let changed = self.write_as(auto, |vault| {
            applied = vault.apply_sync(&peer, plan, &hasher, choices)?;
            // A version kept in history changes the vault too.
            Ok(applied.changed())
        })?;
        if changed && let Some(app) = self.nearby.app.get() {
            // The page reads the vault again, and the files of environments
            // that changed are written as after any change.
            let _ = app.emit(crate::vault_watcher::EVENT, ());
            let _ = app.emit(crate::commands::projects::CHANGED_EVENT, ());
            if let Some(files) = app.try_state::<Arc<crate::env_files::EnvFiles>>() {
                files.request();
            }
        }
        Ok(applied)
    }

    fn vault_items(&self, pairs: &Pairs, shared: &Hasher) -> Result<VaultItems, PairingFailure> {
        let hasher = self.vault_hasher()?;
        self.read(|vault| VaultItems {
            snapshots: vault.sync_items(pairs, &hasher),
            digests: digests(&vault.sync_items(pairs, shared)),
        })
    }
}

/// Writes the files a sync changed, each only if it is as the sync found
/// it: an edit made meanwhile is never overwritten. An automatic sync's
/// backups go in the rotation of automatic syncs'. Returns the revisions
/// of the files as they are after it.
fn write_files(state: &AppState, write: &SyncWrite, done: &mut Wrote) -> AppResult<Vec<String>> {
    let mut written = Vec::new();
    if let Some(config) = &write.config {
        let path = &state.paths.config;
        fsutil::ensure_revision(
            path,
            &SshConfig::load(path)?.revision(),
            &write.config_revision,
        )?;
        // The config as it was before the day's first sync deletions
        // outlives the rotation of backups.
        if write.deletes {
            fsutil::keep_backup(path, &state.backup_dir)?;
        }
        if write.auto {
            config.save_auto(path, &state.backup_dir)?;
        } else {
            config.save(path, &state.backup_dir)?;
        }
        written.push(config.revision());
        done.config = true;
    }
    if let Some(known) = &write.known {
        let path = &state.paths.known_hosts;
        let current = KnownHosts::load(path)?;
        fsutil::ensure_revision(path, &current.revision(), &write.known_revision)?;
        // No key comes in next to one, or a certificate authority, that
        // another file `ssh` reads trusts for the host.
        let mut known = known.clone();
        host_keys::drop_trusted_elsewhere(
            &mut known,
            &current,
            &items::trusted_elsewhere(&state.paths),
        );
        if known != current {
            if write.auto {
                known.save_auto(path, &state.backup_dir)?;
            } else {
                known.save(path, &state.backup_dir)?;
            }
        }
        written.push(known.revision());
        done.known = true;
    }
    Ok(written)
}

/// The IPv4 addresses a service was resolved to, on the local network.
fn addresses_of(service: &mdns_sd::ResolvedService) -> Vec<SocketAddr> {
    let subnets = local_subnets();
    let mut addresses: Vec<SocketAddr> = service
        .get_addresses_v4()
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), service.port))
        .filter(|address| on_local_network(address.ip(), &subnets))
        .collect();
    addresses.sort();
    addresses
}

/// The networks this computer has an address in: each address and the
/// length of its network's prefix, loopback ones left out.
fn local_subnets() -> Vec<(IpAddr, u8)> {
    if_addrs::get_if_addrs()
        .map(|interfaces| {
            interfaces
                .into_iter()
                .filter(|interface| !interface.is_loopback())
                .map(|interface| match interface.addr {
                    if_addrs::IfAddr::V4(addr) => (IpAddr::V4(addr.ip), addr.prefixlen),
                    if_addrs::IfAddr::V6(addr) => (IpAddr::V6(addr.ip), addr.prefixlen),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The mDNS daemon, started on first use.
fn mdns(inner: &mut Inner) -> AppResult<ServiceDaemon> {
    if let Some(daemon) = &inner.mdns {
        return Ok(daemon.clone());
    }
    let daemon = ServiceDaemon::new().map_err(mdns_error)?;
    inner.mdns = Some(daemon.clone());
    Ok(daemon)
}

#[allow(clippy::needless_pass_by_value, reason = "by value, to fit `map_err`")]
fn mdns_error(error: mdns_sd::Error) -> AppError {
    AppError::new(ErrorCode::Io, format!("local network discovery: {error}"))
}

#[allow(clippy::needless_pass_by_value, reason = "by value, to fit `map_err`")]
fn store_error(error: sshkm_os::Error) -> AppError {
    AppError::new(
        ErrorCode::Unsupported,
        format!("the system's credential store, where the device key is kept: {error}"),
    )
}

/// The computer's name, as the default device name.
fn default_name() -> String {
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let name = clean_name(host.strip_suffix(".local").unwrap_or(&host));
    if name.is_empty() {
        "SSH Key Manager".to_owned()
    } else {
        name
    }
}

/// Where the vault's file is, as far as who else may have it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub enum VaultFolder {
    /// In the app's own folder.
    Own,
    /// In a cloud service's, which the user's other computers may have.
    Cloud,
    /// In another one, which may be shared in a way the app can't tell.
    Elsewhere,
    /// In another one, and the user said that a lost device has it too.
    Shared,
}

impl VaultFolder {
    /// The file is this computer's alone: a new key in it stays here. In a
    /// shared folder it would go straight to a lost computer that has that.
    fn is_own(self) -> bool {
        matches!(self, Self::Own | Self::Elsewhere)
    }
}

/// The cloud service whose folder holds the vault at `paths`, if one does.
fn vault_cloud(paths: &vault::VaultPaths) -> Option<CloudService> {
    vault::cloud_service(paths, &CloudRoots::detect(home_dir().as_deref()))
}

/// The address this computer uses on the local network. Connecting a UDP
/// socket sends nothing; it only picks the route.
fn local_ip() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

fn random_hex() -> String {
    let mut bytes = [0; 6];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

#[cfg(test)]
mod tests {
    use sshkm_core::p2p::conversation::{Review, SyncSummary, VaultReview};

    use super::*;

    /// The side that reads the answers of conversation `id`, with no app
    /// behind it.
    fn side<'a>(
        nearby: &'a Nearby,
        id: u32,
        answers: Receiver<Answer>,
        cancelled: &'a AtomicBool,
    ) -> AppSide<'a> {
        AppSide {
            nearby,
            id,
            answers: Mutex::new(answers),
            cancelled,
            only_sync: false,
        }
    }

    fn at(nearby: &Nearby, id: u32, phase: PairingPhase) {
        nearby.slot(id).as_mut().unwrap().view.phase = phase;
    }

    const WAIT: Duration = Duration::from_millis(10);

    fn login() -> p2p::protocol::ItemSummary {
        p2p::protocol::ItemSummary::Password {
            title: "Router".into(),
            username: "admin".into(),
            url: String::new(),
            otp: false,
            host: None,
            server: None,
        }
    }

    fn pending(nearby: &Nearby) -> (usize, usize) {
        let pending = nearby.handshakes.lock().unwrap();
        (pending.ports[0], pending.ports[1])
    }

    /// A stand-in for others: connected to, each says nothing at all; the
    /// `n`-th comes from the address `from(n)`.
    fn silent_connections(
        n: usize,
        from: impl Fn(usize) -> IpAddr,
    ) -> (Arc<Nearby>, Vec<TcpStream>) {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        nearby.lock().identity = Some(Arc::new(Identity::generate().unwrap()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut clients = Vec::new();
        for index in 0..n {
            clients.push(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            let (stream, _) = listener.accept().unwrap();
            nearby.take_call(stream, from(index), false);
        }
        (nearby, clients)
    }

    /// Whether the other end hung up.
    fn closed(client: &mut TcpStream) -> bool {
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        std::io::Read::read(client, &mut [0; 1]).is_ok_and(|n| n == 0)
    }

    #[test]
    fn a_connection_that_says_nothing_holds_up_no_conversation() {
        let address =
            |index: usize| IpAddr::V4(Ipv4Addr::new(192, 168, 1, u8::try_from(index).unwrap()));
        let (nearby, mut clients) = silent_connections(MAX_HANDSHAKES + 2, address);
        thread::sleep(Duration::from_millis(200));
        // None of them took the slot: the user can start one.
        assert_eq!(nearby.status().pairing, None);
        assert!(nearby.claim(true, ConversationKind::Pair).is_ok());
        // Only so many wait for their first steps; the others were closed
        // at once.
        assert_eq!(pending(&nearby), (MAX_HANDSHAKES, 0));
        assert!(closed(clients.last_mut().unwrap()));
    }

    #[test]
    fn one_computer_cant_take_every_place_for_a_handshake() {
        let one = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 66));
        let (nearby, mut clients) = silent_connections(MAX_HANDSHAKES, |_| one);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(pending(&nearby), (MAX_HANDSHAKES_PER_ADDRESS, 0));
        assert!(closed(clients.last_mut().unwrap()));

        // Each port has places of its own, and a place is given back.
        let mut pending = Pending::default();
        let other = |n: u8| IpAddr::V4(Ipv4Addr::new(10, 0, 0, n));
        for n in 0..u8::try_from(MAX_HANDSHAKES).unwrap() {
            assert!(pending.take(Port::Visible, other(n)));
        }
        assert!(!pending.take(Port::Visible, other(99)));
        assert!(pending.take(Port::Own, other(99)));
        assert!(pending.take(Port::Invite, other(50)));
        pending.release(Port::Visible, other(0));
        assert!(pending.take(Port::Visible, other(99)));
        assert!(
            !pending.take(Port::Visible, other(99)),
            "two from that address"
        );
        assert_eq!(pending.addresses.get(&other(0)), None);
    }

    #[test]
    fn connections_from_beyond_the_local_network_are_closed_at_once() {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        nearby.lock().identity = Some(Arc::new(Identity::generate().unwrap()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for (from, taken) in [
            ("8.8.8.8:40000", false),
            ("127.0.0.1:40000", false),
            ("192.168.1.24:40000", true),
        ] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (stream, _) = listener.accept().unwrap();
            nearby.incoming(stream, from.parse().unwrap(), false);
            assert_eq!(pending(&nearby).0 == 1, taken, "{from}");
            if !taken {
                assert!(closed(&mut client), "{from}");
            }
        }
        // As the chats' port takes them.
        assert!(!from_local_network("203.0.113.9:1".parse().unwrap()));
        assert!(from_local_network("[fe80::1]:1".parse().unwrap()));
    }

    /// The answers of a handshake on a loopback connection: the side
    /// connected to runs [`handshake_within`] as `role` with `mixed`, then
    /// reads the other's first message; the other side runs `connect`, with
    /// the key of the first.
    fn first_steps<T: Send + 'static>(
        role: &Role,
        mixed: Mixed<'_>,
        connect: impl FnOnce(TcpStream, PeerKey) -> T + Send + 'static,
    ) -> (Result<Message, PairingFailure>, T, Duration) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let identity = Identity::generate().unwrap();
        let key = identity.public();
        let other = thread::spawn(move || connect(client, key));
        let started = Instant::now();
        let first = handshake_within(
            server,
            &identity,
            role,
            mixed,
            Duration::from_millis(300),
            |session| session.recv().map_err(broken),
        )
        .map(|(_, hello)| hello);
        let took = started.elapsed();
        (first, other.join().unwrap(), took)
    }

    #[test]
    fn a_handshake_ends_when_its_time_is_up_however_slowly_bytes_come() {
        // A frame of 65535 bytes announced, then a byte every 100 ms: each
        // read is quick, the whole never ends.
        let anyone = Role::Answers { only_sync: false };
        let (first, (), took) = first_steps(&anyone, Mixed::Nothing, |mut client, _| {
            for _ in 0..50 {
                if std::io::Write::write_all(&mut client, &[0xff]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        assert!(first.is_err());
        assert!(took < Duration::from_secs(2));

        // A peer that finishes the handshake and then says nothing: its
        // `Hello` falls under the same deadline.
        let (first, _session, took) = first_steps(&anyone, Mixed::Nothing, |client, _| {
            let session = p2p::connect(client, &Identity::generate().unwrap()).unwrap();
            thread::sleep(Duration::from_millis(800));
            session.remote()
        });
        assert!(first.is_err());
        assert!(took < Duration::from_millis(700));

        // One that says hello in time is through.
        let (first, (), _) = first_steps(&anyone, Mixed::Nothing, |client, _| {
            let mut session = p2p::connect(client, &Identity::generate().unwrap()).unwrap();
            session.send(&hello()).unwrap();
        });
        assert_eq!(first.unwrap(), hello());
    }

    fn hello() -> Message {
        Message::Hello {
            version: p2p::protocol::VERSION,
            name: "peer".into(),
            known: false,
            own: None,
            features: Vec::new(),
        }
    }

    /// The port the user's devices use takes only a handshake that mixes in
    /// a key from the vault: the current one, or an earlier one while a
    /// device is on it.
    #[test]
    fn the_own_devices_port_takes_only_their_handshake() {
        let kept = [OwnKey::from_seed(&[9; 32]), OwnKey::from_seed(&[7; 32])];
        let own = Role::Answers { only_sync: true };
        for key in kept.clone() {
            let (first, (), _) = first_steps(&own, Mixed::Own(&kept), move |client, peer| {
                let identity = Identity::generate().unwrap();
                let mut session = p2p::connect_own(client, &identity, &key, peer).unwrap();
                session.send(&hello()).unwrap();
            });
            assert_eq!(first.unwrap(), hello());
        }
        for stranger in [None, Some(OwnKey::from_seed(&[8; 32]))] {
            let (first, connected, _) =
                first_steps(&own, Mixed::Own(&kept), move |client, peer| {
                    let identity = Identity::generate().unwrap();
                    match stranger {
                        None => p2p::connect(client, &identity).is_ok(),
                        Some(other) => p2p::connect_own(client, &identity, &other, peer).is_ok(),
                    }
                });
            assert!(first.is_err() && !connected);
        }
    }

    /// The deadline holds for the first steps only: what follows on the
    /// own devices' port, such as a copy of the vault in a sync, takes as
    /// long as it needs after it.
    #[test]
    fn the_handshakes_deadline_ends_with_the_first_steps() {
        let key = OwnKey::from_seed(&[9; 32]);
        let kept = [key.clone()];
        let identity = Identity::generate().unwrap();
        let peer = identity.public();
        let copy = vec![7_u8; 3 * 1024 * 1024];
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let sent = copy.clone();
        let other = thread::spawn(move || {
            let me = Identity::generate().unwrap();
            let mut session = p2p::connect_own(client, &me, &key, peer).unwrap();
            session.send(&hello()).unwrap();
            // Past the deadline of the first steps.
            thread::sleep(Duration::from_millis(600));
            session.send_bytes(&sent, &mut |_, _| {}).unwrap();
            session.recv().unwrap()
        });
        let (mut session, first) = handshake_within(
            server,
            &identity,
            &Role::Answers { only_sync: true },
            Mixed::Own(&kept),
            Duration::from_millis(300),
            |session| session.recv().map_err(broken),
        )
        .unwrap();
        assert_eq!(first, hello());
        let received = session.recv_bytes(8 * 1024 * 1024, &mut |_, _| {}).unwrap();
        assert_eq!(*received, copy);
        session.send(&hello()).unwrap();
        assert_eq!(other.join().unwrap(), hello());
    }

    #[test]
    fn pairing_broken_off_too_often_hides_this_computer() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let visible = || Visible {
            until: OffsetDateTime::now_utc() + VISIBLE_FOR,
            port: 1,
            join: false,
            fullname: String::new(),
            stop: Arc::new(AtomicBool::new(false)),
        };
        nearby.lock().visible = Some(visible());
        for _ in 1..MAX_BROKEN_OFF {
            nearby.broke_off();
        }
        assert!(nearby.status().visible_until.is_some());
        assert!(!nearby.status().hidden_after_attempts);
        nearby.broke_off();
        let status = nearby.status();
        assert_eq!(status.visible_until, None);
        assert!(status.hidden_after_attempts);
    }

    #[test]
    fn closing_a_finished_send_ends_it() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let finished = [
            PairingPhase::Sent { item: login() },
            PairingPhase::Received {
                item: login(),
                name: "Router".into(),
                keys_differ: false,
                left_out: Vec::new(),
            },
        ];
        for phase in finished {
            let (id, _answers, cancelled) = nearby.claim(true, ConversationKind::Pair).unwrap();
            at(&nearby, id, phase);
            // It no longer holds the slot: another device may connect.
            assert!(!nearby.lock().pairing.as_ref().unwrap().active());
            nearby.close(id);
            assert_eq!(nearby.status().pairing, None);
            assert!(!cancelled.load(Ordering::SeqCst));
        }
        // And the next one can start.
        assert!(nearby.claim(true, ConversationKind::Pair).is_ok());
    }

    #[test]
    fn cancelling_while_connecting_ends_at_once() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (id, answers, cancelled) = nearby.claim(true, ConversationKind::Pair).unwrap();
        nearby.close(id);
        assert!(cancelled.load(Ordering::SeqCst));
        assert_eq!(
            nearby.status().pairing.map(|pairing| pairing.phase),
            Some(PairingPhase::Failed {
                reason: PairingFailure::Cancelled
            })
        );
        // The thread hears no more answers.
        let side = side(&nearby, id, answers, &cancelled);
        assert_eq!(side.answer(WAIT), Err(PairingFailure::Cancelled));
        // Closing it again lets it go.
        nearby.close(id);
        assert_eq!(nearby.status().pairing, None);
    }

    #[test]
    fn a_cancel_before_the_socket_stops_the_conversation() {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (id, answers, cancelled) = nearby.claim(true, ConversationKind::Pair).unwrap();
        nearby.close(id);
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut other, _) = listener.accept().unwrap();
        let identity = Identity::generate().unwrap();
        nearby.run(
            id,
            stream,
            &identity,
            &Role::Connects(Goal::Pair),
            answers,
            &cancelled,
        );
        assert_eq!(
            nearby.status().pairing.map(|pairing| pairing.phase),
            Some(PairingPhase::Failed {
                reason: PairingFailure::Cancelled
            })
        );
        // Nothing was said to the other side: it only sees the hang-up.
        other
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(std::io::Read::read(&mut other, &mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn only_the_app_confirms_adding_a_device() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (id, answers, cancelled) = nearby.claim(true, ConversationKind::Device).unwrap();
        let side = side(&nearby, id, answers, &cancelled);
        at(
            &nearby,
            id,
            PairingPhase::Compare {
                code: "123456".into(),
            },
        );
        // "Codes match", clicked twice before the step changed.
        nearby.answer(id, true).unwrap();
        nearby.answer(id, true).unwrap();
        assert_eq!(side.answer(WAIT), Ok(Some(true)));

        at(&nearby, id, PairingPhase::Authorize { vault: true });
        // The second click is dropped, and a yes now is not taken at all.
        nearby.answer(id, true).unwrap();
        assert_eq!(side.authorized(WAIT), Ok(false));
        assert_eq!(side.authorized(WAIT), Ok(false));
        // Decisions don't fit this step either.
        nearby.decide(id, SyncDecisions::default()).unwrap();
        assert_eq!(side.authorized(WAIT), Ok(false));
        // What `authorize` says after its check does.
        nearby.tell(id, Said::Authorized).unwrap();
        assert_eq!(side.authorized(WAIT), Ok(true));
    }

    #[test]
    fn an_answer_counts_only_for_the_step_it_was_given_at() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (id, answers, cancelled) = nearby.claim(true, ConversationKind::Sync).unwrap();
        let side = side(&nearby, id, answers, &cancelled);
        // Nothing asked yet: nothing taken.
        nearby.answer(id, true).unwrap();
        assert_eq!(side.answer(WAIT), Ok(None));

        at(
            &nearby,
            id,
            PairingPhase::Compare {
                code: "123456".into(),
            },
        );
        nearby.answer(id, false).unwrap();
        at(
            &nearby,
            id,
            PairingPhase::Compare {
                code: "654321".into(),
            },
        );
        assert_eq!(side.answer(WAIT), Ok(None), "given at another step");

        let review = Review::default();
        at(&nearby, id, PairingPhase::Decide { review });
        nearby.answer(id, false).unwrap();
        nearby.tell(id, Said::Authorized).unwrap();
        assert_eq!(side.decisions(WAIT), Ok(None));
        let decisions = SyncDecisions {
            delete: true,
            ..SyncDecisions::default()
        };
        nearby.decide(id, decisions.clone()).unwrap();
        assert_eq!(side.decisions(WAIT), Ok(Some(decisions)));
    }

    #[test]
    fn a_value_is_shown_only_from_the_review_and_not_without_end() {
        use sshkm_core::vault::VaultPaths;
        use sshkm_core::vault::sync::{ItemKind, Party, VaultConflict};
        let dir = tempfile::tempdir().unwrap();
        let (vault, _) = Vault::create(
            &VaultPaths::new(dir.path().join("vault.kdbx")),
            &SecretString::from("master"),
        )
        .unwrap();
        let copy = vault.open_sync_copy(&vault.sync_copy().unwrap()).unwrap();
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (id, _answers, _cancelled) = nearby.claim(true, ConversationKind::Sync).unwrap();
        nearby.slot(id).as_mut().unwrap().peer_vault = Some(Arc::new(copy));
        // While nothing is under review, nothing is shown.
        assert!(nearby.shown_from(id, "mail", "s:Password").is_err());
        let review = Review {
            vault: VaultReview {
                conflicts: vec![VaultConflict {
                    id: "mail".into(),
                    kind: ItemKind::Login,
                    label: "Mail".into(),
                    here: Party::Changed,
                    there: Party::Changed,
                    fields: vec!["s:Password".into(), "s:TOTP Seed".into()],
                    risky: Vec::new(),
                    to_bin: false,
                }],
                ..VaultReview::default()
            },
            ..Review::default()
        };
        at(&nearby, id, PairingPhase::Decide { review });
        assert!(nearby.shown_from(id, "other", "s:Password").is_err());
        assert!(nearby.shown_from(id, "mail", "s:Notes").is_err());
        assert!(nearby.shown_from(id, "mail", "s:TOTP Seed").is_err());
        // The item's label names it in the dialog past the free secrets.
        assert_eq!(
            nearby.shown_from(id, "mail", "s:Password").unwrap().1,
            "Mail"
        );
        for _ in 1..MAX_VALUES_SHOWN {
            assert!(nearby.shown_from(id, "mail", "s:Password").is_ok());
        }
        assert!(
            nearby.shown_from(id, "mail", "s:Password").is_err(),
            "no more in this sync"
        );
        // The copy goes when the vault locks.
        nearby.forget_peer_vault();
        assert!(nearby.slot(id).as_mut().unwrap().peer_vault.is_none());
    }

    #[test]
    fn instance_names_are_random_hex() {
        let (a, b) = (random_hex(), random_hex());
        assert_eq!(a.len(), 12);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    /// Announces a service the way [`Nearby::announce`] does and finds it
    /// the way looking does. Needs multicast on a network interface:
    /// `cargo test -p sshkm-app -- --ignored announces`.
    #[test]
    #[ignore = "uses the local network"]
    fn announces_and_finds_itself() {
        let daemon = ServiceDaemon::new().unwrap();
        let instance = random_hex();
        let properties = [("v", "1"), ("name", "Test device")];
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            &instance,
            &format!("{instance}.local."),
            (),
            41_234,
            &properties[..],
        )
        .unwrap()
        .enable_addr_auto();
        let fullname = info.get_fullname().to_owned();
        let events = daemon.browse(SERVICE_TYPE).unwrap();
        daemon.register(info).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(ServiceEvent::ServiceResolved(service)) =
                events.recv_timeout(Duration::from_secs(1))
                && service.fullname == fullname
            {
                assert_eq!(service.get_property_val_str("name"), Some("Test device"));
                assert_eq!(service.port, 41_234);
                assert!(!service.get_addresses_v4().is_empty());
                let _ = daemon.shutdown();
                return;
            }
        }
        panic!("the announcement was not found");
    }

    #[test]
    fn a_vault_that_came_says_what_it_holds_and_goes_unless_kept() {
        use sshkm_core::p2p::protocol::SecretText;
        use sshkm_core::vault::{EntryInput, VaultPaths};
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, _) = Vault::create(
            &VaultPaths::new(dir.path().join("vault.kdbx")),
            &SecretString::from("master"),
        )
        .unwrap();
        for title in ["Mail", "Bank"] {
            vault
                .add_entry(&EntryInput {
                    title: title.into(),
                    ..EntryInput::default()
                })
                .unwrap();
        }
        vault.save(&dir.path().join("backups")).unwrap();
        let file = vault.saved_bytes().unwrap();
        let secret = SecretText::new(vault.share_secret().expose_secret().to_owned());

        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (id, answers, cancelled) = nearby.claim(false, ConversationKind::Device).unwrap();
        let side = side(&nearby, id, answers, &cancelled);
        let peer = Identity::generate().unwrap().public();
        side.take_vault(peer, file, secret).unwrap();
        at(&nearby, id, PairingPhase::SetMaster);
        let pairing = nearby.status().pairing.unwrap();
        assert_eq!(
            pairing.received,
            Some(ReceivedVault {
                logins: 2,
                servers: 0
            })
        );
        // "This isn't my vault": closing drops it, as it was only in memory.
        nearby.close(id);
        assert!(nearby.status().pairing.is_none());
        assert!(nearby.lock().pairing.is_none());
    }

    #[test]
    fn a_first_sync_is_tried_again_only_after_a_failure_that_can_pass() {
        let failed = |reason| PairingPhase::Failed { reason };
        assert_eq!(
            Tried::after(&PairingPhase::Synced {
                summary: SyncSummary::default()
            }),
            Tried::Synced
        );
        for reason in [
            PairingFailure::Unreachable,
            PairingFailure::Broken,
            PairingFailure::TimedOut,
        ] {
            assert_eq!(Tried::after(&failed(reason)), Tried::Again, "{reason:?}");
        }
        // Cancelled, declined or refused: no new try, nor a dialog back.
        for reason in [
            PairingFailure::Cancelled,
            PairingFailure::Declined,
            PairingFailure::PeerDeclined,
            PairingFailure::PeerLeft,
            PairingFailure::NotOwn,
            PairingFailure::OtherVault,
            PairingFailure::VaultLocked,
            PairingFailure::Version,
            PairingFailure::Unsupported,
            PairingFailure::PeerUnsupported,
        ] {
            assert_eq!(Tried::after(&failed(reason)), Tried::Stop, "{reason:?}");
        }
    }

    fn synced() -> PairingPhase {
        PairingPhase::Synced {
            summary: SyncSummary::default(),
        }
    }

    fn a_peer() -> PeerKey {
        Identity::generate().unwrap().public()
    }

    #[test]
    fn a_conversation_the_user_starts_waits_for_an_automatic_sync_to_end() {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        let (auto, _answers, _cancelled) = nearby.claim_auto(a_peer()).unwrap();
        let waits = {
            let nearby = Arc::clone(&nearby);
            thread::spawn(move || {
                nearby
                    .claim(true, ConversationKind::Sync)
                    .map(|(id, ..)| id)
            })
        };
        // It waits, and no other automatic sync starts meanwhile.
        while nearby.lock().waiting == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!waits.is_finished());
        nearby.finish(auto, synced());
        assert!(nearby.claim_auto(a_peer()).is_err());
        let id = waits.join().unwrap().unwrap();
        let inner = nearby.lock();
        let slot = inner.pairing.as_ref().unwrap();
        assert_eq!(
            (slot.view.id, slot.view.auto, inner.waiting),
            (id, false, 0)
        );
    }

    #[test]
    fn an_undo_waits_for_an_automatic_sync_to_end() {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        let (auto, _answers, _cancelled) = nearby.claim_auto(a_peer()).unwrap();
        let held = {
            let nearby = Arc::clone(&nearby);
            thread::spawn(move || nearby.hold(Busy::Undo).is_ok())
        };
        while nearby.lock().waiting == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        nearby.finish(auto, synced());
        assert!(held.join().unwrap());
        // The hold is dropped with its thread: none is left.
        assert!(nearby.lock().busy.is_none());
    }

    #[test]
    fn an_automatic_sync_never_takes_the_slot_from_what_the_user_looks_at() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        // A sync by hand, its summary still open.
        let (id, _answers, _cancelled) = nearby.claim(true, ConversationKind::Sync).unwrap();
        assert!(nearby.claim_auto(a_peer()).is_err());
        nearby.finish(id, synced());
        assert!(nearby.claim_auto(a_peer()).is_err());
        nearby.close(id);
        let (auto, _answers, _cancelled) = nearby.claim_auto(a_peer()).unwrap();
        // One going on holds off another, and one over doesn't.
        assert!(nearby.claim_auto(a_peer()).is_err());
        nearby.finish(auto, synced());
        // A sync another device started ends in a word only: once over, it
        // holds nothing off.
        let (theirs, _answers, _cancelled) = nearby.claim(false, ConversationKind::Sync).unwrap();
        nearby.finish(theirs, synced());
        assert!(nearby.claim_auto(a_peer()).is_ok());
    }

    #[test]
    fn an_automatic_sync_says_so_and_names_its_device_from_the_start() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let peer = a_peer();
        let (id, _answers, _cancelled) = nearby.claim_auto(peer).unwrap();
        let pairing = nearby.status().pairing.unwrap();
        assert_eq!(
            (pairing.id, pairing.auto, pairing.outgoing, pairing.kind),
            (id, true, true, ConversationKind::Sync)
        );
        assert_eq!(nearby.slot(id).as_mut().unwrap().peer_key, Some(peer));
    }

    #[test]
    fn an_automatic_syncs_hello_says_so() {
        let hello = |intent, auto| Message::Hello {
            version: p2p::protocol::VERSION,
            name: "iMac".into(),
            known: true,
            own: Some(p2p::protocol::Own {
                intent,
                vault: p2p::protocol::VaultState::Locked,
                entries: None,
                auto,
            }),
            features: Vec::new(),
        };
        assert!(says_auto(&hello(Some(Intent::Sync), true)));
        assert!(!says_auto(&hello(Some(Intent::Sync), false)));
        assert!(!says_auto(&hello(None, true)));
    }

    /// Two of the user's devices, as their vaults make them: each with its
    /// identity, the key the user's devices share, and the other as one of
    /// the user's.
    fn two_devices() -> (Arc<Nearby>, Arc<Nearby>) {
        let keys = vec![OwnKey::from_seed(&[5; 32])];
        let device = || {
            let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
            let identity = Arc::new(Identity::generate().unwrap());
            nearby.lock().identity = Some(Arc::clone(&identity));
            (nearby, identity.public())
        };
        let ((a, a_key), (b, b_key)) = (device(), device());
        *a.test_own.lock().unwrap() = Some((keys.clone(), vec![b_key]));
        *b.test_own.lock().unwrap() = Some((keys, vec![a_key]));
        (a, b)
    }

    /// `other` as `from` meets it, under the key it has from its vault.
    fn meets(from: &Nearby, other: &Nearby) -> Meets {
        Meets {
            peer: other.identity().unwrap().public(),
            under: from.own_keys().swap_remove(0),
        }
    }

    /// An automatic sync `dialler` starts with `answerer`, as far as either
    /// gets without a vault: the dialler connects and runs its handshake as
    /// an automatic sync does, the answerer takes the connection on the
    /// port the user's devices reach it on; then the dialler says its
    /// `Hello`. The dialler's session, if its handshake went through.
    fn auto_call(
        answerer: &Arc<Nearby>,
        dialler: &Arc<Nearby>,
    ) -> Result<Session<TcpStream>, PairingFailure> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        answerer.take_call(accepted, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), true);
        let identity = dialler.identity().unwrap();
        let goal = Goal::AutoSync(meets(dialler, answerer));
        let mut session = handshake(stream, &identity, &Role::Connects(goal))?;
        session
            .send(&Message::Hello {
                version: p2p::protocol::VERSION,
                name: "MacBook".into(),
                known: true,
                own: Some(p2p::protocol::Own {
                    intent: Some(Intent::Sync),
                    vault: p2p::protocol::VaultState::Locked,
                    entries: None,
                    auto: true,
                }),
                features: p2p::protocol::features(),
            })
            .map_err(broken)?;
        Ok(session)
    }

    /// The automatic sync in `nearby`'s slot, once one comes: with whom,
    /// which the slot says only a moment after it is taken.
    fn auto_in_slot(nearby: &Nearby) -> Option<PeerKey> {
        // Long enough for a slow machine; one second wasn't on Windows CI.
        let until = Instant::now() + Duration::from_secs(20);
        while Instant::now() < until {
            let inner = nearby.lock();
            let slot = inner.pairing.as_ref().filter(|slot| slot.view.auto);
            if let Some(peer) = slot.and_then(|slot| slot.peer_key) {
                return Some(peer);
            }
            drop(inner);
            thread::sleep(Duration::from_millis(5));
        }
        None
    }

    /// The dialler's side of an automatic sync mixes the vault's key into
    /// its handshake, as the user's devices' port asks: the other device
    /// takes it, as an automatic sync from this one.
    #[test]
    fn an_automatic_sync_reaches_the_other_devices_own_port() {
        let (answerer, dialler) = two_devices();
        let _session = auto_call(&answerer, &dialler).unwrap();
        let from = dialler.identity().unwrap().public();
        assert_eq!(auto_in_slot(&answerer), Some(from));
        assert!(!answerer.lock().pairing.as_ref().unwrap().view.outgoing);
    }

    /// Hung up on before anything is said: the side that connected takes
    /// the other for busy, in another conversation, not for broken.
    #[test]
    fn a_device_in_another_conversation_hangs_up_as_busy() {
        let (answerer, dialler) = two_devices();
        let (_id, _answers, _cancelled) = answerer.claim(true, ConversationKind::Sync).unwrap();
        let end = auto_call(&answerer, &dialler).map(|_| ());
        assert_eq!(end, Err(PairingFailure::PeerLeft));
    }

    #[test]
    fn an_automatic_dial_hung_up_on_is_busy_however_the_hang_up_shows() {
        let io = |kind| sshkm_core::Error::Io {
            context: "connection to another device".into(),
            source: std::io::Error::from(kind),
        };
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::InvalidInput,
            ErrorKind::NotConnected,
        ] {
            assert_eq!(hung_up(io(kind)), PairingFailure::PeerLeft, "{kind:?}");
        }
        assert_eq!(hung_up(io(ErrorKind::TimedOut)), PairingFailure::TimedOut);
        assert_eq!(hung_up(io(ErrorKind::WouldBlock)), PairingFailure::TimedOut);
        let garbage = sshkm_core::Error::Parse("secure channel: decrypt error".into());
        assert_eq!(hung_up(garbage), PairingFailure::Broken);
    }

    /// A hang-up before the handshake may be a vault key that differs as
    /// well as a device that is busy: a sync by hand says the connection
    /// broke, as it did before automatic syncs.
    #[test]
    fn a_sync_by_hand_hung_up_on_before_the_handshake_broke() {
        let (answerer, dialler) = two_devices();
        let (_id, _answers, _cancelled) = answerer.claim(true, ConversationKind::Sync).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        answerer.take_call(accepted, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), true);
        let identity = dialler.identity().unwrap();
        let goal = Goal::Sync(meets(&dialler, &answerer));
        let end = handshake(stream, &identity, &Role::Connects(goal)).map(|_| ());
        assert_eq!(end, Err(PairingFailure::Broken));
    }

    /// An automatic sync another device starts takes the slot no more than
    /// one started here: not from a sync by hand still open, nor while
    /// what the user started waits, nor while a QR code or visibility is
    /// on. It is hung up on, which that device takes for busy.
    #[test]
    fn an_automatic_sync_from_another_device_never_takes_the_slot_from_the_user() {
        let hung_up = |answerer: &Arc<Nearby>, dialler: &Arc<Nearby>| {
            let mut session = auto_call(answerer, dialler).unwrap();
            session.recv().map_err(broken) == Err(PairingFailure::PeerLeft)
        };
        let (answerer, dialler) = two_devices();
        // A sync by hand, over, its summary still open.
        let (id, _answers, _cancelled) = answerer.claim(true, ConversationKind::Sync).unwrap();
        answerer.finish(id, synced());
        assert!(hung_up(&answerer, &dialler));
        assert_eq!(answerer.lock().pairing.as_ref().unwrap().view.id, id);
        answerer.close(id);
        // What the user started waits for an automatic sync to end.
        answerer.lock().waiting = 1;
        assert!(hung_up(&answerer, &dialler));
        answerer.lock().waiting = 0;
        // A QR code for a phone, then visibility.
        answerer.lock().invite = Some(invite::Invited::showing());
        assert!(hung_up(&answerer, &dialler));
        assert!(answerer.claim_auto(a_peer()).is_err());
        answerer.lock().invite = None;
        answerer.lock().visible = Some(Visible {
            until: OffsetDateTime::now_utc() + VISIBLE_FOR,
            port: 0,
            join: false,
            fullname: String::new(),
            stop: Arc::default(),
        });
        assert!(hung_up(&answerer, &dialler));
        assert!(answerer.claim_auto(a_peer()).is_err());
        answerer.lock().visible = None;
        assert!(answerer.lock().pairing.is_none());
        // With none of it, it is taken.
        let _session = auto_call(&answerer, &dialler).unwrap();
        assert!(auto_in_slot(&answerer).is_some());
    }

    /// What the user starts waits its time for an automatic sync, then
    /// stops it as a cancel would, at its next step on the connection, and
    /// goes on; one that doesn't stop fails as busy.
    #[test]
    fn a_user_action_that_waited_its_time_stops_the_automatic_sync() {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        let (auto, _answers, cancelled) = nearby.claim_auto(a_peer()).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut other = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        nearby.slot(auto).as_mut().unwrap().socket = Some(socket);
        // The conversation, ending when its connection is hung up.
        let talking = {
            let nearby = Arc::clone(&nearby);
            thread::spawn(move || {
                let _ = std::io::Read::read(&mut other, &mut [0; 1]);
                nearby.finish(
                    auto,
                    PairingPhase::Failed {
                        reason: PairingFailure::Cancelled,
                    },
                );
            })
        };
        let waited = nearby
            .after_auto_within(Duration::from_millis(100), Duration::from_secs(2))
            .map(|inner| inner.waiting);
        assert_eq!(waited.ok(), Some(0));
        assert!(cancelled.load(Ordering::SeqCst));
        talking.join().unwrap();

        // One that never ends.
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (_auto, _answers, _cancelled) = nearby.claim_auto(a_peer()).unwrap();
        let failed = nearby
            .after_auto_within(Duration::from_millis(50), Duration::from_millis(100))
            .map(|_| ());
        assert_eq!(failed.map_err(|error| error.code()), Err(ErrorCode::Busy));
        assert_eq!(nearby.lock().waiting, 0);
    }

    #[test]
    fn a_first_sync_ends_as_its_own_slot_did() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (id, _answers, _cancelled) = nearby.claim(true, ConversationKind::Sync).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        at(
            &nearby,
            id,
            PairingPhase::Failed {
                reason: PairingFailure::Unreachable,
            },
        );
        assert_eq!(nearby.first_sync_ended(id, until), Tried::Again);
        at(
            &nearby,
            id,
            PairingPhase::Failed {
                reason: PairingFailure::Cancelled,
            },
        );
        assert_eq!(nearby.first_sync_ended(id, until), Tried::Stop);
        at(
            &nearby,
            id,
            PairingPhase::Synced {
                summary: SyncSummary::default(),
            },
        );
        assert_eq!(nearby.first_sync_ended(id, until), Tried::Synced);
        // Another conversation's slot is not this sync's: stop.
        assert_eq!(nearby.first_sync_ended(id + 1, until), Tried::Stop);
        // Still going when the time is up: stop (it goes on by itself).
        at(&nearby, id, PairingPhase::Connecting);
        assert_eq!(nearby.first_sync_ended(id, Instant::now()), Tried::Stop);
    }

    #[test]
    fn closing_the_first_sync_stops_looking_for_the_phone() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let phone = Identity::generate().unwrap().public();
        let (id, _answers, _cancelled) = nearby.claim(true, ConversationKind::Sync).unwrap();
        let first = |sync| FirstSync {
            key: phone,
            name: "Galaxy A56".into(),
            sync,
        };
        // Closing another conversation leaves it looking.
        nearby.lock().first_sync = Some(first(Some(id + 1)));
        at(
            &nearby,
            id,
            PairingPhase::Failed {
                reason: PairingFailure::Unreachable,
            },
        );
        nearby.close(id);
        assert_eq!(nearby.status().first_sync.as_deref(), Some("Galaxy A56"));
        // Closing the first sync's dialog, going on or ended, stops it.
        let (id, _answers, _cancelled) = nearby.claim(true, ConversationKind::Sync).unwrap();
        nearby.lock().first_sync = Some(first(Some(id)));
        nearby.close(id);
        assert_eq!(nearby.status().first_sync, None);
        assert_eq!(
            nearby.first_sync_ended(id, Instant::now() + Duration::from_secs(5)),
            Tried::Stop
        );
    }

    #[test]
    fn a_computer_given_the_vault_by_a_phone_says_it_looks_for_it() {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        let phone = Identity::generate().unwrap().public();
        nearby.first_sync_with(phone, "Galaxy A56".into());
        assert_eq!(nearby.status().first_sync.as_deref(), Some("Galaxy A56"));
        // Stopped (or done): it says so no more, and the watcher ends.
        nearby.lock().first_sync = None;
        assert_eq!(nearby.status().first_sync, None);
    }

    #[test]
    fn a_join_slot_says_there_is_no_vault_only_while_there_is_none() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let (id, answers, cancelled) = nearby
            .claim_with(false, ConversationKind::Device, true, true, || true)
            .unwrap();
        assert!(nearby.lock().pairing.as_ref().unwrap().joining);
        let side = side(&nearby, id, answers, &cancelled);
        assert!(matches!(side.vault(), Some(VaultHere::Missing)));
        // One appeared: the phone hears of it, and sends no vault.
        *nearby.test_vault.lock().unwrap() = Some((false, true));
        assert!(matches!(side.vault(), Some(VaultHere::Locked)));
    }
}
