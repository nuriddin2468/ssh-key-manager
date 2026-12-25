//! Syncing with the user's computers (`docs/phone-sync.md`): the same
//! conversation computers have, with the phone as one more own device.
//!
//! - **Finding them.** The app browses `_sshkm-own._tcp` with Android's
//!   `NsdManager` and hands each service here ([`PhoneDevice::recognize`]):
//!   only the user's devices are recognised, by their presence names, and
//!   only addresses on the local network kept.
//! - **Being found.** While the app's Devices screen is open, the phone
//!   listens ([`PhoneDevice::listen`]) and the app announces it under its
//!   presence name for the current ten minutes, and under one more for each
//!   earlier key one of the user's devices is still on
//!   ([`PhoneDevice::presence_names`]). On that port only a sync is taken,
//!   only from one of the user's devices: the handshake needs a key own
//!   devices share, and anyone else fails it before the phone says anything.
//! - **The sync.** When the phone connects, its user decides on what needs
//!   them ([`SyncUi::decide`]); when a computer connects, the computer's
//!   user decides and the phone puts off its own risky changes and mass
//!   deletions, as a computer does.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sshkm_core::p2p::conversation::losses::came_through;
use sshkm_core::p2p::conversation::{
    IO_TIMEOUT, PairingFailure, PairingPhase, Purpose, Review, SyncDecisions, SyncSummary,
    VaultOff, conversation, conversation_after, says_auto, store,
};
use sshkm_core::p2p::deadline::Deadline;
use sshkm_core::p2p::net::on_local_network;
use sshkm_core::p2p::own::{OwnKey, window};
use sshkm_core::p2p::{PeerKey, Session, accept_own, connect_own};
use sshkm_core::vault::sync::{ChangeOp, ItemKind, Party, PeerVault, VaultChange, VaultConflict};
use sshkm_core::vault::{DeviceKind, envs::files::CloudService};
use sshkm_core::{ErrorCode, ExposeSecret};

use super::auto::{AutoNote, DeviceWaits};
use super::lost::not_one_of_them;
use super::side::PhoneSide;
use super::{Failure, KeyNote, LocalNetwork, PhoneDevice, failed};
use crate::CoreError;
use crate::vault::lock;

/// How long the phone tries each address of one of the user's devices.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// How long a connection has for its first steps (the handshake and, on the
/// side connected to, the other's `Hello`), however slowly its bytes come.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most connections in their first steps at once on the phone's port, and
/// from one address.
const MAX_HANDSHAKES: usize = 4;
const MAX_HANDSHAKES_PER_ADDRESS: usize = 2;
/// What the record of the user's devices says, as computers announce it.
const OWN_VERSION: &str = "2";
/// Most values the user may see in one sync's review, both sides' counted.
const MAX_VALUES_SHOWN: u32 = 200;

/// What [`PhoneDevice::retire`] did with an old key's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Retirement {
    /// It went.
    Retired,
    /// There is none to retire: gone already, or not a phone's.
    NotNeeded,
    /// Not yet: this phone isn't one of the user's devices with its new key.
    NotYet,
}

/// One of the user's devices, as the phone lists them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MyDevice {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    /// It is this phone.
    pub this: bool,
    pub phone: bool,
    /// When this phone last synced with it: RFC 3339, UTC.
    pub last_sync: Option<String>,
    /// The device a sync made it one of the user's through, by its name then.
    pub learned_from: Option<String>,
    /// What the last sync with it left for this phone's user: changes put
    /// off and conflicts, for a sync by hand to review.
    #[uniffi(default = None)]
    pub waits: Option<DeviceWaits>,
    /// What automatic syncs with it say, while they are on here.
    #[uniffi(default = None)]
    pub auto: Option<AutoNote>,
    /// A sync brought it from a device marked lost since, and the user
    /// didn't say that it is theirs ([`PhoneDevice::are_mine`]).
    #[uniffi(default = false)]
    pub through_lost: bool,
    /// Why it isn't on the key the user's devices share since one was
    /// marked lost.
    #[uniffi(default = None)]
    pub key_note: Option<KeyNote>,
}

/// What a sync is for: the user's, or an automatic one nobody started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Goal {
    ByHand,
    Auto,
}

/// A service `NsdManager` found and resolved.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FoundService {
    /// Its instance name.
    pub name: String,
    pub addresses: Vec<String>,
    pub port: u16,
    /// `v` in its record.
    pub version: Option<String>,
}

/// One of the user's devices found on the network.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FoundDevice {
    pub key: String,
    /// `ip:port`, on the local network.
    pub addresses: Vec<String>,
    /// The key it is announced under, by the name the user's devices call
    /// it: the latest of those this phone has.
    #[uniffi(default = None)]
    pub under: Option<String>,
}

/// What an item of the vault is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VaultItemKind {
    Login,
    Environment,
    Shared,
    Folder,
}

/// A host both changed, differently, or one deleted and the other changed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostConflict {
    pub host: String,
    pub deleted_here: bool,
    pub deleted_there: bool,
}

/// A host the sync would give a directive that runs a program or reaches
/// beyond it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RiskyHost {
    pub host: String,
    /// `ProxyCommand nc %h %p`
    pub lines: Vec<String>,
}

/// An item of the vault both changed, differently, or one deleted and the
/// other changed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultItemConflict {
    pub id: String,
    pub kind: VaultItemKind,
    /// Its title, an environment as `Shop · backend · prod`.
    pub label: String,
    pub deleted_here: bool,
    pub deleted_there: bool,
    /// The fields that differ.
    pub fields: Vec<ConflictField>,
    /// Taking the computer's version moves it to the recycle bin.
    pub to_bin: bool,
}

/// A field of a conflict.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConflictField {
    /// What [`PhoneDevice::sync_value`] takes: `s:Password`, an
    /// environment's `s:env.URL`.
    pub id: String,
    /// Its name for people: `Password`, `URL`.
    pub label: String,
    /// The user may ask to see its values.
    pub may_show: bool,
}

/// An item of the vault the sync would change here.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultItem {
    pub id: String,
    pub kind: VaultItemKind,
    pub label: String,
    /// It was in the recycle bin here.
    pub from_bin: bool,
    /// Variables it adds or changes that make programs load code.
    pub risky: Vec<String>,
}

/// What this user decides on before the sync goes on: sections only when
/// they have something.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncReview {
    pub host_conflicts: Vec<HostConflict>,
    pub risky_hosts: Vec<RiskyHost>,
    /// Hosts the computer deleted, when deletions pass the day's limit.
    pub host_deletions: Vec<String>,
    pub vault_conflicts: Vec<VaultItemConflict>,
    pub risky_vault: Vec<VaultItem>,
    pub vault_deletions: Vec<VaultItem>,
}

/// The user's choices on a [`SyncReview`]; what is in no list waits for the
/// next sync.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct SyncChoices {
    /// Host conflicts where this phone's version stays.
    pub mine: Vec<String>,
    /// Host conflicts where the computer's version stays.
    pub theirs: Vec<String>,
    /// Risky host changes to make, and those turned down.
    pub apply: Vec<String>,
    pub decline: Vec<String>,
    /// Make the deletions, hosts' and the vault's.
    pub delete: bool,
    pub vault_mine: Vec<String>,
    pub vault_theirs: Vec<String>,
    pub vault_apply: Vec<String>,
    pub vault_decline: Vec<String>,
}

impl From<SyncChoices> for SyncDecisions {
    fn from(choices: SyncChoices) -> Self {
        Self {
            mine: choices.mine,
            theirs: choices.theirs,
            apply: choices.apply,
            decline: choices.decline,
            delete: choices.delete,
            vault_mine: choices.vault_mine,
            vault_theirs: choices.vault_theirs,
            vault_apply: choices.vault_apply,
            vault_decline: choices.vault_decline,
        }
    }
}

/// A variable a sync would set that makes programs load code, with the
/// value it would take.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct RiskyVariable {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for RiskyVariable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RiskyVariable")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// An environment whose variables a sync would set that make programs load
/// code.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RiskyEnvironment {
    /// `Shop · backend · prod`
    pub environment: String,
    pub variables: Vec<RiskyVariable>,
}

/// Added, changed and removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, uniffi::Record)]
pub struct Counts {
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
}

/// Why the vault's entries didn't sync.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum VaultNotSynced {
    /// The computer's vault is in this cloud service's folder, which keeps
    /// it in step on the user's computers.
    Cloud { service: String },
    /// The computer's version doesn't sync them.
    Version,
}

/// What a sync changed on the other device, as it said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ThereReport {
    pub hosts: Counts,
    pub keys_added: u32,
    pub logins: Counts,
    pub environments: Counts,
    pub shared: Counts,
    pub folders: Counts,
}

/// What a sync did here.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncReport {
    pub hosts: Counts,
    pub keys_added: u32,
    /// Hosts the two trust different server keys for: shown, never settled.
    pub keys_differ: Vec<String>,
    /// Devices the computer's records made the user's here.
    pub devices_added: Vec<String>,
    /// Changes put off for this phone's user, and for the computer's.
    pub deferred: u32,
    pub deferred_there: u32,
    /// Conflicts left for a later sync.
    pub conflicts: u32,
    /// Host changes that couldn't be made.
    pub failed: u32,
    pub logins: Counts,
    pub environments: Counts,
    pub shared: Counts,
    pub folders: Counts,
    pub vault_not_synced: Option<VaultNotSynced>,
    /// What the other device changed on its side, as it said; `None` when
    /// it didn't (a version before it, or its writes failed): not known.
    pub there: Option<ThereReport>,
    /// The record the sync history kept of it, when Undo has something to
    /// put back here ([`PhoneDevice::undo_preview`]).
    pub record: Option<String>,
}

/// How a sync ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
#[allow(
    clippy::large_enum_variant,
    reason = "UniFFI passes an enum by value, and no Box crosses it; one per sync"
)]
pub enum SyncEnd {
    Synced {
        peer: Option<String>,
        report: SyncReport,
        /// The other device's key (standard base64), by which the app
        /// knows which device it was: a name can be any device's.
        peer_key: String,
    },
    Failed {
        peer: Option<String>,
        reason: Failure,
    },
}

/// What the app answers during a sync; called on the sync's thread, and may
/// block there.
#[uniffi::export(with_foreign)]
pub trait SyncUi: Send + Sync {
    /// A sync with `peer` started: this phone connected, or (`incoming`) a
    /// computer did while the phone was listening.
    fn started(&self, peer: Option<String>, incoming: bool);
    /// What this user decides on `review`, once they did; `None` cancels the
    /// sync. Blocks until then: the core watches the connection meanwhile.
    fn decide(&self, peer: String, review: SyncReview) -> Option<SyncChoices>;
    /// Whether this user allows these hosts' directives.
    fn allow_risky_hosts(&self, peer: String, hosts: Vec<RiskyHost>) -> bool;
    /// Whether this user allows these variables.
    fn allow_risky_variables(&self, peer: String, environments: Vec<RiskyEnvironment>) -> bool;
    /// A sync a computer started ended.
    fn ended(&self, end: SyncEnd);
    /// Whether an automatic sync may go on now. One a computer starts:
    /// never over what this user looks at (a sync's summary, a review), so
    /// the phone hangs up on it, and the computer takes it for busy. One
    /// this phone starts ([`PhoneDevice::auto_sync`]) is asked once it has
    /// the phone's turn, before it dials: a cancel that came before the turn
    /// doesn't stand, so the app says here whether it still takes it (on
    /// screen, unlocked, nothing held).
    fn takes_auto(&self) -> bool;
    /// An automatic sync a computer started ended: nothing was shown of
    /// it, and nobody was asked anything.
    fn auto_ended(&self, end: SyncEnd);
}

/// The sync going on: the computer's copy of the vault and the review, for
/// the values of a conflict the user asks to see.
pub(crate) struct Current {
    /// The other device.
    pub(super) peer: PeerKey,
    pub(crate) peer_vault: Option<Arc<PeerVault>>,
    pub(crate) review: Option<Review>,
    values_shown: u32,
}

impl Current {
    pub(crate) fn new(peer: PeerKey) -> Self {
        Self {
            peer,
            peer_vault: None,
            review: None,
            values_shown: 0,
        }
    }
}

/// The phone's port, while it listens.
pub(crate) struct Listening {
    stop: Arc<AtomicBool>,
    port: u16,
}

/// The connections in their first steps on the phone's port.
#[derive(Default)]
pub(crate) struct Pending {
    all: usize,
    by_address: HashMap<IpAddr, usize>,
}

#[cfg(test)]
impl Pending {
    /// How many wait for their handshake.
    pub(super) fn waiting(&self) -> usize {
        self.all
    }
}

#[uniffi::export]
impl PhoneDevice {
    /// The user's devices, this phone among them; `VaultLocked` while the
    /// vault is. `here`: the keys of those found on the network now, for
    /// what their rows say of automatic syncs.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes lists by value"
    )]
    pub fn my_devices(&self, here: Vec<String>) -> Result<Vec<MyDevice>, CoreError> {
        let me = self.key();
        let (devices, lost, keys) = self.vault.read(|vault| {
            let lost: BTreeSet<String> = vault
                .lost_devices()
                .into_iter()
                .map(|device| device.key)
                .collect();
            Ok((vault.own_devices(), lost, self.here().keys(vault)))
        })?;
        let known = store::known(&self.folder, &devices);
        Ok(devices
            .into_iter()
            .map(|device| {
                let this = device.key == me;
                let key = PeerKey::from_base64(&device.key).ok().filter(|_| !this);
                let state = key
                    .as_ref()
                    .map(|key| store::load(&self.folder, key))
                    .unwrap_or_default();
                let waits = state.waits.as_ref().map(|waits| DeviceWaits {
                    changes: waits.here,
                    conflicts: waits.conflicts,
                });
                let auto = key.as_ref().and_then(|key| {
                    self.auto_note(key, state.knows_auto, here.contains(&device.key))
                });
                MyDevice {
                    this,
                    phone: device.kind == DeviceKind::Phone,
                    learned_from: known.get(&device.key).and_then(|known| known.from.clone()),
                    through_lost: !this && came_through(&known, &lost, &device.key),
                    key_note: keys.note(&state).filter(|_| !this).map(KeyNote::from),
                    last_sync: state.synced,
                    waits,
                    auto,
                    key: device.key,
                    // This phone by the name it goes by now (the user may
                    // have renamed it), which it tells its devices.
                    name: if this { self.name() } else { device.name },
                }
            })
            .collect())
    }

    /// The names this phone announces itself under for the current ten
    /// minutes, all for its one port: under the key the user's devices share
    /// now, first, and under each earlier one a device of theirs is still
    /// on. None when it isn't one of the user's devices with another to sync
    /// with, or the vault is locked.
    pub fn presence_names(&self) -> Vec<String> {
        let me = self.identity.public();
        self.vault
            .read(|vault| {
                let devices = vault.own_devices();
                let on = store::keys_on(&self.folder, &devices, &me);
                if !vault.is_own_device(&me) || on.is_empty() {
                    return Ok(Vec::new());
                }
                let now = window(now());
                Ok(vault
                    .own_keys_for(&on)
                    .iter()
                    .map(|key| key.presence_name(&me, now))
                    .collect())
            })
            .unwrap_or_default()
    }

    /// Which of `services` are the user's devices, with their addresses on
    /// the local network (`networks`, the phone's own).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes lists by value"
    )]
    pub fn recognize(
        &self,
        services: Vec<FoundService>,
        networks: Vec<LocalNetwork>,
    ) -> Vec<FoundDevice> {
        let me = self.identity.public();
        let Ok((keys, devices)) = self.vault.read(|vault| {
            let devices: Vec<PeerKey> = vault
                .own_devices()
                .iter()
                .filter_map(|device| PeerKey::from_base64(&device.key).ok())
                .filter(|key| *key != me)
                .collect();
            Ok((vault.own_keys(), devices))
        }) else {
            return Vec::new();
        };
        let subnets = subnets(&networks);
        let now = window(now());
        // By device: the latest key it is announced under, by its place
        // among this phone's, and its addresses there.
        let mut found: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
        for service in &services {
            if service.version.as_deref() != Some(OWN_VERSION) {
                continue;
            }
            let Some((rank, device)) = keys
                .iter()
                .enumerate()
                .find_map(|(rank, key)| Some((rank, key.recognize(&service.name, &devices, now)?)))
            else {
                continue;
            };
            let (best, addresses) = found
                .entry(device.to_string())
                .or_insert_with(|| (rank, Vec::new()));
            if rank > *best {
                continue;
            }
            if rank < *best {
                *best = rank;
                addresses.clear();
            }
            for address in &service.addresses {
                let Ok(ip) = address.parse::<IpAddr>() else {
                    continue;
                };
                let address = SocketAddr::new(ip, service.port).to_string();
                if on_local_network(ip, &subnets) && !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        found
            .into_iter()
            .filter(|(_, (_, addresses))| !addresses.is_empty())
            .map(|(key, (rank, addresses))| FoundDevice {
                key,
                addresses,
                under: keys.get(rank).map(OwnKey::name),
            })
            .collect()
    }

    /// Syncs with one of the user's devices found on the network, this
    /// user deciding through `ui`. Blocks until it ends: run it off the main
    /// thread.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes records and callbacks by value"
    )]
    pub fn sync(&self, device: FoundDevice, ui: Arc<dyn SyncUi>) -> SyncEnd {
        let addresses: Vec<SocketAddr> = device
            .addresses
            .iter()
            .filter_map(|address| address.parse().ok())
            .filter(|address: &SocketAddr| on_local_network(address.ip(), &[]))
            .collect();
        let peer = PeerKey::from_base64(&device.key).ok();
        self.sync_at(&addresses, peer, device.under.as_deref(), &ui, Goal::ByHand)
    }
}

impl PhoneDevice {
    /// [`Self::sync`] with `peer` at `addresses`, those on the local
    /// network, for `goal`, meeting it under the key named `under` (the
    /// current one without a name, or when that key is gone). However it
    /// ends, automatic syncs hear of it.
    pub(super) fn sync_at(
        &self,
        addresses: &[SocketAddr],
        peer: Option<PeerKey>,
        under: Option<&str>,
        ui: &Arc<dyn SyncUi>,
        goal: Goal,
    ) -> SyncEnd {
        let auto = goal == Goal::Auto;
        let Some(_turn) = self.turn() else {
            if let Some(peer) = peer.filter(|_| auto) {
                self.auto_busy_here(peer);
            }
            return SyncEnd::Failed {
                peer: None,
                reason: Failure::Busy,
            };
        };
        let began = Instant::now();
        // Before a word with the other device: heard as such.
        let early = |reason: PairingFailure| {
            if let Some(peer) = peer {
                self.heard(peer, began, true, auto, &PairingPhase::Failed { reason });
            }
            self.settle_sync(SyncEnd::Failed {
                peer: None,
                reason: reason.into(),
            })
        };
        // A cancel from now on stands; one that came before the turn
        // didn't (`turn` clears it): the app says whether it still takes it.
        if auto && !ui.takes_auto() {
            return early(PairingFailure::Cancelled);
        }
        let mut keys = self.own_keys();
        if keys.is_empty() {
            return early(match self.unkeyed() {
                Failure::VaultLocked => PairingFailure::VaultLocked,
                _ => PairingFailure::NotOwn,
            });
        }
        let at = keys
            .iter()
            .position(|key| Some(key.name().as_str()) == under)
            .unwrap_or(0);
        let key = keys.swap_remove(at);
        // The handshake is only with the device it is meant for.
        let Some(expected) = peer else {
            return early(PairingFailure::NotOwn);
        };
        let Some(stream) = addresses.iter().find_map(|address| {
            (!self.is_cancelled())
                .then(|| TcpStream::connect_timeout(address, CONNECT_TIMEOUT).ok())
                .flatten()
        }) else {
            return early(if self.is_cancelled() {
                PairingFailure::Cancelled
            } else {
                PairingFailure::Unreachable
            });
        };
        self.hold(&stream);
        let _ = stream.set_nodelay(true);
        let session = connect_own(
            Deadline::new(stream, HANDSHAKE_TIMEOUT),
            &self.identity,
            &key,
            expected,
        )
        .map(|session| session.map_stream(Deadline::into_inner));
        match session {
            Ok(session) => {
                // Nobody watches an automatic one.
                if !auto {
                    ui.started(peer.and_then(|peer| self.known_name(peer)), false);
                }
                let end = self.synced(session, Arc::clone(ui), goal);
                self.settle_sync(end)
            }
            Err(error) => early(hung_up(&error, auto)),
        }
    }
}

#[uniffi::export]
impl PhoneDevice {
    /// Starts listening for the user's devices on the local network
    /// (`networks`, the phone's own), each sync a computer starts answered
    /// through `ui`; returns the port, for the app to announce. Listening
    /// again replaces the port.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes lists by value"
    )]
    pub fn listen(
        self: Arc<Self>,
        networks: Vec<LocalNetwork>,
        ui: Arc<dyn SyncUi>,
    ) -> Result<u16, CoreError> {
        self.stop_listening();
        if !self.keyed() {
            return Err(match self.unkeyed() {
                Failure::VaultLocked => failed(ErrorCode::VaultLocked, "the vault is locked"),
                _ => failed(
                    ErrorCode::NotFound,
                    "this phone isn't one of the user's devices",
                ),
            });
        }
        let io = |error: std::io::Error| failed(ErrorCode::Io, &error.to_string());
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(io)?;
        listener.set_nonblocking(true).map_err(io)?;
        let port = listener.local_addr().map_err(io)?.port();
        let stop = Arc::new(AtomicBool::new(false));
        *lock(&self.listening) = Some(Listening {
            stop: Arc::clone(&stop),
            port,
        });
        let subnets = subnets(&networks);
        let device = Arc::clone(&self);
        thread::spawn(move || device.serve(&listener, &stop, &subnets, &ui));
        Ok(port)
    }

    /// Stops listening, if the phone was.
    pub fn stop_listening(&self) {
        if let Some(listening) = lock(&self.listening).take() {
            listening.stop.store(true, Ordering::SeqCst);
        }
    }

    /// Removes `device` (its device key) from the user's devices, as a
    /// computer does: this phone syncs with it no more, and the next sync
    /// tells the others. It keeps its copy of the vault, and can be added
    /// again, or [marked lost](Self::mark_lost). `NotFound` for one that
    /// isn't theirs, and for this phone.
    pub fn remove_device(&self, device: &str) -> Result<(), CoreError> {
        let other = PeerKey::from_base64(device)
            .ok()
            .filter(|key| *key != self.identity.public())
            .ok_or_else(not_one_of_them)?;
        self.vault
            .change_when(|vault| {
                let removed = vault.remove_own_device(device)?;
                Ok((removed, removed))
            })?
            .then_some(())
            .ok_or_else(not_one_of_them)?;
        store::forget(&self.folder, &other);
        self.hang_up_on(&other);
        self.auto_changed();
        Ok(())
    }

    /// Retires the record of a device key this phone had before
    /// (`old_key`, standard base64) and made anew since: it goes from the
    /// user's devices, as when the user removes a device, and the next sync
    /// tells them. Only a phone's record, never this phone's own, and only
    /// once this phone is one of the user's devices with its new key.
    pub fn retire(&self, old_key: &str) -> Result<Retirement, CoreError> {
        let me = self.identity.public();
        if old_key == me.to_string() {
            return Ok(Retirement::NotNeeded);
        }
        self.vault.change_when(|vault| {
            if !vault.is_own_device(&me) {
                return Ok((Retirement::NotYet, false));
            }
            let phone = vault
                .own_devices()
                .iter()
                .any(|device| device.key == old_key && device.kind == DeviceKind::Phone);
            if !phone || !vault.remove_own_device(old_key)? {
                return Ok((Retirement::NotNeeded, false));
            }
            Ok((Retirement::Retired, true))
        })
    }

    /// Puts this phone's SSH key (`line`, as for `authorized_keys`) in its
    /// record, so the user's computers offer to put it on their servers;
    /// returns whether the record changed (then it is saved, and the next
    /// sync takes it along). Nothing changes until this phone is one of the
    /// user's devices, nor when its record has the key already.
    pub fn put_ssh_key(&self, line: &str) -> Result<bool, CoreError> {
        self.vault.change_when(|vault| {
            let changed = vault.set_own_ssh_key(&self.identity, line)?;
            Ok((changed, changed))
        })
    }

    /// The port the phone listens on, if it does.
    pub fn listening_port(&self) -> Option<u16> {
        lock(&self.listening)
            .as_ref()
            .map(|listening| listening.port)
    }

    /// One text field of a conflict in the review open now (`field`, its
    /// [`ConflictField::id`]), as this phone (`theirs` false) or the
    /// computer has it, for the user who asked to see it: only a field the
    /// review lets show, never a 2FA secret, at most a few hundred in a
    /// sync.
    pub fn sync_value(&self, item: &str, field: &str, theirs: bool) -> Result<String, CoreError> {
        let peer = {
            let mut current = lock(&self.current);
            let current = current
                .as_mut()
                .ok_or_else(|| failed(ErrorCode::InvalidInput, "no sync under review"))?;
            let allowed = current
                .review
                .as_ref()
                .is_some_and(|review| review.may_show(item, field));
            if !allowed {
                return Err(failed(
                    ErrorCode::InvalidInput,
                    "not a field of a conflict under review",
                ));
            }
            if current.values_shown >= MAX_VALUES_SHOWN {
                return Err(failed(
                    ErrorCode::InvalidInput,
                    "no more values in this sync",
                ));
            }
            current.values_shown += 1;
            current
                .peer_vault
                .clone()
                .ok_or_else(|| failed(ErrorCode::InvalidInput, "no sync under review"))?
        };
        let value = self
            .vault
            .read(|vault| vault.sync_value(&peer, item, field, theirs))?;
        Ok(value.expose_secret().to_owned())
    }
}

impl PhoneDevice {
    /// Why there are no [`Self::own_keys`]: the vault is locked (or
    /// missing), or this phone isn't one of the user's devices.
    pub(super) fn unkeyed(&self) -> Failure {
        if self.vault.read(|_| Ok(())).is_err() {
            Failure::VaultLocked
        } else {
            Failure::NotOwn
        }
    }

    /// The keys own devices share, the current one first, while the vault is
    /// open and this phone is one of the user's devices: one of them is
    /// mixed into each handshake between two.
    pub(crate) fn own_keys(&self) -> Vec<OwnKey> {
        let me = self.identity.public();
        self.vault
            .read(|vault| {
                Ok(if vault.is_own_device(&me) {
                    vault.own_keys()
                } else {
                    Vec::new()
                })
            })
            .unwrap_or_default()
    }

    /// The vault is open and this phone is one of the user's devices.
    pub(super) fn keyed(&self) -> bool {
        !self.own_keys().is_empty()
    }

    fn known_name(&self, peer: PeerKey) -> Option<String> {
        self.vault
            .read(|vault| Ok(vault.known_name(&peer)))
            .ok()
            .flatten()
    }

    /// The rest of a sync this phone started, for `goal`, on an open
    /// session.
    pub(crate) fn synced(
        &self,
        mut session: Session<impl sshkm_core::p2p::connection::Connection>,
        ui: Arc<dyn SyncUi>,
        goal: Goal,
    ) -> SyncEnd {
        let began = Instant::now();
        let _ = session.stream().set_read_timeout(Some(IO_TIMEOUT));
        let _ = session.stream().set_write_timeout(Some(IO_TIMEOUT));
        let peer_key = session.remote();
        *lock(&self.current) = Some(Current::new(peer_key));
        let side = PhoneSide::syncing(self, ui);
        let purpose = match goal {
            Goal::ByHand => Purpose::Sync,
            Goal::Auto => Purpose::AutoSync,
        };
        let end = conversation(&mut session, &side, Some(purpose));
        lock(&self.current).take();
        self.heard(peer_key, began, true, goal == Goal::Auto, &end);
        let peer = side.peer();
        match end {
            PairingPhase::Synced { summary } => SyncEnd::Synced {
                peer,
                report: report(&summary),
                peer_key: peer_key.to_string(),
            },
            PairingPhase::Failed { reason } => SyncEnd::Failed {
                peer,
                reason: reason.into(),
            },
            _ => SyncEnd::Failed {
                peer,
                reason: Failure::Broken,
            },
        }
    }

    /// Whatever failed after the user cancelled, failed because they did.
    fn settle_sync(&self, end: SyncEnd) -> SyncEnd {
        match end {
            SyncEnd::Failed { peer, .. } if self.is_cancelled() => SyncEnd::Failed {
                peer,
                reason: Failure::Cancelled,
            },
            end => end,
        }
    }

    /// Takes the user's devices' connections until told to stop.
    fn serve(
        self: Arc<Self>,
        listener: &TcpListener,
        stop: &AtomicBool,
        subnets: &[(IpAddr, u8)],
        ui: &Arc<dyn SyncUi>,
    ) {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, from)) => self.incoming(stream, from, subnets, ui),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(150));
                }
                Err(_) => thread::sleep(Duration::from_millis(500)),
            }
        }
    }

    /// One of the user's devices connected from `from`, maybe: the
    /// handshake needs the key own devices share, and only one of them goes
    /// on, while no other conversation is going on.
    pub(super) fn incoming(
        self: &Arc<Self>,
        stream: TcpStream,
        from: SocketAddr,
        subnets: &[(IpAddr, u8)],
        ui: &Arc<dyn SyncUi>,
    ) {
        if !on_local_network(from.ip(), subnets) || self.busy.load(Ordering::SeqCst) {
            return;
        }
        let Some(place) = Place::take(&self.pending, from.ip()) else {
            return;
        };
        let device = Arc::clone(self);
        let ui = Arc::clone(ui);
        thread::spawn(move || {
            let _ = stream.set_nonblocking(false);
            let keys = device.own_keys();
            let Ok(mut session) = accept_own(
                Deadline::new(stream, HANDSHAKE_TIMEOUT),
                &device.identity,
                &keys,
            ) else {
                return;
            };
            // Only one of the user's devices gets as far as its `Hello`.
            let peer = session.remote();
            if !device.is_own_device(peer) {
                return;
            }
            let Ok(hello) = session.recv() else {
                return;
            };
            let auto = says_auto(&hello);
            let session = session.map_stream(Deadline::into_inner);
            drop(place);
            let Some(_turn) = device.turn() else {
                return;
            };
            // An automatic sync never takes the phone from what its user
            // looks at: hung up on, the computer takes it for busy and tries
            // again later. Asked once it has the turn, so the app's cancel
            // from then on (a code being scanned) stands. With the switch
            // off here, it goes on as far as the `Hello`s, which turn it away.
            if auto && device.auto.on() && !ui.takes_auto() {
                return;
            }
            device.hold(session.stream());
            // Nothing shows an automatic one, nor counts it as use.
            if !auto {
                ui.started(device.known_name(peer), true);
            }
            let end = device.settle_sync(device.synced_after(session, Arc::clone(&ui), hello));
            if auto {
                ui.auto_ended(end);
            } else {
                ui.ended(end);
            }
        });
    }

    fn is_own_device(&self, peer: PeerKey) -> bool {
        self.vault
            .read(|vault| Ok(vault.is_own_device(&peer)))
            .unwrap_or(false)
    }

    /// [`Self::synced`] on the side connected to, the other's `Hello` read.
    pub(crate) fn synced_after(
        &self,
        mut session: Session<impl sshkm_core::p2p::connection::Connection>,
        ui: Arc<dyn SyncUi>,
        hello: sshkm_core::p2p::Message,
    ) -> SyncEnd {
        let began = Instant::now();
        let auto = says_auto(&hello);
        let _ = session.stream().set_read_timeout(Some(IO_TIMEOUT));
        let _ = session.stream().set_write_timeout(Some(IO_TIMEOUT));
        let peer_key = session.remote();
        *lock(&self.current) = Some(Current::new(peer_key));
        let side = PhoneSide::syncing(self, ui);
        let end = conversation_after(&mut session, &side, None, Some(hello));
        lock(&self.current).take();
        self.heard(peer_key, began, false, auto, &end);
        let peer = side.peer();
        match end {
            PairingPhase::Synced { summary } => SyncEnd::Synced {
                peer,
                report: report(&summary),
                peer_key: peer_key.to_string(),
            },
            PairingPhase::Failed { reason } => SyncEnd::Failed {
                peer,
                reason: reason.into(),
            },
            _ => SyncEnd::Failed {
                peer,
                reason: Failure::Broken,
            },
        }
    }
}

/// A connection's place among those in their first steps, given back when
/// dropped.
pub(super) struct Place {
    pending: Arc<Mutex<Pending>>,
    from: IpAddr,
}

impl Place {
    pub(super) fn take(pending: &Arc<Mutex<Pending>>, from: IpAddr) -> Option<Self> {
        let mut counts = lock(pending);
        let here = counts.by_address.get(&from).copied().unwrap_or(0);
        if counts.all >= MAX_HANDSHAKES || here >= MAX_HANDSHAKES_PER_ADDRESS {
            return None;
        }
        counts.all += 1;
        *counts.by_address.entry(from).or_default() += 1;
        Some(Self {
            pending: Arc::clone(pending),
            from,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = lock(&self.pending);
        counts.all = counts.all.saturating_sub(1);
        if let Some(here) = counts.by_address.get_mut(&self.from) {
            *here = here.saturating_sub(1);
            if *here == 0 {
                counts.by_address.remove(&self.from);
            }
        }
    }
}

/// Why the handshake with one of the user's devices failed, as a computer
/// says it: the device hung up before it (it is busy with another
/// conversation, or turned this phone away), it took too long, or the
/// connection broke.
/// Why the handshake failed, as the conversation names it. For an
/// automatic sync (`auto`) any hang-up but a time out is the other device
/// being busy (`PeerLeft`), however it shows: a computer in another
/// conversation, or showing its user something, hangs up before a word.
pub(super) fn hung_up(error: &sshkm_core::Error, auto: bool) -> PairingFailure {
    match error {
        sshkm_core::Error::Io { source, .. }
            if matches!(
                source.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            PairingFailure::TimedOut
        }
        sshkm_core::Error::Io { source, .. } if auto || super::pairing::closed(source.kind()) => {
            PairingFailure::PeerLeft
        }
        _ => PairingFailure::Broken,
    }
}

/// The phone's networks, as the core's local-network rule takes them.
fn subnets(networks: &[LocalNetwork]) -> Vec<(IpAddr, u8)> {
    networks
        .iter()
        .filter_map(|network| Some((network.address.parse().ok()?, network.prefix)))
        .collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The review, for the phone's screens.
pub(crate) fn review(review: &Review) -> SyncReview {
    SyncReview {
        host_conflicts: review
            .conflicts
            .iter()
            .map(|conflict| HostConflict {
                host: conflict.id.clone(),
                deleted_here: conflict.mine.is_none(),
                deleted_there: conflict.theirs.is_none(),
            })
            .collect(),
        risky_hosts: review
            .risky
            .iter()
            .map(|change| RiskyHost {
                host: change.id.clone(),
                lines: change
                    .lines
                    .iter()
                    .map(|line| format!("{} {}", line.key, line.value))
                    .collect(),
            })
            .collect(),
        host_deletions: review.deletions.clone(),
        vault_conflicts: review
            .vault
            .conflicts
            .iter()
            .map(|conflict| vault_conflict(review, conflict))
            .collect(),
        risky_vault: review.vault.risky.iter().map(vault_item).collect(),
        vault_deletions: review.vault.deletions.iter().map(vault_item).collect(),
    }
}

fn vault_conflict(review: &Review, conflict: &VaultConflict) -> VaultItemConflict {
    VaultItemConflict {
        id: conflict.id.clone(),
        kind: kind(conflict.kind),
        label: conflict.label.clone(),
        deleted_here: conflict.here == Party::Deleted,
        deleted_there: conflict.there == Party::Deleted,
        fields: conflict
            .fields
            .iter()
            .map(|field| ConflictField {
                id: field.clone(),
                label: field_name(field),
                may_show: review.may_show(&conflict.id, field),
            })
            .collect(),
        to_bin: conflict.to_bin,
    }
}

fn vault_item(change: &VaultChange) -> VaultItem {
    VaultItem {
        id: change.id.clone(),
        kind: kind(change.kind),
        label: change.label.clone(),
        from_bin: change.from_bin && change.op == ChangeOp::Delete,
        risky: change.risky.clone(),
    }
}

pub(super) fn kind(kind: ItemKind) -> VaultItemKind {
    match kind {
        ItemKind::Login => VaultItemKind::Login,
        ItemKind::Environment => VaultItemKind::Environment,
        ItemKind::Shared => VaultItemKind::Shared,
        ItemKind::Folder => VaultItemKind::Folder,
    }
}

/// A field's name for people: `s:Password` is `Password`, an environment's
/// `s:env.DB_URL` is `DB_URL`.
pub(super) fn field_name(field: &str) -> String {
    let name = field
        .strip_prefix("s:")
        .or_else(|| field.strip_prefix("a:"))
        .or_else(|| field.strip_prefix("cd:"))
        .unwrap_or(field);
    name.strip_prefix("env.").unwrap_or(name).to_owned()
}

pub(super) fn counts(counts: sshkm_core::vault::sync::Counts) -> Counts {
    Counts {
        added: counts.added,
        changed: counts.changed,
        removed: counts.removed,
    }
}

fn report(summary: &SyncSummary) -> SyncReport {
    SyncReport {
        hosts: Counts {
            added: summary.added,
            changed: summary.changed,
            removed: summary.removed,
        },
        keys_added: summary.keys_added,
        keys_differ: summary
            .keys_differ
            .iter()
            .map(|differ| differ.host.clone())
            .collect(),
        devices_added: summary.devices_added.clone(),
        deferred: summary.deferred,
        deferred_there: summary.deferred_there,
        conflicts: summary.conflicts,
        failed: summary.failed,
        logins: counts(summary.vault.logins),
        environments: counts(summary.vault.environments),
        shared: counts(summary.vault.shared),
        folders: counts(summary.vault.folders),
        vault_not_synced: summary.vault_off.map(|off| match off {
            VaultOff::Cloud { service, .. } => VaultNotSynced::Cloud {
                service: cloud_name(service),
            },
            VaultOff::Version => VaultNotSynced::Version,
        }),
        there: summary.there.map(|there| ThereReport {
            hosts: counts(there.hosts),
            keys_added: there.keys_added,
            logins: counts(there.vault.logins),
            environments: counts(there.vault.environments),
            shared: counts(there.vault.shared),
            folders: counts(there.vault.folders),
        }),
        record: summary.record.clone(),
    }
}

/// The cloud service, by its name.
fn cloud_name(service: CloudService) -> String {
    match service {
        CloudService::ICloudDrive => "iCloud Drive",
        CloudService::Dropbox => "Dropbox",
        CloudService::OneDrive => "OneDrive",
        CloudService::GoogleDrive => "Google Drive",
        CloudService::Other => "",
    }
    .to_owned()
}
