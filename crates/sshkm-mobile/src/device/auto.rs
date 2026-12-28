//! Syncing automatically with the user's computers (`docs/auto-sync.md`,
//! section 5): the core's [`Schedule`] and [`Tries`], one copy for the
//! desktop and the phone, with the app (Kotlin) telling them what happens.
//!
//! - **The app keeps the triggers.** It browses for the user's devices for
//!   up to 30 seconds when the vault unlocks, when the app comes to the
//!   front (at most once in two minutes) and after a change here, tells
//!   this what it found ([`PhoneDevice::auto_present`]) and what changed
//!   ([`PhoneDevice::auto_changed`]), and asks what to do
//!   ([`PhoneDevice::auto_next`]): only in the foreground, only while the
//!   vault is unlocked, only while the switch is on.
//! - **Every sync that ends is heard here**, whoever started it and
//!   however it ended ([`PhoneDevice::heard`]): a sync by hand or one a
//!   computer started makes a device not due either, and tells the row.
//! - **Only devices that said they know automatic syncs** are ever
//!   dialled ([`SyncState::knows_auto`]); the others are left out of the
//!   schedule, as on computers.
//! - **What the rows say** ([`AutoNote`]) comes from the core's
//!   [`note`], while the switch is on.
//! - **Time goes on while the phone sleeps** ([`now`]), as it doesn't for
//!   [`Instant::now`] on iOS and Android.
//!
//! [`SyncState::knows_auto`]: sshkm_core::p2p::conversation::SyncState::knows_auto

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::{PairingFailure, PairingPhase, store};
use sshkm_core::p2p::net::on_local_network;
use sshkm_core::sync::auto::{self, Ended, Next, Note, Outcome, Schedule, Tries, busy_wait};

use super::sync::{FoundDevice, Goal, SyncEnd, SyncUi};
use super::{Failure, PhoneDevice};
use crate::vault::lock;

/// After the switch turns on, how long devices found count as there all
/// along, not as appearing: turning it on starts no sync.
const SETTLE: Duration = Duration::from_secs(15);

/// Now, as the schedule counts. `Instant` stands still while the phone sleeps:
/// a device last seen an hour ago would count as there a moment ago, and
/// opening the app would sync with none.
pub(super) fn now() -> Instant {
    static START: OnceLock<(Instant, Duration)> = OnceLock::new();
    let (start, clock) = *START.get_or_init(|| (Instant::now(), with_sleep()));
    let now = start + with_sleep().saturating_sub(clock);
    #[cfg(test)]
    let now = now + super::auto_tests::SLEPT.get();
    now
}

/// A clock that goes on while the phone sleeps.
#[cfg(unix)]
fn with_sleep() -> Duration {
    use rustix::time::{ClockId, clock_gettime};
    // The same clock by the names the systems give it.
    #[cfg(target_vendor = "apple")]
    let clock = ClockId::Monotonic;
    #[cfg(not(target_vendor = "apple"))]
    let clock = ClockId::Boottime;
    Duration::try_from(clock_gettime(clock)).unwrap_or_default()
}

/// Windows only builds this crate for its tests.
#[cfg(not(unix))]
fn with_sleep() -> Duration {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

/// What automatic syncs keep on the phone, while the app runs.
pub(super) struct Auto {
    /// The switch, as the app says it is.
    on: AtomicBool,
    state: Mutex<Option<State>>,
}

/// The schedule and how syncs with each device went lately.
struct State {
    schedule: Schedule,
    tries: HashMap<PeerKey, Tries>,
    /// Until then, devices found count as there all along.
    settle_until: Option<Instant>,
}

impl Auto {
    pub(super) fn new() -> Self {
        Self {
            on: AtomicBool::new(false),
            state: Mutex::new(None),
        }
    }

    pub(super) fn on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }
}

/// What to do now, from [`PhoneDevice::auto_next`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AutoNext {
    /// Sync with the device of this key (standard base64), found on the
    /// network: [`PhoneDevice::auto_sync`].
    Sync { key: String },
    /// Nothing yet: ask again after this many milliseconds, or when
    /// something happens.
    At { after_ms: u64 },
    /// Nothing until something happens.
    Idle,
}

/// What a device's row says of automatic syncs with it, while they are on
/// here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AutoNote {
    /// No sync with it since this version: it syncs automatically once the
    /// user has synced with it by hand, if it knows automatic syncs.
    Learn,
    /// A sync showed its app doesn't know automatic syncs (an older
    /// version): it syncs only when the user syncs, until it is updated.
    Old,
    /// Automatic sync is off there: it syncs only when the user syncs.
    Off,
    /// The last tries while it was here failed, the last for `reason`.
    Failing { reason: Failure },
}

impl From<Note> for AutoNote {
    fn from(note: Note) -> Self {
        match note {
            Note::Learn => Self::Learn,
            Note::Old => Self::Old,
            Note::Off => Self::Off,
            Note::Failing { reason } => Self::Failing {
                reason: reason.into(),
            },
        }
    }
}

/// What waits for this phone's user from one of their devices, after the
/// last sync with it: a sync by hand with it reviews it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DeviceWaits {
    /// Changes put off for the user: risky ones, deletions and changes past
    /// the day's limits.
    pub changes: u32,
    /// Conflicts left for a later sync.
    pub conflicts: u32,
}

#[uniffi::export]
impl PhoneDevice {
    /// Turns automatic sync on or off: `by_user` when the user switched it
    /// just now, not when the app starts with it on. The user turning it on
    /// starts no sync: the devices found in the next moments count as
    /// there all along. Off, nothing stays due.
    pub fn set_auto_sync(&self, on: bool, by_user: bool) {
        let was = self.auto.on.swap(on, Ordering::SeqCst);
        let mut state = lock(&self.auto.state);
        let state = self.auto_state(&mut state);
        if on && !was && by_user {
            state.settle_until = Some(now() + SETTLE);
        }
        if !on {
            state.schedule.clear();
            state.schedule.present(std::iter::empty(), now());
        }
    }

    /// Whether the user's devices can reach this phone now: it listens and
    /// is announced (its Devices screen is open).
    pub fn set_auto_reachable(&self, reachable: bool) {
        let mut state = lock(&self.auto.state);
        self.auto_state(&mut state)
            .schedule
            .set_reachable(reachable);
    }

    /// The user's devices found on the network now (none when the app
    /// stopped browsing, or the vault locked: what was due stays due).
    /// Only those that said they know automatic syncs count.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes lists by value"
    )]
    pub fn auto_present(&self, found: Vec<FoundDevice>) {
        let keys: Vec<PeerKey> = found
            .iter()
            .filter_map(|device| PeerKey::from_base64(&device.key).ok())
            .filter(|key| store::load(&self.folder, key).knows_auto == Some(true))
            .collect();
        let now = now();
        let on = self.auto.on();
        let mut state = lock(&self.auto.state);
        let state = self.auto_state(&mut state);
        if !on {
            state.schedule.clear();
            state.schedule.present(std::iter::empty(), now);
            return;
        }
        state.schedule.present(&keys, now);
        // Just turned on: the devices found count as there all along. What
        // changed here meanwhile still goes.
        if state.settle_until.is_some_and(|until| now < until) {
            state.schedule.clear_appearances();
        }
        // Unlike a computer's, the tries outlive the device going: the
        // phone browses only now and then, so a device not found is mostly
        // one not looked for. A sync that goes through starts them afresh.
    }

    /// The user changed something here: the vault, an Undo, a server key
    /// the terminal trusted.
    pub fn auto_changed(&self) {
        if !self.auto.on() {
            return;
        }
        let mut state = lock(&self.auto.state);
        self.auto_state(&mut state).schedule.changed(now());
    }

    /// What to do now. Nothing while the switch is off or the vault locked.
    pub fn auto_next(&self) -> AutoNext {
        if !self.auto.on() || !self.keyed() {
            return AutoNext::Idle;
        }
        let now = now();
        let mut state = lock(&self.auto.state);
        match self.auto_state(&mut state).schedule.next(now) {
            Next::Sync(peer) => AutoNext::Sync {
                key: peer.to_string(),
            },
            Next::At(at) => AutoNext::At {
                after_ms: u64::try_from(at.saturating_duration_since(now).as_millis())
                    .unwrap_or(u64::MAX),
            },
            Next::Idle => AutoNext::Idle,
        }
    }

    /// Syncs automatically with `device`, as [`Self::auto_next`] gave it:
    /// nobody is asked anything (what needs the user waits for them), and
    /// `ui` hears nothing of it: the app shows how it ended. Blocks until it
    /// ends: run it off the main thread.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes records and callbacks by value"
    )]
    pub fn auto_sync(&self, device: FoundDevice, ui: Arc<dyn SyncUi>) -> SyncEnd {
        let Ok(peer) = PeerKey::from_base64(&device.key) else {
            return SyncEnd::Failed {
                peer: None,
                reason: Failure::NotOwn,
            };
        };
        if !self.auto.on() {
            return SyncEnd::Failed {
                peer: None,
                reason: Failure::Cancelled,
            };
        }
        let addresses: Vec<SocketAddr> = device
            .addresses
            .iter()
            .filter_map(|address| address.parse().ok())
            .filter(|address: &SocketAddr| on_local_network(address.ip(), &[]))
            .collect();
        {
            let mut state = lock(&self.auto.state);
            self.auto_state(&mut state).schedule.begin(&peer);
        }
        self.sync_at(
            &addresses,
            Some(peer),
            device.under.as_deref(),
            &ui,
            Goal::Auto,
        )
    }
}

impl PhoneDevice {
    /// The schedule, made on first use: this phone's identity is in it.
    fn auto_state<'a>(&self, state: &'a mut Option<State>) -> &'a mut State {
        state.get_or_insert_with(|| State {
            schedule: Schedule::new(self.identity.public(), false),
            tries: HashMap::new(),
            settle_until: None,
        })
    }

    /// A sync with `peer` that began at `began` ended as `end`: this phone
    /// started it (`outgoing`) or the other device did; automatically
    /// (`auto`) or by hand. The schedule and the row hear of it, whether the
    /// switch is on or not: an automatic sync a lock ended is over, and the
    /// next one may start. One the app called off ([`Self::cancel`]: a
    /// lock, the app leaving the screen, the scanner) ended `Cancelled`,
    /// however the hang-up showed: nothing is held against the other.
    pub(super) fn heard(
        &self,
        peer: PeerKey,
        began: Instant,
        outgoing: bool,
        auto: bool,
        end: &PairingPhase,
    ) {
        let called_off = PairingPhase::Failed {
            reason: PairingFailure::Cancelled,
        };
        let end = match end {
            PairingPhase::Failed { .. } if self.is_cancelled() => &called_off,
            end => end,
        };
        let outcome = Outcome {
            end,
            outgoing,
            auto,
            // A lock here ended it: nothing to hold against the other.
            locked_here: !self.keyed(),
        };
        let mut state = lock(&self.auto.state);
        let state = self.auto_state(&mut state);
        let how = state
            .tries
            .entry(peer)
            .or_default()
            .heard(&outcome, auto::random());
        state.schedule.heard(&peer, began, how, now());
    }

    /// An automatic sync with `peer` couldn't start: this phone is in
    /// another conversation. It is tried again in a moment; nothing is held
    /// against the other device.
    pub(super) fn auto_busy_here(&self, peer: PeerKey) {
        let now = now();
        let mut state = lock(&self.auto.state);
        self.auto_state(&mut state).schedule.ended(
            &peer,
            now,
            Ended::Busy {
                wait: busy_wait(auto::random()),
            },
            now,
        );
    }

    /// Past the moments after the switch turned on, for tests.
    #[cfg(test)]
    pub(super) fn auto_settled(&self) {
        if let Some(state) = lock(&self.auto.state).as_mut() {
            state.settle_until = None;
        }
    }

    /// What `peer`'s row says of automatic syncs, with `knows_auto` from its
    /// sync state and `here` whether it is on the network now; nothing
    /// while the switch is off.
    pub(super) fn auto_note(
        &self,
        peer: &PeerKey,
        knows_auto: Option<bool>,
        here: bool,
    ) -> Option<AutoNote> {
        if !self.auto.on() {
            return None;
        }
        let tries = lock(&self.auto.state)
            .as_ref()
            .and_then(|state| state.tries.get(peer).copied())
            .unwrap_or_default();
        auto::note(knows_auto, &tries, here).map(AutoNote::from)
    }
}
