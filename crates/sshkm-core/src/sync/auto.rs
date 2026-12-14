//! When to sync automatically with the user's other devices
//! (`docs/auto-sync.md`): which are due, and which to sync with now. No
//! network and no clock of its own: the app tells a [`Schedule`] what
//! happened and when, as [`Instant`]s it passes, and asks it what to do
//! ([`Schedule::next`]). One copy for the desktop and the phone.
//!
//! - A device is **due** when something changed here (after
//!   [`QUIET`] without another change), or when it appears on the network
//!   after [`AWAY`] or more away. A sync with it that completes, whoever
//!   started it, makes it not due, unless something changed meanwhile.
//! - At most one sync with a device every [`BETWEEN`].
//! - After a failure it is tried again after each of [`RETRIES`], then only
//!   at the next trigger; after the other was busy, after a moment
//!   ([`busy_wait`]).
//! - A device that turns automatic syncs away isn't tried for
//!   [`TURNED_AWAY`], or until it appears again or syncs from there. So
//!   is one that hasn't said it knows them: the conversation ends those
//!   before a word ([`crate::p2p::conversation::SyncState::knows_auto`]),
//!   and the app may leave them out of [`Schedule::present`] instead.
//! - When both are due at once because they found each other, the one
//!   whose key sorts first connects; the other waits [`SECOND`], unless
//!   the other device can't reach it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::p2p::PeerKey;
use crate::p2p::conversation::PairingFailure;

/// How long after the last change here devices are due: edits close
/// together make one sync.
pub const QUIET: Duration = Duration::from_secs(15);
/// Least time between two syncs with one device.
pub const BETWEEN: Duration = Duration::from_secs(2 * 60);
/// How long a device is gone before being found again counts as
/// appearing: presence names rotate, the key stays.
pub const AWAY: Duration = Duration::from_secs(2 * 60);
/// When a failed sync is tried again; after the last, only at the next
/// trigger.
pub const RETRIES: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
];
/// The shortest and longest wait after the other device was busy.
pub const BUSY: (Duration, Duration) = (Duration::from_secs(5), Duration::from_secs(30));
/// How long the device whose key sorts second waits before it connects,
/// when both found each other at once.
pub const SECOND: Duration = Duration::from_secs(20);
/// How long a device that turned automatic syncs away isn't tried.
pub const TURNED_AWAY: Duration = Duration::from_secs(60 * 60);

/// How a sync with a device ended, for [`Schedule::ended`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// It synced. `wrote_here`: it changed something on this device, so
    /// the other devices are due; `from_there`: the other device started
    /// it.
    Synced { wrote_here: bool, from_there: bool },
    /// The other device was in another conversation: tried again after
    /// `wait` ([`busy_wait`]).
    Busy { wait: Duration },
    /// It doesn't take part in automatic syncs, or hasn't said it knows
    /// them ([`PairingFailure::AutoOff`]).
    TurnedAway,
    /// Anything else: not reached, no answer in time, a broken connection.
    Failed,
}

impl Ended {
    /// How a sync that failed with `reason` ended.
    pub fn of(reason: PairingFailure) -> Self {
        match reason {
            PairingFailure::AutoOff => Self::TurnedAway,
            _ => Self::Failed,
        }
    }
}

/// A random wait in [`BUSY`] from `random`, any number the app drew.
pub fn busy_wait(random: u64) -> Duration {
    let (least, most) = BUSY;
    let span = u64::try_from(most.saturating_sub(least).as_millis()).unwrap_or(u64::MAX);
    least + Duration::from_millis(random % span.saturating_add(1))
}

/// What to do now, from [`Schedule::next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Start an automatic sync with this device.
    Sync(PeerKey),
    /// Nothing yet: ask again then, or when something happens.
    At(Instant),
    /// Nothing until something happens.
    Idle,
}

/// Why a device is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// Something changed here: this device has something to send.
    Changed,
    /// It appeared: either may have something.
    Appeared,
}

/// What a schedule knows of one device.
#[derive(Debug, Clone, Default)]
struct Peer {
    /// Due, why, and the last trigger's time.
    due: Option<(Reason, Instant)>,
    present: bool,
    /// When it was last seen on the network, once it went away.
    seen: Option<Instant>,
    /// When the last sync with it began, whoever started it.
    synced: Option<Instant>,
    /// Failed tries in a row since the last trigger.
    failures: usize,
    /// Not before then, after a failure or the other being busy.
    retry: Option<Instant>,
    /// Turned automatic syncs away: not before then.
    turned_away: Option<Instant>,
}

/// When to sync automatically with each of the user's devices this one
/// knows of.
#[derive(Debug, Clone)]
pub struct Schedule {
    own: PeerKey,
    /// The other devices can reach this one (it announces itself).
    reachable: bool,
    peers: HashMap<PeerKey, Peer>,
    /// The last change here.
    changed: Option<Instant>,
    /// The automatic sync under way, with whom.
    running: Option<PeerKey>,
}

impl Schedule {
    /// A schedule for the device with key `own`; `reachable`: the other
    /// devices can reach it ([`Self::set_reachable`]).
    pub fn new(own: PeerKey, reachable: bool) -> Self {
        Self {
            own,
            reachable,
            peers: HashMap::new(),
            changed: None,
            running: None,
        }
    }

    /// Whether the other devices can reach this one: if not, it connects
    /// at once instead of waiting [`SECOND`] for one that would connect.
    pub fn set_reachable(&mut self, reachable: bool) {
        self.reachable = reachable;
    }

    /// The user's devices found on the network `now`, by key: one not seen
    /// for [`AWAY`] or more (or never) appears, and is due.
    pub fn present<'a>(&mut self, found: impl IntoIterator<Item = &'a PeerKey>, now: Instant) {
        let found: Vec<PeerKey> = found.into_iter().copied().collect();
        for (key, peer) in &mut self.peers {
            if peer.present && !found.contains(key) {
                peer.present = false;
                peer.seen = Some(now);
            }
        }
        for key in found {
            if key == self.own {
                continue;
            }
            let peer = self.peers.entry(key).or_default();
            if peer.present {
                continue;
            }
            peer.present = true;
            let away = peer
                .seen
                .is_none_or(|seen| now.saturating_duration_since(seen) >= AWAY);
            if away {
                peer.turned_away = None;
                trigger(peer, Reason::Appeared, now);
            }
        }
    }

    /// Something changed here `now` (the vault saved, `~/.ssh` changed, an
    /// Undo): every device is due once nothing else changes for [`QUIET`].
    pub fn changed(&mut self, now: Instant) {
        self.changed_but(None, now);
    }

    fn changed_but(&mut self, except: Option<&PeerKey>, now: Instant) {
        self.changed = Some(now);
        for (key, peer) in &mut self.peers {
            if Some(key) != except {
                trigger(peer, Reason::Changed, now);
            }
        }
    }

    /// The automatic sync [`Self::next`] gave is starting `now`.
    pub fn begin(&mut self, peer: &PeerKey) {
        self.running = Some(*peer);
    }

    /// A sync with `peer` that began at `began` ended `now` as `how`: one
    /// this schedule gave, or one the user started here, or one the other
    /// device started. A device it hasn't seen on the network yet (a phone
    /// that connected while it doesn't announce itself) is noted too.
    pub fn ended(&mut self, peer: &PeerKey, began: Instant, how: Ended, now: Instant) {
        if self.running.as_ref() == Some(peer) {
            self.running = None;
        }
        if *peer == self.own {
            return;
        }
        let state = self.peers.entry(*peer).or_default();
        match how {
            Ended::Synced {
                wrote_here,
                from_there,
            } => {
                // What changed while it ran still goes.
                if state.due.is_some_and(|(_, at)| at <= began) {
                    state.due = None;
                }
                state.synced = Some(began);
                state.failures = 0;
                state.retry = None;
                if from_there {
                    state.turned_away = None;
                }
                if wrote_here {
                    self.changed_but(Some(peer), now);
                }
            }
            Ended::Busy { wait } => state.retry = Some(now + wait),
            Ended::TurnedAway => state.turned_away = Some(now + TURNED_AWAY),
            Ended::Failed => {
                state.failures += 1;
                if let Some(after) = RETRIES.get(state.failures - 1) {
                    state.retry = Some(now + *after);
                } else {
                    state.due = None;
                    state.retry = None;
                }
            }
        }
    }

    /// Drops what is due, for every device: while automatic sync is off,
    /// nothing that happens makes a sync wait for it to be turned on. The
    /// next trigger after makes devices due again.
    pub fn clear(&mut self) {
        self.changed = None;
        for peer in self.peers.values_mut() {
            peer.due = None;
            peer.failures = 0;
            peer.retry = None;
        }
    }

    /// Drops only what is due because devices appeared: a device found
    /// now counts as there all along. What changed here stays due, also for
    /// a device that appeared after the change and hasn't synced since.
    /// For the moments after automatic sync is turned on, when the devices
    /// already on the network are found again.
    pub fn clear_appearances(&mut self) {
        let changed = self.changed;
        for peer in self.peers.values_mut() {
            if !matches!(peer.due, Some((Reason::Appeared, _))) {
                continue;
            }
            if let Some(at) = changed.filter(|at| peer.synced.is_none_or(|synced| synced < *at)) {
                peer.due = Some((Reason::Changed, at));
            } else {
                peer.due = None;
                peer.failures = 0;
                peer.retry = None;
            }
        }
    }

    /// Forgets a device that is no longer one of the user's.
    pub fn forget(&mut self, peer: &PeerKey) {
        self.peers.remove(peer);
    }

    /// Whether `peer` is due.
    pub fn is_due(&self, peer: &PeerKey) -> bool {
        self.peers.get(peer).is_some_and(|peer| peer.due.is_some())
    }

    /// What to do `now`: the due device present whose time came first, or
    /// when to ask again.
    pub fn next(&self, now: Instant) -> Next {
        if self.running.is_some() {
            return Next::Idle;
        }
        let soonest = self
            .peers
            .iter()
            .filter_map(|(key, peer)| Some((self.ready(key, peer)?, key)))
            .min_by(|(a, x), (b, y)| a.cmp(b).then(x.as_bytes().cmp(y.as_bytes())));
        match soonest {
            Some((at, key)) if at <= now => Next::Sync(*key),
            Some((at, _)) => Next::At(at),
            None => Next::Idle,
        }
    }

    /// When a sync with `peer` may start, if it is due and present.
    fn ready(&self, key: &PeerKey, peer: &Peer) -> Option<Instant> {
        let (reason, at) = peer.due?;
        if !peer.present {
            return None;
        }
        let from = match reason {
            Reason::Changed => self.changed.unwrap_or(at) + QUIET,
            // Both found each other: the key that sorts first connects.
            Reason::Appeared if self.reachable && self.own.as_bytes() > key.as_bytes() => {
                at + SECOND
            }
            Reason::Appeared => at,
        };
        [
            Some(from),
            peer.synced.map(|synced| synced + BETWEEN),
            peer.retry,
            peer.turned_away,
        ]
        .into_iter()
        .flatten()
        .max()
    }
}

/// Marks `peer` due for `reason` at `now`: a change here outweighs its
/// appearing, as this device then has something to send. A trigger starts
/// the retries afresh.
fn trigger(peer: &mut Peer, reason: Reason, now: Instant) {
    let reason = match peer.due {
        Some((Reason::Changed, _)) => Reason::Changed,
        _ => reason,
    };
    peer.due = Some((reason, now));
    peer.failures = 0;
    peer.retry = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::Identity;

    /// Two keys, the first sorting before the second.
    fn keys() -> (PeerKey, PeerKey) {
        let (a, b) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        if a.as_bytes() < b.as_bytes() {
            (a, b)
        } else {
            (b, a)
        }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// A schedule of `own` with `peers` present from `t0` on, whose
    /// appearing was synced already.
    fn settled(own: PeerKey, peers: &[PeerKey], t0: Instant) -> Schedule {
        let mut schedule = Schedule::new(own, true);
        schedule.present(peers, t0);
        for peer in peers {
            schedule.ended(
                peer,
                t0,
                Ended::Synced {
                    wrote_here: false,
                    from_there: false,
                },
                t0,
            );
        }
        assert_eq!(schedule.next(t0), Next::Idle);
        schedule
    }

    fn synced(schedule: &mut Schedule, peer: &PeerKey, at: Instant, wrote_here: bool) {
        schedule.begin(peer);
        schedule.ended(
            peer,
            at,
            Ended::Synced {
                wrote_here,
                from_there: false,
            },
            at,
        );
    }

    #[test]
    fn cleared_nothing_is_due_until_the_next_trigger() {
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        let t = t0 + BETWEEN;
        schedule.changed(t);
        schedule.clear();
        assert!(!schedule.is_due(&peer));
        assert_eq!(schedule.next(t + QUIET), Next::Idle);
        // The next change counts from itself.
        schedule.changed(t + secs(60));
        assert_eq!(schedule.next(t + secs(60)), Next::At(t + secs(60) + QUIET));
    }

    #[test]
    fn clearing_appearances_keeps_what_changed_here_due() {
        let (own, peer) = keys();
        let (_, other) = keys();
        let (_, third) = keys();
        let t0 = Instant::now();
        let mut schedule = Schedule::new(own, true);
        // Found again: due no more.
        schedule.present(&[peer], t0);
        schedule.clear_appearances();
        assert!(!schedule.is_due(&peer));
        assert_eq!(schedule.next(t0 + QUIET), Next::Idle);
        // A change here, then one appears: the change still goes to both.
        schedule.changed(t0 + secs(2));
        schedule.present(&[peer, other], t0 + secs(3));
        schedule.clear_appearances();
        assert!(schedule.is_due(&peer) && schedule.is_due(&other));
        assert!(matches!(
            schedule.next(t0 + secs(2) + QUIET),
            Next::Sync(due) if due == peer || due == other
        ));
        // One that synced since the change only appears: it isn't due.
        synced(&mut schedule, &peer, t0 + secs(20), false);
        synced(&mut schedule, &other, t0 + secs(20), false);
        schedule.present(&[peer, other, third], t0 + secs(21));
        schedule.ended(
            &third,
            t0 + secs(21),
            Ended::Synced {
                wrote_here: false,
                from_there: true,
            },
            t0 + secs(21),
        );
        schedule.present(&[peer, other], t0 + secs(22));
        schedule.present(&[peer, other, third], t0 + secs(22) + AWAY);
        assert!(schedule.is_due(&third));
        schedule.clear_appearances();
        assert!(!schedule.is_due(&third));
    }

    #[test]
    fn a_change_makes_devices_due_after_fifteen_quiet_seconds() {
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        let t = t0 + BETWEEN;
        schedule.changed(t);
        assert!(schedule.is_due(&peer));
        assert_eq!(schedule.next(t), Next::At(t + QUIET));
        // Each edit pushes it back.
        schedule.changed(t + secs(10));
        assert_eq!(schedule.next(t + secs(15)), Next::At(t + secs(25)));
        assert_eq!(schedule.next(t + secs(25)), Next::Sync(peer));
        synced(&mut schedule, &peer, t + secs(25), false);
        assert!(!schedule.is_due(&peer));
        assert_eq!(schedule.next(t + secs(30)), Next::Idle);
    }

    #[test]
    fn two_minutes_go_between_syncs_with_one_device() {
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        schedule.changed(t0 + secs(1));
        // Quiet after 16 seconds, but the last sync began at t0.
        assert_eq!(schedule.next(t0 + secs(16)), Next::At(t0 + BETWEEN));
        assert_eq!(schedule.next(t0 + BETWEEN), Next::Sync(peer));
    }

    #[test]
    fn a_change_while_it_syncs_still_goes() {
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        let t = t0 + BETWEEN;
        schedule.changed(t);
        let began = t + QUIET;
        schedule.begin(&peer);
        schedule.changed(began + secs(1));
        schedule.ended(
            &peer,
            began,
            Ended::Synced {
                wrote_here: false,
                from_there: false,
            },
            began + secs(2),
        );
        assert!(schedule.is_due(&peer));
        assert_eq!(schedule.next(began + secs(2)), Next::At(began + BETWEEN));
    }

    #[test]
    fn a_sync_that_wrote_here_makes_the_others_due_not_its_own() {
        let (own, a) = keys();
        let b = Identity::generate().unwrap().public();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[a, b], t0);
        let t = t0 + BETWEEN;
        schedule.present([&a, &b], t);
        synced(&mut schedule, &a, t, true);
        assert!(!schedule.is_due(&a));
        assert!(schedule.is_due(&b));
        assert_eq!(schedule.next(t + QUIET), Next::Sync(b));
        // One that only the other side took from doesn't.
        synced(&mut schedule, &b, t + QUIET, false);
        assert!(!schedule.is_due(&a) && !schedule.is_due(&b));
    }

    #[test]
    fn a_sync_with_a_device_not_seen_yet_that_wrote_here_makes_the_others_due() {
        let (own, a) = keys();
        let phone = Identity::generate().unwrap().public();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[a], t0);
        let t = t0 + BETWEEN;
        // A phone that doesn't announce itself syncs into this device.
        synced(&mut schedule, &phone, t, true);
        assert!(schedule.is_due(&a));
        assert_eq!(schedule.next(t + QUIET), Next::Sync(a));
        // It isn't dialled until it is seen, and then not within
        // `BETWEEN` of that sync.
        assert!(!schedule.is_due(&phone));
        schedule.present([&a, &phone], t + QUIET);
        assert!(schedule.is_due(&phone));
        schedule.begin(&a);
        synced(&mut schedule, &a, t + QUIET, false);
        assert_eq!(schedule.next(t + QUIET), Next::At(t + BETWEEN));
    }

    #[test]
    fn failures_are_tried_again_after_one_five_and_fifteen_minutes_then_not() {
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        let mut t = t0 + BETWEEN;
        schedule.changed(t.checked_sub(QUIET).unwrap());
        for wait in RETRIES {
            assert_eq!(schedule.next(t), Next::Sync(peer));
            schedule.begin(&peer);
            schedule.ended(&peer, t, Ended::Failed, t);
            assert_eq!(schedule.next(t), Next::At(t + wait));
            t += wait;
        }
        assert_eq!(schedule.next(t), Next::Sync(peer));
        schedule.begin(&peer);
        schedule.ended(&peer, t, Ended::Failed, t);
        assert!(!schedule.is_due(&peer));
        assert_eq!(schedule.next(t + secs(3600)), Next::Idle);
        // The next trigger starts them afresh.
        schedule.changed(t);
        assert_eq!(schedule.next(t + QUIET), Next::Sync(peer));
        schedule.ended(&peer, t + QUIET, Ended::Failed, t + QUIET);
        assert_eq!(schedule.next(t + QUIET), Next::At(t + QUIET + RETRIES[0]));
        assert_eq!(Ended::of(PairingFailure::Unreachable), Ended::Failed);
    }

    #[test]
    fn a_busy_device_is_tried_again_in_five_to_thirty_seconds() {
        assert_eq!(busy_wait(0), BUSY.0);
        assert_eq!(busy_wait(25_000), BUSY.1);
        for random in [1, 7_777, 123_456_789, u64::MAX] {
            let wait = busy_wait(random);
            assert!(BUSY.0 <= wait && wait <= BUSY.1, "{wait:?}");
        }
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        let t = t0 + BETWEEN;
        schedule.changed(t.checked_sub(QUIET).unwrap());
        schedule.begin(&peer);
        schedule.ended(&peer, t, Ended::Busy { wait: secs(7) }, t);
        assert_eq!(schedule.next(t), Next::At(t + secs(7)));
        assert_eq!(schedule.next(t + secs(7)), Next::Sync(peer));
    }

    #[test]
    fn a_device_appears_after_two_minutes_away_not_on_a_new_name() {
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        // Gone for a moment (its presence name rotated): not appearing.
        schedule.present([], t0 + secs(200));
        schedule.present([&peer], t0 + secs(230));
        assert!(!schedule.is_due(&peer));
        // Gone for two minutes: it appears, and is due.
        schedule.present([], t0 + secs(300));
        assert_eq!(schedule.next(t0 + secs(300)), Next::Idle);
        let back = t0 + secs(300) + AWAY;
        schedule.present([&peer], back);
        assert!(schedule.is_due(&peer));
        // This key sorts first: it connects at once.
        assert_eq!(schedule.next(back), Next::Sync(peer));
        // A device that isn't there isn't synced with, due or not.
        schedule.present([], back);
        assert_eq!(schedule.next(back), Next::Idle);
    }

    #[test]
    fn the_key_that_sorts_first_connects_the_other_after_twenty_seconds() {
        let (first, second) = keys();
        let t0 = Instant::now();
        let mut early = Schedule::new(first, true);
        let mut late = Schedule::new(second, true);
        early.present([&second], t0);
        late.present([&first], t0);
        assert_eq!(early.next(t0), Next::Sync(second));
        assert_eq!(late.next(t0), Next::At(t0 + SECOND));
        // The first one's sync, taken there, settles it on both.
        late.ended(
            &first,
            t0 + secs(1),
            Ended::Synced {
                wrote_here: false,
                from_there: true,
            },
            t0 + secs(2),
        );
        assert_eq!(late.next(t0 + SECOND), Next::Idle);
        // One the others can't reach doesn't wait.
        let mut hidden = Schedule::new(second, false);
        hidden.present([&first], t0);
        assert_eq!(hidden.next(t0), Next::Sync(first));
        // Something to send: it connects whatever its key.
        let mut sender = Schedule::new(second, true);
        sender.present([&first], t0);
        sender.changed(t0);
        assert_eq!(sender.next(t0 + QUIET), Next::Sync(first));
    }

    #[test]
    fn a_device_that_turns_automatic_syncs_away_waits_an_hour() {
        let (own, peer) = keys();
        let t0 = Instant::now();
        let mut schedule = settled(own, &[peer], t0);
        let t = t0 + BETWEEN;
        schedule.changed(t.checked_sub(QUIET).unwrap());
        schedule.begin(&peer);
        schedule.ended(&peer, t, Ended::of(PairingFailure::AutoOff), t);
        assert_eq!(schedule.next(t + secs(60)), Next::At(t + TURNED_AWAY));
        schedule.changed(t + secs(60));
        assert_eq!(schedule.next(t + secs(120)), Next::At(t + TURNED_AWAY));
        // A sync it starts from there says it takes part again.
        schedule.ended(
            &peer,
            t + secs(130),
            Ended::Synced {
                wrote_here: false,
                from_there: true,
            },
            t + secs(131),
        );
        schedule.changed(t + secs(140));
        assert_eq!(
            schedule.next(t + secs(140) + QUIET),
            Next::At(t + secs(130) + BETWEEN)
        );
        // Appearing again does too.
        schedule.ended(&peer, t + secs(400), Ended::TurnedAway, t + secs(400));
        schedule.present([], t + secs(400));
        schedule.present([&peer], t + secs(400) + AWAY);
        assert_eq!(
            schedule.next(t + secs(400) + AWAY),
            Next::Sync(peer),
            "{schedule:?}"
        );
    }

    #[test]
    fn one_sync_at_a_time_and_none_with_itself() {
        let (own, a) = keys();
        let b = Identity::generate().unwrap().public();
        let t0 = Instant::now();
        let mut schedule = Schedule::new(own, false);
        schedule.present([&a, &b, &own], t0);
        assert!(!schedule.is_due(&own));
        let Next::Sync(first) = schedule.next(t0) else {
            panic!("nothing to sync")
        };
        schedule.begin(&first);
        assert_eq!(schedule.next(t0), Next::Idle);
        schedule.ended(
            &first,
            t0,
            Ended::Synced {
                wrote_here: false,
                from_there: false,
            },
            t0 + secs(1),
        );
        let other = if first == a { b } else { a };
        assert_eq!(schedule.next(t0 + secs(1)), Next::Sync(other));
        schedule.forget(&other);
        assert_eq!(schedule.next(t0 + secs(1)), Next::Idle);
    }
}
