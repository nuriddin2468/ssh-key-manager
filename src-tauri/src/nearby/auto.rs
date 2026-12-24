//! Syncing automatically with the user's devices on this network
//! (`docs/auto-sync.md`).
//!
//! A thread feeds the core's [`Schedule`] from what happens here (the vault
//! saved by the user, `~/.ssh/config` or `known_hosts` changed, an Undo),
//! from presence (the user's devices found) and from every sync that ends,
//! and starts the syncs it gives through the conversation slot, one at a
//! time. Only while the switch is on and the vault unlocked, and only with
//! a device whose `Hello` said it knows automatic syncs
//! ([`SyncState::knows_auto`]): any other is left out of the schedule, so
//! it is never dialled.
//!
//! Nobody sees one: the slot says it is automatic ([`super::Pairing::auto`]),
//! so the page shows no dialog for it, and it reads and writes the vault
//! quietly, so it never counts as use. A conversation the user starts waits
//! for one to end instead of failing ([`AUTO_WAIT`]).
//!
//! [`SyncState::knows_auto`]: sshkm_core::p2p::conversation::SyncState::knows_auto

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::KnownHosts;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::{PairingFailure, PairingPhase, store};
use sshkm_core::sync::auto::{self, Next, Note, Outcome, Schedule, Tries};
use tauri::Manager;
use tauri_plugin_notification::NotificationExt as _;

use super::{Goal, Nearby};
use crate::confirm::Localized;
use crate::error::AppResult;

/// How often the thread looks at presence and the switch, at the least.
const TICK: Duration = Duration::from_secs(1);
/// After the switch turns on, how long devices found count as there all
/// along, not as appearing: turning it on starts browsing when announcing
/// is off, and turning it on starts no sync.
const SETTLE: Duration = Duration::from_secs(15);
/// How long a conversation the user starts waits for an automatic sync to
/// end, before it asks that sync to stop.
pub(super) const AUTO_WAIT: Duration = Duration::from_secs(2 * 60);
/// How long one still going after [`AUTO_WAIT`] has to stop, once asked
/// to, before what the user started fails as busy.
pub(super) const AUTO_STOP: Duration = Duration::from_secs(15);

/// What happened, for the thread.
pub(super) enum Event {
    /// Something changed here: the vault saved by the user, an Undo.
    Changed,
    /// A file in `~/.ssh` changed: a change here unless the config and
    /// `known_hosts` are as a sync wrote them.
    Files,
    /// A sync with one of the user's devices ended.
    Ended(Box<Done>),
}

/// A sync that ended.
pub(super) struct Done {
    pub peer: PeerKey,
    /// The other device's name, as the vault keeps it.
    pub name: Option<String>,
    pub began: Instant,
    /// This computer started it.
    pub outgoing: bool,
    pub auto: bool,
    pub end: PairingPhase,
    /// This computer's vault was locked when it ended: a sync that failed
    /// for it failed because of this side, not the other.
    pub locked_here: bool,
}

impl Done {
    fn outcome(&self) -> Outcome<'_> {
        Outcome {
            end: &self.end,
            outgoing: self.outgoing,
            auto: self.auto,
            locked_here: self.locked_here,
        }
    }
}

/// What a device's row says of automatic syncs with it, while they are on
/// here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub enum AutoNote {
    /// It hasn't synced since this version: it syncs automatically once
    /// the user has synced with it by hand, if it knows automatic syncs.
    Learn,
    /// A sync showed it doesn't know automatic syncs (an older version):
    /// it syncs only when the user syncs, until it is updated.
    Old,
    /// Automatic sync is off there: it syncs only when the user syncs.
    Off,
    /// The last [`auto::FAILING_AFTER`] tries while it was here failed,
    /// the last for `reason`.
    Failing { reason: PairingFailure },
}

impl From<Note> for AutoNote {
    fn from(note: Note) -> Self {
        match note {
            Note::Learn => Self::Learn,
            Note::Old => Self::Old,
            Note::Off => Self::Off,
            Note::Failing { reason } => Self::Failing { reason },
        }
    }
}

/// The state of automatic syncs the rest of the app reads.
#[derive(Default)]
pub(super) struct Auto {
    events: Mutex<Option<Sender<Event>>>,
    tries: Mutex<HashMap<PeerKey, Tries>>,
    /// The revisions of `~/.ssh/config` and `known_hosts` the last syncs
    /// wrote: the watcher's word of them is no change here.
    written: Mutex<HashSet<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Nearby {
    /// Starts the thread, for the life of the app.
    pub(super) fn watch_auto(self: Arc<Self>) {
        let (sender, events) = mpsc::channel();
        *lock(&self.auto.events) = Some(sender);
        thread::spawn(move || self.run_auto(&events));
    }

    fn auto_event(&self, event: Event) {
        if let Some(events) = lock(&self.auto.events).as_ref() {
            let _ = events.send(event);
        }
    }

    /// Something changed here: the user's devices are due.
    pub fn auto_changed(&self) {
        self.auto_event(Event::Changed);
    }

    /// A file in `~/.ssh` changed.
    pub(super) fn auto_files(&self) {
        self.auto_event(Event::Files);
    }

    /// A sync with one of the user's devices ended.
    pub(super) fn auto_ended(&self, done: Done) {
        self.auto_event(Event::Ended(Box::new(done)));
    }

    /// The switch: whether this computer syncs automatically with the
    /// user's devices that do too.
    pub fn auto_on(&self) -> bool {
        self.lock().settings.auto == Some(true)
    }

    /// Turns automatic sync on or off. Turning it on starts nothing: the
    /// next change here or device appearing does.
    pub fn set_auto(self: &Arc<Self>, on: bool) -> AppResult<super::NearbyStatus> {
        {
            let mut inner = self.lock();
            let settings = super::Settings {
                auto: on.then_some(true),
                ..inner.settings.clone()
            };
            self.save(&mut inner, settings)?;
        }
        // Browsing goes on without announcing while it is on.
        self.reconcile_presence();
        Ok(self.changed())
    }

    /// Notes that a sync wrote `~/.ssh/config` or `known_hosts` as these
    /// revisions.
    pub(super) fn auto_wrote(&self, revisions: impl IntoIterator<Item = String>) {
        let mut written = lock(&self.auto.written);
        written.clear();
        written.extend(revisions);
    }

    /// What `peer`'s row says of automatic syncs, with `knows_auto` from
    /// its sync state ([`SyncState::knows_auto`]) and `here` whether it is
    /// on the network now.
    pub(super) fn auto_note(
        &self,
        peer: &PeerKey,
        knows_auto: Option<bool>,
        here: bool,
    ) -> Option<AutoNote> {
        if !self.auto_on() {
            return None;
        }
        let tries = lock(&self.auto.tries)
            .get(peer)
            .copied()
            .unwrap_or_default();
        auto::note(knows_auto, &tries, here).map(AutoNote::from)
    }

    fn run_auto(self: &Arc<Self>, events: &Receiver<Event>) {
        let mut kept: Option<Schedule> = None;
        let mut files = self.ssh_revisions();
        // Whether each device found said it knows automatic syncs: read
        // again once a sync with it ended.
        let mut knows: HashMap<PeerKey, bool> = HashMap::new();
        let mut wait = TICK;
        let mut switch = self.auto_on();
        let mut settle_until: Option<Instant> = None;
        loop {
            let first = match events.recv_timeout(wait) {
                Ok(event) => Some(event),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            wait = TICK;
            let now = Instant::now();
            let was = std::mem::replace(&mut switch, self.auto_on());
            let settling = settles(was, switch, now, &mut settle_until);
            // Off, or locked: nothing that happens makes a sync due, and
            // this computer's identity isn't asked for (made, at the first
            // start) until it is on.
            let me = (switch && self.unlocked())
                .then(|| self.identity().ok())
                .flatten()
                .map(|identity| identity.public());
            if me.is_none()
                && let Some(schedule) = kept.as_mut()
            {
                idle(schedule, !switch, now);
            }
            if let Some(me) = me {
                kept.get_or_insert_with(|| Schedule::new(me, false));
            }
            let on = me.is_some();
            for event in first.into_iter().chain(events.try_iter()) {
                match event {
                    Event::Changed => {
                        if let Some(schedule) = kept.as_mut().filter(|_| on) {
                            schedule.changed(now);
                        }
                    }
                    Event::Files => {
                        let now_files = self.ssh_revisions();
                        let changed = self.changed_by_user(&files, &now_files);
                        files = now_files;
                        if changed && let Some(schedule) = kept.as_mut().filter(|_| on) {
                            schedule.changed(now);
                        }
                    }
                    Event::Ended(done) => {
                        knows.remove(&done.peer);
                        // What a sync wrote is no change of the user's.
                        files = self.ssh_revisions();
                        // Heard while locked or off too: an automatic sync
                        // a lock ended is over, and the next may start.
                        self.note_ended(kept.as_mut(), &done, now);
                    }
                }
            }
            let found = self.own_found_keys();
            // A device away comes back with its tries afresh.
            lock(&self.auto.tries).retain(|key, _| found.contains(key));
            let Some(schedule) = kept.as_mut().filter(|_| on) else {
                continue;
            };
            let present: Vec<PeerKey> = found
                .iter()
                .filter(|key| {
                    *knows.entry(**key).or_insert_with(|| {
                        store::load(&self.data_dir, key).knows_auto == Some(true)
                    })
                })
                .copied()
                .collect();
            schedule.present(&present, now);
            schedule.set_reachable(self.announced());
            // Just turned on: the devices found count as there all along.
            // What changed here meanwhile still goes.
            if settling {
                schedule.clear_appearances();
            }
            wait = match schedule.next(now) {
                Next::Sync(peer) => {
                    if self.start_auto(&peer) {
                        schedule.begin(&peer);
                    }
                    TICK
                }
                Next::At(at) => at
                    .saturating_duration_since(now)
                    .clamp(Duration::from_millis(10), TICK),
                Next::Idle => TICK,
            };
        }
    }

    /// Tells the schedule and the rows how a sync ended, and the user when
    /// it left changes waiting for them.
    fn note_ended(&self, schedule: Option<&mut Schedule>, done: &Done, now: Instant) {
        let how = {
            let mut tries = lock(&self.auto.tries);
            let tries = tries.entry(done.peer).or_default();
            tries.heard(&done.outcome(), OsRng.next_u64())
        };
        if let Some(schedule) = schedule {
            schedule.heard(&done.peer, done.began, how, now);
        }
        if let PairingPhase::Synced { summary } = &done.end
            && (summary.deferred > 0 || summary.conflicts > 0)
        {
            self.notify_waits(&done.peer, done.name.as_deref().unwrap_or_default());
        }
        // The tray's line for what waits.
        if let Some(app) = self.app.get() {
            crate::tray::refresh(app);
        }
    }

    /// The system notification for changes that wait for the user, once a
    /// day for each device, and only while the window isn't in front. It
    /// never says what waits.
    fn notify_waits(&self, peer: &PeerKey, name: &str) {
        if self.in_front() {
            return;
        }
        let today = chrono::Local::now().date_naive().to_string();
        {
            let mut inner = self.lock();
            let Some(notified) = notify_today(&inner.settings.notified, peer, &today) else {
                return;
            };
            let settings = super::Settings {
                notified,
                ..inner.settings.clone()
            };
            if let Err(error) = self.save(&mut inner, settings) {
                log::warn!("nearby: the notification's day was not kept: {error}");
            }
        }
        let body = Localized::new(
            format!("Changes from {name} wait for you in My devices"),
            format!("Изменения от {name} ждут вас в разделе «Мои устройства»"),
            format!("{name} oʻzgarishlari «Mening qurilmalarim» boʻlimida sizni kutmoqda"),
        );
        self.notify_user(&body);
    }

    /// Whether the user looks at the app's window now.
    pub(super) fn in_front(&self) -> bool {
        let window = self
            .app()
            .ok()
            .and_then(|app| app.get_webview_window("main"));
        window.is_some_and(|window| {
            window.is_visible().unwrap_or(false) && window.is_focused().unwrap_or(false)
        })
    }

    /// Shows a system notification.
    pub(super) fn notify_user(&self, body: &Localized) {
        let Ok(app) = self.app() else {
            return;
        };
        let shown = app
            .notification()
            .builder()
            .title("SSH Key Manager")
            .body(body.pick())
            .show();
        if let Err(error) = shown {
            log::warn!("nearby: no notification: {error}");
        }
    }

    /// Starts an automatic sync with `peer`, if it is found and the slot is
    /// free; `false` otherwise, to try again at the next tick.
    fn start_auto(self: &Arc<Self>, peer: &PeerKey) -> bool {
        let Ok(identity) = self.identity() else {
            return false;
        };
        let Some((meets, addresses)) = self.lock().own_targets(Some(peer)).pop() else {
            return false;
        };
        let Ok((id, answers, cancelled)) = self.claim_auto(*peer) else {
            return false;
        };
        let nearby = Arc::clone(self);
        thread::spawn(move || {
            nearby.connect_and_run(
                id,
                &addresses,
                &identity,
                Goal::AutoSync(meets),
                answers,
                &cancelled,
            );
        });
        true
    }

    /// The keys of the user's devices found on the network now.
    fn own_found_keys(&self) -> Vec<PeerKey> {
        let mut keys: Vec<PeerKey> = self
            .lock()
            .own_found
            .values()
            .map(|found| found.meets.peer)
            .collect();
        keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        keys.dedup();
        keys
    }

    pub(super) fn unlocked(&self) -> bool {
        self.state().is_ok_and(|state| state.vault.is_unlocked())
    }

    /// The revisions of `~/.ssh/config` and `known_hosts` now; empty for
    /// one that can't be read.
    fn ssh_revisions(&self) -> [String; 2] {
        let Ok(state) = self.state() else {
            return Default::default();
        };
        [
            SshConfig::load(&state.paths.config)
                .map(|config| config.revision())
                .unwrap_or_default(),
            KnownHosts::load(&state.paths.known_hosts)
                .map(|known| known.revision())
                .unwrap_or_default(),
        ]
    }

    /// Whether a file is `now` other than `before`, and not as the last
    /// sync wrote it.
    fn changed_by_user(&self, before: &[String; 2], now: &[String; 2]) -> bool {
        let written = lock(&self.auto.written);
        before
            .iter()
            .zip(now)
            .any(|(before, now)| before != now && !written.contains(now))
    }
}

/// The days of the notifications kept, with `peer` noted `today`, if no
/// notification for it went today: only today's are kept.
fn notify_today(
    notified: &BTreeMap<String, String>,
    peer: &PeerKey,
    today: &str,
) -> Option<BTreeMap<String, String>> {
    let peer = peer.to_string();
    if notified.get(&peer).map(String::as_str) == Some(today) {
        return None;
    }
    let mut kept: BTreeMap<String, String> = notified
        .iter()
        .filter(|(_, day)| *day == today)
        .map(|(key, day)| (key.clone(), day.clone()))
        .collect();
    kept.insert(peer, today.to_owned());
    Some(kept)
}

/// Locked, or switched off (`off`): no device counts as found (browsing
/// stops with the lock), so one found again after
/// [`AWAY`](sshkm_core::sync::auto::AWAY) — this computer unlocking after a
/// while — appears and is synced with. A lock keeps what is due: a change
/// whose sync it cut off, or that was still quiet, goes once the device is
/// found again. Switched off, nothing stays due.
fn idle(schedule: &mut Schedule, off: bool, now: Instant) {
    if off {
        schedule.clear();
    }
    schedule.present(std::iter::empty(), now);
}

/// Whether the switch has just turned on (`was` → `switch`): for
/// [`SETTLE`] after it did, what happens makes no sync due.
fn settles(was: bool, switch: bool, now: Instant, until: &mut Option<Instant>) -> bool {
    if switch && !was {
        *until = Some(now + SETTLE);
    }
    switch && until.is_some_and(|until| now < until)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultRuntime;
    use sshkm_core::SecretString;
    use sshkm_core::p2p::Identity;
    use sshkm_core::vault::Vault;

    #[test]
    fn unlocking_after_a_while_syncs_with_the_devices_found_again() {
        let me = Identity::generate().unwrap().public();
        let peer = Identity::generate().unwrap().public();
        let start = Instant::now();
        let mut schedule = Schedule::new(me, false);
        schedule.present(&[peer], start);
        schedule.clear();
        assert_eq!(schedule.next(start), Next::Idle, "there all along");
        // Locked for ten minutes: the first ticks after the unlock find no
        // device yet, then it is found again.
        for minute in 0..10 {
            idle(
                &mut schedule,
                false,
                start + Duration::from_secs(60 * minute),
            );
        }
        let unlocked = start + Duration::from_secs(600);
        schedule.present(&[], unlocked);
        schedule.present(&[peer], unlocked + Duration::from_secs(1));
        assert_eq!(
            schedule.next(unlocked + Duration::from_secs(1)),
            Next::Sync(peer),
            "it appears"
        );
        // A lock of a few seconds isn't being away.
        let mut schedule = Schedule::new(me, false);
        schedule.present(&[peer], start);
        schedule.clear();
        idle(&mut schedule, false, start + Duration::from_secs(5));
        schedule.present(&[peer], start + Duration::from_secs(10));
        assert_eq!(schedule.next(start + Duration::from_secs(10)), Next::Idle);
    }

    /// A change, then the lid closes within its quiet time: after a lock of
    /// 30 s, too short to be away, the change still goes once the device is
    /// found again. Switched off instead, it doesn't.
    #[test]
    fn a_lock_keeps_a_change_due_and_switching_off_drops_it() {
        let me = Identity::generate().unwrap().public();
        let peer = Identity::generate().unwrap().public();
        let at = |start: Instant, seconds| start + Duration::from_secs(seconds);
        for off in [false, true] {
            let start = Instant::now();
            let mut schedule = Schedule::new(me, false);
            schedule.present(&[peer], start);
            schedule.clear();
            schedule.changed(start);
            for second in [5, 15, 25, 35] {
                idle(&mut schedule, off, at(start, second));
            }
            // Unlocked (or on again): the first ticks find nobody, then it.
            schedule.present(&[], at(start, 35));
            schedule.present(&[peer], at(start, 37));
            let expected = if off { Next::Idle } else { Next::Sync(peer) };
            assert_eq!(schedule.next(at(start, 37)), expected, "off: {off}");
        }
    }

    #[test]
    fn a_change_saved_in_the_vault_makes_the_devices_due() {
        let dir = tempfile::tempdir().unwrap();
        let backups = dir.path().join("backups");
        let runtime = VaultRuntime::new(dir.path().to_path_buf());
        let nearby = Arc::new(Nearby::new(dir.path().to_path_buf()));
        let (sender, events) = mpsc::channel();
        *lock(&nearby.auto.events) = Some(sender);
        nearby.hear_saves(&runtime);
        let master = SecretString::from("master");
        let (vault, _) = Vault::create(&runtime.paths(), &master).unwrap();
        runtime.set_unlocked(vault);
        assert!(events.try_recv().is_err(), "unlocking changes nothing");
        let failed: AppResult<()> = runtime.change_then_save_or(
            |_| Ok(()),
            |_| Err(sshkm_core::Error::NotFound("space".into())),
            || {},
        );
        assert!(failed.is_err());
        assert!(events.try_recv().is_err(), "nothing was saved");
        runtime
            .change_then_save_or(|_| Ok(()), |vault| vault.save(&backups), || {})
            .unwrap();
        assert!(matches!(events.try_recv(), Ok(Event::Changed)));
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn an_automatic_sync_called_off_or_locked_here_lets_the_next_one_start() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let me = Identity::generate().unwrap().public();
        let peer = Identity::generate().unwrap().public();
        let at = |start: Instant, seconds| start + Duration::from_secs(seconds);
        for (reason, locked_here) in [
            (PairingFailure::Cancelled, false),
            (PairingFailure::VaultLocked, true),
            (PairingFailure::Declined, false),
        ] {
            let start = Instant::now();
            let mut schedule = Schedule::new(me, false);
            schedule.present(&[peer], start);
            assert_eq!(schedule.next(start), Next::Sync(peer));
            schedule.begin(&peer);
            let done = Done {
                peer,
                name: None,
                began: start,
                outgoing: true,
                auto: true,
                end: PairingPhase::Failed { reason },
                locked_here,
            };
            nearby.note_ended(Some(&mut schedule), &done, at(start, 1));
            // It said nothing of the device: the next change goes as ever.
            schedule.changed(at(start, 2));
            assert_eq!(
                schedule.next(at(start, 2) + auto::QUIET),
                Next::Sync(peer),
                "{reason:?}"
            );
        }
    }

    #[test]
    fn turning_the_switch_on_makes_nothing_due_for_a_while() {
        let start = Instant::now();
        let mut until = None;
        // On when the app starts: an unlock syncs at once.
        assert!(!settles(true, true, start, &mut until));
        assert!(!settles(true, false, start, &mut until));
        // Turned on: devices found meanwhile were there all along.
        assert!(settles(false, true, start, &mut until));
        assert!(settles(true, true, start + SETTLE / 2, &mut until));
        assert!(!settles(true, true, start + SETTLE, &mut until));
        // Off and on again: afresh.
        let later = start + SETTLE * 3;
        assert!(!settles(true, false, later, &mut until));
        assert!(settles(false, true, later, &mut until));
    }

    #[test]
    fn changes_that_wait_are_told_once_a_day_as_the_user_counts_days() {
        let (one, two) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        let today = notify_today(&BTreeMap::new(), &one, "2026-12-14").unwrap();
        assert_eq!(notify_today(&today, &one, "2026-12-14"), None);
        let both = notify_today(&today, &two, "2026-12-14").unwrap();
        assert_eq!(both.len(), 2);
        // A new day: yesterday's go.
        let next = notify_today(&both, &one, "2026-12-15").unwrap();
        assert_eq!(
            next.into_iter().collect::<Vec<_>>(),
            vec![(one.to_string(), "2026-12-15".to_owned())]
        );
    }

    #[test]
    fn a_row_tells_a_device_not_heard_from_one_that_showed_it_is_older() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let peer = Identity::generate().unwrap().public();
        assert_eq!(nearby.auto_note(&peer, None, true), None, "off here");
        nearby.lock().settings.auto = Some(true);
        assert_eq!(nearby.auto_note(&peer, None, true), Some(AutoNote::Learn));
        assert_eq!(
            nearby.auto_note(&peer, Some(false), true),
            Some(AutoNote::Old)
        );
        assert_eq!(nearby.auto_note(&peer, Some(true), true), None);
    }
}
