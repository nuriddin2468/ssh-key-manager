//! Automatic syncs on the phone (`docs/auto-sync.md`, section 5): who is
//! dialled, what the rows say, what a computer's automatic sync shows, and
//! what a lock leaves.

use std::cell::Cell;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use sshkm_core::p2p::conversation::{PairingFailure, PairingPhase, store};
use sshkm_core::p2p::{Message, PeerKey, accept_own, connect_own};

use super::sync::Goal;
use super::sync_tests::{
    MASTER, Pair, SyncUser, add_login, paired, report, sync, sync_for, titles,
};
use super::*;

/// The computer as the phone finds it on the network.
fn found(pair: &Pair) -> FoundDevice {
    FoundDevice {
        key: pair.computer.key(),
        addresses: Vec::new(),
        under: None,
    }
}

thread_local! {
    /// How long the phone has slept, for the test on this thread.
    pub(super) static SLEPT: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

fn computer_key(pair: &Pair) -> PeerKey {
    PeerKey::from_base64(&pair.computer.key()).unwrap()
}

/// What the phone's row of the computer says of automatic syncs, with the
/// computer found on the network or not.
fn row(pair: &Pair, here: bool) -> Option<AutoNote> {
    let here = if here {
        vec![pair.computer.key()]
    } else {
        Vec::new()
    };
    pair.phone
        .my_devices(here)
        .unwrap()
        .into_iter()
        .find(|device| device.key == pair.computer.key())
        .unwrap()
        .auto
}

/// Both switches on, past the moments after; taught by one sync by hand.
fn taught() -> Pair {
    let pair = paired();
    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    for device in [&pair.phone, &pair.computer] {
        device.set_auto_sync(true, true);
        device.auto_settled();
    }
    pair
}

fn ten_minutes_ago() -> Instant {
    Instant::now()
        .checked_sub(Duration::from_secs(10 * 60))
        .unwrap()
}

fn failed(end: &SyncEnd) -> Failure {
    match end {
        SyncEnd::Failed { reason, .. } => *reason,
        SyncEnd::Synced { .. } => panic!("synced"),
    }
}

#[test]
fn a_device_is_dialled_only_once_a_sync_by_hand_taught_it() {
    let pair = paired();
    // Off: no row says anything, and nothing is due.
    assert_eq!(row(&pair, true), None);
    pair.phone.auto_present(vec![found(&pair)]);
    assert_eq!(pair.phone.auto_next(), AutoNext::Idle);

    pair.phone.set_auto_sync(true, true);
    pair.phone.auto_settled();
    // Not heard from since this version: never dialled, and the row says
    // one sync by hand teaches it.
    assert_eq!(row(&pair, true), Some(AutoNote::Learn));
    pair.phone.auto_present(vec![found(&pair)]);
    pair.phone.auto_changed();
    assert_eq!(pair.phone.auto_next(), AutoNext::Idle);

    sync(&pair.phone, Arc::default(), &pair.computer, Arc::default());
    let key = computer_key(&pair);
    assert_eq!(store::load(&pair.phone.folder, &key).knows_auto, Some(true));
    assert_eq!(row(&pair, true), None);
    // Found now, it is due; the sync by hand just now counts, so not before
    // two minutes after it.
    pair.phone.auto_present(Vec::new());
    pair.phone.auto_present(vec![found(&pair)]);
    assert!(
        matches!(pair.phone.auto_next(), AutoNext::At { after_ms } if after_ms > 60_000),
        "{:?}",
        pair.phone.auto_next()
    );

    // Off again: nothing stays due, and the row says nothing.
    pair.phone.set_auto_sync(false, true);
    assert_eq!(pair.phone.auto_next(), AutoNext::Idle);
    assert_eq!(row(&pair, true), None);
}

#[test]
fn the_time_the_phone_slept_counts() {
    let pair = taught();
    pair.phone.auto_present(vec![found(&pair)]);
    pair.phone.auto_present(Vec::new());
    // Synced a moment ago, by any clock: nothing to do at once.
    pair.phone.auto_present(vec![found(&pair)]);
    assert!(!matches!(pair.phone.auto_next(), AutoNext::Sync { .. }));
    pair.phone.auto_present(Vec::new());

    // An hour in a pocket, for which `Instant` stands still.
    SLEPT.set(Duration::from_secs(60 * 60));
    pair.phone.auto_present(vec![found(&pair)]);
    assert_eq!(
        pair.phone.auto_next(),
        AutoNext::Sync {
            key: pair.computer.key()
        }
    );
}

#[test]
fn turning_the_switch_on_starts_no_sync() {
    let pair = taught();
    pair.phone.set_auto_sync(false, true);
    // A minute and more after the sync by hand, as the schedule counts.
    pair.phone.heard(
        computer_key(&pair),
        ten_minutes_ago(),
        true,
        false,
        &PairingPhase::Synced {
            summary: sshkm_core::p2p::conversation::SyncSummary::default(),
        },
    );
    pair.phone.set_auto_sync(true, true);
    // The devices found in the next moments count as there all along.
    pair.phone.auto_present(vec![found(&pair)]);
    assert_eq!(pair.phone.auto_next(), AutoNext::Idle);
    // What changes here meanwhile still goes.
    pair.phone.auto_changed();
    assert!(matches!(pair.phone.auto_next(), AutoNext::At { .. }));
}

#[test]
fn the_app_starting_with_the_switch_on_syncs_with_the_devices_it_finds() {
    let pair = taught();
    pair.phone.set_auto_sync(false, true);
    pair.phone.heard(
        computer_key(&pair),
        ten_minutes_ago(),
        true,
        false,
        &PairingPhase::Synced {
            summary: sshkm_core::p2p::conversation::SyncSummary::default(),
        },
    );
    // As when the app starts with it on: the first browse after the unlock
    // finds the computer, which appears and is due at once.
    pair.phone.set_auto_sync(true, false);
    pair.phone.auto_present(vec![found(&pair)]);
    assert_eq!(
        pair.phone.auto_next(),
        AutoNext::Sync {
            key: pair.computer.key()
        }
    );
}

#[test]
fn an_automatic_sync_goes_on_only_with_the_switch_on_there_and_asks_nobody() {
    let pair = taught();
    pair.computer.set_auto_sync(false, true);
    let phone_user = Arc::new(SyncUser::default());
    let (mine, theirs) = sync_for(
        Goal::Auto,
        &pair.phone,
        Arc::clone(&phone_user),
        &pair.computer,
        Arc::default(),
    );
    // Turned away there: nothing to tell this phone's user, but the row
    // says it syncs only by hand.
    assert_eq!(failed(&mine), Failure::Cancelled);
    assert_eq!(failed(&theirs), Failure::Cancelled);
    assert_eq!(row(&pair, true), Some(AutoNote::Off));
    assert_eq!(row(&pair, false), Some(AutoNote::Off));

    pair.computer.set_auto_sync(true, true);
    add_login(&pair.computer, "Bank", "b1");
    let (mine, _) = sync_for(
        Goal::Auto,
        &pair.phone,
        Arc::clone(&phone_user),
        &pair.computer,
        Arc::default(),
    );
    assert_eq!(report(&mine).logins.added, 1);
    assert!(titles(&pair.phone).contains(&"Bank".to_owned()));
    // Nobody was asked or shown anything.
    assert!(phone_user.reviews.lock().unwrap().is_empty());
    assert!(phone_user.started.lock().unwrap().is_empty());
    // It went through: on there.
    assert_eq!(row(&pair, true), None);
    // The history says nobody started it, and Undo has it.
    let history = pair.phone.sync_history();
    assert!(history[0].auto && history[0].undoable, "{history:?}");
    assert!(!history.iter().skip(1).any(|item| item.auto));
}

#[test]
fn an_automatic_syncs_vault_backup_goes_in_its_own_rotation() {
    let pair = taught();
    add_login(&pair.computer, "Bank", "b1");
    sync_for(
        Goal::Auto,
        &pair.phone,
        Arc::default(),
        &pair.computer,
        Arc::default(),
    );
    let (_, backups) = pair.phone.vault.files();
    let autos: Vec<String> = std::fs::read_dir(backups)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".auto.bak"))
        .collect();
    assert_eq!(autos.len(), 1, "{autos:?}");
}

/// The computer calls the phone's port as one on the home network does,
/// for `goal`; the phone answers through `ui`. How it ended for the
/// computer.
fn computer_calls(pair: &Pair, goal: Goal, ui: &Arc<SyncUser>) -> SyncEnd {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let caller = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, _) = listener.accept().unwrap();
    let home = [("192.168.1.40".parse().unwrap(), 24)];
    let phone_ui: Arc<dyn SyncUi> = Arc::clone(ui) as Arc<dyn SyncUi>;
    pair.phone.incoming(
        stream,
        "192.168.1.24:5000".parse().unwrap(),
        &home,
        &phone_ui,
    );
    let key = pair.computer.own_keys().swap_remove(0);
    let phone = pair.phone.identity.public();
    let session = connect_own(caller, &pair.computer.identity, &key, phone).unwrap();
    let end = pair
        .computer
        .synced(session, Arc::new(SyncUser::default()), goal);
    // The phone's side ends on its own thread.
    for _ in 0..200 {
        if !pair.phone.busy.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    end
}

#[test]
fn a_computers_automatic_sync_shows_nothing_and_never_comes_over_what_the_user_looks_at() {
    let pair = taught();
    add_login(&pair.computer, "Bank", "b1");
    let user = Arc::new(SyncUser::default());

    // The user looks at a sync's summary: the phone hangs up, and the
    // computer takes it for busy.
    user.looking.store(true, Ordering::SeqCst);
    let end = computer_calls(&pair, Goal::Auto, &user);
    assert_eq!(failed(&end), Failure::PeerLeft);
    assert!(user.auto_ended.lock().unwrap().is_empty());
    assert!(!titles(&pair.phone).contains(&"Bank".to_owned()));

    // Nothing shown: it goes on, and only its end is told, as automatic.
    user.looking.store(false, Ordering::SeqCst);
    let end = computer_calls(&pair, Goal::Auto, &user);
    assert!(matches!(end, SyncEnd::Synced { .. }), "{end:?}");
    assert!(titles(&pair.phone).contains(&"Bank".to_owned()));
    assert!(user.started.lock().unwrap().is_empty());
    let ended = user.auto_ended.lock().unwrap().clone();
    assert!(
        matches!(&ended[..], [SyncEnd::Synced { report, .. }] if report.logins.added == 1),
        "{ended:?}"
    );
    assert!(pair.phone.sync_history()[0].auto);

    // Switched off here: turned away after the `Hello`s, still unseen (no
    // `started`, as before, when it counted as use).
    pair.phone.set_auto_sync(false, true);
    let end = computer_calls(&pair, Goal::Auto, &user);
    assert_eq!(failed(&end), Failure::Cancelled);
    assert!(user.started.lock().unwrap().is_empty());
    assert_eq!(user.auto_ended.lock().unwrap().len(), 2);

    // One by hand from the computer is shown as ever, looking or not.
    user.looking.store(true, Ordering::SeqCst);
    let end = computer_calls(&pair, Goal::ByHand, &user);
    assert!(matches!(end, SyncEnd::Synced { .. }), "{end:?}");
    assert_eq!(user.started.lock().unwrap().len(), 1);
}

#[test]
fn nothing_is_dialled_while_locked_and_a_lock_here_is_held_against_nobody() {
    let pair = taught();
    let key = computer_key(&pair);
    pair.phone.heard(
        key,
        ten_minutes_ago(),
        true,
        false,
        &PairingPhase::Synced {
            summary: sshkm_core::p2p::conversation::SyncSummary::default(),
        },
    );
    pair.phone.auto_present(vec![found(&pair)]);
    pair.phone.auto_changed();
    pair.phone.vault.lock();
    // Locked: nothing.
    assert_eq!(pair.phone.auto_next(), AutoNext::Idle);
    // Automatic syncs the lock ended, however they ended.
    for reason in [PairingFailure::VaultLocked, PairingFailure::Cancelled] {
        for _ in 0..4 {
            pair.phone.heard(
                key,
                Instant::now(),
                true,
                true,
                &PairingPhase::Failed { reason },
            );
        }
    }
    pair.phone.auto_present(Vec::new());
    pair.phone.vault.unlock(MASTER.into()).unwrap();
    // Not failing: the lock was this phone's.
    assert_eq!(row(&pair, true), None);
    // What was due stays due through the lock, and goes once found again.
    pair.phone.auto_present(vec![found(&pair)]);
    assert!(
        matches!(
            pair.phone.auto_next(),
            AutoNext::Sync { .. } | AutoNext::At { .. }
        ),
        "{:?}",
        pair.phone.auto_next()
    );
}

#[test]
fn automatic_tries_that_keep_failing_while_here_say_so() {
    let pair = taught();
    let key = computer_key(&pair);
    for _ in 0..3 {
        pair.phone.heard(
            key,
            Instant::now(),
            true,
            true,
            &PairingPhase::Failed {
                reason: PairingFailure::Unreachable,
            },
        );
    }
    assert_eq!(
        row(&pair, true),
        Some(AutoNote::Failing {
            reason: Failure::NotReached
        })
    );
    // Away, it says nothing of the tries.
    assert_eq!(row(&pair, false), None);
}

#[test]
fn an_automatic_sync_while_the_phone_is_busy_waits_a_moment() {
    let pair = taught();
    let turn = pair.phone.turn().unwrap();
    let end = pair
        .phone
        .auto_sync(found(&pair), Arc::new(SyncUser::default()));
    assert_eq!(failed(&end), Failure::Busy);
    drop(turn);
    // Tried again in a moment, nothing held against the computer.
    assert_eq!(row(&pair, true), None);
}

#[test]
fn an_automatic_sync_the_app_calls_off_holds_nothing_against_the_other() {
    let pair = taught();
    // Due at once, as when the app starts with the switch on and finds it.
    pair.phone.set_auto_sync(false, true);
    pair.phone.heard(
        computer_key(&pair),
        ten_minutes_ago(),
        true,
        false,
        &PairingPhase::Synced {
            summary: sshkm_core::p2p::conversation::SyncSummary::default(),
        },
    );
    pair.phone.set_auto_sync(true, false);
    pair.phone.auto_present(vec![found(&pair)]);
    let due = AutoNext::Sync {
        key: pair.computer.key(),
    };
    assert_eq!(pair.phone.auto_next(), due);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let at = listener.local_addr().unwrap();
    let keys = pair.computer.own_keys();
    let peer = computer_key(&pair);
    let nobody: Arc<dyn SyncUi> = Arc::new(SyncUser::default());
    // The app calls it off (a lock, the app leaving the screen, the
    // scanner) before the computer says a word, and while they talk: six
    // times each, more than would have the row say it failed.
    for talking in [false; 6].into_iter().chain([true; 6]) {
        thread::scope(|scope| {
            let computer = scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                if talking {
                    let mut session = accept_own(stream, &pair.computer.identity, &keys).unwrap();
                    // The phone's `Hello`, then the hang-up.
                    let _: Result<Message, _> = session.recv();
                    let _: Result<Message, _> = session.recv();
                } else {
                    let _ = stream.read_to_end(&mut Vec::new());
                }
            });
            let phone = scope.spawn(|| {
                pair.phone
                    .sync_at(&[at], Some(peer), None, &nobody, Goal::Auto)
            });
            let begun = || {
                if talking {
                    crate::vault::lock(&pair.phone.current).is_some()
                } else {
                    crate::vault::lock(&pair.phone.socket).is_some()
                }
            };
            while !begun() {
                thread::sleep(Duration::from_millis(5));
            }
            pair.phone.cancel();
            assert_eq!(failed(&phone.join().unwrap()), Failure::Cancelled);
            computer.join().unwrap();
        });
    }
    // However the hang-up showed: no failure on the row, and still due.
    assert_eq!((row(&pair, true), pair.phone.auto_next()), (None, due));
}

#[test]
fn an_automatic_sync_the_app_stopped_as_it_began_dials_nobody() {
    let pair = taught();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let at = listener.local_addr().unwrap();
    // The app left the screen as the sync began: its cancel came before
    // the sync had the phone's turn, which clears it.
    pair.phone.cancel();
    let user = Arc::new(SyncUser::default());
    user.looking.store(true, Ordering::SeqCst);
    let ui: Arc<dyn SyncUi> = user;
    let end = pair
        .phone
        .sync_at(&[at], Some(computer_key(&pair)), None, &ui, Goal::Auto);
    // Asked once it has the turn, the app no longer takes it: nobody is
    // dialled, and nothing is held against the computer.
    assert_eq!(failed(&end), Failure::Cancelled);
    assert!(listener.accept().is_err());
    assert_eq!(row(&pair, true), None);
    assert!(!pair.phone.busy.load(Ordering::SeqCst));
}

#[test]
fn a_computers_automatic_sync_the_app_stops_just_after_taking_it_stops() {
    let pair = taught();
    add_login(&pair.computer, "Bank", "b1");
    let user = Arc::new(SyncUser::default());
    // The app takes it, then a code is scanned at once: its cancel comes
    // after the sync has the phone's turn, so it stands.
    let phone = Arc::clone(&pair.phone);
    *crate::vault::lock(&user.on_take) = Some(Box::new(move || phone.cancel()));
    let end = computer_calls(&pair, Goal::Auto, &user);
    assert!(matches!(end, SyncEnd::Failed { .. }), "{end:?}");
    assert!(!titles(&pair.phone).contains(&"Bank".to_owned()));
    let ended = user.auto_ended.lock().unwrap().clone();
    assert!(
        matches!(
            &ended[..],
            [SyncEnd::Failed {
                reason: Failure::Cancelled,
                ..
            }]
        ),
        "{ended:?}"
    );
}
