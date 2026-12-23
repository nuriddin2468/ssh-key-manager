//! Whole syncs between several devices with one vault, each with a real
//! vault file and data folder, as the apps have.

use super::*;
use crate::SecretString;
use crate::p2p::connection::pipe;
use crate::p2p::conversation::script::{Script, talk_as};
use crate::p2p::conversation::{PairingPhase, Purpose, conversation};
use crate::p2p::protocol::{
    EntrySync, Intent, OWN_KEY, Own, VAULT_KEY, VERSION, VaultState, features,
};
use crate::p2p::{Identity, accept_own, connect_own};
use crate::sync::Manifest;
use crate::vault::VaultPaths;

pub(in crate::p2p::conversation) struct Device {
    name: &'static str,
    secret: SecretString,
    pub(in crate::p2p::conversation) key: PeerKey,
    dir: tempfile::TempDir,
    /// `None` only while it talks.
    pub(in crate::p2p::conversation) script: Option<Script>,
}

impl Device {
    fn new(name: &'static str, vault: Vault, identity: &Identity, dir: tempfile::TempDir) -> Self {
        let mut script = Script::own(name, "s", "");
        script.real = Some((std::sync::Mutex::new(vault), dir.path().join("backups")));
        script.here = Some((identity.public(), dir.path().join("data")));
        Self {
            name,
            secret: identity.to_secret(),
            key: identity.public(),
            dir,
            script: Some(script),
        }
    }

    fn script(&self) -> &Script {
        self.script.as_ref().unwrap()
    }

    pub(in crate::p2p::conversation) fn vault(&self) -> std::sync::MutexGuard<'_, Vault> {
        self.script().real_vault()
    }

    pub(in crate::p2p::conversation) fn here(&self) -> Here<'_> {
        self.script().losses_here().unwrap()
    }

    pub(in crate::p2p::conversation) fn id(&self) -> String {
        self.key.to_string()
    }

    pub(in crate::p2p::conversation) fn data_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("data")
    }

    pub(in crate::p2p::conversation) fn mark_lost(&self, device: &Device) {
        let lost = self
            .here()
            .mark_lost(&mut self.vault(), &[&device.id()])
            .unwrap();
        assert_eq!(lost.len(), 1);
        self.here().settled(&self.vault());
    }

    /// This device's user adds `device` here again.
    fn add_again(&self, device: &Device) {
        let mut vault = self.vault();
        vault.add_own_device(&device.key, device.name).unwrap();
        let devices = vault.own_devices();
        store::note_added(&self.data_dir(), &devices, &device.key, device.name).unwrap();
    }

    /// What its row says of `device`.
    fn note(&self, device: &Device) -> Option<KeyNote> {
        let on = store::load(&self.data_dir(), &device.key).own_key;
        KeyNote::of(self.vault().own_key_told().as_ref(), on.as_ref())
    }

    fn questions(&self) -> Vec<(String, String)> {
        self.here()
            .questions(&self.vault())
            .into_iter()
            .map(|question| (question.device.name, question.by.name))
            .collect()
    }

    pub(in crate::p2p::conversation) fn answer(
        &self,
        device: &Device,
        by: &Device,
        answer: LossAnswer,
    ) -> Option<LostDevice> {
        let lost = self.answer_unsaved(device, by, answer);
        if lost.is_some() {
            self.here().settled(&self.vault());
        }
        lost
    }

    /// [`Self::answer`], up to where the app saves the vault.
    fn answer_unsaved(
        &self,
        device: &Device,
        by: &Device,
        answer: LossAnswer,
    ) -> Option<LostDevice> {
        self.here()
            .answer(&mut self.vault(), &device.id(), &by.id(), answer)
            .unwrap()
    }

    pub(in crate::p2p::conversation) fn own_key(&self) -> String {
        self.vault().own_key().unwrap().name()
    }

    fn has(&self, device: &Device) -> bool {
        self.vault().is_own_device(&device.key)
    }

    fn on(&self, device: &Device) -> Option<String> {
        store::load(&self.data_dir(), &device.key)
            .own_key
            .map(|on| on.name)
    }
}

/// Devices with one vault, each of which has all of them as the user's.
pub(in crate::p2p::conversation) fn devices<const N: usize>(
    names: [&'static str; N],
) -> [Device; N] {
    let master = SecretString::from("master");
    let identities = names.map(|_| Identity::generate().unwrap());
    let dirs = names.map(|_| tempfile::tempdir().unwrap());
    let path = |dir: &tempfile::TempDir| VaultPaths::new(dir.path().join("vault.kdbx"));
    let (mut first, _) = Vault::create(&path(&dirs[0]), &master).unwrap();
    first.make_own_key(&dirs[0].path().join("backups")).unwrap();
    for (name, identity) in names.iter().zip(&identities) {
        first.add_own_device(&identity.public(), name).unwrap();
    }
    first.save(&dirs[0].path().join("backups")).unwrap();
    let (file, secret) = (first.saved_bytes().unwrap(), first.share_secret());
    let mut first = Some(first);
    let mut identities = identities.iter();
    let mut names = names.into_iter();
    dirs.map(|dir| {
        let vault = first
            .take()
            .unwrap_or_else(|| Vault::join(&path(&dir), &file, &secret, &master).unwrap());
        Device::new(
            names.next().unwrap(),
            vault,
            identities.next().unwrap(),
            dir,
        )
    })
}

/// A sync `a` starts with `b`: how it ended on each.
pub(in crate::p2p::conversation) fn sync(
    a: &mut Device,
    b: &mut Device,
) -> (PairingPhase, PairingPhase) {
    let identity = |device: &Device| Identity::from_secret(&device.secret).unwrap();
    let (left, right) = (
        (a.script.take().unwrap(), identity(a)),
        (b.script.take().unwrap(), identity(b)),
    );
    let ((left_end, left), (right_end, right)) = talk_as(left, right, Purpose::Sync);
    a.script = Some(left);
    b.script = Some(right);
    (left_end, right_end)
}

pub(in crate::p2p::conversation) fn synced(ends: &(PairingPhase, PairingPhase)) -> bool {
    matches!(
        ends,
        (PairingPhase::Synced { .. }, PairingPhase::Synced { .. })
    )
}

fn failed(left: PairingFailure, right: PairingFailure) -> (PairingPhase, PairingPhase) {
    (
        PairingPhase::Failed { reason: left },
        PairingPhase::Failed { reason: right },
    )
}

const ASKED_THERE: PairingFailure = PairingFailure::PeerLossAsked;
const ASKED_HERE: PairingFailure = PairingFailure::LossAsked;

fn pair(a: &str, b: &str) -> Vec<(String, String)> {
    vec![(a.to_owned(), b.to_owned())]
}

#[test]
fn a_loss_is_asked_about_once_and_the_key_follows_the_yes() {
    let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
    let first = desktop.own_key();
    assert!(synced(&sync(&mut mini, &mut laptop)));
    desktop.mark_lost(&laptop);
    assert_ne!(desktop.own_key(), first);

    // Mini hears of it, whoever starts, and nothing else goes on.
    assert_eq!(
        sync(&mut desktop, &mut mini),
        failed(ASKED_THERE, ASKED_HERE)
    );
    assert_eq!(
        sync(&mut mini, &mut desktop),
        failed(ASKED_HERE, ASKED_THERE)
    );
    assert!(mini.has(&laptop));
    assert_eq!(mini.own_key(), first);
    assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
    assert_eq!(mini.script().asked_lost.lock().unwrap().len(), 1);
    // Nor with the laptop, until the answer.
    assert_eq!(
        sync(&mut laptop, &mut mini),
        failed(ASKED_THERE, ASKED_HERE)
    );

    let lost = mini.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
    assert_eq!(lost.name, "Laptop");
    assert_eq!(lost.lost, desktop.vault().lost_devices()[0].lost);
    assert_eq!(mini.questions(), []);
    assert!(!mini.has(&laptop));
    // It makes a key of its own at once, as the desktop did: they end on
    // one of the two.
    assert_ne!(mini.own_key(), first);
    assert!(synced(&sync(&mut mini, &mut desktop)));
    let renewed = desktop.own_key();
    assert_ne!(renewed, first);
    assert_eq!(mini.own_key(), renewed);
    assert_eq!(mini.on(&desktop), Some(renewed.clone()));
    assert_eq!(desktop.on(&mini), Some(renewed.clone()));
    // From now on they meet under it, and the laptop never had it.
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(laptop.own_key(), first);
    let ends = sync(&mut laptop, &mut mini);
    assert!(matches!(
        ends.1,
        PairingPhase::Failed {
            reason: PairingFailure::NotOwn
        }
    ));
}

#[test]
fn a_false_loss_ends_with_the_one_that_says_so() {
    let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
    laptop.mark_lost(&desktop);
    let theirs = laptop.own_key();
    assert_eq!(
        sync(&mut laptop, &mut mini),
        failed(ASKED_THERE, ASKED_HERE)
    );
    assert!(mini.has(&desktop));
    let lost = mini.answer(&desktop, &laptop, LossAnswer::By).unwrap();
    assert_eq!(lost.name, "Laptop");
    assert!(mini.has(&desktop));
    // Its own key, without the laptop: not the laptop's.
    assert_ne!(mini.own_key(), theirs);
    // The desktop is asked in turn, and ends on Mini's.
    assert_eq!(
        sync(&mut mini, &mut desktop),
        failed(ASKED_THERE, ASKED_HERE)
    );
    desktop.answer(&laptop, &mini, LossAnswer::Device).unwrap();
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(desktop.own_key(), mini.own_key());
}

#[test]
fn neither_is_an_answer_too_and_isnt_asked_again() {
    let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    assert_eq!(mini.answer(&laptop, &desktop, LossAnswer::Neither), None);
    assert_eq!(mini.questions(), []);
    // They go on under the key both have.
    let first = mini.own_key();
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(synced(&sync(&mut mini, &mut laptop)));
    assert_eq!(mini.own_key(), first);
    assert_eq!(desktop.on(&mini), Some(first));
    assert!(mini.has(&laptop));
    // Nothing asks it any more.
    let again = mini.here().answer(
        &mut mini.vault(),
        &laptop.id(),
        &desktop.id(),
        LossAnswer::Device,
    );
    assert!(again.is_err());
}

#[test]
fn a_loss_marked_later_is_asked_about_after_a_neither() {
    let mut losses = Losses::default();
    let (first, later) = ("2026-12-22T10:00:00Z", "2026-12-23T10:00:00Z");
    losses.hear("laptop", first, "desktop");
    // Another device that says the same makes no other question.
    losses.hear("laptop", first, "mini");
    assert_eq!(losses.0["laptop"].by, ["desktop", "mini"]);
    losses.0.get_mut("laptop").unwrap().neither = true;
    losses.hear("laptop", first, "phone");
    assert!(losses.0["laptop"].neither);
    losses.hear("laptop", later, "phone");
    assert_eq!(losses.0["laptop"].by, ["phone"]);
    assert!(!losses.0["laptop"].neither);
    // However many say so.
    for n in 0..100 {
        losses.hear("laptop", later, &n.to_string());
    }
    assert_eq!(losses.0["laptop"].by.len(), MAX_TELLERS);
}

#[test]
fn two_that_say_the_other_is_lost_make_one_question() {
    let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
    desktop.mark_lost(&laptop);
    laptop.mark_lost(&desktop);
    // The one asked first stays, whichever sorts first.
    let snapshot = mini.vault().snapshot();
    for first in ["Laptop", "Desktop"] {
        mini.vault().restore(snapshot.clone());
        let _ = std::fs::remove_file(store::file(&mini.data_dir(), LOSSES));
        let asked = if first == "Laptop" {
            [&mut desktop, &mut laptop]
        } else {
            [&mut laptop, &mut desktop]
        };
        for device in asked {
            sync(device, &mut mini);
            assert_eq!(mini.questions().len(), 1);
            assert_eq!(mini.questions()[0].0, first);
        }
        assert_eq!(mini.script().asked_lost.lock().unwrap().len(), 1);
        mini.script().asked_lost.lock().unwrap().clear();
    }
    assert_eq!(mini.answer(&desktop, &laptop, LossAnswer::Neither), None);
    assert_eq!(mini.questions(), []);
    sync(&mut laptop, &mut mini);
    assert_eq!(mini.questions(), []);
}

#[test]
fn a_loss_told_without_a_new_key_makes_one_here() {
    // The desktop's vault is in a shared folder: it marks the loss only.
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    desktop.script.as_mut().unwrap().shared_folder = true;
    let first = desktop.own_key();
    desktop.mark_lost(&laptop);
    assert_eq!(desktop.own_key(), first);
    assert_eq!(
        sync(&mut desktop, &mut mini),
        failed(ASKED_THERE, ASKED_HERE)
    );
    mini.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
    let renewed = mini.own_key();
    assert_ne!(renewed, first);
    // The desktop doesn't take it into the folder; they go on under the old.
    assert!(synced(&sync(&mut mini, &mut desktop)));
    assert_eq!(desktop.own_key(), first);
    assert_eq!(mini.own_key(), renewed);
    assert_eq!(mini.on(&desktop), Some(first));
    // No sync will change that, so none is asked for.
    assert_eq!(mini.note(&desktop), None);
    assert_eq!(desktop.note(&mini), None);
}

#[test]
fn a_key_older_than_a_loss_is_renewed_in_a_sync() {
    // As a version before this left them: the loss is marked, the key stays.
    let [mut desktop, mut mini, phone] = devices(["Desktop", "Mini", "Phone"]);
    let first = desktop.own_key();
    for device in [&desktop, &mini] {
        device.vault().mark_lost(&phone.id()).unwrap().unwrap();
        assert!(device.vault().own_key_overdue());
    }
    for _ in 0..3 {
        assert!(synced(&sync(&mut desktop, &mut mini)));
    }
    assert_ne!(desktop.own_key(), first);
    assert_eq!(desktop.own_key(), mini.own_key());
    assert!(!desktop.vault().own_key_overdue());
    let renewed = desktop.own_key();
    assert!(phone.vault().own_keys().iter().all(|k| k.name() != renewed));
    // Once is enough.
    assert!(synced(&sync(&mut mini, &mut desktop)));
    assert_eq!(desktop.own_key(), renewed);
}

#[test]
fn a_device_on_its_own_renews_a_key_older_than_a_loss_once_it_may() {
    let [mut desktop, phone] = devices(["Desktop", "Phone"]);
    let renew = |desktop: &Device| desktop.here().renew_overdue(&mut desktop.vault()).unwrap();
    let first = desktop.own_key();
    assert!(!renew(&desktop));
    // The vault is in a shared folder, which the phone may have too.
    desktop.script.as_mut().unwrap().shared_folder = true;
    desktop.mark_lost(&phone);
    assert!(!renew(&desktop));
    assert_eq!(desktop.own_key(), first);
    // It was moved out of it.
    desktop.script.as_mut().unwrap().shared_folder = false;
    assert!(renew(&desktop));
    assert_ne!(desktop.own_key(), first);
    assert!(!renew(&desktop));
}

#[test]
fn an_older_file_put_back_gets_a_new_key_again() {
    let [desktop, phone] = devices(["Desktop", "Phone"]);
    let first = desktop.own_key();
    let older = desktop.vault().snapshot();
    desktop.mark_lost(&phone);
    let lost = desktop.vault().lost_devices().remove(0);
    desktop.vault().restore(older);
    assert_eq!(desktop.own_key(), first);
    desktop
        .vault()
        .mark_lost_again(&lost.key, &lost.lost)
        .unwrap();
    let renewed = desktop.here().renew_overdue(&mut desktop.vault()).unwrap();
    assert!(renewed);
    assert_ne!(desktop.own_key(), first);
}

#[test]
fn only_a_device_that_heard_and_takes_no_key_isnt_said_to_lack_it() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    // Mini could take it, and its user turned the loss down.
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    mini.answer(&laptop, &desktop, LossAnswer::Neither);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(desktop.note(&mini), Some(KeyNote::Behind));
    // Nor does it lack the key only for that in a shared folder.
    mini.script.as_mut().unwrap().shared_folder = true;
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(desktop.note(&mini), Some(KeyNote::Behind));
    // Once it knows of the loss, nothing will bring it the key.
    mini.mark_lost(&laptop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(desktop.note(&mini), None);
}

#[test]
fn an_answer_that_isnt_saved_leaves_the_question() {
    for answer in [LossAnswer::Device, LossAnswer::By] {
        let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
        desktop.mark_lost(&laptop);
        sync(&mut desktop, &mut mini);
        // As the apps do when the vault can't be saved.
        let before = mini.vault().snapshot();
        mini.answer_unsaved(&laptop, &desktop, answer).unwrap();
        mini.vault().restore(before);
        assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
        assert_eq!(
            sync(&mut laptop, &mut mini),
            failed(ASKED_THERE, ASKED_HERE)
        );
        // Answered again, it counts.
        mini.answer(&laptop, &desktop, answer).unwrap();
        assert_eq!(mini.questions(), []);
    }
}

#[test]
fn what_a_device_said_goes_with_it() {
    let [desktop, mut mini, mut laptop, mut imac] = devices(["Desktop", "Mini", "Laptop", "iMac"]);
    laptop.mark_lost(&desktop);
    sync(&mut laptop, &mut mini);
    assert_eq!(mini.questions(), pair("Desktop", "Laptop"));
    // Lost itself, then found and added again: that was answered.
    mini.answer(&desktop, &laptop, LossAnswer::By).unwrap();
    pause();
    mini.add_again(&laptop);
    assert_eq!(mini.questions(), []);
    // The same when the user removed it, by the next sync with any device.
    sync(&mut laptop, &mut mini);
    assert_eq!(mini.questions(), pair("Desktop", "Laptop"));
    mini.vault().remove_own_device(&laptop.id()).unwrap();
    assert!(synced(&sync(&mut imac, &mut mini)));
    pause();
    mini.add_again(&laptop);
    assert_eq!(mini.questions(), []);
}

#[test]
fn a_device_lost_found_and_lost_again_leaves_the_others_on_one_key() {
    // Which of two keys stays is up to their names: a few rounds see both.
    let [mut desktop, mut mini, mut imac, laptop] = devices(["Desktop", "Mini", "iMac", "Laptop"]);
    let mut keys = BTreeSet::new();
    for _ in 0..4 {
        desktop.mark_lost(&laptop);
        for other in [&mut mini, &mut imac] {
            sync(&mut desktop, other);
            if !other.questions().is_empty() {
                other.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
            }
        }
        for _ in 0..3 {
            assert!(synced(&sync(&mut desktop, &mut mini)));
            assert!(synced(&sync(&mut mini, &mut imac)));
            assert!(synced(&sync(&mut imac, &mut desktop)));
        }
        let key = desktop.own_key();
        assert_eq!(mini.own_key(), key);
        assert_eq!(imac.own_key(), key);
        assert_eq!(desktop.note(&mini), None);
        // One the laptop can't have been given while it was found.
        assert!(keys.insert(key));
        pause();
        desktop.add_again(&laptop);
        // The others hear only that it is one of the user's, or nothing.
        assert!(synced(&sync(&mut desktop, &mut mini)));
        pause();
    }
}

#[test]
fn a_device_that_missed_a_key_can_be_added_again() {
    let add = |from: &mut Device, to: &mut Device| {
        let identity = |device: &Device| Identity::from_secret(&device.secret).unwrap();
        let (left, right) = (
            (from.script.take().unwrap(), identity(from)),
            (to.script.take().unwrap(), identity(to)),
        );
        let ((left_end, left), (right_end, right)) = talk_as(left, right, Purpose::AddDevice);
        from.script = Some(left);
        to.script = Some(right);
        (left_end, right_end)
    };
    let added = PairingPhase::Added { vault: false };
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    desktop.mark_lost(&laptop);
    assert_ne!(desktop.own_key(), mini.own_key());
    // Whichever starts.
    assert_eq!(add(&mut desktop, &mut mini), (added.clone(), added.clone()));
    assert_eq!(add(&mut mini, &mut desktop), (added.clone(), added));

    // A contact is told nothing of the earlier ones.
    let said = |purpose| {
        let (here, there) = pipe();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let identity = Identity::from_secret(&desktop.secret).unwrap();
                let mut session = crate::p2p::connect(here, &identity).unwrap();
                conversation(&mut session, desktop.script(), Some(purpose))
            });
            let other = Identity::generate().unwrap();
            let mut session = crate::p2p::accept(there, &other).unwrap();
            let Message::Hello { own: Some(own), .. } = session.recv().unwrap() else {
                panic!("a hello from one of the user's devices");
            };
            let VaultState::Open { earlier, .. } = own.vault else {
                panic!("an open vault");
            };
            earlier.len()
        })
    };
    assert_eq!(said(Purpose::Pair), 0);
    assert_eq!(said(Purpose::AddDevice), 1);
}

#[test]
fn losses_marked_apart_end_on_one_key_everywhere() {
    let [mut a, mut b, mut c, laptop, phone] = devices(["A", "B", "C", "Laptop", "Phone"]);
    a.mark_lost(&laptop);
    b.mark_lost(&phone);
    // Each asks about the other's loss, and makes a key after both.
    assert_eq!(sync(&mut a, &mut b), failed(ASKED_HERE, ASKED_HERE));
    a.answer(&phone, &b, LossAnswer::Device).unwrap();
    b.answer(&laptop, &a, LossAnswer::Device).unwrap();
    for _ in 0..3 {
        assert!(synced(&sync(&mut a, &mut b)));
    }
    assert_eq!(a.own_key(), b.own_key());
    let after = a.vault().own_key_told().unwrap().after;
    assert_eq!(after, BTreeSet::from([laptop.id(), phone.id()]));
    // C has two questions, one for each loss.
    assert_eq!(sync(&mut b, &mut c), failed(ASKED_THERE, ASKED_HERE));
    assert_eq!(c.questions().len(), 2);
    c.answer(&phone, &b, LossAnswer::Device).unwrap();
    assert_eq!(sync(&mut b, &mut c), failed(ASKED_THERE, ASKED_HERE));
    c.answer(&laptop, &b, LossAnswer::Device).unwrap();
    assert!(synced(&sync(&mut c, &mut a)));
    assert_eq!(c.own_key(), a.own_key());
}

#[test]
fn a_loss_of_a_device_that_isnt_the_users_here_asks_nothing() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    mini.vault().remove_own_device(&laptop.id()).unwrap();
    desktop.mark_lost(&laptop);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(mini.vault().lost_devices().len(), 1);
    assert_eq!(mini.own_key(), desktop.own_key());
}

#[test]
fn a_loss_only_heard_of_is_passed_on_as_no_ones_word() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    // The phone was added on the desktop, and Mini doesn't know it yet.
    let phone = Identity::generate().unwrap().public();
    desktop.vault().add_own_phone(&phone, "Phone").unwrap();
    // Through Mini comes a loss of it that nobody there marked.
    let told = [lost_record(
        &phone.to_string(),
        &from_now(-5),
        &from_now(-5),
    )];
    mini.vault()
        .merge_own_devices(&told, &laptop.key, &UserAdded::new())
        .unwrap();
    assert_eq!(mini.vault().lost_devices().len(), 1);
    assert_eq!(mini.vault().own_devices().len(), 3);
    assert!(synced(&sync(&mut mini, &mut desktop)));
    assert_eq!(desktop.questions(), []);
    assert!(desktop.vault().is_own_device(&phone));
    // Marked by a user, it is asked about: also after it was heard of so.
    assert!(synced(&sync(&mut desktop, &mut mini)));
    mini.vault().add_own_phone(&phone, "Phone").unwrap();
    mini.here()
        .mark_lost(&mut mini.vault(), &[&phone.to_string()])
        .unwrap();
    assert_eq!(
        sync(&mut mini, &mut desktop),
        failed(ASKED_THERE, ASKED_HERE)
    );
}

#[test]
fn losses_of_unknown_devices_keep_nobody_from_one_key() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    // Many made up, told by the laptop before anyone knew it is lost: the
    // list is full, and none of the last places is taken.
    let told: Vec<DeviceRecord> = (0..MAX_RECORDS)
        .map(|_| {
            let key = Identity::generate().unwrap().public().to_string();
            lost_record(&key, &from_now(-5), &from_now(-5))
        })
        .collect();
    mini.here()
        .merge(&mut mini.vault(), (&laptop.key, "Laptop"), &told)
        .unwrap();
    mini.here().renew_overdue(&mut mini.vault()).unwrap();
    mini.mark_lost(&laptop);
    desktop.mark_lost(&laptop);
    for _ in 0..3 {
        assert!(synced(&sync(&mut desktop, &mut mini)));
    }
    assert_eq!(desktop.own_key(), mini.own_key());
    // The user can still add devices, past the most a sync takes.
    let room = MAX_RECORDS - mini.vault().device_records().len();
    for n in 0..=room {
        let device = Identity::generate().unwrap().public();
        let name = format!("Device {n}");
        assert!(mini.vault().add_own_device(&device, &name).unwrap());
    }
}

#[test]
fn a_plain_removal_is_taken_without_a_question() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    let first = desktop.own_key();
    desktop.vault().remove_own_device(&laptop.id()).unwrap();
    // On Mini a sync brought a later date: only one of its own user counts.
    let ahead = laptop.vault().device_records();
    let ahead: Vec<DeviceRecord> = ahead
        .into_iter()
        .filter(|record| record.key == laptop.id())
        .map(|record| {
            let mut json: serde_json::Value = serde_json::from_str(&record.record).unwrap();
            let soon = time::OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .unwrap()
                + time::Duration::seconds(200);
            let soon = soon
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            json["added"] = soon.clone().into();
            json["modified"] = soon.into();
            DeviceRecord {
                key: record.key,
                record: json.to_string(),
            }
        })
        .collect();
    // Mini learned of the laptop through a sync, not from its user.
    let theirs = mini.vault().own_devices();
    let (learned, others): (Vec<_>, Vec<_>) = theirs
        .into_iter()
        .partition(|device| device.key == laptop.id());
    store::note_learned(
        &mini.data_dir(),
        &others,
        &learned,
        (&desktop.key, "Desktop"),
    )
    .unwrap();
    assert!(
        mini.here()
            .merge(&mut mini.vault(), (&laptop.key, "Laptop"), &ahead)
            .unwrap()
            .0
    );
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(!mini.has(&laptop));
    assert_eq!(mini.questions(), []);
    assert_eq!(mini.own_key(), first);
}

#[test]
fn a_question_names_devices_as_they_were_first_known() {
    let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
    assert!(synced(&sync(&mut mini, &mut laptop)));
    // The laptop takes the desktop's name.
    let (me, now) = (laptop.key, "Desktop");
    laptop.vault().add_own_device(&me, now).unwrap();
    // Even at the same second as the record it changes: its own word.
    assert!(synced(&sync(&mut laptop, &mut mini)));
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    let question = mini.here().questions(&mini.vault()).remove(0);
    assert_eq!(question.device.name, "Desktop");
    assert_eq!(question.device.first_name.as_deref(), Some("Laptop"));
    assert_eq!(question.device.from, None);
    assert_eq!(question.by.first_name, None);
    // They came with the vault: nobody noted that this user added them.
    assert!(!question.device.added_here && !question.by.added_here);
    mini.add_again(&laptop);
    let devices = mini.vault().own_devices();
    let known = store::known(&mini.data_dir(), &devices);
    let added_here = |device: &Device| {
        described(&devices, &known, &device.id())
            .unwrap()
            .added_here
    };
    assert!(added_here(&laptop) && !added_here(&desktop));
}

#[test]
fn a_device_that_came_through_a_lost_one_says_so() {
    let [desktop, mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    let (helper, next) = (
        Identity::generate().unwrap().public().to_string(),
        Identity::generate().unwrap().public().to_string(),
    );
    let known_by = |by: &str| store::Known {
        by: Some(by.to_owned()),
        ..store::Known::default()
    };
    let known = KnownDevices::from([
        (helper.clone(), known_by(&laptop.id())),
        (next.clone(), known_by(&helper)),
        (mini.id(), known_by(&desktop.id())),
        // Two that name each other end the search.
        (desktop.id(), known_by(&mini.id())),
    ]);
    let lost = BTreeSet::from([laptop.id()]);
    assert!(came_through(&known, &lost, &helper));
    assert!(came_through(&known, &lost, &next));
    assert!(!came_through(&known, &lost, &mini.id()));
    assert!(!came_through(&known, &lost, &laptop.id()));

    // The user knows it: neither it nor what came through it says so.
    let mut known = known;
    known.get_mut(&helper).unwrap().mine = true;
    assert!(!came_through(&known, &lost, &helper));
    assert!(!came_through(&known, &lost, &next));
}

#[test]
fn a_device_marked_lost_gets_no_key_even_while_it_talks() {
    let [desktop, mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    let name = desktop.own_key();
    let give = |peer: &Device| desktop.here().give(&desktop.vault(), &peer.key, &name);
    assert!(give(&mini).unwrap().is_some());
    desktop.mark_lost(&laptop);
    assert!(give(&laptop).is_err());
    // Nor another key than the one told of.
    assert_eq!(give(&mini).unwrap(), None);
    // Nor is one taken from it.
    mini.here()
        .mark_lost(&mut mini.vault(), &[&laptop.id()])
        .unwrap();
    laptop
        .here()
        .mark_lost(&mut laptop.vault(), &[&desktop.id()])
        .unwrap();
    let told = laptop.vault().own_key_told().unwrap();
    let seed = laptop
        .here()
        .give(&laptop.vault(), &mini.key, &told.name)
        .unwrap()
        .unwrap();
    let taken = mini
        .here()
        .take(&mut mini.vault(), &laptop.key, &told, &seed);
    assert!(taken.is_err());
    // This device can't mark itself.
    let me = desktop.id();
    assert!(
        desktop
            .here()
            .mark_lost(&mut desktop.vault(), &[&me])
            .is_err()
    );
}

#[test]
fn a_loss_in_an_older_versions_records_is_asked_about_too() {
    let [desktop, mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    // As 0.13.0 marks one: the record only, no new key.
    desktop.vault().mark_lost(&laptop.id()).unwrap().unwrap();
    let records = desktop.vault().device_records();
    assert_eq!(
        heard_in(mini.script(), desktop.key, &records),
        Err(PairingFailure::LossAsked)
    );
    assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
    let first = mini.own_key();
    mini.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
    assert_ne!(mini.own_key(), first);
    assert_eq!(heard_in(mini.script(), desktop.key, &records), Ok(()));
    // The desktop is met under the key it has.
    let on = [mini.on(&desktop)];
    let keys: Vec<String> = mini
        .vault()
        .own_keys_for(&on)
        .iter()
        .map(crate::p2p::own::OwnKey::name)
        .collect();
    assert!(keys.contains(&first));
}

#[test]
fn a_device_added_again_here_after_the_loss_is_not_asked_about() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    assert_eq!(mini.questions().len(), 1);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    store::note_added(
        &mini.data_dir(),
        &mini.vault().own_devices(),
        &laptop.key,
        mini.name,
    )
    .unwrap();
    assert_eq!(mini.questions(), []);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert!(mini.has(&laptop));
}

#[test]
fn a_helper_device_that_tells_a_true_loss_brings_no_device_of_its_own() {
    // The desktop marked the laptop lost; Mini hears of it from the laptop's
    // own helper first.
    let [desktop, mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    let helper = Identity::generate().unwrap().public();
    laptop.vault().add_own_device(&helper, "Helper").unwrap();
    let theirs = laptop.vault().device_records();
    // Before the loss is known here, the laptop still brings it.
    let (_, learned) = mini
        .here()
        .merge(&mut mini.vault(), (&laptop.key, "Laptop"), &theirs)
        .unwrap();
    assert_eq!(learned.len(), 1);
    mini.mark_lost(&laptop);
    let known = store::known(&mini.data_dir(), &mini.vault().own_devices());
    let lost: BTreeSet<String> = mini
        .vault()
        .lost_devices()
        .into_iter()
        .map(|device| device.key)
        .collect();
    assert!(came_through(&known, &lost, &helper.to_string()));
    assert!(!came_through(&known, &lost, &desktop.id()));
    // Whoever still has the laptop as the user's brings nothing new.
    let another = Identity::generate().unwrap().public();
    desktop.vault().add_own_device(&another, "Another").unwrap();
    let theirs = desktop.vault().device_records();
    let (_, learned) = mini
        .here()
        .merge(&mut mini.vault(), (&desktop.key, "Desktop"), &theirs)
        .unwrap();
    assert_eq!(learned, []);
    assert!(!mini.vault().is_own_device(&another));
}

#[test]
fn a_question_stays_through_an_unreadable_file_of_what_is_known() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    std::fs::write(store::file(&mini.data_dir(), "known.json"), "{ no").unwrap();
    assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
    // The questions can't be read: the next sync asks again.
    std::fs::write(store::file(&mini.data_dir(), LOSSES), "{ no").unwrap();
    assert_eq!(mini.questions(), []);
    assert_eq!(
        sync(&mut desktop, &mut mini),
        failed(ASKED_THERE, ASKED_HERE)
    );
    assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
}

#[test]
fn a_device_is_behind_only_a_key_made_after_a_loss() {
    let mine = |after: &[&str]| KeyTold {
        name: "new".into(),
        after: after.iter().map(|&key| key.to_owned()).collect(),
    };
    let on = |name: &str, renews| OnKey {
        name: name.into(),
        renews,
        keeps: None,
    };
    let renewed = mine(&["lost"]);
    let note = |on: Option<&OnKey>| KeyNote::of(Some(&renewed), on);
    assert_eq!(note(Some(&on("new", true))), None);
    assert_eq!(note(Some(&on("old", true))), Some(KeyNote::Behind));
    assert_eq!(note(Some(&on("old", false))), Some(KeyNote::Old));
    // It can't take that one, and may lack the next.
    let keeps = |key: &str| OnKey {
        keeps: Some(key.into()),
        ..on("old", true)
    };
    assert_eq!(note(Some(&keeps("new"))), None);
    assert_eq!(note(Some(&keeps("another"))), Some(KeyNote::Behind));
    // Never met, or not since this version: it may still be behind.
    assert_eq!(note(None), Some(KeyNote::Behind));
    // Nothing was lost: a first sync gives the key.
    assert_eq!(KeyNote::of(Some(&mine(&[])), None), None);
    assert_eq!(KeyNote::of(None, None), None);
}

/// A `lost` record of `device`, dated `lost` and otherwise `at`.
fn lost_record(device: &str, at: &str, lost: &str) -> DeviceRecord {
    let record = serde_json::json!({"modified": at, "removed": at, "lost": lost});
    DeviceRecord {
        key: device.to_owned(),
        record: record.to_string(),
    }
}

/// `seconds` from now, as records keep times.
fn from_now(seconds: i64) -> String {
    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap();
    (now + time::Duration::seconds(seconds))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn pause() {
    std::thread::sleep(std::time::Duration::from_millis(1100));
}

/// What `to` says first past the `Hello`s to `from`, which comes to sync and
/// says that its version is one before `own-key/1`; and how that ended
/// there.
fn sync_as_older(from: &Device, to: &Device) -> (Option<Message>, PairingPhase) {
    sync_as_older_with(from, to, None)
}

/// [`sync_as_older`], from a version that says of its vault's entries what
/// `entries` does.
pub(in crate::p2p::conversation) fn sync_as_older_with(
    from: &Device,
    to: &Device,
    entries: Option<EntrySync>,
) -> (Option<Message>, PairingPhase) {
    let identity = |device: &Device| Identity::from_secret(&device.secret).unwrap();
    let key = from.vault().own_key().unwrap();
    let keys = to.vault().own_keys();
    let (here, there) = pipe();
    std::thread::scope(|scope| {
        let end = scope.spawn(|| {
            let mut session = accept_own(there, &identity(to), &keys).unwrap();
            conversation(&mut session, to.script(), None)
        });
        let mut session = connect_own(here, &identity(from), &key, to.key).unwrap();
        let mut features = features();
        features.retain(|feature| feature != OWN_KEY && feature != VAULT_KEY);
        let proof = key.proof(session.handshake_hash(), true);
        session
            .send(&Message::Hello {
                version: VERSION,
                name: from.name.to_owned(),
                known: true,
                own: Some(Own {
                    intent: Some(Intent::Sync),
                    vault: VaultState::Open {
                        proof,
                        earlier: Vec::new(),
                    },
                    entries,
                    auto: false,
                }),
                features,
            })
            .unwrap();
        assert!(matches!(session.recv().unwrap(), Message::Hello { .. }));
        assert_eq!(session.recv().unwrap(), Message::Confirm { matched: true });
        // It may have hung up by now.
        let _ = session.send(&Message::Manifest {
            manifest: Manifest::default(),
        });
        let said = session.recv_large(1024 * 1024).ok();
        drop(session);
        (said, end.join().unwrap())
    })
}

#[test]
fn a_device_in_a_question_gets_nothing_whatever_its_version() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    let (said, _) = sync_as_older(&laptop, &mini);
    assert!(matches!(said, Some(Message::Manifest { .. })));
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    let (said, end) = sync_as_older(&laptop, &mini);
    assert_eq!(said, None);
    assert_eq!(
        end,
        PairingPhase::Failed {
            reason: PairingFailure::LossAsked
        }
    );
}

#[test]
fn a_removal_a_sync_brings_withdraws_no_question() {
    let [mut desktop, mut mini, laptop, mut imac] = devices(["Desktop", "Mini", "Laptop", "iMac"]);
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    // The iMac hasn't heard, and has both removed.
    for device in [&desktop, &laptop] {
        imac.vault().remove_own_device(&device.id()).unwrap();
    }
    assert!(synced(&sync(&mut imac, &mut mini)));
    assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
    assert!(mini.has(&desktop) && mini.has(&laptop));
    // Its own user's still counts.
    mini.vault().remove_own_device(&laptop.id()).unwrap();
    assert_eq!(mini.questions(), []);
    // As does one from the iMac, with no question open.
    assert!(synced(&sync(&mut imac, &mut mini)));
    assert!(!mini.has(&desktop));
}

#[test]
fn a_loss_dated_ahead_or_oddly_hides_no_later_one() {
    let [mut desktop, mut mini, laptop, helper] = devices(["Desktop", "Mini", "Laptop", "Helper"]);
    let now = from_now(0);
    let midnight = format!("{}~00:00:00Z", &now[..10]);
    for lost in ["9999-12-31T23:59:59Z", &from_now(3600), &midnight] {
        let told = Told {
            lost: vec![lost_record(&laptop.id(), &now, lost)],
            ..Told::default()
        };
        let hearing = mini
            .here()
            .hear(&mut mini.vault(), &helper.key, &told)
            .unwrap();
        assert!(!hearing.heard.asks, "{lost}");
    }
    assert_eq!(mini.questions(), []);
    let told = Told {
        lost: vec![lost_record(&laptop.id(), &now, &now)],
        ..Told::default()
    };
    mini.here()
        .hear(&mut mini.vault(), &helper.key, &told)
        .unwrap();
    mini.answer(&laptop, &helper, LossAnswer::Neither);
    pause();
    desktop.mark_lost(&laptop);
    sync(&mut desktop, &mut mini);
    assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
}

#[test]
fn a_lost_device_found_added_and_lost_again_is_asked_about_again() {
    let [mut desktop, mut mini, laptop] = devices(["Desktop", "Mini", "Laptop"]);
    for round in 1..=2 {
        desktop.mark_lost(&laptop);
        sync(&mut desktop, &mut mini);
        assert_eq!(mini.questions(), pair("Laptop", "Desktop"));
        assert_eq!(mini.script().asked_lost.lock().unwrap().len(), round);
        mini.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
        pause();
        for device in [&desktop, &mini] {
            device.add_again(&laptop);
        }
        pause();
    }
}

#[test]
fn a_date_that_came_with_the_vault_stands_against_no_loss_or_removal() {
    let [mut desktop, mut lent, laptop, gone] = devices(["Desktop", "New", "Laptop", "Gone"]);
    // The vault this device was given has records dated after the loss.
    let ahead = |device: &Device| {
        let record = serde_json::json!(
            {"name": device.name, "added": from_now(200), "modified": from_now(200)}
        );
        DeviceRecord {
            key: device.id(),
            record: record.to_string(),
        }
    };
    for device in [&laptop, &gone] {
        lent.vault()
            .merge_own_devices(&[ahead(device)], &device.key, &UserAdded::new())
            .unwrap();
    }
    desktop.mark_lost(&laptop);
    desktop.vault().remove_own_device(&gone.id()).unwrap();
    store::note_joined(&lent.data_dir(), &lent.vault().own_devices()).unwrap();
    sync(&mut desktop, &mut lent);
    assert_eq!(lent.questions(), pair("Laptop", "Desktop"));
    lent.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
    assert!(synced(&sync(&mut desktop, &mut lent)));
    assert!(!lent.has(&gone));
}

#[test]
fn a_key_that_never_comes_is_not_waited_for() {
    let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
    let first = desktop.own_key();
    let old = desktop.vault().snapshot();
    desktop.mark_lost(&laptop);
    let lost = desktop.vault().lost_devices()[0].lost.clone();
    sync(&mut desktop, &mut mini);
    mini.answer(&laptop, &desktop, LossAnswer::Device).unwrap();
    // The desktop's vault is put back, and its new key is gone.
    desktop.vault().restore(old);
    desktop
        .vault()
        .mark_lost_again(&laptop.id(), &lost)
        .unwrap();
    assert_eq!(desktop.own_key(), first);
    assert!(synced(&sync(&mut desktop, &mut mini)));
    assert_eq!(desktop.own_key(), mini.own_key());
    assert_ne!(mini.own_key(), first);
    assert!(!synced(&sync(&mut laptop, &mut mini)));
}

#[test]
fn a_device_just_given_the_vault_lacks_no_key() {
    let [mut desktop, laptop] = devices(["Desktop", "Laptop"]);
    desktop.mark_lost(&laptop);
    // The script records no device itself.
    let new = Identity::generate().unwrap();
    let key = new.public();
    desktop.vault().add_own_device(&key, "New").unwrap();
    let mut giver = desktop.script.take().unwrap();
    giver.authorizes = true;
    let mut taker = Script::new("New", Some(true));
    taker.vault = crate::p2p::conversation::script::Vault::Missing;
    let ((end, giver), _) = talk_as(
        (giver, Identity::from_secret(&desktop.secret).unwrap()),
        (taker, new),
        Purpose::AddDevice,
    );
    assert_eq!(end, PairingPhase::Added { vault: true });
    desktop.script = Some(giver);
    let on = store::load(&desktop.data_dir(), &key).own_key;
    assert_eq!(
        on.as_ref().map(|on| on.name.clone()),
        Some(desktop.own_key())
    );
    let mine = desktop.vault().own_key_told();
    assert_eq!(KeyNote::of(mine.as_ref(), on.as_ref()), None);
}

#[test]
fn a_device_not_met_since_the_update_is_met_after_any_number_of_new_keys() {
    let [mut desktop, mut mini, mut laptop] = devices(["Desktop", "Mini", "Laptop"]);
    for _ in 0..12 {
        // One nobody here knows, which the laptop says is lost.
        let unknown = Identity::generate().unwrap().public();
        laptop.vault().add_own_device(&unknown, "Unknown").unwrap();
        laptop
            .here()
            .mark_lost(&mut laptop.vault(), &[&unknown.to_string()])
            .unwrap();
        assert!(synced(&sync(&mut laptop, &mut mini)));
    }
    assert!(synced(&sync(&mut desktop, &mut mini)));
}

/// Numbers in a row that look random and are the same on every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(sides).unwrap()).unwrap()
    }
}

/// How many of the devices of a random run are really with the user; the
/// rest are lost.
const GOOD: usize = 3;

fn meet(all: &mut [Device], a: usize, b: usize) {
    let (low, high) = (a.min(b), a.max(b));
    let (left, right) = all.split_at_mut(high);
    let (low, high) = (&mut left[low], &mut right[0]);
    if a < b {
        sync(low, high);
    } else {
        sync(high, low);
    }
}

/// The user answers the first question on `all[at]`, rightly; whether there
/// was one.
fn answer_rightly(all: &[Device], at: usize) -> bool {
    let here = &all[at];
    let questions = here.here().questions(&here.vault());
    let Some(question) = questions.first() else {
        return false;
    };
    let lost = |key: &str| all[GOOD..].iter().any(|device| device.id() == key);
    let answer = if lost(&question.device.key) {
        LossAnswer::Device
    } else if lost(&question.by.key) {
        LossAnswer::By
    } else {
        LossAnswer::Neither
    };
    let (device, by) = (&question.device.key, &question.by.key);
    here.here()
        .answer(&mut here.vault(), device, by, answer)
        .unwrap();
    here.here().settled(&here.vault());
    true
}

/// Devices that mark each other lost, meet in any order, are answered
/// rightly or not yet, and are put back from an old file: once all the good
/// ones know, they end on one key that no lost one has, with one another
/// and nobody else.
#[test]
fn any_order_of_losses_and_syncs_ends_on_a_key_no_lost_device_has() {
    let mut all = devices(["A", "B", "C", "Lost one", "Lost two"]);
    let fresh: Vec<_> = all.iter().map(|d| d.vault().snapshot()).collect();
    let mark = |all: &[Device], at: usize, lost: usize| {
        let _ = all[at]
            .here()
            .mark_lost(&mut all[at].vault(), &[&all[lost].id()]);
    };
    for seed in 1..=10_u64 {
        let mut dice = Dice(seed.wrapping_mul(2_654_435_761) + 1);
        for _ in 0..40 {
            let good = dice.below(GOOD);
            let lost = GOOD + dice.below(all.len() - GOOD);
            match dice.below(10) {
                0 => mark(&all, good, lost),
                1 => mark(&all, lost, good),
                2 => {
                    // The app marks lost again what it noted outside.
                    let noted = all[good].vault().lost_devices();
                    all[good].vault().restore(fresh[good].clone());
                    for device in noted {
                        all[good]
                            .vault()
                            .mark_lost_again(&device.key, &device.lost)
                            .unwrap();
                    }
                }
                3 | 4 => {
                    answer_rightly(&all, good);
                }
                _ => {
                    let (a, b) = (dice.below(all.len()), dice.below(all.len()));
                    if a != b {
                        meet(&mut all, a, b);
                    }
                }
            }
        }
        for lost in GOOD..all.len() {
            mark(&all, 0, lost);
        }
        for _ in 0..3 {
            for (a, b) in [(0, 1), (0, 2), (1, 2), (2, 1), (1, 0), (2, 0)] {
                meet(&mut all, a, b);
                for at in [a, b] {
                    while answer_rightly(&all, at) {}
                }
            }
        }
        let key = all[0].own_key();
        for device in &all[..GOOD] {
            assert_eq!(device.own_key(), key, "seed {seed}: {}", device.name);
            for (at, other) in all.iter().enumerate() {
                assert_eq!(
                    device.has(other),
                    at < GOOD,
                    "seed {seed}: {} has {}",
                    device.name,
                    other.name
                );
            }
        }
        for lost in &all[GOOD..] {
            let theirs = lost.vault().own_keys();
            assert!(
                theirs.iter().all(|theirs| theirs.name() != key),
                "seed {seed}: {}",
                lost.name
            );
        }
        for (device, fresh) in all.iter().zip(&fresh) {
            device.vault().restore(fresh.clone());
            let _ = std::fs::remove_dir_all(device.data_dir());
        }
    }
}

#[test]
fn only_devices_that_syncs_brought_are_marked_along_with_another() {
    let keys: Vec<PeerKey> = (0..3)
        .map(|_| Identity::generate().unwrap().public())
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
    let mut vault = Vault::create(&paths, &"master".into()).unwrap().0;
    for (key, name) in keys.iter().zip(["Pixel", "iMac", "Helper"]) {
        vault.add_own_device(key, name).unwrap();
    }
    let devices = vault.own_devices();
    let mut known = store::known(dir.path(), &devices);
    let [phone, imac, helper] = [0, 1, 2].map(|n| keys[n].to_string());
    known.get_mut(&helper).unwrap().from = Some("iMac".into());
    let marks = |key: &str, also: &[&str]| {
        let also: Vec<String> = also.iter().map(|key| (*key).to_owned()).collect();
        let removed = vault.removed_devices();
        to_mark(&vault.own_devices(), &removed, &known, key, &also)
            .map(|(first, also)| (first.name, also.into_iter().map(|d| d.name).collect()))
    };
    let named = |first: &str, also: &[&str]| {
        let also: Vec<String> = also.iter().map(|name| (*name).to_owned()).collect();
        Some((first.to_owned(), also))
    };
    assert_eq!(marks(&phone, &[]), named("Pixel", &[]));
    // Each once.
    assert_eq!(
        marks(&phone, &[&helper, &phone, &helper]),
        named("Pixel", &["Helper"])
    );
    assert_eq!(marks(&phone, &[&helper, &imac]), None);
    assert_eq!(marks(&phone, &["nobody"]), None);
    assert_eq!(marks("nobody", &[]), None);
    // One removed before can be marked, but not along with another.
    let mut vault = vault;
    vault.remove_own_device(&helper).unwrap();
    let marks = |key: &str, also: &[String]| {
        to_mark(
            &vault.own_devices(),
            &vault.removed_devices(),
            &known,
            key,
            also,
        )
        .map(|(first, _)| first.name)
    };
    assert_eq!(marks(&helper, &[]).as_deref(), Some("Helper"));
    assert_eq!(marks(&phone, std::slice::from_ref(&helper)), None);
}
