//! Telling the user's other devices that one is lost, and handing on the
//! key they share once it is renewed without it.
//!
//! Before a sync, right after each side made sure that the other is one of
//! the user's devices, both tell which devices are marked lost and which key
//! they have ([`Told`], [`Message::Lost`]). Only the user knows which device
//! is really gone, so no device takes another's word for it: one that hears
//! of a loss asks its user, once ([`Losses`]). Until the answer it syncs
//! with neither the device said to be lost nor the one that says so, still
//! hears both, so the good one is always heard, and takes the removal of
//! neither. The answer is one of three ([`LossAnswer`]).
//!
//! The key goes over only to a device where none of the devices the key was
//! made without is the user's any more ([`Vault::own_key_step`]). The session
//! stays under the key it began with. The recovery key follows
//! ([`super::recovery`]).
//!
//! A version before this takes no part in it: it hears of a loss from the
//! records in the manifest, as this one does from its ([`heard_in`]), and
//! stays on the key it has.
//!
//! [`Here`] is what the desktop and the phone do alike on their side.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::store::{self, KnownDevices};
use super::sync::{Knows, OnKey, SyncState, swap};
use super::{PairingFailure, Side, broken, recovery};
use crate::p2p::connection::Connection;
use crate::p2p::own::{SEED_LEN, Seed};
use crate::p2p::protocol::SecretText;
use crate::p2p::{Message, PeerKey, Session};
use crate::vault::{
    DeviceKind, DeviceRecord, KeyStep, KeyTold, LostDevice, LostHere, MAX_RECORDS, OwnDevice,
    RecoveryTold, UserAdded, Vault, check_records, lost_records, without_removals,
};
use crate::{Error, Result};

/// The losses other devices told of, for this device.
const LOSSES: &str = "losses.json";
const MAX_LOSSES: u64 = 1024 * 1024;
/// Most devices remembered as saying that one is lost: a question names the
/// first.
const MAX_TELLERS: usize = 8;

/// What a device tells another of the user's before a sync.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Told {
    /// The key own devices share that it has; `None` with no key yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyTold>,
    /// The records of the devices its user marked lost, or confirmed lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lost: Vec<DeviceRecord>,
    /// It stays on that key: its vault is in a cloud folder.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keeps: bool,
    /// The recovery key its vault is under ([`super::recovery`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryTold>,
}

/// What a device makes of what it was told.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Heard {
    /// Its user has to answer about a loss first: no sync now.
    #[serde(default)]
    pub asks: bool,
    /// It takes the other's key.
    #[serde(default)]
    pub takes: bool,
    /// It takes the other's recovery key.
    #[serde(default)]
    pub takes_recovery: bool,
}

/// Tells what each side knows of losses, before a sync with `peer`, and
/// hands on the keys: returns the shared one `peer` can be met under next,
/// and the recovery key it is under, if it tells and may take another. `knows`: what its version
/// does of this too.
pub(super) fn settle(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    knows: Knows,
) -> std::result::Result<(OnKey, Option<RecoveryTold>), PairingFailure> {
    let under = session.own_key().ok_or(PairingFailure::NotOwn)?.name();
    let under = OnKey {
        name: under,
        renews: knows.own_key,
        keeps: None,
    };
    if !knows.own_key {
        // It can't tell of losses here, but a question may be open about it.
        return if side.hear_losses(peer, &Told::default())?.asks {
            Err(PairingFailure::LossAsked)
        } else {
            Ok((under, None))
        };
    }
    let mine = side.losses()?;
    let sent = Message::Lost { told: mine.clone() };
    let Message::Lost { told: mut theirs } = swap(session, &sent)? else {
        return Err(PairingFailure::Broken);
    };
    if !knows.recovery {
        theirs.recovery = None;
    }
    check_records(&theirs.lost).map_err(|_| PairingFailure::Broken)?;
    let heard = side.hear_losses(peer, &theirs)?;
    let Message::Heard { heard: there } = swap(session, &Message::Heard { heard })? else {
        return Err(PairingFailure::Broken);
    };
    if heard.asks {
        return Err(PairingFailure::LossAsked);
    }
    if there.asks {
        return Err(PairingFailure::PeerLossAsked);
    }
    let on = share(
        session,
        side,
        peer,
        under,
        ((mine.key, heard.takes), (&theirs, there.takes)),
    )?;
    if let (Some(mine), Some(theirs)) = (&mine.recovery, &theirs.recovery) {
        recovery::hand_over(
            session,
            side,
            peer,
            &on,
            (mine, heard.takes_recovery),
            (theirs, there.takes_recovery),
        )?;
    }
    // One that keeps its key isn't behind another: it never takes one.
    let recovery = theirs.recovery.filter(|_| !theirs.keeps);
    Ok((on, recovery))
}

/// Hands on the key own devices share, if one side takes the other's:
/// returns the one `peer` can be met under next, `under` the session's
/// otherwise. `mine` is this side's key and whether it takes the other's;
/// `theirs`, what the other told, and the same.
fn share(
    session: &mut Session<impl Connection>,
    side: &impl Side,
    peer: PeerKey,
    mut under: OnKey,
    (mine, theirs): ((Option<KeyTold>, bool), (&Told, bool)),
) -> std::result::Result<OnKey, PairingFailure> {
    let on = |key: &KeyTold| OnKey::new(key.name.clone());
    let ((my_key, takes), (theirs, gives)) = (mine, theirs);
    match (takes, gives, &theirs.key, my_key) {
        (false, false, Some(key), Some(mine)) if key.name == mine.name => Ok(on(&mine)),
        (false, false, _, Some(mine)) => {
            let knows_of = |device: &String| theirs.lost.iter().any(|record| record.key == *device);
            if theirs.keeps && mine.after.iter().all(knows_of) {
                under.keeps = Some(mine.name);
            }
            Ok(under)
        }
        (false, false, ..) => Ok(under),
        (false, true, _, Some(mine)) => {
            let seed = side.give_own_key(peer, &mine.name)?;
            let gave = seed.is_some();
            session.send(&Message::OwnKey { seed }).map_err(broken)?;
            match session.recv().map_err(broken)? {
                Message::Received { saved } if saved && gave => Ok(on(&mine)),
                Message::Received { .. } => Ok(under),
                _ => Err(PairingFailure::Broken),
            }
        }
        (true, false, Some(theirs), _) => {
            let Message::OwnKey { seed } = session.recv().map_err(broken)? else {
                return Err(PairingFailure::Broken);
            };
            let Some(seed) = seed else {
                session
                    .send(&Message::Received { saved: false })
                    .map_err(broken)?;
                return Ok(under);
            };
            let kept = side.take_own_key(peer, theirs, &seed);
            session
                .send(&Message::Received {
                    saved: kept.is_ok(),
                })
                .map_err(broken)?;
            kept.map(|()| on(theirs))
        }
        _ => Err(PairingFailure::Broken),
    }
}

/// Hears of losses from the `records` in the manifest of a device whose
/// version doesn't tell them before: the sync ends there when this user has
/// to answer first.
pub(super) fn heard_in(
    side: &impl Side,
    peer: PeerKey,
    records: &[DeviceRecord],
) -> std::result::Result<(), PairingFailure> {
    let told = Told {
        lost: lost_records(records),
        ..Told::default()
    };
    if side.hear_losses(peer, &told)?.asks {
        Err(PairingFailure::LossAsked)
    } else {
        Ok(())
    }
}

/// A loss another device told of, as this device keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Loss {
    /// When it was lost, as told: the latest.
    lost: String,
    /// The devices that say so, by device key: the first first, at most
    /// [`MAX_TELLERS`].
    by: Vec<String>,
    /// Counts up with each: of two that turn on each other, the question is
    /// the one asked first.
    #[serde(default)]
    order: u64,
    /// This device's user said that neither is lost.
    #[serde(default)]
    neither: bool,
}

/// The losses other devices told this one of, by the device key of the one
/// lost: a question each, until this device's user answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Losses(BTreeMap<String, Loss>);

impl Losses {
    fn load(data_dir: &Path) -> Self {
        store::read(&store::file(data_dir, LOSSES), MAX_LOSSES).unwrap_or_default()
    }

    fn save(&self, data_dir: &Path) -> Result<()> {
        store::write(&store::file(data_dir, LOSSES), self)
    }

    /// `by` says that `device` was lost at `lost`. After a "neither" that
    /// counts only when it was marked lost again since.
    fn hear(&mut self, device: &str, lost: &str, by: &str) {
        let next = self.0.values().map(|loss| loss.order).max().unwrap_or(0) + 1;
        let first = || Loss {
            lost: lost.to_owned(),
            by: Vec::new(),
            order: next,
            neither: false,
        };
        let entry = self.0.entry(device.to_owned()).or_insert_with(first);
        // The records' dates sort as text.
        let later = lost > entry.lost.as_str();
        if entry.neither {
            if !later {
                return;
            }
            *entry = first();
        } else if later {
            lost.clone_into(&mut entry.lost);
        }
        if entry.by.len() < MAX_TELLERS && !entry.by.iter().any(|other| other == by) {
            entry.by.push(by.to_owned());
        }
    }

    /// Drops what is settled: the losses of devices that aren't the user's
    /// any more (`devices`), and what such a device said. Found and added
    /// again, one of them counts as heard of for the first time.
    fn prune(&mut self, devices: &[OwnDevice]) {
        let live = |key: &str| devices.iter().any(|device| device.key == key);
        self.0.retain(|device, loss| {
            loss.by.retain(|by| live(by));
            live(device) && (loss.neither || !loss.by.is_empty())
        });
    }

    /// The questions open now, the first asked first: about a device that is
    /// one of the user's (`devices`) and wasn't added again since (`added`),
    /// said by one that is too. Two devices that each say the other is lost
    /// make one.
    fn open(&self, devices: &[OwnDevice], added: &UserAdded) -> Vec<Open> {
        let live: BTreeSet<&str> = devices.iter().map(|device| device.key.as_str()).collect();
        let mut losses: Vec<(&String, &Loss)> = self.0.iter().collect();
        losses.sort_by_key(|(_, loss)| loss.order);
        let mut open: Vec<Open> = Vec::new();
        for (device, loss) in losses {
            let again = added.get(device).is_some_and(|added| *added > loss.lost);
            if loss.neither || again || !live.contains(device.as_str()) {
                continue;
            }
            let Some(by) = loss
                .by
                .iter()
                .find(|by| live.contains(by.as_str()) && *by != device)
            else {
                continue;
            };
            let mirrored = open
                .iter()
                .any(|other| other.by == *device && other.device == *by);
            if !mirrored {
                open.push(Open {
                    device: device.clone(),
                    by: by.clone(),
                    lost: loss.lost.clone(),
                });
            }
        }
        open
    }
}

struct Open {
    device: String,
    by: String,
    lost: String,
}

/// One of the user's devices in a question, as this device knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct DeviceKnown {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    /// The name this device first knew it by, if that was another.
    pub first_name: Option<String>,
    pub phone: bool,
    /// When it became the user's here: RFC 3339, UTC.
    pub since: String,
    /// The device a sync with which brought it, if one did.
    pub from: Option<String>,
    /// This device's own user added it, as noted then. Neither this nor
    /// `from`: it came with the vault, or before that was noted.
    pub added_here: bool,
}

/// Another of the user's devices says that one is lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct LossQuestion {
    /// Said to be lost.
    pub device: DeviceKnown,
    /// The device that says so.
    pub by: DeviceKnown,
    /// Since when, as it says: RFC 3339, UTC.
    pub lost: String,
}

/// What this device's user says to a [`LossQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub enum LossAnswer {
    /// It is lost.
    Device,
    /// The one that says so is.
    By,
    Neither,
}

/// Why one of the user's devices isn't on the keys this one has: the one they
/// share since one of them was marked lost, or the recovery key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub enum KeyNote {
    /// No sync with it brought it the key yet: it may not have heard of the
    /// loss.
    Behind,
    /// Its version of the app can't take it.
    Old,
    /// Its vault is still under the recovery key from before this one's: its
    /// master password wasn't typed there since.
    Recovery,
}

/// The keys this device has, to tell which of the user's others hasn't.
#[derive(Debug, Clone)]
pub struct KeysHere {
    shared: Option<KeyTold>,
    recovery: RecoveryTold,
    lost: LostHere,
}

impl KeysHere {
    /// What to say of the device whose last sync left `state`. Of the
    /// recovery key only once it has the shared one, which goes first.
    pub fn note(&self, state: &SyncState) -> Option<KeyNote> {
        KeyNote::of(self.shared.as_ref(), state.own_key.as_ref()).or_else(|| {
            let behind = |on| self.recovery.reaches(on, &self.lost);
            state
                .recovery
                .as_ref()
                .is_some_and(behind)
                .then_some(KeyNote::Recovery)
        })
    }
}

impl KeyNote {
    /// For a device last met `on` a key, while this one has `mine`. Only a
    /// key made after a loss says anything.
    pub fn of(mine: Option<&KeyTold>, on: Option<&OnKey>) -> Option<Self> {
        let mine = mine.filter(|key| !key.after.is_empty())?;
        match on {
            Some(on) if on.name == mine.name => None,
            // Nothing will bring it this one.
            Some(on) if on.keeps.as_ref() == Some(&mine.name) => None,
            Some(on) if !on.renews => Some(Self::Old),
            _ => Some(Self::Behind),
        }
    }
}

/// This device, for what it does about losses and the shared key.
pub struct Here<'a> {
    /// Where the app keeps what never syncs.
    pub data_dir: &'a Path,
    /// This device's own key.
    pub me: PeerKey,
    /// The vault's file is this device's alone. In a shared folder a new
    /// key would go straight to a lost device with the same folder, so none
    /// is made or taken there.
    pub renews: bool,
    /// Another computer may have the vault's folder, as far as the app can
    /// tell ([`crate::vault::KeptCopies::synced_folder`]).
    pub synced_folder: bool,
}

/// What [`Here::hear`] did.
#[derive(Debug, Default)]
pub struct Hearing {
    pub heard: Heard,
    /// The vault needs saving.
    pub changed: bool,
    /// Questions this user wasn't asked before.
    pub asked: Vec<LossQuestion>,
}

impl Here<'_> {
    /// What this device tells the others.
    pub fn told(&self, vault: &Vault) -> Told {
        Told {
            key: vault.own_key_told(),
            lost: lost_records(&vault.device_records()),
            keeps: !self.renews,
            recovery: Some(self.recovery_told(vault)),
        }
    }

    /// The keys `vault` has, to tell which of the user's others hasn't.
    pub fn keys(&self, vault: &Vault) -> KeysHere {
        KeysHere {
            shared: vault.own_key_told(),
            recovery: self.recovery_told(vault),
            lost: vault.lost_here(),
        }
    }

    fn recovery_told(&self, vault: &Vault) -> RecoveryTold {
        let mut told = vault.recovery_told();
        if !self.renews {
            // A lost device with the same folder may have it, whenever it was
            // made.
            told.after.clear();
        }
        told
    }

    /// Hears what `peer` told: takes the losses that need no question, keeps
    /// the others to ask about, and says what to do about its key. Of two
    /// keys neither of which is safe for both, this device makes a new one,
    /// and so it does when its own is older than a loss.
    pub fn hear(&self, vault: &mut Vault, peer: &PeerKey, told: &Told) -> Result<Hearing> {
        let devices = vault.own_devices();
        let known = store::known(self.data_dir, &devices);
        let added = store::noted_added(&known);
        let by = peer.to_string();
        let before = Losses::load(self.data_dir);
        let mut losses = before.clone();
        losses.prune(&devices);
        let open: BTreeSet<String> = losses
            .open(&devices, &added)
            .into_iter()
            .map(|open| open.device)
            .collect();
        for loss in vault.losses_told(&told.lost, &added) {
            if loss.key != self.me.to_string() && loss.key != by {
                losses.hear(&loss.key, &loss.lost, &by);
            }
        }
        if losses != before {
            losses.save(self.data_dir)?;
        }
        let mut changed = vault.merge_own_devices(&lost_records(&told.lost), peer, &added)?;
        let questions = questions(&losses, vault, &known, &added);
        let asks = questions
            .iter()
            .any(|question| question.device.key == by || question.by.key == by);
        let mut takes = false;
        if let Some(key) = told.key.as_ref().filter(|_| self.renews && !asks) {
            match vault.own_key_step(key) {
                KeyStep::Keep => {}
                KeyStep::Take => takes = true,
                KeyStep::Renew => changed |= vault.renew_own_key_over(key, &self.keys_on(vault))?,
            }
        }
        if !takes {
            changed |= self.renew_overdue(vault)?;
        }
        if !self.renews {
            changed |= vault.recovery_in_shared_folder()?;
        }
        if let Some(theirs) = told.recovery.as_ref().filter(|_| !asks) {
            changed |= self.hear_recovery(vault, theirs)?;
        }
        let takes_recovery = !asks
            && told
                .recovery
                .as_ref()
                .is_some_and(|recovery| self.takes_recovery(vault, recovery));
        Ok(Hearing {
            heard: Heard {
                asks,
                takes,
                takes_recovery,
            },
            changed,
            asked: questions
                .into_iter()
                .filter(|question| !open.contains(&question.device.key))
                .collect(),
        })
    }

    /// Whether this user has to answer first about `device`, or about one it
    /// says is lost.
    pub(super) fn asked_about(&self, vault: &Vault, device: &str) -> bool {
        self.questions(vault)
            .iter()
            .any(|question| question.device.key == device || question.by.key == device)
    }

    /// The questions open now.
    pub fn questions(&self, vault: &Vault) -> Vec<LossQuestion> {
        let known = store::known(self.data_dir, &vault.own_devices());
        let added = store::noted_added(&known);
        questions(&Losses::load(self.data_dir), vault, &known, &added)
    }

    /// This user's `answer` to the question about `device`, as `by` asks it:
    /// returns the device marked lost, if one was: then the vault needs
    /// saving, and the question stays until it is ([`Self::settled`]). The
    /// app confirmed with the user first, as before marking a device lost.
    /// Fails when nothing asks that (any more).
    pub fn answer(
        &self,
        vault: &mut Vault,
        device: &str,
        by: &str,
        answer: LossAnswer,
    ) -> Result<Option<LostDevice>> {
        let known = store::known(self.data_dir, &vault.own_devices());
        let added = store::noted_added(&known);
        let mut losses = Losses::load(self.data_dir);
        let open = losses
            .open(&vault.own_devices(), &added)
            .into_iter()
            .find(|open| open.device == device && open.by == by)
            .ok_or_else(|| Error::NotFound("that question".into()))?;
        let lost = match answer {
            LossAnswer::Device => vault.mark_lost_since(device, &open.lost)?,
            LossAnswer::By => vault.mark_lost(by)?,
            LossAnswer::Neither => {
                // Both, when each says the other is lost.
                for (device, by) in [(device, by), (by, device)] {
                    if let Some(loss) = losses.0.get_mut(device)
                        && loss.by.iter().any(|other| other == by)
                    {
                        loss.neither = true;
                    }
                }
                losses.save(self.data_dir)?;
                return Ok(None);
            }
        };
        // Also when the device that says so has a new one: this one may never
        // take that. Of the two, one stays.
        self.renew(vault)?;
        Ok(lost)
    }

    /// Renews the shared key, after a device was marked lost here.
    fn renew(&self, vault: &mut Vault) -> Result<()> {
        if self.renews {
            vault.renew_own_key(&self.keys_on(vault))?;
        }
        Ok(())
    }

    /// Renews the shared key if a device marked lost before may have it
    /// ([`Vault::own_key_overdue`]). Returns whether it did (then the vault
    /// needs saving).
    pub fn renew_overdue(&self, vault: &mut Vault) -> Result<bool> {
        if !self.renews || !vault.own_key_overdue() {
            return Ok(false);
        }
        vault.renew_own_key(&self.keys_on(vault))
    }

    /// Once the vault is saved with a device marked lost: what that settled
    /// goes, so none of it comes back if the device is found and added again.
    /// Not before, or a save that failed would take the question with it.
    pub fn settled(&self, vault: &Vault) {
        let before = Losses::load(self.data_dir);
        let mut losses = before.clone();
        losses.prune(&vault.own_devices());
        if losses != before {
            // The next sync does it too.
            let _ = losses.save(self.data_dir);
        }
    }

    /// Marks `devices` lost, by device key, and renews the shared key
    /// without them, once: returns those that weren't before. Then the
    /// vault needs saving ([`Self::settled`]).
    pub fn mark_lost(&self, vault: &mut Vault, devices: &[&str]) -> Result<Vec<LostDevice>> {
        let mut lost = Vec::new();
        for device in devices {
            if *device == self.me.to_string() {
                return Err(Error::invalid("this device can't mark itself lost"));
            }
            lost.extend(vault.mark_lost(device)?);
        }
        if !lost.is_empty() {
            self.renew(vault)?;
        }
        Ok(lost)
    }

    /// The random value of the key named `name`, for `peer`; `None` when
    /// this device has another by now. Fails when `peer` is no device of the
    /// user's any more.
    pub fn give(&self, vault: &Vault, peer: &PeerKey, name: &str) -> Result<Option<SecretText>> {
        if !vault.is_own_device(peer) {
            return Err(Error::NotFound("that device".into()));
        }
        if vault.own_key().is_none_or(|key| key.name() != name) {
            return Ok(None);
        }
        Ok(vault
            .share_own_key()
            .map(|seed| SecretText::new(Base64::encode_string(seed.as_ref()))))
    }

    /// Takes the key `peer` told of and gave; then the vault needs saving.
    /// Fails when `peer` is no device of the user's any more, or when this
    /// device wouldn't take the key now.
    pub fn take(
        &self,
        vault: &mut Vault,
        peer: &PeerKey,
        told: &KeyTold,
        seed: &SecretText,
    ) -> Result<()> {
        if !self.renews || !vault.is_own_device(peer) {
            return Err(Error::NotFound("that device".into()));
        }
        let bytes = Zeroizing::new(
            Base64::decode_vec(seed.expose()).map_err(|_| Error::invalid("not a key"))?,
        );
        if bytes.len() != SEED_LEN {
            return Err(Error::invalid("not a key"));
        }
        let mut seed: Seed = Zeroizing::new([0; SEED_LEN]);
        seed.copy_from_slice(&bytes);
        if vault.take_own_key(told, &seed, &self.keys_on(vault))? {
            Ok(())
        } else {
            Err(Error::invalid("another key by now"))
        }
    }

    /// Takes the device records `peer`, named `name`, sent in a sync, but
    /// no removal of a device in an open question: that would withdraw it.
    /// Returns whether the vault needs saving, and the devices that are the
    /// user's here since; that a sync brought them is noted first.
    pub fn merge(
        &self,
        vault: &mut Vault,
        (peer, name): (&PeerKey, &str),
        records: &[DeviceRecord],
    ) -> Result<(bool, Vec<OwnDevice>)> {
        let devices = vault.own_devices();
        let known = store::known(self.data_dir, &devices);
        let asked = Losses::load(self.data_dir)
            .open(&devices, &store::noted_added(&known))
            .into_iter()
            .flat_map(|open| [open.device, open.by])
            .collect();
        let records = without_removals(records, &asked);
        let learned = crate::vault::learned_devices(&vault.device_records(), &records);
        store::note_learned(self.data_dir, &devices, &learned, (peer, name))?;
        let changed = vault.merge_own_devices(&records, peer, &store::user_added(&known))?;
        Ok((changed, learned))
    }

    /// The shared key each of the user's other devices was last on.
    pub(super) fn keys_on(&self, vault: &Vault) -> Vec<Option<String>> {
        store::keys_on(self.data_dir, &vault.own_devices(), &self.me)
    }
}

fn questions(
    losses: &Losses,
    vault: &Vault,
    known: &KnownDevices,
    added: &UserAdded,
) -> Vec<LossQuestion> {
    let devices = vault.own_devices();
    losses
        .open(&devices, added)
        .into_iter()
        .filter_map(|open| {
            Some(LossQuestion {
                device: described(&devices, known, &open.device)?,
                by: described(&devices, known, &open.by)?,
                lost: open.lost,
            })
        })
        .collect()
}

/// The device `key` of the user's `devices`, as this device knows it.
pub fn described(devices: &[OwnDevice], known: &KnownDevices, key: &str) -> Option<DeviceKnown> {
    let device = devices.iter().find(|device| device.key == key)?;
    let known = known.get(key);
    Some(DeviceKnown {
        key: device.key.clone(),
        name: device.name.clone(),
        first_name: known
            .map(|known| known.name.clone())
            .filter(|name| !name.is_empty() && *name != device.name),
        phone: device.kind == DeviceKind::Phone,
        since: known.map_or_else(|| device.added.clone(), |known| known.at.clone()),
        from: known.and_then(|known| known.from.clone()),
        added_here: known.is_some_and(|known| known.noted),
    })
}

/// The device `key` that the user marks lost, of their `devices` or those
/// `removed`, and those of `also` to mark along with it, each once: `None`
/// when one isn't there, or one of `also` came by no sync. That one the user
/// marks by itself.
pub fn to_mark(
    devices: &[OwnDevice],
    removed: &[OwnDevice],
    known: &KnownDevices,
    key: &str,
    also: &[String],
) -> Option<(DeviceKnown, Vec<DeviceKnown>)> {
    let first = described(devices, known, key).or_else(|| described(removed, known, key))?;
    let also: BTreeSet<&String> = also.iter().filter(|other| *other != key).collect();
    let also = also
        .into_iter()
        .map(|key| described(devices, known, key).filter(|device| device.from.is_some()))
        .collect::<Option<Vec<_>>>()?;
    Some((first, also))
}

/// Whether the device `key` came here through one marked lost since (one of
/// `lost`, by device key), itself or in a row: it may be that one's. Not
/// once the user said that it is theirs ([`store::note_mine`]).
pub fn came_through(known: &KnownDevices, lost: &BTreeSet<String>, key: &str) -> bool {
    let mut at = key;
    for _ in 0..MAX_RECORDS {
        let Some(by) = known
            .get(at)
            .filter(|known| !known.mine)
            .and_then(|known| known.by.as_deref())
        else {
            return false;
        };
        if lost.contains(by) {
            return true;
        }
        at = by;
    }
    false
}

#[cfg(test)]
pub(super) mod tests;
