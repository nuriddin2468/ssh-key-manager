//! The SSH keys a lost device of the user's had, to take off the servers this
//! computer reaches.
//!
//! - **Which**: what its record told last, what this computer saw in it
//!   before (a key deleted there may still be on servers, and whoever holds a
//!   lost computer could empty its list), and those the user found on a
//!   server or pasted ([`Nearby::lost_key_found`]).
//! - **Not one that a device of the user's still needs**: people copy one
//!   key pair to several computers. A key this computer has, or one that
//!   another computer said it has, stays on the servers until it is replaced
//!   there; a computer that hasn't told all its keys is one the user answers
//!   for. Only a computer's own word counts, as any device can write
//!   another's record.
//! - **One that a device may need** goes only when the user says so: a record
//!   alone tells it, which any device can write. That is a phone's key, as a
//!   phone speaks for itself nowhere; one a computer's record told, but not
//!   the computer; and one of a device that was removed, which may be in use
//!   all the same. What this computer remembers counts too: a record written
//!   anew, or a removal, hides nothing it saw.
//! - **A lost phone's key** is held to all this too: for one the user didn't
//!   put on servers here, they answer for the silent computers as well.
//!
//! `commands::lost_keys` then takes them off, a server at a time, once it saw
//! that this computer signs in to it by another key.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::Serialize;
use sshkm_core::p2p::PeerKey;
use sshkm_core::vault::{
    ComputerKey, ComputerKeys, DeviceKind, LostDevice, OwnDevice, RecoveryTold,
};
use sshkm_core::{ErrorCode, SecretString};

use super::computer_keys::{COMPUTERS_KEPT, ComputerKeysSeen, LossKept};
use super::phone_keys::{PhoneKeySeen, remember};
use super::{Nearby, Settings, VaultFolder};
use crate::error::{AppError, AppResult};

/// One of the user's devices that was marked lost, here or on another
/// device, or that can be: as this computer knows of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct MyLostDevice {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    pub phone: bool,
    /// When it was marked lost: RFC 3339, UTC.
    pub lost: String,
    /// The recovery key, or one that waits for the master password, was made
    /// without it.
    pub recovery_renewed: bool,
}

impl MyLostDevice {
    /// `device`, next to a vault under one of the `recovery` keys, or going
    /// over to it.
    pub(super) fn of(device: &LostDevice, recovery: &[RecoveryTold]) -> Self {
        Self {
            recovery_renewed: recovery.iter().any(|key| key.after.contains(&device.key)),
            key: device.key.clone(),
            name: device.name.clone(),
            phone: device.kind == DeviceKind::Phone,
            lost: device.lost.clone(),
        }
    }
}

/// A device removed from the user's, which can still be marked lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct RemovedDevice {
    pub key: String,
    pub name: String,
    pub phone: bool,
}

/// The SSH keys of a lost device, or of one that may be.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct LostKeys {
    pub keys: Vec<LostKey>,
    /// It said which keys it has: with none here, it had none.
    pub told: bool,
    /// It has, or may have, others.
    pub more: bool,
    /// The user's other computers that haven't told all their keys: one of
    /// these may be theirs too.
    pub untold: Vec<OtherDevice>,
}

/// One of a lost device's SSH keys: its public half.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct LostKey {
    /// `<type> <base64>`.
    pub public_key: String,
    pub fingerprint: String,
    /// The name of its file, or the comment it had on a server.
    pub name: Option<String>,
    /// Only an SSH agent held it, such as 1Password: it may be on other
    /// computers too.
    pub agent: bool,
    /// Useless without its hardware security key.
    pub hardware: bool,
    /// This computer has it too.
    pub here: bool,
    /// The user's other computers that said they have it, by name.
    pub also: Vec<String>,
    /// The user's other devices that may have it, removed ones too: only
    /// their record says so, or did, which any device can write. The user
    /// decides. The name is empty for one whose record keeps none.
    pub maybe: Vec<OtherDevice>,
}

impl LostKey {
    /// One of the user's computers still needs it.
    fn shared(&self) -> bool {
        self.here || !self.also.is_empty()
    }
}

/// One of the user's other devices, which may need a lost one's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct OtherDevice {
    pub key: String,
    pub name: String,
}

impl From<&OwnDevice> for OtherDevice {
    fn from(device: &OwnDevice) -> Self {
        Self {
            key: device.key.clone(),
            name: device.name.clone(),
        }
    }
}

/// What this computer knows of one device's keys, lost or not.
struct Subject<'a> {
    key: &'a str,
    phone: bool,
    /// A phone's `<type> <base64>`.
    phone_key: Option<&'a str>,
    told: Option<&'a ComputerKeys>,
}

impl<'a> Subject<'a> {
    fn lost(device: &'a LostDevice) -> Self {
        Self {
            key: &device.key,
            phone: device.kind == DeviceKind::Phone,
            phone_key: device.ssh_key.as_ref().map(|key| key.public_key.as_str()),
            told: device.ssh_keys.as_ref(),
        }
    }

    fn own(device: &'a OwnDevice) -> Self {
        Self {
            key: &device.key,
            phone: device.kind == DeviceKind::Phone,
            phone_key: device.ssh_key.as_ref().map(|key| key.public_key.as_str()),
            told: device.ssh_keys.as_ref(),
        }
    }
}

/// What this computer knows of the user's devices and their keys.
struct Known<'a> {
    devices: &'a [OwnDevice],
    /// Those removed, but not lost.
    removed: &'a [OwnDevice],
    /// This computer's device key.
    me: &'a str,
    /// The fingerprints of all its own keys.
    mine: &'a BTreeSet<String>,
    /// What it remembers of the other devices' keys.
    seen: &'a [ComputerKeysSeen],
    /// Which key it took as each phone's.
    phones: &'a [PhoneKeySeen],
    /// The devices its user knows are lost.
    lost: &'a [LossKept],
}

impl Known<'_> {
    fn kept(&self, device: &str) -> Option<&ComputerKeysSeen> {
        self.seen.iter().find(|kept| kept.device() == device)
    }

    /// This computer has the key of `fingerprint`.
    fn here(&self, fingerprint: &str) -> bool {
        let told = self
            .devices
            .iter()
            .filter(|device| device.key == self.me)
            .flat_map(|device| &device.ssh_keys)
            .flat_map(|told| &told.keys);
        self.mine.contains(fingerprint)
            || told.into_iter().any(|key| key.fingerprint == fingerprint)
    }

    /// The other computer `device` said itself that it has the key.
    fn has(&self, device: &OwnDevice, fingerprint: &str) -> bool {
        self.kept(&device.key)
            .is_some_and(|kept| kept.says_it_has(fingerprint))
    }

    /// The devices but `subject` that may have the key: their record tells
    /// it, or this computer remembers it of them. One the user removed, or
    /// whose record is gone, too; but none that is lost, unless it is the
    /// user's again, and no computer that is the user's and said it has the
    /// key ([`Self::has`]).
    fn may_have(&self, subject: &str, fingerprint: &str) -> Vec<OtherDevice> {
        let mut devices: Vec<OtherDevice> = self
            .devices
            .iter()
            .filter(|device| device.kind == DeviceKind::Phone || !self.has(device, fingerprint))
            .chain(self.removed)
            .filter(|device| {
                record_tells(device, fingerprint) || self.saw(&device.key, fingerprint)
            })
            .map(OtherDevice::from)
            .collect();
        let kept = self.seen.iter().map(ComputerKeysSeen::device);
        let offered = self.phones.iter().map(|seen| seen.device.as_str());
        for key in kept.chain(offered) {
            let listed = |device: &OwnDevice| device.key == key;
            if !devices.iter().any(|device| device.key == key)
                && !self.devices.iter().chain(self.removed).any(listed)
                && self.saw(key, fingerprint)
            {
                devices.push(OtherDevice {
                    key: key.to_owned(),
                    name: String::new(),
                });
            }
        }
        devices.retain(|device| {
            device.key != self.me
                && device.key != subject
                && (self.devices.iter().any(|own| own.key == device.key)
                    || !self.lost.iter().any(|lost| lost.device == device.key))
        });
        devices
    }

    /// This computer remembers the key as one `device` may have.
    fn saw(&self, device: &str, fingerprint: &str) -> bool {
        self.kept(device)
            .is_some_and(|kept| kept.may_have(fingerprint))
            || self
                .phones
                .iter()
                .any(|seen| seen.device == device && seen.fingerprint == fingerprint)
    }

    /// The user took the key as the phone `device`'s: compared it, or put it
    /// on a server here.
    fn settled(&self, device: &str, fingerprint: &str) -> bool {
        self.phones
            .iter()
            .any(|seen| seen.device == device && seen.sure && seen.fingerprint == fingerprint)
    }
}

/// The device's record tells the key of `fingerprint`.
fn record_tells(device: &OwnDevice, fingerprint: &str) -> bool {
    let mut told = device.ssh_keys.iter().flat_map(|told| &told.keys);
    let phone = device.ssh_key.as_ref();
    told.any(|key| key.fingerprint == fingerprint)
        || phone.is_some_and(|key| key.fingerprint == fingerprint)
}

/// The keys of `subject`, and which of them the user's other devices need, or
/// may.
fn keys_of(subject: &Subject<'_>, known: &Known<'_>) -> LostKeys {
    let computers = || {
        known.devices.iter().filter(|device| {
            device.kind == DeviceKind::Computer
                && device.key != known.me
                && device.key != subject.key
        })
    };
    let kept = known.kept(subject.key);
    let mut found: Vec<ComputerKey> = if subject.phone {
        let key = subject.phone_key;
        key.and_then(|key| ComputerKey::of_file(key, ""))
            .into_iter()
            .collect()
    } else {
        subject.told.map(|t| t.keys.clone()).unwrap_or_default()
    };
    for key in kept.iter().flat_map(|kept| kept.keys()) {
        if !found.iter().any(|k| k.fingerprint == key.fingerprint) {
            found.push(key);
        }
    }
    let is_found =
        |fingerprint: &str| -> bool { found.iter().any(|key| key.fingerprint == fingerprint) };
    // A phone's key is made by the app on it, which never gives it away, so
    // nobody is asked about it. But its record may tell another's.
    let own = subject.phone
        && found
            .iter()
            .all(|key| known.settled(subject.key, &key.fingerprint));
    LostKeys {
        told: subject.phone || subject.told.is_some() || !found.is_empty(),
        more: subject.told.is_some_and(|told| told.more)
            || kept.is_some_and(ComputerKeysSeen::may_have_more)
            // No room was left to remember it.
            || (kept.is_none() && known.seen.len() >= COMPUTERS_KEPT)
            // One an older version offered, and kept only the fingerprint of.
            || known
                .phones
                .iter()
                .any(|seen| seen.device == subject.key && !is_found(&seen.fingerprint)),
        untold: computers()
            .filter(|device| {
                let told_all = known
                    .kept(&device.key)
                    .is_some_and(|kept| kept.told_all() && !kept.may_have_more());
                let more = device.ssh_keys.as_ref().is_some_and(|told| told.more);
                !own && (!told_all || more)
            })
            .map(OtherDevice::from)
            .collect(),
        keys: found
            .into_iter()
            .map(|key| LostKey {
                here: known.here(&key.fingerprint),
                also: computers()
                    .filter(|device| known.has(device, &key.fingerprint))
                    .map(|device| device.name.clone())
                    .collect(),
                maybe: known.may_have(subject.key, &key.fingerprint),
                public_key: key.public_key,
                fingerprint: key.fingerprint,
                name: key.name,
                agent: key.agent,
                hardware: key.hardware,
            })
            .collect(),
    }
}

/// The public keys of `fingerprints` among `keys`, to take off a server: each
/// has to be one of them that none of the user's devices needs, as far as
/// they said, with the user's word (`sure`, by device key) for those that
/// didn't and for a device that may have the key. Else it is a `Conflict`:
/// something changed since the user looked.
fn to_take_off(
    keys: &LostKeys,
    fingerprints: &[String],
    sure: &[String],
) -> AppResult<Vec<String>> {
    let changed = |what: &str| AppError::new(ErrorCode::Conflict, what);
    if fingerprints.is_empty() {
        return Err(AppError::invalid("no key to take off"));
    }
    if keys.untold.iter().any(|other| !sure.contains(&other.key)) {
        return Err(changed("another computer hasn't told its keys"));
    }
    fingerprints
        .iter()
        .map(|fingerprint| {
            let key = keys
                .keys
                .iter()
                .find(|key| key.fingerprint == *fingerprint)
                .ok_or_else(|| AppError::not_found("that key of the lost device"))?;
            if key.shared() {
                return Err(changed("another of the user's computers has that key"));
            }
            if key.maybe.iter().any(|device| !sure.contains(&device.key)) {
                return Err(changed("another of the user's devices may have that key"));
            }
            Ok(key.public_key.clone())
        })
        .collect()
}

/// What the handled list keeps for a loss: the device and when it was lost,
/// so a device found, added again and lost again is offered again.
fn loss(device: &str, lost: &str) -> String {
    format!("{device} {lost}")
}

/// Fails if `peer` is this computer.
fn not_me(peer: &PeerKey, me: &PeerKey) -> AppResult<()> {
    if peer == me {
        Err(AppError::invalid("this computer can't mark itself lost"))
    } else {
        Ok(())
    }
}

/// The devices, by device key, that said they have the SSH key of
/// `fingerprint` or whose record told it at some time, but those marked lost
/// here.
fn may_have_had(settings: &Settings, fingerprint: &str) -> Vec<String> {
    settings
        .computer_keys
        .iter()
        .filter(|kept| {
            kept.says_it_has(fingerprint) || kept.keys().any(|key| key.fingerprint == fingerprint)
        })
        .map(|kept| kept.device().to_owned())
        .filter(|device| !settings.lost.iter().any(|lost| lost.device == *device))
        .collect()
}

/// Whether a lost device leaves the user something to do here: this computer
/// marked it, or it had SSH keys, or never said which. `keys` are its own,
/// `marked` the losses marked here, `handled` those dealt with.
fn left_to_do(
    device: &LostDevice,
    keys: &LostKeys,
    marked: &[LossKept],
    handled: &[String],
) -> bool {
    let to_find = !keys.told || keys.more;
    let here = marked
        .iter()
        .any(|kept| kept.device == device.key && kept.lost == device.lost);
    (here || !keys.keys.is_empty() || to_find)
        && !handled.contains(&loss(&device.key, &device.lost))
}

impl Nearby {
    /// Marks `key` lost, one of the user's devices or one removed before: its
    /// record says so, with its SSH keys, for the others. `also` are the
    /// devices that came here through others and that the user doesn't know;
    /// `shared`: the user says that the lost one has the vault's folder too.
    /// The user confirms it with the `master` password or, without one,
    /// Touch ID / Windows Hello. Taking the keys off servers is the page's
    /// next step.
    pub fn mark_lost(
        self: &Arc<Self>,
        key: &str,
        also: &[String],
        shared: bool,
        master: Option<&SecretString>,
    ) -> AppResult<MyLostDevice> {
        let me = self.identity()?.public();
        for key in std::iter::once(key).chain(also.iter().map(String::as_str)) {
            not_me(&PeerKey::from_base64(key)?, &me)?;
        }
        let lost = self.mark_all_lost(key, also, shared, master)?;
        let recovery = self
            .state()?
            .vault
            .with_quietly(self.app()?, |vault| Ok(self.recovery_keys(me, vault)))?;
        Ok(MyLostDevice::of(&lost, &recovery))
    }

    /// The devices removed from the user's that can still be marked lost.
    pub fn removed_devices(&self) -> AppResult<Vec<RemovedDevice>> {
        let removed = self
            .state()?
            .vault
            .with_quietly(self.app()?, |vault| Ok(vault.removed_devices()))?;
        if removed.is_empty() {
            return Ok(Vec::new());
        }
        let me = self.identity()?.public().to_string();
        Ok(removed
            .into_iter()
            .filter(|device| device.key != me)
            .map(|device| RemovedDevice {
                phone: device.kind == DeviceKind::Phone,
                key: device.key,
                name: device.name,
            })
            .collect())
    }

    /// The devices marked lost that this computer isn't done with yet
    /// ([`Self::lost_handled`]): the latest first.
    pub fn lost_devices(&self) -> AppResult<Vec<MyLostDevice>> {
        let state = self.state()?;
        let (devices, removed, lost) = state.vault.with_quietly(self.app()?, |vault| {
            Ok((
                vault.own_devices(),
                vault.removed_devices(),
                vault.lost_devices(),
            ))
        })?;
        if lost.is_empty() {
            return Ok(Vec::new());
        }
        let me = self.identity()?.public();
        let recovery = state
            .vault
            .with_quietly(self.app()?, |vault| Ok(self.recovery_keys(me, vault)))?;
        let me = me.to_string();
        let settings = self.lock().settings.clone();
        let mine = self.my_keys();
        let known = Known {
            devices: &devices,
            removed: &removed,
            me: &me,
            mine: &mine,
            seen: &settings.computer_keys,
            phones: &settings.phone_keys,
            lost: &settings.lost,
        };
        Ok(lost
            .iter()
            .filter(|device| {
                let keys = keys_of(&Subject::lost(device), &known);
                left_to_do(device, &keys, &settings.lost, &settings.handled_lost)
            })
            .map(|device| MyLostDevice::of(device, &recovery))
            .collect())
    }

    /// Remembers that the user is done here with the device `key` lost at
    /// `lost`.
    pub fn lost_handled(self: &Arc<Self>, key: &str, lost: &str) -> AppResult<()> {
        PeerKey::from_base64(key)?;
        self.change_settings(|settings| remember(&mut settings.handled_lost, loss(key, lost)))?;
        self.devices_changed();
        Ok(())
    }

    /// The SSH keys of `device`, lost, removed or still one of the user's.
    pub fn lost_keys(&self, device: &str) -> AppResult<LostKeys> {
        // This computer's own as they are now: they say which it still needs.
        self.know_my_keys();
        self.keys_known(device).map(|(keys, _)| keys)
    }

    /// [`Self::lost_keys`] as far as is known already, and whether the device
    /// is marked lost.
    fn keys_known(&self, device: &str) -> AppResult<(LostKeys, bool)> {
        let me = self.identity()?.public().to_string();
        let settings = self.lock().settings.clone();
        let mine = self.my_keys();
        self.state()?.vault.with_quietly(self.app()?, |vault| {
            let devices = vault.own_devices();
            let removed = vault.removed_devices();
            let known = Known {
                devices: &devices,
                removed: &removed,
                me: &me,
                mine: &mine,
                seen: &settings.computer_keys,
                phones: &settings.phone_keys,
                lost: &settings.lost,
            };
            if let Some(lost) = vault.lost_devices().iter().find(|lost| lost.key == device) {
                return Ok((keys_of(&Subject::lost(lost), &known), true));
            }
            devices
                .iter()
                .chain(&removed)
                .find(|own| own.key == device && own.key != me)
                .map(|own| (keys_of(&Subject::own(own), &known), false))
                .ok_or_else(|| AppError::not_found("that device is not one of yours"))
        })
    }

    /// The user found one more SSH key of the lost `device`, on a server or
    /// from elsewhere: a plain public key line, named `name`.
    pub fn lost_key_found(
        &self,
        device: &str,
        public_key: &str,
        name: Option<&str>,
    ) -> AppResult<LostKeys> {
        // One of the user's devices, not any name the page sends.
        self.keys_known(device)?;
        self.key_found(device, public_key, name)?;
        self.keys_known(device).map(|(keys, _)| keys)
    }

    /// The public keys of `fingerprints` of the lost `device`, to take off a
    /// server now. Fails when one of the user's devices needs one, or may and
    /// the user isn't `sure` about it.
    pub fn lost_keys_to_take_off(
        &self,
        device: &str,
        fingerprints: &[String],
        sure: &[String],
    ) -> AppResult<Vec<String>> {
        self.know_my_keys();
        let (keys, lost) = self.keys_known(device)?;
        if !lost {
            return Err(AppError::invalid("that device isn't marked lost"));
        }
        to_take_off(&keys, fingerprints, sure)
    }

    /// The user's other computers that said they have the SSH key of
    /// `fingerprint`, or whose record tells it, by name: when it is replaced
    /// here, it stays on servers while they do. A wrong record lasts until
    /// that computer syncs, as it writes its own anew.
    ///
    /// Fails with `VaultLocked` only when one that may still be the user's
    /// had it: without the vault it can't be told.
    pub fn key_also_on(&self, fingerprint: &str) -> AppResult<Vec<String>> {
        let settings = self.lock().settings.clone();
        if may_have_had(&settings, fingerprint).is_empty() {
            return Ok(Vec::new());
        }
        let devices = self
            .state()?
            .vault
            .with_quietly(self.app()?, |vault| Ok(vault.own_devices()))?;
        let me = self.identity()?.public().to_string();
        let said = |device: &OwnDevice| {
            let mut kept = settings.computer_keys.iter();
            kept.any(|kept| kept.device() == device.key && kept.says_it_has(fingerprint))
        };
        Ok(devices
            .into_iter()
            .filter(|device| device.key != me)
            .filter(|device| said(device) || record_tells(device, fingerprint))
            .map(|device| device.name)
            .collect())
    }

    /// Where the vault's file is, as far as who else may have it goes.
    pub fn vault_folder(&self) -> AppResult<VaultFolder> {
        let state = self.state()?;
        let paths = state
            .vault
            .with_quietly(self.app()?, |vault| Ok(vault.paths().clone()))?;
        Ok(self.folder_of(&paths))
    }
}

#[cfg(test)]
mod tests {
    use sshkm_core::p2p::Identity;
    use sshkm_core::vault::{ComputerKey, DeviceSshKey};

    use super::super::computer_keys::{found, hear, see};
    use super::*;

    const OLD: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W";
    const WORK: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    fn keys(lines: &[(&str, &str)], more: bool) -> ComputerKeys {
        let keys = lines
            .iter()
            .map(|(line, name)| ComputerKey::of_file(line, name).unwrap())
            .collect();
        ComputerKeys::new(keys, more)
    }

    fn fingerprint(line: &str) -> String {
        ComputerKey::of_agent(line).unwrap().fingerprint
    }

    fn computer(key: &str, ssh_keys: Option<ComputerKeys>) -> OwnDevice {
        OwnDevice {
            key: key.to_owned(),
            name: format!("the {key}"),
            added: String::new(),
            kind: DeviceKind::Computer,
            ssh_key: None,
            ssh_keys,
        }
    }

    fn lost(kind: DeviceKind, ssh_keys: Option<ComputerKeys>) -> LostDevice {
        LostDevice {
            key: "laptop".to_owned(),
            name: "MacBook Air".to_owned(),
            kind,
            lost: "2026-12-22T10:00:00Z".to_owned(),
            ssh_key: None,
            ssh_keys,
        }
    }

    /// [`super::keys_of`] on the computer "me", which has no keys but those
    /// it told, and saw no phone's.
    fn keys_of(
        subject: &Subject<'_>,
        devices: &[OwnDevice],
        me: &str,
        seen: &[ComputerKeysSeen],
    ) -> LostKeys {
        let known = Known {
            devices,
            removed: &[],
            me,
            mine: &BTreeSet::new(),
            seen,
            phones: &[],
            lost: &[],
        };
        super::keys_of(subject, &known)
    }

    fn phone_key(line: &str) -> DeviceSshKey {
        DeviceSshKey {
            line: format!("{line} Pixel"),
            public_key: line.to_owned(),
            fingerprint: fingerprint(line),
        }
    }

    fn phone(key: &str, line: &str) -> OwnDevice {
        OwnDevice {
            kind: DeviceKind::Phone,
            ssh_key: Some(phone_key(line)),
            ..computer(key, None)
        }
    }

    #[test]
    fn a_lost_computers_keys_are_those_told_seen_and_found() {
        let mut seen = Vec::new();
        // Deleted there since, and still on servers perhaps.
        see(
            &mut seen,
            "me",
            &[computer("laptop", Some(keys(&[(OLD, "id_old")], false)))],
        );
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(WORK, "id_work")], false)),
        );
        let all = keys_of(&Subject::lost(&device), &[], "me", &seen);
        let names: Vec<_> = all.keys.iter().map(|key| key.name.as_deref()).collect();
        assert_eq!(names, [Some("id_work"), Some("id_old")]);
        assert!(all.told && !all.more && all.untold.is_empty());

        // Its record emptied, as whoever has it could.
        let device = lost(DeviceKind::Computer, Some(keys(&[], false)));
        let all = keys_of(&Subject::lost(&device), &[], "me", &seen);
        assert_eq!(all.keys.len(), 1);

        // Of an older version: only what the user found.
        let device = lost(DeviceKind::Computer, None);
        assert_eq!(
            keys_of(&Subject::lost(&device), &[], "me", &[]),
            LostKeys::default()
        );
        let mut seen = Vec::new();
        let key = ComputerKey::of_file(WORK, "someone@laptop").unwrap();
        assert!(found(&mut seen, "laptop", &key));
        assert!(!found(&mut seen, "laptop", &key));
        let all = keys_of(&Subject::lost(&device), &[], "me", &seen);
        assert_eq!(all.keys[0].name.as_deref(), Some("someone@laptop"));
        assert_eq!(all.keys[0].public_key, WORK);
    }

    #[test]
    fn a_key_another_computer_has_stays_by_its_own_word_alone() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(OLD, "id_old"), (WORK, "id_work")], false)),
        );
        let devices = [
            computer("me", Some(keys(&[(OLD, "id_rsa")], false))),
            // Its record tells the key, but nothing says who wrote that.
            computer("desktop", Some(keys(&[(WORK, "id_work")], false))),
            computer("mini", None),
        ];
        let mut seen = Vec::new();
        see(&mut seen, "me", &devices);
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert!(all.keys[0].here && !all.keys[1].here);
        assert_eq!(all.keys[1].also.len(), 0);
        assert_eq!(all.keys[1].maybe[0].name, "the desktop");
        let untold: Vec<_> = all.untold.iter().map(|other| other.key.as_str()).collect();
        assert_eq!(untold, ["desktop", "mini"]);

        // The desktop tells them itself; the other one, not all of them.
        hear(&mut seen, "desktop", &keys(&[(WORK, "id_work")], false));
        hear(&mut seen, "mini", &keys(&[], true));
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!(all.keys[1].also, ["the desktop"]);
        assert_eq!(all.keys[1].maybe.len(), 0);
        assert_eq!(all.untold.len(), 1);
        assert_eq!(all.untold[0].name, "the mini");

        // Once it tells another list, the key may go.
        hear(&mut seen, "desktop", &keys(&[], false));
        let [me, _, mini] = devices;
        let devices = [me, computer("desktop", Some(keys(&[], false))), mini];
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!((all.keys[1].also.len(), all.keys[1].maybe.len()), (0, 0));
    }

    #[test]
    fn only_a_lost_devices_own_unshared_keys_come_off() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(OLD, "id_old"), (WORK, "id_work")], false)),
        );
        let devices = [
            computer("me", Some(keys(&[(OLD, "id_old")], false))),
            computer("mini", None),
        ];
        let all = keys_of(&Subject::lost(&device), &devices, "me", &[]);
        let sure = vec!["mini".to_owned()];
        let work = vec![fingerprint(WORK)];
        assert_eq!(to_take_off(&all, &work, &sure).unwrap(), [WORK]);

        // Without the user's word on the other computer, one this computer
        // needs, one that isn't the lost one's, and none.
        let code = |fingerprints: &[String], sure: &[String]| {
            to_take_off(&all, fingerprints, sure).unwrap_err().code()
        };
        assert_eq!(code(&work, &[]), ErrorCode::Conflict);
        let both = [fingerprint(WORK), fingerprint(OLD)];
        assert_eq!(code(&both, &sure), ErrorCode::Conflict);
        assert_eq!(code(&["SHA256:x".to_owned()], &sure), ErrorCode::NotFound);
        assert_eq!(code(&[], &sure), ErrorCode::InvalidInput);
    }

    /// The key `line` was offered for `device`, and with `sure` put on a
    /// server.
    fn saw(device: &str, line: &str, sure: bool) -> PhoneKeySeen {
        PhoneKeySeen {
            device: device.to_owned(),
            fingerprint: fingerprint(line),
            compare: false,
            sure,
        }
    }

    /// The keys of `device` on a computer with no keys of its own.
    fn with_phones(
        device: &LostDevice,
        devices: &[OwnDevice],
        seen: &[ComputerKeysSeen],
        phones: &[PhoneKeySeen],
    ) -> LostKeys {
        let known = Known {
            devices,
            removed: &[],
            me: "me",
            mine: &BTreeSet::new(),
            seen,
            phones,
            lost: &[],
        };
        super::keys_of(&Subject::lost(device), &known)
    }

    #[test]
    fn a_phone_this_computer_knows_has_its_key_alone_and_nobody_is_asked() {
        let mut device = lost(DeviceKind::Phone, None);
        let all = keys_of(&Subject::lost(&device), &[], "me", &[]);
        assert_eq!((all.keys.len(), all.told), (0, true));
        device.ssh_key = Some(phone_key(WORK));
        let devices = [computer("mini", None)];
        let all = with_phones(&device, &devices, &[], &[saw("laptop", WORK, true)]);
        assert!(all.untold.is_empty() && all.told && !all.more);
        assert_eq!(
            to_take_off(&all, &[fingerprint(WORK)], &[]).unwrap(),
            [WORK]
        );

        // Any device could have written the key of the silent computer there.
        for phones in [vec![], vec![saw("laptop", WORK, false)]] {
            let all = with_phones(&device, &devices, &[], &phones);
            assert_eq!(all.untold[0].key, "mini");
            let refused = to_take_off(&all, &[fingerprint(WORK)], &[]).unwrap_err();
            assert_eq!(refused.code(), ErrorCode::Conflict);
        }
    }

    #[test]
    fn a_lost_phones_earlier_key_is_known_whatever_its_record_says_now() {
        let mut device = lost(DeviceKind::Phone, None);
        let mut seen = Vec::new();
        let before = OwnDevice {
            key: device.key.clone(),
            ..phone("", WORK)
        };
        see(&mut seen, "me", &[before]);
        for (now, count) in [(None, 1), (Some(phone_key(OLD)), 2)] {
            device.ssh_key = now;
            let all = with_phones(&device, &[], &seen, &[saw("laptop", WORK, true)]);
            assert_eq!((all.keys.len(), all.more), (count, false));
            assert!(all.keys.iter().any(|key| key.public_key == WORK));
        }
        // An older version kept the fingerprint alone.
        let all = with_phones(&device, &[], &[], &[saw("laptop", WORK, true)]);
        assert_eq!((all.keys.len(), all.more), (1, true));
    }

    #[test]
    fn a_lost_phones_record_with_a_computers_key_takes_nothing_off() {
        let mut device = lost(DeviceKind::Phone, None);
        device.ssh_key = Some(phone_key(WORK));
        let work = [fingerprint(WORK)];
        let refused = |all: &LostKeys| to_take_off(all, &work, &[]).unwrap_err().code();

        let mine = [computer("me", Some(keys(&[(WORK, "id_work")], false)))];
        let all = keys_of(&Subject::lost(&device), &mine, "me", &[]);
        assert!(all.keys[0].here);
        assert_eq!(refused(&all), ErrorCode::Conflict);

        let devices = [computer("desktop", None)];
        let mut seen = Vec::new();
        hear(&mut seen, "desktop", &keys(&[(WORK, "id_work")], false));
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!(all.keys[0].also, ["the desktop"]);
        assert_eq!(refused(&all), ErrorCode::Conflict);
    }

    #[test]
    fn a_key_this_computer_has_but_couldnt_tell_stays_too() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(WORK, "id_work")], false)),
        );
        let mine = BTreeSet::from([fingerprint(WORK)]);
        let known = Known {
            devices: &[computer("me", Some(keys(&[(OLD, "id_old")], true)))],
            removed: &[],
            me: "me",
            mine: &mine,
            seen: &[],
            phones: &[],
            lost: &[],
        };
        assert!(super::keys_of(&Subject::lost(&device), &known).keys[0].here);
    }

    #[test]
    fn a_key_that_may_be_another_phones_goes_only_by_the_users_word() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(OLD, "id_old"), (WORK, "id_work")], false)),
        );
        let mut seen = Vec::new();
        see(&mut seen, "me", &[phone("pixel", WORK)]);
        let cases = [
            // As its record tells, before this computer offered it.
            (WORK, &[][..], vec![]),
            // The record was written anew: it had the key before, or this
            // computer offered it.
            (OTHER, &seen[..], vec![saw("pixel", OTHER, false)]),
            (OTHER, &[][..], vec![saw("pixel", WORK, false)]),
        ];
        for (record, seen, phones) in cases {
            let all = with_phones(&device, &[phone("pixel", record)], seen, &phones);
            assert_eq!((all.untold.len(), all.keys[0].maybe.len()), (0, 0));
            assert_eq!(all.keys[1].maybe[0].name, "the pixel");
            let work = [fingerprint(WORK)];
            let refused = to_take_off(&all, &work, &[]).unwrap_err();
            assert_eq!(refused.code(), ErrorCode::Conflict);
            // A record can say so of any key: the user has the last word.
            let sure = ["pixel".to_owned()];
            assert_eq!(to_take_off(&all, &work, &sure).unwrap(), [WORK]);
            assert_eq!(to_take_off(&all, &[fingerprint(OLD)], &[]).unwrap(), [OLD]);
        }
    }

    #[test]
    fn a_key_a_computers_newer_record_tells_is_the_users_to_judge() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(WORK, "id_work")], false)),
        );
        // It told all its keys itself, and got the lost one's copy since: its
        // record came through another device.
        let mut seen = Vec::new();
        hear(&mut seen, "desktop", &keys(&[(OLD, "id_old")], false));
        let now = |told| [computer("desktop", Some(told))];
        let devices = now(keys(&[(OLD, "id_old"), (WORK, "copy")], false));
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!((all.keys[0].also.len(), all.untold.len()), (0, 0));
        assert_eq!(all.keys[0].maybe[0].key, "desktop");
        // Or more keys than fit since.
        let devices = now(keys(&[(OLD, "id_old")], true));
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!((all.keys[0].maybe.len(), all.untold.len()), (0, 1));
    }

    #[test]
    fn a_removed_device_may_use_a_key_still() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(OLD, "id_old"), (WORK, "id_work")], false)),
        );
        let maybe = |removed: &[OwnDevice], seen: &[ComputerKeysSeen], lost: &[LossKept]| {
            let known = Known {
                devices: &[],
                removed,
                me: "me",
                mine: &BTreeSet::new(),
                seen,
                phones: &[],
                lost,
            };
            let all = super::keys_of(&Subject::lost(&device), &known);
            // Nobody is asked about a removed one that is silent.
            assert_eq!(all.untold.len(), 0);
            let names = |key: &LostKey| -> Vec<String> {
                key.maybe.iter().map(|other| other.name.clone()).collect()
            };
            (names(&all.keys[0]), names(&all.keys[1]))
        };
        let none: Vec<String> = Vec::new();
        let desktop = computer("desktop", Some(keys(&[(WORK, "id_work")], false)));
        let is_desktop = vec!["the desktop".to_owned()];
        let removed = std::slice::from_ref(&desktop);
        assert_eq!(maybe(removed, &[], &[]), (none.clone(), is_desktop.clone()));
        let pixel = vec!["the pixel".to_owned()];
        assert_eq!(
            maybe(&[phone("pixel", OLD)], &[], &[]),
            (pixel, none.clone())
        );
        // What it said itself, or its record told here, stands whatever its
        // tombstone says, and if nothing is left of its record.
        let mut heard = Vec::new();
        hear(&mut heard, "desktop", &keys(&[(OLD, "id_old")], false));
        let mut told = Vec::new();
        let old = computer("desktop", Some(keys(&[(OLD, "id_old")], false)));
        see(&mut told, "me", &[old]);
        for seen in [heard, told] {
            let gone = [computer("desktop", None)];
            assert_eq!(maybe(&gone, &seen, &[]), (is_desktop.clone(), none.clone()));
            assert_eq!(maybe(&[], &seen, &[]), (vec![String::new()], none.clone()));
            // Unless it is lost as well.
            let lost = [LossKept {
                device: "desktop".to_owned(),
                lost: String::new(),
            }];
            assert_eq!(maybe(&[], &seen, &lost), (none.clone(), none.clone()));
        }
    }

    #[test]
    fn a_lost_phone_that_was_found_and_added_again_has_its_key() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(WORK, "id_work")], false)),
        );
        let lost = [LossKept {
            device: "pixel".to_owned(),
            lost: String::new(),
        }];
        let maybe = |devices: &[OwnDevice], removed: &[OwnDevice]| {
            let known = Known {
                devices,
                removed,
                me: "me",
                mine: &BTreeSet::new(),
                seen: &[],
                phones: &[],
                lost: &lost,
            };
            super::keys_of(&Subject::lost(&device), &known).keys[0]
                .maybe
                .len()
        };
        let pixel = [phone("pixel", WORK)];
        assert_eq!((maybe(&pixel, &[]), maybe(&[], &pixel)), (1, 0));
    }

    #[test]
    fn a_key_a_record_told_once_is_not_forgotten() {
        let device = lost(
            DeviceKind::Computer,
            Some(keys(&[(WORK, "id_work")], false)),
        );
        let mut seen = Vec::new();
        hear(&mut seen, "desktop", &keys(&[(OLD, "id_old")], false));
        let now = |told: &[(&str, &str)]| [computer("desktop", Some(keys(told, false)))];
        see(&mut seen, "me", &now(&[(WORK, "copy")]));
        // The record was written anew without it, maybe not by the desktop.
        let devices = now(&[(OLD, "id_old")]);
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!(all.keys[0].maybe[0].key, "desktop");
        // One it said itself, and says no more, may go.
        hear(&mut seen, "desktop", &keys(&[(WORK, "copy")], false));
        hear(&mut seen, "desktop", &keys(&[(OLD, "id_old")], false));
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!((all.keys[0].also.len(), all.keys[0].maybe.len()), (0, 0));
    }

    #[test]
    fn a_loss_stays_until_it_is_dealt_with_here() {
        let none = LostKeys::default();
        let told_none = LostKeys {
            told: true,
            ..LostKeys::default()
        };
        let mut device = lost(DeviceKind::Computer, None);
        // It never said which keys it has.
        assert!(left_to_do(&device, &none, &[], &[]));
        assert!(!left_to_do(&device, &told_none, &[], &[]));
        // Marked here: there is more to it than keys.
        let marked = [LossKept {
            device: device.key.clone(),
            lost: device.lost.clone(),
        }];
        assert!(left_to_do(&device, &told_none, &marked, &[]));
        let mut handled = Vec::new();
        remember(&mut handled, loss(&device.key, &device.lost));
        assert!(!left_to_do(&device, &told_none, &marked, &handled));
        assert!(!left_to_do(&device, &none, &[], &handled));
        // Lost once more.
        device.lost = "2027-01-02T10:00:00Z".to_owned();
        assert!(left_to_do(&device, &none, &[], &handled));

        let phone = lost(DeviceKind::Phone, None);
        assert!(!left_to_do(&phone, &told_none, &[], &[]));
    }

    #[test]
    fn a_key_is_on_the_computers_that_say_so_and_are_not_lost() {
        let mut settings = Settings::default();
        see(
            &mut settings.computer_keys,
            "me",
            &[computer("seen", Some(keys(&[(OLD, "id_old")], false)))],
        );
        for device in ["laptop", "desktop"] {
            let told = keys(&[(OLD, "id_old")], false);
            hear(&mut settings.computer_keys, device, &told);
        }
        settings.lost.push(LossKept {
            device: "laptop".to_owned(),
            lost: String::new(),
        });
        // Of the other one, only the vault can tell whether it has it still.
        let had = may_have_had(&settings, &fingerprint(OLD));
        assert_eq!(had, ["seen", "desktop"]);
        assert_eq!(may_have_had(&settings, &fingerprint(WORK)).len(), 0);
    }

    #[test]
    fn this_computer_is_never_marked_lost() {
        let me = Identity::generate().unwrap().public();
        let other = Identity::generate().unwrap().public();
        assert!(not_me(&other, &me).is_ok());
        assert_eq!(
            not_me(&me, &me).unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }
}
