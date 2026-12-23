//! The SSH keys a lost device of the user's had, to take off the servers this
//! computer reaches.
//!
//! - **Which**: what its record told last, what this computer saw in it
//!   before (a key deleted there may still be on servers, and whoever holds a
//!   lost computer could empty its list), and those the user found on a
//!   server or pasted ([`Nearby::lost_key_found`]).
//! - **Not one that a computer of the user's still needs**: people copy one
//!   key pair to several. A key this computer has, or one that another
//!   computer said it has, stays on the servers until it is replaced there;
//!   a computer that hasn't told all its keys is one the user answers for.
//!   Only a computer's own word counts, as any device can write another's
//!   record.
//!
//! `commands::lost_keys` then takes them off, a server at a time, once it saw
//! that this computer signs in to it by another key.

use std::sync::Arc;

use serde::Serialize;
use sshkm_core::p2p::PeerKey;
use sshkm_core::vault::{ComputerKeys, DeviceKind, LostDevice, OwnDevice};
use sshkm_core::{ErrorCode, SecretString};

use super::computer_keys::{ComputerKeysSeen, LossKept};
use super::phone_keys::remember;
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
}

impl From<&LostDevice> for MyLostDevice {
    fn from(device: &LostDevice) -> Self {
        Self {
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
    pub untold: Vec<UntoldComputer>,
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
}

impl LostKey {
    /// One of the user's computers still needs it.
    fn shared(&self) -> bool {
        self.here || !self.also.is_empty()
    }
}

/// One of the user's computers that hasn't told all its SSH keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct UntoldComputer {
    pub key: String,
    pub name: String,
}

/// What this computer knows of one device's keys, lost or not.
struct Subject<'a> {
    key: &'a str,
    phone: bool,
    /// A phone's `<type> <base64>` and fingerprint.
    phone_key: Option<(&'a str, &'a str)>,
    told: Option<&'a ComputerKeys>,
}

impl<'a> Subject<'a> {
    fn lost(device: &'a LostDevice) -> Self {
        Self {
            key: &device.key,
            phone: device.kind == DeviceKind::Phone,
            phone_key: device
                .ssh_key
                .as_ref()
                .map(|key| (key.public_key.as_str(), key.fingerprint.as_str())),
            told: device.ssh_keys.as_ref(),
        }
    }

    fn own(device: &'a OwnDevice) -> Self {
        Self {
            key: &device.key,
            phone: device.kind == DeviceKind::Phone,
            phone_key: device
                .ssh_key
                .as_ref()
                .map(|key| (key.public_key.as_str(), key.fingerprint.as_str())),
            told: device.ssh_keys.as_ref(),
        }
    }
}

/// The keys of `subject`, and which of them the user's other computers, of
/// `devices`, still need: `me` is this one, `seen` what it remembers.
fn keys_of(
    subject: &Subject<'_>,
    devices: &[OwnDevice],
    me: &str,
    seen: &[ComputerKeysSeen],
) -> LostKeys {
    if subject.phone {
        // Made by the app on the phone, which never gives it away.
        return LostKeys {
            keys: subject
                .phone_key
                .map(|(public_key, fingerprint)| LostKey {
                    public_key: public_key.to_owned(),
                    fingerprint: fingerprint.to_owned(),
                    name: None,
                    agent: false,
                    hardware: false,
                    here: false,
                    also: Vec::new(),
                })
                .into_iter()
                .collect(),
            told: true,
            ..LostKeys::default()
        };
    }
    let kept = seen.iter().find(|kept| kept.device() == subject.key);
    let mut found = subject.told.map(|t| t.keys.clone()).unwrap_or_default();
    for key in kept.iter().flat_map(|kept| kept.keys()) {
        if !found.iter().any(|k| k.fingerprint == key.fingerprint) {
            found.push(key);
        }
    }
    let mine = devices
        .iter()
        .find(|device| device.key == me)
        .and_then(|device| device.ssh_keys.as_ref());
    let others: Vec<(&OwnDevice, Option<&ComputerKeysSeen>)> = devices
        .iter()
        .filter(|device| {
            device.kind == DeviceKind::Computer && device.key != me && device.key != subject.key
        })
        .map(|device| {
            let word = seen.iter().find(|kept| kept.device() == device.key);
            (device, word)
        })
        .collect();
    LostKeys {
        told: subject.told.is_some() || !found.is_empty(),
        more: subject.told.is_some_and(|told| told.more)
            || kept.is_some_and(ComputerKeysSeen::may_have_more),
        keys: found
            .into_iter()
            .map(|key| LostKey {
                here: mine.is_some_and(|mine| {
                    mine.keys
                        .iter()
                        .any(|mine| mine.fingerprint == key.fingerprint)
                }),
                also: others
                    .iter()
                    .filter(|(_, word)| word.is_some_and(|word| word.says_it_has(&key.fingerprint)))
                    .map(|(device, _)| device.name.clone())
                    .collect(),
                public_key: key.public_key,
                fingerprint: key.fingerprint,
                name: key.name,
                agent: key.agent,
                hardware: key.hardware,
            })
            .collect(),
        untold: others
            .iter()
            .filter(|(_, word)| !word.is_some_and(ComputerKeysSeen::told_all))
            .map(|(device, _)| UntoldComputer {
                key: device.key.clone(),
                name: device.name.clone(),
            })
            .collect(),
    }
}

/// The public keys of `fingerprints` among `keys`, to take off a server: each
/// has to be one of them that none of the user's computers needs, as far as
/// they said, with the user's word (`sure`, by device key) for those that
/// didn't. Else it is a `Conflict`: something changed since the user looked.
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

/// The computers, by device key, that said they have the SSH key of
/// `fingerprint`, but those marked lost here.
fn having(settings: &Settings, fingerprint: &str) -> Vec<String> {
    settings
        .computer_keys
        .iter()
        .filter(|kept| kept.says_it_has(fingerprint))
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
    let to_find = device.kind == DeviceKind::Computer && (!keys.told || keys.more);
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
        Ok((&self.mark_all_lost(key, also, shared, master)?).into())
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
        let (devices, lost) = self.state()?.vault.with_quietly(self.app()?, |vault| {
            Ok((vault.own_devices(), vault.lost_devices()))
        })?;
        if lost.is_empty() {
            return Ok(Vec::new());
        }
        let me = self.identity()?.public().to_string();
        let settings = self.lock().settings.clone();
        Ok(lost
            .iter()
            .filter(|device| {
                let seen = &settings.computer_keys;
                let keys = keys_of(&Subject::lost(device), &devices, &me, seen);
                left_to_do(device, &keys, &settings.lost, &settings.handled_lost)
            })
            .map(MyLostDevice::from)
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
        self.tend_for_sync();
        self.keys_known(device).map(|(keys, _)| keys)
    }

    /// [`Self::lost_keys`] as far as is known already, and whether the device
    /// is marked lost.
    fn keys_known(&self, device: &str) -> AppResult<(LostKeys, bool)> {
        let me = self.identity()?.public().to_string();
        let seen = self.lock().settings.computer_keys.clone();
        self.state()?.vault.with_quietly(self.app()?, |vault| {
            let devices = vault.own_devices();
            if let Some(lost) = vault.lost_devices().iter().find(|lost| lost.key == device) {
                return Ok((keys_of(&Subject::lost(lost), &devices, &me, &seen), true));
            }
            devices
                .iter()
                .chain(&vault.removed_devices())
                .find(|own| own.key == device && own.key != me)
                .map(|own| (keys_of(&Subject::own(own), &devices, &me, &seen), false))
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
    /// server now, and whether it is a computer, whose key this one may have
    /// a copy of. Fails when one of the user's computers needs one, or may
    /// and the user isn't `sure` about it.
    pub fn lost_keys_to_take_off(
        &self,
        device: &str,
        fingerprints: &[String],
        sure: &[String],
    ) -> AppResult<(Vec<String>, bool)> {
        self.tend_for_sync();
        let (keys, lost) = self.keys_known(device)?;
        if !lost {
            return Err(AppError::invalid("that device isn't marked lost"));
        }
        let taken = to_take_off(&keys, fingerprints, sure)?;
        let computer = self.state()?.vault.with_quietly(self.app()?, |vault| {
            Ok(vault
                .lost_devices()
                .iter()
                .any(|lost| lost.key == device && lost.kind == DeviceKind::Computer))
        })?;
        Ok((taken, computer))
    }

    /// The user's other computers that said they have the SSH key of
    /// `fingerprint`, by name: it stays on servers while they do.
    ///
    /// Fails with `VaultLocked` only when one that may still be the user's
    /// has it: without the vault it can't be told.
    pub fn key_also_on(&self, fingerprint: &str) -> AppResult<Vec<String>> {
        let having = having(&self.lock().settings, fingerprint);
        if having.is_empty() {
            return Ok(Vec::new());
        }
        let devices = self
            .state()?
            .vault
            .with_quietly(self.app()?, |vault| Ok(vault.own_devices()))?;
        Ok(devices
            .into_iter()
            .filter(|device| having.contains(&device.key))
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
        let untold: Vec<_> = all.untold.iter().map(|other| other.key.as_str()).collect();
        assert_eq!(untold, ["desktop", "mini"]);

        // The desktop tells them itself; the other one, not all of them.
        hear(&mut seen, "desktop", &keys(&[(WORK, "id_work")], false));
        hear(&mut seen, "mini", &keys(&[], true));
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!(all.keys[1].also, ["the desktop"]);
        assert_eq!(all.untold.len(), 1);
        assert_eq!(all.untold[0].name, "the mini");

        // Once it tells another list, the key may go.
        hear(&mut seen, "desktop", &keys(&[], false));
        let all = keys_of(&Subject::lost(&device), &devices, "me", &seen);
        assert_eq!(all.keys[1].also.len(), 0);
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

    #[test]
    fn a_phone_has_its_one_key_and_nobody_elses_word_is_asked() {
        let mut device = lost(DeviceKind::Phone, None);
        let all = keys_of(&Subject::lost(&device), &[], "me", &[]);
        assert_eq!(all.keys.len(), 0);
        device.ssh_key = Some(DeviceSshKey {
            line: format!("{WORK} Pixel"),
            public_key: WORK.to_owned(),
            fingerprint: fingerprint(WORK),
        });
        let devices = [computer("mini", None)];
        let all = keys_of(&Subject::lost(&device), &devices, "me", &[]);
        assert!(all.untold.is_empty() && all.told);
        assert_eq!(
            to_take_off(&all, &[fingerprint(WORK)], &[]).unwrap(),
            [WORK]
        );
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
        assert_eq!(having(&settings, &fingerprint(OLD)), ["desktop"]);
        assert_eq!(having(&settings, &fingerprint(WORK)).len(), 0);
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
