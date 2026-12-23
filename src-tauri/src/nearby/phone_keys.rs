//! The SSH keys of the user's phones on this computer's servers: offering
//! to put a phone's key on them, and taking it off when the phone is lost.
//!
//! The servers themselves are changed a host at a time with
//! `vault_server_keys`. A phone's key goes on only as the phone's device
//! record carries it ([`Nearby::phone_key_to_install`]), never a line the page
//! sends. What this computer saw and did is kept in `nearby.json`, never
//! synced: the key it last saw for each phone, whether that one must be
//! compared with the phone first (it replaced another), and the lost phones
//! it dealt with.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sshkm_core::ErrorCode;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::store;
use sshkm_core::vault::{self, DeviceKind, DeviceSshKey, LostDevice, Vault};
use tauri::Emitter;

use super::computer_keys::LossKept;
use super::{DEVICES_EVENT, Nearby, Settings};
use crate::error::{AppError, AppResult};

/// The most phone keys and lost devices remembered; the oldest go first.
const KEPT: usize = 64;

/// One of the user's phones that was marked lost, here or on another
/// device, as this computer learned of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct LostPhone {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    /// When it was marked lost: RFC 3339, UTC.
    pub lost: String,
    /// The SSH key to take off servers; `None` if the phone had none.
    pub ssh_key: Option<DeviceSshKey>,
}

impl From<LostDevice> for LostPhone {
    fn from(device: LostDevice) -> Self {
        Self {
            key: device.key,
            name: device.name,
            lost: device.lost,
            ssh_key: device.ssh_key,
        }
    }
}

/// Where a phone's key stands on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub enum PhoneKeyState {
    /// This computer hasn't offered a key of this phone yet.
    New,
    /// Not the key this computer saw for the phone before: it is offered
    /// only once the user compared it with the phone.
    Changed,
    /// Such a changed key, offered already but not compared yet.
    Unchecked,
    /// The key this computer offered before.
    Known,
}

impl PhoneKeyState {
    /// The user compares the key with the phone before it goes on a server.
    pub fn needs_compare(self) -> bool {
        matches!(self, Self::Changed | Self::Unchecked)
    }
}

/// The key this computer last saw for one of the user's phones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneKeySeen {
    pub device: String,
    pub fingerprint: String,
    /// It replaced another key and wasn't compared with the phone yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compare: bool,
}

/// Where the key of `fingerprint` of the phone `device` stands, by what this
/// computer saw before.
pub fn key_state(seen: &[PhoneKeySeen], device: &str, fingerprint: &str) -> PhoneKeyState {
    match seen.iter().find(|entry| entry.device == device) {
        None => PhoneKeyState::New,
        Some(entry) if entry.fingerprint != fingerprint => PhoneKeyState::Changed,
        Some(entry) if entry.compare => PhoneKeyState::Unchecked,
        Some(_) => PhoneKeyState::Known,
    }
}

/// `seen` once the key of `fingerprint` was offered for `device`: a first
/// key is taken as the phone's; another one has to be compared first.
/// `compared`: the user compared it with the phone, which settles it.
fn saw(seen: &mut Vec<PhoneKeySeen>, device: &str, fingerprint: &str, compared: bool) {
    let compare = !compared
        && match key_state(seen, device, fingerprint) {
            PhoneKeyState::New | PhoneKeyState::Known => false,
            PhoneKeyState::Changed | PhoneKeyState::Unchecked => true,
        };
    seen.retain(|entry| entry.device != device);
    seen.push(PhoneKeySeen {
        device: device.to_owned(),
        fingerprint: fingerprint.to_owned(),
        compare,
    });
    keep_latest(seen);
}

/// The `authorized_keys` line of the phone `device` among the user's
/// `devices`, to put on a server: only a phone's, only while its record has
/// the key of `fingerprint` the user was shown (else `Conflict`), and a key
/// other than the one this computer saw before (`seen`) only once the user
/// `compared` it with the phone.
fn key_to_install(
    devices: Vec<vault::OwnDevice>,
    seen: &[PhoneKeySeen],
    device: &str,
    fingerprint: &str,
    compared: bool,
) -> AppResult<String> {
    let key = devices
        .into_iter()
        .find(|d| d.key == device && d.kind == DeviceKind::Phone)
        .and_then(|d| d.ssh_key)
        .ok_or_else(|| AppError::not_found("that phone of yours has no key"))?;
    if key.fingerprint != fingerprint {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "the phone's key changed: compare it again",
        ));
    }
    if key_state(seen, device, fingerprint).needs_compare() && !compared {
        return Err(AppError::invalid(
            "compare the phone's key with the phone first",
        ));
    }
    Ok(key.line)
}

/// What the handled list keeps for a loss: the device and when it was lost,
/// so a phone found, added again and lost again is offered again.
fn loss(device: &str, lost: &str) -> String {
    format!("{device} {lost}")
}

/// The lost phones with a key this computer hasn't dealt with yet.
fn unhandled(lost: Vec<LostDevice>, handled: &[String]) -> Vec<LostPhone> {
    lost.into_iter()
        .filter(|device| {
            device.kind == DeviceKind::Phone
                && device.ssh_key.is_some()
                && !handled.contains(&loss(&device.key, &device.lost))
        })
        .map(LostPhone::from)
        .collect()
}

/// Marks the phone `key` lost. Fails for a computer, which has no dialog of
/// its own yet; the caller then puts the vault back as it was.
fn mark_phone_lost(vault: &mut Vault, key: &str) -> AppResult<LostDevice> {
    vault
        .mark_lost(key)?
        .filter(|device| device.kind == DeviceKind::Phone)
        .ok_or_else(|| AppError::not_found("that device is not one of your phones"))
}

/// Adds `value` to `list` unless it is there, keeping the latest [`KEPT`].
fn remember(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
        keep_latest(list);
    }
}

pub(super) fn keep_latest<T>(list: &mut Vec<T>) {
    let extra = list.len().saturating_sub(KEPT);
    list.drain(..extra);
}

/// Fails if `peer` is this computer.
fn not_me(peer: &PeerKey, me: &PeerKey) -> AppResult<()> {
    if peer == me {
        Err(AppError::invalid("this computer can't mark itself lost"))
    } else {
        Ok(())
    }
}

impl Nearby {
    /// Where each phone key stands here, by device.
    pub(super) fn phone_keys_seen(&self) -> Vec<PhoneKeySeen> {
        self.lock().settings.phone_keys.clone()
    }

    /// Remembers that this computer offered the key of `fingerprint` of the
    /// phone `device`: it doesn't offer it by itself again, and a key other
    /// than the first one it saw waits to be compared with the phone.
    pub fn key_offered(self: &Arc<Self>, device: &str, fingerprint: &str) -> AppResult<()> {
        PeerKey::from_base64(device)?;
        self.change_settings(|settings| saw(&mut settings.phone_keys, device, fingerprint, false))?;
        self.devices_changed();
        Ok(())
    }

    /// The `authorized_keys` line of the phone `device` to put on a server,
    /// read from its device record. It must still have the key of
    /// `fingerprint` the user was shown, and a key other than the one this
    /// computer saw before needs `compared` (the user compared it with the
    /// phone). The key is then the one this computer knows for the phone.
    pub fn phone_key_to_install(
        self: &Arc<Self>,
        device: &str,
        fingerprint: &str,
        compared: bool,
    ) -> AppResult<String> {
        let state = self.state()?;
        let devices = state
            .vault
            .with_quietly(self.app()?, |vault| Ok(vault.own_devices()))?;
        let line = key_to_install(
            devices,
            &self.phone_keys_seen(),
            device,
            fingerprint,
            compared,
        )?;
        self.change_settings(|settings| saw(&mut settings.phone_keys, device, fingerprint, true))?;
        self.devices_changed();
        Ok(line)
    }

    /// Marks the phone `key` lost: it is no longer one of the user's
    /// devices, and its record says so, with its SSH key, for the others.
    /// Taking the key off servers is the page's next step, with the key this
    /// returns.
    pub fn mark_lost(self: &Arc<Self>, key: &str) -> AppResult<LostPhone> {
        let peer = PeerKey::from_base64(key)?;
        not_me(&peer, &self.identity()?.public())?;
        let state = self.state()?;
        let lost = state
            .vault
            .change(self.app()?, &state.backup_dir, |vault| {
                mark_phone_lost(vault, key)
            })?;
        self.keep_loss(LossKept {
            device: key.to_owned(),
            lost: lost.lost.clone(),
        });
        store::forget(&self.data_dir, &peer);
        self.devices_changed();
        self.reconcile_presence();
        Ok(lost.into())
    }

    /// The phones marked lost whose SSH key this computer hasn't taken off
    /// its servers yet, nor set aside: the latest first.
    pub fn lost_phones(&self) -> AppResult<Vec<LostPhone>> {
        let state = self.state()?;
        let handled = self.lock().settings.handled_lost.clone();
        let lost = state
            .vault
            .with_quietly(self.app()?, |vault| Ok(vault.lost_devices()))?;
        Ok(unhandled(lost, &handled))
    }

    /// Remembers that this computer dealt with the phone `key` lost at
    /// `lost`: it took the phone's key off the servers it reaches, or the
    /// user set that aside here.
    pub fn lost_handled(self: &Arc<Self>, key: &str, lost: &str) -> AppResult<()> {
        PeerKey::from_base64(key)?;
        self.change_settings(|settings| remember(&mut settings.handled_lost, loss(key, lost)))?;
        self.devices_changed();
        Ok(())
    }

    /// Changes the settings and saves them, with the lock held.
    pub(super) fn change_settings(&self, change: impl FnOnce(&mut Settings)) -> AppResult<()> {
        let mut inner = self.lock();
        let mut settings = inner.settings.clone();
        change(&mut settings);
        self.save(&mut inner, settings)
    }

    pub(super) fn devices_changed(&self) {
        if let Some(app) = self.app.get() {
            let _ = app.emit(DEVICES_EVENT, ());
        }
    }
}

#[cfg(test)]
mod tests {
    use sshkm_core::p2p::Identity;

    use super::*;

    #[test]
    fn only_a_phone_can_be_marked_lost_from_the_page() {
        use sshkm_core::p2p::Identity;
        let dir = tempfile::tempdir().unwrap();
        let paths = vault::VaultPaths::new(dir.path().join("vault.kdbx"));
        let mut vault = Vault::create(&paths, &"master".into()).unwrap().0;
        let (phone, laptop) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        vault.add_own_phone(&phone.public(), "Pixel").unwrap();
        vault.add_own_device(&laptop.public(), "MacBook").unwrap();
        let lost = mark_phone_lost(&mut vault, &phone.public().to_string()).unwrap();
        assert_eq!(lost.name, "Pixel");
        let refused = mark_phone_lost(&mut vault, &laptop.public().to_string()).unwrap_err();
        assert_eq!(refused.code(), ErrorCode::NotFound);
    }

    fn lost(key: &str, at: &str, kind: DeviceKind, with_key: bool) -> LostDevice {
        LostDevice {
            key: key.to_owned(),
            name: "Pixel".to_owned(),
            kind,
            lost: at.to_owned(),
            ssh_key: with_key.then(|| DeviceSshKey {
                line: "ssh-ed25519 AAAA Pixel".to_owned(),
                public_key: "ssh-ed25519 AAAA".to_owned(),
                fingerprint: "SHA256:x".to_owned(),
            }),
            ssh_keys: None,
        }
    }

    #[test]
    fn a_first_key_is_taken_and_another_waits_to_be_compared() {
        let mut seen = Vec::new();
        assert_eq!(key_state(&seen, "p", "SHA256:a"), PhoneKeyState::New);
        saw(&mut seen, "p", "SHA256:a", false);
        assert_eq!(key_state(&seen, "p", "SHA256:a"), PhoneKeyState::Known);
        assert_eq!(key_state(&seen, "other", "SHA256:a"), PhoneKeyState::New);

        // Another key for the same phone: changed, and offering it doesn't
        // settle it; only comparing does.
        assert_eq!(key_state(&seen, "p", "SHA256:b"), PhoneKeyState::Changed);
        assert!(PhoneKeyState::Changed.needs_compare());
        saw(&mut seen, "p", "SHA256:b", false);
        assert_eq!(key_state(&seen, "p", "SHA256:b"), PhoneKeyState::Unchecked);
        assert!(PhoneKeyState::Unchecked.needs_compare());
        saw(&mut seen, "p", "SHA256:b", false);
        assert_eq!(key_state(&seen, "p", "SHA256:b"), PhoneKeyState::Unchecked);
        saw(&mut seen, "p", "SHA256:b", true);
        assert_eq!(key_state(&seen, "p", "SHA256:b"), PhoneKeyState::Known);
        assert!(!PhoneKeyState::Known.needs_compare());
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn at_most_the_latest_are_kept() {
        let mut seen = Vec::new();
        for n in 0..=KEPT {
            saw(&mut seen, &format!("p{n}"), "SHA256:a", false);
        }
        assert_eq!(seen.len(), KEPT);
        assert_eq!(key_state(&seen, "p0", "SHA256:a"), PhoneKeyState::New);
        assert_eq!(
            key_state(&seen, &format!("p{KEPT}"), "SHA256:a"),
            PhoneKeyState::Known
        );

        let mut handled = Vec::new();
        for n in 0..=KEPT {
            remember(&mut handled, format!("h{n}"));
        }
        remember(&mut handled, format!("h{KEPT}"));
        assert_eq!(handled.len(), KEPT);
        assert_eq!(handled.first().map(String::as_str), Some("h1"));
    }

    #[test]
    fn a_loss_dealt_with_here_is_not_offered_again_but_a_later_one_is() {
        let first = "2026-12-01T10:00:00Z";
        let again = "2026-12-02T10:00:00Z";
        let mut handled = Vec::new();
        remember(&mut handled, loss("p", first));
        let all = || {
            vec![
                lost("p", first, DeviceKind::Phone, true),
                lost("q", first, DeviceKind::Phone, false),
                lost("c", first, DeviceKind::Computer, true),
            ]
        };
        // Dealt with; a phone with no key has nothing to take off; only
        // phones.
        assert_eq!(unhandled(all(), &handled), []);
        let keys: Vec<_> = unhandled(vec![lost("p", again, DeviceKind::Phone, true)], &handled)
            .into_iter()
            .map(|phone| phone.lost)
            .collect();
        assert_eq!(keys, [again]);
    }

    fn device(key: &str, kind: DeviceKind, fingerprint: Option<&str>) -> vault::OwnDevice {
        vault::OwnDevice {
            key: key.to_owned(),
            name: "Pixel".to_owned(),
            added: String::new(),
            kind,
            ssh_key: fingerprint.map(|fingerprint| DeviceSshKey {
                line: format!("ssh-ed25519 AAAA {key}"),
                public_key: "ssh-ed25519 AAAA".to_owned(),
                fingerprint: fingerprint.to_owned(),
            }),
            ssh_keys: None,
        }
    }

    #[test]
    fn a_phone_key_goes_on_only_as_its_record_has_it_and_compared_when_it_changed() {
        let devices = || {
            vec![
                device("phone", DeviceKind::Phone, Some("SHA256:a")),
                device("bare", DeviceKind::Phone, None),
                device("laptop", DeviceKind::Computer, Some("SHA256:a")),
            ]
        };
        let code = |result: AppResult<String>| result.unwrap_err().code();
        let none: Vec<PhoneKeySeen> = Vec::new();

        // A first key, as the record has it.
        assert_eq!(
            key_to_install(devices(), &none, "phone", "SHA256:a", false).unwrap(),
            "ssh-ed25519 AAAA phone"
        );
        // Only a phone's, and one with a key.
        for (who, kind) in [
            ("laptop", ErrorCode::NotFound),
            ("bare", ErrorCode::NotFound),
        ] {
            assert_eq!(
                code(key_to_install(devices(), &none, who, "SHA256:a", true)),
                kind
            );
        }
        assert_eq!(
            code(key_to_install(devices(), &none, "gone", "SHA256:a", true)),
            ErrorCode::NotFound
        );
        // The record has another key than the one the user was shown.
        assert_eq!(
            code(key_to_install(devices(), &none, "phone", "SHA256:b", true)),
            ErrorCode::Conflict
        );

        // Another key than the one seen before: only once compared.
        let mut seen = Vec::new();
        saw(&mut seen, "phone", "SHA256:old", false);
        assert_eq!(
            code(key_to_install(devices(), &seen, "phone", "SHA256:a", false)),
            ErrorCode::InvalidInput
        );
        assert!(key_to_install(devices(), &seen, "phone", "SHA256:a", true).is_ok());
        // Offered but not compared yet: still only once compared.
        saw(&mut seen, "phone", "SHA256:a", false);
        assert_eq!(
            key_state(&seen, "phone", "SHA256:a"),
            PhoneKeyState::Unchecked
        );
        assert_eq!(
            code(key_to_install(devices(), &seen, "phone", "SHA256:a", false)),
            ErrorCode::InvalidInput
        );
        // The key this computer knows goes on without asking again.
        saw(&mut seen, "phone", "SHA256:a", true);
        assert!(key_to_install(devices(), &seen, "phone", "SHA256:a", false).is_ok());
    }

    #[test]
    fn this_computer_is_never_marked_lost() {
        let me = Identity::generate().unwrap().public();
        let phone = Identity::generate().unwrap().public();
        assert!(not_me(&me, &me).is_err());
        assert!(not_me(&phone, &me).is_ok());
    }
}
