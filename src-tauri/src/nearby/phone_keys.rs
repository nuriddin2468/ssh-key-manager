//! The SSH keys of the user's phones on this computer's servers: offering
//! to put a phone's key on them, and taking it off when the phone is lost.
//!
//! The servers themselves are changed by the page, a host at a time, with
//! `vault_server_keys`; what is kept here is what this computer did already,
//! in `nearby.json`, never synced: which phone keys it offered, and which
//! lost phones it dealt with.

use std::sync::Arc;

use serde::Serialize;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::store;
use sshkm_core::vault::{self, DeviceKind};
use tauri::Emitter;

use super::{DEVICES_EVENT, Nearby, Settings};
use crate::error::{AppError, AppResult};

/// The most fingerprints and lost phones remembered; the oldest go first.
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
    pub ssh_key: Option<vault::DeviceSshKey>,
}

impl From<vault::LostDevice> for LostPhone {
    fn from(device: vault::LostDevice) -> Self {
        Self {
            key: device.key,
            name: device.name,
            lost: device.lost,
            ssh_key: device.ssh_key,
        }
    }
}

impl Nearby {
    /// Remembers that this computer offered to put the phone key of
    /// `fingerprint` on its servers: it doesn't offer it by itself again.
    pub fn key_offered(self: &Arc<Self>, fingerprint: &str) -> AppResult<()> {
        self.remember(fingerprint, |settings| &mut settings.offered_keys)?;
        self.devices_changed();
        Ok(())
    }

    /// Marks the phone `key` lost: it is no longer one of the user's
    /// devices, and its record says so, with its SSH key, for the others.
    /// Taking the key off servers is the page's next step.
    pub fn mark_lost(self: &Arc<Self>, key: &str) -> AppResult<LostPhone> {
        let peer = PeerKey::from_base64(key)?;
        if peer == self.identity()?.public() {
            return Err(AppError::invalid("this computer can't mark itself lost"));
        }
        let state = self.state()?;
        let lost = state
            .vault
            .change(self.app()?, &state.backup_dir, |vault| {
                Ok(vault.mark_lost(key)?)
            })?
            .ok_or_else(|| AppError::not_found("that device is not one of your phones"))?;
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
        Ok(lost
            .into_iter()
            .filter(|device| {
                device.kind == DeviceKind::Phone
                    && device.ssh_key.is_some()
                    && !handled.contains(&device.key)
            })
            .map(LostPhone::from)
            .collect())
    }

    /// Remembers that this computer dealt with the lost phone `key`: it
    /// took the phone's key off the servers it reaches, or the user set
    /// that aside here.
    pub fn lost_handled(self: &Arc<Self>, key: &str) -> AppResult<()> {
        PeerKey::from_base64(key)?;
        self.remember(key, |settings| &mut settings.handled_lost)?;
        self.devices_changed();
        Ok(())
    }

    /// Adds `value` to the list of the settings `list` picks, unless it is
    /// there already, keeping the latest [`KEPT`].
    fn remember(&self, value: &str, list: fn(&mut Settings) -> &mut Vec<String>) -> AppResult<()> {
        let mut inner = self.lock();
        let mut settings = inner.settings.clone();
        let values = list(&mut settings);
        if values.iter().any(|known| known == value) {
            return Ok(());
        }
        values.push(value.to_owned());
        let extra = values.len().saturating_sub(KEPT);
        values.drain(..extra);
        self.save(&mut inner, settings)
    }

    fn devices_changed(&self) {
        if let Some(app) = self.app.get() {
            let _ = app.emit(DEVICES_EVENT, ());
        }
    }
}
