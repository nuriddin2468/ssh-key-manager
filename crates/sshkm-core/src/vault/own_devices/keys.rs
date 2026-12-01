//! What a device's record says about its SSH key, and about a device
//! marked lost.
//!
//! - `sshKey`: the device's SSH public key, as a line for `authorized_keys`.
//!   A phone writes its own ([`Vault::set_own_ssh_key`]), so that a computer
//!   can offer to put it on the servers it reaches. It is read leniently: a
//!   value that isn't one plain public key is as good as none, and never
//!   makes the record one a sync refuses.
//! - `lost`: on a tombstone, when the device was marked lost
//!   ([`Vault::mark_lost`]). Such a tombstone keeps the device's name, kind
//!   and key, so the user's other computers can take the key off the
//!   servers they reach too.
//!
//! Versions that don't know these fields (0.11.0) keep them with the record
//! and pass them on; to them a lost device is a removed one.

use super::{DeviceKind, Stored, time};
use crate::authorized_keys;
use crate::p2p::{Identity, PeerKey};
use crate::vault::{Vault, rfc3339};
use crate::{Error, Result};
use serde_json::Value;

const SSH_KEY: &str = "sshKey";
const LOST: &str = "lost";
/// The longest key line taken: an RSA key of 8192 bits fits.
const MAX_SSH_KEY: usize = 2048;

/// A device's SSH public key, as its record carries it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct DeviceSshKey {
    /// The line for `authorized_keys`: type, key and comment.
    pub line: String,
    /// `<type> <base64>`, without the comment: what a removal names.
    pub public_key: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

/// One of the user's devices that was marked lost, as its tombstone tells.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LostDevice {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    pub kind: DeviceKind,
    /// When it was marked lost: RFC 3339, UTC.
    pub lost: String,
    /// The SSH key it had, to take off servers; `None` if it had none.
    pub ssh_key: Option<DeviceSshKey>,
}

/// `line` as a device's SSH key, if it is one: a single public key with no
/// options, not a certificate authority, on one line.
pub fn ssh_key(line: &str) -> Option<DeviceSshKey> {
    let line = line.trim();
    if line.is_empty() || line.len() > MAX_SSH_KEY || line.contains(['\n', '\r']) {
        return None;
    }
    let file = authorized_keys::parse(line);
    let [key] = file.keys.as_slice() else {
        return None;
    };
    if !file.invalid.is_empty() || key.cert_authority || !key.options.is_empty() {
        return None;
    }
    Some(DeviceSshKey {
        line: line.to_owned(),
        public_key: key.public_key.clone(),
        fingerprint: key.fingerprint.clone(),
    })
}

impl Stored {
    /// The SSH key the record carries, if it is one.
    pub(super) fn ssh_key(&self) -> Option<DeviceSshKey> {
        self.rest.get(SSH_KEY)?.as_str().and_then(ssh_key)
    }

    /// When the device was marked lost, for the tombstone of one.
    pub(super) fn lost(&self) -> Option<&str> {
        let lost = self.rest.get(LOST)?.as_str()?;
        (self.removed.is_some() && time(lost).is_some()).then_some(lost)
    }

    /// The tombstone of this device, removed at `now`: its name, kind and
    /// SSH key kept, and `lost` too when it was lost.
    pub(super) fn tombstone(&self, now: String, lost: bool) -> Self {
        let mut rest = serde_json::Map::new();
        if lost {
            rest.insert(LOST.to_owned(), Value::String(now.clone()));
        }
        if let Some(key) = self.ssh_key() {
            rest.insert(SSH_KEY.to_owned(), Value::String(key.line));
        }
        Self {
            name: self.name.clone(),
            added: String::new(),
            modified: now.clone(),
            removed: Some(now),
            kind: self.kind.clone(),
            rest,
        }
    }
}

impl Vault {
    /// Puts this phone's SSH key (`line`, for `authorized_keys`) in its own
    /// record, so the user's computers can offer to put it on servers: `me`
    /// is the phone's own identity, so it writes only its own record.
    /// Returns whether anything changed (then the vault needs saving):
    /// nothing does unless `me` is one of the user's phones, not removed,
    /// whose record has another key or none.
    pub fn set_own_ssh_key(&mut self, me: &Identity, line: &str) -> Result<bool> {
        let Some(key) = ssh_key(line) else {
            return Err(Error::invalid("not an SSH public key"));
        };
        let me = me.public().to_string();
        let Some(mut stored) = self
            .record(&me)
            .filter(|s| s.removed.is_none() && s.kind() == DeviceKind::Phone)
        else {
            return Ok(false);
        };
        if stored.ssh_key().is_some_and(|mine| mine.line == key.line) {
            return Ok(false);
        }
        stored
            .rest
            .insert(SSH_KEY.to_owned(), Value::String(key.line));
        stored.modified = after(&stored.modified);
        self.put(&me, &stored)?;
        Ok(true)
    }

    /// Marks the phone `key` (standard base64) lost: it is removed from the
    /// user's devices as [`Self::remove_own_device`] removes one, and its
    /// tombstone keeps its name, kind and SSH key, so the user's other
    /// computers learn of the key to take off servers. A phone removed
    /// before can still be marked lost, with the key its tombstone kept.
    /// Returns the lost device, or `None` when `key` is no phone of the
    /// user's, or one marked lost already (then nothing changed).
    pub fn mark_lost(&mut self, key: &str) -> Result<Option<LostDevice>> {
        if PeerKey::from_base64(key).is_err() {
            return Ok(None);
        }
        let Some(stored) = self
            .record(key)
            .filter(|s| s.kind() == DeviceKind::Phone && s.lost().is_none())
        else {
            return Ok(None);
        };
        let now = rfc3339(keepass::db::Times::now());
        let tombstone = stored.tombstone(now.clone(), true);
        self.put(key, &tombstone)?;
        Ok(Some(LostDevice {
            key: key.to_owned(),
            name: stored.name,
            kind: DeviceKind::Phone,
            lost: now,
            ssh_key: tombstone.ssh_key(),
        }))
    }

    /// The devices marked lost, here or on another device; the latest
    /// first.
    pub fn lost_devices(&self) -> Vec<LostDevice> {
        let mut lost: Vec<LostDevice> = self
            .db
            .meta
            .custom_data
            .keys()
            .filter_map(|name| name.strip_prefix(super::DEVICE_PREFIX))
            .filter_map(|key| {
                let stored = self.record(key)?;
                Some(LostDevice {
                    key: key.to_owned(),
                    lost: stored.lost()?.to_owned(),
                    ssh_key: stored.ssh_key(),
                    kind: stored.kind(),
                    name: stored.name,
                })
            })
            .collect();
        lost.sort_by(|a, b| b.lost.cmp(&a.lost).then_with(|| a.key.cmp(&b.key)));
        lost
    }
}

/// Now, or a second after `previous` when that is later: a record changed
/// here must win over the one it changes, even where a clock a little ahead
/// dated that one.
fn after(previous: &str) -> String {
    let now = rfc3339(keepass::db::Times::now());
    match time(previous).map(|previous| previous + time::Duration::seconds(1)) {
        Some(next) if time(&now).is_some_and(|now| next > now) => next
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or(now),
        _ => now,
    }
}

#[cfg(test)]
mod tests;
