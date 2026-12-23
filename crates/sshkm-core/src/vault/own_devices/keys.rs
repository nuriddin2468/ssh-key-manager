//! What a device's record says about its SSH key, and about a device
//! marked lost.
//!
//! - `sshKey`: the device's SSH public key, as a line for `authorized_keys`.
//!   A phone writes its own ([`Vault::set_own_ssh_key`]), so that a computer
//!   can offer to put it on the servers it reaches. It is read leniently: a
//!   value that isn't one plain public key is as good as none, and never
//!   makes the record one a sync refuses. A computer tells its keys in
//!   `sshKeys` instead (`computer_keys`).
//! - `lost`: on a tombstone, when the device was marked lost
//!   ([`Vault::mark_lost`]). Such a tombstone keeps the device's name, kind
//!   and keys, so the user's other computers can take them off the servers
//!   they reach too.
//! - `heard`: next to `lost`, on a device that took the loss from another
//!   without asking its user, as the lost one wasn't the user's there. It
//!   passes the loss on so, not as its own word ([`Vault::losses_told`]).
//!
//! Versions that don't know these fields (0.11.0) keep them with the record
//! and pass them on; to them a lost device is a removed one.

use super::{ComputerKeys, DeviceKind, Stored, clean_name, time};
use crate::authorized_keys;
use crate::p2p::{Identity, PeerKey};
use crate::vault::{Vault, rfc3339};
use crate::{Error, Result};
use serde_json::Value;

pub(super) const SSH_KEY: &str = "sshKey";
pub(super) const LOST: &str = "lost";
pub(super) const HEARD: &str = "heard";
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
    /// The SSH key a phone had, to take off servers; `None` if it had none.
    pub ssh_key: Option<DeviceSshKey>,
    /// The SSH keys a computer had, as its record told last; `None` if it
    /// never told.
    pub ssh_keys: Option<ComputerKeys>,
}

impl LostDevice {
    /// The device `key`, lost at `lost`, as its record says it is.
    pub(super) fn of(key: &str, stored: &Stored, lost: String) -> Self {
        Self {
            key: key.to_owned(),
            name: stored.name.clone(),
            kind: stored.kind(),
            lost,
            ssh_key: stored.ssh_key(),
            ssh_keys: stored.ssh_keys(),
        }
    }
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

    /// Whether this is a loss that no user of the device it comes from
    /// marked or confirmed there.
    pub(super) fn only_heard(&self) -> bool {
        self.lost().is_some() && self.rest.get(HEARD).and_then(Value::as_bool) == Some(true)
    }

    /// This record, taken from another device without asking the user: a
    /// loss is only heard of then.
    pub(super) fn heard(mut self) -> Self {
        if self.lost().is_some() {
            self.rest.insert(HEARD.to_owned(), Value::Bool(true));
        }
        self
    }

    /// The fields that tell the device's SSH keys, a phone's or a
    /// computer's, as this version writes them. Never both: a record with no
    /// more than either always has room for a removal.
    pub(super) fn known_keys(&self) -> serde_json::Map<String, Value> {
        let mut rest = serde_json::Map::new();
        if self.kind() == DeviceKind::Phone
            && let Some(key) = self.ssh_key()
        {
            rest.insert(SSH_KEY.to_owned(), Value::String(key.line));
        }
        if let Some(keys) = self.ssh_keys() {
            keys.write(&mut rest);
        }
        rest
    }

    /// When a removal of this device made now is dated: no earlier than the
    /// record says it was added. Another device may have dated that a
    /// little ahead, and versions before this one keep a device added after
    /// its removal.
    pub(super) fn gone_at(&self) -> String {
        let now = rfc3339(keepass::db::Times::now());
        if time(&self.added) > time(&now) {
            self.added.clone()
        } else {
            now
        }
    }

    /// The tombstone of this device, written at `now`: its name, kind and
    /// SSH keys kept, and when it was `lost` if it was. That is when it was
    /// removed too: a device added again elsewhere since then stays.
    pub(super) fn tombstone(&self, now: String, lost: Option<&str>) -> Self {
        let mut rest = self.known_keys();
        if let Some(lost) = lost {
            rest.insert(LOST.to_owned(), Value::String(lost.to_owned()));
        }
        Self {
            name: clean_name(&self.name),
            added: String::new(),
            removed: Some(lost.unwrap_or(&now).to_owned()),
            modified: now,
            kind: self.known_kind(),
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

    /// Marks the device `key` (standard base64) lost: it is removed from the
    /// user's devices as [`Self::remove_own_device`] removes one, and its
    /// tombstone keeps its name, kind and SSH keys, so the user's other
    /// computers learn of the keys to take off servers. A device removed
    /// before can still be marked lost, with the keys its tombstone kept.
    /// Returns the lost device, or `None` when `key` is no device of the
    /// user's, or one marked lost already (then nothing changed). The caller
    /// makes sure that it isn't this device.
    pub fn mark_lost(&mut self, key: &str) -> Result<Option<LostDevice>> {
        self.mark_lost_since(key, "")
    }

    /// [`Self::mark_lost`], when another of the user's devices says that it
    /// was lost at `since`: that is the date, unless it isn't one this
    /// vault's record or its clock allow.
    pub fn mark_lost_since(&mut self, key: &str, since: &str) -> Result<Option<LostDevice>> {
        if PeerKey::from_base64(key).is_err() {
            return Ok(None);
        }
        let Some(stored) = self.record(key).filter(|s| s.lost().is_none()) else {
            return Ok(None);
        };
        let now = stored.gone_at();
        let lost = if time(since)
            .is_some_and(|since| Some(since) >= time(&stored.added) && Some(since) <= time(&now))
        {
            since.to_owned()
        } else {
            now.clone()
        };
        let tombstone = stored.tombstone(now, Some(&lost));
        self.put(key, &tombstone)?;
        Ok(Some(LostDevice::of(key, &tombstone, lost)))
    }

    /// Marks the device `key` lost again, as it was at `lost`, if it is one
    /// of the user's devices: an older vault file put back has it as one,
    /// and so may a file another computer writes to. One added after `lost`
    /// is left alone: the user added it again, on another computer with the
    /// same file. Returns whether anything changed (then the vault needs
    /// saving).
    pub fn mark_lost_again(&mut self, key: &str, lost: &str) -> Result<bool> {
        let Some(when) = time(lost) else {
            return Ok(false);
        };
        let Some(stored) = self
            .record(key)
            .filter(|s| s.removed.is_none() && time(&s.added).is_none_or(|added| added <= when))
        else {
            return Ok(false);
        };
        let now = stored.gone_at();
        // A date far ahead, from a clock that ran so, is one the user's
        // other devices wouldn't take.
        let lost = if when > time::OffsetDateTime::now_utc() + super::MAX_AHEAD {
            now.clone()
        } else {
            lost.to_owned()
        };
        self.put(key, &stored.tombstone(now, Some(&lost)))?;
        Ok(true)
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
                let lost = stored.lost()?.to_owned();
                Some(LostDevice::of(key, &stored, lost))
            })
            .collect();
        lost.sort_by(|a, b| b.lost.cmp(&a.lost).then_with(|| a.key.cmp(&b.key)));
        lost
    }
}

/// Now, or a second after `previous` when that is later: a record changed
/// here must win over the one it changes, even where a clock a little ahead
/// dated that one.
pub(super) fn after(previous: &str) -> String {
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
