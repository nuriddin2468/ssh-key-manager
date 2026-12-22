//! The SSH keys of a computer, as its device record tells them to the user's
//! other devices, so they know what to take off servers if it is lost.
//!
//! - `sshKeys`: `[{"key": "ssh-ed25519 AAAA…", "name": "id_ed25519"}]`, the
//!   public halves of the computer's key pairs. A key only an SSH agent
//!   holds has `"agent": true` and no name. Never a comment (it often has a
//!   user and a computer name), a path or anything private. An empty list
//!   says that the computer has no keys; no list, that it never told.
//! - `sshKeysMore`: `true` when the computer has, or may have, keys the list
//!   leaves out: more than fit, or ones it couldn't read.
//!
//! Each computer writes only its own list ([`Vault::set_own_ssh_keys`]), but
//! any of the user's devices can send another's record: a list says what a
//! computer told only when it came from that computer itself.
//!
//! It is read leniently, as a phone's `sshKey` is: a record with an entry
//! that isn't a key is still one a sync takes. 0.13.0 passes the list on
//! and drops it when it removes the computer.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::keys::{SSH_KEY, after, ssh_key};
use super::{DeviceKind, DeviceRecord, MAX_RECORD, MAX_RECORDS, Stored, parse};
use crate::p2p::protocol::clean_name;
use crate::p2p::{Identity, PeerKey};
use crate::vault::Vault;
use crate::{Error, Result};

const SSH_KEYS: &str = "sshKeys";
const MORE: &str = "sshKeysMore";
/// Most keys a record tells, and the most they take in it: a record too
/// long makes the other side refuse the whole sync.
pub const MAX_COMPUTER_KEYS: usize = 16;
const MAX_KEYS_LEN: usize = 8 * 1024;

/// One of a computer's SSH keys: its public half.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct ComputerKey {
    /// `<type> <base64>`, without a comment: what a removal names.
    pub public_key: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    /// The name of its file in `~/.ssh`; `None` for one only an agent holds.
    pub name: Option<String>,
    /// Only an SSH agent holds it, such as 1Password: it may be on other
    /// computers too.
    pub agent: bool,
    /// It needs a hardware security key (`sk-…`), and is useless without.
    pub hardware: bool,
}

impl ComputerKey {
    /// The key of a file named `name` in `~/.ssh`, from its public key line;
    /// `None` when that isn't one plain public key.
    pub fn of_file(line: &str, name: &str) -> Option<Self> {
        let name = clean_name(name);
        Self::new(line, (!name.is_empty()).then_some(name), false)
    }

    /// A key an SSH agent holds.
    pub fn of_agent(line: &str) -> Option<Self> {
        Self::new(line, None, true)
    }

    fn new(line: &str, name: Option<String>, agent: bool) -> Option<Self> {
        let key = ssh_key(line)?;
        Some(Self {
            hardware: key.public_key.starts_with("sk-"),
            public_key: key.public_key,
            fingerprint: key.fingerprint,
            name,
            agent,
        })
    }
}

/// The SSH keys a computer told.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct ComputerKeys {
    /// Those of files first, by name.
    pub keys: Vec<ComputerKey>,
    /// It has, or may have, others.
    pub more: bool,
}

/// A key as the record keeps it.
#[derive(Serialize, Deserialize)]
struct Entry {
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    agent: bool,
}

impl ComputerKeys {
    /// The keys `found` on a computer as its record tells them: each once
    /// (a file's before an agent's), in an order that depends on the keys
    /// alone, and no more than fit. `more`: it has, or may have, others.
    pub fn new(mut found: Vec<ComputerKey>, more: bool) -> Self {
        found.sort_by(|a, b| {
            (a.agent, &a.name, &a.fingerprint).cmp(&(b.agent, &b.name, &b.fingerprint))
        });
        let mut keys = Self {
            keys: Vec::new(),
            more,
        };
        let mut seen = BTreeSet::new();
        let mut room = MAX_KEYS_LEN;
        for key in found {
            if !seen.insert(key.fingerprint.clone()) {
                continue;
            }
            let length = Value::from(&key).to_string().len() + 1;
            if keys.keys.len() < MAX_COMPUTER_KEYS && length <= room {
                room -= length;
                keys.keys.push(key);
            } else {
                keys.more = true;
            }
        }
        keys
    }

    /// Puts them in a record's fields.
    fn write(&self, rest: &mut Map<String, Value>) {
        let keys = self.keys.iter().map(Value::from).collect();
        rest.insert(SSH_KEYS.to_owned(), Value::Array(keys));
        if self.more {
            rest.insert(MORE.to_owned(), Value::Bool(true));
        } else {
            rest.remove(MORE);
        }
    }

    fn read(rest: &Map<String, Value>) -> Option<Self> {
        let entries = rest.get(SSH_KEYS)?.as_array()?;
        let more = rest
            .get(MORE)
            .is_some_and(|more| *more != Value::Bool(false));
        let keys: Vec<ComputerKey> = entries.iter().filter_map(read_entry).collect();
        // An entry this version can't read may be a key.
        let unread = keys.len() < entries.len();
        Some(Self::new(keys, more || unread))
    }
}

impl From<&ComputerKey> for Value {
    fn from(key: &ComputerKey) -> Self {
        let mut entry = Map::new();
        entry.insert("key".to_owned(), Self::from(key.public_key.as_str()));
        if let Some(name) = &key.name {
            entry.insert("name".to_owned(), Self::from(name.as_str()));
        }
        if key.agent {
            entry.insert("agent".to_owned(), Self::Bool(true));
        }
        Self::Object(entry)
    }
}

fn read_entry(value: &Value) -> Option<ComputerKey> {
    let entry = Entry::deserialize(value).ok()?;
    let name = entry.name.map(|name| clean_name(&name));
    ComputerKey::new(
        &entry.key,
        name.filter(|name| !name.is_empty()),
        entry.agent,
    )
}

/// The SSH keys `computer` says it has in its own record among `records`:
/// its own word when it sent them itself.
pub fn told_keys(records: &[DeviceRecord], computer: &PeerKey) -> Option<ComputerKeys> {
    let key = computer.to_string();
    let record = records
        .iter()
        .take(MAX_RECORDS)
        .find(|record| record.key == key)?;
    parse(&record.key, &record.record)
        .filter(|stored| stored.removed.is_none())?
        .ssh_keys()
}

impl Stored {
    /// The SSH keys the record says the computer has; `None` when it never
    /// told, and for a phone, which has the one of its `sshKey`.
    pub(super) fn ssh_keys(&self) -> Option<ComputerKeys> {
        (self.kind() == DeviceKind::Computer)
            .then(|| ComputerKeys::read(&self.rest))
            .flatten()
    }

    /// Whether a sync takes the record as it is.
    fn fits(&self) -> Result<bool> {
        let json = serde_json::to_string(self).map_err(|e| Error::Parse(format!("device: {e}")))?;
        Ok(json.len() <= MAX_RECORD)
    }

    /// Copies the keys the record tells to the fields of its tombstone.
    pub(super) fn keep_ssh_keys(&self, rest: &mut Map<String, Value>) {
        if let Some(keys) = self.ssh_keys() {
            keys.write(rest);
        }
    }
}

impl Vault {
    /// Tells the user's other devices which SSH keys this computer has, in
    /// its own record: `me` is the computer's own identity (a phone has
    /// [`Self::set_own_ssh_key`]). Returns whether anything changed (then
    /// the vault needs saving): nothing does unless `me` is one of the
    /// user's devices, not removed, whose record tells something else.
    ///
    /// Another of the user's devices may have sent this record changed: one
    /// that says it is a phone's says a computer's again, and one so full of
    /// other fields that the keys don't fit loses those.
    pub fn set_own_ssh_keys(&mut self, me: &Identity, keys: &ComputerKeys) -> Result<bool> {
        let me = me.public().to_string();
        let Some(mut stored) = self.record(&me).filter(|s| s.removed.is_none()) else {
            return Ok(false);
        };
        let keys = ComputerKeys::new(keys.keys.clone(), keys.more);
        if stored.ssh_keys().as_ref() == Some(&keys) {
            return Ok(false);
        }
        stored.modified = after(&stored.modified);
        if stored.kind() != DeviceKind::Computer {
            stored.kind = None;
            stored.rest.remove(SSH_KEY);
        }
        keys.write(&mut stored.rest);
        if !stored.fits()? {
            stored.rest.clear();
            keys.write(&mut stored.rest);
            if !stored.fits()? {
                return Err(Error::invalid("the device record is too long"));
            }
        }
        self.put(&me, &stored)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
