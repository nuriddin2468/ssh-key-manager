//! "Lost…" on the phone: marking one of the user's devices lost here
//! ([`PhoneDevice::mark_lost`]), which ends syncing with it and renews the
//! key the others share, and what is left to do then
//! ([`PhoneDevice::lost_device`]).
//!
//! The phone takes no key off a server: it has no list of a server's keys.
//! It names the lost device's, and the user takes them off on a computer,
//! where the device's record keeps them ("A lost device's SSH keys" in
//! `SECURITY.md`). Which losses marked here still leave something to do is
//! kept next to what a sync keeps, outside the vault ([`LEFT`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::losses::{self, to_mark};
use sshkm_core::p2p::conversation::store;
use sshkm_core::vault::{ComputerKey, DeviceKind, LostDevice as Loss, OwnDevice, Vault};
use sshkm_core::{ErrorCode, fsutil};

use super::{Authorization, DeviceKnown, PhoneDevice, failed};
use crate::CoreError;
use crate::vault::lock;

/// The losses marked here that the user isn't done with.
const LEFT: &str = "lost.json";
const MAX_LEFT: u64 = 1024 * 1024;

/// What the user is asked before a device is marked lost.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LossAhead {
    pub device: DeviceKnown,
    /// The user's others that syncs brought here, and that this phone's user
    /// never said are theirs: someone with the lost one could have added
    /// one of their own.
    pub brought: Vec<DeviceKnown>,
}

/// A device marked lost, and what is left to do about it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a fact of its own, for a line of the screen"
)]
pub struct LostDevice {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    pub phone: bool,
    /// When it was marked lost: RFC 3339, UTC.
    pub lost: String,
    /// The SSH keys it had, as its record told: to take off servers.
    pub keys: Vec<LostKey>,
    /// It said which keys it has: with none here, it had none.
    pub told: bool,
    /// It had, or may have had, others.
    pub more: bool,
    /// The names of the user's devices that aren't on the new key yet: they
    /// may not have heard.
    pub unheard: Vec<String>,
    /// The vault's recovery key, or one that waits for the master password,
    /// was made without it.
    pub recovery_renewed: bool,
}

/// One of a lost device's SSH keys: its public half.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LostKey {
    /// The name of its file.
    pub name: Option<String>,
    /// `Ed25519`, `RSA`, …
    pub kind: String,
    /// `SHA256:…`
    pub fingerprint: String,
    /// The user's devices whose record tells the same key: they may still
    /// need it.
    pub maybe: Vec<String>,
    /// Only an SSH agent held it, such as 1Password: other computers may
    /// have it too.
    pub agent: bool,
}

/// A device removed from the user's, which can still be marked lost.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemovedDevice {
    pub key: String,
    pub name: String,
    pub phone: bool,
}

/// A loss the user isn't done with here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Left {
    device: String,
    /// When it was lost: one found, added again and lost again is another.
    lost: String,
}

impl Left {
    fn of(loss: &Loss) -> Self {
        Self {
            device: loss.key.clone(),
            lost: loss.lost.clone(),
        }
    }
}

#[uniffi::export]
impl PhoneDevice {
    /// What to ask before `device` (its device key) is marked lost: one of
    /// the user's devices, or one removed before. `NotFound` for any other,
    /// this phone included.
    pub fn loss_ahead(&self, device: &str) -> Result<LossAhead, CoreError> {
        let me = self.key();
        self.vault
            .read(|vault| {
                let devices = vault.own_devices();
                let known = store::known(&self.folder, &devices);
                let Some((lost, _)) =
                    to_mark(&devices, &vault.removed_devices(), &known, device, &[])
                        .filter(|_| device != me)
                else {
                    return Ok(None);
                };
                let brought = devices
                    .iter()
                    .filter(|other| other.key != device && other.key != me)
                    .filter(|other| known.get(&other.key).is_some_and(|known| !known.mine))
                    .filter_map(|other| losses::described(&devices, &known, &other.key))
                    .filter(|other| other.from.is_some())
                    .map(DeviceKnown::from)
                    .collect();
                Ok(Some(LossAhead {
                    device: lost.into(),
                    brought,
                }))
            })?
            .ok_or_else(not_one_of_them)
    }

    /// Marks `device` lost, and along with it those of `also` that aren't
    /// the user's ([`LossAhead::brought`]), all by device key, once `yes`
    /// checked out: what the fingerprint released, or the master password.
    /// None of them syncs from then on, and this phone makes a new key for
    /// the others to share. What is left to do: [`Self::lost_device`].
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes lists by value"
    )]
    pub fn mark_lost(
        &self,
        device: &str,
        also: Vec<String>,
        yes: Authorization,
    ) -> Result<(), CoreError> {
        let me = self.key();
        let (first, also) = self
            .vault
            .read(|vault| {
                let devices = vault.own_devices();
                let known = store::known(&self.folder, &devices);
                Ok(to_mark(
                    &devices,
                    &vault.removed_devices(),
                    &known,
                    device,
                    &also,
                ))
            })?
            .filter(|(first, also)| first.key != me && also.iter().all(|other| other.key != me))
            .ok_or_else(not_one_of_them)?;
        self.confirmed(Some(yes))?;
        let keys: Vec<&str> = std::iter::once(&first)
            .chain(&also)
            .map(|device| device.key.as_str())
            .collect();
        let lost = self
            .vault
            .change(|vault| self.here().mark_lost(vault, &keys))?;
        self.marked_lost(&lost, true);
        Ok(())
    }

    /// The devices marked lost on this phone that the user isn't done with
    /// yet ([`Self::lost_handled`]): the latest first.
    pub fn lost_devices(&self) -> Result<Vec<LostDevice>, CoreError> {
        let left = self.left();
        if left.is_empty() {
            return Ok(Vec::new());
        }
        self.vault.read(|vault| {
            Ok(vault
                .lost_devices()
                .iter()
                .filter(|loss| left.contains(&Left::of(loss)))
                .map(|loss| self.lost(vault, loss))
                .collect())
        })
    }

    /// What is left to do about `device`, by device key; `None` when it
    /// isn't marked lost.
    pub fn lost_device(&self, device: &str) -> Result<Option<LostDevice>, CoreError> {
        self.vault.read(|vault| {
            let marked = vault.lost_devices();
            let loss = marked.iter().find(|loss| loss.key == device);
            Ok(loss.map(|loss| self.lost(vault, loss)))
        })
    }

    /// The user is done with `device`, lost at `lost`.
    pub fn lost_handled(&self, device: &str, lost: &str) -> Result<(), CoreError> {
        self.change_left(|left| left.retain(|left| left.device != device || left.lost != lost))
    }

    /// The devices removed from the user's that can still be marked lost.
    pub fn removed_devices(&self) -> Result<Vec<RemovedDevice>, CoreError> {
        let me = self.key();
        let removed = self.vault.read(|vault| Ok(vault.removed_devices()))?;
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
}

impl PhoneDevice {
    /// Once the vault is saved with `lost` marked so: what that settled goes,
    /// a sync with one of them ends, and the others hear of it. `left`: the
    /// user has yet to deal with them, here.
    pub(super) fn marked_lost(&self, lost: &[Loss], left: bool) {
        if !lost.is_empty() {
            let settled = self.vault.read(|vault| {
                self.here().settled(vault);
                Ok(())
            });
            if let Err(error) = settled {
                log::warn!("lost: locked before the question went: {error}");
            }
        }
        if left && !lost.is_empty() {
            // Without it only the reminder is missing.
            let kept = self.change_left(|left| left.extend(lost.iter().map(Left::of)));
            if let Err(error) = kept {
                log::warn!("lost: what is left to do wasn't kept: {error}");
            }
        }
        for loss in lost {
            if let Ok(peer) = PeerKey::from_base64(&loss.key) {
                store::forget(&self.folder, &peer);
                self.hang_up_on(&peer);
            }
        }
        // Also after a "neither": the sync that ended on the question goes
        // on.
        self.auto_changed();
    }

    /// `loss` as this phone shows it, with what `vault` tells of the others.
    fn lost(&self, vault: &Vault, loss: &Loss) -> LostDevice {
        let me = self.key();
        let devices = vault.own_devices();
        let here = self.here();
        let keys = here.keys(vault);
        let behind = |device: &&OwnDevice| {
            PeerKey::from_base64(&device.key).is_ok_and(|key| {
                matches!(
                    keys.note(&store::load(&self.folder, &key)),
                    Some(losses::KeyNote::Behind | losses::KeyNote::Old)
                )
            })
        };
        let unheard = devices
            .iter()
            .filter(|device| device.key != me)
            .filter(behind)
            .map(|device| device.name.clone())
            .collect();
        let recovery = [Some(vault.recovery_told()), here.recovery_waits(vault)];
        let phone = loss.kind == DeviceKind::Phone;
        let told = loss.ssh_keys.as_ref();
        let ssh_keys: Vec<ComputerKey> = if phone {
            let key = loss.ssh_key.as_ref();
            key.and_then(|key| ComputerKey::of_file(&key.public_key, ""))
                .into_iter()
                .collect()
        } else {
            told.map(|told| told.keys.clone()).unwrap_or_default()
        };
        LostDevice {
            keys: ssh_keys
                .into_iter()
                .map(|key| LostKey {
                    maybe: devices
                        .iter()
                        .filter(|device| tells(device, &key.fingerprint))
                        .map(|device| device.name.clone())
                        .collect(),
                    kind: kind(&key.public_key),
                    name: key.name,
                    fingerprint: key.fingerprint,
                    agent: key.agent,
                })
                .collect(),
            told: phone || told.is_some(),
            more: told.is_some_and(|told| told.more),
            unheard,
            recovery_renewed: recovery
                .iter()
                .flatten()
                .any(|key| key.after.contains(&loss.key)),
            key: loss.key.clone(),
            name: loss.name.clone(),
            phone,
            lost: loss.lost.clone(),
        }
    }

    fn left(&self) -> Vec<Left> {
        read_left(&self.left_file())
    }

    /// Keeps what is left to do after `change`, but for what the vault no
    /// longer has as lost: found and added again. It may have locked since
    /// the loss was saved: all of it is kept then, as what shows it
    /// ([`Self::lost_devices`]) asks the vault again.
    fn change_left(&self, change: impl FnOnce(&mut Vec<Left>)) -> Result<(), CoreError> {
        let _one = lock(&self.leaving);
        let mut left = self.left();
        change(&mut left);
        if let Ok(lost) = self.vault.read(|vault| Ok(vault.lost_devices())) {
            left.retain(|left| lost.iter().any(|loss| Left::of(loss) == *left));
        }
        let json = serde_json::to_vec_pretty(&left)
            .map_err(|_| failed(ErrorCode::Io, "what is left to do as JSON"))?;
        fsutil::ensure_private_dir(&self.folder)?;
        fsutil::atomic_write(&self.left_file(), &json, 0o600)?;
        Ok(())
    }

    fn left_file(&self) -> PathBuf {
        self.folder.join(LEFT)
    }
}

/// Nothing when it isn't there or doesn't read: the reminder is gone then,
/// not the loss.
fn read_left(path: &Path) -> Vec<Left> {
    std::fs::metadata(path)
        .ok()
        .filter(|meta| meta.len() <= MAX_LEFT)
        .and_then(|_| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// The device's record tells the key of `fingerprint`.
fn tells(device: &OwnDevice, fingerprint: &str) -> bool {
    let mut told = device.ssh_keys.iter().flat_map(|told| &told.keys);
    told.any(|key| key.fingerprint == fingerprint)
        || (device.ssh_key.as_ref()).is_some_and(|key| key.fingerprint == fingerprint)
}

/// What a `<type> <base64>` key is called.
fn kind(public_key: &str) -> String {
    let name = public_key.split(' ').next().unwrap_or_default();
    match name {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => "Ed25519",
        "ssh-rsa" => "RSA",
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => "ECDSA P-256",
        "ecdsa-sha2-nistp384" => "ECDSA P-384",
        "ecdsa-sha2-nistp521" => "ECDSA P-521",
        "ssh-dss" => "DSA",
        other => other,
    }
    .to_owned()
}

pub(super) fn not_one_of_them() -> CoreError {
    failed(ErrorCode::NotFound, "that device is not one of yours")
}
