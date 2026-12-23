//! A device of the user's that is lost, as this phone hears of it: another
//! of the user's devices says so at a sync, and this phone asks its user
//! once which device is really lost ([`PhoneDevice::loss_questions`]).
//! Until the answer ([`PhoneDevice::answer_loss`]) it syncs with neither of
//! the two. Marking one lost needs the fingerprint or the master password,
//! as giving the vault does. What the core does about it is the same as on
//! a computer ([`Here`]).

use sshkm_core::ErrorCode;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::losses::{self, Here};
use sshkm_core::p2p::conversation::store;

use super::{Authorization, PhoneDevice, failed};
use crate::CoreError;
use crate::vault::lock;

/// One of the user's devices in a question, as this phone knows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceKnown {
    /// Its device key, standard base64.
    pub key: String,
    pub name: String,
    /// The name this phone first knew it by, if that was another.
    pub first_name: Option<String>,
    pub phone: bool,
    /// When it became the user's here: RFC 3339, UTC.
    pub since: String,
    /// The device a sync with which brought it, if one did.
    pub from: Option<String>,
    /// This phone's own user added it, as noted then. Neither this nor
    /// `from`: it came with the vault, or before that was noted.
    pub added_here: bool,
}

impl From<losses::DeviceKnown> for DeviceKnown {
    fn from(device: losses::DeviceKnown) -> Self {
        Self {
            key: device.key,
            name: device.name,
            first_name: device.first_name,
            phone: device.phone,
            since: device.since,
            from: device.from,
            added_here: device.added_here,
        }
    }
}

/// Another of the user's devices says that one is lost.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LossQuestion {
    /// Said to be lost.
    pub device: DeviceKnown,
    /// The device that says so.
    pub by: DeviceKnown,
}

/// What this phone's user says to a [`LossQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LossAnswer {
    /// It is lost.
    Device,
    /// The one that says so is.
    By,
    Neither,
}

impl From<LossAnswer> for losses::LossAnswer {
    fn from(answer: LossAnswer) -> Self {
        match answer {
            LossAnswer::Device => Self::Device,
            LossAnswer::By => Self::By,
            LossAnswer::Neither => Self::Neither,
        }
    }
}

/// Why one of the user's devices isn't on the keys the others are on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeyNote {
    /// No sync with it brought it the key yet: it may not have heard of the
    /// loss.
    Behind,
    /// Its version of the app can't take it.
    Old,
    /// Its vault is still under the recovery key this one's was under: it
    /// goes over once its master password is typed there.
    Recovery,
}

impl From<losses::KeyNote> for KeyNote {
    fn from(note: losses::KeyNote) -> Self {
        match note {
            losses::KeyNote::Behind => Self::Behind,
            losses::KeyNote::Old => Self::Old,
            losses::KeyNote::Recovery => Self::Recovery,
        }
    }
}

#[uniffi::export]
impl PhoneDevice {
    /// What the user's other devices say of a lost one, for this user to
    /// answer; `VaultLocked` while the vault is.
    pub fn loss_questions(&self) -> Result<Vec<LossQuestion>, CoreError> {
        let questions = self
            .vault
            .read(|vault| Ok(self.here().questions(vault)))?
            .into_iter()
            .map(|question| LossQuestion {
                device: question.device.into(),
                by: question.by.into(),
            })
            .collect();
        Ok(questions)
    }

    /// This user's `answer` to the question about `device`, as `by` asks it
    /// (device keys, standard base64). One that marks a device lost needs
    /// `yes`: what the fingerprint released, or the master password.
    pub fn answer_loss(
        &self,
        device: &str,
        by: &str,
        answer: LossAnswer,
        yes: Option<Authorization>,
    ) -> Result<(), CoreError> {
        if !self
            .loss_questions()?
            .iter()
            .any(|question| question.device.key == device && question.by.key == by)
        {
            return Err(failed(ErrorCode::NotFound, "nothing asks that any more"));
        }
        let marks = answer != LossAnswer::Neither;
        if marks {
            self.confirmed(yes)?;
        }
        let lost = self.vault.change_when(|vault| {
            let lost = self.here().answer(vault, device, by, answer.into())?;
            Ok((lost, marks))
        })?;
        if let Some(lost) = lost
            && let Ok(peer) = PeerKey::from_base64(&lost.key)
        {
            let _ = self.vault.read(|vault| {
                self.here().settled(vault);
                Ok(())
            });
            store::forget(&self.folder, &peer);
            self.hang_up_on(&peer);
        }
        // Also after a "neither": the sync that ended on the question goes
        // on.
        self.auto_changed();
        Ok(())
    }

    /// The user says that `devices`, by device key, are theirs, though syncs
    /// brought them.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes lists by value"
    )]
    pub fn are_mine(&self, devices: Vec<String>) -> Result<(), CoreError> {
        let own = self.vault.read(|vault| Ok(vault.own_devices()))?;
        let mine: Vec<&str> = devices.iter().map(String::as_str).collect();
        store::note_mine(&self.folder, &own, &mine)?;
        Ok(())
    }
}

impl PhoneDevice {
    /// This phone for what the core does about losses. Its vault's file is
    /// never in a shared folder.
    pub(super) fn here(&self) -> Here<'_> {
        Here {
            data_dir: &self.folder,
            me: self.identity.public(),
            renews: true,
            synced_folder: false,
        }
    }

    /// Checks the user's `yes` against the vault here.
    fn confirmed(&self, yes: Option<Authorization>) -> Result<(), CoreError> {
        match yes {
            Some(Authorization::DeviceKey { slot_id, key }) => {
                self.vault.verify_device_unlock(&slot_id, key)
            }
            Some(Authorization::MasterPassword { password }) => {
                self.vault.verify_master_password(password)
            }
            Some(Authorization::NotYet | Authorization::Cancel) | None => Err(failed(
                ErrorCode::InvalidInput,
                "the user didn't confirm it",
            )),
        }
    }

    /// Ends the sync going on with `peer`, if one is.
    fn hang_up_on(&self, peer: &PeerKey) {
        let with = lock(&self.current).as_ref().map(|current| current.peer);
        if with.as_ref() == Some(peer) {
            self.cancel();
        }
    }
}
