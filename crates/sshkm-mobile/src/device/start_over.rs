//! "Start over on this phone": its vault goes, and a computer adds it again
//! as a new device. The vault's folder moves aside here in one step, so an
//! interrupted start leaves either the vault as it was or none; the app then
//! starts again and deletes that folder and the rest: what sync keeps, the
//! hosts the phone carries and its keys in Keystore.

use std::path::Path;

use sshkm_core::p2p::conversation::start_over;
use sshkm_core::vault::sync as core;

use super::{Authorization, PhoneDevice};
use crate::CoreError;

/// What an [`OnlyHere`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OnlyHereKind {
    /// A password, a host's or a key's included.
    Login,
    Environment,
    /// A value environments share.
    Shared,
    Project,
    /// A computer paired with, to send to.
    Contact,
}

impl From<core::OnlyHereKind> for OnlyHereKind {
    fn from(kind: core::OnlyHereKind) -> Self {
        match kind {
            core::OnlyHereKind::Login => Self::Login,
            core::OnlyHereKind::Environment => Self::Environment,
            core::OnlyHereKind::Shared => Self::Shared,
            core::OnlyHereKind::Project => Self::Project,
            core::OnlyHereKind::Contact => Self::Contact,
        }
    }
}

/// Something of the vault that no other device of the user's has as it is
/// on this phone, by the last syncs.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OnlyHere {
    pub kind: OnlyHereKind,
    pub title: String,
    /// Another device has it, but not as it is here.
    pub changed: bool,
}

/// One of the user's other devices that the phone's vault synced with.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Elsewhere {
    pub name: String,
    /// When the vaults last synced: RFC 3339, UTC.
    pub synced: String,
}

/// What starting over takes away, as far as the phone knows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StartOverAhead {
    /// What goes for good, by kind and title: all of the vault on a phone
    /// that never synced.
    pub only_here: Vec<OnlyHere>,
    /// The devices that have the rest, the one synced with last first.
    pub elsewhere: Vec<Elsewhere>,
}

#[uniffi::export]
impl PhoneDevice {
    /// What starting over would take away. Needs the vault unlocked.
    pub fn start_over_ahead(&self) -> Result<StartOverAhead, CoreError> {
        let ahead = self
            .vault
            .read(|vault| Ok(start_over::ahead(&self.folder, vault, &self.identity)))?;
        Ok(StartOverAhead {
            only_here: ahead
                .only_here
                .into_iter()
                .map(|item| OnlyHere {
                    kind: item.kind.into(),
                    title: item.title,
                    changed: item.changed,
                })
                .collect(),
            elsewhere: ahead
                .elsewhere
                .into_iter()
                .map(|device| Elsewhere {
                    name: device.name,
                    synced: device.synced,
                })
                .collect(),
        })
    }

    /// Starts over, with the user's `yes`: moves the open vault's folder to
    /// `aside`, a path next to it, where one from before is deleted first.
    /// From then on the phone has no vault, and nothing writes to the one it
    /// had. If it fails, the vault is as it was, open.
    pub fn start_over(&self, aside: &str, yes: Authorization) -> Result<(), CoreError> {
        self.confirmed(Some(yes))?;
        self.vault.move_aside(Path::new(aside))?;
        self.stop_listening();
        self.cancel();
        Ok(())
    }
}
