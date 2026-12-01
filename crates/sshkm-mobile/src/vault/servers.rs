//! The vault's answers for a server: the login a computer saved for a
//! `Host` name, found the way the desktop app finds it
//! ([`vault::host_entry`]).
//!
//! The terminal shows which login it is and signs in as its user name
//! ([`PhoneVault::server_login`], no secret). The password and the current
//! one-time code stay in Rust: the SSH bridge fills a server's prompts with
//! them ([`PhoneVault::server_password`], [`PhoneVault::server_code`]), so
//! they never cross into Kotlin.

use sshkm_core::SecretString;
use sshkm_core::vault::{self, SecretField};

use super::PhoneVault;
use crate::CoreError;

/// The vault's login for a server, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServerLogin {
    /// The KeePass entry UUID.
    pub id: String,
    pub title: String,
    /// The user name it signs in as; may be empty.
    pub username: String,
    pub has_password: bool,
    /// A 2FA secret is stored: one-time codes come from it.
    pub has_otp: bool,
}

#[uniffi::export]
impl PhoneVault {
    /// The vault's login for the server `alias` (a `Host` name of the
    /// carried host blocks), if it has one. `VaultLocked` while locked.
    pub fn server_login(&self, alias: &str) -> Result<Option<ServerLogin>, CoreError> {
        self.read(|vault| {
            let entries = vault.entries();
            Ok(vault::host_entry(&entries, alias).map(|entry| ServerLogin {
                id: entry.id.clone(),
                title: entry.title.clone(),
                username: entry.username.clone(),
                has_password: entry.has_password,
                has_otp: entry.has_otp,
            }))
        })
    }
}

impl PhoneVault {
    /// The password saved for `alias`; `None` while the vault is locked,
    /// or without a login or a password for it.
    pub(crate) fn server_password(&self, alias: &str) -> Option<SecretString> {
        self.read(|vault| {
            let entries = vault.entries();
            match vault::host_entry(&entries, alias) {
                Some(entry) if entry.has_password => {
                    vault.secret(&entry.id, SecretField::Password).map(Some)
                }
                _ => Ok(None),
            }
        })
        .ok()
        .flatten()
    }

    /// The current one-time code for `alias` and the seconds it stays
    /// valid; `None` while the vault is locked, or without a login or a 2FA
    /// secret for it.
    pub(crate) fn server_code(&self, alias: &str) -> Option<(SecretString, u64)> {
        self.read(|vault| {
            let entries = vault.entries();
            match vault::host_entry(&entries, alias) {
                Some(entry) if entry.has_otp => vault
                    .otp_code(&entry.id)
                    .map(|(code, valid_for)| Some((SecretString::from(code), valid_for))),
                _ => Ok(None),
            }
        })
        .ok()
        .flatten()
    }
}
