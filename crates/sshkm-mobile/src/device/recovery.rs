//! A new recovery key from one of the user's computers, on the phone.
//!
//! A sync brings it, and it waits, sealed, for the master password
//! ([`sshkm_core::p2p::conversation::recovery`]), which the phone asks for
//! at least once a week. The app gives it here right after it opened the
//! vault; the fingerprint slot, which holds the key before, goes.

use sshkm_core::SecretString;
use sshkm_core::p2p::conversation::recovery::{Switched, WAITING_LABEL, forget_switch};

use super::PhoneDevice;
use crate::CoreError;

#[uniffi::export]
impl PhoneDevice {
    /// Right after `master` opened the vault: puts it under the recovery key
    /// that waits, if one does ([`crate::PhoneVault::recovery_waits`]).
    /// Returns whether it is under another now: its fingerprint slot is gone
    /// then. A failure leaves the vault open as it was, and the next unlock
    /// tries again.
    pub fn use_recovery_key(&self, master: String) -> Result<bool, CoreError> {
        let master = SecretString::from(master);
        // No conversation while the vault goes over; one that hasn't ended
        // yet goes first.
        let Some(_turn) = self.turn() else {
            return Ok(false);
        };
        let seal = self.identity.derive_key(WAITING_LABEL);
        let switched = self
            .vault
            .rekey(|vault, backups| self.here().switch(vault, &master, backups, &seal))?;
        // The computer that made the key showed it to the user; the phone
        // says that it went over when it offers its fingerprint slot again.
        let _ = forget_switch(&self.folder);
        Ok(switched != Switched::No)
    }
}
