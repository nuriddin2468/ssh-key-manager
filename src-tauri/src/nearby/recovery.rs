//! A new recovery key from another of the user's devices, on this computer.
//!
//! A sync brings it, and it waits, sealed, for the master password
//! ([`sshkm_core::p2p::conversation::recovery`]): the next unlock with that
//! puts the vault under it, or the user does from My devices
//! ([`Nearby::use_recovery_key`]), if they only ever unlock with Touch ID /
//! Windows Hello. Then the user is told once ([`RecoveryNews`]).

use serde::Serialize;
use sshkm_core::SecretString;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::recovery::{
    self, RecoverySwitch, Switched, WAITING_LABEL, last_switch,
};
use sshkm_core::p2p::protocol::SecretText;
use sshkm_core::vault::{KeptCopies, RecoveryMaking, RecoveryTold, Vault};

use super::{Busy, Nearby, VaultFolder};
use crate::device_unlock;
use crate::error::AppResult;
use crate::state::AppState;

/// What there is to say of a recovery key from another device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct RecoveryNews {
    /// One waits for the master password.
    pub waits: bool,
    /// The vault went over to one, and the user hasn't read that yet.
    pub switched: Option<RecoverySwitch>,
}

impl Nearby {
    /// Right after `master` opened `vault`, before anything else has it: puts
    /// it under the recovery key that waits, if one does, and does what a
    /// change of the key has left. A failure leaves the vault as it is, open,
    /// and the next unlock tries again. Returns whether the vault is under
    /// another key: once it is unlocked, the user's devices are to hear of it
    /// ([`Self::recovery_renewed`]).
    pub fn after_master(&self, state: &AppState, vault: &mut Vault, master: &SecretString) -> bool {
        if !recovery::waits(&self.data_dir, vault) {
            return false;
        }
        // As for a new key made here, but the unlock doesn't wait for a sync
        // that is still ending: the key waits for the next one.
        let Ok(_hold) = self.hold_now(Busy::RecoveryKey) else {
            return false;
        };
        match self.switch(state, vault, master) {
            Ok(switched) => switched != Switched::No,
            Err(error) => {
                log::warn!("vault: not put under the new recovery key: {error}");
                false
            }
        }
    }

    /// Makes a new recovery key for `vault` after its `master` password, for
    /// the user's other devices to take from here. The caller holds syncs
    /// off ([`Busy::RecoveryKey`]).
    pub fn new_recovery_key(
        &self,
        state: &AppState,
        vault: &mut Vault,
        master: &SecretString,
    ) -> AppResult<SecretString> {
        let Ok(identity) = self.identity() else {
            // Without this computer's own key it has no other devices to
            // tell.
            let kept = self.kept_copies(state, vault);
            let making = RecoveryMaking {
                shared_folder: !self.folder_of(vault.paths()).is_own(),
                ..RecoveryMaking::default()
            };
            return Ok(vault.new_recovery_key_with(master, kept, making)?);
        };
        let here = self.here(identity.public(), vault);
        Ok(here.new_recovery_key(vault, master, &state.backup_dir)?)
    }

    /// The vault is under another recovery key, or the user saved the one
    /// made here: the page hears of it, and the user's devices are due for a
    /// sync, which tells them, and brings them a key once it is saved.
    pub fn recovery_renewed(&self) {
        self.devices_changed();
        self.auto_changed();
    }

    /// Puts the vault under the recovery key that waits, once `master` is
    /// checked. Device unlock, which goes off with the old key, comes on
    /// again if the user allows it.
    pub fn use_recovery_key(&self, master: &SecretString) -> AppResult<()> {
        let state = self.state()?;
        let _hold = self.hold(Busy::RecoveryKey)?;
        state.vault.with(self.app()?, |vault| {
            vault.verify_master_password(master)?;
            let unlocks = device_unlock::load_link(state.vault.data_dir())
                .is_some_and(|link| !link.retired && vault.device_slots().contains(&link.slot_id));
            let switched = self.switch(&state, vault, master)?;
            if unlocks
                && switched != Switched::No
                && let Err(error) = device_unlock::enable(state.vault.data_dir(), vault)
            {
                log::info!("device unlock stays off with the new recovery key: {error}");
            }
            Ok(())
        })?;
        self.recovery_renewed();
        Ok(())
    }

    fn switch(
        &self,
        state: &AppState,
        vault: &mut Vault,
        master: &SecretString,
    ) -> AppResult<Switched> {
        let switched = if let Ok(identity) = self.identity() {
            self.here(identity.public(), vault).switch(
                vault,
                master,
                &state.backup_dir,
                &identity.derive_key(WAITING_LABEL),
            )?
        } else {
            // Without this computer's own key nothing that waits opens.
            let kept = self.kept_copies(state, vault);
            Switched::from(vault.settle_recovery_key(master, kept)?)
        };
        match &switched {
            Switched::No => return Ok(switched),
            // Made here, and maybe never seen.
            Switched::Finished => state.vault.recovery_key_unsaved(vault),
            // The user saved it where it was made: it isn't given before.
            Switched::Taken(_) => {
                if let Err(error) = state.vault.recovery_key_saved() {
                    log::warn!("vault: the note of an unsaved recovery key stays: {error}");
                }
            }
        }
        // Every device slot went with the old key.
        if let Some(link) = device_unlock::load_link(state.vault.data_dir())
            && link.vault_id == vault.vault_id()
            && let Err(error) = device_unlock::disable(state.vault.data_dir(), &link)
        {
            log::warn!("device unlock not forgotten: {error}");
        }
        Ok(switched)
    }

    /// The recovery key `id` of `vault`, for `peer`, which takes it and is
    /// `on` that shared key ([`Here::give_recovery`]): `None` for one made
    /// here until the user saved it, or they could be left with no key that
    /// opens the other's vault. `me`, this computer's own key.
    ///
    /// [`Here::give_recovery`]: sshkm_core::p2p::conversation::losses::Here::give_recovery
    pub(super) fn give_recovery(
        &self,
        state: &AppState,
        vault: &Vault,
        (me, peer): (PeerKey, PeerKey),
        on: &str,
        id: &str,
    ) -> sshkm_core::Result<Option<SecretText>> {
        if state.vault.is_recovery_key_unsaved(vault) {
            return Ok(None);
        }
        self.here(me, vault).give_recovery(vault, &peer, on, id)
    }

    /// What goes with the recovery key `vault` is under, and with the one
    /// that waits; `me`, this computer's own key. In a folder that computers
    /// share, a key made there is the best there is.
    pub(super) fn recovery_keys(&self, me: PeerKey, vault: &Vault) -> Vec<RecoveryTold> {
        let here = self.here(me, vault);
        let mut keys = vec![if here.renews {
            vault.recovery_told()
        } else {
            vault.recovery_made()
        }];
        keys.extend(here.recovery_waits(vault));
        keys
    }

    fn kept_copies<'a>(&'a self, state: &'a AppState, vault: &Vault) -> KeptCopies<'a> {
        KeptCopies {
            backup_dir: &state.backup_dir,
            data_dir: Some(&self.data_dir),
            synced_folder: self.folder_of(vault.paths()) != VaultFolder::Own,
        }
    }

    /// What there is to say of a recovery key from another device.
    pub fn recovery_news(&self) -> AppResult<RecoveryNews> {
        let switched = last_switch(&self.data_dir);
        let state = self.state()?;
        let waits = state.vault.with_quietly(self.app()?, |vault| {
            if !recovery::waits(&self.data_dir, vault) {
                return Ok(false);
            }
            let me = self.identity()?.public();
            Ok(self.here(me, vault).recovery_waits(vault).is_some())
        })?;
        Ok(RecoveryNews { waits, switched })
    }

    /// The user has read that the vault went over to another key.
    pub fn recovery_read(&self) -> AppResult<()> {
        recovery::forget_switch(&self.data_dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sshkm_core::p2p::Identity;
    use sshkm_core::paths::SshPaths;
    use sshkm_core::vault::VaultPaths;
    use sshkm_core::{ErrorCode, ExposeSecret};

    use super::super::ConversationKind;
    use super::*;

    fn master() -> SecretString {
        SecretString::from("master")
    }

    /// This computer with a vault, and the user's Mini, whose vault is under
    /// a new recovery key.
    struct Here {
        dir: tempfile::TempDir,
        nearby: Nearby,
        state: AppState,
        vault: Vault,
        mini: PeerKey,
        new: SecretString,
        told: RecoveryTold,
    }

    fn here() -> Here {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let nearby = Nearby::new(data.clone());
        let identity = Arc::new(Identity::generate().unwrap());
        nearby.lock().identity = Some(Arc::clone(&identity));
        let backups = dir.path().join("backups");
        let state = AppState::new(
            SshPaths::from_dir(dir.path().join("ssh")),
            dir.path().join("hosts"),
            backups.clone(),
            data.clone(),
        );
        let paths = VaultPaths::new(data.join("vault.kdbx"));
        let (mut vault, _) = Vault::create(&paths, &master()).unwrap();
        let mini = Identity::generate().unwrap().public();
        vault.make_own_key(&backups).unwrap();
        vault.add_own_device(&identity.public(), "iMac").unwrap();
        vault.add_own_device(&mini, "Mini").unwrap();
        vault.save(&backups).unwrap();
        // Mini has the same vault, and makes the key.
        let theirs = VaultPaths::new(dir.path().join("mini/vault.kdbx"));
        std::fs::create_dir_all(dir.path().join("mini")).unwrap();
        let mut other = Vault::join(
            &theirs,
            &vault.moved_copy().unwrap(),
            &vault.share_secret(),
            &master(),
        )
        .unwrap();
        let kept = KeptCopies {
            backup_dir: &dir.path().join("mini/backups"),
            data_dir: None,
            synced_folder: false,
        };
        let new = other
            .new_recovery_key_with(&master(), kept, RecoveryMaking::default())
            .unwrap();
        let told = other.recovery_told();
        Here {
            dir,
            nearby,
            state,
            vault,
            mini,
            new,
            told,
        }
    }

    impl Here {
        /// A sync with Mini brought the new key.
        fn given(&self) {
            let identity = self.nearby.identity().unwrap();
            self.nearby
                .here(identity.public(), &self.vault)
                .take_recovery(
                    &self.vault,
                    &self.mini,
                    &self.told,
                    &SecretText::new(self.new.expose_secret()),
                    &identity.derive_key(WAITING_LABEL),
                )
                .unwrap();
        }

        fn is_under_the_new(&self) -> bool {
            let plain = |key: &SecretString| key.expose_secret().replace('-', "");
            plain(&self.vault.share_secret()) == plain(&self.new)
        }

        /// The app reminds the user of a key they haven't saved.
        fn reminds(&self) -> bool {
            self.dir
                .path()
                .join("data")
                .read_dir()
                .unwrap()
                .any(|file| {
                    let name = file.unwrap().file_name();
                    name.to_string_lossy().contains("unsaved")
                })
        }
    }

    #[test]
    fn the_master_password_puts_the_vault_under_the_key_that_waits() {
        let mut here = here();
        let unlock = |here: &mut Here| {
            here.nearby
                .after_master(&here.state, &mut here.vault, &master())
        };
        assert!(!unlock(&mut here), "nothing waits");
        assert!(!here.is_under_the_new());
        here.given();
        // One made here before was never saved: it opens nothing now.
        here.state.vault.recovery_key_unsaved(&here.vault);
        assert!(here.reminds());
        // Something else holds syncs off: the next unlock does it.
        here.nearby.lock().busy = Some(Busy::RecoveryKey);
        assert!(!unlock(&mut here));
        assert!(!here.is_under_the_new());
        here.nearby.lock().busy = None;

        assert!(unlock(&mut here), "the others are to hear of it");
        assert!(here.is_under_the_new());
        assert!(!unlock(&mut here), "once");
        assert!(!here.reminds());
        let told = last_switch(&here.nearby.data_dir).unwrap();
        assert_eq!(told.from, "Mini");
        here.nearby.recovery_read().unwrap();
        assert_eq!(last_switch(&here.nearby.data_dir), None);
        // Nothing holds syncs off any more.
        assert!(here.nearby.hold(Busy::RecoveryKey).is_ok());
    }

    #[test]
    fn an_unlock_doesnt_wait_for_an_automatic_sync_to_end() {
        let mut here = here();
        here.given();
        let (_id, _answers, _cancelled) = here.nearby.claim(true, ConversationKind::Sync).unwrap();
        here.nearby.lock().pairing.as_mut().unwrap().view.auto = true;
        let started = std::time::Instant::now();
        assert!(
            !here
                .nearby
                .after_master(&here.state, &mut here.vault, &master())
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
        assert!(!here.is_under_the_new());
        here.nearby.lock().pairing = None;
        assert!(
            here.nearby
                .after_master(&here.state, &mut here.vault, &master())
        );
    }

    #[test]
    fn a_new_key_goes_to_the_others_once_the_user_saved_it() {
        let mut here = here();
        here.nearby
            .new_recovery_key(&here.state, &mut here.vault, &master())
            .unwrap();
        here.state.vault.recovery_key_unsaved(&here.vault);
        let on = here.vault.own_key_told().unwrap().name;
        let id = here.vault.recovery_told().id;
        let me = here.nearby.identity().unwrap().public();
        let give = || {
            here.nearby
                .give_recovery(&here.state, &here.vault, (me, here.mini), &on, &id)
                .unwrap()
        };
        assert!(give().is_none());
        here.state.vault.recovery_key_saved().unwrap();
        assert!(give().is_some());
    }

    #[test]
    fn a_vault_in_a_shared_folder_stays_under_its_key() {
        let mut here = here();
        here.given();
        *here.nearby.shared_vault.lock().unwrap() = Some(here.vault.paths().database.clone());
        here.nearby
            .after_master(&here.state, &mut here.vault, &master());
        assert!(!here.is_under_the_new());
        assert_eq!(last_switch(&here.nearby.data_dir), None);
    }

    #[test]
    fn a_wrong_password_changes_nothing() {
        let mut here = here();
        here.given();
        let wrong = SecretString::from("wrong");
        let error = here
            .nearby
            .switch(&here.state, &mut here.vault, &wrong)
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::WrongPassphrase);
        here.nearby
            .after_master(&here.state, &mut here.vault, &wrong);
        assert!(!here.is_under_the_new());
        // The right one still does.
        here.nearby
            .after_master(&here.state, &mut here.vault, &master());
        assert!(here.is_under_the_new());
    }

    #[test]
    fn a_key_made_here_comes_before_the_one_that_waits() {
        let mut here = here();
        here.given();
        here.nearby
            .new_recovery_key(&here.state, &mut here.vault, &master())
            .unwrap();
        let mine = here.vault.recovery_told();
        assert!(mine.made > here.told.made);
        here.nearby
            .after_master(&here.state, &mut here.vault, &master());
        assert_eq!(here.vault.recovery_told(), mine);
    }

    /// The database put back as it was before a new recovery key, as another
    /// computer with the folder may save it late.
    fn saved_late(here: &mut Here) -> SecretString {
        let paths = here.vault.paths().clone();
        let late = std::fs::read(&paths.database).unwrap();
        let (state, nearby) = (&here.state, &here.nearby);
        let new = state
            .vault
            .making_recovery_key(&mut here.vault, |vault| {
                nearby.new_recovery_key(state, vault, &master())
            })
            .unwrap();
        std::fs::write(&paths.database, late).unwrap();
        here.vault = Vault::unlock(&paths, &master()).unwrap();
        new
    }

    #[test]
    fn outside_the_apps_folder_a_late_save_goes_on_under_the_new_key() {
        for shared in [false, true] {
            // Without the app running, no folder is known to be its own.
            let mut here = here();
            let paths = here.vault.paths().clone();
            if shared {
                *here.nearby.shared_vault.lock().unwrap() = Some(paths.database.clone());
            }
            let folder = here.nearby.folder_of(&paths);
            assert_ne!(folder, VaultFolder::Own);
            assert_eq!(folder == VaultFolder::Shared, shared);
            let new = saved_late(&mut here);
            assert!(here.vault.is_under(&new));
            // Nothing is left to do but to save that key.
            assert!(
                !here
                    .nearby
                    .after_master(&here.state, &mut here.vault, &master())
            );
            assert!(here.state.vault.is_recovery_key_unsaved(&here.vault));
            // The next save puts the file under it: nothing is late any more.
            here.vault.save(&here.state.backup_dir).unwrap();
            let device = here.vault.enable_device_unlock().unwrap();
            assert!(Vault::unlock_with_device(&paths, &device.slot_id, &device.key).is_ok());
            assert!(Vault::recover(&paths, &new, &master()).is_ok());
        }
    }
}
