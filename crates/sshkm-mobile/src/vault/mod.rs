//! The vault on the phone: one vault in the app's private folder, opened
//! with this phone's master password, with the fingerprint, or with its
//! recovery key and a new master password, and its logins.
//!
//! A phone gets the vault the user's computers share — the database file and
//! its secret — from a computer (step E of `docs/mobile.md`). What it received
//! waits in memory ([`VaultStatus::Received`]) until the user sets this
//! phone's master password ([`PhoneVault::set_master_password`]), as on a new
//! computer ([`Vault::join`]). An iPhone may make a vault of its own instead
//! ([`PhoneVault::create`], decision 5 of `docs/ios.md`); Android's app never
//! does. Either way a phone has one vault, and two are never merged.
//!
//! Fingerprint unlock is a device key slot, as Touch ID on a Mac: the slot's
//! random key comes out of [`PhoneVault::enable_device_unlock`] once, the app
//! keeps it wrapped by an Android Keystore key that only the fingerprint
//! releases, and hands it back to [`PhoneVault::unlock_with_device`].
//!
//! The unlocked [`Vault`] exists only in this process; [`PhoneVault::lock`]
//! drops it. Logins reach the app as [`Login`] and [`LoginDetail`], which
//! hold no secret: a password crosses the bridge only when the user asks to
//! see or copy it ([`PhoneVault::password`]), and a 2FA secret never does,
//! only its current code ([`PhoneVault::otp_code`]). Every change is saved
//! at once with [`Vault::save`], which keeps a backup of the previous file.
//!
//! Environments are read only on the phone ([`envs`]): their variables
//! without values, a value only when the user shows or copies it
//! ([`PhoneVault::env_value`]).

pub mod autofill;
mod envs;
mod logins;
mod servers;
#[cfg(feature = "test-vault")]
mod test_vault;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sshkm_core::fsutil;
use sshkm_core::p2p::conversation::recovery;
use sshkm_core::sync::history::undo::Pending;
use sshkm_core::vault::{self, OwnDevice, RecoveryTold, UnsavedKey, Vault, VaultPaths};
use sshkm_core::{ErrorCode, ExposeSecret, SecretString};
use zeroize::Zeroizing;

pub use self::autofill::{
    AllowedApp, AppTrust, FillCheck, FillIdentity, FillMatches, FillOffer, FillRefusal,
    FillRequester, FillService, FillTarget, FillValues, ServiceMatches,
};
pub use self::envs::{
    EnvPart, EnvProject, EnvSection, EnvVariableInfo, Environment, EnvironmentDetail,
};
pub use self::logins::{Login, LoginDetail, LoginInput, OtpCode, ProjectLabel};
pub use self::servers::ServerLogin;
use crate::CoreError;

/// The database's file name in the vault's folder; the key slots are
/// `vault.keys` next to it.
const DATABASE_FILE: &str = "vault.kdbx";
/// Backups of the database, one per change, in the vault's folder.
const BACKUPS_DIR: &str = "backups";
/// What the app notes in a folder [`PhoneVault::move_aside`] moved: that the
/// phone's SSH key since isn't the old one's (`OldSshKey`, StartOver.kt).
const ASIDE_NOTE: &str = "ssh-key.noted";

/// The name of the key the user's devices share, and what goes with the
/// recovery key, in a vault a computer gave; `None` for one without the
/// former.
pub(crate) type GivenKeys = Option<(String, RecoveryTold)>;

/// Where the phone's vault stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VaultStatus {
    /// No vault yet: it comes from one of the user's computers, or is made
    /// here ([`PhoneVault::create`]).
    Missing,
    /// A vault came from a computer and waits for this phone's master
    /// password.
    Received,
    /// The vault is here and locked.
    Locked,
    /// The vault is open.
    Unlocked,
}

/// What can be told about the vault without unlocking it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultInfo {
    pub status: VaultStatus,
    /// Random id of this phone's key slots file (each device's has its
    /// own); names the Keystore key of fingerprint unlock. `None` until the
    /// vault is here.
    pub vault_id: Option<String>,
    /// Whether a master password opens the vault. `false` with a vault here
    /// means that its key slots file is gone or damaged: only the recovery
    /// key opens it then ([`PhoneVault::recover`]).
    pub has_master_password: bool,
    /// Ids of the vault's device slots: on the phone, at most its own.
    pub device_slots: Vec<String>,
}

/// A new fingerprint slot: its id and the random key that opens it. The app
/// wraps the key with Keystore at once and wipes its copy.
#[derive(uniffi::Record)]
pub struct DeviceUnlockKey {
    pub slot_id: String,
    /// 32 bytes.
    pub key: Vec<u8>,
}

impl std::fmt::Debug for DeviceUnlockKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceUnlockKey")
            .field("slot_id", &self.slot_id)
            .finish_non_exhaustive()
    }
}

/// A vault received from a computer, before this phone has a master password
/// for it.
struct Received {
    database: Zeroizing<Vec<u8>>,
    secret: SecretString,
    /// The computer it came from, by the name it gave.
    from: Option<String>,
    contents: vault::SharedContents,
}

/// What a vault that came holds, for the user to tell it is theirs before
/// setting a master password for it (or throwing it away).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReceivedVault {
    /// The computer it came from, by the name it gave; `None` for the debug
    /// build's test vault.
    pub from: Option<String>,
    pub logins: u32,
    /// Servers' passwords.
    pub servers: u32,
}

/// The phone's vault, in a folder of the app's private storage.
#[derive(uniffi::Object)]
pub struct PhoneVault {
    paths: VaultPaths,
    backups: PathBuf,
    received: Mutex<Option<Received>>,
    open: Mutex<Option<Vault>>,
    /// A sync history Undo's preview, kept for the Undo while the vault is
    /// open: what it opened of a record's copy goes when it locks.
    undo: Mutex<UndoSlot>,
}

/// The preview kept, and a count of what ends one (a lock, the screen
/// closed): a preview worked out before either isn't kept after it.
#[derive(Default)]
struct UndoSlot {
    pending: Option<Pending>,
    session: u64,
}

impl UndoSlot {
    /// The preview goes, and one worked out until now won't be kept.
    fn end(&mut self) {
        self.pending = None;
        self.session = self.session.wrapping_add(1);
    }
}

impl std::fmt::Debug for PhoneVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneVault")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl PhoneVault {
    /// The vault in `folder`, which the app keeps to itself (no backup).
    /// Nothing is read or written until asked.
    #[uniffi::constructor]
    pub fn new(folder: String) -> Arc<Self> {
        let folder = PathBuf::from(folder);
        Arc::new(Self {
            paths: VaultPaths::new(folder.join(DATABASE_FILE)),
            backups: folder.join(BACKUPS_DIR),
            received: Mutex::new(None),
            open: Mutex::new(None),
            undo: Mutex::new(UndoSlot::default()),
        })
    }

    /// Where the vault stands, read from its files without decrypting
    /// anything.
    pub fn info(&self) -> Result<VaultInfo, CoreError> {
        let files = vault::probe(&self.paths)?;
        let status = if lock(&self.open).is_some() {
            VaultStatus::Unlocked
        } else if files.exists {
            VaultStatus::Locked
        } else if lock(&self.received).is_some() {
            VaultStatus::Received
        } else {
            VaultStatus::Missing
        };
        Ok(VaultInfo {
            status,
            vault_id: files.exists.then_some(files.vault_id).flatten(),
            has_master_password: files.exists && files.has_master_password,
            device_slots: if files.exists {
                files.device_slots
            } else {
                Vec::new()
            },
        })
    }

    /// Makes a new, empty vault here, which `master` opens, and leaves it
    /// open ([`Vault::create`]). Returns its recovery key, for the app to show
    /// until the user says they saved it ([`Self::recovery_key_saved`]).
    ///
    /// Fails if there is a vault, or one waits for its master password: two
    /// are never merged. Only the iPhone's app offers it.
    pub fn create(&self, master: String) -> Result<String, CoreError> {
        let master = SecretString::from(master);
        let received = lock(&self.received);
        if received.is_some() {
            return Err(failed(ErrorCode::AlreadyExists, "a vault came already"));
        }
        fsutil::ensure_private_dir(self.folder())?;
        let (vault, recovery_key) = Vault::create(&self.paths, &master)?;
        // Without the note there is no reminder; the key is shown either way.
        let _ = self.unsaved_key().note(&vault);
        *lock(&self.open) = Some(vault);
        Ok(exposed(&recovery_key))
    }

    /// Whether the open vault's recovery key was made here and the user
    /// hasn't said yet that they saved it.
    pub fn is_recovery_key_unsaved(&self) -> Result<bool, CoreError> {
        self.read(|vault| Ok(self.unsaved_key().is_of(vault)))
    }

    /// That key, to show it again: a lock may have taken it off the screen.
    /// `None` once it is saved.
    pub fn unsaved_recovery_key(&self) -> Result<Option<String>, CoreError> {
        self.read(|vault| Ok(self.unsaved_key().key(vault).as_ref().map(exposed)))
    }

    /// The user saved the recovery key: it isn't shown again.
    pub fn recovery_key_saved(&self) -> Result<(), CoreError> {
        Ok(self.unsaved_key().saved()?)
    }

    /// Sets this phone's master password for the vault it received, which
    /// is then written to the folder and opened.
    pub fn set_master_password(&self, master: String) -> Result<(), CoreError> {
        let master = SecretString::from(master);
        let mut received = lock(&self.received);
        let Some(pending) = received.as_ref() else {
            return Err(failed(ErrorCode::NotFound, "no vault was received"));
        };
        fsutil::ensure_private_dir(self.folder())?;
        let vault = Vault::join(&self.paths, &pending.database, &pending.secret, &master)?;
        received.take();
        *lock(&self.open) = Some(vault);
        Ok(())
    }

    /// What the vault that came holds, while it waits for this phone's
    /// master password.
    pub fn received(&self) -> Option<ReceivedVault> {
        lock(&self.received).as_ref().map(|received| ReceivedVault {
            from: received.from.clone(),
            logins: received.contents.logins,
            servers: received.contents.servers,
        })
    }

    /// Throws away the vault that came ("This isn't my vault"): it was only
    /// ever in memory, so nothing of it stays.
    pub fn discard_received(&self) {
        drop(lock(&self.received).take());
    }

    /// Opens the vault with this phone's master password. Wrong passwords in
    /// a row make the next attempt wait (`TooManyAttempts`).
    pub fn unlock(&self, master: String) -> Result<(), CoreError> {
        let master = SecretString::from(master);
        let vault = Vault::unlock(&self.paths, &master)?;
        *lock(&self.open) = Some(vault);
        Ok(())
    }

    /// Opens the vault with its recovery key and makes `new_master` this
    /// phone's master password ([`Vault::recover`]): where the master
    /// password is forgotten, or the vault's files don't go together
    /// (`KeysMismatch`; `new_master` may then be the one it has). The same
    /// wait after wrong keys as after wrong passwords. Line breaks, which a
    /// paste may bring, aren't part of a key.
    pub fn recover(&self, recovery_key: String, new_master: String) -> Result<(), CoreError> {
        let recovery_key = Zeroizing::new(recovery_key);
        let key = SecretString::from(recovery_key.replace(['\r', '\n'], ""));
        let new_master = SecretString::from(new_master);
        let vault = Vault::recover(&self.paths, &key, &new_master)?;
        // Who types it has it. A reminder that stays does no harm.
        let _ = self.unsaved_key().typed(&vault, &key);
        *lock(&self.open) = Some(vault);
        Ok(())
    }

    /// Opens the vault with the key of its fingerprint slot, which Keystore
    /// released after the fingerprint. The key is wiped here when done.
    pub fn unlock_with_device(&self, slot_id: &str, key: Vec<u8>) -> Result<(), CoreError> {
        let key = Zeroizing::new(key);
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(
            key.as_slice()
                .try_into()
                .map_err(|_| failed(ErrorCode::InvalidInput, "a device key is 32 bytes"))?,
        );
        let vault = Vault::unlock_with_device(&self.paths, slot_id, &key)?;
        *lock(&self.open) = Some(vault);
        Ok(())
    }

    /// How much memory opening the vault takes at least, in bytes
    /// ([`vault::opening_memory`]): iOS ends an extension that takes too much,
    /// and says nothing to the user.
    pub fn opening_memory(&self) -> Result<u64, CoreError> {
        Ok(vault::opening_memory(&self.paths)?)
    }

    /// Whether a new recovery key, or the rest of a change to one, waits for
    /// the master password: [`PhoneDevice::use_recovery_key`] then puts the
    /// open vault under it. `folder` is the one the phone's device keeps its
    /// files in ([`PhoneDevice::new`]). `false` while the vault is locked.
    ///
    /// [`PhoneDevice::use_recovery_key`]: crate::PhoneDevice::use_recovery_key
    /// [`PhoneDevice::new`]: crate::PhoneDevice::new
    pub fn recovery_waits(&self, folder: &str) -> bool {
        lock(&self.open)
            .as_ref()
            .is_some_and(|vault| recovery::waits(Path::new(folder), vault))
    }

    /// Whether a newer recovery key waits in `folder` (as in
    /// [`Self::recovery_waits`]), also while the vault is locked: it then
    /// opens only with the one before.
    pub fn newer_recovery_key_waits(&self, folder: &str) -> bool {
        recovery::newer_waits(Path::new(folder))
    }

    /// Locks the vault: the open database and its secret are dropped from
    /// memory. Locking a locked vault does nothing.
    pub fn lock(&self) {
        let mut open = lock(&self.open);
        drop(open.take());
        lock(&self.undo).end();
    }

    pub fn is_unlocked(&self) -> bool {
        lock(&self.open).is_some()
    }

    /// Checks this phone's master password without changing anything; the
    /// same wait after wrong ones as unlocking.
    pub fn verify_master_password(&self, master: String) -> Result<(), CoreError> {
        let master = SecretString::from(master);
        self.read(|vault| vault.verify_master_password(&master))
    }

    /// Checks the key of a fingerprint slot (`slot_id`) that Keystore
    /// released after the fingerprint opens this vault, without changing
    /// anything: the proof that the user confirmed with their fingerprint.
    /// The key is wiped here when done.
    pub fn verify_device_unlock(&self, slot_id: &str, key: Vec<u8>) -> Result<(), CoreError> {
        let key = Zeroizing::new(key);
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(
            key.as_slice()
                .try_into()
                .map_err(|_| failed(ErrorCode::InvalidInput, "a device key is 32 bytes"))?,
        );
        // The vault on disk, opened with the slot's key and dropped: the open
        // one stays as it is.
        self.read(|_| Ok(()))?;
        Vault::unlock_with_device(&self.paths, slot_id, &key).map(drop)?;
        Ok(())
    }

    /// Adds a fingerprint slot for this phone. The key comes back once, for
    /// the app to wrap with Keystore.
    pub fn enable_device_unlock(&self) -> Result<DeviceUnlockKey, CoreError> {
        let new = self.write_slots(Vault::enable_device_unlock)?;
        Ok(DeviceUnlockKey {
            slot_id: new.slot_id,
            key: new.key.to_vec(),
        })
    }

    /// Removes a fingerprint slot, e.g. after a new fingerprint was enrolled
    /// and Keystore dropped the key that opened it.
    pub fn disable_device_unlock(&self, slot_id: &str) -> Result<(), CoreError> {
        self.write_slots(|vault| vault.disable_device_unlock(slot_id))
    }
}

impl PhoneVault {
    /// Takes a vault another of the user's devices sent: its database file
    /// and its secret, checked here and kept in memory until this phone's
    /// master password is set ([`Self::set_master_password`]). Fails if the
    /// phone has a vault already: two vaults are never merged.
    pub fn receive(&self, database: Vec<u8>, secret: SecretString) -> Result<(), CoreError> {
        self.receive_from(Zeroizing::new(database), secret, None)
            .map(|_| ())
    }

    /// [`Self::receive`] from the computer named `from`; returns the user's
    /// devices the vault has, and which keys it came with.
    pub(crate) fn receive_from(
        &self,
        database: Zeroizing<Vec<u8>>,
        secret: SecretString,
        from: Option<String>,
    ) -> Result<(Vec<OwnDevice>, GivenKeys), CoreError> {
        if self.paths.database.exists() {
            return Err(failed(
                ErrorCode::AlreadyExists,
                "this phone has a vault already",
            ));
        }
        let mut contents = vault::describe_shared(&database, &secret)?;
        let recovery = std::mem::take(&mut contents.recovery);
        let given = (
            std::mem::take(&mut contents.devices),
            contents.own_key.take().map(|key| (key, recovery)),
        );
        *lock(&self.received) = Some(Received {
            database,
            secret,
            from,
            contents,
        });
        Ok(given)
    }

    /// Moves the folder of the open vault, its key slots and backups with it,
    /// to `aside` in one step, and locks the vault: there is none here from
    /// then on. What was at `aside` is deleted first, [`ASIDE_NOTE`] after the
    /// rest. If it fails, the vault stays as it is, open.
    pub(crate) fn move_aside(&self, aside: &Path) -> Result<(), CoreError> {
        let mut open = lock(&self.open);
        if open.is_none() {
            return Err(locked());
        }
        if let Ok(before) = std::fs::read_dir(aside) {
            for path in before.filter_map(Result::ok).map(|entry| entry.path()) {
                if path.file_name() != Some(ASIDE_NOTE.as_ref()) {
                    fsutil::remove_all(&path)?;
                }
            }
        }
        fsutil::move_dir(self.folder(), aside)?;
        drop(open.take());
        lock(&self.undo).end();
        Ok(())
    }

    /// Whether a vault waits for this phone's master password.
    pub(crate) fn has_received(&self) -> bool {
        lock(&self.received).is_some()
    }

    /// The note of a recovery key made here. In the vault's own folder, it
    /// goes where the vault goes.
    pub(crate) fn unsaved_key(&self) -> UnsavedKey {
        UnsavedKey::new(self.folder())
    }

    fn folder(&self) -> &Path {
        self.paths
            .database
            .parent()
            .unwrap_or_else(|| Path::new("."))
    }

    /// Runs `work` on the open vault.
    pub(crate) fn read<T>(
        &self,
        work: impl FnOnce(&Vault) -> sshkm_core::Result<T>,
    ) -> Result<T, CoreError> {
        let open = lock(&self.open);
        let vault = open.as_ref().ok_or_else(locked)?;
        Ok(work(vault)?)
    }

    /// Runs `work` on the open vault and saves the database, with a backup
    /// of the previous file. If `work` or the save fails, the vault in memory
    /// goes back to what is on disk, so a half-made change never goes out
    /// with the next save.
    pub(crate) fn change<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> sshkm_core::Result<T>,
    ) -> Result<T, CoreError> {
        let mut open = lock(&self.open);
        let vault = open.as_mut().ok_or_else(locked)?;
        let before = vault.snapshot();
        let result = match work(vault) {
            Ok(result) => result,
            Err(error) => {
                vault.restore(before);
                return Err(error.into());
            }
        };
        if let Err(error) = vault.save(&self.backups) {
            vault.restore(before);
            // Reload what is on disk, whatever happened to the write.
            let _ = vault.refresh();
            return Err(error.into());
        }
        Ok(result)
    }

    /// Runs `work`, which puts the open vault under another recovery key, on
    /// it and the folder of its backups. It writes the files itself and
    /// leaves the vault as they are, also when it fails.
    pub(crate) fn rekey<T>(
        &self,
        work: impl FnOnce(&mut Vault, &Path) -> sshkm_core::Result<T>,
    ) -> Result<T, CoreError> {
        let mut open = lock(&self.open);
        let vault = open.as_mut().ok_or_else(locked)?;
        Ok(work(vault, &self.backups)?)
    }

    /// Runs `work` on the open vault, which may change it in memory only
    /// (a sync reads the file again and works out its plan): nothing is
    /// saved, and a failure leaves it as it was.
    pub(crate) fn work<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> sshkm_core::Result<T>,
    ) -> Result<T, CoreError> {
        let mut open = lock(&self.open);
        let vault = open.as_mut().ok_or_else(locked)?;
        let before = vault.snapshot();
        work(vault).map_err(|error| {
            vault.restore(before);
            error.into()
        })
    }

    /// [`Self::change`], saving only when `work` says something changed.
    pub(crate) fn change_when<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> sshkm_core::Result<(T, bool)>,
    ) -> Result<T, CoreError> {
        self.change_when_as(false, work)
    }

    /// [`Self::change_when`]; for an automatic sync (`auto`), the backup of
    /// the file goes in the rotation of automatic syncs'
    /// ([`Vault::save_auto`]).
    pub(crate) fn change_when_as<T>(
        &self,
        auto: bool,
        work: impl FnOnce(&mut Vault) -> sshkm_core::Result<(T, bool)>,
    ) -> Result<T, CoreError> {
        let mut open = lock(&self.open);
        let vault = open.as_mut().ok_or_else(locked)?;
        let before = vault.snapshot();
        let (result, changed) = match work(vault) {
            Ok(done) => done,
            Err(error) => {
                vault.restore(before);
                return Err(error.into());
            }
        };
        if !changed {
            return Ok(result);
        }
        let saved = if auto {
            vault.save_auto(&self.backups)
        } else {
            vault.save(&self.backups)
        };
        if let Err(error) = saved {
            vault.restore(before);
            let _ = vault.refresh();
            return Err(error.into());
        }
        Ok(result)
    }

    /// Where the previews stand: taken before working one out, for
    /// [`Self::keep_undo`].
    pub(crate) fn undo_session(&self) -> u64 {
        lock(&self.undo).session
    }

    /// Keeps an Undo's preview while the vault is open, if nothing ended
    /// previews since `session` (the vault locked, or the screen closed).
    pub(crate) fn keep_undo(&self, pending: Pending, session: u64) -> Result<(), CoreError> {
        let open = lock(&self.open);
        if open.is_none() {
            return Err(locked());
        }
        let mut slot = lock(&self.undo);
        if slot.session != session {
            return Err(failed(
                ErrorCode::Conflict,
                "the vault locked while Undo was worked out",
            ));
        }
        slot.pending = Some(pending);
        Ok(())
    }

    /// The preview kept, if it is of the record `id`; another stays.
    pub(crate) fn take_undo(&self, id: &str) -> Option<Pending> {
        lock(&self.undo).pending.take_if(|pending| pending.id == id)
    }

    /// Drops the preview kept, and any being worked out. Waits for no
    /// vault work: the app calls it as a screen closes.
    pub(crate) fn drop_undo(&self) {
        lock(&self.undo).end();
    }

    /// The database file and the folder of its backups.
    pub(crate) fn files(&self) -> (&Path, &Path) {
        (&self.paths.database, &self.backups)
    }

    /// Runs `work`, which changes the key slots file (written by the core
    /// itself), on the open vault.
    fn write_slots<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> sshkm_core::Result<T>,
    ) -> Result<T, CoreError> {
        let mut open = lock(&self.open);
        let vault = open.as_mut().ok_or_else(locked)?;
        Ok(work(vault)?)
    }
}

/// A lock that a panic elsewhere left poisoned still holds a usable value:
/// the vault or nothing.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn failed(code: ErrorCode, detail: &str) -> CoreError {
    CoreError::Failed {
        code,
        detail: detail.to_owned(),
    }
}

fn locked() -> CoreError {
    failed(ErrorCode::VaultLocked, "the vault is locked")
}

/// A secret as the app shows or copies it.
fn exposed(secret: &SecretString) -> String {
    secret.expose_secret().to_owned()
}
