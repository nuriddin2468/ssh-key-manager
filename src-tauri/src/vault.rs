//! The password vault while the app runs: where it lives, whether it is
//! unlocked, when it locks itself, and copying its secrets to the clipboard.
//!
//! The unlocked [`Vault`] exists only in this process and is dropped (locked)
//! on request, after a period without activity, after the computer slept,
//! when the screen locks ([`crate::device_unlock`]) or when the window is
//! minimised, as the settings say. Every lock emits
//! [`LOCKED_EVENT`] so the UI can switch to its lock screen, and clears the
//! clipboard if it still holds a secret copied from the vault. Every unlock
//! emits [`UNLOCKED_EVENT`]: the vault may be opened outside the main window
//! (for the browser, while that window is hidden), and the main window, the
//! tray and the browser's unlock window follow.
//!
//! Activity is what the user does: the UI reports input ([`VaultRuntime::touch`])
//! and commands the user starts count too. Reads the UI repeats on its own —
//! the entry list, an entry, a 2FA code refreshing every 30 seconds — use
//! [`VaultRuntime::with_quietly`], so an open window never keeps the vault
//! unlocked by itself.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sshkm_core::vault::projects::{self, Project};
use sshkm_core::vault::{self as core_vault, Vault, VaultPaths};
use sshkm_core::{ErrorCode, ExposeSecret, SecretString, fsutil};
use tauri::{AppHandle, Emitter, Manager};

use crate::error::{AppError, AppResult};

/// Emitted with a [`LockReason`] whenever the vault locks.
pub const LOCKED_EVENT: &str = "vault-locked";
/// Emitted whenever the vault is unlocked, by any window or prompt.
pub const UNLOCKED_EVENT: &str = "vault-unlocked";

pub const SETTINGS_FILE: &str = "vault.json";
/// The projects without secrets, shown while the vault is locked.
const PROJECTS_COPY: &str = "projects.json";
/// The id of a vault whose recovery key was made here and not yet confirmed
/// as saved ([`VaultRuntime::unsaved_recovery_key`]), and in a second line the
/// key's own. Without that line it is of any key the vault is under.
const UNSAVED_RECOVERY_KEY: &str = "recovery-key-unsaved";
/// In that line, before the id of the key the note is not of: another is being
/// made in its place.
const ANOTHER_KEY: &str = "not ";
pub const DATABASE_FILE: &str = "vault.kdbx";
const TICK: Duration = Duration::from_secs(5);
/// A tick that comes this late means the computer was asleep.
const SLEEP_GAP: Duration = Duration::from_secs(60);

/// Vault preferences, kept by the Rust side because the timers run here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent on/off preferences"
)]
pub struct VaultSettings {
    /// The database file; `None` for the default in the app's data folder.
    pub database: Option<PathBuf>,
    /// Lock after this many minutes without activity; `None` never.
    pub auto_lock_minutes: Option<u32>,
    /// Clear a copied password or code after this many seconds; 0 never.
    pub clipboard_seconds: u32,
    pub lock_on_sleep: bool,
    pub lock_on_screen_lock: bool,
    pub lock_on_minimize: bool,
    /// Unlock SSH keys whose passphrases are saved when the vault opens.
    pub unlock_keys_on_open: bool,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            database: None,
            auto_lock_minutes: Some(5),
            clipboard_seconds: 30,
            lock_on_sleep: true,
            lock_on_screen_lock: true,
            lock_on_minimize: false,
            unlock_keys_on_open: false,
        }
    }
}

/// Why the vault locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub enum LockReason {
    Manual,
    Idle,
    Sleep,
    ScreenLock,
    Minimize,
    /// The vault changed elsewhere in a way this copy can't follow, e.g. its
    /// recovery key was replaced on another computer.
    Changed,
}

impl LockReason {
    /// Whether this lock means the user left the computer, or the vault is
    /// another now, which ends their [session](VaultRuntime::session). Locks
    /// after inactivity or on minimise don't.
    fn ends_session(self) -> bool {
        !matches!(self, Self::Idle | Self::Minimize)
    }
}

/// Why the user's [session](VaultRuntime::session) ended, as the log says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// The vault locked for a reason that ends it.
    Lock(LockReason),
    /// Something that ends it happened while the vault was locked already.
    LockedAlready(LockReason),
    /// The screen locked, and the settings keep the vault unlocked then.
    ScreenLock,
    /// The timer didn't tick for this long: the computer was asleep.
    Slept(Duration),
    /// The settings point at another database file.
    DatabaseSwitch,
    /// The vault changed elsewhere in a way this copy can't follow.
    ChangedElsewhere,
}

impl std::fmt::Display for SessionEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lock(reason) => write!(f, "the vault locked ({reason:?})"),
            Self::LockedAlready(reason) => {
                write!(f, "{reason:?}, with the vault locked already")
            }
            Self::ScreenLock => f.write_str("the screen locked"),
            Self::Slept(gap) => write!(
                f,
                "no timer tick for {} s, so the computer slept",
                gap.as_secs()
            ),
            Self::DatabaseSwitch => f.write_str("another database file"),
            Self::ChangedElsewhere => f.write_str("the vault changed elsewhere"),
        }
    }
}

/// The vault's runtime state, shared by all commands.
pub struct VaultRuntime {
    data_dir: PathBuf,
    settings: Mutex<VaultSettings>,
    unlocked: Mutex<Option<Vault>>,
    last_activity: Mutex<Moment>,
    clipboard: Mutex<ClipboardState>,
    /// Bumped whenever a session ends.
    session: AtomicU64,
    /// Bumped whenever the vault locks, for any reason.
    locks: AtomicU64,
    /// See [`Self::vault_went`].
    went: AtomicBool,
    /// For [`UNLOCKED_EVENT`]; set when the timer starts.
    app: OnceLock<AppHandle>,
    /// Told after every change saved and every unlock: the managed `.env`
    /// files follow the vault ([`crate::env_files`]).
    after_change: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// Told after every change saved here, by the user's hand: the user's
    /// devices are due for an automatic sync ([`crate::nearby`]).
    after_save: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// What the vault's locks and unlocks mean for the managed `.env` files
    /// written only while it is unlocked ([`VaultHooks`]).
    hooks: OnceLock<VaultHooks>,
}

/// What runs when the vault opens and closes, for the `.env` files written
/// only while it is unlocked ([`crate::env_files`]).
pub struct VaultHooks {
    /// Before the vault locks, while it is still unlocked and not held: the
    /// files' last edits go to the vault and the files are removed.
    pub before_lock: Box<dyn Fn() + Send + Sync>,
    /// After an unlock.
    pub after_unlock: Box<dyn Fn() + Send + Sync>,
    /// After the vault went without [`Self::before_lock`] (it changed
    /// elsewhere in a way this copy can't follow, or is another file now):
    /// the files still as the last round left them are removed. May run
    /// while the vault is held, so it must not use it.
    pub after_loss: Box<dyn Fn() + Send + Sync>,
}

#[derive(Default)]
struct ClipboardState {
    /// Kept alive: on X11 the clipboard's owner must stay around to serve it.
    clipboard: Option<arboard::Clipboard>,
    /// Bumped on every copy, so a pending clear only clears its own copy.
    generation: u64,
    /// SHA-256 of the secret copied last, cleared when the vault locks if
    /// the clipboard still holds it.
    secret: Option<[u8; 32]>,
}

/// How long a copied recovery key stays on the clipboard when the settings
/// say never to clear it: it opens everything, so it is always cleared.
const RECOVERY_KEY_SECONDS: u32 = 30;

/// A settings change that leaves the vault less protected; it needs the
/// user's confirmation in a native dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weakening {
    /// Auto-lock after `old` minutes becomes never (`None`) or later.
    AutoLock {
        old: u32,
        new: Option<u32>,
    },
    /// Clearing the clipboard after `old` seconds becomes never (0) or later.
    Clipboard {
        old: u32,
        new: u32,
    },
    LockOnSleep,
    LockOnScreenLock,
    LockOnMinimize,
}

impl VaultSettings {
    /// What `next` weakens compared with these settings, in the order the
    /// settings page shows them.
    pub fn weakened_by(&self, next: &Self) -> Vec<Weakening> {
        let mut weakened = Vec::new();
        if let Some(old) = self.auto_lock_minutes
            && next.auto_lock_minutes.is_none_or(|new| new > old)
        {
            weakened.push(Weakening::AutoLock {
                old,
                new: next.auto_lock_minutes,
            });
        }
        let (old, new) = (self.clipboard_seconds, next.clipboard_seconds);
        if old > 0 && (new == 0 || new > old) {
            weakened.push(Weakening::Clipboard { old, new });
        }
        for (was, is, weakening) in [
            (
                self.lock_on_sleep,
                next.lock_on_sleep,
                Weakening::LockOnSleep,
            ),
            (
                self.lock_on_screen_lock,
                next.lock_on_screen_lock,
                Weakening::LockOnScreenLock,
            ),
            (
                self.lock_on_minimize,
                next.lock_on_minimize,
                Weakening::LockOnMinimize,
            ),
        ] {
            if was && !is {
                weakened.push(weakening);
            }
        }
        weakened
    }
}

impl VaultRuntime {
    pub fn new(data_dir: PathBuf) -> Self {
        let settings = load_settings(&data_dir.join(SETTINGS_FILE));
        Self {
            data_dir,
            settings: Mutex::new(settings),
            unlocked: Mutex::new(None),
            last_activity: Mutex::new(Moment::now()),
            clipboard: Mutex::new(ClipboardState::default()),
            session: AtomicU64::new(0),
            locks: AtomicU64::new(0),
            went: AtomicBool::new(false),
            app: OnceLock::new(),
            after_change: OnceLock::new(),
            after_save: OnceLock::new(),
            hooks: OnceLock::new(),
        }
    }

    /// Runs `hooks` when the vault opens and closes, from then on.
    pub fn set_hooks(&self, hooks: VaultHooks) {
        let _ = self.hooks.set(hooks);
    }

    /// Puts the `.env` files written only while the vault is unlocked away,
    /// as before a lock ([`VaultHooks::before_lock`]), for a change that
    /// may take the vault away (another vault file). [`Self::resume_files`]
    /// takes it back if the vault stays.
    pub fn put_files_away(&self) {
        if self.is_unlocked()
            && let Some(hooks) = self.hooks.get()
        {
            (hooks.before_lock)();
        }
    }

    /// After [`Self::put_files_away`], when the vault stayed unlocked: the
    /// files are written again.
    pub fn resume_files(&self) {
        if self.is_unlocked() {
            if let Some(hooks) = self.hooks.get() {
                (hooks.after_unlock)();
            }
            self.changed();
        }
    }

    /// Tells the hooks the vault went without warning
    /// ([`VaultHooks::after_loss`]).
    pub fn lost(&self) {
        if let Some(hooks) = self.hooks.get() {
            (hooks.after_loss)();
        }
    }

    /// Calls `hook` after every change saved here and every unlock, from
    /// then on. It runs while the vault is held, so it must only signal.
    pub fn on_change(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.after_change.set(Box::new(hook));
    }

    fn changed(&self) {
        if let Some(hook) = self.after_change.get() {
            hook();
        }
    }

    /// Calls `hook` after every change saved here through [`Self::change`]
    /// and its kin, and after an edit of a managed file taken into the vault
    /// ([`Self::with_files`]), from then on: not after an unlock or a sync's
    /// save. It runs while the vault is held, so it must only signal.
    pub fn on_save(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.after_save.set(Box::new(hook));
    }

    /// The user's session at the computer, as a number that changes when it
    /// ends: when the vault is locked by hand, the screen locks, the computer
    /// sleeps (whatever the lock settings say), or the vault changed
    /// elsewhere or is another file now. Locking after inactivity or on
    /// minimise keeps it. What the user allowed browsers to fill lasts as
    /// long as it does.
    pub fn session(&self) -> u64 {
        self.session.load(Ordering::SeqCst)
    }

    /// A number that changes whenever the vault locks, whatever the reason,
    /// inactivity and minimising included: a browser allowed to fill every
    /// login after an unlock is allowed until then.
    pub fn locks(&self) -> u64 {
        self.locks.load(Ordering::SeqCst)
    }

    /// Ends the user's [session](Self::session), and says why in the log:
    /// a browser asked again within what looked like one session shows what
    /// ended it. Nothing about the vault's contents goes there.
    pub fn end_session(&self, why: SessionEnd) {
        let ended = self.session.fetch_add(1, Ordering::SeqCst);
        log::info!("session {ended} ended: {why}");
    }

    pub fn settings(&self) -> VaultSettings {
        lock(&self.settings).clone()
    }

    /// The app's data folder, home of the vault's settings.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn set_settings(&self, settings: VaultSettings) -> AppResult<VaultSettings> {
        if settings.auto_lock_minutes == Some(0) {
            return Err(AppError::invalid("auto-lock needs at least one minute"));
        }
        let mut json = serde_json::to_vec_pretty(&settings)
            .map_err(|e| AppError::new(ErrorCode::Io, e.to_string()))?;
        json.push(b'\n');
        fsutil::atomic_write(&self.data_dir.join(SETTINGS_FILE), &json, 0o600)?;
        *lock(&self.settings) = settings.clone();
        Ok(settings)
    }

    /// Where the vault's files are, as the settings say.
    pub fn paths(&self) -> VaultPaths {
        let database = lock(&self.settings)
            .database
            .clone()
            .unwrap_or_else(|| self.data_dir.join(DATABASE_FILE));
        VaultPaths::new(database)
    }

    /// The vault's default place, in the app's data folder.
    pub fn default_paths(&self) -> VaultPaths {
        VaultPaths::new(self.data_dir.join(DATABASE_FILE))
    }

    /// Points the settings at another database file and saves them. The
    /// default place is stored as `None`, so it follows the data folder.
    pub fn set_database(&self, database: &Path) -> AppResult<VaultSettings> {
        self.end_session(SessionEnd::DatabaseSwitch);
        let mut settings = self.settings();
        settings.database =
            (database != self.default_paths().database).then(|| database.to_path_buf());
        self.set_settings(settings)
    }

    /// Runs `work` with the vault, unlocked (`Some`) or locked (`None`),
    /// while no other command can use it: for moving or switching its files.
    /// Taking the vault out of the slot locks it without telling the UI.
    pub fn exclusive<T>(
        &self,
        work: impl FnOnce(&mut Option<Vault>) -> AppResult<T>,
    ) -> AppResult<T> {
        let mut guard = lock(&self.unlocked);
        work(&mut guard)
    }

    /// The user started over, and the app restarts: from here on it opens no
    /// vault. An unlock that was on its way would bring the old one back.
    /// Called while the vault is held ([`Self::exclusive`]).
    pub fn vault_went(&self) {
        self.went.store(true, Ordering::SeqCst);
    }

    pub fn is_unlocked(&self) -> bool {
        lock(&self.unlocked).is_some()
    }

    /// The unlocked vault's random id, from memory: no file is read, and it
    /// doesn't count as activity.
    pub fn unlocked_id(&self) -> Option<String> {
        lock(&self.unlocked)
            .as_ref()
            .map(|vault| vault.vault_id().to_owned())
    }

    /// [`Self::set_unlocked`] for a vault opened with device unlock, unless
    /// one is open already: on Linux two unlocks that start together share
    /// one system dialog and both get a vault, and only the first is put in.
    pub fn set_unlocked_by_device(&self, vault: Vault) {
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _one = lock(&ONE_AT_A_TIME);
        if self.is_unlocked() {
            log::info!("vault already unlocked; the device unlock's copy is dropped");
            return;
        }
        self.set_unlocked(vault);
    }

    pub fn set_unlocked(&self, vault: Vault) {
        // Logins read from a browser for the vault open before are not for this one.
        crate::commands::browser_import::forget();
        {
            let mut unlocked = lock(&self.unlocked);
            if self.went.load(Ordering::SeqCst) {
                log::info!("the vault went while it was unlocked; the app restarts");
                return;
            }
            // What a start over left has nothing to do with this one's files.
            crate::nearby::start_over::vault_since(&self.data_dir, &self.paths());
            self.remember_projects(&vault);
            *unlocked = Some(vault);
        }
        self.touch();
        if let Some(app) = self.app.get() {
            let _ = app.emit(UNLOCKED_EVENT, ());
        }
        if let Some(hooks) = self.hooks.get() {
            (hooks.after_unlock)();
        }
        self.changed();
    }

    /// Locks the vault, telling the UI why. Does nothing if it is locked.
    /// The `.env` files written only while it is unlocked go first
    /// ([`VaultHooks::before_lock`]).
    pub fn lock(&self, app: &AppHandle, reason: LockReason) {
        self.lock_ending_session(app, reason, reason.ends_session());
    }

    /// [`Self::lock`], ending the session if `end_session`: not when the
    /// caller ended it already. One line in the log either way.
    fn lock_ending_session(&self, app: &AppHandle, reason: LockReason, end_session: bool) {
        let unlocked = self.is_unlocked();
        if end_session {
            self.end_session(if unlocked {
                SessionEnd::Lock(reason)
            } else {
                SessionEnd::LockedAlready(reason)
            });
        }
        if unlocked && let Some(hooks) = self.hooks.get() {
            (hooks.before_lock)();
        }
        if self.lock_now() {
            if !end_session {
                log::info!("vault locked ({reason:?})");
            }
            let _ = app.emit(LOCKED_EVENT, reason);
        }
    }

    /// Drops the unlocked vault and clears a secret it copied. Returns
    /// whether it was unlocked.
    fn lock_now(&self) -> bool {
        let Some(vault) = lock(&self.unlocked).take() else {
            return false;
        };
        self.locks.fetch_add(1, Ordering::SeqCst);
        // What another computer changed meanwhile shows while it is locked.
        self.remember_projects(&vault);
        drop(vault);
        self.clear_copied_secret();
        true
    }

    /// Notes that the recovery key just made for `vault` is not yet confirmed
    /// as saved. Only the app sets this, when it makes a key; the page can
    /// only clear it ([`Self::recovery_key_saved`]). A note that can't be
    /// written is logged: the key is on the screen already.
    pub fn recovery_key_unsaved(&self, vault: &Vault) {
        if let Err(error) = self.note_unsaved(vault) {
            log::warn!("vault: the note of an unsaved recovery key was not written: {error}");
        }
    }

    fn note_unsaved(&self, vault: &Vault) -> sshkm_core::Result<()> {
        let key = vault.recovery_key_id().unwrap_or_default();
        self.write_unsaved(&format!("{}\n{key}", vault.vault_id()))
    }

    fn write_unsaved(&self, note: &str) -> sshkm_core::Result<()> {
        let path = self.data_dir.join(UNSAVED_RECOVERY_KEY);
        fsutil::atomic_write(&path, note.as_bytes(), 0o600)
    }

    /// `make`s `vault` a new recovery key, noted as not saved before there is
    /// one: the user's other devices get none without that. Nothing is made
    /// when the note can't be written. Cut short before the vault is under the
    /// new key, it leaves no reminder of the one before, unless there was one.
    /// Where it failed and the vault may be under the new key all the same, the
    /// note stays.
    pub fn making_recovery_key<T>(
        &self,
        vault: &mut Vault,
        make: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        let path = self.data_dir.join(UNSAVED_RECOVERY_KEY);
        let before = std::fs::read(&path).ok();
        let under_way = vault.recovery_under_way().map(str::to_owned);
        self.write_unsaved(&if self.is_recovery_key_unsaved(vault) {
            vault.vault_id().to_owned()
        } else {
            let key = vault.recovery_key_id().unwrap_or_default();
            format!("{}\n{ANOTHER_KEY}{key}", vault.vault_id())
        })?;
        let result = make(vault);
        if result.is_ok() {
            self.recovery_key_unsaved(vault);
        } else if vault
            .recovery_under_way()
            .is_none_or(|now| under_way.as_deref() == Some(now))
        {
            // As it was: it may be another vault's.
            let undone = match before {
                Some(note) => fsutil::atomic_write(&path, &note, 0o600).map_err(AppError::from),
                None => self.recovery_key_saved(),
            };
            if let Err(error) = undone {
                log::warn!("vault: the note of an unsaved recovery key stays: {error}");
            }
        }
        result
    }

    /// The user confirmed the recovery key made last as saved.
    pub fn recovery_key_saved(&self) -> AppResult<()> {
        let path = self.data_dir.join(UNSAVED_RECOVERY_KEY);
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(AppError::new(ErrorCode::Io, error.to_string()))
            }
            _ => Ok(()),
        }
    }

    /// The user typed `key` to open `vault`, so they have it saved. That says
    /// nothing of the vault's own where it isn't that one: the key before it
    /// opens a file that another computer saved late.
    pub fn recovery_key_typed(&self, vault: &Vault, key: &SecretString) {
        if vault.is_under(key)
            && self.is_recovery_key_unsaved(vault)
            && let Err(error) = self.recovery_key_saved()
        {
            log::warn!("vault: the note of an unsaved recovery key stays: {error}");
        }
    }

    /// Whether the unlocked vault's recovery key, made here, is not yet
    /// confirmed as saved; the UI then reminds the user. Quiet, and gives
    /// nothing of the key.
    pub fn has_unsaved_recovery_key(&self, app: &AppHandle) -> AppResult<bool> {
        self.access(app, false, |vault| {
            Ok(self.unsaved_recovery_key(vault).is_some())
        })
    }

    /// The recovery key not yet confirmed as saved, once `confirm` — the
    /// user's yes in a native dialog — allows it: a lock took a new key off
    /// the screen, and the user asks to see it again. It is read from the
    /// unlocked vault (it is its password), and nothing of it is kept while
    /// the vault is locked. `None`, without asking, when there is none. The
    /// vault is not held while the dialog is open.
    pub fn reveal_unsaved_recovery_key(
        &self,
        app: &AppHandle,
        confirm: impl FnOnce() -> AppResult<()>,
    ) -> AppResult<Option<SecretString>> {
        self.reveal_unsaved_recovery_key_then(confirm, || {
            let _ = app.emit(LOCKED_EVENT, LockReason::Changed);
        })
    }

    /// [`Self::reveal_unsaved_recovery_key`], calling `on_changed` as
    /// [`Self::access_then`] does.
    fn reveal_unsaved_recovery_key_then(
        &self,
        confirm: impl FnOnce() -> AppResult<()>,
        on_changed: impl Fn(),
    ) -> AppResult<Option<SecretString>> {
        let noted = self.access_then(
            false,
            |vault| Ok(self.unsaved_recovery_key(vault).is_some()),
            &on_changed,
        )?;
        if !noted {
            return Ok(None);
        }
        confirm()?;
        self.access_then(
            false,
            |vault| Ok(self.unsaved_recovery_key(vault)),
            &on_changed,
        )
    }

    /// The recovery key of the unlocked `vault`, while the one made here is
    /// not yet confirmed as saved. `None` for another vault, for another key
    /// than the note is of, or a password that isn't a recovery key (a KeePass
    /// file's own).
    fn unsaved_recovery_key(&self, vault: &Vault) -> Option<SecretString> {
        let noted = std::fs::read_to_string(self.data_dir.join(UNSAVED_RECOVERY_KEY)).ok()?;
        let mut lines = noted.lines();
        if lines.next()?.trim() != vault.vault_id() {
            return None;
        }
        let key = vault.recovery_key_id()?;
        let is_of = lines.next().is_none_or(|of| {
            of.strip_prefix(ANOTHER_KEY)
                .map_or(of == key, |before| before != key)
        });
        is_of
            .then(|| core_vault::canonical_recovery_key(&vault.share_secret()))
            .flatten()
    }

    /// Whether the recovery key `vault` is under was made here and isn't
    /// confirmed as saved yet: the user's other devices don't get it until
    /// then, or nothing the user wrote down would open theirs.
    pub fn is_recovery_key_unsaved(&self, vault: &Vault) -> bool {
        self.unsaved_recovery_key(vault).is_some()
    }

    /// Keeps the copy of the vault's projects without secrets that shows
    /// while it is locked ([`projects::save_copy`]). A copy that can't be
    /// written is logged: it only makes the locked view out of date.
    pub fn remember_projects(&self, vault: &Vault) {
        let path = self.data_dir.join(PROJECTS_COPY);
        if let Err(error) = projects::save_copy(&path, vault.vault_id(), &vault.projects()) {
            log::warn!("projects: the copy for a locked vault was not saved: {error}");
        }
    }

    /// The projects kept for the vault while it is locked; none for another
    /// vault, or with no vault.
    pub fn projects_copy(&self) -> Vec<Project> {
        let Some(vault_id) = core_vault::probe(&self.paths())
            .ok()
            .and_then(|files| files.vault_id)
        else {
            return Vec::new();
        };
        projects::load_copy(&self.data_dir.join(PROJECTS_COPY), &vault_id)
    }

    /// Records activity, postponing the auto-lock.
    pub fn touch(&self) {
        *lock(&self.last_activity) = Moment::now();
    }

    /// Runs `work` on the unlocked vault after picking up changes made
    /// elsewhere, counting as activity: for what the user asked for. Fails
    /// with `vault_locked` when it is locked.
    pub fn with<T>(
        &self,
        app: &AppHandle,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        self.access(app, true, work)
    }

    /// Like [`Self::with`], without counting as activity: for reads that
    /// happen without the user doing anything — the browser extension's
    /// lookups whenever a login field gets focus, the UI's refetches, a 2FA
    /// code refreshing — which must not keep the vault open.
    pub fn with_quietly<T>(
        &self,
        app: &AppHandle,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        self.access(app, false, work)
    }

    fn access<T>(
        &self,
        app: &AppHandle,
        activity: bool,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        self.access_then(activity, work, || {
            let _ = app.emit(LOCKED_EVENT, LockReason::Changed);
        })
    }

    /// [`Self::access`], calling `on_changed` instead of telling the UI when
    /// the vault locks because it changed in a way this copy can't follow.
    fn access_then<T>(
        &self,
        activity: bool,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
        on_changed: impl FnOnce(),
    ) -> AppResult<T> {
        let mut guard = lock(&self.unlocked);
        let vault = guard.as_mut().ok_or_else(locked)?;
        if let Err(error) = vault.refresh() {
            if error.code() == ErrorCode::WrongPassphrase {
                guard.take();
                drop(guard);
                self.end_session(SessionEnd::ChangedElsewhere);
                self.clear_copied_secret();
                self.lost();
                on_changed();
                return Err(locked());
            }
            return Err(error.into());
        }
        if activity {
            self.touch();
        }
        work(vault)
    }

    /// Like [`Self::with`], then writes the vault. On a conflict the change
    /// is dropped in favour of the version on disk (a copy of it is kept next
    /// to the backups, named in the error). What can't be saved doesn't stay
    /// in memory either: it would seem made, and go out with the next save.
    pub fn change<T>(
        &self,
        app: &AppHandle,
        backup_dir: &Path,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        self.change_then_save(app, work, |vault| vault.save(backup_dir))
    }

    /// Like [`Self::change`], without a backup of the previous file
    /// ([`Vault::save_without_backup`]): for a browser's new keys.
    pub fn change_without_backup<T>(
        &self,
        app: &AppHandle,
        backup_dir: &Path,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        self.change_then_save(app, work, |vault| vault.save_without_backup(backup_dir))
    }

    fn change_then_save<T>(
        &self,
        app: &AppHandle,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
        save: impl FnOnce(&mut Vault) -> sshkm_core::Result<()>,
    ) -> AppResult<T> {
        self.change_then_save_or(work, save, || {
            let _ = app.emit(LOCKED_EVENT, LockReason::Changed);
        })
    }

    /// [`Self::change_then_save`], calling `on_changed` as
    /// [`Self::access_then`] does.
    pub(crate) fn change_then_save_or<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
        save: impl FnOnce(&mut Vault) -> sshkm_core::Result<()>,
        on_changed: impl FnOnce(),
    ) -> AppResult<T> {
        self.access_then(
            true,
            |vault| {
                let before = vault.snapshot();
                let result = match work(vault) {
                    Ok(result) => result,
                    Err(error) => {
                        // What a change that failed halfway made in memory
                        // must not go out with the next save.
                        vault.restore(before);
                        return Err(error);
                    }
                };
                if let Err(error) = save(vault) {
                    // Reloading does nothing where the file stayed as it was.
                    vault.restore(before);
                    // Reload what is on disk, whatever happened to the write.
                    let _ = vault.refresh();
                    return Err(error.into());
                }
                self.remember_projects(vault);
                self.changed();
                if let Some(hook) = self.after_save.get() {
                    hook();
                }
                Ok(result)
            },
            on_changed,
        )
    }

    /// Runs `work` on the unlocked vault with a way to save it, without a
    /// backup and without telling [`Self::on_change`]'s hook (a save still
    /// tells [`Self::on_save`]'s): for keeping
    /// the managed `.env` files in step, which saves edits of files (the
    /// entry's history keeps what they replaced) and then writes files.
    /// What isn't saved, because `work` or the save failed, doesn't stay in
    /// memory. Counts as activity only when the user asked for it
    /// (`activity`).
    pub fn with_files<T>(
        &self,
        app: &AppHandle,
        backup_dir: &Path,
        activity: bool,
        work: impl FnOnce(&mut Vault, &dyn Fn(&mut Vault) -> AppResult<()>) -> AppResult<T>,
    ) -> AppResult<T> {
        self.access(app, activity, |vault| {
            self.files_then_save(vault, |vault| vault.save_without_backup(backup_dir), work)
        })
    }

    /// [`Self::with_files`] on the unlocked `vault`, writing it with `write`.
    fn files_then_save<T>(
        &self,
        vault: &mut Vault,
        write: impl Fn(&mut Vault) -> sshkm_core::Result<()>,
        work: impl FnOnce(&mut Vault, &dyn Fn(&mut Vault) -> AppResult<()>) -> AppResult<T>,
    ) -> AppResult<T> {
        // The vault as last saved; none once a failed save put it back.
        let saved = Cell::new(Some(vault.snapshot()));
        let result = {
            let save = |vault: &mut Vault| -> AppResult<()> {
                if let Err(error) = write(vault) {
                    if let Some(saved) = saved.take() {
                        vault.restore(saved);
                    }
                    // Reload what is on disk, whatever happened to the write.
                    let _ = vault.refresh();
                    return Err(error.into());
                }
                saved.set(Some(vault.snapshot()));
                self.remember_projects(vault);
                // An edit of a file taken into the vault is a change of the
                // vault's, as any save is: the user's devices are due.
                if let Some(hook) = self.after_save.get() {
                    hook();
                }
                Ok(())
            };
            work(vault, &save)
        };
        if result.is_err()
            && let Some(saved) = saved.take()
        {
            vault.restore(saved);
        }
        result
    }

    /// Copies `text` so that clipboard history and cloud clipboards skip it,
    /// and, if `clear` is set, clears it after the configured time unless
    /// something else was copied meanwhile. Returns the seconds until then.
    pub fn copy(self: &Arc<Self>, text: &SecretString, clear: bool) -> AppResult<Option<u32>> {
        let seconds = if clear {
            lock(&self.settings).clipboard_seconds
        } else {
            0
        };
        self.copy_for(text, clear, seconds)
    }

    /// Copies a recovery key like a password, and clears it after the
    /// configured time — or [`RECOVERY_KEY_SECONDS`] if the settings say
    /// never: it opens the vault and every copy of it.
    pub fn copy_recovery_key(self: &Arc<Self>, key: &SecretString) -> AppResult<Option<u32>> {
        let seconds = match lock(&self.settings).clipboard_seconds {
            0 => RECOVERY_KEY_SECONDS,
            seconds => seconds,
        };
        self.copy_for(key, true, seconds)
    }

    fn copy_for(
        self: &Arc<Self>,
        text: &SecretString,
        secret: bool,
        seconds: u32,
    ) -> AppResult<Option<u32>> {
        let digest: [u8; 32] = Sha256::digest(text.expose_secret().as_bytes()).into();
        let generation = {
            let mut state = lock(&self.clipboard);
            let clipboard = match &mut state.clipboard {
                Some(clipboard) => clipboard,
                slot @ None => {
                    slot.insert(arboard::Clipboard::new().map_err(|e| clipboard_error(&e))?)
                }
            };
            set_excluded(clipboard, text.expose_secret())?;
            state.generation += 1;
            state.secret = secret.then_some(digest);
            state.generation
        };
        if seconds == 0 {
            return Ok(None);
        }
        let runtime = Arc::clone(self);
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(seconds.into()));
            let mut state = lock(&runtime.clipboard);
            if state.generation == generation {
                clear_if_holding(&mut state, &digest);
            }
        });
        Ok(Some(seconds))
    }

    /// For quitting the app, however it quits: clears the clipboard if it
    /// still holds a secret copied from the vault, as a lock does. The
    /// pending clear goes with the app, and on macOS and Windows the
    /// clipboard would keep the secret.
    pub fn on_exit(&self) {
        self.clear_copied_secret();
    }

    /// Clears the clipboard if it still holds the secret copied last.
    /// Also drops the logins read from a browser for an import: whenever the
    /// open vault goes, they go with it.
    fn clear_copied_secret(&self) {
        crate::commands::browser_import::forget();
        let mut state = lock(&self.clipboard);
        if let Some(digest) = state.secret {
            clear_if_holding(&mut state, &digest);
        }
    }

    /// Starts the thread that locks the vault after inactivity or sleep, and
    /// keeps `app` to tell of unlocks.
    pub fn start_timer(self: &Arc<Self>, app: AppHandle) {
        let _ = self.app.set(app.clone());
        let runtime = Arc::clone(self);
        thread::spawn(move || {
            let mut last_tick = SystemTime::now();
            loop {
                thread::sleep(TICK);
                let now = SystemTime::now();
                // A clock set back is no sleep.
                let gap = now.duration_since(last_tick).unwrap_or_default();
                let slept = gap > SLEEP_GAP;
                last_tick = now;
                if slept {
                    runtime.end_session(SessionEnd::Slept(gap));
                }
                if let Some(reason) = runtime.lock_due(slept) {
                    // A sleep ended the session just now.
                    runtime.lock_ending_session(&app, reason, reason.ends_session() && !slept);
                }
            }
        });
    }

    /// Why the unlocked vault should lock now, if it should: after the
    /// computer `slept`, or after the configured time without activity.
    fn lock_due(&self, slept: bool) -> Option<LockReason> {
        self.lock_due_at(slept, Moment::now())
    }

    /// [`Self::lock_due`] at `now`. Time asleep counts as time without
    /// activity, whether or not the vault locks with sleep.
    fn lock_due_at(&self, slept: bool, now: Moment) -> Option<LockReason> {
        if !self.is_unlocked() {
            return None;
        }
        let settings = self.settings();
        if slept && settings.lock_on_sleep {
            return Some(LockReason::Sleep);
        }
        let minutes = settings.auto_lock_minutes?;
        let idle = lock(&self.last_activity).until(now);
        (idle >= Duration::from_secs(u64::from(minutes) * 60)).then_some(LockReason::Idle)
    }
}

/// A moment on both clocks. `Instant` stops while the computer sleeps on
/// macOS and Linux; the wall clock goes on.
#[derive(Debug, Clone, Copy)]
struct Moment {
    instant: Instant,
    wall: SystemTime,
}

impl Moment {
    fn now() -> Self {
        Self {
            instant: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// The time from this moment to `later`, counting time asleep: the
    /// longer of the two clocks' measures. A wall clock set back counts
    /// nothing, and the monotonic clock still does.
    fn until(self, later: Self) -> Duration {
        let awake = later.instant.saturating_duration_since(self.instant);
        let wall = later.wall.duration_since(self.wall).unwrap_or_default();
        awake.max(wall)
    }
}

/// Clears the clipboard if it holds the text with SHA-256 `digest`, and
/// forgets the secret either way.
fn clear_if_holding(state: &mut ClipboardState, digest: &[u8; 32]) {
    if state.secret.as_ref() == Some(digest) {
        state.secret = None;
    }
    if let Some(clipboard) = state.clipboard.as_mut() {
        let still_ours = clipboard
            .get_text()
            .is_ok_and(|current| Sha256::digest(current.as_bytes()).as_slice() == digest);
        if still_ours {
            let _ = clipboard.clear();
        }
    }
}

fn set_excluded(clipboard: &mut arboard::Clipboard, text: &str) -> AppResult<()> {
    let set = clipboard.set();
    #[cfg(target_os = "macos")]
    let set = {
        use arboard::SetExtApple;
        set.exclude_from_history()
    };
    #[cfg(windows)]
    let set = {
        use arboard::SetExtWindows;
        set.exclude_from_history()
            .exclude_from_cloud()
            .exclude_from_monitoring()
    };
    #[cfg(target_os = "linux")]
    let set = {
        use arboard::SetExtLinux;
        set.exclude_from_history()
    };
    set.text(text).map_err(|e| clipboard_error(&e))
}

fn clipboard_error(error: &arboard::Error) -> AppError {
    AppError::new(ErrorCode::Io, format!("clipboard: {error}"))
}

/// The database the settings name, before the app reads them; `None` for the
/// one in the app's data folder. An error when there are settings that can't
/// be read: they may name one.
pub fn database_in_settings(data_dir: &Path) -> std::io::Result<Option<PathBuf>> {
    match std::fs::read(data_dir.join(SETTINGS_FILE)) {
        Ok(bytes) => Ok(serde_json::from_slice::<VaultSettings>(&bytes)?.database),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn load_settings(path: &Path) -> VaultSettings {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Locks the vault on a thread of its own, for the window's and the tray's
/// events: a lock may first take the last edits of the `.env` files written
/// only while it is unlocked, which must not hold up the main thread.
pub fn lock_in_background(app: &AppHandle, reason: LockReason) {
    let app = app.clone();
    thread::spawn(move || {
        if let Some(state) = app.try_state::<Arc<crate::state::AppState>>() {
            state.vault.lock(&app, reason);
        }
    });
}

fn locked() -> AppError {
    AppError::new(ErrorCode::VaultLocked, "the vault is locked")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use sshkm_core::vault;

    use super::*;

    fn s(text: &str) -> SecretString {
        SecretString::from(text.to_owned())
    }

    /// A runtime whose data folder is `data` and whose vault is `database`.
    fn runtime(data: &Path, database: &Path) -> VaultRuntime {
        std::fs::create_dir_all(data).unwrap();
        let runtime = VaultRuntime::new(data.to_path_buf());
        runtime.set_database(database).unwrap();
        runtime
    }

    /// Runs `work` the way a command does, as user activity or quietly.
    fn run<T>(
        runtime: &VaultRuntime,
        activity: bool,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> T {
        runtime.access_then(activity, work, || {}).unwrap()
    }

    #[test]
    fn stepping_away_ends_the_session_and_idling_does_not() {
        for reason in [LockReason::Idle, LockReason::Minimize] {
            assert!(!reason.ends_session(), "{reason:?}");
        }
        for reason in [
            LockReason::Manual,
            LockReason::Sleep,
            LockReason::ScreenLock,
            LockReason::Changed,
        ] {
            assert!(reason.ends_session(), "{reason:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let before = runtime.session();
        runtime
            .set_database(&dir.path().join("other.kdbx"))
            .unwrap();
        assert_ne!(runtime.session(), before, "another vault, another session");
    }

    #[test]
    fn a_session_end_says_why_and_nothing_else() {
        assert_eq!(
            SessionEnd::Lock(LockReason::ScreenLock).to_string(),
            "the vault locked (ScreenLock)"
        );
        assert_eq!(
            SessionEnd::LockedAlready(LockReason::Manual).to_string(),
            "Manual, with the vault locked already"
        );
        assert_eq!(SessionEnd::ScreenLock.to_string(), "the screen locked");
        assert_eq!(
            SessionEnd::Slept(Duration::from_secs(75)).to_string(),
            "no timer tick for 75 s, so the computer slept"
        );
        assert_eq!(
            SessionEnd::DatabaseSwitch.to_string(),
            "another database file"
        );
        assert_eq!(
            SessionEnd::ChangedElsewhere.to_string(),
            "the vault changed elsewhere"
        );
    }

    #[test]
    fn every_lock_counts_and_nothing_else_does() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (vault, _) = Vault::create(&runtime.paths(), &s("master")).unwrap();
        let before = runtime.locks();
        assert!(!runtime.lock_now());
        runtime.end_session(SessionEnd::DatabaseSwitch);
        assert_eq!(runtime.locks(), before);
        runtime.set_unlocked(vault);
        assert!(runtime.lock_now());
        assert_eq!(runtime.locks(), before + 1);
    }

    #[test]
    fn quiet_reads_never_postpone_the_idle_lock() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (vault, _) = Vault::create(&runtime.paths(), &s("master")).unwrap();
        runtime.set_unlocked(vault);
        assert_eq!(runtime.lock_due(false), None);
        let Some(long_ago) = ago(Duration::from_secs(6 * 60), Duration::from_secs(6 * 60)) else {
            return;
        };
        *lock(&runtime.last_activity) = long_ago;

        // An entry with a 2FA code stays open: the list, the entry and the
        // code are fetched again and again without the user doing anything.
        for _ in 0..20 {
            run(&runtime, false, |vault| Ok(vault.entries().len()));
        }
        assert_eq!(runtime.lock_due(false), Some(LockReason::Idle));

        // Something the user did counts.
        run(&runtime, true, |_| Ok(()));
        assert_eq!(runtime.lock_due(false), None);
        assert_eq!(runtime.lock_due(true), Some(LockReason::Sleep));
        assert!(runtime.lock_now());
        assert_eq!(runtime.lock_due(true), None);
    }

    /// A moment `awake` ago on the monotonic clock and `wall` ago on the
    /// wall clock; `None` if the monotonic clock doesn't go back that far.
    fn ago(awake: Duration, wall: Duration) -> Option<Moment> {
        let now = Moment::now();
        Some(Moment {
            instant: now.instant.checked_sub(awake)?,
            wall: now.wall.checked_sub(wall)?,
        })
    }

    #[test]
    fn time_asleep_counts_as_time_without_activity() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let mut settings = runtime.settings();
        settings.lock_on_sleep = false;
        settings.auto_lock_minutes = Some(5);
        runtime.set_settings(settings).unwrap();
        let (vault, _) = Vault::create(&runtime.paths(), &s("master")).unwrap();
        runtime.set_unlocked(vault);

        // Active a minute before the lid closed, then asleep for ten: the
        // monotonic clock saw one minute, the wall clock eleven.
        let Some(before_sleep) = ago(Duration::from_secs(60), Duration::from_secs(11 * 60)) else {
            return;
        };
        *lock(&runtime.last_activity) = before_sleep;
        assert_eq!(runtime.lock_due(true), Some(LockReason::Idle));

        // A minute awake and not asleep is no reason to lock, and a wall
        // clock set back doesn't count against the monotonic one.
        let now = Moment::now();
        let Some(instant) = now.instant.checked_sub(Duration::from_secs(60)) else {
            return;
        };
        *lock(&runtime.last_activity) = Moment {
            instant,
            wall: now.wall + Duration::from_secs(3600),
        };
        assert_eq!(runtime.lock_due_at(false, now), None);
        let Some(instant) = now.instant.checked_sub(Duration::from_secs(6 * 60)) else {
            return;
        };
        lock(&runtime.last_activity).instant = instant;
        assert_eq!(runtime.lock_due_at(false, now), Some(LockReason::Idle));
    }

    /// Two device unlocks that shared one system dialog: the first vault is
    /// put in, the second is dropped, and the unlock is announced once.
    #[test]
    fn a_second_device_unlock_of_an_open_vault_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (vault, _) = Vault::create(&rt.paths(), &s("master")).unwrap();
        let unlocks = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&unlocks);
        rt.on_change(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        rt.set_unlocked_by_device(vault);
        assert!(rt.is_unlocked());
        assert_eq!(unlocks.load(Ordering::SeqCst), 1);
        rt.set_unlocked_by_device(Vault::unlock(&rt.paths(), &s("master")).unwrap());
        assert_eq!(unlocks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_recovery_key_not_yet_saved_comes_back_after_a_lock_and_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (vault, recovery) = Vault::create(&rt.paths(), &s("master")).unwrap();
        assert!(rt.unsaved_recovery_key(&vault).is_none());
        rt.recovery_key_unsaved(&vault);
        rt.set_unlocked(vault);

        // Locked, the app keeps nothing of it.
        assert!(rt.lock_now());
        assert!(run_locked(&rt).is_err());
        assert!(
            rt.reveal_unsaved_recovery_key_then(|| Ok(()), || {})
                .is_err()
        );
        rt.set_unlocked(Vault::unlock(&rt.paths(), &s("master")).unwrap());

        // Unlocked again, it is shown only after the user's yes in the
        // native dialog; a no keeps the note, so the reminder stays.
        let no = rt.reveal_unsaved_recovery_key_then(
            || Err(AppError::new(ErrorCode::Cancelled, "not approved")),
            || {},
        );
        assert!(matches!(no, Err(e) if e.code() == ErrorCode::Cancelled));
        assert!(run(&rt, false, |vault| Ok(rt.unsaved_recovery_key(vault))).is_some());
        let asked = Cell::new(0);
        let yes = rt
            .reveal_unsaved_recovery_key_then(
                || {
                    asked.set(asked.get() + 1);
                    Ok(())
                },
                || {},
            )
            .unwrap()
            .unwrap();
        assert_eq!(yes.expose_secret(), recovery.expose_secret());
        assert_eq!(asked.get(), 1);

        // Once saved, it is never handed out again, and nobody is asked.
        rt.recovery_key_saved().unwrap();
        rt.recovery_key_saved().unwrap();
        let none = rt
            .reveal_unsaved_recovery_key_then(|| panic!("asked about a key that is saved"), || {});
        assert!(none.unwrap().is_none());
    }

    #[test]
    fn a_noted_recovery_key_is_only_shown_for_its_own_vault() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (first, _) = Vault::create(&rt.paths(), &s("master")).unwrap();
        rt.recovery_key_unsaved(&first);
        let other = VaultPaths::new(dir.path().join("other.kdbx"));
        let (second, _) = Vault::create(&other, &s("master")).unwrap();
        assert!(rt.unsaved_recovery_key(&second).is_none());
        assert!(rt.unsaved_recovery_key(&first).is_some());
    }

    /// What a command gets while the vault is locked.
    fn run_locked(runtime: &VaultRuntime) -> AppResult<()> {
        runtime.access_then(false, |_| Ok(()), || {})
    }

    #[test]
    fn quitting_clears_a_copied_secret_the_clipboard_still_holds() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        lock(&runtime.clipboard).secret = Some(Sha256::digest(b"hunter2").into());
        runtime.on_exit();
        assert_eq!(lock(&runtime.clipboard).secret, None);
    }

    #[test]
    fn a_change_that_fails_halfway_leaves_nothing_behind() {
        use sshkm_core::vault::projects::{ProjectColor, ProjectInput, ProjectMember};
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (vault, _) = Vault::create(&rt.paths(), &s("master")).unwrap();
        rt.set_unlocked(vault);
        let backups = dir.path().join("backups");
        let input = ProjectInput {
            name: "Shop".into(),
            color: ProjectColor::Blue,
        };
        // The project is made, then a member it can't take fails the change.
        let failed = rt.change_then_save_or(
            |vault| {
                let id = vault.add_project(&input)?;
                let gone = ProjectMember::Login {
                    id: "6f1c2d3e-0000-4000-8000-0000000000aa".into(),
                };
                vault.set_project_member(&id, &gone, true)?;
                Ok(())
            },
            |vault| vault.save(&backups),
            || {},
        );
        assert!(failed.is_err());
        assert_eq!(run(&rt, false, |vault| Ok(vault.projects().len())), 0);
        // The next change doesn't save it either, and trying again works.
        rt.change_then_save_or(
            |vault| Ok(vault.add_project(&input)?),
            |vault| vault.save(&backups),
            || {},
        )
        .unwrap();
        let reopened = Vault::unlock(&rt.paths(), &s("master")).unwrap();
        assert_eq!(reopened.projects().len(), 1);
    }

    #[test]
    fn a_new_recovery_key_is_noted_as_unsaved_before_it_is_made() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (mut vault, _) = Vault::create(&rt.paths(), &s("master")).unwrap();
        rt.recovery_key_saved().unwrap();
        // One that fails leaves no reminder.
        let wrong: AppResult<()> = rt.making_recovery_key(&mut vault, |_| {
            assert!(rt.data_dir().join(UNSAVED_RECOVERY_KEY).exists());
            Err(AppError::new(ErrorCode::WrongPassphrase, "wrong"))
        });
        assert_eq!(wrong.unwrap_err().code(), ErrorCode::WrongPassphrase);
        assert!(!rt.is_recovery_key_unsaved(&vault));
        rt.making_recovery_key(&mut vault, |_| Ok(())).unwrap();
        assert!(rt.is_recovery_key_unsaved(&vault));
        // Nor does it take the one of a key made before.
        let _: AppResult<()> = rt.making_recovery_key(&mut vault, |_| {
            Err(AppError::new(ErrorCode::WrongPassphrase, "wrong"))
        });
        assert!(rt.is_recovery_key_unsaved(&vault));
        // Nor that of another vault's.
        let elsewhere = VaultPaths::new(dir.path().join("elsewhere.kdbx"));
        let (mut other, _) = Vault::create(&elsewhere, &s("master")).unwrap();
        let _: AppResult<()> = rt.making_recovery_key(&mut other, |_| {
            Err(AppError::new(ErrorCode::WrongPassphrase, "wrong"))
        });
        assert!(rt.is_recovery_key_unsaved(&vault));
        // Without the note nothing is made.
        rt.recovery_key_saved().unwrap();
        std::fs::create_dir(rt.data_dir().join(UNSAVED_RECOVERY_KEY)).unwrap();
        let made: AppResult<()> = rt.making_recovery_key(&mut vault, |_| panic!("made"));
        assert!(made.is_err());
    }

    /// A drive may say no to a write it made: the vault is under a key then that
    /// nobody saw, though making it failed.
    #[test]
    fn a_reminder_stays_where_the_new_key_may_be_in_use_though_it_failed() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let paths = rt.paths();
        let backups = dir.path().join("backups");
        let (mut vault, old) = Vault::create(&paths, &s("master")).unwrap();
        // The slots of a change under way: the one there was, and the next.
        let made = VaultPaths::new(dir.path().join("made.kdbx"));
        std::fs::copy(&paths.database, &made.database).unwrap();
        std::fs::copy(&paths.keys, &made.keys).unwrap();
        let kept = core_vault::KeptCopies {
            backup_dir: &backups,
            data_dir: None,
            synced_folder: true,
        };
        Vault::unlock(&made, &s("master"))
            .unwrap()
            .new_recovery_key_with(&s("master"), kept, core_vault::RecoveryMaking::default())
            .unwrap();
        let read = |path: &Path| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let mut under_way = read(&paths.keys);
        let next = read(&made.keys)["slots"][0].clone();
        under_way["slots"].as_array_mut().unwrap().push(next);

        let failed: AppResult<()> = rt.making_recovery_key(&mut vault, |vault| {
            std::fs::write(&paths.keys, serde_json::to_vec(&under_way).unwrap()).unwrap();
            vault.refresh()?;
            Err(AppError::new(ErrorCode::Io, "the drive said no"))
        });
        assert!(failed.is_err());
        assert!(!rt.is_recovery_key_unsaved(&vault), "that one is saved");
        // One that changes nothing leaves the note there was, be it another
        // vault's.
        let note = rt.data_dir().join(UNSAVED_RECOVERY_KEY);
        let of_this = std::fs::read(&note).unwrap();
        std::fs::write(&note, "another").unwrap();
        let _: AppResult<()> = rt.making_recovery_key(&mut vault, |_| {
            Err(AppError::new(ErrorCode::WrongPassphrase, "wrong"))
        });
        assert_eq!(std::fs::read(&note).unwrap(), b"another");
        std::fs::write(&note, of_this).unwrap();
        std::fs::copy(&made.database, &paths.database).unwrap();
        let vault = Vault::unlock(&paths, &s("master")).unwrap();
        assert!(!vault.is_under(&old));
        assert!(rt.is_recovery_key_unsaved(&vault));
    }

    /// The app may end while it makes one. The reminder is then of the key the
    /// vault is under, never of one the user has long saved.
    #[test]
    fn a_reminder_is_of_the_key_that_isnt_saved() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let backups = dir.path().join("backups");
        let (mut vault, _) = Vault::create(&rt.paths(), &s("master")).unwrap();
        let renew = |vault: &mut Vault| vault.new_recovery_key(&s("master"), &backups).unwrap();
        let ends = |vault: &mut Vault, made: bool| {
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _: AppResult<()> = rt.making_recovery_key(vault, |vault| {
                    if made {
                        renew(vault);
                    }
                    panic!("the app ends")
                });
            }));
            assert!(ended.is_err());
        };
        let shown = |vault: &Vault| {
            let key = rt.unsaved_recovery_key(vault)?;
            assert!(vault.is_under(&key));
            Some(())
        };
        ends(&mut vault, false);
        assert!(shown(&vault).is_none(), "of the key before");
        ends(&mut vault, true);
        assert!(shown(&vault).is_some());
        // That one stays unsaved when the next isn't made.
        ends(&mut vault, false);
        assert!(shown(&vault).is_some());

        // Older files came back: it is of the other key still.
        let before = std::fs::read(&rt.paths().database).unwrap();
        let slots = std::fs::read(&rt.paths().keys).unwrap();
        rt.making_recovery_key(&mut vault, |vault| {
            renew(vault);
            Ok(())
        })
        .unwrap();
        assert!(shown(&vault).is_some());
        std::fs::write(&rt.paths().database, before).unwrap();
        std::fs::write(&rt.paths().keys, slots).unwrap();
        let older = Vault::unlock(&rt.paths(), &s("master")).unwrap();
        assert!(shown(&older).is_none());
        // Typing a key the vault isn't under, or the one before, saves nothing.
        rt.recovery_key_typed(&older, &vault.share_secret());
        rt.recovery_key_typed(&older, &older.share_secret());
        rt.recovery_key_typed(&vault, &older.share_secret());
        assert!(shown(&vault).is_some());
        rt.recovery_key_typed(&vault, &vault.share_secret());
        assert!(shown(&vault).is_none());
        // One an older version of the app wrote names no key.
        std::fs::write(rt.data_dir().join(UNSAVED_RECOVERY_KEY), older.vault_id()).unwrap();
        assert!(shown(&older).is_some() && shown(&vault).is_some());
    }

    #[test]
    fn a_change_that_cannot_be_saved_leaves_nothing_behind() {
        use sshkm_core::vault::projects::{ProjectColor, ProjectInput};
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime(&dir.path().join("data"), &dir.path().join("vault.kdbx"));
        let (vault, _) = Vault::create(&rt.paths(), &s("master")).unwrap();
        rt.set_unlocked(vault);
        let input = ProjectInput {
            name: "Shop".into(),
            color: ProjectColor::Blue,
        };
        let saves = Arc::new(AtomicU64::new(0));
        let heard = Arc::clone(&saves);
        rt.on_save(move || {
            heard.fetch_add(1, Ordering::SeqCst);
        });
        let backups = dir.path().join("backups");
        let projects = || run(&rt, false, |vault| Ok(vault.projects().len()));
        // The disk is full, say: the file stays as it was.
        let full = || Err(sshkm_core::Error::NotFound("space".into()));
        let failed =
            rt.change_then_save_or(|vault| Ok(vault.add_project(&input)?), |_| full(), || {});
        assert!(failed.is_err());
        assert_eq!(projects(), 0);
        // Nor does an edit of a managed file, nor one whose round failed.
        let failed = rt.access_then(
            false,
            |vault| {
                rt.files_then_save(
                    vault,
                    |_| full(),
                    |vault, save| {
                        vault.add_project(&input)?;
                        save(vault)
                    },
                )
            },
            || {},
        );
        assert!(failed.is_err());
        assert_eq!(projects(), 0);
        let failed: AppResult<()> = rt.access_then(
            false,
            |vault| {
                rt.files_then_save(
                    vault,
                    |vault| vault.save(&backups),
                    |vault, _| {
                        vault.add_project(&input)?;
                        Err(AppError::new(ErrorCode::Io, "no such folder"))
                    },
                )
            },
            || {},
        );
        assert!(failed.is_err());
        assert_eq!(projects(), 0);
        assert_eq!(saves.load(Ordering::SeqCst), 0);
        // The next save writes its own change only, also where the round
        // fails after it.
        let failed: AppResult<()> = rt.access_then(
            false,
            |vault| {
                rt.files_then_save(
                    vault,
                    |vault| vault.save(&backups),
                    |vault, save| {
                        vault.add_project(&input)?;
                        save(vault)?;
                        vault.add_project(&ProjectInput {
                            name: "Lab".into(),
                            color: ProjectColor::Blue,
                        })?;
                        Err(AppError::new(ErrorCode::Io, "no such folder"))
                    },
                )
            },
            || {},
        );
        assert!(failed.is_err());
        assert_eq!(projects(), 1);
        assert_eq!(saves.load(Ordering::SeqCst), 1);
        let reopened = Vault::unlock(&rt.paths(), &s("master")).unwrap();
        assert_eq!(reopened.projects().len(), 1);
    }

    #[test]
    fn two_computers_on_one_synced_vault_keep_each_others_key_slots() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("Dropbox/vault.kdbx");
        std::fs::create_dir_all(shared.parent().unwrap()).unwrap();
        let laptop = runtime(&dir.path().join("laptop"), &shared);
        let desktop = runtime(&dir.path().join("desktop"), &shared);
        let (vault, _) = Vault::create(&laptop.paths(), &s("old")).unwrap();
        laptop.set_unlocked(vault);
        desktop.set_unlocked(Vault::unlock(&desktop.paths(), &s("old")).unwrap());

        // The laptop turns on device unlock and changes the master password.
        let laptop_slot = run(&laptop, true, |vault| {
            let key = vault.enable_device_unlock()?;
            vault.change_master_password(&s("old"), &s("new"))?;
            Ok(key.slot_id)
        });
        // The desktop, opened before that, turns device unlock on as well:
        // the old password must not come back, nor the laptop's slot go.
        let desktop_slot = run(&desktop, true, |vault| {
            Ok(vault.enable_device_unlock()?.slot_id)
        });
        let files = vault::probe(&laptop.paths()).unwrap();
        assert_eq!(files.device_slots, [laptop_slot, desktop_slot.clone()]);
        assert!(Vault::unlock(&laptop.paths(), &s("old")).is_err());
        assert!(Vault::unlock(&laptop.paths(), &s("new")).is_ok());

        // And the laptop sees the desktop's slot without reopening.
        let slots = run(&laptop, false, |vault| Ok(vault.device_slots()));
        assert!(slots.contains(&desktop_slot));
    }

    #[test]
    fn weakening_changes_are_recognised() {
        let current = VaultSettings::default();
        assert_eq!(current.weakened_by(&current), []);
        let stronger = VaultSettings {
            auto_lock_minutes: Some(1),
            clipboard_seconds: 10,
            lock_on_minimize: true,
            ..VaultSettings::default()
        };
        assert_eq!(current.weakened_by(&stronger), []);
        assert_eq!(
            stronger.weakened_by(&current),
            [
                Weakening::AutoLock {
                    old: 1,
                    new: Some(5)
                },
                Weakening::Clipboard { old: 10, new: 30 },
                Weakening::LockOnMinimize,
            ]
        );
        let off = VaultSettings {
            auto_lock_minutes: None,
            clipboard_seconds: 0,
            lock_on_sleep: false,
            lock_on_screen_lock: false,
            unlock_keys_on_open: true,
            ..VaultSettings::default()
        };
        assert_eq!(
            current.weakened_by(&off),
            [
                Weakening::AutoLock { old: 5, new: None },
                Weakening::Clipboard { old: 30, new: 0 },
                Weakening::LockOnSleep,
                Weakening::LockOnScreenLock,
            ]
        );
        // Turning protection back on needs no confirmation.
        assert_eq!(off.weakened_by(&current), []);
    }

    #[test]
    fn settings_default_and_survive_a_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = VaultRuntime::new(dir.path().to_path_buf());
        assert_eq!(runtime.settings(), VaultSettings::default());
        assert_eq!(runtime.paths().database, dir.path().join("vault.kdbx"));

        let changed = VaultSettings {
            database: Some(dir.path().join("sync/passwords.kdbx")),
            auto_lock_minutes: None,
            ..VaultSettings::default()
        };
        runtime.set_settings(changed.clone()).unwrap();
        let again = VaultRuntime::new(dir.path().to_path_buf());
        assert_eq!(again.settings(), changed);
        assert_eq!(again.paths().keys, dir.path().join("sync/passwords.keys"));
    }

    #[test]
    fn zero_minute_auto_lock_is_refused_and_missing_fields_default() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = VaultRuntime::new(dir.path().to_path_buf());
        let bad = VaultSettings {
            auto_lock_minutes: Some(0),
            ..VaultSettings::default()
        };
        assert!(runtime.set_settings(bad).is_err());
        std::fs::write(dir.path().join(SETTINGS_FILE), r#"{"clipboardSeconds":90}"#).unwrap();
        let loaded = VaultRuntime::new(dir.path().to_path_buf()).settings();
        assert_eq!(loaded.clipboard_seconds, 90);
        assert!(loaded.lock_on_sleep);
    }
}
