//! "Start over on this computer": its vault goes, with its backups, the sync
//! history and the chats, and it gets a new device key, so that "Add device"
//! gives it the vault again as to any new computer.
//!
//! What stays: `~/.ssh`, the backups of `~/.ssh/config`, `known_hosts` and the
//! system hosts file, the app's settings, and a vault in a folder the user
//! chose, which the app only stops using.
//!
//! It is done in two parts, so that a crash or a power cut leaves either the
//! vault as it was or a start over that ends by itself:
//!
//! 1. While the app runs, once the user said yes in a system dialog
//!    ([`Nearby::start_over`]): a note of it in [`NOTE_FILE`], then the vault
//!    goes in one step ([`take_vault`]): its file gets another name, or the
//!    settings stop naming the one in the user's folder. Before that step
//!    nothing is lost. After it the app restarts.
//! 2. As the app starts, before anything reads those files ([`finish`]): the
//!    rest moves to [`GOING_FOLDER`], and that is deleted. What can't be is
//!    tried again at every start. Once this computer has had a vault again
//!    ([`vault_since`]), only that folder and what is noted of the old
//!    vault's backups are, whatever became of that vault: every other name
//!    may be its own.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use sshkm_core::config::SshConfig;
use sshkm_core::fsutil;
use sshkm_core::p2p::conversation::start_over::{self, Elsewhere};
use sshkm_core::vault::sync::{OnlyHere, OnlyHereKind};
use sshkm_core::vault::{self, VaultPaths};
use tauri::Emitter;
use time::OffsetDateTime;

use super::chat::prompt::Prompt;
use super::{Busy, KEY_ACCOUNT, KEY_SERVICE, Nearby, SETTINGS_FILE, Settings, store_error};
use crate::confirm::{self, Localized};
use crate::device_unlock::{self, DeviceLink};
use crate::error::{AppError, AppResult};
use crate::vault::{LOCKED_EVENT, LockReason, VaultRuntime};

/// What starting over here did and has left to do.
const NOTE_FILE: &str = "start-over.json";
/// The vault's file once it is to go. Nothing else has this name, so a vault
/// made since is never taken for the old one.
const GOING_FILE: &str = "vault.kdbx.deleting";
/// What is to go, out of the way of a vault this computer may get next.
/// Deleted at every start, whatever else is there.
const GOING_FOLDER: &str = "start-over.deleting";
/// The app's own files that say something of the vault that goes. The copy of
/// the projects, whose recovery key isn't saved yet, and what the `.env`
/// files held when they last agreed with it.
const VAULTS_FILES: [&str; 3] = ["projects.json", "recovery-key-unsaved", "env-files.json"];
/// The same, folders: what syncs left, and the chats.
const VAULTS_FOLDERS: [&str; 2] = ["sync", super::chat::FOLDER];
/// How many of a list a dialog names.
const MAX_SHOWN: usize = 200;

/// What starting over on this computer would take away and leave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct StartOverPreview {
    /// What of the vault none of the user's other devices has as it is here.
    /// Empty for a vault that stays.
    pub only_here: Vec<OnlyHere>,
    /// The devices that have the rest, by the last syncs with them.
    pub elsewhere: Vec<Elsewhere>,
    /// The vault's file, when it is in a folder the user chose: it stays.
    pub kept: Option<PathBuf>,
}

/// What starting over did here, for the user to read while this computer has
/// no vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct StartedOver {
    /// It ended as the app started this time, and the page asks for the first
    /// time since.
    pub just_now: bool,
    /// The hosts here that none of the user's other devices had like this at
    /// the last sync.
    pub changed_hosts: Vec<String>,
    /// Where the vault is that the app stopped using.
    pub kept: Option<PathBuf>,
    /// The new name of another vault that was in the app's folder.
    pub set_aside: Option<PathBuf>,
    /// The user has other devices, which still list this computer.
    pub other_devices: bool,
    /// What couldn't be deleted.
    pub left: Vec<PathBuf>,
}

/// Held from reading [`NOTE_FILE`] to writing it, once the app runs: the
/// vault opening and a new device key may both change it at the same moment.
static NOTE: Mutex<()> = Mutex::new(());

fn hold_note() -> MutexGuard<'static, ()> {
    NOTE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`NOTE_FILE`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[allow(clippy::struct_excessive_bools, reason = "independent facts")]
struct Note {
    /// The vault went, and [`finish`] has begun with the rest: a vault in the
    /// app's folder is another one since.
    begun: bool,
    /// This computer has had a vault since: the app's files are that one's,
    /// also while it isn't there (being restored, on a drive that is out).
    since: bool,
    /// Everything that was to go is gone.
    done: bool,
    /// The user has read what it did.
    read: bool,
    /// This computer's device key still is the old one.
    old_key: bool,
    /// The vault's file, as the settings named it before.
    used: Option<PathBuf>,
    /// Where the vault's file is, for one that stays.
    kept: Option<PathBuf>,
    /// The new name of the database that was in the app's folder, for one
    /// that isn't to be deleted.
    renamed: Option<PathBuf>,
    changed_hosts: Vec<String>,
    other_devices: bool,
    left: Vec<PathBuf>,
    /// Device unlock's links whose key is still in the credential store.
    unlock: Vec<DeviceLink>,
}

impl Note {
    fn load(data_dir: &Path) -> Option<Self> {
        let bytes = std::fs::read(data_dir.join(NOTE_FILE)).ok()?;
        serde_json::from_slice(&bytes)
            .inspect_err(|error| log::warn!("start over: its note can't be read: {error}"))
            .ok()
    }

    fn save(&self, data_dir: &Path) -> AppResult<()> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|error| AppError::new(sshkm_core::ErrorCode::Io, error.to_string()))?;
        fsutil::atomic_write(&data_dir.join(NOTE_FILE), &json, 0o600)?;
        Ok(())
    }

    fn save_or_warn(&self, data_dir: &Path) {
        if let Err(error) = self.save(data_dir) {
            log::warn!("start over: its note isn't written: {error}");
        }
    }

    /// Notes the device unlock there is, for its key to be deleted.
    fn keep_unlock(&mut self, data_dir: &Path) {
        if let Some(link) = device_unlock::load_link(data_dir)
            && !self.unlock.contains(&link)
        {
            self.unlock.push(link);
        }
    }

    /// Whether it was cut short before the vault went: the one the app has is
    /// the one it had, `used` being what its settings name now.
    fn never_went(&self, used: Option<&Path>, data_dir: &Path) -> bool {
        !self.begun
            && !self.since
            && self.used.as_deref() == used
            && !is_there(&data_dir.join(GOING_FILE))
            && (used.is_some() || self.renamed.as_deref().is_none_or(|aside| !is_there(aside)))
    }

    fn remove(data_dir: &Path) {
        if let Err(error) = remove_file(&data_dir.join(NOTE_FILE)) {
            log::warn!("start over: its note stays: {error}");
        }
    }
}

/// Deletes a file; one that isn't there is fine.
fn remove_file(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// `path` with links followed, if it is there.
fn real_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Whether anything is at `path`, a link that leads nowhere included.
fn is_there(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The files of a vault that isn't to go.
struct Files(Vec<PathBuf>);

impl Files {
    fn of(paths: &VaultPaths) -> Self {
        Self(vec![real_path(&paths.database), real_path(&paths.keys)])
    }

    /// Whether `path` is one of them, or a folder with one in it.
    fn are_in(&self, path: &Path) -> bool {
        let path = real_path(path);
        self.0.iter().any(|file| file.starts_with(&path))
    }
}

/// Names `<stem>-<date>` for a vault set aside in `folder`, none of them
/// taken.
fn aside_in(folder: &Path, today: time::Date) -> VaultPaths {
    let mut n = 1;
    loop {
        let name = match n {
            1 => format!("vault-{today}.kdbx"),
            n => format!("vault-{today}-{n}.kdbx"),
        };
        let paths = VaultPaths::new(folder.join(name));
        if !is_there(&paths.database) && !is_there(&paths.keys) {
            return paths;
        }
        n += 1;
    }
}

/// Gives the vault at `from` the names of `to`, its key slots first: until
/// the database has its new name, the vault is still at `from`
/// ([`put_back`]).
fn set_aside(from: &VaultPaths, to: &VaultPaths) -> std::io::Result<()> {
    if is_there(&from.keys) {
        fsutil::rename(&from.keys, &to.keys)?;
    }
    fsutil::rename(&from.database, &to.database)
}

/// Undoes [`set_aside`], as far as it came: never over another file.
fn put_back(from: &VaultPaths, to: &VaultPaths) {
    for (was, is) in [(&from.keys, &to.keys), (&from.database, &to.database)] {
        if is_there(is)
            && !is_there(was)
            && let Err(error) = fsutil::rename(is, was)
        {
            log::warn!("start over: {} stays: {error}", is.display());
        }
    }
}

/// Whether `database` is the app's own file `default` under another name:
/// other letters' case, a drive's or folder's second name. Not through a link
/// to the file itself, which is the user's.
fn is_own(database: &Path, default: &Path) -> bool {
    database == default
        || (!database.is_symlink()
            && !default.is_symlink()
            && real_path(database) == real_path(default))
}

/// Where the vault at `database` is, when that is the user's choice and it
/// stays: in a folder of theirs, or one the app's folder only links to.
fn stays_at(database: &Path, default: &Path) -> Option<PathBuf> {
    if is_own(database, default) {
        default.is_symlink().then(|| real_path(default))
    } else {
        Some(database.to_path_buf())
    }
}

/// Takes the vault away from the app in one step, with `note` written
/// before: after an error the vault is as it was, and so is the note of an
/// earlier start over. The app then starts without a vault, and [`finish`]
/// does the rest. `told` is what the user was told of a vault that stays
/// ([`stays_at`]): if that isn't so any more, nothing happens.
///
/// - A vault in the app's folder gets a name nothing else uses.
/// - One the settings name stays where it is; they stop naming it. Another in
///   the app's folder, which the app would take for this computer's then,
///   gets a name with the date first.
/// - One in the app's folder that is only a link to elsewhere counts as the
///   user's choice too: the link and the key slots by it get such a name.
fn take_vault(
    runtime: &VaultRuntime,
    data_dir: &Path,
    told: Option<&Path>,
    note: &mut Note,
) -> AppResult<()> {
    let _note = hold_note();
    let default = runtime.default_paths();
    if stays_at(&runtime.paths().database, &default.database).as_deref() != told {
        return Err(AppError::new(
            sshkm_core::ErrorCode::Conflict,
            "the vault is in another place now",
        ));
    }
    if let Some(used) = runtime.settings().database
        && is_own(&used, &default.database)
    {
        runtime.set_database(&default.database)?;
    }
    note.used = runtime.settings().database;
    let linked = note.used.is_none() && default.database.is_symlink();
    let aside = ((note.used.is_some() || linked) && is_there(&default.database))
        .then(|| aside_in(data_dir, OffsetDateTime::now_utc().date()));
    note.renamed = aside.as_ref().map(|paths| paths.database.clone());
    // The settings may name a link to the file in the app's folder, too: then
    // the vault is where that file goes.
    let moves = note.used.as_ref().is_none_or(|used| {
        !default.database.is_symlink() && real_path(used) == real_path(&default.database)
    });
    note.kept = if moves && aside.is_some() {
        note.renamed.clone()
    } else {
        note.used.clone()
    };
    let earlier = Note::load(data_dir);
    if let Some(earlier) = &earlier {
        note.left.clone_from(&earlier.left);
        note.unlock.clone_from(&earlier.unlock);
    }
    let taken = note.save(data_dir).and_then(|()| {
        if let Some(aside) = &aside {
            set_aside(&default, aside)?;
        }
        if note.used.is_some() {
            runtime.set_database(&default.database)?;
        } else if !linked {
            fsutil::rename(&default.database, &data_dir.join(GOING_FILE))?;
        }
        Ok(())
    });
    if taken.is_err() {
        if let Some(aside) = &aside {
            put_back(&default, aside);
        }
        match earlier {
            Some(earlier) => earlier.save_or_warn(data_dir),
            None => Note::remove(data_dir),
        }
    }
    taken
}

/// What starting over has left to do here, as the app starts: before
/// anything reads the files it deletes. Returns whether it ended now.
///
/// With a vault here, either the old one never went, and everything is left
/// as it is, or the user has got another: then only what can't be that one's
/// goes.
pub fn finish(data_dir: &Path, backup_dir: &Path) -> bool {
    finish_with(data_dir, backup_dir, &|link| {
        device_unlock::delete_old_key(data_dir, link)
    })
}

/// [`finish`], with what deletes a device unlock's key.
fn finish_with(data_dir: &Path, backup_dir: &Path, delete_key: &DeleteKey<'_>) -> bool {
    let default = VaultPaths::new(data_dir.join(crate::vault::DATABASE_FILE));
    let going = data_dir.join(GOING_FILE);
    let folder = data_dir.join(GOING_FOLDER);
    let note = Note::load(data_dir);
    let used = match crate::vault::database_in_settings(data_dir) {
        Ok(used) => used,
        Err(error) => {
            // They may name a vault the user has got since.
            log::warn!("start over: the vault's settings can't be read: {error}");
            if let Some(mut note) = note.filter(|note| !note.done && !note.since) {
                let mut left = vaults_files(data_dir);
                left.retain(|path| is_there(path));
                // What is the old vault's for certain, noted by name for when
                // there is another: only once that one's file went.
                if is_there(&going) && !is_there(&default.database) {
                    let of = std::slice::from_ref(&default);
                    left.extend(vault::backups_of(of, None, backup_dir).unwrap_or_default());
                    note.keep_unlock(data_dir);
                }
                left.retain(|path| !note.left.contains(path));
                note.left.append(&mut left);
                note.save_or_warn(data_dir);
            }
            return false;
        }
    };
    // Not even what was to go, once the user has opened it as their vault.
    let in_use = Files::of(
        &used
            .clone()
            .map_or_else(|| default.clone(), VaultPaths::new),
    );
    let emptied = in_use.are_in(&folder)
        || remove_folder(&folder)
            .inspect_err(|error| log::warn!("start over: {} stays: {error}", folder.display()))
            .is_ok();
    let Some(mut note) = note else {
        // Never without a note, unless that was lost: the vault is as good as
        // it was.
        if used.is_none() && is_there(&going) && !is_there(&default.database) {
            let _ = fsutil::rename(&going, &default.database);
        }
        return false;
    };
    let here = used.is_some() || is_there(&default.database);
    if here || note.since {
        if here && note.never_went(used.as_deref(), data_dir) {
            if let Some(aside) = &note.renamed {
                put_back(&default, &VaultPaths::new(aside));
            }
            // What an earlier one left is still to go.
            note = Note {
                read: true,
                left: note.left,
                unlock: note.unlock,
                ..Note::default()
            };
        }
        note.since = true;
        // Backups have names of their own, dated: the ones noted are the old
        // vault's.
        if !note.left.contains(&going) {
            note.left.push(going.clone());
        }
        note.left.retain(|path| {
            (*path == going || path.parent() == Some(backup_dir))
                && !in_use.are_in(path)
                && remove_file(path).is_err()
        });
        note.unlock.retain(|link| delete_key(link).is_err());
        note.done = note.left.is_empty() && note.unlock.is_empty();
        if note.done && emptied && !note.old_key {
            Note::remove(data_dir);
        } else {
            note.save_or_warn(data_dir);
        }
        return false;
    }
    if note.done {
        return false;
    }
    note.begun = true;
    note.keep_unlock(data_dir);
    note.save_or_warn(data_dir);
    note.left = clean(data_dir, backup_dir, note.kept.as_deref());
    note.unlock.retain(|link| {
        delete_key(link)
            .inspect_err(|error| log::warn!("start over: device unlock's key stays: {error}"))
            .is_err()
    });
    for path in &note.left {
        log::warn!("start over: {} can't be deleted", path.display());
    }
    note.done = note.left.is_empty() && note.unlock.is_empty();
    note.save_or_warn(data_dir);
    log::info!("start over: done, {} files left", note.left.len());
    true
}

/// Deletes the key of a device unlock that is no more.
type DeleteKey<'a> = dyn Fn(&DeviceLink) -> AppResult<()> + 'a;

/// Deletes a folder with what is in it; one that isn't there is fine.
fn remove_folder(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Moves `path` into `folder`, under a name not taken there yet.
fn move_into(folder: &Path, path: &Path) -> std::io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    std::fs::create_dir_all(folder)?;
    let to = (0..u32::MAX)
        .map(|n| folder.join(format!("{n}-{name}")))
        .find(|to| !is_there(to))
        .unwrap_or_else(|| folder.join(&*name));
    fsutil::rename(path, &to)
}

/// This computer has a vault again, open now, with its files at `paths`: from
/// here on only what is noted as the old one's goes, and nothing of this one.
pub fn vault_since(data_dir: &Path, paths: &VaultPaths) {
    let _note = hold_note();
    let Some(mut note) = Note::load(data_dir) else {
        return;
    };
    let files = Files::of(paths);
    let left = note.left.len();
    note.left.retain(|path| !files.are_in(path));
    if !note.since || note.left.len() != left {
        note.since = true;
        note.save_or_warn(data_dir);
    }
}

/// What the app keeps of its vault in its folder, by the names it gives them.
fn vaults_files(data_dir: &Path) -> Vec<PathBuf> {
    let keys = VaultPaths::new(data_dir.join(crate::vault::DATABASE_FILE)).keys;
    [data_dir.join(GOING_FILE), keys]
        .into_iter()
        .chain(
            VAULTS_FILES
                .into_iter()
                .chain([device_unlock::LINK_FILE])
                .chain(VAULTS_FOLDERS)
                .map(|name| data_dir.join(name)),
        )
        .collect()
}

/// Deletes what is the vault's in the app's folder; returns what couldn't be.
/// `kept`, the vault that stays, is never among it, wherever it is.
///
/// First all of it moves to [`GOING_FOLDER`], the vault's file before the
/// rest: however long the deleting takes, and whenever it is cut short, no
/// name a new vault would use is still taken.
fn clean(data_dir: &Path, backup_dir: &Path, kept: Option<&Path>) -> Vec<PathBuf> {
    let default = VaultPaths::new(data_dir.join(crate::vault::DATABASE_FILE));
    let folder = data_dir.join(GOING_FOLDER);
    let kept = kept.map(VaultPaths::new);
    let stays = kept.as_ref().map(Files::of);
    let mut left: Vec<PathBuf> = vaults_files(data_dir)
        .into_iter()
        .filter(|path| is_there(path))
        .filter(|path| {
            stays.as_ref().is_some_and(|files| files.are_in(path))
                || (move_into(&folder, path).is_err()
                    && remove_file(path).is_err()
                    && remove_folder(path).is_err())
        })
        .collect();
    if remove_folder(&folder).is_err() {
        left.push(folder);
    }
    left.extend(vault::remove_backups(
        std::slice::from_ref(&default),
        kept.as_ref(),
        backup_dir,
    ));
    if forget_devices(data_dir).is_err() {
        left.push(data_dir.join(SETTINGS_FILE));
    }
    left
}

/// Drops from `nearby.json` what is about the user's other devices: this
/// computer meets them again as a new one. Its name and what the user chose
/// stay.
fn forget_devices(data_dir: &Path) -> AppResult<()> {
    let path = data_dir.join(SETTINGS_FILE);
    let Some(settings) = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Settings>(&bytes).ok())
    else {
        return Ok(());
    };
    let settings = Settings {
        name: settings.name,
        received_keys: settings.received_keys,
        reachable: settings.reachable,
        auto: settings.auto,
        ..Settings::default()
    };
    let json = serde_json::to_vec_pretty(&settings)
        .map_err(|error| AppError::new(sshkm_core::ErrorCode::Io, error.to_string()))?;
    fsutil::atomic_write(&path, &json, 0o600)?;
    Ok(())
}

/// Whether this computer still has the device key it had before it started
/// over: [`Nearby::identity`] then makes a new one in its place.
pub(super) fn has_old_key(data_dir: &Path) -> bool {
    Note::load(data_dir).is_some_and(|note| note.old_key)
}

/// The device key in the credential store is no longer the old one.
fn key_is_new(data_dir: &Path) {
    let _note = hold_note();
    if let Some(mut note) = Note::load(data_dir)
        && note.old_key
    {
        note.old_key = false;
        note.save_or_warn(data_dir);
    }
}

impl Nearby {
    /// What starting over here would take away. Needs the vault unlocked.
    pub fn start_over_preview(&self) -> AppResult<StartOverPreview> {
        let state = self.state()?;
        let me = self.identity()?;
        let default = state.vault.default_paths();
        state.vault.with_quietly(self.app()?, |vault| {
            let kept = stays_at(&vault.paths().database, &default.database);
            let ahead = match kept {
                Some(_) => start_over::Ahead::default(),
                None => start_over::ahead(&self.data_dir, vault, &me),
            };
            Ok(StartOverPreview {
                only_here: ahead.only_here,
                elsewhere: ahead.elsewhere,
                kept,
            })
        })
    }

    /// Starts over on this computer once the user confirms in a system
    /// dialog, and restarts the app. Before the vault goes, any error leaves
    /// everything as it was.
    pub fn start_over(self: &Arc<Self>) -> AppResult<()> {
        let state = self.state()?;
        let app = self.app()?;
        let preview = self.start_over_preview()?;
        // Read before the user is asked: once they say yes, nothing they
        // could mend stands in the way.
        let config = SshConfig::load(&state.paths.config)?;
        let prompt = start_over_prompt(&preview);
        confirm::require(app, &prompt.title, &prompt.body, &prompt.approve)?;

        let _hold = self.hold(Busy::StartOver)?;
        let me = self.identity()?;
        let devices = state.vault.with(app, |vault| Ok(vault.own_devices()))?;
        let mine = me.public().to_string();
        let other_devices = devices.iter().any(|device| device.key != mine);
        let changed_hosts = if other_devices {
            start_over::changed_hosts(&self.data_dir, &devices, &me, &config)
        } else {
            Vec::new()
        };
        let mut note = Note {
            old_key: true,
            changed_hosts,
            other_devices,
            ..Note::default()
        };
        // The `.env` files written while it is unlocked go first; back if
        // the vault stays.
        state.vault.put_files_away();
        let taken = state.vault.exclusive(|slot| {
            take_vault(
                &state.vault,
                &self.data_dir,
                preview.kept.as_deref(),
                &mut note,
            )?;
            state.vault.vault_went();
            Ok(slot.take())
        });
        match taken {
            Ok(vault) => drop(vault),
            Err(error) => {
                state.vault.resume_files();
                return Err(error);
            }
        }
        log::info!("start over: the vault is gone from the app");
        state.vault.lost();
        let _ = app.emit(LOCKED_EVENT, LockReason::Manual);
        self.forget_key();
        app.request_restart();
        Ok(())
    }

    /// Deletes this computer's device key. One that can't be is replaced when
    /// the key is needed next ([`has_old_key`]).
    fn forget_key(&self) {
        self.old_key.store(true, Ordering::SeqCst);
        self.lock().identity = None;
        let service = crate::profile::keychain_service(KEY_SERVICE);
        match sshkm_os::secret_store::delete(&service, KEY_ACCOUNT).map_err(store_error) {
            Ok(()) => self.has_new_key(),
            Err(error) => log::warn!("start over: the device key stays for now: {error}"),
        }
    }

    /// The credential store no longer has the old device key.
    pub(super) fn has_new_key(&self) {
        self.old_key.store(false, Ordering::SeqCst);
        key_is_new(&self.data_dir);
    }

    /// What starting over did here, until this computer has a vault or the
    /// user has read it.
    pub fn started_over(&self) -> Option<StartedOver> {
        if self.vault_here() {
            return None;
        }
        let note = Note::load(&self.data_dir).filter(|note| !note.read && !note.since)?;
        Some(StartedOver {
            just_now: self.just_started_over.swap(false, Ordering::SeqCst),
            changed_hosts: note.changed_hosts,
            set_aside: note
                .renamed
                .filter(|renamed| Some(renamed) != note.kept.as_ref()),
            kept: note.kept,
            other_devices: note.other_devices,
            left: note.left,
        })
    }

    /// The user has read it. The note stays while something is left to do.
    pub fn started_over_read(&self) {
        let _note = hold_note();
        let Some(note) = Note::load(&self.data_dir) else {
            return;
        };
        if note.done && !note.old_key {
            Note::remove(&self.data_dir);
        } else {
            Note { read: true, ..note }.save_or_warn(&self.data_dir);
        }
    }
}

/// The system dialog's text.
fn start_over_prompt(preview: &StartOverPreview) -> Prompt {
    let title = Localized::new(
        "Start over on this computer?",
        "Начать заново на этом компьютере?",
        "Shu kompyuterda qaytadan boshlansinmi?",
    );
    let approve = Localized::new(
        "Delete and start over",
        "Удалить и начать заново",
        "Oʻchirish va qaytadan boshlash",
    );
    let body = if let Some(kept) = &preview.kept {
        let kept = confirm::shown(&kept.to_string_lossy(), MAX_SHOWN);
        Localized::new(
            format!(
                "The app will stop using the vault, which stays here:\n{kept}\n\n\
                 The app’s backups of it, the sync history and all chats will be deleted. \
                 This can’t be undone.\n\n\
                 SSH keys and servers stay. The app will restart."
            ),
            format!(
                "Приложение перестанет использовать хранилище, но файл останется:\n{kept}\n\n\
                 Его резервные копии в приложении, история синхронизаций и все чаты \
                 удалятся. Отменить это нельзя.\n\n\
                 SSH-ключи и серверы останутся. Приложение перезапустится."
            ),
            format!(
                "Ilova ombordan foydalanmay qoʻyadi, fayl esa shu yerda qoladi:\n{kept}\n\n\
                 Uning ilovadagi zaxira nusxalari, sinxronlash tarixi va barcha chatlar \
                 oʻchiriladi. Buni qaytarib boʻlmaydi.\n\n\
                 SSH kalitlar va serverlar qoladi. Ilova qayta ishga tushadi."
            ),
        )
    } else {
        let only = only_here_words(&preview.only_here);
        let part = |text: &str, only: Option<&String>| match only {
            Some(only) => format!("{text} {only}\n\n"),
            None => String::new(),
        };
        Localized::new(
            format!(
                "The vault will be deleted from this computer, with its backups, sync \
                 history and all chats. This can’t be undone.\n\n\
                 {}SSH keys and servers stay. The app will restart.",
                part("Only on this computer:", only.as_ref().map(|only| &only.en))
            ),
            format!(
                "Хранилище удалится с этого компьютера вместе с резервными копиями, \
                 историей синхронизаций и всеми чатами. Отменить это нельзя.\n\n\
                 {}SSH-ключи и серверы останутся. Приложение перезапустится.",
                part(
                    "Есть только на этом компьютере:",
                    only.as_ref().map(|only| &only.ru)
                )
            ),
            format!(
                "Ombor zaxira nusxalari, sinxronlash tarixi va barcha chatlar bilan birga \
                 shu kompyuterdan oʻchiriladi. Buni qaytarib boʻlmaydi.\n\n\
                 {}SSH kalitlar va serverlar qoladi. Ilova qayta ishga tushadi.",
                part(
                    "Faqat shu kompyuterda bor:",
                    only.as_ref().map(|only| &only.uz)
                )
            ),
        )
    };
    Prompt {
        title,
        body,
        approve,
    }
}

/// How many of each kind there are, without words that depend on the number:
/// "passwords 5, environments 1."
fn only_here_words(only: &[OnlyHere]) -> Option<Localized> {
    let mut counts: BTreeMap<OnlyHereKind, usize> = BTreeMap::new();
    for item in only {
        *counts.entry(item.kind).or_default() += 1;
    }
    if counts.is_empty() {
        return None;
    }
    let words = |name: fn(OnlyHereKind) -> &'static str| {
        let list: Vec<String> = counts
            .iter()
            .map(|(kind, count)| format!("{} — {count}", name(*kind)))
            .collect();
        format!("{}.", list.join(", "))
    };
    Some(Localized::new(
        words(|kind| match kind {
            OnlyHereKind::Login => "passwords",
            OnlyHereKind::Environment => "environments",
            OnlyHereKind::Shared => "shared values",
            OnlyHereKind::Project => "projects",
            OnlyHereKind::Contact => "paired computers",
        }),
        words(|kind| match kind {
            OnlyHereKind::Login => "пароли",
            OnlyHereKind::Environment => "окружения",
            OnlyHereKind::Shared => "общие значения",
            OnlyHereKind::Project => "проекты",
            OnlyHereKind::Contact => "подключённые компьютеры",
        }),
        words(|kind| match kind {
            OnlyHereKind::Login => "parollar",
            OnlyHereKind::Environment => "muhitlar",
            OnlyHereKind::Shared => "umumiy qiymatlar",
            OnlyHereKind::Project => "loyihalar",
            OnlyHereKind::Contact => "ulangan kompyuterlar",
        }),
    ))
}

#[cfg(test)]
mod tests {
    use sshkm_core::SecretString;
    use sshkm_core::vault::{EntryInput, Vault};

    use super::*;

    /// An app's folder with a vault and everything that comes with one, and
    /// the user's `~/.ssh` by it.
    struct Computer {
        dir: tempfile::TempDir,
    }

    fn master() -> SecretString {
        SecretString::from("master")
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// The files under `dir` and what is in them.
    fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut folders = vec![dir.to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(&folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let bytes = std::fs::read(&path).unwrap_or_default();
                    files.insert(path, bytes);
                }
            }
        }
        files
    }

    impl Computer {
        fn new() -> Self {
            let this = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            std::fs::create_dir_all(this.data()).unwrap();
            for (name, text) in [
                ("id_ed25519", "PRIVATE"),
                ("config", "Host web\n"),
                ("known_hosts", "web ssh-ed25519 AAAA\n"),
            ] {
                write(&this.ssh().join(name), text);
            }
            write(&this.hosts_file(), "127.0.0.1 localhost\n");
            this
        }

        fn data(&self) -> PathBuf {
            self.dir.path().join("data")
        }

        fn backups(&self) -> PathBuf {
            self.data().join("backups")
        }

        fn ssh(&self) -> PathBuf {
            self.dir.path().join("home/.ssh")
        }

        fn hosts_file(&self) -> PathBuf {
            self.dir.path().join("etc/hosts")
        }

        fn at(&self, name: &str) -> PathBuf {
            self.data().join(name)
        }

        fn default(&self) -> VaultPaths {
            VaultPaths::new(self.at("vault.kdbx"))
        }

        fn runtime(&self) -> VaultRuntime {
            VaultRuntime::new(self.data())
        }

        /// A vault at `paths` that was saved twice.
        fn vault_at(&self, paths: &VaultPaths) {
            std::fs::create_dir_all(paths.database.parent().unwrap()).unwrap();
            let (mut vault, _) = Vault::create(paths, &master()).unwrap();
            for title in ["One", "Two"] {
                let input = EntryInput {
                    title: title.into(),
                    ..EntryInput::default()
                };
                vault.add_entry(&input).unwrap();
                vault.save(&self.backups()).unwrap();
            }
            fsutil::backup(&paths.keys, &self.backups()).unwrap();
        }

        /// What the app keeps of the vault, and what it keeps besides.
        fn app_files(&self) {
            for name in ["sync/ab.json", "sync/history/1.kdbx", "chats/index.chat"] {
                write(&self.at(name), "old");
            }
            for name in VAULTS_FILES {
                write(&self.at(name), "old");
            }
            for name in [
                "tunnels.json",
                "connection-history.json",
                "appearance.json",
                "language",
            ] {
                write(&self.at(name), "the user's");
            }
            let settings = serde_json::json!({
                "name": "Laptop",
                "receivedKeys": ["SHA256:ann"],
                "reachable": false,
                "auto": true,
                "handledLost": ["a"],
                "lost": [{ "device": "a", "lost": "2026-12-01T10:00:00Z" }],
                "sharedVault": "/vault.kdbx",
                "notified": { "a": "2026-12-01" },
            });
            write(&self.at(SETTINGS_FILE), &settings.to_string());
            for file in [
                self.ssh().join("config"),
                self.ssh().join("known_hosts"),
                self.hosts_file(),
            ] {
                fsutil::backup(&file, &self.backups()).unwrap().unwrap();
                fsutil::keep_backup(&file, &self.backups())
                    .unwrap()
                    .unwrap();
            }
        }

        fn take(&self) -> AppResult<Note> {
            let mut note = Note {
                old_key: true,
                changed_hosts: vec!["web".into()],
                other_devices: true,
                ..Note::default()
            };
            let runtime = self.runtime();
            let told = stays_at(&runtime.paths().database, &self.default().database);
            take_vault(&runtime, &self.data(), told.as_deref(), &mut note).map(|()| note)
        }

        fn finish(&self) -> bool {
            finish(&self.data(), &self.backups())
        }

        fn note(&self) -> Option<Note> {
            Note::load(&self.data())
        }

        /// Starting over is done: nothing of the vault is left in the app's
        /// folder, and everything else is as it was.
        fn assert_started_over(&self) {
            let mut names: Vec<String> = tree(&self.data())
                .into_keys()
                .map(|path| {
                    let name = path.strip_prefix(self.data()).unwrap();
                    name.to_string_lossy().replace('\\', "/")
                })
                .filter(|name| !name.starts_with("backups/"))
                .collect();
            names.sort();
            assert_eq!(
                names,
                [
                    "appearance.json",
                    "connection-history.json",
                    "language",
                    "nearby.json",
                    "start-over.json",
                    "tunnels.json"
                ]
            );
            for folder in VAULTS_FOLDERS {
                assert!(!self.at(folder).exists(), "{folder}");
            }
            self.assert_rest_stays();
            assert!(self.note().unwrap().done);
        }

        /// `~/.ssh` and every backup that isn't the vault's.
        fn assert_rest_stays(&self) {
            assert_eq!(tree(&self.ssh()).len(), 3);
            assert_eq!(
                std::fs::read_to_string(self.ssh().join("id_ed25519")).unwrap(),
                "PRIVATE"
            );
            let backups = tree(&self.backups());
            for (name, text) in [
                ("config", "Host web\n"),
                ("known_hosts", "web ssh-ed25519 AAAA\n"),
                ("hosts", "127.0.0.1 localhost\n"),
            ] {
                let of = |path: &&PathBuf| {
                    let file = path.file_name().unwrap().to_string_lossy();
                    file.starts_with(&format!("{name}."))
                };
                let found: Vec<_> = backups.keys().filter(of).collect();
                assert_eq!(found.len(), 2, "{name}: {backups:?}");
                assert!(found.iter().all(|path| backups[*path] == text.as_bytes()));
            }
        }

        fn vault_backups(&self) -> usize {
            tree(&self.backups()).len() - 6
        }

        fn opens(paths: &VaultPaths) {
            let vault = Vault::unlock(paths, &master()).unwrap();
            assert_eq!(vault.entries().len(), 2);
        }
    }

    #[test]
    fn the_vault_goes_and_the_rest_stays() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        assert!(computer.vault_backups() > 0);

        let note = computer.take().unwrap();
        assert_eq!((note.kept, note.renamed), (None, None));
        // Taken, but nothing else has gone yet.
        assert!(!computer.default().database.exists());
        assert!(computer.at("sync").exists());
        assert!(computer.finish());
        computer.assert_started_over();
        assert_eq!(computer.vault_backups(), 0);

        let note = computer.note().unwrap();
        assert_eq!(note.changed_hosts, ["web"]);
        assert!(note.other_devices && note.old_key && note.left.is_empty());
        // The app's own settings stay, what is about the others doesn't.
        let settings: serde_json::Value =
            serde_json::from_slice(&std::fs::read(computer.at(SETTINGS_FILE)).unwrap()).unwrap();
        assert_eq!(
            settings,
            serde_json::json!({
                "name": "Laptop",
                "receivedKeys": ["SHA256:ann"],
                "reachable": false,
                "auto": true,
            })
        );
        // Once is enough: the next start does nothing.
        let before = tree(&computer.data());
        assert!(!computer.finish());
        assert_eq!(tree(&computer.data()), before);
    }

    #[test]
    fn a_vault_in_a_chosen_folder_stays() {
        let computer = Computer::new();
        let chosen = VaultPaths::new(computer.dir.path().join("Dropbox/work.kdbx"));
        computer.vault_at(&chosen);
        computer.runtime().set_database(&chosen.database).unwrap();
        computer.app_files();
        let before = tree(chosen.database.parent().unwrap());

        let note = computer.take().unwrap();
        assert_eq!(note.kept.as_ref(), Some(&chosen.database));
        assert_eq!(computer.runtime().settings().database, None);
        assert!(computer.finish());
        assert_eq!(tree(chosen.database.parent().unwrap()), before);
        Computer::opens(&chosen);
        computer.assert_rest_stays();
        assert_eq!(computer.vault_backups(), 0);
        assert!(!computer.at("sync").exists() && !computer.at("chats").exists());
        assert!(computer.note().unwrap().done);
    }

    #[test]
    fn another_vault_in_the_apps_folder_is_set_aside() {
        let computer = Computer::new();
        let chosen = VaultPaths::new(computer.dir.path().join("Dropbox/work.kdbx"));
        computer.vault_at(&computer.default());
        computer.vault_at(&chosen);
        computer.runtime().set_database(&chosen.database).unwrap();
        computer.app_files();

        let aside = computer.take().unwrap().renamed.unwrap();
        assert!(computer.finish());
        // The app starts without a vault, and both can still be opened.
        assert!(!computer.runtime().paths().database.exists());
        Computer::opens(&VaultPaths::new(aside));
        Computer::opens(&chosen);
        computer.assert_rest_stays();
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_the_apps_folder_only_links_to_stays() {
        let computer = Computer::new();
        let real = VaultPaths::new(computer.dir.path().join("Dropbox/work.kdbx"));
        computer.vault_at(&real);
        let default = computer.default();
        std::os::unix::fs::symlink(&real.database, &default.database).unwrap();
        std::fs::rename(&real.keys, &default.keys).unwrap();
        computer.app_files();

        let kept = computer.take().unwrap().kept.unwrap();
        assert!(computer.finish());
        assert!(!is_there(&default.database));
        assert!(real.database.exists());
        Computer::opens(&VaultPaths::new(kept));
    }

    #[test]
    fn a_vault_opened_from_the_backups_stays() {
        let computer = Computer::new();
        let chosen = VaultPaths::new(computer.backups().join("vault-conflict-17.kdbx"));
        computer.vault_at(&chosen);
        computer.runtime().set_database(&chosen.database).unwrap();
        computer.app_files();
        computer.take().unwrap();
        assert!(computer.finish());
        Computer::opens(&chosen);
        assert_eq!(computer.vault_backups(), 2);
    }

    #[test]
    fn cut_short_before_the_vault_went_nothing_is_lost() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        let before = tree(&computer.data());
        Note {
            old_key: true,
            ..Note::default()
        }
        .save(&computer.data())
        .unwrap();
        assert!(!computer.finish());
        assert_eq!(tree(&computer.data()), before);
        Computer::opens(&computer.default());
    }

    #[test]
    fn cut_short_while_a_vault_is_set_aside_both_stay() {
        // After the key slots got their new name, after the database did,
        // and before the settings changed.
        for database_too in [false, true] {
            let computer = Computer::new();
            let chosen = VaultPaths::new(computer.dir.path().join("Dropbox/work.kdbx"));
            let default = computer.default();
            computer.vault_at(&default);
            computer.vault_at(&chosen);
            computer.runtime().set_database(&chosen.database).unwrap();
            computer.app_files();
            let before = tree(&computer.data());

            let aside = VaultPaths::new(computer.at("vault-2026-12-24.kdbx"));
            Note {
                used: Some(chosen.database.clone()),
                kept: Some(chosen.database.clone()),
                renamed: Some(aside.database.clone()),
                ..Note::default()
            }
            .save(&computer.data())
            .unwrap();
            std::fs::rename(&default.keys, &aside.keys).unwrap();
            if database_too {
                std::fs::rename(&default.database, &aside.database).unwrap();
            }
            assert!(!computer.finish());
            assert_eq!(tree(&computer.data()), before);
            assert_eq!(computer.runtime().paths(), chosen);
        }
    }

    #[test]
    fn cut_short_after_the_vault_went_the_next_start_ends_it() {
        // Whatever of the rest had gone by then.
        type Went = fn(&Computer);
        let steps: [Went; 4] = [
            |_| {},
            |computer| std::fs::remove_file(computer.at(GOING_FILE)).unwrap(),
            |computer| std::fs::remove_file(computer.default().keys).unwrap(),
            |computer| {
                std::fs::remove_dir_all(computer.at("sync")).unwrap();
                std::fs::remove_file(computer.at("projects.json")).unwrap();
            },
        ];
        for went in steps {
            let computer = Computer::new();
            computer.vault_at(&computer.default());
            computer.app_files();
            computer.take().unwrap();
            went(&computer);
            assert!(computer.finish());
            computer.assert_started_over();
        }
    }

    /// The device key has its new one, as once the app needed it.
    fn new_key(computer: &Computer) {
        key_is_new(&computer.data());
    }

    #[test]
    fn a_vault_made_since_is_never_touched() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        computer.take().unwrap();
        new_key(&computer);
        // The rest never went, and the user has a vault again.
        std::fs::remove_file(computer.default().keys).unwrap();
        computer.vault_at(&computer.default());
        let before = tree(&computer.data());
        assert!(!computer.finish());
        let mut after = tree(&computer.data());
        // Only the old vault and the note go.
        assert!(!after.contains_key(&computer.at(GOING_FILE)));
        assert!(!after.contains_key(&computer.at(NOTE_FILE)));
        for name in [GOING_FILE, NOTE_FILE] {
            after.insert(computer.at(name), before[&computer.at(name)].clone());
        }
        assert_eq!(after, before);
        Computer::opens(&computer.default());

        // The same with a note of one that ended, and a vault elsewhere.
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.take().unwrap();
        computer.finish();
        new_key(&computer);
        let chosen = VaultPaths::new(computer.dir.path().join("Dropbox/work.kdbx"));
        computer.vault_at(&chosen);
        computer.runtime().set_database(&chosen.database).unwrap();
        write(&computer.at("sync/new.json"), "new");
        assert!(!computer.finish());
        assert!(computer.at("sync/new.json").exists());
        assert_eq!(computer.note(), None);
        assert_eq!(computer.runtime().paths(), chosen);
    }

    #[test]
    fn a_vault_without_its_note_comes_back() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.take().unwrap();
        std::fs::remove_file(computer.at(NOTE_FILE)).unwrap();
        assert!(!computer.finish());
        Computer::opens(&computer.default());

        // Not while the settings name another, nor when they can't be read.
        computer.take().unwrap();
        std::fs::remove_file(computer.at(NOTE_FILE)).unwrap();
        for settings in ["{\"database\":\"/Dropbox/work.kdbx\"}", "{ cut sho"] {
            write(&computer.at(crate::vault::SETTINGS_FILE), settings);
            assert!(!computer.finish());
            assert!(is_there(&computer.at(GOING_FILE)));
            assert!(!is_there(&computer.default().database));
        }
    }

    #[test]
    fn settings_that_cannot_be_read_stop_it_until_they_can() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        computer.take().unwrap();
        // They may name a vault the user has got since.
        let settings = computer.at(crate::vault::SETTINGS_FILE);
        write(&settings, "{ cut sho");
        // Left by an earlier one.
        write(&computer.at(GOING_FOLDER).join("0-sync/ab.json"), "old");
        let before = tree(&computer.data());
        assert!(!computer.finish());
        let mut after = tree(&computer.data());
        let note = computer.note().unwrap();
        // The user hears what is still there, not that the settings are to go.
        assert!(note.left.contains(&computer.at("chats")));
        assert!(note.left.contains(&computer.at(GOING_FILE)));
        assert!(!note.left.contains(&settings));
        let backups = note
            .left
            .iter()
            .filter(|path| path.starts_with(computer.backups()));
        assert_eq!(backups.count(), computer.vault_backups());
        after.insert(
            computer.at(NOTE_FILE),
            before[&computer.at(NOTE_FILE)].clone(),
        );
        assert_eq!(after, before);
        std::fs::remove_file(settings).unwrap();
        assert!(computer.finish());
        computer.assert_started_over();
    }

    #[test]
    fn what_is_noted_while_the_settings_cannot_be_read_goes_with_a_vault_since() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        computer.take().unwrap();
        new_key(&computer);
        let settings = computer.at(crate::vault::SETTINGS_FILE);
        write(&settings, "{ cut sho");
        assert!(!computer.finish());
        let old = computer.vault_backups();
        // The user gets a vault before the next start.
        std::fs::remove_file(computer.default().keys).unwrap();
        computer.vault_at(&computer.default());
        vault_since(&computer.data(), &computer.default());
        let new = computer.vault_backups() - old;
        std::fs::remove_file(settings).unwrap();
        assert!(old > 0 && new > 0);
        assert!(!computer.finish());
        assert_eq!(computer.vault_backups(), new);
        assert_eq!(computer.note(), None);
        Computer::opens(&computer.default());
    }

    #[test]
    fn a_vault_that_never_went_keeps_its_backups_whatever_the_settings_say() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        let before = tree(&computer.data());
        Note::default().save(&computer.data()).unwrap();
        let settings = computer.at(crate::vault::SETTINGS_FILE);
        write(&settings, "{ cut sho");
        assert!(!computer.finish());
        std::fs::remove_file(settings).unwrap();
        assert!(!computer.finish());
        assert_eq!(tree(&computer.data()), before);
    }

    #[test]
    fn opening_a_vault_says_that_there_is_one_since() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.take().unwrap();
        assert!(computer.finish());
        computer.vault_at(&computer.default());
        let runtime = computer.runtime();
        let vault = || Vault::unlock(&computer.default(), &master()).unwrap();
        runtime.set_unlocked(vault());
        assert!(runtime.is_unlocked());
        assert!(computer.note().unwrap().since);

        // Not one that was being opened while the user started over.
        let runtime = computer.runtime();
        let late = vault();
        computer.take().unwrap();
        runtime.vault_went();
        runtime.set_unlocked(late);
        assert!(!runtime.is_unlocked());
        assert!(!computer.note().unwrap().since);
        assert!(computer.finish());
    }

    /// A start over that left a backup it couldn't delete, and a vault since.
    #[cfg(unix)]
    fn left_a_backup() -> (Computer, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        let copy = VaultPaths::new(computer.backups().join("vault-conflict-17.kdbx"));
        computer.vault_at(&copy);
        computer.take().unwrap();
        new_key(&computer);
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(computer.backups(), mode).unwrap();
        };
        mode(0o500);
        assert!(computer.finish());
        mode(0o700);
        assert!(computer.note().unwrap().left.contains(&copy.database));
        (computer, copy.database)
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_since_that_is_away_for_a_while_loses_nothing() {
        // Known from a start with it, or from when it opened.
        for opened in [false, true] {
            let (computer, copy) = left_a_backup();
            computer.vault_at(&computer.default());
            for name in ["sync/ab.json", "chats/index.chat"] {
                write(&computer.at(name), "new");
            }
            if opened {
                vault_since(&computer.data(), &computer.default());
            } else {
                // The credential store keeps the old device key for now.
                let mut note = computer.note().unwrap();
                note.old_key = true;
                note.save(&computer.data()).unwrap();
                assert!(!computer.finish());
            }
            assert!(computer.note().unwrap().since);
            // The user moves its file away, to put a backup in its place.
            let away = computer.dir.path().join("away.kdbx");
            std::fs::rename(computer.default().database, &away).unwrap();
            let before = tree(&computer.data());
            assert!(!computer.finish());
            let after = tree(&computer.data());
            // Nothing but what the old one left goes.
            let old: Vec<_> = before
                .keys()
                .filter(|path| !after.contains_key(*path) && **path != computer.at(NOTE_FILE))
                .collect();
            assert_eq!(old.contains(&&copy), opened);
            assert!(old.iter().all(|path| path.starts_with(computer.backups())));
            for name in ["vault.keys", "sync/ab.json", "chats/index.chat"] {
                assert!(computer.at(name).exists(), "{name}");
            }
            assert!(computer.vault_backups() > 0);
            std::fs::rename(&away, computer.default().database).unwrap();
            Computer::opens(&computer.default());
        }
    }

    #[cfg(unix)]
    #[test]
    fn what_was_left_stays_once_it_is_the_users_vault() {
        // The app was closed at once, or had the vault open first.
        for opened in [false, true] {
            let (computer, copy) = left_a_backup();
            let paths = VaultPaths::new(copy);
            computer.runtime().set_database(&paths.database).unwrap();
            if opened {
                vault_since(&computer.data(), &paths);
                assert!(!computer.note().unwrap().left.contains(&paths.database));
            }
            assert!(!computer.finish());
            Computer::opens(&paths);
            // The others are gone, and with them the note.
            assert_eq!(computer.note(), None);
            assert!(!computer.finish());
            Computer::opens(&paths);
        }
        // One in the folder that goes at every start, too.
        let computer = Computer::new();
        let paths = VaultPaths::new(computer.at(GOING_FOLDER).join("0-old/vault.kdbx"));
        computer.vault_at(&paths);
        computer.runtime().set_database(&paths.database).unwrap();
        assert!(!computer.finish());
        Computer::opens(&paths);
    }

    #[test]
    fn a_vault_that_moved_while_the_user_was_asked_stays() {
        let computer = Computer::new();
        let chosen = VaultPaths::new(computer.dir.path().join("Dropbox/work.kdbx"));
        computer.vault_at(&computer.default());
        computer.vault_at(&chosen);
        let before = tree(&computer.data());
        let take = |told: Option<&Path>| {
            let mut note = Note::default();
            take_vault(&computer.runtime(), &computer.data(), told, &mut note)
        };
        // Told that it stays in the user's folder, and it is in the app's.
        let error = take(Some(&chosen.database)).unwrap_err();
        assert_eq!(error.code(), sshkm_core::ErrorCode::Conflict);
        assert_eq!(tree(&computer.data()), before);
        // The other way round.
        computer.runtime().set_database(&chosen.database).unwrap();
        assert!(take(None).is_err());
        assert_eq!(computer.runtime().paths(), chosen);
        assert_eq!(computer.note(), None);
    }

    #[test]
    fn the_apps_own_vault_under_another_name_goes() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        // The same folder by a longer way.
        let other = computer.at("backups/../vault.kdbx");
        assert_eq!(stays_at(&other, &computer.default().database), None);
        computer.runtime().set_database(&other).unwrap();
        computer.app_files();
        let note = computer.take().unwrap();
        assert_eq!((note.kept, note.renamed), (None, None));
        assert!(computer.finish());
        std::fs::remove_file(computer.at(crate::vault::SETTINGS_FILE)).unwrap();
        computer.assert_started_over();
        assert_eq!(computer.vault_backups(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_the_settings_and_the_apps_folder_both_lead_to_stays() {
        let computer = Computer::new();
        let real = VaultPaths::new(computer.dir.path().join("Dropbox/work.kdbx"));
        computer.vault_at(&real);
        std::os::unix::fs::symlink(&real.database, computer.default().database).unwrap();
        computer.runtime().set_database(&real.database).unwrap();
        computer.app_files();
        let before = tree(real.database.parent().unwrap());
        let kept = computer.take().unwrap().kept;
        assert_eq!(kept.as_ref(), Some(&real.database));
        assert!(computer.finish());
        assert!(!is_there(&computer.default().database));
        assert_eq!(tree(real.database.parent().unwrap()), before);
        Computer::opens(&real);
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_the_users_folder_links_to_stays() {
        let computer = Computer::new();
        let default = computer.default();
        computer.vault_at(&default);
        let link = computer.dir.path().join("mine/work.kdbx");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&default.database, &link).unwrap();
        assert_eq!(stays_at(&link, &default.database), Some(link.clone()));
        computer.runtime().set_database(&link).unwrap();
        computer.app_files();
        // The user is told where the file itself is, not the link to it.
        let kept = computer.take().unwrap().kept.unwrap();
        assert!(computer.finish());
        assert!(!is_there(&default.database));
        Computer::opens(&VaultPaths::new(kept));
    }

    #[test]
    fn a_device_unlock_key_that_stays_is_tried_again() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        let link: DeviceLink =
            serde_json::from_value(serde_json::json!({ "vaultId": "v", "slotId": "s" })).unwrap();
        device_unlock::save_link(&computer.data(), Some(&link)).unwrap();
        computer.take().unwrap();
        new_key(&computer);
        let asked = std::cell::RefCell::new(Vec::new());
        let finish = |goes: bool| {
            finish_with(&computer.data(), &computer.backups(), &|link| {
                asked.borrow_mut().push(link.clone());
                goes.then_some(())
                    .ok_or_else(|| AppError::not_found("no credential store"))
            })
        };
        assert!(finish(false));
        // The link is gone all the same, and nothing is there for the user
        // to delete.
        assert_eq!(device_unlock::load_link(&computer.data()), None);
        let note = computer.note().unwrap();
        assert_eq!((note.done, note.left.len()), (false, 0));
        assert_eq!(note.unlock, std::slice::from_ref(&link));
        // Also once there is a vault again.
        computer.vault_at(&computer.default());
        assert!(!finish(false));
        assert_eq!(computer.note().unwrap().unlock, std::slice::from_ref(&link));
        assert!(!finish(true));
        assert_eq!(computer.note(), None);
        assert_eq!(*asked.borrow(), [link.clone(), link.clone(), link.clone()]);

        // Another start over that never came to take the vault doesn't
        // forget it.
        Note {
            old_key: true,
            unlock: vec![link.clone()],
            ..Note::default()
        }
        .save(&computer.data())
        .unwrap();
        assert!(!finish(false));
        assert!(!has_old_key(&computer.data()));
        assert_eq!(computer.note().unwrap().unlock, [link]);
        assert!(!finish(true));
        assert_eq!(computer.note(), None);
        Computer::opens(&computer.default());
    }

    #[test]
    fn the_old_device_key_is_known_for_one_with_a_vault_since() {
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.take().unwrap();
        assert!(computer.finish());
        // The credential store refused: the note says so until it doesn't.
        computer.vault_at(&computer.default());
        assert!(!computer.finish());
        assert!(has_old_key(&computer.data()));
        new_key(&computer);
        assert!(!computer.finish());
        assert_eq!(computer.note(), None);
        Computer::opens(&computer.default());
    }

    #[cfg(unix)]
    #[test]
    fn what_cannot_be_deleted_is_told_and_tried_again() {
        use std::os::unix::fs::PermissionsExt;
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        computer.take().unwrap();
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(computer.at("chats"), mode).unwrap();
        };
        mode(0o500);
        assert!(computer.finish());
        let note = computer.note().unwrap();
        mode(0o700);
        assert_eq!(note.left, [computer.at("chats")]);
        assert!(!note.done);
        assert!(computer.finish());
        computer.assert_started_over();
    }

    #[cfg(unix)]
    #[test]
    fn what_was_left_goes_though_there_is_a_vault_again() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        // A folder that can't be emptied, and backups that can't go.
        write(&computer.at("sync/history/1.kdbx"), "old");
        mode(&computer.at("sync/history"), 0o500);
        computer.take().unwrap();
        new_key(&computer);
        mode(&computer.backups(), 0o500);
        assert!(computer.finish());
        mode(&computer.backups(), 0o700);
        let folder = computer.at(GOING_FOLDER);
        let left = computer.note().unwrap().left;
        assert_eq!(left[0], folder);
        assert_eq!(left.len(), 1 + computer.vault_backups());
        assert!(!computer.at("sync").exists());

        // The user gets a vault, which makes files under the same names.
        computer.vault_at(&computer.default());
        write(&computer.at("sync/ab.json"), "new");
        let new_backups = tree(&computer.backups()).len() - left.len() + 1;
        assert!(!computer.finish());
        // What can go goes, and the rest is remembered.
        assert_eq!(tree(&computer.backups()).len(), new_backups);
        assert!(folder.exists() && computer.note().is_some());
        let held = std::fs::read_dir(&folder).unwrap().next().unwrap();
        mode(&held.unwrap().path().join("history"), 0o700);
        assert!(!computer.finish());
        assert!(!folder.exists());
        assert_eq!(computer.note(), None);
        assert_eq!(
            std::fs::read_to_string(computer.at("sync/ab.json")).unwrap(),
            "new"
        );
        computer.assert_rest_stays();
        Computer::opens(&computer.default());
    }

    #[cfg(unix)]
    #[test]
    fn a_backups_folder_that_cannot_be_read_is_told() {
        use std::os::unix::fs::PermissionsExt;
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        computer.take().unwrap();
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(computer.backups(), mode).unwrap();
        };
        mode(0o000);
        assert!(computer.finish());
        mode(0o700);
        assert_eq!(computer.note().unwrap().left, [computer.backups()]);
        assert!(computer.finish());
        computer.assert_started_over();
    }

    #[cfg(unix)]
    #[test]
    fn an_error_before_the_vault_went_leaves_it() {
        use std::os::unix::fs::PermissionsExt;
        let computer = Computer::new();
        computer.vault_at(&computer.default());
        computer.app_files();
        let before = tree(&computer.data());
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(computer.data(), mode).unwrap();
        };
        // Nothing can be written there: not even the note.
        mode(0o500);
        let taken = computer.take();
        mode(0o700);
        assert!(taken.is_err());
        assert_eq!(tree(&computer.data()), before);
        Computer::opens(&computer.default());
        // The vault's file is gone meanwhile (a drive, another program): the
        // note doesn't stay.
        std::fs::remove_file(computer.default().database).unwrap();
        assert!(computer.take().is_err());
        assert_eq!(computer.note(), None);
    }

    #[test]
    fn the_dialog_says_what_goes_for_good() {
        let only = |kind, title: &str| OnlyHere {
            kind,
            title: title.into(),
            changed: false,
        };
        let prompt = start_over_prompt(&StartOverPreview {
            only_here: vec![
                only(OnlyHereKind::Login, "Mail"),
                only(OnlyHereKind::Login, "Bank"),
                only(OnlyHereKind::Environment, "prod"),
            ],
            elsewhere: Vec::new(),
            kept: None,
        });
        assert!(
            prompt
                .body
                .en
                .contains("Only on this computer: passwords — 2, environments — 1."),
            "{}",
            prompt.body.en
        );
        assert!(prompt.body.ru.contains("пароли — 2, окружения — 1."));
        assert!(prompt.body.uz.contains("parollar — 2, muhitlar — 1."));
        for (body, chats) in [
            (&prompt.body.en, "all chats"),
            (&prompt.body.ru, "всеми чатами"),
            (&prompt.body.uz, "barcha chatlar"),
        ] {
            assert!(body.contains(chats), "{body}");
        }

        let nothing = start_over_prompt(&StartOverPreview {
            only_here: Vec::new(),
            elsewhere: Vec::new(),
            kept: None,
        });
        assert!(!nothing.body.en.contains("Only on"));
        let kept = start_over_prompt(&StartOverPreview {
            only_here: Vec::new(),
            elsewhere: Vec::new(),
            kept: Some("/Dropbox/\u{202e}work.kdbx".into()),
        });
        assert!(kept.body.en.contains("/Dropbox/<U+202E>work.kdbx"));
        assert!(!kept.body.en.contains("will be deleted from this computer"));
    }

    #[test]
    fn the_device_key_is_new_once_replaced() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_old_key(dir.path()));
        let note = Note {
            old_key: true,
            done: true,
            ..Note::default()
        };
        note.save(dir.path()).unwrap();
        assert!(has_old_key(dir.path()));
        key_is_new(dir.path());
        assert!(!has_old_key(dir.path()));
    }
}
