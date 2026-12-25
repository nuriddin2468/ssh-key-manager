//! The hosts the phone carries: the host blocks (`ssh_config` text) and the
//! `known_hosts` lines the user's computers sync, kept as two private text
//! files in the app's storage.
//!
//! The terminal reads both ([`HostStore::read`]) and hands them to the SSH
//! client ([`crate::ssh`]); after the user trusts a new server key it adds
//! the line here ([`HostStore::add_known_host`]), and the next sync carries
//! it to the computers. A sync never replaces a server's keys, so the user
//! drops old ones here ([`HostStore::forget_server_keys`]), and the next
//! sync brings the computers'. A sync (step E of `docs/mobile.md`) replaces both
//! at once, Rust-side, and only what it read: a file that changed since
//! (a server key the terminal added meanwhile) fails it with `Conflict`
//! rather than being overwritten ([`HostStore::replace`]).
//!
//! # On disk
//!
//! ```text
//! hosts/
//!   current          the generation in use: "7"
//!   7/config         the host blocks
//!   7/known_hosts    the server keys
//!   backups/         the files as they were before each change
//! ```
//!
//! A change writes both files into a new generation's folder, then points
//! `current` at it with one atomic rename: whatever stops it on the way
//! (the app killed, the battery out), the store reads the old pair or the
//! new one, never one of each. Folders of other generations, left by a
//! change that stopped halfway, go with the next change. Folders are 0700
//! and files 0600, inside the app's own storage.
//!
//! Each file is bounded as on computers (the core reads `~/.ssh/config` up
//! to [`MAX_CONFIG_SIZE`] and `known_hosts` up to [`MAX_KNOWN_HOSTS_SIZE`]):
//! a larger one is neither written nor read.
//!
//! A store that can't be read (a file missing, damaged or too large) makes
//! every call fail, a sync's included. [`HostStore::reset`] is the way out
//! short of clearing the app's data, which would take the vault with it: it
//! moves the folder aside and starts empty, and the next sync brings the
//! hosts back from the computers.
//!
//! # One process
//!
//! One lock serializes every store's reads and changes in the process, so
//! a sync's check and write and the terminal's added key never interleave.
//! It holds because the app has one process: its activity, the terminal's
//! foreground service and the sync all run in it (none declares
//! `android:process`). A component in a process of its own would need a
//! file lock here first.

mod git;
#[cfg(feature = "test-hosts")]
mod test_hosts;
#[cfg(test)]
mod tests;

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sshkm_core::config::{MAX_CONFIG_SIZE, SshConfig};
use sshkm_core::known_hosts::{HostMarker, KnownHosts, MAX_KNOWN_HOSTS_SIZE};
use sshkm_core::{Error, fsutil};

pub use self::git::GitSite;
use crate::CoreError;

/// The file naming the generation in use.
const CURRENT: &str = "current";
/// The host blocks, in a generation's folder.
const CONFIG: &str = "config";
/// The server keys, in a generation's folder.
const KNOWN_HOSTS: &str = "known_hosts";
/// Copies of the files a change replaced.
const BACKUPS: &str = "backups";
/// Largest `current` file read: a number and a newline.
const MAX_CURRENT: u64 = 32;
/// Added to the folder's name when [`HostStore::reset`] moves it aside.
const DAMAGED: &str = ".damaged";

/// One lock for every store in the process, so that two objects of the same
/// folder (the app's and a test's) never interleave a read and a change.
static LOCK: Mutex<()> = Mutex::new(());

/// The host blocks and `known_hosts` lines the phone carries, as text.
/// Empty until a computer sends some.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct CarriedHosts {
    /// `ssh_config` text: single-name `Host` blocks.
    pub config: String,
    /// `known_hosts` lines.
    pub known_hosts: String,
}

impl CarriedHosts {
    /// The revision of the host blocks, as a sync compares it
    /// ([`SshConfig::revision`]).
    pub fn config_revision(&self) -> String {
        SshConfig::parse(&self.config).revision()
    }

    /// The revision of the server keys ([`KnownHosts::revision`]).
    pub fn known_revision(&self) -> String {
        KnownHosts::parse(&self.known_hosts).revision()
    }
}

/// What a sync writes: either file or both, each only if it is still as the
/// sync read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostsWrite {
    /// The new host blocks; `None` keeps them.
    pub config: Option<String>,
    /// The revision the host blocks had when the sync read them
    /// ([`CarriedHosts::config_revision`]); checked when `config` is set.
    pub config_revision: String,
    /// The new server keys; `None` keeps them.
    pub known_hosts: Option<String>,
    /// The revision the server keys had when the sync read them
    /// ([`CarriedHosts::known_revision`]); checked when `known_hosts` is
    /// set.
    pub known_revision: String,
    /// The host blocks lose hosts: first keep a backup of them that the
    /// rotation of backups never removes ([`fsutil::keep_backup`]), as a
    /// computer does.
    pub keep_config_backup: bool,
    /// The server keys lose lines: the same for them.
    pub keep_known_backup: bool,
    /// An automatic sync writes it: the backups of what it replaces go in
    /// the rotation of automatic syncs' ([`fsutil::auto_backup`]: at most
    /// one an hour, the newest ten), so those of the user's own changes
    /// reach as far back as without automatic sync.
    pub auto: bool,
}

/// Which files written get a kept backup first ([`HostsWrite`]).
#[derive(Debug, Clone, Copy)]
struct Kept {
    config: bool,
    known: bool,
    /// The rotating backups are automatic syncs' ([`HostsWrite::auto`]).
    auto: bool,
}

impl Kept {
    /// Only the rotating backups.
    const NONE: Self = Self {
        config: false,
        known: false,
        auto: false,
    };
}

/// The phone's carried hosts, in a folder of the app's private storage.
#[derive(Debug, uniffi::Object)]
pub struct HostStore {
    dir: PathBuf,
}

#[uniffi::export]
impl HostStore {
    /// The store in `folder`, which the app keeps to itself (no backup).
    /// Nothing is read or written until asked.
    #[uniffi::constructor]
    pub fn new(folder: String) -> Arc<Self> {
        Arc::new(Self {
            dir: PathBuf::from(folder),
        })
    }

    /// Both files as they are now; empty when nothing was carried yet.
    pub fn read(&self) -> Result<CarriedHosts, CoreError> {
        let _guard = lock();
        Ok(self.load()?.1)
    }

    /// Starts again with nothing carried, for a store [`Self::read`] can't
    /// read: the folder moves aside, next to it with `.damaged` added to its
    /// name (replacing one an earlier reset left), and the next sync brings
    /// the hosts and server keys back from the computers. Nothing else of
    /// the app's data is touched.
    pub fn reset(&self) -> Result<(), CoreError> {
        let _guard = lock();
        let aside = self.aside();
        remove_folder(&aside)?;
        match fs::rename(&self.dir, &aside) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::Io {
                context: self.dir.display().to_string(),
                source: error,
            }
            .into()),
        }
    }

    /// Adds a server key the user trusted: the `known_hosts` line the SSH
    /// client handed over after the user's yes (`SshCallbacks`'s
    /// `hostKeyTrusted`). The line is checked again here: one plain entry
    /// for one host, no marker, no hashed name, no pattern. Returns whether
    /// it was added (`false`: the key is there already).
    // UniFFI hands arguments over as owned values.
    #[allow(clippy::needless_pass_by_value)]
    pub fn add_known_host(&self, line: String) -> Result<bool, CoreError> {
        let trusted = Trusted::parse(&line)?;
        let _guard = lock();
        let (generation, current) = self.load()?;
        let mut known = KnownHosts::parse(&current.known_hosts);
        if !known.add_key(&trusted.host, trusted.port, &trusted.key_type, &trusted.key)? {
            return Ok(false);
        }
        let known = known.to_string();
        bounded(&known, MAX_KNOWN_HOSTS_SIZE, KNOWN_HOSTS)?;
        self.commit(generation, &current, None, Some(&known), Kept::NONE)?;
        Ok(true)
    }

    /// Forgets the keys trusted for `host` on `port`, as `ssh-keygen -R`
    /// does: for a server that got new ones. The next sync brings those a
    /// computer trusts for it, or the next connection shows the server's to
    /// check. A key revoked for the host and a certificate authority stay.
    /// The keys are backed up first. Returns whether there were any.
    // UniFFI hands arguments over as owned values.
    #[allow(clippy::needless_pass_by_value)]
    pub fn forget_server_keys(&self, host: String, port: u16) -> Result<bool, CoreError> {
        let _guard = lock();
        let (generation, current) = self.load()?;
        let mut known = KnownHosts::parse(&current.known_hosts);
        if known.remove_host(&host, port) == 0 {
            return Ok(false);
        }
        let kept = Kept {
            known: true,
            ..Kept::NONE
        };
        self.commit(generation, &current, None, Some(&known.to_string()), kept)?;
        Ok(true)
    }
}

impl HostStore {
    /// Replaces the host blocks, the server keys or both, at once, as a sync
    /// writes them. Fails with `Conflict` if a file it writes isn't at the
    /// revision the sync read, and writes nothing then. Returns whether
    /// anything changed.
    pub fn replace(&self, write: &HostsWrite) -> Result<bool, CoreError> {
        if let Some(config) = &write.config {
            bounded(config, MAX_CONFIG_SIZE, CONFIG)?;
        }
        if let Some(known) = &write.known_hosts {
            bounded(known, MAX_KNOWN_HOSTS_SIZE, KNOWN_HOSTS)?;
        }
        let _guard = lock();
        let (generation, current) = self.load()?;
        if write.config.is_some() {
            fsutil::ensure_revision(
                &self.file(generation, CONFIG),
                &current.config_revision(),
                &write.config_revision,
            )?;
        }
        if write.known_hosts.is_some() {
            fsutil::ensure_revision(
                &self.file(generation, KNOWN_HOSTS),
                &current.known_revision(),
                &write.known_revision,
            )?;
        }
        let config = write.config.as_deref().filter(|c| *c != current.config);
        let known = (write.known_hosts.as_deref()).filter(|k| *k != current.known_hosts);
        if config.is_none() && known.is_none() {
            return Ok(false);
        }
        let kept = Kept {
            config: write.keep_config_backup,
            known: write.keep_known_backup,
            auto: write.auto,
        };
        self.commit(generation, &current, config, known, kept)?;
        Ok(true)
    }

    /// The folder of the backups, for tests that look at what was kept.
    #[cfg(test)]
    pub(crate) fn backups(&self) -> PathBuf {
        self.dir.join(BACKUPS)
    }

    /// Where `name` is in `generation`'s folder; the store's folder before
    /// the first change. For what an error names.
    fn file(&self, generation: Option<u64>, name: &str) -> PathBuf {
        generation.map_or_else(
            || self.dir.clone(),
            |generation| self.dir.join(generation.to_string()).join(name),
        )
    }

    /// Next to the store's folder: where [`Self::reset`] moves it.
    fn aside(&self) -> PathBuf {
        let mut name = self.dir.file_name().unwrap_or_default().to_os_string();
        name.push(DAMAGED);
        self.dir.with_file_name(name)
    }

    /// The generation in use, if any, and its files.
    fn load(&self) -> sshkm_core::Result<(Option<u64>, CarriedHosts)> {
        let Some(generation) = self.generation()? else {
            return Ok((None, CarriedHosts::default()));
        };
        let folder = self.dir.join(generation.to_string());
        let config = read_text(&folder.join(CONFIG), MAX_CONFIG_SIZE)?;
        let known_hosts = read_text(&folder.join(KNOWN_HOSTS), MAX_KNOWN_HOSTS_SIZE)?;
        Ok((
            Some(generation),
            CarriedHosts {
                config,
                known_hosts,
            },
        ))
    }

    /// What `current` names; `None` before the first change.
    fn generation(&self) -> sshkm_core::Result<Option<u64>> {
        let path = self.dir.join(CURRENT);
        let text = match read_text(&path, MAX_CURRENT) {
            Ok(text) => text,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        text.trim_end()
            .parse()
            .map(Some)
            .map_err(|_| Error::Parse(format!("{} names no generation", path.display())))
    }

    /// Writes a new generation with `config` and `known` (the current ones
    /// where `None`), after backups of what they replace (kept ones as
    /// `kept` says, of the files written), and points `current` at it.
    fn commit(
        &self,
        generation: Option<u64>,
        current: &CarriedHosts,
        config: Option<&str>,
        known: Option<&str>,
        kept: Kept,
    ) -> sshkm_core::Result<()> {
        fsutil::ensure_private_dir(&self.dir)?;
        if let Some(generation) = generation {
            let folder = self.dir.join(generation.to_string());
            let backups = self.dir.join(BACKUPS);
            if kept.config && config.is_some() {
                fsutil::keep_backup(&folder.join(CONFIG), &backups)?;
            }
            if kept.known && known.is_some() {
                fsutil::keep_backup(&folder.join(KNOWN_HOSTS), &backups)?;
            }
            let backup = if kept.auto {
                fsutil::auto_backup
            } else {
                fsutil::backup
            };
            if config.is_some() {
                backup(&folder.join(CONFIG), &backups)?;
            }
            if known.is_some() {
                backup(&folder.join(KNOWN_HOSTS), &backups)?;
            }
        }
        let next = generation
            .map_or(Some(1), |g| g.checked_add(1))
            .ok_or_else(|| Error::InvalidInput("no generation left".into()))?;
        let folder = self.dir.join(next.to_string());
        // Left by a change that stopped before `current` named it.
        remove_folder(&folder)?;
        fsutil::ensure_private_dir(&folder)?;
        let config = config.unwrap_or(&current.config);
        let known = known.unwrap_or(&current.known_hosts);
        fsutil::write_new(&folder.join(CONFIG), config.as_bytes(), 0o600)?;
        fsutil::write_new(&folder.join(KNOWN_HOSTS), known.as_bytes(), 0o600)?;
        // The one step that switches from the old pair to the new.
        fsutil::atomic_write_private(&self.dir.join(CURRENT), format!("{next}\n").as_bytes())?;
        self.sweep(next);
        Ok(())
    }

    /// Removes every generation's folder but `keep`'s, and the temporary
    /// files of writes that stopped halfway. Best effort: what stays goes
    /// next time.
    fn sweep(&self, keep: u64) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let old = name
                .to_str()
                .and_then(|name| name.parse::<u64>().ok())
                .is_some_and(|generation| generation != keep);
            if old {
                let _ = remove_folder(&entry.path());
            }
        }
        fsutil::sweep_abandoned_temps(&self.dir);
    }
}

/// A trusted server key, from the `known_hosts` line the SSH client wrote.
struct Trusted {
    host: String,
    port: u16,
    key_type: String,
    key: String,
}

impl Trusted {
    fn parse(line: &str) -> sshkm_core::Result<Self> {
        let refuse = |why: &str| Error::InvalidInput(format!("not a trusted server key: {why}"));
        if line.contains(['\n', '\r']) {
            return Err(refuse("more than one line"));
        }
        let parsed = KnownHosts::parse(line);
        let ([entry], []) = (&parsed.entries()[..], &parsed.invalid_lines()[..]) else {
            return Err(refuse("not one host key"));
        };
        if entry.marker != HostMarker::None || entry.hashed {
            return Err(refuse("a marker or a hashed name"));
        }
        let [name] = &entry.hosts[..] else {
            return Err(refuse("not one host"));
        };
        let (host, port) = match name.strip_prefix('[') {
            Some(rest) => {
                let (host, port) = rest.split_once("]:").ok_or_else(|| refuse("a bad port"))?;
                (host, port.parse().map_err(|_| refuse("a bad port"))?)
            }
            None => (name.as_str(), 22),
        };
        let mut fields = line.split_whitespace().skip(1);
        let (Some(key_type), Some(key)) = (fields.next(), fields.next()) else {
            return Err(refuse("no key"));
        };
        // `KnownHosts::add_key` checks the rest: a plain host name (no
        // pattern) and a key of the type named.
        Ok(Self {
            host: host.to_owned(),
            port,
            key_type: key_type.to_owned(),
            key: key.to_owned(),
        })
    }
}

/// Fails if `text` is larger than `max` bytes.
fn bounded(text: &str, max: u64, what: &str) -> sshkm_core::Result<()> {
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > max {
        return Err(Error::InvalidInput(format!(
            "the carried {what} would be larger than {max} bytes"
        )));
    }
    Ok(())
}

/// Reads a regular file of at most `max` bytes as UTF-8.
fn read_text(path: &Path, max: u64) -> sshkm_core::Result<String> {
    let io_error = |error: io::Error| match error.kind() {
        io::ErrorKind::NotFound => Error::NotFound(path.display().to_string()),
        _ => Error::Io {
            context: path.display().to_string(),
            source: error,
        },
    };
    let file = fs::File::open(path).map_err(io_error)?;
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() {
        return Err(Error::InvalidInput(format!(
            "{} is not a file",
            path.display()
        )));
    }
    if meta.len() > max {
        return Err(Error::InvalidInput(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(Error::InvalidInput(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| Error::Parse(format!("{} is not valid UTF-8", path.display())))
}

/// Removes a folder and what is in it; nothing there is fine.
fn remove_folder(folder: &Path) -> sshkm_core::Result<()> {
    match fs::remove_dir_all(folder) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::Io {
            context: folder.display().to_string(),
            source: error,
        }),
    }
}

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}
