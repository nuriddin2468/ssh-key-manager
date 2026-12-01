//! The host blocks and server keys the phone carries (`config` and
//! `known_hosts` in a private folder), as a sync reads and writes them:
//! each file written only if it is as the sync read it, a kept backup
//! before a sync's deletions, then a backup of the previous file and an
//! atomic replace (the core's `save`). The terminal (step H) reads the same
//! files.
//!
//! Unlike a computer, the phone has no other file `ssh` reads, so no server
//! key is left out for being trusted elsewhere.

use std::path::{Path, PathBuf};

use sshkm_core::config::SshConfig;
use sshkm_core::fsutil;
use sshkm_core::known_hosts::KnownHosts;
use sshkm_core::p2p::conversation::SyncWrite;

/// The phone's host files, in `folder`.
pub(crate) struct Hosts {
    folder: PathBuf,
}

impl Hosts {
    pub(crate) fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    fn config_path(&self) -> PathBuf {
        self.folder.join("config")
    }

    fn known_path(&self) -> PathBuf {
        self.folder.join("known_hosts")
    }

    fn backups(&self) -> PathBuf {
        self.folder.join("backups")
    }

    pub(crate) fn config(&self) -> sshkm_core::Result<SshConfig> {
        SshConfig::load(&self.config_path())
    }

    pub(crate) fn known(&self) -> sshkm_core::Result<KnownHosts> {
        KnownHosts::load(&self.known_path())
    }

    /// Writes what a sync changed, each file only if it is as the sync found
    /// it: an edit made meanwhile (a server key the terminal trusted) is
    /// never overwritten.
    pub(crate) fn write(&self, write: &SyncWrite) -> sshkm_core::Result<()> {
        let backups = self.backups();
        if let Some(config) = &write.config {
            let path = self.config_path();
            fsutil::ensure_revision(
                &path,
                &SshConfig::load(&path)?.revision(),
                &write.config_revision,
            )?;
            // The config as it was before the day's first sync deletions
            // outlives the rotation of backups.
            if write.deletes {
                fsutil::keep_backup(&path, &backups)?;
            }
            save(&path, |path| config.save(path, &backups))?;
        }
        if let Some(known) = &write.known {
            let path = self.known_path();
            let current = KnownHosts::load(&path)?;
            fsutil::ensure_revision(&path, &current.revision(), &write.known_revision)?;
            if *known != current {
                save(&path, |path| known.save(path, &backups))?;
            }
        }
        Ok(())
    }
}

fn save<T>(
    path: &Path,
    write: impl FnOnce(&Path) -> sshkm_core::Result<T>,
) -> sshkm_core::Result<()> {
    if let Some(parent) = path.parent() {
        fsutil::ensure_private_dir(parent)?;
    }
    write(path).map(drop)
}
