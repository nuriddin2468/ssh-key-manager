//! The note that a recovery key made here isn't confirmed as saved yet.
//!
//! A new key ([`Vault::create`], [`Vault::new_recovery_key`]) is shown once,
//! until the user says that they saved it. A lock may take it off the screen
//! before that: by this note the app then reminds them after an unlock, and
//! shows the key again, which it reads from the open vault. The note holds
//! ids, nothing of the key.

use std::io;
use std::path::{Path, PathBuf};

use secrecy::SecretString;

use super::{Vault, canonical_recovery_key};
use crate::{Error, Result, fsutil};

/// In the note's second line, before the id of the key it is *not* of:
/// another is being made in its place.
const ANOTHER_KEY: &str = "not ";

/// The note, in the folder the app keeps its files in: the vault's id, and in
/// a second line the key's own. Without that line it is of any key the vault
/// is under.
#[derive(Debug, Clone)]
pub struct UnsavedKey {
    path: PathBuf,
}

impl UnsavedKey {
    /// The note's file name.
    pub const FILE: &'static str = "recovery-key-unsaved";

    /// The note in `folder`, whether there is one or not.
    pub fn new(folder: &Path) -> Self {
        Self {
            path: folder.join(Self::FILE),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Notes that the recovery key `vault` is under isn't saved.
    pub fn note(&self, vault: &Vault) -> Result<()> {
        let key = vault.recovery_key_id().unwrap_or_default();
        self.write(&format!("{}\n{key}", vault.vault_id()))
    }

    /// Notes that the key about to be made for `vault` isn't saved: the one it
    /// is under now stays as it was, saved or not.
    pub fn note_next(&self, vault: &Vault) -> Result<()> {
        self.write(&if self.is_of(vault) {
            vault.vault_id().to_owned()
        } else {
            let key = vault.recovery_key_id().unwrap_or_default();
            format!("{}\n{ANOTHER_KEY}{key}", vault.vault_id())
        })
    }

    /// The user confirmed the key as saved: the note goes, if there is one.
    pub fn saved(&self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(Error::io(error, &self.path))
            }
            _ => Ok(()),
        }
    }

    /// The user typed `key` to open `vault`, so they have it saved. That says
    /// nothing of the vault's own where it isn't that one: the key before it
    /// opens a file that another computer saved late.
    pub fn typed(&self, vault: &Vault, key: &SecretString) -> Result<()> {
        if vault.is_under(key) && self.is_of(vault) {
            self.saved()?;
        }
        Ok(())
    }

    /// Whether the recovery key `vault` is under isn't saved.
    pub fn is_of(&self, vault: &Vault) -> bool {
        self.key(vault).is_some()
    }

    /// The recovery key `vault` is under, while it isn't saved. `None` for
    /// another vault, for another key than the note is of, or a password that
    /// isn't a recovery key (a KeePass file's own).
    pub fn key(&self, vault: &Vault) -> Option<SecretString> {
        let noted = std::fs::read_to_string(&self.path).ok()?;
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
            .then(|| canonical_recovery_key(&vault.share_secret()))
            .flatten()
    }

    fn write(&self, note: &str) -> Result<()> {
        fsutil::atomic_write(&self.path, note.as_bytes(), 0o600)
    }
}
