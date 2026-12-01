//! Apps autofill fills: which logins name them, and the certificates they
//! were signed with when the user first let them have one.
//!
//! A login names an app by its package in the address field,
//! `androidapp://<package>`, as `KeePassDX` and `Keepass2Android` write it. A
//! package name alone proves nothing (anyone can publish an app called
//! `com.mybank.app` outside the Play Store), so the first fill of each login
//! into an app asks the user, and the first fill into an app at all records
//! the certificates it is signed with. From then on that package gets
//! nothing unless it is signed the same way, or by a certificate the
//! recorded one handed over to (Android's key rotation, which the old key
//! signs); the user can forget the app in Settings to start over.
//!
//! The records live on this phone only, in `autofill-apps.json` next to the
//! vault in the app's private storage (no backup), never in the vault
//! itself:
//!
//! - they are about the apps installed on this phone; another device's apps
//!   are other apps, and a pin made on one device shouldn't vouch for an app
//!   on another;
//! - the vault syncs with the user's computers, and a field per app and
//!   certificate on every login would show up there, be merged, and grow
//!   with every phone;
//! - they hold no secret: package names, certificate fingerprints, entry
//!   ids. Losing them (a new vault, clearing the app's data) only means
//!   asking again.
//!
//! A file that can't be read (damaged, or written by a newer version) makes
//! every app wait: no app is filled, and nothing overwrites it, until the
//! user resets the list in Settings, which moves the file aside.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sshkm_core::{Error, Result};

/// How far autofill trusts the app asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AppTrust {
    /// Nothing was filled into this package yet: the first fill asks, and
    /// records the certificates it is signed with.
    New,
    /// Signed as it was when the user first let it have a login.
    Known,
    /// Signed by someone else than when the user first let it have a
    /// login: it may be a fake, and gets nothing.
    Changed,
    /// Android didn't say how it is signed: it gets nothing.
    Unverified,
    /// It has the package name of a browser on the allowlist, but not that
    /// browser's certificate: a fake, which gets nothing.
    FakeBrowser,
}

/// An app the user let have logins, as Settings lists it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AllowedApp {
    pub package_name: String,
    /// The titles of the logins it may have, those still in the vault.
    pub logins: Vec<String>,
    /// When the user first let it have one, in seconds since 1970.
    pub since: u64,
}

/// The package an entry's address names, `androidapp://<package>`.
pub fn package_of(address: &str) -> Option<&str> {
    let address = address.trim();
    let scheme = address.get(..SCHEME.len())?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return None;
    }
    let package = &address[SCHEME.len()..];
    let package = package.strip_suffix('/').unwrap_or(package);
    is_package_name(package).then_some(package)
}

const SCHEME: &str = "androidapp://";

/// Whether `name` is an Android package name: two or more parts separated
/// by dots, each a letter and then letters, digits or underscores.
pub fn is_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let mut parts = 0;
    for part in name.split('.') {
        let mut chars = part.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_alphabetic()) {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        parts += 1;
    }
    parts >= 2
}

/// A certificate's SHA-256 fingerprint as lowercase hex, from hex in any
/// case with or without colons (`AB:CD:…`); `None` if it isn't 32 bytes.
pub fn certificate(fingerprint: &str) -> Option<String> {
    let hex: String = fingerprint.trim().chars().filter(|c| *c != ':').collect();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// The fingerprints Android gave, normalised, without the ones that aren't.
pub fn certificates(fingerprints: &[String]) -> BTreeSet<String> {
    fingerprints.iter().filter_map(|f| certificate(f)).collect()
}

/// The file of apps the user let have logins.
#[derive(Debug)]
pub struct AllowedApps {
    path: PathBuf,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    version: u32,
    /// By package name.
    apps: BTreeMap<String, StoredApp>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredApp {
    /// SHA-256 of the certificates it was signed with at its first fill.
    certificates: BTreeSet<String>,
    /// Ids of the logins the user let it have.
    logins: BTreeSet<String>,
    /// Seconds since 1970.
    since: u64,
}

const VERSION: u32 = 1;

impl AllowedApps {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// How far `package` is trusted, signed now by `signers` and before, as
    /// its key rotation shows, by `past` (both normalised).
    pub fn trust(
        &self,
        package: &str,
        signers: &BTreeSet<String>,
        past: &BTreeSet<String>,
    ) -> Result<AppTrust> {
        if signers.is_empty() || !is_package_name(package) {
            return Ok(AppTrust::Unverified);
        }
        let stored = self.load()?;
        Ok(match stored.apps.get(package) {
            None => AppTrust::New,
            Some(app) if signed_as(app, signers, past) => AppTrust::Known,
            Some(_) => AppTrust::Changed,
        })
    }

    /// The ids of the logins the user let `package` have.
    pub fn logins(&self, package: &str) -> Result<BTreeSet<String>> {
        Ok(self
            .load()?
            .apps
            .remove(package)
            .map(|app| app.logins)
            .unwrap_or_default())
    }

    /// Records that the user let `package`, signed by `signers`, have the
    /// login `id`. The first time for a package, its certificates are
    /// recorded; after that they must match ([`AppTrust::Known`]), or
    /// nothing is recorded.
    pub fn allow(
        &self,
        package: &str,
        id: &str,
        signers: &BTreeSet<String>,
        past: &BTreeSet<String>,
    ) -> Result<()> {
        match self.trust(package, signers, past)? {
            AppTrust::New | AppTrust::Known => {}
            AppTrust::Changed | AppTrust::Unverified | AppTrust::FakeBrowser => {
                return Err(Error::InvalidInput(
                    "this app isn't the one the user allowed".into(),
                ));
            }
        }
        let mut stored = self.load()?;
        stored
            .apps
            .entry(package.to_owned())
            .or_insert_with(|| StoredApp {
                certificates: signers.clone(),
                logins: BTreeSet::new(),
                since: now(),
            })
            .logins
            .insert(id.to_owned());
        self.save(stored)
    }

    /// Every app the user let have logins, by package name, with the titles
    /// `title` finds for their logins' ids.
    pub fn list(&self, title: impl Fn(&str) -> Option<String>) -> Result<Vec<AllowedApp>> {
        Ok(self
            .load()?
            .apps
            .into_iter()
            .map(|(package_name, app)| AllowedApp {
                package_name,
                logins: app.logins.iter().filter_map(|id| title(id)).collect(),
                since: app.since,
            })
            .collect())
    }

    /// Forgets an app: its next fill asks again, and records how it is
    /// signed then. Returns whether it was there. A file that can't be read
    /// (damaged, or from a newer version of the app) is left as it is, and
    /// the error returned: [`Self::reset`] is the way out.
    pub fn forget(&self, package: &str) -> Result<bool> {
        let mut stored = self.load()?;
        let removed = stored.apps.remove(package).is_some();
        if removed {
            self.save(stored)?;
        }
        Ok(removed)
    }

    /// Starts over with no app allowed, for a file that can't be read: it is
    /// moved aside (`autofill-apps.damaged.json`, replacing an earlier one),
    /// not deleted, so a newer version of the app could still read it. Every
    /// app is asked again at its next fill.
    pub fn reset(&self) -> Result<()> {
        let aside = self.path.with_file_name(DAMAGED_FILE);
        match std::fs::rename(&self.path, &aside) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(Error::Io {
                context: self.path.display().to_string(),
                source,
            }),
        }
    }

    fn load(&self) -> Result<Stored> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Stored::default());
            }
            Err(source) => {
                return Err(Error::Io {
                    context: self.path.display().to_string(),
                    source,
                });
            }
        };
        let stored: Stored = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Parse("the list of apps allowed to fill".into()))?;
        if stored.version != VERSION {
            return Err(Error::Parse(
                "the list of apps allowed to fill, from another version".into(),
            ));
        }
        Ok(stored)
    }

    fn save(&self, mut stored: Stored) -> Result<()> {
        stored.version = VERSION;
        let json = serde_json::to_vec_pretty(&stored).map_err(|_| {
            Error::InvalidInput("the list of apps allowed to fill can't be written".into())
        })?;
        sshkm_core::fsutil::atomic_write_private(&self.path, &json)
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Whether an app signed now by `signers`, and before by `past`, is signed
/// as it was when recorded: every recorded certificate is one of them. A
/// rotated key is accepted because Android installs the new one only with
/// the old key's signature on it.
fn signed_as(app: &StoredApp, signers: &BTreeSet<String>, past: &BTreeSet<String>) -> bool {
    !app.certificates.is_empty()
        && app
            .certificates
            .iter()
            .all(|recorded| signers.contains(recorded) || past.contains(recorded))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The file's place in the vault's folder.
pub fn file_in(folder: &Path) -> PathBuf {
    folder.join(FILE)
}

const FILE: &str = "autofill-apps.json";
/// Where [`AllowedApps::reset`] moves a file that can't be read.
const DAMAGED_FILE: &str = "autofill-apps.damaged.json";
