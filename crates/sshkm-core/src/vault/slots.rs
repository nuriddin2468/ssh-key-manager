//! The key slots file (`vault.keys`) next to the database.
//!
//! The database's KeePass password — the *vault secret* — is never typed in
//! day-to-day use. Each slot holds a copy of it encrypted with
//! XChaCha20-Poly1305 under a different key:
//!
//! - `password`: a key derived from the master password with Argon2id;
//! - `device`: one per computer that turned on Touch ID or Windows Hello. Its
//!   key is random and kept in that computer's credential store (macOS), or
//!   derived from a Windows Hello signature that only the user's PIN, face or
//!   fingerprint can produce ([`bound_device_key`]). A vault in a synced folder
//!   can have several.
//!
//! There is one password slot, but for a new recovery key ([`Secrets`]). While
//! one is being made, a slot after it holds the next secret, under the same
//! master password, which opens the database whichever of the two it is under.
//! In a folder that other computers may have too, the secret before stays
//! afterwards, until the next change: one that was offline may still save the
//! database under it. Its slot is sealed for another purpose, so which of the
//! two is the newer is never guessed; a version that doesn't know that (0.13.0)
//! tries only the first slot, and keeps the others as they are. After a loss
//! the secret before has no slot: a file under it may be the lost device's.
//!
//! Losing this file loses no data: the recovery key opens the database alone.

use std::path::Path;

use base64ct::{Base64, Encoding};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{RecoveryTold, duplicate, kdf};
use crate::{Error, Result, fsutil};

const FORMAT: &str = "sshkm-vault-keys";
const VERSION: u32 = 1;
const MAX_SIZE: u64 = 64 * 1024;
/// Most password slots tried: the file may come from anywhere, and each
/// costs a key derivation. A change that starts with two makes it three.
const MAX_PASSWORDS: usize = 3;
/// What a password slot is sealed for.
const PASSWORD: &[u8] = b"password";
/// What the slot of a secret besides the first is sealed for ([`Beside`]).
const BESIDE: &[u8] = b"password beside";
/// What the secret before is sealed for with the one after it, and the key
/// for that derived for.
const BEFORE: &[u8] = b"secret before";

/// Argon2id cost for the master password: 128 MiB, 3 passes, 4 lanes —
/// a fraction of a second on a current laptop.
const APP_KDF_COST: (u32, u32, u32) = (128 * 1024, 3, 4);
/// The cost new slots get: the app's, except in tests ([`kdf::CHEAP`]).
const KDF_COST: (u32, u32, u32) = if kdf::CHEAP {
    (1024, 1, 1)
} else {
    APP_KDF_COST
};

/// Contents of the key slots file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeySlots {
    format: String,
    version: u32,
    /// Random id of this vault; names its item in the OS credential store.
    pub(crate) vault_id: String,
    slots: Vec<Slot>,
}

/// What every version of the file starts with.
#[derive(Deserialize)]
struct FileHeader {
    format: String,
    version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Slot {
    Password {
        kdf: Kdf,
        sealed: Sealed,
        /// The secret this one took the place of ([`Beside`]), sealed with
        /// this one, while both have a slot: the new recovery key and device
        /// unlock get to what is still under the old one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before: Option<Sealed>,
    },
    Device {
        id: String,
        sealed: Sealed,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kdf {
    algorithm: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Sealed {
    nonce: String,
    ciphertext: String,
}

/// A secret besides the one a slot holds.
#[derive(Clone)]
pub(crate) struct Beside {
    pub(crate) secret: SecretString,
    /// The slot's own secret took the place of this one, and this is told of
    /// that. `None` where which of the two is the newer isn't known: then the
    /// database stays under the one it is under.
    pub(crate) told: Option<RecoveryTold>,
}

/// The secret of a change under way, and what is told of it.
#[derive(Clone)]
pub(crate) struct Next {
    pub(crate) secret: SecretString,
    pub(crate) told: Option<RecoveryTold>,
}

/// The vault secrets in the password slots.
#[derive(Clone)]
pub(crate) struct Secrets {
    /// The one the vault is under, or comes back under with the next save.
    pub(crate) first: SecretString,
    /// Another the database may come under: one saved late elsewhere.
    pub(crate) beside: Option<Beside>,
    /// The database may be under this one already, the copies the app keeps
    /// of it may not.
    pub(crate) next: Option<Next>,
}

impl Secrets {
    pub(crate) fn one(secret: &SecretString) -> Self {
        Self {
            first: duplicate(secret),
            beside: None,
            next: None,
        }
    }

    pub(crate) fn all(&self) -> impl Iterator<Item = &SecretString> {
        [
            Some(&self.first),
            self.beside.as_ref().map(|beside| &beside.secret),
            self.next.as_ref().map(|next| &next.secret),
        ]
        .into_iter()
        .flatten()
    }

    pub(crate) fn has(&self, secret: &SecretString) -> bool {
        self.all().any(|one| same(one, secret))
    }
}

/// How a [`Beside`] is written, before it is sealed.
#[derive(Serialize)]
struct BesideRef<'a> {
    secret: &'a str,
    told: Option<&'a RecoveryTold>,
}

#[derive(Deserialize)]
struct BesideText {
    secret: String,
    told: Option<RecoveryTold>,
}

impl Beside {
    fn to_text(&self) -> Result<SecretString> {
        serde_json::to_string(&BesideRef {
            secret: self.secret.expose_secret(),
            told: self.told.as_ref(),
        })
        .map(SecretString::from)
        .map_err(|e| Error::Parse(format!("serialising a key slot: {e}")))
    }

    /// Whether a file under it may be another computer's late save: not one the
    /// slot's own secret was made to cut off ([`RecoveryTold::cuts_off`]).
    pub(crate) fn opens(&self) -> bool {
        !self.told.as_ref().is_some_and(|told| told.cuts_off)
    }

    fn from_text(text: &SecretString) -> Result<Self> {
        let BesideText { secret, told } = serde_json::from_str(text.expose_secret())
            .map_err(|_| Error::Parse("a key slot".into()))?;
        Ok(Self {
            secret: secret.into(),
            told,
        })
    }
}

pub(crate) fn same(one: &SecretString, other: &SecretString) -> bool {
    one.expose_secret() == other.expose_secret()
}

/// Whether `path` holds a vault's key slots, of any version.
pub(super) fn is_slots(path: &Path) -> bool {
    read_file(path).ok().flatten().is_some_and(|bytes| {
        serde_json::from_slice::<FileHeader>(&bytes).is_ok_and(|header| header.format == FORMAT)
    })
}

impl KeySlots {
    pub(crate) fn new() -> Self {
        Self {
            format: FORMAT.into(),
            version: VERSION,
            vault_id: uuid::Uuid::new_v4().to_string(),
            slots: Vec::new(),
        }
    }

    /// Reads the file; `Ok(None)` when it does not exist.
    pub(crate) fn load(path: &Path) -> Result<Option<Self>> {
        Ok(Self::read(path)?.map(|(slots, _)| slots))
    }

    /// Reads the file together with its SHA-256, which a later write checks
    /// against ([`file_hash`]); `Ok(None)` when it does not exist.
    ///
    /// A file a newer version of the app wrote fails with
    /// [`Error::Unsupported`]; one that isn't a key slots file at all
    /// (damaged, cut short, too large) fails with [`Error::Parse`].
    pub(crate) fn read(path: &Path) -> Result<Option<(Self, [u8; 32])>> {
        let Some(bytes) = read_file(path)? else {
            return Ok(None);
        };
        // Its own format and version first: a newer version may have
        // changed everything else.
        if let Ok(header) = serde_json::from_slice::<FileHeader>(&bytes)
            && header.format == FORMAT
            && header.version > VERSION
        {
            return Err(Error::Unsupported(format!(
                "{} was written by a newer version of SSH Key Manager (version {}); \
                 update the app to open the vault",
                path.display(),
                header.version
            )));
        }
        let slots: Self = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Parse(format!("{}: {e}", path.display())))?;
        if slots.format != FORMAT || slots.version != VERSION {
            return Err(Error::Parse(format!(
                "{}: format {} version {}",
                path.display(),
                slots.format,
                slots.version
            )));
        }
        Ok(Some((slots, Sha256::digest(&bytes).into())))
    }

    /// Moves a damaged key slots file aside, as `<name>.damaged-<time>`, so
    /// a new one can take its place and the old one is still there to look
    /// at. Returns where it went.
    pub(crate) fn set_aside(path: &Path) -> Result<std::path::PathBuf> {
        let name = path
            .file_name()
            .map_or_else(|| "vault.keys".into(), |n| n.to_string_lossy().into_owned());
        let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut aside = path.with_file_name(format!("{name}.damaged-{stamp}"));
        let mut n = 1;
        while aside.exists() {
            aside = path.with_file_name(format!("{name}.damaged-{stamp}-{n}"));
            n += 1;
        }
        std::fs::rename(path, &aside).map_err(|e| Error::io(e, path))?;
        Ok(aside)
    }

    /// Writes the file and returns the SHA-256 of what was written.
    pub(crate) fn save(&self, path: &Path) -> Result<[u8; 32]> {
        let mut json = serde_json::to_vec_pretty(self)
            .map_err(|e| Error::Parse(format!("serialising key slots: {e}")))?;
        json.push(b'\n');
        if u64::try_from(json.len()).unwrap_or(u64::MAX) > MAX_SIZE {
            // It would never be read again.
            return Err(Error::invalid("the key slots are too large"));
        }
        fsutil::atomic_write(path, &json, 0o600)?;
        Ok(Sha256::digest(&json).into())
    }

    pub(crate) fn has_password(&self) -> bool {
        self.slots
            .iter()
            .any(|s| matches!(s, Slot::Password { .. }))
    }

    /// Ids of the device slots, one per computer with device unlock.
    pub(crate) fn device_ids(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|s| match s {
                Slot::Device { id, .. } => Some(id.clone()),
                Slot::Password { .. } => None,
            })
            .collect()
    }

    /// Replaces the password slots with one for `master`.
    pub(crate) fn set_password(
        &mut self,
        secret: &SecretString,
        master: &SecretString,
    ) -> Result<()> {
        self.set_password_at(KDF_COST, secret, master)
    }

    fn set_password_at(
        &mut self,
        cost: (u32, u32, u32),
        secret: &SecretString,
        master: &SecretString,
    ) -> Result<()> {
        let slot = password_slot(cost, secret, master, PASSWORD, None)?;
        self.slots.retain(|s| !matches!(s, Slot::Password { .. }));
        self.slots.push(slot);
        Ok(())
    }

    /// Replaces the password slots with one for `master` for each of
    /// `secrets`.
    pub(crate) fn set_passwords(&mut self, secrets: &Secrets, master: &SecretString) -> Result<()> {
        let Secrets {
            first,
            beside,
            next,
        } = secrets;
        // Only the newer secret leads to the older one: never while which that
        // is isn't known.
        let before = beside.as_ref().filter(|beside| beside.told.is_some());
        let mut slots = vec![password_slot(KDF_COST, first, master, PASSWORD, before)?];
        if let Some(beside) = beside.as_ref().filter(|beside| beside.opens()) {
            let text = beside.to_text()?;
            slots.push(password_slot(KDF_COST, &text, master, BESIDE, None)?);
        }
        if let Some(next) = next {
            let before = next.told.clone().map(|told| Beside {
                secret: duplicate(first),
                told: Some(told),
            });
            let secret = &next.secret;
            slots.push(password_slot(
                KDF_COST,
                secret,
                master,
                PASSWORD,
                before.as_ref(),
            )?);
        }
        self.slots.retain(|s| !matches!(s, Slot::Password { .. }));
        self.slots.extend(slots);
        Ok(())
    }

    /// The secret before `new`, without a master password, and whether the
    /// change to `new` is still under way.
    pub(crate) fn before(&self, new: &SecretString) -> Option<(Beside, bool)> {
        self.passwords()
            .take(MAX_PASSWORDS)
            .enumerate()
            .find_map(|(place, slot)| Some((open_before(new, slot.before?)?, place > 0)))
    }

    /// Whether the first password slot says that its secret took the place of
    /// another one, and `secret` isn't that newer one.
    pub(crate) fn has_newer_than(&self, secret: &SecretString) -> bool {
        self.passwords()
            .next()
            .and_then(|slot| slot.before)
            .is_some_and(|before| open_before(secret, before).is_none())
    }

    /// The secret of a change under way ([`Secrets::next`]), sealed.
    pub(crate) fn under_way(&self) -> Option<&str> {
        self.passwords()
            .skip(1)
            .find(|slot| slot.before.is_some())
            .map(|slot| slot.sealed.ciphertext.as_str())
    }

    /// Whether there is more than one password slot.
    #[cfg(test)]
    pub(crate) fn two_passwords(&self) -> bool {
        self.passwords().nth(1).is_some()
    }

    /// The secrets that `master` opens, or [`Error::WrongPassphrase`].
    pub(crate) fn open_passwords(&self, master: &SecretString) -> Result<Secrets> {
        let slots: Vec<PasswordSlot<'_>> = self.passwords().take(MAX_PASSWORDS).collect();
        // The usual two hold the same: no need to derive a key twice.
        let twice = slots.len() == 2 && slots[0].before.is_some();
        let mut found: Option<Secrets> = None;
        let mut beside = None;
        let mut failed = None;
        for slot in &slots {
            let opened = derive(master, slot.kdf).and_then(|key| {
                open(&key, slot.sealed, PASSWORD)
                    .map(Ok)
                    .or_else(|_| open(&key, slot.sealed, BESIDE).map(Err))
            });
            match (opened, &mut found) {
                (Ok(Ok(secret)), None) => {
                    let before = slot.before.and_then(|before| open_before(&secret, before));
                    let done = twice && before.as_ref().is_some_and(Beside::opens);
                    found = Some(Secrets {
                        first: secret,
                        beside: before,
                        next: None,
                    });
                    if done {
                        break;
                    }
                }
                (Ok(Ok(secret)), Some(found)) if !same(&secret, &found.first) => {
                    let told = slot
                        .before
                        .and_then(|before| open_before(&secret, before))
                        .and_then(|before| before.told);
                    found.next = Some(Next { secret, told });
                }
                (Ok(Ok(_)), Some(_)) => {}
                (Ok(Err(text)), _) => beside = Beside::from_text(&text).ok(),
                (Err(error), _) => {
                    failed = failed.or(Some(error));
                    if twice {
                        // Both are written at once, for the same password.
                        break;
                    }
                }
            }
        }
        let mut found = found
            .ok_or(failed.unwrap_or_else(|| Error::NotFound("master password slot".into())))?;
        found.beside = found.beside.or(beside);
        Ok(found)
    }

    fn passwords(&self) -> impl Iterator<Item = PasswordSlot<'_>> {
        self.slots.iter().filter_map(|s| match s {
            Slot::Password {
                kdf,
                sealed,
                before,
            } => Some(PasswordSlot {
                kdf,
                sealed,
                before: before.as_ref(),
            }),
            Slot::Device { .. } => None,
        })
    }

    /// Adds a device slot and returns its id and new random key, to be kept
    /// in this computer's credential store.
    pub(crate) fn add_device(
        &mut self,
        secret: &SecretString,
    ) -> Result<(String, Zeroizing<[u8; 32]>)> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut());
        let id = self.add_device_key(secret, &key)?;
        Ok((id, key))
    }

    /// Adds a device slot that `key` opens, e.g. one from
    /// [`bound_device_key`], and returns its id.
    pub(crate) fn add_device_key(
        &mut self,
        secret: &SecretString,
        key: &[u8; 32],
    ) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let sealed = seal(key, secret, &device_purpose(&id))?;
        self.slots.push(Slot::Device {
            id: id.clone(),
            sealed,
        });
        Ok(id)
    }

    pub(crate) fn open_device(&self, id: &str, key: &[u8; 32]) -> Result<SecretString> {
        let sealed = self
            .slots
            .iter()
            .find_map(|s| match s {
                Slot::Device { id: slot, sealed } if slot == id => Some(sealed),
                _ => None,
            })
            .ok_or_else(|| Error::NotFound("device unlock slot".into()))?;
        open(key, sealed, &device_purpose(id))
    }

    pub(crate) fn remove_device(&mut self, id: &str) {
        self.slots
            .retain(|s| !matches!(s, Slot::Device { id: slot, .. } if slot == id));
    }

    pub(crate) fn remove_all_devices(&mut self) {
        self.slots.retain(|s| !matches!(s, Slot::Device { .. }));
    }
}

/// A password slot, borrowed.
struct PasswordSlot<'a> {
    kdf: &'a Kdf,
    sealed: &'a Sealed,
    before: Option<&'a Sealed>,
}

/// A slot for `secret`, sealed for `purpose` with a key derived from `master`
/// at a cost of its own (memory in KiB, passes, lanes), and the one `before`
/// it.
fn password_slot(
    (memory_kib, iterations, parallelism): (u32, u32, u32),
    secret: &SecretString,
    master: &SecretString,
    purpose: &[u8],
    before: Option<&Beside>,
) -> Result<Slot> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let kdf = Kdf {
        algorithm: "argon2id".into(),
        memory_kib,
        iterations,
        parallelism,
        salt: Base64::encode_string(&salt),
    };
    let key = derive(master, &kdf)?;
    let sealed = seal(&key, secret, purpose)?;
    let before = before
        .map(|before| seal(&before_key(secret), &before.to_text()?, BEFORE))
        .transpose()?;
    Ok(Slot::Password {
        kdf,
        sealed,
        before,
    })
}

fn open_before(new: &SecretString, before: &Sealed) -> Option<Beside> {
    let text = open(&before_key(new), before, BEFORE).ok()?;
    Beside::from_text(&text).ok()
}

/// What the secret before `new` is sealed with. That is a recovery key, which
/// is random, so it takes no slow derivation.
fn before_key(new: &SecretString) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(FORMAT.as_bytes()), new.expose_secret().as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(BEFORE, key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// SHA-256 of the key slots file as it is on disk now; `None` when there is
/// none. Compared with what was last read or written before every write, so a
/// change made elsewhere is never overwritten.
pub(crate) fn file_hash(path: &Path) -> Result<Option<[u8; 32]>> {
    Ok(read_file(path)?.map(|bytes| Sha256::digest(&bytes).into()))
}

fn read_file(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(e, path)),
    };
    if meta.len() > MAX_SIZE {
        return Err(Error::Parse(format!("{} is too large", path.display())));
    }
    std::fs::read(path)
        .map(Some)
        .map_err(|e| Error::io(e, path))
}

/// What Windows Hello signs to unlock a vault on this computer: fixed for a
/// vault, so the same key gives the same signature every time (RSA PKCS #1
/// v1.5 signatures are deterministic).
pub(crate) fn device_challenge(vault_id: &str) -> Vec<u8> {
    [
        b"SSH Key Manager vault device unlock v2\0".as_slice(),
        vault_id.as_bytes(),
    ]
    .concat()
}

/// The key of a device slot, derived from a Windows Hello signature of
/// [`device_challenge`]. Nothing that opens the slot is stored anywhere: it
/// takes the private key in Windows Hello, which signs only after the user's
/// PIN, face or fingerprint.
pub(crate) fn bound_device_key(signature: &[u8], vault_id: &str) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(FORMAT.as_bytes()), signature);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(&device_challenge(vault_id), key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

fn derive(master: &SecretString, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    if kdf.algorithm != "argon2id" {
        return Err(Error::Unsupported(format!(
            "key derivation {}",
            kdf.algorithm
        )));
    }
    // The file may come from anywhere (a synced folder): refuse a cost that
    // would exhaust memory or never finish before deriving anything.
    kdf::check_argon2(
        kdf.memory_kib.into(),
        kdf.iterations.into(),
        kdf.parallelism.into(),
    )?;
    let salt = decode(&kdf.salt)?;
    let config = argon2::Config {
        variant: argon2::Variant::Argon2id,
        version: argon2::Version::Version13,
        mem_cost: kdf.memory_kib,
        time_cost: kdf.iterations,
        lanes: kdf.parallelism,
        thread_mode: argon2::ThreadMode::Parallel,
        secret: &[],
        ad: &[],
        hash_length: 32,
    };
    let hash = Zeroizing::new(
        argon2::hash_raw(master.expose_secret().as_bytes(), &salt, &config)
            .map_err(|e| Error::invalid(format!("key derivation: {e}")))?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&hash);
    Ok(key)
}

/// Encrypts `secret` under `key`, for `purpose` only.
pub(crate) fn seal(key: &[u8; 32], secret: &SecretString, purpose: &[u8]) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: secret.expose_secret().as_bytes(),
                aad: &aad(purpose),
            },
        )
        .map_err(|_| Error::invalid("encryption failed"))?;
    Ok(Sealed {
        nonce: Base64::encode_string(&nonce),
        ciphertext: Base64::encode_string(&ciphertext),
    })
}

/// What [`seal`] encrypted, or [`Error::WrongPassphrase`].
pub(crate) fn open(key: &[u8; 32], sealed: &Sealed, purpose: &[u8]) -> Result<SecretString> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce: [u8; 24] = decode(&sealed.nonce)?
        .try_into()
        .map_err(|_| Error::Parse("bad nonce in key slots".into()))?;
    let ciphertext = decode(&sealed.ciphertext)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad(purpose),
                },
            )
            .map_err(|_| Error::WrongPassphrase)?,
    );
    let text = std::str::from_utf8(&plain).map_err(|_| Error::Parse("bad key slot".into()))?;
    Ok(SecretString::from(text.to_owned()))
}

fn device_purpose(id: &str) -> Vec<u8> {
    format!("device/{id}").into_bytes()
}

/// Binds a ciphertext to its slot, so one can't be swapped for another.
fn aad(purpose: &[u8]) -> Vec<u8> {
    [FORMAT.as_bytes(), b"/", purpose].concat()
}

fn decode(text: &str) -> Result<Vec<u8>> {
    Base64::decode_vec(text).map_err(|_| Error::Parse("bad base64 in key slots".into()))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn secret() -> SecretString {
        SecretString::from("ABCD-EFGH")
    }

    #[test]
    fn password_slot_round_trips_and_rejects_wrong_passwords() {
        let mut slots = KeySlots::new();
        slots
            .set_password(&secret(), &SecretString::from("hunter2"))
            .unwrap();
        let opened = slots.open_passwords(&"hunter2".into()).unwrap();
        assert_eq!(opened.first.expose_secret(), "ABCD-EFGH");
        let wrong = slots.open_passwords(&"hunter3".into());
        assert!(matches!(wrong, Err(Error::WrongPassphrase)));
    }

    /// Every other test makes its slots cheaply.
    #[test]
    fn a_slot_at_the_apps_own_cost_opens() {
        let mut slots = KeySlots::new();
        let master = SecretString::from("hunter2");
        slots
            .set_password_at(APP_KDF_COST, &secret(), &master)
            .unwrap();
        let Some(Slot::Password { kdf, .. }) = slots.slots.first() else {
            panic!("no password slot");
        };
        assert_eq!(
            (kdf.memory_kib, kdf.iterations, kdf.parallelism),
            (131_072, 3, 4)
        );
        let opened = slots.open_passwords(&master).unwrap();
        assert_eq!(opened.first.expose_secret(), "ABCD-EFGH");
    }

    #[test]
    fn device_slots_are_per_computer() {
        let mut slots = KeySlots::new();
        let (laptop, laptop_key) = slots.add_device(&secret()).unwrap();
        let (desktop, desktop_key) = slots.add_device(&secret()).unwrap();
        assert_eq!(slots.device_ids(), [laptop.clone(), desktop.clone()]);
        let opened = slots.open_device(&laptop, &laptop_key).unwrap();
        assert_eq!(opened.expose_secret(), "ABCD-EFGH");
        assert!(slots.open_device(&desktop, &desktop_key).is_ok());
        // One computer's key does not open another's slot.
        assert!(matches!(
            slots.open_device(&laptop, &desktop_key),
            Err(Error::WrongPassphrase)
        ));
        slots.remove_device(&laptop);
        assert_eq!(slots.device_ids(), std::slice::from_ref(&desktop));
        assert!(matches!(
            slots.open_device(&laptop, &laptop_key),
            Err(Error::NotFound(_))
        ));
        slots.remove_all_devices();
        assert_eq!(slots.device_ids(), Vec::<String>::new());
    }

    #[test]
    fn a_slot_cannot_be_moved_to_another_slot() {
        let mut slots = KeySlots::new();
        let (id, key) = slots.add_device(&secret()).unwrap();
        let Some(Slot::Device { sealed, .. }) = slots.slots.first().cloned() else {
            panic!("no device slot");
        };
        assert!(open(&key, &sealed, b"password").is_err());
        assert!(open(&key, &sealed, &device_purpose("other")).is_err());
        assert!(open(&key, &sealed, &device_purpose(&id)).is_ok());
    }

    #[test]
    fn a_planted_slot_with_a_huge_kdf_cost_is_refused() {
        // Memory; and a thread per lane each quarter pass, for hours.
        for (memory_kib, iterations, parallelism) in [(u32::MAX, 3, 4), (512 * 1024, 128, 65_536)] {
            let mut slots = KeySlots::new();
            slots
                .set_password(&secret(), &SecretString::from("pw"))
                .unwrap();
            for slot in &mut slots.slots {
                if let Slot::Password { kdf, .. } = slot {
                    kdf.memory_kib = memory_kib;
                    kdf.iterations = iterations;
                    kdf.parallelism = parallelism;
                }
            }
            assert!(matches!(
                slots.open_passwords(&SecretString::from("pw")),
                Err(Error::Unsupported(_))
            ));
        }
    }

    #[test]
    fn bound_device_keys_are_stable_per_signature_and_vault() {
        let signature = [7u8; 256];
        let key = bound_device_key(&signature, "vault-a");
        assert_eq!(*key, *bound_device_key(&signature, "vault-a"));
        assert_ne!(*key, *bound_device_key(&signature, "vault-b"));
        assert_ne!(*key, *bound_device_key(&[8u8; 256], "vault-a"));
        assert!(device_challenge("vault-a").ends_with(b"vault-a"));

        let mut slots = KeySlots::new();
        let id = slots.add_device_key(&secret(), &key).unwrap();
        let opened = slots.open_device(&id, &key).unwrap();
        assert_eq!(opened.expose_secret(), "ABCD-EFGH");
    }

    #[test]
    fn file_round_trips_and_keeps_one_password_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.keys");
        assert!(KeySlots::load(&path).unwrap().is_none());
        let mut slots = KeySlots::new();
        slots
            .set_password(&secret(), &SecretString::from("a"))
            .unwrap();
        slots
            .set_password(&secret(), &SecretString::from("b"))
            .unwrap();
        let written = slots.save(&path).unwrap();
        assert_eq!(file_hash(&path).unwrap(), Some(written));
        let (loaded, read) = KeySlots::read(&path).unwrap().unwrap();
        assert_eq!(read, written);
        assert_eq!(loaded.vault_id, slots.vault_id);
        assert!(loaded.has_password());
        assert_eq!(loaded.device_ids(), Vec::<String>::new());
        assert!(loaded.open_passwords(&SecretString::from("a")).is_err());
        assert!(loaded.open_passwords(&SecretString::from("b")).is_ok());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("ABCD"));
    }

    fn told(made: u32) -> RecoveryTold {
        RecoveryTold {
            made,
            ..RecoveryTold::default()
        }
    }

    fn beside(secret: &str, told: Option<RecoveryTold>) -> Beside {
        Beside {
            secret: secret.into(),
            told,
        }
    }

    /// The secrets `a` opens, by their places: `first`, `~beside`, with how
    /// many it was told were made, and `>next`.
    fn opened(slots: &KeySlots) -> String {
        let Secrets {
            first,
            beside,
            next,
        } = slots.open_passwords(&SecretString::from("a")).unwrap();
        let beside = beside.map(|Beside { secret, told }| {
            let made = told.map_or("?".into(), |told| told.made.to_string());
            format!("~{} {made}", secret.expose_secret())
        });
        let next = next.map(|next| format!(">{}", next.secret.expose_secret()));
        let texts = [Some(first.expose_secret().to_owned()), beside, next];
        texts.into_iter().flatten().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn while_the_secret_changes_the_password_opens_every_one() {
        let master = SecretString::from("a");
        let (old, new, last) = ("OLD", "NEW", "LAST");
        let secret = |text: &str| SecretString::from(text);
        let mut slots = KeySlots::new();
        slots.set_password(&secret(old), &master).unwrap();
        assert_eq!(opened(&slots), "OLD");
        // Under way: the one the database is under stays first.
        let mut secrets = Secrets {
            next: Some(Next {
                secret: secret(new),
                told: Some(told(1)),
            }),
            ..Secrets::one(&secret(old))
        };
        slots.set_passwords(&secrets, &master).unwrap();
        assert_eq!(opened(&slots), "OLD >NEW");
        let (before, under_way) = slots.before(&secret(new)).unwrap();
        assert!(same(&before.secret, &secret(old)) && under_way);
        assert_eq!(before.told, Some(told(1)));

        // Done, where the one before stays.
        secrets = Secrets {
            beside: Some(beside(old, Some(told(1)))),
            ..Secrets::one(&secret(new))
        };
        slots.set_passwords(&secrets, &master).unwrap();
        assert_eq!(opened(&slots), "NEW ~OLD 1");
        let (before, under_way) = slots.before(&secret(new)).unwrap();
        assert!(same(&before.secret, &secret(old)) && !under_way);
        // The older one leads nowhere, and a slot may say that it is older.
        assert!(slots.before(&secret(old)).is_none());
        assert!(slots.has_newer_than(&secret(old)) && !slots.has_newer_than(&secret(new)));

        // The next one, with that still there.
        secrets.next = Some(Next {
            secret: secret(last),
            told: Some(told(2)),
        });
        slots.set_passwords(&secrets, &master).unwrap();
        assert_eq!(opened(&slots), "NEW ~OLD 1 >LAST");
        let (before, _) = slots.before(&secret(last)).unwrap();
        assert!(same(&before.secret, &secret(new)));

        let wrong = slots.open_passwords(&SecretString::from("b"));
        assert!(matches!(wrong, Err(Error::WrongPassphrase)));
        // Any other planted one is never tried.
        let mut planted = slots.clone();
        let one = password_slot(KDF_COST, &secret("X"), &master, PASSWORD, None).unwrap();
        planted.slots.push(one);
        assert_eq!(opened(&planted), opened(&slots));
        slots.set_password(&secret(new), &master).unwrap();
        assert_eq!(opened(&slots), "NEW");
        assert!(!slots.two_passwords() && slots.before(&secret(new)).is_none());
    }

    #[test]
    fn of_two_that_arent_known_to_follow_each_other_neither_leads_to_the_other() {
        let secret = |text: &str| SecretString::from(text);
        let mut slots = KeySlots::new();
        let secrets = Secrets {
            beside: Some(beside("OTHER", None)),
            ..Secrets::one(&secret("ONE"))
        };
        slots.set_passwords(&secrets, &secret("a")).unwrap();
        assert_eq!(opened(&slots), "ONE ~OTHER ?");
        for one in ["ONE", "OTHER"] {
            assert!(slots.before(&secret(one)).is_none());
            assert!(!slots.has_newer_than(&secret(one)));
        }
    }

    /// What version 0.13.0 leaves of the slots when it writes them back, for
    /// device unlock.
    pub(crate) fn by_an_older_version(slots: &KeySlots) -> KeySlots {
        #[derive(Serialize, Deserialize)]
        #[serde(tag = "type", rename_all = "camelCase")]
        enum Older {
            Password { kdf: Kdf, sealed: Sealed },
            Device { id: String, sealed: Sealed },
        }
        let mut json = serde_json::to_value(slots).unwrap();
        let older: Vec<Older> = serde_json::from_value(json["slots"].take()).unwrap();
        json["slots"] = serde_json::to_value(older).unwrap();
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn slots_an_older_version_wrote_back_still_say_which_is_the_newer() {
        let secret = |text: &str| SecretString::from(text);
        let mut slots = KeySlots::new();
        let secrets = Secrets {
            beside: Some(beside("OLD", Some(told(1)))),
            ..Secrets::one(&secret("NEW"))
        };
        slots.set_passwords(&secrets, &secret("a")).unwrap();
        slots.add_device(&secret("NEW")).unwrap();
        let slots = by_an_older_version(&slots);
        assert!(slots.before(&secret("NEW")).is_none());
        assert_eq!(slots.device_ids().len(), 1);
        assert_eq!(opened(&slots), "NEW ~OLD 1");
    }

    #[test]
    fn slots_with_the_most_that_can_be_told_fit_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.keys");
        let told = RecoveryTold {
            after: (0..256).map(|n| format!("{n:043}=")).collect(),
            ..told(1)
        };
        let mut slots = KeySlots::new();
        let secrets = Secrets {
            beside: Some(beside("OLD", Some(told.clone()))),
            next: Some(Next {
                secret: "LAST".into(),
                told: Some(told),
            }),
            ..Secrets::one(&secret())
        };
        slots.set_passwords(&secrets, &"a".into()).unwrap();
        for _ in 0..8 {
            slots.add_device(&secret()).unwrap();
        }
        slots.save(&path).unwrap();
        assert!(KeySlots::load(&path).unwrap().is_some());
        // One that would never be read again isn't written.
        for _ in 0..200 {
            slots.add_device(&secret()).unwrap();
        }
        assert!(slots.save(&path).is_err());
        assert!(KeySlots::load(&path).unwrap().is_some());
    }
}
