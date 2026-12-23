//! The user's own devices: whether two computers have the same vault, and
//! the names under which only they recognise each other on the network.
//!
//! Both come from [`OwnKey`], derived from 32 random bytes the vault keeps
//! in its custom data, encrypted with everything else (`sshkm.own.key`, see
//! `Vault::own_key`). The vault makes them the first time it needs them:
//! when the user starts adding a device, or this computer is announced to
//! the user's other devices. They go with the vault file to a new device,
//! and two computers that share the file through a synced folder find them
//! in it. Every computer with the vault has the key; nobody else learns
//! anything from what it makes. Nothing about it comes from the vault
//! secret, which for a KeePass file opened here is the user's own password:
//! a proof or a presence name is never something to test a guessed password
//! against. Once a device is marked lost the key is replaced too, so a computer
//! that is gone no longer has it.
//!
//! - **Proof.** In its `Hello` a side sends an HMAC of the session's
//!   handshake hash and its role. A peer with the same vault checks it; any
//!   other peer sees random bytes. Being bound to the session, a proof can't
//!   be replayed in another one.
//! - **Presence.** An own device announces itself under an HMAC of its
//!   device key and the current ten-minute window, so the name changes, says
//!   nothing about the device, and only the user's other devices can tell
//!   whose it is.
//! - **Session.** Own devices mix a key from it into their handshake, so a
//!   computer that connects to the port they announce learns nothing.
//! - **Copies.** The copies of the vault a sync sends are encrypted with a
//!   key for that session only, so two devices sync whichever recovery key
//!   each is under.

use std::fmt::{self, Write as _};

use base64ct::{Base64, Encoding};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use secrecy::SecretString;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::PeerKey;

/// Seconds a presence name lasts.
pub const PRESENCE_WINDOW: u64 = 600;

const SALT: &[u8] = b"sshkm own devices";
const PROOF_LABEL: &[u8] = b"sshkm own proof";
const PRESENCE_LABEL: &[u8] = b"sshkm presence";
const SESSION_LABEL: &[u8] = b"sshkm own session";
const DIGEST_LABEL: &[u8] = b"sshkm own sync digests";
const NAME_LABEL: &[u8] = b"sshkm own key name";
const COPY_LABEL: &[u8] = b"sshkm own sync copy";
/// Hex digits of a presence name.
const PRESENCE_LEN: usize = 16;
/// Hex digits of a key's name.
const NAME_LEN: usize = 32;

/// Bytes of the random value an [`OwnKey`] comes from.
pub const SEED_LEN: usize = 32;

/// The random value the vault keeps for its [`OwnKey`].
pub type Seed = Zeroizing<[u8; SEED_LEN]>;

/// A new random value for an [`OwnKey`].
pub fn new_seed() -> Seed {
    let mut seed = Zeroizing::new([0; SEED_LEN]);
    OsRng.fill_bytes(seed.as_mut());
    seed
}

/// The key own devices share, derived from the random value the vault
/// keeps for it.
#[derive(Clone)]
pub struct OwnKey(Zeroizing<[u8; 32]>);

impl OwnKey {
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let hkdf = Hkdf::<Sha256>::new(Some(SALT), seed);
        let mut key = Zeroizing::new([0; 32]);
        hkdf.expand(b"v2", key.as_mut())
            .unwrap_or_else(|_| unreachable!("32 bytes is a valid length"));
        Self(key)
    }

    /// What the user's devices call this key among themselves: it tells two
    /// keys apart and says nothing of either.
    pub fn name(&self) -> String {
        hex(&self.mac(NAME_LABEL).finalize().into_bytes()[..NAME_LEN / 2])
    }

    /// Proof that the side that is (or isn't) the `initiator` of the
    /// session with this handshake hash has this vault.
    pub fn proof(&self, hash: &[u8], initiator: bool) -> String {
        Base64::encode_string(&self.proof_mac(hash, initiator).finalize().into_bytes())
    }

    /// Whether `proof` is the peer's proof for this session: made with the
    /// same vault, by the side that is (or isn't) the `initiator`.
    pub fn verify(&self, hash: &[u8], initiator: bool, proof: &str) -> bool {
        Base64::decode_vec(proof)
            .is_ok_and(|bytes| self.proof_mac(hash, initiator).verify_slice(&bytes).is_ok())
    }

    /// The key own devices mix into their handshake ([`connect_own`]), so a
    /// computer without the vault learns nothing from the port they listen
    /// on for each other, not even the device key.
    ///
    /// [`connect_own`]: super::session::connect_own
    pub fn session_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.mac(SESSION_LABEL).finalize().into_bytes().into())
    }

    /// The name `device` announces itself under during `window`.
    pub fn presence_name(&self, device: &PeerKey, window: u64) -> String {
        let mut mac = self.mac(PRESENCE_LABEL);
        mac.update(device.as_bytes());
        mac.update(&window.to_be_bytes());
        hex(&mac.finalize().into_bytes()[..PRESENCE_LEN / 2])
    }

    /// Which of `devices` announces itself as `name` around `window` (the
    /// one before and after too, for clocks a little apart).
    pub fn recognize(&self, name: &str, devices: &[PeerKey], window: u64) -> Option<PeerKey> {
        let windows = [window.saturating_sub(1), window, window.saturating_add(1)];
        devices.iter().copied().find(|device| {
            windows
                .iter()
                .any(|w| self.presence_name(device, *w).eq_ignore_ascii_case(name))
        })
    }

    /// The key both own devices hash the vault's fields with for the
    /// digests they compare after a sync, so that even the encrypted
    /// channel carries no plain hash of a value.
    pub fn digest_key(&self) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&self.mac(DIGEST_LABEL).finalize().into_bytes());
        key
    }

    /// What the copies of the vault that cross in the session with this
    /// handshake hash are encrypted with, on both sides.
    pub fn copy_secret(&self, hash: &[u8]) -> SecretString {
        let mut mac = self.mac(COPY_LABEL);
        mac.update(hash);
        let bytes = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        SecretString::from(Base64::encode_string(bytes.as_slice()))
    }

    fn proof_mac(&self, hash: &[u8], initiator: bool) -> Hmac<Sha256> {
        let mut mac = self.mac(PROOF_LABEL);
        mac.update(hash);
        mac.update(&[u8::from(initiator)]);
        mac
    }

    fn mac(&self, label: &[u8]) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.0.as_ref())
            .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
        mac.update(label);
        mac
    }
}

impl fmt::Debug for OwnKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnKey(…)")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// The presence window of a time, in seconds since 1970.
pub fn window(unix_seconds: u64) -> u64 {
    unix_seconds / PRESENCE_WINDOW
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::Identity;

    fn key(seed: &str) -> OwnKey {
        let mut bytes = [0; SEED_LEN];
        bytes[..seed.len()].copy_from_slice(seed.as_bytes());
        OwnKey::from_seed(&bytes)
    }

    #[test]
    fn the_digest_key_is_the_vaults() {
        assert_eq!(
            *key("vault one").digest_key(),
            *key("vault one").digest_key()
        );
        assert_ne!(
            *key("vault one").digest_key(),
            *key("vault two").digest_key()
        );
    }

    #[test]
    fn copies_have_a_key_of_the_vault_and_the_session() {
        use secrecy::ExposeSecret;

        let secret = |seed, hash: [u8; 32]| key(seed).copy_secret(&hash);
        let ours = secret("vault one", [7; 32]);
        assert_eq!(ours.expose_secret().len(), 44);
        for (seed, hash, same) in [
            ("vault one", [7; 32], true),
            ("vault one", [8; 32], false),
            ("vault two", [7; 32], false),
        ] {
            let other = secret(seed, hash);
            assert_eq!(ours.expose_secret() == other.expose_secret(), same);
        }
    }

    #[test]
    fn a_keys_name_tells_keys_apart() {
        assert_eq!(key("vault one").name(), key("vault one").name());
        assert_ne!(key("vault one").name(), key("vault two").name());
        assert_eq!(key("vault one").name().len(), NAME_LEN);
    }

    #[test]
    fn a_new_seed_is_random() {
        assert_ne!(*new_seed(), *new_seed());
        assert_ne!(*new_seed(), [0; SEED_LEN]);
    }

    #[test]
    fn a_proof_holds_for_the_same_vault_session_and_role_only() {
        let (ours, other) = (key("vault one"), key("vault two"));
        let hash = [7; 32];
        let proof = ours.proof(&hash, true);
        assert!(key("vault one").verify(&hash, true, &proof));
        assert!(!other.verify(&hash, true, &proof));
        assert!(!ours.verify(&hash, false, &proof), "the other role");
        assert!(!ours.verify(&[8; 32], true, &proof), "another session");
        assert!(!ours.verify(&hash, true, "not base64!"));
        assert_ne!(ours.proof(&hash, true), other.proof(&hash, true));
    }

    #[test]
    fn presence_names_change_and_only_own_devices_tell_them_apart() {
        let ours = key("vault one");
        let (laptop, desktop) = (
            Identity::generate().unwrap().public(),
            Identity::generate().unwrap().public(),
        );
        let now = window(1_800_000_000);
        let name = ours.presence_name(&laptop, now);
        assert_eq!(name.len(), PRESENCE_LEN);
        assert!(name.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(name, ours.presence_name(&laptop, now + 1));
        assert_ne!(name, ours.presence_name(&desktop, now));
        assert_ne!(name, key("vault two").presence_name(&laptop, now));

        let devices = [desktop, laptop];
        assert_eq!(ours.recognize(&name, &devices, now), Some(laptop));
        assert_eq!(ours.recognize(&name, &devices, now + 1), Some(laptop));
        assert_eq!(ours.recognize(&name, &devices, now + 2), None);
        assert_eq!(key("vault two").recognize(&name, &devices, now), None);
    }

    #[test]
    fn the_session_key_belongs_to_the_vault() {
        assert_eq!(
            *key("vault one").session_key(),
            *key("vault one").session_key()
        );
        assert_ne!(
            *key("vault one").session_key(),
            *key("vault two").session_key()
        );
    }
}
