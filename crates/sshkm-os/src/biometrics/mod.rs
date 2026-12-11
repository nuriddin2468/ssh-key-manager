//! Confirming the user with the system: Touch ID on macOS, Windows Hello on
//! Windows, the system password dialog (polkit) on Linux.
//!
//! - **macOS**: Touch ID only, through the Local Authentication framework
//!   (`LAPolicyDeviceOwnerAuthenticationWithBiometrics`). There is no fallback
//!   to the login password and no Apple Watch; if the user clicks the dialog's
//!   password button, [`authenticate`] returns [`Error::Cancelled`] and the app
//!   should ask for its own password instead. The system dialog reads
//!   "*App name* is trying to *reason*.", so phrase `reason` to fit
//!   ("unlock the password vault").
//! - **Windows**: Windows Hello with whatever the user has set up (face,
//!   fingerprint or PIN). `reason` is shown in the Windows Security dialog.
//!   When Windows Hello is not set up, [`authenticate`] returns
//!   [`Error::Unavailable`] rather than falling back to a password dialog.
//! - **Linux**: the desktop's polkit dialog, with the login password or, where
//!   `pam_fprintd` is in polkit's PAM stack, a finger. It needs the helper and
//!   the polkit action the `.deb` and `.rpm` install ([`Kind::SystemPassword`],
//!   [`Kind::Fingerprint`]; [`Availability::Blocked`] says what is missing).
//!   It only guards a bound key: [`authenticate`] is not offered there, since
//!   the dialog's text is fixed and can't say what is being approved.
//!
//! [`authenticate`] is a yes/no answer inside this process: it guards nothing
//! by itself. To bind a secret to the user's confirmation:
//!
//! - **Windows**: a Windows Hello key ([`create_bound_key`],
//!   [`sign_with_bound_key`]) signs a challenge only after the user's PIN,
//!   face or fingerprint, and the signature is the same every time, so a key
//!   derived from it exists nowhere at rest.
//! - **Linux**: the same two functions return the MAC of the challenge from
//!   a helper that answers only after polkit's dialog, joined with a random
//!   half kept in the Secret Service (see `docs/linux-device-unlock.md`).
//! - **macOS**: there is no equivalent without the data-protection keychain,
//!   which needs a provisioning profile. [`enrollment`] at least tells when
//!   fingerprints were added or removed.
//!
//! Every function blocks (the checks briefly, the prompts until the user
//! answers), so call them from a worker thread.

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod prompt;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as sys;

#[cfg(target_os = "windows")]
mod hello;
#[cfg(target_os = "windows")]
mod win;
#[cfg(target_os = "windows")]
use win as sys;

// Its pure parts are tested on every system.
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(target_os = "linux")]
use linux as sys;

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod unsupported;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
use unsupported as sys;

use secrecy::zeroize::Zeroizing;

use crate::{Error, Result};

/// Whether this platform has [`create_bound_key`]: Windows and Linux.
pub const BOUND_KEYS: bool = cfg!(any(target_os = "windows", target_os = "linux"));

/// Whether this platform's method can confirm other things ([`Kind::confirms`]):
/// macOS and Windows. Where it can't, [`authenticate`] always fails, so
/// there is no need to ask [`availability`] first.
pub const CONFIRMS: bool = cfg!(any(target_os = "macos", target_os = "windows"));

/// The method the platform offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// Touch ID on a Mac (built in or on a Magic Keyboard).
    TouchId,
    /// Windows Hello: face, fingerprint or PIN.
    WindowsHello,
    /// Linux: the polkit dialog with the login password.
    SystemPassword,
    /// Linux: the polkit dialog, which takes an enrolled finger (or the
    /// login password).
    Fingerprint,
}

impl Kind {
    /// Whether [`authenticate`] can confirm something with a reason the
    /// system shows: Touch ID and Windows Hello. polkit's dialog can't say
    /// what it confirms, so on Linux the method only unlocks the vault.
    pub const fn confirms(self) -> bool {
        matches!(self, Self::TouchId | Self::WindowsHello)
    }
}

/// Linux: what keeps the system password dialog from being used, when the
/// user or an admin can do something about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Blocker {
    /// The `AppImage`, which can't install the helper and the polkit action:
    /// the `.deb` or `.rpm` can.
    NeedsPackage,
    /// The `.deb` or `.rpm` is installed, but the helper or the polkit action
    /// is missing: reinstalling it puts them back.
    Incomplete,
    /// `pkexec` is not installed.
    NeedsPkexec,
    /// No Secret Service (GNOME Keyring, KDE Wallet, …) to keep the key's
    /// second half.
    NeedsKeyring,
    /// A polkit rule lets the action run without a password, so any program
    /// running as the user could unlock silently.
    PasswordlessRule,
}

/// Whether [`authenticate`] can show a prompt right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// The prompt can be shown.
    Available(Kind),
    /// It cannot; the text says why, in English, for logs (no hardware,
    /// nothing enrolled, disabled by policy, unsupported platform, …).
    Unavailable(String),
    /// Linux: it cannot until something is installed or changed; the text
    /// says why, in English, for logs.
    Blocked(Blocker, String),
}

impl Availability {
    /// Whether the prompt can be shown.
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available(_))
    }

    /// The available method, if any.
    pub fn kind(&self) -> Option<Kind> {
        match self {
            Self::Available(kind) => Some(*kind),
            Self::Unavailable(_) | Self::Blocked(..) => None,
        }
    }

    /// What the user or an admin could change, if anything.
    pub fn blocker(&self) -> Option<Blocker> {
        match self {
            Self::Blocked(blocker, _) => Some(*blocker),
            Self::Available(_) | Self::Unavailable(_) => None,
        }
    }
}

/// Checks whether biometric confirmation can be used now.
///
/// The answer can change at any time (a fingerprint is added, a Magic
/// Keyboard is unplugged, a Mac's lid is closed), so check again before
/// offering it.
pub fn availability() -> Availability {
    sys::availability()
}

/// Asks the user to confirm with Touch ID or Windows Hello, and blocks until
/// they do, cancel or fail.
///
/// `reason` is shown in the system prompt and must not be empty.
///
/// Errors: [`Error::Cancelled`] when the user dismisses the prompt (or picks
/// the password fallback on macOS), [`Error::Failed`] when they are not
/// recognised or are locked out after too many attempts, and
/// [`Error::Unavailable`] when no biometric method can be used, and always on
/// Linux (see [`Kind::confirms`]).
pub fn authenticate(reason: &str) -> Result<()> {
    if reason.trim().is_empty() {
        return Err(Error::Failed("the prompt reason must not be empty".into()));
    }
    sys::authenticate(reason)
}

/// Creates the bound key `name` for this user, replacing one of that name,
/// and returns its answer to `challenge`.
///
/// - **Windows**: a Windows Hello key; the answer is its signature. The user
///   confirms twice (once for the new key, once for the signature).
/// - **Linux**: a new random half in the Secret Service; the answer is the
///   helper's MAC of `challenge` and that half. The user confirms once, in
///   the polkit dialog.
///
/// The answer is deterministic: [`sign_with_bound_key`] with the same name
/// and challenge returns the same bytes until the key is replaced or
/// deleted, or Windows Hello is reset. Use it as key material (through a
/// KDF), never store it.
///
/// Errors: [`Error::Cancelled`], [`Error::Failed`], [`Error::Unavailable`]
/// (Linux: no agent to show the dialog, or a rule that would skip it), and
/// [`Error::Unsupported`] on macOS.
pub fn create_bound_key(name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(target_os = "windows")]
    {
        hello::create(name, challenge)
    }
    #[cfg(target_os = "linux")]
    {
        linux::create(name, challenge)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (name, challenge);
        Err(Error::Unsupported)
    }
}

/// The bound key `name`'s answer to `challenge`, after the user confirms
/// with Windows Hello or in the polkit dialog. [`Error::NotFound`] when the
/// key is gone (Linux: the Secret Service half, which is also deleted when a
/// polkit rule now lets the helper run without a password).
pub fn sign_with_bound_key(name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(target_os = "windows")]
    {
        hello::sign(name, challenge)
    }
    #[cfg(target_os = "linux")]
    {
        linux::sign(name, challenge)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (name, challenge);
        Err(Error::Unsupported)
    }
}

/// Deletes the bound key `name` (Linux: its Secret Service half); a missing
/// key, or macOS, is not an error.
pub fn delete_bound_key(name: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        hello::delete(name)
    }
    #[cfg(target_os = "linux")]
    {
        linux::delete(name)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = name;
        Ok(())
    }
}

/// macOS: an opaque value that changes whenever fingerprints are added to or
/// removed from Touch ID (Local Authentication's policy domain state). Store a
/// hash of it with whatever Touch ID guards, and compare after each prompt.
/// It may also change with a major macOS update. `None` when Touch ID can't
/// be used now, and on other platforms.
pub fn enrollment() -> Option<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        macos::enrollment()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_helpers() {
        let yes = Availability::Available(Kind::TouchId);
        assert!(yes.is_available());
        assert_eq!(yes.kind(), Some(Kind::TouchId));
        let no = Availability::Unavailable("nothing enrolled".into());
        assert!(!no.is_available());
        assert_eq!(no.kind(), None);
        assert_eq!(no.blocker(), None);
        let blocked = Availability::Blocked(Blocker::NeedsPackage, "AppImage".into());
        assert!(!blocked.is_available());
        assert_eq!(blocked.kind(), None);
        assert_eq!(blocked.blocker(), Some(Blocker::NeedsPackage));
    }

    #[test]
    fn only_touch_id_and_windows_hello_confirm_other_things() {
        assert!(Kind::TouchId.confirms());
        assert!(Kind::WindowsHello.confirms());
        assert!(!Kind::SystemPassword.confirms());
        assert!(!Kind::Fingerprint.confirms());
    }

    #[test]
    fn empty_reason_is_rejected_before_any_prompt() {
        assert!(matches!(authenticate(""), Err(Error::Failed(_))));
        assert!(matches!(authenticate("  \n"), Err(Error::Failed(_))));
    }

    /// Only checks that the query returns without panicking; the answer
    /// depends on the machine.
    #[test]
    fn availability_does_not_panic() {
        let _ = availability();
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    #[test]
    fn unsupported_platforms_report_unavailable() {
        assert!(!availability().is_available());
        assert!(matches!(authenticate("unlock"), Err(Error::Unavailable(_))));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bound_keys_are_not_on_macos() {
        const { assert!(!BOUND_KEYS) };
        assert_eq!(create_bound_key("x", b"c").unwrap_err(), Error::Unsupported);
        assert_eq!(
            sign_with_bound_key("x", b"c").unwrap_err(),
            Error::Unsupported
        );
        assert!(delete_bound_key("x").is_ok());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn enrollment_is_macos_only() {
        assert!(enrollment().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_never_confirms_with_a_reason() {
        const { assert!(BOUND_KEYS) };
        assert!(matches!(authenticate("unlock"), Err(Error::Unavailable(_))));
    }

    /// Shows the real Touch ID / Windows Hello prompt. Run it at the machine
    /// with `cargo test -p sshkm-os -- --ignored real_prompt --nocapture`, or
    /// use `cargo run -p sshkm-os --example authenticate`.
    #[test]
    #[ignore = "shows a system prompt that a person must answer"]
    fn real_prompt() {
        println!("availability: {:?}", availability());
        println!("result: {:?}", authenticate("test the sshkm-os crate"));
    }
}
