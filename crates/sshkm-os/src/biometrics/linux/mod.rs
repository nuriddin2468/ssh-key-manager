//! Device unlock on Linux: the system password dialog through polkit, and a
//! key half that only a "yes" there releases. See
//! `docs/linux-device-unlock.md` for the design and its trade-off.
//!
//! - The `.deb` and `.rpm` install the polkit action [`ACTION`] (`auth_self`
//!   every time) and the helper [`HELPER`] (`sshkm-unlock-helper`). `pkexec`
//!   checks the action against this process, which shows the desktop's
//!   dialog (GNOME Shell, KDE's agent; a finger where `pam_fprintd` is in the
//!   PAM stack), then runs the helper as [`HELPER_USER`]. The helper returns
//!   an HMAC of the vault's challenge under a secret of this user that only
//!   it can read.
//! - The other half is random, made each time device unlock is turned on,
//!   and kept in the Secret Service. [`create`] and [`sign`] return
//!   `mac ‖ half`: neither alone is worth anything.
//! - polkit's answer is checked before every run without a dialog: a rule
//!   that says "yes" without a password would let any program of the user
//!   run the helper silently, so that counts as unavailable.
//! - [`authenticate`] (a yes/no with a reason) is not offered: polkit's
//!   dialog text is fixed by the action and can't say what is being approved.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod decide;
mod exit;
mod flight;
mod pam;

#[cfg(target_os = "linux")]
mod live;

#[cfg(target_os = "linux")]
pub(super) use live::{authenticate, availability, create, delete, sign};

/// The polkit action, as the policy file names it.
pub(super) const ACTION: &str = "dev.sshkeymanager.desktop.unlock-vault";
/// The helper the `.deb` and `.rpm` install.
pub(super) const HELPER: &str = "/usr/libexec/ssh-key-manager/unlock-helper";
pub(super) const PKEXEC: &str = "/usr/bin/pkexec";
/// The system user the helper runs as; the packages create it.
pub(super) const HELPER_USER: &str = "sshkey-manager";
/// The helper's protocol, its only argument.
pub(super) const PROTOCOL: &str = "v1";
/// The Secret Service item that keeps the second half, per vault.
pub(super) const HALF_SERVICE: &str = "SSH Key Manager device unlock";
