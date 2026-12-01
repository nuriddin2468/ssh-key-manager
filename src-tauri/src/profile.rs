//! A dev profile of its own (`scripts/dev-profile.sh`): a dev build run with
//! `SSHKM_DEV_PROFILE=<name>` and `SSHKM_DEV_HOME=<folder>` touches nothing
//! of the app installed on this computer, nor the user's own SSH files:
//!
//! - its items in the system's credential store, and its Windows Hello keys,
//!   go by names of their own ([`keychain_service`]), so it never reads or
//!   overwrites the installed app's device key or fingerprint/Touch ID keys;
//! - the browser bridge stays off ([`active`]): its endpoint file and the
//!   browsers' native messaging manifests are the installed app's;
//! - the system `ssh` it runs reads the profile's `~/.ssh/config` and keeps
//!   server keys in the profile's `known_hosts` ([`ssh_options`]);
//! - its files are apart already: the script gives it its own identifier
//!   (data folder, single-instance lock) and home folder (`~/.ssh`, project
//!   folders; [`sshkm_core::paths::home_dir`]).
//!
//! Builds with debug assertions only: a release build never reads the
//! variables, and its names are the installed app's.

use std::borrow::Cow;
use std::ffi::OsString;
use std::path::Path;

/// The variable naming the profile.
#[cfg(debug_assertions)]
const PROFILE: &str = "SSHKM_DEV_PROFILE";

/// The dev profile this run is in, if any.
fn name() -> Option<String> {
    #[cfg(debug_assertions)]
    {
        profile(std::env::var(PROFILE).ok())
    }
    #[cfg(not(debug_assertions))]
    {
        None
    }
}

/// Whether this run is in a dev profile.
pub fn active() -> bool {
    name().is_some()
}

/// The credential store's service name `base`, as this run keeps it: with
/// the dev profile's name after it, if there is one.
pub fn keychain_service(base: &'static str) -> Cow<'static, str> {
    named(base, name().as_deref())
}

fn named(base: &'static str, profile: Option<&str>) -> Cow<'static, str> {
    match profile {
        Some(name) => Cow::Owned(format!("{base} (dev profile {name})")),
        None => Cow::Borrowed(base),
    }
}

/// The dev profile's name, if `value` is one: letters, digits and dashes.
#[cfg(debug_assertions)]
fn profile(value: Option<String>) -> Option<String> {
    value.filter(|name| {
        !name.is_empty()
            && name.len() <= 32
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// The options that come first on each command line of the system `ssh`:
/// with a dev profile's home folder, its `~/.ssh/config` (`ssh` reads the
/// user's own by the account's home, whatever `HOME` says) and its
/// `known_hosts`, which `ssh` adds new server keys to. None otherwise.
pub fn ssh_options() -> Vec<OsString> {
    sshkm_core::paths::dev_home().map_or_else(Vec::new, |home| options_in(&home))
}

fn options_in(home: &Path) -> Vec<OsString> {
    let ssh = home.join(".ssh");
    let config = ssh.join("config");
    // `-F` names a file that must be there; `none` reads no file, as a
    // missing ~/.ssh/config does.
    let config = if config.is_file() {
        config.into_os_string()
    } else {
        "none".into()
    };
    // A config line: the path in quotes, for the spaces it may have.
    let mut known = OsString::from("UserKnownHostsFile=\"");
    known.push(ssh.join("known_hosts"));
    known.push("\"");
    vec!["-F".into(), config, "-o".into(), known]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dev_profile_has_keychain_names_of_its_own() {
        assert_eq!(
            named("SSH Key Manager vault", None),
            "SSH Key Manager vault"
        );
        assert_eq!(
            named("SSH Key Manager nearby", Some("e2e")),
            "SSH Key Manager nearby (dev profile e2e)"
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_profile_name_is_letters_digits_and_dashes() {
        assert_eq!(profile(Some("e2e".into())).as_deref(), Some("e2e"));
        for bad in ["", "../x", "a b", &"x".repeat(33)] {
            assert_eq!(profile(Some(bad.into())), None, "{bad}");
        }
        assert_eq!(profile(None), None);
    }

    #[test]
    fn ssh_reads_and_writes_the_profile_s_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("my home");
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        let known = format!(
            "UserKnownHostsFile=\"{}\"",
            ssh.join("known_hosts").display()
        );
        // No config yet: none is read, rather than the user's.
        assert_eq!(
            options_in(&home),
            [
                "-F".into(),
                OsString::from("none"),
                "-o".into(),
                known.clone().into()
            ]
        );
        std::fs::write(ssh.join("config"), "Host a\n").unwrap();
        assert_eq!(
            options_in(&home),
            [
                "-F".into(),
                ssh.join("config").into_os_string(),
                "-o".into(),
                known.into()
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn ssh_takes_the_options() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("home").join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(ssh.join("config"), "Host prod\n  HostName 10.0.0.5\n").unwrap();
        let mut command = std::process::Command::new("ssh");
        command
            .args(options_in(&dir.path().join("home")))
            .args(["-G", "--", "prod"]);
        let Ok(output) = command.output() else {
            return; // No ssh here.
        };
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("hostname 10.0.0.5"), "{text}");
        let known = ssh.join("known_hosts");
        assert!(
            text.lines()
                .any(|line| line == format!("userknownhostsfile {}", known.display())),
            "{text}"
        );
    }
}
