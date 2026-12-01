//! A dev profile of its own (`scripts/dev-profile.sh`): a dev build run with
//! `SSHKM_DEV_PROFILE=<name>` keeps its items in the system's credential
//! store under names of its own, so it never reads or overwrites the
//! installed app's device key or fingerprint/Touch ID keys. Its files are
//! apart already: the script gives it its own identifier (data folder,
//! single-instance lock) and home folder (`SSHKM_DEV_HOME`, `~/.ssh`).
//!
//! Builds with debug assertions only: a release build never reads the
//! variable, and its names are the installed app's.

use std::borrow::Cow;

/// The variable naming the profile.
#[cfg(debug_assertions)]
const PROFILE: &str = "SSHKM_DEV_PROFILE";

/// The credential store's service name `base`, as this run keeps it: with
/// the dev profile's name after it, if there is one.
pub fn keychain_service(base: &'static str) -> Cow<'static, str> {
    #[cfg(debug_assertions)]
    let profile = profile(std::env::var(PROFILE).ok());
    #[cfg(not(debug_assertions))]
    let profile: Option<String> = None;
    named(base, profile.as_deref())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dev_profile_has_keychain_names_of_its_own() {
        assert_eq!(
            named("SSH Key Manager vault", None),
            "SSH Key Manager vault"
        );
        let e2e = profile(Some("e2e".into()));
        assert_eq!(
            named("SSH Key Manager nearby", e2e.as_deref()),
            "SSH Key Manager nearby (dev profile e2e)"
        );
        for bad in ["", "../x", "a b", &"x".repeat(33)] {
            assert_eq!(profile(Some(bad.into())), None, "{bad}");
        }
        assert_eq!(profile(None), None);
    }
}
