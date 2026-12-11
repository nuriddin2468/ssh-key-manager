//! What the checks of [`super::availability`] add up to, apart from the
//! system they ask, so every outcome is tested without a desktop.

use super::super::{Availability, Blocker, Kind};
use crate::{Error, Result};

/// polkit's answer for the action, asked without letting it show a dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Authorization {
    /// Allowed without a password: a rule says so. Then any program running
    /// as the user could run the helper silently.
    Yes,
    /// Allowed after the user authenticates: what the action asks for.
    Challenge,
    /// Not allowed at all: not an active local session.
    No,
}

/// The questions [`availability`] asks, in order; each is asked only if the
/// ones before it passed.
pub(super) trait System {
    fn helper_installed(&self) -> bool;
    /// Why the installed helper doesn't work, if its last run said only
    /// reinstalling fixes it (and it wasn't replaced since).
    fn helper_broken(&self) -> Option<String>;
    fn pkexec_installed(&self) -> bool;
    /// Running from an `AppImage`.
    fn appimage(&self) -> bool;
    /// Whether polkit lists the action; `Err` when polkit can't be asked.
    fn action_registered(&self) -> Result<bool, String>;
    fn authorization(&self) -> Result<Authorization, String>;
    /// A Secret Service on the session bus.
    fn keyring(&self) -> bool;
    /// A finger is enrolled and the polkit PAM stack asks for it.
    fn fingerprint(&self) -> bool;
}

pub(super) const APPIMAGE: &str = "the AppImage can't install the system password dialog's polkit policy; the .deb or .rpm package can";
pub(super) const NO_HELPER: &str =
    "the device unlock helper is not installed; reinstall the .deb or .rpm package";
pub(super) const NO_PKEXEC: &str = "pkexec is not installed";
const NO_ACTION: &str =
    "polkit doesn't know the device unlock action; reinstall the .deb or .rpm package";
pub(super) const PASSWORDLESS: &str =
    "a polkit rule lets device unlock run without a password, so it can't protect the vault";
const NOT_ACTIVE: &str = "polkit refuses device unlock here: not an active local session";
const NO_KEYRING: &str = "no Secret Service (GNOME Keyring, KDE Wallet, …) is running";

pub(super) fn availability(system: &impl System) -> Availability {
    if !system.helper_installed() {
        return if system.appimage() {
            Availability::Blocked(Blocker::NeedsPackage, APPIMAGE.to_owned())
        } else {
            Availability::Blocked(Blocker::Incomplete, NO_HELPER.to_owned())
        };
    }
    if let Some(why) = system.helper_broken() {
        return Availability::Blocked(Blocker::Incomplete, why);
    }
    if !system.pkexec_installed() {
        return Availability::Blocked(Blocker::NeedsPkexec, NO_PKEXEC.to_owned());
    }
    match system.action_registered() {
        Ok(true) => {}
        Ok(false) => return Availability::Blocked(Blocker::Incomplete, NO_ACTION.to_owned()),
        Err(why) => return Availability::Unavailable(format!("polkit can't be asked: {why}")),
    }
    if let Err(error) = permitted(system.authorization()) {
        return match error {
            Error::Unavailable(why) if why == PASSWORDLESS => {
                Availability::Blocked(Blocker::PasswordlessRule, why)
            }
            Error::Unavailable(why) => Availability::Unavailable(why),
            other => Availability::Unavailable(other.to_string()),
        };
    }
    if !system.keyring() {
        return Availability::Blocked(Blocker::NeedsKeyring, NO_KEYRING.to_owned());
    }
    Availability::Available(if system.fingerprint() {
        Kind::Fingerprint
    } else {
        Kind::SystemPassword
    })
}

/// Whether polkit's answer lets the helper run: only after a password or a
/// finger. Asked again right before every run, since rules can change.
pub(super) fn permitted(answer: Result<Authorization, String>) -> Result<()> {
    match answer {
        Ok(Authorization::Challenge) => Ok(()),
        Ok(Authorization::Yes) => Err(Error::Unavailable(PASSWORDLESS.to_owned())),
        Ok(Authorization::No) => Err(Error::Unavailable(NOT_ACTIVE.to_owned())),
        Err(why) => Err(Error::Unavailable(format!("polkit can't be asked: {why}"))),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// A system that passes every check, with knobs to fail one, and a log
    /// of what was asked.
    #[allow(clippy::struct_excessive_bools, reason = "one switch per check")]
    struct Fake {
        helper: bool,
        broken: Option<String>,
        pkexec: bool,
        appimage: bool,
        action: Result<bool, String>,
        authorization: Result<Authorization, String>,
        keyring: bool,
        fingerprint: bool,
        asked: RefCell<Vec<&'static str>>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                helper: true,
                broken: None,
                pkexec: true,
                appimage: false,
                action: Ok(true),
                authorization: Ok(Authorization::Challenge),
                keyring: true,
                fingerprint: false,
                asked: RefCell::default(),
            }
        }
    }

    impl System for Fake {
        fn helper_installed(&self) -> bool {
            self.asked.borrow_mut().push("helper");
            self.helper
        }
        fn helper_broken(&self) -> Option<String> {
            self.asked.borrow_mut().push("broken");
            self.broken.clone()
        }
        fn pkexec_installed(&self) -> bool {
            self.asked.borrow_mut().push("pkexec");
            self.pkexec
        }
        fn appimage(&self) -> bool {
            self.appimage
        }
        fn action_registered(&self) -> Result<bool, String> {
            self.asked.borrow_mut().push("action");
            self.action.clone()
        }
        fn authorization(&self) -> Result<Authorization, String> {
            self.asked.borrow_mut().push("authorization");
            self.authorization.clone()
        }
        fn keyring(&self) -> bool {
            self.asked.borrow_mut().push("keyring");
            self.keyring
        }
        fn fingerprint(&self) -> bool {
            self.asked.borrow_mut().push("fingerprint");
            self.fingerprint
        }
    }

    fn blocker(availability: &Availability) -> Option<Blocker> {
        match availability {
            Availability::Blocked(blocker, _) => Some(*blocker),
            _ => None,
        }
    }

    #[test]
    fn everything_in_place_offers_the_system_password() {
        let fake = Fake::default();
        assert_eq!(
            availability(&fake),
            Availability::Available(Kind::SystemPassword)
        );
        assert_eq!(
            *fake.asked.borrow(),
            [
                "helper",
                "broken",
                "pkexec",
                "action",
                "authorization",
                "keyring",
                "fingerprint"
            ]
        );
    }

    #[test]
    fn an_enrolled_finger_offers_the_fingerprint() {
        let fake = Fake {
            fingerprint: true,
            ..Fake::default()
        };
        assert_eq!(
            availability(&fake),
            Availability::Available(Kind::Fingerprint)
        );
    }

    #[test]
    fn the_appimage_without_the_package_says_so() {
        let fake = Fake {
            helper: false,
            appimage: true,
            ..Fake::default()
        };
        let result = availability(&fake);
        assert_eq!(
            result,
            Availability::Blocked(Blocker::NeedsPackage, APPIMAGE.into())
        );
        // Nothing else is asked: no D-Bus calls for a copy that can't use it.
        assert_eq!(*fake.asked.borrow(), ["helper"]);
    }

    #[test]
    fn a_missing_piece_blocks_with_its_reason() {
        let cases = [
            (
                Fake {
                    helper: false,
                    ..Fake::default()
                },
                Blocker::Incomplete,
            ),
            (
                Fake {
                    broken: Some("refused the request; reinstall".into()),
                    ..Fake::default()
                },
                Blocker::Incomplete,
            ),
            (
                Fake {
                    pkexec: false,
                    ..Fake::default()
                },
                Blocker::NeedsPkexec,
            ),
            (
                Fake {
                    action: Ok(false),
                    ..Fake::default()
                },
                Blocker::Incomplete,
            ),
            (
                Fake {
                    keyring: false,
                    ..Fake::default()
                },
                Blocker::NeedsKeyring,
            ),
        ];
        for (fake, expected) in cases {
            let result = availability(&fake);
            assert_eq!(blocker(&result), Some(expected), "{result:?}");
            assert!(!result.is_available());
        }
    }

    /// A rule that says yes without a password would let any program of the
    /// user run the helper silently: unavailable, with a reason to show.
    #[test]
    fn yes_without_a_password_is_blocked() {
        let fake = Fake {
            authorization: Ok(Authorization::Yes),
            ..Fake::default()
        };
        assert_eq!(
            availability(&fake),
            Availability::Blocked(Blocker::PasswordlessRule, PASSWORDLESS.into())
        );
        assert!(!fake.asked.borrow().contains(&"keyring"));
    }

    #[test]
    fn no_session_or_no_polkit_is_plainly_unavailable() {
        for fake in [
            Fake {
                authorization: Ok(Authorization::No),
                ..Fake::default()
            },
            Fake {
                authorization: Err("no reply".into()),
                ..Fake::default()
            },
            Fake {
                action: Err("org.freedesktop.PolicyKit1 not found".into()),
                ..Fake::default()
            },
        ] {
            let result = availability(&fake);
            assert!(matches!(result, Availability::Unavailable(_)), "{result:?}");
        }
    }

    #[test]
    fn only_a_challenge_permits_a_run() {
        assert_eq!(permitted(Ok(Authorization::Challenge)), Ok(()));
        assert_eq!(
            permitted(Ok(Authorization::Yes)),
            Err(Error::Unavailable(PASSWORDLESS.into()))
        );
        assert!(matches!(
            permitted(Ok(Authorization::No)),
            Err(Error::Unavailable(_))
        ));
        assert!(matches!(
            permitted(Err("gone".into())),
            Err(Error::Unavailable(_))
        ));
    }
}
