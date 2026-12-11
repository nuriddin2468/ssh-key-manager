//! The checks and the helper run against the real system: polkit and
//! fprintd on the system bus, the Secret Service on the session bus, and
//! `pkexec`.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use zbus::blocking::{Connection, connection, fdo::DBusProxy};
use zbus::names::BusName;
use zbus::zvariant::{OwnedObjectPath, Value};

use super::decide::{self, Authorization, System};
use super::exit::{self, Mac};
use super::flight::Flights;
use super::{ACTION, HALF_SERVICE, HELPER, HELPER_USER, PKEXEC, PROTOCOL, pam};
use crate::biometrics::Availability;
use crate::{Error, Result, secret_store};

const POLKIT: &str = "org.freedesktop.PolicyKit1";
const POLKIT_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const POLKIT_IFACE: &str = "org.freedesktop.PolicyKit1.Authority";
const FPRINT: &str = "net.reactivated.Fprint";
const SECRETS: &str = "org.freedesktop.secrets";
/// How long a check may take; fprintd may have to start first.
const TIMEOUT: Duration = Duration::from_secs(5);
const CANT_CONFIRM: &str = "the system password dialog can't show what it confirms";

/// One `pkexec` at a time; see [`Flights`].
static FLIGHTS: Flights<Mac> = Flights::new();

/// The reason the helper's last run said only reinstalling fixes it, and
/// the helper's modification time then: reported as an incomplete install
/// until the helper is replaced (a reinstall) or runs well.
static BROKEN: Mutex<Option<(String, Option<SystemTime>)>> = Mutex::new(None);

fn helper_modified() -> Option<SystemTime> {
    std::fs::metadata(HELPER)
        .and_then(|meta| meta.modified())
        .ok()
}

pub(in crate::biometrics) fn availability() -> Availability {
    decide::availability(&Live)
}

pub(in crate::biometrics) fn authenticate(_reason: &str) -> Result<()> {
    Err(Error::Unavailable(CANT_CONFIRM.into()))
}

/// A new half in the Secret Service under `name`, and the helper's MAC of
/// `challenge` after the system dialog: `mac ‖ half`. The half is stored
/// only once the dialog said yes.
pub(in crate::biometrics) fn create(name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut half = Zeroizing::new([0u8; 32]);
    getrandom::fill(half.as_mut())
        .map_err(|e| Error::Unavailable(format!("no random bytes: {e}")))?;
    let mac = FLIGHTS.run(challenge, || run_helper(challenge))?;
    let hex = Zeroizing::new(hex(half.as_ref()));
    secret_store::set(
        HALF_SERVICE,
        name,
        &SecretString::from(hex.as_str().to_owned()),
    )?;
    Ok(join(&mac, &half))
}

/// The half under `name` (no dialog), then the helper's MAC after the
/// system dialog. [`Error::NotFound`] when the half is gone, or was deleted
/// now because a rule lets the helper run without a password.
pub(in crate::biometrics) fn sign(name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let Some(stored) = secret_store::get(HALF_SERVICE, name)? else {
        return Err(Error::NotFound(
            "the keyring's half of the device key is gone".into(),
        ));
    };
    let half = unhex(stored.expose_secret()).ok_or_else(|| {
        Error::NotFound("the keyring's half of the device key is unreadable".into())
    })?;
    let mac = FLIGHTS
        .run(challenge, || run_helper(challenge))
        .map_err(|error| unprotected(name, error))?;
    Ok(join(&mac, &half))
}

/// With a rule that lets the helper run without a password, the half is
/// all that stands between any program of the user and the vault: it is
/// deleted, and [`Error::NotFound`] tells the app to turn device unlock off
/// (and drop the vault's slot) until the rule is gone.
fn unprotected(name: &str, error: Error) -> Error {
    match error {
        Error::Unavailable(why) if why == decide::PASSWORDLESS => {
            let deleted = match delete(name) {
                Ok(()) => "its half of the device key was deleted".to_owned(),
                Err(error) => {
                    // The keyring's error, never the half.
                    log::warn!(
                        "device unlock: a polkit rule skips the password, and the keyring's half could not be deleted: {error}"
                    );
                    format!("its half of the device key could not be deleted: {error}")
                }
            };
            Error::NotFound(format!("{why}; {deleted}"))
        }
        other => other,
    }
}

/// Deletes the half: the helper's secret is the user's, shared by vaults,
/// and worth nothing without it.
pub(in crate::biometrics) fn delete(name: &str) -> Result<()> {
    secret_store::delete(HALF_SERVICE, name)
}

fn join(mac: &[u8; 32], half: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(64));
    out.extend_from_slice(mac);
    out.extend_from_slice(half);
    out
}

/// Checks polkit's answer, then runs the helper through `pkexec`, which
/// shows the dialog. Blocks until the user answers.
fn run_helper(challenge: &[u8]) -> Result<Mac> {
    if !Live.helper_installed() {
        return Err(Error::Unavailable(decide::NO_HELPER.into()));
    }
    if !Live.pkexec_installed() {
        return Err(Error::Unavailable(decide::NO_PKEXEC.into()));
    }
    decide::permitted(Live.authorization())?;
    // A clean environment: pkexec refuses odd values (a SHELL not in
    // /etc/shells), and the helper needs none.
    let mut child = Command::new(PKEXEC)
        .args([
            "--disable-internal-agent",
            "--user",
            HELPER_USER,
            HELPER,
            PROTOCOL,
        ])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Unavailable(format!("can't start pkexec: {e}")))?;
    // At most 1 KiB, which the pipe takes whole before the dialog is done.
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(challenge)
            .map_err(|e| Error::Unavailable(format!("can't give pkexec the challenge: {e}")))?;
    }
    let ended = exit::wait(child, exit::DIALOG_LIMIT)?;
    let outcome = exit::outcome(ended.code, &ended.stdout, &ended.stderr);
    let mut broken = BROKEN.lock().unwrap_or_else(PoisonError::into_inner);
    match &outcome {
        Ok(_) => *broken = None,
        Err(Error::Unavailable(why)) if why.ends_with(exit::REINSTALL) => {
            *broken = Some((why.clone(), helper_modified()));
        }
        Err(_) => {}
    }
    outcome
}

/// The system as it is.
struct Live;

impl System for Live {
    fn helper_installed(&self) -> bool {
        Path::new(HELPER).is_file()
    }

    fn helper_broken(&self) -> Option<String> {
        let mut broken = BROKEN.lock().unwrap_or_else(PoisonError::into_inner);
        match broken.as_ref() {
            Some((why, modified)) if *modified == helper_modified() => Some(why.clone()),
            _ => {
                *broken = None;
                None
            }
        }
    }

    fn pkexec_installed(&self) -> bool {
        Path::new(PKEXEC).is_file()
    }

    fn appimage(&self) -> bool {
        std::env::var_os("APPIMAGE").is_some_and(|path| !path.is_empty())
    }

    fn action_registered(&self) -> Result<bool, String> {
        let bus = system_bus().map_err(|e| e.to_string())?;
        let reply = bus
            .call_method(
                Some(POLKIT),
                POLKIT_PATH,
                Some(POLKIT_IFACE),
                "EnumerateActions",
                &("",),
            )
            .map_err(|e| e.to_string())?;
        let actions: Vec<ActionDescription> =
            reply.body().deserialize().map_err(|e| e.to_string())?;
        Ok(actions.iter().any(|action| action.0 == ACTION))
    }

    /// `CheckAuthorization` for this process (by its bus name, which polkit
    /// maps to the process), without user interaction. Without the details
    /// `pkexec` gives (`user`, `program`, `command_line`): polkit takes
    /// details only from trusted callers (root, the action's owner) and
    /// refuses the call otherwise, so a rule that says "yes" on those
    /// details alone isn't seen here.
    fn authorization(&self) -> Result<Authorization, String> {
        let bus = system_bus().map_err(|e| e.to_string())?;
        let name = bus
            .unique_name()
            .ok_or("no name on the system bus")?
            .to_string();
        let subject = (
            "system-bus-name",
            HashMap::from([("name", Value::from(name.as_str()))]),
        );
        let details: HashMap<&str, &str> = HashMap::new();
        let reply = bus
            .call_method(
                Some(POLKIT),
                POLKIT_PATH,
                Some(POLKIT_IFACE),
                "CheckAuthorization",
                &(subject, ACTION, details, 0u32, ""),
            )
            .map_err(|e| e.to_string())?;
        let (authorized, challenge, _details): (bool, bool, HashMap<String, String>) =
            reply.body().deserialize().map_err(|e| e.to_string())?;
        Ok(match (authorized, challenge) {
            (true, _) => Authorization::Yes,
            (false, true) => Authorization::Challenge,
            (false, false) => Authorization::No,
        })
    }

    fn keyring(&self) -> bool {
        let check = || -> zbus::Result<bool> {
            let bus = connection::Builder::session()?
                .method_timeout(TIMEOUT)
                .build()?;
            let dbus = DBusProxy::new(&bus)?;
            let name = BusName::try_from(SECRETS)?;
            Ok(dbus.name_has_owner(name)?
                || dbus
                    .list_activatable_names()?
                    .iter()
                    .any(|activatable| activatable.as_str() == SECRETS))
        };
        check().unwrap_or(false)
    }

    /// The PAM stack first (a file read); fprintd only if it is used there.
    fn fingerprint(&self) -> bool {
        let dirs = pam::DIRS.map(Path::new);
        pam::uses_fprintd(&dirs, pam::SERVICE) && finger_enrolled().unwrap_or(false)
    }
}

/// polkit's `ActionDescription`: id, description, message, vendor name and
/// URL, icon, the three implicit authorizations, annotations.
type ActionDescription = (
    String,
    String,
    String,
    String,
    String,
    String,
    u32,
    u32,
    u32,
    HashMap<String, String>,
);

fn system_bus() -> zbus::Result<Connection> {
    connection::Builder::system()?
        .method_timeout(TIMEOUT)
        .build()
}

/// Whether fprintd's default reader has a finger of this user; an empty
/// name means the caller. Starts fprintd if it isn't running.
fn finger_enrolled() -> zbus::Result<bool> {
    let bus = system_bus()?;
    let reply = bus.call_method(
        Some(FPRINT),
        "/net/reactivated/Fprint/Manager",
        Some("net.reactivated.Fprint.Manager"),
        "GetDefaultDevice",
        &(),
    )?;
    let device: OwnedObjectPath = reply.body().deserialize()?;
    let reply = bus.call_method(
        Some(FPRINT),
        device.as_str(),
        Some("net.reactivated.Fprint.Device"),
        "ListEnrolledFingers",
        &("",),
    )?;
    let fingers: Vec<String> = reply.body().deserialize()?;
    Ok(!fingers.is_empty())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let text = text.trim().as_bytes();
    if text.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let (pairs, _) = text.as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halves_round_trip_through_hex() {
        let half: [u8; 32] = std::array::from_fn(|i| u8::try_from(i * 5).unwrap());
        assert_eq!(*unhex(&hex(&half)).unwrap(), half);
        assert!(unhex("abc").is_none());
        assert!(unhex(&"x".repeat(64)).is_none());
    }

    #[test]
    fn the_key_is_the_mac_then_the_half() {
        let joined = join(&[1; 32], &[2; 32]);
        assert_eq!(&joined[..32], &[1; 32]);
        assert_eq!(&joined[32..], &[2; 32]);
    }

    #[test]
    fn yes_no_confirmation_is_not_offered() {
        assert!(matches!(authenticate("x"), Err(Error::Unavailable(_))));
    }

    /// Asks the real system; prints the answer. The result depends on the
    /// machine, so this only checks it doesn't panic.
    #[test]
    fn availability_does_not_panic_here() {
        println!("{:?}", availability());
    }
}
