//! Taking a lost device's SSH keys off a server.
//!
//! People copy one key pair to several computers, so this one may sign in
//! with the very key that is to go, and would then lock itself out: with a
//! file the app doesn't list, say, or an agent it doesn't know. So before
//! anything changes the app signs in and reads from `ssh`'s own log which
//! keys the server accepted (as `key_rotation` does for one). With a lost
//! one among them, or when the log doesn't say, the server stays as it is.
//! The other names of the account in the config are looked at too, as they
//! may sign in by another key; one that can't sign in now, such as a way in
//! through another network, doesn't hold the key unless the server accepted
//! a lost one for it.
//!
//! A phone's key gets the same look: what a device's record says can be any
//! other device's word.
//!
//! Both runs sign in by keys alone, over a connection of their own: over one
//! that is open already `ssh` shows no key.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sshkm_core::authorized_keys::{AuthorizedKey, AuthorizedKeys};
use sshkm_core::keys;
use tauri::{AppHandle, State};

use super::key_rotation::debug_message;
use super::remote::{
    COMMAND_ONLY, KeysChange, SshRun, change_server_keys_with, check_alias, combined, key_blob,
    run_ssh, with_timeout_note,
};
use super::vault_hosts::saved_secrets;
use super::{Shared, blocking};
use crate::askpass::Secrets;
use crate::error::{AppError, AppResult};
use crate::nearby::SharedNearby;
use crate::process::LogFile;
use crate::state::AppState;
use crate::types::ServerKeys;

/// Most other names of one account that are looked at.
const MAX_SAME: usize = 32;

/// A connection of its own, by keys alone, whose log names each key by its
/// SHA-256 fingerprint.
const BY_KEY: &[&str] = &[
    "-o",
    "ControlPath=none",
    "-o",
    "FingerprintHash=sha256",
    "-o",
    "PubkeyAuthentication=yes",
    "-o",
    "PreferredAuthentications=publickey",
    "-o",
    "PasswordAuthentication=no",
    "-o",
    "KbdInteractiveAuthentication=no",
];

/// What a server's `ssh` log says about how this computer signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub enum SignedInBy {
    /// Keys that stay, or it didn't sign in: `server` tells.
    Other,
    /// A key that was to go: nothing changed.
    LostKey,
    /// The log doesn't say which key: nothing changed.
    Unknown,
}

/// What taking a lost device's keys off a server did.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct KeysTakenOff {
    pub by: SignedInBy,
    /// The host `by` is about: the one named, or another name of its account.
    pub host: String,
    /// For [`SignedInBy::LostKey`], the fingerprint of that key.
    pub key: Option<String>,
    /// A lost key is still in the file read back after the change.
    pub left: bool,
    /// The run on the server; not read when nothing was to change.
    pub server: ServerKeys,
}

/// Which keys of which lost device to take off, as this computer knows them:
/// never a key the page sends.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct KeysToTakeOff {
    /// The lost device's key.
    pub device: String,
    pub fingerprints: Vec<String>,
    /// The user's computers, by device key, that haven't told their keys and
    /// use others, as the user says.
    pub sure: Vec<String>,
}

/// Takes a lost device's `keys` off the host `alias`. `same` are other hosts
/// of the config that may be the same account.
#[tauri::command]
pub async fn nearby_take_keys_off(
    app: AppHandle,
    state: State<'_, Shared>,
    nearby: State<'_, SharedNearby>,
    alias: String,
    same: Vec<String>,
    keys: KeysToTakeOff,
) -> AppResult<KeysTakenOff> {
    let nearby = Arc::clone(&nearby);
    blocking(&state, move |state| {
        for host in std::iter::once(&alias).chain(&same) {
            check_alias(host)?;
        }
        if same.len() > MAX_SAME {
            return Err(AppError::invalid("too many names of one server"));
        }
        let KeysToTakeOff {
            device,
            fingerprints,
            sure,
        } = &keys;
        let public_keys = nearby.lost_keys_to_take_off(device, fingerprints, sure)?;
        let blobs = public_keys
            .iter()
            .map(|key| key_blob(key))
            .collect::<AppResult<Vec<_>>>()?;
        let secrets =
            |host: &str| saved_secrets(state, &app, host).map(Secrets::without_login_secrets);
        for host in std::iter::once(&alias).chain(&same) {
            let (run, log) = sign_in(state, host, secrets(host)?)?;
            let (by, key) = match signed_in_by(&run, &log, fingerprints, &fingerprint_at) {
                By::Others => continue,
                By::Nothing if host != &alias => continue,
                By::Nothing => (SignedInBy::Other, None),
                By::Lost(key) => (SignedInBy::LostKey, Some(key)),
                By::Unknown => (SignedInBy::Unknown, None),
            };
            return Ok(KeysTakenOff {
                by,
                host: host.clone(),
                key,
                left: false,
                server: not_read(run, &log),
            });
        }
        let server = change_server_keys_with(
            state,
            &alias,
            &KeysChange::Remove(blobs),
            secrets(&alias)?,
            BY_KEY,
        )?;
        Ok(KeysTakenOff {
            by: SignedInBy::Other,
            host: alias.clone(),
            key: None,
            left: still_in(&server, fingerprints),
            server,
        })
    })
    .await
}

/// Signs in to `alias` by this computer's keys, and out again; returns the
/// run with `ssh`'s log.
fn sign_in(state: &AppState, alias: &str, secrets: Secrets) -> AppResult<(SshRun, String)> {
    let log = LogFile::create()?;
    let log_path = log.path().to_string_lossy().into_owned();
    let mut options = vec!["-v", "-E", &log_path];
    options.extend_from_slice(BY_KEY);
    options.extend_from_slice(COMMAND_ONLY);
    let run = run_ssh(
        state,
        alias,
        &options,
        &["exit"],
        secrets,
        None,
        Duration::from_secs(30),
    )?;
    let log = log.read();
    Ok((run, log))
}

/// The change went well, but the file read back after it has a lost key all
/// the same, in a line the server's `awk` reads another way.
fn still_in(server: &ServerKeys, lost: &[String]) -> bool {
    let left = |key: &AuthorizedKey| lost.contains(&key.fingerprint);
    server.ok && server.file.keys.iter().any(left)
}

/// How a run signed in, as far as lost keys go.
#[derive(Debug, PartialEq, Eq)]
enum By {
    /// By keys that stay.
    Others,
    /// The server accepted this lost one (its fingerprint), whether that was
    /// enough or not.
    Lost(String),
    /// The log doesn't say.
    Unknown,
    /// It didn't sign in, nor would it with a lost key, as far as is known.
    Nothing,
}

/// By which key a run signed in; `lost` are fingerprints.
fn signed_in_by(
    run: &SshRun,
    log: &str,
    lost: &[String],
    fingerprint_at: &dyn Fn(&str) -> Option<String>,
) -> By {
    // As `key_rotation`: 255 is `ssh`'s own failure, any other code the
    // remote command's.
    let signed_in = run.output.code.is_some_and(|code| code != 255);
    // A key the server accepted and whose passphrase wasn't there fails too:
    // the user signs in with it all the same.
    let accepted = accepted_keys(log, signed_in, fingerprint_at);
    let lost = accepted
        .iter()
        .flatten()
        .find(|key| lost.contains(key))
        .cloned();
    match (lost, accepted) {
        (Some(key), _) => By::Lost(key),
        _ if !signed_in => By::Nothing,
        (None, Some(accepted)) if !accepted.is_empty() => By::Others,
        _ => By::Unknown,
    }
}

/// The path `ssh` names as `path` in its log, if there is a file: other than
/// ASCII is written there as `\ooo`, each byte in octal.
fn logged_file(path: &str) -> Option<String> {
    if Path::new(path).exists() {
        return Some(path.to_owned());
    }
    let mut bytes = Vec::with_capacity(path.len());
    let mut rest = path.as_bytes();
    while let [first, after @ ..] = rest {
        // A backslash itself is written twice.
        if *first == b'\\' && after.first() == Some(first) {
            bytes.push(*first);
            rest = after.get(1..).unwrap_or_default();
            continue;
        }
        let octal = after
            .get(..3)
            .filter(|_| *first == b'\\')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        if let Some(byte) = octal {
            bytes.push(byte);
            rest = after.get(3..).unwrap_or_default();
        } else {
            bytes.push(*first);
            rest = after;
        }
    }
    String::from_utf8(bytes)
        .ok()
        .filter(|path| Path::new(path).exists())
}

/// The fingerprints of the keys the server accepted, by `ssh -v`'s log: each
/// it said yes to, and a key file `ssh` signed with without asking first (one
/// with no `.pub` beside it), when that ended the sign-in (`signed_in`) or a
/// step of it; `fingerprint_at` reads the one of a file. `None` when one
/// can't be told.
fn accepted_keys(
    log: &str,
    signed_in: bool,
    fingerprint_at: &dyn Fn(&str) -> Option<String>,
) -> Option<Vec<String>> {
    /// The fingerprints a line names; more than one if a file is named so.
    fn named(key: &str) -> Vec<String> {
        key.split_whitespace()
            .filter(|word| word.starts_with("SHA256:"))
            .map(str::to_owned)
            .collect()
    }
    let mut accepted = Vec::new();
    let mut offered = None;
    // A key file signed with whose answer isn't known yet.
    let mut tried: Option<String> = None;
    let mut told = true;
    let mut settle = |tried: Option<String>, accepted: &mut Vec<String>| {
        if let Some(path) = tried {
            match fingerprint_at(&path) {
                Some(fingerprint) => accepted.push(fingerprint),
                None => told = false,
            }
        }
    };
    for line in log.lines() {
        // Several keys, or a key and something else: this one was taken.
        if line.contains("with partial success") {
            settle(tried.take(), &mut accepted);
        }
        let Some(message) = debug_message(line) else {
            continue;
        };
        if let Some(key) = message.strip_prefix("Offering public key: ") {
            offered = Some(key);
            tried = None;
        } else if let Some(key) = message.strip_prefix("Server accepts key: ") {
            tried = None;
            // Older versions name only the algorithm: the key offered just
            // before is the one.
            let key = if key.starts_with("pkalg ") {
                offered.unwrap_or_default()
            } else {
                key
            };
            let named = named(key);
            if named.is_empty() {
                return None;
            }
            accepted.extend(named);
        } else if let Some(path) = message.strip_prefix("Trying private key: ") {
            // `ssh` names its default files whether they are there or not.
            if let Some(path) = logged_file(path) {
                tried = Some(path);
            }
        }
    }
    if signed_in {
        settle(tried, &mut accepted);
    }
    told.then_some(accepted)
}

/// The fingerprint of the key file at `path`, if the app can tell.
fn fingerprint_at(path: &str) -> Option<String> {
    let key = keys::private_key(Path::new(path)).ok()??;
    sshkm_core::vault::ssh_key(key.public_key.as_deref()?).map(|key| key.fingerprint)
}

/// A run that only signed in, as one that changed nothing.
fn not_read(run: SshRun, log: &str) -> ServerKeys {
    let printed = combined(&run.output)
        .lines()
        .chain(log.lines())
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && debug_message(line).is_none())
        .collect::<Vec<_>>()
        .join("\n");
    ServerKeys {
        ok: false,
        changed: false,
        read: false,
        file: AuthorizedKeys::default(),
        output: with_timeout_note(printed, &run.output),
        prompts: run.prompts,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::process::Output;

    const LOST: &str = "SHA256:l0/S3Z5OSN/BmRu+mGh1swJGpnPrZBxj4NSieo0twlE";
    const OTHER: &str = "SHA256:H2dRxikLj7c9ffwBO7jiXK78H5lNkGt/iKiuh7SOu1E";

    fn run(code: Option<i32>) -> SshRun {
        SshRun {
            output: Output {
                success: code == Some(0),
                code,
                stdout: String::new(),
                stderr: String::new(),
                timed_out: false,
            },
            prompts: Vec::new(),
        }
    }

    /// What a sign-in with `log` was by, with [`LOST`] the lost key.
    fn by(log: &str) -> By {
        with_code(Some(0), log)
    }

    fn with_code(code: Option<i32>, log: &str) -> By {
        signed_in_by(&run(code), log, &[LOST.to_owned()], &|path| {
            path.ends_with("lost").then(|| LOST.to_owned())
        })
    }

    fn lost_key() -> By {
        By::Lost(LOST.to_owned())
    }

    #[test]
    fn a_sign_in_is_by_the_keys_the_server_accepted() {
        let accepted = |key: &str| {
            format!(
                "debug1: Offering public key: /h/.ssh/k ED25519 {key} agent\n\
                 debug1: Server accepts key: /h/.ssh/k ED25519 {key} agent\n\
                 Authenticated to h ([10.0.0.1]:22) using \"publickey\".\n"
            )
        };
        assert_eq!(by(&accepted(OTHER)), By::Others);
        assert_eq!(by(&accepted(LOST)), lost_key());
        // Offered and refused, then another accepted.
        let log = format!(
            "debug1: Offering public key: /h/.ssh/a ED25519 {LOST} explicit\n{}",
            accepted(OTHER)
        );
        assert_eq!(by(&log), By::Others);
        // Accepted, though its passphrase wasn't there and another signed.
        let log = format!("{}{}", accepted(LOST), accepted(OTHER));
        assert_eq!(by(&log), lost_key());
        // OpenSSH 7 names the key only as it offers it.
        let log = format!(
            "debug1: Offering public key: ED25519 {LOST} /h/.ssh/k\r\n\
             debug1: Server accepts key: pkalg ssh-ed25519 blen 51\r\n"
        );
        assert_eq!(by(&log), lost_key());
        // No fingerprint at all.
        let log = "debug1: Offering public key: /h/.ssh/k\n\
                   debug1: Server accepts key: pkalg ssh-ed25519 blen 51\n";
        assert_eq!(by(log), By::Unknown);
    }

    #[test]
    fn of_two_keys_a_server_wants_either_may_be_the_lost_one() {
        for (first, second) in [(LOST, OTHER), (OTHER, LOST)] {
            let log = format!(
                "debug1: Offering public key: a ED25519 {first} explicit\n\
                 debug1: Server accepts key: a ED25519 {first} explicit\n\
                 Authenticated using \"publickey\" with partial success.\n\
                 debug1: Authentications that can continue: publickey\n\
                 debug1: Offering public key: b ED25519 {second} explicit\n\
                 debug1: Server accepts key: b ED25519 {second} explicit\n\
                 Authenticated to h ([10.0.0.1]:22) using \"publickey\".\n"
            );
            assert_eq!(by(&log), lost_key());
        }
    }

    #[test]
    fn a_key_file_signed_with_unasked_counts_when_it_was_the_last() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| -> PathBuf {
            let path = dir.path().join(name);
            std::fs::write(&path, "key").unwrap();
            path
        };
        let trying = |path: &Path| format!("debug1: Trying private key: {}\n", path.display());
        let (lost, unknown) = (trying(&file("lost")), trying(&file("unknown")));
        let missing = trying(&dir.path().join("id_rsa"));
        assert_eq!(by(&lost), lost_key());
        assert_eq!(by(&unknown), By::Unknown);
        // Default files that aren't there are named after it too.
        assert_eq!(by(&format!("{lost}{missing}")), lost_key());
        // It was refused: the next one was tried.
        let other = format!(
            "debug1: Offering public key: b ED25519 {OTHER} explicit\n\
             debug1: Server accepts key: b ED25519 {OTHER} explicit\n"
        );
        for refused in [&lost, &unknown] {
            assert_eq!(by(&format!("{refused}{other}")), By::Others);
        }
        // Taken as the first of two.
        let two = format!("{lost}Authenticated with partial success.\n{other}");
        assert_eq!(by(&two), lost_key());
        // Nothing accepted, and in all the same: no key it knows of.
        assert_eq!(by(&missing), By::Unknown);
    }

    #[test]
    fn a_failed_sign_in_counts_only_for_a_lost_key_the_server_accepted() {
        let accepted = |key: &str| {
            format!(
                "debug1: Offering public key: /h/.ssh/k ED25519 {key} explicit\n\
                 debug1: Server accepts key: /h/.ssh/k ED25519 {key} explicit\n"
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lost");
        std::fs::write(&path, "key").unwrap();
        for code in [Some(255), None] {
            assert_eq!(with_code(code, ""), By::Nothing);
            assert_eq!(with_code(code, &accepted(OTHER)), By::Nothing);
            // Its passphrase wasn't there; the user has it.
            assert_eq!(with_code(code, &accepted(LOST)), lost_key());
            // Signed with and turned down.
            let tried = format!("debug1: Trying private key: {}\n", path.display());
            assert_eq!(with_code(code, &tried), By::Nothing);
        }
    }

    #[test]
    fn a_logged_path_is_read_with_its_other_letters() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("Ключи");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("lost"), "key").unwrap();
        #[cfg(unix)]
        {
            let odd = dir.path().join("a\\101");
            std::fs::write(&odd, "key").unwrap();
            let path = format!("{}/a\\\\101", dir.path().display());
            assert_eq!(logged_file(&path).map(PathBuf::from), Some(odd));
        }
        let escaped = "\\320\\232\\320\\273\\321\\216\\321\\207\\320\\270";
        let path = format!("{}/{escaped}/lost", dir.path().display());
        assert_eq!(
            logged_file(&path).map(PathBuf::from),
            Some(folder.join("lost"))
        );
        assert_eq!(
            by(&format!("debug1: Trying private key: {path}\n")),
            lost_key()
        );
        assert_eq!(logged_file(&format!("{path}er")), None);
        assert_eq!(logged_file("/h/\\9"), None);
    }

    #[test]
    fn a_key_that_is_still_in_the_file_is_not_gone() {
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W";
        let file = sshkm_core::authorized_keys::parse(&format!("{KEY} dev\n"));
        let fingerprint = file.keys[0].fingerprint.clone();
        let read = |ok| ServerKeys {
            ok,
            changed: false,
            read: true,
            file: file.clone(),
            output: String::new(),
            prompts: Vec::new(),
        };
        assert!(!still_in(&read(true), &[LOST.to_owned()]));
        let both = [LOST.to_owned(), fingerprint];
        assert!(still_in(&read(true), &both));
        // It failed otherwise: the server says why.
        assert!(!still_in(&read(false), &both));
    }

    #[test]
    fn a_key_files_fingerprint_is_read_without_its_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let key = keys::generate(
            dir.path(),
            &keys::GenerateRequest {
                algorithm: keys::GenerateAlgorithm::Ed25519,
                file_name: "id_test".to_owned(),
                comment: String::new(),
                passphrase: Some("secret".to_owned().into()),
            },
        )
        .unwrap();
        std::fs::remove_file(dir.path().join("id_test.pub")).unwrap();
        let path = dir.path().join("id_test");
        assert_eq!(fingerprint_at(path.to_str().unwrap()), key.fingerprint);
        assert_eq!(fingerprint_at("/nowhere"), None);
    }
}
