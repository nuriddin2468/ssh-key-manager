//! Device unlock on Linux: the half of the key that only a polkit "yes" gives.
//!
//! The app runs this program through `pkexec`, which first asks polkit for
//! the action `dev.sshkeymanager.desktop.unlock-vault` (the user confirms
//! with their login password or a finger) and then starts it as the system
//! user `sshkey-manager`, with `PKEXEC_UID` set to the caller's uid:
//!
//! ```text
//! pkexec --disable-internal-agent --user sshkey-manager \
//!     /usr/libexec/ssh-key-manager/unlock-helper v1 < challenge
//! ```
//!
//! It keeps one random 32-byte secret per uid in [`STATE_DIR`], made on first
//! use, and prints the HMAC-SHA256 of the challenge under that secret, in
//! hex. The app combines it with a second half from the user's keyring; see
//! `docs/linux-device-unlock.md`. The folder is readable by `sshkey-manager`
//! only, so a program running as the user gets the MAC only by getting the
//! user through the polkit dialog.
//!
//! It takes no path and no name from the caller, reads at most
//! [`MAX_CHALLENGE`] bytes, and refuses to run unless `pkexec` started it as
//! the owner of a private [`STATE_DIR`].
//!
//! Unix only: elsewhere the library is empty and the program says so.
#![cfg(unix)]

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The one argument the app passes: the protocol version.
pub const PROTOCOL: &str = "v1";
/// Where the per-user secrets are kept; the packages make it, mode 0700.
pub const STATE_DIR: &str = "/var/lib/ssh-key-manager";
/// The longest challenge read from stdin.
pub const MAX_CHALLENGE: usize = 1024;
/// Prefixed to the challenge, so the MAC is of no use for anything else.
const DOMAIN: &[u8] = b"sshkm unlock-helper v1\0";
const SECRET_LEN: usize = 32;

/// Why the helper refused or failed. Each has its own exit code, which the
/// app maps to a message; `pkexec` itself uses 126 and 127.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Not called as `unlock-helper v1`.
    Usage,
    /// `PKEXEC_UID` is missing or not a uid: not started by `pkexec`.
    NotFromPkexec,
    /// The challenge is empty or too long, or stdin can't be read.
    Input,
    /// [`STATE_DIR`] is missing, not a private folder, or not this user's:
    /// the package is not installed as it should be.
    Folder(String),
    /// Reading or writing the secret failed.
    Io(String),
}

impl Failure {
    /// The exit code (`sysexits.h`).
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage => 64,
            Self::Input => 65,
            Self::Io(_) => 74,
            Self::NotFromPkexec => 77,
            Self::Folder(_) => 78,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => write!(f, "usage: unlock-helper {PROTOCOL} < challenge"),
            Self::NotFromPkexec => f.write_str("not started by pkexec"),
            Self::Input => write!(f, "the challenge must be 1 to {MAX_CHALLENGE} bytes"),
            Self::Folder(why) => write!(f, "{STATE_DIR}: {why}"),
            Self::Io(why) => write!(f, "the secret: {why}"),
        }
    }
}

/// Runs the helper: checks how it was called, reads the challenge from
/// `input`, and returns the line to print. `euid` is the user this process
/// runs as; `dir` is [`STATE_DIR`] (a temporary folder in tests).
pub fn run(
    args: &[OsString],
    pkexec_uid: Option<&OsStr>,
    euid: u32,
    input: impl Read,
    dir: &Path,
) -> Result<Zeroizing<String>, Failure> {
    if args.len() != 1 || args[0] != PROTOCOL {
        return Err(Failure::Usage);
    }
    let uid = parse_uid(pkexec_uid).ok_or(Failure::NotFromPkexec)?;
    let challenge = read_challenge(input)?;
    check_folder(dir, euid)?;
    let secret = secret_for(dir, uid, euid)?;
    let mac = mac(&secret, &challenge);
    let mut line = Zeroizing::new(String::with_capacity(SECRET_LEN * 2 + 1));
    for byte in mac.iter() {
        line.push(char::from(HEX[usize::from(byte >> 4)]));
        line.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    line.push('\n');
    Ok(line)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// HMAC-SHA256 of `challenge` under `secret`, with the helper's prefix.
pub fn mac(secret: &[u8; SECRET_LEN], challenge: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hmac =
        <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC takes a key of any length");
    hmac.update(DOMAIN);
    hmac.update(challenge);
    Zeroizing::new(hmac.finalize().into_bytes().into())
}

/// A uid as `pkexec` writes it: decimal digits only.
fn parse_uid(value: Option<&OsStr>) -> Option<u32> {
    let text = value?.to_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn read_challenge(input: impl Read) -> Result<Vec<u8>, Failure> {
    let mut challenge = Vec::with_capacity(MAX_CHALLENGE);
    input
        .take(u64::try_from(MAX_CHALLENGE).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut challenge)
        .map_err(|_| Failure::Input)?;
    if challenge.is_empty() || challenge.len() > MAX_CHALLENGE {
        return Err(Failure::Input);
    }
    Ok(challenge)
}

/// The folder must be a real folder (not a link), owned by the user this
/// runs as, and closed to everyone else.
fn check_folder(dir: &Path, euid: u32) -> Result<(), Failure> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| Failure::Folder(e.to_string()))?;
    if !meta.is_dir() {
        return Err(Failure::Folder("not a folder".into()));
    }
    if meta.uid() != euid {
        return Err(Failure::Folder("not owned by the helper's user".into()));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(Failure::Folder("open to other users".into()));
    }
    Ok(())
}

/// The secret of `uid`, made on first use.
fn secret_for(dir: &Path, uid: u32, euid: u32) -> Result<Zeroizing<[u8; SECRET_LEN]>, Failure> {
    let name = uid.to_string();
    let path = dir.join(&name);
    match read_secret(&path, euid) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        // Short: a crash while an earlier version wrote it. It was never
        // used, since the run that made it never answered.
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            std::fs::remove_file(&path).map_err(|e| Failure::Io(e.to_string()))?;
        }
        other => return other.map_err(|e| Failure::Io(e.to_string())),
    }
    match create_secret(dir, &name) {
        Ok(secret) => Ok(secret),
        // Another run made it first.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            read_secret(&path, euid).map_err(|e| Failure::Io(e.to_string()))
        }
        Err(error) => Err(Failure::Io(error.to_string())),
    }
}

fn read_secret(path: &Path, euid: u32) -> io::Result<Zeroizing<[u8; SECRET_LEN]>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != euid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("not a private file of the helper's user"));
    }
    if meta.len() != SECRET_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a secret of the expected length",
        ));
    }
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    file.read_exact(secret.as_mut())?;
    Ok(secret)
}

/// Makes the secret `dir/name`, whole or not at all: written to a file of
/// this run's own, synced, then linked to its name, which fails with
/// `AlreadyExists` if another run got there first; the folder is synced
/// last. A file a crash leaves behind is the helper's alone (the folder is
/// private) and harmless; a later run with that pid replaces it.
fn create_secret(dir: &Path, name: &str) -> io::Result<Zeroizing<[u8; SECRET_LEN]>> {
    // One per run in the program; more only in tests, which share a pid.
    static RUNS: AtomicU32 = AtomicU32::new(0);
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    getrandom::fill(secret.as_mut()).map_err(|e| io::Error::other(e.to_string()))?;
    let run = RUNS.fetch_add(1, Ordering::Relaxed);
    let temporary = dir.join(format!(".{name}.{}.{run}.new", std::process::id()));
    match std::fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let linked = write_new(&temporary, secret.as_ref())
        .and_then(|()| std::fs::hard_link(&temporary, dir.join(name)));
    let _ = std::fs::remove_file(&temporary);
    linked?;
    File::open(dir)?.sync_all()?;
    Ok(secret)
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn private_dir() -> (tempfile::TempDir, u32) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let euid = std::fs::metadata(dir.path()).unwrap().uid();
        (dir, euid)
    }

    fn args() -> Vec<OsString> {
        vec![OsString::from(PROTOCOL)]
    }

    fn call(dir: &Path, euid: u32, uid: &str, challenge: &[u8]) -> Result<String, Failure> {
        run(&args(), Some(OsStr::new(uid)), euid, challenge, dir).map(|line| line.to_string())
    }

    /// Pinned with Python's `hmac`, so the protocol can't drift.
    #[test]
    fn mac_matches_an_independent_implementation() {
        let secret: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let challenge = b"SSH Key Manager vault device unlock v2\0vault-id";
        let hex = mac(&secret, challenge)
            .iter()
            .fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            });
        assert_eq!(
            hex,
            "caa200499e8b71ca118dfab403b09744d4d63055e496036c5ea97fce2b86286f"
        );
    }

    #[test]
    fn the_same_user_and_challenge_give_the_same_line() {
        let (dir, euid) = private_dir();
        let first = call(dir.path(), euid, "1000", b"vault a").unwrap();
        assert_eq!(first.len(), 65);
        assert!(first.ends_with('\n'));
        assert_eq!(call(dir.path(), euid, "1000", b"vault a").unwrap(), first);
        assert_ne!(call(dir.path(), euid, "1000", b"vault b").unwrap(), first);
        assert_ne!(call(dir.path(), euid, "1001", b"vault a").unwrap(), first);
    }

    #[test]
    fn the_secret_is_a_private_file_per_uid() {
        let (dir, euid) = private_dir();
        call(dir.path(), euid, "1000", b"c").unwrap();
        let meta = std::fs::metadata(dir.path().join("1000")).unwrap();
        assert_eq!(meta.len(), 32);
        assert_eq!(meta.mode() & 0o777, 0o600);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["1000"]);
    }

    /// What a crash while an earlier version wrote the secret left: never
    /// used, so it is made again.
    #[test]
    fn a_short_secret_is_made_again() {
        let (dir, euid) = private_dir();
        let path = dir.path().join("1000");
        std::fs::write(&path, [7u8; 31]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let line = call(dir.path(), euid, "1000", b"c").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 32);
        assert_eq!(call(dir.path(), euid, "1000", b"c").unwrap(), line);
    }

    /// Two first runs at once (two vaults, two windows) end with one secret,
    /// whichever made it, and no file of their own left behind.
    #[test]
    fn runs_that_make_the_secret_together_agree() {
        let (dir, euid) = private_dir();
        let lines: Vec<String> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| call(dir.path(), euid, "1000", b"c").unwrap()))
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        assert!(lines.iter().all(|line| *line == lines[0]));
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["1000"]);
    }

    #[test]
    fn a_new_secret_gives_a_new_mac() {
        let (dir, euid) = private_dir();
        let before = call(dir.path(), euid, "1000", b"c").unwrap();
        std::fs::remove_file(dir.path().join("1000")).unwrap();
        assert_ne!(call(dir.path(), euid, "1000", b"c").unwrap(), before);
    }

    #[test]
    fn only_v1_is_spoken() {
        let (dir, euid) = private_dir();
        for args in [vec![], vec!["v2"], vec!["v1", "extra"], vec!["--help"]] {
            let args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
            let result = run(&args, Some(OsStr::new("1000")), euid, &b"c"[..], dir.path());
            assert_eq!(result.unwrap_err(), Failure::Usage);
        }
    }

    #[test]
    fn refuses_without_a_uid_from_pkexec() {
        let (dir, euid) = private_dir();
        assert_eq!(
            run(&args(), None, euid, &b"c"[..], dir.path()).unwrap_err(),
            Failure::NotFromPkexec
        );
        for uid in [
            "",
            "-1",
            "+5",
            " 1000",
            "1000 ",
            "abc",
            "99999999999",
            "1e3",
        ] {
            assert_eq!(
                call(dir.path(), euid, uid, b"c").unwrap_err(),
                Failure::NotFromPkexec,
                "{uid:?}"
            );
        }
    }

    #[test]
    fn the_challenge_has_limits() {
        let (dir, euid) = private_dir();
        assert_eq!(
            call(dir.path(), euid, "1", b"").unwrap_err(),
            Failure::Input
        );
        let long = vec![b'x'; MAX_CHALLENGE + 1];
        assert_eq!(
            call(dir.path(), euid, "1", &long).unwrap_err(),
            Failure::Input
        );
        let longest = vec![b'x'; MAX_CHALLENGE];
        assert!(call(dir.path(), euid, "1", &longest).is_ok());
    }

    #[test]
    fn refuses_a_folder_that_is_not_private_and_its_own() {
        let (dir, euid) = private_dir();
        let missing = dir.path().join("missing");
        assert!(matches!(
            call(&missing, euid, "1", b"c"),
            Err(Failure::Folder(_))
        ));
        assert!(matches!(
            call(dir.path(), euid + 1, "1", b"c"),
            Err(Failure::Folder(_))
        ));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            call(dir.path(), euid, "1", b"c"),
            Err(Failure::Folder(_))
        ));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = tempfile::tempdir().unwrap();
        let linked = link.path().join("state");
        symlink(dir.path(), &linked).unwrap();
        assert!(matches!(
            call(&linked, euid, "1", b"c"),
            Err(Failure::Folder(_))
        ));
    }

    #[test]
    fn refuses_a_secret_that_is_a_link_or_open() {
        let (dir, euid) = private_dir();
        let elsewhere = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(elsewhere.path(), [7u8; 32]).unwrap();
        symlink(elsewhere.path(), dir.path().join("1")).unwrap();
        assert!(matches!(
            call(dir.path(), euid, "1", b"c"),
            Err(Failure::Io(_))
        ));

        std::fs::write(dir.path().join("3"), [7u8; 32]).unwrap();
        std::fs::set_permissions(dir.path().join("3"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(matches!(
            call(dir.path(), euid, "3", b"c"),
            Err(Failure::Io(_))
        ));
    }

    #[test]
    fn exit_codes_stay_clear_of_pkexec() {
        let all = [
            Failure::Usage,
            Failure::NotFromPkexec,
            Failure::Input,
            Failure::Folder(String::new()),
            Failure::Io(String::new()),
        ];
        let codes: Vec<u8> = all.iter().map(Failure::exit_code).collect();
        assert_eq!(codes, [64, 77, 65, 78, 74]);
        assert!(codes.iter().all(|&c| c != 0 && c != 126 && c != 127));
    }
}
