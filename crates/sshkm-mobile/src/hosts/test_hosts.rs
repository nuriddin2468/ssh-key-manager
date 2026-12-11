//! Made-up hosts for debug builds of the app, until the phone gets the real
//! ones from a computer (step E of `docs/mobile.md`).
//!
//! Only the `test-hosts` feature builds this, and only the app's debug
//! variant turns it on: release builds have neither the function nor its
//! Kotlin binding. The hosts go in through the store's own change, so
//! reading them, adding a server key and the files on disk are the real
//! ones.

use std::fmt::Write as _;

use sshkm_core::ErrorCode;

use super::{HostStore, Kept, lock};
use crate::CoreError;

/// Host blocks of each kind the terminal tells apart: plain, through a jump
/// host, on another port, and one that would run a program (not available
/// on the phone). None of these servers exist, except `emulator-host`:
/// the emulator's name for the computer it runs on, for a test server
/// there.
pub(super) const CONFIG: &str = "\
# Made up for debug builds of the phone app: no such servers exist.

Host web-1
    HostName web-1.example.com
    User deploy

Host bastion
    HostName bastion.example.com
    User ops
    Port 2222

Host db-staging
    HostName 10.20.0.15
    User postgres
    ProxyJump bastion

Host build-box
    HostName build.example.net
    User ci
    ProxyCommand ssh -W %h:%p bastion

Host emulator-host
    HostName 10.0.2.2
    Port 2222
";

/// Server keys for three of them, as computers would have trusted them:
/// `web-1` with an old key revoked, `db-staging`'s address hashed (as
/// `HashKnownHosts yes` writes it).
pub(super) const KNOWN_HOSTS: &str = "\
web-1.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNpUlCmc71TvkrCE07soVdo7+tyEZwe3P1W0f4j58mS
@revoked web-1.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMmwLn+iA+tZ+42SwyYAyJGZ51y5ZqhOFNVgacsBbq0X
[bastion.example.com]:2222 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG5UkNGj+AKNaf1uJGD3gkKZtbiE8z351Z/68UZ5AivZAs/Ljeyfbcx6ahrRs8lqSAR0hKErjdCcorQ7pg34Vto=
|1|RP9Si7nd9P3MRBakAtzpkIrmDL4=|nHzpvsLinr20+QUBmt0IzPio1iM= ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAh7T+2sRV2tu5Cjnof8DsOiJIFNcqX4p62PKLK0HkE/3XhhoD7ewaEVkPboIJBvKST28HPV9pbrluDXCHQKBjU=
";

#[uniffi::export]
impl HostStore {
    /// Debug builds only: carries made-up hosts and server keys, as if a
    /// computer had sent them. Refused (`AlreadyExists`) when the phone
    /// carries any already, so real ones are never replaced.
    pub fn seed_test_hosts(&self) -> Result<(), CoreError> {
        let _guard = lock();
        let (generation, current) = self.load()?;
        if !current.config.is_empty() || !current.known_hosts.is_empty() {
            return Err(CoreError::Failed {
                code: ErrorCode::AlreadyExists,
                detail: "the phone carries hosts already".into(),
            });
        }
        self.commit(
            generation,
            &current,
            Some(CONFIG),
            Some(KNOWN_HOSTS),
            Kept::NONE,
        )?;
        Ok(())
    }

    /// Debug builds only, for the app's tests on a device: adds the host
    /// `alias` (user `tester`) on 127.0.0.1 at `port`, where the debug
    /// build's own `TestSshServer` listens. A block of that name there
    /// already is left, and named again after it: `ssh` takes the first,
    /// so call this once per name and carried hosts.
    pub fn seed_test_server(&self, alias: &str, port: u16) -> Result<(), CoreError> {
        if alias.is_empty() || alias.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return Err(CoreError::Failed {
                code: ErrorCode::InvalidInput,
                detail: "not a host name".into(),
            });
        }
        let _guard = lock();
        let (generation, current) = self.load()?;
        let mut config = current.config.clone();
        if !config.is_empty() && !config.ends_with('\n') {
            config.push('\n');
        }
        let _ = write!(
            config,
            "\nHost {alias}\n    HostName 127.0.0.1\n    Port {port}\n    User tester\n"
        );
        self.commit(generation, &current, Some(&config), None, Kept::NONE)?;
        Ok(())
    }
}
