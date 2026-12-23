//! A made-up vault for debug builds of the app, until the phone can get the
//! real one from a computer (step E of `docs/mobile.md`).
//!
//! Only the `test-vault` feature builds this, and only the app's debug
//! variant turns it on: release builds have neither the function nor its
//! Kotlin binding. The vault is made the way a computer makes one and goes
//! through [`PhoneVault::receive`], the way a vault from a computer will, so
//! setting the phone's master password, unlocking and fingerprint unlock are
//! the real ones.

use sshkm_core::vault::envs::{EnvInput, EnvVarInput};
use sshkm_core::vault::projects::{ProjectColor, ProjectInput, ProjectMember};
use sshkm_core::vault::{EntryInput, EntryKind, GenerateOptions, Vault, VaultPaths, generate};
use sshkm_core::{ExposeSecret, SecretString};

use super::PhoneVault;
use crate::CoreError;

/// The 2FA key of the made-up GitHub login: the usual example key, so codes
/// can be checked against any authenticator.
const EXAMPLE_OTP: &str = "JBSWY3DPEHPK3PXP";

#[uniffi::export]
impl PhoneVault {
    /// Debug builds only: receives a made-up vault, as if a computer had
    /// sent it, with a few logins, two projects, environments and one login
    /// in the recycle bin. `scratch` is a folder of the app's own (its
    /// cache) where the vault is made; nothing is left there.
    pub fn receive_test_vault(&self, scratch: &str) -> Result<(), CoreError> {
        let (database, secret) = make(scratch)?;
        self.receive(database, secret)
    }

    /// Debug builds only: the recovery key the open vault is under, for
    /// tests to open it with. A computer shows it when it makes the vault.
    pub fn test_vault_recovery_key(&self) -> Result<String, CoreError> {
        self.read(|vault| Ok(vault.share_secret().expose_secret().to_owned()))
    }
}

/// The made-up vault's database file and its secret.
pub(super) fn make(scratch: &str) -> sshkm_core::Result<(Vec<u8>, SecretString)> {
    let dir = tempfile::tempdir_in(scratch).map_err(|e| sshkm_core::Error::Io {
        context: "making a test vault".into(),
        source: e,
    })?;
    let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
    // The computer's master password, which the phone never needs.
    let computer_master = generate(&GenerateOptions::Password {
        length: 24,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: false,
        avoid_ambiguous: false,
    })?;
    let (mut vault, _recovery_key) = Vault::create(&paths, &computer_master)?;

    let github = vault.add_entry(&login(
        "GitHub",
        "octo-dev@example.com",
        "https://github.com/login",
        "Recovery codes are in the desk drawer.",
        Some(EXAMPLE_OTP),
    )?)?;
    let hetzner = vault.add_entry(&login(
        "Hetzner Cloud",
        "ops@example.com",
        "https://console.hetzner.cloud",
        "",
        None,
    )?)?;
    let mail = vault.add_entry(&login(
        "Mail",
        "me@example.com",
        "https://mail.example.com",
        "",
        None,
    )?)?;
    let router = vault.add_entry(&login(
        "Home router",
        "admin",
        "http://192.168.1.1",
        "Wi-Fi: home-5G",
        None,
    )?)?;
    vault.add_entry(&EntryInput {
        kind: EntryKind::Host,
        host: Some("db-staging".into()),
        ..login("db-staging", "deploy", "", "", None)?
    })?;
    let old = vault.add_entry(&login(
        "Old forum",
        "octo",
        "https://forum.example.org",
        "",
        None,
    )?)?;
    vault.trash_entry(&old)?;

    let mut projects = Vec::new();
    for (name, color, logins) in [
        ("Work", ProjectColor::Teal, [github, hetzner]),
        ("Personal", ProjectColor::Violet, [mail, router]),
    ] {
        let project = vault.add_project(&ProjectInput {
            name: name.into(),
            color,
        })?;
        for id in logins {
            vault.set_project_member(&project, &ProjectMember::Login { id }, true)?;
        }
        projects.push(project);
    }
    environments(&mut vault, &projects[0])?;

    vault.save(&dir.path().join("backups"))?;
    let database = vault.saved_bytes()?.to_vec();
    Ok((database, vault.share_secret()))
}

/// Environments of the project `work` in two parts and one of Personal:
/// secret and plain variables, an empty one, one shared by two stages, one
/// whose shared value was deleted for good, and one environment in the
/// recycle bin.
fn environments(vault: &mut Vault, work: &str) -> sshkm_core::Result<()> {
    let mut add = |project: Option<&str>, part: &str, name: &str, notes: &str| {
        vault.add_environment(&EnvInput {
            project: project.map(str::to_owned),
            part: part.into(),
            name: name.into(),
            notes: notes.into(),
        })
    };
    let api_local = add(Some(work), "api", "local", "")?;
    let api_staging = add(
        Some(work),
        "api",
        "staging",
        "Deployed from main on every merge.",
    )?;
    let api_prod = add(Some(work), "api", "prod", "")?;
    let web_local = add(Some(work), "web", "local", "")?;
    let web_prod = add(Some(work), "web", "prod", "")?;
    let old = add(Some(work), "api", "qa", "")?;
    let personal = add(None, "", "local", "")?;

    for (id, name, value, secret, note) in [
        (
            &api_local,
            "DATABASE_URL",
            "postgres://localhost:5432/shop",
            false,
            "",
        ),
        (&api_local, "PORT", "3000", false, ""),
        (&api_local, "LOG_LEVEL", "debug", false, ""),
        (
            &api_staging,
            "DATABASE_URL",
            "postgres://shop:Kx8vN2qTz@db-staging:5432/shop",
            true,
            "",
        ),
        (
            &api_staging,
            "PORT",
            "8080",
            false,
            "Behind the load balancer",
        ),
        (
            &api_staging,
            "STRIPE_KEY",
            "made-up-stripe-key-4eC39HqLyjWD",
            true,
            "",
        ),
        (&api_staging, "FEATURE_FLAGS", "", false, "Comma-separated"),
        (
            &api_prod,
            "DATABASE_URL",
            "postgres://shop:Wq3mR7yLp@db-prod:5432/shop",
            true,
            "",
        ),
        (&api_prod, "PORT", "8080", false, ""),
        (&web_local, "API_URL", "http://localhost:3000", false, ""),
        (&web_prod, "API_URL", "https://api.example.com", false, ""),
        (
            &web_prod,
            "SENTRY_DSN",
            "https://4f2a@o1.ingest.example.com/7",
            true,
            "",
        ),
        (&personal, "EDITOR", "vim", false, ""),
        (
            &personal,
            "NPM_TOKEN",
            "made-up-npm-token-0123456789",
            true,
            "Read-only",
        ),
    ] {
        vault.set_env_variable(
            id,
            None,
            &EnvVarInput {
                name: name.into(),
                value: Some(SecretString::from(value)),
                secret,
                note: note.into(),
            },
        )?;
    }
    vault.share_env_variable(&api_staging, "STRIPE_KEY", &[api_prod, old.clone()])?;
    vault.trash_environment(&old)?;
    // A shared value deleted for good elsewhere (KeePassXC, say): the
    // variable that used it has no value.
    let gone = vault.share_env_variable(&web_prod, "SENTRY_DSN", &[web_local])?;
    vault.trash_entry(&gone)?;
    vault.delete_entry(&gone)?;
    Ok(())
}

fn login(
    title: &str,
    username: &str,
    url: &str,
    notes: &str,
    otp: Option<&str>,
) -> sshkm_core::Result<EntryInput> {
    let password = generate(&GenerateOptions::Password {
        length: 20,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: false,
    })?;
    Ok(EntryInput {
        title: title.into(),
        username: username.into(),
        password: Some(password),
        url: url.into(),
        notes: notes.into(),
        otp: otp.map(SecretString::from),
        ..EntryInput::default()
    })
}
