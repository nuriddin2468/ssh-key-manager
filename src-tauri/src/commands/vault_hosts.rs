//! SSH hosts whose passwords are in the vault: test the connection and install
//! a public key with the saved password, the current 2FA code and any saved
//! key passphrases, none of which pass through the UI.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use sshkm_core::keys;
pub(crate) use sshkm_core::vault::host_entry;
use sshkm_core::vault::{EntryKind, SecretField, Vault};
use sshkm_core::{ExposeSecret, SecretString};
use tauri::{AppHandle, State};

use super::config::{checked, connection_test, with_typed_passphrase};
use super::remote::{
    KeysChange, change_server_keys, check_alias, install_key, plain_line, read_server_keys, run_ssh,
};
use super::{Shared, blocking};
use crate::askpass::Secrets;
use crate::error::AppResult;
use crate::nearby::SharedNearby;
use crate::state::AppState;
use crate::types::{ConnectionTest, KeyInstall, ServerKeys, ServerKeysAction};

/// A 2FA code this close to expiring may be stale by the time the server
/// checks it; wait for the next one instead.
const MIN_CODE_LIFE: u64 = 5;

/// [`test_connection`](super::config::test_connection) with what the vault
/// saved, and the passphrase the user typed for a key whose one is not saved.
#[tauri::command]
pub async fn vault_test_connection(
    app: AppHandle,
    state: State<'_, Shared>,
    alias: String,
    key_id: Option<String>,
    passphrase: Option<SecretString>,
) -> AppResult<ConnectionTest> {
    blocking(&state, move |state| {
        check_alias(&alias)?;
        let secrets = saved_secrets(state, &app, &alias)?;
        let secrets = with_typed_passphrase(state, secrets, key_id, passphrase)?;
        connection_test(state, &alias, secrets)
    })
    .await
}

/// Installs the public key of `key_id` on `alias`, logging in with the saved
/// password — the first step from password logins to keys.
#[tauri::command]
pub async fn vault_install_public_key(
    app: AppHandle,
    state: State<'_, Shared>,
    alias: String,
    key_id: String,
) -> AppResult<KeyInstall> {
    blocking(&state, move |state| {
        check_alias(&alias)?;
        let secrets = saved_secrets(state, &app, &alias)?;
        install_key(state, &alias, &key_id, secrets)
    })
    .await
}

/// [`server_keys`](super::remote::server_keys), signing in with the saved
/// password and 2FA code; with `key_only`, by a key of this computer's alone
/// (password and keyboard-interactive logins off, saved key passphrases
/// offered), so the change happens only where this computer gets in by its
/// own key.
///
/// A phone's key (`AddPhoneKey`) is read from the phone's device record,
/// never taken from the page.
#[tauri::command]
pub async fn vault_server_keys(
    app: AppHandle,
    state: State<'_, Shared>,
    nearby: State<'_, SharedNearby>,
    alias: String,
    action: ServerKeysAction,
    key_only: Option<bool>,
) -> AppResult<ServerKeys> {
    let nearby = Arc::clone(&nearby);
    blocking(&state, move |state| {
        check_alias(&alias)?;
        let secrets = login_secrets(
            saved_secrets(state, &app, &alias)?,
            key_only.unwrap_or(false),
        );
        match &action {
            ServerKeysAction::AddPhoneKey {
                device,
                fingerprint,
                compared,
            } => {
                let line = nearby.phone_key_to_install(device, fingerprint, *compared)?;
                change_server_keys(
                    state,
                    &alias,
                    &KeysChange::Install(plain_line(&line)?),
                    secrets,
                )
            }
            _ => read_server_keys(state, &alias, &action, secrets),
        }
    })
    .await
}

/// What a run signs in with: everything saved for the host, or with
/// `key_only` its key passphrases alone, so `ssh` gets in by a key of this
/// computer's or not at all.
fn login_secrets(secrets: Secrets, key_only: bool) -> Secrets {
    if key_only {
        secrets.without_login_secrets()
    } else {
        secrets
    }
}

/// Tests that `alias` lets the user in with a key alone: password and
/// keyboard-interactive logins are switched off for this run, and only saved
/// key passphrases are offered. The last step of moving a host to keys.
#[tauri::command]
pub async fn vault_test_key_login(
    app: AppHandle,
    state: State<'_, Shared>,
    alias: String,
) -> AppResult<ConnectionTest> {
    blocking(&state, move |state| {
        check_alias(&alias)?;
        let passphrases = saved_secrets(state, &app, &alias)?.without_login_secrets();
        let run = run_ssh(
            state,
            &alias,
            &[
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                super::diagnose::VERBOSE,
            ],
            &["exit"],
            passphrases,
            None,
            Duration::from_secs(30),
        )?;
        Ok(checked(&alias, &run, run.output.success))
    })
    .await
}

/// The host's saved password and 2FA code, and the passphrases of keys in
/// `~/.ssh` that are saved too, in case `ssh` offers one of them. A server
/// never gets a passphrase: [`run_ssh`] switches keyboard-interactive off
/// unless a 2FA code is saved, and its session refuses a server's prompt
/// that asks for one.
pub(crate) fn saved_secrets(state: &AppState, app: &AppHandle, alias: &str) -> AppResult<Secrets> {
    let scanned = keys::scan(&state.paths.dir)
        .map(|scan| scan.keys)
        .unwrap_or_default();
    state.vault.with(app, |vault| {
        let entries = vault.entries();
        let live = |kind: EntryKind| {
            entries
                .iter()
                .filter(move |e| !e.in_trash && e.kind == kind)
        };
        let (password, otp) = match host_entry(&entries, alias) {
            Some(entry) => (
                Some(vault.secret(&entry.id, SecretField::Password)?),
                if entry.has_otp {
                    Some(fresh_code(vault, &entry.id)?)
                } else {
                    None
                },
            ),
            None => (None, None),
        };
        let mut secrets = Secrets::new(password, otp);
        for key in &scanned {
            let (Some(path), Some(fingerprint)) = (&key.private_path, &key.fingerprint) else {
                continue;
            };
            if let Some(entry) = live(EntryKind::Key)
                .find(|e| e.key_fingerprint.as_deref() == Some(fingerprint.as_str()))
            {
                let passphrase = vault.secret(&entry.id, SecretField::Password)?;
                if !passphrase.expose_secret().is_empty() {
                    secrets = secrets.with_passphrase(path, passphrase);
                }
            }
        }
        Ok(secrets)
    })
}

/// The entry's current 2FA code, waiting for the next one if this one is
/// about to expire.
pub(crate) fn fresh_code(vault: &Vault, id: &str) -> AppResult<SecretString> {
    let (code, valid_for) = vault.otp_code(id)?;
    if valid_for >= MIN_CODE_LIFE {
        return Ok(SecretString::from(code));
    }
    thread::sleep(Duration::from_secs(valid_for + 1));
    Ok(SecretString::from(vault.otp_code(id)?.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::remote::askpass_options;

    #[test]
    fn key_only_signs_in_by_a_key_alone() {
        let saved = || {
            Secrets::new(Some("pw".into()), Some("123456".into()))
                .with_passphrase("/k", "pp".into())
        };
        let off = |secrets: &Secrets, option: &str| {
            askpass_options(secrets)
                .windows(2)
                .any(|pair| pair == ["-o", option])
        };
        let only = login_secrets(saved(), true);
        assert!(only.password.is_none() && only.one_time_code.is_none());
        // Its own keys' saved passphrases still go with it.
        assert_eq!(only.passphrases.len(), 1);
        assert!(off(&only, "PasswordAuthentication=no"));
        assert!(off(&only, "KbdInteractiveAuthentication=no"));

        let all = login_secrets(saved(), false);
        assert!(all.password.is_some() && all.one_time_code.is_some());
        assert!(!off(&all, "PasswordAuthentication=no"));
    }
}
