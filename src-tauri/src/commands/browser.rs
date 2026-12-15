//! Browser autofill: turning it on, answering pairings, revoking paired
//! browsers and how often the user is asked before a fill. The extension's
//! own requests never come through here; the bridge answers them
//! ([`crate::browser`]).

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use sshkm_core::vault::{AskBeforeFill, PairedBrowser};
use tauri::{AppHandle, Emitter, State};

use super::{Shared, blocking};
use crate::browser::broker::PairingRequest;
use crate::browser::manifests::{self, BrowserInstall};
use crate::browser::{Bridge, CHANGED_EVENT, HostProgram, host_program};
use crate::confirm::{self, Localized};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

/// Browser autofill as the settings page shows it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct BrowserStatus {
    pub enabled: bool,
    /// The bridge listens for the extension.
    pub listening: bool,
    /// Why it doesn't, if it should.
    pub problem: Option<String>,
    /// The installed browsers and whether each can start the bridge.
    pub browsers: Vec<BrowserInstall>,
    /// This copy of the app runs from this temporary folder, so no browser
    /// is set up to start it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub temporary_location: Option<String>,
    /// This copy of the app runs from this place on a mounted volume (on
    /// macOS: a disk image, another drive, or where a downloaded app runs
    /// until it is moved), so no browser is set up to start it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub mounted_location: Option<String>,
    /// Browsers paired with the vault; `None` while it is locked or missing.
    pub paired: Option<Vec<PairedBrowser>>,
    /// How often the user is asked before a browser fills a login, as the
    /// vault says; `None` while it is locked or missing.
    pub ask_before_fill: Option<AskBeforeFill>,
    /// A pairing waiting for the user.
    pub pairing: Option<PairingRequest>,
}

type SharedBridge = Arc<Bridge>;

fn status(app: &AppHandle, state: &AppState, bridge: &Bridge) -> BrowserStatus {
    // Registered means: for the program `Bridge::start` registers.
    let path = |program: PathBuf| Some(program.to_string_lossy().into_owned());
    let (browsers, temporary_location, mounted_location) = match host_program() {
        Ok(HostProgram::At(program)) => (manifests::status(Some(&program)), None, None),
        Ok(HostProgram::Temporary(program)) => (manifests::status(None), path(program), None),
        Ok(HostProgram::Mounted(program)) => (manifests::status(None), None, path(program)),
        Err(_) => (manifests::status(None), None, None),
    };
    let (paired, ask_before_fill) = state
        .vault
        .with_quietly(app, |vault| {
            Ok((vault.paired_browsers(), vault.ask_before_fill()))
        })
        .ok()
        .unzip();
    BrowserStatus {
        enabled: bridge.enabled(),
        listening: bridge.listening(),
        problem: bridge.problem(),
        browsers,
        temporary_location,
        mounted_location,
        paired,
        ask_before_fill,
        pairing: bridge.broker().pending(),
    }
}

#[tauri::command]
pub async fn browser_status(
    app: AppHandle,
    state: State<'_, Shared>,
    bridge: State<'_, SharedBridge>,
) -> AppResult<BrowserStatus> {
    let bridge = Arc::clone(&bridge);
    blocking(&state, move |state| Ok(status(&app, state, &bridge))).await
}

/// Turns browser autofill on (registers with the browsers and listens) or
/// off (unregisters and stops listening).
#[tauri::command]
pub async fn browser_set_enabled(
    app: AppHandle,
    state: State<'_, Shared>,
    bridge: State<'_, SharedBridge>,
    enabled: bool,
) -> AppResult<BrowserStatus> {
    let bridge = Arc::clone(&bridge);
    blocking(&state, move |state| {
        bridge.set_enabled(&app, enabled)?;
        Ok(status(&app, state, &bridge))
    })
    .await
}

/// The user's answer to a pairing. Fails if it no longer waits.
#[tauri::command]
pub async fn browser_answer_pairing(
    bridge: State<'_, SharedBridge>,
    id: String,
    approve: bool,
) -> AppResult<()> {
    if bridge.broker().decide(&id, approve) {
        Ok(())
    } else {
        Err(AppError::not_found("the pairing request has ended"))
    }
}

/// Forgets a paired browser; its requests are refused from now on.
#[tauri::command]
pub async fn browser_revoke(app: AppHandle, state: State<'_, Shared>, id: String) -> AppResult<()> {
    blocking(&state, move |state| {
        let removed = state.vault.change(&app, &state.backup_dir, |vault| {
            Ok(vault.remove_browser(&id))
        })?;
        let _ = app.emit(CHANGED_EVENT, ());
        if removed {
            Ok(())
        } else {
            Err(AppError::not_found("that browser is not paired"))
        }
    })
    .await
}

/// Sets how often the user is asked before a browser fills a login, kept in
/// the vault. Asking less needs the user's yes in a native dialog first,
/// which the page can't give; asking more doesn't.
#[tauri::command]
pub async fn browser_set_ask_before_fill(
    app: AppHandle,
    state: State<'_, Shared>,
    bridge: State<'_, SharedBridge>,
    ask: AskBeforeFill,
) -> AppResult<BrowserStatus> {
    let bridge = Arc::clone(&bridge);
    blocking(&state, move |state| {
        change_ask_before_fill(
            ask,
            || {
                state
                    .vault
                    .with_quietly(&app, |vault| Ok(vault.ask_before_fill()))
            },
            |to| {
                let (title, body) = loosening_words(to);
                confirm::require(
                    &app,
                    &title,
                    &body,
                    &Localized::new("Change", "Изменить", "Oʻzgartirish"),
                )
            },
            |ask| {
                state.vault.change(&app, &state.backup_dir, |vault| {
                    vault.set_ask_before_fill(ask);
                    Ok(())
                })
            },
        )?;
        bridge.broker().ask_before_fill_changed(ask);
        Ok(status(&app, state, &bridge))
    })
    .await
}

/// Changes how often the user is asked before a fill from what `current`
/// reads to `to`, saving it with `save`; a change that asks less first needs
/// `confirm`, and isn't saved if that fails.
fn change_ask_before_fill(
    to: AskBeforeFill,
    current: impl FnOnce() -> AppResult<AskBeforeFill>,
    confirm: impl FnOnce(AskBeforeFill) -> AppResult<()>,
    save: impl FnOnce(AskBeforeFill) -> AppResult<()>,
) -> AppResult<()> {
    let from = current()?;
    if from == to {
        return Ok(());
    }
    if from.loosened_by(to) {
        confirm(to)?;
    }
    save(to)
}

/// The title and text of the question before asking less: what the user
/// gives up.
fn loosening_words(to: AskBeforeFill) -> (Localized, Localized) {
    if to == AskBeforeFill::Never {
        return (
            Localized::new(
                "Never ask before filling?",
                "Никогда не спрашивать перед заполнением?",
                "Toʻldirishdan oldin hech qachon soʻralmasinmi?",
            ),
            Localized::new(
                "Connected browsers will fill logins without asking whenever the vault is \
                 unlocked.\n\n\
                 A program that copied a browser’s keys could then get any of your passwords \
                 while the vault is unlocked, and you would see no question.\n\n\
                 Continue only if you made this change yourself.",
                "Подключённые браузеры будут заполнять логины без вопроса всегда, когда \
                 хранилище разблокировано.\n\n\
                 Программа, скопировавшая ключи браузера, сможет тогда получить любой ваш \
                 пароль, пока хранилище разблокировано, и вы не увидите вопроса.\n\n\
                 Продолжайте, только если это изменение сделали вы.",
                "Ombor ochiqligida ulangan brauzerlar loginlarni har doim soʻramasdan \
                 toʻldiradi.\n\n\
                 Brauzer kalitlarini nusxalagan dastur ombor ochiqligida istalgan parolingizni \
                 olishi mumkin, siz esa hech qanday savol koʻrmaysiz.\n\n\
                 Faqat bu oʻzgarishni oʻzingiz qilgan boʻlsangiz davom eting.",
            ),
        );
    }
    (
        Localized::new(
            "Ask only once after each unlock?",
            "Спрашивать только раз после разблокировки?",
            "Faqat ombor ochilgandan keyin bir marta soʻralsinmi?",
        ),
        Localized::new(
            "SSH Key Manager will ask once for each connected browser, the first time it \
             fills a login after you unlock the vault. If you allow it, that browser then \
             fills any login without asking until you lock the vault or the screen.\n\n\
             A program that copied the browser’s keys could then get your passwords too, \
             without a question.\n\n\
             Continue only if you made this change yourself.",
            "SSH Key Manager спросит один раз для каждого подключённого браузера, когда он \
             впервые заполняет логин после разблокировки хранилища. Если вы разрешите, этот \
             браузер будет заполнять любой логин без вопроса, пока вы не заблокируете \
             хранилище или экран.\n\n\
             Программа, скопировавшая ключи браузера, тогда тоже сможет получить ваши \
             пароли без вопроса.\n\n\
             Продолжайте, только если это изменение сделали вы.",
            "SSH Key Manager omborni ochganingizdan keyin har bir ulangan brauzer birinchi \
             marta login toʻldirganda bir marta soʻraydi. Ruxsat bersangiz, ombor yoki ekranni \
             qulflamaguningizcha u brauzer istalgan loginni soʻramasdan toʻldiradi.\n\n\
             Brauzer kalitlarini nusxalagan dastur ham shunda parollaringizni savolsiz olishi \
             mumkin.\n\n\
             Faqat bu oʻzgarishni oʻzingiz qilgan boʻlsangiz davom eting.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use sshkm_core::ErrorCode;
    use sshkm_core::SecretString;
    use sshkm_core::vault::{Vault, VaultPaths};

    use super::*;

    #[test]
    fn asking_less_needs_a_yes_and_a_no_changes_nothing() {
        use AskBeforeFill::{EachLogin, Never, OnceAfterUnlock};
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let (vault, _) = Vault::create(&paths, &SecretString::from("master")).unwrap();
        let vault = RefCell::new(vault);
        let backups = dir.path().join("backups");
        // Changes the vault's setting to `to`; the user answers `yes`.
        // Returns the result and what the user was asked about, if anything.
        let change = |to: AskBeforeFill, yes: bool| {
            let asked = Cell::new(None);
            let result = change_ask_before_fill(
                to,
                || Ok(vault.borrow().ask_before_fill()),
                |to| {
                    asked.set(Some(to));
                    if yes {
                        Ok(())
                    } else {
                        Err(AppError::new(ErrorCode::Cancelled, "not approved"))
                    }
                },
                |ask| {
                    let mut vault = vault.borrow_mut();
                    vault.set_ask_before_fill(ask);
                    vault.save(&backups)?;
                    Ok(())
                },
            );
            (result.map_err(|e| e.code()), asked.get())
        };
        let saved = || {
            Vault::unlock(&paths, &SecretString::from("master"))
                .unwrap()
                .ask_before_fill()
        };

        for to in [OnceAfterUnlock, Never] {
            assert_eq!(change(to, false), (Err(ErrorCode::Cancelled), Some(to)));
            assert_eq!(vault.borrow().ask_before_fill(), EachLogin);
        }
        assert_eq!(
            change(OnceAfterUnlock, true),
            (Ok(()), Some(OnceAfterUnlock))
        );
        assert_eq!(saved(), OnceAfterUnlock);
        assert_eq!(
            change(Never, false),
            (Err(ErrorCode::Cancelled), Some(Never))
        );
        assert_eq!(saved(), OnceAfterUnlock);
        assert_eq!(change(Never, true), (Ok(()), Some(Never)));
        assert_eq!(saved(), Never);
        // Asking more, or the same, asks nothing.
        assert_eq!(change(Never, false), (Ok(()), None));
        assert_eq!(change(OnceAfterUnlock, false), (Ok(()), None));
        assert_eq!(saved(), OnceAfterUnlock);
        assert_eq!(change(EachLogin, false), (Ok(()), None));
        assert_eq!(saved(), EachLogin);
    }

    #[test]
    fn each_loosening_says_what_it_gives_up() {
        for to in [AskBeforeFill::OnceAfterUnlock, AskBeforeFill::Never] {
            let (_, body) = loosening_words(to);
            for text in [&body.en, &body.ru, &body.uz] {
                assert!(text.contains("\n\n"), "{text}");
            }
            assert!(body.en.contains("copied"), "{}", body.en);
            assert!(body.en.contains("Continue only if"), "{}", body.en);
        }
    }
}
