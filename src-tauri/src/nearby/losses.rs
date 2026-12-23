//! A device of the user's that is lost: marking it here, and what the
//! user's other devices say of it.
//!
//! Marking one lost ends syncing with it, and this computer makes a new key
//! for the others to share ([`Here::mark_lost`]). They hear of it at their
//! next sync, and each asks its own user once which device is really lost:
//! here in My devices ([`Nearby::loss_questions`]), and when it comes up: in
//! the window ([`LOSS_EVENT`]), or in a notification while that isn't in
//! front. Until the answer
//! ([`Nearby::answer_loss`]) this computer syncs with neither of the two.
//! Marking and answering need the master password or Touch ID / Windows
//! Hello, as adding a device does.
//!
//! What was marked lost here is also kept outside the vault, so an older
//! vault file put back doesn't bring it back ([`super::computer_keys`]).

use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError};

use sshkm_core::SecretString;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::losses::{
    DeviceKnown, Hearing, Here, LossAnswer, LossQuestion, Told, described,
};
use sshkm_core::p2p::conversation::store::KnownDevices;
use sshkm_core::p2p::conversation::{PairingFailure, store};
use sshkm_core::vault::{LostDevice, OwnDevice, Vault, VaultPaths};
use tauri::Emitter;

use super::chat::prompt::{Prompt, shown};
use super::computer_keys::LossKept;
use super::{Nearby, VaultFolder, vault_cloud};
use crate::confirm::Localized;
use crate::error::{AppError, AppResult};

/// Emitted with the questions ([`LossQuestion`]) that came up while the
/// window is in front.
const LOSS_EVENT: &str = "nearby-loss-asked";
/// How many devices a dialog names.
const NAMED: usize = 6;

/// `device` as a dialog names it: by the name this computer first knew it
/// by, which only its own user or a sync that named it then gave, and by
/// the present one if that is another.
fn named(device: &DeviceKnown) -> Localized {
    let now = shown(&device.name);
    match device.first_name.as_deref().map(shown) {
        None => Localized::new(format!("“{now}”"), format!("«{now}»"), format!("“{now}”")),
        Some(first) => Localized::new(
            format!("“{first}” (now “{now}”)"),
            format!("«{first}» (сейчас «{now}»)"),
            format!("“{first}” (hozir “{now}”)"),
        ),
    }
}

/// The names of `devices`, one after another: past [`NAMED`] only how many
/// more there are.
fn list(devices: &[DeviceKnown]) -> Localized {
    let names: Vec<Localized> = devices.iter().take(NAMED).map(named).collect();
    let join = |of: fn(&Localized) -> &str| names.iter().map(of).collect::<Vec<_>>().join(", ");
    let more = devices.len().saturating_sub(NAMED);
    let (en, ru, uz) = if more == 0 {
        Default::default()
    } else {
        (
            format!(" and {more} more"),
            format!(" и ещё {more}"),
            format!(" va yana {more} ta"),
        )
    };
    Localized::new(
        join(|name| &name.en) + &en,
        join(|name| &name.ru) + &ru,
        join(|name| &name.uz) + &uz,
    )
}

/// Marking `device`, and those of `also`, lost: the dialog the page can't
/// answer.
fn lost_prompt(device: &DeviceKnown, also: &[DeviceKnown]) -> Prompt {
    let name = named(device);
    let (en, ru, uz) = if also.is_empty() {
        Default::default()
    } else {
        let also = list(also);
        (
            format!("\n\nMarked as lost too: {}.", also.en),
            format!("\n\nПотерянными станут и: {}.", also.ru),
            format!("\n\nBular ham yoʻqolgan deb belgilanadi: {}.", also.uz),
        )
    };
    Prompt {
        title: Localized::new(
            "Mark as lost?",
            "Отметить устройство потерянным?",
            "Qurilma yoʻqolgan deb belgilansinmi?",
        ),
        body: Localized::new(
            format!(
                "{} stops syncing with your devices; this can’t be undone.{en}",
                name.en
            ),
            format!(
                "{} перестанет синхронизироваться с вашими устройствами, отменить это нельзя.{ru}",
                name.ru
            ),
            format!(
                "{} qurilmalaringiz bilan sinxronlanmay qoʻyadi, buni bekor qilib boʻlmaydi.{uz}",
                name.uz
            ),
        ),
        approve: Localized::new("Mark as lost", "Отметить", "Belgilash"),
    }
}

/// What Touch ID / Windows Hello names when the user marks `device`, and
/// those of `also`, lost.
fn lost_reason(device: &DeviceKnown, also: &[DeviceKnown]) -> Localized {
    if also.is_empty() {
        let name = named(device);
        return Localized::new(
            format!("mark {} as lost", name.en),
            format!("отметить устройство {} потерянным", name.ru),
            format!("{} ni yoʻqolgan deb belgilash", name.uz),
        );
    }
    let all: Vec<DeviceKnown> = std::iter::once(device).chain(also).cloned().collect();
    let names = list(&all);
    Localized::new(
        format!("mark as lost: {}", names.en),
        format!("отметить потерянными: {}", names.ru),
        format!("yoʻqolgan deb belgilash: {}", names.uz),
    )
}

/// The notification that asks about a loss.
fn question_text(question: &LossQuestion) -> Localized {
    let (by, device) = (named(&question.by), named(&question.device));
    Localized::new(
        format!("{} says {} is lost. Answer in My devices", by.en, device.en),
        format!(
            "{} сообщает, что устройство {} потеряно. Ответьте в разделе «Мои устройства»",
            by.ru, device.ru
        ),
        format!(
            "{} xabari: {} yoʻqolgan. «Mening qurilmalarim» boʻlimida javob bering",
            by.uz, device.uz
        ),
    )
}

/// The device of `key`, of the user's `devices` or those `removed`, and those
/// of `also`, each once, of the user's: `None` when one isn't there, or one
/// of `also` came by no sync. That one the user marks by itself.
fn to_mark(
    devices: &[OwnDevice],
    removed: &[OwnDevice],
    known: &KnownDevices,
    key: &str,
    also: &[String],
) -> Option<(DeviceKnown, Vec<DeviceKnown>)> {
    let first = described(devices, known, key).or_else(|| described(removed, known, key))?;
    let also: BTreeSet<&String> = also.iter().filter(|other| *other != key).collect();
    let also = also
        .into_iter()
        .map(|key| described(devices, known, key).filter(|device| device.from.is_some()))
        .collect::<Option<Vec<_>>>()?;
    Some((first, also))
}

impl Nearby {
    /// This computer for what the core does about losses, with `vault` and
    /// `me`, its own key.
    pub(super) fn here(&self, me: PeerKey, vault: &Vault) -> Here<'_> {
        let folder = self.folder_of(vault.paths());
        Here {
            data_dir: &self.data_dir,
            me,
            renews: folder.is_own(),
            synced_folder: folder != VaultFolder::Own,
        }
    }

    /// Where the vault at `paths` is. Locks nothing but its own note: the
    /// vault may be in use.
    pub(super) fn folder_of(&self, paths: &VaultPaths) -> VaultFolder {
        if vault_cloud(paths).is_some() {
            return VaultFolder::Cloud;
        }
        let shared = self
            .shared_vault
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if shared.as_ref() == Some(&paths.database) {
            return VaultFolder::Shared;
        }
        let own = self
            .state()
            .is_ok_and(|state| state.vault.default_paths().database == paths.database);
        if own {
            VaultFolder::Own
        } else {
            VaultFolder::Elsewhere
        }
    }

    /// The user says that a lost device has the vault's folder too: no key
    /// is made or taken in it from now on, while the vault stays there.
    fn note_shared_vault(&self) -> AppResult<()> {
        let paths = self
            .state()?
            .vault
            .with_quietly(self.app()?, |vault| Ok(vault.paths().clone()))?;
        if self.folder_of(&paths) != VaultFolder::Elsewhere {
            return Ok(());
        }
        self.change_settings(|settings| settings.shared_vault = Some(paths.database.clone()))?;
        *self
            .shared_vault
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(paths.database);
        Ok(())
    }

    /// What this computer tells of losses and its key before a sync.
    pub(super) fn told_losses(&self) -> Result<Told, PairingFailure> {
        let me = self
            .identity()
            .map_err(|_| PairingFailure::Broken)?
            .public();
        let state = self.state().map_err(|_| PairingFailure::Broken)?;
        let app = self.app().map_err(|_| PairingFailure::Broken)?;
        state
            .vault
            .with_quietly(app, |vault| Ok(self.here(me, vault).told(vault)))
            .map_err(|_| PairingFailure::VaultLocked)
    }

    /// After a sync heard of losses: `changed` says that the vault did.
    pub(super) fn heard_losses(&self, hearing: &Hearing, changed: bool) {
        if changed || !hearing.asked.is_empty() {
            self.devices_changed();
        }
        if hearing.asked.is_empty() {
            return;
        }
        if self.in_front() {
            if let Some(app) = self.app.get() {
                let _ = app.emit(LOSS_EVENT, &hearing.asked);
            }
            return;
        }
        for question in &hearing.asked {
            self.notify_user(&question_text(question));
        }
    }

    /// What the user's other devices say of a lost one, for this user to
    /// answer.
    pub fn loss_questions(&self) -> AppResult<Vec<LossQuestion>> {
        let me = self.identity()?.public();
        let state = self.state()?;
        state.vault.with_quietly(self.app()?, |vault| {
            Ok(self.here(me, vault).questions(vault))
        })
    }

    /// This user's `answer` to the question about `device`, as `by` asks it.
    /// One that marks a device lost needs the `master` password or, without
    /// one, Touch ID / Windows Hello. `shared` as for [`Self::mark_lost`].
    pub fn answer_loss(
        self: &Arc<Self>,
        device: &str,
        by: &str,
        answer: LossAnswer,
        shared: bool,
        master: Option<&SecretString>,
    ) -> AppResult<()> {
        let question = self
            .loss_questions()?
            .into_iter()
            .find(|question| question.device.key == device && question.by.key == by)
            .ok_or_else(|| AppError::not_found("nothing asks that any more"))?;
        let marks = match answer {
            LossAnswer::Device => Some(&question.device),
            LossAnswer::By => Some(&question.by),
            LossAnswer::Neither => None,
        };
        if let Some(device) = marks {
            self.confirm_lost(device, &[], master)?;
            if shared {
                self.note_shared_vault()?;
            }
        }
        let marks = marks.is_some();
        let me = self.identity()?.public();
        let answer = |vault: &mut Vault| {
            let lost = self.here(me, vault).answer(vault, device, by, answer)?;
            Ok(lost.into_iter().collect::<Vec<_>>())
        };
        let state = self.state()?;
        let app = self.app()?;
        let lost = if marks {
            state.vault.change_or_undo(app, &state.backup_dir, answer)?
        } else {
            // Nothing in the vault changes.
            state.vault.with(app, answer)?
        };
        self.marked_lost(me, &lost);
        Ok(())
    }

    /// Marks `device` and those in `also` lost, by device key, once the user
    /// confirmed it, as for [`Self::answer_loss`]: `also` only devices that
    /// syncs brought here. Returns the first.
    pub(super) fn mark_all_lost(
        self: &Arc<Self>,
        device: &str,
        also: &[String],
        shared: bool,
        master: Option<&SecretString>,
    ) -> AppResult<LostDevice> {
        let me = self.identity()?.public();
        let state = self.state()?;
        let known = state.vault.with_quietly(self.app()?, |vault| {
            let devices = vault.own_devices();
            let known = store::known(&self.data_dir, &devices);
            Ok(to_mark(
                &devices,
                &vault.removed_devices(),
                &known,
                device,
                also,
            ))
        })?;
        let (known, also) =
            known.ok_or_else(|| AppError::not_found("that device is not one of yours"))?;
        self.confirm_lost(&known, &also, master)?;
        if shared {
            self.note_shared_vault()?;
        }
        let keys: Vec<&str> = std::iter::once(&known)
            .chain(&also)
            .map(|device| device.key.as_str())
            .collect();
        let lost = state
            .vault
            .change_or_undo(self.app()?, &state.backup_dir, |vault| {
                Ok(self.here(me, vault).mark_lost(vault, &keys)?)
            })?;
        self.marked_lost(me, &lost);
        lost.into_iter()
            .find(|lost| lost.key == device)
            .ok_or_else(|| AppError::not_found("that device is not one of yours"))
    }

    /// The user says that `devices`, by device key, are theirs, though syncs
    /// brought them.
    pub fn are_mine(&self, devices: &[String]) -> AppResult<()> {
        let state = self.state()?;
        let own = state
            .vault
            .with(self.app()?, |vault| Ok(vault.own_devices()))?;
        let mine: Vec<&str> = devices.iter().map(String::as_str).collect();
        store::note_mine(&self.data_dir, &own, &mine)?;
        self.devices_changed();
        Ok(())
    }

    /// The user's yes to marking `device` lost, and those of `also`: with
    /// the master password and a system dialog, or with Touch ID / Windows
    /// Hello. Both name each of them.
    fn confirm_lost(
        &self,
        device: &DeviceKnown,
        also: &[DeviceKnown],
        master: Option<&SecretString>,
    ) -> AppResult<()> {
        let app = self.app()?;
        let Some(master) = master else {
            return crate::device_unlock::authenticate(&lost_reason(device, also));
        };
        let state = self.state()?;
        state
            .vault
            .with(app, |vault| Ok(vault.verify_master_password(master)?))?;
        let prompt = lost_prompt(device, also);
        crate::confirm::require(app, &prompt.title, &prompt.body, &prompt.approve)
    }

    /// After the vault has `lost` as such: a sync with one of them ends,
    /// and the others hear of it.
    fn marked_lost(self: &Arc<Self>, me: PeerKey, lost: &[LostDevice]) {
        if !lost.is_empty()
            && let (Ok(state), Ok(app)) = (self.state(), self.app())
        {
            let _ = state.vault.with_quietly(app, |vault| {
                self.here(me, vault).settled(vault);
                Ok(())
            });
        }
        for device in lost {
            self.keep_loss(LossKept {
                device: device.key.clone(),
                lost: device.lost.clone(),
            });
            if let Ok(peer) = PeerKey::from_base64(&device.key) {
                store::forget(&self.data_dir, &peer);
                self.hang_up_on(&peer);
                // Its chat stays, to read.
                self.chat_forget(&device.key, false);
            }
        }
        self.devices_changed();
        self.reconcile_presence();
        // Also after a "neither": the sync that ended on the question goes
        // on.
        self.auto_changed();
    }
}

#[cfg(test)]
mod tests {
    use sshkm_core::p2p::Identity;

    use super::*;

    fn device(name: &str, first_name: Option<&str>) -> DeviceKnown {
        DeviceKnown {
            key: "key".into(),
            name: name.into(),
            first_name: first_name.map(str::to_owned),
            phone: false,
            since: "2026-12-01T10:00:00Z".into(),
            from: None,
            added_here: true,
        }
    }

    #[test]
    fn no_key_is_made_in_a_folder_a_lost_device_has_too() {
        let dir = tempfile::tempdir().unwrap();
        let nearby = Nearby::new(dir.path().to_path_buf());
        let paths = VaultPaths::new(dir.path().join("Sync/vault.kdbx"));
        assert_eq!(nearby.folder_of(&paths), VaultFolder::Elsewhere);
        assert!(nearby.folder_of(&paths).is_own());
        *nearby.shared_vault.lock().unwrap() = Some(paths.database.clone());
        assert_eq!(nearby.folder_of(&paths), VaultFolder::Shared);
        assert!(!nearby.folder_of(&paths).is_own());
        // Moved out of it.
        let moved = VaultPaths::new(dir.path().join("vault.kdbx"));
        assert!(nearby.folder_of(&moved).is_own());
    }

    #[test]
    fn a_dialog_names_a_device_by_its_first_name_too() {
        let same = named(&device("MacBook", None));
        assert_eq!(same.en, "“MacBook”");
        let renamed = named(&device("iMac\u{202e}", Some("MacBook")));
        assert!(renamed.en.starts_with("“MacBook” (now “iMac<U+202E>"));
        for text in [renamed.ru, renamed.uz] {
            assert!(text.contains("MacBook") && text.contains("iMac<U+202E>"));
        }
    }

    #[test]
    fn a_dialog_names_all_that_are_marked_lost() {
        let phone = device("Pixel", None);
        let alone = lost_prompt(&phone, &[]);
        assert!(!alone.body.en.contains("too"));
        let also = [device("iMac", None), device("Box", Some("Mini"))];
        let (more, reason) = (lost_prompt(&phone, &also), lost_reason(&phone, &also));
        for text in [&more.body.en, &more.body.ru, &more.body.uz] {
            for name in ["Pixel", "iMac", "Box", "Mini"] {
                assert!(text.contains(name), "{text}");
            }
        }
        for text in [reason.en, reason.ru, reason.uz] {
            assert!(text.contains("Pixel") && text.contains("Mini"), "{text}");
        }
        let many = vec![device("iMac", None); NAMED + 3];
        assert!(lost_prompt(&phone, &many).body.en.ends_with(" and 3 more."));
        assert!(lost_reason(&phone, &many).en.ends_with(" and 4 more"));
    }

    #[test]
    fn only_devices_that_syncs_brought_are_marked_along_with_another() {
        let keys: Vec<PeerKey> = (0..3)
            .map(|_| Identity::generate().unwrap().public())
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let mut vault = Vault::create(&paths, &"master".into()).unwrap().0;
        for (key, name) in keys.iter().zip(["Pixel", "iMac", "Helper"]) {
            vault.add_own_device(key, name).unwrap();
        }
        let devices = vault.own_devices();
        let mut known = store::known(dir.path(), &devices);
        let [phone, imac, helper] = [0, 1, 2].map(|n| keys[n].to_string());
        known.get_mut(&helper).unwrap().from = Some("iMac".into());
        let marks = |also: &[&String]| {
            let also: Vec<String> = also.iter().map(|key| (*key).clone()).collect();
            to_mark(&devices, &[], &known, &phone, &also)
                .map(|(first, also)| (first.name, also.into_iter().map(|d| d.name).collect()))
        };
        let pixel = || "Pixel".to_owned();
        assert_eq!(marks(&[]), Some((pixel(), vec![])));
        // Each once.
        assert_eq!(
            marks(&[&helper, &phone, &helper]),
            Some((pixel(), vec!["Helper".to_owned()]))
        );
        assert_eq!(marks(&[&helper, &imac]), None);
        assert_eq!(
            marks(&["nobody".to_owned()].iter().collect::<Vec<_>>()),
            None
        );
    }
}
