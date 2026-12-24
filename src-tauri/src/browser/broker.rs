//! Answers the extension's messages ([`sshkm_core::browser::protocol`]).
//!
//! The [`Broker`] knows nothing of Tauri: what it needs from the app — the
//! vault, the pairing dialog, the window — comes through [`Env`], so the
//! whole protocol is tested here against a real vault.
//!
//! Rules:
//!
//! - A pairing needs an unlocked vault and the user's yes in the app; one
//!   pairing waits at a time, for at most [`PAIRING_WAIT`]. It takes two
//!   messages: the extension commits to its key ([`Message::PairStart`]),
//!   learns the app's, then reveals its own ([`Message::PairFinish`]); the
//!   code both show covers both keys. At most [`MAX_PAIRINGS`] start a
//!   minute, so something between the two can't start over and over until
//!   the codes agree. An older extension's one-message pairing is refused.
//! - A sealed request is answered only if it opens with the keys of a browser
//!   paired with the open vault, was sent in the last two minutes and was not
//!   seen before ([`Seen`]).
//! - Pages are named by origin, and only logins whose address fits that
//!   origin are listed, filled, compared or updated
//!   ([`sshkm_core::browser::origin`]).
//! - What leaves of a login's secrets is its password and its current 2FA
//!   code, once the user picked it, sealed for that browser; the 2FA secret
//!   itself never does. Listing and checking do not count as activity for the
//!   auto-lock; filling and saving do.
//! - A password or a code leaves only once the user allowed it, in a prompt the app
//!   shows and no other program can answer ([`Env::confirm_fill`]), as often
//!   as the vault's [`AskBeforeFill`] says: for that browser, login and page
//!   (the default), or for every login of that browser (once after each
//!   unlock). A yes to one login lasts for the user's session
//!   ([`Env::session`]); a yes to a whole browser, broader, lasts until the
//!   vault locks for any reason ([`Env::locks`]) or the session ends; both
//!   at most [`ALLOWED_FOR`], and changing the level forgets them. So a
//!   program that copied the browser's keys gets no password the user didn't
//!   just allow, or, asked once after each unlock, none before the user
//!   allowed that browser since the vault last unlocked. Set to never, the
//!   user is not asked; everything else below still holds. One yes covers a
//!   login's password and its 2FA codes: the user isn't asked about the code
//!   again, so whoever holds the browser's keys gets both after it.
//! - A browser may check [`MAX_CHECKS`] typed logins a minute and ask the
//!   user [`MAX_PROMPTS`] times, so whoever holds its keys can neither guess
//!   saved passwords by checking nor wear the user down with prompts.
//! - Saving, updating, editing or removing a login asks nothing in the app:
//!   no secret leaves, the old password stays in the entry's history and a
//!   removed login goes to the recycle bin, where the app restores it. The
//!   extension asks the user first. A browser may change [`MAX_CHANGES`]
//!   logins a minute, so whoever holds its keys can't clear out a site's
//!   logins at once, and the browsers' changes back the vault up at most once
//!   per [`BACKUP_EVERY`], so a burst of them doesn't push the older backups
//!   out (a day of them would; entry history keeps what was changed).
//! - A browser changes its keys now and then ([`Action::Rekey`]), at most
//!   [`MAX_REKEYS`] times a minute. Its old keys are kept, retired; a
//!   request sealed with one after that shows that someone else holds a
//!   copy, and the pairing is revoked at once ([`Env::copied`]). Keys it
//!   asked for and replaced before using them count as given up too.
//! - Without a pairing, the browsers may bring up the app's window or ask to
//!   unlock the vault [`MAX_UNLOCKS`] times a minute, all together.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sshkm_core::browser::Origin;
use sshkm_core::browser::channel::{
    self, AppPairing, COMMITMENT_LEN, ChannelKeys, MessageNonce, PROTOCOL, PUBLIC_KEY_LEN,
    accept_pairing, check_client_id, pairing_code, pairing_commitment,
};
use sshkm_core::browser::protocol::{
    Action, AddedOtp, CheckReply, CodeReply, Envelope, LoginsReply, MAX_MESSAGE, Message, OldPair,
    Opened, PairFinish, PairStart, PairedInfo, RekeyReply, Reply, ReplyError, SameSite, SavedReply,
    SealedRequest, StatusReply, VaultLock, vault_tag,
};
use sshkm_core::vault::{AskBeforeFill, KeysUsed, PairedBrowser, Vault};
use sshkm_core::{ErrorCode, ExposeSecret};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

/// How long a pairing waits for the user.
pub const PAIRING_WAIT: Duration = Duration::from_secs(120);
/// How long a started pairing waits for the extension to reveal its key; it
/// does so as soon as it shows the code.
pub const PAIRING_START_WAIT: Duration = Duration::from_secs(30);
/// Pairings the browsers may start in [`LIMIT_WINDOW`], all together.
pub const MAX_PAIRINGS: usize = 5;
/// How long a fill waits for the user before the browser hears it expired.
/// The prompt stays: a yes given later lets the next try fill at once.
pub const FILL_WAIT: Duration = Duration::from_secs(60);
/// How long the user's yes to a fill lasts at most, even in one session.
pub const ALLOWED_FOR: Duration = Duration::from_secs(12 * 60 * 60);
/// What [`MAX_CHECKS`] and [`MAX_PROMPTS`] count over.
const LIMIT_WINDOW: Duration = Duration::from_secs(60);
/// Typed logins a browser may check in [`LIMIT_WINDOW`]: a person signs in
/// a few times a minute at most.
pub const MAX_CHECKS: usize = 10;
/// Logins a browser may save, update, edit or remove in [`LIMIT_WINDOW`].
pub const MAX_CHANGES: usize = 10;
/// How often the browsers' changes to logins back the vault up, at most.
pub const BACKUP_EVERY: Duration = Duration::from_secs(60 * 60);
/// Key changes a browser may ask for in [`LIMIT_WINDOW`]: it asks once a
/// day, and again only if it never got the answer.
pub const MAX_REKEYS: usize = 2;
/// Times a browser may ask the user about fills in [`LIMIT_WINDOW`].
pub const MAX_PROMPTS: usize = 5;
/// Times the browsers may bring up the app's window or ask the user to
/// unlock the vault in [`LIMIT_WINDOW`], all together: each may bring up a
/// prompt or a window.
pub const MAX_UNLOCKS: usize = 5;
/// Most characters of a login's title or username shown in a prompt.
const SHOWN_CHARS: usize = 60;
/// How far a request's clock may be from ours.
const MAX_AGE: Duration = Duration::from_secs(120);
/// How long a nonce is remembered, to refuse it again: longer than a request
/// stays fresh on either side of our clock.
const REMEMBER: Duration = Duration::from_secs(300);
/// How many nonces are remembered; past that, the oldest make room.
const MAX_REMEMBERED: usize = 10_000;
const APP_NAME: &str = "SSH Key Manager";

/// A pairing waiting for the user, as the app's dialog shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct PairingRequest {
    /// Names this request when the user answers.
    pub id: String,
    /// The browser's name as the extension reported it.
    pub browser: String,
    /// Six digits the browser shows too.
    pub code: String,
}

/// What the user is asked before a browser fills a login. The texts come
/// from the vault and the app, shortened and on one line; the page only
/// picked the login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillPrompt {
    /// The paired browser's name, e.g. "Chrome".
    pub browser: String,
    pub title: String,
    pub username: String,
    /// The page: `host[:port]`, with `http://` in front if it isn't https.
    pub site: String,
    /// The login has 2FA: a yes covers its codes too.
    pub otp: bool,
    /// A yes covers every login and page of the browser for the session
    /// ([`AskBeforeFill::OnceAfterUnlock`]), not only this one.
    pub whole_browser: bool,
}

/// The user's answer to a [`FillPrompt`], once they give it.
pub type FillAnswer = Box<dyn FnOnce(bool) + Send>;

/// What changed, for the UI to refetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changed {
    /// Logins were added or updated.
    Entries,
    /// A saved login went into a project too.
    Projects,
    /// A browser was paired.
    Browsers,
}

/// What the broker needs from the app.
pub trait Env {
    fn vault_lock(&self) -> VaultLock;
    /// The random id of the vault there, locked or not; none without one.
    fn vault_id(&self) -> Option<String>;
    /// Runs `work` on the unlocked vault. `active` counts as activity for
    /// the auto-lock.
    fn read<T>(&self, active: bool, work: impl FnOnce(&Vault) -> AppResult<T>) -> AppResult<T>;
    /// Runs `work` on the unlocked vault and saves it.
    fn write<T>(&self, work: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T>;
    /// Like [`Self::write`], without a backup of the previous file: for a
    /// browser's new keys, and its changes to logins between backups.
    fn write_without_backup<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T>;
    /// Runs `work` on the unlocked vault without saving it: what it changes
    /// holds until the vault locks, and goes out with the next save. For
    /// what must hold although it couldn't be saved.
    fn in_memory<T>(&self, work: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T>;
    /// Shows the pairing dialog, or closes it with `None`.
    fn ask(&self, request: Option<&PairingRequest>);
    /// Tells the user that `browser`'s extension needs an update before it
    /// can pair.
    fn outdated_extension(&self, browser: &str);
    /// Brings the app forward on the vault, to unlock it.
    fn show(&self);
    /// Asks the user to unlock the vault outside the browser, without the
    /// app's main window. Returns at once.
    fn unlock(&self);
    fn changed(&self, what: Changed);
    /// This computer's name, recorded with a pairing.
    fn computer(&self) -> String;
    fn version(&self) -> String;
    /// The user's session at the computer, as a number that changes when it
    /// ends: the vault locked by hand, the screen locked, the computer
    /// asleep, the vault changed elsewhere or switched.
    fn session(&self) -> u64;
    /// A number that changes whenever the vault locks, for any reason, idle
    /// and minimise included.
    fn locks(&self) -> u64;
    /// Asks the user whether to fill a login, in a prompt no other program
    /// can answer, and calls `answer` with their choice once they make it.
    /// Returns at once.
    fn confirm_fill(&self, prompt: FillPrompt, answer: FillAnswer);
    /// Tells the user that someone else used a copy of `browser`'s keys, so
    /// its pairing is gone.
    fn copied(&self, browser: &PairedBrowser);
}

/// An environment shared with its owner.
impl<E: Env> Env for Arc<E> {
    fn vault_lock(&self) -> VaultLock {
        (**self).vault_lock()
    }
    fn vault_id(&self) -> Option<String> {
        (**self).vault_id()
    }
    fn read<T>(&self, active: bool, work: impl FnOnce(&Vault) -> AppResult<T>) -> AppResult<T> {
        (**self).read(active, work)
    }
    fn write<T>(&self, work: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T> {
        (**self).write(work)
    }
    fn write_without_backup<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        (**self).write_without_backup(work)
    }
    fn in_memory<T>(&self, work: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T> {
        (**self).in_memory(work)
    }
    fn ask(&self, request: Option<&PairingRequest>) {
        (**self).ask(request);
    }
    fn outdated_extension(&self, browser: &str) {
        (**self).outdated_extension(browser);
    }
    fn show(&self) {
        (**self).show();
    }
    fn unlock(&self) {
        (**self).unlock();
    }
    fn changed(&self, what: Changed) {
        (**self).changed(what);
    }
    fn computer(&self) -> String {
        (**self).computer()
    }
    fn version(&self) -> String {
        (**self).version()
    }
    fn session(&self) -> u64 {
        (**self).session()
    }
    fn locks(&self) -> u64 {
        (**self).locks()
    }
    fn confirm_fill(&self, prompt: FillPrompt, answer: FillAnswer) {
        (**self).confirm_fill(prompt, answer);
    }
    fn copied(&self, browser: &PairedBrowser) {
        (**self).copied(browser);
    }
}

/// A pairing under way: started, then shown to the user once the extension
/// revealed its key.
struct Pending {
    client_id: String,
    /// The extension that started it, as the native host named it.
    caller: String,
    browser: String,
    /// What the extension committed to: a hash of the key it reveals next.
    commitment: [u8; COMMITMENT_LEN],
    /// The app's key pair for this pairing, until the extension reveals its
    /// key.
    app: Option<AppPairing>,
    started: Instant,
    /// What the user is asked, once the extension revealed its key.
    request: Option<PairingRequest>,
    decision: Option<bool>,
}

pub struct Broker {
    pending: Mutex<Option<Pending>>,
    decided: Condvar,
    seen: Mutex<Seen>,
    pairing_wait: Duration,
    start_wait: Duration,
    fills: Arc<Fills>,
    fill_wait: Duration,
    checks: Mutex<Limiter>,
    changes: Mutex<Limiter>,
    rekeys: Mutex<Limiter>,
    unlocks: Mutex<Limiter>,
    pairings: Mutex<Limiter>,
    /// When a browser's change to logins last backed the vault up.
    backed_up: Mutex<Option<Instant>>,
    /// Browsers disconnected because their keys were copied, by client id,
    /// where that couldn't be saved: refused should the vault's file bring
    /// them back.
    unsaved_revoked: Mutex<HashSet<String>>,
}

impl Default for Broker {
    fn default() -> Self {
        Self::new(PAIRING_WAIT)
    }
}

type Answer = Result<Reply, ReplyError>;

impl Broker {
    /// A broker whose pairings wait `pairing_wait` for the user.
    pub fn new(pairing_wait: Duration) -> Self {
        Self {
            pending: Mutex::new(None),
            decided: Condvar::new(),
            seen: Mutex::new(Seen::default()),
            pairing_wait,
            start_wait: PAIRING_START_WAIT,
            fills: Arc::default(),
            fill_wait: FILL_WAIT,
            checks: Mutex::default(),
            changes: Mutex::default(),
            rekeys: Mutex::default(),
            unlocks: Mutex::default(),
            pairings: Mutex::default(),
            backed_up: Mutex::default(),
            unsaved_revoked: Mutex::default(),
        }
    }

    /// The same, with fills waiting `fill_wait` for the user.
    #[must_use]
    pub fn with_fill_wait(self, fill_wait: Duration) -> Self {
        Self { fill_wait, ..self }
    }

    /// The same, with started pairings waiting `start_wait` for the
    /// extension's key.
    #[must_use]
    pub fn with_start_wait(self, start_wait: Duration) -> Self {
        Self { start_wait, ..self }
    }

    /// Answers one message from the native host with the JSON reply.
    pub fn handle(&self, env: &impl Env, bytes: &[u8]) -> Vec<u8> {
        let reply = match serde_json::from_slice::<Envelope>(bytes) {
            Ok(envelope) => self.answer(env, envelope),
            Err(_) => Err(ReplyError::Invalid),
        };
        let reply = reply.unwrap_or_else(|code| Reply::Error { code });
        serde_json::to_vec(&reply).unwrap_or_default()
    }

    fn answer(&self, env: &impl Env, envelope: Envelope) -> Answer {
        match envelope.message {
            Message::Hello => Ok(Reply::Hello {
                app: APP_NAME,
                version: env.version(),
                protocol: PROTOCOL,
                vault: env.vault_lock(),
                vault_tag: env.vault_id().as_deref().map(vault_tag),
            }),
            Message::Show => {
                if !self.take_window() {
                    return Err(ReplyError::TooMany);
                }
                env.show();
                Ok(Reply::Shown)
            }
            Message::Unlock => self.unlock(env),
            Message::SameSite(sites) => Ok(Reply::SameSite {
                same: same_site(&sites),
            }),
            Message::PairStart(start) => self.pair_start(env, &envelope.caller, &start),
            Message::PairFinish(finish) => self.pair_finish(env, &envelope.caller, &finish),
            Message::Pair(old) => Err(self.outdated(env, &old)),
            Message::Request(request) => self.request(env, &request),
        }
    }

    /// Asks the user to unlock the vault. Without a vault the app comes
    /// forward instead: it is made there.
    fn unlock(&self, env: &impl Env) -> Answer {
        match env.vault_lock() {
            VaultLock::Unlocked => {}
            VaultLock::Missing | VaultLock::Locked if !self.take_window() => {
                return Err(ReplyError::TooMany);
            }
            VaultLock::Missing => env.show(),
            VaultLock::Locked => env.unlock(),
        }
        Ok(Reply::Shown)
    }

    /// Counts one more window or prompt the browsers bring up: false past
    /// [`MAX_UNLOCKS`] a minute.
    fn take_window(&self) -> bool {
        let taken = lock(&self.unlocks).take("", MAX_UNLOCKS, Instant::now());
        if !taken {
            log::warn!("browser: asked to bring up the app too often; refusing");
        }
        taken
    }

    /// The pairing waiting for the user, if any.
    pub fn pending(&self) -> Option<PairingRequest> {
        lock(&self.pending).as_ref().and_then(|p| p.request.clone())
    }

    /// The user's answer to the pairing `id`. Returns false if it no longer
    /// waits.
    pub fn decide(&self, id: &str, approve: bool) -> bool {
        let mut pending = lock(&self.pending);
        match pending.as_mut() {
            Some(p) if p.request.as_ref().is_some_and(|r| r.id == id) && p.decision.is_none() => {
                p.decision = Some(approve);
                self.decided.notify_all();
                true
            }
            _ => false,
        }
    }

    /// An extension from before protocol 2 asks to pair: refused, and the
    /// user is told to update it.
    fn outdated(&self, env: &impl Env, old: &OldPair) -> ReplyError {
        log::warn!("browser: an outdated extension asked to pair; refusing");
        if self.take_window() {
            env.outdated_extension(&browser_name(&old.browser));
        }
        ReplyError::OutdatedExtension
    }

    /// Whether `pending` was started and never finished in time: it no
    /// longer holds up other pairings.
    fn abandoned(&self, pending: &Pending, now: Instant) -> bool {
        pending.request.is_none() && now.duration_since(pending.started) >= self.start_wait
    }

    /// Starts a pairing: keeps what the extension committed to, and answers
    /// with the app's public key for this pairing.
    fn pair_start(&self, env: &impl Env, caller: &str, start: &PairStart) -> Answer {
        check_client_id(&start.client_id).map_err(|_| ReplyError::Invalid)?;
        let commitment: [u8; COMMITMENT_LEN] = channel::decode(&start.commitment, COMMITMENT_LEN)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(ReplyError::Invalid)?;
        match env.vault_lock() {
            VaultLock::Missing => return Err(ReplyError::NoVault),
            VaultLock::Locked => {
                if self.take_window() {
                    env.show();
                }
                return Err(ReplyError::Locked);
            }
            VaultLock::Unlocked => {}
        }
        let now = Instant::now();
        let mut pending = lock(&self.pending);
        if pending.as_ref().is_some_and(|p| !self.abandoned(p, now)) {
            return Err(ReplyError::Busy);
        }
        if !lock(&self.pairings).take("", MAX_PAIRINGS, now) {
            log::warn!("browser: too many pairings started; refusing");
            return Err(ReplyError::TooMany);
        }
        let app = AppPairing::new();
        let public_key = channel::encode(app.public_key());
        *pending = Some(Pending {
            client_id: start.client_id.clone(),
            caller: caller.to_owned(),
            browser: browser_name(&start.browser),
            commitment,
            app: Some(app),
            started: now,
            request: None,
            decision: None,
        });
        Ok(Reply::PairStarted { public_key })
    }

    /// Finishes a started pairing with the key the extension revealed: shows
    /// the code to the user and waits for their answer.
    fn pair_finish(&self, env: &impl Env, caller: &str, finish: &PairFinish) -> Answer {
        let client_id = finish.client_id.as_str();
        check_client_id(client_id).map_err(|_| ReplyError::Invalid)?;
        let client_public =
            channel::decode(&finish.public_key, PUBLIC_KEY_LEN).map_err(|_| ReplyError::Invalid)?;
        let nonce = channel::decode_nonce(&finish.nonce).map_err(|_| ReplyError::Invalid)?;
        match env.vault_lock() {
            VaultLock::Missing => return Err(ReplyError::NoVault),
            VaultLock::Locked => return Err(ReplyError::Locked),
            VaultLock::Unlocked => {}
        }

        let (asked, pairing) = {
            let mut pending = lock(&self.pending);
            let now = Instant::now();
            // Taken out: whatever goes wrong below ends this pairing.
            let Some(mut started) = pending.take() else {
                return Err(ReplyError::Expired);
            };
            if started.client_id != client_id || started.request.is_some() {
                if self.abandoned(&started, now) {
                    return Err(ReplyError::Expired);
                }
                *pending = Some(started);
                return Err(ReplyError::Busy);
            }
            if self.abandoned(&started, now) {
                return Err(ReplyError::Expired);
            }
            if started.caller != caller
                || pairing_commitment(client_id, &client_public) != started.commitment
            {
                log::warn!(
                    "browser: a pairing finished with another key than it started; ending it"
                );
                return Err(ReplyError::Invalid);
            }
            let app = started.app.take().ok_or(ReplyError::Invalid)?;
            let pairing = app
                .accept(client_id, &client_public)
                .map_err(|_| ReplyError::Invalid)?;
            let asked = PairingRequest {
                id: random_id(),
                browser: started.browser.clone(),
                code: pairing_code(client_id, &client_public, app.public_key()),
            };
            started.request = Some(asked.clone());
            *pending = Some(started);
            (asked, pairing)
        };
        env.ask(Some(&asked));
        let decision = self.wait_for(&asked.id, self.pairing_wait);
        env.ask(None);

        match decision {
            None => return Err(ReplyError::Expired),
            Some(false) => return Err(ReplyError::Denied),
            Some(true) => {}
        }
        let browser = PairedBrowser {
            id: client_id.to_owned(),
            browser: asked.browser,
            computer: env.computer(),
            paired: String::new(),
        };
        env.write(|vault| Ok(vault.add_browser(&browser, caller, &pairing.keys)?))
            .map_err(|e| reply_error(&e))?;
        lock(&self.unsaved_revoked).remove(client_id);
        env.changed(Changed::Browsers);
        let info = serde_json::to_vec(&PairedInfo { paired: true }).unwrap_or_default();
        let (reply_nonce, sealed) = pairing
            .keys
            .seal_response(client_id, &nonce, &info)
            .map_err(|_| ReplyError::Failed)?;
        Ok(Reply::Paired {
            public_key: channel::encode(&pairing.app_public),
            nonce: channel::encode(&reply_nonce),
            payload: channel::encode(&sealed),
        })
    }

    /// Waits for the user's answer to pairing `id`, then forgets the pairing.
    fn wait_for(&self, id: &str, wait: Duration) -> Option<bool> {
        let deadline = Instant::now() + wait;
        let mut pending = lock(&self.pending);
        loop {
            let ours = pending
                .as_ref()
                .filter(|p| p.request.as_ref().is_some_and(|r| r.id == id))?;
            if let Some(decision) = ours.decision {
                *pending = None;
                return Some(decision);
            }
            let now = Instant::now();
            if now >= deadline {
                *pending = None;
                return None;
            }
            pending = self
                .decided
                .wait_timeout(pending, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn request(&self, env: &impl Env, request: &SealedRequest) -> Answer {
        check_client_id(&request.client_id).map_err(|_| ReplyError::Invalid)?;
        let nonce = channel::decode_nonce(&request.nonce).map_err(|_| ReplyError::Invalid)?;
        let sealed =
            channel::decode(&request.payload, MAX_MESSAGE).map_err(|_| ReplyError::Invalid)?;
        match env.vault_lock() {
            VaultLock::Missing => return Err(ReplyError::NoVault),
            VaultLock::Locked => return Err(ReplyError::Locked),
            VaultLock::Unlocked => {}
        }
        let client_id = request.client_id.as_str();
        let keys = env
            .read(false, |vault| Ok(vault.browser_keys(client_id)))
            .map_err(|e| reply_error(&e))?
            .ok_or(ReplyError::UnknownClient)?;
        if lock(&self.unsaved_revoked).contains(client_id) {
            // The vault was read from disk again since: once more.
            self.disconnect(env, client_id);
            return Err(ReplyError::UnknownClient);
        }
        let (plain, used) = keys
            .open_request(client_id, &nonce, &sealed)
            .ok_or(ReplyError::Invalid)?;
        let opened: Opened = serde_json::from_slice(&plain).map_err(|_| ReplyError::Invalid)?;
        drop(plain);
        if !fresh(opened.sent_at) {
            return Err(ReplyError::Expired);
        }
        if !lock(&self.seen).admit(nonce, opened.sent_at, Instant::now()) {
            return Err(ReplyError::Invalid);
        }
        match used {
            // Sealed before the browser changed its keys: a late request of
            // its own, which gets no answer. Keys that were replaced before
            // their first use are retired as of 0, so they never get here.
            KeysUsed::Retired { retired_at } if opened.sent_at <= retired_at => {
                return Err(ReplyError::Invalid);
            }
            KeysUsed::Retired { .. } => {
                self.revoke_copied(env, client_id);
                return Err(ReplyError::Revoked);
            }
            KeysUsed::Next => {
                let promote =
                    |vault: &mut Vault| Ok(vault.promote_browser_keys(client_id, now_millis())?);
                env.write_without_backup(promote)
                    .or_else(|error| {
                        // The file has these keys as the next ones, so they
                        // are good whenever it is read again.
                        log::warn!("browser: the keys in use were not saved: {error}");
                        env.in_memory(promote)
                    })
                    .map_err(|e| reply_error(&e))?;
            }
            KeysUsed::Current => {}
        }
        let answering = keys.answering(used).ok_or(ReplyError::Invalid)?;
        let answer = self.act(env, client_id, opened.action)?;
        seal(answering, client_id, &nonce, &answer)
    }

    /// Someone else sealed a request with keys `client_id` gave up: forgets
    /// the pairing and tells the user.
    fn revoke_copied(&self, env: &impl Env, client_id: &str) {
        log::warn!("browser: a copy of a paired browser's old keys was used; revoking it");
        let browser = env
            .read(false, |vault| Ok(vault.paired_browser(client_id)))
            .ok()
            .flatten();
        self.disconnect(env, client_id);
        self.fills.forget(client_id);
        if let Some(browser) = browser {
            env.copied(&browser);
        }
    }

    /// Forgets a pairing the user hears is gone: it is, here and now, also
    /// if that can't be saved.
    fn disconnect(&self, env: &impl Env, client_id: &str) {
        let removed = match env.write(|vault| Ok(vault.remove_browser(client_id))) {
            Ok(removed) => {
                lock(&self.unsaved_revoked).remove(client_id);
                Ok(removed)
            }
            Err(error) => {
                log::warn!("browser: the end of the pairing was not saved: {error}");
                lock(&self.unsaved_revoked).insert(client_id.to_owned());
                env.in_memory(|vault| Ok(vault.remove_browser(client_id)))
            }
        };
        match removed {
            Ok(true) => env.changed(Changed::Browsers),
            Ok(false) => {}
            Err(error) => log::warn!("browser: cannot forget the pairing: {error}"),
        }
    }

    /// Carries out a request; returns the JSON to seal.
    fn act(
        &self,
        env: &impl Env,
        client_id: &str,
        action: Action,
    ) -> Result<Zeroizing<Vec<u8>>, ReplyError> {
        match action {
            Action::Status => Ok(to_json(&StatusReply {
                vault: VaultLock::Unlocked,
            })),
            Action::Disconnect => {
                env.write(|vault| Ok(vault.remove_browser(client_id)))
                    .map_err(|e| reply_error(&e))?;
                self.fills.forget(client_id);
                env.changed(Changed::Browsers);
                Ok(to_json(&StatusReply {
                    vault: VaultLock::Unlocked,
                }))
            }
            Action::Logins { origin } => {
                let page = page(&origin)?;
                let logins = env
                    .read(false, |vault| Ok(vault.logins_for(&page)))
                    .map_err(|e| reply_error(&e))?;
                Ok(to_json(&LoginsReply { logins }))
            }
            Action::Fill { origin, entry_id } => {
                let page = page(&origin)?;
                self.confirm_fill(env, client_id, &page, &entry_id)?;
                let (username, password) = env
                    .read(true, |vault| Ok(vault.fill_for(&page, &entry_id)?))
                    .map_err(|e| reply_error(&e))?;
                Ok(fill_json(&username, password.expose_secret()))
            }
            Action::Code {
                origin,
                entry_id,
                ask,
            } => {
                let code = self.code(env, client_id, &page(&origin)?, &entry_id, ask)?;
                Ok(to_json(&code))
            }
            Action::AddOtp { .. } => self.add_otp(env, client_id, &action),
            Action::Check {
                origin,
                username,
                password,
            } => {
                let page = page(&origin)?;
                if !lock(&self.checks).take(client_id, MAX_CHECKS, Instant::now()) {
                    log::warn!("browser: too many logins checked; refusing");
                    return Err(ReplyError::TooMany);
                }
                let check: CheckReply = env
                    .read(false, |vault| {
                        Ok(vault.check_login(&page, &username, &password))
                    })
                    .map_err(|e| reply_error(&e))?;
                Ok(to_json(&check))
            }
            Action::Save {
                origin,
                username,
                password,
            } => {
                let page = page(&origin)?;
                self.take_change(client_id)?;
                let (entry_id, project) = self
                    .write_logins(env, |vault| {
                        Ok(vault.save_login(&page, &username, &password)?)
                    })
                    .map_err(|e| reply_error(&e))?;
                env.changed(Changed::Entries);
                if project.is_some() {
                    env.changed(Changed::Projects);
                }
                Ok(to_json(&SavedReply { entry_id, project }))
            }
            Action::Update { .. } | Action::Edit { .. } | Action::Remove { .. } => {
                self.change(env, client_id, &action)
            }
            Action::Rekey { public_key } => {
                let client_public = channel::decode(&public_key, PUBLIC_KEY_LEN)
                    .map_err(|_| ReplyError::Invalid)?;
                if !lock(&self.rekeys).take(client_id, MAX_REKEYS, Instant::now()) {
                    log::warn!("browser: too many key changes asked for; refusing");
                    return Err(ReplyError::TooMany);
                }
                let pairing =
                    accept_pairing(client_id, &client_public).map_err(|_| ReplyError::Invalid)?;
                env.write_without_backup(|vault| {
                    Ok(vault.set_next_browser_keys(client_id, &pairing.keys)?)
                })
                .map_err(|e| reply_error(&e))?;
                Ok(to_json(&RekeyReply {
                    public_key: channel::encode(&pairing.app_public),
                }))
            }
        }
    }

    /// The current 2FA code of a login of the page, once the user allowed
    /// filling that login there: a yes covers its password and its codes.
    /// Without `ask`, the user isn't asked, and a login they haven't allowed
    /// is `NotAllowed`; nor does it count as activity, so an open popup that
    /// keeps its codes current doesn't hold the vault open.
    fn code(
        &self,
        env: &impl Env,
        client_id: &str,
        page: &Origin,
        entry_id: &str,
        ask: bool,
    ) -> Result<CodeReply, ReplyError> {
        // Before anyone is asked: does it belong to the page, and has it a
        // code to give?
        let offer = env
            .read(false, |vault| Ok(vault.offer_for(page, entry_id)?))
            .map_err(|e| reply_error(&e))?;
        if !offer.otp {
            return Err(ReplyError::NotFound);
        }
        if ask {
            self.confirm_fill(env, client_id, page, entry_id)?;
        } else if !self.allowed(env, client_id, page, entry_id)? {
            return Err(ReplyError::NotAllowed);
        }
        env.read(ask, |vault| Ok(vault.code_for(page, entry_id)?))
            .map_err(|e| reply_error(&e))
    }

    /// Saves a 2FA secret the user chose to save on the page, on one of its
    /// logins or a new one; returns the JSON to seal. The user isn't asked in
    /// the app, as for a password: it comes from the browser, and one it
    /// replaces stays in the entry's history.
    fn add_otp(
        &self,
        env: &impl Env,
        client_id: &str,
        action: &Action,
    ) -> Result<Zeroizing<Vec<u8>>, ReplyError> {
        let Action::AddOtp {
            origin,
            otp,
            entry_id,
            username,
            replace,
        } = action
        else {
            return Err(ReplyError::Invalid);
        };
        let page = page(origin)?;
        self.take_change(client_id)?;
        let added = self
            .write_logins(env, |vault| {
                Ok(vault.add_otp(&page, entry_id.as_deref(), username, otp, *replace)?)
            })
            .map_err(|e| reply_error(&e))?;
        if let AddedOtp::Saved { project, .. } = &added {
            env.changed(Changed::Entries);
            if project.is_some() {
                env.changed(Changed::Projects);
            }
        }
        Ok(to_json(&added))
    }

    /// Sets a new password on a login of the page, edits it or removes it (to
    /// the recycle bin); returns the JSON to seal.
    fn change(
        &self,
        env: &impl Env,
        client_id: &str,
        action: &Action,
    ) -> Result<Zeroizing<Vec<u8>>, ReplyError> {
        let (origin, entry_id) = match action {
            Action::Update {
                origin, entry_id, ..
            }
            | Action::Edit {
                origin, entry_id, ..
            }
            | Action::Remove { origin, entry_id } => (origin.as_str(), entry_id.clone()),
            _ => return Err(ReplyError::Invalid),
        };
        let page = page(origin)?;
        self.take_change(client_id)?;
        self.write_logins(env, |vault| {
            match action {
                Action::Update { password, .. } => {
                    vault.update_login(&page, &entry_id, password)?;
                }
                Action::Edit {
                    username, password, ..
                } => vault.edit_login(&page, &entry_id, username.as_deref(), password.as_ref())?,
                _ => vault.remove_login(&page, &entry_id)?,
            }
            Ok(())
        })
        .map_err(|e| reply_error(&e))?;
        env.changed(Changed::Entries);
        Ok(to_json(&SavedReply {
            entry_id,
            project: None,
        }))
    }

    /// Counts one more login saved, updated, edited or removed by
    /// `client_id`: `TooMany` past [`MAX_CHANGES`] a minute.
    fn take_change(&self, client_id: &str) -> Result<(), ReplyError> {
        if lock(&self.changes).take(client_id, MAX_CHANGES, Instant::now()) {
            Ok(())
        } else {
            log::warn!("browser: too many logins changed; refusing");
            Err(ReplyError::TooMany)
        }
    }

    /// Writes a browser's change to logins. The first such change in
    /// [`BACKUP_EVERY`] backs the vault up first, later ones don't, so that
    /// a burst of changes from a browser doesn't push the older backups out.
    /// What a browser changes stays in the entry's history or the recycle bin
    /// anyway.
    fn write_logins<T>(
        &self,
        env: &impl Env,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        let now = Instant::now();
        let due = lock(&self.backed_up).is_none_or(|at| now.duration_since(at) >= BACKUP_EVERY);
        if !due {
            return env.write_without_backup(work);
        }
        let result = env.write(work)?;
        *lock(&self.backed_up) = Some(now);
        Ok(result)
    }

    /// Returns once the user allowed `client_id` to fill `entry_id` on
    /// `page`, asking them if they haven't, as often as the vault's
    /// [`AskBeforeFill`] says: `Denied` if they say no, `Expired` if they
    /// don't answer in time, `Busy` while they are asked about another fill,
    /// `TooMany` if the browser asked too often. A fill that waited on the
    /// question and finds the level changed meanwhile starts over with the
    /// new level.
    fn confirm_fill(
        &self,
        env: &impl Env,
        client_id: &str,
        page: &Origin,
        entry_id: &str,
    ) -> Result<(), ReplyError> {
        let key = FillKey {
            client: client_id.to_owned(),
            entry: entry_id.to_owned(),
            page: page.to_string(),
        };
        loop {
            // Before the level, so that a change saved after it was read
            // shows here.
            let generation = lock(&self.fills.state).generation;
            let ask = env
                .read(false, |vault| Ok(vault.ask_before_fill()))
                .map_err(|e| reply_error(&e))?;
            if ask == AskBeforeFill::Never {
                // `fill_for` still checks that the login belongs to the page.
                return Ok(());
            }
            let question = if ask == AskBeforeFill::OnceAfterUnlock {
                Asked::Browser(client_id.to_owned())
            } else {
                Asked::Login(key.clone())
            };
            let when = When::now(env);
            let mut state = lock(&self.fills.state);
            // A level changed outside the app (another computer writing the
            // shared vault file) counts as a change too, and the fills
            // waiting on a question start over.
            if state.level_read(ask) {
                self.fills.answered.notify_all();
            }
            if state.generation != generation {
                continue;
            }
            if state.allows(&key, ask, when) {
                return Ok(());
            }
            // The user's answer, if this fill is the one they are shown.
            let mut own_answer = None;
            match &state.asking {
                Some(asking) if *asking != question => return Err(ReplyError::Busy),
                // Picked again while the user is asked: the same answer will do.
                Some(_) => {}
                None => {
                    // Also checks that the login belongs to the page.
                    let mut prompt = fill_prompt(env, client_id, page, entry_id)?;
                    prompt.whole_browser = matches!(question, Asked::Browser(_));
                    if !state.prompts.take(client_id, MAX_PROMPTS, Instant::now()) {
                        log::warn!("browser: too many fills asked about; refusing");
                        return Err(ReplyError::TooMany);
                    }
                    // No site, login or browser: the session tells whether
                    // the user is asked again within one.
                    log::info!(
                        "browser: asking before a fill ({}, session {})",
                        if prompt.whole_browser {
                            "every login of the browser"
                        } else {
                            "this login and page"
                        },
                        when.session
                    );
                    state.asking = Some(question.clone());
                    state.asking_forgotten = false;
                    drop(state);
                    let answer = Arc::new(OnceLock::new());
                    own_answer = Some(Arc::clone(&answer));
                    let fills = Arc::clone(&self.fills);
                    let asked = question.clone();
                    env.confirm_fill(
                        prompt,
                        Box::new(move |allowed| {
                            fills.answer(&asked, when, generation, allowed, &answer);
                        }),
                    );
                    state = lock(&self.fills.state);
                }
            }
            let deadline = Instant::now() + self.fill_wait;
            // The fill shown waits for its own answer (the same question may
            // be asked again at once after it); the others wait while it is
            // open, and stop when the level changes, as the answer is about
            // the old one.
            while match &own_answer {
                Some(answer) => answer.get().is_none(),
                None => state.asking.as_ref() == Some(&question) && state.generation == generation,
            } {
                let now = Instant::now();
                if now >= deadline {
                    return Err(ReplyError::Expired);
                }
                state = self
                    .fills
                    .answered
                    .wait_timeout(state, deadline - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            let allowed = match own_answer {
                // The fill the user was shown has their answer, whatever
                // the level is now.
                Some(answer) => answer.get() == Some(&true),
                // The answer was about the level read then: under a new
                // one, this fill starts over.
                None if state.generation != generation => continue,
                // As things are now: a yes to the browser given before the
                // vault locked again doesn't count after it.
                None => state.allows(&key, ask, When::now(env)),
            };
            return if allowed {
                Ok(())
            } else {
                Err(ReplyError::Denied)
            };
        }
    }

    /// Whether the user allowed `client_id` to fill `entry_id` on `page`
    /// already, by the vault's [`AskBeforeFill`], without asking them.
    fn allowed(
        &self,
        env: &impl Env,
        client_id: &str,
        page: &Origin,
        entry_id: &str,
    ) -> Result<bool, ReplyError> {
        // Before the level, as in `confirm_fill`.
        let generation = lock(&self.fills.state).generation;
        let ask = env
            .read(false, |vault| Ok(vault.ask_before_fill()))
            .map_err(|e| reply_error(&e))?;
        let key = FillKey {
            client: client_id.to_owned(),
            entry: entry_id.to_owned(),
            page: page.to_string(),
        };
        let mut state = lock(&self.fills.state);
        // The level changed since it was read: `ask` may be the old one.
        if state.generation != generation {
            return Ok(false);
        }
        if state.level_read(ask) {
            self.fills.answered.notify_all();
        }
        Ok(state.allows(&key, ask, When::now(env)))
    }

    /// The user disconnected a browser in the app: forgets what it was
    /// allowed to fill, one login or all of them.
    pub fn forget_browser(&self, client_id: &str) {
        self.fills.forget(client_id);
    }

    /// The user changed how often they are asked before a fill, to `ask`
    /// (the app calls this only when the change was saved): what they
    /// allowed is forgotten, and a yes to a question asked before the change
    /// allows the fill shown only. Always: the level the broker last saw
    /// may be older than the one the change replaced (another computer may
    /// have changed it meanwhile), and asking once more is the safe side.
    pub fn ask_before_fill_changed(&self, ask: AskBeforeFill) {
        let mut state = lock(&self.fills.state);
        state.level_changed();
        state.level = Some(ask);
        self.fills.answered.notify_all();
    }
}

/// What to ask before `client_id` fills `entry_id` on `page`. Fails with
/// `NotFound` if the login does not belong to the page.
fn fill_prompt(
    env: &impl Env,
    client_id: &str,
    page: &Origin,
    entry_id: &str,
) -> Result<FillPrompt, ReplyError> {
    let (offer, browser) = env
        .read(false, |vault| {
            Ok((
                vault.offer_for(page, entry_id)?,
                vault.paired_browser(client_id),
            ))
        })
        .map_err(|e| reply_error(&e))?;
    let address = page.to_string();
    Ok(FillPrompt {
        browser: browser.map_or_else(|| browser_name(""), |b| browser_name(&b.browser)),
        title: shown(&offer.title),
        username: shown(&offer.username),
        site: address
            .strip_prefix("https://")
            .map_or_else(|| address.clone(), str::to_owned),
        otp: offer.otp,
        whole_browser: false,
    })
}

/// A text from the vault as a prompt shows it: on one line, without control
/// characters, at most [`SHOWN_CHARS`] characters.
fn shown(text: &str) -> String {
    let line: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if line.chars().count() > SHOWN_CHARS {
        let cut: String = line.chars().take(SHOWN_CHARS - 1).collect();
        format!("{}…", cut.trim_end())
    } else {
        line
    }
}

/// A fill the user may allow: a browser, a login, a page.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FillKey {
    client: String,
    entry: String,
    /// The page's origin.
    page: String,
}

/// What the user is asked about: one login on one page, or every login of
/// a browser ([`AskBeforeFill::OnceAfterUnlock`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    Login(FillKey),
    /// The browser's client id.
    Browser(String),
}

impl Asked {
    /// The client id of the browser asked about.
    fn client(&self) -> &str {
        match self {
            Self::Login(key) => &key.client,
            Self::Browser(client) => client,
        }
    }
}

/// The fills the user allowed, and the one they are asked about.
#[derive(Default)]
struct Fills {
    state: Mutex<FillState>,
    answered: Condvar,
}

/// When a fill was asked about or allowed: the user's session, how many
/// times the vault had locked, and the time.
#[derive(Debug, Clone, Copy)]
struct When {
    session: u64,
    locks: u64,
    at: Instant,
}

impl When {
    /// Now, as `env` tells the session and the locks.
    fn now(env: &impl Env) -> Self {
        Self {
            session: env.session(),
            locks: env.locks(),
            at: Instant::now(),
        }
    }
}

#[derive(Default)]
struct FillState {
    /// When each fill was allowed: it counts for the rest of the session.
    allowed: HashMap<FillKey, When>,
    /// When each browser was allowed to fill every login, by client id: it
    /// counts until the vault locks, for any reason, or the session ends.
    browsers: HashMap<String, When>,
    /// What the user is asked about now.
    asking: Option<Asked>,
    /// When each browser asked the user lately.
    prompts: Limiter,
    /// Bumped whenever the user changes how often they are asked.
    generation: u64,
    /// The level the last fill read, to notice one changed elsewhere.
    level: Option<AskBeforeFill>,
    /// The browser asked about now was forgotten (disconnected) since.
    asking_forgotten: bool,
}

impl FillState {
    /// The level changed: what the user allowed is forgotten, and answers
    /// to questions asked before count for the fill shown only.
    fn level_changed(&mut self) {
        self.generation += 1;
        self.allowed.clear();
        self.browsers.clear();
    }

    /// A fill read the level `ask` from the vault: if it is not the one read
    /// last, the level changed without the app (another computer, through a
    /// vault file both use). Whether it did.
    fn level_read(&mut self, ask: AskBeforeFill) -> bool {
        let changed = self.level.is_some_and(|level| level != ask);
        if changed {
            self.level_changed();
        }
        self.level = Some(ask);
        changed
    }

    /// Whether the user allowed `key` by `now`, less than [`ALLOWED_FOR`]
    /// ago, as `ask` counts it: that fill, in the same session; or, asked
    /// once after each unlock, every fill of its browser, since the vault
    /// last unlocked. Forgets what no longer counts.
    fn allows(&mut self, key: &FillKey, ask: AskBeforeFill, now: When) -> bool {
        let recent = |then: &When| {
            then.session == now.session && now.at.duration_since(then.at) < ALLOWED_FOR
        };
        self.allowed.retain(|_, then| recent(then));
        self.browsers
            .retain(|_, then| recent(then) && then.locks == now.locks);
        match ask {
            AskBeforeFill::EachLogin => self.allowed.contains_key(key),
            AskBeforeFill::OnceAfterUnlock => self.browsers.contains_key(&key.client),
            AskBeforeFill::Never => true,
        }
    }
}

impl Fills {
    /// Records the user's answer about `asked`, asked `when` under the level
    /// of `generation`, and tells the fill shown (`own`): a yes allows what
    /// it was about, unless the user changed the level since, and nothing
    /// if the browser was disconnected meanwhile.
    fn answer(
        &self,
        asked: &Asked,
        when: When,
        generation: u64,
        allowed: bool,
        own: &OnceLock<bool>,
    ) {
        let mut state = lock(&self.state);
        let open = state.asking.as_ref() == Some(asked);
        let allowed = allowed && !(open && state.asking_forgotten);
        let _ = own.set(allowed);
        if allowed && state.generation == generation {
            let at = When {
                at: Instant::now(),
                ..when
            };
            match asked {
                Asked::Login(key) => state.allowed.insert(key.clone(), at),
                Asked::Browser(client) => state.browsers.insert(client.clone(), at),
            };
        }
        if open {
            state.asking = None;
            state.asking_forgotten = false;
        }
        self.answered.notify_all();
    }

    /// Forgets what a browser was allowed: its pairing is gone. A yes to a
    /// question about it that is open now allows nothing.
    fn forget(&self, client_id: &str) {
        let mut state = lock(&self.state);
        state.allowed.retain(|key, _| key.client != client_id);
        state.browsers.remove(client_id);
        if state
            .asking
            .as_ref()
            .is_some_and(|asked| asked.client() == client_id)
        {
            state.asking_forgotten = true;
        }
    }
}

/// When each browser did something lately, to limit how often it may.
#[derive(Default)]
struct Limiter {
    recent: HashMap<String, VecDeque<Instant>>,
}

impl Limiter {
    /// Counts one more for `client_id`, unless it had `max` in the last
    /// [`LIMIT_WINDOW`] already.
    fn take(&mut self, client_id: &str, max: usize, now: Instant) -> bool {
        let recent = self.recent.entry(client_id.to_owned()).or_default();
        while recent
            .front()
            .is_some_and(|&at| now.duration_since(at) >= LIMIT_WINDOW)
        {
            recent.pop_front();
        }
        if recent.len() >= max {
            return false;
        }
        recent.push_back(now);
        true
    }
}

/// The nonces of the requests answered lately, so that a replay is refused.
///
/// Each is kept for [`REMEMBER`], longer than a request stays [`fresh`]. When
/// [`MAX_REMEMBERED`] are kept, the oldest makes room, rather than every
/// request of every browser being refused until some expire. A nonce that
/// makes room leaves a floor behind: requests sent no later than it are
/// refused for as long as it would have been remembered. Its replay is thus
/// refused as surely as that of one still kept; at worst a request sent
/// during a flood, but delivered after newer ones, is refused too.
#[derive(Default)]
struct Seen {
    /// Oldest first: when each came, its `sent_at` and its nonce.
    order: VecDeque<(Instant, u64, MessageNonce)>,
    nonces: HashSet<MessageNonce>,
    /// Requests sent at or before this `sent_at` are refused until the instant.
    floor: Option<(u64, Instant)>,
}

impl Seen {
    /// Remembers the nonce of a fresh request sent at `sent_at`. False if it
    /// was seen before, or may have been.
    fn admit(&mut self, nonce: MessageNonce, sent_at: u64, now: Instant) -> bool {
        while let Some(&(at, _, old)) = self.order.front()
            && now.duration_since(at) >= REMEMBER
        {
            self.order.pop_front();
            self.nonces.remove(&old);
        }
        if self.floor.is_some_and(|(_, until)| now >= until) {
            self.floor = None;
        }
        if self.floor.is_some_and(|(floor, _)| sent_at <= floor) || self.nonces.contains(&nonce) {
            return false;
        }
        if self.order.len() >= MAX_REMEMBERED
            && let Some((_, old_sent_at, old)) = self.order.pop_front()
        {
            self.nonces.remove(&old);
            let floor = self
                .floor
                .map_or(old_sent_at, |(floor, _)| floor.max(old_sent_at));
            self.floor = Some((floor, now + REMEMBER));
        }
        self.order.push_back((now, sent_at, nonce));
        self.nonces.insert(nonce);
        true
    }
}

fn to_json(value: &impl Serialize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(serde_json::to_vec(value).unwrap_or_default())
}

/// `{"username":…,"password":…}`, written into a buffer big enough for the
/// worst escaping so it never reallocates and leaves a copy behind.
fn fill_json(username: &str, password: &str) -> Zeroizing<Vec<u8>> {
    #[derive(Serialize)]
    struct Fill<'a> {
        username: &'a str,
        password: &'a str,
    }
    let mut buffer = Zeroizing::new(Vec::with_capacity(
        32 + 6 * (username.len() + password.len()),
    ));
    let _ = serde_json::to_writer(&mut *buffer, &Fill { username, password });
    buffer
}

fn seal(keys: &ChannelKeys, client_id: &str, nonce: &MessageNonce, plain: &[u8]) -> Answer {
    let (reply_nonce, sealed) = keys
        .seal_response(client_id, nonce, plain)
        .map_err(|_| ReplyError::Failed)?;
    Ok(Reply::Response {
        nonce: channel::encode(&reply_nonce),
        payload: channel::encode(&sealed),
    })
}

fn page(origin: &str) -> Result<Origin, ReplyError> {
    Origin::parse(origin).map_err(|_| ReplyError::Invalid)
}

/// Whether a login of `sites.origin` would be offered on `sites.page`.
fn same_site(sites: &SameSite) -> bool {
    match (page(&sites.origin), page(&sites.page)) {
        (Ok(origin), Ok(page)) => page.fits(&origin).is_some(),
        _ => false,
    }
}

fn fresh(sent_at: u64) -> bool {
    let now = now_millis();
    let max = u64::try_from(MAX_AGE.as_millis()).unwrap_or(u64::MAX);
    now != 0 && now.abs_diff(sent_at) <= max
}

/// Milliseconds since 1970, as the extension stamps its requests; 0 if the
/// clock is before then.
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| u64::try_from(now.as_millis()).unwrap_or(u64::MAX))
}

fn reply_error(error: &AppError) -> ReplyError {
    match error.code() {
        ErrorCode::VaultLocked => ReplyError::Locked,
        ErrorCode::NotFound => ReplyError::NotFound,
        ErrorCode::InvalidInput => ReplyError::Invalid,
        _ => ReplyError::Failed,
    }
}

/// A short, printable browser name.
fn browser_name(reported: &str) -> String {
    let name: String = reported
        .chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect();
    let name = name.trim();
    if name.is_empty() {
        "Browser".to_owned()
    } else {
        name.to_owned()
    }
}

fn random_id() -> String {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    super::hex(&bytes)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
