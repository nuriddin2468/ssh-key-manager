use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use serde_json::{Value, json};
use sshkm_core::SecretString;
use sshkm_core::browser::channel::{ClientPairing, decode, decode_nonce, encode};
use sshkm_core::vault::{EntryInput, VaultPaths};
use tempfile::TempDir;

use super::*;

const CLIENT: &str = "dGVzdC1jbGllbnQtaWQtMDE";

/// A vault in a temporary folder, and a record of what the broker asked of
/// the app.
struct Fake {
    _dir: TempDir,
    backups: PathBuf,
    vault: Mutex<Option<Vault>>,
    asked: Mutex<Vec<Option<PairingRequest>>>,
    shown: Mutex<u32>,
    unlocks: Mutex<u32>,
    /// There is no vault at all.
    missing: AtomicBool,
    changes: Mutex<Vec<Changed>>,
    session: AtomicU64,
    locks: AtomicU64,
    /// How the user answers fill prompts at once; `None` leaves them open.
    answers: Mutex<Option<bool>>,
    prompts: Mutex<Vec<FillPrompt>>,
    /// The prompt left open, to answer later.
    open_prompt: Mutex<Option<FillAnswer>>,
    copies: Mutex<Vec<PairedBrowser>>,
    /// Browsers told that their extension needs an update.
    outdated: Mutex<Vec<String>>,
    /// The disk is full: saving fails, and leaves the vault in memory as it
    /// was, as the app's does.
    full: AtomicBool,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let (mut vault, _) = Vault::create(&paths, &SecretString::from("master")).unwrap();
        // Most tests here are about the question, which is off by default.
        vault.set_ask_before_fill(AskBeforeFill::EachLogin);
        Self {
            backups: dir.path().join("backups"),
            _dir: dir,
            vault: Mutex::new(Some(vault)),
            asked: Mutex::new(Vec::new()),
            shown: Mutex::new(0),
            unlocks: Mutex::new(0),
            missing: AtomicBool::new(false),
            changes: Mutex::new(Vec::new()),
            session: AtomicU64::new(0),
            locks: AtomicU64::new(0),
            answers: Mutex::new(Some(true)),
            prompts: Mutex::new(Vec::new()),
            open_prompt: Mutex::new(None),
            copies: Mutex::new(Vec::new()),
            outdated: Mutex::new(Vec::new()),
            full: AtomicBool::new(false),
        }
    }

    fn backups(&self) -> usize {
        std::fs::read_dir(&self.backups).map_or(0, Iterator::count)
    }

    /// Answers the prompt left open.
    fn answer(&self, allowed: bool) {
        let answer = lock(&self.open_prompt).take().expect("no prompt open");
        answer(allowed);
    }

    fn prompts(&self) -> usize {
        lock(&self.prompts).len()
    }

    fn end_session(&self) {
        self.session.fetch_add(1, Ordering::SeqCst);
    }

    /// The vault locked, after inactivity say, and was unlocked again: the
    /// session goes on.
    fn relock(&self) {
        self.locks.fetch_add(1, Ordering::SeqCst);
    }

    /// Sets how often the user is asked before a fill, in the vault.
    fn set_ask(&self, ask: AskBeforeFill) {
        lock(&self.vault).as_mut().unwrap().set_ask_before_fill(ask);
    }

    /// A login with a 2FA secret.
    fn add_with_otp(&self, title: &str, username: &str, url: &str, otp: &str) -> String {
        lock(&self.vault)
            .as_mut()
            .unwrap()
            .add_entry(&EntryInput {
                title: title.into(),
                username: username.into(),
                password: Some(SecretString::from("hunter2")),
                url: url.into(),
                otp: Some(SecretString::from(otp)),
                ..EntryInput::default()
            })
            .unwrap()
    }

    fn add(&self, title: &str, username: &str, url: &str, password: &str) -> String {
        lock(&self.vault)
            .as_mut()
            .unwrap()
            .add_entry(&EntryInput {
                title: title.into(),
                username: username.into(),
                password: Some(SecretString::from(password)),
                url: url.into(),
                ..EntryInput::default()
            })
            .unwrap()
    }
}

impl Env for Fake {
    fn vault_lock(&self) -> VaultLock {
        if self.missing.load(Ordering::SeqCst) {
            VaultLock::Missing
        } else if lock(&self.vault).is_some() {
            VaultLock::Unlocked
        } else {
            VaultLock::Locked
        }
    }

    fn vault_id(&self) -> Option<String> {
        lock(&self.vault)
            .as_ref()
            .map(|vault| vault.vault_id().to_owned())
    }

    fn read<T>(&self, _active: bool, work: impl FnOnce(&Vault) -> AppResult<T>) -> AppResult<T> {
        let guard = lock(&self.vault);
        let vault = guard
            .as_ref()
            .ok_or_else(|| AppError::new(ErrorCode::VaultLocked, "locked"))?;
        work(vault)
    }

    fn write<T>(&self, work: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T> {
        let mut guard = lock(&self.vault);
        let vault = guard
            .as_mut()
            .ok_or_else(|| AppError::new(ErrorCode::VaultLocked, "locked"))?;
        let before = vault.snapshot();
        let result = work(vault)?;
        if self.full.load(Ordering::SeqCst) {
            vault.restore(before);
            return Err(AppError::new(ErrorCode::Io, "no space left"));
        }
        vault.save(&self.backups)?;
        Ok(result)
    }

    fn in_memory<T>(&self, work: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T> {
        let mut guard = lock(&self.vault);
        let vault = guard
            .as_mut()
            .ok_or_else(|| AppError::new(ErrorCode::VaultLocked, "locked"))?;
        work(vault)
    }

    fn write_without_backup<T>(
        &self,
        work: impl FnOnce(&mut Vault) -> AppResult<T>,
    ) -> AppResult<T> {
        let mut guard = lock(&self.vault);
        let vault = guard
            .as_mut()
            .ok_or_else(|| AppError::new(ErrorCode::VaultLocked, "locked"))?;
        let before = vault.snapshot();
        let result = work(vault)?;
        if self.full.load(Ordering::SeqCst) {
            vault.restore(before);
            return Err(AppError::new(ErrorCode::Io, "no space left"));
        }
        vault.save_without_backup(&self.backups)?;
        Ok(result)
    }

    fn ask(&self, request: Option<&PairingRequest>) {
        lock(&self.asked).push(request.cloned());
    }

    fn outdated_extension(&self, browser: &str) {
        lock(&self.outdated).push(browser.to_owned());
    }

    fn show(&self) {
        *lock(&self.shown) += 1;
    }

    fn unlock(&self) {
        *lock(&self.unlocks) += 1;
    }

    fn changed(&self, what: Changed) {
        lock(&self.changes).push(what);
    }

    fn computer(&self) -> String {
        "test-mac".into()
    }

    fn version(&self) -> String {
        "1.2.3".into()
    }

    fn session(&self) -> u64 {
        self.session.load(Ordering::SeqCst)
    }

    fn locks(&self) -> u64 {
        self.locks.load(Ordering::SeqCst)
    }

    fn confirm_fill(&self, prompt: FillPrompt, answer: FillAnswer) {
        lock(&self.prompts).push(prompt);
        match *lock(&self.answers) {
            Some(allowed) => answer(allowed),
            None => *lock(&self.open_prompt) = Some(answer),
        }
    }

    fn copied(&self, browser: &PairedBrowser) {
        lock(&self.copies).push(browser.clone());
    }
}

fn send(broker: &Broker, env: &Fake, message: &Value) -> Value {
    let envelope = json!({ "caller": "chrome-extension://abc/", "message": message });
    let reply = broker.handle(env, envelope.to_string().as_bytes());
    serde_json::from_slice(&reply).unwrap()
}

/// The extension: pairs, then seals requests and opens replies.
struct Extension {
    /// Its client id.
    id: &'static str,
    /// The browser's name, as it reports it.
    name: &'static str,
    client: ClientPairing,
    keys: Option<ChannelKeys>,
}

impl Extension {
    fn new() -> Self {
        Self::named(CLIENT, "Chrome")
    }

    /// Another browser than [`Self::new`]'s.
    fn named(id: &'static str, name: &'static str) -> Self {
        Self {
            id,
            name,
            client: ClientPairing::new(),
            keys: None,
        }
    }

    /// The first message of a pairing: the client id, and a hash of the key.
    fn start_message(&self) -> Value {
        json!({
            "type": "pairStart",
            "clientId": self.id,
            "commitment": encode(&self.client.commitment(self.id)),
            "browser": format!("{}\n", self.name),
        })
    }

    /// The second: the key itself.
    fn finish_message(&self) -> Value {
        json!({
            "type": "pairFinish",
            "clientId": self.id,
            "publicKey": encode(self.client.public_key()),
            "nonce": encode(&[7; 12]),
        })
    }

    /// Starts a pairing; returns the app's public key for it.
    fn start(&self, broker: &Broker, env: &Fake) -> Vec<u8> {
        let reply = send(broker, env, &self.start_message());
        assert_eq!(reply["type"], "pairStarted", "{reply}");
        decode(reply["publicKey"].as_str().unwrap(), 65).unwrap()
    }

    /// Pairs, approving or declining in the app once the dialog shows.
    fn pair(&mut self, broker: &Arc<Broker>, env: &Arc<Fake>, approve: bool) -> Value {
        let app_public = self.start(broker, env);
        // The app asks the user only once the extension revealed its key.
        assert_eq!(broker.pending(), None);
        let message = self.finish_message();
        let waiting = thread::spawn({
            let (broker, env) = (Arc::clone(broker), Arc::clone(env));
            move || send(&broker, &env, &message)
        });
        let request = wait_for_pending(broker);
        assert_eq!(
            request.code,
            pairing_code(self.id, self.client.public_key(), &app_public),
            "the app shows the code the extension computes, from both keys"
        );
        assert_eq!(request.browser, self.name);
        assert!(broker.decide(&request.id, approve));
        let reply = waiting.join().unwrap();
        if reply["type"] == "paired" {
            assert_eq!(
                decode(reply["publicKey"].as_str().unwrap(), 65).unwrap(),
                app_public
            );
            let keys = self.client.complete(self.id, &app_public).unwrap();
            let info = keys
                .open_response(
                    self.id,
                    &[7; 12],
                    &decode_nonce(reply["nonce"].as_str().unwrap()).unwrap(),
                    &decode(reply["payload"].as_str().unwrap(), 4096).unwrap(),
                )
                .unwrap();
            assert_eq!(info.as_slice(), br#"{"paired":true}"#);
            self.keys = Some(keys);
        }
        reply
    }

    fn sealed(&self, action: &Value, sent_at: u64) -> (MessageNonce, Value) {
        let keys = self.keys.as_ref().unwrap();
        let plain = json!({ "sentAt": sent_at, "action": action }).to_string();
        let (nonce, sealed) = keys.seal_request(self.id, plain.as_bytes()).unwrap();
        let message = json!({
            "type": "request",
            "clientId": self.id,
            "nonce": encode(&nonce),
            "payload": encode(&sealed),
        });
        (nonce, message)
    }

    /// Sends a request; returns the opened answer, or the error reply.
    fn ask(&self, broker: &Broker, env: &Fake, action: &Value) -> Value {
        let (nonce, message) = self.sealed(action, now());
        self.open(&nonce, &send(broker, env, &message))
    }

    /// Asks the app for new keys; returns them, without switching to them.
    fn rekey(&self, broker: &Broker, env: &Fake) -> ChannelKeys {
        let next = ClientPairing::new();
        let reply = self.ask(
            broker,
            env,
            &json!({ "rekey": { "publicKey": encode(next.public_key()) } }),
        );
        let app_public = decode(reply["publicKey"].as_str().unwrap(), 65).unwrap();
        next.complete(self.id, &app_public).unwrap()
    }

    /// The same browser with other keys: after a rekey, or a copy.
    fn with_keys(keys: ChannelKeys) -> Self {
        Self {
            keys: Some(keys),
            ..Self::new()
        }
    }

    fn open(&self, nonce: &MessageNonce, reply: &Value) -> Value {
        if reply["type"] != "response" {
            return reply.clone();
        }
        let opened = self
            .keys
            .as_ref()
            .unwrap()
            .open_response(
                self.id,
                nonce,
                &decode_nonce(reply["nonce"].as_str().unwrap()).unwrap(),
                &decode(reply["payload"].as_str().unwrap(), MAX_MESSAGE).unwrap(),
            )
            .unwrap();
        serde_json::from_slice(&opened).unwrap()
    }
}

fn wait_for_pending(broker: &Broker) -> PairingRequest {
    for _ in 0..500 {
        if let Some(request) = broker.pending() {
            return request;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("no pairing request");
}

fn now() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn error(code: &str) -> Value {
    json!({ "type": "error", "code": code })
}

fn paired() -> (Arc<Broker>, Arc<Fake>, Extension) {
    let broker = Arc::new(Broker::default());
    let env = Arc::new(Fake::new());
    let mut extension = Extension::new();
    let reply = extension.pair(&broker, &env, true);
    assert_eq!(reply["type"], "paired", "{reply}");
    (broker, env, extension)
}

#[test]
fn unlock_asks_the_app_only_while_the_vault_is_locked() {
    let broker = Broker::default();
    let env = Fake::new();
    let unlock = json!({ "type": "unlock" });
    assert_eq!(send(&broker, &env, &unlock), json!({ "type": "shown" }));
    assert_eq!(*lock(&env.unlocks), 0);

    *lock(&env.vault) = None;
    assert_eq!(send(&broker, &env, &unlock), json!({ "type": "shown" }));
    assert_eq!(*lock(&env.unlocks), 1);
    assert_eq!(*lock(&env.shown), 0);

    // Without a vault, the app's window comes up: a vault is made there.
    env.missing.store(true, Ordering::SeqCst);
    assert_eq!(send(&broker, &env, &unlock), json!({ "type": "shown" }));
    assert_eq!((*lock(&env.unlocks), *lock(&env.shown)), (1, 1));
}

#[test]
fn unlock_is_asked_for_a_few_times_a_minute_at_most() {
    let broker = Broker::default();
    let env = Fake::new();
    *lock(&env.vault) = None;
    for _ in 0..MAX_UNLOCKS {
        assert_eq!(
            send(&broker, &env, &json!({ "type": "unlock" })),
            json!({ "type": "shown" })
        );
    }
    assert_eq!(
        send(&broker, &env, &json!({ "type": "unlock" })),
        error("tooMany")
    );
    assert_eq!(*lock(&env.unlocks), u32::try_from(MAX_UNLOCKS).unwrap());
}

#[test]
fn the_window_comes_forward_a_few_times_a_minute_at_most() {
    let broker = Broker::default();
    let env = Fake::new();
    for _ in 0..MAX_UNLOCKS {
        assert_eq!(
            send(&broker, &env, &json!({ "type": "show" })),
            json!({ "type": "shown" })
        );
    }
    let limit = u32::try_from(MAX_UNLOCKS).unwrap();
    for _ in 0..100 {
        assert_eq!(
            send(&broker, &env, &json!({ "type": "show" })),
            error("tooMany")
        );
    }
    assert_eq!(*lock(&env.shown), limit);

    // Unlocking and pairing a locked vault, and unlocking none, count too.
    *lock(&env.vault) = None;
    assert_eq!(
        send(&broker, &env, &json!({ "type": "unlock" })),
        error("tooMany")
    );
    assert_eq!(
        send(&broker, &env, &Extension::new().start_message()),
        error("locked")
    );
    env.missing.store(true, Ordering::SeqCst);
    assert_eq!(
        send(&broker, &env, &json!({ "type": "unlock" })),
        error("tooMany")
    );
    assert_eq!((*lock(&env.shown), *lock(&env.unlocks)), (limit, 0));
}

#[test]
fn hello_and_show_need_no_pairing() {
    let broker = Broker::default();
    let env = Fake::new();
    let reply = send(&broker, &env, &json!({ "type": "hello" }));
    let tag = vault_tag(lock(&env.vault).as_ref().unwrap().vault_id());
    assert_eq!(
        reply,
        json!({ "type": "hello", "app": "SSH Key Manager", "version": "1.2.3", "protocol": 2, "vault": "unlocked", "vaultTag": tag })
    );
    assert_eq!(
        send(&broker, &env, &json!({ "type": "show" })),
        json!({ "type": "shown" })
    );
    assert_eq!(*lock(&env.shown), 1);
    assert_eq!(
        send(&broker, &env, &json!({ "type": "dump" })),
        error("invalid")
    );
    assert_eq!(
        broker.handle(&env, b"not json"),
        br#"{"type":"error","code":"invalid"}"#
    );
}

#[test]
fn hello_names_the_vault_by_a_tag_another_vault_has_not() {
    let broker = Broker::default();
    let env = Fake::new();
    let tag = || send(&broker, &env, &json!({ "type": "hello" }))["vaultTag"].clone();
    let first = tag();
    assert_eq!(first.as_str().map(str::len), Some(32));
    assert_eq!(tag(), first);
    // Never the id itself.
    let id = lock(&env.vault).as_ref().unwrap().vault_id().to_owned();
    assert_ne!(first, json!(id));
    // Another vault: another tag.
    let other = Fake::new();
    *lock(&env.vault) = lock(&other.vault).take();
    assert_ne!(tag(), first);
    // Nothing to name: none.
    *lock(&env.vault) = None;
    assert_eq!(tag(), Value::Null);
}

#[test]
fn sites_are_compared_without_pairing_by_the_login_rules() {
    let broker = Broker::default();
    let env = Fake::new();
    *lock(&env.vault) = None;
    let same = |origin: &str, page: &str| {
        send(
            &broker,
            &env,
            &json!({ "type": "sameSite", "origin": origin, "page": page }),
        )
    };
    let yes = json!({ "type": "sameSite", "same": true });
    let no = json!({ "type": "sameSite", "same": false });
    assert_eq!(same("https://bank.example", "https://bank.example"), yes);
    assert_eq!(
        same("https://accounts.bank.example", "https://www.bank.example"),
        yes
    );
    assert_eq!(same("http://bank.example", "https://bank.example"), yes);
    assert_eq!(same("https://bank.example", "https://evil.example"), no);
    assert_eq!(same("https://bank.example", "http://bank.example"), no);
    assert_eq!(same("https://alice.github.io", "https://bob.github.io"), no);
    assert_eq!(same("https://bank.example", "null"), no);
    assert_eq!(same("null", "https://bank.example"), no);
}

#[test]
fn an_approved_pairing_is_stored_and_its_requests_answered() {
    let (broker, env, extension) = paired();
    let browsers = env
        .read(false, |vault| Ok(vault.paired_browsers()))
        .unwrap();
    assert_eq!(browsers.len(), 1);
    assert_eq!(
        (
            browsers[0].id.as_str(),
            browsers[0].browser.as_str(),
            browsers[0].computer.as_str()
        ),
        (CLIENT, "Chrome", "test-mac")
    );
    // The dialog opened, then closed.
    let asked = lock(&env.asked).clone();
    assert_eq!(asked.len(), 2);
    assert!(asked[0].is_some() && asked[1].is_none());
    assert_eq!(*lock(&env.changes), [Changed::Browsers]);
    assert_eq!(broker.pending(), None);

    assert_eq!(
        extension.ask(&broker, &env, &json!("status")),
        json!({ "vault": "unlocked" })
    );
}

#[test]
fn declined_and_unanswered_pairings_store_nothing() {
    let broker = Arc::new(Broker::default());
    let env = Arc::new(Fake::new());
    let mut extension = Extension::new();
    assert_eq!(extension.pair(&broker, &env, false), error("denied"));

    let broker = Arc::new(Broker::new(Duration::from_millis(50)));
    extension.start(&broker, &env);
    assert_eq!(
        send(&broker, &env, &extension.finish_message()),
        error("expired")
    );
    assert_eq!(broker.pending(), None);
    assert_eq!(
        env.read(false, |vault| Ok(vault.paired_browsers()))
            .unwrap(),
        Vec::new()
    );
    assert!(!broker.decide("whatever", true));
}

#[test]
fn one_pairing_waits_at_a_time() {
    let broker = Arc::new(Broker::new(Duration::from_secs(5)));
    let env = Arc::new(Fake::new());
    let extension = Extension::new();
    extension.start(&broker, &env);
    let other = Extension::new();
    assert_eq!(send(&broker, &env, &other.start_message()), error("busy"));
    let message = extension.finish_message();
    let first = thread::spawn({
        let (broker, env, message) = (Arc::clone(&broker), Arc::clone(&env), message.clone());
        move || send(&broker, &env, &message)
    });
    let request = wait_for_pending(&broker);
    assert_eq!(send(&broker, &env, &other.start_message()), error("busy"));
    assert_eq!(send(&broker, &env, &message), error("busy"));
    broker.decide(&request.id, false);
    assert_eq!(first.join().unwrap(), error("denied"));
}

#[test]
fn a_pairing_finishes_only_with_the_key_it_started_with() {
    let broker = Broker::default();
    let env = Fake::new();
    // Nothing started.
    let extension = Extension::new();
    assert_eq!(
        send(&broker, &env, &extension.finish_message()),
        error("expired")
    );

    // Another key than the one committed to: the pairing ends, unasked.
    extension.start(&broker, &env);
    let other = Extension::new();
    assert_eq!(
        send(&broker, &env, &other.finish_message()),
        error("invalid")
    );
    assert_eq!(
        send(&broker, &env, &extension.finish_message()),
        error("expired")
    );

    // The same key from another extension than the one that started it.
    extension.start(&broker, &env);
    let envelope =
        json!({ "caller": "chrome-extension://other/", "message": extension.finish_message() });
    let reply: Value =
        serde_json::from_slice(&broker.handle(&env, envelope.to_string().as_bytes())).unwrap();
    assert_eq!(reply, error("invalid"));

    // A malformed start.
    let mut start = extension.start_message();
    start["commitment"] = json!(encode(&[1; 31]));
    assert_eq!(send(&broker, &env, &start), error("invalid"));

    assert!(lock(&env.asked).is_empty(), "the user was never asked");
    assert_eq!(broker.pending(), None);
}

#[test]
fn a_pairing_left_unfinished_gives_way() {
    let broker = Broker::default().with_start_wait(Duration::from_millis(50));
    let env = Fake::new();
    let first = Extension::new();
    first.start(&broker, &env);
    let second = Extension::new();
    assert_eq!(send(&broker, &env, &second.start_message()), error("busy"));
    thread::sleep(Duration::from_millis(60));
    second.start(&broker, &env);
    // The first one's start is gone: its key finishes nothing.
    assert_eq!(
        send(&broker, &env, &first.finish_message()),
        error("invalid")
    );
}

#[test]
fn pairings_start_a_few_times_a_minute_at_most() {
    let broker = Broker::default().with_start_wait(Duration::ZERO);
    let env = Fake::new();
    for _ in 0..MAX_PAIRINGS {
        Extension::new().start(&broker, &env);
    }
    assert_eq!(
        send(&broker, &env, &Extension::new().start_message()),
        error("tooMany")
    );
}

#[test]
fn an_extension_too_old_to_pair_is_told_to_update() {
    let broker = Broker::default();
    let env = Fake::new();
    let extension = Extension::new();
    let old = json!({
        "type": "pair",
        "clientId": CLIENT,
        "publicKey": encode(extension.client.public_key()),
        "nonce": encode(&[7; 12]),
        "browser": "Firefox",
    });
    assert_eq!(send(&broker, &env, &old), error("outdatedExtension"));
    assert_eq!(*lock(&env.outdated), ["Firefox"]);
    assert!(lock(&env.asked).is_empty());
    assert_eq!(broker.pending(), None);
    assert_eq!(
        env.read(false, |vault| Ok(vault.paired_browsers()))
            .unwrap(),
        Vec::new()
    );
}

#[test]
fn a_locked_vault_answers_nothing_but_hello() {
    let (broker, env, extension) = paired();
    let saved = lock(&env.vault).take();
    assert_eq!(
        send(&broker, &env, &json!({ "type": "hello" }))["vault"],
        "locked"
    );
    assert_eq!(
        extension.ask(&broker, &env, &json!("status")),
        error("locked")
    );
    assert_eq!(
        send(&broker, &env, &extension.start_message()),
        error("locked")
    );
    assert_eq!(
        *lock(&env.shown),
        1,
        "pairing a locked vault brings the app forward"
    );
    *lock(&env.vault) = saved;
    assert_eq!(
        extension.ask(&broker, &env, &json!("status"))["vault"],
        "unlocked"
    );
}

#[test]
fn unknown_tampered_replayed_and_stale_requests_are_refused() {
    let (broker, env, extension) = paired();

    let stranger = Extension::with_keys(
        ClientPairing::new()
            .complete(CLIENT, ClientPairing::new().public_key())
            .unwrap(),
    );
    assert_eq!(
        stranger.ask(&broker, &env, &json!("status")),
        error("invalid")
    );

    let (_, mut message) = extension.sealed(&json!("status"), now());
    message["clientId"] = json!("another-client-0000000");
    assert_eq!(send(&broker, &env, &message), error("unknownClient"));

    let (_, mut message) = extension.sealed(&json!("status"), now());
    let mut payload = decode(message["payload"].as_str().unwrap(), 4096).unwrap();
    payload[0] ^= 1;
    message["payload"] = json!(encode(&payload));
    assert_eq!(send(&broker, &env, &message), error("invalid"));

    let (nonce, message) = extension.sealed(&json!("status"), now());
    assert_eq!(
        extension.open(&nonce, &send(&broker, &env, &message))["vault"],
        "unlocked"
    );
    assert_eq!(send(&broker, &env, &message), error("invalid"), "a replay");

    let (_, message) = extension.sealed(&json!("status"), now() - 10 * 60 * 1000);
    assert_eq!(send(&broker, &env, &message), error("expired"));

    // Revoked in the app: refused from then on.
    env.write(|vault| Ok(vault.remove_browser(CLIENT))).unwrap();
    assert_eq!(
        extension.ask(&broker, &env, &json!("status")),
        error("unknownClient")
    );
}

#[test]
fn logins_and_fills_stay_on_their_site() {
    let (broker, env, extension) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let gist = env.add("Gist", "octo2", "https://gist.github.com", "pw2");
    env.add("Evil", "octo", "https://github.com.evil.io", "pw3");

    let logins = extension.ask(
        &broker,
        &env,
        &json!({ "logins": { "origin": "https://github.com" } }),
    );
    assert_eq!(
        logins,
        json!({ "logins": [
            { "id": github, "title": "GitHub", "username": "octo", "exact": true, "otp": false },
            { "id": gist, "title": "Gist", "username": "octo2", "exact": false, "otp": false },
        ] })
    );
    let none = extension.ask(
        &broker,
        &env,
        &json!({ "logins": { "origin": "https://github.com.evil.io:443" } }),
    );
    assert_eq!(
        none["logins"].as_array().unwrap().len(),
        1,
        "only its own login"
    );

    let fill = extension.ask(
        &broker,
        &env,
        &json!({ "fill": { "origin": "https://github.com", "entryId": github } }),
    );
    assert_eq!(fill, json!({ "username": "octo", "password": "hunter2" }));
    let stolen = extension.ask(
        &broker,
        &env,
        &json!({ "fill": { "origin": "https://github.com.evil.io", "entryId": github } }),
    );
    assert_eq!(stolen, error("notFound"));
    let bad_origin = extension.ask(
        &broker,
        &env,
        &json!({ "fill": { "origin": "null", "entryId": github } }),
    );
    assert_eq!(bad_origin, error("invalid"));
}

#[test]
fn typed_logins_are_checked_then_saved_or_updated() {
    let (broker, env, extension) = paired();
    let origin = "https://shop.example";
    let check = |password: &str| {
        extension.ask(
            &broker,
            &env,
            &json!({ "check": { "origin": origin, "username": "bob", "password": password } }),
        )
    };
    assert_eq!(check("pw1"), json!({ "status": "new" }));
    let saved = extension.ask(
        &broker,
        &env,
        &json!({ "save": { "origin": origin, "username": "bob", "password": "pw1" } }),
    );
    let id = saved["entryId"].as_str().unwrap().to_owned();
    assert_eq!(check("pw1"), json!({ "status": "saved" }));
    assert_eq!(
        check("pw2"),
        json!({ "status": "update", "entryId": id, "title": "shop.example" })
    );
    let updated = extension.ask(
        &broker,
        &env,
        &json!({ "update": { "origin": origin, "entryId": id, "password": "pw2" } }),
    );
    assert_eq!(updated["entryId"], id.as_str());
    assert_eq!(check("pw2"), json!({ "status": "saved" }));
    let elsewhere = extension.ask(
        &broker,
        &env,
        &json!({ "update": { "origin": "https://other.example", "entryId": id, "password": "x" } }),
    );
    assert_eq!(elsewhere, error("notFound"));
    assert_eq!(
        *lock(&env.changes),
        [Changed::Browsers, Changed::Entries, Changed::Entries]
    );
}

#[test]
fn a_login_saved_goes_into_the_project_holding_its_site_and_says_so() {
    use sshkm_core::vault::projects::{ProjectColor, ProjectInput, ProjectMember};
    let (broker, env, extension) = paired();
    let save = |username: &str| {
        extension.ask(
            &broker,
            &env,
            &json!({ "save": { "origin": "https://shop.example", "username": username, "password": "pw" } }),
        )
    };
    // No project holds the site's logins: the reply names none.
    let first = save("alice");
    assert_eq!(first.get("project"), None);
    let id = first["entryId"].as_str().unwrap().to_owned();
    {
        let mut vault = lock(&env.vault);
        let vault = vault.as_mut().unwrap();
        let shop = vault
            .add_project(&ProjectInput {
                name: "Shop".into(),
                color: ProjectColor::Teal,
            })
            .unwrap();
        vault
            .set_project_member(&shop, &ProjectMember::Login { id }, true)
            .unwrap();
    }
    let second = save("bob");
    assert_eq!(second["project"], "Shop");
    assert_eq!(
        *lock(&env.changes),
        [
            Changed::Browsers,
            Changed::Entries,
            Changed::Entries,
            Changed::Projects
        ]
    );
}

#[test]
fn logins_are_edited_and_removed_only_on_their_site_without_a_prompt() {
    let (broker, env, extension) = paired();
    let id = env.add("Shop", "bob", "https://shop.example", "pw1");
    let ask = |action: Value| extension.ask(&broker, &env, &action);
    let check = |username: &str, password: &str| {
        ask(
            json!({ "check": { "origin": "https://shop.example", "username": username, "password": password } }),
        )
    };

    // Another site names the id: nothing changes.
    assert_eq!(
        ask(
            json!({ "edit": { "origin": "https://evil.example", "entryId": id, "password": "x" } })
        ),
        error("notFound")
    );
    assert_eq!(
        ask(json!({ "remove": { "origin": "https://evil.example", "entryId": id } })),
        error("notFound")
    );

    let edited = ask(json!({ "edit": {
        "origin": "https://www.shop.example", "entryId": id, "username": "robert", "password": "pw2"
    } }));
    assert_eq!(edited["entryId"], id.as_str());
    assert_eq!(check("robert", "pw2"), json!({ "status": "saved" }));
    ask(json!({ "edit": { "origin": "https://shop.example", "entryId": id, "password": "pw3" } }));
    assert_eq!(check("robert", "pw3"), json!({ "status": "saved" }));
    assert_eq!(
        ask(json!({ "edit": { "origin": "https://shop.example", "entryId": id, "password": "" } })),
        error("invalid")
    );

    let removed = ask(json!({ "remove": { "origin": "https://shop.example", "entryId": id } }));
    assert_eq!(removed["entryId"], id.as_str());
    assert_eq!(
        ask(json!({ "logins": { "origin": "https://shop.example" } })),
        json!({ "logins": [] })
    );
    // In the recycle bin, not gone.
    let trashed = lock(&env.vault).as_ref().unwrap().entry(&id).unwrap();
    assert!(trashed.summary.in_trash);
    assert_eq!(
        ask(json!({ "remove": { "origin": "https://shop.example", "entryId": id } })),
        error("notFound")
    );

    assert_eq!(env.prompts(), 0);
    assert_eq!(
        *lock(&env.changes),
        [
            Changed::Browsers,
            Changed::Entries,
            Changed::Entries,
            Changed::Entries
        ]
    );
}

#[test]
fn a_browser_may_change_only_a_few_logins_a_minute() {
    let (broker, env, extension) = paired();
    let id = env.add("Shop", "bob", "https://shop.example", "pw");
    for n in 0..MAX_CHANGES {
        let edit = json!({ "edit": { "origin": "https://shop.example", "entryId": id, "password": format!("pw{n}") } });
        assert_eq!(extension.ask(&broker, &env, &edit)["entryId"], id.as_str());
    }
    let remove = json!({ "remove": { "origin": "https://shop.example", "entryId": id } });
    assert_eq!(extension.ask(&broker, &env, &remove), error("tooMany"));
    assert!(
        !lock(&env.vault)
            .as_ref()
            .unwrap()
            .entry(&id)
            .unwrap()
            .summary
            .in_trash
    );
}

#[test]
fn saves_and_updates_count_against_the_change_limit() {
    let (broker, env, extension) = paired();
    let id = env.add("Shop", "bob", "https://shop.example", "pw");
    for n in 0..MAX_CHANGES / 2 {
        let update = json!({ "update": { "origin": "https://shop.example", "entryId": id, "password": format!("new{n}") } });
        assert_eq!(
            extension.ask(&broker, &env, &update)["entryId"],
            id.as_str()
        );
        let save = json!({ "save": { "origin": "https://shop.example", "username": format!("user{n}"), "password": "pw" } });
        assert!(extension.ask(&broker, &env, &save)["entryId"].is_string());
    }
    let update = json!({ "update": { "origin": "https://shop.example", "entryId": id, "password": "one more" } });
    assert_eq!(extension.ask(&broker, &env, &update), error("tooMany"));
    let save = json!({ "save": { "origin": "https://shop.example", "username": "eve", "password": "pw" } });
    assert_eq!(extension.ask(&broker, &env, &save), error("tooMany"));
    let edit =
        json!({ "edit": { "origin": "https://shop.example", "entryId": id, "username": "x" } });
    assert_eq!(extension.ask(&broker, &env, &edit), error("tooMany"));
}

#[test]
fn changes_from_browsers_cannot_push_the_backups_out() {
    let (broker, env, extension) = paired();
    let id = env.add("Shop", "bob", "https://shop.example", "pw");
    let before = env.backups();
    // The first change backs the vault up as it was; the next ones don't.
    for n in 0..MAX_CHANGES {
        let update = json!({ "update": { "origin": "https://shop.example", "entryId": id, "password": format!("new{n}") } });
        assert_eq!(
            extension.ask(&broker, &env, &update)["entryId"],
            id.as_str()
        );
    }
    assert_eq!(env.backups(), before + 1);
    // Every change was saved all the same.
    assert_eq!(
        lock(&env.vault)
            .as_ref()
            .unwrap()
            .secret(&id, sshkm_core::vault::SecretField::Password)
            .unwrap()
            .expose_secret(),
        format!("new{}", MAX_CHANGES - 1)
    );
}

fn fill(extension: &Extension, broker: &Broker, env: &Fake, origin: &str, id: &str) -> Value {
    extension.ask(
        broker,
        env,
        &json!({ "fill": { "origin": origin, "entryId": id } }),
    )
}

#[test]
fn a_fill_is_asked_about_once_per_page_and_session() {
    let (broker, env, extension) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let filled = json!({ "username": "octo", "password": "hunter2" });

    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        filled
    );
    assert_eq!(
        lock(&env.prompts)[0],
        FillPrompt {
            browser: "Chrome".into(),
            title: "GitHub".into(),
            username: "octo".into(),
            site: "github.com".into(),
            otp: false,
            whole_browser: false,
        }
    );
    // Allowed: the same login fills the same page without asking again.
    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        filled
    );
    assert_eq!(env.prompts(), 1);
    // Another page of the site is asked about on its own.
    assert_eq!(
        fill(
            &extension,
            &broker,
            &env,
            "https://gist.github.com",
            &github
        ),
        filled
    );
    assert_eq!(lock(&env.prompts)[1].site, "gist.github.com");
    // Once the session ends, the user is asked again.
    env.end_session();
    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        filled
    );
    assert_eq!(env.prompts(), 3);
    // A login of another site is refused before anyone is asked.
    assert_eq!(
        fill(&extension, &broker, &env, "https://evil.example", &github),
        error("notFound")
    );
    assert_eq!(env.prompts(), 3);
}

const OTP: &str = "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP";

fn code(
    extension: &Extension,
    broker: &Broker,
    env: &Fake,
    origin: &str,
    id: &str,
    ask: bool,
) -> Value {
    extension.ask(
        broker,
        env,
        &json!({ "code": { "origin": origin, "entryId": id, "ask": ask } }),
    )
}

/// The answer is a code, and nothing but a code.
fn assert_is_code(reply: &Value) {
    let digits = reply["code"].as_str().unwrap_or_default();
    assert!(
        digits.len() == 6 && digits.chars().all(|c| c.is_ascii_digit()),
        "{reply}"
    );
    assert!(reply["validFor"].as_u64().unwrap() <= 30, "{reply}");
    assert_eq!(reply["period"], 30);
    assert_eq!(
        reply.as_object().unwrap().len(),
        3,
        "the secret stays: {reply}"
    );
}

#[test]
fn one_yes_covers_a_login_and_its_2fa_code() {
    let (broker, env, extension) = paired();
    let page = "https://github.com";
    let github = env.add_with_otp("GitHub", "octo", page, OTP);

    // The password first: the question says that the code goes with it.
    fill(&extension, &broker, &env, page, &github);
    assert!(lock(&env.prompts)[0].otp);
    assert_is_code(&code(&extension, &broker, &env, page, &github, true));
    assert_eq!(env.prompts(), 1);

    // After the session, the code first: the same yes covers the password.
    env.end_session();
    assert_is_code(&code(&extension, &broker, &env, page, &github, true));
    assert_eq!(env.prompts(), 2);
    assert_eq!(
        fill(&extension, &broker, &env, page, &github)["password"],
        "hunter2"
    );
    assert_eq!(env.prompts(), 2);

    // A no gives neither.
    env.end_session();
    *lock(&env.answers) = Some(false);
    assert_eq!(
        code(&extension, &broker, &env, page, &github, true),
        error("denied")
    );
}

#[test]
fn a_code_shown_without_asking_needs_an_earlier_yes() {
    let (broker, env, extension) = paired();
    let page = "https://github.com";
    let github = env.add_with_otp("GitHub", "octo", page, OTP);
    let quiet = |env: &Fake| code(&extension, &broker, env, page, &github, false);

    assert_eq!(quiet(&env), error("notAllowed"));
    assert_eq!(env.prompts(), 0, "nobody was asked");
    fill(&extension, &broker, &env, page, &github);
    assert_is_code(&quiet(&env));
    // Not on another page of the site, nor once the session ended.
    assert_eq!(
        code(
            &extension,
            &broker,
            &env,
            "https://gist.github.com",
            &github,
            false
        ),
        error("notAllowed")
    );
    env.end_session();
    assert_eq!(quiet(&env), error("notAllowed"));

    // Asked once after each unlock: a yes to the browser, until it locks.
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    assert_eq!(quiet(&env), error("notAllowed"));
    fill(&extension, &broker, &env, page, &github);
    assert_is_code(&quiet(&env));
    env.relock();
    assert_eq!(quiet(&env), error("notAllowed"));

    env.set_ask(AskBeforeFill::Never);
    assert_is_code(&quiet(&env));
    // A level set back to asking forgets it all.
    env.set_ask(AskBeforeFill::EachLogin);
    assert_eq!(quiet(&env), error("notAllowed"));
}

#[test]
fn a_vault_where_the_user_never_chose_fills_without_a_question() {
    let (broker, env, extension) = paired();
    let backups = env.backups.clone();
    let paths = VaultPaths::new(backups.with_file_name("fresh.kdbx"));
    let (fresh, _) = Vault::create(&paths, &SecretString::from("master")).unwrap();
    assert_eq!(fresh.ask_before_fill(), AskBeforeFill::Never);
    env.set_ask(fresh.ask_before_fill());

    let page = "https://github.com";
    let github = env.add_with_otp("GitHub", "octo", page, OTP);
    fill(&extension, &broker, &env, page, &github);
    assert_eq!(env.prompts(), 0);
}

#[test]
fn codes_stay_on_their_site_and_need_a_2fa_secret() {
    let (broker, env, extension) = paired();
    env.set_ask(AskBeforeFill::Never);
    let page = "https://github.com";
    let github = env.add_with_otp("GitHub", "octo", page, OTP);
    let plain = env.add("Plain", "octo", page, "pw");

    let logins = extension.ask(&broker, &env, &json!({ "logins": { "origin": page } }));
    let otp: Vec<bool> = logins["logins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|login| login["otp"].as_bool().unwrap())
        .collect();
    assert_eq!(otp, [true, false]);

    for (origin, id) in [
        ("https://github.com.evil.io", &github),
        ("http://github.com", &github),
        (page, &plain),
    ] {
        for ask in [true, false] {
            assert_eq!(
                code(&extension, &broker, &env, origin, id, ask),
                error("notFound"),
                "{origin}"
            );
        }
    }
    assert_eq!(
        code(&extension, &broker, &env, "null", &github, true),
        error("invalid")
    );
    // Nobody is asked about a code there isn't.
    env.set_ask(AskBeforeFill::EachLogin);
    assert_eq!(
        code(&extension, &broker, &env, page, &plain, true),
        error("notFound")
    );
    assert_eq!(env.prompts(), 0);
}

#[test]
fn a_2fa_secret_from_a_page_is_saved_and_never_replaced_unasked() {
    let (broker, env, extension) = paired();
    let page = "https://github.com";
    let github = env.add("GitHub", "octo", page, "hunter2");
    let add = |origin: &str, more: &Value| {
        let mut request = json!({ "origin": origin });
        for (name, value) in more.as_object().unwrap() {
            request[name] = value.clone();
        }
        extension.ask(&broker, &env, &json!({ "addOtp": request }))
    };
    let changes = |env: &Fake| std::mem::take(&mut *lock(&env.changes));
    changes(&env);

    let saved = json!({ "status": "saved", "entryId": github });
    assert_eq!(add(page, &json!({ "entryId": github, "otp": OTP })), saved);
    assert_eq!(changes(&env), [Changed::Entries]);
    // Nobody was asked to save it; its codes need the user's yes as any others.
    assert_eq!(env.prompts(), 0);
    assert_eq!(
        code(&extension, &broker, &env, page, &github, false),
        error("notAllowed")
    );
    assert_is_code(&code(&extension, &broker, &env, page, &github, true));
    assert_eq!(env.prompts(), 1);

    // The same again, then another one: only the user's word replaces it.
    assert_eq!(
        add(page, &json!({ "entryId": github, "otp": OTP })),
        json!({ "status": "kept", "entryId": github })
    );
    let other = "otpauth://totp/GitHub:octo?secret=KRSXG5CTMVRXEZLU";
    assert_eq!(
        add(page, &json!({ "entryId": github, "otp": other })),
        json!({ "status": "exists" })
    );
    assert_eq!(changes(&env), []);
    assert_eq!(
        add(
            page,
            &json!({ "entryId": github, "otp": other, "replace": true })
        ),
        saved
    );
    assert_eq!(changes(&env), [Changed::Entries]);

    // As a new login, for another site.
    let shop = "https://shop.example";
    let new = add(shop, &json!({ "username": "nina", "otp": OTP }));
    assert_eq!(new["status"], "saved");
    let logins = extension.ask(&broker, &env, &json!({ "logins": { "origin": shop } }));
    assert_eq!(logins["logins"][0]["username"], "nina");
    assert_eq!(logins["logins"][0]["otp"], true);

    // Not on another site's login, nor what isn't a 2FA secret; nothing says
    // what the vault has.
    assert_eq!(
        add(
            "https://evil.example",
            &json!({ "entryId": github, "otp": OTP, "replace": true })
        ),
        error("notFound")
    );
    assert_eq!(
        add(page, &json!({ "entryId": github, "otp": "hello" })),
        error("invalid")
    );
    assert_eq!(add("null", &json!({ "otp": OTP })), error("invalid"));
}

#[test]
fn saving_2fa_counts_as_a_change_and_needs_an_open_vault() {
    let (broker, env, extension) = paired();
    let page = "https://github.com";
    let github = env.add("GitHub", "octo", page, "hunter2");
    let add = |entry: &str| {
        extension.ask(
            &broker,
            &env,
            &json!({ "addOtp": { "origin": page, "entryId": entry, "otp": OTP } }),
        )
    };
    let open = lock(&env.vault).take();
    assert_eq!(add(&github), error("locked"));
    *lock(&env.vault) = open;
    let mut last = add(&github);
    for _ in 0..MAX_CHANGES {
        last = add(&github);
    }
    assert_eq!(last, error("tooMany"));
}

/// A second browser paired with `broker`'s vault.
fn pair_another(broker: &Arc<Broker>, env: &Arc<Fake>) -> Extension {
    let mut firefox = Extension::named("dGVzdC1jbGllbnQtaWQtMDI", "Firefox");
    let reply = firefox.pair(broker, env, true);
    assert_eq!(reply["type"], "paired", "{reply}");
    firefox
}

#[test]
fn asked_once_after_unlock_a_yes_covers_the_browser_for_the_session() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let gist = env.add("Gist", "octo", "https://gist.github.com", "pw2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);

    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github)["password"],
        "hunter2"
    );
    // The question names the browser and the login it was picked for, and
    // says that a yes covers the browser.
    assert_eq!(
        lock(&env.prompts)[0],
        FillPrompt {
            browser: "Chrome".into(),
            title: "GitHub".into(),
            username: "octo".into(),
            site: "github.com".into(),
            otp: false,
            whole_browser: true,
        }
    );
    // Other logins and pages of the browser fill without asking.
    assert_eq!(
        fill(&chrome, &broker, &env, "https://gist.github.com", &github)["password"],
        "hunter2"
    );
    assert_eq!(
        fill(&chrome, &broker, &env, "https://gist.github.com", &gist)["password"],
        "pw2"
    );
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop)["password"],
        "pw3"
    );
    assert_eq!(env.prompts(), 1);
    // Still only logins of the page.
    assert_eq!(
        fill(&chrome, &broker, &env, "https://evil.example", &github),
        error("notFound")
    );

    // Another paired browser asks for itself.
    let firefox = pair_another(&broker, &env);
    assert_eq!(
        fill(&firefox, &broker, &env, "https://github.com", &github)["password"],
        "hunter2"
    );
    assert_eq!(env.prompts(), 2);
    assert_eq!(lock(&env.prompts)[1].browser, "Firefox");
    assert!(lock(&env.prompts)[1].whole_browser);

    // Once the session ends, each asks again.
    env.end_session();
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop)["password"],
        "pw3"
    );
    assert_eq!(env.prompts(), 3);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github)["password"],
        "hunter2"
    );
    assert_eq!(env.prompts(), 3);
}

#[test]
fn asked_once_after_unlock_a_no_gives_nothing_and_is_asked_again() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    *lock(&env.answers) = Some(false);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github),
        error("denied")
    );
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop),
        error("denied")
    );
    assert_eq!(env.prompts(), 2);
    for _ in 2..MAX_PROMPTS {
        fill(&chrome, &broker, &env, "https://github.com", &github);
    }
    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github),
        error("tooMany"),
        "the prompt limit still holds"
    );
}

#[test]
fn asked_once_after_unlock_other_fills_of_the_browser_wait_for_the_answer() {
    let broker = Arc::new(Broker::default().with_fill_wait(Duration::from_millis(50)));
    let env = Arc::new(Fake::new());
    let mut chrome = Extension::new();
    chrome.pair(&broker, &env, true);
    let firefox = pair_another(&broker, &env);
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    *lock(&env.answers) = None;

    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github),
        error("expired")
    );
    // The same question covers another login of the browser: no second one.
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop),
        error("expired")
    );
    // Another browser waits its turn.
    assert_eq!(
        fill(&firefox, &broker, &env, "https://github.com", &github),
        error("busy")
    );
    assert_eq!(env.prompts(), 1);
    env.answer(true);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop)["password"],
        "pw3"
    );
    assert_eq!(env.prompts(), 1);
}

#[test]
fn changing_the_level_forgets_what_was_allowed() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    fill(&chrome, &broker, &env, "https://github.com", &github);
    assert_eq!(env.prompts(), 1);

    env.set_ask(AskBeforeFill::EachLogin);
    broker.ask_before_fill_changed(AskBeforeFill::EachLogin);
    // Each login is asked about on its own, the one shown in the question
    // too.
    for (page, id) in [
        ("https://github.com", &github),
        ("https://shop.example", &shop),
    ] {
        fill(&chrome, &broker, &env, page, id);
    }
    assert_eq!(env.prompts(), 3);
    assert!(!lock(&env.prompts)[2].whole_browser);
    // Going back to once after unlock doesn't bring the old yes back.
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    broker.ask_before_fill_changed(AskBeforeFill::OnceAfterUnlock);
    fill(&chrome, &broker, &env, "https://shop.example", &shop);
    assert_eq!(env.prompts(), 4);
    assert!(lock(&env.prompts)[3].whole_browser);
    // Nor a yes to one login, when it is each login again.
    env.set_ask(AskBeforeFill::EachLogin);
    broker.ask_before_fill_changed(AskBeforeFill::EachLogin);
    fill(&chrome, &broker, &env, "https://shop.example", &shop);
    assert_eq!(env.prompts(), 5);
}

#[test]
fn a_browser_disconnected_in_the_app_loses_what_it_was_allowed() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    for ask in [AskBeforeFill::EachLogin, AskBeforeFill::OnceAfterUnlock] {
        env.set_ask(ask);
        broker.ask_before_fill_changed(ask);
        let before = env.prompts();
        fill(&chrome, &broker, &env, "https://github.com", &github);
        fill(&chrome, &broker, &env, "https://github.com", &github);
        assert_eq!(env.prompts(), before + 1);
        broker.forget_browser(CLIENT);
        fill(&chrome, &broker, &env, "https://github.com", &github);
        assert_eq!(env.prompts(), before + 2, "{ask:?}");
    }
}

#[test]
fn asked_once_after_unlock_any_lock_asks_again() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    fill(&chrome, &broker, &env, "https://github.com", &github);
    fill(&chrome, &broker, &env, "https://shop.example", &shop);
    assert_eq!(env.prompts(), 1);
    // Locked after inactivity, or on minimise, and unlocked: the session
    // goes on, but the browser is asked about again, the login shown in
    // the first question too.
    env.relock();
    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github)["password"],
        "hunter2"
    );
    assert_eq!(env.prompts(), 2);
    assert!(lock(&env.prompts)[1].whole_browser);
    fill(&chrome, &broker, &env, "https://shop.example", &shop);
    assert_eq!(env.prompts(), 2);

    // A yes to one login keeps its session rule: such a lock doesn't end it.
    env.set_ask(AskBeforeFill::EachLogin);
    broker.ask_before_fill_changed(AskBeforeFill::EachLogin);
    fill(&chrome, &broker, &env, "https://github.com", &github);
    assert_eq!(env.prompts(), 3);
    env.relock();
    fill(&chrome, &broker, &env, "https://github.com", &github);
    assert_eq!(env.prompts(), 3);
}

#[test]
fn a_whole_browser_yes_after_the_level_changed_allows_only_the_fill_shown() {
    let broker = Arc::new(Broker::default().with_fill_wait(Duration::from_secs(5)));
    let env = Arc::new(Fake::new());
    let mut chrome = Extension::new();
    chrome.pair(&broker, &env, true);
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    *lock(&env.answers) = None;

    let (shown, waiting) = thread::scope(|scope| {
        let shown = scope.spawn(|| fill(&chrome, &broker, &env, "https://github.com", &github));
        while env.prompts() == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        // Another login of the browser waits on the same question.
        let waiting = scope.spawn(|| fill(&chrome, &broker, &env, "https://shop.example", &shop));
        thread::sleep(Duration::from_millis(300));
        // The user goes back to being asked for each login, then says yes.
        env.set_ask(AskBeforeFill::EachLogin);
        broker.ask_before_fill_changed(AskBeforeFill::EachLogin);
        thread::sleep(Duration::from_millis(50));
        env.answer(true);
        (shown.join().unwrap(), waiting.join().unwrap())
    });
    // The fill shown in the question has its yes; the one waiting starts
    // over under the new level, and waits its turn while the question is
    // open.
    assert_eq!(shown["password"], "hunter2");
    assert_eq!(waiting, error("busy"));
    *lock(&env.answers) = Some(false);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop),
        error("denied")
    );
    // Once after unlock again: the yes didn't allow the browser.
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    broker.ask_before_fill_changed(AskBeforeFill::OnceAfterUnlock);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop),
        error("denied")
    );
    assert!(lock(&env.prompts).last().unwrap().whole_browser);
}

#[test]
fn never_asked_a_fill_still_needs_everything_else() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    env.set_ask(AskBeforeFill::Never);
    *lock(&env.answers) = Some(false);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github),
        json!({ "username": "octo", "password": "hunter2" })
    );
    assert_eq!(env.prompts(), 0);
    // Only logins of the page, look-alikes included.
    assert_eq!(
        fill(
            &chrome,
            &broker,
            &env,
            "https://github.com.evil.io",
            &github
        ),
        error("notFound")
    );
    // Only while the vault is unlocked.
    let saved = lock(&env.vault).take();
    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github),
        error("locked")
    );
    *lock(&env.vault) = saved;
    // A copy of the browser's old keys is still caught.
    let renewed = Extension::with_keys(chrome.rekey(&broker, &env));
    assert_eq!(
        fill(&renewed, &broker, &env, "https://github.com", &github)["password"],
        "hunter2"
    );
    // Sent after the browser switched keys, not just before.
    thread::sleep(Duration::from_millis(5));
    assert_eq!(
        fill(&chrome, &broker, &env, "https://github.com", &github),
        error("revoked")
    );
    assert_eq!(lock(&env.copies).len(), 1);
    assert_eq!(env.prompts(), 0);
}

/// A broker that waits `wait` for answers, its fake app with the user's
/// answers left open, and Chrome paired, with two logins.
fn waiting_on_the_user(wait: Duration) -> (Arc<Broker>, Arc<Fake>, Extension, String, String) {
    let broker = Arc::new(Broker::default().with_fill_wait(wait));
    let env = Arc::new(Fake::new());
    let mut chrome = Extension::new();
    chrome.pair(&broker, &env, true);
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    *lock(&env.answers) = None;
    (broker, env, chrome, github, shop)
}

#[test]
fn a_whole_browser_yes_given_after_a_lock_fills_no_waiting_fill() {
    let (broker, env, chrome, github, shop) = waiting_on_the_user(Duration::from_secs(5));
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    let (shown, waiting) = thread::scope(|scope| {
        let shown = scope.spawn(|| fill(&chrome, &broker, &env, "https://github.com", &github));
        while env.prompts() == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        let waiting = scope.spawn(|| fill(&chrome, &broker, &env, "https://shop.example", &shop));
        thread::sleep(Duration::from_millis(300));
        // The vault locks after inactivity and is unlocked again; then the
        // user says yes to the question from before.
        env.relock();
        env.answer(true);
        (shown.join().unwrap(), waiting.join().unwrap())
    });
    assert_eq!(shown["password"], "hunter2");
    assert_eq!(waiting, error("denied"));
    // And it allowed the browser nothing in the new unlock.
    *lock(&env.answers) = Some(false);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop),
        error("denied")
    );
    assert_eq!(env.prompts(), 2);
}

#[test]
fn a_level_changed_elsewhere_forgets_what_was_allowed() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    let mail = env.add("Mail", "me", "https://mail.example", "pw4");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    fill(&chrome, &broker, &env, "https://github.com", &github);
    assert_eq!(env.prompts(), 1);
    // Another computer, sharing the vault file, sets each login, then once
    // after unlock again; this app only reads it.
    env.set_ask(AskBeforeFill::EachLogin);
    fill(&chrome, &broker, &env, "https://shop.example", &shop);
    assert_eq!(env.prompts(), 2);
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    fill(&chrome, &broker, &env, "https://mail.example", &mail);
    assert_eq!(env.prompts(), 3, "the old yes to the browser came back");
}

#[test]
fn a_change_saved_here_forgets_even_a_level_seen_last() {
    let (broker, env, chrome) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let shop = env.add("Shop", "bob", "https://shop.example", "pw3");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    fill(&chrome, &broker, &env, "https://github.com", &github);
    assert_eq!(env.prompts(), 1);
    // Another computer sets each login, and no fill here reads it; then the
    // user sets once after unlock again here, with a yes.
    env.set_ask(AskBeforeFill::EachLogin);
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    broker.ask_before_fill_changed(AskBeforeFill::OnceAfterUnlock);
    fill(&chrome, &broker, &env, "https://shop.example", &shop);
    assert_eq!(
        env.prompts(),
        2,
        "the yes from before the change still counted"
    );
}

#[test]
fn a_level_changed_elsewhere_wakes_the_fills_waiting_on_the_question() {
    let (broker, env, chrome, github, shop) = waiting_on_the_user(Duration::from_secs(5));
    let mail = env.add("Mail", "me", "https://mail.example", "pw4");
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    let (waiting, took) = thread::scope(|scope| {
        scope.spawn(|| fill(&chrome, &broker, &env, "https://github.com", &github));
        while env.prompts() == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        let waiting = scope.spawn(|| {
            let start = Instant::now();
            (
                fill(&chrome, &broker, &env, "https://shop.example", &shop),
                start.elapsed(),
            )
        });
        thread::sleep(Duration::from_millis(300));
        // Changed elsewhere; a fill here reads it.
        env.set_ask(AskBeforeFill::EachLogin);
        fill(&chrome, &broker, &env, "https://mail.example", &mail);
        let result = waiting.join().unwrap();
        env.answer(false);
        result
    });
    // The waiting fill started over under the new level at once, and was
    // told to wait its turn while the question is open, instead of sleeping
    // out its five seconds.
    assert_eq!(waiting, error("busy"));
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[test]
fn a_yes_after_the_browser_was_disconnected_allows_nothing() {
    let (broker, env, chrome, github, shop) = waiting_on_the_user(Duration::from_secs(5));
    env.set_ask(AskBeforeFill::OnceAfterUnlock);
    let shown = thread::scope(|scope| {
        let shown = scope.spawn(|| fill(&chrome, &broker, &env, "https://github.com", &github));
        while env.prompts() == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        broker.forget_browser(CLIENT);
        env.answer(true);
        shown.join().unwrap()
    });
    assert_eq!(shown, error("denied"));
    *lock(&env.answers) = Some(false);
    assert_eq!(
        fill(&chrome, &broker, &env, "https://shop.example", &shop),
        error("denied")
    );
    assert_eq!(env.prompts(), 2);
}

#[test]
fn a_yes_lasts_as_long_as_its_kind_and_at_most_allowed_for() {
    use AskBeforeFill::{EachLogin, Never, OnceAfterUnlock};
    let key = |entry: &str| FillKey {
        client: CLIENT.into(),
        entry: entry.into(),
        page: "https://github.com".into(),
    };
    let start = Instant::now();
    let when = |session, locks, at| When { session, locks, at };
    let allowed = || {
        let mut state = FillState::default();
        state.allowed.insert(key("a"), when(1, 1, start));
        state.browsers.insert(CLIENT.into(), when(1, 1, start));
        state
    };
    let mut state = allowed();
    // Each login: that login only; once after unlock: any of the browser.
    assert!(state.allows(&key("a"), EachLogin, when(1, 1, start)));
    assert!(!state.allows(&key("b"), EachLogin, when(1, 1, start)));
    assert!(state.allows(&key("b"), OnceAfterUnlock, when(1, 1, start)));
    assert!(allowed().allows(&key("b"), Never, when(9, 9, start)));
    let late = start + ALLOWED_FOR.saturating_sub(Duration::from_secs(1));
    assert!(state.allows(&key("b"), OnceAfterUnlock, when(1, 1, late)));
    // A lock that doesn't end the session ends the browser's yes, not the
    // login's.
    assert!(!state.allows(&key("b"), OnceAfterUnlock, when(1, 2, late)));
    assert!(state.browsers.is_empty());
    assert!(state.allows(&key("a"), EachLogin, when(1, 2, late)));
    // Another session, or the time is up: forgotten.
    assert!(!state.allows(&key("a"), EachLogin, when(2, 2, start)));
    assert!(state.allowed.is_empty());
    for ask in [EachLogin, OnceAfterUnlock] {
        let mut state = allowed();
        assert!(!state.allows(&key("a"), ask, when(1, 1, start + ALLOWED_FOR)));
        assert!(state.allowed.is_empty() && state.browsers.is_empty());
    }
}

#[test]
fn a_declined_fill_gives_nothing_and_is_asked_again() {
    let (broker, env, extension) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    *lock(&env.answers) = Some(false);
    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        error("denied")
    );
    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        error("denied")
    );
    assert_eq!(env.prompts(), 2);
}

#[test]
fn an_unanswered_fill_expires_and_a_late_yes_still_counts() {
    let broker = Arc::new(Broker::default().with_fill_wait(Duration::from_millis(50)));
    let env = Arc::new(Fake::new());
    let mut extension = Extension::new();
    extension.pair(&broker, &env, true);
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    let gist = env.add("Gist", "octo", "https://gist.github.com", "pw2");
    *lock(&env.answers) = None;

    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        error("expired")
    );
    // While the prompt is open, another fill waits its turn.
    assert_eq!(
        fill(&extension, &broker, &env, "https://gist.github.com", &gist),
        error("busy")
    );
    assert_eq!(env.prompts(), 1);
    env.answer(true);
    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        json!({ "username": "octo", "password": "hunter2" })
    );
    assert_eq!(env.prompts(), 1);
}

#[test]
fn a_login_picked_twice_waits_for_one_answer() {
    let (broker, env, extension) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    *lock(&env.answers) = None;
    let extension = Arc::new(extension);
    let picks: Vec<_> = (0..2)
        .map(|_| {
            let (broker, env, extension) = (
                Arc::clone(&broker),
                Arc::clone(&env),
                Arc::clone(&extension),
            );
            let github = github.clone();
            thread::spawn(move || fill(&extension, &broker, &env, "https://github.com", &github))
        })
        .collect();
    for _ in 0..500 {
        if lock(&env.open_prompt).is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(50));
    env.answer(true);
    for pick in picks {
        assert_eq!(pick.join().unwrap()["password"], "hunter2");
    }
    assert_eq!(env.prompts(), 1);
}

#[test]
fn a_browser_cannot_ask_over_and_over() {
    let (broker, env, extension) = paired();
    let github = env.add("GitHub", "octo", "https://github.com", "hunter2");
    *lock(&env.answers) = Some(false);
    for _ in 0..MAX_PROMPTS {
        assert_eq!(
            fill(&extension, &broker, &env, "https://github.com", &github),
            error("denied")
        );
    }
    assert_eq!(
        fill(&extension, &broker, &env, "https://github.com", &github),
        error("tooMany")
    );
    assert_eq!(env.prompts(), MAX_PROMPTS);
}

#[test]
fn a_browser_may_check_only_a_few_logins_a_minute() {
    let (broker, env, extension) = paired();
    let check = json!({ "check": { "origin": "https://shop.example", "username": "bob", "password": "guess" } });
    for _ in 0..MAX_CHECKS {
        assert_eq!(
            extension.ask(&broker, &env, &check),
            json!({ "status": "new" })
        );
    }
    assert_eq!(extension.ask(&broker, &env, &check), error("tooMany"));
}

#[test]
fn prompt_texts_are_one_short_line() {
    assert_eq!(shown("  Bank\n\tlogin\u{7} "), "Bank login");
    let long = shown(&"x".repeat(100));
    assert_eq!(long.chars().count(), SHOWN_CHARS);
    assert!(long.ends_with('…'));
}

#[test]
fn keys_change_and_a_copy_of_the_old_ones_is_caught() {
    let (broker, env, extension) = paired();
    env.add("GitHub", "octo", "https://github.com", "hunter2");
    let status = json!({ "vault": "unlocked" });

    let next = extension.rekey(&broker, &env);
    // Until the browser uses the new keys, the old ones still work.
    assert_eq!(extension.ask(&broker, &env, &json!("status")), status);
    let renewed = Extension::with_keys(next);
    // A request sealed before the switch, but delivered after it.
    let (late_nonce, late) = extension.sealed(&json!("status"), now() - 1);
    assert_eq!(renewed.ask(&broker, &env, &json!("status")), status);
    assert_eq!(
        extension.open(&late_nonce, &send(&broker, &env, &late)),
        error("invalid"),
        "a late request of the browser itself is refused, nothing more"
    );
    assert!(lock(&env.copies).is_empty());
    assert_eq!(renewed.ask(&broker, &env, &json!("status")), status);

    // Someone else uses the old keys now: the pairing goes.
    assert_eq!(
        extension.ask(&broker, &env, &json!("status")),
        error("revoked")
    );
    let copies = lock(&env.copies).clone();
    assert_eq!(copies.len(), 1);
    assert_eq!(
        (copies[0].browser.as_str(), copies[0].computer.as_str()),
        ("Chrome", "test-mac")
    );
    assert_eq!(
        env.read(false, |vault| Ok(vault.paired_browsers()))
            .unwrap(),
        Vec::new()
    );
    assert_eq!(lock(&env.changes).last(), Some(&Changed::Browsers));
    assert_eq!(
        renewed.ask(&broker, &env, &json!("status")),
        error("unknownClient")
    );
}

#[test]
fn a_rekey_whose_answer_was_lost_is_simply_asked_again() {
    let (broker, env, extension) = paired();
    let status = json!({ "vault": "unlocked" });
    let before = env.backups();
    let _lost = extension.rekey(&broker, &env);
    let next = extension.rekey(&broker, &env);
    // The later rekey replaced the lost one; the old keys still work.
    assert_eq!(extension.ask(&broker, &env, &json!("status")), status);
    assert_eq!(
        Extension::with_keys(next).ask(&broker, &env, &json!("status")),
        status
    );
    assert!(lock(&env.copies).is_empty());
    assert_eq!(env.backups(), before, "changing keys takes no backup");
}

#[test]
fn a_browser_whose_keys_were_copied_is_out_even_if_that_cannot_be_saved() {
    let (broker, env, extension) = paired();
    let browsers_next = extension.rekey(&broker, &env);
    let copy = Extension::with_keys(extension.keys.clone().unwrap());
    let copys_next = copy.rekey(&broker, &env);
    Extension::with_keys(copys_next.clone()).ask(&broker, &env, &json!("status"));
    env.full.store(true, Ordering::SeqCst);
    assert_eq!(
        Extension::with_keys(browsers_next).ask(&broker, &env, &json!("status")),
        error("revoked")
    );
    // The user hears it, and neither the browser nor the copy gets on.
    assert_eq!(lock(&env.copies).len(), 1);
    assert_eq!(
        Extension::with_keys(copys_next.clone()).ask(&broker, &env, &json!("status")),
        error("unknownClient")
    );
    // Nor once the vault, unlocked again, has the pairing back.
    let paths = lock(&env.vault).as_ref().unwrap().paths().clone();
    let on_disk = || Vault::unlock(&paths, &SecretString::from("master")).unwrap();
    for full in [true, false] {
        *lock(&env.vault) = Some(on_disk());
        assert_eq!(on_disk().paired_browsers().len(), 1);
        env.full.store(full, Ordering::SeqCst);
        assert_eq!(
            Extension::with_keys(copys_next.clone()).ask(&broker, &env, &json!("status")),
            error("unknownClient")
        );
    }
    // That time it was saved. Pairing anew works.
    assert_eq!(on_disk().paired_browsers(), Vec::new());
    let mut again = Extension::new();
    assert_eq!(again.pair(&broker, &env, true)["type"], "paired");
    assert_eq!(
        again.ask(&broker, &env, &json!("status")),
        json!({ "vault": "unlocked" })
    );
}

#[test]
fn new_keys_work_although_their_first_use_cannot_be_saved() {
    let (broker, env, extension) = paired();
    let status = json!({ "vault": "unlocked" });
    let next = extension.rekey(&broker, &env);
    env.full.store(true, Ordering::SeqCst);
    let ask = || Extension::with_keys(next.clone()).ask(&broker, &env, &json!("status"));
    assert_eq!(ask(), status);
    assert_eq!(ask(), status);
    // Also once the vault is read from disk again.
    let paths = lock(&env.vault).as_ref().unwrap().paths().clone();
    let on_disk = Vault::unlock(&paths, &SecretString::from("master")).unwrap();
    *lock(&env.vault) = Some(on_disk);
    assert_eq!(ask(), status);
}

#[test]
fn a_copy_that_changes_keys_over_the_browser_is_caught() {
    let (broker, env, extension) = paired();
    let status = json!({ "vault": "unlocked" });
    // The browser changes its keys; a copy of its current ones asks for new
    // keys too before the browser first used its own.
    let browsers_next = extension.rekey(&broker, &env);
    let copy = Extension::with_keys(extension.keys.clone().unwrap());
    let copys_next = copy.rekey(&broker, &env);
    assert_eq!(
        Extension::with_keys(copys_next.clone()).ask(&broker, &env, &json!("status")),
        status
    );
    // The browser's next request shows that two hold its keys.
    assert_eq!(
        Extension::with_keys(browsers_next).ask(&broker, &env, &json!("status")),
        error("revoked")
    );
    assert_eq!(lock(&env.copies).len(), 1);
    assert_eq!(
        Extension::with_keys(copys_next).ask(&broker, &env, &json!("status")),
        error("unknownClient")
    );
}

#[test]
fn keys_replaced_before_use_revoke_whenever_they_are_used() {
    let (broker, env, extension) = paired();
    // The browser's request sealed before the copy's key change got there,
    // and delivered after it: it still gives the copy away.
    let browsers_next = Extension::with_keys(extension.rekey(&broker, &env));
    let (nonce, early) = browsers_next.sealed(&json!("status"), now() - 1_000);
    let copy = Extension::with_keys(extension.keys.clone().unwrap());
    copy.rekey(&broker, &env);
    assert_eq!(
        browsers_next.open(&nonce, &send(&broker, &env, &early)),
        error("revoked")
    );
    assert_eq!(lock(&env.copies).len(), 1);
}

#[test]
fn keys_change_a_few_times_a_minute_at_most() {
    let (broker, env, extension) = paired();
    for _ in 0..MAX_REKEYS {
        extension.rekey(&broker, &env);
    }
    let next = ClientPairing::new();
    assert_eq!(
        extension.ask(
            &broker,
            &env,
            &json!({ "rekey": { "publicKey": encode(next.public_key()) } })
        ),
        error("tooMany")
    );
}

#[test]
fn fill_replies_escape_any_password() {
    let json = fill_json("me", "a\"b\\c\u{1}\u{2028}");
    let value: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(value["password"], "a\"b\\c\u{1}\u{2028}");
    assert!(json.capacity() >= json.len());
}

#[test]
fn browser_names_are_short_and_printable() {
    assert_eq!(browser_name("  Firefox\u{7}  "), "Firefox");
    assert_eq!(browser_name(""), "Browser");
    assert_eq!(browser_name(&"x".repeat(100)).len(), 40);
}

fn nonce(n: u64) -> MessageNonce {
    let mut nonce = [0; 12];
    nonce[..8].copy_from_slice(&n.to_be_bytes());
    nonce
}

#[test]
fn nonces_are_refused_again_until_they_go_stale() {
    let mut seen = Seen::default();
    let start = Instant::now();
    assert!(seen.admit(nonce(1), 1_000, start));
    assert!(!seen.admit(nonce(1), 1_000, start + Duration::from_secs(1)));
    assert!(seen.admit(nonce(2), 1_000, start + Duration::from_secs(1)));
    // Long after any copy of it stopped being fresh.
    assert!(seen.admit(nonce(1), 1_000, start + REMEMBER));
}

#[test]
fn a_full_memory_forgets_the_oldest_but_still_refuses_their_replays() {
    let mut seen = Seen::default();
    let start = Instant::now();
    let max = u64::try_from(MAX_REMEMBERED).unwrap();
    let sent = |n: u64| 1_000_000 + n;
    for n in 0..max {
        assert!(seen.admit(nonce(n), sent(n), start));
    }
    // A flood doesn't shut every browser out: new requests still pass.
    let later = start + Duration::from_secs(1);
    for n in max..max + 10 {
        assert!(seen.admit(nonce(n), sent(n), later), "{n}");
    }
    assert_eq!(seen.nonces.len(), MAX_REMEMBERED);
    // The ten forgotten nonces stay refused, and so does one still kept.
    for n in 0..=10 {
        assert!(!seen.admit(nonce(n), sent(n), later), "{n}");
    }
    // So is anything sent before the forgotten ones, until they would have
    // gone stale anyway.
    assert!(!seen.admit(nonce(u64::MAX), sent(9), later));
    assert!(seen.admit(nonce(u64::MAX - 1), sent(max + 10), later));
    assert!(seen.admit(nonce(u64::MAX), sent(9), later + REMEMBER));
}
