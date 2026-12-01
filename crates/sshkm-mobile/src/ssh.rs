//! SSH for the app: a shell on one of the user's servers, by the host's
//! name, with the host blocks and `known_hosts` the phone carries
//! (`sshkm-ssh`).
//!
//! Kotlin calls [`ssh_open_shell`] with an implementation of
//! [`SshCallbacks`], whose methods are `suspend` functions there: signing
//! with the Keystore key (behind the screen lock), trusting an unknown
//! server key, answering password and one-time-code prompts the vault
//! can't. Given the phone's vault, the bridge answers a server's password
//! and one-time-code prompts from the login saved for it first, in Rust,
//! once ([`PhoneVault::server_password`]): those secrets never reach
//! Kotlin. The shell it returns gives output with [`SshShell::next_event`]
//! (one coroutine that keeps asking while the shell is open) and takes
//! input and a new size (in call order, each awaited until it went out),
//! keepalives and `disconnect`.
//!
//! The SSH client runs on a runtime of its own (two threads), so Kotlin's
//! dispatchers never carry it; cancelling a Kotlin call stops the Rust work
//! behind it. Answers and session data are never logged. The Rust copies of
//! answers and of typed bytes are wiped once sent; UniFFI's buffers and
//! Kotlin's strings aren't, and neither are keyboard-interactive answers
//! inside russh (see `sshkm-ssh`'s README).

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use sshkm_core::ExposeSecret;
use sshkm_core::config::{HostKind, SshConfig};
use sshkm_core::known_hosts::{HostMarker, KnownHosts};
use sshkm_ssh::{self as ssh, Connection, Route};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::PhoneVault;

/// A one-time code valid for less than this many seconds may be stale by
/// the time the server checks it: the bridge waits for the next one, as the
/// desktop app does.
const MIN_CODE_LIFE: u64 = 5;

/// The runtime the SSH client runs on.
pub(crate) static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("sshkm-ssh")
        .enable_all()
        .build()
        .expect("the SSH runtime starts")
});

/// Runs `future` on [`RUNTIME`]; dropping the returned future (a cancelled
/// Kotlin coroutine) stops it.
async fn on_runtime<T: Send + 'static>(future: impl Future<Output = T> + Send + 'static) -> T {
    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let mut task = AbortOnDrop(RUNTIME.spawn(future));
    match (&mut task.0).await {
        Ok(value) => value,
        // Not cancelled (that drops this future first): the task panicked.
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// What to connect to, and with what.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SshConnectRequest {
    /// The host's name, as the host list shows it.
    pub destination: String,
    /// The host blocks the phone carries (`ssh_config` text).
    pub hosts_config: String,
    /// The `known_hosts` lines the phone carries.
    pub known_hosts: String,
    /// The user for hosts whose settings name none.
    #[uniffi(default = None)]
    pub default_user: Option<String>,
    /// The phone's public key as an OpenSSH line
    /// ([`ssh_public_key_from_spki`]); `None`: prompts and passwords only.
    #[uniffi(default = None)]
    pub public_key: Option<String>,
    /// Keepalive, in seconds, for hosts whose settings set none.
    #[uniffi(default = None)]
    pub keepalive_seconds: Option<u32>,
    /// The terminal's size, in characters.
    pub cols: u32,
    pub rows: u32,
}

/// The data the phone's key must sign.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SshSignRequest {
    /// The machine that asks: the destination or a jump host.
    pub alias: String,
    pub user: String,
    /// What to sign with `SHA256withECDSA`; return the DER signature.
    pub data: Vec<u8>,
}

/// A server key `known_hosts` doesn't have.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SshUnknownHost {
    /// The machine: the destination or a jump host.
    pub alias: String,
    /// The name the key is stored for, and the port.
    pub host: String,
    pub port: u16,
    pub key_type: String,
    /// `SHA256:…`.
    pub fingerprint: String,
    /// Types `known_hosts` has other keys of for this host: when not empty,
    /// the server no longer offers the key computers know.
    pub other_types: Vec<String>,
}

/// What a prompt asks for, so the app can fill it from the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum SshPromptKind {
    Password,
    OneTimeCode,
    Other,
}

/// One question.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SshPrompt {
    /// The server's text.
    pub text: String,
    /// Whether the answer may be shown as typed.
    pub echo: bool,
    pub kind: SshPromptKind,
}

/// How the server asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshAuthMethod {
    Password,
    KeyboardInteractive,
}

/// Questions to answer to sign in.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SshAuthPrompt {
    /// The machine: the destination or a jump host.
    pub alias: String,
    /// The name connected to and port: what the vault's login is matched by.
    pub host: String,
    pub port: u16,
    pub user: String,
    pub method: SshAuthMethod,
    /// The server's title and instructions; may be empty.
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<SshPrompt>,
    /// 1 the first time; more after the server refused the answers.
    pub attempt: u32,
    /// What the vault filled in for one of these questions before was
    /// refused (the saved password is wrong, say): the user types it now.
    pub saved_refused: bool,
}

/// Why the app didn't sign.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SshCallbackError {
    /// The user said no (dismissed the screen lock, closed the dialog).
    #[error("cancelled")]
    Cancelled,
    /// Keystore or storage failed; English for developers.
    #[error("{detail}")]
    Failed { detail: String },
}

/// Any other exception a callback throws. A coroutine cancelled under the
/// callback (its dialog's scope closed) cancels the connection; anything
/// else fails it, never panics.
impl From<uniffi::UnexpectedUniFFICallbackError> for SshCallbackError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        if error.reason.contains("CancellationException") {
            Self::Cancelled
        } else {
            Self::Failed {
                detail: error.reason,
            }
        }
    }
}

impl From<SshCallbackError> for ssh::CallbackError {
    fn from(error: SshCallbackError) -> Self {
        match error {
            SshCallbackError::Cancelled => Self::Cancelled,
            SshCallbackError::Failed { detail } => Self::Failed(detail),
        }
    }
}

/// What the app does for the SSH client. The `suspend` methods may take as
/// long as the user does. Every method may throw: `SshCallbackException`
/// (`Cancelled`, `Failed`), or anything else, which fails the connection
/// (a `CancellationException` cancels it).
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait SshCallbacks: Send + Sync {
    /// Signs `request.data` with the phone's key (`SHA256withECDSA`) and
    /// returns the DER signature. Called only once the server has said it
    /// would take the key.
    async fn sign(&self, request: SshSignRequest) -> Result<Vec<u8>, SshCallbackError>;

    /// Whether the user trusts this server key.
    async fn unknown_host(&self, host: SshUnknownHost) -> Result<bool, SshCallbackError>;

    /// After a yes: the `known_hosts` line to store (it syncs to
    /// computers). Called on the connection's own thread: hand the line
    /// over and return at once, never wait for anything here.
    fn host_key_trusted(&self, line: String) -> Result<(), SshCallbackError>;

    /// The answers, one per prompt; `null` cancels.
    async fn answer(&self, prompt: SshAuthPrompt) -> Result<Option<Vec<String>>, SshCallbackError>;
}

/// Hands the client's questions to Kotlin, after the vault.
struct Bridge {
    app: Arc<dyn SshCallbacks>,
    vault: Option<Arc<PhoneVault>>,
    /// The questions the vault answered on this connection: the machine
    /// and what was asked.
    filled: Mutex<HashSet<(String, SshPromptKind)>>,
}

impl Bridge {
    /// The vault's answers to every question of `prompt`, the first time
    /// they are asked: the password and current one-time code saved for the
    /// machine. `None` when it can't answer them all: the app asks.
    async fn answers_from_vault(&self, prompt: &ssh::AuthPrompt) -> Option<Vec<Zeroizing<String>>> {
        let vault = self.vault.as_ref()?;
        if prompt.attempt != 1 || prompt.prompts.is_empty() {
            return None;
        }
        let mut answers = Vec::with_capacity(prompt.prompts.len());
        for question in &prompt.prompts {
            let answer = match question.kind {
                ssh::ServerPrompt::Password => vault.server_password(&prompt.alias)?,
                ssh::ServerPrompt::OneTimeCode => {
                    let (code, valid_for) = vault.server_code(&prompt.alias)?;
                    if valid_for < MIN_CODE_LIFE {
                        tokio::time::sleep(Duration::from_secs(valid_for + 1)).await;
                        vault.server_code(&prompt.alias)?.0
                    } else {
                        code
                    }
                }
                ssh::ServerPrompt::Other => return None,
            };
            answers.push(Zeroizing::new(answer.expose_secret().to_owned()));
        }
        let mut filled = self.filled.lock().unwrap_or_else(PoisonError::into_inner);
        for question in &prompt.prompts {
            filled.insert((prompt.alias.clone(), kind_of(question.kind)));
        }
        Some(answers)
    }

    /// Whether the vault answered one of `prompt`'s questions before.
    fn saved_refused(&self, prompt: &ssh::AuthPrompt) -> bool {
        let filled = self.filled.lock().unwrap_or_else(PoisonError::into_inner);
        prompt.attempt > 1
            && prompt
                .prompts
                .iter()
                .any(|question| filled.contains(&(prompt.alias.clone(), kind_of(question.kind))))
    }
}

fn kind_of(kind: ssh::ServerPrompt) -> SshPromptKind {
    match kind {
        ssh::ServerPrompt::Password => SshPromptKind::Password,
        ssh::ServerPrompt::OneTimeCode => SshPromptKind::OneTimeCode,
        ssh::ServerPrompt::Other => SshPromptKind::Other,
    }
}

#[async_trait::async_trait]
impl ssh::Callbacks for Bridge {
    async fn sign(&self, request: ssh::SignRequest) -> Result<Vec<u8>, ssh::CallbackError> {
        Ok(self
            .app
            .sign(SshSignRequest {
                alias: request.alias,
                user: request.user,
                data: request.data,
            })
            .await?)
    }

    async fn unknown_host(&self, key: ssh::UnknownHostKey) -> Result<bool, ssh::CallbackError> {
        Ok(self
            .app
            .unknown_host(SshUnknownHost {
                alias: key.alias,
                host: key.host,
                port: key.port,
                key_type: key.key_type,
                fingerprint: key.fingerprint,
                other_types: key.other_types,
            })
            .await?)
    }

    fn host_key_trusted(&self, line: String) -> Result<(), ssh::CallbackError> {
        Ok(self.app.host_key_trusted(line)?)
    }

    async fn answer(
        &self,
        prompt: ssh::AuthPrompt,
    ) -> Result<Option<Vec<Zeroizing<String>>>, ssh::CallbackError> {
        if let Some(answers) = self.answers_from_vault(&prompt).await {
            return Ok(Some(answers));
        }
        let saved_refused = self.saved_refused(&prompt);
        let prompt = SshAuthPrompt {
            alias: prompt.alias,
            host: prompt.host,
            port: prompt.port,
            user: prompt.user,
            method: match prompt.method {
                ssh::AuthMethod::Password => SshAuthMethod::Password,
                ssh::AuthMethod::KeyboardInteractive => SshAuthMethod::KeyboardInteractive,
            },
            name: prompt.name,
            instructions: prompt.instructions,
            prompts: prompt
                .prompts
                .into_iter()
                .map(|p| SshPrompt {
                    text: p.text,
                    echo: p.echo,
                    kind: kind_of(p.kind),
                })
                .collect(),
            attempt: prompt.attempt,
            saved_refused,
        };
        // The strings move into wiped wrappers. UniFFI's buffer they were
        // read from, and Kotlin's own strings, aren't wiped.
        let answers = self.app.answer(prompt).await?;
        Ok(answers.map(|answers| answers.into_iter().map(Zeroizing::new).collect()))
    }
}

/// Why a host isn't available on the phone.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SshNotAvailable {
    /// A line would make `ssh` run a program (`ProxyCommand`,
    /// `LocalCommand`, `KnownHostsCommand`, `Match … exec`, …).
    RunsProgram { directive: String, value: String },
    /// A `Match` line only `ssh` can evaluate may apply, or
    /// `CanonicalizeHostname` is on.
    Undecided { line: String },
    /// A line of the host blocks `ssh` may read differently from the app.
    OddLine { line: String },
}

/// Why a connection didn't open or a call failed. `alias` names the
/// machine: the destination or a jump host. `detail` is English for
/// developers, never shown, never holding a secret.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SshError {
    #[error("{alias} is not available on the phone")]
    NotAvailable {
        alias: String,
        reason: SshNotAvailable,
    },
    #[error("bad settings for {alias}: {detail}")]
    BadSettings { alias: String, detail: String },
    #[error("no user name for {alias}")]
    NoUser { alias: String },
    #[error("{host} has no address")]
    NameNotFound { alias: String, host: String },
    #[error("{host}:{port} refused the connection")]
    Refused {
        alias: String,
        host: String,
        port: u16,
    },
    #[error("{host}:{port} did not answer in time")]
    TimedOut {
        alias: String,
        host: String,
        port: u16,
    },
    #[error("{host}:{port} can't be reached: {detail}")]
    Unreachable {
        alias: String,
        host: String,
        port: u16,
        detail: String,
    },
    #[error("{jump} couldn't connect to {host}:{port}")]
    JumpFailed {
        jump: String,
        alias: String,
        host: String,
        port: u16,
    },
    /// The server's key isn't the one `known_hosts` has: never resolved
    /// here.
    #[error("the host key of {alias} has changed")]
    HostKeyChanged {
        alias: String,
        host: String,
        port: u16,
        key_type: String,
        /// The key the server sent.
        fingerprint: String,
        /// The keys `known_hosts` has, of the same type.
        known_fingerprints: Vec<String>,
    },
    #[error("the host key of {alias} is revoked")]
    HostKeyRevoked {
        alias: String,
        host: String,
        port: u16,
        fingerprint: String,
    },
    #[error("the host key of {alias} was not accepted")]
    UnknownHostDeclined { alias: String },
    #[error("{alias} and the phone have no {kind} in common")]
    Incompatible { alias: String, kind: String },
    #[error("{user}@{alias} didn't accept the sign-in")]
    AuthFailed {
        alias: String,
        user: String,
        methods: Vec<String>,
    },
    #[error("the phone's key couldn't sign: {detail}")]
    Signer { alias: String, detail: String },
    #[error("cancelled")]
    Cancelled,
    /// A callback failed (not cancelled); `detail` is what it threw.
    #[error("the app failed: {detail}")]
    App { detail: String },
    #[error("{alias} refused to open a shell")]
    ShellRefused { alias: String },
    #[error("the connection ended: {detail}")]
    Disconnected { detail: String },
    /// Not an OpenSSH `ecdsa-sha2-nistp256` key, or not P-256 DER.
    #[error("not the phone's kind of key")]
    BadKey,
}

impl From<ssh::Error> for SshError {
    fn from(error: ssh::Error) -> Self {
        use ssh::Error as E;
        match error {
            E::NotAvailable { alias, reason } => Self::NotAvailable {
                alias,
                reason: match reason {
                    ssh::NotAvailable::RunsProgram { directive, value } => {
                        SshNotAvailable::RunsProgram { directive, value }
                    }
                    ssh::NotAvailable::Undecided { line } => SshNotAvailable::Undecided { line },
                    ssh::NotAvailable::OddLine { line } => SshNotAvailable::OddLine { line },
                },
            },
            E::BadSettings { alias, detail } => Self::BadSettings { alias, detail },
            E::NoUser { alias } => Self::NoUser { alias },
            E::NameNotFound { alias, host } => Self::NameNotFound { alias, host },
            E::Refused { alias, host, port } => Self::Refused { alias, host, port },
            E::TimedOut { alias, host, port } => Self::TimedOut { alias, host, port },
            E::Unreachable {
                alias,
                host,
                port,
                detail,
            } => Self::Unreachable {
                alias,
                host,
                port,
                detail,
            },
            E::JumpFailed {
                jump,
                alias,
                host,
                port,
            } => Self::JumpFailed {
                jump,
                alias,
                host,
                port,
            },
            E::HostKeyChanged { alias, mismatch } => Self::HostKeyChanged {
                alias,
                host: mismatch.host,
                port: mismatch.port,
                key_type: mismatch.key_type,
                fingerprint: mismatch.fingerprint,
                known_fingerprints: mismatch.known,
            },
            E::HostKeyRevoked {
                alias,
                host,
                port,
                fingerprint,
            } => Self::HostKeyRevoked {
                alias,
                host,
                port,
                fingerprint,
            },
            E::UnknownHostDeclined { alias } => Self::UnknownHostDeclined { alias },
            E::Incompatible { alias, kind } => Self::Incompatible { alias, kind },
            E::AuthFailed {
                alias,
                user,
                methods,
            } => Self::AuthFailed {
                alias,
                user,
                methods,
            },
            E::Signer { alias, detail } => Self::Signer { alias, detail },
            E::Cancelled => Self::Cancelled,
            E::App { detail } => Self::App { detail },
            E::ShellRefused { alias } => Self::ShellRefused { alias },
            E::Disconnected { detail } => Self::Disconnected { detail },
        }
    }
}

/// One machine on the way to a host.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshHop {
    pub alias: String,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
}

/// The way to `destination` with the carried host blocks, without
/// connecting: jump hosts first, the destination last. Fails with
/// [`SshError::NotAvailable`] for a host the phone can't connect to, so the
/// host list can say so.
// UniFFI hands arguments over as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
pub fn ssh_route(hosts_config: String, destination: String) -> Result<Vec<SshHop>, SshError> {
    let route = Route::resolve(&SshConfig::parse(&hosts_config), &destination)?;
    Ok(route
        .hops
        .into_iter()
        .map(|hop| SshHop {
            alias: hop.alias,
            host: hop.host,
            port: hop.port,
            user: hop.user,
        })
        .collect())
}

/// Whether the phone can connect to a server it carries.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SshServerState {
    /// The machines on the way: jump hosts first, the server last.
    Available { hops: Vec<SshHop> },
    /// A line of the server's settings or of a machine on the way
    /// (`alias`) would need `ssh` itself.
    NotAvailable {
        alias: String,
        reason: SshNotAvailable,
    },
    /// Settings that lead nowhere: a circle of jump hosts, too many, a bad
    /// value. `detail` is English for developers.
    BadSettings { alias: String, detail: String },
}

/// A server the phone carries: one name of a `Host` line (no pattern).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshServer {
    pub alias: String,
    pub state: SshServerState,
}

/// The servers of the carried host blocks, in their order: every name of a
/// `Host` line that is no pattern (`*`, `?`, `!`), once, with the way to it
/// or why the phone can't connect.
// UniFFI hands arguments over as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
pub fn ssh_servers(hosts_config: String) -> Vec<SshServer> {
    let config = SshConfig::parse(&hosts_config);
    let mut seen = HashSet::new();
    let mut servers = Vec::new();
    for block in config.hosts() {
        if block.kind != HostKind::Host {
            continue;
        }
        for name in &block.patterns {
            if name.contains(['*', '?', '!']) || !seen.insert(name.clone()) {
                continue;
            }
            let state = match Route::resolve(&config, name) {
                Ok(route) => SshServerState::Available {
                    hops: route
                        .hops
                        .into_iter()
                        .map(|hop| SshHop {
                            alias: hop.alias,
                            host: hop.host,
                            port: hop.port,
                            user: hop.user,
                        })
                        .collect(),
                },
                Err(error) => match SshError::from(error) {
                    SshError::NotAvailable { alias, reason } => {
                        SshServerState::NotAvailable { alias, reason }
                    }
                    SshError::BadSettings { alias, detail } => {
                        SshServerState::BadSettings { alias, detail }
                    }
                    other => SshServerState::BadSettings {
                        alias: name.clone(),
                        detail: other.to_string(),
                    },
                },
            };
            servers.push(SshServer {
                alias: name.clone(),
                state,
            });
        }
    }
    servers
}

/// How the carried `known_hosts` holds a server key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshKeyMark {
    /// Trusted: the phone connects when the server shows this key.
    Trusted,
    /// `@revoked`: never accepted; a server that shows it isn't connected to.
    Revoked,
    /// `@cert-authority`: a CA for host certificates, which the phone
    /// doesn't use.
    CertAuthority,
}

/// A server key the carried `known_hosts` has for a server.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshServerKey {
    /// `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`…
    pub key_type: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    pub mark: SshKeyMark,
}

/// The keys the carried `known_hosts` has for `host` on `port`, the ones
/// the terminal checks a server's key against: by the name connected to
/// (`HostName`, or the alias), `[host]:port` when the port isn't 22, hashed
/// lines too. Each key once (by mark and fingerprint), in file order. A key
/// revoked for the host shows as revoked only, whatever other lines say:
/// the terminal refuses it.
// UniFFI hands arguments over as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
pub fn ssh_server_keys(known_hosts: String, host: String, port: u16) -> Vec<SshServerKey> {
    let entries = KnownHosts::parse(&known_hosts).matches(&host, port);
    let revoked: HashSet<String> = entries
        .iter()
        .filter(|entry| entry.marker == HostMarker::Revoked)
        .map(|entry| entry.fingerprint.clone())
        .collect();
    let mut keys: Vec<SshServerKey> = Vec::new();
    for entry in entries {
        if entry.marker != HostMarker::Revoked && revoked.contains(&entry.fingerprint) {
            continue;
        }
        let key = SshServerKey {
            key_type: entry.key_type,
            fingerprint: entry.fingerprint,
            mark: match entry.marker {
                HostMarker::None => SshKeyMark::Trusted,
                HostMarker::Revoked => SshKeyMark::Revoked,
                HostMarker::CertAuthority => SshKeyMark::CertAuthority,
            },
        };
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// The phone's public key as an OpenSSH line, from what Android's
/// `PublicKey.getEncoded()` gives (X.509 `SubjectPublicKeyInfo`, P-256).
// UniFFI hands arguments over as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
pub fn ssh_public_key_from_spki(der: Vec<u8>, comment: String) -> Result<String, SshError> {
    let key = ssh::PhoneKey::from_spki_der(&der).map_err(|_| SshError::BadKey)?;
    Ok(key.to_openssh(&comment))
}

/// The `SHA256:…` fingerprint of an OpenSSH public key line.
// UniFFI hands arguments over as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
pub fn ssh_key_fingerprint(public_key: String) -> Result<String, SshError> {
    let key = ssh::PhoneKey::from_openssh(&public_key).map_err(|_| SshError::BadKey)?;
    Ok(key.fingerprint())
}

/// Connects to `request.destination` and opens a shell on a terminal of
/// `cols` × `rows` (`TERM=xterm-256color`). With the phone's `vault`, the
/// password and one-time code saved for a machine on the way answer its
/// prompts the first time, without asking `callbacks`.
#[uniffi::export]
pub async fn ssh_open_shell(
    request: SshConnectRequest,
    callbacks: Arc<dyn SshCallbacks>,
    vault: Option<Arc<PhoneVault>>,
) -> Result<Arc<SshShell>, SshError> {
    let key = request
        .public_key
        .as_deref()
        .map(ssh::PhoneKey::from_openssh)
        .transpose()
        .map_err(|_| SshError::BadKey)?;
    let options = ssh::ConnectOptions {
        default_user: request.default_user,
        key,
        default_keepalive: request
            .keepalive_seconds
            .filter(|s| *s > 0)
            .map(|s| Duration::from_secs(u64::from(s))),
    };
    let size = ssh::PtySize {
        cols: request.cols,
        rows: request.rows,
    };
    let callbacks: Arc<dyn ssh::Callbacks> = Arc::new(Bridge {
        app: callbacks,
        vault,
        filled: Mutex::new(HashSet::new()),
    });
    let shell = on_runtime(async move {
        let connection = Connection::connect(
            &request.hosts_config,
            &request.known_hosts,
            &request.destination,
            options,
            callbacks,
        )
        .await?;
        connection.open_shell(size).await
    })
    .await?;
    Ok(Arc::new(SshShell::new(shell)))
}

/// Something from the shell.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SshShellEvent {
    /// Bytes for the terminal.
    Output { data: Vec<u8> },
    /// The shell ended; every later call says so again.
    Closed {
        exit_status: Option<u32>,
        exit_signal: Option<String>,
        /// The connection went away before the server closed the shell.
        connection_lost: bool,
    },
}

/// What the user does to the shell, in the order they do it, and where to
/// say it went out.
enum Input {
    /// Typed or pasted; wiped once sent (it may be a password for `sudo`).
    Data(Zeroizing<Vec<u8>>, oneshot::Sender<bool>),
    Resize(ssh::PtySize, oneshot::Sender<bool>),
}

/// An open shell. Reading runs on its own; input goes out in the order it
/// is given, through one queue.
#[derive(uniffi::Object)]
pub struct SshShell {
    shell: Arc<ssh::Shell>,
    input: tokio::sync::mpsc::UnboundedSender<Input>,
}

impl SshShell {
    fn new(shell: ssh::Shell) -> Self {
        let shell = Arc::new(shell);
        let (input, mut queue) = tokio::sync::mpsc::unbounded_channel::<Input>();
        let writer = Arc::clone(&shell);
        // Ends when the shell can't take more, or when the object is freed.
        RUNTIME.spawn(async move {
            while let Some(input) = queue.recv().await {
                let (sent, done) = match input {
                    Input::Data(data, done) => (writer.write(&data).await, done),
                    Input::Resize(size, done) => (writer.resize(size).await, done),
                };
                // Whoever waits may have stopped waiting; it went out anyway.
                let _ = done.send(sent.is_ok());
                if sent.is_err() {
                    // What is still queued is dropped: its callers hear so.
                    break;
                }
            }
        });
        Self { shell, input }
    }

    /// Queues `input` and waits until it went out.
    async fn send(
        &self,
        input: impl FnOnce(oneshot::Sender<bool>) -> Input,
    ) -> Result<(), SshError> {
        let closed = || SshError::Disconnected {
            detail: "the shell is closed".to_owned(),
        };
        let (done, sent) = oneshot::channel();
        self.input.send(input(done)).map_err(|_| closed())?;
        match sent.await {
            Ok(true) => Ok(()),
            _ => Err(closed()),
        }
    }
}

impl std::fmt::Debug for SshShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshShell").finish_non_exhaustive()
    }
}

#[uniffi::export]
impl SshShell {
    /// The next thing from the shell. Keep one coroutine asking for as long
    /// as the shell is open, even while the terminal is off screen: while
    /// nobody asks, the whole connection waits, keepalives included.
    pub async fn next_event(&self) -> SshShellEvent {
        let shell = Arc::clone(&self.shell);
        match on_runtime(async move { shell.next_event().await }).await {
            ssh::ShellEvent::Output(data) => SshShellEvent::Output { data },
            ssh::ShellEvent::Closed(closed) => SshShellEvent::Closed {
                exit_status: closed.exit_status,
                exit_signal: closed.exit_signal,
                connection_lost: closed.connection_lost,
            },
        }
    }

    /// Sends what the user typed or pasted, and returns once it went out
    /// (`Disconnected` if it can't). Input goes out in the order of these
    /// calls and of `resize`, whoever makes them; cancelling the wait
    /// doesn't take it back.
    pub async fn write(&self, data: Vec<u8>) -> Result<(), SshError> {
        let data = Zeroizing::new(data);
        self.send(|done| Input::Data(data, done)).await
    }

    /// The terminal's new size, in characters, in order with `write`.
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), SshError> {
        self.send(|done| Input::Resize(ssh::PtySize { cols, rows }, done))
            .await
    }

    /// Asks every machine on the way for an answer now (when the app comes
    /// back to the front, say).
    pub async fn keepalive(&self) -> Result<(), SshError> {
        let shell = Arc::clone(&self.shell);
        Ok(on_runtime(async move { shell.keepalive().await }).await?)
    }

    /// Closes the shell and the connection, jump hosts included. (Not
    /// `close`: Kotlin's `AutoCloseable.close()` frees the object.)
    pub async fn disconnect(&self) {
        let shell = Arc::clone(&self.shell);
        on_runtime(async move { shell.close().await }).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;

    use super::*;

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// Declines every server key, and remembers what it was asked.
    #[derive(Default)]
    struct Declining {
        asked: StdMutex<Vec<SshUnknownHost>>,
    }

    #[async_trait::async_trait]
    impl SshCallbacks for Declining {
        async fn sign(&self, _request: SshSignRequest) -> Result<Vec<u8>, SshCallbackError> {
            Err(SshCallbackError::Cancelled)
        }
        async fn unknown_host(&self, host: SshUnknownHost) -> Result<bool, SshCallbackError> {
            self.asked.lock().unwrap().push(host);
            Ok(false)
        }
        fn host_key_trusted(&self, _line: String) -> Result<(), SshCallbackError> {
            Ok(())
        }
        async fn answer(
            &self,
            _prompt: SshAuthPrompt,
        ) -> Result<Option<Vec<String>>, SshCallbackError> {
            Ok(None)
        }
    }

    struct Server;
    impl russh::server::Handler for Server {
        type Error = russh::Error;
    }

    /// Lets anyone in and echoes what a shell gets.
    #[derive(Default)]
    struct Echo {
        sessions: Vec<russh::ChannelId>,
    }

    // russh's trait is async; these answer at once.
    #[allow(clippy::unused_async_trait_impl)]
    impl russh::server::Handler for Echo {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.sessions.push(channel.id());
            reply.accept().await;
            Ok(())
        }

        #[allow(clippy::too_many_arguments)]
        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _cols: u32,
            _rows: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if self.sessions.contains(&channel) {
                session.data(channel, data.to_vec())?;
            }
            Ok(())
        }
    }

    /// Trusts every server key.
    struct Trusting;

    #[async_trait::async_trait]
    impl SshCallbacks for Trusting {
        async fn sign(&self, _request: SshSignRequest) -> Result<Vec<u8>, SshCallbackError> {
            Err(SshCallbackError::Cancelled)
        }
        async fn unknown_host(&self, _host: SshUnknownHost) -> Result<bool, SshCallbackError> {
            Ok(true)
        }
        fn host_key_trusted(&self, _line: String) -> Result<(), SshCallbackError> {
            Ok(())
        }
        async fn answer(
            &self,
            _prompt: SshAuthPrompt,
        ) -> Result<Option<Vec<String>>, SshCallbackError> {
            Ok(None)
        }
    }

    /// A server on the bridge's runtime; its port.
    fn serve<H>(handler: impl Fn() -> H + Send + 'static) -> u16
    where
        H: russh::server::Handler + Send + 'static,
    {
        let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[6; 32]));
        RUNTIME.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let config = Arc::new(russh::server::Config {
                keys: vec![host_key],
                ..russh::server::Config::default()
            });
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let config = Arc::clone(&config);
                    let handler = handler();
                    tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(config, stream, handler).await
                        {
                            let _ = session.await;
                        }
                    });
                }
            });
            port
        })
    }

    fn request(destination: &str, hosts_config: String) -> SshConnectRequest {
        SshConnectRequest {
            destination: destination.to_owned(),
            hosts_config,
            known_hosts: String::new(),
            default_user: Some("alice".into()),
            public_key: None,
            keepalive_seconds: None,
            cols: 80,
            rows: 24,
        }
    }

    #[test]
    fn routes_and_hosts_that_need_ssh() {
        let config = "Host db\n  HostName 10.0.0.9\n  ProxyJump bastion\n\
                      Host bastion\n  User jump\n  Port 2222\n\
                      Host odd\n  ProxyCommand nc %h %p\n";
        assert_eq!(
            ssh_route(config.into(), "db".into()).unwrap(),
            [
                SshHop {
                    alias: "bastion".into(),
                    host: "bastion".into(),
                    port: 2222,
                    user: Some("jump".into()),
                },
                SshHop {
                    alias: "db".into(),
                    host: "10.0.0.9".into(),
                    port: 22,
                    user: None,
                },
            ]
        );
        match ssh_route(config.into(), "odd".into()) {
            Err(SshError::NotAvailable {
                alias,
                reason: SshNotAvailable::RunsProgram { directive, value },
            }) => {
                assert_eq!(alias, "odd");
                assert_eq!(directive, "ProxyCommand");
                assert_eq!(value, "nc %h %p");
            }
            other => panic!("{other:?}"),
        }
        // Opening a shell refuses it the same way, before any network.
        let error = block_on(ssh_open_shell(
            request("odd", config.into()),
            Arc::new(Declining::default()),
            None,
        ))
        .unwrap_err();
        assert!(matches!(error, SshError::NotAvailable { .. }), "{error:?}");
    }

    #[test]
    fn keystore_keys_become_openssh_lines() {
        use p256::pkcs8::EncodePublicKey;
        let key = p256::ecdsa::SigningKey::from_bytes(&[9; 32].into()).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let line = ssh_public_key_from_spki(der.as_bytes().to_vec(), "phone".into()).unwrap();
        assert!(line.starts_with("ecdsa-sha2-nistp256 "));
        assert!(line.ends_with(" phone"));
        assert!(ssh_key_fingerprint(line).unwrap().starts_with("SHA256:"));
        assert!(matches!(
            ssh_public_key_from_spki(vec![1, 2, 3], String::new()),
            Err(SshError::BadKey)
        ));
        assert!(matches!(
            ssh_key_fingerprint("ssh-ed25519 AAAA".into()),
            Err(SshError::BadKey)
        ));
    }

    #[test]
    fn input_goes_out_in_the_order_given() {
        let port = serve(Echo::default);
        let config = format!("Host echo\n  HostName 127.0.0.1\n  Port {port}\n");
        let shell = block_on(ssh_open_shell(
            request("echo", config),
            Arc::new(Trusting),
            None,
        ))
        .unwrap();
        // Several callers at once: the order the calls were made in holds.
        let mut expected = Vec::new();
        block_on(async {
            for i in 0..50u8 {
                let (a, b) = (b'a' + i % 26, b'A' + i % 26);
                let (first, size, second) = tokio::join!(
                    shell.write(vec![a]),
                    shell.resize(80 + u32::from(i), 24),
                    shell.write(vec![b]),
                );
                first.unwrap();
                size.unwrap();
                second.unwrap();
                expected.extend([a, b]);
            }
        });
        let mut echoed = Vec::new();
        block_on(async {
            while echoed.len() < expected.len() {
                match shell.next_event().await {
                    SshShellEvent::Output { data } => echoed.extend(data),
                    SshShellEvent::Closed { .. } => panic!("closed early"),
                }
            }
        });
        assert_eq!(echoed, expected);
        block_on(shell.disconnect());
        assert!(matches!(
            block_on(shell.next_event()),
            SshShellEvent::Closed { .. }
        ));
        // Input after the end says so.
        assert!(matches!(
            block_on(shell.write(b"late".to_vec())),
            Err(SshError::Disconnected { .. })
        ));
    }

    #[test]
    fn callback_exceptions_cancel_or_fail() {
        let cancelled = uniffi::UnexpectedUniFFICallbackError::new(
            "kotlinx.coroutines.JobCancellationException: Job was cancelled",
        );
        assert!(matches!(
            SshCallbackError::from(cancelled),
            SshCallbackError::Cancelled
        ));
        let other = uniffi::UnexpectedUniFFICallbackError::new("java.io.IOException: disk full");
        assert!(matches!(
            SshCallbackError::from(other),
            SshCallbackError::Failed { detail } if detail.contains("disk full")
        ));
        assert_eq!(
            ssh::CallbackError::from(SshCallbackError::Cancelled),
            ssh::CallbackError::Cancelled
        );
    }

    #[test]
    fn questions_reach_the_app() {
        let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&[5; 32]));
        let fingerprint = sshkm_ssh::host_keys::fingerprint(host_key.public_key());
        let port = RUNTIME.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let config = Arc::new(russh::server::Config {
                keys: vec![host_key],
                ..russh::server::Config::default()
            });
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let config = Arc::clone(&config);
                    tokio::spawn(async move {
                        if let Ok(session) = russh::server::run_stream(config, stream, Server).await
                        {
                            let _ = session.await;
                        }
                    });
                }
            });
            port
        });
        let app = Arc::new(Declining::default());
        let config = format!("Host web\n  HostName 127.0.0.1\n  Port {port}\n");
        let error =
            block_on(ssh_open_shell(request("web", config), app.clone(), None)).unwrap_err();
        assert!(
            matches!(&error, SshError::UnknownHostDeclined { alias } if alias == "web"),
            "{error:?}"
        );
        let asked = app.asked.lock().unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].fingerprint, fingerprint);
        assert_eq!(asked[0].port, port);
        assert_eq!(asked[0].key_type, "ssh-ed25519");
    }

    /// A phone whose vault has a login for the server `box`, unlocked.
    fn phone_with_login(password: &str, otp: Option<&str>) -> (tempfile::TempDir, Arc<PhoneVault>) {
        use sshkm_core::SecretString;
        use sshkm_core::vault::{EntryInput, EntryKind, Vault, VaultPaths};
        let dir = tempfile::TempDir::new().unwrap();
        let computer = dir.path().join("computer");
        std::fs::create_dir(&computer).unwrap();
        let paths = VaultPaths::new(computer.join("vault.kdbx"));
        let (mut vault, _) = Vault::create(&paths, &SecretString::from("computer")).unwrap();
        vault
            .add_entry(&EntryInput {
                title: "Box".into(),
                username: "deploy".into(),
                password: Some(SecretString::from(password)),
                otp: otp.map(SecretString::from),
                kind: EntryKind::Host,
                host: Some("box".into()),
                ..EntryInput::default()
            })
            .unwrap();
        vault.save(&computer.join("backups")).unwrap();
        let phone = PhoneVault::new(dir.path().join("phone").to_string_lossy().into_owned());
        phone
            .receive(vault.saved_bytes().unwrap().to_vec(), vault.share_secret())
            .unwrap();
        phone.set_master_password("phone".into()).unwrap();
        (dir, phone)
    }

    /// Trusts the server and answers prompts with `answer`, remembering them.
    #[derive(Default)]
    struct Answering {
        answer: Option<String>,
        asked: StdMutex<Vec<SshAuthPrompt>>,
    }

    #[async_trait::async_trait]
    impl SshCallbacks for Answering {
        async fn sign(&self, _request: SshSignRequest) -> Result<Vec<u8>, SshCallbackError> {
            Err(SshCallbackError::Cancelled)
        }
        async fn unknown_host(&self, _host: SshUnknownHost) -> Result<bool, SshCallbackError> {
            Ok(true)
        }
        fn host_key_trusted(&self, _line: String) -> Result<(), SshCallbackError> {
            Ok(())
        }
        async fn answer(
            &self,
            prompt: SshAuthPrompt,
        ) -> Result<Option<Vec<String>>, SshCallbackError> {
            let answers = vec![self.answer.clone().unwrap_or_default(); prompt.prompts.len()];
            self.asked.lock().unwrap().push(prompt);
            Ok(self.answer.as_ref().map(|_| answers))
        }
    }

    fn password_server(password: &str) -> crate::test_server::TestSshServer {
        let server =
            crate::test_server::TestSshServer::start(crate::test_server::TestServerOptions {
                host_key_seed: 7,
                password: Some(password.into()),
                code: None,
                public_key: None,
                any_key: false,
                port: 0,
            })
            .unwrap();
        Arc::try_unwrap(server).unwrap()
    }

    fn to_box(port: u16) -> SshConnectRequest {
        request(
            "box",
            format!("Host box\n  HostName 127.0.0.1\n  Port {port}\n  User deploy\n"),
        )
    }

    #[test]
    fn the_vault_answers_a_servers_password_and_the_app_never_sees_it() {
        let (_dir, phone) = phone_with_login("hunter2", None);
        let server = password_server("hunter2");
        let app = Arc::new(Answering::default());
        let shell = block_on(ssh_open_shell(
            to_box(server.port()),
            app.clone(),
            Some(Arc::clone(&phone)),
        ))
        .unwrap();
        assert_eq!(app.asked.lock().unwrap().len(), 0);
        block_on(shell.disconnect());
    }

    #[test]
    fn a_refused_saved_password_is_asked_of_the_user_once() {
        let (_dir, phone) = phone_with_login("an old password", None);
        let server = password_server("hunter2");
        let app = Arc::new(Answering {
            answer: Some("hunter2".into()),
            ..Answering::default()
        });
        let shell = block_on(ssh_open_shell(
            to_box(server.port()),
            app.clone(),
            Some(Arc::clone(&phone)),
        ))
        .unwrap();
        let asked = app.asked.lock().unwrap();
        assert_eq!(asked.len(), 1, "{asked:?}");
        assert_eq!(asked[0].attempt, 2);
        assert!(asked[0].saved_refused);
        assert_eq!(asked[0].prompts[0].kind, SshPromptKind::Password);
        drop(asked);
        block_on(shell.disconnect());
    }

    #[test]
    fn a_locked_vault_or_none_leaves_it_to_the_user() {
        let (_dir, phone) = phone_with_login("hunter2", None);
        phone.lock();
        let server = password_server("hunter2");
        for vault in [Some(Arc::clone(&phone)), None] {
            let app = Arc::new(Answering {
                answer: Some("hunter2".into()),
                ..Answering::default()
            });
            let shell =
                block_on(ssh_open_shell(to_box(server.port()), app.clone(), vault)).unwrap();
            let asked = app.asked.lock().unwrap();
            assert_eq!(asked.len(), 1);
            assert_eq!(asked[0].attempt, 1);
            assert!(!asked[0].saved_refused);
            drop(asked);
            block_on(shell.disconnect());
        }
    }

    #[test]
    fn the_vault_answers_a_password_and_a_code_in_one_round() {
        const SECRET: &str = "JBSWY3DPEHPK3PXP";
        let (_dir, phone) = phone_with_login("hunter2", Some(SECRET));
        let login = phone.server_login("box").unwrap().unwrap();
        assert_eq!(login.username, "deploy");
        assert!(login.has_password && login.has_otp);
        assert_eq!(phone.server_login("elsewhere").unwrap(), None);

        let bridge = Bridge {
            app: Arc::new(Declining::default()),
            vault: Some(Arc::clone(&phone)),
            filled: Mutex::new(HashSet::new()),
        };
        let prompt = |attempt, kinds: &[ssh::ServerPrompt]| ssh::AuthPrompt {
            alias: "box".into(),
            host: "127.0.0.1".into(),
            port: 22,
            user: "deploy".into(),
            method: ssh::AuthMethod::KeyboardInteractive,
            name: String::new(),
            instructions: String::new(),
            prompts: kinds
                .iter()
                .map(|kind| ssh::PromptItem {
                    text: "?".into(),
                    echo: false,
                    kind: *kind,
                })
                .collect(),
            attempt,
        };
        let both = [ssh::ServerPrompt::Password, ssh::ServerPrompt::OneTimeCode];
        let answers = block_on(bridge.answers_from_vault(&prompt(1, &both))).unwrap();
        let code = phone.otp_code(&login.id).unwrap().code;
        assert_eq!(answers[0].as_str(), "hunter2");
        assert_eq!(answers[1].as_str(), code);
        // Not again, and not a question it has no answer for.
        assert!(block_on(bridge.answers_from_vault(&prompt(2, &both))).is_none());
        assert!(bridge.saved_refused(&prompt(2, &both)));
        let other = [ssh::ServerPrompt::Password, ssh::ServerPrompt::Other];
        assert!(block_on(bridge.answers_from_vault(&prompt(1, &other))).is_none());
    }

    /// Signs with a P-256 key the way Keystore does (DER), and trusts the
    /// server.
    struct Signing(p256::ecdsa::SigningKey);

    #[async_trait::async_trait]
    impl SshCallbacks for Signing {
        async fn sign(&self, request: SshSignRequest) -> Result<Vec<u8>, SshCallbackError> {
            use p256::ecdsa::signature::Signer as _;
            let signature: p256::ecdsa::Signature = self.0.sign(&request.data);
            Ok(signature.to_der().as_bytes().to_vec())
        }
        async fn unknown_host(&self, _host: SshUnknownHost) -> Result<bool, SshCallbackError> {
            Ok(true)
        }
        fn host_key_trusted(&self, _line: String) -> Result<(), SshCallbackError> {
            Ok(())
        }
        async fn answer(
            &self,
            _prompt: SshAuthPrompt,
        ) -> Result<Option<Vec<String>>, SshCallbackError> {
            Ok(None)
        }
    }

    #[test]
    fn the_test_server_takes_the_phones_key_and_runs_a_shell() {
        use p256::pkcs8::EncodePublicKey;
        let key = p256::ecdsa::SigningKey::from_bytes(&[3; 32].into()).unwrap();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let public_key = ssh_public_key_from_spki(der.as_bytes().to_vec(), "phone".into()).unwrap();
        let server =
            crate::test_server::TestSshServer::start(crate::test_server::TestServerOptions {
                host_key_seed: 1,
                password: None,
                code: None,
                public_key: Some(public_key.clone()),
                any_key: false,
                port: 0,
            })
            .unwrap();
        assert!(server.fingerprint().starts_with("SHA256:"));
        let mut request = to_box(server.port());
        request.public_key = Some(public_key);
        let shell = block_on(ssh_open_shell(request, Arc::new(Signing(key)), None)).unwrap();
        let read_until = |needle: &str| {
            let mut seen = Vec::new();
            block_on(async {
                while !String::from_utf8_lossy(&seen).contains(needle) {
                    match shell.next_event().await {
                        SshShellEvent::Output { data } => seen.extend(data),
                        closed @ SshShellEvent::Closed { .. } => return Some(closed),
                    }
                }
                None
            })
        };
        assert_eq!(read_until("$ "), None);
        block_on(shell.resize(100, 30)).unwrap();
        block_on(shell.write(b"size\r".to_vec())).unwrap();
        assert_eq!(read_until("100x30"), None);
        assert!(server.received().ends_with(b"size\r"));
        block_on(shell.write(b"exit\r".to_vec())).unwrap();
        assert!(matches!(
            read_until("never"),
            Some(SshShellEvent::Closed {
                exit_status: Some(0),
                connection_lost: false,
                ..
            })
        ));
        server.stop();
    }

    #[test]
    fn servers_are_the_names_of_host_lines_with_the_way_to_them() {
        let config = "Host db\n  HostName 10.0.0.9\n  ProxyJump bastion\n\
                      Host bastion bastion-2\n  User jump\n\
                      Host *.example.com !skip\n  User x\n\
                      Host odd\n  ProxyCommand nc %h %p\n\
                      Host loop\n  ProxyJump loop\n\
                      Match host db\n  User y\n\
                      Host db\n  User twice\n";
        let servers = ssh_servers(config.into());
        let names: Vec<&str> = servers.iter().map(|s| s.alias.as_str()).collect();
        assert_eq!(names, ["db", "bastion", "bastion-2", "odd", "loop"]);
        match &servers[0].state {
            SshServerState::Available { hops } => {
                assert_eq!(hops.len(), 2);
                assert_eq!(hops[0].alias, "bastion");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            &servers[3].state,
            SshServerState::NotAvailable { alias, reason: SshNotAvailable::RunsProgram { .. } } if alias == "odd"
        ));
        assert!(
            matches!(&servers[4].state, SshServerState::BadSettings { .. }),
            "{:?}",
            servers[4]
        );
    }

    /// Made-up keys, with what `ssh-keygen -l` prints for them.
    const KEY_A: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIDi24EZewkGlmqCkJqFRL1b8BYAZq1KNDvlghPAv7z2n";
    const PRINT_A: &str = "SHA256:BESLpmCd4TekDrqRwwseheKocbOmETwlT85m/GxbXwQ";
    const KEY_B: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIMmwLn+iA+tZ+42SwyYAyJGZ51y5ZqhOFNVgacsBbq0X";
    const PRINT_B: &str = "SHA256:AfSBs6LcyWiSru40e/p7hnRmQddEzd2DffDwna3So0I";
    const KEY_C: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIHcvVXaVe+8tdHD3VEssHGskqf/YshRUB8/xyE5hUi2h";
    const PRINT_C: &str = "SHA256:oMDxslh3+71iMTuWyz2cpcHwuwK/oFXSEq1YuiVmWMM";
    const KEY_D: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAc/1IAlxnZ+Vj/zCXkGnVzmGi1omXD9/0wdL+sNtAIw";
    const PRINT_D: &str = "SHA256:LGHgnaPHx5IWLTrM/2mBBVuctei4AUI/pkY8SDcKMwM";
    /// `web.example.com`, hashed by `ssh-keygen -H`.
    const HASHED_WEB: &str = "|1|3qN5V1dVqg+BH25jKL9zh1E8Lk0=|yBywic2U7aszYOBB7qOesDNWHUY=";

    fn server_key(key_type: &str, fingerprint: &str, mark: SshKeyMark) -> SshServerKey {
        SshServerKey {
            key_type: key_type.into(),
            fingerprint: fingerprint.into(),
            mark,
        }
    }

    #[test]
    fn server_keys_are_the_ones_known_hosts_has_for_the_name_and_port() {
        let known = format!(
            "# trusted on a computer\n\
             web.example.com,10.0.0.1 ssh-ed25519 {KEY_A}\n\
             @revoked web.example.com ssh-ed25519 {KEY_B}\n\
             @cert-authority *.example.com ssh-ed25519 {KEY_D}\n\
             web.example.com ssh-ed25519 {KEY_A} same key again\n\
             {HASHED_WEB} ssh-ed25519 {KEY_C}\n\
             [web.example.com]:2222 ssh-ed25519 {KEY_B}\n\
             other.example.com ssh-ed25519 {KEY_C}\n\
             not a line of known_hosts\n"
        );
        // Names are matched whatever their case, hashed lines too, each key
        // once, in file order.
        assert_eq!(
            ssh_server_keys(known.clone(), "Web.Example.com".into(), 22),
            vec![
                server_key("ssh-ed25519", PRINT_A, SshKeyMark::Trusted),
                server_key("ssh-ed25519", PRINT_B, SshKeyMark::Revoked),
                server_key("ssh-ed25519", PRINT_D, SshKeyMark::CertAuthority),
                server_key("ssh-ed25519", PRINT_C, SshKeyMark::Trusted),
            ]
        );
        // A key revoked for the host is listed as revoked only, though a
        // plain line trusts it too: the terminal refuses it.
        let both = format!(
            "web.example.com ssh-ed25519 {KEY_B}\n\
             web.example.com ssh-ed25519 {KEY_A}\n\
             @revoked web.example.com ssh-ed25519 {KEY_B}\n\
             @revoked other.example.com ssh-ed25519 {KEY_A}\n"
        );
        assert_eq!(
            ssh_server_keys(both, "web.example.com".into(), 22),
            vec![
                server_key("ssh-ed25519", PRINT_A, SshKeyMark::Trusted),
                server_key("ssh-ed25519", PRINT_B, SshKeyMark::Revoked),
            ]
        );
        // On another port, `[host]:port` is looked up.
        assert_eq!(
            ssh_server_keys(known.clone(), "web.example.com".into(), 2222),
            vec![server_key("ssh-ed25519", PRINT_B, SshKeyMark::Trusted)]
        );
        assert_eq!(
            ssh_server_keys(known.clone(), "10.0.0.1".into(), 22),
            vec![server_key("ssh-ed25519", PRINT_A, SshKeyMark::Trusted)]
        );
        assert_eq!(ssh_server_keys(known, "db.example.org".into(), 22), []);
        assert_eq!(
            ssh_server_keys(String::new(), "web.example.com".into(), 22),
            []
        );
    }
}
