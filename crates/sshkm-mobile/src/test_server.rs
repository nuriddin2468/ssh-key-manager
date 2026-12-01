//! An SSH server inside the app, for its own tests on a device: the
//! terminal's unknown-host question, signing in with the phone's key, a
//! password or a one-time code, and a shell, end to end without a network.
//!
//! Only the `test-server` feature builds this, and only the app's debug
//! variant turns it on: release builds have neither the server nor its
//! Kotlin binding. It listens on 127.0.0.1 only, on a port the system
//! picks, until stopped.
//!
//! The shell echoes what it gets, line by line, after a `$ ` prompt. A
//! line `size` answers with the terminal's size (`80x24`), `exit` ends the
//! shell with status 0.

use std::sync::{Arc, Mutex, PoisonError};

use russh::keys::PrivateKey;
use russh::keys::ssh_key::PublicKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{self, Auth, Msg, Response, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};

use crate::ssh::{RUNTIME, SshError};

/// What the test server lets in.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TestServerOptions {
    /// Seeds the server's Ed25519 host key: another seed is another key
    /// (a server whose key changed).
    pub host_key_seed: u8,
    /// The password it takes, for any user; `None`: no password.
    #[uniffi(default = None)]
    pub password: Option<String>,
    /// After the password, a one-time code it asks for with
    /// keyboard-interactive; `None`: the password is enough.
    #[uniffi(default = None)]
    pub code: Option<String>,
    /// The key it takes (an OpenSSH line, the phone's key); `None`: none.
    #[uniffi(default = None)]
    pub public_key: Option<String>,
    /// Takes any key the client proves it holds, for a debug build's demo
    /// before the phone's key exists.
    #[uniffi(default = false)]
    pub any_key: bool,
    /// The port to listen on; 0: one the system picks.
    #[uniffi(default = 0)]
    pub port: u16,
}

/// A running test server.
#[derive(uniffi::Object)]
pub struct TestSshServer {
    port: u16,
    fingerprint: String,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    received: Arc<Mutex<Vec<u8>>>,
}

/// The newest bytes the shells received that [`TestSshServer::received`] keeps.
const KEPT: usize = 64 * 1024;

impl std::fmt::Debug for TestSshServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestSshServer")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl TestSshServer {
    /// Starts a server on 127.0.0.1, on `options.port` or one the system
    /// picks.
    #[uniffi::constructor]
    pub fn start(options: TestServerOptions) -> Result<Arc<Self>, SshError> {
        let failed = |detail: String| SshError::App { detail };
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[options.host_key_seed; 32]));
        let fingerprint = sshkm_ssh::host_keys::fingerprint(key.public_key());
        let public_key = options
            .public_key
            .as_deref()
            .map(PublicKey::from_openssh)
            .transpose()
            .map_err(|e| failed(e.to_string()))?;
        let rules = Arc::new(Rules {
            password: options.password,
            code: options.code,
            public_key,
            any_key: options.any_key,
        });
        let listener = RUNTIME
            .block_on(tokio::net::TcpListener::bind(("127.0.0.1", options.port)))
            .map_err(|e| failed(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| failed(e.to_string()))?
            .port();
        let config = Arc::new(server::Config {
            keys: vec![key],
            ..server::Config::default()
        });
        let received = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&received);
        let task = RUNTIME.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let handler = Handler {
                    rules: Arc::clone(&rules),
                    password_done: false,
                    shells: Vec::new(),
                    received: Arc::clone(&kept),
                };
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, stream, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Ok(Arc::new(Self {
            port,
            fingerprint,
            task: Mutex::new(Some(task)),
            received,
        }))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Its host key's `SHA256:…` fingerprint.
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// What the shells received, every byte as sent (the newest 64 KiB), for
    /// a test to check what a key sent.
    pub fn received(&self) -> Vec<u8> {
        self.received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Stops listening. Shells already open stay until their client goes.
    pub fn stop(&self) {
        if let Some(task) = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

impl Drop for TestSshServer {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Rules {
    password: Option<String>,
    code: Option<String>,
    public_key: Option<PublicKey>,
    any_key: bool,
}

/// One open shell: its channel, the line typed so far, the terminal's size.
struct Shell {
    channel: ChannelId,
    line: Vec<u8>,
    size: (u32, u32),
}

struct Handler {
    rules: Arc<Rules>,
    password_done: bool,
    shells: Vec<Shell>,
    received: Arc<Mutex<Vec<u8>>>,
}

impl Handler {
    fn shell(&mut self, channel: ChannelId) -> Option<&mut Shell> {
        self.shells
            .iter_mut()
            .find(|shell| shell.channel == channel)
    }

    /// Whether `key` is the one it takes, whatever its comment.
    fn takes(&self, key: &PublicKey) -> bool {
        self.rules.any_key
            || self
                .rules
                .public_key
                .as_ref()
                .is_some_and(|taken| taken.key_data() == key.key_data())
    }

    /// Lets the client try `methods` again, as OpenSSH does.
    fn again(methods: &[MethodKind]) -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(methods)),
            partial_success: false,
        }
    }

    fn methods(&self) -> Vec<MethodKind> {
        let mut methods = Vec::new();
        if self.rules.public_key.is_some() || self.rules.any_key {
            methods.push(MethodKind::PublicKey);
        }
        if self.rules.password.is_some() {
            methods.push(MethodKind::Password);
        }
        methods
    }
}

// russh's trait is async; most of these answer at once.
#[allow(clippy::unused_async_trait_impl)]
impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.takes(offer.public_key) {
            Auth::Accept
        } else {
            Self::again(&self.methods())
        })
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.takes(key.public_key) {
            Auth::Accept
        } else {
            Self::again(&self.methods())
        })
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.rules.password.as_deref() != Some(password) {
            return Ok(Self::again(&self.methods()));
        }
        if self.rules.code.is_some() {
            self.password_done = true;
            return Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::KeyboardInteractive][..])),
                partial_success: true,
            });
        }
        Ok(Auth::Accept)
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(code) = self.rules.code.as_deref().filter(|_| self.password_done) else {
            return Ok(Self::again(&self.methods()));
        };
        let Some(response) = response else {
            return Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Verification code: ".into(), false)].into(),
            });
        };
        let answers: Vec<String> = response
            .map(|answer| String::from_utf8_lossy(&answer).into_owned())
            .collect();
        Ok(if answers == [code] {
            Auth::Accept
        } else {
            Self::again(&[MethodKind::KeyboardInteractive])
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shells.push(Shell {
            channel: channel.id(),
            line: Vec::new(),
            size: (80, 24),
        });
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        cols: u32,
        rows: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(shell) = self.shell(channel) {
            shell.size = (cols, rows);
        }
        session.channel_success(channel)
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(shell) = self.shell(channel) {
            shell.size = (cols, rows);
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"Welcome to the sshkm test server\r\n$ ".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shell(channel).is_none() {
            return Ok(());
        }
        {
            let mut received = self.received.lock().unwrap_or_else(PoisonError::into_inner);
            received.extend_from_slice(data);
            let over = received.len().saturating_sub(KEPT);
            received.drain(..over);
        }
        let Some(shell) = self.shell(channel) else {
            return Ok(());
        };
        let mut echo = Vec::new();
        let mut exit = false;
        for &byte in data {
            match byte {
                b'\r' | b'\n' => {
                    let line = String::from_utf8_lossy(&shell.line).into_owned();
                    shell.line.clear();
                    echo.extend_from_slice(b"\r\n");
                    match line.trim() {
                        "size" => {
                            echo.extend_from_slice(
                                format!("{}x{}\r\n", shell.size.0, shell.size.1).as_bytes(),
                            );
                        }
                        "exit" => {
                            exit = true;
                            break;
                        }
                        _ => {}
                    }
                    echo.extend_from_slice(b"$ ");
                }
                // Backspace as DEL, as the client asks for.
                0x7f => {
                    if shell.line.pop().is_some() {
                        echo.extend_from_slice(b"\x08 \x08");
                    }
                }
                byte => {
                    shell.line.push(byte);
                    echo.push(byte);
                }
            }
        }
        session.data(channel, echo)?;
        if exit {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}
