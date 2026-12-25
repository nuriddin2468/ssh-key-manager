//! Becoming one of the user's devices by a computer's QR code.
//!
//! The app hands over the code's text and the phone's own networks
//! ([`read_code`]); the core reads it strictly ([`Invite::parse`]) and the
//! phone connects to nothing but its addresses on the phone's own local
//! network ([`Invite::reachable`]): a computer may list one the phone can't
//! reach (a VPN's), which it never tries. The computer starts the
//! handshake over the phone's connection, with the code's key mixed in, and
//! the phone checks the computer's device key is the one the code names.
//! Then the computer adds the phone as it adds a computer: the six digits
//! on both screens, its user's Touch ID or master password, and the vault.
//!
//! A computer without a vault shows a code of the other kind (a join code,
//! [`CodeKind::Join`]): the phone gives it the vault ([`PhoneDevice::give`]).
//! The phone starts that handshake, with a prologue and a key of its own,
//! and checks the computer's key before it sends its own; then the six
//! digits, this user's fingerprint or master password (checked here), and
//! the vault file and its secret, which never leave Rust otherwise.

use std::io::ErrorKind;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use sshkm_core::Error;
use sshkm_core::p2p::conversation::{IO_TIMEOUT, PairingPhase, Purpose, conversation};
use sshkm_core::p2p::deadline::Deadline;
use sshkm_core::p2p::invite::{Invite, InviteKind};
use sshkm_core::p2p::net::same_network;
use sshkm_core::p2p::{Session, accept_invited, connect_joining};

use super::side::PhoneSide;
use super::{ConversationUi, Failure, PairingEnd, PhoneDevice};
use crate::CoreError;

/// How long the phone tries each address of a code.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// How long the handshake has, however slowly its bytes come.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// One of the phone's own networks: an address it has and the length of
/// its network's prefix, as the system gives them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LocalNetwork {
    pub address: String,
    pub prefix: u8,
}

/// What a computer's code is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CodeKind {
    /// "Add a phone": the computer, with the vault, adds this phone.
    Add,
    /// "Get it from my phone": the computer, without a vault, gets it from
    /// this phone.
    Join,
}

/// A computer's QR code the phone read and checked.
#[derive(Debug, uniffi::Object)]
pub struct ScannedCode {
    invite: Invite,
    /// The phone's networks, to try the computer's address in one of them
    /// first.
    networks: Vec<(IpAddr, u8)>,
    /// The code's addresses on the phone's local network: the only ones it
    /// connects to.
    pub(super) reachable: Vec<std::net::SocketAddr>,
}

#[uniffi::export]
impl ScannedCode {
    /// What the code is for: the app checks it is the kind its flow takes.
    pub fn kind(&self) -> CodeKind {
        match self.invite.kind() {
            InviteKind::Add => CodeKind::Add,
            InviteKind::Join => CodeKind::Join,
        }
    }

    /// The device key of the code's computer (standard base64): the one
    /// this phone checks it talks to, and knows it by afterwards.
    pub fn key(&self) -> String {
        self.invite.key().to_string()
    }
}

/// Reads a QR code's text, if it is a computer's code (either kind) naming
/// only addresses on the phone's local network (`networks`). One of a newer
/// version fails with `Unsupported` (the app needs updating), anything else
/// with `InvalidInput`.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "UniFFI passes a list by value"
)]
pub fn read_code(text: &str, networks: Vec<LocalNetwork>) -> Result<Arc<ScannedCode>, CoreError> {
    let networks: Vec<(IpAddr, u8)> = networks
        .iter()
        .filter_map(|network| Some((network.address.parse().ok()?, network.prefix)))
        .collect();
    let invite = Invite::parse(text.trim_end())?;
    let reachable = invite.reachable(&networks);
    if reachable.is_empty() {
        return Err(CoreError::Failed {
            code: sshkm_core::ErrorCode::InvalidInput,
            detail: "none of the code's addresses is on this network".into(),
        });
    }
    Ok(Arc::new(ScannedCode {
        invite,
        networks,
        reachable,
    }))
}

#[uniffi::export]
impl PhoneDevice {
    /// Becomes one of the user's devices with the computer that showed
    /// `code`, the user answering through `ui`. Blocks until it ends: run it
    /// off the main thread.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes objects as Arc"
    )]
    pub fn pair(&self, code: Arc<ScannedCode>, ui: Arc<dyn ConversationUi>) -> PairingEnd {
        // A new computer's code is for giving it the vault, never this.
        if code.kind() != CodeKind::Add {
            return PairingEnd::Failed {
                reason: Failure::JoinCode,
            };
        }
        let Some(_turn) = self.turn() else {
            return PairingEnd::Failed {
                reason: Failure::Busy,
            };
        };
        ui.show(None, super::Step::Connecting);
        let end = match connect(&code, || self.is_cancelled()) {
            Ok(stream) => {
                self.hold(&stream);
                match handshake(stream, &self.identity, &code.invite) {
                    Ok(session) => self.added(session, ui.as_ref()),
                    Err(reason) => PairingEnd::Failed { reason },
                }
            }
            Err(reason) => PairingEnd::Failed { reason },
        };
        self.settle(end)
    }

    /// Gives this phone's vault to the computer without one that showed
    /// `code` (a join code), the user answering through `ui`: the code
    /// compare, then the fingerprint or the master password, checked here.
    /// The computer becomes one of the user's devices: `Added` names it.
    /// Blocks until it ends: run it off the main thread.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes objects as Arc"
    )]
    pub fn give(&self, code: Arc<ScannedCode>, ui: Arc<dyn ConversationUi>) -> PairingEnd {
        // A computer's "Add a phone" code adds this phone, never this.
        if code.kind() != CodeKind::Join {
            return PairingEnd::Failed {
                reason: Failure::AddCode,
            };
        }
        let Some(_turn) = self.turn() else {
            return PairingEnd::Failed {
                reason: Failure::Busy,
            };
        };
        // Only one of the user's devices gives the vault, with it open.
        if !self.keyed() {
            return PairingEnd::Failed {
                reason: self.unkeyed(),
            };
        }
        // Its recovery key goes with it.
        if self.vault.is_recovery_key_unsaved().unwrap_or(true) {
            return PairingEnd::Failed {
                reason: Failure::RecoveryKeyUnsaved,
            };
        }
        ui.show(None, super::Step::Connecting);
        let end = match connect(&code, || self.is_cancelled()) {
            Ok(stream) => {
                self.hold(&stream);
                match handshake_joining(stream, &self.identity, &code.invite) {
                    Ok(session) => self.given(session, ui.as_ref()),
                    Err(reason) => PairingEnd::Failed { reason },
                }
            }
            Err(reason) => PairingEnd::Failed { reason },
        };
        self.settle(end)
    }
}

impl PhoneDevice {
    /// The rest of giving the vault, on an open session: the core's
    /// add-device conversation, from the side that connected.
    pub(super) fn given(
        &self,
        mut session: Session<impl sshkm_core::p2p::connection::Connection>,
        ui: &dyn ConversationUi,
    ) -> PairingEnd {
        let side = PhoneSide::giving(self, ui);
        let end = conversation(&mut session, &side, Some(Purpose::AddDevice));
        let computer = side.peer().unwrap_or_default();
        match end {
            PairingPhase::Added { .. } => PairingEnd::Added { computer },
            PairingPhase::Failed { reason } => PairingEnd::Failed {
                reason: reason.into(),
            },
            _ => PairingEnd::Failed {
                reason: Failure::Broken,
            },
        }
    }

    /// How it ended, for the user: whatever failed after they cancelled,
    /// failed because they did.
    pub(super) fn settle(&self, end: PairingEnd) -> PairingEnd {
        match end {
            PairingEnd::Failed { .. } if self.is_cancelled() => PairingEnd::Failed {
                reason: Failure::Cancelled,
            },
            end => end,
        }
    }

    /// The rest, on a session with the computer that showed the code.
    pub(super) fn added(
        &self,
        mut session: Session<impl sshkm_core::p2p::connection::Connection>,
        ui: &dyn ConversationUi,
    ) -> PairingEnd {
        let side = PhoneSide::adding(self, ui);
        let end = conversation(&mut session, &side, None);
        let computer = side.peer().unwrap_or_default();
        match end {
            PairingPhase::SetMaster => PairingEnd::Received { computer },
            PairingPhase::Added { .. } => PairingEnd::Added { computer },
            PairingPhase::Failed { reason } => PairingEnd::Failed {
                reason: reason.into(),
            },
            _ => PairingEnd::Failed {
                reason: Failure::Broken,
            },
        }
    }
}

/// Connects to the code's computer: an address in one of the phone's
/// networks first. Every address refusing or closing means the code was
/// used or closed; none answering, that the computer isn't reached.
fn connect(code: &ScannedCode, cancelled: impl Fn() -> bool) -> Result<TcpStream, Failure> {
    let mut addresses = code.reachable.clone();
    addresses.sort_by_key(|address| {
        !code
            .networks
            .iter()
            .any(|(net, prefix)| same_network(address.ip(), *net, *prefix))
    });
    let mut refused = 0;
    for address in &addresses {
        if cancelled() {
            return Err(Failure::Cancelled);
        }
        match TcpStream::connect_timeout(address, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) if closed(error.kind()) => refused += 1,
            Err(_) => {}
        }
    }
    Err(if refused == addresses.len() {
        Failure::CodeClosed
    } else {
        Failure::NotReached
    })
}

/// The other side refused or closed the connection.
pub(super) fn closed(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}

/// The handshake with the code's key, the computer starting it; the
/// computer must prove it holds the device key the code names.
fn handshake(
    stream: TcpStream,
    identity: &sshkm_core::p2p::Identity,
    invite: &Invite,
) -> Result<Session<TcpStream>, Failure> {
    let _ = stream.set_nodelay(true);
    let stream = Deadline::new(stream, HANDSHAKE_TIMEOUT);
    let session = accept_invited(stream, identity, &invite.session_key(), invite.key())
        .map_err(handshake_failure)?;
    let session = session.map_stream(Deadline::into_inner);
    let _ = session.stream().set_read_timeout(Some(IO_TIMEOUT));
    let _ = session.stream().set_write_timeout(Some(IO_TIMEOUT));
    Ok(session)
}

/// The handshake of a join code, this phone starting it: the computer must
/// prove it holds the device key the code names before this phone sends its
/// own.
fn handshake_joining(
    stream: TcpStream,
    identity: &sshkm_core::p2p::Identity,
    invite: &Invite,
) -> Result<Session<TcpStream>, Failure> {
    let _ = stream.set_nodelay(true);
    let stream = Deadline::new(stream, HANDSHAKE_TIMEOUT);
    let session = connect_joining(stream, identity, &invite.session_key(), invite.key())
        .map_err(handshake_failure)?;
    let session = session.map_stream(Deadline::into_inner);
    let _ = session.stream().set_read_timeout(Some(IO_TIMEOUT));
    let _ = session.stream().set_write_timeout(Some(IO_TIMEOUT));
    Ok(session)
}

/// Why the handshake failed, for the user: the computer hung up (it closed
/// the code, or another phone used it, or it is busy), took too long, or
/// isn't the computer that showed the code.
pub(super) fn handshake_failure(error: Error) -> Failure {
    match error {
        Error::Io { source, .. } if closed(source.kind()) => Failure::CodeClosed,
        Error::Io { source, .. }
            if matches!(source.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
        {
            Failure::NotReached
        }
        _ => Failure::WrongComputer,
    }
}

impl ScannedCode {
    #[cfg(test)]
    pub(super) fn invite(&self) -> &Invite {
        &self.invite
    }
}
