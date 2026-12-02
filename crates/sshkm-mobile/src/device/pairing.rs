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

use std::io::ErrorKind;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use sshkm_core::Error;
use sshkm_core::p2p::conversation::{IO_TIMEOUT, PairingPhase, conversation};
use sshkm_core::p2p::deadline::Deadline;
use sshkm_core::p2p::invite::{Invite, InviteKind};
use sshkm_core::p2p::net::same_network;
use sshkm_core::p2p::{Session, accept_invited};

use super::side::PhoneSide;
use super::{ConversationUi, Failure, PairingEnd, PhoneDevice};
use crate::CoreError;

/// How long the phone tries each address of a code.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// How long the handshake has, however slowly its bytes come.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// One of the phone's own networks: an address it has and the length of
/// its network's prefix, as Android's link properties give them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LocalNetwork {
    pub address: String,
    pub prefix: u8,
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

/// Reads a QR code's text, if it is a computer's "Add a phone" code naming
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
        if code.invite.kind() != InviteKind::Add {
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
}

impl PhoneDevice {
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
