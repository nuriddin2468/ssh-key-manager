//! Adding a phone: the QR code it scans (`docs/phone-sync.md`).
//!
//! While the "Add a phone" dialog is open, the app listens on a port of its
//! own and shows a QR code naming it, with this computer's device key and a
//! one-time token ([`Invite`]). A phone that scanned it connects; this
//! computer starts the handshake, which mixes in the token's key, so only
//! the phone that read the code completes it. The first that does ends the
//! listening and gets the one conversation the port serves: adding one of
//! the user's devices, from this computer's side, as when the user adds a
//! computer (the code compared, Touch ID or the master password, the
//! vault). Nothing else is served on that port.
//!
//! While the code shows, the window is kept out of screen captures and
//! screen sharing where the system allows it (macOS, Windows), and put back
//! once the code is gone, whatever ended it.
//!
//! Only builds with debug assertions offer it ([`PHONES`]) until the
//! Android app is published.

use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use qrcode::{Color, EcLevel, QrCode};
use serde::Serialize;
use sshkm_core::ErrorCode;
use sshkm_core::p2p::Identity;
use sshkm_core::p2p::invite::Invite;
use tauri::Manager;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use super::{
    ConversationKind, HANDSHAKE_TIMEOUT, Nearby, Port, Role, VISIBLE_FOR, from_local_network,
    handshake_within, local_ip, local_subnets,
};
use crate::error::{AppError, AppResult};

/// Whether this build offers adding a phone: builds with debug assertions
/// (`tauri dev`, the tests) until the Android app is published.
pub const PHONES: bool = cfg!(debug_assertions);

/// How long a code lives at most.
const INVITE_FOR: Duration = VISIBLE_FOR;

/// The code being shown.
pub(super) struct Invited {
    pub(super) until: OffsetDateTime,
    stop: Arc<AtomicBool>,
}

/// The QR code the page draws: `size` modules a side, the dark ones as an
/// SVG path, without the quiet zone around it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct InviteCode {
    pub size: u32,
    pub path: String,
    /// RFC 3339, UTC.
    pub expires: String,
}

impl Nearby {
    /// Shows a new code for a phone to scan, in place of the one shown, or
    /// stops showing it.
    pub fn invite(self: &Arc<Self>, on: bool) -> AppResult<Option<InviteCode>> {
        self.end_invite();
        if !on {
            self.changed();
            return Ok(None);
        }
        if !PHONES {
            return Err(AppError::new(
                ErrorCode::Unsupported,
                "adding a phone comes with the Android app",
            ));
        }
        let identity = self.identity()?;
        self.require_vault()?;
        // The phone gets the key own devices share with the vault file.
        self.ensure_own_key()?;
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let subnets = local_subnets();
        let invite = Invite::new(identity.public(), port, &addresses(&subnets), &subnets)
            .map_err(AppError::from)?;
        let (size, path) = draw(&invite.text())?;
        let until = OffsetDateTime::now_utc() + INVITE_FOR;
        let stop = Arc::new(AtomicBool::new(false));
        self.lock().invite = Some(Invited {
            until,
            stop: Arc::clone(&stop),
        });
        self.protect(true);
        let key = invite.session_key();
        let nearby = Arc::clone(self);
        let deadline = Instant::now() + INVITE_FOR;
        thread::spawn(move || nearby.listen_invited(&listener, &stop, deadline, &key, &identity));
        self.changed();
        Ok(Some(InviteCode {
            size,
            path,
            expires: until.format(&Rfc3339).unwrap_or_default(),
        }))
    }

    /// Stops showing the code, if one shows.
    pub(super) fn end_invite(&self) {
        let invited = self.lock().invite.take();
        if let Some(invited) = invited {
            invited.stop.store(true, Ordering::SeqCst);
            self.protect(false);
        }
    }

    /// Stops showing the code whose listening `stop` ends, if it is still
    /// the one shown.
    fn end_invite_of(&self, stop: &Arc<AtomicBool>) {
        stop.store(true, Ordering::SeqCst);
        let ended = {
            let mut inner = self.lock();
            let current = inner
                .invite
                .as_ref()
                .is_some_and(|invited| Arc::ptr_eq(&invited.stop, stop));
            current.then(|| inner.invite.take()).flatten()
        };
        if ended.is_some() {
            self.protect(false);
            self.changed();
        }
    }

    /// Keeps the main window out of screen captures and sharing, or lets
    /// them see it again. Linux has no such property: the dialog says so.
    fn protect(&self, on: bool) {
        if let Some(window) = self
            .app
            .get()
            .and_then(|app| app.get_webview_window("main"))
            && let Err(error) = window.set_content_protected(on)
        {
            log::warn!("nearby: could not change the window's capture protection: {error}");
        }
    }

    fn listen_invited(
        self: Arc<Self>,
        listener: &TcpListener,
        stop: &Arc<AtomicBool>,
        deadline: Instant,
        key: &Zeroizing<[u8; 32]>,
        identity: &Arc<Identity>,
    ) {
        let used = Arc::new(AtomicBool::new(false));
        while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, from)) => self.invited_call(stream, from, key, identity, stop, &used),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(150));
                }
                Err(error) => {
                    log::warn!("nearby: accept failed: {error}");
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
        // Out of time: the code goes. (The listener closes as it drops.)
        self.end_invite_of(stop);
    }

    /// A phone connected from `from`: the handshake with the code's key,
    /// then, for the first that completes it, adding it as one of the user's
    /// devices. One from outside the local network, or while another
    /// conversation is going on, is closed before the handshake and doesn't
    /// use the code.
    fn invited_call(
        self: &Arc<Self>,
        stream: TcpStream,
        from: SocketAddr,
        key: &Zeroizing<[u8; 32]>,
        identity: &Arc<Identity>,
        stop: &Arc<AtomicBool>,
        used: &Arc<AtomicBool>,
    ) {
        if !from_local_network(from)
            || self
                .lock()
                .pairing
                .as_ref()
                .is_some_and(super::Slot::active)
        {
            return;
        }
        let Some(handshaking) = self.handshaking(Port::Invite, from.ip()) else {
            return;
        };
        let nearby = Arc::clone(self);
        let key = key.clone();
        let identity = Arc::clone(identity);
        let (stop, used) = (Arc::clone(stop), Arc::clone(used));
        thread::spawn(move || {
            let _ = stream.set_nonblocking(false);
            let session = handshake_within(
                stream,
                &identity,
                &Role::Invited,
                Some(&key),
                HANDSHAKE_TIMEOUT,
                |_| Ok(()),
            );
            drop(handshaking);
            let Ok((session, ())) = session else {
                return;
            };
            // The first phone to complete the handshake uses the code; the
            // code closed meanwhile serves none.
            if stop.load(Ordering::SeqCst) || used.swap(true, Ordering::SeqCst) {
                return;
            }
            nearby.end_invite_of(&stop);
            let Ok((id, answers, cancelled)) = nearby.claim(true, ConversationKind::Device) else {
                return;
            };
            if let Some(slot) = nearby.slot(id).as_mut() {
                slot.view.phone = true;
                slot.socket = session.stream().try_clone().ok();
            }
            nearby.talk(id, session, &Role::Invited, answers, &cancelled, None);
        });
    }
}

/// This computer's IPv4 addresses for the code: the one its default route
/// goes through first, then the others on the local network.
fn addresses(subnets: &[(IpAddr, u8)]) -> Vec<Ipv4Addr> {
    let mut addresses: Vec<Ipv4Addr> = Vec::new();
    let others = subnets.iter().map(|(ip, _)| *ip);
    for ip in local_ip().into_iter().chain(others) {
        if let IpAddr::V4(v4) = ip
            && !addresses.contains(&v4)
        {
            addresses.push(v4);
        }
    }
    // Link-local ones last: rarely the network the phone is on.
    addresses.sort_by_key(Ipv4Addr::is_link_local);
    addresses
}

/// The QR code of `text`: its size, and its dark modules as an SVG path,
/// one rectangle per run in a row.
fn draw(text: &str) -> AppResult<(u32, String)> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M)
        .map_err(|error| AppError::new(ErrorCode::Io, format!("the QR code: {error}")))?;
    let width = code.width();
    let colors = code.to_colors();
    let mut path = String::new();
    for (y, row) in colors.chunks(width).enumerate() {
        let mut x = 0;
        while x < width {
            if row[x] == Color::Dark {
                let start = x;
                while x < width && row[x] == Color::Dark {
                    x += 1;
                }
                let _ = write!(path, "M{start} {y}h{}v1H{start}z", x - start);
            } else {
                x += 1;
            }
        }
    }
    Ok((u32::try_from(width).unwrap_or(u32::MAX), path))
}

#[cfg(test)]
mod tests {
    use sshkm_core::p2p::accept_invited;

    use super::*;

    /// A computer showing a code (the code's key, and what its listening
    /// shares), without an app behind it: the conversation after the
    /// handshake fails, which these tests don't look at.
    struct Shown {
        nearby: Arc<Nearby>,
        identity: Arc<Identity>,
        key: Zeroizing<[u8; 32]>,
        stop: Arc<AtomicBool>,
        used: Arc<AtomicBool>,
    }

    fn shown() -> Shown {
        let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
        let identity = Arc::new(Identity::generate().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        nearby.lock().invite = Some(Invited {
            until: OffsetDateTime::now_utc() + INVITE_FOR,
            stop: Arc::clone(&stop),
        });
        Shown {
            nearby,
            identity,
            key: Zeroizing::new([3; 32]),
            stop,
            used: Arc::new(AtomicBool::new(false)),
        }
    }

    impl Shown {
        /// A phone connecting from `from`: its end of the connection.
        fn call(&self, from: &str) -> TcpStream {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let phone = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (stream, _) = listener.accept().unwrap();
            self.nearby.invited_call(
                stream,
                from.parse().unwrap(),
                &self.key,
                &self.identity,
                &self.stop,
                &self.used,
            );
            phone
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            phone
        }
    }

    #[test]
    fn the_first_phone_through_the_handshake_uses_the_code() {
        let shown = shown();
        let phone = Identity::generate().unwrap();
        let session = accept_invited(
            shown.call("192.168.1.5:40000"),
            &phone,
            &shown.key,
            shown.identity.public(),
        );
        assert!(session.is_ok());
        thread::sleep(Duration::from_millis(300));
        assert!(shown.used.load(Ordering::SeqCst));
        assert!(shown.stop.load(Ordering::SeqCst));
        // The code is gone, and the conversation is with a phone.
        let status = shown.nearby.status();
        assert_eq!(status.invite_until, None);
        let pairing = status.pairing.unwrap();
        assert!(pairing.phone);
        assert_eq!(pairing.kind, ConversationKind::Device);
        assert!(pairing.outgoing);

        // Another phone with the code gets no conversation of its own.
        let id = pairing.id;
        let other = Identity::generate().unwrap();
        let mut late = shown.call("192.168.1.6:40000");
        if let Ok(mut session) =
            accept_invited(&mut late, &other, &shown.key, shown.identity.public())
        {
            assert!(session.recv().is_err());
        }
        assert_eq!(shown.nearby.status().pairing.map(|p| p.id), Some(id));
    }

    #[test]
    fn a_stranger_without_the_code_uses_nothing() {
        let shown = shown();
        let stranger = Identity::generate().unwrap();
        let attempt = accept_invited(
            shown.call("192.168.1.7:40000"),
            &stranger,
            &[4; 32],
            shown.identity.public(),
        );
        assert!(attempt.is_err());
        thread::sleep(Duration::from_millis(200));
        assert!(!shown.used.load(Ordering::SeqCst));
        assert!(!shown.stop.load(Ordering::SeqCst));
        assert!(shown.nearby.status().invite_until.is_some());
        assert!(shown.nearby.status().pairing.is_none());

        // The phone with the code still gets through afterwards.
        let phone = Identity::generate().unwrap();
        assert!(
            accept_invited(
                shown.call("192.168.1.8:40000"),
                &phone,
                &shown.key,
                shown.identity.public()
            )
            .is_ok()
        );
    }

    #[test]
    fn calls_from_beyond_the_network_or_during_a_conversation_are_closed() {
        let shown = shown();
        let phone = Identity::generate().unwrap();
        for from in ["8.8.8.8:40000", "127.0.0.1:40000"] {
            let mut call = shown.call(from);
            assert_eq!(
                std::io::Read::read(&mut call, &mut [0; 1]).unwrap(),
                0,
                "{from}"
            );
        }
        // Another conversation is going on.
        let _busy = shown.nearby.claim(true, ConversationKind::Sync).unwrap();
        let mut call = shown.call("192.168.1.9:40000");
        assert_eq!(std::io::Read::read(&mut call, &mut [0; 1]).unwrap(), 0);
        assert!(accept_invited(call, &phone, &shown.key, shown.identity.public()).is_err());
        assert!(!shown.used.load(Ordering::SeqCst));
    }

    #[test]
    fn the_code_is_drawn_as_runs_of_its_dark_modules() {
        let (size, path) = draw("sshkm:add?v=1").unwrap();
        // A version 1 code: 21 modules a side, with its three finder
        // patterns, whose top rows are runs of seven.
        assert_eq!(size, 21);
        assert!(path.starts_with("M0 0h7v1H0z"), "{path}");
        assert!(path.contains("M14 0h7v1H14z"), "{path}");
        assert!(
            path.chars()
                .all(|c| c.is_ascii_digit() || "MhvHz ".contains(c)),
            "{path}"
        );
    }

    #[test]
    fn the_route_s_address_goes_first_and_link_local_ones_last() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let found = addresses(&[
            (ip("169.254.3.4"), 16),
            (ip("fe80::1"), 64),
            (ip("10.0.0.7"), 8),
        ]);
        assert!(!found.contains(&"0.0.0.0".parse().unwrap()));
        let last = found.iter().position(Ipv4Addr::is_link_local).unwrap();
        assert_eq!(last, found.len() - 1);
        assert!(found.contains(&"10.0.0.7".parse().unwrap()));
    }
}
