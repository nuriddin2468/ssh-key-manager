//! The QR codes a phone scans (`docs/phone-sync.md`): adding the phone to
//! the user's devices ([`InviteKind::Add`]), or, on a computer without a
//! vault, getting the vault from the phone ([`InviteKind::Join`]).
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
//! once the code is gone, whatever ended it: each change is applied on the
//! main thread, one after another, as the state is then ([`Nearby::protect`]).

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
use sshkm_core::p2p::invite::{Invite, InviteKind};
use tauri::Manager;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use super::{
    ConversationKind, HANDSHAKE_TIMEOUT, Mixed, Nearby, Port, Role, VISIBLE_FOR,
    from_local_network, handshake_within, local_ip,
};
use crate::error::{AppError, AppResult};

/// How long a code lives at most.
const INVITE_FOR: Duration = VISIBLE_FOR;

/// The code being shown.
pub(super) struct Invited {
    pub(super) until: OffsetDateTime,
    stop: Arc<AtomicBool>,
}

#[cfg(test)]
impl Invited {
    /// A code on screen, as far as the slot is concerned.
    pub(super) fn showing() -> Self {
        Self {
            until: OffsetDateTime::now_utc() + INVITE_FOR,
            stop: Arc::default(),
        }
    }
}

/// What a code's conversation is.
fn role(kind: InviteKind) -> Role {
    match kind {
        InviteKind::Add => Role::Invited,
        InviteKind::Join => Role::Joined,
    }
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
    /// Shows a new code for a phone to scan, to add it to the user's
    /// devices, in place of the one shown, or stops showing it.
    pub fn invite(self: &Arc<Self>, on: bool) -> AppResult<Option<InviteCode>> {
        self.show_code(InviteKind::Add, on)
    }

    /// On a computer without a vault: shows a new code for a phone to scan,
    /// to give this computer the vault, in place of the one shown, or stops
    /// showing it.
    pub fn join_invite(self: &Arc<Self>, on: bool) -> AppResult<Option<InviteCode>> {
        self.show_code(InviteKind::Join, on)
    }

    fn show_code(self: &Arc<Self>, kind: InviteKind, on: bool) -> AppResult<Option<InviteCode>> {
        if !on {
            self.end_invite();
            self.changed();
            return Ok(None);
        }
        let generation = self.begin_invite();
        match kind {
            InviteKind::Add => self.require_vault()?,
            InviteKind::Join => self.require_no_vault()?,
        }
        let identity = self.identity()?;
        if kind == InviteKind::Add {
            // The phone gets the key own devices share with the vault file.
            self.ensure_own_key()?;
        }
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let route = match local_ip() {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        };
        let (addresses, subnets) = choose(&candidates(), route);
        let invite = Invite::new(kind, identity.public(), port, &addresses, &subnets)
            .map_err(AppError::from)?;
        let (size, path) = draw(&invite.text())?;
        let until = OffsetDateTime::now_utc() + INVITE_FOR;
        let stop = Arc::new(AtomicBool::new(false));
        let invited = Invited {
            until,
            stop: Arc::clone(&stop),
        };
        // A later call (another code, or the dialog closing) overtook this
        // one while it made its code: it shows nothing, and its port closes.
        if !self.place_invite(generation, invited) {
            return Ok(None);
        }
        self.protect();
        let key = invite.session_key();
        let nearby = Arc::clone(self);
        let deadline = Instant::now() + INVITE_FOR;
        thread::spawn(move || {
            nearby.listen_invited(kind, &listener, &stop, deadline, &key, &identity);
        });
        self.changed();
        Ok(Some(InviteCode {
            size,
            path,
            expires: until.format(&Rfc3339).unwrap_or_default(),
        }))
    }

    /// Counts a call to show or stop showing a code; its number.
    fn begin_invite(&self) -> u64 {
        let mut inner = self.lock();
        inner.invite_generation += 1;
        inner.invite_generation
    }

    /// Shows `invited` in place of the code shown, which stops, unless a
    /// later call than `generation` came meanwhile; whether it shows.
    fn place_invite(&self, generation: u64, invited: Invited) -> bool {
        let replaced = {
            let mut inner = self.lock();
            if inner.invite_generation != generation {
                invited.stop.store(true, Ordering::SeqCst);
                return false;
            }
            self.code_shown.store(true, Ordering::SeqCst);
            inner.stop_auto();
            inner.invite.replace(invited)
        };
        if let Some(replaced) = replaced {
            replaced.stop.store(true, Ordering::SeqCst);
        }
        true
    }

    /// Stops showing the code, if one shows (the dialog closed, the vault
    /// locked). It counts as a call: a show still making its code (past the
    /// vault's check) shows nothing.
    pub(super) fn end_invite(&self) {
        let invited = {
            let mut inner = self.lock();
            inner.invite_generation += 1;
            self.code_shown.store(false, Ordering::SeqCst);
            inner.invite.take()
        };
        if let Some(invited) = invited {
            invited.stop.store(true, Ordering::SeqCst);
        }
        self.protect();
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
            if current {
                self.code_shown.store(false, Ordering::SeqCst);
            }
            current.then(|| inner.invite.take()).flatten()
        };
        if ended.is_some() {
            self.protect();
            self.changed();
        }
    }

    /// Keeps the main window out of screen captures and sharing while a
    /// code shows, and lets them see it again once none does. Linux has no
    /// such property: the dialog says so.
    ///
    /// Called after each change of the code shown. The window changes on the
    /// main thread, which runs these one after another, each as the state is
    /// when it runs ([`Self::code_shows`], read without Nearby's lock, so
    /// that nothing holding the lock while it waits for the main thread can
    /// deadlock with it): the last leaves the window as the state is, whatever
    /// order the changes and calls came in.
    fn protect(&self) {
        let Some(app) = self.app.get() else {
            return;
        };
        let handle = app.clone();
        let posted = app.run_on_main_thread(move || {
            let shown = handle
                .try_state::<Arc<Nearby>>()
                .is_some_and(|nearby| nearby.code_shows());
            if let Some(window) = handle.get_webview_window("main")
                && let Err(error) = window.set_content_protected(shown)
            {
                log::warn!("nearby: could not change the window's capture protection: {error}");
            }
        });
        if let Err(error) = posted {
            log::warn!("nearby: could not change the window's capture protection: {error}");
        }
    }

    /// A code shows: the window is to be kept out of captures. Read
    /// without the lock.
    fn code_shows(&self) -> bool {
        self.code_shown.load(Ordering::SeqCst)
    }

    fn listen_invited(
        self: Arc<Self>,
        kind: InviteKind,
        listener: &TcpListener,
        stop: &Arc<AtomicBool>,
        deadline: Instant,
        key: &Zeroizing<[u8; 32]>,
        identity: &Arc<Identity>,
    ) {
        let used = Arc::new(AtomicBool::new(false));
        while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
            // A join code is for a computer without a vault: one appeared
            // (opened, created, or put on disk another way), and the code goes.
            if kind == InviteKind::Join && self.vault_here() {
                break;
            }
            match listener.accept() {
                Ok((stream, from)) => {
                    self.invited_call(kind, stream, from, key, identity, stop, &used);
                }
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
    /// then, for the first that completes it, the code's conversation:
    /// adding it as one of the user's devices, or being given the vault by
    /// it. One from outside the local network, or while another
    /// conversation is going on, is closed before the handshake and doesn't
    /// use the code.
    #[allow(clippy::too_many_arguments, reason = "one call's own state")]
    fn invited_call(
        self: &Arc<Self>,
        kind: InviteKind,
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
                &role(kind),
                Mixed::Code(&key),
                HANDSHAKE_TIMEOUT,
                |_| Ok(()),
            );
            drop(handshaking);
            let Ok((session, ())) = session else {
                return;
            };
            let Some((id, answers, cancelled)) = nearby.admit(kind, &stop, &used) else {
                return;
            };
            if let Some(slot) = nearby.slot(id).as_mut() {
                slot.socket = session.stream().try_clone().ok();
            }
            // The code goes once the phone's conversation shows.
            nearby.end_invite_of(&stop);
            nearby.talk(id, session, &role(kind), answers, &cancelled, None);
        });
    }
}

impl Nearby {
    /// The conversation for a phone that completed the handshake, if the
    /// code still shows and nobody used it, and no other conversation goes
    /// on: the slot is claimed and the code marked used under one lock, so a
    /// sync that took the slot meanwhile leaves the code unused, and of two
    /// phones that both got through the handshake only the first gets one.
    fn admit(
        &self,
        kind: InviteKind,
        stop: &AtomicBool,
        used: &AtomicBool,
    ) -> Option<(
        u32,
        std::sync::mpsc::Receiver<super::Answer>,
        Arc<AtomicBool>,
    )> {
        // Adding the phone, this computer starts the conversation; being
        // given the vault, the phone does, and only while this computer has
        // none.
        let joining = kind == InviteKind::Join;
        self.claim_with(!joining, ConversationKind::Device, true, joining, || {
            !stop.load(Ordering::SeqCst)
                && (!joining || !self.vault_here())
                && !used.swap(true, Ordering::SeqCst)
        })
        .ok()
    }
}

/// An IPv4 address of one of this computer's interfaces.
#[derive(Debug, Clone, Copy)]
struct Candidate {
    ip: Ipv4Addr,
    prefix: u8,
    /// Its network has a broadcast address: a LAN or Wi-Fi, not a tunnel.
    broadcast: bool,
    /// A point-to-point link: a VPN's tunnel, say.
    point_to_point: bool,
}

fn candidates() -> Vec<Candidate> {
    if_addrs::get_if_addrs()
        .map(|interfaces| {
            interfaces
                .into_iter()
                .filter(|interface| !interface.is_loopback())
                .filter_map(|interface| match &interface.addr {
                    if_addrs::IfAddr::V4(addr) => Some(Candidate {
                        ip: addr.ip,
                        prefix: addr.prefixlen,
                        broadcast: addr.broadcast.is_some(),
                        point_to_point: interface.is_p2p(),
                    }),
                    if_addrs::IfAddr::V6(_) => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The addresses for the code, and the networks of the public ones among
/// them: only addresses on a network a phone on the same Wi-Fi could be on.
/// Private and link-local ones, and public ones of a real local network
/// (with a broadcast address); never a tunnel's (point-to-point, a /32, or
/// CGNAT's `100.64/10`, as Tailscale uses), nor a network's own or broadcast
/// address. The one the default route (`route`) goes through first,
/// link-local ones last.
fn choose(candidates: &[Candidate], route: Option<Ipv4Addr>) -> (Vec<Ipv4Addr>, Vec<(IpAddr, u8)>) {
    let mut addresses: Vec<Ipv4Addr> = Vec::new();
    let mut subnets: Vec<(IpAddr, u8)> = Vec::new();
    for candidate in candidates {
        let ip = candidate.ip;
        let mask = if candidate.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(candidate.prefix.min(32)))
        };
        let edge = u32::from(ip) & !mask == 0 || u32::from(ip) | mask == u32::MAX;
        if candidate.point_to_point
            || candidate.prefix >= 31
            || edge
            || is_cgnat(ip)
            || ip.is_loopback()
            || ip.is_unspecified()
            || addresses.contains(&ip)
        {
            continue;
        }
        if ip.is_private() || ip.is_link_local() {
            addresses.push(ip);
        } else if candidate.broadcast {
            addresses.push(ip);
            subnets.push((IpAddr::V4(ip), candidate.prefix));
        }
    }
    addresses.sort_by_key(|ip| (Some(*ip) != route, ip.is_link_local()));
    (addresses, subnets)
}

/// The shared address space carriers and Tailscale use (`100.64.0.0/10`).
fn is_cgnat(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..128).contains(&b)
}

/// The QR code of `text`: its size, and its dark modules as an SVG path,
/// one rectangle per run in a row.
pub(super) fn draw(text: &str) -> AppResult<(u32, String)> {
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
    use sshkm_core::p2p::conversation::{PairingFailure, PairingPhase};
    use sshkm_core::p2p::{accept_invited, connect_joining};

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
        assert!(nearby.place_invite(
            nearby.begin_invite(),
            Invited {
                until: OffsetDateTime::now_utc() + INVITE_FOR,
                stop: Arc::clone(&stop),
            }
        ));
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
            self.call_for(InviteKind::Add, from)
        }

        /// [`Self::call`] to a code of `kind`.
        fn call_for(&self, kind: InviteKind, from: &str) -> TcpStream {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let phone = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (stream, _) = listener.accept().unwrap();
            self.nearby.invited_call(
                kind,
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
    fn the_first_phone_through_a_join_code_gives_this_computer_the_vault() {
        let shown = shown();
        let phone = Identity::generate().unwrap();
        // The phone starts the handshake: it gives, and it checks this
        // computer is the one the code names.
        let session = connect_joining(
            shown.call_for(InviteKind::Join, "192.168.1.5:40000"),
            &phone,
            &shown.key,
            shown.identity.public(),
        );
        assert!(session.is_ok());
        thread::sleep(Duration::from_millis(300));
        assert!(shown.used.load(Ordering::SeqCst));
        assert!(shown.stop.load(Ordering::SeqCst));
        assert_eq!(shown.nearby.status().invite_until, None);
        // A conversation with a phone that came to give: this computer,
        // without a vault, is being given one.
        let inner = shown.nearby.lock();
        let slot = inner.pairing.as_ref().unwrap();
        assert!(slot.view.phone);
        assert!(!slot.view.outgoing);
        assert_eq!(slot.view.kind, ConversationKind::Device);
        assert!(slot.joining);
        assert_eq!(slot.peer_key, Some(phone.public()));
    }

    #[test]
    fn a_join_code_shows_only_on_a_computer_without_a_vault() {
        // A vault open, or one on disk (locked, or come by a cloud folder).
        for (open, on_disk) in [(true, false), (false, true)] {
            let nearby = Arc::new(Nearby::new(std::env::temp_dir().join("sshkm-no-nearby")));
            *nearby.test_vault.lock().unwrap() = Some((open, on_disk));
            let refused = nearby.join_invite(true).unwrap_err();
            assert_eq!(refused.code(), ErrorCode::AlreadyExists, "{open} {on_disk}");
            assert_eq!(nearby.status().invite_until, None);
        }
    }

    #[test]
    fn a_vault_that_appears_ends_the_join_code_and_admits_no_phone() {
        let shown = shown();
        *shown.nearby.test_vault.lock().unwrap() = Some((false, true));
        // A phone through the handshake meanwhile gets no conversation, and
        // the code isn't used.
        assert!(
            shown
                .nearby
                .admit(InviteKind::Join, &shown.stop, &shown.used)
                .is_none()
        );
        assert!(!shown.used.load(Ordering::SeqCst));
        assert!(shown.nearby.status().pairing.is_none());
        // The code's listening ends, and the code goes.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let nearby = Arc::clone(&shown.nearby);
        let (stop, key, identity) = (
            Arc::clone(&shown.stop),
            shown.key.clone(),
            Arc::clone(&shown.identity),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        let listening = thread::spawn(move || {
            nearby.listen_invited(
                InviteKind::Join,
                &listener,
                &stop,
                deadline,
                &key,
                &identity,
            );
        });
        listening.join().unwrap();
        assert!(Instant::now() < deadline);
        assert!(shown.stop.load(Ordering::SeqCst));
        assert_eq!(shown.nearby.status().invite_until, None);
    }

    #[test]
    fn a_join_code_takes_neither_a_stranger_nor_the_other_handshake() {
        let shown = shown();
        // Without the code's key.
        let stranger = Identity::generate().unwrap();
        let attempt = connect_joining(
            shown.call_for(InviteKind::Join, "192.168.1.7:40000"),
            &stranger,
            &[4; 32],
            shown.identity.public(),
        );
        assert!(attempt.is_err());
        // With the key, but an add code's handshake.
        let phone = Identity::generate().unwrap();
        let call = shown.call_for(InviteKind::Join, "192.168.1.8:40000");
        call.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(accept_invited(call, &phone, &shown.key, shown.identity.public()).is_err());
        thread::sleep(Duration::from_millis(200));
        assert!(!shown.used.load(Ordering::SeqCst));
        assert!(shown.nearby.status().pairing.is_none());
        // The phone with the code still gets through.
        assert!(
            connect_joining(
                shown.call_for(InviteKind::Join, "192.168.1.9:40000"),
                &phone,
                &shown.key,
                shown.identity.public(),
            )
            .is_ok()
        );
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

    fn candidate(ip: &str, prefix: u8, broadcast: bool, point_to_point: bool) -> Candidate {
        Candidate {
            ip: ip.parse().unwrap(),
            prefix,
            broadcast,
            point_to_point,
        }
    }

    #[test]
    fn the_code_names_only_addresses_a_phone_on_the_wi_fi_could_reach() {
        let (addresses, subnets) = choose(
            &[
                // Link-local, then a VM's bridge whose address is its network's own.
                candidate("169.254.3.4", 16, true, false),
                candidate("192.168.117.0", 24, true, false),
                // Tailscale, a WireGuard tunnel, CGNAT on a LAN, a public /32.
                candidate("100.101.102.103", 32, false, true),
                candidate("10.8.0.2", 32, false, true),
                candidate("100.64.1.5", 10, true, false),
                candidate("8.8.8.8", 32, false, false),
                // A public address on a real network, and the Wi-Fi.
                candidate("130.89.4.17", 22, true, false),
                candidate("192.168.1.33", 23, true, false),
                candidate("192.168.139.3", 23, true, false),
            ],
            Some("192.168.1.33".parse().unwrap()),
        );
        assert_eq!(
            addresses,
            [
                "192.168.1.33",
                "130.89.4.17",
                "192.168.139.3",
                "169.254.3.4"
            ]
            .map(|ip| ip.parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(subnets, [("130.89.4.17".parse().unwrap(), 22)]);
        // The core keeps them all, the public one by its network.
        let key = Identity::generate().unwrap().public();
        let invite = Invite::new(InviteKind::Add, key, 4000, &addresses, &subnets).unwrap();
        assert_eq!(invite.addresses().len(), 4);

        // Only tunnels: no code at all, rather than one no phone could use.
        let (none, _) = choose(&[candidate("100.101.102.103", 32, false, true)], None);
        assert!(Invite::new(InviteKind::Add, key, 4000, &none, &[]).is_err());
    }

    #[test]
    fn a_later_call_wins_and_stops_what_it_replaced() {
        let shown = shown();
        let stop = |invited: &Invited| Arc::clone(&invited.stop);
        let invited = || Invited {
            until: OffsetDateTime::now_utc() + INVITE_FOR,
            stop: Arc::new(AtomicBool::new(false)),
        };
        // A show overtaken by a later call (another show, or the dialog
        // closing) while it made its code shows nothing.
        let first = shown.nearby.begin_invite();
        let second = shown.nearby.begin_invite();
        let late = invited();
        let late_stop = stop(&late);
        assert!(!shown.nearby.place_invite(first, late));
        assert!(late_stop.load(Ordering::SeqCst));
        let current = invited();
        let current_stop = stop(&current);
        assert!(shown.nearby.place_invite(second, current));
        // The code shown before stops when a new one replaces it.
        assert!(shown.stop.load(Ordering::SeqCst));
        assert!(!current_stop.load(Ordering::SeqCst));
        // Closing: the code goes and stops.
        shown.nearby.begin_invite();
        shown.nearby.end_invite();
        assert!(current_stop.load(Ordering::SeqCst));
        assert_eq!(shown.nearby.status().invite_until, None);
    }

    #[test]
    fn a_code_admits_one_conversation_however_phones_race() {
        let shown = shown();
        let (id, ..) = shown
            .nearby
            .admit(InviteKind::Add, &shown.stop, &shown.used)
            .unwrap();
        assert!(shown.nearby.status().pairing.unwrap().phone);
        // That conversation ends before a second phone, through the
        // handshake meanwhile, gets this far: still none for it.
        shown.nearby.finish(
            id,
            PairingPhase::Failed {
                reason: PairingFailure::PeerLeft,
            },
        );
        assert!(
            shown
                .nearby
                .admit(InviteKind::Add, &shown.stop, &shown.used)
                .is_none()
        );
    }

    #[test]
    fn a_sync_that_took_the_slot_leaves_the_code_unused() {
        let busy = shown();
        let _sync = busy.nearby.claim(true, ConversationKind::Sync).unwrap();
        assert!(
            busy.nearby
                .admit(InviteKind::Add, &busy.stop, &busy.used)
                .is_none()
        );
        assert!(!busy.used.load(Ordering::SeqCst));
        // A closed code admits nobody, and isn't used either.
        let closed = shown();
        closed.stop.store(true, Ordering::SeqCst);
        assert!(
            closed
                .nearby
                .admit(InviteKind::Add, &closed.stop, &closed.used)
                .is_none()
        );
        assert!(!closed.used.load(Ordering::SeqCst));
    }

    /// A code shown while an automatic sync runs stops it, so a phone that
    /// scans finds the slot free; a sync by hand goes on.
    #[test]
    fn a_code_shown_stops_a_running_automatic_sync() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let peer = Identity::generate().unwrap().public();
        let (auto, _answers, cancelled) = nearby.claim_auto(peer).unwrap();
        assert!(nearby.place_invite(nearby.begin_invite(), Invited::showing()));
        assert!(cancelled.load(Ordering::SeqCst));
        nearby.finish(
            auto,
            PairingPhase::Failed {
                reason: PairingFailure::Cancelled,
            },
        );
        nearby.end_invite();
        let (_sync, _answers, by_hand) = nearby.claim(true, ConversationKind::Sync).unwrap();
        assert!(nearby.place_invite(nearby.begin_invite(), Invited::showing()));
        assert!(!by_hand.load(Ordering::SeqCst));
    }

    #[test]
    fn the_code_goes_when_the_vault_locks() {
        let shown = shown();
        // What the vault's locked event does.
        shown.nearby.end_invite();
        assert!(shown.stop.load(Ordering::SeqCst));
        assert_eq!(shown.nearby.status().invite_until, None);
        assert!(!shown.nearby.code_shows());
    }

    #[test]
    fn a_show_in_flight_when_the_vault_locks_shows_nothing() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        // A show got past the vault's check and makes its code...
        let show = nearby.begin_invite();
        // ...when the vault locks.
        nearby.end_invite();
        let late = Invited {
            until: OffsetDateTime::now_utc() + INVITE_FOR,
            stop: Arc::new(AtomicBool::new(false)),
        };
        let late_stop = Arc::clone(&late.stop);
        assert!(!nearby.place_invite(show, late));
        assert!(late_stop.load(Ordering::SeqCst));
        assert!(!nearby.code_shows());
        assert_eq!(nearby.status().invite_until, None);
    }

    #[test]
    fn whether_a_code_shows_is_read_without_the_lock() {
        let shown = shown();
        // Something holds Nearby's lock while it waits for the main thread:
        // the main thread still tells whether the code shows.
        let _held = shown.nearby.lock();
        let (sender, receiver) = std::sync::mpsc::channel();
        let nearby = Arc::clone(&shown.nearby);
        thread::spawn(move || sender.send(nearby.code_shows()));
        assert_eq!(receiver.recv_timeout(Duration::from_secs(2)), Ok(true));
    }

    #[test]
    fn the_window_is_protected_exactly_while_a_code_shows() {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        let invited = || Invited {
            until: OffsetDateTime::now_utc() + INVITE_FOR,
            stop: Arc::new(AtomicBool::new(false)),
        };
        let first = invited();
        let first_stop = Arc::clone(&first.stop);
        assert!(nearby.place_invite(nearby.begin_invite(), first));
        assert!(nearby.code_shows());
        // A new code replaces it; the old one's listening ends late, and
        // leaves the new code (and the window's protection) as they are.
        assert!(nearby.place_invite(nearby.begin_invite(), invited()));
        nearby.end_invite_of(&first_stop);
        assert!(nearby.code_shows());
        // The dialog closes: none shows, whatever came before.
        nearby.end_invite();
        assert!(!nearby.code_shows());
    }
}
