//! Being reachable by the user's own devices.
//!
//! While the vault is unlocked, there is another of the user's devices, and
//! the user didn't turn it off, the app listens on a TCP port and announces
//! it as `_sshkm-own._tcp`. The instance name is the device's presence
//! name for the current ten minutes ([`OwnKey::presence_name`]), and the
//! TXT record has nothing but the version ([`OWN_VERSION`]). Others see a
//! name that changes
//! and says nothing; the user's devices can tell whose it is, and so does
//! the port, a new one each window. On that port only a sync is taken, and
//! only from one of the user's devices: the handshake there mixes in a key
//! from the vault, so anyone else fails it before this computer sends
//! anything, its device key included.
//!
//! The app also browses for the same service, to tell the user which of
//! their devices are reachable and to have their addresses for a sync.
//! With automatic sync on, it browses while the vault is unlocked even when
//! the user turned announcing off: browsing announces nothing, and this
//! computer then connects to the others itself ([`super::auto`]).
//!
//! [`OwnKey::presence_name`]: sshkm_core::p2p::own::OwnKey::presence_name

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mdns_sd::{ServiceEvent, ServiceInfo};
use sshkm_core::ErrorCode;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::own::{OwnKey, window};

use super::{Nearby, addresses_of, mdns, mdns_error};
use crate::error::AppResult;

/// The mDNS service type the user's devices announce to each other.
pub const OWN_SERVICE_TYPE: &str = "_sshkm-own._tcp.local.";
/// How often the app checks whether it should be announced.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// What `v` says in the record: `2` since the handshake between own
/// devices mixes in their key; a device announced otherwise is one this
/// version can't sync with.
const OWN_VERSION: &str = "2";

/// Looking for the user's devices, and this computer announced to them
/// unless the user turned that off.
pub(super) struct Presence {
    key: OwnKey,
    /// The user's other devices, to recognise.
    devices: Vec<PeerKey>,
    window: u64,
    pub announced: Option<Announced>,
}

/// This computer, announced to the user's devices.
pub(super) struct Announced {
    fullname: String,
    stop: Arc<AtomicBool>,
}

/// One of the user's devices, found on the network.
pub(super) struct OwnFound {
    pub key: PeerKey,
    pub addresses: Vec<SocketAddr>,
}

/// What this computer should be announced as, read from the vault.
struct Wanted {
    key: OwnKey,
    me: PeerKey,
    devices: Vec<PeerKey>,
}

impl Nearby {
    /// Keeps the announcement as it should be, for the life of the app:
    /// cheaply every few seconds, and with a look into the vault when the
    /// vault was unlocked or the presence name changes.
    pub(super) fn watch_presence(self: Arc<Self>) {
        thread::spawn(move || {
            loop {
                self.reconcile_presence();
                thread::sleep(CHECK_EVERY);
            }
        });
    }

    /// Starts, renews or stops the announcement.
    pub(super) fn reconcile_presence(self: &Arc<Self>) {
        let Ok(state) = self.state() else {
            return;
        };
        let (running, reachable, auto, current_window) = {
            let inner = self.lock();
            (
                inner
                    .presence
                    .as_ref()
                    .map(|p| (p.window, p.announced.is_some())),
                inner.settings.reachable != Some(false),
                inner.settings.auto == Some(true),
                window(now()),
            )
        };
        if !(reachable || auto) || !state.vault.is_unlocked() {
            if running.is_some() {
                self.stop_presence();
            }
            return;
        }
        if running == Some((current_window, reachable)) {
            return;
        }
        match self.wanted() {
            Some(wanted) => {
                if let Err(error) = self.start_presence(wanted, current_window, reachable) {
                    log::warn!("nearby: could not announce to own devices: {error}");
                }
            }
            None if running.is_some() => self.stop_presence(),
            None => {}
        }
    }

    /// The key and the devices, if this computer is one of the user's
    /// devices and there is another. A vault without the key own devices
    /// share gets one now.
    fn wanted(&self) -> Option<Wanted> {
        let me = self.identity().ok()?.public();
        let state = self.state().ok()?;
        let app = self.app().ok()?;
        let read = || {
            state
                .vault
                .with_quietly(app, |vault| {
                    let devices: Vec<PeerKey> = vault
                        .own_devices()
                        .iter()
                        .filter_map(|device| PeerKey::from_base64(&device.key).ok())
                        .filter(|key| *key != me)
                        .collect();
                    Ok((vault.is_own_device(&me) && !devices.is_empty())
                        .then(|| (vault.own_key(), devices)))
                })
                .ok()
                .flatten()
        };
        let (mut key, devices) = read()?;
        if key.is_none() {
            self.ensure_own_key().ok()?;
            key = read()?.0;
        }
        Some(Wanted {
            key: key?,
            me,
            devices,
        })
    }

    /// Makes the key the user's own devices share and saves the vault, if it
    /// has none yet. When another computer that shares the file saved one
    /// first, the write fails, and that one is read instead.
    pub(super) fn ensure_own_key(&self) -> AppResult<()> {
        let state = self.state()?;
        let app = self.app()?;
        match state
            .vault
            .with_quietly(app, |vault| Ok(vault.make_own_key(&state.backup_dir)?))
        {
            Ok(_) => Ok(()),
            // Re-read: the other computer's key is in the file now.
            Err(error)
                if error.code() == ErrorCode::Conflict
                    && state
                        .vault
                        .with_quietly(app, |vault| Ok(vault.own_key().is_some()))? =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Looks for the user's devices with the names of `window`, and, with
    /// `announce`, announces this computer under its name for it, on a new
    /// port each window, so neither the name nor the port links one window
    /// to the next.
    fn start_presence(
        self: &Arc<Self>,
        wanted: Wanted,
        window: u64,
        announce: bool,
    ) -> AppResult<()> {
        let mut inner = self.lock();
        let daemon = mdns(&mut inner)?;
        let fresh = match inner.presence.take() {
            Some(old) => {
                if let Some(announced) = old.announced {
                    let _ = daemon.unregister(&announced.fullname);
                    announced.stop.store(true, Ordering::SeqCst);
                }
                false
            }
            None => true,
        };
        let announced = if announce {
            Some(self.announce_own(&daemon, &wanted, window)?)
        } else {
            None
        };
        inner.presence = Some(Presence {
            key: wanted.key,
            devices: wanted.devices,
            window,
            announced,
        });
        if fresh {
            let events = daemon.browse(OWN_SERVICE_TYPE).map_err(mdns_error)?;
            drop(inner);
            let nearby = Arc::clone(self);
            thread::spawn(move || {
                while let Ok(event) = events.recv() {
                    if !nearby.found_own(event) {
                        break;
                    }
                }
            });
        } else {
            drop(inner);
        }
        self.changed();
        Ok(())
    }

    /// Announces this computer under its name for `window`, and listens on
    /// the port the announcement names.
    fn announce_own(
        self: &Arc<Self>,
        daemon: &mdns_sd::ServiceDaemon,
        wanted: &Wanted,
        window: u64,
    ) -> AppResult<Announced> {
        let instance = wanted.key.presence_name(&wanted.me, window);
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let info = ServiceInfo::new(
            OWN_SERVICE_TYPE,
            &instance,
            &format!("{instance}.local."),
            (),
            port,
            &[("v", OWN_VERSION)][..],
        )
        .map_err(mdns_error)?
        .enable_addr_auto();
        let fullname = info.get_fullname().to_owned();
        daemon.register(info).map_err(mdns_error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let nearby = Arc::clone(self);
        let flag = Arc::clone(&stop);
        thread::spawn(move || nearby.listen_for_own(&listener, &flag));
        Ok(Announced { fullname, stop })
    }

    /// Whether this computer is announced to the user's devices now: they
    /// can reach it.
    pub(super) fn announced(&self) -> bool {
        self.lock()
            .presence
            .as_ref()
            .is_some_and(|presence| presence.announced.is_some())
    }

    fn stop_presence(&self) {
        let mut inner = self.lock();
        if let Some(presence) = inner.presence.take() {
            if let Some(announced) = &presence.announced {
                announced.stop.store(true, Ordering::SeqCst);
            }
            if let Some(daemon) = &inner.mdns {
                if let Some(announced) = &presence.announced {
                    let _ = daemon.unregister(&announced.fullname);
                }
                let _ = daemon.stop_browse(OWN_SERVICE_TYPE);
            }
        }
        inner.own_found.clear();
        drop(inner);
        self.changed();
    }

    fn listen_for_own(self: Arc<Self>, listener: &TcpListener, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, from)) => self.incoming(stream, from, true),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(150));
                }
                Err(error) => {
                    log::warn!("nearby: accept failed: {error}");
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
    }

    /// An mDNS event for the user's devices; `false` once browsing stopped.
    fn found_own(&self, event: ServiceEvent) -> bool {
        let mut inner = self.lock();
        let Some(presence) = inner.presence.as_ref() else {
            return false;
        };
        match event {
            ServiceEvent::ServiceResolved(service) => {
                let instance = service
                    .fullname
                    .strip_suffix(&format!(".{OWN_SERVICE_TYPE}"))
                    .unwrap_or_default();
                let mine = presence
                    .announced
                    .as_ref()
                    .is_some_and(|announced| announced.fullname == service.fullname);
                if mine || service.get_property_val_str("v") != Some(OWN_VERSION) {
                    return true;
                }
                let Some(key) =
                    presence
                        .key
                        .recognize(instance, &presence.devices, presence.window)
                else {
                    return true;
                };
                let addresses = addresses_of(&service);
                if addresses.is_empty() {
                    return true;
                }
                inner
                    .own_found
                    .insert(service.fullname.clone(), OwnFound { key, addresses });
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                if inner.own_found.remove(&fullname).is_none() {
                    return true;
                }
            }
            ServiceEvent::SearchStopped(_) => return false,
            _ => return true,
        }
        drop(inner);
        self.changed();
        true
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
