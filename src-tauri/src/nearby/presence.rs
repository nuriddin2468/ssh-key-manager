//! Being reachable by the user's own devices.
//!
//! While the vault is unlocked, there is another of the user's devices, and
//! the user didn't turn it off, the app listens on a TCP port and announces
//! it as `_sshkm-own._tcp`. The instance name is the device's presence
//! name for the current ten minutes ([`OwnKey::presence_name`]), and the
//! TXT record has nothing but the version ([`OWN_VERSION`]). Others see a
//! name that changes and says nothing; the user's devices can tell whose it
//! is. The port is picked anew each window too ([`ports`]). On it only a
//! sync is taken, and only from one of the user's devices: the handshake
//! there mixes in a key from the vault, so anyone else fails it before this
//! computer sends anything, its device key included.
//!
//! After a device was marked lost the others move to a new key one by one
//! ([`super::losses`]). While one of them is on an earlier key, this
//! computer has a name under that one too, for the same port.
//!
//! The app also browses for the same service, to tell the user which of
//! their devices are reachable and to have their addresses for a sync.
//! With automatic sync on, it browses while the vault is unlocked even when
//! the user turned announcing off: browsing announces nothing, and this
//! computer then connects to the others itself ([`super::auto`]).
//!
//! [`OwnKey::presence_name`]: sshkm_core::p2p::own::OwnKey::presence_name

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mdns_sd::{ServiceEvent, ServiceInfo};
use sshkm_core::ErrorCode;
use sshkm_core::p2p::PeerKey;
use sshkm_core::p2p::conversation::store;
use sshkm_core::p2p::own::{OwnKey, window};
use sshkm_core::vault::Vault;

use super::{Inner, Meets, Nearby, addresses_of, mdns, mdns_error, ports};
use crate::error::AppResult;

/// The mDNS service type the user's devices announce to each other.
pub const OWN_SERVICE_TYPE: &str = "_sshkm-own._tcp.local.";
/// How often the app checks whether it should be announced.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// What `v` says in the record: `2` since the handshake between own
/// devices mixes in their key; a device announced otherwise is one this
/// version can't sync with.
const OWN_VERSION: &str = "2";
/// Most announcements of the type kept that are none of the user's devices
/// (yet).
const MAX_SEEN: usize = 256;

/// Looking for the user's devices, and this computer announced to them
/// unless the user turned that off.
pub(super) struct Presence {
    wanted: Wanted,
    window: u64,
    pub announced: Option<Announced>,
}

/// This computer, announced to the user's devices.
pub(super) struct Announced {
    port: u16,
    /// Its mDNS names for the window, by the name of the key each is under.
    names: BTreeMap<String, String>,
    stop: Arc<AtomicBool>,
}

/// One of the user's devices, found on the network.
pub(super) struct OwnFound {
    /// Which one, and the key it is announced under.
    pub meets: Meets,
    pub addresses: Vec<SocketAddr>,
}

/// What this computer should be announced as, read from the vault.
struct Wanted {
    /// The keys the user's devices are recognised by, the current one first:
    /// all that this vault keeps, as one put back from an older file may be
    /// on any of them.
    keys: Vec<OwnKey>,
    /// Those of them to be announced under: the current one, and any that
    /// one of the devices was last on.
    announce: Vec<OwnKey>,
    me: PeerKey,
    /// The user's other devices, to recognise.
    devices: Vec<PeerKey>,
}

impl Wanted {
    /// From `vault`, for this computer, `me`; `None` when it isn't one of
    /// the user's devices, or there is no other.
    fn of(vault: &Vault, data_dir: &Path, me: PeerKey) -> Option<Self> {
        let own = vault.own_devices();
        let devices: Vec<PeerKey> = own
            .iter()
            .filter_map(|device| PeerKey::from_base64(&device.key).ok())
            .filter(|key| *key != me)
            .collect();
        (vault.is_own_device(&me) && !devices.is_empty()).then(|| Self {
            keys: vault.own_keys(),
            announce: vault.own_keys_for(&store::keys_on(data_dir, &own, &me)),
            me,
            devices,
        })
    }

    /// Whose name `instance` is around `window`, and under which key.
    fn recognize(&self, instance: &str, window: u64) -> Option<Meets> {
        self.keys.iter().find_map(|key| {
            Some(Meets {
                peer: key.recognize(instance, &self.devices, window)?,
                under: key.clone(),
            })
        })
    }

    /// How far from the current key `under` is.
    fn rank(&self, under: &OwnKey) -> usize {
        self.keys
            .iter()
            .position(|key| key.name() == under.name())
            .unwrap_or(usize::MAX)
    }
}

/// The name of an own device's announcement in its `fullname`.
fn instance(fullname: &str) -> &str {
    fullname
        .strip_suffix(&format!(".{OWN_SERVICE_TYPE}"))
        .unwrap_or_default()
}

impl Inner {
    /// Matches the announcements seen with the user's devices as they are
    /// now: after a new key, or a device added or gone.
    fn recognize_seen(&mut self) {
        let Some(presence) = self.presence.as_ref() else {
            return;
        };
        let devices = &presence.wanted.devices;
        self.own_found.retain(|_, found| {
            devices.contains(&found.meets.peer)
                && presence.wanted.rank(&found.meets.under) != usize::MAX
        });
        let known: Vec<(String, OwnFound)> = self
            .own_seen
            .iter()
            .filter_map(|(fullname, addresses)| {
                let meets = presence
                    .wanted
                    .recognize(instance(fullname), presence.window)?;
                let addresses = addresses.clone();
                Some((fullname.clone(), OwnFound { meets, addresses }))
            })
            .collect();
        for (fullname, found) in known {
            self.own_seen.remove(&fullname);
            self.own_found.insert(fullname, found);
        }
    }

    /// The user's devices found, or `only` that one, each under the latest
    /// key it is announced under, with its addresses.
    pub(super) fn own_targets(&self, only: Option<&PeerKey>) -> Vec<(Meets, Vec<SocketAddr>)> {
        let rank = |under: &OwnKey| {
            self.presence
                .as_ref()
                .map_or(usize::MAX, |presence| presence.wanted.rank(under))
        };
        let mut targets: Vec<(Meets, Vec<SocketAddr>)> = Vec::new();
        for found in self.own_found.values() {
            if only.is_some_and(|only| *only != found.meets.peer) {
                continue;
            }
            let Some((meets, addresses)) = targets
                .iter_mut()
                .find(|(meets, _)| meets.peer == found.meets.peer)
            else {
                targets.push((found.meets.clone(), found.addresses.clone()));
                continue;
            };
            let (this, best) = (rank(&found.meets.under), rank(&meets.under));
            if this < best {
                *meets = found.meets.clone();
                addresses.clone_from(&found.addresses);
            } else if this == best {
                addresses.extend(&found.addresses);
            }
        }
        targets
    }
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

    /// The user's devices, or the keys to meet them under, may be others
    /// now: the announcement follows at the next look, within
    /// [`CHECK_EVERY`].
    pub fn presence_due(&self) {
        self.presence_due.store(true, Ordering::SeqCst);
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
        let due = self.presence_due.swap(false, Ordering::SeqCst);
        if running == Some((current_window, reachable)) && !due {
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

    /// The keys and the devices, if this computer is one of the user's
    /// devices and there is another. A vault without the key own devices
    /// share gets one now.
    fn wanted(&self) -> Option<Wanted> {
        let me = self.identity().ok()?.public();
        let state = self.state().ok()?;
        let app = self.app().ok()?;
        let read = || {
            state
                .vault
                .with_quietly(app, |vault| Ok(Wanted::of(vault, &self.data_dir, me)))
                .ok()
                .flatten()
        };
        let mut wanted = read()?;
        if wanted.keys.is_empty() {
            self.ensure_own_key().ok()?;
            wanted = read()?;
        }
        (!wanted.keys.is_empty()).then_some(wanted)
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
    /// `announce`, announces this computer under its names for it, on a
    /// port picked anew each window, so neither the name nor the port links one window
    /// to the next. Within a window the port stays, and only names come and
    /// go.
    fn start_presence(
        self: &Arc<Self>,
        wanted: Wanted,
        window: u64,
        announce: bool,
    ) -> AppResult<()> {
        let mut inner = self.lock();
        let daemon = mdns(&mut inner)?;
        let old = inner.presence.take();
        let fresh = old.is_none();
        let kept = match old {
            Some(Presence {
                window: before,
                announced: Some(announced),
                ..
            }) => {
                if before == window && announce {
                    Some(announced)
                } else {
                    announced.end(&daemon);
                    None
                }
            }
            _ => None,
        };
        let announced = if announce {
            let mut announced = match kept {
                Some(announced) => announced,
                None => self.listen_own()?,
            };
            if let Err(error) = announced.name(&daemon, &wanted, window) {
                announced.end(&daemon);
                return Err(error);
            }
            Some(announced)
        } else {
            None
        };
        inner.presence = Some(Presence {
            wanted,
            window,
            announced,
        });
        inner.recognize_seen();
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

    /// Listens for the user's devices, on a port nothing names yet.
    fn listen_own(self: &Arc<Self>) -> AppResult<Announced> {
        let listener = ports::listen()?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let nearby = Arc::clone(self);
        let flag = Arc::clone(&stop);
        thread::spawn(move || nearby.listen_for_own(&listener, &flag));
        Ok(Announced {
            port,
            names: BTreeMap::new(),
            stop,
        })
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
        if let Some(presence) = inner.presence.take()
            && let Some(daemon) = &inner.mdns
        {
            if let Some(announced) = presence.announced {
                announced.end(daemon);
            }
            let _ = daemon.stop_browse(OWN_SERVICE_TYPE);
        }
        inner.own_found.clear();
        inner.own_seen.clear();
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
                let mine = presence.announced.as_ref().is_some_and(|announced| {
                    announced
                        .names
                        .values()
                        .any(|name| *name == service.fullname)
                });
                if mine || service.get_property_val_str("v") != Some(OWN_VERSION) {
                    return true;
                }
                let addresses = addresses_of(&service);
                if addresses.is_empty() {
                    return true;
                }
                let meets = presence
                    .wanted
                    .recognize(instance(&service.fullname), presence.window);
                let fullname = service.fullname.clone();
                let Some(meets) = meets else {
                    // Maybe one of the user's under a key this computer
                    // gets later: it isn't told again by itself.
                    if inner.own_seen.len() < MAX_SEEN {
                        inner.own_seen.insert(fullname, addresses);
                    }
                    return true;
                };
                inner
                    .own_found
                    .insert(fullname, OwnFound { meets, addresses });
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                inner.own_seen.remove(&fullname);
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

impl Announced {
    /// Brings the names of `window` in line with the keys of `wanted`: one
    /// under each, all for the same port.
    fn name(
        &mut self,
        daemon: &mdns_sd::ServiceDaemon,
        wanted: &Wanted,
        window: u64,
    ) -> AppResult<()> {
        let keys: Vec<String> = wanted.announce.iter().map(OwnKey::name).collect();
        self.names.retain(|key, fullname| {
            let stays = keys.contains(key);
            if !stays {
                let _ = daemon.unregister(fullname);
            }
            stays
        });
        for (key, name) in wanted.announce.iter().zip(keys) {
            if self.names.contains_key(&name) {
                continue;
            }
            let instance = key.presence_name(&wanted.me, window);
            let info = ServiceInfo::new(
                OWN_SERVICE_TYPE,
                &instance,
                &format!("{instance}.local."),
                (),
                self.port,
                &[("v", OWN_VERSION)][..],
            )
            .map_err(mdns_error)?
            .enable_addr_auto();
            let fullname = info.get_fullname().to_owned();
            daemon.register(info).map_err(mdns_error)?;
            self.names.insert(name, fullname);
        }
        Ok(())
    }

    /// Takes the names back and stops listening.
    fn end(&self, daemon: &mdns_sd::ServiceDaemon) {
        for fullname in self.names.values() {
            let _ = daemon.unregister(fullname);
        }
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use sshkm_core::p2p::Identity;
    use sshkm_core::p2p::conversation::SyncState;
    use sshkm_core::p2p::conversation::sync::OnKey;
    use sshkm_core::vault::VaultPaths;

    use super::*;

    const WINDOW: u64 = 1000;

    fn key(seed: u8) -> OwnKey {
        OwnKey::from_seed(&[seed; 32])
    }

    fn device() -> PeerKey {
        Identity::generate().unwrap().public()
    }

    /// An app that looks for `devices` under `keys`.
    fn looking(keys: Vec<OwnKey>, devices: Vec<PeerKey>) -> Nearby {
        let nearby = Nearby::new(std::env::temp_dir().join("sshkm-no-nearby"));
        nearby.lock().presence = Some(Presence {
            wanted: Wanted {
                announce: keys.clone(),
                keys,
                me: device(),
                devices,
            },
            window: WINDOW,
            announced: None,
        });
        nearby
    }

    fn fullname(key: &OwnKey, device: &PeerKey) -> String {
        format!("{}.{OWN_SERVICE_TYPE}", key.presence_name(device, WINDOW))
    }

    fn at(port: u16) -> Vec<SocketAddr> {
        vec![(Ipv4Addr::new(192, 168, 1, 20), port).into()]
    }

    #[test]
    fn a_device_is_dialled_under_its_latest_key() {
        let (new, old) = (key(2), key(1));
        let (both, behind) = (device(), device());
        let nearby = looking(vec![new.clone(), old.clone()], vec![both, behind]);
        {
            let mut inner = nearby.lock();
            for (key, device, port) in [(&old, &both, 1), (&new, &both, 2), (&old, &behind, 3)] {
                inner.own_seen.insert(fullname(key, device), at(port));
            }
            inner.recognize_seen();
            assert!(inner.own_seen.is_empty());
        }
        let inner = nearby.lock();
        let target = |device| {
            let targets = inner.own_targets(Some(device));
            assert_eq!(targets.len(), 1);
            (targets[0].0.under.name(), targets[0].1.clone())
        };
        assert_eq!(target(&both), (new.name(), at(2)));
        assert_eq!(target(&behind), (old.name(), at(3)));
        assert_eq!(inner.own_targets(None).len(), 2);
        assert!(inner.own_targets(Some(&device())).is_empty());
    }

    #[test]
    fn a_device_back_on_an_earlier_key_is_recognised_though_nothing_is_announced_under_it() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let mut vault = Vault::create(&paths, &"master".into()).unwrap().0;
        let (me, other) = (device(), device());
        assert!(Wanted::of(&vault, dir.path(), me).is_none());
        vault.add_own_device(&me, "Here").unwrap();
        assert!(Wanted::of(&vault, dir.path(), me).is_none());
        vault.add_own_device(&other, "Desktop").unwrap();
        vault.make_own_key(dir.path()).unwrap();
        let old = vault.own_key().unwrap();
        vault.renew_own_key(&[]).unwrap();
        let new = vault.own_key().unwrap();
        // The last sync was under the new key; its vault's file was put back
        // from before it since.
        let state = SyncState {
            own_key: Some(OnKey {
                name: new.name(),
                renews: true,
                keeps: None,
            }),
            ..SyncState::default()
        };
        store::save(dir.path(), &other, &state).unwrap();
        let wanted = Wanted::of(&vault, dir.path(), me).unwrap();
        let names = |keys: &[OwnKey]| keys.iter().map(OwnKey::name).collect::<Vec<_>>();
        assert_eq!(names(&wanted.announce), [new.name()]);
        assert_eq!(names(&wanted.keys), [new.name(), old.name()]);
        let meets = wanted
            .recognize(&old.presence_name(&other, WINDOW), WINDOW)
            .unwrap();
        assert_eq!((meets.peer, meets.under.name()), (other, old.name()));
    }

    #[test]
    fn an_announcement_seen_before_its_key_counts_once_the_key_is_here() {
        let (new, old, other) = (key(2), key(1), device());
        let nearby = looking(vec![old.clone()], vec![other]);
        let mut inner = nearby.lock();
        inner.own_seen.insert(fullname(&new, &other), at(1));
        inner.recognize_seen();
        assert!(inner.own_found.is_empty());
        assert_eq!(inner.own_seen.len(), 1);
        inner.presence.as_mut().unwrap().wanted.keys = vec![new.clone(), old];
        inner.recognize_seen();
        assert_eq!(inner.own_targets(None)[0].0.under.name(), new.name());
        // One no longer the user's isn't dialled, though it still shows.
        inner.presence.as_mut().unwrap().wanted.devices.clear();
        inner.recognize_seen();
        assert!(inner.own_targets(None).is_empty());
    }
}
