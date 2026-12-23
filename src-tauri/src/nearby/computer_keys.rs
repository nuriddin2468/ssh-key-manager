//! The SSH keys of the user's computers: this one tells the others which it
//! has, in its device record (`sshKeys`, see `sshkm_core::vault`), and
//! remembers what the others told. If a computer is lost, the others then
//! know what to take off servers.
//!
//! - **Told by itself**, public halves only: once the vault is unlocked,
//!   when a file in `~/.ssh` changes, and before each sync. The vault is
//!   saved only when the list changed.
//! - **Remembered** in `nearby.json`, never synced: the keys seen in each
//!   other device's record, a phone's too, since a key deleted there may still be on
//!   servers and whoever holds a lost computer could empty its list; and
//!   what each computer told in a sync with it, as any other device could
//!   have written its record. When there is no more room, nothing another
//!   device says pushes out what a computer said itself.
//! - **Lost devices** marked so on this computer are kept there too: an
//!   older vault file put back would have them as the user's again, and
//!   they are marked lost in it once more.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sshkm_core::agent::{AgentClient, AgentProblem};
use sshkm_core::config::SshConfig;
use sshkm_core::keys::{self, KeyFile};
use sshkm_core::p2p::conversation::losses::Here;
use sshkm_core::p2p::conversation::store;
use sshkm_core::p2p::{Identity, PeerKey};
use sshkm_core::paths::{SshPaths, expand_tilde_in};
use sshkm_core::vault::{
    ComputerKey, ComputerKeys, DeviceKind, MAX_COMPUTER_KEYS, OwnDevice, Vault,
};

use super::Nearby;
use super::items::included;
use super::phone_keys::keep_latest;
use crate::error::{AppError, AppResult};
use crate::watcher::{QUIET, debounce};

/// How long one SSH agent may take to say what it holds, and all of them:
/// the other device waits meanwhile.
const AGENT_TIMEOUT: Duration = Duration::from_secs(2);
const AGENTS_TIMEOUT: Duration = Duration::from_secs(3);
/// How long what the agents said stands for the next sync: starting one
/// asks more than once.
const FRESH: Duration = Duration::from_secs(60);
/// How long an agent that can't be asked counts as holding what it held.
const HELD_FOR: u64 = 30 * 24 * 60 * 60;
/// Most keys remembered for a computer, and of an agent.
const KEYS_KEPT: usize = 64;
/// Most computers whose keys are remembered.
pub(super) const COMPUTERS_KEPT: usize = 64;

/// The SSH keys this computer saw for another of the user's devices.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ComputerKeysSeen {
    device: String,
    /// Every key its record had here, the first seen first.
    #[serde(default)]
    keys: Vec<KeySeen>,
    /// There were more keys than are remembered.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    missed: bool,
    /// What it told in a sync with it, last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    told: Option<Told>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeySeen {
    /// `<type> <base64>`.
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    agent: bool,
    /// The computer told it itself, at some time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    said: bool,
}

impl ComputerKeysSeen {
    pub(super) fn device(&self) -> &str {
        &self.device
    }

    /// The keys seen, told lately or not.
    pub(super) fn keys(&self) -> impl Iterator<Item = ComputerKey> {
        self.keys.iter().filter_map(|key| {
            let known = ComputerKey::of_agent(&key.key)?;
            Some(ComputerKey {
                name: key.name.clone(),
                agent: key.agent,
                ..known
            })
        })
    }

    /// The computer itself said last that it has the key of `fingerprint`.
    pub(super) fn says_it_has(&self, fingerprint: &str) -> bool {
        self.told
            .as_ref()
            .is_some_and(|told| told.keys.iter().any(|key| key == fingerprint))
    }

    /// It may have the key of `fingerprint`: it said so last, or its record
    /// told it at some time and the device itself never did.
    pub(super) fn may_have(&self, fingerprint: &str) -> bool {
        self.says_it_has(fingerprint)
            || self
                .keys
                .iter()
                .filter(|key| !key.said)
                .filter_map(|key| ComputerKey::of_agent(&key.key))
                .any(|key| key.fingerprint == fingerprint)
    }

    /// It said itself which keys it has, and that there are no others.
    pub(super) fn told_all(&self) -> bool {
        self.told.as_ref().is_some_and(|told| !told.more)
    }

    /// It has, or had, keys that aren't among those seen.
    pub(super) fn may_have_more(&self) -> bool {
        self.missed || self.told.as_ref().is_some_and(|told| told.more)
    }
}

/// A computer's own word on its keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Told {
    /// Their fingerprints.
    keys: Vec<String>,
    /// It has, or may have, others.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    more: bool,
}

/// What one of this computer's SSH agents said last. It stands while the
/// agent can't be asked, such as before 1Password has started: its keys
/// aren't gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AgentKeys {
    /// Its socket; `None` for the session's agent, whose socket is another
    /// one after each start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    socket: Option<String>,
    /// `<type> <base64>`.
    keys: Vec<String>,
    /// It holds others that can't be told.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    more: bool,
    /// Since when it can't be asked, in seconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    silent: Option<u64>,
}

/// A device marked lost on this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LossKept {
    /// Its device key, standard base64.
    pub device: String,
    /// When: RFC 3339, UTC.
    pub lost: String,
}

/// Asks the thread that keeps the records up to date to look again.
#[derive(Default)]
pub(super) struct Records {
    signal: Mutex<Option<Sender<()>>>,
    /// This computer's own keys may have changed, not the vault alone.
    keys: AtomicBool,
    /// When this computer's own keys were looked at last.
    looked: Mutex<Option<Instant>>,
    /// The fingerprints of all found, however many, and when: a record tells
    /// only so many.
    mine: Mutex<Option<(Instant, BTreeSet<String>)>>,
}

/// What [`tend`] did to the vault.
#[derive(Debug, Default, PartialEq, Eq)]
struct Tended {
    /// This computer's list changed.
    told: bool,
    /// Devices marked lost again.
    lost_again: Vec<PeerKey>,
    /// The key the user's devices share is a new one.
    renewed: bool,
}

impl Tended {
    fn changed(&self) -> bool {
        self.told || self.renewed || !self.lost_again.is_empty()
    }
}

/// Marks lost again what is live in `vault` though it was `lost`: returns
/// those devices. One that fails doesn't keep the others from it.
fn mark_again(vault: &mut Vault, me: PeerKey, lost: &[LossKept]) -> Vec<PeerKey> {
    let mut again = Vec::new();
    for loss in lost {
        let Some(device) = PeerKey::from_base64(&loss.device)
            .ok()
            .filter(|device| *device != me)
        else {
            continue;
        };
        match vault.mark_lost_again(&loss.device, &loss.lost) {
            Ok(true) => again.push(device),
            Ok(false) => {}
            Err(error) => log::warn!("nearby: a lost device is one of the user's again: {error}"),
        }
    }
    again
}

/// [`mark_again`]; then renews the shared key if a lost device may have it,
/// and tells this computer's `keys`. `here` is this computer, `me`.
fn tend(
    vault: &mut Vault,
    me: &Identity,
    here: &Here<'_>,
    lost: &[LossKept],
    keys: Option<&ComputerKeys>,
) -> Tended {
    let mut done = Tended {
        lost_again: mark_again(vault, me.public(), lost),
        ..Tended::default()
    };
    match here.renew_overdue(vault) {
        Ok(renewed) => done.renewed = renewed,
        Err(error) => log::warn!("nearby: a lost device may have the shared key: {error}"),
    }
    if let Some(keys) = keys {
        match vault.set_own_ssh_keys(me, keys) {
            Ok(told) => done.told = told,
            Err(error) => log::warn!("nearby: this computer's keys were not told: {error}"),
        }
    }
    done
}

/// [`tend`], saved. When the save fails, the list isn't told and the next
/// look tries again; the lost devices stay lost in memory at least.
fn tend_saved(
    vault: &mut Vault,
    me: &Identity,
    here: &Here<'_>,
    lost: &[LossKept],
    keys: Option<&ComputerKeys>,
    backup_dir: &Path,
) -> AppResult<Tended> {
    let before = vault.snapshot();
    let done = tend(vault, me, here, lost, keys);
    if done.changed()
        && let Err(error) = vault.save_auto(backup_dir)
    {
        vault.restore(before);
        // The file itself, if it changed after all.
        let _ = vault.refresh();
        mark_again(vault, me.public(), lost);
        return Err(error.into());
    }
    Ok(done)
}

/// Adds the keys the records of the user's other devices tell to those
/// `seen`; returns whether anything changed. A phone's one key too: it
/// changes with the app made anew, and any device can write another's record.
pub(super) fn see(seen: &mut Vec<ComputerKeysSeen>, me: &str, devices: &[OwnDevice]) -> bool {
    let mut changed = false;
    for device in devices.iter().filter(|device| device.key != me) {
        let told = device.ssh_keys.iter().flat_map(|told| told.keys.clone());
        let phone = device
            .ssh_key
            .as_ref()
            .filter(|_| device.kind == DeviceKind::Phone)
            .and_then(|key| ComputerKey::of_file(&key.public_key, ""));
        for key in told.chain(phone) {
            if let Some(entry) = entry(seen, &device.key, false) {
                changed |= remember_key(entry, &key, false);
            }
        }
    }
    changed
}

/// Takes `keys` as what `device` itself told; returns whether that is new.
pub(super) fn hear(seen: &mut Vec<ComputerKeysSeen>, device: &str, keys: &ComputerKeys) -> bool {
    let told = Told {
        keys: keys
            .keys
            .iter()
            .map(|key| key.fingerprint.clone())
            .collect(),
        more: keys.more,
    };
    let Some(entry) = entry(seen, device, true) else {
        return false;
    };
    let mut changed = entry.told.as_ref() != Some(&told);
    entry.told = Some(told);
    for key in &keys.keys {
        changed |= remember_key(entry, key, true);
    }
    changed
}

/// What is remembered of `device`. With no room left, only a computer that
/// speaks for itself gets in, in place of the latest one known by another
/// device's word alone: a device can make up any number of those.
fn entry<'a>(
    seen: &'a mut Vec<ComputerKeysSeen>,
    device: &str,
    itself: bool,
) -> Option<&'a mut ComputerKeysSeen> {
    if let Some(at) = seen.iter().position(|entry| entry.device == device) {
        return seen.get_mut(at);
    }
    if seen.len() >= COMPUTERS_KEPT {
        if !itself {
            return None;
        }
        let at = seen.iter().rposition(|entry| entry.told.is_none())?;
        seen.remove(at);
    }
    seen.push(ComputerKeysSeen {
        device: device.to_owned(),
        ..ComputerKeysSeen::default()
    });
    seen.last_mut()
}

/// Remembers `key`, which the user found for `device`. It gets in with no
/// room left too: in place of the latest one the computer never told itself,
/// if there is one.
pub(super) fn found(seen: &mut Vec<ComputerKeysSeen>, device: &str, key: &ComputerKey) -> bool {
    let Some(entry) = entry(seen, device, true) else {
        return false;
    };
    if entry.keys.iter().any(|seen| seen.key == key.public_key) {
        return false;
    }
    if entry.keys.len() >= KEYS_KEPT {
        let unsaid = entry.keys.iter().rposition(|key| !key.said);
        entry.keys.remove(unsaid.unwrap_or(KEYS_KEPT - 1));
        entry.missed = true;
    }
    remember_key(entry, key, false)
}

/// Remembers `key`, which the computer `itself` told or its record as
/// another device sent it. With no room left, only its own word gets in, in
/// place of the latest key it never told itself; but the first ones stay
/// whoever told them, as the computer may have changed hands since.
fn remember_key(entry: &mut ComputerKeysSeen, key: &ComputerKey, itself: bool) -> bool {
    if let Some(seen) = entry.keys.iter_mut().find(|k| k.key == key.public_key) {
        let news = itself && !seen.said;
        seen.said |= itself;
        return news;
    }
    if entry.keys.len() >= KEYS_KEPT {
        let news = !entry.missed;
        entry.missed = true;
        let Some(at) = entry
            .keys
            .iter()
            .rposition(|key| !key.said)
            .filter(|at| itself && *at >= MAX_COMPUTER_KEYS)
        else {
            return news;
        };
        entry.keys.remove(at);
    }
    entry.keys.push(KeySeen {
        key: key.public_key.clone(),
        name: key.name.clone(),
        agent: key.agent,
        said: itself,
    });
    true
}

/// The SSH keys this computer has: those of the key pairs in `~/.ssh` and of
/// those its config uses from elsewhere, those its agents hold, and last, as
/// not all may fit, those of backup copies and in folders of `~/.ssh`.
/// `session` is the agent of the user's session. An agent that can't be
/// asked counts for a while as holding what it `held`, which is then what
/// each holds at `now` (seconds since 1970). With whether it has, or may
/// have, others that can't be told. `None` when `~/.ssh` can't be read: what
/// was told before then stays.
fn own_keys(
    paths: &SshPaths,
    session: Option<&AgentClient>,
    held: &mut Vec<AgentKeys>,
    now: u64,
) -> Option<(Vec<ComputerKey>, bool)> {
    let scanned = keys::scan(&paths.dir).ok()?;
    let mut more = scanned.skipped.iter().any(|file| file.reason.may_be_key());
    let (configs, config_read) = match SshConfig::load(&paths.config) {
        Ok(config) => {
            let mut configs = included(&config, paths);
            configs.push(config);
            (configs, true)
        }
        Err(_) => (Vec::new(), false),
    };
    more |= !config_read;
    let mut files: Vec<KeyFile> = scanned
        .keys
        .into_iter()
        .filter(|key| key.private_path.is_some())
        .map(|key| KeyFile {
            name: key.name,
            public_key: key.public_key,
        })
        .collect();
    // Many hosts may use the same one.
    let mut elsewhere = BTreeSet::new();
    for usage in configs.iter().flat_map(|c| c.identity_usage(paths)) {
        if !usage.resolved {
            // A place only `ssh` can tell.
            more = true;
        } else if usage.exists && Path::new(&usage.path).parent() != Some(paths.dir.as_path()) {
            elsewhere.insert(usage.path);
        }
    }
    for path in elsewhere {
        match keys::private_key(Path::new(&path)) {
            Ok(key) => files.extend(key),
            Err(_) => more = true,
        }
    }
    let mut found = keys_of(&files, &mut more);
    let (named, unknown) = named_agents(&configs, paths);
    more |= unknown;
    let mut agents = vec![(session, None)];
    for agent in &named {
        if session.is_none_or(|session| session.socket() != agent.socket()) {
            let socket = agent.socket().to_string_lossy().into_owned();
            agents.push((Some(agent), Some(socket)));
        }
    }
    if !config_read {
        // Which agents it names isn't known: those it named last.
        let sockets = held.iter().filter_map(|agent| agent.socket.clone());
        agents.extend(sockets.map(|socket| (None, Some(socket))));
    }
    let deadline = Instant::now() + AGENTS_TIMEOUT;
    let mut holding = Vec::new();
    for (agent, socket) in agents {
        let answer = agent.map_or(Answer::NotRunning, |agent| ask(agent, deadline));
        let not_told = match &answer {
            Answer::Holds { more, .. } => *more,
            // Named in the config, it most likely holds something.
            Answer::NotRunning => socket.is_some(),
            Answer::Silent => true,
        };
        let agent = if let Answer::Holds { keys, more } = answer {
            Some(AgentKeys {
                socket,
                keys,
                more,
                silent: None,
            })
        } else {
            held.iter()
                .find(|agent| agent.socket == socket)
                .map(|agent| AgentKeys {
                    silent: agent.silent.or(Some(now)),
                    ..agent.clone()
                })
                .filter(|agent| agent.silent.is_none_or(|since| now < since + HELD_FOR))
        };
        if let Some(agent) = agent {
            more |= agent.more;
            let lines = agent.keys.iter();
            found.extend(lines.filter_map(|line| ComputerKey::of_agent(line)));
            holding.push(agent);
        } else {
            more |= not_told;
        }
    }
    *held = holding;
    let unlisted = keys::unlisted(&paths.dir);
    more |= unlisted.more;
    found.extend(keys_of(&unlisted.keys, &mut more));
    Some((found, more))
}

/// The keys of `files`; `more` is set when one can't be told: an old
/// encrypted key without its `.pub` file.
fn keys_of(files: &[KeyFile], more: &mut bool) -> Vec<ComputerKey> {
    let mut keys = Vec::new();
    for file in files {
        let line = file.public_key.as_deref();
        match line.and_then(|line| ComputerKey::of_file(line, &file.name)) {
            Some(key) => keys.push(key),
            None => *more = true,
        }
    }
    keys
}

/// The agents this computer's `ssh` is told to ask by `configs`
/// (`IdentityAgent`, as for 1Password), besides the session's; and whether
/// one is named in a way only `ssh` can tell.
fn named_agents(configs: &[SshConfig], paths: &SshPaths) -> (Vec<AgentClient>, bool) {
    let named: BTreeSet<String> = configs
        .iter()
        .flat_map(|config| {
            let hosts = config.hosts().into_iter().flat_map(|host| host.options);
            config.global_options().into_iter().chain(hosts)
        })
        .filter(|option| option.key.eq_ignore_ascii_case("IdentityAgent"))
        .map(|option| option.value)
        .filter(|value| !value.eq_ignore_ascii_case("none") && value != "SSH_AUTH_SOCK")
        .collect();
    let mut agents: Vec<AgentClient> = Vec::new();
    let mut unknown = false;
    for value in named {
        if value.starts_with('$') || value.contains(['%', '{']) {
            unknown = true;
            continue;
        }
        let agent = AgentClient::new(expand_tilde_in(&value, &paths.home));
        if !agents.contains(&agent) {
            agents.push(agent);
        }
    }
    (agents, unknown)
}

/// What an SSH agent says.
enum Answer {
    /// The keys it holds, `<type> <base64>`, and whether it has others.
    Holds { keys: Vec<String>, more: bool },
    /// Nothing answers at its socket: it holds none, as far as `ssh` goes.
    NotRunning,
    /// It didn't say.
    Silent,
}

/// Asks `agent` which keys it holds, until `deadline`. That brings up no
/// prompt (1Password answers from the public halves it keeps while locked);
/// only signing does.
fn ask(agent: &AgentClient, deadline: Instant) -> Answer {
    let agent = || {
        let left = deadline.saturating_duration_since(Instant::now());
        (!left.is_zero()).then(|| agent.clone().with_timeout(left.min(AGENT_TIMEOUT)))
    };
    let Some(status) = agent().map(|agent| agent.status()) else {
        return Answer::Silent;
    };
    if !status.available {
        return match status.error {
            Some(
                AgentProblem::NotConfigured
                | AgentProblem::NotFound
                | AgentProblem::ConnectionRefused,
            ) => Answer::NotRunning,
            _ => Answer::Silent,
        };
    }
    let Some(Ok(identities)) = agent().map(|agent| agent.list()) else {
        return Answer::Silent;
    };
    let mut keys = Vec::new();
    let mut more = false;
    // A certificate comes with its key; a server trusts who signed it.
    for identity in identities.iter().filter(|identity| !identity.certificate) {
        match ComputerKey::of_agent(&identity.public_key) {
            Some(key) if keys.len() < KEYS_KEPT => keys.push(key.public_key),
            _ => more = true,
        }
    }
    keys.sort();
    Answer::Holds { keys, more }
}

impl Nearby {
    /// Keeps this computer's device record as it should be, for the life of
    /// the app: looks whenever [`Self::records_due`] says to.
    pub(super) fn watch_records(self: Arc<Self>) {
        let (signal, signals) = mpsc::channel();
        *self
            .records
            .signal
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(signal);
        thread::spawn(move || {
            debounce(&signals, QUIET, || {
                let keys = self.records.keys.swap(false, Ordering::SeqCst);
                self.tend_records(keys);
            });
        });
    }

    /// The vault was unlocked or changed, or with `keys` a file in `~/.ssh`
    /// did.
    pub(super) fn records_due(&self, keys: bool) {
        if keys {
            self.records.keys.store(true, Ordering::SeqCst);
        }
        let signal = self
            .records
            .signal
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(signal) = signal.as_ref() {
            let _ = signal.send(());
        }
    }

    /// Brings the records up to date for a sync, which tells the other
    /// device this computer's keys as they are now. What was looked at a
    /// moment ago isn't looked at again.
    pub(super) fn tend_for_sync(&self) {
        let looked = *self
            .records
            .looked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let fresh = looked.is_some_and(|at| at.elapsed() < FRESH)
            && !self.records.keys.load(Ordering::SeqCst);
        self.tend_records(!fresh);
    }

    /// Brings the vault's device records and what this computer remembers
    /// of them up to date; with `keys`, this computer's own keys too. Best
    /// effort: the next unlock, change or sync tries again.
    fn tend_records(&self, keys: bool) {
        if let Err(error) = self.try_tend_records(keys) {
            log::warn!("nearby: the device records were not brought up to date: {error}");
        }
    }

    fn try_tend_records(&self, with_keys: bool) -> AppResult<()> {
        let state = self.state()?;
        if !state.vault.is_unlocked() {
            return Ok(());
        }
        let app = self.app()?;
        let read = || {
            state
                .vault
                .with_quietly(app, |vault| Ok(vault.own_devices()))
        };
        let devices = read()?;
        // On its own: nobody to tell, and no identity is made for it.
        if devices.is_empty() {
            return Ok(());
        }
        let me = self.identity()?;
        let my_key = me.public().to_string();
        let lost = self.lock().settings.lost.clone();
        let tend = |keys: Option<&ComputerKeys>| {
            state.vault.with_quietly(app, |vault| {
                let here = self.here(me.public(), vault);
                tend_saved(vault, &me, &here, &lost, keys, &state.backup_dir)
            })
        };
        // The lost ones first: the agents may take their time.
        let mut done = tend(None);
        if with_keys && devices.iter().any(|device| device.key == my_key) {
            let keys = self.look_at_keys(&state.paths)?;
            done = done.and_then(|before| {
                let after = keys.as_ref().map(|keys| tend(Some(keys)));
                let after = after.transpose()?.unwrap_or_default();
                Ok(Tended {
                    told: after.told,
                    lost_again: [before.lost_again, after.lost_again].concat(),
                    renewed: before.renewed || after.renewed,
                })
            });
            if done.is_ok() {
                *self
                    .records
                    .looked
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
            }
        }
        // Whatever became of that, what the others tell is remembered.
        let devices = read()?;
        self.change_computers(|seen| see(seen, &my_key, &devices))?;
        let done = done?;
        for device in &done.lost_again {
            store::forget(&self.data_dir, device);
        }
        if done.changed() {
            // The user's other devices don't have it yet.
            self.auto_changed();
            self.devices_changed();
        }
        Ok(())
    }

    /// This computer's SSH keys as they are now, and what its agents hold
    /// noted for when they can't be asked.
    fn look_at_keys(&self, paths: &SshPaths) -> AppResult<Option<ComputerKeys>> {
        let before = self.lock().settings.agent_keys.clone();
        let mut held = before.clone();
        let session = AgentClient::from_env().ok();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let keys = own_keys(paths, session.as_ref(), &mut held, now);
        if let Some((keys, _)) = &keys {
            let mine = keys.iter().map(|key| key.fingerprint.clone()).collect();
            *self
                .records
                .mine
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), mine));
        }
        if held != before {
            self.change_settings(|settings| settings.agent_keys = held)?;
        }
        Ok(keys.map(|(keys, more)| ComputerKeys::new(keys, more)))
    }

    /// Looks at this computer's own keys, unless it did a moment ago. Best
    /// effort: before a key comes off a server, how this computer signs in
    /// there is looked at too.
    pub(super) fn know_my_keys(&self) {
        self.tend_for_sync();
        let looked = self
            .records
            .mine
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(at, _)| *at);
        if looked.is_some_and(|at| at.elapsed() < FRESH) {
            return;
        }
        // The records gave no reason to: this computer isn't in them.
        let looked = self
            .state()
            .and_then(|state| self.look_at_keys(&state.paths));
        if let Err(error) = looked {
            log::warn!("nearby: this computer's keys were not looked at: {error}");
        }
    }

    /// The fingerprints of all this computer's keys, as it looked last.
    pub(super) fn my_keys(&self) -> BTreeSet<String> {
        self.records
            .mine
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(_, mine)| mine.clone())
            .unwrap_or_default()
    }

    /// Remembers what the computer `peer` itself told of its keys in a sync.
    pub(super) fn heard_keys(&self, peer: &PeerKey, keys: &ComputerKeys) {
        let device = peer.to_string();
        if let Err(error) = self.change_computers(|seen| hear(seen, &device, keys)) {
            log::warn!("nearby: a computer's keys were not noted: {error}");
        }
    }

    /// Changes what this computer remembers of the others' keys, saving it
    /// if `change` says that something changed.
    fn change_computers(
        &self,
        change: impl FnOnce(&mut Vec<ComputerKeysSeen>) -> bool,
    ) -> AppResult<()> {
        let mut inner = self.lock();
        let mut settings = inner.settings.clone();
        if !change(&mut settings.computer_keys) {
            return Ok(());
        }
        self.save(&mut inner, settings)
    }

    /// Remembers a key the user says the computer `device` had: a plain
    /// public key line, named `name`. It gets in whatever else is known.
    pub(super) fn key_found(&self, device: &str, line: &str, name: Option<&str>) -> AppResult<()> {
        let key = ComputerKey::of_file(line, name.unwrap_or_default())
            .ok_or_else(|| AppError::invalid("not one plain public key"))?;
        self.change_computers(|seen| found(seen, device, &key))
    }

    /// Keeps the loss of `device`, marked here, outside the vault.
    pub(super) fn keep_loss(&self, loss: LossKept) {
        let kept = self.change_settings(|settings| {
            settings.lost.retain(|kept| kept.device != loss.device);
            settings.lost.push(loss);
            keep_latest(&mut settings.lost);
        });
        if let Err(error) = kept {
            log::warn!("nearby: a lost device was not noted: {error}");
        }
    }

    /// Forgets that `device` was lost: the user is adding it again. Returns
    /// the loss, to keep it after all if that fails.
    pub(super) fn forget_loss(&self, device: &PeerKey) -> AppResult<Option<LossKept>> {
        let device = device.to_string();
        let loss = self
            .lock()
            .settings
            .lost
            .iter()
            .find(|loss| loss.device == device)
            .cloned();
        if loss.is_some() {
            self.change_settings(|settings| settings.lost.retain(|loss| loss.device != device))?;
        }
        Ok(loss)
    }
}

#[cfg(test)]
mod tests {
    use sshkm_core::keys::{GenerateAlgorithm, GenerateRequest};
    use sshkm_core::vault::{DeviceSshKey, VaultPaths};

    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// The computer `me`, its vault's file its own.
    fn here<'a>(dir: &'a tempfile::TempDir, me: &Identity) -> Here<'a> {
        Here {
            data_dir: dir.path(),
            me: me.public(),
            renews: true,
            synced_folder: false,
        }
    }

    fn told(lines: &[(&str, &str)]) -> ComputerKeys {
        let keys = lines
            .iter()
            .map(|(line, name)| ComputerKey::of_file(line, name).unwrap())
            .collect();
        ComputerKeys::new(keys, false)
    }

    fn computer(key: &str, keys: Option<ComputerKeys>) -> OwnDevice {
        OwnDevice {
            key: key.to_owned(),
            name: "MacBook".to_owned(),
            added: String::new(),
            kind: DeviceKind::Computer,
            ssh_key: None,
            ssh_keys: keys,
        }
    }

    fn ssh_dir() -> (tempfile::TempDir, SshPaths) {
        let home = tempfile::tempdir().unwrap();
        let paths = SshPaths::with_home(home.path(), home.path().join(".ssh"));
        std::fs::create_dir(&paths.dir).unwrap();
        (home, paths)
    }

    fn generate(dir: &Path, name: &str) -> String {
        keys::generate(
            dir,
            &GenerateRequest {
                algorithm: GenerateAlgorithm::Ed25519,
                file_name: name.to_owned(),
                comment: "someone@macbook".to_owned(),
                passphrase: None,
            },
        )
        .unwrap()
        .fingerprint
        .unwrap()
    }

    /// What this computer tells of its keys.
    fn own_keys(
        paths: &SshPaths,
        session: Option<&AgentClient>,
        held: &mut Vec<AgentKeys>,
        now: u64,
    ) -> Option<ComputerKeys> {
        super::own_keys(paths, session, held, now).map(|(keys, more)| ComputerKeys::new(keys, more))
    }

    /// The names of the keys told.
    fn files(paths: &SshPaths) -> Vec<String> {
        let keys = own_keys(paths, None, &mut Vec::new(), 0).unwrap();
        assert!(!keys.more);
        keys.keys.into_iter().filter_map(|key| key.name).collect()
    }

    #[test]
    fn the_key_pairs_of_the_ssh_folder_are_told_and_nothing_else_in_it() {
        let (_home, paths) = ssh_dir();
        assert_eq!(files(&paths), Vec::<String>::new());
        generate(&paths.dir, "id_ed25519");
        generate(&paths.dir, "work");
        // A public half alone is someone else's, or an agent's.
        std::fs::write(paths.dir.join("friend.pub"), format!("{KEY} friend\n")).unwrap();
        std::fs::write(paths.dir.join("notes.txt"), "not a key").unwrap();
        assert_eq!(files(&paths), ["id_ed25519", "work"]);
        let keys = own_keys(&paths, None, &mut Vec::new(), 0).unwrap();
        assert!(!format!("{keys:?}").contains("someone"));
    }

    #[test]
    fn backup_copies_and_keys_from_elsewhere_are_told_by_name_alone() {
        let (_home, paths) = ssh_dir();
        generate(&paths.dir, "id_rsa");
        std::fs::rename(paths.dir.join("id_rsa"), paths.dir.join("id_rsa.old")).unwrap();
        let folder = paths.home.join("elsewhere");
        std::fs::create_dir(&folder).unwrap();
        generate(&folder, "vm_key");
        std::fs::write(&paths.config, "Include extra\n").unwrap();
        std::fs::write(
            paths.dir.join("extra"),
            "Host vm\n  IdentityFile ~/elsewhere/vm_key\n",
        )
        .unwrap();
        assert_eq!(files(&paths), ["id_rsa.old", "vm_key"]);
        let keys = own_keys(&paths, None, &mut Vec::new(), 0).unwrap();
        assert!(!format!("{keys:?}").contains("elsewhere"));
    }

    #[test]
    fn keys_in_folders_push_no_main_key_out() {
        let (_home, paths) = ssh_dir();
        generate(&paths.dir, "id_ed25519");
        let folder = paths.dir.join("aws");
        std::fs::create_dir(&folder).unwrap();
        for n in 0..MAX_COMPUTER_KEYS {
            generate(&folder, &format!("client{n}"));
        }
        let keys = own_keys(&paths, None, &mut Vec::new(), 0).unwrap();
        assert_eq!((keys.keys.len(), keys.more), (MAX_COMPUTER_KEYS, true));
        let main = |key: &ComputerKey| key.name.as_deref() == Some("id_ed25519");
        assert!(keys.keys.iter().any(main));
        // This computer itself knows them all: which it still needs.
        let (all, more) = super::own_keys(&paths, None, &mut Vec::new(), 0).unwrap();
        let all: BTreeSet<_> = all.into_iter().map(|key| key.fingerprint).collect();
        assert_eq!((all.len(), more), (MAX_COMPUTER_KEYS + 1, false));
    }

    #[cfg(unix)]
    #[test]
    fn an_identity_that_is_no_key_hints_at_none() {
        let (_home, paths) = ssh_dir();
        let folder = paths.home.join("elsewhere");
        std::fs::create_dir(&folder).unwrap();
        // The key is in an agent; the file only picks it.
        std::fs::write(folder.join("work.pub"), format!("{KEY}\n")).unwrap();
        std::fs::write(
            &paths.config,
            "Host a\n  IdentityFile /dev/null\nHost b\n  IdentityFile ~/elsewhere/work\n",
        )
        .unwrap();
        assert_eq!(files(&paths), Vec::<String>::new());
    }

    #[test]
    fn what_may_be_a_key_but_cant_be_told_is_said() {
        let more = |set: &dyn Fn(&SshPaths)| {
            let (_home, paths) = ssh_dir();
            set(&paths);
            own_keys(&paths, None, &mut Vec::new(), 0).unwrap().more
        };
        assert!(!more(&|_| {}));
        assert!(more(&|paths| {
            std::fs::write(
                paths.dir.join("old.ppk"),
                "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\n",
            )
            .unwrap();
        }));
        // A place only `ssh` can tell, and an agent it names so.
        assert!(more(&|paths| {
            std::fs::write(&paths.config, "Host a\n  IdentityFile ~/keys/%C\n").unwrap();
        }));
        assert!(more(&|paths| {
            std::fs::write(&paths.config, "Host a\n  IdentityAgent $AGENT\n").unwrap();
        }));
        assert!(more(
            &|paths| std::fs::write(&paths.config, [0xff, 0xfe]).unwrap()
        ));
        // The same in a file the config includes.
        assert!(more(&|paths| {
            std::fs::create_dir(paths.dir.join("config.d")).unwrap();
            std::fs::write(&paths.config, "Include config.d/*\n").unwrap();
            std::fs::write(
                paths.dir.join("config.d/work"),
                "Host a\n  IdentityAgent ~/agent.sock\n",
            )
            .unwrap();
        }));
    }

    #[test]
    fn the_agents_the_config_names_are_asked_too_each_once() {
        let (_home, paths) = ssh_dir();
        let config = SshConfig::parse(
            "IdentityAgent \"~/Group Containers/agent.sock\"\n\
             Host a\n  IdentityAgent ~/other.sock\n\
             Host b\n  IdentityAgent none\n\
             Host c\n  IdentityAgent SSH_AUTH_SOCK\n",
        );
        let included = SshConfig::parse("Host d\n  IdentityAgent ~/other.sock\n");
        let (agents, unknown) = named_agents(&[config, included], &paths);
        let asked: Vec<_> = agents.iter().map(AgentClient::socket).collect();
        assert_eq!(
            asked,
            [
                paths.home.join("Group Containers/agent.sock"),
                paths.home.join("other.sock"),
            ]
        );
        assert!(!unknown);
    }

    /// An SSH agent that answers each request with `reply`.
    #[cfg(unix)]
    fn agent(socket: &Path, reply: Vec<u8>) {
        use std::io::{Read as _, Write as _};
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = [0; 5];
                if stream.read_exact(&mut request).is_ok() {
                    let length = u32::try_from(reply.len()).unwrap().to_be_bytes();
                    let _ = stream.write_all(&[&length[..], &reply].concat());
                }
            }
        });
    }

    /// The bytes of `base64`, which has no padding.
    #[cfg(unix)]
    fn decoded(base64: &str) -> Vec<u8> {
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let digits: Vec<u32> = base64
            .bytes()
            .map(|c| u32::try_from(DIGITS.iter().position(|d| *d == c).unwrap()).unwrap())
            .collect();
        digits
            .chunks(4)
            .flat_map(|four| {
                let bits = four.iter().fold(0, |bits, digit| bits << 6 | digit);
                bits.to_be_bytes()[1..].to_vec()
            })
            .collect()
    }

    /// The answer of an agent that holds `lines`.
    #[cfg(unix)]
    fn holding(lines: &[&str]) -> Vec<u8> {
        let count = u32::try_from(lines.len()).unwrap();
        let mut reply = [&[12][..], &count.to_be_bytes()].concat();
        for line in lines {
            let blob = decoded(line.split(' ').nth(1).unwrap());
            for part in [&blob[..], b"someone@macbook"] {
                reply.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
                reply.extend(part);
            }
        }
        reply
    }

    #[cfg(unix)]
    #[test]
    fn an_agents_keys_stay_told_while_it_cant_be_asked() {
        let (_home, paths) = ssh_dir();
        let named = paths.home.join("named.sock");
        std::fs::write(&paths.config, "Host a\n  IdentityAgent ~/named.sock\n").unwrap();
        let session = AgentClient::new(paths.home.join("session.sock"));
        let mut held = Vec::new();
        let now = std::cell::Cell::new(1_000);
        let mut look = || {
            let keys = own_keys(&paths, Some(&session), &mut held, now.get()).unwrap();
            let lines: Vec<_> = keys.keys.iter().map(|k| k.public_key.clone()).collect();
            assert!(keys.keys.iter().all(|key| key.agent && key.name.is_none()));
            (lines, keys.more)
        };
        // Never asked, and the config names one: it may hold keys.
        assert_eq!(look(), (vec![], true));
        agent(&named, holding(&[KEY]));
        agent(session.socket(), holding(&[OTHER]));
        let (mut both, more) = look();
        both.sort();
        assert_eq!((both.len(), more), (2, false));
        // Neither runs, or one is locked: what they held stands.
        std::fs::remove_file(&named).unwrap();
        std::fs::remove_file(session.socket()).unwrap();
        assert_eq!((look().0.len(), look().1), (2, false));
        agent(&named, vec![5]);
        assert_eq!((look().0.len(), look().1), (2, false));
        // One says that it holds none now.
        std::fs::remove_file(&named).unwrap();
        agent(&named, holding(&[]));
        assert_eq!(look(), (vec![OTHER.to_owned()], false));
        // The session's hasn't run for so long that its keys must be gone.
        now.set(1_000 + HELD_FOR);
        assert_eq!(look(), (vec![], false));
        // One that is there and says nothing of its keys.
        agent(session.socket(), vec![5]);
        assert_eq!(look(), (vec![], true));
        std::fs::remove_file(session.socket()).unwrap();
        agent(session.socket(), holding(&[OTHER]));
        assert_eq!(look(), (vec![OTHER.to_owned()], false));
        // A config that can't be read: the agents it named last count.
        std::fs::remove_file(&named).unwrap();
        agent(&named, holding(&[KEY]));
        assert_eq!(look().0.len(), 2);
        std::fs::write(&paths.config, [0xff, 0xfe]).unwrap();
        let (both, more) = look();
        assert_eq!((both.len(), more), (2, true));
        // Its socket's path isn't noted for the session's: it changes.
        assert_eq!(
            held.iter().filter(|agent| agent.socket.is_none()).count(),
            1
        );
    }

    #[test]
    fn every_key_a_record_ever_told_is_remembered() {
        let mut seen = Vec::new();
        let both = told(&[(KEY, "id_ed25519"), (OTHER, "work")]);
        assert!(see(
            &mut seen,
            "me",
            &[
                computer("me", Some(both.clone())),
                computer("silent", None),
                computer("laptop", Some(both.clone())),
            ]
        ));
        assert_eq!(
            seen.len(),
            1,
            "not this computer's, nor one that said nothing"
        );
        assert!(!see(&mut seen, "me", &[computer("laptop", Some(both))]));
        // Emptied later, by it or by who has it: both keys are still known.
        let none = ComputerKeys::default();
        assert!(!see(&mut seen, "me", &[computer("laptop", Some(none))]));
        let names: Vec<_> = seen[0].keys.iter().map(|key| key.name.as_deref()).collect();
        assert_eq!(names, [Some("id_ed25519"), Some("work")]);
        assert_eq!(seen[0].told, None, "nothing it said here itself");
    }

    #[test]
    fn a_phones_earlier_key_is_remembered() {
        let phone = |line: &str| OwnDevice {
            kind: DeviceKind::Phone,
            ssh_key: Some(DeviceSshKey {
                line: format!("{line} Pixel"),
                public_key: line.to_owned(),
                fingerprint: ComputerKey::of_agent(line).unwrap().fingerprint,
            }),
            ..computer("pixel", None)
        };
        let mut seen = Vec::new();
        assert!(see(&mut seen, "me", &[phone(KEY)]));
        assert!(!see(&mut seen, "me", &[phone(KEY)]));
        assert!(see(&mut seen, "me", &[phone(OTHER)]));
        let keys: Vec<_> = seen[0].keys().collect();
        let lines: Vec<_> = keys.iter().map(|key| key.public_key.as_str()).collect();
        assert_eq!(lines, [KEY, OTHER]);
        assert!(keys.iter().all(|key| key.name.is_none() && !key.agent));
    }

    #[test]
    fn made_up_devices_push_no_computer_out() {
        let one = told(&[(KEY, "id_ed25519")]);
        let mut seen = Vec::new();
        assert!(hear(&mut seen, "said", &one));
        assert!(see(
            &mut seen,
            "me",
            &[computer("known", Some(one.clone()))]
        ));
        let made_up: Vec<_> = (0..COMPUTERS_KEPT * 2)
            .map(|n| computer(&format!("made up {n}"), Some(one.clone())))
            .collect();
        assert!(see(&mut seen, "me", &made_up));
        assert_eq!(seen.len(), COMPUTERS_KEPT);
        assert_eq!((&*seen[0].device, &*seen[1].device), ("said", "known"));
        // Nothing new to write at the next look.
        assert!(!see(&mut seen, "me", &made_up));
        // A computer that speaks for itself still gets in.
        assert!(hear(&mut seen, "late", &one));
        assert_eq!(seen.len(), COMPUTERS_KEPT);
        assert_eq!((&*seen[0].device, &*seen[1].device), ("said", "known"));
        assert_eq!(seen.last().unwrap().device, "late");
    }

    #[test]
    fn a_flood_of_keys_pushes_none_out() {
        let first = told(&[(KEY, "id_ed25519")]);
        let mut seen = Vec::new();
        see(&mut seen, "me", &[computer("laptop", Some(first))]);
        let numbered = |n: usize| {
            let mut key = ComputerKey::of_file(OTHER, "x").unwrap();
            key.public_key = format!("ssh-ed25519 {n}");
            key
        };
        for n in 0..KEYS_KEPT * 2 {
            remember_key(&mut seen[0], &numbered(n), false);
        }
        assert_eq!(seen[0].keys.len(), KEYS_KEPT);
        assert_eq!(seen[0].keys[0].key, KEY);
        assert!(seen[0].missed);
        assert!(!remember_key(&mut seen[0], &numbered(1000), false));
        // What the computer says itself takes the place of what others said.
        assert!(remember_key(&mut seen[0], &numbered(1000), true));
        assert_eq!(seen[0].keys.len(), KEYS_KEPT);
        assert_eq!(seen[0].keys[0].key, KEY);
        assert_eq!(seen[0].keys.last().unwrap().key, "ssh-ed25519 1000");
        for n in 2000..2000 + KEYS_KEPT * 2 {
            remember_key(&mut seen[0], &numbered(n), true);
        }
        assert_eq!(seen[0].keys.len(), KEYS_KEPT);
        assert!(seen[0].keys.iter().any(|key| key.key == "ssh-ed25519 1000"));
        // The first ones stay whatever it says: it may be in other hands.
        assert_eq!(seen[0].keys[0].key, KEY);
        // One the user found gets in.
        assert!(found(&mut seen, "laptop", &numbered(5000)));
        assert_eq!(seen[0].keys.len(), KEYS_KEPT);
        assert_eq!(seen[0].keys.last().unwrap().key, "ssh-ed25519 5000");
    }

    #[test]
    fn a_computers_own_word_is_kept_apart_from_its_record() {
        let mut seen = Vec::new();
        let one = told(&[(KEY, "id_ed25519")]);
        assert!(hear(&mut seen, "laptop", &one));
        assert!(!hear(&mut seen, "laptop", &one));
        // Its record, changed by another device: seen, but not its word.
        assert!(see(
            &mut seen,
            "me",
            &[computer("laptop", Some(told(&[(OTHER, "x")])))]
        ));
        let word = seen[0].told.clone().unwrap();
        assert_eq!(word.keys, [one.keys[0].fingerprint.clone()]);
        assert_eq!(seen[0].keys.len(), 2);
        // It says that it has none now.
        assert!(hear(&mut seen, "laptop", &ComputerKeys::default()));
        assert_eq!(seen[0].keys.len(), 2);

        let json = serde_json::to_string(&seen).unwrap();
        let again: Vec<ComputerKeysSeen> = serde_json::from_str(&json).unwrap();
        assert_eq!(again, seen);
    }

    #[test]
    fn the_vault_gets_this_computers_keys_and_no_lost_device_back() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let mut vault = Vault::create(&paths, &"master".into()).unwrap().0;
        let (me, laptop) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        vault.add_own_device(&me.public(), "Desktop").unwrap();
        vault
            .add_own_device(&laptop.public(), "MacBook Air")
            .unwrap();
        let kept = |device: &Identity| LossKept {
            device: device.public().to_string(),
            lost: "2099-12-22T10:00:00Z".to_owned(),
        };
        let keys = told(&[(KEY, "id_ed25519")]);
        vault.make_own_key(&dir.path().join("backups")).unwrap();
        let shared = |vault: &Vault| vault.own_key().unwrap().name();
        let first = shared(&vault);
        let here = here(&dir, &me);

        assert_eq!(tend(&mut vault, &me, &here, &[], None), Tended::default());
        let done = tend(&mut vault, &me, &here, &[], Some(&keys));
        assert!(done.told && done.lost_again.is_empty());
        assert!(!tend(&mut vault, &me, &here, &[], Some(&keys)).changed());

        // An older file has the lost one as the user's. This computer never
        // marks itself.
        let lost = [kept(&laptop), kept(&me)];
        let done = tend(&mut vault, &me, &here, &lost, None);
        assert_eq!(done.lost_again, [laptop.public()]);
        assert!(vault.is_own_device(&me.public()));
        assert!(vault.is_removed_device(&laptop.public()));
        assert_eq!(vault.lost_devices().len(), 1);
        // It has the key of that file, so there is a new one.
        assert!(done.renewed);
        assert_ne!(shared(&vault), first);
        assert!(!tend(&mut vault, &me, &here, &lost, None).changed());
    }

    #[cfg(unix)]
    #[test]
    fn a_save_that_fails_is_tried_again_and_the_lost_stay_lost() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let mut vault = Vault::create(&paths, &"master".into()).unwrap().0;
        let (me, laptop) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        vault.add_own_device(&me.public(), "Desktop").unwrap();
        vault
            .add_own_device(&laptop.public(), "MacBook Air")
            .unwrap();
        let backups = dir.path().join("backups");
        vault.make_own_key(&backups).unwrap();
        vault.save(&backups).unwrap();
        let first = vault.own_key().unwrap().name();
        let here = here(&dir, &me);
        let lost = [LossKept {
            device: laptop.public().to_string(),
            lost: "2099-12-22T10:00:00Z".to_owned(),
        }];
        let keys = told(&[(KEY, "id_ed25519")]);
        // A file where the folder of the backups should be.
        let broken = dir.path().join("broken");
        std::fs::write(&broken, "x").unwrap();
        assert!(tend_saved(&mut vault, &me, &here, &lost, Some(&keys), &broken).is_err());
        assert!(vault.is_removed_device(&laptop.public()));
        assert!(vault.own_devices().iter().all(|d| d.ssh_keys.is_none()));
        assert_eq!(vault.own_key().unwrap().name(), first);
        // The next look tells them, and the loss is saved with them.
        let done = tend_saved(&mut vault, &me, &here, &lost, Some(&keys), &backups).unwrap();
        assert!(done.told && done.renewed);
        let again = Vault::unlock(&paths, &"master".into()).unwrap();
        assert!(again.is_removed_device(&laptop.public()));
        assert_eq!(again.own_devices()[0].ssh_keys.as_ref(), Some(&keys));
        assert_ne!(again.own_key().unwrap().name(), first);
    }
}
