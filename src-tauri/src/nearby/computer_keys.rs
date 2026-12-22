//! The SSH keys of the user's computers: this one tells the others which it
//! has, in its device record (`sshKeys`, see `sshkm_core::vault`), and
//! remembers what the others told. If a computer is lost, the others then
//! know what to take off servers.
//!
//! - **Told by itself**, public halves only: once the vault is unlocked,
//!   when a file in `~/.ssh` changes, and before each sync. The vault is
//!   saved only when the list changed.
//! - **Remembered** in `nearby.json`, never synced: every key seen in each
//!   other computer's record, since a key deleted there may still be on
//!   servers and whoever holds a lost computer could empty its list; and
//!   what each computer told in a sync with it, as any other device could
//!   have written its record.
//! - **Lost devices** marked so on this computer are kept there too: an
//!   older vault file put back would have them as the user's again, and
//!   they are marked lost in it once more.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sshkm_core::agent::{AgentClient, AgentProblem};
use sshkm_core::config::SshConfig;
use sshkm_core::keys::{self, SkipReason};
use sshkm_core::p2p::conversation::store;
use sshkm_core::p2p::{Identity, PeerKey};
use sshkm_core::paths::{SshPaths, expand_tilde_in};
use sshkm_core::vault::{ComputerKey, ComputerKeys, OwnDevice, Vault};

use super::Nearby;
use super::phone_keys::keep_latest;
use crate::error::AppResult;
use crate::watcher::{QUIET, debounce};

/// How long an SSH agent may take to say what it holds.
const AGENT_TIMEOUT: Duration = Duration::from_secs(2);
/// Most keys remembered for a computer. The first ones stay: a list filled
/// with others can't push out a real key.
const KEYS_KEPT: usize = 64;

/// The SSH keys this computer saw for another of the user's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ComputerKeysSeen {
    device: String,
    /// Every key its record ever had here, the first seen first.
    #[serde(default)]
    keys: Vec<KeySeen>,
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
}

/// What [`tend`] did to the vault.
#[derive(Debug, Default, PartialEq, Eq)]
struct Tended {
    /// This computer's list changed.
    told: bool,
    /// Devices marked lost again.
    lost_again: Vec<PeerKey>,
}

impl Tended {
    fn changed(&self) -> bool {
        self.told || !self.lost_again.is_empty()
    }
}

/// Marks lost again what is live in `vault` though it was `lost`, and tells
/// this computer's `keys`.
fn tend(
    vault: &mut Vault,
    me: &Identity,
    lost: &[LossKept],
    keys: Option<&ComputerKeys>,
) -> sshkm_core::Result<Tended> {
    let mut done = Tended::default();
    for loss in lost {
        if let Ok(device) = PeerKey::from_base64(&loss.device)
            && device != me.public()
            && vault.mark_lost_again(&loss.device, &loss.lost)?
        {
            done.lost_again.push(device);
        }
    }
    if let Some(keys) = keys {
        done.told = vault.set_own_ssh_keys(me, keys)?;
    }
    Ok(done)
}

/// Adds the keys the records of the user's other computers tell to those
/// `seen`; returns whether there were new ones.
fn see(seen: &mut Vec<ComputerKeysSeen>, me: &str, devices: &[OwnDevice]) -> bool {
    let mut changed = false;
    for device in devices.iter().filter(|device| device.key != me) {
        let Some(told) = &device.ssh_keys else {
            continue;
        };
        for key in &told.keys {
            changed |= remember_key(entry(seen, &device.key), key);
        }
    }
    seen.retain(|entry| !entry.keys.is_empty() || entry.told.is_some());
    keep_latest(seen);
    changed
}

/// Takes `keys` as what `device` itself told; returns whether that is new.
fn hear(seen: &mut Vec<ComputerKeysSeen>, device: &str, keys: &ComputerKeys) -> bool {
    let told = Told {
        keys: keys
            .keys
            .iter()
            .map(|key| key.fingerprint.clone())
            .collect(),
        more: keys.more,
    };
    let entry = entry(seen, device);
    let mut changed = entry.told.as_ref() != Some(&told);
    entry.told = Some(told);
    for key in &keys.keys {
        changed |= remember_key(entry, key);
    }
    keep_latest(seen);
    changed
}

fn entry<'a>(seen: &'a mut Vec<ComputerKeysSeen>, device: &str) -> &'a mut ComputerKeysSeen {
    let at = seen
        .iter()
        .position(|entry| entry.device == device)
        .unwrap_or_else(|| {
            seen.push(ComputerKeysSeen {
                device: device.to_owned(),
                ..ComputerKeysSeen::default()
            });
            seen.len() - 1
        });
    &mut seen[at]
}

fn remember_key(entry: &mut ComputerKeysSeen, key: &ComputerKey) -> bool {
    if entry.keys.len() >= KEYS_KEPT || entry.keys.iter().any(|seen| seen.key == key.public_key) {
        return false;
    }
    entry.keys.push(KeySeen {
        key: key.public_key.clone(),
        name: key.name.clone(),
        agent: key.agent,
    });
    true
}

/// The SSH keys this computer has: those of the key pairs in `~/.ssh`, and
/// those its agents hold, `session` being the one of the user's session.
/// `None` when `~/.ssh` can't be read: what was told before then stays.
fn own_keys(paths: &SshPaths, session: Option<AgentClient>) -> Option<ComputerKeys> {
    let scanned = keys::scan(&paths.dir).ok()?;
    let config = SshConfig::load(&paths.config).unwrap_or_default();
    let mut found = Vec::new();
    // What may be a key, but isn't read as one.
    let mut more = scanned.skipped.iter().any(|file| {
        matches!(
            file.reason,
            SkipReason::Putty
                | SkipReason::Unreadable
                | SkipReason::Malformed
                | SkipReason::UnsupportedFormat
                | SkipReason::NonUtf8Name
        )
    });
    for key in scanned.keys.iter().filter(|key| key.private_path.is_some()) {
        let line = key.public_key.as_deref();
        match line.and_then(|line| ComputerKey::of_file(line, &key.name)) {
            Some(key) => found.push(key),
            // An old encrypted key without its `.pub` file.
            None => more = true,
        }
    }
    // A key a server uses from another folder.
    more |= config.identity_usage(paths).iter().any(|usage| {
        usage.exists && std::path::Path::new(&usage.path).parent() != Some(paths.dir.as_path())
    });
    let (agents, unknown) = agents(session, &config, paths);
    more |= unknown;
    for agent in agents {
        more |= !agent_keys(&agent, &mut found);
    }
    Some(ComputerKeys::new(found, more))
}

/// The agents this computer's `ssh` asks: the session's, and those the
/// config names (`IdentityAgent`, as for 1Password); and whether it names
/// one in a way only `ssh` can tell.
fn agents(
    session: Option<AgentClient>,
    config: &SshConfig,
    paths: &SshPaths,
) -> (Vec<AgentClient>, bool) {
    let mut agents: Vec<AgentClient> = session.into_iter().collect();
    let mut unknown = false;
    let named: BTreeSet<String> = config
        .global_options()
        .into_iter()
        .chain(config.hosts().into_iter().flat_map(|host| host.options))
        .filter(|option| option.key.eq_ignore_ascii_case("IdentityAgent"))
        .map(|option| option.value)
        .filter(|value| !value.eq_ignore_ascii_case("none") && value != "SSH_AUTH_SOCK")
        .collect();
    for value in named {
        if value.starts_with('$') || value.contains(['%', '{']) {
            unknown = true;
            continue;
        }
        let agent = AgentClient::new(expand_tilde_in(&value, &paths.home));
        if !agents.iter().any(|known| known.socket() == agent.socket()) {
            agents.push(agent);
        }
    }
    (agents, unknown)
}

/// Adds the keys `agent` holds to `found`; returns whether that is all of
/// them. Asking which keys it holds brings up no prompt (1Password answers
/// from the public halves it keeps while locked); only signing does. An
/// agent that isn't running holds none, as far as `ssh` goes too.
fn agent_keys(agent: &AgentClient, found: &mut Vec<ComputerKey>) -> bool {
    let agent = agent.clone().with_timeout(AGENT_TIMEOUT);
    let status = agent.status();
    if !status.available {
        return matches!(
            status.error,
            Some(AgentProblem::NotFound | AgentProblem::NotConfigured)
        );
    }
    let Ok(identities) = agent.list() else {
        return false;
    };
    let mut all = true;
    // A certificate comes with its key; a server trusts who signed it.
    for identity in identities.iter().filter(|identity| !identity.certificate) {
        match ComputerKey::of_agent(&identity.public_key) {
            Some(key) => found.push(key),
            None => all = false,
        }
    }
    all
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

    /// Brings the vault's device records and what this computer remembers
    /// of them up to date; with `keys`, this computer's own keys too. Best
    /// effort: the next unlock, change or sync tries again.
    pub(super) fn tend_records(&self, keys: bool) {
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
        let lost = self.lock().settings.lost.clone();
        // On its own: nobody to tell, and no identity is made for it.
        if devices.is_empty() {
            return Ok(());
        }
        let me = self.identity()?;
        let my_key = me.public().to_string();
        let keys = (with_keys && devices.iter().any(|device| device.key == my_key))
            .then(|| own_keys(&state.paths, AgentClient::from_env().ok()))
            .flatten();
        let done = state.vault.with_quietly(app, |vault| {
            let before = vault.snapshot();
            let done = match tend(vault, &me, &lost, keys.as_ref()) {
                Ok(done) => done,
                Err(error) => {
                    vault.restore(before);
                    return Err(error.into());
                }
            };
            if done.changed()
                && let Err(error) = vault.save_auto(&state.backup_dir)
            {
                let _ = vault.refresh();
                return Err(error.into());
            }
            Ok(done)
        })?;
        for device in &done.lost_again {
            store::forget(&self.data_dir, device);
        }
        let devices = if done.changed() { read()? } else { devices };
        self.change_computers(|seen| see(seen, &my_key, &devices))?;
        if done.changed() {
            // The user's other devices don't have it yet.
            self.auto_changed();
            self.devices_changed();
        }
        Ok(())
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

    /// Keeps the loss of `device`, marked here, outside the vault.
    pub(super) fn keep_loss(&self, device: &str, lost: &str) {
        let kept = self.change_settings(|settings| {
            settings.lost.retain(|loss| loss.device != device);
            settings.lost.push(LossKept {
                device: device.to_owned(),
                lost: lost.to_owned(),
            });
            keep_latest(&mut settings.lost);
        });
        if let Err(error) = kept {
            log::warn!("nearby: a lost device was not noted: {error}");
        }
    }

    /// Forgets that `device` was lost: the user is adding it again.
    pub(super) fn forget_loss(&self, device: &PeerKey) -> AppResult<()> {
        let device = device.to_string();
        if !self
            .lock()
            .settings
            .lost
            .iter()
            .any(|loss| loss.device == device)
        {
            return Ok(());
        }
        self.change_settings(|settings| settings.lost.retain(|loss| loss.device != device))
    }
}

#[cfg(test)]
mod tests {
    use sshkm_core::keys::{GenerateAlgorithm, GenerateRequest};
    use sshkm_core::vault::VaultPaths;

    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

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
            kind: sshkm_core::vault::DeviceKind::Computer,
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

    fn generate(dir: &std::path::Path, name: &str) -> String {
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

    /// The names of the keys told.
    fn files(paths: &SshPaths) -> Vec<String> {
        let keys = own_keys(paths, None).unwrap();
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
        let keys = own_keys(&paths, None).unwrap();
        assert!(!format!("{keys:?}").contains("someone"));
    }

    #[test]
    fn what_may_be_a_key_but_cant_be_told_is_said() {
        let more = |set: &dyn Fn(&SshPaths)| {
            let (_home, paths) = ssh_dir();
            set(&paths);
            own_keys(&paths, None).unwrap().more
        };
        assert!(more(&|paths| {
            std::fs::write(
                paths.dir.join("old.ppk"),
                "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\n",
            )
            .unwrap();
        }));
        assert!(more(&|paths| {
            let folder = paths.home.join("work");
            std::fs::create_dir(&folder).unwrap();
            generate(&folder, "key");
            std::fs::write(&paths.config, "Host a\n  IdentityFile ~/work/key\n").unwrap();
        }));
        assert!(more(&|paths| {
            std::fs::write(&paths.config, "Host a\n  IdentityAgent $AGENT\n").unwrap();
        }));
    }

    #[test]
    fn the_agents_the_config_names_are_asked_too_each_once() {
        let (_home, paths) = ssh_dir();
        let config = SshConfig::parse(
            "IdentityAgent \"~/Group Containers/agent.sock\"\n\
             Host a\n  IdentityAgent ~/other.sock\n\
             Host b\n  IdentityAgent none\n\
             Host c\n  IdentityAgent SSH_AUTH_SOCK\n\
             Host d\n  IdentityAgent ~/other.sock\n",
        );
        let session = AgentClient::new(paths.home.join("session.sock"));
        let (agents, unknown) = agents(Some(session), &config, &paths);
        let asked: Vec<_> = agents.iter().map(AgentClient::socket).collect();
        assert_eq!(
            asked,
            [
                paths.home.join("session.sock"),
                paths.home.join("Group Containers/agent.sock"),
                paths.home.join("other.sock"),
            ]
        );
        assert!(!unknown);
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
    fn a_flood_of_keys_pushes_none_out() {
        let first = told(&[(KEY, "id_ed25519")]);
        let mut seen = Vec::new();
        see(&mut seen, "me", &[computer("laptop", Some(first))]);
        let mut other = ComputerKey::of_file(OTHER, "x").unwrap();
        for n in 0..KEYS_KEPT * 2 {
            other.public_key = format!("ssh-ed25519 {n}");
            remember_key(&mut seen[0], &other);
        }
        assert_eq!(seen[0].keys.len(), KEYS_KEPT);
        assert_eq!(seen[0].keys[0].key, KEY);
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

        assert_eq!(tend(&mut vault, &me, &[], None).unwrap(), Tended::default());
        let done = tend(&mut vault, &me, &[], Some(&keys)).unwrap();
        assert!(done.told && done.lost_again.is_empty());
        assert!(!tend(&mut vault, &me, &[], Some(&keys)).unwrap().changed());

        // An older file has the lost one as the user's. This computer never
        // marks itself.
        let lost = [kept(&laptop), kept(&me)];
        let done = tend(&mut vault, &me, &lost, None).unwrap();
        assert_eq!(done.lost_again, [laptop.public()]);
        assert!(vault.is_own_device(&me.public()));
        assert!(vault.is_removed_device(&laptop.public()));
        assert_eq!(vault.lost_devices()[0].lost, "2099-12-22T10:00:00Z");
        assert!(!tend(&mut vault, &me, &lost, None).unwrap().changed());
    }
}
