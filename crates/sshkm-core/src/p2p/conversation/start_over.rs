//! "Start over" on one of the user's devices: its vault goes, and it is
//! added again as a new device. What the user is told before: what none of
//! their other devices has, by the snapshots of the last syncs with them,
//! and which devices and syncs those were.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::SyncState;
use super::store::{self, BASE_LABEL, VAULT_BASE_LABEL};
use crate::config::SshConfig;
use crate::p2p::{Identity, PeerKey};
use crate::sync::{Hasher, hosts};
use crate::vault::sync::{LastSync, OnlyHere};
use crate::vault::{OwnDevice, Vault};

/// What starting over takes away, as far as this device knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ahead {
    /// What of the vault none of the user's other devices has as it is
    /// here: all of it on a device that never synced.
    pub only_here: Vec<OnlyHere>,
    /// The devices that have the rest, the one synced with last first. Only
    /// the user knows whether they still have it.
    pub elsewhere: Vec<Elsewhere>,
}

/// One of the user's other devices that this one's vault synced with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct Elsewhere {
    pub name: String,
    /// When the vaults last synced: RFC 3339, UTC.
    pub synced: String,
}

/// What the last syncs of this device (`me`) with the user's others left:
/// those still theirs (`devices`), neither removed nor marked lost.
fn others<'a>(
    data_dir: &Path,
    devices: &'a [OwnDevice],
    me: &Identity,
) -> Vec<(&'a OwnDevice, SyncState)> {
    let me = me.public();
    devices
        .iter()
        .filter_map(|device| Some((device, PeerKey::from_base64(&device.key).ok()?)))
        .filter(|(_, key)| *key != me)
        .map(|(device, key)| (device, store::load(data_dir, &key)))
        .collect()
}

fn moment(at: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(at, &Rfc3339).ok()
}

/// What of `vault` goes for good with it, as far as this device (`me`)
/// knows.
pub fn ahead(data_dir: &Path, vault: &Vault, me: &Identity) -> Ahead {
    let devices = vault.own_devices();
    let nothing = BTreeMap::new();
    let mut last = Vec::new();
    let mut elsewhere = Vec::new();
    let states = others(data_dir, &devices, me);
    for (device, state) in &states {
        // An earlier version's state doesn't say which of its items weren't
        // alike. Where something waited or was turned down, any may be.
        if state.there.is_none() && (state.waits.is_some() || !state.vault_declined.is_empty()) {
            continue;
        }
        let at = match &state.there {
            Some(there) => there.vault.as_deref(),
            None => state.synced.as_deref(),
        };
        last.push(LastSync {
            vault: &state.vault,
            apart: state.there.as_ref().map_or(&nothing, |there| &there.apart),
            records: state
                .there
                .as_ref()
                .and_then(|there| there.records.as_ref()),
            at: at.and_then(moment),
        });
        if let Some(at) = at.filter(|_| !state.vault.base.items.is_empty()) {
            elsewhere.push(Elsewhere {
                name: device.name.clone(),
                synced: at.to_owned(),
            });
        }
    }
    elsewhere.sort_by_key(|device| std::cmp::Reverse(moment(&device.synced)));
    Ahead {
        only_here: vault.only_here(&last, &Hasher::new(me.derive_key(VAULT_BASE_LABEL))),
        elsewhere,
    }
}

/// The hosts of `config` added or changed on this computer (`me`) since it
/// last synced with the user's other `devices`, in file order: each against
/// the latest sync it was in, so that one put back to what an older sync had
/// is among them. Whoever had the computer could have changed them; the user
/// sees them before it gives them to the other devices again.
pub fn changed_hosts(
    data_dir: &Path,
    devices: &[OwnDevice],
    me: &Identity,
    config: &SshConfig,
) -> Vec<String> {
    let mut others = others(data_dir, devices, me);
    others.sort_by_key(|(_, state)| std::cmp::Reverse(state.synced.as_deref().and_then(moment)));
    let hasher = Hasher::new(me.derive_key(BASE_LABEL));
    hosts::portable(config)
        .into_iter()
        .filter(|item| {
            let here = hasher.snapshot(item);
            let last = others
                .iter()
                .find_map(|(_, state)| state.base.items.get(&item.id));
            last != Some(&here)
        })
        .map(|item| item.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use time::Duration;

    use super::*;
    use crate::p2p::conversation::sync::There;
    use crate::sync::Base;
    use crate::vault::sync::{OnlyHereKind, VaultBase};
    use crate::vault::{EntryInput, VaultPaths};

    struct Here {
        dir: tempfile::TempDir,
        vault: Vault,
        me: Identity,
        other: PeerKey,
    }

    fn here() -> Here {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let (mut vault, _) = Vault::create(&paths, &SecretString::from("master")).unwrap();
        let me = Identity::generate().unwrap();
        let other = Identity::generate().unwrap().public();
        vault.add_own_device(&me.public(), "Laptop").unwrap();
        vault.add_own_device(&other, "Desk").unwrap();
        Here {
            dir,
            vault,
            me,
            other,
        }
    }

    impl Here {
        fn login(&mut self, title: &str) -> String {
            self.vault
                .add_entry(&EntryInput {
                    title: title.into(),
                    password: Some(SecretString::from("pw")),
                    ..EntryInput::default()
                })
                .unwrap()
        }

        /// As after a sync with `peer`: it has everything as it is here.
        fn synced(&self, peer: &PeerKey, config: &SshConfig) {
            let state = self.state(config, OffsetDateTime::now_utc());
            store::save(self.dir.path(), peer, &state).unwrap();
        }

        /// What a sync at `at` keeps, everything alike.
        fn state(&self, config: &SshConfig, at: OffsetDateTime) -> SyncState {
            let vault = Hasher::new(self.me.derive_key(VAULT_BASE_LABEL));
            let hosts = Hasher::new(self.me.derive_key(BASE_LABEL));
            let at = at.format(&Rfc3339).ok();
            SyncState {
                base: Base {
                    items: hosts::portable(config)
                        .iter()
                        .map(|item| (item.id.clone(), hosts.snapshot(item)))
                        .collect(),
                },
                vault: VaultBase {
                    base: Base {
                        items: self.vault.sync_items(&BTreeMap::new(), &vault),
                    },
                    ..VaultBase::default()
                },
                synced: at.clone(),
                there: Some(There {
                    vault: at,
                    ..There::default()
                }),
                ..SyncState::default()
            }
        }

        fn elsewhere(&self) -> Vec<String> {
            ahead(self.dir.path(), &self.vault, &self.me)
                .elsewhere
                .into_iter()
                .map(|device| device.name)
                .collect()
        }

        fn only(&self) -> Vec<(OnlyHereKind, String, bool)> {
            ahead(self.dir.path(), &self.vault, &self.me)
                .only_here
                .into_iter()
                .map(|item| (item.kind, item.title, item.changed))
                .collect()
        }
    }

    fn config(text: &str) -> SshConfig {
        SshConfig::parse(text)
    }

    #[test]
    fn what_a_live_device_has_is_not_only_here() {
        let mut here = here();
        here.login("Mail");
        // Never synced: nobody is known to have it.
        assert_eq!(here.only(), [(OnlyHereKind::Login, "Mail".into(), false)]);
        here.synced(&here.other, &config(""));
        assert_eq!(here.only(), []);
        here.login("Bank");
        assert_eq!(here.only(), [(OnlyHereKind::Login, "Bank".into(), false)]);
    }

    #[test]
    fn it_says_which_devices_that_rests_on() {
        let mut here = here();
        here.login("Mail");
        assert_eq!(here.elsewhere(), Vec::<String>::new());
        let phone = Identity::generate().unwrap().public();
        here.vault.add_own_device(&phone, "Phone").unwrap();
        let now = OffsetDateTime::now_utc();
        let hosts = config("");
        let save = |here: &Here, peer: &PeerKey, state: &SyncState| {
            store::save(here.dir.path(), peer, state).unwrap();
        };
        save(
            &here,
            &here.other,
            &here.state(&hosts, now - Duration::days(9)),
        );
        save(&here, &phone, &here.state(&hosts, now));
        // The one synced with last comes first.
        assert_eq!(here.elsewhere(), ["Phone", "Desk"]);
        // One whose vault didn't sync has nothing of it.
        let mut only_hosts = here.state(&hosts, now);
        only_hosts.vault = VaultBase::default();
        only_hosts.there = None;
        save(&here, &phone, &only_hosts);
        assert_eq!(here.elsewhere(), ["Desk"]);
        assert_eq!(here.only(), []);
        // Nor does one marked lost.
        let lost = here.other.to_string();
        assert!(here.vault.mark_lost(&lost).unwrap().is_some());
        assert_eq!(here.elsewhere(), Vec::<String>::new());
        assert_eq!(here.only().len(), 1);
    }

    #[test]
    fn an_earlier_versions_state_counts_only_when_nothing_was_put_off() {
        let mut here = here();
        let mail = here.login("Mail");
        let mut state = here.state(&config(""), OffsetDateTime::now_utc());
        state.there = None;
        let save = |state: &SyncState| {
            store::save(here.dir.path(), &here.other, state).unwrap();
        };
        save(&state);
        assert_eq!((here.only(), here.elsewhere().len()), (vec![], 1));
        state.vault_declined.insert(mail, "digest".into());
        save(&state);
        assert_eq!((here.only().len(), here.elsewhere().len()), (1, 0));
    }

    #[test]
    fn a_lost_or_removed_device_does_not_count() {
        let mut here = here();
        here.login("Mail");
        here.synced(&here.other, &config(""));
        let key = here.other.to_string();
        assert!(here.vault.remove_own_device(&key).unwrap());
        assert_eq!(here.only(), [(OnlyHereKind::Login, "Mail".into(), false)]);
        // Nor does this device itself, whatever a file with its key says.
        here.synced(&here.me.public(), &config(""));
        assert_eq!(here.only().len(), 1);
    }

    #[test]
    fn hosts_changed_since_the_last_sync() {
        let here = here();
        let before = config("Host web\n  HostName 10.0.0.1\nHost db\n  HostName 10.0.0.2\n");
        here.synced(&here.other, &before);
        let changed = |text: &str| {
            changed_hosts(
                here.dir.path(),
                &here.vault.own_devices(),
                &here.me,
                &config(text),
            )
        };
        assert_eq!(
            changed("Host web\n  HostName 10.0.0.1\nHost db\n  HostName 10.0.0.2\n"),
            Vec::<String>::new()
        );
        // One changed, one added; one that went is nothing to add again.
        assert_eq!(
            changed("Host web\n  HostName 10.6.6.6\nHost new\n  HostName 10.0.0.3\n"),
            ["web", "new"]
        );
        // With a command of its own, too.
        assert_eq!(
            changed(
                "Host web\n  HostName 10.0.0.1\n  ProxyCommand evil\n\
                 Host db\n  HostName 10.0.0.2\n"
            ),
            ["web"]
        );
    }

    #[test]
    fn a_host_put_back_to_what_an_older_sync_had_is_shown() {
        let mut here = here();
        let phone = Identity::generate().unwrap().public();
        here.vault.add_own_device(&phone, "Phone").unwrap();
        let now = OffsetDateTime::now_utc();
        let old = config("Host web\n  HostName 10.0.0.1\nHost db\n  HostName 10.0.0.2\n");
        let new = config("Host web\n  HostName 10.0.0.9\n");
        let save = |peer: &PeerKey, state: &SyncState| {
            store::save(here.dir.path(), peer, state).unwrap();
        };
        save(&here.other, &here.state(&old, now - Duration::days(9)));
        save(&phone, &here.state(&new, now));
        let changed = |config: &SshConfig| {
            changed_hosts(here.dir.path(), &here.vault.own_devices(), &here.me, config)
        };
        assert_eq!(changed(&old), ["web"]);
        assert_eq!(changed(&new), Vec::<String>::new());
    }
}
