//! "Start over" on one of the user's devices: its vault goes, and it is
//! added again as a new device. What the user is told before: what none of
//! their other devices has, by the snapshots of the last syncs with them.

use std::path::Path;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::SyncState;
use super::store::{self, BASE_LABEL, VAULT_BASE_LABEL};
use crate::config::SshConfig;
use crate::p2p::{Identity, PeerKey};
use crate::sync::{Hasher, hosts};
use crate::vault::sync::{LastSync, OnlyHere};
use crate::vault::{OwnDevice, Vault};

/// What the last syncs of this device (`me`) with the user's others left:
/// those still theirs (`devices`), neither removed nor marked lost.
fn others(data_dir: &Path, devices: &[OwnDevice], me: &Identity) -> Vec<SyncState> {
    let me = me.public();
    devices
        .iter()
        .filter_map(|device| PeerKey::from_base64(&device.key).ok())
        .filter(|key| *key != me)
        .map(|key| store::load(data_dir, &key))
        .collect()
}

/// What of `vault` none of the user's other devices has as it is here, as
/// far as this device (`me`) knows: all of it when it never synced.
pub fn only_here(data_dir: &Path, vault: &Vault, me: &Identity) -> Vec<OnlyHere> {
    let others = others(data_dir, &vault.own_devices(), me);
    let last: Vec<LastSync<'_>> = others
        .iter()
        .map(|state| LastSync {
            vault: &state.vault,
            at: state
                .synced
                .as_deref()
                .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()),
        })
        .collect();
    vault.only_here(&last, &Hasher::new(me.derive_key(VAULT_BASE_LABEL)))
}

/// The hosts of `config` added or changed on this computer (`me`) since it
/// last synced with any of the user's other `devices`, in file order. Whoever
/// had the computer could have changed them; the user sees them before it
/// gives them to the other devices again.
pub fn changed_hosts(
    data_dir: &Path,
    devices: &[OwnDevice],
    me: &Identity,
    config: &SshConfig,
) -> Vec<String> {
    let others = others(data_dir, devices, me);
    let hasher = Hasher::new(me.derive_key(BASE_LABEL));
    hosts::portable(config)
        .into_iter()
        .filter(|item| {
            let here = hasher.snapshot(item);
            !others
                .iter()
                .any(|state| state.base.items.get(&item.id) == Some(&here))
        })
        .map(|item| item.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::*;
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
            let vault = Hasher::new(self.me.derive_key(VAULT_BASE_LABEL));
            let hosts = Hasher::new(self.me.derive_key(BASE_LABEL));
            let state = SyncState {
                base: Base {
                    items: hosts::portable(config)
                        .iter()
                        .map(|item| (item.id.clone(), hosts.snapshot(item)))
                        .collect(),
                },
                vault: VaultBase {
                    base: Base {
                        items: self
                            .vault
                            .sync_items(&std::collections::BTreeMap::new(), &vault),
                    },
                    ..VaultBase::default()
                },
                synced: OffsetDateTime::now_utc().format(&Rfc3339).ok(),
                ..SyncState::default()
            };
            store::save(self.dir.path(), peer, &state).unwrap();
        }

        fn only(&self) -> Vec<(OnlyHereKind, String, bool)> {
            only_here(self.dir.path(), &self.vault, &self.me)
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
}
