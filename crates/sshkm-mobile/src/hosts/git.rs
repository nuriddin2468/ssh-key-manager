//! The git services the user has, by the servers the phone carries: only
//! their websites take a key off. The desktop knows the same ones
//! (`gitService` in `src/features/hosts/model.ts`, `gitSites` in
//! `src/features/nearby/lostKeys.ts`).

use sshkm_core::config::{HostEntry, HostKind, SshConfig};
use sshkm_core::known_hosts::KnownHosts;

use super::HostStore;
use crate::CoreError;

/// A git service, and the page it lists the user's SSH keys on.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GitSite {
    /// `GitHub`, or the address of a server the app doesn't know.
    pub name: String,
    /// `None` when the app doesn't know it.
    pub keys_page: Option<String>,
}

struct Service {
    name: &'static str,
    /// The hosts it signs in at.
    domains: &'static [&'static str],
    keys_page: Option<&'static str>,
}

const SERVICES: &[Service] = &[
    Service {
        name: "GitHub",
        domains: &["github.com"],
        keys_page: Some("https://github.com/settings/keys"),
    },
    Service {
        name: "GitLab",
        domains: &["gitlab.com"],
        keys_page: Some("https://gitlab.com/-/user_settings/ssh_keys"),
    },
    Service {
        name: "Bitbucket",
        domains: &["bitbucket.org"],
        keys_page: Some("https://bitbucket.org/account/settings/ssh-keys/"),
    },
    Service {
        name: "Codeberg",
        domains: &["codeberg.org"],
        keys_page: Some("https://codeberg.org/user/settings/keys"),
    },
    Service {
        name: "Azure DevOps",
        domains: &["ssh.dev.azure.com", "vs-ssh.visualstudio.com"],
        keys_page: None,
    },
];

#[uniffi::export]
impl HostStore {
    /// The git services among the carried host blocks, then those of the
    /// carried server keys; once each.
    pub fn git_sites(&self) -> Result<Vec<GitSite>, CoreError> {
        let carried = self.read()?;
        let mut sites: Vec<GitSite> = Vec::new();
        let mut add = |site: GitSite| {
            if !sites.iter().any(|known| known.name == site.name) {
                sites.push(site);
            }
        };
        for host in SshConfig::parse(&carried.config).hosts() {
            if let Some(site) = site_of(&host) {
                add(site);
            }
        }
        let known = KnownHosts::parse(&carried.known_hosts);
        for service in SERVICES {
            let signs_in = |domain: &&str| !known.matches(domain, 22).is_empty();
            if service.domains.iter().any(signs_in) {
                add(site(service));
            }
        }
        Ok(sites)
    }
}

fn site(service: &Service) -> GitSite {
    GitSite {
        name: service.name.to_owned(),
        keys_page: service.keys_page.map(str::to_owned),
    }
}

/// The git service `host` signs in to: a known one by its address or alias
/// (`ssh.github.com` too), or any server whose user is `git`.
fn site_of(host: &HostEntry) -> Option<GitSite> {
    if host.kind != HostKind::Host || host.is_wildcard {
        return None;
    }
    let names: Vec<String> = host
        .host_name
        .iter()
        .chain(&host.patterns)
        .map(|name| name.to_lowercase())
        .collect();
    let of = |domain: &&str| {
        names.iter().any(|name| {
            name.strip_suffix(domain)
                .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
        })
    };
    if let Some(service) = SERVICES
        .iter()
        .find(|service| service.domains.iter().any(of))
    {
        return Some(site(service));
    }
    let name = host.host_name.as_ref().or(host.patterns.first())?;
    (host.user.as_deref() == Some("git")).then(|| GitSite {
        name: name.clone(),
        keys_page: None,
    })
}
