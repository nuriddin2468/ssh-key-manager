//! The vault's environments, to look at on the phone: read only, and
//! without `.env` files, which live on computers.
//!
//! The list comes grouped as the desktop app groups it ([`EnvSection`]):
//! Personal first, then the projects by name, each by part, the stages from
//! development to production. An environment's variables come without
//! their values ([`EnvironmentDetail`]); a value crosses the bridge only
//! when the user shows or copies it, one at a time
//! ([`PhoneVault::env_value`]), a shared one's resolved, as computers show
//! it. Environments in the recycle bin stay off the phone: nothing on it
//! could restore them.

use std::collections::HashMap;

use sshkm_core::vault::Vault;
use sshkm_core::vault::envs::{self, EnvDetail, EnvSummary};
use sshkm_core::vault::projects::ProjectColor;
use sshkm_core::{Error, ExposeSecret};

use super::PhoneVault;
use crate::CoreError;

#[cfg(test)]
mod tests;

/// The project an environment belongs to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnvProject {
    pub id: String,
    pub name: String,
    pub color: ProjectColor,
}

/// An environment as the list shows it. Holds no value.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Environment {
    /// The KeePass entry UUID.
    pub id: String,
    /// Its stage: `local`, `staging`, `prod`…
    pub name: String,
    /// Its part of the project (`backend`, `frontend`). One from before
    /// parts has its KeePass folder's name, as on computers.
    pub part: String,
    /// Where it is, for people, as computers say it: the project's name and
    /// the part, the part only when the project (or Personal) has two or
    /// more: `Shop · backend`, `Shop`, `backend`, or nothing.
    pub place: String,
    pub variable_count: u32,
    /// How many of its variables are secret.
    pub secret_count: u32,
    /// RFC 3339, UTC.
    pub modified: Option<String>,
}

/// One part of a project, and its stages.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnvPart {
    pub part: String,
    /// From development to production.
    pub environments: Vec<Environment>,
}

/// A project, or Personal, and its environments, part by part.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnvSection {
    /// `None` for Personal: the environments of no project.
    pub project: Option<EnvProject>,
    /// By name. Computers name the parts only when there are two or more.
    pub parts: Vec<EnvPart>,
}

/// A variable of an environment, without its value.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnvVariableInfo {
    pub name: String,
    /// Protected in the vault like a password: a copy is kept out of
    /// clipboard history and cleared, as a password's is.
    pub secret: bool,
    pub note: String,
    /// Its value is empty: nothing to show or copy.
    pub empty: bool,
    /// It uses a shared value, which changes in every environment that
    /// uses it: how many environments outside the recycle bin do (this one
    /// among them).
    pub shared_by: Option<u32>,
    /// It refers to a vault entry that can't be used (deleted, or not a
    /// shared value): it has no value to show.
    pub unresolved: bool,
}

/// An environment and its variables, without their values.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnvironmentDetail {
    pub environment: Environment,
    /// `None` for Personal.
    pub project: Option<EnvProject>,
    pub notes: String,
    /// In the environment's order.
    pub variables: Vec<EnvVariableInfo>,
}

#[uniffi::export]
impl PhoneVault {
    /// The environments outside the recycle bin, grouped as computers group
    /// them: Personal first, then the projects by name, each by part.
    pub fn environments(&self) -> Result<Vec<EnvSection>, CoreError> {
        self.read(|vault| Ok(sections(vault)))
    }

    /// An environment and its variables, without their values. `NotFound`
    /// for one in the recycle bin.
    pub fn environment(&self, id: &str) -> Result<EnvironmentDetail, CoreError> {
        self.read(|vault| {
            let detail = live_environment(vault, id)?;
            let shared = shared_counts(vault);
            let project = project_of(vault, &detail.summary);
            let named = parts_of(&vault.environments(), detail.summary.project.as_deref()) > 1;
            Ok(EnvironmentDetail {
                environment: environment_of(&detail.summary, project.as_ref(), named),
                project,
                notes: detail.notes,
                variables: detail
                    .variables
                    .into_iter()
                    .map(|var| EnvVariableInfo {
                        shared_by: var
                            .shared
                            .as_ref()
                            .map(|id| shared.get(id).copied().unwrap_or(1)),
                        name: var.name,
                        secret: var.secret,
                        note: var.note,
                        empty: var.empty,
                        unresolved: var.unresolved,
                    })
                    .collect(),
            })
        })
    }

    /// One variable's value, a shared one's resolved, for the user who asked
    /// to see or copy it. `NotFound` for an environment in the recycle bin;
    /// fails for a variable whose shared value can't be used.
    pub fn env_value(&self, id: &str, name: &str) -> Result<String, CoreError> {
        self.read(|vault| {
            live_environment(vault, id)?;
            vault
                .env_value(id, name)
                .map(|value| value.expose_secret().to_owned())
        })
    }
}

/// The environment `id`, unless it is in the recycle bin.
fn live_environment(vault: &Vault, id: &str) -> sshkm_core::Result<EnvDetail> {
    let detail = vault.environment(id)?;
    if detail.summary.in_trash {
        return Err(Error::NotFound("environment".into()));
    }
    Ok(detail)
}

fn sections(vault: &Vault) -> Vec<EnvSection> {
    let live: Vec<EnvSummary> = vault
        .environments()
        .into_iter()
        .filter(|env| !env.in_trash)
        .collect();
    let mut sections: Vec<EnvSection> = Vec::new();
    // The core lists them by project and part, then by stage: kept within
    // each part.
    for summary in &live {
        let project = project_of(vault, summary);
        let named = parts_of(&live, summary.project.as_deref()) > 1;
        let environment = environment_of(summary, project.as_ref(), named);
        let index = sections
            .iter()
            .position(|section| {
                section.project.as_ref().map(|p| &p.id) == project.as_ref().map(|p| &p.id)
            })
            .unwrap_or_else(|| {
                sections.push(EnvSection {
                    project,
                    parts: Vec::new(),
                });
                sections.len() - 1
            });
        let parts = &mut sections[index].parts;
        match parts
            .iter_mut()
            .find(|part| same(&part.part, &summary.part))
        {
            Some(part) => part.environments.push(environment),
            None => parts.push(EnvPart {
                part: summary.part.clone(),
                environments: vec![environment],
            }),
        }
    }
    for section in &mut sections {
        section.parts.sort_by_key(|part| part.part.to_lowercase());
    }
    // Personal first, then the projects by name.
    sections.sort_by_key(|section| {
        section
            .project
            .as_ref()
            .map(|project| project.name.to_lowercase())
    });
    sections
}

/// How many parts the environments of `project` (or Personal) outside the
/// recycle bin have.
fn parts_of(environments: &[EnvSummary], project: Option<&str>) -> usize {
    let mut parts: Vec<String> = Vec::new();
    for env in environments
        .iter()
        .filter(|env| !env.in_trash && env.project.as_deref() == project)
    {
        let part = env.part.to_lowercase();
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    parts.len()
}

/// `named`: its project (or Personal) has two or more parts, so its place
/// names the part.
fn environment_of(summary: &EnvSummary, project: Option<&EnvProject>, named: bool) -> Environment {
    Environment {
        id: summary.id.clone(),
        name: summary.name.clone(),
        part: summary.part.clone(),
        place: envs::label(
            project.map(|p| p.name.as_str()),
            if named { &summary.part } else { "" },
        ),
        variable_count: summary.variable_count,
        secret_count: summary.secret_count,
        modified: summary.modified.clone(),
    }
}

/// The environment's project; `None` for Personal, or for a project that
/// is gone (the environment then shows as Personal, as computers name it
/// nowhere).
fn project_of(vault: &Vault, summary: &EnvSummary) -> Option<EnvProject> {
    let project = vault.project(summary.project.as_deref()?).ok()?;
    Some(EnvProject {
        id: project.id,
        name: project.name,
        color: project.color,
    })
}

/// How many environments outside the recycle bin use each shared value, by
/// its id.
fn shared_counts(vault: &Vault) -> HashMap<String, u32> {
    vault
        .shared_values()
        .into_iter()
        .map(|value| {
            let users = value.users.iter().filter(|user| !user.in_trash).count();
            (value.id, u32::try_from(users).unwrap_or(u32::MAX).max(1))
        })
        .collect()
}

/// Parts are the same whatever their case, as computers group them.
fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}
