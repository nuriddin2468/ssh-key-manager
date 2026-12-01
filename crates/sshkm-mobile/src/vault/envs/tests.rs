use std::sync::Arc;

use sshkm_core::vault::envs::{EnvInput, EnvVarInput};
use sshkm_core::vault::projects::{ProjectColor, ProjectInput};
use sshkm_core::vault::{Vault, VaultPaths};
use sshkm_core::{ErrorCode, SecretString};
use tempfile::TempDir;

use super::*;

/// The ids of the environments a computer made.
struct Ids {
    personal: String,
    api: String,
    backend_local: String,
    staging: String,
    prod: String,
    frontend_local: String,
    frontend_prod: String,
    old: String,
}

fn environment(
    vault: &mut Vault,
    project: Option<&str>,
    part: &str,
    name: &str,
    notes: &str,
) -> String {
    vault
        .add_environment(&EnvInput {
            project: project.map(str::to_owned),
            part: part.into(),
            name: name.into(),
            notes: notes.into(),
        })
        .unwrap()
}

fn variable(vault: &mut Vault, id: &str, name: &str, value: &str, secret: bool, note: &str) {
    vault
        .set_env_variable(
            id,
            None,
            &EnvVarInput {
                name: name.into(),
                value: Some(SecretString::from(value)),
                secret,
                note: note.into(),
            },
        )
        .unwrap();
}

/// A computer's vault with environments in Personal and two projects, one
/// with two parts, a shared value and an environment in the recycle bin;
/// its database file and secret.
fn from_a_computer() -> (Vec<u8>, SecretString, Ids) {
    let dir = TempDir::new().unwrap();
    let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
    let (mut vault, _) = Vault::create(&paths, &SecretString::from("computer")).unwrap();
    let shop = vault
        .add_project(&ProjectInput {
            name: "Shop".into(),
            color: ProjectColor::Teal,
        })
        .unwrap();
    let api_project = vault
        .add_project(&ProjectInput {
            name: "api".into(),
            color: ProjectColor::Blue,
        })
        .unwrap();
    let shop = Some(shop.as_str());

    let prod = environment(&mut vault, shop, "backend", "prod", "");
    let staging = environment(
        &mut vault,
        shop,
        "backend",
        "staging",
        "Deployed from main.",
    );
    let backend_local = environment(&mut vault, shop, "backend", "local", "");
    let frontend_prod = environment(&mut vault, shop, "frontend", "prod", "");
    let frontend_local = environment(&mut vault, shop, "frontend", "local", "");
    let old = environment(&mut vault, shop, "backend", "old", "");
    let api = environment(&mut vault, Some(&api_project), "", "prod", "");
    let personal = environment(&mut vault, None, "", "local", "");

    variable(
        &mut vault,
        &staging,
        "DATABASE_URL",
        "postgres://staging.example.com/shop",
        true,
        "",
    );
    variable(
        &mut vault,
        &staging,
        "PORT",
        "8080",
        false,
        "Behind the load balancer",
    );
    variable(&mut vault, &staging, "FEATURE_FLAGS", "", false, "");
    variable(
        &mut vault,
        &staging,
        "STRIPE_KEY",
        "sk_test_shared",
        true,
        "",
    );
    vault
        .share_env_variable(&staging, "STRIPE_KEY", &[prod.clone(), old.clone()])
        .unwrap();
    vault.trash_environment(&old).unwrap();
    variable(&mut vault, &personal, "EDITOR", "vim", false, "");

    vault.save(&dir.path().join("backups")).unwrap();
    let ids = Ids {
        personal,
        api,
        backend_local,
        staging,
        prod,
        frontend_local,
        frontend_prod,
        old,
    };
    (
        vault.saved_bytes().unwrap().to_vec(),
        vault.share_secret(),
        ids,
    )
}

/// The phone with that vault, unlocked.
fn phone() -> (TempDir, Arc<PhoneVault>, Ids) {
    let dir = TempDir::new().unwrap();
    let phone = PhoneVault::new(dir.path().join("vault").to_string_lossy().into_owned());
    let (database, secret, ids) = from_a_computer();
    phone.receive(database, secret).unwrap();
    phone.set_master_password("phone master".into()).unwrap();
    (dir, phone, ids)
}

fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> ErrorCode {
    let CoreError::Failed { code, .. } = result.unwrap_err();
    code
}

/// A part as its name and its environments' ids.
type PartShape = (String, Vec<String>);

/// Each section as its project's name (`None` for Personal) and its parts.
fn shape(sections: &[EnvSection]) -> Vec<(Option<String>, Vec<PartShape>)> {
    sections
        .iter()
        .map(|section| {
            (
                section.project.as_ref().map(|p| p.name.clone()),
                section
                    .parts
                    .iter()
                    .map(|part| {
                        (
                            part.part.clone(),
                            part.environments.iter().map(|e| e.id.clone()).collect(),
                        )
                    })
                    .collect(),
            )
        })
        .collect()
}

#[test]
fn environments_are_grouped_as_computers_group_them() {
    let (_dir, phone, ids) = phone();
    let sections = phone.environments().unwrap();
    // Personal first, then the projects by name whatever their case, each
    // by part, the stages from development to production. One without a
    // part has its KeePass folder's name, as on computers. The one in the
    // recycle bin isn't there.
    assert_eq!(
        shape(&sections),
        vec![
            (None, vec![("Personal".into(), vec![ids.personal.clone()])]),
            (
                Some("api".into()),
                vec![("api".into(), vec![ids.api.clone()])]
            ),
            (
                Some("Shop".into()),
                vec![
                    (
                        "backend".into(),
                        vec![
                            ids.backend_local.clone(),
                            ids.staging.clone(),
                            ids.prod.clone()
                        ]
                    ),
                    (
                        "frontend".into(),
                        vec![ids.frontend_local.clone(), ids.frontend_prod.clone()]
                    ),
                ]
            ),
        ]
    );
    let shop = sections[2].project.as_ref().unwrap();
    assert_eq!(shop.color, ProjectColor::Teal);
    let staging = &sections[2].parts[0].environments[1];
    assert_eq!(staging.name, "staging");
    assert_eq!(staging.place, "Shop · backend");
    assert_eq!((staging.variable_count, staging.secret_count), (4, 2));
    assert!(staging.modified.is_some());
    // The part is named only where there are two or more.
    assert_eq!(sections[0].parts[0].environments[0].place, "");
    assert_eq!(sections[1].parts[0].environments[0].place, "api");
    assert_eq!(
        phone.environment(&ids.staging).unwrap().environment,
        *staging
    );
}

#[test]
fn an_environment_shows_its_variables_without_their_values() {
    let (_dir, phone, ids) = phone();
    let detail = phone.environment(&ids.staging).unwrap();
    assert_eq!(detail.environment.name, "staging");
    assert_eq!(detail.project.as_ref().unwrap().name, "Shop");
    assert_eq!(detail.notes, "Deployed from main.");
    let var = |name: &str, secret, note: &str, empty, shared_by| EnvVariableInfo {
        name: name.into(),
        secret,
        note: note.into(),
        empty,
        shared_by,
        unresolved: false,
    };
    assert_eq!(
        detail.variables,
        vec![
            var("DATABASE_URL", true, "", false, None),
            var("PORT", false, "Behind the load balancer", false, None),
            var("FEATURE_FLAGS", false, "", true, None),
            // Used by staging and prod; the environment in the recycle bin
            // doesn't count.
            var("STRIPE_KEY", true, "", false, Some(2)),
        ]
    );
    let shown = format!("{detail:?}");
    assert!(!shown.contains("postgres://") && !shown.contains("sk_test"));

    let personal = phone.environment(&ids.personal).unwrap();
    assert_eq!(personal.project, None);
}

#[test]
fn values_come_one_at_a_time_a_shared_one_resolved() {
    let (_dir, phone, ids) = phone();
    assert_eq!(
        phone.env_value(&ids.staging, "DATABASE_URL").unwrap(),
        "postgres://staging.example.com/shop"
    );
    assert_eq!(phone.env_value(&ids.staging, "PORT").unwrap(), "8080");
    assert_eq!(phone.env_value(&ids.staging, "FEATURE_FLAGS").unwrap(), "");
    assert_eq!(
        phone.env_value(&ids.prod, "STRIPE_KEY").unwrap(),
        "sk_test_shared"
    );
    assert_eq!(
        code(phone.env_value(&ids.staging, "MISSING")),
        ErrorCode::NotFound
    );
    assert_eq!(
        code(phone.env_value("not-an-id", "PORT")),
        ErrorCode::InvalidInput
    );
}

#[test]
fn an_environment_in_the_recycle_bin_stays_off_the_phone() {
    let (_dir, phone, ids) = phone();
    assert_eq!(code(phone.environment(&ids.old)), ErrorCode::NotFound);
    assert_eq!(
        code(phone.env_value(&ids.old, "STRIPE_KEY")),
        ErrorCode::NotFound
    );
}

#[test]
fn a_variable_whose_shared_value_is_gone_has_no_value() {
    let dir = TempDir::new().unwrap();
    let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
    let (mut vault, _) = Vault::create(&paths, &SecretString::from("computer")).unwrap();
    let local = environment(&mut vault, None, "", "local", "");
    let prod = environment(&mut vault, None, "", "prod", "");
    variable(&mut vault, &local, "TOKEN", "t0k3n", true, "");
    let shared = vault
        .share_env_variable(&local, "TOKEN", std::slice::from_ref(&prod))
        .unwrap();
    // Deleted for good, as KeePassXC could, without giving the variables
    // their own copies first.
    vault.trash_entry(&shared).unwrap();
    vault.delete_entry(&shared).unwrap();
    vault.save(&dir.path().join("backups")).unwrap();
    let phone = PhoneVault::new(dir.path().join("phone").to_string_lossy().into_owned());
    phone
        .receive(vault.saved_bytes().unwrap().to_vec(), vault.share_secret())
        .unwrap();
    phone.set_master_password("phone master".into()).unwrap();

    let detail = phone.environment(&prod).unwrap();
    assert!(detail.variables[0].unresolved);
    assert!(!detail.variables[0].empty);
    assert!(phone.env_value(&prod, "TOKEN").is_err());
}

#[test]
fn environments_need_the_vault_unlocked() {
    let (_dir, phone, ids) = phone();
    phone.lock();
    assert_eq!(code(phone.environments()), ErrorCode::VaultLocked);
    assert_eq!(
        code(phone.environment(&ids.staging)),
        ErrorCode::VaultLocked
    );
    assert_eq!(
        code(phone.env_value(&ids.staging, "PORT")),
        ErrorCode::VaultLocked
    );
    assert_eq!(status(&phone), crate::VaultStatus::Locked);
}

fn status(phone: &PhoneVault) -> crate::VaultStatus {
    phone.info().unwrap().status
}
