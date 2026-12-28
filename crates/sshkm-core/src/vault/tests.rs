use std::collections::BTreeSet;
use std::path::PathBuf;

use secrecy::{ExposeSecret, SecretString};
use tempfile::TempDir;

use super::*;

struct Fixture {
    dir: TempDir,
    paths: VaultPaths,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        Self { dir, paths }
    }

    fn backups(&self) -> PathBuf {
        self.dir.path().join("backups")
    }
}

fn s(text: &str) -> SecretString {
    SecretString::from(text.to_owned())
}

fn login(title: &str, password: &str) -> EntryInput {
    EntryInput {
        title: title.into(),
        username: "me@example.com".into(),
        password: Some(s(password)),
        url: "https://example.com".into(),
        ..EntryInput::default()
    }
}

/// Every other test makes its databases cheaply.
#[test]
fn a_database_at_the_apps_own_cost_opens() {
    let config = app_config();
    assert!(matches!(
        config.kdf_config,
        KdfConfig::Argon2id {
            iterations: 2,
            memory: 33_554_432,
            parallelism: 2,
            ..
        }
    ));
    let mut db = Database::with_config(config);
    db.meta.database_name = Some("At the app's cost".into());
    let bytes = serialize(&db, &s("secret")).unwrap();
    let opened = parse_database(&bytes, &s("secret")).unwrap();
    assert_eq!(
        opened.meta.database_name.as_deref(),
        Some("At the app's cost")
    );
    assert_eq!(opened.config.kdf_config, db.config.kdf_config);
}

#[test]
fn create_writes_two_files_and_unlocks_with_the_master_password() {
    let fx = Fixture::new();
    let (vault, recovery) = Vault::create(&fx.paths, &s("master")).unwrap();
    assert_eq!(recovery.expose_secret().len(), 64);
    assert!(fx.paths.database.is_file() && fx.paths.keys.is_file());
    assert_eq!(fx.paths.keys.file_name().unwrap(), "vault.keys");
    drop(vault);

    let files = probe(&fx.paths).unwrap();
    assert!(files.exists && files.has_master_password && !files.has_device_unlock);
    assert!(Vault::unlock(&fx.paths, &s("master")).is_ok());
    let wrong = Vault::unlock(&fx.paths, &s("Master")).unwrap_err();
    assert!(matches!(wrong, Error::WrongPassphrase));
}

#[test]
fn create_refuses_to_overwrite_and_needs_a_password() {
    let fx = Fixture::new();
    Vault::create(&fx.paths, &s("master")).unwrap();
    assert!(matches!(
        Vault::create(&fx.paths, &s("master")),
        Err(Error::AlreadyExists(_))
    ));
    let other = Fixture::new();
    assert!(matches!(
        Vault::create(&other.paths, &s("")),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn probe_reports_a_missing_vault() {
    let fx = Fixture::new();
    let files = probe(&fx.paths).unwrap();
    assert!(!files.exists && !files.has_master_password && files.vault_id.is_none());
}

#[test]
fn the_database_is_a_keepass_file_opened_by_the_recovery_key() {
    let fx = Fixture::new();
    let (mut vault, recovery) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.add_entry(&login("GitHub", "hunter2")).unwrap();
    vault.save(&fx.backups()).unwrap();

    // What KeePassXC does with the key typed exactly as printed.
    let bytes = std::fs::read(&fx.paths.database).unwrap();
    let db = Database::parse(&bytes, key(&recovery)).unwrap();
    assert!(matches!(db.config.version, DatabaseVersion::KDB4(1)));
    let entry = db.iter_all_entries().next().unwrap();
    assert_eq!(entry.get_title(), Some("GitHub"));
    assert_eq!(entry.get_password(), Some("hunter2"));
    assert!(!String::from_utf8_lossy(&bytes).contains("hunter2"));
}

#[test]
fn recover_accepts_a_sloppily_typed_key_and_sets_a_new_master_password() {
    let fx = Fixture::new();
    let (_, recovery) = Vault::create(&fx.paths, &s("forgotten")).unwrap();
    let typed = recovery.expose_secret().replace('-', " ").to_lowercase();
    assert!(matches!(
        Vault::recover(&fx.paths, &s("not the key"), &s("new")),
        Err(Error::WrongPassphrase)
    ));
    Vault::recover(&fx.paths, &s(&typed), &s("new")).unwrap();
    assert!(Vault::unlock(&fx.paths, &s("new")).is_ok());
    assert!(Vault::unlock(&fx.paths, &s("forgotten")).is_err());
}

#[test]
fn recover_opens_a_keepass_file_brought_from_elsewhere() {
    let fx = Fixture::new();
    let mut db = Database::new();
    db.root_mut()
        .add_entry()
        .set_unprotected(fields::TITLE, "From KeePassXC");
    let mut bytes = Vec::new();
    db.save(&mut bytes, key(&s("my keepass password"))).unwrap();
    std::fs::write(&fx.paths.database, bytes).unwrap();

    let files = probe(&fx.paths).unwrap();
    assert!(files.exists && !files.has_master_password);
    let vault = Vault::recover(&fx.paths, &s("my keepass password"), &s("master")).unwrap();
    assert_eq!(vault.entries()[0].title, "From KeePassXC");
    drop(vault);
    assert!(Vault::unlock(&fx.paths, &s("master")).is_ok());
}

#[test]
fn a_keys_file_from_another_vault_is_reported() {
    let a = Fixture::new();
    let b = Fixture::new();
    Vault::create(&a.paths, &s("master")).unwrap();
    Vault::create(&b.paths, &s("master")).unwrap();
    std::fs::copy(&b.paths.keys, &a.paths.keys).unwrap();
    assert!(matches!(
        Vault::unlock(&a.paths, &s("master")),
        Err(Error::KeysMismatch(_))
    ));
}

#[test]
fn entries_round_trip_without_exposing_secrets() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    let id = vault.add_entry(&login("GitHub", "hunter2")).unwrap();
    vault
        .add_entry(&EntryInput {
            title: "prod".into(),
            username: "root".into(),
            password: Some(s("sesame")),
            kind: EntryKind::Host,
            host: Some("prod".into()),
            ..EntryInput::default()
        })
        .unwrap();
    vault.save(&fx.backups()).unwrap();
    drop(vault);

    let vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    let entries = vault.entries();
    assert_eq!(
        entries.iter().map(|e| e.title.as_str()).collect::<Vec<_>>(),
        ["GitHub", "prod"]
    );
    let github = &entries[0];
    assert_eq!(github.id, id);
    assert_eq!(github.kind, EntryKind::Login);
    assert!(github.has_password && !github.has_otp && !github.in_trash);
    assert_eq!(entries[1].kind, EntryKind::Host);
    assert_eq!(entries[1].host.as_deref(), Some("prod"));

    let json = serde_json::to_string(&vault.entry(&id).unwrap()).unwrap();
    assert!(!json.contains("hunter2"));
    assert!(json.contains("\"title\":\"GitHub\""));
    let password = vault.secret(&id, SecretField::Password).unwrap();
    assert_eq!(password.expose_secret(), "hunter2");
}

#[test]
fn updates_keep_history_and_leave_omitted_secrets_alone() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    let id = vault.add_entry(&login("GitHub", "first")).unwrap();

    let mut rename = login("GitHub (work)", "ignored");
    rename.password = None;
    vault.update_entry(&id, &rename).unwrap();
    assert_eq!(
        vault
            .secret(&id, SecretField::Password)
            .unwrap()
            .expose_secret(),
        "first"
    );
    assert_eq!(vault.entry(&id).unwrap().history_len, 1);

    // Saving the same values again is not a new version.
    vault.update_entry(&id, &rename).unwrap();
    assert_eq!(vault.entry(&id).unwrap().history_len, 1);

    vault
        .update_entry(&id, &login("GitHub (work)", "second"))
        .unwrap();
    let detail = vault.entry(&id).unwrap();
    assert_eq!(detail.history_len, 2);
    assert_eq!(detail.summary.title, "GitHub (work)");
    assert!(detail.password_changed.is_some());
    assert_eq!(
        vault
            .secret(&id, SecretField::Password)
            .unwrap()
            .expose_secret(),
        "second"
    );
}

#[test]
fn passwords_not_changed_since_a_day_are_told() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    let kept = vault.add_entry(&login("GitHub", "first")).unwrap();
    let changed = vault.add_entry(&login("Mail", "first")).unwrap();
    let mut bare = login("Bare", "");
    bare.password = None;
    vault.add_entry(&bare).unwrap();
    let at = |seconds: i64| {
        (chrono::Utc::now() + chrono::Duration::seconds(seconds))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    assert_eq!(vault.unchanged_since(&at(-60)).unwrap().len(), 0);
    let mut both = vault.unchanged_since(&at(60)).unwrap();
    both.sort();
    let mut expected = vec![kept.clone(), changed.clone()];
    expected.sort();
    assert_eq!(both, expected);

    // As if both were saved an hour ago, and one got a new password since.
    let id = |id: &str| parse_id(id).unwrap();
    for entry in [&kept, &changed] {
        let mut entry = vault.db.entry_mut(id(entry)).unwrap();
        entry.times.last_modification =
            Some((chrono::Utc::now() - chrono::Duration::hours(1)).naive_utc());
    }
    vault
        .update_entry(&changed, &login("Mail", "second"))
        .unwrap();
    // Another name isn't another password.
    let mut renamed = login("GitHub (work)", "ignored");
    renamed.password = None;
    vault.update_entry(&kept, &renamed).unwrap();
    assert_eq!(vault.unchanged_since(&at(-60)).unwrap(), [kept]);
    assert!(vault.unchanged_since("yesterday").is_err());
}

#[test]
fn links_are_validated_and_cleared_when_the_kind_changes() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    let missing = EntryInput {
        title: "k".into(),
        kind: EntryKind::Key,
        ..EntryInput::default()
    };
    assert!(matches!(
        vault.add_entry(&missing),
        Err(Error::InvalidInput(_))
    ));
    let id = vault
        .add_entry(&EntryInput {
            key_fingerprint: Some("SHA256:abc".into()),
            ..missing
        })
        .unwrap();
    assert_eq!(
        vault.entries()[0].key_fingerprint.as_deref(),
        Some("SHA256:abc")
    );
    vault.update_entry(&id, &login("k", "x")).unwrap();
    let entry = &vault.entries()[0];
    assert_eq!(entry.kind, EntryKind::Login);
    assert!(entry.key_fingerprint.is_none());
    assert!(matches!(
        vault.add_entry(&EntryInput::default()),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn otp_secrets_become_uris_and_produce_codes() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    let mut input = login("GitHub", "x");
    input.otp = Some(s("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP"));
    let id = vault.add_entry(&input).unwrap();
    assert!(vault.entries()[0].has_otp);
    let uri = vault.secret(&id, SecretField::Otp).unwrap();
    assert!(
        uri.expose_secret()
            .starts_with("otpauth://totp/GitHub?secret=JBSWY3DP")
    );
    let (code, valid_for) = vault.otp_code(&id).unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    assert!((1..=30).contains(&valid_for));

    input.otp = Some(s("not base32!"));
    assert!(matches!(
        vault.add_entry(&input),
        Err(Error::InvalidInput(_))
    ));
    input.otp = Some(s(""));
    input.password = None;
    vault.update_entry(&id, &input).unwrap();
    assert!(!vault.entries()[0].has_otp);
}

/// 2FA secrets the KeePass crate parses but can't make a code for without
/// panicking (a period of 0, 64 digits), or makes wrong codes for.
const BAD_OTP_URIS: [&str; 10] = [
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=64",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4294967295",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=20",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=86400",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
    "otpauth://totp/x?secret=&period=30",
    "otpauth://totp/x?period=30",
];

#[test]
fn an_otp_uri_without_a_number_of_digits_makes_six() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    for (uri, digits) in [
        (
            "otpauth://totp/Bank:nina?secret=JBSWY3DPEHPK3PXP&issuer=Bank",
            6,
        ),
        (
            "otpauth://totp/Bank:nina?secret=JBSWY3DPEHPK3PXP&digits=8",
            8,
        ),
    ] {
        let id = vault
            .add_entry(&EntryInput {
                title: "Bank".into(),
                otp: Some(uri.to_owned().into()),
                ..EntryInput::default()
            })
            .unwrap();
        assert_eq!(vault.otp_code(&id).unwrap().0.len(), digits, "{uri}");
    }
}

#[test]
fn otp_uris_no_code_can_be_made_for_are_refused() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    for bad in BAD_OTP_URIS {
        let mut input = login("GitHub", "x");
        input.otp = Some(s(bad));
        assert!(
            matches!(vault.add_entry(&input), Err(Error::InvalidInput(_))),
            "{bad}"
        );
        // An import keeps it as an unreadable secret instead.
        assert!(otp_uri(bad, "GitHub").is_err(), "{bad}");
    }
    assert_eq!(vault.entries(), Vec::<EntrySummary>::new());

    let mut input = login("Bank", "x");
    input.otp = Some(s(
        "otpauth://TOTP/Bank?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&algorithm=SHA256",
    ));
    let id = vault.add_entry(&input).unwrap();
    let (code, valid_for) = vault.otp_code(&id).unwrap();
    assert_eq!(code.len(), 8);
    assert!((1..=60).contains(&valid_for));
}

#[test]
fn a_bad_otp_secret_in_a_keepass_file_is_an_error_not_a_crash() {
    let fx = Fixture::new();
    let mut db = Database::new();
    let mut root = db.root_mut();
    for bad in BAD_OTP_URIS {
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, bad);
        entry.set_protected(fields::OTP, bad);
    }
    let mut bytes = Vec::new();
    db.save(&mut bytes, key(&s("keepass"))).unwrap();
    std::fs::write(&fx.paths.database, bytes).unwrap();

    let vault = Vault::recover(&fx.paths, &s("keepass"), &s("master")).unwrap();
    let entries = vault.entries();
    assert_eq!(entries.len(), BAD_OTP_URIS.len());
    for entry in entries {
        assert!(
            matches!(vault.otp_code(&entry.id), Err(Error::Parse(_))),
            "{}",
            entry.title
        );
    }
}

#[test]
fn trash_restore_and_delete() {
    let fx = Fixture::new();
    let (mut vault, recovery) = Vault::create(&fx.paths, &s("master")).unwrap();
    let id = vault.add_entry(&login("Old", "x")).unwrap();
    let keep = vault.add_entry(&login("Keep", "y")).unwrap();

    assert!(matches!(
        vault.delete_entry(&id),
        Err(Error::InvalidInput(_))
    ));
    vault.trash_entry(&id).unwrap();
    let old = vault.entries().into_iter().find(|e| e.id == id).unwrap();
    assert!(old.in_trash);
    assert_eq!(old.group.as_deref(), Some("Recycle Bin"));

    vault.restore_entry(&id).unwrap();
    let old = vault.entries().into_iter().find(|e| e.id == id).unwrap();
    assert!(!old.in_trash && old.group.is_none());

    vault.trash_entry(&id).unwrap();
    assert_eq!(vault.empty_trash().unwrap(), 1);
    assert_eq!(vault.entries().len(), 1);
    assert_eq!(vault.entries()[0].id, keep);
    vault.save(&fx.backups()).unwrap();

    // KeePassXC sees the same recycle bin.
    let bytes = std::fs::read(&fx.paths.database).unwrap();
    let db = Database::parse(&bytes, key(&recovery)).unwrap();
    assert_eq!(db.recycle_bin().unwrap().name, "Recycle Bin");
    assert!(
        db.deleted_objects
            .contains_key(&uuid::Uuid::parse_str(&id).unwrap())
    );
}

#[test]
fn saves_keep_backups() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.add_entry(&login("A", "x")).unwrap();
    vault.save(&fx.backups()).unwrap();
    vault.add_entry(&login("B", "y")).unwrap();
    vault.save(&fx.backups()).unwrap();
    assert_eq!(fsutil::list_backups(&fx.backups(), "vault.kdbx").len(), 2);
}

#[test]
fn a_save_that_fails_again_and_again_keeps_the_backups_before_it() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.save(&fx.backups()).unwrap();
    vault.save(&fx.backups()).unwrap();
    let copies = || fsutil::list_backups(&fx.backups(), "vault.kdbx");
    let before = copies();
    assert_eq!(before.len(), 2);
    for _ in 0..3 {
        FAIL_WRITE.set(Some(false));
        assert!(vault.save(&fx.backups()).is_err());
    }
    // One of the file as it is, and those there were.
    assert_eq!(copies().len(), 3);
    assert!(copies().starts_with(&before));
    vault.save(&fx.backups()).unwrap();
    assert_eq!(copies().len(), 3);
    vault.save(&fx.backups()).unwrap();
    assert_eq!(copies().len(), 4);
}

#[test]
fn changes_from_another_computer_are_picked_up() {
    let fx = Fixture::new();
    let (mut here, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    assert!(!here.refresh().unwrap());

    let mut there = Vault::unlock(&fx.paths, &s("master")).unwrap();
    there.add_entry(&login("Added there", "x")).unwrap();
    there.save(&fx.backups()).unwrap();

    assert!(here.refresh().unwrap());
    assert_eq!(here.entries()[0].title, "Added there");
    here.add_entry(&login("Added here", "y")).unwrap();
    here.save(&fx.backups()).unwrap();
    assert!(there.refresh().unwrap());
    assert_eq!(there.entries().len(), 2);
}

#[test]
fn a_write_over_someone_elses_change_is_a_conflict() {
    let fx = Fixture::new();
    let (mut here, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    let mut there = Vault::unlock(&fx.paths, &s("master")).unwrap();
    there.add_entry(&login("There", "x")).unwrap();
    there.save(&fx.backups()).unwrap();

    here.add_entry(&login("Here", "y")).unwrap();
    let Err(Error::Conflict(copy)) = here.save(&fx.backups()) else {
        panic!("expected a conflict");
    };
    let copy = PathBuf::from(copy);
    assert_eq!(copy.extension().unwrap(), "kdbx");
    assert!(copy.to_string_lossy().contains("vault-conflict-"));
    assert!(copy.is_file());
    // The other computer's version is untouched.
    let fresh = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert_eq!(fresh.entries()[0].title, "There");
}

#[test]
fn a_write_over_newer_key_slots_is_a_conflict() {
    let fx = Fixture::new();
    let (mut here, _) = Vault::create(&fx.paths, &s("old")).unwrap();
    let mut there = Vault::unlock(&fx.paths, &s("old")).unwrap();

    // Another computer changes the master password and turns on device unlock.
    there.change_master_password(&s("old"), &s("new")).unwrap();
    let laptop = there.enable_device_unlock().unwrap();

    // This copy still has the old slots: writing them would bring the old
    // password back and drop the other computer's slot.
    let Err(error) = here.enable_device_unlock() else {
        panic!("expected a conflict");
    };
    assert!(matches!(error, Error::Conflict(_)));
    assert!(matches!(
        Vault::unlock(&fx.paths, &s("old")),
        Err(Error::WrongPassphrase)
    ));
    // The conflict loaded the newer slots, so trying again keeps both.
    let desktop = here.enable_device_unlock().unwrap();
    let files = probe(&fx.paths).unwrap();
    assert_eq!(files.device_slots, [laptop.slot_id, desktop.slot_id]);
    assert!(Vault::unlock(&fx.paths, &s("new")).is_ok());
}

#[test]
fn a_refresh_picks_up_key_slots_changed_elsewhere() {
    let fx = Fixture::new();
    let (mut here, _) = Vault::create(&fx.paths, &s("old")).unwrap();
    let mut there = Vault::unlock(&fx.paths, &s("old")).unwrap();
    there.change_master_password(&s("old"), &s("new")).unwrap();

    assert!(here.refresh().unwrap());
    assert!(here.verify_master_password(&s("new")).is_ok());
    here.disable_device_unlock("not-there").unwrap();
    here.change_master_password(&s("new"), &s("newer")).unwrap();
    assert!(Vault::unlock(&fx.paths, &s("newer")).is_ok());
}

#[test]
fn a_new_recovery_key_re_encrypts_backups_and_conflict_copies() {
    let fx = Fixture::new();
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("master")).unwrap();
    for title in ["A", "B", "C"] {
        vault.add_entry(&login(title, "x")).unwrap();
        vault.save(&fx.backups()).unwrap();
    }
    // A conflict copy, made under the old key.
    let mut other = Vault::unlock(&fx.paths, &s("master")).unwrap();
    other.add_entry(&login("D", "y")).unwrap();
    other.save(&fx.backups()).unwrap();
    vault.add_entry(&login("E", "z")).unwrap();
    let Err(Error::Conflict(copy)) = vault.save(&fx.backups()) else {
        panic!("expected a conflict");
    };
    vault.refresh().unwrap();
    // A backup of another vault with the same file name stays as it is.
    let stranger = fx.backups().join("vault.kdbx.20000101T000000.000Z.bak");
    let mut db = Database::new();
    db.root_mut()
        .add_entry()
        .set_unprotected(fields::TITLE, "x");
    let mut bytes = Vec::new();
    db.save(&mut bytes, key(&s("someone else"))).unwrap();
    std::fs::write(&stranger, &bytes).unwrap();

    // A backup a sync kept before deletions.
    let kept = fsutil::keep_backup(&fx.paths.database, &fx.backups())
        .unwrap()
        .unwrap();
    // And one an automatic sync took.
    let auto = fsutil::auto_backup(&fx.paths.database, &fx.backups())
        .unwrap()
        .unwrap();
    let new_key = vault.new_recovery_key(&s("master"), &fx.backups()).unwrap();
    let mut copies = fsutil::list_backups(&fx.backups(), "vault.kdbx");
    copies.push(kept);
    copies.push(auto);
    copies.retain(|path| path != &stranger);
    copies.push(PathBuf::from(copy));
    assert!(copies.len() >= 5);
    for copy in copies {
        let bytes = std::fs::read(&copy).unwrap();
        assert!(Database::parse(&bytes, key(&old_key)).is_err(), "{copy:?}");
        // Put back, it is known to be under this key.
        let copy = parse_database(&bytes, &new_key).unwrap();
        assert_eq!(RecoveryTold::read(&copy, &new_key), vault.recovery_made());
    }
    assert_eq!(std::fs::read(&stranger).unwrap(), bytes);
}

/// Not left to be read with the old key; a conflict copy is the user's to
/// look at first.
#[cfg(unix)]
#[test]
fn a_copy_that_cant_be_rewritten_goes_unless_it_is_to_stay() {
    let fx = Fixture::new();
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("master")).unwrap();
    // The new file next to it would have too long a name.
    let copy = fx.backups().join("k".repeat(250));
    std::fs::create_dir_all(fx.backups()).unwrap();
    std::fs::copy(&fx.paths.database, &copy).unwrap();
    let before = std::fs::read(&copy).unwrap();
    vault.new_recovery_key(&s("master"), &fx.backups()).unwrap();
    assert!(!vault.reencrypt_one(&copy, true, &[&old_key]));
    assert_eq!(std::fs::read(&copy).unwrap(), before);
    assert!(vault.reencrypt_one(&copy, false, &[&old_key]));
    assert!(!copy.exists());
}

/// The vault's two files as they are now.
fn files(fx: &Fixture) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(&fx.paths.keys).unwrap(),
        std::fs::read(&fx.paths.database).unwrap(),
    )
}

/// The key slots with both secrets, as a change to `next` writes them first.
fn both(fx: &Fixture, next: &SecretString) -> Vec<u8> {
    let mut slots = KeySlots::load(&fx.paths.keys).unwrap().unwrap();
    let first = slots.open_passwords(&s("master")).unwrap().first;
    slots
        .set_passwords(&under_way(&first, next), &s("master"))
        .unwrap();
    slots.save(&fx.paths.keys).unwrap();
    std::fs::read(&fx.paths.keys).unwrap()
}

/// What a change from `first` to `next` puts in the slots first.
fn under_way(first: &SecretString, next: &SecretString) -> Secrets {
    Secrets {
        next: Some(Next {
            secret: duplicate(next),
            told: Some(RecoveryTold::default()),
        }),
        ..Secrets::one(first)
    }
}

#[test]
fn a_new_recovery_key_cut_short_leaves_a_vault_that_opens() {
    let fx = Fixture::new();
    let backups = fx.backups();
    let kept = KeptCopies {
        backup_dir: &backups,
        data_dir: None,
        synced_folder: false,
    };
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("master")).unwrap();
    let device = vault.enable_device_unlock().unwrap();
    vault.add_entry(&login("A", "x")).unwrap();
    vault.save(&backups).unwrap();
    let before = files(&fx);
    let new_key = vault.new_recovery_key(&s("master"), &backups).unwrap();
    let after = files(&fx);
    std::fs::write(&fx.paths.keys, &before.0).unwrap();
    let both = both(&fx, &new_key);
    let put = |(keys, database): (&[u8], &[u8])| {
        std::fs::write(&fx.paths.keys, keys).unwrap();
        std::fs::write(&fx.paths.database, database).unwrap();
    };

    // Before the database: the vault stays under its key, and device unlock
    // on.
    put((&both, &before.1));
    assert!(Vault::unlock_with_device(&fx.paths, &device.slot_id, &device.key).is_ok());
    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert_eq!(
        vault.settle_recovery_key(&s("master"), kept).unwrap(),
        Settled::Nothing
    );
    assert_eq!(
        vault.share_secret().expose_secret(),
        old_key.expose_secret()
    );
    assert_eq!(vault.device_slots(), std::slice::from_ref(&device.slot_id));
    // Another computer may be changing it in a folder both have, and the
    // database comes after the slots: the password opens it then too, a new
    // one as well.
    vault
        .change_master_password(&s("master"), &s("another"))
        .unwrap();
    assert!(Vault::unlock(&fx.paths, &s("another")).is_ok());
    std::fs::write(&fx.paths.database, &after.1).unwrap();
    let mut vault = Vault::unlock(&fx.paths, &s("another")).unwrap();
    assert_eq!(
        vault.settle_recovery_key(&s("another"), kept).unwrap(),
        Settled::Finished
    );
    // Otherwise the next key made takes the place of that one.
    put((&both, &before.1));
    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    vault.new_recovery_key(&s("master"), &backups).unwrap();
    let slots = KeySlots::load(&fx.paths.keys).unwrap().unwrap();
    assert!(!slots.two_passwords());
    assert!(Vault::unlock(&fx.paths, &s("master")).is_ok());
    // The recovery key opens it either way, and sets a password for it.
    for (database, key) in [(&before.1, &old_key), (&after.1, &new_key)] {
        put((&both, database));
        Vault::recover(&fx.paths, key, &s("next")).unwrap();
        let mut vault = Vault::unlock(&fx.paths, &s("next")).unwrap();
        // What is left of the change, for the new one.
        let changed = same(key, &new_key);
        assert_eq!(vault.recovery_unsettled(), changed);
        vault.settle_recovery_key(&s("next"), kept).unwrap();
        assert!(!vault.recovery_unsettled() && !vault.slots.two_passwords());
        assert_eq!(vault.device_slots().is_empty(), changed);
    }

    // After it: the change is finished, copies made under the old key too.
    put((&both, &after.1));
    let backup = backups.join("vault.kdbx.20990101T000000.000Z.bak");
    std::fs::write(&backup, &before.1).unwrap();
    assert!(matches!(
        Vault::unlock_with_device(&fx.paths, &device.slot_id, &device.key),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        Vault::unlock(&fx.paths, &s("wrong")),
        Err(Error::WrongPassphrase)
    ));
    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert_eq!(
        vault.settle_recovery_key(&s("master"), kept).unwrap(),
        Settled::Finished
    );
    assert_eq!(
        vault.settle_recovery_key(&s("master"), kept).unwrap(),
        Settled::Nothing
    );
    assert_eq!(
        vault.share_secret().expose_secret(),
        new_key.expose_secret()
    );
    assert_eq!(vault.device_slots(), Vec::<String>::new());
    let copy = std::fs::read(&backup).unwrap();
    assert!(Database::parse(&copy, key(&new_key)).is_ok());
    let vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert_eq!(vault.entries().len(), 1);
}

#[test]
fn a_new_recovery_key_stays_with_the_password_when_older_slots_come_in_between() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.save(&fx.backups()).unwrap();
    let before = files(&fx);
    vault.new_recovery_key(&s("master"), &fx.backups()).unwrap();
    // The folder's other computer put back the slots it had.
    std::fs::write(&fx.paths.keys, &before.0).unwrap();
    assert!(Vault::unlock(&fx.paths, &s("master")).is_err());
    let stays = Secrets::one(&vault.secret);
    vault.finish_slots(&stays, &s("master"), false);
    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert!(!vault.recovery_unsettled());
    // Both of those of its own change are no better.
    std::fs::write(&fx.paths.keys, &before.0).unwrap();
    both(&fx, &recovery::generate());
    vault.finish_slots(&stays, &s("master"), false);
    let vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert!(!vault.recovery_unsettled());
}

#[test]
fn a_new_recovery_key_leaves_a_master_password_changed_in_between() {
    let fx = Fixture::new();
    let (mut vault, old) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.save(&fx.backups()).unwrap();
    let opens = |password: &str| Vault::unlock(&fx.paths, &s(password)).is_ok();
    let theirs = |secrets: &Secrets| {
        let mut slots = KeySlots::load(&fx.paths.keys).unwrap().unwrap();
        slots.set_passwords(secrets, &s("next")).unwrap();
        slots.save(&fx.paths.keys).unwrap();
    };
    vault.new_recovery_key(&s("master"), &fx.backups()).unwrap();
    let new = vault.share_secret();
    let stays = Secrets::one(&new);
    // The folder's other computer had both when its user changed it.
    for changed in [true, false] {
        theirs(&under_way(&old, &new));
        vault.finish_slots(&stays, &s("master"), changed);
        assert!(opens("next") && !opens("master"));
    }
    // It had only one: right after the change that is the one before.
    theirs(&stays);
    vault.finish_slots(&stays, &s("master"), false);
    assert!(opens("next") && !opens("master"));
    // Or two, both of the change before.
    let older = under_way(&recovery::generate(), &old);
    for theirs_now in [Secrets::one(&old), older] {
        theirs(&theirs_now);
        assert!(!opens("next"));
        vault.finish_slots(&stays, &s("master"), true);
        assert!(opens("master"));
    }
}

#[test]
fn a_new_master_password_opens_a_vault_whose_new_slots_came_first() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.save(&fx.backups()).unwrap();
    let before = files(&fx);
    let mut here = Vault::unlock(&fx.paths, &s("master")).unwrap();
    let new_key = vault.new_recovery_key(&s("master"), &fx.backups()).unwrap();
    let after = files(&fx);
    // The slots of the finished change are here, the database isn't yet.
    std::fs::write(&fx.paths.database, &before.1).unwrap();
    here.refresh().unwrap();
    here.change_master_password(&s("master"), &s("next"))
        .unwrap();
    assert!(Vault::unlock(&fx.paths, &s("next")).is_ok());
    std::fs::write(&fx.paths.database, &after.1).unwrap();
    let mut vault = Vault::unlock(&fx.paths, &s("next")).unwrap();
    assert!(vault.is_under(&new_key));
    vault.save(&fx.backups()).unwrap();
    assert!(Vault::unlock(&fx.paths, &s("next")).is_ok());
    // Two that are both another computer's: this vault's goes first.
    let mut slots = KeySlots::load(&fx.paths.keys).unwrap().unwrap();
    let theirs = [recovery::generate(), recovery::generate()];
    slots
        .set_passwords(&under_way(&theirs[0], &theirs[1]), &s("next"))
        .unwrap();
    slots.save(&fx.paths.keys).unwrap();
    vault.refresh().unwrap();
    vault
        .change_master_password(&s("next"), &s("last"))
        .unwrap();
    assert!(Vault::unlock(&fx.paths, &s("last")).is_ok());
    let secrets = vault.slots.open_passwords(&s("last")).unwrap();
    let other = secrets.beside.unwrap();
    assert!(same(&secrets.first, &vault.secret) && same(&other.secret, &theirs[1]));
    // Which of the two is the newer isn't known.
    assert_eq!(other.told, None);
}

#[test]
fn a_recovery_key_change_that_meets_another_change_leaves_a_copy_that_opens() {
    let fx = Fixture::new();
    let backups = fx.backups();
    let kept = KeptCopies {
        backup_dir: &backups,
        data_dir: None,
        synced_folder: false,
    };
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.save(&backups).unwrap();
    let mut elsewhere = Vault::unlock(&fx.paths, &s("master")).unwrap();
    elsewhere.add_entry(&login("A", "x")).unwrap();
    let new_key = recovery::generate();
    let told = vault.next_recovery(&new_key, RecoveryMaking::default());
    let master = s("master");
    let theirs = vault.slots.open_passwords(&master).unwrap();
    let error = vault
        .rekey(&new_key, told, &master, theirs, kept, |_| {
            elsewhere.save(&backups)
        })
        .unwrap_err();
    let Error::Conflict(copy) = error else {
        panic!("{error}");
    };
    let bytes = std::fs::read(copy).unwrap();
    let copy = parse_database(&bytes, &old_key).unwrap();
    assert_eq!(RecoveryTold::read(&copy, &old_key), RecoveryTold::default());
    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert!(!vault.recovery_unsettled());
    assert_eq!(vault.entries().len(), 1);

    // With the slots of another change here, those stay as they were: its
    // database is what came in between.
    let theirs = recovery::generate();
    both(&fx, &theirs);
    vault.refresh().unwrap();
    let moved = serialize(&vault.db, &theirs).unwrap();
    let told = vault.next_recovery(&new_key, RecoveryMaking::default());
    let theirs = vault.slots.open_passwords(&master).unwrap();
    let ended = vault.rekey(&new_key, told, &master, theirs, kept, |_| {
        std::fs::write(&fx.paths.database, &moved).unwrap();
        Ok(())
    });
    assert!(matches!(ended, Err(Error::Conflict(_))));
    let vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert!(vault.recovery_unsettled());
}

/// A vault in a folder two computers have: this one makes a new recovery key,
/// while the other, offline, saves an entry `Late` under the old one.
struct SyncedFolder {
    fx: Fixture,
    old: SecretString,
    new: SecretString,
    /// The files before the change, and after it.
    before: (Vec<u8>, Vec<u8>),
    after: (Vec<u8>, Vec<u8>),
    /// The database as the other computer saved it.
    late: Vec<u8>,
}

impl SyncedFolder {
    fn new() -> Self {
        let fx = Fixture::new();
        let (mut vault, old) = Vault::create(&fx.paths, &s("master")).unwrap();
        vault.add_entry(&login("A", "x")).unwrap();
        vault.save(&fx.backups()).unwrap();
        let before = files(&fx);
        let mut other = Vault::unlock(&fx.paths, &s("master")).unwrap();
        other.add_entry(&login("Late", "y")).unwrap();
        other.save(&fx.dir.path().join("other")).unwrap();
        let late = files(&fx).1;
        std::fs::write(&fx.paths.database, &before.1).unwrap();
        let backups = fx.backups();
        let kept = Self::kept(&backups);
        let new = vault
            .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
            .unwrap();
        let after = files(&fx);
        Self {
            fx,
            old,
            new,
            before,
            after,
            late,
        }
    }

    fn kept(backup_dir: &Path) -> KeptCopies<'_> {
        KeptCopies {
            backup_dir,
            data_dir: None,
            synced_folder: true,
        }
    }

    fn put(&self, keys: &[u8], database: &[u8]) {
        std::fs::write(&self.fx.paths.keys, keys).unwrap();
        std::fs::write(&self.fx.paths.database, database).unwrap();
    }

    fn unlock(&self) -> Result<Vault> {
        Vault::unlock(&self.fx.paths, &s("master"))
    }

    /// Whether `secret` is what the database on disk is under.
    fn is_under(&self, secret: &SecretString) -> bool {
        parse_database(&files(&self.fx).1, secret).is_ok()
    }

    /// The secrets the master password opens, in their order.
    fn slots(&self) -> Vec<String> {
        let slots = KeySlots::load(&self.fx.paths.keys).unwrap().unwrap();
        let opened = slots.open_passwords(&s("master")).unwrap();
        opened.all().map(|s| s.expose_secret().into()).collect()
    }

    fn assert_slots(&self, secrets: &[&SecretString]) {
        let secrets: Vec<&str> = secrets.iter().map(|s| s.expose_secret()).collect();
        assert_eq!(self.slots(), secrets);
    }

    fn assert_copies_under(&self, secret: &SecretString) {
        let backups = fsutil::list_backups(&self.fx.backups(), "vault.kdbx");
        assert_ne!(backups.len(), 0);
        for backup in backups {
            let bytes = std::fs::read(&backup).unwrap();
            assert!(parse_database(&bytes, secret).is_ok(), "{backup:?}");
        }
    }

    /// The other computer's late save comes, next to the slots there are.
    fn late_save(&self) {
        std::fs::write(&self.fx.paths.database, &self.late).unwrap();
    }

    /// `vault` has the other computer's late save, writes nothing for it, and
    /// its next save puts it under `key`, by what was told of that.
    fn assert_goes_under(&self, vault: &mut Vault, key: &SecretString, told: &RecoveryTold) {
        assert_eq!(vault.entries().len(), 2);
        assert!(same(&vault.share_secret(), key));
        assert_eq!(&vault.recovery_made(), told);
        assert!(!vault.recovery_unsettled());
        let settled = vault.settle_recovery_key(&s("master"), Self::kept(&self.fx.backups()));
        assert_eq!(settled.unwrap(), Settled::Nothing);
        assert!(files(&self.fx).1 == self.late, "written at an unlock");
        // What another device gets with the key.
        let given = parse_database(&vault.saved_bytes().unwrap(), key).unwrap();
        assert_eq!(&RecoveryTold::read(&given, key), told);

        let slots = files(&self.fx).0;
        vault.save(&self.fx.backups()).unwrap();
        assert!(files(&self.fx).0 == slots, "the slots have both already");
        assert!(self.is_under(key) && !self.is_under(&self.old));
        self.assert_copies_under(key);
        assert_eq!(*vault.saved_bytes().unwrap(), files(&self.fx).1);
    }
}

#[test]
fn a_late_save_in_a_synced_folder_opens_with_the_password_and_goes_under_the_new_key() {
    let folder = SyncedFolder::new();
    // The new one first: an older version tries only that.
    folder.assert_slots(&[&folder.new, &folder.old]);
    let mut vault = folder.unlock().unwrap();
    let told = vault.recovery_made();
    assert!(told.replaces(&folder.old));
    assert_eq!(vault.recovery_told().replaced, "");

    // Open here, it goes on.
    folder.late_save();
    assert!(vault.refresh().unwrap());
    folder.assert_goes_under(&mut vault, &folder.new, &told);
    // So it does with the password on either computer.
    folder.put(&folder.after.0, &folder.late);
    let mut other = folder.unlock().unwrap();
    folder.assert_goes_under(&mut folder.unlock().unwrap(), &folder.new, &told);
    assert!(other.refresh().unwrap());
    assert_eq!(other.entries().len(), 2);
    // Time and again.
    folder.late_save();
    other.refresh().unwrap();
    folder.assert_goes_under(&mut other, &folder.new, &told);
}

#[test]
fn device_unlock_opens_a_late_save_unless_it_is_of_the_key_before() {
    let folder = SyncedFolder::new();
    let paths = &folder.fx.paths;
    let mut vault = folder.unlock().unwrap();
    let told = vault.recovery_made();
    let device = vault.enable_device_unlock().unwrap();
    let open = |device: &DeviceKey| Vault::unlock_with_device(paths, &device.slot_id, &device.key);
    assert!(open(&device).is_ok());
    folder.late_save();
    folder.assert_goes_under(&mut open(&device).unwrap(), &folder.new, &told);

    // Turned on where the vault was open under the key before, it would keep
    // it there: it is asked for the password then.
    folder.put(&folder.before.0, &folder.before.1);
    let mut other = folder.unlock().unwrap();
    std::fs::write(&paths.keys, &folder.after.0).unwrap();
    other.refresh().unwrap();
    let device = other.enable_device_unlock().unwrap();
    assert!(matches!(open(&device), Err(Error::NotFound(_))));
    folder.late_save();
    assert!(matches!(open(&device), Err(Error::NotFound(_))));

    // Slots of the key before, and the new database: only the password says
    // that the files don't go together.
    folder.put(&folder.before.0, &folder.before.1);
    let device = folder.unlock().unwrap().enable_device_unlock().unwrap();
    std::fs::write(&paths.database, &folder.after.1).unwrap();
    assert!(matches!(open(&device), Err(Error::NotFound(_))));
    assert!(matches!(folder.unlock(), Err(Error::KeysMismatch(_))));
}

#[test]
fn the_next_recovery_key_drops_the_older_of_two() {
    let folder = SyncedFolder::new();
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    let renew = |vault: &mut Vault| {
        vault
            .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
            .unwrap()
    };
    let next = renew(&mut folder.unlock().unwrap());
    folder.assert_slots(&[&next, &folder.new]);
    folder.assert_copies_under(&next);
    // One saved under the key before that opens with neither: the user is told
    // what to do.
    folder.late_save();
    assert!(matches!(folder.unlock(), Err(Error::KeysMismatch(_))));
    // After a late save it goes from the new one too, not from the one that is
    // under.
    let folder = SyncedFolder::new();
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    let renew = |vault: &mut Vault| {
        vault
            .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
            .unwrap()
    };
    folder.late_save();
    let last = renew(&mut folder.unlock().unwrap());
    folder.assert_slots(&[&last, &folder.new]);
    folder.assert_copies_under(&last);
    // In the app's own folder only the new one stays.
    let mut vault = folder.unlock().unwrap();
    assert!(vault.recovery_made().replaces(&folder.new));
    let own = vault.new_recovery_key(&s("master"), &backups).unwrap();
    folder.assert_slots(&[&own]);
    folder.assert_copies_under(&own);
}

/// The other computer was opened with the old key and a password of its own
/// meanwhile: a save under the new one would leave that password nothing.
#[test]
fn a_late_save_locks_the_vault_where_the_slots_dont_lead_to_its_key() {
    for slots_first in [true, false] {
        let folder = SyncedFolder::new();
        let paths = &folder.fx.paths;
        let mut vault = folder.unlock().unwrap();
        folder.late_save();
        Vault::recover(paths, &folder.old, &s("theirs")).unwrap();
        let theirs = files(&folder.fx).0;
        if slots_first {
            folder.put(&theirs, &folder.after.1);
            assert!(vault.refresh().unwrap());
            folder.late_save();
        } else {
            folder.put(&folder.after.0, &folder.late);
            assert!(vault.refresh().unwrap());
            folder.put(&theirs, &folder.late);
        }
        assert!(matches!(vault.refresh(), Err(Error::WrongPassphrase)));
        assert!(matches!(vault.refresh(), Err(Error::WrongPassphrase)));
        let vault = Vault::unlock(paths, &s("theirs")).unwrap();
        assert!(vault.is_under(&folder.old));
    }
}

/// Version 0.13.0 keeps both keys when it writes the slots, and leaves out
/// which came first. The master password still opens them.
#[test]
fn a_late_save_stays_open_where_the_slots_dont_say_which_key_is_newer() {
    let folder = SyncedFolder::new();
    let mut slots: serde_json::Value = serde_json::from_slice(&folder.after.0).unwrap();
    let mut left_out = 0;
    for slot in slots["slots"].as_array_mut().unwrap() {
        left_out += usize::from(slot.as_object_mut().unwrap().remove("before").is_some());
    }
    assert_eq!(left_out, 1);
    let slots = serde_json::to_vec(&slots).unwrap();

    // Open here when they come, it may be that they hold only the key before:
    // that is for the master password to say, once.
    let mut open = folder.unlock().unwrap();
    folder.put(&slots, &folder.late);
    assert!(matches!(open.refresh(), Err(Error::WrongPassphrase)));
    let mut vault = folder.unlock().unwrap();
    assert!(vault.is_under(&folder.new));
    assert!(!vault.refresh().unwrap() && !vault.refresh().unwrap());
    vault.save(&folder.fx.backups()).unwrap();
    assert!(folder.is_under(&folder.new));
    assert!(!vault.refresh().unwrap());
    assert!(folder.unlock().is_ok());
}

/// Whoever has the lost device has the key before, and maybe the folder: a
/// file under that key is taken only from a user who types it.
#[test]
fn after_a_loss_a_late_save_opens_only_with_the_key_before() {
    let folder = SyncedFolder::new();
    let paths = &folder.fx.paths;
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    let renew = |vault: &mut Vault| {
        vault
            .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
            .unwrap()
    };
    let lost = crate::p2p::Identity::generate().unwrap().public();
    let mut vault = folder.unlock().unwrap();
    vault.add_own_device(&lost, "Laptop").unwrap();
    vault.save(&backups).unwrap();
    let late = files(&folder.fx).1;
    let mut elsewhere = folder.unlock().unwrap();
    vault.mark_lost(&lost.to_string()).unwrap().unwrap();
    vault.save(&backups).unwrap();
    let key = renew(&mut vault);
    assert!(vault.recovery_made().cuts_off && !vault.recovery_told().cuts_off);
    folder.assert_slots(&[&key, &folder.new]);
    let slots = KeySlots::load(&paths.keys).unwrap().unwrap();
    assert!(!slots.two_passwords(), "sealed with the new one alone");
    folder.assert_copies_under(&key);
    let after = files(&folder.fx);

    // Neither with the password nor the new key, nor where it is open, nor
    // with a device's key, whichever secret that is of.
    let device = vault.enable_device_unlock().unwrap();
    elsewhere.reload_slots().unwrap();
    let older = elsewhere.enable_device_unlock().unwrap();
    assert!(Vault::unlock_with_device(paths, &device.slot_id, &device.key).is_ok());
    std::fs::write(&paths.database, &late).unwrap();
    for device in [device, older] {
        assert!(matches!(
            Vault::unlock_with_device(paths, &device.slot_id, &device.key),
            Err(Error::NotFound(_))
        ));
    }
    assert!(matches!(folder.unlock(), Err(Error::KeysMismatch(_))));
    assert!(matches!(vault.refresh(), Err(Error::WrongPassphrase)));
    assert!(matches!(
        Vault::recover(paths, &key, &s("master")),
        Err(Error::WrongPassphrase)
    ));
    // With the key before it does, and goes under the new one all the same.
    folder.put(&after.0, &late);
    let mut vault = Vault::recover(paths, &folder.new, &s("master")).unwrap();
    assert!(vault.is_under(&key) && vault.recovery_made().cuts_off);
    let given = parse_database(&vault.saved_bytes().unwrap(), &key).unwrap();
    assert!(RecoveryTold::read(&given, &key).cuts_off);
    // With the next save, not before: the file under the new key may still be
    // on its way.
    let settled = vault.settle_recovery_key(&s("master"), kept).unwrap();
    assert_eq!(settled, Settled::Nothing);
    assert!(files(&folder.fx).1 == late, "written at an unlock");
    vault.save(&backups).unwrap();
    assert!(folder.is_under(&key));
    folder.assert_copies_under(&key);
    // That was for this file alone.
    std::fs::write(&paths.database, &late).unwrap();
    assert!(matches!(vault.refresh(), Err(Error::WrongPassphrase)));
    assert!(matches!(folder.unlock(), Err(Error::KeysMismatch(_))));

    // The next change is made without that device as this one was: a late save
    // is another computer's again.
    folder.put(&after.0, &after.1);
    let next = renew(&mut folder.unlock().unwrap());
    folder.assert_slots(&[&next, &key]);
    std::fs::write(&paths.database, &after.1).unwrap();
    assert!(folder.unlock().unwrap().is_under(&next));
}

/// A change after a loss leaves the key before that one with the slot, and a
/// change begun next to it still opens the vault.
#[test]
fn a_change_cut_short_after_one_for_a_loss_opens_the_vault() {
    let folder = SyncedFolder::new();
    let lost = crate::p2p::Identity::generate().unwrap().public();
    let mut vault = folder.unlock().unwrap();
    vault.add_own_device(&lost, "Laptop").unwrap();
    vault.mark_lost(&lost.to_string()).unwrap().unwrap();
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    vault
        .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
        .unwrap();
    FAIL_WRITE.set(Some(true));
    let failed = vault.new_recovery_key_with(&s("master"), kept, RecoveryMaking::default());
    assert!(failed.is_err());
    assert!(folder.unlock().unwrap().recovery_unsettled());
}

/// A change made elsewhere got to the slots only so far: its key stays there,
/// which nobody has seen yet, whichever key is typed here.
#[test]
fn the_recovery_key_leaves_a_change_under_way() {
    for late in [false, true] {
        let folder = SyncedFolder::new();
        let paths = &folder.fx.paths;
        let backups = folder.fx.backups();
        let kept = SyncedFolder::kept(&backups);
        let mut elsewhere = folder.unlock().unwrap();
        FAIL_WRITE.set(Some(true));
        let failed = elsewhere.new_recovery_key_with(&s("master"), kept, RecoveryMaking::default());
        assert!(failed.is_err());
        let next = files(&folder.fx).1;
        let secrets = folder.slots();
        assert_eq!(secrets.len(), 3);

        let (database, typed) = if late {
            (&folder.late, &folder.old)
        } else {
            (&folder.after.1, &folder.new)
        };
        std::fs::write(&paths.database, database).unwrap();
        let vault = Vault::recover(paths, typed, &s("master")).unwrap();
        assert!(vault.is_under(&folder.new));
        assert_eq!(folder.slots(), secrets);
        std::fs::write(&paths.database, &next).unwrap();
        assert!(folder.unlock().unwrap().recovery_unsettled());
        // Nor does its own key end it: all three stay until its copies are done.
        let vault = Vault::recover(paths, &s(&secrets[2]), &s("master")).unwrap();
        assert!(vault.recovery_unsettled() && vault.is_under(&s(&secrets[2])));
        assert!(vault.recovery_under_way().is_some());
        assert_eq!(folder.slots(), secrets);
    }
}

/// Whoever types the key of a change that never got to the database has it, so
/// the vault goes on under that one, with the master password there was too.
#[test]
fn the_key_of_a_change_under_way_ends_it() {
    let folder = SyncedFolder::new();
    let paths = &folder.fx.paths;
    let backups = folder.fx.backups();
    let mut vault = folder.unlock().unwrap();
    assert!(vault.recovery_under_way().is_none(), "one that is done");
    FAIL_WRITE.set(Some(true));
    let kept = SyncedFolder::kept(&backups);
    let failed = vault.new_recovery_key_with(&s("master"), kept, RecoveryMaking::default());
    assert!(failed.is_err());
    let next = s(&folder.slots()[2]);
    std::fs::write(&paths.database, &folder.after.1).unwrap();
    let vault = Vault::recover(paths, &next, &s("master")).unwrap();
    assert!(vault.is_under(&next) && vault.recovery_under_way().is_none());
    folder.assert_slots(&[&next, &folder.new]);
    assert!(folder.unlock().unwrap().is_under(&next));
}

#[test]
fn the_recovery_key_opens_a_late_save_and_keeps_both() {
    let folder = SyncedFolder::new();
    let paths = &folder.fx.paths;
    let recover = |key: &SecretString, master: &str| Vault::recover(paths, key, &s(master));
    let told = folder.unlock().unwrap().recovery_made();
    let slots_of = |master: &str| {
        let slots = KeySlots::load(&paths.keys).unwrap().unwrap();
        let secrets = slots.open_passwords(&s(master)).unwrap();
        assert!(secrets.next.is_none());
        (secrets.first, secrets.beside)
    };

    // The new one, though the database came back under the old.
    folder.late_save();
    let vault = recover(&folder.new, "next").unwrap();
    assert!(vault.is_under(&folder.new) && !vault.is_under(&folder.old));
    let (first, beside) = slots_of("next");
    let beside = beside.unwrap();
    assert!(same(&first, &folder.new) && same(&beside.secret, &folder.old));
    assert_eq!(beside.told.as_ref(), Some(&told));
    let mut vault = Vault::unlock(paths, &s("next")).unwrap();
    folder.assert_goes_under(&mut vault, &folder.new, &told);
    // With the new password a late save opens still.
    folder.late_save();
    assert!(Vault::unlock(paths, &s("next")).is_ok());

    // The old one, with the password there was: the new one is known then.
    folder.put(&folder.after.0, &folder.late);
    let mut vault = recover(&folder.old, "master").unwrap();
    assert!(!vault.is_under(&folder.old), "not the one to keep");
    folder.assert_goes_under(&mut vault, &folder.new, &told);
    // It opens nothing that is under the new one.
    assert!(matches!(
        recover(&folder.old, "master"),
        Err(Error::WrongPassphrase)
    ));
    // With another password only the key typed is.
    folder.put(&folder.after.0, &folder.late);
    let vault = recover(&folder.old, "next").unwrap();
    assert!(vault.is_under(&folder.old));
    let (first, beside) = slots_of("next");
    assert!(same(&first, &folder.old) && beside.is_none());
}

/// The other computer's slots from before the change won, this one's database
/// did: the database says which key took the place of which.
#[test]
fn older_slots_with_the_new_database_never_lead_back_to_the_old_key() {
    let folder = SyncedFolder::new();
    let paths = &folder.fx.paths;
    let told = folder.unlock().unwrap().recovery_made();
    folder.put(&folder.before.0, &folder.after.1);
    let Err(Error::KeysMismatch(_)) = folder.unlock() else {
        panic!("the two don't go together");
    };
    assert!(matches!(
        Vault::recover(paths, &folder.old, &s("master")),
        Err(Error::WrongPassphrase)
    ));
    Vault::recover(paths, &folder.new, &s("master")).unwrap();
    folder.assert_slots(&[&folder.new, &folder.old]);
    folder.assert_copies_under(&folder.new);
    folder.late_save();
    folder.assert_goes_under(&mut folder.unlock().unwrap(), &folder.new, &told);

    // Nor where the master password is changed with the vault open.
    folder.put(&folder.after.0, &folder.after.1);
    let mut vault = folder.unlock().unwrap();
    std::fs::write(&paths.keys, &folder.before.0).unwrap();
    vault.refresh().unwrap();
    vault
        .change_master_password(&s("master"), &s("next"))
        .unwrap();
    assert!(Vault::unlock(paths, &s("next")).is_ok());
    folder.late_save();
    let mut vault = Vault::unlock(paths, &s("next")).unwrap();
    folder.assert_goes_under(&mut vault, &folder.new, &told);

    // With another password only the key typed is left.
    folder.put(&folder.before.0, &folder.after.1);
    Vault::recover(paths, &folder.new, &s("next")).unwrap();
    let slots = KeySlots::load(&paths.keys).unwrap().unwrap();
    assert!(!slots.two_passwords());
}

#[test]
fn slots_an_older_version_wrote_back_lead_to_the_new_key_all_the_same() {
    let folder = SyncedFolder::new();
    let told = folder.unlock().unwrap().recovery_made();
    let slots = KeySlots::load(&folder.fx.paths.keys).unwrap().unwrap();
    slots::tests::by_an_older_version(&slots)
        .save(&folder.fx.paths.keys)
        .unwrap();
    folder.assert_slots(&[&folder.new, &folder.old]);
    folder.late_save();
    let mut vault = folder.unlock().unwrap();
    folder.assert_goes_under(&mut vault, &folder.new, &told);
}

/// Without a word of which of two keys is the newer, the database stays under
/// the one it is under, and so do its copies.
#[test]
fn of_two_keys_not_known_to_follow_each_other_none_is_taken_for_the_newer() {
    let folder = SyncedFolder::new();
    let paths = &folder.fx.paths;
    // A version without the note made the new one.
    let db = parse_database(&folder.before.1, &folder.old).unwrap();
    let database = serialize(&db, &folder.new).unwrap();
    folder.put(&folder.before.0, &database);
    Vault::recover(paths, &folder.new, &s("master")).unwrap();
    folder.assert_slots(&[&folder.new, &folder.old]);
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    for (database, key) in [(&folder.late, &folder.old), (&database, &folder.new)] {
        std::fs::write(&paths.database, database).unwrap();
        let mut vault = folder.unlock().unwrap();
        assert!(same(&vault.share_secret(), key));
        assert_eq!(
            vault.settle_recovery_key(&s("master"), kept).unwrap(),
            Settled::Nothing
        );
        vault.save(&backups).unwrap();
        assert!(folder.is_under(key));
        // The master password can be changed all the same, and the one the
        // database is under goes first.
        vault
            .change_master_password(&s("master"), &s("master"))
            .unwrap();
        assert_eq!(folder.slots()[0], key.expose_secret());
        assert_eq!(folder.slots().len(), 2);
    }
}

/// Only the slots of a change made elsewhere are here yet: an unlock writes
/// nothing over the database that is still on its way.
#[test]
fn an_unlock_before_the_new_database_comes_writes_nothing() {
    let folder = SyncedFolder::new();
    folder.put(&folder.after.0, &folder.before.1);
    let mut vault = folder.unlock().unwrap();
    let backups = folder.fx.dir.path().join("theirs");
    vault
        .settle_recovery_key(&s("master"), SyncedFolder::kept(&backups))
        .unwrap();
    let now = files(&folder.fx);
    assert!(now.0 == folder.after.0 && now.1 == folder.before.1);
    // It comes, and the vault goes on with it.
    std::fs::write(&folder.fx.paths.database, &folder.after.1).unwrap();
    assert!(vault.refresh().unwrap());
    vault.save(&backups).unwrap();
    assert!(folder.is_under(&folder.new));
}

#[test]
fn what_a_lost_device_never_got_is_still_told_of_after_a_late_save() {
    let folder = SyncedFolder::new();
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    let mut vault = folder.unlock().unwrap();
    let lost = crate::p2p::Identity::generate().unwrap().public();
    vault.add_own_device(&lost, "Laptop").unwrap();
    vault.mark_lost(&lost.to_string()).unwrap().unwrap();
    // The second of two after the loss: the first cuts the one before off.
    let mut late = Vec::new();
    for _ in 0..2 {
        late = files(&folder.fx).1;
        vault
            .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
            .unwrap();
    }
    let told = vault.recovery_told();
    assert!(told.after.contains(&lost.to_string()));
    std::fs::write(&folder.fx.paths.database, late).unwrap();
    assert_eq!(folder.unlock().unwrap().recovery_told(), told);
}

/// Copies a change can't rewrite go, but only once the change is made.
#[test]
fn a_change_that_cant_be_written_leaves_the_backups() {
    let folder = SyncedFolder::new();
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    folder.late_save();
    let mut vault = folder.unlock().unwrap();
    let copies = || -> BTreeSet<Vec<u8>> {
        let copies = fsutil::list_backups(&backups, "vault.kdbx");
        copies.iter().map(|c| std::fs::read(c).unwrap()).collect()
    };
    let before = copies();
    assert_ne!(before.len(), 0);
    FAIL_WRITE.set(Some(false));
    let result = vault.new_recovery_key_with(&s("master"), kept, RecoveryMaking::default());
    assert!(result.is_err());
    // The one the change took itself is there too.
    assert!(copies().is_superset(&before));
    folder.assert_slots(&[&folder.new, &folder.old]);
    assert!(folder.is_under(&folder.old));
    let mut vault = folder.unlock().unwrap();
    assert_eq!(vault.entries().len(), 2);
    vault.save(&backups).unwrap();
    assert!(folder.is_under(&folder.new));
}

#[test]
fn a_change_cut_short_takes_its_copies_along_whatever_comes_next() {
    let fx = Fixture::new();
    let backups = fx.backups();
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.save(&backups).unwrap();
    let before = files(&fx);
    let new_key = vault.new_recovery_key(&s("master"), &backups).unwrap();
    let after = files(&fx);
    std::fs::write(&fx.paths.keys, &before.0).unwrap();
    let both = both(&fx, &new_key);
    // Another vault with the same file name, and the same secret even.
    let stranger = backups.join("vault.kdbx.20000101T000000.000Z.bak");
    let theirs = serialize(&Database::with_config(new_config()), &old_key).unwrap();
    std::fs::write(&stranger, &theirs).unwrap();
    let copy = backups.join("vault.kdbx.20990101T000000.000Z.bak");
    let cut_short = || {
        std::fs::write(&fx.paths.keys, &both).unwrap();
        std::fs::write(&fx.paths.database, &after.1).unwrap();
        std::fs::write(&copy, &before.1).unwrap();
    };
    let is_under = |secret: &SecretString| {
        assert_eq!(std::fs::read(&stranger).unwrap(), theirs);
        parse_database(&std::fs::read(&copy).unwrap(), secret).is_ok()
    };

    // Another new key, before anything settled.
    cut_short();
    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    let next = vault.new_recovery_key(&s("master"), &backups).unwrap();
    assert!(is_under(&next));
    // The recovery key, with the master password forgotten: the unlock that
    // follows finishes the change.
    cut_short();
    let mut vault = Vault::recover(&fx.paths, &new_key, &s("next")).unwrap();
    assert!(vault.recovery_unsettled() && is_under(&old_key));
    let kept = KeptCopies {
        backup_dir: &backups,
        data_dir: None,
        synced_folder: false,
    };
    assert_eq!(
        vault.settle_recovery_key(&s("next"), kept).unwrap(),
        Settled::Finished
    );
    assert!(is_under(&new_key));
    let slots = KeySlots::load(&fx.paths.keys).unwrap().unwrap();
    assert!(!slots.two_passwords());
}

#[test]
fn a_new_recovery_key_takes_along_the_copies_of_every_key_it_knows() {
    let folder = SyncedFolder::new();
    let backups = folder.fx.backups();
    let kept = SyncedFolder::kept(&backups);
    let copy = backups.join("vault.kdbx.20990101T000000.000Z.bak");
    let renew = |vault: &mut Vault| {
        let next = vault
            .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
            .unwrap();
        assert!(parse_database(&std::fs::read(&copy).unwrap(), &next).is_ok());
    };
    // An older database file undid a change that had got to its copies: only
    // the slots have that key.
    folder.put(&folder.before.0, &folder.before.1);
    both(&folder.fx, &folder.new);
    std::fs::write(&copy, &folder.after.1).unwrap();
    let mut vault = folder.unlock().unwrap();
    assert!(vault.is_under(&folder.old));
    renew(&mut vault);
    // The slots came back with the new key alone: only this vault has the one
    // before.
    folder.put(&folder.after.0, &folder.after.1);
    let mut vault = folder.unlock().unwrap();
    let mut slots = KeySlots::load(&folder.fx.paths.keys).unwrap().unwrap();
    slots.set_password(&folder.new, &s("master")).unwrap();
    slots.save(&folder.fx.paths.keys).unwrap();
    std::fs::write(&copy, &folder.before.1).unwrap();
    renew(&mut vault);
}

/// The key before is then the one that got to the database, not the one that
/// change began with.
#[test]
fn a_change_after_one_cut_short_goes_from_the_key_the_database_is_under() {
    let folder = SyncedFolder::new();
    let backups = folder.fx.backups();
    folder.put(&folder.before.0, &folder.before.1);
    both(&folder.fx, &folder.new);
    std::fs::write(&folder.fx.paths.database, &folder.after.1).unwrap();
    let mut vault = folder.unlock().unwrap();
    assert!(vault.recovery_unsettled());
    let kept = SyncedFolder::kept(&backups);
    let next = vault
        .new_recovery_key_with(&s("master"), kept, RecoveryMaking::default())
        .unwrap();
    folder.assert_slots(&[&next, &folder.new]);
    assert!(vault.recovery_made().replaces(&folder.new));
}

#[test]
fn a_write_the_drive_reports_as_failed_leaves_a_vault_that_opens() {
    let fx = Fixture::new();
    let backups = fx.backups();
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.add_entry(&login("A", "x")).unwrap();
    vault.save(&backups).unwrap();
    FAIL_WRITE.set(Some(true));
    assert!(vault.new_recovery_key(&s("master"), &backups).is_err());
    // The file is under a key nobody saw: the password opens it all the same.
    assert!(matches!(vault.refresh(), Err(Error::WrongPassphrase)));
    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    assert_ne!(
        vault.share_secret().expose_secret(),
        old_key.expose_secret()
    );
    assert_eq!(vault.entries().len(), 1);
    let kept = KeptCopies {
        backup_dir: &backups,
        data_dir: None,
        synced_folder: false,
    };
    assert_eq!(
        vault.settle_recovery_key(&s("master"), kept).unwrap(),
        Settled::Finished
    );
}

#[test]
fn a_change_of_the_recovery_key_that_isnt_saved_changes_nothing() {
    let fx = Fixture::new();
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.add_entry(&login("A", "x")).unwrap();
    vault.save(&fx.backups()).unwrap();
    // No backup can be taken: a file has the folder's name.
    let file = fx.dir.path().join("a file");
    std::fs::write(&file, "x").unwrap();
    assert!(vault.new_recovery_key(&s("master"), &file).is_err());
    assert_eq!(vault.recovery_told(), RecoveryTold::default());
    assert_eq!(
        vault.share_secret().expose_secret(),
        old_key.expose_secret()
    );
    let slots = KeySlots::load(&fx.paths.keys).unwrap().unwrap();
    assert!(!slots.two_passwords());
    vault.save(&fx.backups()).unwrap();
    assert!(Vault::unlock(&fx.paths, &s("master")).is_ok());
}

#[test]
fn a_recovery_key_made_on_another_device_is_taken_with_the_password_here() {
    let (there, here) = (Fixture::new(), Fixture::new());
    let (mut maker, _) = Vault::create(&there.paths, &s("theirs")).unwrap();
    maker.add_entry(&login("A", "x")).unwrap();
    maker.save(&there.backups()).unwrap();
    let file = maker.saved_bytes().unwrap();
    let mut vault = Vault::join(&here.paths, &file, &maker.share_secret(), &s("mine")).unwrap();
    vault.save(&here.backups()).unwrap();
    let new_key = maker
        .new_recovery_key(&s("theirs"), &there.backups())
        .unwrap();
    let told = maker.recovery_told();
    let backups = here.backups();
    let kept = KeptCopies {
        backup_dir: &backups,
        data_dir: None,
        synced_folder: false,
    };
    let mut take = |key: &SecretString, master| vault.take_recovery_key(&told, key, &master, kept);
    assert!(matches!(
        take(&new_key, s("theirs")),
        Err(Error::WrongPassphrase)
    ));
    assert!(take(&s("a password"), s("mine")).is_err());
    assert!(take(&new_key, s("mine")).unwrap());
    assert!(!take(&new_key, s("mine")).unwrap(), "once");
    assert_eq!(vault.recovery_told(), told);
    let vault = Vault::recover(&here.paths, &new_key, &s("next")).unwrap();
    assert_eq!(vault.entries().len(), 1);
    let backup = fsutil::list_backups(&backups, "vault.kdbx");
    let bytes = std::fs::read(&backup[0]).unwrap();
    assert!(Database::parse(&bytes, key(&new_key)).is_ok());
}

#[test]
fn a_database_asking_for_too_much_memory_is_refused_before_deriving() {
    let fx = Fixture::new();
    let (vault, recovery) = Vault::create(&fx.paths, &s("master")).unwrap();
    drop(vault);
    let mut bytes = std::fs::read(&fx.paths.database).unwrap();
    // The Argon2 memory, in bytes, in the header's KDF parameters.
    let at = bytes
        .windows(6)
        .position(|w| w == [0x05, 1, 0, 0, 0, b'M'])
        .unwrap();
    bytes[at + 10..at + 18].copy_from_slice(&(4u64 << 40).to_le_bytes());
    std::fs::write(&fx.paths.database, &bytes).unwrap();
    assert!(matches!(
        Vault::unlock(&fx.paths, &s("master")),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        Vault::recover(&fx.paths, &recovery, &s("master")),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn master_password_and_recovery_key_can_be_replaced() {
    let fx = Fixture::new();
    let (mut vault, old_key) = Vault::create(&fx.paths, &s("one")).unwrap();
    vault.add_entry(&login("A", "x")).unwrap();
    vault.save(&fx.backups()).unwrap();

    assert!(matches!(
        vault.change_master_password(&s("wrong"), &s("two")),
        Err(Error::WrongPassphrase)
    ));
    vault.change_master_password(&s("one"), &s("two")).unwrap();

    vault.enable_device_unlock().unwrap();
    vault.enable_device_unlock().unwrap();
    let new_key = vault.new_recovery_key(&s("two"), &fx.backups()).unwrap();
    assert_ne!(new_key.expose_secret(), old_key.expose_secret());
    assert_eq!(vault.device_slots(), Vec::<String>::new());
    drop(vault);

    let vault = Vault::unlock(&fx.paths, &s("two")).unwrap();
    assert_eq!(vault.entries().len(), 1);
    let bytes = std::fs::read(&fx.paths.database).unwrap();
    assert!(Database::parse(&bytes, key(&new_key)).is_ok());
    assert!(Database::parse(&bytes, key(&old_key)).is_err());
}

#[test]
fn device_unlock_works_per_computer() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    let laptop = vault.enable_device_unlock().unwrap();
    let desktop = vault.enable_device_unlock().unwrap();
    let id = vault.vault_id().to_owned();
    drop(vault);

    let files = probe(&fx.paths).unwrap();
    assert!(files.has_device_unlock);
    assert_eq!(
        files.device_slots,
        [laptop.slot_id.clone(), desktop.slot_id.clone()]
    );
    assert_eq!(files.vault_id.as_deref(), Some(id.as_str()));
    assert!(Vault::unlock_with_device(&fx.paths, &laptop.slot_id, &laptop.key).is_ok());
    assert!(Vault::unlock_with_device(&fx.paths, &desktop.slot_id, &desktop.key).is_ok());
    assert!(matches!(
        Vault::unlock_with_device(&fx.paths, &laptop.slot_id, &[0; 32]),
        Err(Error::WrongPassphrase)
    ));

    let mut vault = Vault::unlock(&fx.paths, &s("master")).unwrap();
    vault.disable_device_unlock(&laptop.slot_id).unwrap();
    assert!(Vault::unlock_with_device(&fx.paths, &laptop.slot_id, &laptop.key).is_err());
    assert!(Vault::unlock_with_device(&fx.paths, &desktop.slot_id, &desktop.key).is_ok());
}

#[test]
fn folders_of_keepass_files_show_as_groups() {
    let fx = Fixture::new();
    let mut db = Database::new();
    let mut root = db.root_mut();
    let mut work = root.add_group();
    work.name = "Work".into();
    let mut servers = work.add_group();
    servers.name = "Servers".into();
    servers.add_entry().set_unprotected(fields::TITLE, "db1");
    let mut bytes = Vec::new();
    db.save(&mut bytes, key(&s("pw"))).unwrap();
    std::fs::write(&fx.paths.database, bytes).unwrap();

    let vault = Vault::recover(&fx.paths, &s("pw"), &s("master")).unwrap();
    assert_eq!(vault.entries()[0].group.as_deref(), Some("Work/Servers"));
}

#[test]
fn wrong_master_passwords_in_a_row_make_the_next_attempt_wait() {
    let fx = Fixture::new();
    let (vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    for _ in 0..3 {
        assert!(matches!(
            Vault::unlock(&fx.paths, &s("guess")),
            Err(Error::WrongPassphrase)
        ));
    }
    // Right or wrong, nothing is tried until the wait is over, whichever
    // check asks.
    for attempt in [
        Vault::unlock(&fx.paths, &s("master")).map(drop),
        Vault::unlock(&fx.paths, &s("guess")).map(drop),
        vault.verify_master_password(&s("master")),
        Vault::recover(&fx.paths, &s("not the key"), &s("new")).map(drop),
    ] {
        assert!(
            matches!(attempt, Err(Error::TooManyAttempts { .. })),
            "{attempt:?}"
        );
    }
}

/// A KDBX 3 header with `fields` (id, value), then `payload`.
fn kdbx3(fields: &[(u8, &[u8])], payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 1, 0, 3, 0];
    for (id, value) in fields {
        bytes.push(*id);
        bytes.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
        bytes.extend(*value);
    }
    bytes.extend([0, 4, 0, 0x0D, 0x0A, 0x0D, 0x0A]);
    bytes.extend(payload);
    bytes
}

/// A whole KDBX 3 file (AES, one AES-KDF round) that no key this test
/// uses opens. KDBX 3 has no check of the key before the contents.
fn kdbx3_file() -> Vec<u8> {
    const AES: [u8; 16] = [
        0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A,
        0xFF,
    ];
    kdbx3(
        &[
            (2, &AES),
            (3, &0u32.to_le_bytes()),
            (4, &[1; 32]),
            (5, &[2; 32]),
            (6, &1u64.to_le_bytes()),
            (7, &[3; 16]),
            (8, &[4; 32]),
            (9, &[5; 32]),
            (10, &2u32.to_le_bytes()),
        ],
        &[0x55; 64],
    )
}

#[test]
fn a_shared_vault_says_what_it_holds() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.add_entry(&login("GitHub", "hunter2")).unwrap();
    vault.add_entry(&login("Mail", "p1")).unwrap();
    vault
        .add_entry(&EntryInput {
            title: "prod".into(),
            password: Some(s("sesame")),
            kind: EntryKind::Host,
            host: Some("prod".into()),
            ..EntryInput::default()
        })
        .unwrap();
    vault.save(&fx.backups()).unwrap();
    let file = vault.saved_bytes().unwrap().to_vec();
    let secret = vault.share_secret();
    assert_eq!(
        describe_shared(&file, &secret).unwrap(),
        SharedContents {
            logins: 2,
            servers: 1,
            devices: Vec::new(),
            own_key: None,
            recovery: RecoveryTold::default(),
        }
    );
    assert!(describe_shared(&file, &s("another secret")).is_err());
}

#[test]
fn the_wrong_key_for_a_kdbx3_file_is_a_wrong_password() {
    assert!(matches!(
        check_shared(&kdbx3_file(), &s("anything")),
        Err(Error::WrongPassphrase)
    ));
    // A vault replaced by such a file locks rather than reading it again
    // and again.
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    std::fs::write(&fx.paths.database, kdbx3_file()).unwrap();
    assert!(matches!(vault.refresh(), Err(Error::WrongPassphrase)));
}

#[test]
fn a_damaged_header_is_refused_without_stopping_the_app() {
    let fx = Fixture::new();
    Vault::create(&fx.paths, &s("master")).unwrap();
    let saved = std::fs::read(&fx.paths.database).unwrap();
    let dictionary = |kind: u8| {
        // Version 1.0, one number named `x` with no bytes, the end.
        let dict = [0x00, 0x01, kind, 1, 0, 0, 0, b'x', 0, 0, 0, 0, 0x00];
        let mut field = u32::try_from(dict.len()).unwrap().to_le_bytes().to_vec();
        field.extend(dict);
        field
    };
    for field in [
        [vec![3], vec![0, 0, 0, 0]].concat(),
        [vec![12], dictionary(0x0C)].concat(),
        [vec![11], dictionary(0x0D)].concat(),
    ] {
        let mut bytes = saved.clone();
        bytes.splice(12..12, field);
        std::fs::write(&fx.paths.database, bytes).unwrap();
        assert!(matches!(
            Vault::unlock(&fx.paths, &s("master")),
            Err(Error::Parse(_))
        ));
    }
    let short = kdbx3(&[(3, &[])], &[]);
    assert!(matches!(
        check_shared(&short, &s("anything")),
        Err(Error::Parse(_))
    ));
}

#[test]
fn a_keepass_1_file_is_refused_before_its_key_is_derived() {
    let mut kdb = vec![0x03, 0xD9, 0xA2, 0x9A, 0x65, 0xFB, 0x4B, 0xB5];
    kdb.extend(2u32.to_le_bytes());
    kdb.extend(0x0003_0002u32.to_le_bytes());
    kdb.extend([7; 32]);
    kdb.extend([0; 40]);
    kdb.extend([9; 32]);
    // About a minute of key derivation.
    kdb.extend(u32::MAX.to_le_bytes());
    kdb.extend([0; 16]);
    assert!(matches!(
        check_shared(&kdb, &s("anything")),
        Err(Error::Unsupported(_))
    ));
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    std::fs::write(&fx.paths.database, &kdb).unwrap();
    assert!(matches!(vault.refresh(), Err(Error::Unsupported(_))));
}

#[test]
fn a_database_that_does_not_open_is_not_decrypted_again_until_it_changes() {
    let fx = Fixture::new();
    let (mut vault, _) = Vault::create(&fx.paths, &s("master")).unwrap();
    vault.add_entry(&login("GitHub", "hunter2")).unwrap();
    vault.save(&fx.backups()).unwrap();
    let saved = std::fs::read(&fx.paths.database).unwrap();
    // The header, and with it the check of the key, intact and the contents
    // cut short: a sync client's half-written file.
    std::fs::write(&fx.paths.database, &saved[..saved.len() - 40]).unwrap();
    let Err(Error::Parse(first)) = vault.refresh() else {
        panic!("a cut file opened");
    };
    let Err(Error::Parse(again)) = vault.refresh() else {
        panic!("a cut file opened");
    };
    assert_ne!(first, again);
    assert!(again.contains("once it changes"), "{again}");
    // Once the file is whole again, it is read.
    std::fs::write(&fx.paths.database, &saved).unwrap();
    assert!(!vault.refresh().unwrap());
    assert_eq!(vault.entries()[0].title, "GitHub");
}

#[test]
fn a_damaged_key_slots_file_still_lets_the_recovery_key_in() {
    let too_large = vec![b' '; 70 * 1024];
    let damaged: [&[u8]; 4] = [
        b"{ not json",
        br#"{"format":"something else","version":1,"vaultId":"x","slots":[]}"#,
        br#"{"format":"sshkm-vault-keys","version":0,"vaultId":"x","slots":[]}"#,
        &too_large,
    ];
    for keys in damaged {
        let fx = Fixture::new();
        let (vault, recovery) = Vault::create(&fx.paths, &s("master")).unwrap();
        drop(vault);
        std::fs::write(&fx.paths.keys, keys).unwrap();

        // The lock screen offers the recovery key rather than failing.
        let files = probe(&fx.paths).unwrap();
        assert!(files.exists && !files.has_master_password && files.vault_id.is_none());
        let vault = Vault::recover(&fx.paths, &recovery, &s("new master")).unwrap();
        drop(vault);
        assert!(probe(&fx.paths).unwrap().has_master_password);
        assert!(Vault::unlock(&fx.paths, &s("new master")).is_ok());

        // The damaged file is kept next to the new one.
        let aside: Vec<_> = std::fs::read_dir(fx.dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("vault.keys.damaged-")
            })
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::read(&aside[0]).unwrap(), keys);
    }
}

#[test]
fn a_key_slots_file_from_a_newer_version_is_left_alone() {
    let fx = Fixture::new();
    let (vault, recovery) = Vault::create(&fx.paths, &s("master")).unwrap();
    drop(vault);
    // A later format may change anything but its format and version.
    let newer =
        br#"{"format":"sshkm-vault-keys","version":2,"vaultId":"x","slots":[{"type":"new"}]}"#;
    std::fs::write(&fx.paths.keys, newer).unwrap();

    // No recovery is offered over it, and none happens.
    let Err(Error::Unsupported(why)) = probe(&fx.paths) else {
        panic!("a newer key slots file looked damaged or fine");
    };
    assert!(why.contains("newer version"), "{why}");
    assert!(matches!(
        Vault::recover(&fx.paths, &recovery, &s("new master")),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        Vault::unlock(&fx.paths, &s("master")),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(std::fs::read(&fx.paths.keys).unwrap(), newer);
    assert_eq!(std::fs::read_dir(fx.dir.path()).unwrap().count(), 2);
}

#[test]
fn recovery_over_a_damaged_key_slots_file_keeps_one_written_meanwhile() {
    let fx = Fixture::new();
    let (vault, recovery) = Vault::create(&fx.paths, &s("master")).unwrap();
    drop(vault);
    let good = std::fs::read(&fx.paths.keys).unwrap();
    std::fs::write(&fx.paths.keys, b"{ not json").unwrap();
    // Another computer writes a good file between the read and the write:
    // the write goes through the same check as any other and doesn't
    // replace it.
    let mut slots = KeySlots::new();
    slots.set_password(&recovery, &s("elsewhere")).unwrap();
    let aside = KeySlots::set_aside(&fx.paths.keys).unwrap();
    std::fs::write(&fx.paths.keys, &good).unwrap();
    let mut vault = Vault {
        paths: fx.paths.clone(),
        db: Database::new(),
        secret: duplicate(&recovery),
        slots: KeySlots::new(),
        slots_came: false,
        disk_hash: [0; 32],
        unreadable: None,
        keys_hash: None,
        beside: None,
        late: false,
        unfinished: false,
    };
    assert!(matches!(vault.write_slots(slots), Err(Error::Conflict(_))));
    assert_eq!(std::fs::read(&fx.paths.keys).unwrap(), good);
    assert!(aside.exists());
}

fn host_summary(id: &str, title: &str, host: &str, created: Option<&str>) -> EntrySummary {
    EntrySummary {
        id: id.into(),
        title: title.into(),
        username: String::new(),
        url: String::new(),
        kind: EntryKind::Host,
        host: Some(host.into()),
        key_fingerprint: None,
        has_password: true,
        has_otp: false,
        group: None,
        in_trash: false,
        created: created.map(str::to_owned),
        modified: None,
    }
}

#[test]
fn an_entry_made_later_never_takes_an_alias_over() {
    // As `Vault::entries` lists them: by title.
    let entries = [
        host_summary("received", "Prod DB", "prod", Some("2026-11-13T10:00:00Z")),
        host_summary("mine", "Work prod", "prod", Some("2026-02-01T08:00:00Z")),
    ];
    assert_eq!(host_entry(&entries, "prod").unwrap().id, "mine");
    // One from a file without times counts as older.
    let entries = [
        host_summary("dated", "A", "prod", Some("2020-01-01T00:00:00Z")),
        host_summary("undated", "B", "prod", None),
    ];
    assert_eq!(host_entry(&entries, "prod").unwrap().id, "undated");
    // Nor does the recycle bin, another kind or another alias count.
    let mut trashed = host_summary("trashed", "A", "prod", None);
    trashed.in_trash = true;
    let mut login = host_summary("login", "B", "prod", None);
    login.kind = EntryKind::Login;
    let entries = [
        trashed,
        login,
        host_summary("other", "C", "staging", None),
        host_summary("live", "D", "prod", Some("2026-01-01T00:00:00Z")),
    ];
    assert_eq!(host_entry(&entries, "prod").unwrap().id, "live");
    assert!(host_entry(&entries, "db").is_none());
}

#[test]
fn opening_takes_what_the_header_asks_for_and_the_files_size() {
    let dir = TempDir::new().unwrap();
    let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
    assert_eq!(opening_memory(&paths).unwrap(), 0);

    Vault::create(&paths, &SecretString::from("master")).unwrap();
    let size = std::fs::metadata(&paths.database).unwrap().len();
    // What `new_config` asks for in the tests.
    assert_eq!(opening_memory(&paths).unwrap(), 1024 * 1024 + 4 * size);

    std::fs::write(&paths.database, "not a database").unwrap();
    assert_eq!(opening_memory(&paths).unwrap(), 4 * 14);
}
