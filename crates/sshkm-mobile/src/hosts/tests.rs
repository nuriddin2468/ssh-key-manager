use std::fs;
use std::path::Path;
use std::sync::Arc;

use sshkm_core::ErrorCode;
use sshkm_core::config::SshConfig;
use sshkm_core::known_hosts::KnownHosts;
use tempfile::TempDir;

use super::*;

const ED25519: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILNpUlCmc71TvkrCE07soVdo7+tyEZwe3P1W0f4j58mS";
const ECDSA: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG5UkNGj+AKNaf1uJGD3gkKZtbiE8z351Z/68UZ5AivZAs/Ljeyfbcx6ahrRs8lqSAR0hKErjdCcorQ7pg34Vto=";

const CONFIG_A: &str = "Host web\n    HostName web.example.com\n    User deploy\n";
const CONFIG_B: &str = "Host db\n    HostName db.example.com\n";

fn store(dir: &Path) -> Arc<HostStore> {
    HostStore::new(dir.join("hosts").to_string_lossy().into_owned())
}

/// The code of the error `result` holds.
fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> ErrorCode {
    let CoreError::Failed { code, .. } = result.unwrap_err();
    code
}

/// A sync's write of both files, against what the store has now.
fn write_both(store: &HostStore, config: &str, known: &str) -> HostsWrite {
    let now = store.read().unwrap();
    HostsWrite {
        config: Some(config.into()),
        config_revision: now.config_revision(),
        known_hosts: Some(known.into()),
        known_revision: now.known_revision(),
        keep_config_backup: false,
        keep_known_backup: false,
        auto: false,
    }
}

/// The generation folders in the store, sorted.
fn generations(dir: &Path) -> Vec<u64> {
    let mut found: Vec<u64> = fs::read_dir(dir.join("hosts"))
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok())
        .collect();
    found.sort_unstable();
    found
}

/// A `known_hosts` line as the SSH client hands it over after a yes.
fn trusted_line(host: &str, port: u16, key_type: &str, key: &str) -> String {
    let mut known = KnownHosts::default();
    assert!(known.add_key(host, port, key_type, key).unwrap());
    known.to_string().trim_end().to_owned()
}

#[test]
fn reads_empty_and_writes_nothing_before_a_change() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    assert_eq!(store.read().unwrap(), CarriedHosts::default());
    assert!(!dir.path().join("hosts").exists());
}

#[test]
fn replaces_both_files_at_once() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let known = format!("web.example.com ssh-ed25519 {ED25519}\n");
    assert!(
        store
            .replace(&write_both(&store, CONFIG_A, &known))
            .unwrap()
    );
    assert_eq!(
        store.read().unwrap(),
        CarriedHosts {
            config: CONFIG_A.into(),
            known_hosts: known.clone(),
        }
    );
    let hosts = dir.path().join("hosts");
    assert_eq!(fs::read_to_string(hosts.join("current")).unwrap(), "1\n");
    assert_eq!(
        fs::read_to_string(hosts.join("1/config")).unwrap(),
        CONFIG_A
    );
    assert_eq!(
        fs::read_to_string(hosts.join("1/known_hosts")).unwrap(),
        known
    );

    // The next change makes a new generation and the old one goes.
    assert!(store.replace(&write_both(&store, CONFIG_B, "")).unwrap());
    assert_eq!(generations(dir.path()), vec![2]);
    assert_eq!(store.read().unwrap().config, CONFIG_B);
    assert_eq!(store.read().unwrap().known_hosts, "");
}

#[cfg(unix)]
#[test]
fn files_and_folders_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    store.replace(&write_both(&store, CONFIG_B, "")).unwrap();
    let hosts = dir.path().join("hosts");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    for folder in [hosts.clone(), hosts.join("2"), hosts.join("backups")] {
        assert_eq!(mode(&folder), 0o700, "{}", folder.display());
    }
    for file in ["current", "2/config", "2/known_hosts"] {
        assert_eq!(mode(&hosts.join(file)), 0o600, "{file}");
    }
    for backup in fs::read_dir(hosts.join("backups")).unwrap() {
        assert_eq!(mode(&backup.unwrap().path()), 0o600);
    }
}

#[test]
fn a_file_changed_since_the_sync_read_it_is_not_overwritten() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    let stale = write_both(&store, CONFIG_B, "");

    // The terminal trusts a server key meanwhile.
    let line = trusted_line("web.example.com", 22, "ssh-ed25519", ED25519);
    assert!(store.add_known_host(line.clone()).unwrap());

    assert_eq!(code(store.replace(&stale)), ErrorCode::Conflict);
    let now = store.read().unwrap();
    assert_eq!(now.config, CONFIG_A);
    assert_eq!(now.known_hosts, format!("{line}\n"));

    // The host blocks alone are still as the sync read them.
    let config_only = HostsWrite {
        known_hosts: None,
        ..stale
    };
    assert!(store.replace(&config_only).unwrap());
    let now = store.read().unwrap();
    assert_eq!(now.config, CONFIG_B);
    assert_eq!(now.known_hosts, format!("{line}\n"));
}

#[test]
fn host_blocks_changed_since_the_sync_read_them_are_not_overwritten() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let known = format!("web.example.com ssh-ed25519 {ED25519}\n");
    store
        .replace(&write_both(&store, CONFIG_A, &known))
        .unwrap();
    let stale = write_both(&store, CONFIG_B, "");

    // Another sync wrote the host blocks meanwhile.
    let other = HostsWrite {
        known_hosts: None,
        ..write_both(&store, "Host other\n", "")
    };
    assert!(store.replace(&other).unwrap());

    for write in [
        stale.clone(),
        HostsWrite {
            known_hosts: None,
            ..stale.clone()
        },
    ] {
        assert_eq!(code(store.replace(&write)), ErrorCode::Conflict);
        assert_eq!(
            store.read().unwrap(),
            CarriedHosts {
                config: "Host other\n".into(),
                known_hosts: known.clone(),
            },
            "both files as they were"
        );
    }
}

#[test]
fn a_conflict_names_the_file_that_changed() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    let stale = write_both(&store, CONFIG_B, "");
    store
        .replace(&write_both(&store, "Host other\n", ""))
        .unwrap();
    let CoreError::Failed { detail, .. } = store.replace(&stale).unwrap_err();
    let path = dir.path().join("hosts").join("2").join("config");
    assert!(detail.contains(&path.display().to_string()), "{detail}");
}

#[test]
fn a_sync_racing_the_terminal_loses_no_trusted_key() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let terminal = {
        let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
        std::thread::spawn(move || {
            barrier.wait();
            for i in 0..40 {
                let line = trusted_line(&format!("h{i}.example.com"), 22, "ssh-ed25519", ED25519);
                assert!(store.add_known_host(line).unwrap());
            }
        })
    };
    let sync = {
        let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
        std::thread::spawn(move || {
            barrier.wait();
            let mut conflicts = 0;
            for i in 0..200 {
                // What a sync does: read, work out, write back what it read
                // of the server keys along with new host blocks.
                let read = store.read().unwrap();
                let write = HostsWrite {
                    config: Some(format!("Host round{i}\n")),
                    config_revision: read.config_revision(),
                    known_hosts: Some(read.known_hosts.clone()),
                    known_revision: read.known_revision(),
                    keep_config_backup: false,
                    keep_known_backup: false,
                    auto: false,
                };
                match store.replace(&write) {
                    Ok(_) => {}
                    Err(CoreError::Failed {
                        code: ErrorCode::Conflict,
                        ..
                    }) => conflicts += 1,
                    Err(other) => panic!("{other:?}"),
                }
            }
            conflicts
        })
    };
    terminal.join().unwrap();
    sync.join().unwrap();
    let known = KnownHosts::parse(&store.read().unwrap().known_hosts);
    assert_eq!(
        known.entries().len(),
        40,
        "every key the terminal added is kept"
    );
}

#[test]
fn the_server_keys_are_backed_up_when_they_change() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let old = format!("old.example.com ssh-ed25519 {ED25519}\n");
    store.replace(&write_both(&store, CONFIG_A, &old)).unwrap();
    let line = trusted_line("bastion.example.com", 2222, "ecdsa-sha2-nistp256", ECDSA);
    store.add_known_host(line).unwrap();
    let backups: Vec<_> = fs::read_dir(dir.path().join("hosts/backups"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("known_hosts.")
        })
        .collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), old);
    // The host blocks didn't change, so no copy of them.
    assert!(
        !fs::read_dir(dir.path().join("hosts/backups"))
            .unwrap()
            .any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("config."))
    );
}

#[test]
fn an_automatic_syncs_backups_are_at_most_one_an_hour() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let names = || -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir.path().join("hosts/backups"))
            .map(|entries| {
                entries
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .filter(|name| name.starts_with("config."))
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    };
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    for config in [CONFIG_B, CONFIG_A, CONFIG_B] {
        let write = HostsWrite {
            auto: true,
            ..write_both(&store, config, "")
        };
        assert!(store.replace(&write).unwrap());
    }
    // Three automatic writes in a row: one backup, in their own rotation.
    let autos = names();
    assert_eq!(autos.len(), 1, "{autos:?}");
    assert!(autos[0].ends_with(".auto.bak"), "{autos:?}");
    // The user's own (here an Undo) still get one each.
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    store.replace(&write_both(&store, CONFIG_B, "")).unwrap();
    assert_eq!(names().len(), 3, "{:?}", names());
}

#[test]
fn a_damaged_store_can_start_again_empty() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    // Nothing there yet: nothing to move.
    store.reset().unwrap();
    assert!(!dir.path().join("hosts.damaged").exists());

    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    let hosts = dir.path().join("hosts");
    fs::write(hosts.join("current"), "9\n").unwrap();
    assert_eq!(code(store.read()), ErrorCode::NotFound);
    let line = trusted_line("web.example.com", 22, "ssh-ed25519", ED25519);
    assert_eq!(
        code(store.add_known_host(line.clone())),
        ErrorCode::NotFound
    );
    assert_eq!(
        code(store.replace(&HostsWrite {
            config: Some(CONFIG_B.into()),
            ..HostsWrite::default()
        })),
        ErrorCode::NotFound
    );

    store.reset().unwrap();
    assert_eq!(store.read().unwrap(), CarriedHosts::default());
    // Kept aside, as it was.
    let aside = dir.path().join("hosts.damaged");
    assert_eq!(
        fs::read_to_string(aside.join("1/config")).unwrap(),
        CONFIG_A
    );
    // And the store works again.
    assert!(store.add_known_host(line).unwrap());

    // A second reset replaces what the first moved aside: now the store
    // with the one key, which started again at generation 1.
    store.reset().unwrap();
    assert_eq!(fs::read_to_string(aside.join("1/config")).unwrap(), "");
    assert!(
        fs::read_to_string(aside.join("1/known_hosts"))
            .unwrap()
            .starts_with("web.example.com ")
    );
    assert_eq!(store.read().unwrap(), CarriedHosts::default());
}

#[test]
fn the_revisions_are_those_a_sync_computes() {
    let carried = CarriedHosts {
        config: CONFIG_A.into(),
        known_hosts: format!("web.example.com ssh-ed25519 {ED25519}"),
    };
    assert_eq!(
        carried.config_revision(),
        SshConfig::parse(CONFIG_A).revision()
    );
    assert_eq!(
        carried.known_revision(),
        KnownHosts::parse(&carried.known_hosts).revision()
    );
}

#[test]
fn nothing_to_change_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    assert!(!store.replace(&write_both(&store, CONFIG_A, "")).unwrap());
    assert!(!store.replace(&HostsWrite::default()).unwrap());
    assert_eq!(generations(dir.path()), vec![1]);
}

#[test]
fn backs_up_what_a_change_replaces_and_keeps_one_when_hosts_go() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let backups = dir.path().join("hosts/backups");
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    assert!(!backups.exists(), "nothing was there to back up");

    store.replace(&write_both(&store, CONFIG_B, "")).unwrap();
    let names = |dir: &Path| -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let after_one = names(&backups);
    assert_eq!(after_one.len(), 1, "{after_one:?}");
    let backup = Path::new(&after_one[0]);
    assert!(after_one[0].starts_with("config."));
    assert_eq!(backup.extension(), Some("bak".as_ref()));
    assert!(!after_one[0].contains(".kept."));

    // A sync that deletes hosts keeps a backup the rotation never removes,
    // of the host blocks alone.
    let deletes = HostsWrite {
        keep_config_backup: true,
        ..write_both(&store, "", "")
    };
    store.replace(&deletes).unwrap();
    let kept = |prefix: &str| -> Vec<String> {
        names(&backups)
            .into_iter()
            .filter(|name| name.contains(".kept.") && name.starts_with(prefix))
            .collect()
    };
    assert_eq!(kept("config.").len(), 1, "{:?}", names(&backups));
    assert_eq!(kept("known_hosts.").len(), 0, "{:?}", names(&backups));
    assert_eq!(
        fs::read_to_string(backups.join(&kept("config.")[0])).unwrap(),
        CONFIG_B
    );

    // An Undo that takes server keys out keeps one of the server keys, and
    // none of the host blocks it doesn't write.
    let known_b = format!(
        "{}\n",
        trusted_line("web.example.com", 22, "ssh-ed25519", ED25519)
    );
    store
        .replace(&write_both(&store, CONFIG_B, &known_b))
        .unwrap();
    let now = store.read().unwrap();
    let keys_out = HostsWrite {
        known_hosts: Some(String::new()),
        known_revision: now.known_revision(),
        keep_known_backup: true,
        ..HostsWrite::default()
    };
    assert!(store.replace(&keys_out).unwrap());
    assert_eq!(kept("config.").len(), 1, "{:?}", names(&backups));
    let known = kept("known_hosts.");
    assert_eq!(known.len(), 1, "{:?}", names(&backups));
    assert_eq!(
        fs::read_to_string(backups.join(&known[0])).unwrap(),
        known_b
    );
}

#[test]
fn adds_a_trusted_server_key_once() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let first = trusted_line("web.example.com", 22, "ssh-ed25519", ED25519);
    let second = trusted_line("bastion.example.com", 2222, "ecdsa-sha2-nistp256", ECDSA);
    assert!(second.starts_with("[bastion.example.com]:2222 "));

    // Into an empty store: the host blocks stay empty.
    assert!(store.add_known_host(first.clone()).unwrap());
    assert!(store.add_known_host(second.clone()).unwrap());
    assert!(!store.add_known_host(first.clone()).unwrap());
    let now = store.read().unwrap();
    assert_eq!(now.config, "");
    assert_eq!(now.known_hosts, format!("{first}\n{second}\n"));
    // The same key with a comment is the same key.
    assert!(!store.add_known_host(format!("{first} laptop")).unwrap());
}

#[test]
fn a_trusted_key_follows_a_last_line_without_a_newline() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let old = format!("old.example.com ssh-ed25519 {ED25519}");
    store.replace(&write_both(&store, CONFIG_A, &old)).unwrap();
    let line = trusted_line("bastion.example.com", 2222, "ecdsa-sha2-nistp256", ECDSA);
    store.add_known_host(line.clone()).unwrap();
    let now = store.read().unwrap();
    assert_eq!(now.known_hosts, format!("{old}\n{line}\n"));
    assert_eq!(now.config, CONFIG_A);
}

#[test]
fn forgets_a_servers_keys_and_only_those() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let old = trusted_line("web.example.com", 22, "ssh-ed25519", ED25519);
    let ecdsa = trusted_line("web.example.com", 22, "ecdsa-sha2-nistp256", ECDSA);
    let other_port = trusted_line("web.example.com", 2222, "ssh-ed25519", ED25519);
    let other = trusted_line("db.example.com", 22, "ssh-ed25519", ED25519);
    let revoked = format!("@revoked {ecdsa}");
    let known = format!("{old}\n{ecdsa}\n{other_port}\n{other}\n{revoked}\n");
    store
        .replace(&write_both(&store, CONFIG_A, &known))
        .unwrap();

    assert!(
        store
            .forget_server_keys("web.example.com".into(), 22)
            .unwrap()
    );
    let now = store.read().unwrap();
    assert_eq!(
        now.known_hosts,
        format!("{other_port}\n{other}\n{revoked}\n")
    );
    assert_eq!(now.config, CONFIG_A);
    // What was there can be found again.
    let backups: Vec<String> = fs::read_dir(store.backups())
        .unwrap()
        .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect();
    assert!(backups.contains(&known));

    // Nothing left to forget: nothing written.
    let before = generations(dir.path());
    assert!(
        !store
            .forget_server_keys("web.example.com".into(), 22)
            .unwrap()
    );
    assert_eq!(generations(dir.path()), before);
}

#[test]
fn refuses_what_is_not_one_plain_server_key() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let plain = format!("web.example.com ssh-ed25519 {ED25519}");
    for line in [
        String::new(),
        "# a comment".into(),
        format!("{plain}\n{plain}"),
        format!("{plain}\r"),
        format!("@revoked {plain}"),
        format!("@cert-authority *.example.com ssh-ed25519 {ED25519}"),
        format!("*.example.com ssh-ed25519 {ED25519}"),
        format!("web.example.com,web ssh-ed25519 {ED25519}"),
        format!("!web.example.com ssh-ed25519 {ED25519}"),
        format!("[web.example.com]:port ssh-ed25519 {ED25519}"),
        format!("[web.example.com]:70000 ssh-ed25519 {ED25519}"),
        format!(
            "|1|c2FsdHNhbHRzYWx0c2FsdHNhbHQ=|aGFzaGhhc2hoYXNoaGFzaGhhc2g= ssh-ed25519 {ED25519}"
        ),
        format!("web.example.com ssh-rsa {ED25519}"),
        "web.example.com ssh-ed25519 not-base64".into(),
        "web.example.com ssh-ed25519".into(),
    ] {
        assert_eq!(
            code(store.add_known_host(line.clone())),
            ErrorCode::InvalidInput,
            "{line:?}"
        );
    }
    assert_eq!(store.read().unwrap(), CarriedHosts::default());
    assert!(!dir.path().join("hosts").exists());
}

#[test]
fn neither_file_grows_past_the_bound() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    let large = "#".repeat(usize::try_from(MAX_CONFIG_SIZE).unwrap() + 1);
    assert_eq!(
        code(store.replace(&write_both(&store, &large, ""))),
        ErrorCode::InvalidInput
    );
    let large = "#".repeat(usize::try_from(MAX_KNOWN_HOSTS_SIZE).unwrap() + 1);
    assert_eq!(
        code(store.replace(&write_both(&store, "", &large))),
        ErrorCode::InvalidInput
    );
    assert!(!dir.path().join("hosts").exists());
}

#[test]
fn a_file_past_the_bound_on_disk_is_not_read() {
    for (file, max) in [
        ("config", MAX_CONFIG_SIZE),
        ("known_hosts", MAX_KNOWN_HOSTS_SIZE),
    ] {
        let dir = TempDir::new().unwrap();
        let store = store(dir.path());
        store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
        let large = "#".repeat(usize::try_from(max).unwrap() + 1);
        fs::write(dir.path().join("hosts/1").join(file), large).unwrap();
        assert_eq!(code(store.read()), ErrorCode::InvalidInput, "{file}");
    }
}

#[test]
fn a_change_that_stopped_halfway_leaves_the_old_pair() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    // The app was killed after writing the next generation's host blocks,
    // before its server keys and before `current` named it.
    let hosts = dir.path().join("hosts");
    fs::create_dir(hosts.join("2")).unwrap();
    fs::write(hosts.join("2/config"), CONFIG_B).unwrap();
    // And an older one stayed behind once.
    fs::create_dir(hosts.join("0")).unwrap();

    assert_eq!(store.read().unwrap().config, CONFIG_A);

    // The next change starts the generation again and sweeps the rest.
    let known = format!("web.example.com ssh-ed25519 {ED25519}\n");
    store
        .replace(&write_both(&store, CONFIG_A, &known))
        .unwrap();
    assert_eq!(generations(dir.path()), vec![2]);
    assert_eq!(
        store.read().unwrap(),
        CarriedHosts {
            config: CONFIG_A.into(),
            known_hosts: known,
        }
    );
}

#[test]
fn a_damaged_store_is_an_error_not_an_empty_one() {
    let dir = TempDir::new().unwrap();
    let store = store(dir.path());
    store.replace(&write_both(&store, CONFIG_A, "")).unwrap();
    let hosts = dir.path().join("hosts");

    fs::write(hosts.join("current"), "seven\n").unwrap();
    assert_eq!(code(store.read()), ErrorCode::Parse);

    fs::write(hosts.join("current"), "1\n").unwrap();
    fs::remove_file(hosts.join("1/known_hosts")).unwrap();
    assert_eq!(code(store.read()), ErrorCode::NotFound);
    // A change doesn't paper over it either.
    let line = trusted_line("web.example.com", 22, "ssh-ed25519", ED25519);
    assert_eq!(code(store.add_known_host(line)), ErrorCode::NotFound);

    fs::write(hosts.join("1/known_hosts"), [0xff, 0xfe]).unwrap();
    assert_eq!(code(store.read()), ErrorCode::Parse);
}

#[test]
fn two_stores_of_one_folder_lose_no_key() {
    let dir = TempDir::new().unwrap();
    let hosts: Vec<Arc<HostStore>> = (0..2).map(|_| store(dir.path())).collect();
    let threads: Vec<_> = (0..8_u16)
        .map(|i| {
            let store = Arc::clone(&hosts[usize::from(i % 2)]);
            std::thread::spawn(move || {
                let line = trusted_line(&format!("h{i}.example.com"), 22, "ssh-ed25519", ED25519);
                assert!(store.add_known_host(line).unwrap());
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let known = KnownHosts::parse(&hosts[0].read().unwrap().known_hosts);
    assert_eq!(known.entries().len(), 8);
    assert_eq!(generations(dir.path()), vec![8]);
}

#[cfg(feature = "test-hosts")]
mod test_hosts {
    use super::*;
    use crate::ssh::{SshError, SshKeyMark, SshNotAvailable, ssh_route, ssh_server_keys};

    #[test]
    fn seeds_made_up_hosts_once() {
        let dir = TempDir::new().unwrap();
        let store = store(dir.path());
        store.seed_test_hosts().unwrap();
        let carried = store.read().unwrap();
        assert_eq!(carried.config, super::super::test_hosts::CONFIG);
        assert_eq!(carried.known_hosts, super::super::test_hosts::KNOWN_HOSTS);
        let known = KnownHosts::parse(&carried.known_hosts);
        assert_eq!(known.invalid_lines(), Vec::new());
        assert_eq!(known.entries().len(), 4);
        assert_eq!(
            code(store.seed_test_hosts()),
            ErrorCode::AlreadyExists,
            "carried hosts are never replaced"
        );

        // Each kind of host the terminal tells apart.
        let route = |name: &str| ssh_route(carried.config.clone(), name.into());
        assert_eq!(route("web-1").unwrap().len(), 1);
        let jump = route("db-staging").unwrap();
        assert_eq!(
            jump.iter()
                .map(|hop| hop.alias.as_str())
                .collect::<Vec<_>>(),
            ["bastion", "db-staging"]
        );
        assert_eq!(jump[0].port, 2222);
        // Their server keys, as the server details show them: `web-1` with
        // an old key revoked, `db-staging` through its hashed address.
        let keys = |hop: &crate::ssh::SshHop| {
            ssh_server_keys(carried.known_hosts.clone(), hop.host.clone(), hop.port)
                .into_iter()
                .map(|key| (key.key_type, key.mark))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            keys(&route("web-1").unwrap()[0]),
            [
                ("ssh-ed25519".to_owned(), SshKeyMark::Trusted),
                ("ssh-ed25519".to_owned(), SshKeyMark::Revoked)
            ]
        );
        assert_eq!(
            keys(&jump[1]),
            [("ecdsa-sha2-nistp256".to_owned(), SshKeyMark::Trusted)]
        );
        assert_eq!(
            keys(&jump[0]),
            [("ecdsa-sha2-nistp256".to_owned(), SshKeyMark::Trusted)]
        );
        assert!(matches!(
            route("build-box"),
            Err(SshError::NotAvailable {
                reason: SshNotAvailable::RunsProgram { .. },
                ..
            })
        ));
    }

    #[test]
    fn a_test_server_host_goes_after_the_rest() {
        let dir = TempDir::new().unwrap();
        let store = store(dir.path());
        store.seed_test_hosts().unwrap();
        store.seed_test_server("test-server", 40022).unwrap();
        let config = store.read().unwrap().config;
        assert!(config.starts_with(super::super::test_hosts::CONFIG));
        let hops = ssh_route(config, "test-server".into()).unwrap();
        assert_eq!(hops.len(), 1);
        assert_eq!(
            (hops[0].host.as_str(), hops[0].port, hops[0].user.as_deref()),
            ("127.0.0.1", 40022, Some("tester"))
        );
    }

    #[test]
    fn a_store_with_only_server_keys_is_not_seeded() {
        let dir = TempDir::new().unwrap();
        let store = store(dir.path());
        let line = trusted_line("web.example.com", 22, "ssh-ed25519", ED25519);
        store.add_known_host(line).unwrap();
        assert_eq!(code(store.seed_test_hosts()), ErrorCode::AlreadyExists);
    }
}

#[test]
fn git_services_are_told_by_the_servers_carried() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    assert_eq!(store.git_sites().unwrap(), []);
    let config = "Host *\n    User git\n\nHost web\n    HostName web.example.com\n    User deploy\n\n\
                  Host work\n    HostName ssh.GitHub.com\n    User git\n\n\
                  Host github.com\n    User git\n\n\
                  Host forge\n    HostName git.example.com\n    User git\n\n\
                  Host notgithub.com\n    User me\n";
    let mut known = KnownHosts::default();
    known
        .add_key("gitlab.com", 22, "ssh-ed25519", ED25519)
        .unwrap();
    known
        .add_key("web.example.com", 22, "ssh-ed25519", ED25519)
        .unwrap();
    store
        .replace(&write_both(&store, config, &known.to_string()))
        .unwrap();
    let sites: Vec<(String, bool)> = store
        .git_sites()
        .unwrap()
        .into_iter()
        .map(|site| (site.name, site.keys_page.is_some()))
        .collect();
    let named = |name: &str, page| (name.to_owned(), page);
    assert_eq!(
        sites,
        [
            named("GitHub", true),
            named("git.example.com", false),
            named("GitLab", true),
        ]
    );
}
