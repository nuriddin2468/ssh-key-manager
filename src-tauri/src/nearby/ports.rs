//! The TCP ports Nearby listens on, and whether this computer's firewall
//! lets others reach them.
//!
//! Each listener (being visible, a QR code, the user's own devices, chats)
//! takes a free port of [`PORTS`] at random, so that one firewall rule for
//! the range is enough; only when none is free does the system pick one
//! outside it. Who may talk on a port is not the firewall's doing: each
//! listener closes connections from beyond the local network, and its
//! handshake decides the rest.
//!
//! On Linux, `ufw` drops incoming connections without either side hearing
//! why. [`firewall`] reads its settings, which need no rights, and gives the
//! command that opens the range while no rule is known to. The app changes
//! nothing itself. Where only root reads the rules (Debian, Ubuntu), it
//! can't tell whether one opens the range, and gives the command still.

use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::ops::RangeInclusive;
#[cfg(target_os = "linux")]
use std::path::Path;

use rand_core::{OsRng, RngCore};
use serde::Serialize;

/// Below the ports Linux (from 32768), macOS and Windows (from 49152) give
/// out for outgoing connections, and with no service registered among them.
const PORTS: RangeInclusive<u16> = 28340..=28359;

/// A firewall on this computer that may keep the user's devices out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct FirewallHint {
    /// What lets them in, for the user to run in a terminal.
    pub command: String,
}

/// Listens on a free port of [`PORTS`], or on any when all are taken.
pub(super) fn listen() -> io::Result<TcpListener> {
    listen_in(PORTS)
}

fn listen_in(ports: RangeInclusive<u16>) -> io::Result<TcpListener> {
    let mut ports: Vec<u16> = ports.collect();
    ports.sort_by_cached_key(|_| OsRng.next_u32());
    for port in ports {
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
            return Ok(listener);
        }
    }
    log::warn!("nearby: every port of its range is taken; listening outside it");
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
}

/// The firewall that may keep others from [`PORTS`], if one is on.
#[cfg(target_os = "linux")]
pub fn firewall() -> Option<FirewallHint> {
    ufw(Path::new("/etc"))
}

/// Windows and macOS ask the user themselves when an app first listens.
#[cfg(not(target_os = "linux"))]
pub fn firewall() -> Option<FirewallHint> {
    None
}

/// `ufw`'s, by its settings under `etc`.
#[cfg(target_os = "linux")]
fn ufw(etc: &Path) -> Option<FirewallHint> {
    let read = |file: &str| std::fs::read_to_string(etc.join(file)).unwrap_or_default();
    let on = setting(&read("ufw/ufw.conf"), "ENABLED").is_some_and(|on| on == "yes");
    let accepts =
        setting(&read("default/ufw"), "DEFAULT_INPUT_POLICY").is_some_and(|to| to == "accept");
    if !on || accepts || read("ufw/user.rules").lines().any(opens) {
        return None;
    }
    let (first, last) = (PORTS.start(), PORTS.end());
    Some(FirewallHint {
        command: format!("sudo ufw allow {first}:{last}/tcp comment 'SSH Key Manager'"),
    })
}

/// The value of `name` in a file of `NAME="value"` lines, in lower case.
#[cfg(target_os = "linux")]
fn setting(file: &str, name: &str) -> Option<String> {
    file.lines().rev().find_map(|line| {
        let (key, value) = line.trim().split_once('=')?;
        (key.trim() == name).then(|| value.trim().trim_matches(['"', '\'']).to_ascii_lowercase())
    })
}

/// Whether `line` of `user.rules` is a rule that lets anyone connect to all
/// of [`PORTS`]. `ufw` notes each rule it wrote in a comment:
/// `### tuple ### allow tcp 28340:28359 0.0.0.0/0 any 0.0.0.0/0 in`, as
/// action, protocol, ports, to, from ports, from and direction. A rule for
/// one network or interface doesn't count: the phone may be on another.
#[cfg(target_os = "linux")]
fn opens(line: &str) -> bool {
    const ANYWHERE: &str = "0.0.0.0/0";
    let Some(rule) = line.strip_prefix("### tuple ### ") else {
        return false;
    };
    let fields: Vec<&str> = rule.split_whitespace().collect();
    let [
        "allow",
        "tcp" | "any",
        ports,
        ANYWHERE,
        "any",
        ANYWHERE,
        rest @ ..,
    ] = fields.as_slice()
    else {
        return false;
    };
    let covers = |ports: &str| {
        let (first, last) = ports.split_once(':').unwrap_or((ports, ports));
        matches!((first.parse(), last.parse()), (Ok(first), Ok(last))
            if (first..=last).contains(PORTS.start()) && (first..=last).contains(PORTS.end()))
    };
    rest.contains(&"in") && (*ports == "any" || ports.split(',').any(covers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listener_takes_a_port_of_the_range_while_one_is_free() {
        // A range of one, so that other tests and the app take none of it.
        let taken = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let other = listen_in(port..=port).unwrap();
        assert_ne!(other.local_addr().unwrap().port(), port);

        drop(taken);
        let listener = listen_in(port..=port).unwrap();
        assert_eq!(listener.local_addr().unwrap().port(), port);
    }

    #[cfg(target_os = "linux")]
    mod ufw {
        use super::super::*;

        const COMMAND: &str = "sudo ufw allow 28340:28359/tcp comment 'SSH Key Manager'";

        fn hint(enabled: &str, policy: &str, rules: Option<&str>) -> Option<String> {
            let etc = tempfile::tempdir().unwrap();
            std::fs::create_dir(etc.path().join("ufw")).unwrap();
            std::fs::create_dir(etc.path().join("default")).unwrap();
            let write = |file: &str, text: String| {
                std::fs::write(etc.path().join(file), text).unwrap();
            };
            write(
                "ufw/ufw.conf",
                format!("# ENABLED=no\nENABLED={enabled}\nLOGLEVEL=low\n"),
            );
            write(
                "default/ufw",
                format!("IPV6=yes\nDEFAULT_INPUT_POLICY=\"{policy}\"\n"),
            );
            if let Some(rules) = rules {
                write(
                    "ufw/user.rules",
                    format!("*filter\n### RULES ###\n\n{rules}\n"),
                );
            }
            ufw(etc.path()).map(|hint| hint.command)
        }

        #[test]
        fn a_firewall_that_drops_gets_the_command() {
            assert_eq!(hint("yes", "DROP", Some("")).as_deref(), Some(COMMAND));
            assert_eq!(hint("yes", "REJECT", Some("")).as_deref(), Some(COMMAND));
            // The rules can't be read: it may still be closed.
            assert_eq!(hint("yes", "DROP", None).as_deref(), Some(COMMAND));
        }

        #[test]
        fn no_firewall_or_an_open_one_gets_none() {
            assert_eq!(hint("no", "DROP", Some("")), None);
            assert_eq!(hint("yes", "ACCEPT", Some("")), None);
            assert_eq!(ufw(Path::new("/nonexistent")), None);
        }

        #[test]
        fn only_a_rule_for_the_whole_range_from_anywhere_counts() {
            for open in [
                "allow tcp 28340:28359 0.0.0.0/0 any 0.0.0.0/0 in",
                "allow tcp 28340:28359 0.0.0.0/0 any 0.0.0.0/0 in comment=535348",
                "allow any 28000:29000 0.0.0.0/0 any 0.0.0.0/0 in",
                "allow tcp 22,28340:28359 0.0.0.0/0 any 0.0.0.0/0 in",
                "allow any any 0.0.0.0/0 any 0.0.0.0/0 in",
            ] {
                let rules = format!("### tuple ### {open}\n-A ufw-user-input -j ACCEPT");
                assert_eq!(hint("yes", "DROP", Some(&rules)), None, "{open}");
            }
            for closed in [
                "deny tcp 28340:28359 0.0.0.0/0 any 0.0.0.0/0 in",
                "allow udp 28340:28359 0.0.0.0/0 any 0.0.0.0/0 in",
                "allow tcp 28340 0.0.0.0/0 any 0.0.0.0/0 in",
                "allow tcp 32768:60999 0.0.0.0/0 any 192.168.1.0/24 in",
                "allow tcp 28340:28359 0.0.0.0/0 any 192.168.1.0/24 in",
                "allow tcp 28340:28359 0.0.0.0/0 any 0.0.0.0/0 in_wlan0",
                "allow tcp 28340:28359 0.0.0.0/0 any 0.0.0.0/0 out",
                "allow tcp 1714:1764 0.0.0.0/0 any 0.0.0.0/0 KDE%20Connect - in",
            ] {
                let rules = format!("### tuple ### {closed}");
                assert!(hint("yes", "DROP", Some(&rules)).is_some(), "{closed}");
            }
        }
    }
}
