//! `ssh` run in a local shell refusing a server whose key changed
//! ("REMOTE HOST IDENTIFICATION HAS CHANGED"). The shell's tab then offers
//! to check the server's key and remove the saved one, as `ssh-keygen -R`
//! would.
//!
//! The warning counts only when the key it blames is in this computer's
//! `known_hosts`, on the line it names, for the host it names: an `ssh` run
//! on a server the shell signed in to blames that server's file.

use std::fs;
use std::path::{Path, PathBuf};

use sshkm_core::diagnose::{self, Cause, Context};
use sshkm_core::known_hosts::KnownHosts;

use super::text;
use super::types::ChangedHostKey;

/// Output kept to find the whole warning in, which is about 1 KiB.
const WINDOW: usize = 8 * 1024;
/// `ssh`'s last line after the warning: strict checking, which is what a
/// changed key always gets.
const END: &str = "Host key verification failed";
const TITLES: [&str; 2] = [
    "REMOTE HOST IDENTIFICATION HAS CHANGED",
    "HOST KEY HAS CHANGED",
];

/// Reads a local shell's output for the warning.
pub(super) struct HostKeyWatch {
    known_hosts: PathBuf,
    /// The output since the last warning, at most about [`WINDOW`] bytes.
    recent: Vec<u8>,
}

impl HostKeyWatch {
    /// Blames keys in `known_hosts` only.
    pub fn new(known_hosts: PathBuf) -> Self {
        Self {
            known_hosts,
            recent: Vec::new(),
        }
    }

    /// Takes the next `chunk` of output; returns the server once `ssh` has
    /// refused it.
    pub fn read(&mut self, chunk: &[u8]) -> Option<ChangedHostKey> {
        // The end may start in what came before the chunk.
        let from = self.recent.len().saturating_sub(END.len() - 1);
        self.recent.extend_from_slice(chunk);
        if contains(&self.recent[from..], END.as_bytes()) {
            let output = std::mem::take(&mut self.recent);
            return changed_key(&String::from_utf8_lossy(&output), &self.known_hosts);
        }
        let excess = self.recent.len().saturating_sub(WINDOW);
        self.recent.drain(..excess);
        None
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The server in the last warning of `output`, if its saved key is in
/// `known_hosts`.
fn changed_key(output: &str, known_hosts: &Path) -> Option<ChangedHostKey> {
    let output = text::strip_escapes(output);
    let lines: Vec<&str> = output.lines().collect();
    let end = lines.iter().rposition(|line| line.contains(END))?;
    let title = lines[..end]
        .iter()
        .rposition(|line| TITLES.iter().any(|title| line.contains(title)))?;
    // The warning's frame starts a line before its title; earlier output
    // (another command's errors) is left out.
    let warning = lines[title.saturating_sub(1)..=end].join("\n");
    let Cause::HostKeyChanged {
        host: Some(host),
        fingerprint,
        known_hosts: Some(offending),
        ..
    } = diagnose::diagnose(&warning, &Context::default()).cause
    else {
        return None;
    };
    let (file, line) = offending.rsplit_once(':')?;
    let line: u32 = line.trim().parse().ok()?;
    if !same_file(file, known_hosts) {
        return None;
    }
    let (host, port) = split_host(&host);
    let saved = KnownHosts::load(known_hosts).ok()?;
    saved
        .matches(&host, port.unwrap_or(22))
        .iter()
        .any(|entry| entry.line == line)
        .then_some(ChangedHostKey {
            host,
            port,
            fingerprint,
        })
}

/// Whether `printed`, a file `ssh` named, is `ours`.
fn same_file(printed: &str, ours: &Path) -> bool {
    // `ssh` on Windows doubles the backslashes it prints.
    let printed = PathBuf::from(printed.trim().replace("\\\\", "\\"));
    printed == ours
        || matches!(
            (fs::canonicalize(&printed), fs::canonicalize(ours)),
            (Ok(a), Ok(b)) if a == b
        )
}

/// `host`, or `[host]:port` as `ssh` names a server on another port.
fn split_host(name: &str) -> (String, Option<u16>) {
    name.strip_prefix('[')
        .and_then(|rest| rest.rsplit_once("]:"))
        .and_then(|(host, port)| Some((host.to_owned(), Some(port.parse().ok()?))))
        .unwrap_or_else(|| (name.to_owned(), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBIZFNq0hlvHGZ/oas65Ba4jkcFEy3dX/aRZy70M73oL";

    /// What `ssh` prints for a changed key saved at `file`:`line`.
    fn warning(host: &str, file: &Path, line: u32) -> String {
        let file = file.display();
        format!(
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n\
             @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n\
             @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n\
             IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\r\n\
             Someone could be eavesdropping on you right now (man-in-the-middle attack)!\r\n\
             It is also possible that a host key has just been changed.\r\n\
             The fingerprint for the ED25519 key sent by the remote host is\r\n\
             SHA256:Wcoo7TZEoINv2CecJhtvMHGAvHdLmhbTSD1c3evjYkw.\r\n\
             Please contact your system administrator.\r\n\
             Add correct host key in {file} to get rid of this message.\r\n\
             Offending ECDSA key in {file}:{line}\r\n\
             Host key for {host} has changed and you have requested strict checking.\r\n\
             Host key verification failed.\r\n"
        )
    }

    fn known_hosts(content: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        fs::write(&path, content).unwrap();
        (dir, path)
    }

    /// Feeds `output` in chunks of `size` bytes; returns every refusal.
    fn feed(watch: &mut HostKeyWatch, output: &str, size: usize) -> Vec<ChangedHostKey> {
        output
            .as_bytes()
            .chunks(size)
            .filter_map(|chunk| watch.read(chunk))
            .collect()
    }

    #[test]
    fn finds_the_server_whose_saved_key_changed() {
        let (_dir, path) = known_hosts(&format!(
            "github.com {KEY}\n192.168.81.125 {KEY}\n[10.0.0.5]:2222 {KEY}\n"
        ));
        let expected = ChangedHostKey {
            host: "192.168.81.125".into(),
            port: None,
            fingerprint: Some("SHA256:Wcoo7TZEoINv2CecJhtvMHGAvHdLmhbTSD1c3evjYkw".into()),
        };
        // Whole, and split anywhere, the end too.
        for size in [4096, 7, 1] {
            let mut watch = HostKeyWatch::new(path.clone());
            let output = format!(
                "\u{1b}[1m~\u{1b}[0m ssh isatkamera@192.168.81.125\r\n{}\u{1b}[1m~\u{1b}[0m ",
                warning("192.168.81.125", &path, 2)
            );
            assert_eq!(
                feed(&mut watch, &output, size),
                std::slice::from_ref(&expected),
                "{size}"
            );
        }

        let mut watch = HostKeyWatch::new(path.clone());
        let output = warning("[10.0.0.5]:2222", &path, 3);
        let found = feed(&mut watch, &output, 64);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].host.as_str(), found[0].port),
            ("10.0.0.5", Some(2222))
        );
    }

    /// Each refusal once, however much output comes between them.
    #[test]
    fn tells_each_refusal_once() {
        let (_dir, path) = known_hosts(&format!("192.168.81.125 {KEY}\n"));
        let mut watch = HostKeyWatch::new(path.clone());
        let once = warning("192.168.81.125", &path, 1);
        let filler = "x".repeat(3 * WINDOW);
        let output = format!("{once}{filler}\r\n{once}");
        assert_eq!(feed(&mut watch, &output, 512).len(), 2);
        assert!(watch.recent.len() <= WINDOW + 512);
    }

    /// Hashed lines (`HashKnownHosts yes`) match the host too.
    #[test]
    fn matches_hashed_lines() {
        // github.com, as in sshkm-core's tests.
        let hashed = "|1|7OnEpkCfd62ApXJ9JCLHvQM0qE8=|WdcFteNcQm/sb3U5RHrKRL7XG9k=";
        let (_dir, path) = known_hosts(&format!("{hashed} {KEY}\n"));
        let mut watch = HostKeyWatch::new(path.clone());
        let found = feed(&mut watch, &warning("github.com", &path, 1), 4096);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].host, "github.com");
    }

    /// A warning about another computer's file, a line that is not the
    /// host's, or an unknown host is not this computer's to fix.
    #[test]
    fn ignores_warnings_it_cannot_fix_here() {
        let (_dir, path) = known_hosts(&format!("github.com {KEY}\n192.168.81.125 {KEY}\n"));
        let elsewhere = Path::new("/home/someone/.ssh/known_hosts");
        let cases = [
            warning("192.168.81.125", elsewhere, 2),
            warning("192.168.81.125", &path, 1),
            warning("192.168.81.125", &path, 9),
            warning("10.9.9.9", &path, 2),
            "No ED25519 host key is known for 10.9.9.9 and you have requested strict checking.\r\n\
             Host key verification failed.\r\n"
                .to_owned(),
        ];
        for output in cases {
            let mut watch = HostKeyWatch::new(path.clone());
            assert!(feed(&mut watch, &output, 4096).is_empty(), "{output}");
        }
    }

    #[test]
    fn reads_server_names() {
        assert_eq!(split_host("10.0.4.12"), ("10.0.4.12".into(), None));
        assert_eq!(split_host("[::1]:2222"), ("::1".into(), Some(2222)));
        assert_eq!(split_host("[odd]"), ("[odd]".into(), None));
    }

    #[test]
    fn reads_windows_paths() {
        let (_dir, path) = known_hosts("");
        let doubled = path.display().to_string().replace('\\', "\\\\");
        assert!(same_file(&doubled, &path));
        assert!(!same_file("/elsewhere/known_hosts", &path));
    }
}
