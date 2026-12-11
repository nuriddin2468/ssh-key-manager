//! What `pkexec` running the helper ended with, as the crate's result.

use secrecy::zeroize::Zeroizing;

use crate::{Error, Result};

/// polkit found no agent to show the dialog (headless, some window managers,
/// or the agent hasn't started yet at login).
pub(super) const NO_AGENT: &str = "no polkit authentication agent is running in this session";

/// The helper's MAC.
pub(super) type Mac = Zeroizing<[u8; 32]>;

/// Maps the exit code and output of `pkexec … unlock-helper v1`. `None` means
/// it was killed by a signal.
pub(super) fn outcome(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Result<Mac> {
    let detail = || first_line(stderr);
    match code {
        Some(0) => parse_mac(stdout)
            .ok_or_else(|| Error::Failed("the device unlock helper gave no usable answer".into())),
        // pkexec: the user dismissed the dialog.
        Some(126) => Err(Error::Cancelled),
        // pkexec: not authorized, no agent, or its own error.
        Some(127) if contains(stderr, "No authentication agent") => {
            Err(Error::Unavailable(NO_AGENT.into()))
        }
        Some(127) if contains(stderr, "Not authorized") => {
            Err(Error::Failed("the system didn't confirm it's you".into()))
        }
        Some(127) => Err(Error::Failed(format!("pkexec: {}", detail()))),
        // The helper's own codes (`sshkm-unlock-helper`'s `Failure`).
        Some(78) => Err(Error::Unavailable(format!(
            "the device unlock helper isn't set up ({}); reinstall the .deb or .rpm package",
            detail()
        ))),
        Some(74) => Err(Error::Failed(format!(
            "the device unlock helper couldn't keep its secret ({})",
            detail()
        ))),
        Some(64 | 65 | 77) => Err(Error::Failed(format!(
            "the device unlock helper refused the request ({})",
            detail()
        ))),
        Some(other) => Err(Error::Failed(format!(
            "pkexec ended with {other} ({})",
            detail()
        ))),
        None => Err(Error::Failed("pkexec was stopped by a signal".into())),
    }
}

/// 64 lowercase hex digits and a newline.
fn parse_mac(stdout: &[u8]) -> Option<Mac> {
    let text = stdout.strip_suffix(b"\n").unwrap_or(stdout);
    if text.len() != 64 {
        return None;
    }
    let mut mac = Zeroizing::new([0u8; 32]);
    let (pairs, _) = text.as_chunks::<2>();
    for (byte, pair) in mac.iter_mut().zip(pairs) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(mac)
}

fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The first line of stderr, short, for logs: pkexec and the helper write
/// one line, never a secret.
fn first_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().next().unwrap_or("").trim();
    line.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &[u8] = b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n";

    #[test]
    fn success_reads_the_mac() {
        let mac = outcome(Some(0), LINE, b"").unwrap();
        let expected: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(*mac, expected);
        // Without the newline too.
        assert!(outcome(Some(0), &LINE[..64], b"").is_ok());
    }

    #[test]
    fn a_malformed_answer_fails() {
        for stdout in [
            &b""[..],
            &LINE[..63],
            b"000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F\n",
            b"zz0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n",
        ] {
            assert!(matches!(
                outcome(Some(0), stdout, b""),
                Err(Error::Failed(_))
            ));
        }
    }

    #[test]
    fn pkexec_codes() {
        assert_eq!(
            outcome(
                Some(126),
                b"",
                b"Error executing command as another user: Request dismissed"
            )
            .unwrap_err(),
            Error::Cancelled
        );
        assert_eq!(
            outcome(
                Some(127),
                b"",
                b"Error executing command as another user: No authentication agent found.\n"
            )
            .unwrap_err(),
            Error::Unavailable(NO_AGENT.into())
        );
        assert_eq!(
            outcome(
                Some(127),
                b"",
                b"Error executing command as another user: Not authorized\n\nThis incident has been reported.\n"
            )
            .unwrap_err(),
            Error::Failed("the system didn't confirm it's you".into())
        );
        assert_eq!(
            outcome(Some(127), b"", b"pkexec must be setuid root\n").unwrap_err(),
            Error::Failed("pkexec: pkexec must be setuid root".into())
        );
        assert!(matches!(outcome(None, b"", b""), Err(Error::Failed(_))));
    }

    #[test]
    fn helper_codes() {
        let folder = outcome(
            Some(78),
            b"",
            b"unlock-helper: /var/lib/ssh-key-manager: No such file or directory\n",
        );
        assert!(matches!(folder, Err(Error::Unavailable(why)) if why.contains("reinstall")));
        for code in [64, 65, 74, 77, 3] {
            assert!(matches!(
                outcome(Some(code), b"", b"unlock-helper: x\n"),
                Err(Error::Failed(_))
            ));
        }
    }

    #[test]
    fn stderr_details_are_one_short_line() {
        let long = format!("{}\nsecond line", "x".repeat(500));
        let error = outcome(Some(5), b"", long.as_bytes()).unwrap_err();
        let Error::Failed(message) = error else {
            panic!("{error:?}")
        };
        assert!(message.len() < 260);
        assert!(!message.contains("second line"));
    }
}
