//! `unlock-helper`: see the library's documentation. Prints one line (the
//! MAC in hex) and exits 0, or prints why on stderr and exits with
//! [`Failure::exit_code`].

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    unix::main()
}

/// Only Linux has the polkit dialog it answers after.
#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("unlock-helper: only for Linux");
    std::process::ExitCode::FAILURE
}

#[cfg(unix)]
mod unix {
    use std::io::Write;
    use std::path::Path;
    use std::process::ExitCode;

    use sshkm_unlock_helper::{Failure, STATE_DIR, run};

    pub fn main() -> ExitCode {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let result = euid().and_then(|euid| {
            run(
                &args,
                std::env::var_os("PKEXEC_UID").as_deref(),
                euid,
                std::io::stdin().lock(),
                Path::new(STATE_DIR),
            )
        });
        match result {
            Ok(line) => {
                let mut out = std::io::stdout().lock();
                if out
                    .write_all(line.as_bytes())
                    .and_then(|()| out.flush())
                    .is_err()
                {
                    return ExitCode::from(Failure::Io(String::new()).exit_code());
                }
                ExitCode::SUCCESS
            }
            Err(failure) => {
                eprintln!("unlock-helper: {failure}");
                ExitCode::from(failure.exit_code())
            }
        }
    }

    /// The effective uid, from `/proc` (no `libc`, no `unsafe`).
    fn euid() -> Result<u32, Failure> {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| Failure::Io(format!("/proc/self/status: {e}")))?;
        effective_uid(&status).ok_or_else(|| Failure::Io("no Uid line in /proc/self/status".into()))
    }

    /// The second field of the `Uid:` line (real, effective, saved, fs).
    fn effective_uid(status: &str) -> Option<u32> {
        let line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
        line.split_whitespace().nth(1)?.parse().ok()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn reads_the_effective_uid() {
            let status =
                "Name:\tunlock-helper\nUid:\t1000\t998\t998\t998\nGid:\t1000\t998\t998\t998\n";
            assert_eq!(effective_uid(status), Some(998));
            assert_eq!(effective_uid("Name:\tx\n"), None);
            assert_eq!(effective_uid("Uid:\t1000\n"), None);
        }
    }
}
