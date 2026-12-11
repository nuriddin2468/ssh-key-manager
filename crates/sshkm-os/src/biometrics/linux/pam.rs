//! Whether polkit's PAM stack asks for a fingerprint: an `auth` line with
//! `pam_fprintd.so` in `polkit-1`, following `@include` (Debian, Ubuntu),
//! `include` and `substack` (Fedora's `system-auth`).
//!
//! Only the wording depends on it ("fingerprint" instead of "system
//! password"); nothing is decided by it.

use std::collections::HashSet;
use std::path::Path;

/// Where PAM looks for service files: the admin's, then the vendor's.
pub(super) const DIRS: [&str; 3] = ["/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d"];
/// polkit's PAM service.
pub(super) const SERVICE: &str = "polkit-1";
const MODULE: &str = "pam_fprintd.so";
/// Deeper than any real stack; stops runaway includes.
const MAX_DEPTH: usize = 8;

/// Whether `service` in the first of `dirs` that has it uses fprintd for
/// `auth`.
pub(super) fn uses_fprintd(dirs: &[&Path], service: &str) -> bool {
    let mut seen = HashSet::new();
    walk(dirs, service, 0, &mut seen)
}

fn walk(dirs: &[&Path], service: &str, depth: usize, seen: &mut HashSet<String>) -> bool {
    // A service name is a file name, never a path.
    if depth > MAX_DEPTH || service.contains('/') || !seen.insert(service.to_owned()) {
        return false;
    }
    let Some(text) = dirs
        .iter()
        .find_map(|dir| std::fs::read_to_string(dir.join(service)).ok())
    else {
        return false;
    };
    logical_lines(&text).iter().any(|line| {
        let fields = fields(line);
        match fields.as_slice() {
            [include, target, ..] if *include == "@include" => walk(dirs, target, depth + 1, seen),
            [kind, control, module, ..] if kind.trim_start_matches('-') == "auth" => {
                if *control == "include" || *control == "substack" {
                    walk(dirs, module, depth + 1, seen)
                } else {
                    module.rsplit('/').next() == Some(MODULE)
                }
            }
            _ => false,
        }
    })
}

/// Lines without comments, with `\`-continued lines joined.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("");
        if let Some(head) = line.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
            continue;
        }
        current.push_str(line);
        if !current.trim().is_empty() {
            lines.push(std::mem::take(&mut current));
        }
        current.clear();
    }
    if !current.trim().is_empty() {
        lines.push(current);
    }
    lines
}

/// Whitespace-separated fields, where a `[…]` control with spaces inside is
/// one field.
fn fields(line: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() {
        let end = if rest.starts_with('[') {
            rest.find(']').map_or(rest.len(), |i| i + 1)
        } else {
            rest.find(char::is_whitespace).unwrap_or(rest.len())
        };
        fields.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        dir
    }

    fn check(dir: &tempfile::TempDir) -> bool {
        uses_fprintd(&[dir.path()], SERVICE)
    }

    const UBUNTU_POLKIT: &str = "#%PAM-1.0\n\n@include common-auth\n@include common-account\n@include common-password\nsession       required   pam_env.so readenv=1 user_readenv=0\n@include common-session-noninteractive\n";

    #[test]
    fn ubuntu_with_fingerprint_login() {
        let dir = stack(&[
            ("polkit-1", UBUNTU_POLKIT),
            (
                "common-auth",
                "auth\t[success=2 default=ignore]\tpam_fprintd.so max-tries=1 timeout=10 # debug\nauth\t[success=1 default=ignore]\tpam_unix.so nullok try_first_pass\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n",
            ),
            ("common-account", "account required pam_unix.so\n"),
        ]);
        assert!(check(&dir));
    }

    #[test]
    fn ubuntu_without_it() {
        let dir = stack(&[
            ("polkit-1", UBUNTU_POLKIT),
            (
                "common-auth",
                "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\n",
            ),
        ]);
        assert!(!check(&dir));
    }

    #[test]
    fn fedora_authselect_with_fingerprint() {
        let dir = stack(&[
            (
                "polkit-1",
                "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    include      system-auth\n",
            ),
            (
                "system-auth",
                "auth        required                                     pam_env.so\nauth        required                                     pam_faildelay.so delay=2000000\nauth        [success=1 default=ignore]                   pam_succeed_if.so service notin login:gdm:xdm:kdm:xscreensaver:gnome-screensaver:kscreensaver quiet use_uid\nauth        [success=done ignore=ignore default=bad]     pam_selinux_permit.so\nauth        sufficient                                   pam_fprintd.so\nauth        sufficient                                   pam_unix.so nullok\n",
            ),
        ]);
        assert!(check(&dir));
    }

    #[test]
    fn a_substack_and_a_full_module_path_count() {
        let dir = stack(&[
            ("polkit-1", "-auth substack fingerprint\n"),
            (
                "fingerprint",
                "auth sufficient /usr/lib/x86_64-linux-gnu/security/pam_fprintd.so\n",
            ),
        ]);
        assert!(check(&dir));
    }

    #[test]
    fn comments_other_types_and_other_modules_do_not_count() {
        for text in [
            "#auth sufficient pam_fprintd.so\n",
            "  # auth sufficient pam_fprintd.so\n",
            "account sufficient pam_fprintd.so\n",
            "auth sufficient pam_fprintd.so.bak\n",
            "auth sufficient pam_unix.so pam_fprintd.so\n",
            "@include\n",
        ] {
            let dir = stack(&[("polkit-1", text)]);
            assert!(!check(&dir), "{text:?}");
        }
    }

    #[test]
    fn continued_lines_and_bracketed_controls() {
        let dir = stack(&[(
            "polkit-1",
            "auth [success=2 \\\n default=ignore] pam_fprintd.so\n",
        )]);
        assert!(check(&dir));
    }

    #[test]
    fn include_loops_and_paths_end() {
        let dir = stack(&[
            ("polkit-1", "@include a\n"),
            ("a", "@include b\n"),
            ("b", "@include a\nauth include ../polkit-1\n"),
        ]);
        assert!(!check(&dir));
    }

    #[test]
    fn the_vendor_folder_is_used_when_the_admin_has_no_file() {
        let admin = stack(&[]);
        let vendor = stack(&[("polkit-1", "auth sufficient pam_fprintd.so\n")]);
        assert!(uses_fprintd(&[admin.path(), vendor.path()], SERVICE));
        // The admin's file wins when there is one.
        let admin = stack(&[("polkit-1", "auth required pam_unix.so\n")]);
        assert!(!uses_fprintd(&[admin.path(), vendor.path()], SERVICE));
    }

    #[test]
    fn no_stack_no_fingerprint() {
        let dir = stack(&[]);
        assert!(!check(&dir));
    }
}
