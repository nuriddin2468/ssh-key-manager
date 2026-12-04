//! Where a phone gets the app: "No app on the phone yet?" in "Add a phone"
//! and "Get it from my phone". The page is a constant, never something read
//! from the network, and the fingerprint is the release key's as pinned in
//! the repository (`mobile/android/signing-certificate.txt`), built in.

use serde::Serialize;

use super::invite::draw;
use crate::error::AppResult;

/// The latest release's page, where the Android APK is.
pub const RELEASES_PAGE: &str = "https://github.com/nuriddin2468/ssh-key-manager/releases/latest";

/// The file every release's APK is checked against before it is published.
const PINNED: &str = include_str!("../../../mobile/android/signing-certificate.txt");

/// The QR code of the latest release's page, drawn as the pairing code is,
/// its address, and what signs the APK there.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, export_to = crate::types::BINDINGS))]
pub struct GetApp {
    pub url: String,
    pub size: u32,
    pub path: String,
    /// SHA-256 of the certificate that signs the APK, as `AB:CD:…`; none
    /// while no release key is pinned.
    pub fingerprint: Option<String>,
}

pub fn get_app() -> AppResult<GetApp> {
    let (size, path) = draw(RELEASES_PAGE)?;
    Ok(GetApp {
        url: RELEASES_PAGE.to_owned(),
        size,
        path,
        fingerprint: fingerprint(PINNED),
    })
}

/// The pinned fingerprint read as the release check reads it
/// (`.github/scripts/android_release.sh`): the first line that isn't a
/// comment, without spaces and colons. In pairs of capitals, or none when
/// there is no such line or it isn't a SHA-256.
fn fingerprint(file: &str) -> Option<String> {
    let hex: String = file
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(|line| {
            line.chars()
                .filter(|c| !matches!(c, ' ' | '\t' | '\r' | ':'))
                .collect::<String>()
        })
        .find(|line| !line.is_empty())?;
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let digits: Vec<char> = hex.to_ascii_uppercase().chars().collect();
    let pairs: Vec<String> = digits.chunks(2).map(|pair| pair.iter().collect()).collect();
    Some(pairs.join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn the_page_is_the_latest_release_of_this_repository() {
        let app = get_app().unwrap();
        assert_eq!(
            app.url,
            "https://github.com/nuriddin2468/ssh-key-manager/releases/latest"
        );
        assert!(app.size >= 21 && !app.path.is_empty());
        // Whatever the repository pins, it reads as the release check does.
        assert_eq!(app.fingerprint, fingerprint(PINNED));
    }

    #[test]
    fn reads_the_pin_as_the_release_check_does() {
        let pairs = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF";
        assert_eq!(
            fingerprint(&format!("# a comment\n\n{SHA}\n")).as_deref(),
            Some(pairs)
        );
        assert_eq!(
            fingerprint(&format!("  # indented\n{pairs}\r\n")).as_deref(),
            Some(pairs)
        );
        assert_eq!(
            fingerprint(&format!("{}\n", pairs.replace(':', " "))).as_deref(),
            Some(pairs)
        );
        // The first line counts, as the release check reads only it.
        assert_eq!(
            fingerprint(&format!("{SHA}\nffff\n")).as_deref(),
            Some(pairs)
        );
        assert_eq!(fingerprint(&format!("ffff\n{SHA}\n")), None);
    }

    #[test]
    fn nothing_when_nothing_is_pinned() {
        assert_eq!(fingerprint(""), None);
        assert_eq!(fingerprint("# Not set yet.\n#\n"), None);
        assert_eq!(fingerprint(&SHA[..62]), None);
        assert_eq!(fingerprint(&format!("{SHA}00")), None);
        assert_eq!(fingerprint(&SHA.replace('0', "g")), None);
    }
}
