//! The phone app's update check: what `latest-android.json`, attached to each
//! GitHub release, says about the newest version.
//!
//! The file isn't signed: anyone between the phone and GitHub could only
//! change it by breaking TLS, but the app still treats it as untrusted. It
//! is read here strictly and within bounds, and nothing in it is acted on
//! without the checks the app makes afterwards: the APK it names must have
//! the SHA-256 written here, be this app, of the version written here, newer
//! than the installed one, and signed by the same certificate as the
//! installed app, which must be the one written here too. The only thing the
//! file decides alone is the text the phone shows.
//!
//! The release workflow writes it (`.github/workflows/release.yml`, the
//! `publish` job):
//!
//! ```json
//! {
//!   "version": "0.12.0",
//!   "versionCode": 12000,
//!   "apk": {
//!     "url": "https://github.com/nuriddin2468/ssh-key-manager/releases/download/v0.12.0/ssh-key-manager-android-0.12.0.apk",
//!     "size": 15322439,
//!     "sha256": "…64 hex digits…"
//!   },
//!   "certificateSha256": "…64 hex digits…",
//!   "releases": [
//!     { "version": "0.12.0", "date": "2026-12-10", "changes": [
//!       { "kind": "new", "en": "…", "ru": "…", "uz": "…" } ] }
//!   ]
//! }
//! ```
//!
//! `releases` are the last releases' notes, newest first, as the desktop
//! app's `latest.json` carries them. They are only shown, so they are read
//! leniently: a note of a kind this version doesn't know is shown without
//! its label, a note or release out of shape or past the limits below is
//! shortened or left out, and nothing in them refuses the update. Whatever a
//! later release puts there, phones of this version still update. Fields not
//! named here are ignored too.

use serde::Deserialize;
use sshkm_core::ErrorCode;

use crate::CoreError;

/// The most a manifest may weigh; the app stops reading after this.
pub const MANIFEST_MAX_BYTES: u64 = 256 * 1024;
/// The largest APK a manifest may name.
const APK_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// At most this many releases' notes are shown, and changes of each; the
/// rest are left out.
const RELEASES_MAX: usize = 20;
const CHANGES_MAX: usize = 100;
/// A note's length in one language, in characters, past which it is
/// shortened (the changelog's notes are at most 400).
const TEXT_MAX: usize = 1000;

/// The newest version, when it is newer than the installed one.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AppUpdate {
    /// `major.minor.patch`.
    pub version: String,
    /// Android's version code of it: `major × 1 000 000 + minor × 1 000 + patch`.
    pub version_code: u32,
    /// Where the APK is: under the prefix the app gave, for this version.
    pub apk_url: String,
    /// The APK's size in bytes; the download stops past it.
    pub apk_size: u64,
    /// The APK's SHA-256, 64 lowercase hex digits.
    pub apk_sha256: String,
    /// The SHA-256 of the certificate that signs the APK, 64 lowercase hex
    /// digits.
    pub certificate_sha256: String,
    /// The notes of each release newer than the installed one, newest first,
    /// in the language asked for (English where a note has none).
    pub releases: Vec<UpdateNotes>,
}

/// One release's notes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UpdateNotes {
    pub version: String,
    /// `YYYY-MM-DD`.
    pub date: String,
    pub changes: Vec<UpdateChange>,
}

/// One note.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UpdateChange {
    pub kind: ChangeKind,
    pub text: String,
}

/// What a note is about, as in `changelog/README.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, uniffi::Enum)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Notice,
    Security,
    New,
    Improved,
    Fixed,
    /// A kind added after this version: the note is shown without a label.
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    version: String,
    version_code: u32,
    apk: Apk,
    certificate_sha256: String,
    /// Read by [`notes`], leniently.
    #[serde(default)]
    releases: serde_json::Value,
}

#[derive(Deserialize)]
struct Apk {
    url: String,
    size: u64,
    sha256: String,
}

/// Reads a manifest the app downloaded. `apk_prefix` is where APKs must be,
/// ending in `/`: the release's `…/releases/download/` on GitHub; the APK
/// must be `<prefix>v<version>/ssh-key-manager-android-<version>.apk`.
/// Returns nothing when the manifest's version isn't newer than
/// `installed_version_code`, and fails when what it says about the APK is
/// out of shape or bounds (never because of the notes). `language` is the
/// phone's (`en`, `ru`, `uz`; others read English).
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "UniFFI hands arguments over as owned values"
)]
pub fn read_app_update(
    manifest: Vec<u8>,
    apk_prefix: String,
    installed_version_code: u32,
    language: String,
) -> Result<Option<AppUpdate>, CoreError> {
    if manifest.len() as u64 > MANIFEST_MAX_BYTES {
        return Err(refused(format!(
            "the manifest is over {MANIFEST_MAX_BYTES} bytes"
        )));
    }
    let parsed: Manifest = serde_json::from_slice(&manifest)
        .map_err(|error| refused(format!("the manifest: {error}")))?;

    let offered = version_code(&parsed.version)
        .ok_or_else(|| refused(format!("not a version: {:?}", parsed.version)))?;
    if parsed.version_code != offered {
        return Err(refused(format!(
            "versionCode {} isn't {}'s ({offered})",
            parsed.version_code, parsed.version
        )));
    }
    let expected = format!(
        "{apk_prefix}v{0}/ssh-key-manager-android-{0}.apk",
        parsed.version
    );
    if !apk_prefix.ends_with('/') || parsed.apk.url != expected {
        return Err(refused(format!(
            "the APK isn't at {expected}: {:?}",
            parsed.apk.url
        )));
    }
    if !(1..=APK_MAX_BYTES).contains(&parsed.apk.size) {
        return Err(refused(format!("an APK of {} bytes", parsed.apk.size)));
    }
    if !is_sha256(&parsed.apk.sha256) || !is_sha256(&parsed.certificate_sha256) {
        return Err(refused(
            "a SHA-256 that isn't 64 lowercase hex digits".to_owned(),
        ));
    }
    if offered <= installed_version_code {
        return Ok(None);
    }
    let releases = notes(&parsed.releases, installed_version_code, offered, &language);
    Ok(Some(AppUpdate {
        version: parsed.version,
        version_code: offered,
        apk_url: parsed.apk.url,
        apk_size: parsed.apk.size,
        apk_sha256: parsed.apk.sha256,
        certificate_sha256: parsed.certificate_sha256,
        releases,
    }))
}

/// The notes of the releases the phone doesn't have yet, up to the one
/// offered, newest first: at most [`RELEASES_MAX`], each with at most
/// [`CHANGES_MAX`] notes of at most [`TEXT_MAX`] characters. A release
/// without a version or date as the changelog writes them, or a note
/// without text, is left out; so is anything else in the wrong shape.
fn notes(
    releases: &serde_json::Value,
    installed: u32,
    offered: u32,
    language: &str,
) -> Vec<UpdateNotes> {
    let Some(releases) = releases.as_array() else {
        return Vec::new();
    };
    releases
        .iter()
        .filter_map(|release| {
            let version = release.get("version")?.as_str()?;
            let code = version_code(version)?;
            let date = release.get("date")?.as_str().filter(|date| is_date(date))?;
            (code > installed && code <= offered).then(|| UpdateNotes {
                version: version.to_owned(),
                date: date.to_owned(),
                changes: release
                    .get("changes")
                    .and_then(serde_json::Value::as_array)
                    .map(|changes| {
                        changes
                            .iter()
                            .filter_map(|change| note(change, language))
                            .take(CHANGES_MAX)
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
        .take(RELEASES_MAX)
        .collect()
}

/// One note in `language`, or in English where it has none in it.
fn note(change: &serde_json::Value, language: &str) -> Option<UpdateChange> {
    let text = |key: &str| {
        change
            .get(key)?
            .as_str()
            .filter(|text| !text.trim().is_empty())
    };
    let text = match language {
        "ru" | "uz" => text(language),
        _ => None,
    }
    .or_else(|| text("en"))?;
    let kind = change
        .get("kind")
        .and_then(|kind| ChangeKind::deserialize(kind).ok())
        .unwrap_or(ChangeKind::Other);
    Some(UpdateChange {
        kind,
        text: shortened(text),
    })
}

/// `text`, or its first [`TEXT_MAX`] characters, the last one "…".
fn shortened(text: &str) -> String {
    if text.chars().count() <= TEXT_MAX {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(TEXT_MAX - 1).collect();
    short.push('…');
    short
}

/// Android's version code of `major.minor.patch`, as the app's build
/// computes it; `None` for anything else (each part 0 to 999, no leading
/// zeros).
fn version_code(version: &str) -> Option<u32> {
    let mut parts = version.split('.');
    let mut code = 0u32;
    for _ in 0..3 {
        let part = parts.next()?;
        let well_formed = !part.is_empty()
            && part.len() <= 3
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'));
        if !well_formed {
            return None;
        }
        code = code * 1000 + part.parse::<u32>().ok()?;
    }
    parts.next().is_none().then_some(code)
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

fn refused(detail: String) -> CoreError {
    CoreError::Failed {
        code: ErrorCode::Parse,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "https://github.com/nuriddin2468/ssh-key-manager/releases/download/";
    const SHA: &str = "2a7eb3dbe0ecb5e8c620d05f514101072133c4ef83fc3825fee399a3082894d1";
    const CERT: &str = "a40c9f4db9eee7bdb999daddb5d5f53f917c4031f2a50272e629ee9ace0a860f";

    fn manifest() -> serde_json::Value {
        serde_json::json!({
            "version": "0.12.0",
            "versionCode": 12000,
            "apk": {
                "url": format!("{PREFIX}v0.12.0/ssh-key-manager-android-0.12.0.apk"),
                "size": 15_322_439,
                "sha256": SHA,
            },
            "certificateSha256": CERT,
            "releases": [
                { "version": "0.12.0", "date": "2026-12-10", "changes": [
                    { "kind": "new", "en": "Updates", "ru": "Обновления", "uz": "" },
                    { "kind": "security", "en": "Safer" },
                ] },
                { "version": "0.11.0", "date": "2026-11-13", "changes": [
                    { "kind": "fixed", "en": "Older" },
                ] },
            ],
            "somethingLater": { "ignored": true },
        })
    }

    fn read(
        value: &serde_json::Value,
        installed: u32,
        language: &str,
    ) -> Result<Option<AppUpdate>, CoreError> {
        read_app_update(
            serde_json::to_vec(value).unwrap(),
            PREFIX.to_owned(),
            installed,
            language.to_owned(),
        )
    }

    fn refused_with(value: &serde_json::Value) -> String {
        match read(value, 11000, "en") {
            Err(CoreError::Failed {
                code: ErrorCode::Parse,
                detail,
            }) => detail,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn reads_a_newer_version_with_the_notes_since_the_installed_one() {
        let update = read(&manifest(), 11000, "ru").unwrap().unwrap();
        assert_eq!(update.version, "0.12.0");
        assert_eq!(update.version_code, 12000);
        assert_eq!(update.apk_size, 15_322_439);
        assert_eq!(update.apk_sha256, SHA);
        assert_eq!(update.certificate_sha256, CERT);
        assert_eq!(update.releases.len(), 1, "0.11.0 is the installed one");
        let changes = &update.releases[0].changes;
        assert_eq!(
            changes[0],
            UpdateChange {
                kind: ChangeKind::New,
                text: "Обновления".to_owned()
            }
        );
        // No Russian: English.
        assert_eq!(
            changes[1],
            UpdateChange {
                kind: ChangeKind::Security,
                text: "Safer".to_owned()
            }
        );
        // Uzbek left empty, another language: English.
        let uz = read(&manifest(), 11000, "uz").unwrap().unwrap();
        assert_eq!(uz.releases[0].changes[0].text, "Updates");
        let other = read(&manifest(), 11000, "de").unwrap().unwrap();
        assert_eq!(other.releases[0].changes[0].text, "Updates");
        // Two versions behind: both releases' notes.
        assert_eq!(
            read(&manifest(), 10000, "en")
                .unwrap()
                .unwrap()
                .releases
                .len(),
            2
        );
    }

    #[test]
    fn nothing_when_the_installed_version_is_as_new_or_newer() {
        assert_eq!(read(&manifest(), 12000, "en").unwrap(), None);
        assert_eq!(read(&manifest(), 12001, "en").unwrap(), None);
        assert_eq!(read(&manifest(), 1_000_000, "en").unwrap(), None);
    }

    #[test]
    fn version_codes() {
        assert_eq!(version_code("0.12.0"), Some(12000));
        assert_eq!(version_code("1.2.3"), Some(1_002_003));
        assert_eq!(version_code("999.999.999"), Some(999_999_999));
        for bad in [
            "", "1", "1.2", "1.2.3.4", "1.2.x", "1.02.3", "1000.0.0", "-1.2.3", "1.2.3 ", " 1.2.3",
            "1..3", "v1.2.3", "+1.2.3",
        ] {
            assert_eq!(version_code(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn refuses_a_version_code_that_isnt_the_versions() {
        let mut value = manifest();
        value["versionCode"] = serde_json::json!(99999);
        assert!(refused_with(&value).contains("versionCode"));
        value["version"] = serde_json::json!("0.12");
        assert!(refused_with(&value).contains("not a version"));
    }

    #[test]
    fn refuses_an_apk_anywhere_else() {
        for url in [
            "https://example.com/v0.12.0/ssh-key-manager-android-0.12.0.apk",
            "http://github.com/nuriddin2468/ssh-key-manager/releases/download/v0.12.0/ssh-key-manager-android-0.12.0.apk",
            "https://github.com/nuriddin2468/ssh-key-manager/releases/download/v0.11.0/ssh-key-manager-android-0.12.0.apk",
            "https://github.com/nuriddin2468/ssh-key-manager/releases/download/v0.12.0/ssh-key-manager-android-0.12.0.apk?x=1",
            "https://github.com/nuriddin2468/ssh-key-manager/releases/download/v0.12.0/../../../../evil/x.apk",
            "https://github.com.evil.example/nuriddin2468/ssh-key-manager/releases/download/v0.12.0/ssh-key-manager-android-0.12.0.apk",
            "https://github.com/someone-else/ssh-key-manager/releases/download/v0.12.0/ssh-key-manager-android-0.12.0.apk",
            "https://github.com/nuriddin2468/ssh-key-manager/releases/download/v0.12.0/ssh-key-manager-android-0.12.0.APK",
            "",
        ] {
            let mut value = manifest();
            value["apk"]["url"] = serde_json::json!(url);
            assert!(refused_with(&value).contains("the APK isn't at"), "{url}");
        }
        // A prefix without its slash is the app's mistake, refused too.
        let value = manifest();
        let error = read_app_update(
            serde_json::to_vec(&value).unwrap(),
            PREFIX.trim_end_matches('/').to_owned(),
            11000,
            "en".to_owned(),
        );
        assert!(error.is_err());
    }

    #[test]
    fn refuses_bad_sizes_and_digests() {
        for size in [
            serde_json::json!(0),
            serde_json::json!(APK_MAX_BYTES + 1),
            serde_json::json!(-1),
            serde_json::json!("1"),
        ] {
            let mut value = manifest();
            value["apk"]["size"] = size;
            refused_with(&value);
        }
        for digest in [
            &SHA[1..],
            &SHA.to_uppercase(),
            &format!("{SHA}0"),
            &SHA.replace('a', "g"),
            "",
        ] {
            let mut value = manifest();
            value["apk"]["sha256"] = serde_json::json!(digest);
            assert!(refused_with(&value).contains("SHA-256"), "{digest}");
            let mut value = manifest();
            value["certificateSha256"] = serde_json::json!(digest);
            assert!(refused_with(&value).contains("SHA-256"), "{digest}");
        }
    }

    /// The update, read by a phone of 0.11.0 in `language`, whatever the notes say.
    fn offered(value: &serde_json::Value, language: &str) -> AppUpdate {
        read(value, 11000, language)
            .expect("notes never refuse the update")
            .expect("0.12.0 is newer")
    }

    #[test]
    fn notes_past_the_limits_are_shortened_or_left_out() {
        // A note too long: its first TEXT_MAX characters, the last one "…".
        let mut value = manifest();
        value["releases"][0]["changes"][0]["en"] = serde_json::json!("x".repeat(TEXT_MAX + 1));
        let text = &offered(&value, "en").releases[0].changes[0].text;
        assert_eq!(text.chars().count(), TEXT_MAX);
        assert!(text.ends_with("x…"));
        // Counted in characters: 1000 Cyrillic letters (2000 bytes) are kept whole.
        let mut value = manifest();
        value["releases"][0]["changes"][0]["ru"] = serde_json::json!("ж".repeat(TEXT_MAX));
        assert_eq!(
            offered(&value, "ru").releases[0].changes[0].text,
            "ж".repeat(TEXT_MAX)
        );

        // Too many changes: the first CHANGES_MAX.
        let mut value = manifest();
        value["releases"][0]["changes"] = serde_json::json!(
            (0..CHANGES_MAX + 5)
                .map(|n| serde_json::json!({ "kind": "new", "en": format!("{n}") }))
                .collect::<Vec<_>>()
        );
        let changes = &offered(&value, "en").releases[0].changes;
        assert_eq!(changes.len(), CHANGES_MAX);
        assert_eq!(
            changes[CHANGES_MAX - 1].text,
            format!("{}", CHANGES_MAX - 1)
        );

        // Too many releases: the newest RELEASES_MAX.
        let mut value = manifest();
        value["releases"] = serde_json::json!(
            (0..RELEASES_MAX + 5)
                .map(|n| serde_json::json!({
                    "version": format!("0.11.{}", 100 - n),
                    "date": "2026-12-01",
                    "changes": [{ "kind": "fixed", "en": "x" }],
                }))
                .collect::<Vec<_>>()
        );
        let releases = offered(&value, "en").releases;
        assert_eq!(releases.len(), RELEASES_MAX);
        assert_eq!(releases[0].version, "0.11.100");
    }

    #[test]
    fn a_kind_added_later_is_a_note_without_a_label() {
        for kind in [
            serde_json::json!("deprecated"),
            serde_json::json!(""),
            serde_json::json!(7),
            serde_json::Value::Null,
        ] {
            let mut value = manifest();
            value["releases"][0]["changes"][0]["kind"] = kind.clone();
            let change = &offered(&value, "ru").releases[0].changes[0];
            assert_eq!(change.kind, ChangeKind::Other, "{kind}");
            assert_eq!(change.text, "Обновления");
        }
        let mut value = manifest();
        value["releases"][0]["changes"][0]
            .as_object_mut()
            .unwrap()
            .remove("kind");
        assert_eq!(
            offered(&value, "en").releases[0].changes[0].kind,
            ChangeKind::Other
        );
    }

    #[test]
    fn notes_out_of_shape_are_left_out_never_the_update() {
        // Releases without a version or a date as the changelog writes them.
        for (key, bad) in [
            ("version", serde_json::json!("next")),
            ("version", serde_json::json!(12)),
            ("date", serde_json::json!("10.12.2026")),
            ("date", serde_json::Value::Null),
        ] {
            let mut value = manifest();
            value["releases"][0][key] = bad.clone();
            assert!(offered(&value, "en").releases.is_empty(), "{key}: {bad}");
        }
        // Notes without text, or with text that isn't text.
        let mut value = manifest();
        value["releases"][0]["changes"] = serde_json::json!([
            { "kind": "new", "en": "" },
            { "kind": "new", "en": "  " },
            { "kind": "new", "en": 5 },
            { "kind": "new" },
            "a note that isn't an object",
            { "kind": "fixed", "en": "Kept" },
        ]);
        let changes = offered(&value, "en").releases[0].changes.clone();
        assert_eq!(
            changes,
            [UpdateChange {
                kind: ChangeKind::Fixed,
                text: "Kept".to_owned()
            }]
        );
        // A release whose changes aren't a list: the release, without notes.
        let mut value = manifest();
        value["releases"][0]["changes"] = serde_json::json!({ "en": "x" });
        let update = offered(&value, "en");
        assert_eq!(update.releases[0].version, "0.12.0");
        assert_eq!(update.releases[0].changes, Vec::<UpdateChange>::new());
        // Releases that aren't a list, or nothing at all.
        for releases in [
            serde_json::json!({ "0.12.0": [] }),
            serde_json::json!("notes"),
            serde_json::Value::Null,
            serde_json::json!([1, "two", null, []]),
        ] {
            let mut value = manifest();
            value["releases"] = releases.clone();
            assert!(offered(&value, "en").releases.is_empty(), "{releases}");
        }
        let mut value = manifest();
        value.as_object_mut().unwrap().remove("releases");
        assert_eq!(offered(&value, "en").releases, Vec::<UpdateNotes>::new());
    }

    #[test]
    fn refuses_what_isnt_a_manifest() {
        for bytes in [
            &b""[..],
            b"null",
            b"[]",
            b"{}",
            b"{\"version\":\"0.12.0\"}",
            b"\xff\xfe",
        ] {
            assert!(
                read_app_update(bytes.to_vec(), PREFIX.to_owned(), 11000, "en".to_owned()).is_err(),
                "{bytes:?}"
            );
        }
        let mut big = serde_json::to_vec(&manifest()).unwrap();
        big.truncate(big.len() - 1);
        big.extend(std::iter::repeat_n(
            b' ',
            usize::try_from(MANIFEST_MAX_BYTES).unwrap(),
        ));
        big.push(b'}');
        let error = read_app_update(big, PREFIX.to_owned(), 11000, "en".to_owned()).unwrap_err();
        assert!(error.to_string().contains("over"));
    }

    #[test]
    fn notes_of_versions_past_the_offered_one_are_left_out() {
        let mut value = manifest();
        value["releases"][0]["version"] = serde_json::json!("0.13.0");
        let update = read(&value, 10000, "en").unwrap().unwrap();
        assert_eq!(
            update
                .releases
                .iter()
                .map(|r| r.version.as_str())
                .collect::<Vec<_>>(),
            ["0.11.0"]
        );
    }
}
