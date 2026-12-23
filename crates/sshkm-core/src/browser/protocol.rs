//! The messages between the browser extension and the app, as JSON.
//!
//! The extension talks to the native messaging host, which passes each
//! message on unchanged, wrapped as `{"caller": "<extension origin>",
//! "message": …}` ([`Envelope`]). Only [`Message::Hello`], [`Message::Show`],
//! [`Message::Unlock`], [`Message::SameSite`] and pairing
//! ([`Message::PairStart`], [`Message::PairFinish`]) travel in the clear;
//! everything else is a [`Message::Request`] sealed with the paired browser's
//! keys ([`super::channel`]), whose opened payload is an [`Opened`] request.
//!
//! Requests are externally tagged (`{"fill": {…}}`, or `"status"`), so serde
//! reads a password straight into its [`SecretString`] without buffering the
//! message on the way.

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

/// The most a message may weigh, either way. Chrome refuses replies over
/// 1 MiB from a native host.
pub const MAX_MESSAGE: usize = 1024 * 1024;

/// What the native messaging host hands the app.
#[derive(Debug, Deserialize)]
pub struct Envelope {
    /// The extension's origin as the browser told the host:
    /// `chrome-extension://<id>/`, or the add-on id in Firefox.
    #[serde(default)]
    pub caller: String,
    pub message: Message,
}

/// A message from the extension.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Message {
    /// Is the app there, and is the vault locked? Needs no pairing.
    Hello,
    /// Bring the app's window forward on the vault, to unlock it.
    Show,
    /// Unlock the vault without the app's window: the app asks the user
    /// itself, with Touch ID or Windows Hello, or in a small window of its
    /// own. The answer comes back at once, before the user's. Needs no
    /// pairing; the master password never passes through the extension.
    Unlock,
    /// Does a page belong to another origin's site? Needs no pairing: the
    /// answer depends on the two names alone.
    SameSite(SameSite),
    /// Start pairing this browser: the app answers at once with the public
    /// key it made for this pairing ([`Reply::PairStarted`]). Unknown to apps
    /// before protocol 2, which answer `invalid`.
    PairStart(PairStart),
    /// Finish the pairing started with [`Message::PairStart`]: the
    /// extension's public key, which must match what it committed to. Waits
    /// until the user decides in the app.
    PairFinish(PairFinish),
    /// Pairing in one message, as extensions before protocol 2 ask for it.
    /// Refused ([`ReplyError::OutdatedExtension`]): its code covers only the
    /// extension's key.
    Pair(OldPair),
    /// A sealed request of a paired browser.
    Request(SealedRequest),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairStart {
    /// Random base64url id the extension made for this pairing.
    pub client_id: String,
    /// Base64 [`super::channel::pairing_commitment`] to the extension's
    /// public key, which it sends with [`Message::PairFinish`].
    pub commitment: String,
    /// The browser's name as the extension sees it, e.g. "Chrome".
    #[serde(default)]
    pub browser: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairFinish {
    /// The id the pairing started with.
    pub client_id: String,
    /// Base64 uncompressed P-256 public key.
    pub public_key: String,
    /// Base64 nonce that the sealed confirmation answers.
    pub nonce: String,
}

/// What the app reads of an old extension's pairing request: whom to tell
/// that the extension needs an update.
#[derive(Debug, Deserialize)]
pub struct OldPair {
    /// The browser's name as the extension sees it, e.g. "Chrome".
    #[serde(default)]
    pub browser: String,
}

/// Would a login of `origin` be offered on `page`? The extension asks before
/// it shows a save offer on a page other than the one the login was typed on.
#[derive(Debug, Deserialize)]
pub struct SameSite {
    pub origin: String,
    pub page: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedRequest {
    pub client_id: String,
    pub nonce: String,
    pub payload: String,
}

/// An opened request.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Opened {
    /// When the extension sent it, in milliseconds since 1970.
    pub sent_at: u64,
    pub action: Action,
}

/// What a paired browser asks.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    /// Checks that the pairing still works.
    Status,
    /// The logins for a page, without secrets.
    Logins { origin: String },
    /// The username and password of one login the user picked on the page.
    Fill {
        origin: String,
        #[serde(rename = "entryId")]
        entry_id: String,
    },
    /// The current 2FA code of one login of the page: the one the user
    /// picked in a code field's menu, or whose code the popup shows. Only the
    /// code leaves, never the secret it is made from. The user's yes to
    /// filling the login there covers it. Unknown to older apps, which answer
    /// `invalid`.
    Code {
        origin: String,
        #[serde(rename = "entryId")]
        entry_id: String,
        /// Whether to ask the user if they haven't allowed it yet. The popup
        /// first asks without: it shows at once only the codes the user
        /// allowed already ([`ReplyError::NotAllowed`] for the others).
        #[serde(default = "yes")]
        ask: bool,
    },
    /// Saves a 2FA secret the page gave the user to set 2FA up with, once
    /// they chose to: on a login of the page, or as a new login. The secret
    /// comes in and never goes out again: later requests get its codes.
    /// Unknown to older apps, which answer `invalid`.
    AddOtp {
        origin: String,
        /// An `otpauth://` URI or a base32 key.
        otp: SecretString,
        /// The login it goes to; a new one if there is none.
        #[serde(default, rename = "entryId")]
        entry_id: Option<String>,
        /// The username of a new login; may be empty.
        #[serde(default)]
        username: String,
        /// Replace another secret the login has ([`AddedOtp::Exists`]
        /// otherwise): the user was asked. The old one stays in the entry's
        /// history.
        #[serde(default)]
        replace: bool,
    },
    /// Whether a login typed into the page is new, changed or already saved.
    Check {
        origin: String,
        username: String,
        password: SecretString,
    },
    /// Saves a new login for the page.
    Save {
        origin: String,
        username: String,
        password: SecretString,
    },
    /// Forgets this browser's pairing: the extension's "Disconnect".
    Disconnect,
    /// Sets a new password on a login of the page.
    Update {
        origin: String,
        #[serde(rename = "entryId")]
        entry_id: String,
        password: SecretString,
    },
    /// Changes the username and/or the password of a login of the page,
    /// from the extension's popup. A value left out stays as it is.
    /// Unknown to older apps, which answer `invalid`.
    Edit {
        origin: String,
        #[serde(rename = "entryId")]
        entry_id: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<SecretString>,
    },
    /// Moves a login of the page to the vault's recycle bin. Unknown to
    /// older apps, which answer `invalid`.
    Remove {
        origin: String,
        #[serde(rename = "entryId")]
        entry_id: String,
    },
    /// Changes this browser's keys: a new ECDH exchange, as in pairing,
    /// over the sealed channel. The new keys open requests alongside the
    /// current ones until the browser first uses them; from then on the old
    /// ones are retired, and a request sealed with them shows that someone
    /// else holds a copy.
    Rekey {
        /// Base64 uncompressed P-256 public key.
        #[serde(rename = "publicKey")]
        public_key: String,
    },
}

fn yes() -> bool {
    true
}

/// Names a vault to the extension without giving its id: the start of a
/// SHA-256 over a label and the id, in hex. The extension keeps the one of
/// the vault it was connected to, so that once the app no longer knows it,
/// it can tell another vault being open from its connection being removed.
#[must_use]
pub fn vault_tag(vault_id: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::new()
        .chain_update(b"sshkm browser vault tag\0")
        .chain_update(vault_id.as_bytes())
        .finalize();
    digest[..16].iter().fold(String::new(), |mut tag, byte| {
        let _ = write!(tag, "{byte:02x}");
        tag
    })
}

/// A reply to the extension.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Reply {
    Hello {
        app: &'static str,
        version: String,
        protocol: u32,
        vault: VaultLock,
        /// Which vault is there ([`vault_tag`]); none without one.
        #[serde(rename = "vaultTag", skip_serializing_if = "Option::is_none")]
        vault_tag: Option<String>,
    },
    Shown,
    /// Answers [`Message::SameSite`].
    SameSite {
        same: bool,
    },
    /// Answers [`Message::PairStart`]: the app's public key for this
    /// pairing, uncompressed SEC1, base64.
    PairStarted {
        #[serde(rename = "publicKey")]
        public_key: String,
    },
    /// The pairing was approved. `payload` is a sealed [`PairedInfo`]
    /// answering the request's nonce; `public_key` is the one
    /// [`Reply::PairStarted`] gave.
    Paired {
        #[serde(rename = "publicKey")]
        public_key: String,
        nonce: String,
        payload: String,
    },
    /// A sealed answer to a [`Message::Request`].
    Response {
        nonce: String,
        payload: String,
    },
    Error {
        code: ReplyError,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultLock {
    /// No vault yet.
    Missing,
    Locked,
    Unlocked,
}

/// Why a message was not answered. None of these carries a secret, so they
/// travel in the clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ReplyError {
    /// The vault is locked, so pairings can't be checked: unlock it in the app.
    Locked,
    /// There is no vault yet.
    NoVault,
    /// No pairing with this client id in the open vault: revoked, or another
    /// vault.
    UnknownClient,
    /// The user declined the pairing, or filling the login.
    Denied,
    /// Nobody answered the pairing or the fill in time, or the request is
    /// too old.
    Expired,
    /// Another pairing, or another fill, is waiting for the user.
    Busy,
    /// The entry is gone or does not belong to the page.
    NotFound,
    /// Malformed, sealed with the wrong key, or replayed.
    Invalid,
    /// The vault could not be read or written.
    Failed,
    /// Sealed with keys this browser gave up, so someone else holds a copy
    /// of them: the app forgot the pairing. Connect again.
    Revoked,
    /// Too many logins checked or changed, fills asked about, key changes,
    /// pairings started, or windows and unlocks asked for, in the last
    /// minute.
    TooMany,
    /// The extension pairs the way versions before protocol 2 did: it needs
    /// an update.
    OutdatedExtension,
    /// The user hasn't allowed this login on this page yet, and the request
    /// said not to ask them ([`Action::Code`]).
    NotAllowed,
}

/// The sealed payload of [`Reply::Paired`].
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedInfo {
    pub paired: bool,
}

/// One login offered on a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginOffer {
    pub id: String,
    pub title: String,
    pub username: String,
    /// Saved for this very host, not just the same site.
    pub exact: bool,
    /// It has a 2FA secret the app can make codes from. Older extensions
    /// don't read it.
    pub otp: bool,
}

/// Answers [`Action::Code`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeReply {
    /// The digits.
    pub code: String,
    /// Seconds the code stays valid, whole ones.
    pub valid_for: u64,
    /// Seconds from one code to the next.
    pub period: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginsReply {
    pub logins: Vec<LoginOffer>,
}

/// What [`Action::Check`] found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum CheckReply {
    /// No login with this username on the site: offer to save it.
    New,
    /// A login with this username has another password: offer to update it.
    Update {
        #[serde(rename = "entryId")]
        entry_id: String,
        title: String,
    },
    /// Already saved as typed.
    Saved,
}

/// Answers [`Action::AddOtp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum AddedOtp {
    Saved {
        #[serde(rename = "entryId")]
        entry_id: String,
        /// The project a new login went into, as in [`SavedReply`].
        #[serde(skip_serializing_if = "Option::is_none")]
        project: Option<String>,
    },
    /// The login has this very secret already.
    Kept {
        #[serde(rename = "entryId")]
        entry_id: String,
    },
    /// Not saved: the login has another secret. Ask before replacing it.
    Exists,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedReply {
    pub entry_id: String,
    /// The project a new login went into: the one holding the site's other
    /// logins. Older extensions don't read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

/// Answers [`Action::Rekey`].
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RekeyReply {
    /// The app's new public key, uncompressed SEC1, base64.
    pub public_key: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReply {
    pub vault: VaultLock,
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn messages_parse() {
        let envelope: Envelope = serde_json::from_str(
            r#"{"caller":"chrome-extension://abc/","message":{"type":"pairStart","clientId":"id","commitment":"c","browser":"Chrome"}}"#,
        )
        .unwrap();
        assert_eq!(envelope.caller, "chrome-extension://abc/");
        let Message::PairStart(start) = envelope.message else {
            panic!("not a pairing");
        };
        assert_eq!(
            (
                start.client_id.as_str(),
                start.commitment.as_str(),
                start.browser.as_str()
            ),
            ("id", "c", "Chrome")
        );
        let finish: Envelope = serde_json::from_str(
            r#"{"message":{"type":"pairFinish","clientId":"id","publicKey":"pk","nonce":"n"}}"#,
        )
        .unwrap();
        assert!(matches!(finish.message, Message::PairFinish(f) if f.public_key == "pk"));
        // An old extension's pairing still reads, to be refused by name.
        let old: Envelope = serde_json::from_str(
            r#"{"message":{"type":"pair","clientId":"id","publicKey":"pk","nonce":"n","browser":"Chrome"}}"#,
        )
        .unwrap();
        assert!(matches!(old.message, Message::Pair(OldPair { browser }) if browser == "Chrome"));

        let hello: Envelope = serde_json::from_str(r#"{"message":{"type":"hello"}}"#).unwrap();
        assert!(matches!(hello.message, Message::Hello));
        let sites: Envelope = serde_json::from_str(
            r#"{"message":{"type":"sameSite","origin":"https://a.com","page":"https://b.a.com"}}"#,
        )
        .unwrap();
        let Message::SameSite(sites) = sites.message else {
            panic!("not a site comparison");
        };
        assert_eq!(
            (sites.origin.as_str(), sites.page.as_str()),
            ("https://a.com", "https://b.a.com")
        );
        assert!(serde_json::from_str::<Envelope>(r#"{"message":{"type":"dump"}}"#).is_err());
    }

    #[test]
    fn actions_parse_with_secrets() {
        let opened: Opened = serde_json::from_str(
            r#"{"sentAt":5,"action":{"save":{"origin":"https://a.com","username":"me","password":"p\"w"}}}"#,
        )
        .unwrap();
        assert_eq!(opened.sent_at, 5);
        let Action::Save { password, .. } = opened.action else {
            panic!("not a save");
        };
        assert_eq!(password.expose_secret(), "p\"w");

        let opened: Opened = serde_json::from_str(r#"{"sentAt":1,"action":"status"}"#).unwrap();
        assert!(matches!(opened.action, Action::Status));
        let opened: Opened = serde_json::from_str(
            r#"{"sentAt":1,"action":{"fill":{"origin":"https://a.com","entryId":"x"}}}"#,
        )
        .unwrap();
        assert!(matches!(opened.action, Action::Fill { entry_id, .. } if entry_id == "x"));
        let opened: Opened =
            serde_json::from_str(r#"{"sentAt":1,"action":{"rekey":{"publicKey":"pk"}}}"#).unwrap();
        assert!(matches!(opened.action, Action::Rekey { public_key } if public_key == "pk"));

        let opened: Opened = serde_json::from_str(
            r#"{"sentAt":1,"action":{"edit":{"origin":"https://a.com","entryId":"x","password":"n"}}}"#,
        )
        .unwrap();
        let Action::Edit {
            entry_id,
            username,
            password,
            ..
        } = opened.action
        else {
            panic!("not an edit");
        };
        assert_eq!(entry_id, "x");
        assert_eq!(username, None);
        assert_eq!(password.unwrap().expose_secret(), "n");
        let opened: Opened = serde_json::from_str(
            r#"{"sentAt":1,"action":{"edit":{"origin":"https://a.com","entryId":"x","username":"me"}}}"#,
        )
        .unwrap();
        assert!(
            matches!(opened.action, Action::Edit { username: Some(u), password: None, .. } if u == "me")
        );
        let opened: Opened = serde_json::from_str(
            r#"{"sentAt":1,"action":{"remove":{"origin":"https://a.com","entryId":"x"}}}"#,
        )
        .unwrap();
        assert!(matches!(opened.action, Action::Remove { entry_id, .. } if entry_id == "x"));
        // A code is asked about unless the request says otherwise.
        for (json, asks) in [
            (r#"{"origin":"https://a.com","entryId":"x"}"#, true),
            (
                r#"{"origin":"https://a.com","entryId":"x","ask":false}"#,
                false,
            ),
        ] {
            let opened: Opened =
                serde_json::from_str(&format!(r#"{{"sentAt":1,"action":{{"code":{json}}}}}"#))
                    .unwrap();
            assert!(
                matches!(opened.action, Action::Code { entry_id, ask, .. } if entry_id == "x" && ask == asks)
            );
        }
        let opened: Opened = serde_json::from_str(
            r#"{"sentAt":1,"action":{"addOtp":{"origin":"https://a.com","otp":"JBSWY3DPEHPK3PXP","username":"octo"}}}"#,
        )
        .unwrap();
        assert!(matches!(
            opened.action,
            Action::AddOtp { entry_id: None, username, replace: false, .. } if username == "octo"
        ));
        // An action this app doesn't know is refused, as an older app
        // refuses these.
        assert!(
            serde_json::from_str::<Opened>(r#"{"sentAt":1,"action":{"rename":{"origin":"x"}}}"#)
                .is_err()
        );
    }

    #[test]
    fn replies_serialize() {
        let reply = serde_json::to_string(&Reply::Error {
            code: ReplyError::UnknownClient,
        })
        .unwrap();
        assert_eq!(reply, r#"{"type":"error","code":"unknownClient"}"#);
        assert_eq!(
            serde_json::to_string(&ReplyError::TooMany).unwrap(),
            r#""tooMany""#
        );
        assert_eq!(
            serde_json::to_string(&ReplyError::OutdatedExtension).unwrap(),
            r#""outdatedExtension""#
        );
        assert_eq!(
            serde_json::to_string(&Reply::PairStarted {
                public_key: "pk".into()
            })
            .unwrap(),
            r#"{"type":"pairStarted","publicKey":"pk"}"#
        );
        let check = serde_json::to_string(&CheckReply::Update {
            entry_id: "e".into(),
            title: "t".into(),
        })
        .unwrap();
        assert_eq!(check, r#"{"status":"update","entryId":"e","title":"t"}"#);
        assert_eq!(
            serde_json::to_string(&CheckReply::New).unwrap(),
            r#"{"status":"new"}"#
        );
        assert_eq!(
            serde_json::to_string(&Reply::SameSite { same: true }).unwrap(),
            r#"{"type":"sameSite","same":true}"#
        );
    }
}
