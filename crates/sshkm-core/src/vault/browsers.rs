//! Browsers paired with the vault, and the logins they may see.
//!
//! A pairing is kept in the database's custom data as
//! `sshkm.browser.<client id>`, so it is encrypted with everything else, can
//! only be checked while the vault is unlocked, and goes away with the vault.
//! KeePassXC keeps its browser pairings the same way.
//!
//! The lookups take the page's [`Origin`] and only ever consider logins whose
//! address [fits](Origin::fit) it; one picked by id is checked again, so a
//! browser can't fill a page with another site's password by naming its id.
//!
//! A browser's keys change now and then ([`Vault::set_next_browser_keys`],
//! [`Vault::promote_browser_keys`]). The keys it gave up are kept a while,
//! retired: they open nothing any more, but a request sealed with one shows
//! that someone else holds a copy of them ([`BrowserKeys::open_request`]).
//! So are keys it asked for and then asked to replace before it used them.

use std::collections::BTreeSet;

use keepass::db::{CustomDataItem, CustomDataValue, Times, Value, fields};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::projects::ProjectMember;
use super::{EntryKind, Vault, check_field, otp_uri, parse_id, parse_totp, rfc3339};
use crate::browser::channel::{ChannelKeys, MessageNonce};
use crate::browser::origin::{Fit, Origin};
use crate::browser::protocol::{AddedOtp, CheckReply, CodeReply, LoginOffer};
use crate::{Error, Result};

const BROWSER_PREFIX: &str = "sshkm.browser.";
/// How often the app asks before a browser fills a login
/// ([`AskBeforeFill`]): outside [`BROWSER_PREFIX`], so it is never read as a
/// pairing. Absent, where the user never chose, means the default.
const ASK_KEY: &str = "sshkm.autofill.ask";

/// Forgets how often to ask before a fill, for a vault that moves to another
/// device: the level is the computer's own, so the vault starts at the
/// default there. Whether there was one.
pub(super) fn forget_ask_before_fill(db: &mut keepass::Database) -> bool {
    db.meta.custom_data.remove(ASK_KEY).is_some()
}
/// Most logins offered on one page.
const MAX_OFFERS: usize = 50;
/// Longest username a browser may set on a login.
const MAX_USERNAME: usize = 256;
/// Longest 2FA secret taken from a browser: an `otpauth://` URI with its label.
const MAX_OTP: usize = 2048;
/// Most retired keys kept per browser: with keys changing once a day, about
/// a month of them.
const MAX_RETIRED: usize = 30;

/// A paired browser, as the app lists it. Holds no keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub struct PairedBrowser {
    /// The client id the extension made.
    pub id: String,
    /// The browser's name as the extension reported it, e.g. "Firefox".
    pub browser: String,
    /// The computer it was paired on.
    pub computer: String,
    /// RFC 3339, UTC.
    pub paired: String,
}

/// How often the user is asked before a paired browser fills a login, from
/// the strictest to the loosest. It is this computer's own choice, kept in
/// the vault, in database custom data: it never syncs ([`Vault::sync_copy`])
/// and doesn't move with the vault to another device ([`Vault::moved_copy`],
/// and [`Vault::join`] forgets it whatever the sender put in). Changing it
/// takes the unlocked vault, and the app asks for a yes in a system dialog
/// before it asks less; a value this version doesn't know reads as the
/// strictest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, export_to = crate::TS_DIR))]
pub enum AskBeforeFill {
    /// The first time a browser fills a login on a page in the user's
    /// session.
    EachLogin,
    /// The first time a browser fills any login in the user's session.
    OnceAfterUnlock,
    /// Never: a paired browser fills whenever the vault is unlocked. The
    /// default, for a vault where the user never chose.
    #[default]
    Never,
}

impl AskBeforeFill {
    /// Whether going from `self` to `to` asks the user less.
    pub fn loosened_by(self, to: Self) -> bool {
        to > self
    }

    fn name(self) -> &'static str {
        match self {
            Self::EachLogin => "eachLogin",
            Self::OnceAfterUnlock => "onceAfterUnlock",
            Self::Never => "never",
        }
    }

    fn from_name(name: &str) -> Self {
        match name {
            "onceAfterUnlock" => Self::OnceAfterUnlock,
            "never" => Self::Never,
            _ => Self::EachLogin,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    browser: String,
    computer: String,
    /// The extension's origin as the browser told the native host.
    caller: String,
    paired: String,
    request_key: String,
    response_key: String,
    /// Keys the browser asked to change to, until it first uses them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next: Option<StoredKeys>,
    /// Keys the browser gave up, most recent first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired: Vec<RetiredKeys>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredKeys {
    request_key: String,
    response_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetiredKeys {
    request_key: String,
    response_key: String,
    /// When the browser gave them up, in milliseconds since 1970.
    retired_at: u64,
}

/// The keys of a paired browser: the ones it uses, the ones it is changing
/// to, and the ones it gave up.
#[derive(Debug)]
pub struct BrowserKeys {
    current: ChannelKeys,
    next: Option<ChannelKeys>,
    /// With when each was given up, most recent first.
    retired: Vec<(ChannelKeys, u64)>,
}

/// Which of a browser's keys sealed a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysUsed {
    Current,
    /// The keys it is changing to: from now on they are the current ones.
    Next,
    /// Keys it gave up at `retired_at` (milliseconds since 1970). A request
    /// sent after that comes from someone else holding a copy of them. Keys
    /// it asked for and that a later key change replaced before it used them
    /// are retired as of 0: any request sealed with them shows that two hold
    /// the browser's keys.
    Retired {
        retired_at: u64,
    },
}

impl BrowserKeys {
    /// Opens a request with whichever of the keys sealed it.
    pub fn open_request(
        &self,
        client_id: &str,
        nonce: &MessageNonce,
        sealed: &[u8],
    ) -> Option<(Zeroizing<Vec<u8>>, KeysUsed)> {
        let live = [
            (Some(&self.current), KeysUsed::Current),
            (self.next.as_ref(), KeysUsed::Next),
        ];
        let live = live
            .into_iter()
            .filter_map(|(keys, used)| Some((keys?, used)));
        let retired = self.retired.iter().map(|(keys, retired_at)| {
            (
                keys,
                KeysUsed::Retired {
                    retired_at: *retired_at,
                },
            )
        });
        live.chain(retired).find_map(|(keys, used)| {
            let plain = keys.open_request(client_id, nonce, sealed).ok()?;
            Some((plain, used))
        })
    }

    /// The keys that answer a request sealed with `used`: none for retired
    /// keys, which get no answer.
    pub fn answering(&self, used: KeysUsed) -> Option<&ChannelKeys> {
        match used {
            KeysUsed::Current => Some(&self.current),
            KeysUsed::Next => self.next.as_ref(),
            KeysUsed::Retired { .. } => None,
        }
    }
}

impl Vault {
    /// The browsers paired with this vault, most recent first.
    pub fn paired_browsers(&self) -> Vec<PairedBrowser> {
        let mut browsers: Vec<PairedBrowser> = self
            .db
            .meta
            .custom_data
            .iter()
            .filter_map(|(key, item)| {
                let id = key.strip_prefix(BROWSER_PREFIX)?;
                let stored = stored(item)?;
                Some(PairedBrowser {
                    id: id.to_owned(),
                    browser: stored.browser,
                    computer: stored.computer,
                    paired: stored.paired,
                })
            })
            .collect();
        browsers.sort_by(|a, b| b.paired.cmp(&a.paired).then_with(|| a.id.cmp(&b.id)));
        browsers
    }

    /// A paired browser.
    pub fn paired_browser(&self, client_id: &str) -> Option<PairedBrowser> {
        let stored = self.stored_browser(client_id)?;
        Some(PairedBrowser {
            id: client_id.to_owned(),
            browser: stored.browser,
            computer: stored.computer,
            paired: stored.paired,
        })
    }

    /// The keys of a paired browser.
    pub fn browser_keys(&self, client_id: &str) -> Option<BrowserKeys> {
        let stored = self.stored_browser(client_id)?;
        let next = stored
            .next
            .and_then(|keys| ChannelKeys::from_base64(&keys.request_key, &keys.response_key).ok());
        let retired = stored
            .retired
            .iter()
            .filter_map(|keys| {
                let channel = ChannelKeys::from_base64(&keys.request_key, &keys.response_key);
                Some((channel.ok()?, keys.retired_at))
            })
            .collect();
        Some(BrowserKeys {
            current: ChannelKeys::from_base64(&stored.request_key, &stored.response_key).ok()?,
            next,
            retired,
        })
    }

    /// Records the keys a paired browser asked to change to. They open its
    /// requests alongside the current ones until it first uses them
    /// ([`Self::promote_browser_keys`]).
    ///
    /// Asking again replaces them, and retires the replaced ones as of 0.
    /// The extension asks again only when it never got the answer, so it
    /// never uses keys that were replaced: a request sealed with them comes
    /// from a browser whose key change someone else's overtook, or from that
    /// someone else. Either way two hold the browser's keys.
    pub fn set_next_browser_keys(&mut self, client_id: &str, keys: &ChannelKeys) -> Result<()> {
        let (request_key, response_key) = keys.to_base64();
        self.change_browser(client_id, |stored| {
            let replaced = stored.next.replace(StoredKeys {
                request_key: request_key.to_string(),
                response_key: response_key.to_string(),
            });
            if let Some(replaced) = replaced {
                stored.retired.insert(
                    0,
                    RetiredKeys {
                        request_key: replaced.request_key,
                        response_key: replaced.response_key,
                        retired_at: 0,
                    },
                );
                stored.retired.truncate(MAX_RETIRED);
            }
        })
    }

    /// Makes a browser's next keys its current ones, now that it used them,
    /// and retires the old ones as of `now` (milliseconds since 1970).
    pub fn promote_browser_keys(&mut self, client_id: &str, now: u64) -> Result<()> {
        self.change_browser(client_id, |stored| {
            let Some(next) = stored.next.take() else {
                return;
            };
            let old_request = std::mem::replace(&mut stored.request_key, next.request_key);
            let old_response = std::mem::replace(&mut stored.response_key, next.response_key);
            stored.retired.insert(
                0,
                RetiredKeys {
                    request_key: old_request,
                    response_key: old_response,
                    retired_at: now,
                },
            );
            stored.retired.truncate(MAX_RETIRED);
        })
    }

    fn stored_browser(&self, client_id: &str) -> Option<Stored> {
        let item = self
            .db
            .meta
            .custom_data
            .get(&format!("{BROWSER_PREFIX}{client_id}"))?;
        stored(item)
    }

    fn change_browser(&mut self, client_id: &str, change: impl FnOnce(&mut Stored)) -> Result<()> {
        let mut stored = self
            .stored_browser(client_id)
            .ok_or_else(|| Error::NotFound(format!("browser {client_id}")))?;
        change(&mut stored);
        self.store_browser(client_id, &stored)
    }

    fn store_browser(&mut self, client_id: &str, stored: &Stored) -> Result<()> {
        let json = serde_json::to_string(stored)
            .map_err(|e| Error::Parse(format!("browser pairing: {e}")))?;
        self.db.meta.custom_data.insert(
            format!("{BROWSER_PREFIX}{client_id}"),
            CustomDataItem {
                value: Some(CustomDataValue::String(json)),
                last_modification_time: Some(Times::now()),
            },
        );
        Ok(())
    }

    /// Records a pairing the user approved, replacing one with the same id.
    /// `browser.paired` is set to now.
    pub fn add_browser(
        &mut self,
        browser: &PairedBrowser,
        caller: &str,
        keys: &ChannelKeys,
    ) -> Result<PairedBrowser> {
        crate::browser::channel::check_client_id(&browser.id)?;
        for value in [&browser.browser, &browser.computer, caller] {
            if value.len() > 256 {
                return Err(Error::invalid("a value is too long"));
            }
            check_field(value)?;
        }
        let (request_key, response_key) = keys.to_base64();
        let stored = Stored {
            browser: browser.browser.clone(),
            computer: browser.computer.clone(),
            caller: caller.to_owned(),
            paired: rfc3339(Times::now()),
            request_key: request_key.to_string(),
            response_key: response_key.to_string(),
            next: None,
            retired: Vec::new(),
        };
        self.store_browser(&browser.id, &stored)?;
        Ok(PairedBrowser {
            paired: stored.paired,
            ..browser.clone()
        })
    }

    /// Forgets a paired browser. Returns whether it was there.
    pub fn remove_browser(&mut self, client_id: &str) -> bool {
        self.db
            .meta
            .custom_data
            .remove(&format!("{BROWSER_PREFIX}{client_id}"))
            .is_some()
    }

    /// How often the user is asked before a browser fills a login.
    pub fn ask_before_fill(&self) -> AskBeforeFill {
        match self
            .db
            .meta
            .custom_data
            .get(ASK_KEY)
            .and_then(|item| item.value.as_ref())
        {
            Some(CustomDataValue::String(name)) => AskBeforeFill::from_name(name),
            // Something else is stored: nothing this version wrote.
            Some(_) => AskBeforeFill::EachLogin,
            None => AskBeforeFill::default(),
        }
    }

    /// Sets how often the user is asked before a browser fills a login. What
    /// they chose is stored even if it is the default, so it stays theirs if
    /// the default changes.
    pub fn set_ask_before_fill(&mut self, ask: AskBeforeFill) {
        self.db.meta.custom_data.insert(
            ASK_KEY.to_owned(),
            CustomDataItem {
                value: Some(CustomDataValue::String(ask.name().to_owned())),
                last_modification_time: Some(Times::now()),
            },
        );
    }

    /// The logins to offer on a page, those for its very host first.
    pub fn logins_for(&self, page: &Origin) -> Vec<LoginOffer> {
        let mut offers: Vec<LoginOffer> = self
            .entries()
            .into_iter()
            .filter(|e| e.kind == EntryKind::Login && !e.in_trash)
            .filter_map(|e| {
                let fit = page.fit(&e.url)?;
                Some(LoginOffer {
                    otp: e.has_otp && self.makes_codes(&e.id),
                    id: e.id,
                    title: e.title,
                    username: e.username,
                    exact: fit == Fit::Host,
                })
            })
            .collect();
        // `entries` is sorted by title; keep that within each group.
        offers.sort_by_key(|offer| !offer.exact);
        offers.truncate(MAX_OFFERS);
        offers
    }

    /// A login picked on a page, without its password: what to ask the user
    /// about before filling it. Fails with `NotFound` if the login does not
    /// belong to the page.
    pub fn offer_for(&self, page: &Origin, id: &str) -> Result<LoginOffer> {
        let entry = self.find(id)?;
        let summary = self.summary(&entry);
        let fit = fit_of(page, &summary)?;
        Ok(LoginOffer {
            otp: summary.has_otp && self.makes_codes(&summary.id),
            id: summary.id,
            title: summary.title,
            username: summary.username,
            exact: fit == Fit::Host,
        })
    }

    /// Whether a login has a 2FA secret this app can make codes from.
    fn makes_codes(&self, id: &str) -> bool {
        self.find(id).is_ok_and(|entry| {
            entry
                .get(fields::OTP)
                .is_some_and(|uri| parse_totp(uri).is_some())
        })
    }

    /// The username and password of a login picked on a page. Fails with
    /// `NotFound` if the login does not belong to the page.
    pub fn fill_for(&self, page: &Origin, id: &str) -> Result<(String, SecretString)> {
        let entry = self.find(id)?;
        let summary = self.summary(&entry);
        fit_of(page, &summary)?;
        let password = SecretString::from(entry.get(fields::PASSWORD).unwrap_or_default());
        Ok((summary.username, password))
    }

    /// The current 2FA code of a login of a page. Fails with `NotFound` if
    /// the login does not belong to the page or has no 2FA secret codes can be
    /// made from.
    pub fn code_for(&self, page: &Origin, id: &str) -> Result<CodeReply> {
        let entry = self.find(id)?;
        fit_of(page, &self.summary(&entry))?;
        let totp = entry
            .get(fields::OTP)
            .and_then(parse_totp)
            .ok_or_else(|| Error::NotFound("2FA secret".into()))?;
        let code = totp
            .value_now()
            .map_err(|_| Error::invalid("the system clock is before 1970"))?;
        Ok(CodeReply {
            code: code.code,
            valid_for: code.valid_for.as_secs(),
            period: totp.period,
        })
    }

    /// Whether a login typed into a page is new, has a new password, or is
    /// saved already. Usernames compare without case and outer spaces.
    pub fn check_login(
        &self,
        page: &Origin,
        username: &str,
        password: &SecretString,
    ) -> CheckReply {
        let username = username.trim();
        let mut update = None;
        for offer in self.logins_for(page) {
            if offer.username.trim().to_lowercase() != username.to_lowercase() {
                continue;
            }
            let same = self
                .secret(&offer.id, super::SecretField::Password)
                .is_ok_and(|saved| saved.expose_secret() == password.expose_secret());
            if same {
                return CheckReply::Saved;
            }
            update.get_or_insert(CheckReply::Update {
                entry_id: offer.id,
                title: offer.title,
            });
        }
        update.unwrap_or(CheckReply::New)
    }

    /// Saves a new login for a page: titled after the site, with the page's
    /// origin as its address, in the project that holds the site's other
    /// logins when exactly one does ([`Self::site_project`]). Returns its id
    /// and that project's name.
    pub fn save_login(
        &mut self,
        page: &Origin,
        username: &str,
        password: &SecretString,
    ) -> Result<(String, Option<String>)> {
        if password.expose_secret().is_empty() {
            return Err(Error::invalid("the password is empty"));
        }
        self.add_login(
            page,
            super::EntryInput {
                username: username.trim().to_owned(),
                password: Some(SecretString::from(password.expose_secret())),
                ..super::EntryInput::default()
            },
        )
    }

    /// Adds `input` as a login of a page: its title, address and project as
    /// [`Self::save_login`] says.
    fn add_login(
        &mut self,
        page: &Origin,
        input: super::EntryInput,
    ) -> Result<(String, Option<String>)> {
        let input = super::EntryInput {
            title: page.name().to_owned(),
            url: page.to_string(),
            ..input
        };
        // The user didn't choose the project: one without room keeps the
        // login in Personal rather than losing it.
        let project = self
            .site_project(page)
            .filter(|(project, _)| self.has_room_for_login(project));
        let id = self.add_entry(&input)?;
        let Some((project, name)) = project else {
            return Ok((id, None));
        };
        let saved = self.snapshot();
        let member = ProjectMember::Login { id: id.clone() };
        if self.set_project_member(&project, &member, true).is_err() {
            self.restore(saved);
            return Ok((id, None));
        }
        Ok((id, Some(name)))
    }

    /// Saves a 2FA secret (an `otpauth://` URI or a base32 key) on the login
    /// `id` of a page, or as a new login with `username`. A login that has
    /// another secret keeps it unless `replace`: then the old one goes to the
    /// entry's history. Fails if no codes can be made from the secret.
    pub fn add_otp(
        &mut self,
        page: &Origin,
        id: Option<&str>,
        username: &str,
        otp: &SecretString,
        replace: bool,
    ) -> Result<AddedOtp> {
        if otp.expose_secret().len() > MAX_OTP {
            return Err(Error::invalid("the 2FA secret is too long"));
        }
        let Some(id) = id else {
            otp_uri(otp.expose_secret(), page.name()).map(Zeroizing::new)?;
            let username = username.trim();
            if username.len() > MAX_USERNAME {
                return Err(Error::invalid("the username is too long"));
            }
            let (entry_id, project) = self.add_login(
                page,
                super::EntryInput {
                    username: username.to_owned(),
                    otp: Some(SecretString::from(otp.expose_secret())),
                    ..super::EntryInput::default()
                },
            )?;
            return Ok(AddedOtp::Saved { entry_id, project });
        };
        let offer = self.offer_for(page, id)?;
        let uri = Zeroizing::new(otp_uri(otp.expose_secret(), &offer.title)?);
        check_field(&uri)?;
        let mut entry = self
            .db
            .entry_mut(parse_id(id)?)
            .ok_or_else(|| Error::NotFound(format!("entry {id}")))?;
        // One no code can be made from is another one too: it isn't lost
        // without asking.
        if let Some(old) = entry.get(fields::OTP).filter(|old| !old.is_empty()) {
            if same_codes(old, &uri) {
                return Ok(AddedOtp::Kept { entry_id: offer.id });
            }
            if !replace {
                return Ok(AddedOtp::Exists);
            }
        }
        let mut tracked = entry.track_changes();
        tracked.set(fields::OTP, Value::protected(uri.as_str()));
        tracked.times.last_modification = Some(Times::now());
        Ok(AddedOtp::Saved {
            entry_id: offer.id,
            project: None,
        })
    }

    /// The project, by id and name, that holds the logins of the page's
    /// site, those the page is offered: when exactly one project holds any.
    /// None when several do (the user picks one in the app) or none.
    pub fn site_project(&self, page: &Origin) -> Option<(String, String)> {
        let site: BTreeSet<String> = self
            .entries()
            .into_iter()
            .filter(|e| e.kind == EntryKind::Login && !e.in_trash && page.fit(&e.url).is_some())
            .map(|e| e.id)
            .collect();
        if site.is_empty() {
            return None;
        }
        let mut holding = self
            .projects()
            .into_iter()
            .filter(|project| project.logins.iter().any(|id| site.contains(id)));
        let first = holding.next()?;
        holding.next().is_none().then_some((first.id, first.name))
    }

    /// Sets a new password on a login of a page, keeping the old one in the
    /// entry's history.
    pub fn update_login(&mut self, page: &Origin, id: &str, password: &SecretString) -> Result<()> {
        if password.expose_secret().is_empty() {
            return Err(Error::invalid("the password is empty"));
        }
        check_field(password.expose_secret())?;
        self.fill_for(page, id)?;
        let mut entry = self
            .db
            .entry_mut(parse_id(id)?)
            .ok_or_else(|| Error::NotFound(format!("entry {id}")))?;
        if entry.get(fields::PASSWORD) == Some(password.expose_secret()) {
            return Ok(());
        }
        let mut tracked = entry.track_changes();
        tracked.set(fields::PASSWORD, Value::protected(password.expose_secret()));
        tracked.times.last_modification = Some(Times::now());
        Ok(())
    }

    /// Changes the username and/or the password of a login of a page, from
    /// the extension's popup. The previous version goes to the entry's
    /// history. `None` keeps a value as it is; a password can't be emptied.
    pub fn edit_login(
        &mut self,
        page: &Origin,
        id: &str,
        username: Option<&str>,
        password: Option<&SecretString>,
    ) -> Result<()> {
        let username = username.map(str::trim);
        if let Some(username) = username {
            if username.len() > MAX_USERNAME {
                return Err(Error::invalid("the username is too long"));
            }
            check_field(username)?;
        }
        if let Some(password) = password {
            if password.expose_secret().is_empty() {
                return Err(Error::invalid("the password is empty"));
            }
            check_field(password.expose_secret())?;
        }
        self.fill_for(page, id)?;
        let mut entry = self
            .db
            .entry_mut(parse_id(id)?)
            .ok_or_else(|| Error::NotFound(format!("entry {id}")))?;
        let username = username.filter(|u| entry.get(fields::USERNAME).unwrap_or_default() != *u);
        let password = password.filter(|p| entry.get(fields::PASSWORD) != Some(p.expose_secret()));
        if username.is_none() && password.is_none() {
            return Ok(());
        }
        let mut tracked = entry.track_changes();
        if let Some(username) = username {
            tracked.set(fields::USERNAME, Value::unprotected(username));
        }
        if let Some(password) = password {
            tracked.set(fields::PASSWORD, Value::protected(password.expose_secret()));
        }
        tracked.times.last_modification = Some(Times::now());
        Ok(())
    }

    /// Moves a login of a page to the recycle bin, where the app can restore
    /// it. Never deletes it for good.
    pub fn remove_login(&mut self, page: &Origin, id: &str) -> Result<()> {
        self.fill_for(page, id)?;
        self.trash_entry(id)
    }
}

/// Whether two `otpauth://` URIs make the same codes, whatever they are labelled.
fn same_codes(a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (parse_totp(a), parse_totp(b)) else {
        return a == b;
    };
    a.period == b.period
        && a.digits == b.digits
        && a.algorithm == b.algorithm
        && Zeroizing::new(a.get_secret()) == Zeroizing::new(b.get_secret())
}

/// How a login fits a page; `NotFound` if it is not a login of the page.
fn fit_of(page: &Origin, summary: &super::EntrySummary) -> Result<Fit> {
    if summary.kind != EntryKind::Login || summary.in_trash {
        return Err(Error::NotFound(format!("a login for {page}")));
    }
    page.fit(&summary.url)
        .ok_or_else(|| Error::NotFound(format!("a login for {page}")))
}

fn stored(item: &CustomDataItem) -> Option<Stored> {
    match item.value.as_ref()? {
        CustomDataValue::String(json) => serde_json::from_str(json).ok(),
        CustomDataValue::Binary(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use rand_core::OsRng;

    use super::*;
    use crate::browser::channel::accept_pairing;
    use crate::vault::{EntryInput, VaultPaths};

    fn s(text: &str) -> SecretString {
        SecretString::from(text.to_owned())
    }

    fn login(title: &str, username: &str, url: &str, password: &str) -> EntryInput {
        EntryInput {
            title: title.into(),
            username: username.into(),
            password: Some(s(password)),
            url: url.into(),
            ..EntryInput::default()
        }
    }

    fn page(origin: &str) -> Origin {
        Origin::parse(origin).unwrap()
    }

    fn vault() -> (tempfile::TempDir, Vault) {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let (vault, _) = Vault::create(&paths, &s("master")).unwrap();
        (dir, vault)
    }

    #[test]
    fn pairings_are_saved_in_the_vault_and_can_be_revoked() {
        let (dir, mut vault) = vault();
        let public = SecretKey::random(&mut OsRng)
            .public_key()
            .to_encoded_point(false);
        let pairing = accept_pairing("client-0123456789abcdef", public.as_bytes()).unwrap();
        let browser = PairedBrowser {
            id: "client-0123456789abcdef".into(),
            browser: "Firefox".into(),
            computer: "laptop".into(),
            paired: String::new(),
        };
        let added = vault
            .add_browser(&browser, "autofill@sshkeymanager.dev", &pairing.keys)
            .unwrap();
        assert_ne!(added.paired, "");
        vault.save(&dir.path().join("backups")).unwrap();

        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let mut reopened = Vault::unlock(&paths, &s("master")).unwrap();
        assert_eq!(reopened.paired_browsers(), vec![added.clone()]);
        assert_eq!(
            reopened.paired_browser("client-0123456789abcdef"),
            Some(added)
        );
        let keys = reopened.browser_keys("client-0123456789abcdef").unwrap();
        assert_eq!(
            used(&keys, &pairing.keys, "client-0123456789abcdef"),
            Some(KeysUsed::Current)
        );
        assert!(reopened.browser_keys("someone-else-0123456").is_none());

        assert!(reopened.remove_browser("client-0123456789abcdef"));
        assert!(!reopened.remove_browser("client-0123456789abcdef"));
        assert_eq!(reopened.paired_browsers(), Vec::new());
        assert!(reopened.browser_keys("client-0123456789abcdef").is_none());
        assert!(
            reopened
                .add_browser(
                    &PairedBrowser {
                        id: "bad id".into(),
                        ..browser
                    },
                    "",
                    &pairing.keys
                )
                .is_err()
        );
    }

    const CLIENT: &str = "client-0123456789abcdef";

    fn new_keys() -> ChannelKeys {
        let public = SecretKey::random(&mut OsRng)
            .public_key()
            .to_encoded_point(false);
        accept_pairing(CLIENT, public.as_bytes()).unwrap().keys
    }

    /// Which of the stored keys opens a request sealed with `sealing`.
    fn used(keys: &BrowserKeys, sealing: &ChannelKeys, client: &str) -> Option<KeysUsed> {
        let (nonce, sealed) = sealing.seal_request(client, b"hi").unwrap();
        keys.open_request(client, &nonce, &sealed)
            .map(|(plain, used)| {
                assert_eq!(plain.as_slice(), b"hi");
                used
            })
    }

    #[test]
    fn keys_change_and_the_old_ones_stay_recognised() {
        let (dir, mut vault) = vault();
        let browser = PairedBrowser {
            id: CLIENT.into(),
            browser: "Chrome".into(),
            computer: "laptop".into(),
            paired: String::new(),
        };
        let first = new_keys();
        vault.add_browser(&browser, "", &first).unwrap();
        let second = new_keys();
        vault.set_next_browser_keys(CLIENT, &second).unwrap();
        let keys = vault.browser_keys(CLIENT).unwrap();
        assert_eq!(used(&keys, &first, CLIENT), Some(KeysUsed::Current));
        assert_eq!(used(&keys, &second, CLIENT), Some(KeysUsed::Next));
        assert!(keys.answering(KeysUsed::Next).is_some());

        // Once the browser uses them, the new keys are the current ones.
        vault.promote_browser_keys(CLIENT, 1_000).unwrap();
        vault.save(&dir.path().join("backups")).unwrap();
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        let mut vault = Vault::unlock(&paths, &s("master")).unwrap();
        let keys = vault.browser_keys(CLIENT).unwrap();
        assert_eq!(used(&keys, &second, CLIENT), Some(KeysUsed::Current));
        let retired = KeysUsed::Retired { retired_at: 1_000 };
        assert_eq!(used(&keys, &first, CLIENT), Some(retired));
        assert!(keys.answering(retired).is_none());
        assert_eq!(used(&keys, &new_keys(), CLIENT), None);
        // Nothing to promote: nothing changes.
        vault.promote_browser_keys(CLIENT, 2_000).unwrap();
        let keys = vault.browser_keys(CLIENT).unwrap();
        assert_eq!(used(&keys, &second, CLIENT), Some(KeysUsed::Current));
        assert_eq!(used(&keys, &first, CLIENT), Some(retired));

        // Only the most recent retired keys are kept.
        for n in 0..MAX_RETIRED {
            vault.set_next_browser_keys(CLIENT, &new_keys()).unwrap();
            vault
                .promote_browser_keys(CLIENT, 3_000 + n as u64)
                .unwrap();
        }
        let keys = vault.browser_keys(CLIENT).unwrap();
        assert_eq!(
            used(&keys, &second, CLIENT),
            Some(KeysUsed::Retired { retired_at: 3_000 })
        );
        assert_eq!(used(&keys, &first, CLIENT), None);

        assert!(
            vault
                .set_next_browser_keys("someone-else-0123456", &new_keys())
                .is_err()
        );
        assert!(
            vault
                .promote_browser_keys("someone-else-0123456", 1)
                .is_err()
        );
    }

    #[test]
    fn keys_replaced_before_their_first_use_stay_recognised_as_a_copy() {
        let (_dir, mut vault) = vault();
        let browser = PairedBrowser {
            id: CLIENT.into(),
            browser: "Chrome".into(),
            computer: "laptop".into(),
            paired: String::new(),
        };
        let current = new_keys();
        vault.add_browser(&browser, "", &current).unwrap();
        // One key change, then another before the first new keys were used.
        let asked = new_keys();
        vault.set_next_browser_keys(CLIENT, &asked).unwrap();
        let again = new_keys();
        vault.set_next_browser_keys(CLIENT, &again).unwrap();

        let replaced = Some(KeysUsed::Retired { retired_at: 0 });
        let keys = vault.browser_keys(CLIENT).unwrap();
        assert_eq!(used(&keys, &current, CLIENT), Some(KeysUsed::Current));
        assert_eq!(used(&keys, &again, CLIENT), Some(KeysUsed::Next));
        assert_eq!(used(&keys, &asked, CLIENT), replaced);
        assert!(
            keys.answering(KeysUsed::Retired { retired_at: 0 })
                .is_none()
        );

        // Once the later keys are in use, the replaced ones stay retired.
        vault.promote_browser_keys(CLIENT, 5_000).unwrap();
        let keys = vault.browser_keys(CLIENT).unwrap();
        assert_eq!(used(&keys, &again, CLIENT), Some(KeysUsed::Current));
        assert_eq!(used(&keys, &asked, CLIENT), replaced);
        assert_eq!(
            used(&keys, &current, CLIENT),
            Some(KeysUsed::Retired { retired_at: 5_000 })
        );
    }

    #[test]
    fn how_often_to_ask_stays_on_its_computer_when_the_vault_moves() {
        let (dir, mut vault) = vault();
        vault.set_ask_before_fill(AskBeforeFill::OnceAfterUnlock);
        vault.save(&dir.path().join("backups")).unwrap();
        let secret = vault.share_secret();
        // As this version sends it, and as an older one did: the saved
        // file, with the level in it.
        let sent = [
            ("moved copy", vault.moved_copy().unwrap()),
            ("saved file", vault.saved_bytes().unwrap()),
        ];
        for (how, bytes) in sent {
            let there = VaultPaths::new(dir.path().join(how).join("vault.kdbx"));
            std::fs::create_dir_all(there.database.parent().unwrap()).unwrap();
            let joined = Vault::join(&there, &bytes, &secret, &s("another master")).unwrap();
            assert_eq!(joined.ask_before_fill(), AskBeforeFill::Never, "{how}");
            let reopened = Vault::unlock(&there, &s("another master")).unwrap();
            assert_eq!(reopened.ask_before_fill(), AskBeforeFill::Never, "{how}");
        }
        // The sender keeps its own.
        let paths = VaultPaths::new(dir.path().join("vault.kdbx"));
        assert_eq!(
            Vault::unlock(&paths, &s("master"))
                .unwrap()
                .ask_before_fill(),
            AskBeforeFill::OnceAfterUnlock
        );
    }

    #[test]
    fn how_often_to_ask_is_kept_in_the_vault_and_is_no_pairing() {
        let (dir, mut vault) = vault();
        // Never chosen: nothing is stored, and nothing is asked.
        assert!(!vault.db.meta.custom_data.contains_key(ASK_KEY));
        assert_eq!(vault.ask_before_fill(), AskBeforeFill::Never);
        vault.set_ask_before_fill(AskBeforeFill::EachLogin);
        vault.save(&dir.path().join("backups")).unwrap();
        let mut vault = Vault::unlock(
            &VaultPaths::new(dir.path().join("vault.kdbx")),
            &s("master"),
        )
        .unwrap();
        assert_eq!(vault.ask_before_fill(), AskBeforeFill::EachLogin);
        assert_eq!(vault.paired_browsers(), Vec::new());
        vault.set_ask_before_fill(AskBeforeFill::OnceAfterUnlock);
        assert_eq!(vault.ask_before_fill(), AskBeforeFill::OnceAfterUnlock);
        // Choosing the default is a choice too: it is stored.
        vault.set_ask_before_fill(AskBeforeFill::Never);
        assert!(vault.db.meta.custom_data.contains_key(ASK_KEY));
        assert_eq!(vault.ask_before_fill(), AskBeforeFill::Never);
        // A value this version doesn't know asks the most.
        for value in [
            CustomDataValue::String("sometimes".into()),
            CustomDataValue::String("Never".into()),
            CustomDataValue::Binary(b"never".to_vec()),
        ] {
            vault.db.meta.custom_data.insert(
                ASK_KEY.into(),
                CustomDataItem {
                    value: Some(value),
                    last_modification_time: None,
                },
            );
            assert_eq!(vault.ask_before_fill(), AskBeforeFill::EachLogin);
        }
    }

    #[test]
    fn asking_less_is_a_loosening() {
        use AskBeforeFill::{EachLogin, Never, OnceAfterUnlock};
        assert!(EachLogin.loosened_by(OnceAfterUnlock));
        assert!(EachLogin.loosened_by(Never));
        assert!(OnceAfterUnlock.loosened_by(Never));
        for (from, to) in [
            (Never, OnceAfterUnlock),
            (Never, EachLogin),
            (OnceAfterUnlock, EachLogin),
            (EachLogin, EachLogin),
            (Never, Never),
        ] {
            assert!(!from.loosened_by(to), "{from:?} → {to:?}");
        }
        assert_eq!(
            serde_json::to_string(&OnceAfterUnlock).unwrap(),
            r#""onceAfterUnlock""#
        );
        for ask in [EachLogin, OnceAfterUnlock, Never] {
            assert_eq!(AskBeforeFill::from_name(ask.name()), ask);
        }
    }

    #[test]
    fn a_pairing_saved_before_keys_changed_still_reads() {
        let (_dir, mut vault) = vault();
        let keys = new_keys();
        let (request_key, response_key) = keys.to_base64();
        let old = format!(
            r#"{{"browser":"Firefox","computer":"pc","caller":"x","paired":"2026-01-01T00:00:00Z","requestKey":"{}","responseKey":"{}"}}"#,
            *request_key, *response_key
        );
        vault.db.meta.custom_data.insert(
            format!("{BROWSER_PREFIX}{CLIENT}"),
            CustomDataItem {
                value: Some(CustomDataValue::String(old)),
                last_modification_time: None,
            },
        );
        let stored = vault.browser_keys(CLIENT).unwrap();
        assert_eq!(used(&stored, &keys, CLIENT), Some(KeysUsed::Current));
        assert_eq!(vault.paired_browsers().len(), 1);
    }

    #[test]
    fn only_logins_of_the_site_are_offered() {
        let (_dir, mut vault) = vault();
        let exact = vault
            .add_entry(&login("GitHub", "me", "https://github.com", "a"))
            .unwrap();
        let site = vault
            .add_entry(&login("Gist", "me2", "gist.github.com", "b"))
            .unwrap();
        vault
            .add_entry(&login(
                "Look-alike",
                "me",
                "https://github.com.evil.io",
                "c",
            ))
            .unwrap();
        vault
            .add_entry(&login("Insecure page only", "me", "http://github.com", "d"))
            .unwrap();
        let trashed = vault
            .add_entry(&login("Old GitHub", "old", "https://github.com", "e"))
            .unwrap();
        vault.trash_entry(&trashed).unwrap();
        vault
            .add_entry(&EntryInput {
                kind: EntryKind::Host,
                host: Some("github".into()),
                ..login("SSH host", "git", "https://github.com", "f")
            })
            .unwrap();

        let offers = vault.logins_for(&page("https://github.com"));
        let ids: Vec<(&str, bool)> = offers.iter().map(|o| (o.id.as_str(), o.exact)).collect();
        // The http entry fits an https page too; exact hosts come first.
        assert_eq!(ids.len(), 3, "{offers:?}");
        assert!(ids[..2].iter().all(|(_, exact)| *exact));
        assert_eq!(ids[2], (site.as_str(), false));
        assert!(ids.iter().any(|(id, _)| *id == exact));

        assert_eq!(vault.logins_for(&page("https://githuh.com")), Vec::new());
        assert_eq!(vault.logins_for(&page("http://github.com")).len(), 1);
    }

    #[test]
    fn a_login_fills_only_its_own_site() {
        let (_dir, mut vault) = vault();
        let id = vault
            .add_entry(&login("Bank", "alice", "https://bank.example", "s3cret"))
            .unwrap();
        let (username, password) = vault
            .fill_for(&page("https://www.bank.example"), &id)
            .unwrap();
        assert_eq!(
            (username.as_str(), password.expose_secret()),
            ("alice", "s3cret")
        );
        let offer = vault
            .offer_for(&page("https://www.bank.example"), &id)
            .unwrap();
        assert_eq!(
            (offer.title.as_str(), offer.username.as_str(), offer.exact),
            ("Bank", "alice", false)
        );
        assert!(vault.offer_for(&page("https://evil.example"), &id).is_err());
        let wrong = vault
            .fill_for(&page("https://evil.example"), &id)
            .unwrap_err();
        assert_eq!(wrong.code(), crate::ErrorCode::NotFound);
        assert!(vault.fill_for(&page("http://bank.example"), &id).is_err());
        assert!(
            vault
                .fill_for(&page("https://bank.example"), "not-an-id")
                .is_err()
        );
    }

    #[test]
    fn a_code_is_given_only_on_its_own_site() {
        let (_dir, mut vault) = vault();
        let github = page("https://github.com");
        let with = vault
            .add_entry(&EntryInput {
                otp: Some(s(
                    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60&digits=8",
                )),
                ..login("GitHub", "octo", "https://github.com", "hunter2")
            })
            .unwrap();
        let without = vault
            .add_entry(&login("Plain", "octo", "https://github.com", "pw"))
            .unwrap();

        let code = vault.code_for(&github, &with).unwrap();
        assert_eq!((code.code.len(), code.period), (8, 60));
        assert!(code.valid_for <= 60);
        assert!(vault.offer_for(&github, &with).unwrap().otp);
        assert!(!vault.offer_for(&github, &without).unwrap().otp);
        for (page, id) in [
            (&github, &without),
            (&page("https://evil.example"), &with),
            (&page("http://github.com"), &with),
        ] {
            assert!(matches!(vault.code_for(page, id), Err(Error::NotFound(_))));
        }
        vault.remove_login(&github, &with).unwrap();
        assert!(matches!(
            vault.code_for(&github, &with),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn a_2fa_secret_no_code_can_be_made_from_is_not_offered() {
        let (_dir, mut vault) = vault();
        let id = vault
            .add_entry(&login("Bank", "x", "https://bank.example", "pw"))
            .unwrap();
        // As a KeePass file made elsewhere may hold it.
        vault
            .db
            .entry_mut(parse_id(&id).unwrap())
            .unwrap()
            .set_protected(fields::OTP, "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP");
        let bank = page("https://bank.example");
        assert!(!vault.logins_for(&bank)[0].otp);
        assert!(matches!(
            vault.code_for(&bank, &id),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn a_2fa_secret_from_a_page_goes_to_a_login_of_its_site() {
        let (_dir, mut vault) = vault();
        let github = page("https://github.com");
        let id = vault
            .add_entry(&login("GitHub", "octo", "https://github.com", "pw"))
            .unwrap();
        let secret = |vault: &Vault, id: &str| {
            vault
                .secret(id, crate::vault::SecretField::Otp)
                .map(|p| p.expose_secret().to_owned())
        };
        let saved = AddedOtp::Saved {
            entry_id: id.clone(),
            project: None,
        };
        let key = s("jbsw y3dp ehpk 3pxp");
        assert_eq!(
            vault.add_otp(&github, Some(&id), "", &key, false).unwrap(),
            saved
        );
        assert!(vault.offer_for(&github, &id).unwrap().otp);
        // The same one again, however it is written, changes nothing.
        let same = s("otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub");
        assert_eq!(
            vault.add_otp(&github, Some(&id), "", &same, true).unwrap(),
            AddedOtp::Kept {
                entry_id: id.clone()
            }
        );
        // Another one only when asked to replace it; the old stays in the history.
        let other = s("otpauth://totp/GitHub:octo?secret=KRSXG5CTMVRXEZLU");
        let before = secret(&vault, &id).unwrap();
        assert_eq!(
            vault
                .add_otp(&github, Some(&id), "", &other, false)
                .unwrap(),
            AddedOtp::Exists
        );
        assert_eq!(secret(&vault, &id).unwrap(), before);
        let versions = |vault: &Vault| {
            let entry = vault.find(&id).unwrap();
            entry
                .history
                .as_ref()
                .map(|history| {
                    history
                        .get_entries()
                        .iter()
                        .filter_map(|e| e.get(fields::OTP).map(str::to_owned))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        assert_eq!(versions(&vault), Vec::<String>::new());
        assert_eq!(
            vault.add_otp(&github, Some(&id), "", &other, true).unwrap(),
            saved
        );
        assert!(secret(&vault, &id).unwrap().contains("KRSXG5CTMVRXEZLU"));
        assert_eq!(versions(&vault), vec![before]);
        // Neither another site's login nor one in the recycle bin.
        assert!(matches!(
            vault.add_otp(&page("https://evil.example"), Some(&id), "", &key, true),
            Err(Error::NotFound(_))
        ));
        vault.remove_login(&github, &id).unwrap();
        assert!(matches!(
            vault.add_otp(&github, Some(&id), "", &key, true),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn a_2fa_secret_from_a_page_can_make_a_new_login() {
        let (_dir, mut vault) = vault();
        let shop = page("https://shop.example");
        let key = s("otpauth://totp/Shop:nina?secret=JBSWY3DPEHPK3PXP");
        let AddedOtp::Saved { entry_id, project } =
            vault.add_otp(&shop, None, " nina ", &key, false).unwrap()
        else {
            panic!("not saved");
        };
        assert_eq!(project, None);
        let offers = vault.logins_for(&shop);
        assert_eq!(offers.len(), 1);
        assert_eq!(
            (offers[0].id.as_str(), offers[0].username.as_str()),
            (entry_id.as_str(), "nina")
        );
        assert!(offers[0].otp);
        assert_eq!(vault.code_for(&shop, &entry_id).unwrap().code.len(), 6);
        // What no codes can be made from is refused, and leaves nothing behind.
        for bad in [
            "",
            "hello",
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
            &format!(
                "otpauth://totp/{}?secret=JBSWY3DPEHPK3PXP",
                "x".repeat(5000)
            ),
        ] {
            assert!(
                vault.add_otp(&shop, None, "", &s(bad), false).is_err(),
                "{bad}"
            );
            assert!(
                vault
                    .add_otp(&shop, Some(&entry_id), "", &s(bad), true)
                    .is_err(),
                "{bad}"
            );
        }
        assert!(
            vault
                .add_otp(&shop, None, &"x".repeat(MAX_USERNAME + 1), &key, false)
                .is_err()
        );
        assert_eq!(vault.logins_for(&shop).len(), 1);
    }

    #[test]
    fn typed_logins_are_checked_saved_and_updated() {
        let (_dir, mut vault) = vault();
        let shop = page("https://shop.example.com");
        assert_eq!(vault.check_login(&shop, "bob", &s("pw1")), CheckReply::New);

        let (id, project) = vault.save_login(&shop, " bob ", &s("pw1")).unwrap();
        assert_eq!(project, None);
        let entry = vault.entry(&id).unwrap();
        assert_eq!(entry.summary.title, "example.com");
        assert_eq!(entry.summary.url, "https://shop.example.com");
        assert_eq!(entry.summary.username, "bob");
        assert_eq!(
            vault.check_login(&shop, "BOB", &s("pw1")),
            CheckReply::Saved
        );
        assert_eq!(
            vault.check_login(&shop, "bob", &s("pw2")),
            CheckReply::Update {
                entry_id: id.clone(),
                title: "example.com".into()
            }
        );
        assert_eq!(
            vault.check_login(&shop, "carol", &s("pw1")),
            CheckReply::New
        );

        vault.update_login(&shop, &id, &s("pw2")).unwrap();
        assert_eq!(
            vault
                .secret(&id, crate::vault::SecretField::Password)
                .unwrap()
                .expose_secret(),
            "pw2"
        );
        assert_eq!(vault.entry(&id).unwrap().history_len, 1);
        assert!(
            vault
                .update_login(&page("https://other.com"), &id, &s("x"))
                .is_err()
        );
        assert!(vault.save_login(&shop, "bob", &s("")).is_err());
    }

    #[test]
    fn a_saved_login_joins_the_one_project_holding_its_site() {
        use crate::vault::projects::{ProjectColor, ProjectInput};
        let (_dir, mut vault) = vault();
        let shop = page("https://shop.example.com");
        let project = |vault: &mut Vault, name: &str| {
            vault
                .add_project(&ProjectInput {
                    name: name.into(),
                    color: ProjectColor::Teal,
                })
                .unwrap()
        };
        let member = |id: &str| ProjectMember::Login { id: id.into() };

        // No project holds the site's logins: Personal.
        let (first, project_name) = vault.save_login(&shop, "a", &s("pw")).unwrap();
        assert_eq!(project_name, None);

        // One does: the next login goes there too.
        let work = project(&mut vault, "Work");
        vault
            .set_project_member(&work, &member(&first), true)
            .unwrap();
        let (second, project_name) = vault.save_login(&shop, "b", &s("pw")).unwrap();
        assert_eq!(project_name.as_deref(), Some("Work"));
        assert!(vault.project(&work).unwrap().logins.contains(&second));

        // A login of another host of the site counts; one of another site doesn't.
        let other = vault
            .add_entry(&login("Other", "x", "https://other.com", "pw"))
            .unwrap();
        let home = project(&mut vault, "Home");
        vault
            .set_project_member(&home, &member(&other), true)
            .unwrap();
        let (_, project_name) = vault
            .save_login(&page("https://www.example.com"), "c", &s("pw"))
            .unwrap();
        assert_eq!(project_name.as_deref(), Some("Work"));

        // Two projects hold the site's logins: Personal, the user decides.
        vault
            .set_project_member(&home, &member(&first), true)
            .unwrap();
        let (third, project_name) = vault.save_login(&shop, "d", &s("pw")).unwrap();
        assert_eq!(project_name, None);
        assert!(vault.projects().iter().all(|p| !p.logins.contains(&third)));
    }

    #[test]
    fn a_site_project_counts_logins_outside_the_bin_and_a_full_one_keeps_personal() {
        use crate::vault::projects::{ProjectColor, ProjectInput};
        let (_dir, mut vault) = vault();
        let shop = page("https://shop.example.com");
        let work = vault
            .add_project(&ProjectInput {
                name: "Work".into(),
                color: ProjectColor::Teal,
            })
            .unwrap();
        let member = |id: &str| ProjectMember::Login { id: id.into() };
        // Two of the site's logins in one project: that project.
        let (a, _) = vault.save_login(&shop, "a", &s("pw")).unwrap();
        let (b, _) = vault.save_login(&shop, "b", &s("pw")).unwrap();
        vault.set_project_member(&work, &member(&a), true).unwrap();
        vault.set_project_member(&work, &member(&b), true).unwrap();
        assert_eq!(
            vault.site_project(&shop).map(|(_, n)| n).as_deref(),
            Some("Work")
        );
        // Only in the recycle bin: no project to follow.
        vault.trash_entry(&a).unwrap();
        vault.trash_entry(&b).unwrap();
        assert_eq!(vault.site_project(&shop), None);
        vault.restore_entry(&a).unwrap();
        // A full project: saved in Personal, said as none.
        vault.fill_logins_for_test(&work, crate::vault::projects::MAX_MEMBERS);
        let (c, project) = vault.save_login(&shop, "c", &s("pw")).unwrap();
        assert_eq!(project, None);
        assert!(vault.entry(&c).is_ok());
    }

    #[test]
    fn logins_are_edited_and_removed_only_on_their_own_site() {
        let (_dir, mut vault) = vault();
        let shop = page("https://shop.example.com");
        let other = page("https://other.com");
        let (id, _) = vault.save_login(&shop, "bob", &s("pw1")).unwrap();

        // Another site can't touch it by naming its id.
        let wrong = vault
            .edit_login(&other, &id, Some("eve"), Some(&s("x")))
            .unwrap_err();
        assert_eq!(wrong.code(), crate::ErrorCode::NotFound);
        assert_eq!(
            vault.remove_login(&other, &id).unwrap_err().code(),
            crate::ErrorCode::NotFound
        );

        // The username alone: the password stays.
        vault
            .edit_login(&shop, &id, Some(" robert "), None)
            .unwrap();
        let entry = vault.entry(&id).unwrap();
        assert_eq!(entry.summary.username, "robert");
        assert_eq!(entry.history_len, 1);
        assert_eq!(
            vault.check_login(&shop, "robert", &s("pw1")),
            CheckReply::Saved
        );

        // The password alone: the old one goes to the history.
        vault.edit_login(&shop, &id, None, Some(&s("pw2"))).unwrap();
        assert_eq!(
            vault
                .secret(&id, crate::vault::SecretField::Password)
                .unwrap()
                .expose_secret(),
            "pw2"
        );
        assert_eq!(vault.entry(&id).unwrap().history_len, 2);

        // Nothing new: no new history.
        vault
            .edit_login(&shop, &id, Some("robert"), Some(&s("pw2")))
            .unwrap();
        vault.edit_login(&shop, &id, None, None).unwrap();
        assert_eq!(vault.entry(&id).unwrap().history_len, 2);

        assert!(vault.edit_login(&shop, &id, None, Some(&s(""))).is_err());
        assert!(
            vault
                .edit_login(&shop, &id, Some(&"x".repeat(MAX_USERNAME + 1)), None)
                .is_err()
        );
        assert!(vault.edit_login(&shop, &id, Some("a\0b"), None).is_err());

        // Removing moves it to the recycle bin, where it is no login of the
        // page any more.
        vault.remove_login(&shop, &id).unwrap();
        let entry = vault.entry(&id).unwrap();
        assert!(entry.summary.in_trash);
        assert_eq!(vault.logins_for(&shop), Vec::new());
        assert!(vault.remove_login(&shop, &id).is_err());
        assert!(vault.edit_login(&shop, &id, Some("x"), None).is_err());
        vault.restore_entry(&id).unwrap();
        assert_eq!(vault.logins_for(&shop).len(), 1);
    }
}
