//! Autofill: which of the vault's logins another app or a web page may be
//! offered, and filling one.
//!
//! The app's autofill service tells the core who asks ([`FillRequester`]):
//! the package of the activity with the login fields, which Android vouches
//! for, the certificates that package is signed with, and the web domain
//! and scheme the fields say they are on, which the app with the fields
//! makes up as it likes. The core decides what that is ([`FillTarget`]):
//!
//! - **A web page**, only when the package is a browser on the allowlist
//!   and signed with that browser's certificate ([`browsers`]). Its logins
//!   are those the browser extension would offer on the page: same
//!   registrable domain exactly, never an `https` login on an `http` page,
//!   same port ([`sshkm_core::browser::Origin`], [`Vault::logins_for`]).
//!   Android gives no port, so a page counts as on its scheme's default
//!   port, and when a browser gives no scheme the page counts as `http`. An
//!   `https` login is never filled into an `http` page, not even picked in
//!   search.
//! - **A fake browser**: a browser's package name signed by someone else
//!   gets nothing, whatever the user says.
//! - **An app** otherwise, whatever domain it reports. Its logins are those
//!   that name its package (`androidapp://<package>`) and those the user let
//!   it have before; the first fill of a login into an app asks, and the
//!   app's certificates are pinned ([`apps`]).
//!
//! The dropdown shows a login's title and user name only. Its password
//! crosses the bridge when the user picked it, for that one login
//! ([`PhoneVault::autofill_fill`]), after the same checks again.
//!
//! All of this is Android's. On an iPhone the system works out who asks, and
//! names no app: [`services`].
//!
//! [`Vault::logins_for`]: sshkm_core::vault::Vault::logins_for

pub mod apps;
pub mod browsers;
pub mod services;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use sshkm_core::ExposeSecret;
use sshkm_core::browser::Origin;
use sshkm_core::vault::{EntryKind, EntrySummary, SecretField, Vault};

pub use self::apps::{AllowedApp, AllowedApps, AppTrust};
use self::browsers::KnownBrowser;
pub use self::services::{FillIdentity, FillService, ServiceMatches};
use super::PhoneVault;
use crate::CoreError;

/// Most logins offered at once, as on a page in the browser extension.
const MAX_OFFERS: usize = 50;
/// Longest address [`FillCheck::AskSite`] names.
const MAX_SHOWN: usize = 100;

/// Who asks to fill, as Android tells the autofill service.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillRequester {
    /// The package of the activity with the fields (`AssistStructure`'s
    /// activity, which Android checks against the activity that asked).
    pub package_name: String,
    /// SHA-256 of each certificate the package is signed with now, hex.
    pub signers: Vec<String>,
    /// SHA-256 of the certificates it was signed with before a key rotation
    /// (its signing history without the current one); usually none.
    pub past_signers: Vec<String>,
    /// The web domain the fields report (`ViewNode.webDomain`).
    pub web_domain: Option<String>,
    /// Its scheme (`ViewNode.webScheme`), when reported.
    pub web_scheme: Option<String>,
}

/// What the fields belong to, as autofill believes it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FillTarget {
    /// A web page in a browser on the allowlist.
    Page {
        /// The browser's name.
        browser: String,
        /// `https://host`, the page's origin.
        origin: String,
        /// The page's host, to show.
        host: String,
    },
    /// A browser's own screen, or a page that isn't on the web (`file:`,
    /// the browser's settings): no login belongs there.
    BrowserScreen { browser: String },
    /// Any other app, whatever web domain it reports.
    App {
        package_name: String,
        trust: AppTrust,
    },
}

/// A login offered: no secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillOffer {
    pub id: String,
    pub title: String,
    pub username: String,
    /// Saved for this very host (a page), or naming this package (an app).
    pub exact: bool,
    /// Filling it asks nothing: on a page always, in an app once the user
    /// let it have this login.
    pub allowed: bool,
}

/// The logins to offer, and what they are offered to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillMatches {
    pub target: FillTarget,
    pub offers: Vec<FillOffer>,
}

/// What filling a login takes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FillCheck {
    /// Fill it.
    Allowed,
    /// The first fill of this login into this app: ask the user, then fill
    /// with `confirmed`, which records it.
    AskApp,
    /// A login that doesn't belong to the page (picked in search), or a
    /// browser screen that isn't a web page: ask every time. `saved_for` is
    /// the host or address the login is saved for, empty if none.
    AskSite { saved_for: String },
    /// Never, whatever the user says.
    Refused { reason: FillRefusal },
}

/// Why a login is never filled there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FillRefusal {
    /// The app is signed by someone else than when the user first let it
    /// have a login.
    AppChanged,
    /// Android didn't say how the app is signed.
    AppUnverified,
    /// The app has a browser's package name but not its certificate.
    FakeBrowser,
    /// The page is `http` and the login is saved for `https`: anyone on the
    /// network could make that page.
    InsecurePage,
}

/// A login's values for the fields. Its `Debug` leaves the password out.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillValues {
    pub username: String,
    /// `None` when the fields have no password field.
    pub password: Option<String>,
}

impl std::fmt::Debug for FillValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FillValues")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// [`FillTarget`], with what the checks need.
enum Resolved {
    Page {
        browser: &'static KnownBrowser,
        page: Origin,
    },
    BrowserScreen(&'static KnownBrowser),
    App {
        package: String,
        trust: AppTrust,
        signers: BTreeSet<String>,
        past: BTreeSet<String>,
    },
}

#[uniffi::export]
impl PhoneVault {
    /// The logins to offer `requester`, those for its very host or naming
    /// its package first. Needs the vault open.
    pub fn autofill_matches(&self, requester: FillRequester) -> Result<FillMatches, CoreError> {
        let allowed = self.allowed_apps();
        self.read(|vault| {
            let resolved = resolve(requester, &allowed)?;
            let offers = match &resolved {
                Resolved::Page { page, .. } => page_offers(vault, page),
                Resolved::BrowserScreen(_) => Vec::new(),
                Resolved::App { package, trust, .. } => {
                    app_offers(vault, &allowed, package, *trust)?
                }
            };
            Ok(FillMatches {
                target: target(&resolved),
                offers,
            })
        })
    }

    /// What filling login `id` into `requester` takes. `NotFound` if it
    /// isn't a login, or is in the recycle bin.
    pub fn autofill_check(
        &self,
        requester: FillRequester,
        id: &str,
    ) -> Result<FillCheck, CoreError> {
        let allowed = self.allowed_apps();
        self.read(|vault| {
            let resolved = resolve(requester, &allowed)?;
            check(vault, &allowed, &resolved, id)
        })
    }

    /// Login `id`'s values for `requester`'s fields, its password only
    /// `with_password`. A login [`FillCheck::AskApp`] or
    /// [`FillCheck::AskSite`] needs `confirmed`, the user's yes; an app's
    /// yes is recorded. Fails for [`FillCheck::Refused`].
    pub fn autofill_fill(
        &self,
        requester: FillRequester,
        id: &str,
        confirmed: bool,
        with_password: bool,
    ) -> Result<FillValues, CoreError> {
        let allowed = self.allowed_apps();
        self.read(|vault| {
            let resolved = resolve(requester, &allowed)?;
            match check(vault, &allowed, &resolved, id)? {
                FillCheck::Refused { .. } => {
                    return Err(sshkm_core::Error::InvalidInput(
                        "this login is never filled here".into(),
                    ));
                }
                FillCheck::AskApp | FillCheck::AskSite { .. } if !confirmed => {
                    return Err(sshkm_core::Error::InvalidInput(
                        "the user wasn't asked".into(),
                    ));
                }
                FillCheck::AskApp => {
                    if let Resolved::App {
                        package,
                        signers,
                        past,
                        ..
                    } = &resolved
                    {
                        allowed.allow(package, id, signers, past)?;
                    }
                }
                FillCheck::Allowed | FillCheck::AskSite { .. } => {}
            }
            values(vault, id, with_password)
        })
    }

    /// The apps the user let have logins. Needs the vault open.
    pub fn autofill_apps(&self) -> Result<Vec<AllowedApp>, CoreError> {
        let allowed = self.allowed_apps();
        self.read(|vault| {
            allowed.list(|id| {
                vault
                    .entry(id)
                    .ok()
                    .filter(|entry| !entry.summary.in_trash)
                    .map(|entry| entry.summary.title)
            })
        })
    }

    /// Forgets an app the user let have logins: its next fill asks again.
    /// `Parse` while the list can't be read. Needs the vault open.
    pub fn autofill_forget_app(&self, package_name: &str) -> Result<(), CoreError> {
        let allowed = self.allowed_apps();
        self.read(|_| allowed.forget(package_name).map(drop))
    }

    /// Starts the list of allowed apps over when it can't be read (`Parse`
    /// from the calls above): the file is moved aside, and every app is
    /// asked again. Needs the vault open.
    pub fn autofill_reset_apps(&self) -> Result<(), CoreError> {
        let allowed = self.allowed_apps();
        self.read(|_| allowed.reset())
    }
}

impl PhoneVault {
    fn allowed_apps(&self) -> AllowedApps {
        AllowedApps::new(apps::file_in(self.folder()))
    }
}

/// What `requester` is, by the rules of the module's documentation.
fn resolve(requester: FillRequester, allowed: &AllowedApps) -> sshkm_core::Result<Resolved> {
    let signers = apps::certificates(&requester.signers);
    if let Some(browser) = browsers::known_browser(&requester.package_name, &signers) {
        let page = requester
            .web_domain
            .as_deref()
            .and_then(|domain| page_origin(domain, requester.web_scheme.as_deref()));
        return Ok(match page {
            Some(page) => Resolved::Page { browser, page },
            None => Resolved::BrowserScreen(browser),
        });
    }
    let past = apps::certificates(&requester.past_signers);
    let trust = if browsers::is_browser_package(&requester.package_name) {
        AppTrust::FakeBrowser
    } else {
        allowed.trust(&requester.package_name, &signers, &past)?
    };
    Ok(Resolved::App {
        package: requester.package_name,
        trust,
        signers,
        past,
    })
}

/// The origin of a page a browser reports: its domain (a host, without a
/// port, as Android gives it) and scheme, `http` when it gives none, so an
/// `https` login is never offered on a page that may not be. `None` for
/// anything but a web page's host.
fn page_origin(domain: &str, scheme: Option<&str>) -> Option<Origin> {
    let scheme = match scheme.map(str::trim) {
        None | Some("") => "http",
        Some(s) if s.eq_ignore_ascii_case("https") => "https",
        Some(s) if s.eq_ignore_ascii_case("http") => "http",
        Some(_) => return None,
    };
    let domain = domain.trim();
    let bracketed = domain.starts_with('[') && domain.ends_with(']');
    if domain.is_empty()
        || domain
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '@' | '?' | '#'))
        || (domain.contains(':') && !bracketed)
    {
        return None;
    }
    Origin::parse(&format!("{scheme}://{domain}")).ok()
}

fn target(resolved: &Resolved) -> FillTarget {
    match resolved {
        Resolved::Page { browser, page } => FillTarget::Page {
            browser: browser.name.to_owned(),
            origin: page.to_string(),
            host: page.host().to_owned(),
        },
        Resolved::BrowserScreen(browser) => FillTarget::BrowserScreen {
            browser: browser.name.to_owned(),
        },
        Resolved::App { package, trust, .. } => FillTarget::App {
            package_name: package.clone(),
            trust: *trust,
        },
    }
}

/// The logins the browser extension would offer on `page`.
fn page_offers(vault: &Vault, page: &Origin) -> Vec<FillOffer> {
    vault
        .logins_for(page)
        .into_iter()
        .map(|offer| FillOffer {
            id: offer.id,
            title: offer.title,
            username: offer.username,
            exact: offer.exact,
            allowed: true,
        })
        .collect()
}

fn values(vault: &Vault, id: &str, with_password: bool) -> sshkm_core::Result<FillValues> {
    let username = vault.entry(id)?.summary.username;
    let password = if with_password {
        Some(
            vault
                .secret(id, SecretField::Password)?
                .expose_secret()
                .to_owned(),
        )
    } else {
        None
    };
    Ok(FillValues { username, password })
}

/// An app's logins: those naming its package, then those the user let it
/// have, unless it is signed by someone else now.
fn app_offers(
    vault: &Vault,
    allowed: &AllowedApps,
    package: &str,
    trust: AppTrust,
) -> sshkm_core::Result<Vec<FillOffer>> {
    if refusal(trust).is_some() {
        return Ok(Vec::new());
    }
    let let_have = if trust == AppTrust::Known {
        allowed.logins(package)?
    } else {
        BTreeSet::new()
    };
    let mut offers: Vec<FillOffer> = vault
        .entries()
        .into_iter()
        .filter(is_login)
        .filter_map(|entry| {
            let exact = apps::package_of(&entry.url) == Some(package);
            let allowed = let_have.contains(&entry.id);
            (exact || allowed).then_some(FillOffer {
                id: entry.id,
                title: entry.title,
                username: entry.username,
                exact,
                allowed,
            })
        })
        .collect();
    // `entries` is sorted by title; keep that within each group.
    offers.sort_by_key(|offer| !offer.exact);
    offers.truncate(MAX_OFFERS);
    Ok(offers)
}

fn is_login(entry: &EntrySummary) -> bool {
    entry.kind == EntryKind::Login && !entry.in_trash
}

fn check(
    vault: &Vault,
    allowed: &AllowedApps,
    resolved: &Resolved,
    id: &str,
) -> sshkm_core::Result<FillCheck> {
    let entry = find_login(vault, id)?;
    Ok(match resolved {
        Resolved::Page { page, .. } => check_page(page, &entry.url),
        Resolved::BrowserScreen(_) => FillCheck::AskSite {
            saved_for: saved_for(&entry.url),
        },
        Resolved::App { package, trust, .. } => match (trust, refusal(*trust)) {
            (_, Some(reason)) => FillCheck::Refused { reason },
            (AppTrust::Known, None) if allowed.logins(package)?.contains(id) => FillCheck::Allowed,
            (_, None) => FillCheck::AskApp,
        },
    })
}

/// `NotFound` if `id` isn't a login, or is in the recycle bin.
fn find_login(vault: &Vault, id: &str) -> sshkm_core::Result<EntrySummary> {
    let entry = vault.entry(id)?.summary;
    if is_login(&entry) {
        Ok(entry)
    } else {
        Err(sshkm_core::Error::NotFound(format!("login {id}")))
    }
}

/// What filling a login saved at `address` into `page` takes.
fn check_page(page: &Origin, address: &str) -> FillCheck {
    if page.fit(address).is_some() {
        FillCheck::Allowed
    } else if downgrades(page, address) {
        FillCheck::Refused {
            reason: FillRefusal::InsecurePage,
        }
    } else {
        FillCheck::AskSite {
            saved_for: saved_for(address),
        }
    }
}

/// Why an app this trusted gets nothing, if it doesn't.
fn refusal(trust: AppTrust) -> Option<FillRefusal> {
    match trust {
        AppTrust::New | AppTrust::Known => None,
        AppTrust::Changed => Some(FillRefusal::AppChanged),
        AppTrust::Unverified => Some(FillRefusal::AppUnverified),
        AppTrust::FakeBrowser => Some(FillRefusal::FakeBrowser),
    }
}

/// Whether filling a login saved at `address` into `page` would take it
/// from `https` to `http`, which the browser extension never does either.
fn downgrades(page: &Origin, address: &str) -> bool {
    !page.is_secure() && Origin::of_saved(address).is_some_and(|saved| saved.is_secure())
}

/// What a login is saved for, to show: its web address's host, the package
/// it names, or its address as it is, shortened.
fn saved_for(address: &str) -> String {
    if let Some(origin) = Origin::of_saved(address) {
        return origin.host().to_owned();
    }
    if let Some(package) = apps::package_of(address) {
        return package.to_owned();
    }
    let address = address.trim();
    if address.chars().count() > MAX_SHOWN {
        let cut: String = address.chars().take(MAX_SHOWN - 1).collect();
        format!("{cut}…")
    } else {
        address.chars().filter(|c| !c.is_control()).collect()
    }
}
