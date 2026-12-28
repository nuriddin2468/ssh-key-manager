//! Filling logins on an iPhone. iOS works out who asks for a login, and never says
//! which app it is. There are two ways to a login:
//!
//! - **iOS offers it** above the keyboard, out of a list the app gave it
//!   ([`PhoneVault::autofill_identities`]): address, user name and the
//!   login's id, never a password. iOS matches that list by names alone, so
//!   what goes on it is chosen for that ([`Origin::may_go_by_name`]). The user
//!   picks one, and the extension hears its address, not the page's: it can't
//!   tell that the page is `http`, or on another port.
//! - **The user opens the whole list**, and the extension hears what it is
//!   for ([`FillService`]): a page's address, or the domains an app says are
//!   its own, which iOS checks with the domain. There may be none. The logins
//!   that belong there come first, by the browser extension's rules
//!   ([`Origin`]). For another one the user is asked, as on Android. Where iOS
//!   names nothing there is nothing to compare: the user's pick decides. Where
//!   it names something that can't be read, the user is asked for every login:
//!   a page chooses its address, and an odd one (`about:blank`, `blob:`) must
//!   not get it more than a readable one would.

use std::collections::BTreeSet;

use sshkm_core::browser::Origin;
use sshkm_core::vault::Vault;

use super::{
    FillCheck, FillOffer, FillValues, MAX_OFFERS, PhoneVault, check_page, find_login, is_login,
    page_offers, page_origin, saved_for, values,
};
use crate::CoreError;

/// Where a login is wanted, as iOS says it (`ASCredentialServiceIdentifier`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FillService {
    /// A domain an app is linked with: `https`, as iOS checked it there.
    Domain { name: String },
    /// A page's address.
    Url { address: String },
    /// Something of a kind the app doesn't know. It still says that iOS named
    /// something.
    Unknown,
}

/// A login as iOS gets it, to offer it by itself: no secret, and no title.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillIdentity {
    pub id: String,
    /// `https://host`, nothing after it.
    pub address: String,
    pub username: String,
}

/// The logins that belong where one is wanted.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServiceMatches {
    /// The host it is wanted for, to show; `None` if iOS didn't say, or if it
    /// can't be read.
    pub host: Option<String>,
    pub offers: Vec<FillOffer>,
}

#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "UniFFI passes a list by value"
)]
impl PhoneVault {
    /// What iOS may offer by itself. Logins without a user name aren't there, as
    /// iOS would have nothing to show for them, nor are those in the recycle
    /// bin. Needs the vault open.
    pub fn autofill_identities(&self) -> Result<Vec<FillIdentity>, CoreError> {
        self.read(|vault| {
            Ok(vault
                .entries()
                .into_iter()
                .filter(|entry| is_login(entry) && !entry.username.trim().is_empty())
                .filter_map(|entry| {
                    let saved = Origin::of_saved(&entry.url)?;
                    saved.may_go_by_name().then(|| FillIdentity {
                        id: entry.id,
                        address: saved.to_string(),
                        username: entry.username,
                    })
                })
                .collect())
        })
    }

    /// The logins that belong to `services`, which go from the most to the
    /// least specific, as iOS gives them. Needs the vault open.
    pub fn autofill_service_matches(
        &self,
        services: Vec<FillService>,
    ) -> Result<ServiceMatches, CoreError> {
        let pages = pages(&services);
        self.read(|vault| {
            Ok(ServiceMatches {
                host: pages.first().map(|page| page.host().to_owned()),
                offers: offers(vault, &pages),
            })
        })
    }

    /// What filling login `id` there takes: [`FillCheck::AskSite`] for one
    /// that is saved for another site, and for any if none of `services` can be
    /// read. `NotFound` if it isn't a login, or is in the recycle bin.
    pub fn autofill_service_check(
        &self,
        services: Vec<FillService>,
        id: &str,
    ) -> Result<FillCheck, CoreError> {
        self.read(|vault| check(vault, &services, id))
    }

    /// Login `id`'s user name and password. One [`FillCheck::AskSite`] needs
    /// `confirmed`, the user's yes. Fails for [`FillCheck::Refused`].
    pub fn autofill_service_fill(
        &self,
        services: Vec<FillService>,
        id: &str,
        confirmed: bool,
    ) -> Result<FillValues, CoreError> {
        self.read(|vault| match check(vault, &services, id)? {
            FillCheck::Allowed => values(vault, id, true),
            FillCheck::AskSite { .. } if confirmed => values(vault, id, true),
            FillCheck::AskSite { .. } | FillCheck::AskApp => Err(sshkm_core::Error::InvalidInput(
                "the user wasn't asked".into(),
            )),
            FillCheck::Refused { .. } => Err(sshkm_core::Error::InvalidInput(
                "this login is never filled here".into(),
            )),
        })
    }
}

/// What a login of this address is saved for, in a list to pick from: the
/// host, with a port of its own. The address itself if it isn't a web page's.
#[uniffi::export]
pub fn autofill_site(address: &str) -> String {
    match Origin::of_saved(address).map(|origin| origin.to_string()) {
        Some(origin) => origin
            .split_once("://")
            .map_or(origin.clone(), |(_, site)| site.to_owned()),
        None => saved_for(address),
    }
}

/// The pages `services` are; what isn't a web page's is left out.
fn pages(services: &[FillService]) -> Vec<Origin> {
    services
        .iter()
        .filter_map(|service| match service {
            FillService::Domain { name } => page_origin(name, Some("https")),
            // One without a scheme isn't taken for `https`.
            FillService::Url { address } if address.contains("://") => Origin::of_saved(address),
            FillService::Url { .. } | FillService::Unknown => None,
        })
        .collect()
}

fn offers(vault: &Vault, pages: &[Origin]) -> Vec<FillOffer> {
    let mut seen = BTreeSet::new();
    let mut offers: Vec<FillOffer> = pages
        .iter()
        .flat_map(|page| page_offers(vault, page))
        .filter(|offer| seen.insert(offer.id.clone()))
        .collect();
    offers.truncate(MAX_OFFERS);
    offers
}

/// What the page that lets the most asks for. Without `services` the user's
/// pick is enough; with none that can be read it isn't.
fn check(vault: &Vault, services: &[FillService], id: &str) -> sshkm_core::Result<FillCheck> {
    let entry = find_login(vault, id)?;
    if services.is_empty() {
        return Ok(FillCheck::Allowed);
    }
    let checks: Vec<FillCheck> = pages(services)
        .iter()
        .map(|page| check_page(page, &entry.url))
        .collect();
    if checks.contains(&FillCheck::Allowed) {
        return Ok(FillCheck::Allowed);
    }
    Ok(checks.into_iter().next().unwrap_or(FillCheck::AskSite {
        saved_for: saved_for(&entry.url),
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use sshkm_core::ErrorCode;
    use tempfile::TempDir;

    use super::super::FillRefusal;
    use super::*;
    use crate::LoginInput;

    struct Phone {
        _dir: TempDir,
        vault: Arc<PhoneVault>,
    }

    impl Phone {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let vault = PhoneVault::new(dir.path().join("vault").to_string_lossy().into_owned());
            vault.create("made up".into()).unwrap();
            Self { _dir: dir, vault }
        }

        fn add(&self, title: &str, username: &str, url: &str) -> String {
            self.vault
                .add_login(LoginInput {
                    title: title.into(),
                    username: username.into(),
                    url: url.into(),
                    password: Some(format!("the password of {title}")),
                    notes: "a note".into(),
                    ..LoginInput::default()
                })
                .unwrap()
        }

        fn titles(&self, services: Vec<FillService>) -> Vec<String> {
            let matches = self.vault.autofill_service_matches(services).unwrap();
            matches
                .offers
                .into_iter()
                .map(|offer| offer.title)
                .collect()
        }

        fn identities(&self) -> Vec<(String, String)> {
            let mut all: Vec<_> = self
                .vault
                .autofill_identities()
                .unwrap()
                .into_iter()
                .map(|identity| (identity.address, identity.username))
                .collect();
            all.sort();
            all
        }
    }

    fn page(address: &str) -> FillService {
        FillService::Url {
            address: address.into(),
        }
    }

    fn domain(name: &str) -> FillService {
        FillService::Domain { name: name.into() }
    }

    fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> ErrorCode {
        let CoreError::Failed { code, .. } = result.unwrap_err();
        code
    }

    #[test]
    fn the_logins_of_what_ios_names_come_by_the_extensions_rules() {
        let phone = Phone::new();
        phone.add("Site", "a", "https://www.example.com/login");
        phone.add("Host", "b", "https://shop.example.com");
        phone.add("Port", "c", "https://shop.example.com:8443");
        phone.add("Other", "d", "https://example.org");
        phone.add("Android's app", "e", "androidapp://com.example.shop");

        let shop = "https://shop.example.com/cart?id=1#top";
        assert_eq!(phone.titles(vec![page(shop)]), ["Host", "Site"]);
        assert_eq!(
            phone.titles(vec![domain("shop.example.com")]),
            ["Host", "Site"]
        );
        assert_eq!(
            phone.titles(vec![page("https://shop.example.com:8443/")]),
            ["Port"]
        );
        // A login saved for `https` stays off `http`.
        assert_eq!(
            phone.titles(vec![page("http://shop.example.com/")]),
            [""; 0]
        );
        // The first is the more specific, and none comes twice.
        assert_eq!(
            phone.titles(vec![domain("shop.example.com"), domain("example.org")]),
            ["Host", "Site", "Other"]
        );
    }

    #[test]
    fn what_isnt_a_site_has_no_logins() {
        let phone = Phone::new();
        phone.add("Site", "a", "https://example.com");
        for service in [
            page("example.com"),
            page("file:///etc/passwd"),
            page("ssh://example.com"),
            domain("example.com.evil.org"),
            domain("example.com/login"),
            domain(""),
        ] {
            assert_eq!(phone.titles(vec![service.clone()]), [""; 0], "{service:?}");
        }
        let nothing = phone.vault.autofill_service_matches(Vec::new()).unwrap();
        assert_eq!((nothing.host, nothing.offers), (None, Vec::new()));
        let named = phone
            .vault
            .autofill_service_matches(vec![page("https://a.example.com/x")]);
        assert_eq!(named.unwrap().host.as_deref(), Some("a.example.com"));
    }

    #[test]
    fn a_login_of_another_site_is_filled_only_after_a_yes() {
        let phone = Phone::new();
        let id = phone.add("Mail", "me", "https://mail.example.com");
        let fill = |services: Vec<FillService>, confirmed| {
            phone.vault.autofill_service_fill(services, &id, confirmed)
        };

        let own = fill(vec![page("https://mail.example.com/")], false).unwrap();
        assert_eq!(own.username, "me");
        assert_eq!(own.password.as_deref(), Some("the password of Mail"));

        let other = vec![page("https://mail.example.org/")];
        assert_eq!(
            phone
                .vault
                .autofill_service_check(other.clone(), &id)
                .unwrap(),
            FillCheck::AskSite {
                saved_for: "mail.example.com".into()
            }
        );
        assert_eq!(code(fill(other.clone(), false)), ErrorCode::InvalidInput);
        assert!(fill(other, true).is_ok());

        // Any of the domains an app has will do.
        assert!(fill(vec![domain("example.org"), domain("example.com")], false).is_ok());
        // Nothing to compare it with: the user picked it.
        assert!(fill(Vec::new(), false).is_ok());
    }

    /// A page chooses its address. One the core can't read must not pass for
    /// iOS having named nothing, not even for a login that would fit.
    #[test]
    fn a_site_that_cant_be_read_is_asked_about() {
        let phone = Phone::new();
        let id = phone.add("Mail", "me", "https://example.com");
        let check = |services| {
            phone
                .vault
                .autofill_service_check(services, &id)
                .expect("a login")
        };
        let asks = FillCheck::AskSite {
            saved_for: "example.com".into(),
        };
        for service in [
            page("about:blank"),
            page("blob:https://example.com/1"),
            page("data:text/html,example.com"),
            page("https://xn--zz--.example.com/"),
            page("example.com"),
            page(""),
            domain(""),
            domain("xn--zz--.example.com"),
            FillService::Unknown,
        ] {
            let services = vec![service.clone()];
            assert_eq!(check(services.clone()), asks, "{service:?}");
            let matches = phone
                .vault
                .autofill_service_matches(services.clone())
                .unwrap();
            assert_eq!(matches.host, None, "{service:?}");
            assert_eq!(matches.offers, [], "{service:?}");

            let fill = |confirmed| {
                let services = services.clone();
                phone.vault.autofill_service_fill(services, &id, confirmed)
            };
            assert_eq!(code(fill(false)), ErrorCode::InvalidInput);
            assert!(fill(true).is_ok());

            // One beside it that can be read decides.
            let fits = vec![service.clone(), page("https://example.com/")];
            assert_eq!(check(fits), FillCheck::Allowed, "{service:?}");
            let insecure = vec![service, page("http://example.com/")];
            assert!(matches!(check(insecure), FillCheck::Refused { .. }));
        }
        assert_eq!(check(Vec::new()), FillCheck::Allowed);
    }

    #[test]
    fn an_https_login_never_goes_into_an_http_page() {
        let phone = Phone::new();
        let id = phone.add("Router", "admin", "https://router.example.com");
        let insecure = vec![page("http://router.example.com/")];
        assert_eq!(
            phone
                .vault
                .autofill_service_check(insecure.clone(), &id)
                .unwrap(),
            FillCheck::Refused {
                reason: FillRefusal::InsecurePage
            }
        );
        let filled = phone.vault.autofill_service_fill(insecure, &id, true);
        assert_eq!(code(filled), ErrorCode::InvalidInput);
    }

    #[test]
    fn a_trashed_login_is_nowhere() {
        let phone = Phone::new();
        let id = phone.add("Old", "me", "https://example.com");
        phone.vault.trash_login(&id).unwrap();
        assert_eq!(phone.identities(), []);
        assert_eq!(phone.titles(vec![domain("example.com")]), [""; 0]);
        let filled = phone.vault.autofill_service_fill(Vec::new(), &id, true);
        assert_eq!(code(filled), ErrorCode::NotFound);
    }

    #[test]
    fn ios_gets_an_address_a_user_name_and_an_id() {
        let phone = Phone::new();
        let id = phone.add("Shop", "me", "https://www.example.com/login?token=t0ken");
        phone.add("No user name", " ", "https://example.org");
        phone.add("No address", "me", "");
        phone.add("Shared name", "me", "https://alice.github.io");
        phone.add("Its own port", "me", "https://example.net:8443");

        let identities = phone.vault.autofill_identities().unwrap();
        assert!(identities.iter().all(|identity| identity.id == id));
        // The whole of it, so that nothing else can come along unseen.
        let all = format!("{identities:?}");
        assert!(!all.contains("password") && !all.contains("t0ken"), "{all}");
        assert!(!all.contains("Shop") && !all.contains("note"), "{all}");
        assert_eq!(
            phone.identities(),
            [("https://www.example.com".into(), "me".into())]
        );
        // What iOS gives back leads to the login, as long as it is saved for it.
        for identity in identities {
            let check = phone
                .vault
                .autofill_service_check(vec![page(&identity.address)], &id);
            assert_eq!(check.unwrap(), FillCheck::Allowed);
        }
    }

    #[test]
    fn a_list_names_the_site_and_not_the_whole_address() {
        for (address, site) in [
            ("https://www.example.com/login?user=me", "www.example.com"),
            ("example.com", "example.com"),
            ("http://localhost:8123/a", "localhost:8123"),
            ("https://[::1]:8443", "[::1]:8443"),
            ("", ""),
            (" the grey box ", "the grey box"),
        ] {
            assert_eq!(autofill_site(address), site, "{address}");
        }
    }

    #[test]
    fn nothing_is_told_of_a_locked_vault() {
        let phone = Phone::new();
        let id = phone.add("Mail", "me", "https://example.com");
        phone.vault.lock();
        assert_eq!(
            code(phone.vault.autofill_identities()),
            ErrorCode::VaultLocked
        );
        let matches = phone.vault.autofill_service_matches(Vec::new());
        assert_eq!(code(matches), ErrorCode::VaultLocked);
        let filled = phone.vault.autofill_service_fill(Vec::new(), &id, true);
        assert_eq!(code(filled), ErrorCode::VaultLocked);
    }

    /// The extension is a program of its own, so it has a `PhoneVault` of its
    /// own on the same files, which the app may be writing.
    #[test]
    fn a_reader_beside_the_app_gets_a_whole_vault() {
        let phone = Phone::new();
        let key = phone.vault.enable_device_unlock().unwrap();
        let folder = phone.vault.folder().to_string_lossy().into_owned();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let (mut before, mut openings) = (0, 0);
                while !done.load(Ordering::Relaxed) || openings == 0 {
                    let extension = PhoneVault::new(folder.clone());
                    extension
                        .unlock_with_device(&key.slot_id, key.key.clone())
                        .expect("the old file or the new one, never half of one");
                    let logins = extension.logins().unwrap().len();
                    assert!(logins >= before, "{logins} logins after {before}");
                    (before, openings) = (logins, openings + 1);
                }
                openings
            });
            for n in 0..60 {
                phone.add(&format!("Login {n}"), "me", "https://example.com");
            }
            done.store(true, Ordering::Relaxed);
            assert!(reader.join().unwrap() > 1);
        });
    }

    #[test]
    fn reading_leaves_the_files_as_they_are() {
        let phone = Phone::new();
        let id = phone.add("Mail", "me", "https://example.com");
        let key = phone.vault.enable_device_unlock().unwrap();
        let files = || {
            let mut files: Vec<_> = std::fs::read_dir(phone.vault.folder())
                .unwrap()
                .map(|entry| entry.unwrap())
                .map(|entry| (entry.path(), entry.metadata().unwrap().modified().unwrap()))
                .collect();
            files.sort();
            files
        };
        let before = files();
        let extension = PhoneVault::new(phone.vault.folder().to_string_lossy().into_owned());
        extension.info().unwrap();
        extension.opening_memory().unwrap();
        extension.unlock_with_device(&key.slot_id, key.key).unwrap();
        extension
            .autofill_service_matches(vec![domain("example.com")])
            .unwrap();
        extension
            .autofill_service_fill(Vec::new(), &id, false)
            .unwrap();
        extension.lock();
        assert_eq!(files(), before);
    }
}
