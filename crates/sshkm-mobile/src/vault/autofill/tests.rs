use std::collections::BTreeSet;
use std::sync::Arc;

use sshkm_core::vault::{EntryInput, EntryKind, Vault, VaultPaths};
use sshkm_core::{ErrorCode, SecretString};
use tempfile::TempDir;

use super::apps::{certificate, is_package_name, package_of};
use super::browsers::{KNOWN_BROWSERS, known_browser};
use super::*;

/// Chrome's release certificate, as Android's tools print it.
const CHROME_CERT: &str = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83";
/// Firefox's.
const FIREFOX_CERT: &str = "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04";
/// A bank's app, as the Play Store installs it.
const BANK: &str = "com.example.bank";
const BANK_CERT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
/// Someone else's app with the bank's package name, or the bank's next key.
const OTHER_CERT: &str = "2222222222222222222222222222222222222222222222222222222222222222";

struct Phone {
    _dir: TempDir,
    vault: Arc<PhoneVault>,
    ids: Ids,
}

struct Ids {
    github: String,
    bank: String,
    bank_too: String,
    mail: String,
    trashed_bank: String,
    server: String,
    intranet: String,
}

fn login(title: &str, username: &str, url: &str, password: &str) -> EntryInput {
    EntryInput {
        title: title.into(),
        username: username.into(),
        password: Some(SecretString::from(password)),
        url: url.into(),
        ..EntryInput::default()
    }
}

/// A phone with a vault from a computer, unlocked.
fn phone() -> Phone {
    let computer = TempDir::new().unwrap();
    let paths = VaultPaths::new(computer.path().join("vault.kdbx"));
    let (mut vault, _) = Vault::create(&paths, &SecretString::from("computer")).unwrap();
    let ids = Ids {
        github: vault
            .add_entry(&login(
                "GitHub",
                "octo",
                "https://github.com/login",
                "github secret",
            ))
            .unwrap(),
        bank: vault
            .add_entry(&login(
                "Bank",
                "me",
                "androidapp://com.example.bank",
                "bank secret",
            ))
            .unwrap(),
        bank_too: vault
            .add_entry(&login(
                "Bank, joint account",
                "us",
                "ANDROIDAPP://com.example.bank/",
                "joint secret",
            ))
            .unwrap(),
        mail: vault
            .add_entry(&login(
                "Mail",
                "me@example.com",
                "mail.example.com",
                "mail secret",
            ))
            .unwrap(),
        trashed_bank: vault
            .add_entry(&login(
                "Old bank",
                "me",
                "androidapp://com.example.bank",
                "old",
            ))
            .unwrap(),
        intranet: vault
            .add_entry(&login(
                "Intranet",
                "me",
                "http://wiki.intranet.example",
                "intranet secret",
            ))
            .unwrap(),
        server: vault
            .add_entry(&EntryInput {
                kind: EntryKind::Host,
                host: Some("db".into()),
                ..login(
                    "db",
                    "deploy",
                    "androidapp://com.example.bank",
                    "server secret",
                )
            })
            .unwrap(),
    };
    vault.trash_entry(&ids.trashed_bank).unwrap();
    vault.save(&computer.path().join("backups")).unwrap();
    let (database, secret) = (vault.saved_bytes().unwrap().to_vec(), vault.share_secret());

    let dir = TempDir::new().unwrap();
    let phone = PhoneVault::new(dir.path().join("vault").to_string_lossy().into_owned());
    phone.receive(database, secret).unwrap();
    phone.set_master_password("phone master".into()).unwrap();
    Phone {
        _dir: dir,
        vault: phone,
        ids,
    }
}

fn browser(package: &str, cert: &str, domain: &str, scheme: Option<&str>) -> FillRequester {
    FillRequester {
        package_name: package.into(),
        signers: vec![cert.into()],
        past_signers: Vec::new(),
        web_domain: Some(domain.into()),
        web_scheme: scheme.map(Into::into),
    }
}

fn chrome(domain: &str) -> FillRequester {
    browser("com.android.chrome", CHROME_CERT, domain, Some("https"))
}

fn app(package: &str, cert: &str) -> FillRequester {
    FillRequester {
        package_name: package.into(),
        signers: vec![cert.into()],
        past_signers: Vec::new(),
        web_domain: None,
        web_scheme: None,
    }
}

fn titles(matches: &FillMatches) -> Vec<&str> {
    matches.offers.iter().map(|o| o.title.as_str()).collect()
}

fn code<T: std::fmt::Debug>(result: Result<T, CoreError>) -> ErrorCode {
    let CoreError::Failed { code, .. } = result.unwrap_err();
    code
}

#[track_caller]
fn assert_none<T: std::fmt::Debug>(values: &[T]) {
    assert_eq!(values.len(), 0, "{values:?}");
}

#[track_caller]
fn assert_none_because<T: std::fmt::Debug>(values: &[T], why: &str) {
    assert_eq!(values.len(), 0, "{why}: {values:?}");
}

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

// --- The browser allowlist ---------------------------------------------------

#[test]
fn allowlist_is_well_formed() {
    let mut packages = BTreeSet::new();
    for browser in KNOWN_BROWSERS {
        assert!(
            packages.insert(browser.package),
            "{} twice",
            browser.package
        );
        assert!(is_package_name(browser.package), "{}", browser.package);
        assert!(!browser.certificates.is_empty(), "{}", browser.package);
        for cert in browser.certificates {
            assert_eq!(
                certificate(cert).as_deref(),
                Some(*cert),
                "{}",
                browser.package
            );
        }
    }
    for package in [
        "com.android.chrome",
        "org.mozilla.firefox",
        "com.sec.android.app.sbrowser",
        "com.microsoft.emmx",
        "com.brave.browser",
        "com.vivaldi.browser",
        "com.duckduckgo.mobile.android",
    ] {
        assert!(packages.contains(package), "{package}");
    }
}

#[test]
fn a_browser_is_its_package_and_its_certificate() {
    let chrome = set(&[&certificate(CHROME_CERT).unwrap()]);
    assert_eq!(
        known_browser("com.android.chrome", &chrome).map(|b| b.name),
        Some("Chrome")
    );
    // Chrome's package, someone else's certificate: a fake Chrome.
    assert!(known_browser("com.android.chrome", &set(&[OTHER_CERT])).is_none());
    // Chrome's certificate on another package: not a browser on the list.
    assert!(known_browser("com.example.notchrome", &chrome).is_none());
    // Firefox's certificate doesn't make Chrome's package a browser.
    assert!(known_browser("com.android.chrome", &set(&[FIREFOX_CERT])).is_none());
    assert!(known_browser("com.android.chrome", &BTreeSet::new()).is_none());
}

#[test]
fn a_page_in_a_known_browser_gets_its_site_logins() {
    let phone = phone();
    let matches = phone.vault.autofill_matches(chrome("github.com")).unwrap();
    assert_eq!(
        matches.target,
        FillTarget::Page {
            browser: "Chrome".into(),
            origin: "https://github.com".into(),
            host: "github.com".into(),
        }
    );
    assert_eq!(titles(&matches), ["GitHub"]);
    assert!(matches.offers[0].exact && matches.offers[0].allowed);

    let gist = phone
        .vault
        .autofill_matches(chrome("gist.github.com"))
        .unwrap();
    assert_eq!(titles(&gist), ["GitHub"]);
    assert!(!gist.offers[0].exact);

    // Firefox, as the browser with its own certificate.
    let firefox = browser(
        "org.mozilla.firefox",
        FIREFOX_CERT,
        "github.com",
        Some("https"),
    );
    assert_eq!(
        titles(&phone.vault.autofill_matches(firefox).unwrap()),
        ["GitHub"]
    );
}

#[test]
fn any_other_app_claiming_a_domain_gets_nothing_for_it() {
    let phone = phone();
    for requester in [
        // An app not on the list.
        browser(
            "com.example.fakebrowser",
            OTHER_CERT,
            "github.com",
            Some("https"),
        ),
        // Chrome's certificate on another package.
        browser(
            "com.example.fakebrowser",
            CHROME_CERT,
            "github.com",
            Some("https"),
        ),
    ] {
        let matches = phone.vault.autofill_matches(requester.clone()).unwrap();
        assert_eq!(
            matches.target,
            FillTarget::App {
                package_name: "com.example.fakebrowser".into(),
                trust: AppTrust::New
            },
            "{requester:?}"
        );
        assert_none_because(&matches.offers, &format!("{requester:?}"));
        // Picked in search, the fill asks first, and never as a page.
        assert_eq!(
            phone
                .vault
                .autofill_check(requester.clone(), &phone.ids.github)
                .unwrap(),
            FillCheck::AskApp,
            "{requester:?}"
        );
    }
}

#[test]
fn a_browsers_package_signed_by_someone_else_gets_nothing() {
    let phone = phone();
    for requester in [
        // Chrome's package name, signed by someone else.
        browser(
            "com.android.chrome",
            OTHER_CERT,
            "github.com",
            Some("https"),
        ),
        // Chrome's certificate only in the signing history.
        FillRequester {
            signers: vec![OTHER_CERT.into()],
            past_signers: vec![CHROME_CERT.into()],
            ..chrome("github.com")
        },
        // Without a page.
        app("org.mozilla.firefox", OTHER_CERT),
    ] {
        let matches = phone.vault.autofill_matches(requester.clone()).unwrap();
        assert_eq!(
            matches.target,
            FillTarget::App {
                package_name: requester.package_name.clone(),
                trust: AppTrust::FakeBrowser
            },
            "{requester:?}"
        );
        assert_none_because(&matches.offers, &format!("{requester:?}"));
        for id in [&phone.ids.github, &phone.ids.mail] {
            assert_eq!(
                phone.vault.autofill_check(requester.clone(), id).unwrap(),
                FillCheck::Refused {
                    reason: FillRefusal::FakeBrowser
                },
                "{requester:?}"
            );
            // Not even with the user's yes, and nothing is recorded.
            assert_eq!(
                code(phone.vault.autofill_fill(requester.clone(), id, true, true)),
                ErrorCode::InvalidInput
            );
        }
    }
    assert_none(&phone.vault.autofill_apps().unwrap());
}

#[test]
fn pages_match_by_the_extensions_rules() {
    let phone = phone();
    for domain in [
        "github.com.evil.io",
        "githuh.com",
        "evilgithub.com",
        "g\u{0456}thub.com",
        "xn--gthub-n4a.com",
        "github.com:8443",
        "github.com/login",
        "user@github.com",
        "",
        " ",
    ] {
        let matches = phone.vault.autofill_matches(chrome(domain)).unwrap();
        assert_none_because(&matches.offers, &format!("{domain:?}"));
    }
    // An https login stays off an http page.
    let http = browser(
        "com.android.chrome",
        CHROME_CERT,
        "github.com",
        Some("http"),
    );
    assert_none(&phone.vault.autofill_matches(http).unwrap().offers);
    // No scheme: http, so no https login.
    let no_scheme = browser("com.android.chrome", CHROME_CERT, "github.com", None);
    let matches = phone.vault.autofill_matches(no_scheme.clone()).unwrap();
    assert_eq!(
        matches.target,
        FillTarget::Page {
            browser: "Chrome".into(),
            origin: "http://github.com".into(),
            host: "github.com".into(),
        }
    );
    assert_none(&matches.offers);
    // An http login is offered there.
    let intranet = browser(
        "com.android.chrome",
        CHROME_CERT,
        "wiki.intranet.example",
        None,
    );
    assert_eq!(
        titles(&phone.vault.autofill_matches(intranet).unwrap()),
        ["Intranet"]
    );
    // A saved address without a scheme means https, as in the extension.
    assert_eq!(
        titles(
            &phone
                .vault
                .autofill_matches(chrome("mail.example.com"))
                .unwrap()
        ),
        ["Mail"]
    );
    // Upper case and a trailing dot are the same host.
    assert_eq!(
        titles(&phone.vault.autofill_matches(chrome("GitHub.COM.")).unwrap()),
        ["GitHub"]
    );
}

#[test]
fn a_browser_screen_that_isnt_a_web_page_gets_nothing() {
    let phone = phone();
    for requester in [
        browser(
            "com.android.chrome",
            CHROME_CERT,
            "github.com",
            Some("file"),
        ),
        browser(
            "com.android.chrome",
            CHROME_CERT,
            "github.com",
            Some("chrome"),
        ),
        FillRequester {
            web_domain: None,
            ..chrome("github.com")
        },
    ] {
        let matches = phone.vault.autofill_matches(requester.clone()).unwrap();
        assert_eq!(
            matches.target,
            FillTarget::BrowserScreen {
                browser: "Chrome".into()
            }
        );
        assert_none(&matches.offers);
        assert_eq!(
            phone
                .vault
                .autofill_check(requester, &phone.ids.github)
                .unwrap(),
            FillCheck::AskSite {
                saved_for: "github.com".into()
            }
        );
    }
}

#[test]
fn a_page_fills_its_login_and_asks_for_another_sites() {
    let phone = phone();
    let page = chrome("github.com");
    assert_eq!(
        phone
            .vault
            .autofill_check(page.clone(), &phone.ids.github)
            .unwrap(),
        FillCheck::Allowed
    );
    let values = phone
        .vault
        .autofill_fill(page.clone(), &phone.ids.github, false, true)
        .unwrap();
    assert_eq!(values.username, "octo");
    assert_eq!(values.password.as_deref(), Some("github secret"));

    // The mail login, picked in search on GitHub's page: asked every time.
    assert_eq!(
        phone
            .vault
            .autofill_check(page.clone(), &phone.ids.mail)
            .unwrap(),
        FillCheck::AskSite {
            saved_for: "mail.example.com".into()
        }
    );
    assert_eq!(
        code(
            phone
                .vault
                .autofill_fill(page.clone(), &phone.ids.mail, false, true)
        ),
        ErrorCode::InvalidInput
    );
    let values = phone
        .vault
        .autofill_fill(page.clone(), &phone.ids.mail, true, true)
        .unwrap();
    assert_eq!(values.password.as_deref(), Some("mail secret"));
    // Nothing was recorded: still asked, still not offered.
    assert!(matches!(
        phone
            .vault
            .autofill_check(page.clone(), &phone.ids.mail)
            .unwrap(),
        FillCheck::AskSite { .. }
    ));
    assert_eq!(
        titles(&phone.vault.autofill_matches(page).unwrap()),
        ["GitHub"]
    );
    assert!(!phone.vault.folder().join("autofill-apps.json").exists());
}

#[test]
fn an_https_login_never_goes_into_an_http_page() {
    let phone = phone();
    for page in [
        browser(
            "com.android.chrome",
            CHROME_CERT,
            "github.com",
            Some("http"),
        ),
        // No scheme counts as http.
        browser("com.android.chrome", CHROME_CERT, "github.com", None),
        // Another site, http too.
        browser(
            "com.android.chrome",
            CHROME_CERT,
            "evil.example",
            Some("http"),
        ),
    ] {
        // Picked in search: refused, not asked, even for its own site.
        for id in [&phone.ids.github, &phone.ids.mail] {
            assert_eq!(
                phone.vault.autofill_check(page.clone(), id).unwrap(),
                FillCheck::Refused {
                    reason: FillRefusal::InsecurePage
                },
                "{page:?}"
            );
            assert_eq!(
                code(phone.vault.autofill_fill(page.clone(), id, true, true)),
                ErrorCode::InvalidInput
            );
        }
        // A login without a web address still asks.
        assert!(matches!(
            phone
                .vault
                .autofill_check(page.clone(), &phone.ids.bank)
                .unwrap(),
            FillCheck::AskSite { .. }
        ));
    }
    // An http login on another http site asks, as on any other site.
    let other = browser(
        "com.android.chrome",
        CHROME_CERT,
        "evil.example",
        Some("http"),
    );
    assert_eq!(
        phone
            .vault
            .autofill_check(other, &phone.ids.intranet)
            .unwrap(),
        FillCheck::AskSite {
            saved_for: "wiki.intranet.example".into()
        }
    );
}

// --- Apps --------------------------------------------------------------------

#[test]
fn package_names_come_from_androidapp_addresses() {
    assert_eq!(
        package_of("androidapp://com.example.bank"),
        Some("com.example.bank")
    );
    assert_eq!(
        package_of(" ANDROIDAPP://com.example.bank/ "),
        Some("com.example.bank")
    );
    assert_eq!(
        package_of("androidapp://com.Example.app_2"),
        Some("com.Example.app_2")
    );
    for address in [
        "",
        "androidapp://",
        "androidapp://com",
        "androidapp://com.",
        "androidapp://.com.example",
        "androidapp://com..example",
        "androidapp://com.1example",
        "androidapp://com.exa mple",
        "androidapp://com.example/login",
        "androidapp://com.example.bank?x",
        "android://com.example.bank",
        "https://com.example.bank",
        "com.example.bank",
    ] {
        assert_eq!(package_of(address), None, "{address:?}");
    }
}

#[test]
fn certificates_are_normalised() {
    assert_eq!(
        certificate(CHROME_CERT).as_deref(),
        Some("f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83")
    );
    assert_eq!(certificate(" ABCD ").as_deref(), None);
    assert_eq!(certificate(&"g".repeat(64)), None);
    assert_eq!(certificate(&"a".repeat(62)), None);
}

#[test]
fn an_app_gets_the_logins_naming_it_and_asks_first() {
    let phone = phone();
    let bank = app(BANK, BANK_CERT);
    let matches = phone.vault.autofill_matches(bank.clone()).unwrap();
    assert_eq!(
        matches.target,
        FillTarget::App {
            package_name: BANK.into(),
            trust: AppTrust::New
        }
    );
    // Not the one in the recycle bin, nor the server password naming it.
    assert_eq!(titles(&matches), ["Bank", "Bank, joint account"]);
    assert!(matches.offers.iter().all(|o| o.exact && !o.allowed));

    assert_eq!(
        phone
            .vault
            .autofill_check(bank.clone(), &phone.ids.bank)
            .unwrap(),
        FillCheck::AskApp
    );
    assert_eq!(
        code(
            phone
                .vault
                .autofill_fill(bank.clone(), &phone.ids.bank, false, true)
        ),
        ErrorCode::InvalidInput
    );
    for id in [&phone.ids.trashed_bank, &phone.ids.server] {
        assert_eq!(
            code(phone.vault.autofill_check(bank.clone(), id)),
            ErrorCode::NotFound
        );
    }

    // The user said yes: filled, and recorded.
    let values = phone
        .vault
        .autofill_fill(bank.clone(), &phone.ids.bank, true, true)
        .unwrap();
    assert_eq!(values.username, "me");
    assert_eq!(values.password.as_deref(), Some("bank secret"));
    let matches = phone.vault.autofill_matches(bank.clone()).unwrap();
    assert_eq!(
        matches.target,
        FillTarget::App {
            package_name: BANK.into(),
            trust: AppTrust::Known
        }
    );
    assert_eq!(
        matches.offers.iter().map(|o| o.allowed).collect::<Vec<_>>(),
        [true, false]
    );
    assert_eq!(
        phone
            .vault
            .autofill_check(bank.clone(), &phone.ids.bank)
            .unwrap(),
        FillCheck::Allowed
    );
    // The other login for the same app still asks the first time.
    assert_eq!(
        phone
            .vault
            .autofill_check(bank, &phone.ids.bank_too)
            .unwrap(),
        FillCheck::AskApp
    );
}

#[test]
fn another_certificate_for_the_package_gets_nothing() {
    let phone = phone();
    phone
        .vault
        .autofill_fill(app(BANK, BANK_CERT), &phone.ids.bank, true, true)
        .unwrap();

    let fake = app(BANK, OTHER_CERT);
    let matches = phone.vault.autofill_matches(fake.clone()).unwrap();
    assert_eq!(
        matches.target,
        FillTarget::App {
            package_name: BANK.into(),
            trust: AppTrust::Changed
        }
    );
    assert_none(&matches.offers);
    for id in [&phone.ids.bank, &phone.ids.bank_too, &phone.ids.github] {
        assert_eq!(
            phone.vault.autofill_check(fake.clone(), id).unwrap(),
            FillCheck::Refused {
                reason: FillRefusal::AppChanged
            }
        );
        // Not even with the user's yes.
        assert_eq!(
            code(phone.vault.autofill_fill(fake.clone(), id, true, true)),
            ErrorCode::InvalidInput
        );
    }
    // Signed by several certificates, the bank's among them: every recorded
    // certificate is there, so it is the bank.
    let both = FillRequester {
        signers: vec![BANK_CERT.into(), OTHER_CERT.into()],
        ..app(BANK, BANK_CERT)
    };
    assert_eq!(
        phone.vault.autofill_check(both, &phone.ids.bank).unwrap(),
        FillCheck::Allowed
    );

    // The user forgets the app: asked again, and the new certificate is
    // recorded.
    assert_eq!(phone.vault.autofill_apps().unwrap().len(), 1);
    phone.vault.autofill_forget_app(BANK).unwrap();
    assert_none(&phone.vault.autofill_apps().unwrap());
    assert_eq!(
        phone
            .vault
            .autofill_check(fake.clone(), &phone.ids.bank)
            .unwrap(),
        FillCheck::AskApp
    );
    phone
        .vault
        .autofill_fill(fake.clone(), &phone.ids.bank, true, false)
        .unwrap();
    assert_eq!(
        phone
            .vault
            .autofill_check(app(BANK, BANK_CERT), &phone.ids.bank)
            .unwrap(),
        FillCheck::Refused {
            reason: FillRefusal::AppChanged
        }
    );
}

#[test]
fn a_rotated_key_is_still_the_app() {
    let phone = phone();
    phone
        .vault
        .autofill_fill(app(BANK, BANK_CERT), &phone.ids.bank, true, true)
        .unwrap();
    let rotated = FillRequester {
        signers: vec![OTHER_CERT.into()],
        past_signers: vec![BANK_CERT.into()],
        ..app(BANK, OTHER_CERT)
    };
    assert_eq!(
        phone
            .vault
            .autofill_check(rotated, &phone.ids.bank)
            .unwrap(),
        FillCheck::Allowed
    );
}

#[test]
fn an_app_android_says_nothing_about_gets_nothing() {
    let phone = phone();
    for requester in [
        FillRequester {
            signers: Vec::new(),
            ..app(BANK, BANK_CERT)
        },
        app(BANK, "not a certificate"),
        app("not a package", BANK_CERT),
    ] {
        let matches = phone.vault.autofill_matches(requester.clone()).unwrap();
        assert!(matches!(
            matches.target,
            FillTarget::App {
                trust: AppTrust::Unverified,
                ..
            }
        ));
        assert_none(&matches.offers);
        assert_eq!(
            phone
                .vault
                .autofill_check(requester.clone(), &phone.ids.bank)
                .unwrap(),
            FillCheck::Refused {
                reason: FillRefusal::AppUnverified
            }
        );
        assert!(
            phone
                .vault
                .autofill_fill(requester, &phone.ids.bank, true, true)
                .is_err()
        );
    }
}

#[test]
fn a_login_picked_for_an_app_is_offered_to_it_next_time() {
    let phone = phone();
    let shop = app("com.example.shop", OTHER_CERT);
    assert_none(&phone.vault.autofill_matches(shop.clone()).unwrap().offers);
    // Picked in search, the user says yes.
    assert_eq!(
        phone
            .vault
            .autofill_check(shop.clone(), &phone.ids.mail)
            .unwrap(),
        FillCheck::AskApp
    );
    let values = phone
        .vault
        .autofill_fill(shop.clone(), &phone.ids.mail, true, false)
        .unwrap();
    assert_eq!(values.username, "me@example.com");
    assert_eq!(values.password, None);

    let matches = phone.vault.autofill_matches(shop.clone()).unwrap();
    assert_eq!(titles(&matches), ["Mail"]);
    assert!(!matches.offers[0].exact && matches.offers[0].allowed);
    let apps = phone.vault.autofill_apps().unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].package_name, "com.example.shop");
    assert_eq!(apps[0].logins, ["Mail"]);
    assert!(apps[0].since > 0);

    // Another app with the same login gets nothing from that.
    assert_none(
        &phone
            .vault
            .autofill_matches(app("com.example.other", OTHER_CERT))
            .unwrap()
            .offers,
    );
}

#[test]
fn allowed_apps_are_kept_next_to_the_vault() {
    let phone = phone();
    phone
        .vault
        .autofill_fill(app(BANK, BANK_CERT), &phone.ids.bank, true, true)
        .unwrap();
    let file = phone.vault.allowed_apps();
    assert_eq!(file.path(), phone.vault.folder().join("autofill-apps.json"));
    let json = std::fs::read_to_string(file.path()).unwrap();
    // No secret in it, only what identifies the app and the login.
    assert!(!json.contains("bank secret"));
    assert!(json.contains(BANK) && json.contains(&phone.ids.bank));
    assert!(json.contains(&certificate(BANK_CERT).unwrap()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(file.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }

    // A new PhoneVault on the same folder (the app restarted) knows it.
    let again = PhoneVault::new(phone.vault.folder().to_string_lossy().into_owned());
    again.unlock("phone master".into()).unwrap();
    assert_eq!(
        again
            .autofill_check(app(BANK, OTHER_CERT), &phone.ids.bank)
            .unwrap(),
        FillCheck::Refused {
            reason: FillRefusal::AppChanged
        }
    );
}

#[test]
fn a_list_that_cant_be_read_stops_apps_until_it_is_reset() {
    let phone = phone();
    phone
        .vault
        .autofill_fill(app(BANK, BANK_CERT), &phone.ids.bank, true, true)
        .unwrap();
    let file = phone.vault.allowed_apps();
    let aside = phone.vault.folder().join("autofill-apps.damaged.json");
    for unreadable in [
        b"{ not json".to_vec(),
        // A newer version's list, after a downgrade.
        br#"{"version":2,"apps":{}}"#.to_vec(),
    ] {
        std::fs::write(file.path(), &unreadable).unwrap();
        // Apps get nothing, and no app is forgotten by accident.
        assert_eq!(
            code(phone.vault.autofill_matches(app(BANK, BANK_CERT))),
            ErrorCode::Parse
        );
        assert_eq!(code(phone.vault.autofill_apps()), ErrorCode::Parse);
        assert_eq!(
            code(phone.vault.autofill_forget_app(BANK)),
            ErrorCode::Parse
        );
        assert_eq!(std::fs::read(file.path()).unwrap(), unreadable);
        // Browsers don't need the list.
        assert_eq!(
            titles(&phone.vault.autofill_matches(chrome("github.com")).unwrap()),
            ["GitHub"]
        );

        // Reset: moved aside, every app asked again.
        phone.vault.autofill_reset_apps().unwrap();
        assert!(!file.path().exists());
        assert_eq!(std::fs::read(&aside).unwrap(), unreadable);
        assert_none(&phone.vault.autofill_apps().unwrap());
        assert_eq!(
            phone
                .vault
                .autofill_check(app(BANK, OTHER_CERT), &phone.ids.bank)
                .unwrap(),
            FillCheck::AskApp
        );
    }
    // Resetting nothing is fine.
    phone.vault.autofill_reset_apps().unwrap();
}

#[test]
fn a_locked_vault_offers_nothing() {
    let phone = phone();
    phone.vault.lock();
    assert_eq!(
        code(phone.vault.autofill_matches(chrome("github.com"))),
        ErrorCode::VaultLocked
    );
    assert_eq!(
        code(
            phone
                .vault
                .autofill_check(chrome("github.com"), &phone.ids.github)
        ),
        ErrorCode::VaultLocked
    );
    assert_eq!(
        code(
            phone
                .vault
                .autofill_fill(chrome("github.com"), &phone.ids.github, true, true)
        ),
        ErrorCode::VaultLocked
    );
    assert_eq!(code(phone.vault.autofill_apps()), ErrorCode::VaultLocked);
}

#[test]
fn fill_values_print_without_the_password() {
    let values = FillValues {
        username: "octo".into(),
        password: Some("hunter2".into()),
    };
    let printed = format!("{values:?}");
    assert!(
        printed.contains("octo") && !printed.contains("hunter2"),
        "{printed}"
    );
}
