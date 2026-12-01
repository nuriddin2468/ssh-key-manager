//! The browsers whose web pages autofill trusts.
//!
//! Android hands the autofill service a page's domain (`webDomain`) from the
//! requesting app's own view structure, so any app can claim any domain: a
//! game could draw a login form and say it is `github.com`. A domain is
//! believed only from a browser on this list, checked by package name *and*
//! by the certificate the installed app is signed with now. Anything else is
//! an app, whatever domain it reports, and an app with a browser's package
//! name but another certificate gets nothing at all.
//!
//! The certificates are SHA-256 fingerprints of the browsers' release
//! signing certificates, from Google's list of browsers that Android's
//! Credential Manager trusts with web origins
//! (<https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json>), and,
//! for the F-Droid builds, from the community list Bitwarden keeps
//! (`fido2_privileged_community.json` in `bitwarden/android`). Debug and
//! "userdebug" certificates on those lists are left out, as are apps that
//! aren't browsers people browse with.

use std::collections::BTreeSet;

/// A browser autofill believes about the page it shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownBrowser {
    /// Its name, as the app shows it.
    pub name: &'static str,
    pub package: &'static str,
    /// SHA-256 of its signing certificates, lowercase hex without colons.
    pub certificates: &'static [&'static str],
}

const CHROME: &str = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83";
const CHROME_BETA: [&str; 2] = [
    "da633d34b69e63ae2103b49d53ce052fc5f7f3c53aab94fdc2a208bdfd14249c",
    "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a",
];
const CHROME_DEV: [&str; 2] = [
    "9044ee5fee4bbc5e21dd44665431c4eb1f1f71a32716a0bc927bcbb39233cabf",
    "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a",
];
const CHROME_CANARY: &str = "2019dfa1fb23efbf70c5bcd1443c5beab04f3f2ff4366e9ac1e3457639a24cfc";
const FIREFOX: &str = "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04";
const FIREFOX_NIGHTLY: &str = "5004779088e7f988d5bc5cc5f8798febf4f8cd084a1b2a46efd4c8ee4aeaf211";
const FIREFOX_FOCUS: &str = "6203a473be36d64ee37f87fa500edbc79eab930610ab9b9fa4ca7d5c1f1b4ffc";
const SAMSUNG_INTERNET: &str = "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42";
const EDGE: &str = "01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9";
const BRAVE: &str = "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac";
const VIVALDI: &str = "e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e";
const DUCKDUCKGO: &str = "bb7bb31c573c46a1da7fc5c528a6acf432108456feec50810c7f33694eb3d2d4";
const OPERA: &str = "5d6afbf87f652af04647ada0df634cf22370900b164b09d50bd23aa2cb5285b8";
const OPERA_MINI: &str = "57acbc525f1b2ebd19196cd6f014397cc910fd18841e0ae850febc3e1e593ff2";
const YANDEX: &str = "aca405ded8b25cb2e8c6da69425d2b4307d087c1276fc06ad5942731ccc51dba";
const VANADIUM: &str = "c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3";
const FENNEC_FDROID: &str = "06665358efd8ba05be236a47a12cb0958d7d75dd939d77c2b31f5398537ebdc5";
const ICERAVEN: &str = "9c0d22379f487b70a4f9f8bec0173cf91a1644f08f93385b5b782ce37660ba81";
const CROMITE: &str = "633fa41d8211d6d0916a819b89668c6de92e64232da67f9d16fd81c3b7e923ff";
const IRONFOX: &str = "c5e291b5a571f9c8cd9a9799c2c94e02ec9703948893f2ca756d67b94204f904";

/// Every browser autofill believes, its beta and nightly channels included.
pub const KNOWN_BROWSERS: &[KnownBrowser] = &[
    browser("Chrome", "com.android.chrome", &[CHROME]),
    browser("Chrome Beta", "com.chrome.beta", &CHROME_BETA),
    browser("Chrome Dev", "com.chrome.dev", &CHROME_DEV),
    browser("Chrome Canary", "com.chrome.canary", &[CHROME_CANARY]),
    browser("Firefox", "org.mozilla.firefox", &[FIREFOX]),
    browser("Firefox Beta", "org.mozilla.firefox_beta", &[FIREFOX]),
    browser("Firefox Nightly", "org.mozilla.fenix", &[FIREFOX_NIGHTLY]),
    browser("Firefox Focus", "org.mozilla.focus", &[FIREFOX_FOCUS]),
    browser(
        "Firefox Focus Beta",
        "org.mozilla.focus.beta",
        &[FIREFOX_FOCUS],
    ),
    browser(
        "Firefox Focus Nightly",
        "org.mozilla.focus.nightly",
        &[FIREFOX_FOCUS],
    ),
    browser("Firefox Klar", "org.mozilla.klar", &[FIREFOX_FOCUS]),
    browser(
        "Samsung Internet",
        "com.sec.android.app.sbrowser",
        &[SAMSUNG_INTERNET],
    ),
    browser(
        "Samsung Internet Beta",
        "com.sec.android.app.sbrowser.beta",
        &[SAMSUNG_INTERNET],
    ),
    browser("Edge", "com.microsoft.emmx", &[EDGE]),
    browser("Edge Beta", "com.microsoft.emmx.beta", &[EDGE]),
    browser("Edge Dev", "com.microsoft.emmx.dev", &[EDGE]),
    browser("Edge Canary", "com.microsoft.emmx.canary", &[EDGE]),
    browser("Brave", "com.brave.browser", &[BRAVE]),
    browser("Brave Beta", "com.brave.browser_beta", &[BRAVE]),
    browser("Brave Nightly", "com.brave.browser_nightly", &[BRAVE]),
    browser("Vivaldi", "com.vivaldi.browser", &[VIVALDI]),
    browser(
        "Vivaldi Snapshot",
        "com.vivaldi.browser.snapshot",
        &[VIVALDI],
    ),
    browser("DuckDuckGo", "com.duckduckgo.mobile.android", &[DUCKDUCKGO]),
    browser("Opera", "com.opera.browser", &[OPERA]),
    browser("Opera Beta", "com.opera.browser.beta", &[OPERA]),
    browser("Opera Mini", "com.opera.mini.native", &[OPERA_MINI]),
    browser(
        "Opera Mini Beta",
        "com.opera.mini.native.beta",
        &[OPERA_MINI],
    ),
    browser("Yandex Browser", "com.yandex.browser", &[YANDEX]),
    browser("Yandex Browser Beta", "com.yandex.browser.beta", &[YANDEX]),
    browser(
        "Yandex Browser Alpha",
        "com.yandex.browser.alpha",
        &[YANDEX],
    ),
    browser("Vanadium", "app.vanadium.browser", &[VANADIUM]),
    browser(
        "Fennec F-Droid",
        "org.mozilla.fennec_fdroid",
        &[FENNEC_FDROID],
    ),
    browser(
        "Iceraven",
        "io.github.forkmaintainers.iceraven",
        &[ICERAVEN],
    ),
    browser("Cromite", "org.cromite.cromite", &[CROMITE]),
    browser("IronFox", "org.ironfoxoss.ironfox", &[IRONFOX]),
    browser(
        "IronFox Nightly",
        "org.ironfoxoss.ironfox.nightly",
        &[IRONFOX],
    ),
];

const fn browser(
    name: &'static str,
    package: &'static str,
    certificates: &'static [&'static str],
) -> KnownBrowser {
    KnownBrowser {
        name,
        package,
        certificates,
    }
}

/// Whether `package` is the package name of a browser on the list, however
/// the app is signed.
pub fn is_browser_package(package: &str) -> bool {
    KNOWN_BROWSERS
        .iter()
        .any(|browser| browser.package == package)
}

/// The browser `package` is, if it is on the list *and* one of the
/// certificates it is signed with now (`signers`, normalised with
/// [`super::apps::certificate`]) is the browser's. A certificate the app
/// rotated away from doesn't count.
pub fn known_browser(package: &str, signers: &BTreeSet<String>) -> Option<&'static KnownBrowser> {
    KNOWN_BROWSERS.iter().find(|browser| {
        browser.package == package
            && browser
                .certificates
                .iter()
                .any(|certificate| signers.contains(*certificate))
    })
}
