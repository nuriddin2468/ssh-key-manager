# SSH Key Manager for browsers

A Manifest V3 extension for Chrome, Edge, Brave and Firefox that fills logins and 2FA codes
from the SSH Key Manager vault and offers to save new ones. Install it from the
[Chrome Web Store](https://chromewebstore.google.com/detail/ssh-key-manager/lkmgdcanagjeajepncgokapkbihahddb) or
[Firefox Add-ons](https://addons.mozilla.org/firefox/addon/ssh-key-manager/). It talks to the app through the
app's native messaging host; see [SECURITY.md](../SECURITY.md#browser-autofill) for the
threat model and [docs/architecture.md](../docs/architecture.md#browser-extension) for
how the pieces fit.

```text
src/background.ts     the only part that talks to the app for pages
src/content.ts        login and 2FA code fields, the menu, the save, 2FA setup and "couldn't sign in?" banners (content/)
src/popup.ts          the toolbar popup: connection state and one action
src/popupLogins.ts    the popup's list of the site's logins: edit, move to the recycle bin
src/popupCode.ts      a login's 2FA code in that list: the time left, copy
src/popupOtp.ts       "Add 2FA" under that list: scan the tab's QR code or paste a key
src/qr.ts             2FA setups in a picture's QR codes, read with the `qr` package
src/connect.ts        the page that pairs this browser with the app
src/shared/otpauth.ts what counts as a 2FA setup: `otpauth://` addresses and keys
src/shared/channel.ts pairing and sealing with WebCrypto (mirrors sshkm-core)
manifest.json         one manifest; build.mjs adjusts it per browser
package.mjs           the Chrome Web Store zip
store/                the store listing, privacy answers and images
```

## Build

```bash
pnpm extension:build
```

This writes `extension/dist/chromium` and `extension/dist/firefox`.

## Try it with a dev build

1. Build the app (`pnpm app:dev`, or `cargo build -p sshkm-app`), open **Settings →
   Browser autofill** and turn it on. This registers the running executable as the
   native messaging host with each installed browser.
2. Load the extension:
   - Chrome, Edge, Brave: open `chrome://extensions`, turn on Developer mode, choose
     **Load unpacked** and pick `extension/dist/chromium`. Its id is
     `lkmgdcanagjeajepncgokapkbihahddb`, the Chrome Web Store item's: the `key` in
     `manifest.json` is the item's public key. The host manifest allows only that id.
   - Firefox (140 or newer): open `about:debugging#/runtime/this-firefox`, choose
     **Load Temporary Add-on** and pick `extension/dist/firefox/manifest.json`. The
     app registers with Firefox only once Firefox has a profile: if you installed or
     first started Firefox after turning autofill on, restart the app.
3. Click the extension's icon and choose **Connect**. Check that the app shows the same
   code, then choose **Connect** in the app.

On macOS, browsers may not start programs from `~/Documents`, `~/Desktop` or
`~/Downloads`: a dev build there hangs as soon as the browser starts it, because macOS
waits for a permission the browser doesn't have. Build from another folder, or copy
the built `sshkm-app` elsewhere and turn autofill off and on again from that copy.
Installed apps in `/Applications` are not affected.

## End-to-end test

`e2e.mjs` drives Chrome or Firefox through pairing, filling (and the app's question before it),
2FA codes in one field and split over six, saving 2FA from a link, a key, a QR code and (in Chrome) the popup's scan, exact-site matching, the daily key change, saving, updating, the locked vault and
disconnecting. It runs against `src-tauri/examples/autofill_bridge.rs`, a bridge over a
throwaway vault that approves pairings and fills by itself, with the browser in a
temporary profile: your browser profile and your vault are never touched. The browser,
the host and the bridge get a temporary home folder too, so an app running on this
computer keeps its endpoint file. Windows has no such home folder: there, quit the app
first, and leave the extension in your own browsers alone until the test ends, since
they would reach the bridge, which approves their pairings.

```bash
cargo build -p sshkm-app --bin sshkm-app --example autofill_bridge
pnpm extension:build
node extension/e2e.mjs
```

Pass the path of another Chromium browser as the first argument, and a folder as the
second to keep screenshots of each step. For Firefox, put `--firefox` first:

```bash
node extension/e2e.mjs --firefox
```

The Firefox run is for macOS (it finds `/Applications/Firefox.app` by itself): Firefox
reads host manifests only from the user's folders, which the test moves with
`CFFIXED_USER_HOME`.

## Publishing

```bash
pnpm extension:package
```

This writes `extension/dist/ssh-key-manager-chromium-<version>.zip` for the Chrome Web
Store and Edge Add-ons (the Chromium build without the manifest's `key`, which the store
keeps itself) and `ssh-key-manager-firefox-<version>.zip` for addons.mozilla.org. Each
release sends them to the stores by itself (see
[store/README.md](store/README.md#automatic-publishing)).
[store/README.md](store/README.md) walks through the Chrome Web Store dashboard, with the
listing texts, privacy answers and images in [store/](store/). The item's id,
`lkmgdcanagjeajepncgokapkbihahddb`, is in `CHROMIUM_EXTENSION_IDS` in
`src-tauri/src/browser/mod.rs`, so the app lets it in.
[store/firefox.md](store/firefox.md) does the same for addons.mozilla.org. There the
add-on's id is the manifest's `browser_specific_settings.gecko.id`,
`autofill@sshkeymanager.dev`, which the app already lets in (`FIREFOX_EXTENSION_ID`).
