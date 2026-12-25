# Mobile app: Android first

The phone becomes one of the user's own devices: it holds the vault, syncs with the user's
computers over the local network, carries the vault (and hosts) to a new computer, fills
logins in other apps, and opens SSH sessions to the user's servers with a key of its own.
Android comes first. The iPhone follows on the same core: its plan is in [ios.md](ios.md).

Each step lands as its own pull request (or a few). A pull request that finishes a step
ticks it here, with its link.

## Decisions

Agreed with the user on 2026-11-16 and 2026-11-20.

- **Native UI, shared Rust core.** The UI is Kotlin with Jetpack Compose. The logic is the
  existing `sshkm-core` (vault, KDBX checks, Nearby protocol, three-way merge), reached
  through [UniFFI](https://mozilla.github.io/uniffi-rs/). No Kotlin Multiplatform for
  logic: a second implementation of the sync protocol and vault checks would have to match
  the first byte for byte and be audited twice. An iPhone app would use the same core
  through UniFFI's Swift bindings.
- **No Bluetooth.** Own devices sync over the local network with the protocol computers
  already speak (Noise `XXpsk0`, mDNS `v=2`, since 0.11.0). Where a network keeps devices
  apart (hotels, offices, many home routers), the computer joins the phone's hotspot. The
  phone then counts the network it serves as local, as it does its Wi-Fi: the hotspot's
  addresses come from `NetworkInterface`, since Android knows no network for it (see
  [phone-sync.md](phone-sync.md#the-phones-own-hotspot)).
- **The phone is a full own device.** It keeps its own copy of the vault and its own sync
  snapshot per peer (`sync/<peer>.json`), so computer A ↔ phone ↔ computer B works through
  the existing three-way merge, deletions included. It edits entries, not only shows them.
  A new computer without a vault gets it from the phone the way it gets it from a computer
  today (the moved-vault flow), and sets its own master password.
- **The phone carries hosts and server keys too**: the host blocks and `known_hosts`
  entries computers sync (PR 1 of own-device sync), kept as text in the app's private
  storage. The terminal uses them; a new computer gets them from the phone.
- **The phone has its own SSH key; private keys never sync** (as for computers). The key is
  made in Android Keystore (StrongBox where the phone has it): P-256, never exportable,
  every new connection confirmed with the fingerprint or the screen lock. Ed25519 in
  Keystore needs a newer Android and isn't in StrongBox, so P-256 is the one kind.
- **SSH through `russh`**, not a bundled OpenSSH (Android doesn't let an app run programs
  from its own folder). Host keys are checked against the synced `known_hosts`; a different
  key stops the connection, as on computers; a new host shows its fingerprint and asks, and
  the answer syncs back. Of `ssh_config`, only HostName, User, Port, ProxyJump and keepalive
  options are honoured. ProxyCommand, LocalCommand, KnownHostsCommand and `Match exec` are
  never run (a host using them is marked "not available on the phone"), and agent
  forwarding is off. Passwords and one-time codes for servers come from the vault inside the
  process.
- **The terminal view** comes from Termux's `terminal-emulator` and `terminal-view`
  libraries (Apache 2.0), with a row of extra keys (Esc, Ctrl, Alt, Tab, arrows). Open
  sessions run in a foreground service with a notification.
- **Access follows the phone.** A computer that already reaches a server puts the phone's
  public key on it (the app's existing "install key", one screen with servers ticked,
  nothing changes on a server until "Add"). "Device lost" covers phones: revoking one
  removes its key from servers.
- **Where the code lives**: in this repository. `crates/sshkm-mobile` is the UniFFI crate;
  `mobile/android` is the Gradle project. A protocol change lands for computers and the
  phone in one pull request.
- **Android basics**: application id `dev.sshkeymanager.android`; minimum Android 10
  (API 29); UI text in English, Russian and Uzbek, as on computers; no third-party SDKs
  (no analytics, no crash reporting, no Firebase).

## Steps

Letters are the sessions that build them. A step starts once the steps it needs are merged.

| Step                                                 | Needs |
| ---------------------------------------------------- | ----- |
| A. Shared sync                                       | —     |
| B. Core on Android, UniFFI crate and the app's shell | —     |
| C. The vault on the phone                            | B     |
| D. SSH in the core                                   | B     |
| E. The phone as one of my devices: pairing and sync  | A, C  |
| F. Autofill                                          | C     |
| G. Environments and servers, to look at              | C     |
| H. The terminal                                      | C, D  |
| I. A new computer from the phone                     | E     |
| J. The phone's key on servers, and a lost phone      | E, H  |
| K. Release                                           | all   |

### A. Shared sync

Own-device sync runs in the desktop app today (`src-tauri/src/nearby`: `sync.rs`,
`pairing.rs`, `transfer.rs`, parts of `mod.rs`). Move the conversation (Hello, manifests,
vault copy, plan, decisions, apply, `agree`) into a crate both apps use, working over any
`Read + Write` stream (`p2p::Session` already does) instead of `TcpStream`, with what is
the app's business (asking the user, system dialogs, finding peers, files on disk) behind
traits. The desktop app's behaviour doesn't change; its tests keep passing, and the
conversation gets tests over in-memory pipes.

Done in [#75](https://github.com/nuriddin2468/ssh-key-manager/pull/75): the conversation is
`sshkm_core::p2p::conversation`, over any `p2p::connection::Connection`, and reaches the device
through `Side`: `User` (screens and system dialogs), `Device` (name, contacts, own devices, vault
proof) and `SyncStore` (host blocks and server keys, records, snapshots, the vault's entries).

### B. Core on Android, UniFFI crate and the app's shell

Done in [#78](https://github.com/nuriddin2468/ssh-key-manager/pull/78).

- `sshkm-core` builds for `aarch64-linux-android` and `x86_64-linux-android` (the
  emulator): what only computers use (ssh-agent, `~/.ssh` audit and permissions, the trash,
  browser import, shell history, terminals, `.env` files on disk) goes behind features that
  the desktop app turns on. `target_os = "android"` isn't `"linux"`; check each `cfg`.
- `crates/sshkm-mobile`: the UniFFI crate the app calls, with a narrow API that grows step
  by step. The generated scaffolding needs `unsafe`; the crate opts out of the workspace's
  `forbid` for it alone, as `sshkm-core` does for its five modules.
- `mobile/android`: the Gradle project (Kotlin, Compose, Material 3), building the Rust
  library with `cargo-ndk`, with an empty first screen that calls into the core.
- The app's security basics from the start: `FLAG_SECURE` on every window, no Android
  backup of app data (`allowBackup="false"` and data extraction rules that exclude
  everything), no permissions beyond what a step needs.
- CI builds the APK and runs the Android checks.

### C. The vault on the phone

Done in [#81](https://github.com/nuriddin2468/ssh-key-manager/pull/81).

Opening a vault the phone has (it gets one in E; until then a test vault), unlocking with
the master password and with the fingerprint (a key slot whose key lives in Keystore,
invalidated when a new fingerprint is enrolled), lock after a timeout and when the app
leaves the screen for long; logins: list, search, view, edit, add, delete; one-time codes;
the password generator. Copy marks the clipboard as sensitive and clears it after a time.
Secret fields turn off the keyboard's learning.

### D. SSH in the core

Done in [#80](https://github.com/nuriddin2468/ssh-key-manager/pull/80): `crates/sshkm-ssh`
(see its README), the settings in effect for a host in the core (`SshConfig::effective`),
prompt classification shared with the desktop (`sshkm_core::prompt`), and the Kotlin API in
`crates/sshkm-mobile/src/ssh.rs`.

A client on `russh` in the core: connect by host alias from the carried host blocks
(the whitelist above), ProxyJump chains through direct-tcpip channels, host key check
against the carried `known_hosts` with the same rules as computers, authentication with a
key whose signing is done outside the core (Keystore, through a UniFFI callback), with a
password or keyboard-interactive answers from the vault, and one-time codes. A session
gives the app bytes in and out and a resize call. No UI.

### E. The phone as one of my devices: pairing and sync

Design: [phone-sync.md](phone-sync.md) (approved 2026-11-20).

The computer shows a QR code for "Add a device"; the phone scans it and the two pair as
own devices (the code-compare rules of own-device pairing still hold; the QR carries what
the six digits carry today). Sync over Wi‑Fi from the phone's Devices screen: vault
entries, host blocks, `known_hosts`, device and project records, with the conflict and
mass-deletion reviews computers have. The phone finds computers through mDNS (Android's
multicast lock) and is reachable only while its sync screen is open.

### F. Autofill

An Android Autofill service that offers the vault's logins in other apps and in browsers,
matching web domains with the same rules as the browser extension and apps by package name
and signing certificate; filling needs the vault unlocked.

Done in [#88](https://github.com/nuriddin2468/ssh-key-manager/pull/88): the matching in the core
(`crates/sshkm-mobile/src/vault/autofill`: web domains only from browsers on an allowlist, by
package and signing certificate; apps by `androidapp://<package>`, asked about at the first fill
of each login, the app's certificates kept on the phone, never synced), the service, the fill
activity and Settings → Autofill (see `mobile/android/README.md`). Saving logins from other apps
and passkeys are not part of it.

### G. Environments and servers, to look at

Environments (variables, values one at a time, copy) and servers (hosts the phone carries,
their server keys), read only, except that a server's keys can be forgotten.

Done in the environments and servers pull request: Environments in the overflow menu,
grouped as on computers, values shown one at a time and copied (every clip sensitive, a
secret one's cleared); each server's details on the Servers screen (its settings as the
phone uses them, its server keys with fingerprints, its vault entry). See
`mobile/android/README.md`.

"Forget keys" on a server's page is for a server that got new ones. A sync never replaces a
server's keys (`SECURITY.md`, "Syncing server keys"), so before it a phone kept the old ones
for good and couldn't connect. It drops the keys trusted for the server, after a question,
and makes a sync due: that brings the keys a computer trusts, or the next connection shows
the server's to check.

### H. The terminal

The phone's key (made on first use, in Keystore), the terminal screen on D, extra keys,
copy and paste, several sessions, the foreground service, reconnect after the network
changes.

Done in [#83](https://github.com/nuriddin2468/ssh-key-manager/pull/83) (the hosts the phone
carries, `HostStore`) and the terminal's pull request: the key (every signature with the
fingerprint or the screen lock), Servers, the terminal on Termux's emulator and view
(vendored in `mobile/android/termux`), a `specialUse` foreground service. See
`mobile/android/README.md`.

### I. A new computer from the phone

A computer without a vault gets the vault, hosts and server keys from the phone (the
moved-vault flow, confirmed on the phone with the fingerprint). Design:
[phone-sync.md](phone-sync.md#a-new-computer-from-the-phone-step-i).

### J. The phone's key on servers, and a lost phone

The phone's public key reaches computers with its device record; a computer offers to put
it on the servers it reaches. "Device lost" for a phone removes its key from servers and
renews the own-device key, as for a computer.

Done in the phone key pull request (design agreed on 2026-12-02):

- **The record.** The phone writes its key into its own device record as `sshKey` (an
  `authorized_keys` line, its `modified` after the record's), making the key when it becomes
  one of the user's devices and writing it again before each sync. Only the phone writes it
  (`Vault::set_own_ssh_key` takes its own `Identity`, and only for a phone not removed).
  Read leniently: a value that isn't one plain public key counts as none and never makes
  the record invalid. 0.11.0 keeps it with the record (`Stored::rest`) and passes it on.
- **Putting it on servers.** My devices offers each phone key once ("Put its key on
  servers…", also in the phone's menu): one dialog with the key's fingerprint and this
  computer's hosts, ticked where the phone can connect (no `ProxyCommand`, `LocalCommand`,
  `KnownHostsCommand`; git services left out). Nothing changes until "Add", which runs the
  existing `INSTALL_SCRIPT` per host (`ServerKeysAction::AddPhoneKey { device, fingerprint,
  compared }`): the backend reads the line from the phone's record itself, only while it
  still has the fingerprint the user was shown, and signs in as the host does with the
  vault's saved password and code. A commented-out line with the key doesn't count as
  present.
- **A changed key.** Records are last-writer-wins, so nothing stops another of the user's
  devices from writing a phone's `sshKey`. Each computer keeps the key it last saw for each
  phone (`nearby.json`): a different one shows "‹name›'s key changed", and goes on a server
  only once the user ticked that the phone shows the same fingerprint (`compared`; the
  backend refuses it otherwise).
- **"Phone lost…".** One dialog and one button: the phone's tombstone keeps its name, kind
  and key (`{removed, lost, sshKey}`) and refuses it at once; then the key the tombstone
  kept comes off each ticked host, signing in by this computer's own key alone, so a host
  this computer wouldn't get into by itself is left as it is and named. The dialog then
  tells the user to change the passwords the phone carried and offers "Create a new
  recovery key", which the user's other devices get in the next sync after it is saved and go
  over to once their master password is typed (on the phone, at the next unlock with it or with
  the recovery key before; fingerprint unlock is then offered again). Other computers learn
  of the loss at their next sync (a loss replaces a plain removal there, since it carries the
  key; one of a phone that is still the user's there is a question first) and offer the same
  removal for the servers they reach. A plain removal keeps the name, kind and key too, so a
  phone removed first can still be marked lost. What each computer dealt with stays on it
  (`nearby.json`, by device and the time of the loss).
- Hidden in release builds until step K, as "Add a phone" was; step K opened them.

**Left for the P2P roadmap (own-device step 6), not in J:** renewing the own-device key by
itself, handed to the user's other devices inside a sync, each of which asks its user once
about the loss (built since: `own-key/1`, "Renewing the shared key" in
[SECURITY.md](../SECURITY.md)), and "Device lost" for computers (built since: one dialog
for both, `LostDeviceDialog.tsx`; "A lost device's SSH keys" there).

The phone marks devices lost too (`device/lost.rs`, `devices/LostScreens.kt`), computers and
other phones: with the fingerprint or the master password it refuses the device and renews
the shared key. It takes no key off a server, having no list of a server's keys: it names the
lost ones, and a computer, also one added later, offers to take them off, since the tombstone
keeps them. A new recovery key is made on a computer.

A phone that was found starts over ("Start over on this phone…", `device/start_over.rs`,
`StartOver.kt`): the core moves the vault's folder aside in one step, the app starts again and
deletes it with the device key, the sync state, the carried servers and the app's keys in
Keystore ("Starting over" in [SECURITY.md](../SECURITY.md)). Its settings stay, and the old
device key's public half, so that its old record goes once a computer added it again.

### K. Release

Decided with the user on 2026-12-04: the APK goes to **GitHub Releases** for now, with the
desktop installers of the same version (F-Droid and Google Play later), signed with **a
release key of its own**, kept as GitHub secrets, with a backup the user keeps.

Done in the release pull request:

- **Signing.** The release workflow builds the APK unsigned in a job without secrets
  (`android`), and signs it in a job that builds nothing (`android-sign`, the only one in
  the `android-signing` environment), as the desktop's updater key is kept away from build
  code: a Cargo build script or Gradle plugin never shares a machine with the key.
  `.github/scripts/android_release.sh` runs `apksigner` (schemes v2 and v3; v1 is for
  Android 6 and older, v4 for streaming installs) in the one step with the key. A step isn't
  a boundary on a hosted runner, so no other tool reads the APK in that job: a later step
  only verifies the signature, with `apksigner` too. `android-check`, a job with no secrets
  that runs once every build job is done, checks the rest: application ID, version, ABI,
  not debuggable, 16 KB alignment, one signer for both schemes, and the signer's
  certificate must be the one pinned in `mobile/android/signing-certificate.txt`, since
  Android takes an update only from the same key. `publish` adds exactly the files it
  checked, by their SHA-256, to the release. The desktop's update
  signing (`sign`) doesn't wait for Android; only publishing does. Gradle never signs: a
  build of one's own is signed after it, with `android_release.sh sign --keystore`
  (`mobile/android/README.md`, "Releases").
- **The key**: RSA 4096 in a PKCS12 keystore, valid 10,000 days (27 years; Android asks for
  25 or more). RSA rather than EC P-256: Google Play's app signing takes only RSA keys
  (2048 bits or more) when a developer brings their own, and makes RSA 4096 keys itself, so
  this key can serve Play and F-Droid later and people can move between them without
  reinstalling; an APK's signature size and speed don't matter. The user makes it with `scripts/android-release-key.sh` (keytool, their own
  password, a checked backup, the environment and its secrets with `gh`, then the dry run).
  Once a fingerprint is pinned, the wizard won't make a new key or set secrets from a
  keystore with another one.
- **ABIs: `arm64-v8a` only.** Every phone the app was built and tested on is 64-bit ARM,
  and no emulator image for Android 10 or newer runs 32-bit ARM, so an `armeabi-v7a`
  library would ship untested. Android 10+ phones with a 32-bit system are mostly low-end
  Android Go models, and newer ARM cores no longer run 32-bit code at all. It's one more
  Rust target and `-PrustAbis` entry if people ask. No `x86_64` (the emulator) in releases.
- **Release notes**: the GitHub release has an Android section under the version's notes:
  installing from the APK, allowing installs from that source, and the APK's SHA-256 and
  the certificate's fingerprint, also attached as files. Changes users see on the phone get
  notes in `changelog/unreleased/` from now on, as computers' do.
- **The dry run**: Actions → Release → Run workflow on main builds, signs and checks the APK,
  keeps only its checksum and certificate as the run's `android` artifact (a signed build of
  main isn't kept), and releases nothing.
- Desktop: "Add a phone", "Get it from my phone", the phone's key on servers and "Phone
  lost…" open in release builds (the `PHONES` gate is gone; the dev profile's isolation
  stays debug-only).

Not in K: F-Droid, Google Play.

Added before 0.12.0 (the user asked for it, 2026-12-04): **an update check inside the
app**, as the desktop has. `publish` attaches `latest-android.json` to the release, a file
of its own rather than a platform in Tauri's `latest.json`: `sign` writes that file before
the Android jobs finish, and the desktop updater's format stays as Tauri reads it. It
isn't signed (the APK is, and Android checks that); the app trusts nothing in it: the core
parses it within limits, the APK's address must be the release download of that version,
and the APK must have the listed SHA-256 and be signed by the installed app's certificate
before it goes to Android's installer (`mobile/android/README.md`, "The update check").
Added after 0.14.0 (the user asked for it, 2026-12-24): the check also runs while the app
is closed, and **Update automatically** (off unless turned on, offered once) installs new
versions by itself on Android 12 and newer.
On the desktop, "Add a phone" and "Get it from my phone" have **No app on the phone yet?**:
a QR code of the latest release's page (a constant, never read from the network) and the
release certificate's fingerprint, built in from `mobile/android/signing-certificate.txt`.

## How each step is built

- UI work uses the design skills (`design:design-system`, `design:ux-copy` for en/ru/uz,
  `design:accessibility-review`, `design:design-critique`); the pull request says which ran.
- Rust checks as for the desktop app: `cargo fmt`, `cargo clippy --all-targets -- -D
  warnings`, `cargo test`. Android checks: `./gradlew lint test assembleDebug` in
  `mobile/android`, and the Rust library built for Android.
- A change computers' users see adds a note in `changelog/unreleased/` (see
  `changelog/README.md`). So does a change only the phone shows, since step K.
- Checked on the emulator and on a real phone over USB; sync steps with a computer on the
  same Wi‑Fi.
- Secrets reach the UI one at a time, when the user asks, and are never logged.
