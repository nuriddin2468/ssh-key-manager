# SSH Key Manager for Android

The phone app: Kotlin, Jetpack Compose and Material 3 over the Rust core
(`crates/sshkm-core`), reached through UniFFI (`crates/sshkm-mobile`). The plan
and its steps are in [docs/mobile.md](../../docs/mobile.md).

Application id `dev.sshkeymanager.android`, Android 10 (API 29) and newer,
UI in English, Russian and Uzbek. No third-party SDKs: AndroidX, Kotlin, and
JNA, which UniFFI's Kotlin bindings call the Rust library through, and ZXing's
core, the QR decoder (plain Java, no Google Play services). The terminal draws
with Termux's terminal emulator and view (Apache 2.0), vendored as sources in
`termux/` (see its README).

## What you need

- Android Studio, or the Android SDK with `platforms;android-37.2`, and the
  NDK `30.0.16248370` (Gradle installs what is missing when the licences are
  accepted).
- A JDK 17 or newer to run Gradle; Android Studio's own JBR works.
- Rust (the toolchain in `rust-toolchain.toml`) with the Android targets, and
  cargo-ndk:

  ```sh
  rustup target add aarch64-linux-android x86_64-linux-android
  cargo install cargo-ndk --locked
  ```

Gradle finds `cargo` on the `PATH`, in `$CARGO`, or in `~/.cargo/bin`; pass
`-Pcargo=/path/to/cargo` otherwise. It uses `$CARGO_TARGET_DIR` when it is set.

## Building and running

From this folder:

```sh
./gradlew assembleDebug        # app/build/outputs/apk/debug/app-debug.apk
./gradlew installDebug         # onto the running emulator or the phone on USB
./gradlew lint test            # what CI runs, with assembleDebug
./gradlew connectedDebugAndroidTest   # the bridge, on a device or emulator
```

Each variant builds the Rust library first (`cargoBuildDebug`, with Cargo's dev
profile; `cargoBuildRelease`, with its release profile) for the ABIs in
`gradle.properties`, `arm64-v8a` for phones and `x86_64` for the emulator on
x86 machines. On an Apple Silicon Mac the emulator is `arm64-v8a`, so
`-PrustAbis=arm64-v8a` builds half as much. Then UniFFI's generator writes the
Kotlin bindings from the built library (`sshkm-bindgen` from this
workspace, so its version is always the runtime's). Both are generated
sources under `app/build/rust/`; nothing generated is committed.

The release build unwinds on a Rust panic instead of aborting (the desktop's
release profile aborts): UniFFI turns a panic inside a call into an
`InternalException`, and the app shows an error instead of closing. Release
builds also strip only debug info, since a full strip removes the metadata
UniFFI writes the bindings from; packaging strips the library again.

Android Studio opens this folder as a project. Set its Gradle JDK to 17 or
newer.

## Security from the start

- Every window is `FLAG_SECURE` (`SshkmApplication`): no screenshots, screen
  recording or Recents preview. Compose dialogs and pop-ups inherit it. To take
  screenshots for a pull request, use the emulator's own screenshot button or
  `adb emu screenrecord screenshot <folder>`; `adb shell screencap` and
  screenshots on a phone come out black, as they should.
- No backup of app data: `allowBackup="false"`, and data extraction rules
  that exclude every domain from cloud backup and device-to-device transfer.
  The vault lives in `noBackupFilesDir` besides.
- Permissions, each for a step: `USE_BIOMETRIC` for fingerprint unlock and
  the phone's SSH key; for the terminal, `INTERNET`,
  `ACCESS_NETWORK_STATE` (a changed network), `FOREGROUND_SERVICE` and
  `FOREGROUND_SERVICE_SPECIAL_USE` (open sessions in the background), all
  granted at install, and `POST_NOTIFICATIONS` (Android 13+), asked once
  when a session first opens, for the notification that says sessions are
  open; they run without it. For becoming one of the user's devices and
  syncing (step E, `docs/phone-sync.md`): `CAMERA` and, on Android 17,
  `ACCESS_LOCAL_NETWORK` (both asked at runtime, when the user scans a code or
  opens My devices), and `CHANGE_WIFI_MULTICAST_STATE` (granted at install;
  `INTERNET` and `ACCESS_NETWORK_STATE` serve sync too). The merged manifest also
  has androidx.core's signature-level `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`,
  which only the app holds, and a job service only the system may bind
  (`BIND_JOB_SERVICE`).
- No autofill service sees the app's own fields
  (`IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`).

## The vault on the phone

The vault is `vault.kdbx`, `vault.keys` and `backups/` in
`noBackupFilesDir/vault`, opened by the Rust core (`PhoneVault`, see
`crates/sshkm-mobile`). The phone never makes a vault of its own: it gets the
one its computers share and the user sets a master password for the phone.
**Debug builds** add "Load a test vault" to the first screen, which makes a
vault in the core (the `test-vault` Cargo feature, which only the debug
variant turns on) and receives it as if a computer had sent it. Release
builds have neither the button (`src/release/.../DebugTools.kt`) nor the
function.

## One of the user's devices

Step E (`docs/phone-sync.md`). A phone without a vault starts on "Add this
phone to your devices": the steps on the computer ("Add a phone" in Nearby),
then the camera (CameraX, the code read with ZXing's core). The core reads the
code strictly and connects only to its addresses on the phone's own network;
the computer starts the handshake with the code's key, and the phone checks the
computer's key. Then the six digits on both screens (the computer's name over
them), the computer's confirmation, the vault coming, and what came (from which
computer, how many logins and servers) with "This isn't my vault" before the
master password.

- **The device key** is made by the core and kept in
  `noBackupFilesDir/device/key`, wrapped by an AES-GCM key in Keystore
  (StrongBox when the phone has it, no user authentication: the phone pairs
  before there is a vault), written in full (fsync) before it replaces the
  old file. Only a key that is certainly gone is made anew: no file, Keystore
  without the wrapping key when asked twice a moment apart, or a file cut
  short or that the key doesn't decrypt (`DeviceIdentity`'s rules, each with
  a test). The old file is kept aside then, never overwritten, and each
  wrapping key has a Keystore alias of its own, named in the key file, so a
  file kept aside stays unwrappable (Android 10 and 11's Keystore may say it
  has no key when its service fails). Keystore
  failing for a moment is shown with its cause, crashes nothing, and the next
  try reads the same key. A phone with a new key, or one removed from the
  user's devices, is told so on My devices, with "Add this phone again": the
  same QR code flow from a computer, ending with this user's yes (it keeps
  its vault). Once added again, the record of its old key is retired.
- **My devices** (the logins list's menu) lists the user's devices and syncs
  with one found on the network; this phone can be renamed there (kept for
  the next start, told to the computers in the next conversation). While it
  is open, and once Android 17 allowed the local network, the phone looks
  for them with NsdManager (`_sshkm-own._tcp`, no system picker on Android
  17, the multicast lock on Android 10 to 13 before the T extension 7
  update) and is reachable: the core listens and the app announces the
  phone under its presence name, renewed as it changes every ten minutes;
  "reachable" shows once Android confirmed the announcement. Leaving the
  screen stops both, whatever was still starting. Refused, it says so with a
  button to the app's settings.
  - The phone's networks (`PhoneNetworks`) are the one it uses and, while it
    shares its hotspot (or USB tethering), the one it serves: read from
    `NetworkInterface`, as Android knows no network for it. Where a Wi-Fi
    keeps devices apart, the computer joins the hotspot; "didn't answer"
    and "couldn't reach" say so.
  - After a sync the card says what changed on this phone and on the other
    device, as that device said (`SyncReport.there`), or that it didn't say
    (an older version, or its writes failed).
  - A device's ⋮ marks it lost ("Computer lost…", "Phone lost…"), with the
    fingerprint or the master password: it stops syncing, and the key the
    others share is renewed. The screen after it names its SSH keys, for a
    computer to take off the servers; My devices keeps it until "Done".
  - "Start over on this phone…", at the end of the page, deletes the vault
    here, for a phone that was found or changes hands. The screen lists what
    no other device has and which devices have the rest, and takes the
    fingerprint or the master password.
    The core moves `vault` to `vault.deleting` in one step and the app starts
    again; `StartOver.finish`, the first thing `AppGraph` does, then deletes
    `device`, `hosts`, the app's keys in Keystore (the phone's SSH key too)
    and that folder, or the rest of it at the next start. A vault received
    since is left alone. While `ssh-key.old` is there, Keystore couldn't
    delete the phone's old SSH key (`OldSshKey`): it counts as gone, and the
    next one made takes its place. The settings stay, and the old device key's public
    half stays on the list to retire.
- **Set up a new computer** (step I, on My devices): a computer without a
  vault shows a code under "Get it from my phone"; the phone scans it (an
  add code there, or a join code in the add flow, says which kind it is),
  the six digits are compared, and the user confirms "Give your vault to
  {computer}?" with the fingerprint (`BiometricPrompt` with a
  `CryptoObject` on the fingerprint-unlock key, whose released key the core
  checks) or the master password (which the core verifies). The vault goes
  from the core to the computer. The fingerprint's key is wiped once the
  conversation ends, with any second tap's; a second tap counts for
  nothing. My devices then waits, reachable, for the computer's first sync,
  which brings it the hosts and server keys: "Waiting for {computer} to
  sync — Stop", up to five minutes, ended by that computer's sync (by its
  device key, not its name), by leaving the screen or locking.
- **A sync** counts as use throughout, so the vault doesn't lock under it,
  however long the other device's user takes. Each question the core asks
  (the review, risky hosts or variables) has its own answer, given once: by
  the user, or "no" when the sync ends meanwhile.
- **What a sync writes**: the vault, as on computers, and the host blocks and
  server keys in the host store the terminal reads too (`noBackupFilesDir/hosts`,
  below), each only if it is as the sync read it; the sync state per device in
  `noBackupFilesDir/device/sync/`.
- **An entry's form open during a sync** never writes over it (`EditViewModel`).
  The core refuses to save over an entry that isn't as the form read it; the
  form then takes over what only the sync changed and saves. Where both changed
  the same field, or the entry went to the recycle bin, the user chooses: save
  theirs, take the other version, or go on editing.

- **Fingerprint unlock** is a device key slot of the vault, as Touch ID on a
  Mac. The slot's random key is wrapped by an AES-256-GCM key in Android
  Keystore (StrongBox when the phone has it) that works once per strong
  biometric authentication, only while the phone is unlocked, and that
  Keystore invalidates when a fingerprint is added. The phone's PIN doesn't
  release it: the master password is the other way in. When it is
  invalidated (or its key or slot is gone, or the slot holds another
  recovery key than the vault's), the app says so, removes the
  slot once the master password opened the vault, and offers to turn it on
  again. Any other failure is an error, and fingerprint unlock stays on.
- **The recovery key** opens the vault too, from "Forgot it?" on the lock
  screen, and sets a new master password for this phone. Where the master
  password was right but the vault's files don't go together, the key is all
  it asks for; where `vault.keys` is gone or damaged, it is the only way in.
  What is typed on the lock screen goes when the vault opens, in autofill
  too, and after the time without use that locks an open vault (from an
  app in the background, when it comes back).
- **The master password stays required** after the phone restarts and once
  a week, even with fingerprint unlock on; fingerprint unlock itself checks
  this, and the lock screen says it again when the app comes back.
- **Locking**: after one setting's time without use (30 s, 1 min by
  default, 5 or 15 min), counted whether the app is on screen or not, and on
  demand. Touches, keys, typing and touches in dialogs, sheets and menus
  count as use. In the background a JobScheduler job does it, since Android
  freezes the app's own timers. Locking drops the open vault in the core.
- **One thread for the core's vault**: every call into it runs on one
  background thread, in order; the main thread never waits for an unlock or
  a save to finish.
- **Copying** anything marks the clip sensitive (`EXTRA_IS_SENSITIVE`), so
  keyboards' clipboard history leaves it out, as computers keep every copy
  out of clipboard history. A password, a code or a secret variable is also
  cleared after 30 seconds, unless something else was copied meanwhile
  (while the app can still tell).
- **The keyboard** learns nothing anywhere in the app
  (`IME_FLAG_NO_PERSONALIZED_LEARNING`); secret fields also get a password
  keyboard without suggestions or autocorrect, and accessibility services
  read dots from them, as from Android's own password fields.
- **Secrets cross the bridge one at a time**: a password when the user shows
  or copies it, a 2FA code while it is on screen. View models hold them only
  while shown; a shown password hides itself after 30 seconds, and every
  screen of the open vault, with its view models, goes when the vault locks.
  Those times run on the clock that counts the phone's sleep, and are
  checked as the screen comes back. App classes holding a secret print
  without it.

## Autofill in other apps

`VaultAutofillService` offers the vault's logins in other apps and
browsers once the user picks it as the phone's autofill service (Settings →
Autofill in the app opens Android's chooser). What may be offered where is
the core's call (see `crates/sshkm-mobile`, autofill): web domains only from
browsers on its allowlist, checked by package and signing certificate;
apps by `androidapp://<package>` logins, asked about at the first fill of
each login, with the app's certificates kept on this phone.

- **Suggestions carry no value.** The dropdown (and the keyboard's strip on
  Android 11+) shows a login's title and user name, and "Search the vault".
  Picking one opens `AutofillActivity`, which checks again with the app's
  certificates read from the system then, asks when the core says to, reads
  that one login's password, and returns it to Android as the
  suggestion's authentication result.
- **One silent fill per suggestion**: each carries a ticket taken when it
  first opens the activity (`LaunchTickets`). The app that asked gets the
  picked suggestion's `IntentSender` and could send it again; then even a
  login that fills without asking asks first.
- **Locked vault**: one "Unlock" suggestion; the activity shows the app's
  own lock screen (the same rules: weekly master password, after a
  restart), then fills the login that fits, or lets the user pick.
  A process started for the request answers this at once, without loading
  the core (which can take longer than the few seconds Android waits): in a
  new process the vault is locked.
- **The activity** is not exported (only the suggestions' immutable
  `PendingIntent`s start it), its window is `FLAG_SECURE` like every
  other, and no autofill service sees its fields. It is see-through: a
  login that needs no question fills without a screen of its own. So the
  app below can't cover its questions: Android 12+ hides other apps'
  overlays while it shows (`HIDE_OVERLAY_WINDOWS`); before that, touches
  through another app's window are dropped, in its dialogs too.
- **Why nothing is filled** is said, in the dropdown and the activity: an
  app signed by someone else than before, an unverified app, an app with a
  browser's name but not its certificate, an `https` login on an `http`
  page, or a list of allowed apps that can't be read ("Autofill needs
  attention"; Settings → Autofill → _Reset allowed apps_).
- **Nothing is saved** from other apps, and passkeys (Credential Manager)
  are not offered.
- The manifest's `<queries>` names the browsers on the core's allowlist, and
  the apps with a launcher icon, so Android 11+ lets the service read the
  certificates of the app asking (without it, every app would be refused as
  unverified); a unit test keeps the browser lists the same.
- `AutofillTest` drives another app's login form with UiAutomator, with the
  app as the phone's autofill service. The other app is the `:otherapp`
  module, installed on its own as a real app is (the test APK would be
  visible to the app whatever it declares): `plain`, and `fakebrowser` with
  Cromite's package name and the debug key. `connectedDebugAndroidTest`
  installs both first and removes them after; the fake never replaces a
  real Cromite (its test is skipped then). `AutofillTicketTest` opens the
  fill activity as a suggestion does, to check a suggestion fills silently
  once. It turns the keyboard's suggestion strip off
  (`VaultAutofillService.inlineSuggestions`): UiAutomator can read the
  dropdown, not the strip.

## The hosts the phone carries

The host blocks and `known_hosts` lines computers sync are two text files
in `noBackupFilesDir/hosts`, kept by the Rust core (`HostStore`, see
`crates/sshkm-mobile`): a sync replaces both at once, and the terminal adds
a server key the user trusted. **Debug builds** carry made-up hosts along
with the test vault (the `test-hosts` Cargo feature, debug variant only);
release builds have neither.

## The terminal

Servers (the overflow menu of Logins) lists the carried hosts, one row per
name, with the plain reason when one isn't available on the phone, and the
sessions open now. A row connects; its info button opens the server's
details: its host name, port and user as the terminal uses them (and where
the user comes from), the jump hosts on the way, or why the phone can't
connect; its server keys from the carried `known_hosts` with their
fingerprints, as `ssh-keygen -l` prints them (revoked and certificate
authority lines marked); the vault entry bound to it, which opens. When the carried hosts can't be read, it says so and
offers "Reset carried hosts" (`HostStore.reset`): the damaged files move
aside and the next sync brings the hosts back, without clearing the app's
data and the vault with it. A session is Termux's emulator and view on an SSH shell
of the core (`terminal/TerminalTab.kt`).

- **The phone's key**: P-256 in Android Keystore (StrongBox when the phone
  has it), never exportable, made on first use, or when the phone becomes
  one of the user's devices (`terminal/PhoneKey.kt`).
  Every signature needs the user, through BiometricPrompt with a
  `CryptoObject`: the fingerprint or the screen lock on Android 11 and
  newer, the fingerprint on Android 10, whose prompt can't take the screen
  lock with a key. A new fingerprint doesn't invalidate it (it is on
  servers already); turning off the screen lock does, and the key screen
  says to make a new one. Without a screen lock there is no key, and
  servers take a password. "This phone's key" (Servers' top bar) shows the
  OpenSSH line to copy or share. The phone also writes it into its own
  device record (`RustSync.publishKey`: when the Devices screen reads the
  devices, and before each sync), so each of the user's computers offers to
  put it on the servers it reaches, and takes it off them when the phone is
  marked lost (step J, `docs/mobile.md`).
- **Server keys**: an unknown one is asked about with its fingerprint; a
  yes adds the line to the carried `known_hosts`, which syncs to computers.
  A changed one is a hard stop showing both fingerprints. If the server
  got new keys, "Forget keys" on its page drops the old ones (a sync never
  replaces them): the next sync brings a computer's, or the next
  connection asks.
- **Signing in**: the phone's key first. Passwords and one-time codes come
  from the vault login a computer saved for the server (the desktop's
  binding, `sshkm_core::vault::host_entry`), filled in by the core while
  the vault is unlocked, once; else a dialog asks, saying when a saved
  answer was refused. A server whose settings name no user takes the name
  the user typed for it before, else the vault login's, else asks; a typed
  name is kept on this phone once it signed in, and "Sign in as another
  user" (the terminal's menu, and after a refused sign-in) asks again.
- **Reading and writing**: one coroutine per session reads the shell for as
  long as it is open, on screen or not (the core's channel is its only
  buffer, and the connection waits while nobody reads); one writer sends
  what is typed, pasted and each new size in order, awaiting each, and
  wipes typed bytes once sent.
- **Keys and keyboard**: a row of extra keys (Ctrl and Alt hold for the next
  key, Esc, Tab, arrows, `|`, `~`, `/`, `-`), paste in the top bar, text
  selection and copy (marked sensitive), pinch to zoom. A server may set
  the clipboard (OSC 52) only while its terminal is on screen with the app
  in front. Keys and touches count as using the app (for the vault's
  lock); what the server sends, and the emulator's answers to it, don't.
  A reconnect leaves a full-screen program's modes (the alternate screen,
  mouse reporting) and keeps the scrollback. The keyboard is a
  password-style one that learns nothing (`IME_FLAG_NO_PERSONALIZED_LEARNING`
  in Termux's view).
- **In the background**: a foreground service of type `specialUse` while a
  session is connected or connecting (`terminal/TerminalService.kt`, which
  says why no other type fits), with a notification naming the servers and
  "Disconnect all". Nothing stops it from outside: after the last session
  it stops itself, after `startForeground`, so a session that fails at once
  can't get the process ended. When the network changes, each session asks its
  servers for an answer and, without one in 10 seconds, ends with
  "Connection lost" and a Reconnect button. Sessions outlive the vault's
  lock; their screens go with it, as every screen does.
- **Debug builds** run two SSH servers of their own on the phone once
  Servers opens (`test-server` feature): `test-server` takes any key the
  phone proves it holds, `test-password` asks for the password
  `test-password` and then the code `123456`.

## Environments

Environments (the overflow menu of Logins) shows the vault's environments,
read only, grouped as computers group them: Personal first, then the
projects by name, each by part (named when there are two or more). An
environment shows its variables without values, with what each is (secret,
shared and by how many environments, empty, or with a shared value that is
gone). A value is read from the core when the user shows it, one at a time,
and hides after 30 seconds, when the environment changes and when the
screen goes. Every copy is marked sensitive; a secret variable's is also
cleared after 30 seconds, as a password's, and a plain one's stays, as on
computers. No `.env` files and no editing on the phone.

## Testing

CI also builds the release APK and checks that it has no test vault, test
hosts or test server (`scripts/android-debug-only.sh release`).

`./gradlew test` runs the view models and the session over fakes of the
core, Keystore and the fingerprint prompt. `connectedDebugAndroidTest` runs
the real core on the device (the test vault, unlock, lock, a login's round
trip, environments and server details), the UI end to end, and the keyboard, accessibility, clipboard and lock
job checks. The Keystore key test runs only on a device with a screen lock
and a fingerprint; on an emulator set them up with
`adb shell locksettings set-pin 1234`, Settings → Security → Fingerprint, and
`adb emu finger touch 1`, which also stands in for the finger in the prompt.
The phone's key test types the screen lock's PIN into the system's prompt
(1234, or `-Pandroid.testInstrumentationRunnerArguments.pin=…`), and the
terminal test connects to the debug build's own SSH server. Run the
fingerprint touches only for the other classes
(`-Pandroid.testInstrumentationRunnerArguments.notClass=dev.sshkeymanager.android.TerminalFlowTest`)
and the terminal test on its own: a touch would answer the prompt before the
test chooses the PIN. Name the device with `ANDROID_SERIAL` (or `adb -s`):
without it Gradle installs on, and uninstalls from, every connected device.

## Releases

The APK is released on GitHub with the desktop installers of the same version, as
`ssh-key-manager-android-<version>.apk`, with its SHA-256 (`.apk.sha256`) and its signing
certificate's SHA-256 fingerprint (`-certificate-sha256.txt`). The version is the
workspace's (`[workspace.package]` in `Cargo.toml`), and `versionCode` follows from it.
F-Droid and Google Play may follow.

- **What's in it**: the release build, for `arm64-v8a` only (see `docs/mobile.md`, step K).
- **How it's signed**: `.github/workflows/release.yml` builds it unsigned in a job without
  secrets, then `android-sign`, the one job with the key (the `android-signing` environment,
  reachable from main and `v*` tags), signs it with `apksigner`, schemes v2 and v3
  (`.github/scripts/android_release.sh`): one step has the key, and no tool but `apksigner`
  reads the APK in that job, which signs it and verifies the signature. A job without
  secrets (`android-check`), on a runner that never had the key, runs the other checks once
  every build job is done, and the release stops unless the certificate is the one in
  [`signing-certificate.txt`](signing-certificate.txt). `publish` releases exactly the files
  it checked.
  Android installs an update only when it's signed with the same key as the app on the
  phone.
- **The key**: made once by the maintainer with `scripts/android-release-key.sh`, which
  makes the keystore (RSA 4096, PKCS12), checks a backup, sets the environment's secrets
  (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`) and starts a
  dry run. Its fingerprint then goes into `signing-certificate.txt`, before the first
  release with the APK. Once a fingerprint is pinned there, the wizard refuses to make
  another key or to give GitHub a keystore with a different one.
- **A dry run**: Actions → Release → Run workflow, on main. It builds and signs the APK with
  the secrets, checks it, keeps only its checksum and certificate as the run's `android`
  artifact (a signed build of main isn't kept), and releases nothing.
- **A signed build of your own**, to install over the released app without losing its data.
  Gradle never signs: build the APK unsigned, then sign it with no build running, so no
  Gradle plugin or Cargo build script ever sees the key. `apksigner` asks for the
  keystore's password.

  ```sh
  version=$(../../.github/scripts/android_release.sh version)
  ./gradlew -PrustAbis=arm64-v8a assembleRelease
  rm -rf build/unsigned build/signed && mkdir build/unsigned
  cp app/build/outputs/apk/release/app-release-unsigned.apk \
    "build/unsigned/ssh-key-manager-android-$version-unsigned.apk"
  ../../.github/scripts/android_release.sh sign build/unsigned "$version" build/signed \
    --keystore ~/.android-signing/ssh-key-manager-release.p12
  ../../.github/scripts/android_release.sh check "build/signed/ssh-key-manager-android-$version.apk"
  ```

- **Checking an APK** (what the release does, with the Android SDK's build tools; the file
  must be named as released): `.github/scripts/android_release.sh check
  ssh-key-manager-android-<version>.apk`.

### The update check

The app checks for a new version at most once a day (Settings → Updates, on unless turned
off), when it comes on screen or, while it's closed, in a job (`update/UpdateJobs.kt`), or
on **Check now** (`update/Updater.kt`). It reads
`latest-android.json`, which the release's `publish` job attaches: the version, its
`versionCode`, the APK's address, size and SHA-256, the signing certificate's SHA-256, and
the notes of the versions from 0.12.0 on. The core parses it (`readAppUpdate` in
`crates/sshkm-mobile/src/update.rs`) and refuses anything unexpected about the APK; its
address must be the release download of that exact version. The notes are only shown, so
they are read leniently: a kind added later shows without its label, and notes past the
limits are shortened or left out, so no release can stop older phones from updating.
`publish` fails a release whose notes would go past them. Requests say
`User-Agent: SSHKeyManager-Android/<version>` and nothing about the phone, and start on
github.com; redirects may go to `*.githubusercontent.com`, where GitHub serves release
files. A newer version shows a banner on the
logins list, and one notification if the app is closed and may notify; the app doesn't ask
for that permission for it. The manifest of the last check that worked is kept in
`noBackupFilesDir/latest-android.json`, so the offer is still there after Android ends the
process, and the notes can be shown once after the update. **Update** asks first if SSH sessions are open, then, the first time, sends
the user to "Install unknown apps" for this app (`REQUEST_INSTALL_PACKAGES`). The APK is
downloaded into `cacheDir/update/`, checked (`update/ApkCheck.kt`: size, SHA-256, package,
version, the one signer the installed app has and the file names) and handed to a
`PackageInstaller` session; Android may ask the user, and its answer comes to
`InstallReceiver`. The folder is deleted whatever happens. If the user leaves Android's
question (Home, recents), no answer comes: **Cancel update** on the banner, or in
Settings, gives up the install session and offers the update again. On a phone with Google
Play Protect, Android may first offer to scan the app, as for any APK from outside Google
Play; either answer goes on to install it.

**Update automatically** (Settings → Updates, off unless turned on; the logins list offers
it once) installs a new version without the user. It needs Android 12: from there on an app
may update itself without Android's question (`UPDATE_PACKAGES_WITHOUT_USER_ACTION`, and
"Install unknown apps" allowed once). A second job waits for a network that isn't metered
and a battery that isn't low, downloads and checks the APK as above, and hands it over only
while the app isn't in use: nothing on screen, the vault locked, no SSH session open, as
installing ends the app. In use, or when the download fails, it tries again later. If
Android wants the user after all, refuses the update or doesn't answer in two minutes, the
version is left to the user: the banner and the notification come as with the switch off,
and it isn't tried by itself again. After any update the logins list says once which
version it is now, with its notes.

The phones read `releases/latest/download/latest-android.json`, so the latest release must
carry the APK and its manifest:

- A release published by hand without them (a desktop fix that couldn't wait for an
  Android job, `.github/workflows/release.yml`) leaves phones' checks failing until both
  are added. Upload the APK first and `latest-android.json` last, so a phone never reads a
  manifest whose APK isn't there yet.
- Builds for Google Play or F-Droid will need a variant without the update check and
  without `REQUEST_INSTALL_PACKAGES`: those stores update the app themselves and don't
  allow it to install APKs.

To try it in a debug build, serve a test `latest-android.json` and APK on the computer, for
example with `python3 -m http.server 8000`, let the phone or emulator reach it as
`localhost` with `adb reverse tcp:8000 tcp:8000` (`10.0.2.2` would need Android 17's
local network permission), and point the app at it. Debug builds allow plain HTTP to
`localhost` only (`src/debug/res/xml/debug_network_security.xml`). Release builds have
neither; CI checks that the switch's code isn't in them:

```sh
adb shell run-as dev.sshkeymanager.android sh -c \
  "'mkdir -p files && printf \"http://localhost:8000/latest-android.json\nhttp://localhost:8000/\n\" > files/debug-update-source'"
```

The first line is the manifest's address and the second what every APK's address starts
with; the APK must then be at `<second line>v<version>/ssh-key-manager-android-<version>.apk`.
The app reads the file when it starts; delete it and restart the app to go back to GitHub.
The jobs run at once with `adb shell cmd jobscheduler run -f dev.sshkeymanager.android 3`
(the check, which still waits a day after the last one) and `4` (the automatic install).

## Layout

```
app/src/main/kotlin/dev/sshkeymanager/android/
  SshkmApplication.kt   FLAG_SECURE on every activity; tells the vault when the app comes and goes
  AppGraph.kt           the long-lived parts: the core's vault, the session, the clipboard
  MainActivity.kt
  vault/                the session (unlock, lock, auto-lock, deadlines), the bridge, preferences
  device/               the phone's device key (Keystore) and its own networks
  pairing/              adding this phone by a computer's QR code: camera, decoder, screens
  devices/              My devices: NsdManager, syncing, the review
  biometric/            Keystore key, the fingerprint prompt, fingerprint unlock
  clipboard/            copying secrets
  autofill/             the autofill service, its activity, the fields finder, Settings → Autofill
  setup/ unlock/ logins/ generator/ settings/   screens and their view models
  envs/                 the environments, read only
  terminal/             the phone's key, sessions, their service, the servers, their details, terminal and key screens
  ui/                   the app's root and back stack, shared components, theme
app/src/debug/          the test vault, hosts and servers (debug builds only)
app/src/release/        the same entry point, empty
otherapp/               another app for the autofill tests (never published)
app/src/main/res/
  values/ values-ru/ values-uz/   strings
  xml/data_extraction_rules.xml
termux/                 Termux's terminal emulator and view, vendored (Apache 2.0)
```
