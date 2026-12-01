# SSH Key Manager for Android

The phone app: Kotlin, Jetpack Compose and Material 3 over the Rust core
(`crates/sshkm-core`), reached through UniFFI (`crates/sshkm-mobile`). The plan
and its steps are in [docs/mobile.md](../../docs/mobile.md).

Application id `dev.sshkeymanager.android`, Android 10 (API 29) and newer,
UI in English, Russian and Uzbek. No third-party SDKs: AndroidX, Kotlin, and
JNA, which UniFFI's Kotlin bindings call the Rust library through.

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
Kotlin bindings from the built library (`uniffi-bindgen` from this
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
- One permission: `USE_BIOMETRIC`, for fingerprint unlock (granted at
  install). The merged manifest also has androidx.core's signature-level
  `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`, which only the app holds, and
  a job service only the system may bind (`BIND_JOB_SERVICE`).
- No autofill service sees the app's own fields
  (`IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`).

## The vault on the phone

The vault is `vault.kdbx`, `vault.keys` and `backups/` in
`noBackupFilesDir/vault`, opened by the Rust core (`PhoneVault`, see
`crates/sshkm-mobile`). The phone never makes a vault of its own: it gets the
one its computers share (pairing, step E) and the user sets a master
password for the phone. Until step E the first screen says so; **debug
builds** add "Load a test vault", which makes a vault in the core (the
`test-vault` Cargo feature, which only the debug variant turns on) and
receives it as if a computer had sent it. Release builds have neither the
button (`src/release/.../DebugTools.kt`) nor the function.

- **Fingerprint unlock** is a device key slot of the vault, as Touch ID on a
  Mac. The slot's random key is wrapped by an AES-256-GCM key in Android
  Keystore (StrongBox when the phone has it) that works once per strong
  biometric authentication, only while the phone is unlocked, and that
  Keystore invalidates when a fingerprint is added. The phone's PIN doesn't
  release it: the master password is the other way in. When it is
  invalidated (or its key or slot is gone), the app says so, removes the
  slot once the master password opened the vault, and offers to turn it on
  again. Any other failure is an error, and fingerprint unlock stays on.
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
- **Copying** a password or a code marks the clip sensitive
  (`EXTRA_IS_SENSITIVE`) and clears it after 30 seconds, unless something
  else was copied meanwhile (while the app can still tell).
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
  installs both first. It turns the keyboard's suggestion strip off
  (`VaultAutofillService.inlineSuggestions`): UiAutomator can read the
  dropdown, not the strip.

## The hosts the phone carries

The host blocks and `known_hosts` lines computers sync are two text files
in `noBackupFilesDir/hosts`, kept by the Rust core (`HostStore`, see
`crates/sshkm-mobile`): a sync replaces both at once, and the terminal adds
a server key the user trusted. **Debug builds** carry made-up hosts along
with the test vault (the `test-hosts` Cargo feature, debug variant only);
release builds have neither.

## Testing

CI also builds the release APK and checks that it has no test vault and no
test hosts.

`./gradlew test` runs the view models and the session over fakes of the
core, Keystore and the fingerprint prompt. `connectedDebugAndroidTest` runs
the real core on the device (the test vault, unlock, lock, a login's round
trip), the UI end to end, and the keyboard, accessibility, clipboard and lock
job checks. The Keystore key test runs only on a device with a screen lock
and a fingerprint; on an emulator set them up with
`adb shell locksettings set-pin 1234`, Settings → Security → Fingerprint, and
`adb emu finger touch 1`, which also stands in for the finger in the prompt.

## Layout

```
app/src/main/kotlin/dev/sshkeymanager/android/
  SshkmApplication.kt   FLAG_SECURE on every activity; tells the vault when the app comes and goes
  AppGraph.kt           the long-lived parts: the core's vault, the session, the clipboard
  MainActivity.kt
  vault/                the session (unlock, lock, auto-lock, deadlines), the bridge, preferences
  biometric/            Keystore key, the fingerprint prompt, fingerprint unlock
  clipboard/            copying secrets
  autofill/             the autofill service, its activity, the fields finder, Settings → Autofill
  setup/ unlock/ logins/ generator/ settings/   screens and their view models
  ui/                   the app's root and back stack, shared components, theme
app/src/debug/          the test vault and hosts (debug builds only)
app/src/release/        the same entry point, empty
otherapp/               another app for the autofill tests (never published)
app/src/main/res/
  values/ values-ru/ values-uz/   strings
  xml/data_extraction_rules.xml
```
