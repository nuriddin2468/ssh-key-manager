# SSH Key Manager for iPhone

The iPhone app: Swift and SwiftUI over the Rust core (`crates/sshkm-core`),
reached through UniFFI (`crates/sshkm-mobile`). The plan, its steps and what
iOS makes different are in [docs/ios.md](../../docs/ios.md).

**Not for people yet.** Today the app gets the vault from a computer by its QR
code, also in place of one it has, or makes one with a recovery key, syncs it with
the user's computers, shows, adds and changes its logins, makes one-time codes and
passwords, locks itself, and opens with the master password, Face ID or Touch ID,
or the recovery key. It syncs when asked to, on one of the devices, and by itself
while it is open, if the user turns that on (step 3). Its AutoFill extension fills
passwords in other apps and in Safari, once the user turned it on in iOS's Settings
(the first half of step 4).
Debug builds have a made-up vault too.

iOS 18 and newer, iPhone only, UI in English, Russian and Uzbek. No
third-party code besides the Rust crates.

## What you need

- A Mac with Apple silicon and Xcode 26 or newer, with an iOS simulator.
- Rust (the toolchain in `rust-toolchain.toml`) with the iPhone's targets:

  ```sh
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim
  ```

The simulator needs no Apple account.

## Building and running

From this folder:

```sh
scripts/build-core.sh --simulator   # the Rust core, into Core/
open SSHKeyManager.xcodeproj        # then Run, on a simulator
```

Run `build-core.sh` again after a change in `crates/`: Xcode doesn't build the
Rust part. It makes `SshkmCoreFFI.xcframework` (a static library), the Swift
bindings and the app's version (the workspace's, from `Cargo.toml`). Nothing
generated is committed.

| Command | What it builds |
| --- | --- |
| `scripts/build-core.sh` | the debug core, for the simulator and the iPhone |
| `scripts/build-core.sh --simulator` | the debug core for the simulator only, in half the time |
| `scripts/build-core.sh release` | the release core, without the made-up vault |

A Release build of the app refuses the debug core, and a Debug build the
release one ("Check the core", a build phase), so the made-up vault can't get
into an app for people.

The release core unwinds on a Rust panic instead of aborting, as Android's
does: UniFFI turns a panic inside a call into an error, and the app stays open.

### On a real iPhone

Nobody has tried it yet. It needs a signing team, which stays out of the
repository: put it in `Config/Local.xcconfig`, which git ignores.

```
DEVELOPMENT_TEAM = <your team id>
```

A fork also needs a bundle id of its own (`SSHKM_BUNDLE_ID` in the same file).

The app and its extension (`SSHKM_BUNDLE_ID` and the same with `.autofill`) each need
two capabilities, App Groups and AutoFill Credential Provider, and both the one app
group (`SSHKM_APP_GROUP`, the bundle id after `group.`).

## Checks

```sh
scripts/test.sh          # the app's unit tests, on a booted simulator
scripts/test-core.sh     # the Rust crates' tests, on iOS's own system library
```

Both take a simulator's UDID when more than one is booted.

The UI tests (`AppUITests`) make a vault, lock and open it, also with its recovery
key, let it lock itself, add an entry, refuse a wrong QR code, and go back from
replacing the vault, as a person would. They run in Xcode or with `xcodebuild test`, which need macOS's
developer mode (`DevToolsSecurity -status`); where that is off,
`xcodebuild test` waits for good, and `scripts/test.sh` still works.

A debug build takes these launch arguments (in Xcode, the scheme's Run):

- `-test-folder <name>`: another folder for the vault, to start anew.
- `-test-captured YES`: as if the screen were recorded, which the Simulator
  can't tell of. Secrets must be hidden.
- `-test-code <text>`: what the camera reads, as the Simulator has none: the text
  of the QR code under "Add a phone" on a computer.
- `-lock-after 30`: the seconds without a touch after which the vault locks, in
  place of the choice in Settings (30, 60, 300 or 900).

Face ID in the Simulator: Features → Face ID → Enrolled, then Matching Face or
Non-matching Face when the app asks. It shows the way through the app, not the
protection: the Simulator's Keychain hands the key to anyone, and keeps it when
another face is set up.

AutoFill in the Simulator: turn Face ID on in the app, then the app in iOS's
Settings → General → AutoFill & Passwords. It fills in Safari. Without a signing
team iOS offers no logins of it in other apps, and it has no memory limit there.

`.github/workflows/ci-ios.yml` runs all of it on `main`, and by hand on a
branch: `gh workflow run "CI iOS" --ref <branch>`.

## Security from the start

- **The vault's folder** (`Shared/Vault/AppFolder.swift`) can be read only while
  the iPhone is unlocked (`FileProtectionType.complete`), and stays out of
  iCloud and computer backups. It is in the app group (`AppGroup`), with Face ID's
  key, so that the AutoFill extension reaches both; nothing else is shared.
- **AutoFill** (`Shared/Fill`) opens the vault with Face ID each time, only reads,
  and drops it before iOS gets the login, when it is left, and after a minute without
  a touch. The core says whose login fits: one saved for another site is filled only
  after a question, an `https` one never on an `http` page, and where iOS names a site
  the core can't read, each one is asked about. What iOS offers by itself
  goes by the site's name alone, so there an `https` login may come up on an `http` page
  or another port, and the extension can't tell. iOS's own list (`FillList`) has
  addresses, user names and entry ids, no secret, no login under a shared name such as
  `github.io`, and is emptied before another vault takes the place.
- **Locking.** The vault locks as the app goes to the background: iOS stops
  the app soon after, so no timer could do it later. The list leaves the
  screen before the core is done. On the screen it locks after a while without a
  touch, typing or VoiceOver moving (`LocksItself`, `LockAfter`), and what was
  typed on a locked screen goes too.
- **Face ID and Touch ID** (`DeviceUnlock`) open a key slot of the vault. Its
  random key is only in the Keychain (`Keychain`), for the faces and fingers set
  up at the time and as long as the iPhone has a passcode. The passcode itself
  doesn't open it. The master password comes first after a restart and once a
  week (`Moment`).
- **The device key** (`DeviceKeychain`), which the user's computers know this
  iPhone by, is in the Keychain while the iPhone is unlocked and in no backup. An
  app that starts without its folder removes the one of an earlier install, and
  Face ID's.
- **Pairing** (`CoreDevice`, `PairingModel`): the core reads the code, runs the
  session and connects only to addresses on the iPhone's own networks. Nothing is
  taken before the user said the codes match.
- **Sync** (`App/Devices`): the iPhone looks for the user's devices, and can be
  found and reached, only while the screen of devices is on and the vault is open.
  The names it announces mean nothing to others and change every ten minutes. What
  needs the user's word is never decided without it (`SyncTalk`).
- **Automatic syncs** (`AutoSync`), off until the user turns them on, look for the
  user's devices for half a minute after the vault opens and after a change, too.
  They sync only with devices that have them on as well, ask and decide nothing,
  end with a lock, and don't keep the vault open.
- **Names from others are plain text** (`Text(plain:)`): SwiftUI would make a link of
  one that is written as Markdown.
- **An open form** (`Draft`) never writes over what a sync changed meanwhile: the
  user chooses.
- **Replacing the vault** (`AppModel`): the computer's vault waits in a folder of
  its own, `next`, and nothing touches the one here until the new one has opened
  with its master password. Then the two folders swap names in one step
  (`AppFolder.swap`). Every start deletes `next`, whatever it holds.
- **The recovery key** of a vault made here is in the app only while its screen shows
  it (`VaultSession.recoveryKey`), and goes with a lock. Until the user says they
  saved it, the app reads it from the open vault again when they ask.
- **What is being typed outlives a lock** (`Place`, `Draft`): an entry half
  filled in stays in memory, its new password too, and shows only once the vault
  is open again.
- **The app switcher** gets a cover instead of the app, in a window over sheets
  and alerts (`PrivacyCover`). iOS lets no app forbid screenshots.
- **A recorded or mirrored screen** hides secrets. So a new screen shows one only
  through `SecretText`, and has it typed only into `SecretField`.
- **The clipboard** (`Clipboard`): a secret leaves it after 30 seconds, and
  nothing copied goes to the user's other Apple devices.
- **Keyboards of other apps** are off in the whole app. An extension can't turn them
  off, so nothing secret is typed there: it has a search and no more. A field that shows its
  secret has no suggestions or autocorrection, and `SecretField` keeps iOS from
  offering or saving passwords of its own there.
- **Secrets in Swift.** A `String` can't be wiped, so a master password lives
  there no longer than its field: the field empties once it was used. The core
  wipes its own copies.

## Layout

| Path | What it is |
| --- | --- |
| `App/SSHKeyManagerApp.swift` | The app, the keyboards |
| `App/Vault/` | The vault behind a protocol (`VaultBridge`), what the screens show (`VaultSession` and a model for each screen), the vault here and the one to replace it (`AppModel`), Face ID (`DeviceUnlock`), pairing (`PairingBridge`), iOS's list of logins (`FillList`), the clipboard |
| `App/Devices/` | The user's devices and syncing with them: Bonjour (`Discovery`), this iPhone in the core (`CoreDevice`), what the screen shows (`DevicesModel`), syncing by itself (`AutoSync`) |
| `App/UI/` | Components of the app alone |
| `App/Screens/` | The screens |
| `AutoFill/` | The extension: what iOS calls, and nothing else |
| `Shared/` | What is in the app and in the extension: the sheet that fills (`Fill/`), the folder, the Keychain, when Face ID may open the vault, the wording of errors (`Vault/`), the design tokens, by the desktop app's names, and shared components (`UI/`) |
| `Shared/Localizable.xcstrings` | The texts, in three languages; iOS's questions about Face ID, the camera and the local network are in each target's `InfoPlist.xcstrings` |
| `Core/` | The Swift package around the Rust core |
| `Config/App.xcconfig` | Bundle id, app group, oldest iOS, version |
| `AppTests/`, `AppUITests/` | Unit tests (some with the real core) and the UI tests |

Files added to `App/`, `AutoFill/`, `Shared/` and the test folders join their targets by themselves:
the project uses Xcode's synchronized folders.

The core's calls block, so `CoreVault` runs them on a queue of its own, never
on the main thread or Swift's shared ones.
