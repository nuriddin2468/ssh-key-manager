# sshkm-mobile

The phone app's bridge to `sshkm-core`, through
[UniFFI](https://mozilla.github.io/uniffi-rs/) (proc-macro style, no UDL). The
Android app in `mobile/android` loads it as `libsshkm_mobile.so` and calls it
through the Kotlin bindings UniFFI writes from the built library
(package `dev.sshkeymanager.android.core`, see `uniffi.toml`). The iPhone app
in `mobile/ios` links it statically and calls it through the Swift bindings
(module `SshkmCore`): the same API, with Swift's names (`CoreError` for
`CoreException`, `async` for `suspend`).

The core is built with `default-features = false`: none of what only
computers use (see the core's README). The API grows with the steps of
`docs/mobile.md`; today it is:

| Kotlin | What it does |
|---|---|
| `coreVersion()` | The core's version, the app's version. |
| `generatePassword(PasswordOptions())` | A random password from the vault's generator; the defaults are the desktop app's (20 characters, every kind). |
| `passwordStrength(password)` | zxcvbn's score and guesses. |
| `CoreException.Failed(code, detail)` | Every error: `code` is the core's stable `ErrorCode`, for the app to word; `detail` is English for developers. |

### The vault on the phone (`PhoneVault`, step C)

One object for the vault in a folder of the app's private storage
(`vault.kdbx`, `vault.keys`, `backups/`). A phone gets the vault its computers
share (step E) and sets its own master password, as a new computer does
(`Vault::join`). Only the iPhone's app may make one instead (`create`). Until it
is unlocked nothing but `info()` reads the files.

| Kotlin | What it does |
|---|---|
| `PhoneVault(folder)` | The vault in `folder`; reads nothing yet. |
| `info()` | `VaultInfo(status, vaultId, hasMasterPassword, deviceSlots)`: `MISSING`, `RECEIVED` (waiting for the master password), `LOCKED`, `UNLOCKED`. Without `hasMasterPassword` only the recovery key opens a vault. |
| `create(master)` | iPhone only: makes an empty vault, open, and returns its recovery key. `ALREADY_EXISTS` where there is a vault or one waits: two are never merged. |
| `isRecoveryKeyUnsaved()`, `unsavedRecoveryKey()`, `recoveryKeySaved()` | Whether the key `create` made isn't saved yet, the key to show again, and the user's word that they saved it. |
| `setMasterPassword(master)` | Writes the received vault with this phone's master password and opens it. |
| `unlock(master)` | Opens it; wrong passwords in a row wait (`TOO_MANY_ATTEMPTS`), as on computers. |
| `recover(recoveryKey, newMaster)` | Opens it with the recovery key, and `newMaster` is this phone's master password from then on; the same wait after wrong keys. |
| `newerRecoveryKeyWaits(folder)` | Whether a newer one waits for the master password: until then the one before opens the vault. |
| `unlockWithDevice(slotId, key)` | Opens it with the fingerprint slot's 32-byte key, which the app unwrapped with Keystore. The key is wiped on the Rust side. |
| `lock()`, `isUnlocked()` | Drops the open vault (database and secret) from memory. |
| `verifyMasterPassword(master)` | Checks it without changing anything. |
| `enableDeviceUnlock()` | Adds the phone's fingerprint slot; its random key comes back once (`DeviceUnlockKey`) for the app to wrap. |
| `disableDeviceUnlock(slotId)` | Removes a fingerprint slot. |
| `logins()`, `login(id)` | `Login` / `LoginDetail`: no secrets. Every entry, the recycle bin's included. |
| `projects()` | `ProjectLabel(id, name, color, logins)`, to filter by. |
| `password(id)` | One password, when the user asks to see or copy it. |
| `otpCode(id)` | The current 2FA code and the seconds it stays valid; the 2FA secret never crosses. |
| `addLogin(input)`, `updateLogin(id, input)` | Saved at once with a backup of the previous file. `LoginInput.password = null` keeps the password; `otp = ""` removes the 2FA secret. An edit keeps the entry's kind, host and key. |
| `updateSeenLogin(id, seen, input, restore)` | For a form: the same, but a `CONFLICT` and no change if the entry isn't as the form read it (`seen`), since a sync may have changed it meanwhile. `LoginDetail.passwordMark` and `otpMark` tell that a secret changed, and nothing else of it. `restore` moves the entry out of the recycle bin too. |
| `trashLogin(id)`, `restoreLogin(id)` | To the recycle bin and back, as on computers. |
| `serverLogin(alias)` | `ServerLogin(id, title, username, hasPassword, hasOtp)`, no secret: the login a computer saved for a server, found as the desktop finds it (`sshkm_core::vault::host_entry`: host entries outside the recycle bin naming the alias, the oldest first). The terminal signs in as its user name. |
| `environments()` | `EnvSection(project, parts)`: the environments outside the recycle bin, grouped as computers group them (Personal first, then the projects by name, each by part, the stages from development to production). Each `Environment` has its `place` as computers say it (the part only when the project has two or more) and its counts; no values. Read only: the phone changes no environment and has no `.env` files. |
| `environment(id)` | `EnvironmentDetail(environment, project, notes, variables)`: each `EnvVariableInfo` with its flags (`secret`, `empty`, `sharedBy`: how many environments outside the recycle bin use its shared value, `unresolved`: its shared value can't be used) and note, no value. `NOT_FOUND` for one in the recycle bin. |
| `envValue(id, name)` | One variable's value, a shared one's resolved, when the user shows or copies it. |
| `receiveTestVault(scratch)` | **Debug builds only** (the `test-vault` feature): a made-up vault, received as if a computer had sent it, with logins, projects and environments. |
| `testVaultRecoveryKey()` | **Debug builds only** (the `test-vault` feature): the open vault's recovery key, for a test to open it with. |

A change that fails, in the core or when saving, leaves the vault in memory
as it is on disk. Records holding a secret (`LoginInput`, `OtpCode`,
`DeviceUnlockKey`) leave it out of their `Debug` output.

`received()` says what a vault that came holds (`ReceivedVault`: the
computer it came from, how many logins and servers), and `discardReceived()`
throws it away ("This isn't my vault").

### Autofill (`vault/autofill`, step F)

Which logins another app or web page may be offered, and filling one. The
app's autofill service says who asks (`FillRequester`: the package Android
vouches for, the SHA-256 of the certificates it is signed with now and of
those a key rotation replaced, and the web domain and scheme its fields
report); the core decides what to believe of it.

- **A web page** only in a browser on the allowlist (`browsers.rs`), by
  package name *and* signing certificate. Logins match as in the browser
  extension (`sshkm_core::browser::Origin`, `Vault::logins_for`): same
  registrable domain exactly (PSL), never an `https` login on an `http`
  page (not even picked in search), same port. Android gives no port, so a
  page is on its scheme's default one; a browser that gives no scheme
  means `http`.
- **A fake browser**, a browser's package name with another certificate,
  gets nothing.
- **An app** otherwise, whatever domain it reports: logins whose address is
  `androidapp://<package>` (as KeePassDX writes it) and those the user let
  it have before. The first fill of each login into an app needs the user's
  yes; the first yes for a package records its certificates in
  `autofill-apps.json` next to the vault (this phone only: no backup, never
  synced, no secret in it). A package signed otherwise later gets nothing,
  unless its key rotation vouches for the recorded certificate; forgetting
  the app in Settings starts over. A file that can't be read (damaged, or a
  newer version's) stops every app and is never overwritten, until
  `autofillResetApps()` moves it aside.

| Kotlin | What it does |
|---|---|
| `autofillMatches(requester)` | `FillMatches(target, offers)`: `FillTarget.Page`, `.BrowserScreen` (a browser screen that isn't a web page) or `.App(packageName, trust)`; offers hold no secret. |
| `autofillCheck(requester, id)` | `FillCheck`: `Allowed`, `AskApp` (first fill into this app), `AskSite(savedFor)` (another site's login, asked every time), `Refused(reason)` (`AppChanged`, `AppUnverified`, `FakeBrowser`, `InsecurePage`). |
| `autofillFill(requester, id, confirmed, withPassword)` | One login's `FillValues`, after the same checks; `confirmed` is the user's yes, recorded for an app. |
| `autofillApps()`, `autofillForgetApp(packageName)` | The apps the user let have logins, and forgetting one (`PARSE` while the list can't be read). |
| `autofillResetApps()` | Starts that list over: the unreadable file is moved aside (`autofill-apps.damaged.json`). |

### The hosts the phone carries (`HostStore`, step H)

The host blocks (`ssh_config` text) and `known_hosts` lines computers sync,
kept as two private text files in a folder of the app's storage, for the
terminal to connect with. Both are empty until a computer sends some
(step E).

| Kotlin | What it does |
|---|---|
| `HostStore(folder)` | The store in `folder`; reads nothing yet. |
| `read()` | `CarriedHosts(config, knownHosts)`: the text to pass to `sshOpenShell` and `sshRoute`. |
| `addKnownHost(line)` | Adds the line `SshCallbacks.hostKeyTrusted` handed over after the user's yes; it syncs to computers. Checked again: one plain key for one host (no marker, hashed name or pattern). `false` when the key is there already. |
| `reset()` | For a store `read()` can't read (a file missing, damaged or too large, which makes every call and every sync fail): moves the folder aside (`hosts.damaged` next to it, replacing an earlier one) and starts empty; the next sync brings the hosts back. Nothing else of the app's data is touched. |
| `seedTestHosts()` | **Debug builds only** (the `test-hosts` feature): made-up hosts of each kind (a jump host, another port, one that runs a program) and server keys for three of them (one revoked, one hashed), as if a computer had sent them. Refused (`ALREADY_EXISTS`) when the phone carries any. |

A sync replaces the files Rust-side with `HostStore::replace(&HostsWrite)`:
either or both, each only if it is still at the revision the sync read
(`CarriedHosts::config_revision`, `known_revision`, the ones `SshConfig` and
`KnownHosts` compute), else `CONFLICT` and nothing is written; with
`keep_backup`, the host blocks get a backup the rotation never removes first,
as on a computer. Every change backs up the files it replaces in `backups/`.

On disk, `current` names a generation, and its folder holds `config` and
`known_hosts`. A change writes both into the next generation's folder, then
points `current` at it with one atomic rename, so the store always reads
one pair: the old or the new, never one of each. Folders are 0700, files
0600; each file is bounded as on computers (4 MiB of host blocks, 32 MiB of
server keys), when written and when read. One lock covers every store in the
process: it holds because the app has one process (its activity, the
terminal's foreground service and the sync; none declares
`android:process`). A component in a process of its own would need a file
lock first.

### The phone as one of the user's devices (`PhoneDevice`, step E)

Pairing by a computer's QR code and syncing with the user's devices, as in
`docs/phone-sync.md`. Every call that talks to a computer blocks until it
ends: run it off the main thread. One conversation at a time.

| Kotlin | What it does |
|---|---|
| `newDeviceKey()` | A new device key (64 bytes) for the app to wrap with Keystore at once. |
| `PhoneDevice(folder, deviceKey, name, vault, hosts)` | This phone with its device key (wiped here), its name, `folder` for what sync keeps (`sync/`), its vault and the `HostStore` a sync writes the carried hosts to. |
| `key()`, `name()`, `setName(name)` | The device key's public half; the name the user's devices see. |
| `readCode(text, networks)` | `ScannedCode` if `text` is a computer's code with an address on the phone's networks (the only ones it connects to); `Unsupported` for a newer app's. `kind()`: `CodeKind.ADD` ("Add a phone") or `JOIN` ("Get it from my phone", step I); `key()`: the computer's device key. |
| `pair(code, ui)` | An add code: becomes one of the user's devices with the code's computer: `PairingEnd.Received(computer)` (the vault waits for the master password), `Added(computer)`, or `Failed(Failure)` (`CODE_CLOSED`, `NOT_REACHED`, `WRONG_COMPUTER`, …). |
| `give(code, ui)` | A join code: gives this phone's vault to the code's computer, which has none (step I): `Added(computer)` once it has, or `Failed`. Only one of the user's devices with its vault open gives it, and not while its recovery key isn't saved (`RECOVERY_KEY_UNSAVED`). The file and its secret go from the vault to the session, never to the app. |
| `ConversationUi` | The app's side of pairing: `show(peer, Step)`, `answer(waitMs)` (`Answer`), `allowAdded(computer, code)`, and for giving, `authorization(waitMs)`: `Authorization.DeviceKey(slotId, key)` (what the fingerprint released) or `MasterPassword(password)`, which the core checks against the vault (`Step.Authorize(wrong = true)` when one doesn't). May block. |
| `cancel()` | Ends the pairing or sync going on: it fails `CANCELLED`. |
| `myDevices()` | The user's devices (`MyDevice`: this one, phone or not, last sync). |
| `presenceNames()` | What to announce for the current ten minutes, all on one port: a name for each key the user's devices may still be on, the current one first; empty when there is no other device or the vault is locked. |
| `recognize(services, networks)` | Which NsdManager services are the user's devices (`FoundDevice`, local addresses only). |
| `sync(device, ui)` | Syncs with a device found: `SyncEnd.Synced(peer, SyncReport, peerKey)` (the other device's key, which tells it from another of the same name) or `Failed(peer, Failure)`. `SyncReport.there` is what the other device said it changed (`ThereReport`), `null` when it didn't (an older version, or its writes failed). |
| `listen(networks, ui)`, `stopListening()` | Takes syncs the user's devices start while the app's Devices screen is open; returns the port to announce. |
| `SyncUi` | The app's side of a sync: `started`, `decide(peer, SyncReview)` → `SyncChoices` (null cancels), `allowRiskyHosts`, `allowRiskyVariables`, `ended` (a sync a computer started). May block. |
| `lossQuestions()`, `answerLoss(device, by, answer, yes)` | What another of the user's devices says of a lost one, asked once (`LossQuestion`: the two devices as this phone knows them), and the user's `LossAnswer`: `DEVICE` or `BY` is lost, which needs `yes` (an `Authorization`, checked as for giving), or `NEITHER`. A sync with either ends `LOSS_ASKED` until then. |
| `areMine(devices)` | The user says these devices, which came through a device that is lost now (`MyDevice.throughLost`), are theirs. |
| `syncValue(item, field, theirs)` | One value of a conflict under review, when the user asks; only fields the review lets show, at most 200 a sync. |
| `putSshKey(line)` | Puts the phone's SSH key (its `authorized_keys` line) in its own device record, so the user's computers offer to put it on their servers (step J); `true` when the record changed (and was saved). Nothing changes until the phone is one of the user's devices. |

### SSH (`ssh.rs`)

A shell on one of the user's servers by its name, through `sshkm-ssh` (see its
README for the rules). The app passes the host blocks and `known_hosts` it
carries as text; the client runs on a tokio runtime of the bridge's own.

| Kotlin | What it does |
|---|---|
| `sshOpenShell(SshConnectRequest(...), callbacks, vault)` | `suspend`: connects (jump hosts included), signs in and opens a shell (`xterm-256color`, `cols` × `rows`). Returns `SshShell`. With the phone's `vault` (unlocked), the password and current one-time code saved for each machine on the way (`serverLogin`) answer its prompts the first time, in Rust: those secrets never reach Kotlin. A code about to expire (under 5 s) waits for the next, as on the desktop. |
| `SshCallbacks` | The app's side, implemented in Kotlin: `suspend sign(SshSignRequest)` returns Keystore's DER `SHA256withECDSA` signature; `suspend unknownHost(SshUnknownHost)` returns the user's yes or no; `hostKeyTrusted(line)` hands over the `known_hosts` line to store after a yes (on the connection's thread: return at once, never block); `suspend answer(SshAuthPrompt)` returns one answer per prompt (`kind`: password, one-time code, other; `attempt` counts repeats, at most 3; `savedRefused`: what the vault filled in for one of them was refused) or `null` to cancel; it is asked only what the vault couldn't answer. Every method may throw: `SshCallbackException.Cancelled` or a `CancellationException` cancels the connection, anything else fails it (`SshException.App`). |
| `SshShell.nextEvent()` | `suspend`: `Output(data)`, or `Closed(exitStatus, exitSignal, connectionLost)`. Keep one coroutine asking while the shell is open, even off screen: while nobody asks, the whole connection waits, keepalives included. |
| `SshShell.write(data)`, `resize(cols, rows)` | `suspend`: return once it went out (`Disconnected` when it can't). They go out in the order of the calls, whoever makes them, so one writer that awaits each keeps typing, pasting and sizes in order and is held back by a slow connection instead of queueing without bound. Typed bytes are wiped after they go. |
| `SshShell.keepalive()`, `disconnect()` | `suspend`. `keepalive` asks every machine on the way for an answer and returns once each answered (`Disconnected` if the connection ended); while the network is gone it doesn't return, so bound the wait. `disconnect` ends the shell and the connection; `close()` (`AutoCloseable`) frees the object, as for every UniFFI object. |
| `sshRoute(hostsConfig, destination)` | The machines on the way, without connecting; `SshException.NotAvailable` for a host the phone can't connect to. |
| `sshServers(hostsConfig)` | Every name of a `Host` line that is no pattern, once, with the way to it (`SshServerState.Available(hops)`) or why the phone can't connect (`NotAvailable`, `BadSettings`). |
| `sshServerKeys(knownHosts, host, port)` | The keys the carried `known_hosts` has for the server, as the terminal checks them: by the name connected to and port (`[host]:port` when it isn't 22), hashed lines too, each once in file order, with its `SHA256:…` fingerprint as `ssh-keygen -l` prints it and its mark (`TRUSTED`, `REVOKED`, `CERT_AUTHORITY`). |
| `sshPublicKeyFromSpki(der, comment)` | The phone's OpenSSH public key line from Keystore's `PublicKey.getEncoded()`. |
| `sshKeyFingerprint(publicKey)` | Its `SHA256:…` fingerprint. |
| `SshException` | Typed: `NotAvailable` (`RunsProgram`, `Undecided`, `OddLine`), `NameNotFound`, `Refused`, `TimedOut`, `Unreachable`, `JumpFailed`, `HostKeyChanged` (both fingerprints), `HostKeyRevoked`, `UnknownHostDeclined`, `AuthFailed`, `Signer`, `Cancelled`, `App`, `ShellRefused`, `Disconnected`, … each naming the machine (`alias`). |

Cancelling the coroutine of a call stops the work behind it.

## Unsafe code

The crate takes the workspace's lints, `forbid(unsafe_code)` included. The
scaffolding UniFFI generates around every export is `unsafe` (`extern "C"`,
raw buffers), but it comes from UniFFI's macros, and rustc doesn't report
`unsafe_code` inside another crate's macro output. Any `unsafe` written here
fails to build.

## Building

`mobile/ios/scripts/build-core.sh` builds it for the iPhone.
`mobile/android` does it all from Gradle. By hand:

```sh
cargo ndk -t arm64-v8a -P 29 -o out/jniLibs build -p sshkm-mobile
cargo run -p sshkm-bindgen -- \
  generate --library out/jniLibs/arm64-v8a/libsshkm_mobile.so \
  --language kotlin --out-dir out/kotlin
```

### The debug build's SSH server (`test-server`)

**Debug builds only**: `TestSshServer.start(TestServerOptions(hostKeySeed,
password, code, publicKey))` listens on 127.0.0.1 (`port()`,
`fingerprint()`, `stop()`), so the app's tests on a device connect for real:
the unknown-host question, the phone's key, a password then a one-time code,
and a shell that echoes, answers `size` with the terminal's size and ends on
`exit`. `HostStore.seedTestServer(alias, port)` adds a host for it.

`cargo test -p sshkm-mobile --all-features` tests the API on the computer,
the test vault, hosts and server included.
