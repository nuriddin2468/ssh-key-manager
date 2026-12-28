# iPhone app

The iPhone becomes one of the user's own devices, as an Android phone is since 0.12.0
([mobile.md](mobile.md)): it holds the vault, syncs with the user's computers over the
local network, fills logins in other apps, opens SSH sessions with a key of its own, and
gives the vault to a new computer. The core, the sync protocol and the rules of
[phone-sync.md](phone-sync.md) and [auto-sync.md](auto-sync.md) are the same. This page is
about what iOS makes different, and the steps.

Status: steps 1 to 3 are built.
The user answered the questions below on 2026-12-25.

What it says of iOS was checked against Apple's documentation on 2026-12-24; the links go to
the pages read. Where Apple says nothing, the text says so, and the step that needs it checks
it on a real iPhone.

## Decided

Agreed with the user for the phone apps ([mobile.md](mobile.md#decisions)), and true here:

- Native UI (SwiftUI) over the shared Rust core, through UniFFI's Swift bindings. No Kotlin
  Multiplatform.
- No server, no account, no Bluetooth: own devices sync over the local network.
- The iPhone is a full own device: it edits entries and carries hosts and server keys.
- It has its own SSH key in hardware. Private keys never sync.
- SSH through `russh` (`crates/sshkm-ssh`); `ProxyCommand` and the like never run.
- No third-party SDKs, no analytics. English, Russian and Uzbek, in short texts. Open source.

### The user's decisions for the iPhone

Seven of the eight proposals were accepted on 2026-12-25, as this page worded them. The sixth
was put off.

| #   | Question                                                   | Decision                                                                                                                                                                                                                                    | Why                                                                                                                                                                                                                                                         |
| --- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | What the first version for people contains                 | Steps 1–5: vault, pairing and sync, autofill, environments and servers. The terminal, a new computer from the phone and lost devices follow in updates                                                                                      | Passwords that sync and fill in are what people open daily. The terminal is worth less on iOS, which stops it in the background                                                                                                                             |
| 2   | Oldest iOS                                                 | 18                                                                                                                                                                                                                                          | One-time codes in AutoFill need 18. It keeps the XS and XR, which iOS 26 dropped: about one iPhone in ten still ran [18.7 in November][statcounter]                                                                                                         |
| 3   | How people get it                                          | TestFlight first (own devices, then a public link), the App Store once steps 1–5 are tried                                                                                                                                                  | [TestFlight][testflight] needs no review for up to 100 people of one's own team and one for a public link; a build lasts 90 days                                                                                                                            |
| 4   | Bundle id                                                  | `dev.sshkeymanager.ios`                                                                                                                                                                                                                     | As on Android (`dev.sshkeymanager.android`). It can't change once registered                                                                                                                                                                                |
| 5   | May the iPhone make a vault of its own, without a computer | Yes, from step 2                                                                                                                                                                                                                            | The App Store wants an app that works without another one (4.2.3) and a way for the reviewer to try it (2.1) ([guidelines][guidelines]). The vault goes to a computer as in step 7; two vaults are still never merged. On Android the phone never makes one |
| 6   | An exception for app stores in the licence                 | Put off on 2026-12-25: the only author can publish in the stores without it. To be looked at again before the first outside contribution or at step 8. The wording is in [PR 151](https://github.com/nuriddin2468/ssh-key-manager/pull/151) | The store's terms and the AGPL don't fit together cleanly ([licence](#licence))                                                                                                                                                                             |
| 7   | France                                                     | Leave it out at first                                                                                                                                                                                                                       | Standard encryption outside the system needs [a declaration][export] there, and nowhere else                                                                                                                                                                |
| 8   | iPad                                                       | Later; until then it runs the iPhone app                                                                                                                                                                                                    | An iPad layout is a design of its own                                                                                                                                                                                                                       |

Step 3 asked one more: what an iPhone that has a vault offers when the user wants the one on
their computer. Two vaults are never merged. The user chose **Replace** on 2026-12-25, on one
condition: the iPhone's old vault is deleted only once the computer's is here and has opened
with its master password. [Step 3](#3-one-of-my-devices) says how.

They are no go-ahead for the Apple account: registering the bundle id or an app group,
certificates, TestFlight, App Store Connect and every build on a real iPhone each need the
user's own yes.

Two smaller rules are built in step 1 and easy to turn round: keyboards of other apps are
off in the whole app, and the vault stays out of iCloud and computer backups.

## What each step becomes on iOS

### The vault (Android's step C)

**The same**: everything in `PhoneVault`: opening, wrong-password waits, entries, one-time
codes, the generator, the recovery key, backups of the file.

**Different**:

- **Memory.** The master password's key takes 128 MiB (Argon2id). The app has room for it;
  the AutoFill extension doesn't (below). Device unlock skips it: its slot holds a random
  32-byte key.
- **Face ID.** The slot's key is a Keychain item that Face ID or Touch ID releases:
  `WhenPasscodeSetThisDeviceOnly` with `biometryCurrentSet` ([Keychain and Face
  ID][keychain-faceid], [classes][keychain-classes]). It never leaves the iPhone, goes when the
  passcode is removed, and stops working when a face or finger is enrolled, as on Android. The
  Simulator hands such an item over without asking, so this needs a real iPhone.
- **Files.** The app's folder has the ["complete" protection][file-protection]: its files
  can be read only while the iPhone is unlocked. The app does nothing at other times.
- **Backups.** The folder is [excluded][backup-key]. Apple calls that [guidance, not a
  guarantee][backup]; what a backup would hold is still encrypted with the master password. A
  new iPhone gets the vault from a computer.
- **Locking.** iOS stops an app a few seconds after it leaves the screen, so a timer can't
  lock the vault later. It locks as it goes to the background; Face ID brings it back. While
  the app is on the screen, a timer locks it, as on Android.
- **The screen.** iOS has no `FLAG_SECURE`: an app can't forbid a screenshot. The app covers
  itself in the app switcher, and hides secrets while the screen is recorded or mirrored
  ([`sceneCaptureState`][capture]).
- **The clipboard.** iOS clears it by itself ([`expirationDate`][pasteboard]), and
  `localOnly` keeps a password from the user's other Apple devices.

### Pairing and sync (steps A and E, auto-sync)

**The same**: the QR code and its strict parser, the Noise session, the conversation, the
merge, the reviews and their rules, auto-sync only while the app is open and unlocked. The
core takes found services from the app and gives it a port to announce, as it does on Android.

**Different**:

- **Discovery goes through Bonjour, not the core's mDNS.** Multicast sockets of one's own
  need [an entitlement][multicast] that Apple grants on request, and Apple [points to
  Bonjour][tn3179] instead. Bonjour needs only the service type in `NSBonjourServices`. The
  desktop app's `mdns-sd` stays out of the iPhone build.
  - Finding: `NWBrowser` for `_sshkm-own._tcp`, then `DNSServiceResolve` and
    `DNSServiceGetAddrInfo` for the addresses the core wants.
  - Announcing: `DNSServiceRegister` ([dnssd][dnssd]) with the port of the core's listener.
    `NWListener` has a socket of its own, and [`NetService`][netservice] is deprecated.
- **The local-network permission.** Connecting to a computer and every use of Bonjour need it,
  from Rust's sockets too; accepting a connection [doesn't][tn3179]. iOS asks at the first try,
  which may fail while the question is on screen, and gives an app no way to read the answer.
  So the app tries again while the user answers, and says where the switch is when nothing is
  found. The Simulator doesn't ask.
  - macOS has the same permission, and the computer may be the side that lost it: the desktop
    app then neither finds nor is found, though connections to it still work.
    [#148](https://github.com/nuriddin2468/ssh-key-manager/pull/148) is about that, not yet
    confirmed on a real Mac. Look there too when an iPhone finds no computer.
- **The device key** is a Keychain item (`WhenUnlockedThisDeviceOnly`). Keychain items
  outlive a deleted app in practice, though Apple doesn't document it: an app that starts
  without its folder removes what an earlier install left.
- **The camera**: iOS reads QR codes itself (AVFoundation), so no library.
- **The iPhone's own hotspot**: Apple doesn't document whether Bonjour works between the iPhone
  and a computer on it, and there is [a report][hotspot] that multicast doesn't. Pairing
  doesn't need it (the code holds the address). Sync over a hotspot is tried on a real iPhone
  in step 3; if Bonjour fails there, the app tries the computer's last address.

### Autofill (step F)

The most different step. Android's service is asked by an app and must work out who asks; on
iOS the system does that, and shows the logins above the keyboard.

- **An [AutoFill credential provider][autofill] extension**: a program of its own next to the
  app. It fills passwords and, from iOS 18, one-time codes.
- **iOS matches, the app lists.** The app gives iOS the list of logins: address, user name and
  entry id, no password ([`ASCredentialIdentityStore`][identity-store]). When the user opens the
  full list, the extension gets [the domains asked for][credential-list], as a hint that may be
  empty, and matches with the core's rules (`sshkm_core::browser::Origin`). We found no way for
  it to learn which app asks, so Android's allowlist of browsers, app certificates and "let this
  app have it?" have no counterpart.
- **Memory.** Apple doesn't publish the extension's limit; other password managers measured
  [about 120 MB][keepassium]. The master password's 128 MiB doesn't fit, and lowering it would
  weaken the vault everywhere. So **the extension opens the vault with Face ID only** (32 MiB
  for the file). Without Face ID it says to turn it on in the app.
- **Sharing the vault**: an [app group][app-groups] for the files, which is a [Keychain
  group][keychain-groups] for the slot's key as well. The vault's folder moves into the group in
  this step. It is registered in the user's Apple account; the user said yes to that.
- The extension only reads. It takes no lock on a file: iOS ends a program that holds one in
  a shared folder while stopped ([`0xdead10cc`][sigkill]).
- Saving a new login from another app needs [iOS 26.2][save-password], passkeys are not in the
  vault: neither is in this step.

### Environments and servers (step G)

The same calls, read only. Only the screens are new.

### The terminal (steps D and H)

**The same**: `crates/sshkm-ssh`, server keys, saved passwords and codes, what is never run.

**Different**:

- **The background.** No [background mode][background-modes] fits a shell, and Apple refuses
  one used for something else (2.5.4). iOS stops the app soon after it leaves the screen, and a
  stopped app [loses its connections][tn2277]. Android's foreground service has no counterpart.
  So: the app asks for [the time iOS gives][background-task] (Apple doesn't say how long;
  Termius [measured][termius] 20–30 s), and on return opens the session again. Its hint names
  `tmux`, which keeps the work on the server. Tricks other apps use (location in the
  background) are out.
- **The key** is a P-256 key in the [Secure Enclave][enclave], made there and used only after
  Face ID or the passcode (`userPresence`), as on Android. Its signatures have the form the
  core already takes from Keystore. In the Simulator only a key without that question works.
- **The view**: [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm) (MIT, maintained,
  UIKit). Termux's is Android's, Blink's is GPL-3.0 only. It is a dependency, not an SDK that
  talks to anyone; it is pinned to a version and read before it is taken.

### A new computer from the phone (step I)

The same (`PhoneDevice.give`): the computer shows a code, the iPhone scans it, Face ID or the
master password confirms. A vault made on the iPhone (decision 5) gets to a computer this way.

### The phone's key on servers, lost devices, starting over (step J)

The same in the core: the key in the device record, "Device lost", questions about losses,
"Start over". Different: starting over also deletes the Keychain items, the Secure Enclave
key and the list given to AutoFill. Computers call it "phone" already.

### Release (step K)

- **No update check of our own**: TestFlight and the App Store update the app.
- **Signing** needs the user's Apple account: app id, app group, a distribution certificate.
  The first builds are archived and uploaded by the user from Xcode. A workflow comes later,
  with an App Store Connect key in an environment of its own, as `android-signing` is.
- **The team id** stays in `mobile/ios/Config/Local.xcconfig`, which git ignores.
- **Encryption**: the app's own algorithms are standard ones. The US side is covered by the
  source [being public][ear]; Apple asks for papers [only for France][export]. Without France,
  `ITSAppUsesNonExemptEncryption` is `NO`.
- **Privacy**: "Data Not Collected". A privacy manifest for the app and one for the extension,
  with [the reasons][reasons] for the file dates, the uptime clock and the settings they use.
  The store wants a privacy policy: [PRIVACY.md](../PRIVACY.md) gets an iPhone part.
- **The licences** of everything in the app are shown on a screen of it, made from
  `Cargo.lock` and the Swift packages.
- **The SDK**: from April 2027 uploads [need Xcode 27][requirements].

## Licence

The app is AGPL-3.0-only. The FSF [holds][fsf] that the App Store's terms add restrictions the
GPL forbids. Apple's [standard licence][eula] now lets open-source parts follow their own
terms, which narrows the conflict but doesn't clearly end it.

It binds people who distribute others' AGPL code. The holder of all of the copyright may
offer the app under other terms as well, and the repository has one author so far.
`CONTRIBUTING.md` already asks outside contributors for an agreement that names app stores.

An additional permission (AGPL §7) would let anyone distribute the app through an app store, so
that a fork may too. [Gomuks][gomuks] (AGPL-3.0) and [Nextcloud][nextcloud] have such an
exception. It is put off (decision 6). This is a reading of public texts, not a lawyer's
advice.

Code of others in the app must allow a store by itself, with an exception or without. Checked
for the iPhone build on 2026-12-25: every crate of others is under MIT, Apache-2.0, BSD, ISC,
Unicode-3.0 or similar, which need their notices shown, or under MPL-2.0 (`uniffi`,
`option-ext`), which needs a pointer to its source. None is GPL, LGPL or AGPL, and CI refuses
one (`deny.toml`). Swift packages come with step 6 and are checked by hand.

## Steps

Each is one pull request or a few. A step ticks itself here with its link.

| Step                                                          | Needs                                  | Pull requests                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------------------------------- | -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ✔ 1. The core on iOS and the app's shell                      | —                                      | [#149](https://github.com/nuriddin2468/ssh-key-manager/pull/149), [#150](https://github.com/nuriddin2468/ssh-key-manager/pull/150)                                                                                                                                                                                                                                                                                                                        |
| ✔ 2. The vault                                                | 1, decision 5                          | 3: ✔ logins ([#153](https://github.com/nuriddin2468/ssh-key-manager/pull/153)); ✔ Face ID and locking ([#154](https://github.com/nuriddin2468/ssh-key-manager/pull/154)); ✔ a vault of its own ([#155](https://github.com/nuriddin2468/ssh-key-manager/pull/155))                                                                                                                                                                                         |
| ✔ 3. One of my devices: pairing, sync, auto-sync              | 2                                      | 5: ✔ pairing ([#156](https://github.com/nuriddin2468/ssh-key-manager/pull/156)); ✔ replacing a vault ([#157](https://github.com/nuriddin2468/ssh-key-manager/pull/157)); ✔ sync ([#158](https://github.com/nuriddin2468/ssh-key-manager/pull/158)); ✔ its reviews and the question about a lost device ([#159](https://github.com/nuriddin2468/ssh-key-manager/pull/159)); ✔ auto-sync ([#161](https://github.com/nuriddin2468/ssh-key-manager/pull/161)) |
| 4. AutoFill                                                   | 2, an app group (the user's yes)       | 2: ✔ the extension ([#163](https://github.com/nuriddin2468/ssh-key-manager/pull/163)); one-time codes and settings                                                                                                                                                                                                                                                                                                                                        |
| 5. Environments and servers                                   | 3                                      | 1                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 6. The terminal                                               | 3                                      | 2: the Secure Enclave key; sessions                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 7. A new computer from the phone, lost devices, starting over | 3                                      | 2                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 8. Release                                                    | those of decision 1, decisions 3, 4, 7 | 2: licences, privacy and signing; the store                                                                                                                                                                                                                                                                                                                                                                                                               |

### 1. The core on iOS and the app's shell

Built in this step (`mobile/ios`, see [its README](../mobile/ios/README.md)):

- `sshkm-mobile` for `aarch64-apple-ios` and `aarch64-apple-ios-sim`, as an XCFramework with
  Swift bindings, from one script. The core needed one change: the memory key derivation may
  take at once is a phone's on iOS too. Its tests pass on iOS's own system library.
- A SwiftUI app that gets a made-up vault (debug builds only), sets the master password,
  lists the logins, locks, and opens again.
- The rules every later screen stands on: the private folder, the cover, locking in the
  background, no keyboards of other apps, the design tokens, three languages.
- A workflow of its own (`ci-ios.yml`); `ci.yml` doesn't wait for a Mac.

### 2. The vault

**Logins** are built: the list with its filters and search, an entry with its one-time code,
adding, changing, the recycle bin and the generator. They do what Android's screens do. What
is the iPhone's own:

- **What is being typed outlives a lock.** The vault locks whenever the app leaves the screen,
  so fetching a code from another app would cost the user a half-filled entry. It stays in the
  app's memory, new password included, and shows again only once the vault is open. iOS ending
  the app drops it. The place in the app, a search too, is kept the same way.
- **A shown password hides** after 30 seconds, with its screen, and with a lock.
- **The cover is a window of its own**, over sheets and questions as well.
- **A recorded or mirrored screen** hides passwords, one-time codes and the fields they are
  typed in. Copying still works. Tried with UIKit's own flag set by hand: the Simulator can't
  tell of a recording.
- **The clipboard** empties itself 30 seconds after a secret was copied, and never goes to the
  user's other Apple devices.

**Face ID and locking** are built. The rules are Android's: the offer comes after the master
password opened the vault; the master password comes first after a restart and once a week; the
vault locks after 30 seconds to 15 minutes without use, one minute at first. What is the
iPhone's own:

- **Leaving the app locks at once**, whatever time is chosen. So coming back asks for Face ID by
  itself. It doesn't after the user locked the vault or it locked itself: a glance at an iPhone
  on the desk would open it again and again.
- **The passcode is no way in.** iOS would offer it after a face it doesn't know; the button
  there leads to the master password instead.
- **A new face or finger turns it off**, and the lock screen says so. The next master password
  offers it again and removes the slot nothing opens any more.
- **A restart** is told by two clocks, the user's and the one since the start: iOS gives an app
  no count of restarts. A clock moved by more than five minutes looks like one, which only asks
  for the master password once more.
- **A password typed and left on the lock screen** goes after the same time.

The first build on a real iPhone has to show what the Simulator can't: that the Keychain takes
the answer Face ID has just given and doesn't ask twice; that the key is gone after another
face is set up and after the passcode is removed; iOS's own question before the first use, and
a "no" to it; the lockout after too many tries; Touch ID.

**A vault of its own** is built, by the core's own `Vault::create`, as on a computer. The
first screen says when not to make one: two vaults can't be merged. The next says that
nobody opens the vault once both the master password and the recovery key are lost. Getting a
vault from a computer is that screen's main way since step 3.

- **The recovery key** is shown once the vault is made, until the user says they saved it. The
  note that they haven't (`UnsavedKey`) moved from the desktop app into the core, and both use
  it: it holds ids, nothing of the key.
- **The key can be put off**, unlike on a computer: leaving the app locks the vault anyway, and
  a user in a hurry would only say "saved" to get on. A card over the list then stays until it
  is saved, and shows the key again.
- **Time to write it down.** While the key is on the screen, the iPhone doesn't go dark by
  itself, and the vault locks after five minutes without a touch if a shorter time is chosen.
- **The recovery key opens the vault** from the lock screen and sets a new master password, as
  on Android, also where the master password's file is gone.
- **iOS's own passwords stay out.** With the recovery key's field over two password fields, iOS
  took the form for a new account and offered to make the master password and keep it in
  Apple's Passwords. Fields for secrets now tell it they are for one-time codes, which stops
  that. Whether it holds on a real iPhone with iCloud Keychain on, the first build there has to
  show.

### 3. One of my devices

**Pairing** is built: an iPhone without a vault gets one from a computer, by the core's own
`PhoneDevice.pair`, as on Android. "Get it from my computer" is the first screen's main button,
making a vault the second. The user scans the computer's code, compares six digits on both
screens, confirms on the computer, sees what came and sets a master password for this iPhone.
What is the iPhone's own:

- **No Bonjour.** The code holds the computer's addresses, so pairing finds and announces
  nothing.
- **iOS's question about the local network** comes with the first connection. A computer that
  doesn't answer is tried again for as long as something of iOS covers the app, and eight
  seconds more. Then the app says what to check, that permission first, with a button to its
  page in Settings.
- **The camera** may be refused, which iOS asks once: the screen then leads to Settings.
- **The device key** is made at the first pairing. Its Keychain item is named by its public
  half, which the app's folder remembers. A key that can't be read is an error, never replaced
  in silence: with a new one the iPhone would be another device to the computers. A new folder
  removes the key of an earlier install.
- **What came is shown first**: from which computer, and how many logins and server passwords.
  "This isn't my vault" throws it away.
- **The iPhone's name** on the computers is "iPhone": iOS tells an app no more without an
  entitlement. The user changes it in the list of devices.

**Replacing the iPhone's vault** with a computer's is built, in Settings. Before the camera and
any connection, a screen says that two vaults can't be merged and that this one will be
deleted, and lists what only this iPhone has (the core's `start_over_ahead`). Face ID or the
master password confirms. Then it is pairing as above. How the old vault stays safe
(`AppModel`):

- **The old vault isn't moved aside; the new one waits beside it**, in a folder and with a device
  key of its own. So the old one, `unlock.json`, Face ID and the note about an unsaved recovery
  key are never touched, and there is nothing to put back after a cancel, a refusal, a lost
  connection or "This isn't my vault". The computer's side of the conversation can't tell that
  there is another vault here.
- **The folders swap names in one step** (`renamex_np`) once the new vault has its master
  password and has opened with it. Then the old one goes, with its device key and Face ID's.
- **Every start deletes the folder beside the vault**, without asking what it is: before the
  swap it holds a vault that never got here, after it the one that was replaced. So an app that
  ended halfway starts with the old vault, and one that ended after the swap with the new one.
- **To the computers it is a new device**, as after "Start over" on Android. The replaced vault's
  device key is gone, but its public half is remembered beside the new one (`replaced`). Once
  the iPhone is among the devices of the new vault, it takes the old one off that list
  (`PhoneDevice::retire`), and the next sync tells the computers.
- **A vault that has synced**: the screen before it lists only what no other device has as it is
  here, marks what differs elsewhere, and says with which devices it last synced, and when.

**Sync** is built, on a screen of its own, "My devices" in the menu of the list: the user's
devices, which of them are here, when each last synced, and what a sync changed on both sides.
The core does all of it (`PhoneDevice.sync`, `listen`), by the rules of
[phone-sync.md](phone-sync.md). What is the iPhone's own:

- **Bonjour** (`Bonjour`) finds and announces only while that screen is on. The port and the
  names are looked at every five seconds: the names change every ten minutes, and the iPhone
  may have moved to another network. After a failed connection it looks anew, as the system may
  still know where a computer was.
- **When nothing is found** the screen says why it may be so: no Wi-Fi, no permission, or, after
  eight seconds, what to check on the computer, macOS's own local-network permission included.
- **Leaving the screen** lets a running sync go on. **Leaving the app** ends it, as the vault
  locks then; the screen says so when the user is back. A running sync keeps the vault from
  locking itself and the iPhone's screen from going dark.
- **The reviews** take the place of the list of devices while the core waits for an answer
  (`SyncQuestion`): what both devices changed, what runs a program or opens access, and what the
  other device deleted beyond the limit. A conflict's values are read only when the user asks to
  see them, and not while the screen is recorded.
- **Nothing is decided for the user.** What is left unchosen waits, as it is on both devices, and
  the result says first how many changes wait. Something risky is turned down, and not asked about
  again until it changes, only by a "Don't add" of its own: untouched it waits, as on the desktop,
  and "Not now" to the core's last question about it also only puts it off. Leaving the app, a
  lock and "Cancel" end the sync, whatever was chosen until then. Closing the screen, or three
  minutes without an answer, puts the rest off and lets the sync finish. A sync that another device
  started asks nothing here: its own user decides.
- **A device that another one says is lost** (`lossQuestions`): the sync ends, a card on the screen
  asks, and this iPhone syncs with neither until the user answers: the one is lost, the other is,
  or neither. Marking one lost needs Face ID or the master password. If it is the device that
  asked, the app lists what is left to do.
- **An entry's form that was open during a sync** doesn't write over it. The core refuses to save
  over an entry that isn't as the form showed it (`update_seen_login`). The form then takes over
  what only the sync changed, and where both changed the same field, or the entry went to the
  recycle bin, asks: save mine, take the other, or go on editing. For the password and the 2FA
  secret the core gives a mark that changes with them (`password_mark`, `otp_mark`), never the
  value.
- **What is read letter by letter** (a password, a user name, a host's directive) breaks without a
  hyphen (`asWritten()`): in Russian iOS puts one into Latin words too, and it would look like a
  part of the password.
- **Another recovery key**: a sync may bring one, which opens this iPhone's vault once the master
  password was typed here. Until then the old one works, and the app says that a newer one waits.
  One made here that isn't saved yet goes to no other device: the sync goes on without it, and
  the list of logins still asks the user to save it.
- **Names of others are plain text** (`Text(plain:)`). SwiftUI reads Markdown in a localized text,
  what is put into it included, so a computer could have put a link on the screen by its name.

**Auto-sync** is built: a switch on "My devices", off until the user turns it on. It goes by
[auto-sync.md](auto-sync.md#5-the-phone), as Android's does, and the core says which device is
due (`PhoneDevice.auto_next`). What is the iPhone's own (`AutoSync`):

- **When**: the vault opens, or nothing more has changed here for 15 seconds after a change. The
  iPhone then looks for half a minute, and longer for a device that is due within two. Leaving
  the app locks the vault, so there is no coming back to an open one. Nothing runs in the
  background, and iOS asks for no other permission than a sync by hand needs.
- **A computer is dialled a second after its last address came.** Bonjour gives them one by one,
  and the first may be of no use from here. Dialled with only that one, a computer counted as out
  of reach, and the next try came a minute later.
- **It asks nothing.** Conflicts, risky things and deletions beyond the limit wait for a sync the
  user starts. A notice at the bottom of the screen says so, once for each device until the vault
  locks, with a button to "My devices", where the device's row says how much waits. A question
  about a lost device is told of the same way, and until it is answered nothing goes to or comes
  from either of its two devices.
- **The computers' own auto-syncs** reach the iPhone only while "My devices" is on, as any sync
  they start. The app takes one (`takesAuto`) unless something of the user's is on that screen.
- **What the user does comes first**: no auto-sync starts over a sync on the screen or its
  result. A sync by hand waits for one that is running, for two minutes at most, then stops it.
  Reading a computer's code and replacing the vault stop it at once.
- **A lock or leaving the app** ends it. It doesn't count as use, so the vault locks on time.
- **The time asleep counts** (`now` in `device/auto.rs`, for Android too). Rust's `Instant` stands
  still while a phone sleeps: a computer last seen before an hour in a pocket would count as
  seen a moment ago, and opening the app would sync with none.
- There is no "Undo" yet, as the iPhone has no screen for the sync history. The core keeps what
  it needs for one, as after a sync by hand.

All four were tried in the Simulator with a made-up computer that ran the desktop's side of the
core, over the Mac's own network and its Bonjour. A real iPhone has to show what the Simulator
can't: reading a code with the camera, both of iOS's questions and a "no" to each, that the retry
outlasts the one about the local network, and Bonjour over the iPhone's own hotspot.

### 4. AutoFill

**Passwords** are built: an extension of its own (`mobile/ios/AutoFill`) that iOS opens over the
app or page that asks. The logins that belong there come first, then all of them, with a search.
A login picked above the keyboard needs no list: a look at the iPhone, and it is filled.

- **What the two share** is the app group: the folder with the vault, and Face ID's key in the
  Keychain, whose group has the same name. So one identifier does, without "Keychain Sharing".
  This iPhone's device key stays the app's alone, as all that is saved without naming the group
  (a test looks where it lands): the extension can't act as the iPhone towards the user's
  computers.
- **The extension writes nothing** and takes no lock; the core has none on the vault's files
  either. The core puts a new file in the place of the old one, so a reader gets one of the two
  whole. The vault is two files (the database and its key slots), which may be of two moments:
  opening fails then, and the extension reads both again. Tests read beside a writer, and beside
  a vault that is being replaced.
- **It drops the vault** before iOS gets the login, and with every other end: cancelled, refused,
  the app under it left, a minute without a touch. The model watches that minute from the moment
  the vault is open, whatever the sheet shows. Each fill asks for Face ID anew.
- **Whose login fits** is said by the core alone (`autofill/services.rs`), with the rules of the
  browser extension and Android. iOS names pages by their address and an app by the domains it is
  linked with. For a login saved elsewhere the sheet asks, in Android's words, and an `https`
  login chosen there never goes to an `http` page. If iOS names no site, nothing is suggested, and
  picking a login from the whole list is the user's choice: there is no name to ask about. Each
  row says which site its login is saved for.
- **A site that can't be read is no missing one.** A page chooses its address, and Safari passes
  `about:blank` and `blob:…` on as they are. If iOS names something and none of it can be read,
  the sheet asks for every login, also for one that might fit ("The app can't tell which website
  this is"). What iOS names reaches the core always, of an unknown kind too. Hosts with a broken
  `xn--` name, which the core can't read either, Safari doesn't open.
- **iOS's own list** (`FillList`) has address, user name and entry id, one row for a login. iOS
  goes by names alone, and the app can only choose what is on the list
  (`Origin::may_go_by_name`). Tried in Safari:
  - **The site.** A login for `login.example.com` comes up on `other.example.com` too, with the
    host it is saved for beside it. That is the site of the browser extension and Android, no
    wider. Names under a shared one are wider: iOS offers Alice's login for `alice.github.io` on
    `bob.github.io`. So these aren't on the list, and are filled from the sheet.
  - **The scheme: a gap.** An `https` login comes up on an `http` page of its site. The extension
    hears the login's address, not the page's, so it can't tell before it fills. Only giving iOS
    no list would prevent it.
  - **The port: a gap** of the same kind. A login saved with a port of its own isn't on the list;
    one saved without comes up on the site's other ports.
- **That list follows the vault**: it is given anew when the vault opens and after each change and
  sync. It is emptied before another vault takes the place, and where a start finds none.
- **While AutoFill is off, iOS takes nothing**, not even an empty list. In the Simulator it keeps
  the one it had until AutoFill is on again, though Apple's page says it goes. The app remembers a
  list that is of a vault that is gone, and empties it when the user comes to the app with
  AutoFill on.
- **Where Face ID can't open the vault** the sheet says why, and what to do: it is off, not set
  up, not allowed, changed, or the master password comes first (after a restart, once a week).
- **Memory**: a vault with 5000 logins takes 64 MB at its peak in the extension, 32 of them for
  the key derivation. By the core's own numbers 20 000 logins, or 12 MB of notes, would come to
  the limit of about 120 MB. That limit is what others measured, and the 64 MB are the
  Simulator's: a real iPhone has to confirm both. A vault that surely doesn't fit isn't opened,
  and the sheet says to open the app instead (`opening_memory`), as iOS would end the extension
  without a word.

Tried in the Simulator with a made-up vault, in Safari. It can't show iOS's offers inside other
apps for an app without a signing team, that Face ID guards the key, file protection, or the
memory limit: those wait for a real iPhone.

| Identifier    | Name                             | Capabilities                             |
| ------------- | -------------------------------- | ---------------------------------------- |
| The app       | `dev.sshkeymanager.ios`          | App Groups, AutoFill Credential Provider |
| The extension | `dev.sshkeymanager.ios.autofill` | App Groups, AutoFill Credential Provider |
| The app group | `group.dev.sshkeymanager.ios`    | —                                        |

### What later steps must keep in mind

- **A new text with a name or a title in it** goes on the screen by `Text(plain:)`, never as the
  localized text itself.
- **A recovery key that isn't saved** goes to no other device: it would replace one the user
  has written down. The core sees to it since step 3, in a sync and in giving the vault to a
  computer (`RecoveryKeyUnsaved`). Step 7 has to say so on its screen.
- **After a loss** the core keeps what is left to do about the lost device (its keys on servers,
  the passwords, a new recovery key). Until step 7 the app only names it once. Marking a device
  lost on the iPhone itself comes in step 7 too; a computer can mark the iPhone from the first
  version on.
- **A computer removed from the user's devices can't add itself or the iPhone back**: the core
  takes that only from a device that is still one of them. Where the iPhone is the last one, that
  computer has to start over and get the iPhone's vault, which comes in step 7.
- **Auto-sync** may ask nothing by itself: what needs an answer waits for a sync the user starts.
  A change to what syncs that isn't made through `VaultSession.change` has to tell `AutoSync` of
  itself (`changed`), as a new name of the iPhone does.
- **The AutoFill extension reads the vault's folder at any moment**: what is written there goes
  in one step, as the core and `UnlockFile` do it. A change to the vault that isn't made through
  `VaultSession` has to give iOS its list anew (`FillList`), and starting over (step 7) empties it.
- A real iPhone is needed for Face ID, file protection, the local-network permission, the
  hotspot, the extension's memory and the Secure Enclave. The first such build needs the
  user's yes and their signing team.

## How each step is built

As [mobile.md](mobile.md#how-each-step-is-built) says, the design skills included. The checks
for iOS are in [mobile/ios/README.md](../mobile/ios/README.md#checks). No changelog note until
people can get the app.

[tn3179]: https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy
[multicast]: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.multicast
[dnssd]: https://developer.apple.com/documentation/dnssd
[netservice]: https://developer.apple.com/documentation/foundation/netservice
[hotspot]: https://developer.apple.com/forums/thread/773086
[keychain-faceid]: https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id
[keychain-classes]: https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web
[keychain-groups]: https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps
[file-protection]: https://developer.apple.com/documentation/uikit/encrypting-your-app-s-files
[backup]: https://developer.apple.com/documentation/foundation/optimizing-your-app-s-data-for-icloud-backup
[backup-key]: https://developer.apple.com/documentation/foundation/urlresourcevalues/isexcludedfrombackup
[capture]: https://developer.apple.com/documentation/uikit/uitraitcollection/scenecapturestate
[pasteboard]: https://developer.apple.com/documentation/uikit/uipasteboard/optionskey
[autofill]: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider
[identity-store]: https://developer.apple.com/documentation/authenticationservices/ascredentialidentitystore
[credential-list]: https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/preparecredentiallist(for:)
[save-password]: https://developer.apple.com/documentation/authenticationservices/assavepasswordrequest
[keepassium]: https://support.keepassium.com/kb/autofill-memory/
[app-groups]: https://developer.apple.com/documentation/xcode/configuring-app-groups
[sigkill]: https://developer.apple.com/documentation/xcode/sigkill
[background-modes]: https://developer.apple.com/documentation/xcode/configuring-background-execution-modes
[background-task]: https://developer.apple.com/documentation/uikit/uiapplication/beginbackgroundtask(expirationhandler:)
[tn2277]: https://developer.apple.com/library/archive/technotes/tn2277/_index.html
[termius]: https://docs.termius.com/help-center/faq/how-can-i-keep-termius-sessions-alive-in-the-background-on-ios-ipados
[enclave]: https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave
[testflight]: https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview
[guidelines]: https://developer.apple.com/app-store/review/guidelines/
[export]: https://developer.apple.com/help/app-store-connect/reference/app-information/export-compliance-documentation-for-encryption
[ear]: https://www.ecfr.gov/current/title-15/section-742.15
[reasons]: https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api
[requirements]: https://developer.apple.com/news/upcoming-requirements/
[statcounter]: https://gs.statcounter.com/ios-version-market-share/all/
[fsf]: https://www.fsf.org/blogs/licensing/more-about-the-app-store-gpl-enforcement
[eula]: https://www.apple.com/legal/internet-services/itunes/dev/stdeula/
[gomuks]: https://github.com/gomuks/gomuks/blob/main/LICENSE.iOS
[nextcloud]: https://github.com/nextcloud/ios/blob/master/COPYING.iOS
