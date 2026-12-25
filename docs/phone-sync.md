# The phone as one of my devices: pairing and sync

Step E of [mobile.md](mobile.md). The phone becomes one of the user's devices by scanning a
QR code a computer shows, gets the vault the way a new computer does, and then syncs with the
user's computers over Wi‑Fi with the protocol computers speak since 0.11.0.

Status: approved on 2026-11-20, with the code compare kept after the QR, "Add a phone"
hidden on computers until the Android app was published (step K, which opened it), `kind: "phone"` in device
records now, and five additions written in below: what the phone shows against a QR of an
attacker's (the computer's name at the code, a received vault described with a way out), a
plain message when the QR's port is closed, the computer's window kept out of screen
captures while the QR shows, a strict parser, and one conversation only on the invite port.

## What changes, in one paragraph

Pairing gets one new way to open a session: a QR code on the computer tells the phone where
the computer listens, which device key it has, and a one-time secret that both mix into the
handshake. Everything after the handshake is today's "add a device" conversation, unchanged:
the six-digit code compared on both screens, the computer's user confirming with Touch ID or
the master password, the vault and its secret going over, the phone setting its own master
password. Sync adds nothing to the protocol: the phone is one more own device, speaking what
0.11.0 speaks (Noise `XXpsk0` with the own-device key, `_sshkm-own._tcp` with `v=2`, rotating
presence names, the same `Hello`, manifests, vault copy, decisions, `Applied`).

## Pairing with a QR code

### What the computer shows

"Add a phone" in My devices (vault unlocked) opens a dialog with a QR code. Behind it the
computer listens on a new TCP port, on its IPv4 addresses, only while the dialog is open. The
code is a short text:

```
sshkm:add?v=1&k=<device key>&t=<token>&p=<port>&a=<ip>,<ip>
```

| Field | What it is                                                                                                                                                                                                                                                                                                 |
| ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `v`   | Format version, `1`. A phone that doesn't know the version says the app needs updating.                                                                                                                                                                                                                    |
| `k`   | The computer's device key (its Noise static key), 32 bytes, base64url.                                                                                                                                                                                                                                     |
| `t`   | A one-time token, 16 random bytes (128 bits), base64url, made when the dialog opens.                                                                                                                                                                                                                       |
| `p`   | The port.                                                                                                                                                                                                                                                                                                  |
| `a`   | Up to four of the computer's IPv4 addresses on real local networks: private and link-local ones, and public ones of a network with a broadcast address; never a tunnel's (point-to-point, a /32, CGNAT `100.64/10` as Tailscale uses) nor a network's own or broadcast address. The default route's first. |

Around 150 characters: a version 7–8 code at error correction M, easy to scan from a screen.
No name in it: the phone learns the computer's name from its `Hello`, after the handshake.

**The parser is strict** (`p2p::invite`, in the core, so the phone's checks are the
computer's): the scheme and path exactly `sshkm:add?`; exactly the fields `v`, `k`, `t`,
`p`, `a`, each once, nothing else; `v` is `1` (another version: "update the app"); `k` and
`t` unpadded base64url of exactly 32 and 16 bytes; `p` a decimal port from 1 to 65535; `a`
one to four distinct dotted-decimal IPv4 addresses, never loopback, unspecified, multicast
or broadcast; no host names, no IPv6, no percent-escapes. Anything else is refused as a
whole. The phone then connects only to the code's addresses on its own local network
(`Invite::reachable`, the same rule as the computer's), and refuses the code only if none
is: a computer with a VPN may still list an address the phone can't reach, and the phone
just never tries it.

**How long it lives.** While the dialog is open, at most 10 minutes (as "visible" today), and
for one session only: the first handshake that completes ends the listening and consumes the
token. A conversation that fails after that (codes differ, a cancel) needs a new code: "Show a
new code" makes a new token and port. Closing the dialog closes the port.

**One conversation on that port.** The invite port serves exactly one thing: the invite
handshake, with the computer as the initiator, then the add-device conversation
(`Purpose::AddDevice`) from the computer's side. No pairing as contacts, no item, no sync,
no other prologue; a connection that comes while another conversation is going on, or from
outside the local network, is closed before the handshake and doesn't use the token.

**Out of screen captures.** While the dialog shows the code, the computer's window is kept
out of screen captures and screen sharing (Tauri's `set_content_protected(true)`: macOS's
`NSWindowSharingNone`, Windows' `WDA_EXCLUDEFROMCAPTURE`), and is put back when the dialog
closes, whatever closed it. Linux has no such window property: on Wayland a capture or a
share goes through the desktop's portal, which asks the user first; on X11 any program can
read the screen. So on Linux the dialog also says not to show the code in a screen share.

### The session

1. The phone opens a TCP connection to `a:p` (only to addresses on its own local network, the
   same rule as the computer's; one in the phone's own subnet first). If every address
   refuses or closes it, the phone says plainly that this code was used or closed, to show a
   new one on the computer, and that if they didn't use it, someone else may have.
2. **The computer is the Noise initiator** over that connection, though the phone connected.
   The roles in the conversation are Noise's, not TCP's: the side with the vault starts with
   `Hello { own: { intent: AddDevice } }`, as when one computer adds another today. So the
   conversation needs no new intent and no role swap.
3. The handshake is `Noise_XXpsk0_25519_ChaChaPoly_SHA256` (as between own devices) with its
   own prologue `sshkm-invite/1` and the PSK `HKDF-SHA256(salt "sshkm invite", ikm token,
   info "v1")`. With the PSK mixed in from the first message, only someone holding the QR
   completes it; anyone else who finds the port fails it before the computer sends its device
   key, and the token stays unused.
4. The phone checks that the computer's static key is `k` from the QR, and hangs up
   otherwise.
5. From here it is the existing conversation (`conversation::own`):
   - **the six digits** (`Session::pairing_code`, the commit/reveal exchange) show on both
     screens, the phone's under the computer's name from its `Hello` ("MacBook Pro shows
     this code"), so a code from someone else's computer reads as such; the phone's user
     taps "Codes match", the computer's user clicks it too;
   - the computer's user confirms with **Touch ID / Windows Hello or the master password**
     (and the system dialog naming the code), as today;
   - a phone **without a vault** gets the file and its secret (`check_moved` on the phone,
     then `PhoneVault::receive`, the secret never crossing into Kotlin); the computer had
     recorded both as the user's devices before sending, as today, the phone with
     `kind: "phone"`;
   - before its master password, the phone **says what came**: the computer it came from and
     how many logins and servers the vault holds, with "Set a master password" and "This
     isn't my vault", which deletes what came (it was only ever in memory) and goes back to
     the first screen; then step C's "set this phone's master password";
   - a phone **with a different vault** fails with `OtherVault` before any code shows (the
     proof in `Hello` doesn't verify), as computers do: two vaults are never merged;
   - a phone **with the same vault** that the computer doesn't list (it was set up from
     another computer, or its record was lost) is added after the code, the computer's
     confirmation and a confirmation on the phone (`allow_added`); one the user **removed**
     is turned away (`Device::removed`).

### What a QR code can and can't do

| Who has the QR                                                                                      | What they can do                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Someone who photographs it (over a shoulder, in a screen share) while it lives, on the same network | Connect first and complete the handshake. They reach the six digits, which the user's phone doesn't show (it can't connect any more: the token is used, the port closed, and it says so). The computer's user sees a code their phone doesn't show and says no; even a careless yes still needs Touch ID or the master password, in a system dialog that names the code. Nothing is sent before that. This is no more than anyone on the network could reach by connecting to a computer that is visible today. |
| Someone with the photo, elsewhere                                                                   | Nothing: the addresses are on the user's local network.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Someone replaying it later                                                                          | Nothing: the port is closed and the token was used or has expired.                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| An attacker who makes a QR of their own and gets the user to scan it                                | The phone talks to the attacker's computer: at the code it shows that computer's name, and a vault that comes is described (from which computer, how many logins and servers) with "This isn't my vault" before anything is kept. A phone with the user's vault refuses another one (`OtherVault`). Addresses outside the local network are never connected to. See below for a phone that takes the attacker's vault all the same.                                                                             |

**A phone that took an attacker's vault.** The vault itself holds nothing of the user's.
What it can still do is through what the attacker's computer syncs to the phone afterwards,
as one of "its" devices: host blocks and `known_hosts` lines. A planted host block can only
point an alias somewhere: the phone's SSH client (step D) never runs ProxyCommand,
LocalCommand, KnownHostsCommand or `Match exec`, and forwards no agent. A planted **host key
for a real server name** is the real risk: the phone would then trust a server the attacker
runs under that name (say `github.com` on a network the attacker controls), and what the user
types into that session, a password above all, goes to the attacker. A key signature made
for that session can't be replayed to the real server. It is bounded because the vault is
the attacker's: none of the user's own computers syncs with that phone (it doesn't have
their vault: `OtherVault`, `NotOwn`), so nothing of the user's reaches it and nothing it holds
reaches the user's computers; the user sees none of their logins on it; and resetting the
phone's data, or the planned "remove the vault from this phone", ends it.

**Why the code compare stays.** The PSK and the pinned key authenticate the computer to the
phone and keep strangers out of the handshake, so for a QR nobody else saw, the six digits
add nothing. They are what stops the photographed-QR race above, for one tap on each screen.
Dropping them is possible (the QR would then be the whole authentication) but not
recommended: a vault and its secret go to whoever connects first.

### Compatibility of pairing

The QR exists only on computers with this change, so a phone never meets a 0.11.0 computer
here. The invite session has its own prologue and PSK: a connection to the wrong kind of port
fails the handshake and nothing else happens. The conversation after it is today's, so
nothing new goes on the wire.

## Sync

### The phone as a sync peer

The phone implements the conversation's `Side` (step A) in `crates/sshkm-mobile`:

- `Device`: its name, its device key, the vault's own-device proof and records, `removed`,
  `entry_sync` (`On { version: 1 }`; the phone's vault is never in a cloud folder),
  `take_vault` → `PhoneVault::receive`.
- `SyncStore`, honouring each duty its docs list:
  - host blocks and server keys in the phone's host store (step H's `HostStore`: `read`, then
    `replace`, both files switched at once), each written only if it is as the sync read it
    (the revisions it read); a kept backup (`keep_backup`) before deletions; no
    `drop_trusted_elsewhere` (the phone has no other file `ssh` reads);
  - the vault through `PhoneVault`: `refresh` before planning, the other side's copy kept
    open until the sync ends, a kept backup before deletions or moves to the bin, nothing
    kept of an apply that fails halfway (`snapshot`/`restore`), save after a backup;
  - snapshots per peer, the deletions made without asking and the devices learned of, in
    `noBackupFilesDir/sync/` (the desktop's `nearby/store.rs` moves into the core so both
    use one implementation).
- `User`: the phone's screens. The code compare, the review (conflicts with "keep this
  phone's / take the computer's" and the field names, "show values" one field at a time for
  a field both changed, by the field's own id (an environment's `URL` is `s:env.URL`, not
  the login field), never a 2FA secret, and a value that can't be shown says so; risky host directives and variables; deletions
  past the limit), and the confirmations a computer asks in a system dialog. On the phone
  there is no page a script could answer for the user, so these are the app's own dialogs.

When the phone connects, its user decides; when a computer connects to the phone, the
computer's user decides and the phone puts off its own risky changes and mass deletions, as
a computer does.

### Finding each other

- **NsdManager**, not the core's mDNS. It is Android's own DNS-SD client: the system's mDNS
  daemon does the multicast (no raw multicast socket in the app), it is the API local
  network protection is designed around, it works the same across vendors, and it stops
  when the app stops asking. On Android 10–13 (before the T extension 7 update, which
  manages multicast for apps in the foreground) the app holds Wi‑Fi's multicast lock while
  the Devices screen is open. The app browses `_sshkm-own._tcp` (with `FLAG_NO_PICKER` on
  Android 17, so no system picker shows) and hands each service's name, addresses and port
  to the core, which recognises the user's devices by their presence names
  (`OwnKey::recognize`, the same code computers use) and drops everything else.
- **Reachable only while the Devices screen is open** and the vault is unlocked: the core
  listens on a new port, and the app registers `_sshkm-own._tcp` under the phone's presence
  names for the current ten minutes (`v=2`; one name for each shared key its devices may be
  on), registering again when the window turns.
  Leaving the screen or locking unregisters and closes the port. On that port only a sync
  is taken, only from one of the user's devices (the handshake needs the own-device key).
- Connections only to and from addresses on the local network, at most four handshakes at a
  time (two per address), a deadline on each handshake: the computer's rules, moved into the
  core so both apps use one copy.
- A sync in progress counts as use throughout, however long the other device's user takes,
  so the auto-lock doesn't cut it off; listening alone doesn't, and neither does an automatic
  sync (docs/auto-sync.md, section 5). Each question the core asks
  the phone's user has an answer of its own, given once: by the user, or "no" when the sync
  ends meanwhile, so an answer never reaches a later sync.
- Discovery and listening start only once Android 17 allowed the local network; the screen
  says "reachable" only once Android confirmed the registration, and leaving it wins over
  whatever is still starting.
- Why a sync didn't begin is told apart: the phone's vault locked, this phone not one of the
  user's devices (with "Add this phone again"), the device not reached, it hanging up before
  the handshake (busy with another device), no answer in time, a broken connection.

### The phone's device key

Made in the core (`Identity::generate`), kept in `noBackupFilesDir` wrapped by an AES-GCM key
in Android Keystore (StrongBox where the phone has it; no user authentication, since pairing
comes before there is a vault to unlock), unwrapped when the app starts and handed to the
core, which keeps it. It names the phone to its computers, as a computer's key
in its system credential store does. It is written in full (fsync) before it replaces the
old file, and made anew only when it is certainly gone (no file, Keystore without the
wrapping key when asked twice, a file cut short or that the key doesn't decrypt; the old
file is kept aside); Keystore failing for a moment is shown with its cause and tried again.
Once the phone is added again with its new key, the record of the old one is retired
(`PhoneDevice::retire`: only a phone's record, never its own). A phone with a new key, or removed from the user's devices, keeps its vault
and is added again from a computer: Devices → "Add this phone again", the same QR code
flow, ending with this user's yes (`allow_added`). Its name: the phone's own device name
(`Settings.Global.DEVICE_NAME`, e.g. "Galaxy A56"), else the model; the user can rename it on
the Devices screen (kept for the next start, and in the phone's record, so computers hear it
in the next sync).

### Compatibility of sync

- **No new message, no new `Hello` field, no new feature flag.** The phone speaks exactly
  what a 0.11.0 computer speaks, so a 0.11.0 computer syncs with it as with any own device:
  it learns of the phone through the device records another computer syncs to it (records
  travel as stored, unknown fields kept), lists it in My devices, sees it while its Devices
  screen is open, and syncs with it, vault entries included.
- The phone's device record gets `kind: "phone"` (the computer that adds it writes it), so
  computers with this change show a phone icon; 0.11.0 keeps the field (`Stored::rest`) and
  shows a computer.
- Step J adds `sshKey` (the phone writes its own) and, on the tombstone of a phone marked
  lost, `lost` with the name, kind and key kept (see [mobile.md](mobile.md), step J). 0.11.0
  keeps both and treats a lost phone as a removed one.
- A computer's record tells its SSH keys in `sshKeys`, and `sshKeysMore` when it has, or
  may have, others (see "The keys a computer has" in [SECURITY.md](../SECURITY.md)). Older
  versions keep both and pass them on.
- Devices whose `features` name `own-key/1` tell each other, before the manifests, which
  devices are lost and the name of the shared key they have (`lost`, `heard`), and hand on a
  renewed one (`ownKey`, `received`); see "Renewing the shared key" in
  [SECURITY.md](../SECURITY.md). With one that doesn't name it, the sync goes as before.
- If a later step needs something new on the wire, it goes behind a name in `Hello`'s
  `features`, as everything since version 1 has: a peer that doesn't name it never gets it.

### What changed on both sides

After a sync each side says what changed on both: here, and on the other device as that
device said.
- **On the wire, an addition.** `Message::Applied`, the last message of a sync, carries the
  sender's own counts in an optional `took`: hosts added, changed and deleted, server keys
  added, and the vault's items by kind. It is sent only for what was written, as `vault` was
  added: `serde(default)`, left out when absent.
- **Older peers, failed writes.** A 0.11.0 peer passes the field over, as JSON does with a
  field it doesn't know. None comes from such a peer, nor from a side whose writes failed,
  and a `took` that doesn't read (a negative count) counts as none rather than breaking the
  sync. The summary's `there` is then `None`, shown as "didn't say what it changed", never
  as nothing changed. Tests read an old-shaped `Applied` both ways, and run a sync where one
  side's hosts or vault weren't written.
- **Where it shows.** The desktop's sync dialog lists "This computer: …" and "‹device›: …".
  The phone's summary card (My devices) shows "This phone" and the other device the same
  way.

## Android: what the app asks for

Local network protection: opt-in for testing on Android 16, enforced on Android 17 for apps
targeting 37. Without `ACCESS_LOCAL_NETWORK`, connections to and from the local network
(TCP both ways, UDP, multicast, `.local` names; native sockets too, it is a packet filter)
are dropped, so a connect times out; NsdManager discovery fails with
`FAILURE_PERMISSION_DENIED` and registering throws. Apps targeting less get it with
`INTERNET`. The system's picker (`FLAG_SHOW_PICKER`) grants one service the user picks and
covers neither an address from a QR code, nor listening, nor registering, so the app needs
the permission itself.

| Permission                    | Why                                                                                                                    | When                                                                                                  |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `CAMERA`                      | scanning the QR code                                                                                                   | runtime, when the user taps "Scan the code"                                                           |
| `ACCESS_LOCAL_NETWORK`        | TCP to and from computers, NsdManager                                                                                  | runtime on Android 17+, when the user taps "Scan the code" or opens Devices; nothing to ask before 17 |
| `INTERNET`                    | sockets (NsdManager checks it too)                                                                                     | install time                                                                                          |
| `CHANGE_WIFI_MULTICAST_STATE` | the multicast lock on Android 10–13                                                                                    | install time (normal)                                                                                 |
| `ACCESS_NETWORK_STATE`        | whether the phone is on Wi‑Fi, and its own addresses there, to say "connect to Wi‑Fi" and to keep to the local network | install time (normal)                                                                                 |

`ACCESS_LOCAL_NETWORK` is in the Nearby devices group: a phone that already allowed another
permission of that group isn't asked again. Denied, the screens say what doesn't work and
offer the system settings; nothing is retried behind the user's back. No
`NEARBY_WIFI_DEVICES` (Android 16's test permission, now deprecated, and otherwise for Wi‑Fi
Direct / Aware), no location.

Checked against developer.android.com (local network permission, Android 17 behaviour
changes, NsdManager, `Manifest.permission`) and AOSP's `android17-release` (`NsdService`,
`netd.c`, `platform.xml`). CameraX 1.7.0, ZXing core 3.5.4 (no dependencies).

**QR decoding: ZXing core** (`com.google.zxing:core`, Apache 2.0, plain Java, no Google Play
services) on CameraX `ImageAnalysis` frames (the luminance plane, `PlanarYUVLuminanceSource`).
Chosen over `rqrr` in the core because it is the most widely used open decoder on camera
images (rotation, perspective, glare, inverted codes), it runs on the analysis thread without
copying every frame across the bridge, and R8 keeps only its QR reader. The parsing and every
check of what the QR says stay in the core.

## Desktop

- Core: `p2p::invite` (the QR text: make, parse, check; the PSK), `session::connect_invited`
  / `accept_invited`, `p2p::net` (`on_local_network`, handshake limits) moved from the app.
- App: `nearby_invite(on)` starts or stops the listener and returns the QR as a module grid
  (made in Rust with the `qrcode` crate, drawn as SVG by the page) and when it expires; the
  connection that completes the handshake becomes the pairing dialog's conversation, which
  goes on as today. Registered in `build.rs` and `lib.rs`, mocked in `src/mocks/`.
- **Hidden until step K**: the computer offered "Add a phone" only in builds with debug
  assertions (`tauri dev`, the tests) until the Android app was published; step K opened it
  in release builds, with its changelog note.
- Device records: the computer that adds a phone writes `kind: "phone"`; My devices shows a
  phone's icon for it.
- UI: "Add a phone" in My devices; the dialog shows the code, the steps on the phone, the time
  left and "Show a new code"; then the pairing dialog's steps. Copy in en/ru/uz with
  `design:ux-copy`; `design:design-system`, `design:accessibility-review` and
  `design:design-critique` on the result.

## Phone

- Without a vault, the first screen is "Add this phone to your devices": the steps on the
  computer, "Scan the code", the camera, then the code compare, "Confirm on your computer",
  the vault coming over, and step C's "Set this phone's master password". The debug build
  keeps "Load a test vault".
- With the vault open: a **Devices** screen (from the logins list's menu) with the user's
  devices, which of them are here, "Sync" for each and "Sync all", the review and the
  summary; the phone is reachable while it is open.

## A new computer from the phone (step I)

A computer without a vault gets it from the phone, then its hosts and server keys with the
first sync. The same QR pairing as above, with the roles the other way round.

- **The code.** The new computer shows it ("Get my vault from a phone", next to "Get the
  vault from my other computer"; hidden in release builds until step K, like "Add a phone"). The phone
  scans it from My devices → "Set up a new computer".
  - The text: `sshkm:join?v=1&k&t&p&a`, read as strictly as an `add` code.
  - Its own path, handshake prologue (`sshkm-join/1`) and key (HKDF info `join v1`): neither
    code stands in for the other.
  - A phone scanning the wrong kind in either flow says which kind it is.
  - The code lives at most ten minutes. It is kept out of screen captures while it shows,
    and goes when the dialog closes, when the app quits, once it is used, or once a vault
    appears on the computer (opened, created, or put on disk by a cloud folder). A phone
    getting through the handshake then isn't admitted, and the computer tells the phone it
    has a vault rather than none, so no vault is sent.
- **Roles.** The phone gives the vault and opens the connection, so it is the Noise
  initiator (`connect_joining`) and speaks `Purpose::AddDevice`, as any side that connects
  to give does. The core's `own::add` is unchanged.
  - The phone checks the computer's key against the code's before it sends its own.
  - The computer's port takes one conversation, from the local network only.
- **The computer's checks.** The six digits are compared on both screens.
  - The vault file and its secret go through `check_moved`, then `take_vault`, as from
    another computer.
  - Before the master password is set, the computer shows which device the vault came from
    and what it holds (logins and servers), with "This isn't my vault", which deletes it
    (it was only in memory). Someone who photographs the code and connects first could
    otherwise hand over their own vault.
- **The phone's yes.** Giving happens only from the flow its user started. The phone asks
  "Give your vault to {computer}?" under the code compare, then confirms the way only the
  app can: the fingerprint, through the vault's fingerprint-unlock Keystore key (a
  `CryptoObject` the core checks), or the master password, which the core verifies.
  - The phone must be one of the user's devices.
  - The file and its secret stay in Rust.
- **Then the hosts.** Once its master password is set, the computer looks for the phone
  among the user's devices for up to five minutes and starts a sync with it: the host blocks
  and `known_hosts` come with it, as with any sync. Never private keys; the phone has none.
  - A sync that failed in a way that can pass (the phone not reached, the connection broken,
    nobody answering in time) is started again while the five minutes last. One the user
    cancelled or closed, or that was declined or refused (not one of the user's devices,
    another vault, a locked vault, another version), isn't: no dialog comes back by itself,
    and closing that sync's dialog stops the looking.
  - The phone stays reachable that long, only while its vault is unlocked, and shows
    "Waiting for {computer} to sync — Stop". Locking or leaving ends it.
- **Compatibility.** Nothing new on the wire after the handshake: the same `Hello`,
  `AddDevice` with `joins`, file, secret and `Received`. A computer needs this version to
  show a join code.

## The phone's own hotspot

Many networks keep the devices on them apart (guest networks, hotels, offices, and home
routers with "client isolation"). The phone then can't reach the computer, nor the computer
the phone, though both are on the same Wi-Fi. Found in the first run with a real phone: it
said only "your computer didn't answer".

- **The way out.** The computer joins the phone's hotspot. The phone counts the network it
  serves as local, as it does its Wi-Fi, for the QR code's addresses, for the computers it
  finds and for whom it lets connect.
  - Android knows no network for a hotspot (the phone serves it), so its addresses come from
    `java.net.NetworkInterface`. Since Android 11 an app sees only interfaces with an
    address, without hardware addresses; the IP addresses and flags are all this needs.
  - A served network is an interface named as a hotspot's, tethering's or Wi-Fi Direct's
    (`ap*`, `swlan*`, `softap*`, `wlan*`, `rndis*`, `ncm*`, `usb*`, `bt-pan`, `p2p*`; never
    mobile data's `rmnet*`, `ccmni*`, `v4-*`, as a carrier's IMS network is hidden from apps
    and has a private address), up, not loopback or a tunnel, and none of the networks
    Android connects the phone through (Wi-Fi, mobile data, a VPN), with a private or
    link-local IPv4 address on a network of more than two addresses: the rule the Wi-Fi's
    addresses already go by (`servedNetworks`, unit-tested with made-up interfaces). USB
    tethering counts the same way.
  - Everything else stays: private and link-local addresses only, the handshake's limits,
    the local-network permission.
- **Saying so.** "Your computer didn't answer" (pairing) and "Couldn't reach that device"
  (sync) now say that the network may keep devices apart, and how to use the phone's
  hotspot instead, or another network.
- **Not checked yet on a real phone**: the hotspot's addresses, and whether Android's mDNS
  announces and finds on the hotspot (pairing by QR doesn't need it; a sync the computer
  starts does). That waits for a run with the user.

## Tests

- Rust (`sshkm-mobile`): the phone's side against the core's scripted computer side (made
  available to other crates' tests behind a test-only feature), over in-memory pipes, with
  real vaults: pairing through an invite (the pinned key, a wrong token, a used token), a
  vault received and set up, a refused other vault, a sync both ways (hosts, known_hosts,
  entries, device records), a conflict decided on the phone, deletions past the limit put
  off when the computer connects. Core: the QR text (round trip, every refusal), the invite
  handshake (PSK, prologue, pinning).
- Desktop: the invite listener (one session per token, expiry, closing), the dialog
  (vitest).
- Kotlin: view models of pairing, Devices and the review over fakes; the QR decoder on images
  made with ZXing's encoder; the core on the emulator.
- End to end: this Mac's dev build and the Galaxy A56 on the same Wi‑Fi, pairing by QR and
  a sync both ways, with screenshots.

## Pull requests

1. **Core and desktop**: the invite, the moved network rules, the QR dialog behind the
   dev-build flag, `kind: "phone"`.
2. **Phone**: pairing, then sync (its host part last, on step H's host store), with the Rust
   and Kotlin tests and the end-to-end run.
