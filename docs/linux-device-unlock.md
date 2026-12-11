# Device unlock on Linux

The Linux counterpart of Touch ID on macOS and Windows Hello on Windows: the user unlocks
the vault by confirming with the system, with their login password or, where `fprintd`
is set up, a fingerprint. The app starts at login with the vault locked, and until the
master password is typed the browser extension fills nothing; Linux users have no
shortcut today.

Status: accepted 2026-12-11 (design C; all seven decisions settled) and built. What the
build changed here: the helper's user has its folder as its home, since pkexec refuses
to run a program as a user whose home it can't enter; an install where the helper or
the action is missing says "reinstall", apart from the AppImage's text; the system
password's icon is a password field, as a key stands for SSH keys in the app; the
wording went through `design:ux-copy` (the implementation pull request has the final
strings).

Review of the implementation (2026-12-11) changed: a rule that lets the action run
without a password, found while device unlock is on, now turns it off (the keyring's
half is deleted at once, the slot goes at the next unlock another way), where before it
only made it unavailable; a system dialog left open is stopped after three minutes, as
a dismissal; the "No polkit agent" text was dropped (below); turning it off names the
Linux method; the `.rpm`'s removal keeps the helper's secrets (Packaging). Two kinds of
passwordless can't be seen (below): at the PAM level, and a rule on `pkexec`'s details
alone, since polkit refuses those details from the app (the review asked for them).
The second review changed: only a dismissal and a failed authentication count as the
user's answer, other `pkexec` and helper failures as unavailable, and a helper that
needs reinstalling as an incomplete install (below); a rule found while the vault is
open removes the slot at once; the helper refuses a secret of the wrong length instead
of replacing it, which could race another run.

## In short

- The system asks through **polkit**: an action of our own, `auth_self`, shown by the
  desktop's polkit agent (GNOME Shell, KDE's agent). With `pam_fprintd` in the PAM stack
  it takes a fingerprint too.
- The confirmation guards a key, not a yes/no inside the app: a tiny **helper of our own,
  run by `pkexec`** after polkit says yes, holds a per-user secret that only it can read
  and returns a MAC of the vault's challenge.
- The slot key is derived from **that MAC plus a random half kept in the Secret
  Service**. Neither half alone opens anything. Against code running as the user this
  is as strong as the helper alone; against a stolen disk it is as strong as the
  keyring.
- The `.deb` and `.rpm` install the helper and the polkit action. **The AppImage can't**,
  so there the setting shows as unavailable, with the reason, unless a `.deb` or `.rpm`
  of the app is also installed. Switching to the `.deb` keeps the vault and settings.
- Where a system rule lets the action run **without a password**, it is unavailable too:
  checked again before every dialog. **One dialog at a time**, however many windows ask.
- The setting reads **"Unlock with system password"**, or **"Unlock with fingerprint"**
  when a finger is enrolled and the polkit PAM stack uses it.

## How the user is confirmed

### Why not CheckAuthorization from the app

A `CheckAuthorization` call made by the app answers yes or no inside the app's own
process. That guards nothing: whatever the app does after a yes, any program running as
the user can do without asking (read the key from wherever the app reads it). macOS has
this problem too (`biometrics::authenticate` "guards nothing by itself"), and only its
keychain's per-app access list makes up for it. Linux has no per-app access list (see
below). So the check must happen in a process the user's programs can't impersonate or
read, and that process must hold the key.

### The helper

```
pkexec --disable-internal-agent --user sshkey-manager \
    /usr/libexec/ssh-key-manager/unlock-helper v1
  stdin:  the vault's challenge (vault::device_challenge, at most 1 KiB)
  stdout: hex(HMAC-SHA256(secret[PKEXEC_UID], "sshkm unlock-helper v1\0" ‖ challenge))
```

- **polkit action** `dev.sshkeymanager.desktop.unlock-vault`, in
  `/usr/share/polkit-1/actions/dev.sshkeymanager.desktop.policy`: `allow_any` no,
  `allow_inactive` no, `allow_active` **`auth_self`** (not `auth_self_keep`, so every
  unlock asks and nothing rides on an earlier yes), annotated with
  `org.freedesktop.policykit.exec.path` = the helper's path, which makes `pkexec` use
  this action for it. One action, no `argv1` annotation (that came after polkit 0.105,
  which Ubuntu 22.04 ships).
- **pkexec** checks the action against its caller (the app's process), shows nothing
  itself (`--disable-internal-agent`: no text agent on a tty), and runs the helper with
  a clean environment, setting `PKEXEC_UID` to the caller's uid. Exit 126 means the user
  dismissed the dialog (`Cancelled`); 127 means not authorized, no agent, or an error
  (`Failed`, or `Unavailable` when stderr says no authentication agent was found).
- **The helper** runs as a dedicated system user `sshkey-manager` (no shell; its home is
  its folder below, since pkexec changes into the home of the user it runs a program as
  and refuses to run it without one), not root. It keeps one random 32-byte secret per uid in `/var/lib/ssh-key-manager/<uid>`
  (directory 0700, file 0600, both owned by that user), creating it on first use
  (`O_CREAT|O_EXCL|O_NOFOLLOW`). It reads nothing else, takes no paths, and refuses to
  run without `PKEXEC_UID` or as any other user. Rust, `hmac` + `sha2` + `getrandom`,
  about a hundred lines, in its own crate so the app's dependencies never run in it.
- **The text** of the dialog comes from the policy file, which only root can change; a
  caller can't set it. It uses none of the `$(…)` substitutions polkit offers from
  pkexec's details (program, command line, user), so nothing in it comes from whoever
  runs `pkexec`. It says only what is true whoever raised it: "SSH Key Manager wants to
  unlock your password vault." It is translated there (`xml:lang` en, ru, uz) and the
  agent picks the system's language, which may differ from the app's.
- **Anyone of the user's programs can raise it**, since pkexec authorizes its caller. It
  can't answer it, though: that takes the password or a finger. `SECURITY.md` will say
  so, and that a system password dialog you didn't expect, with SSH Key Manager's text,
  should be cancelled.

Per uid, not per vault: the challenge carries the vault id, and the Secret Service half
(below) is new on every turn-on, so turning device unlock off and on again makes a new
slot key even though the helper's secret stays.

### Why pkexec, not a D-Bus system service

The other standard shape is a D-Bus-activated system service that calls
`CheckAuthorization` for its caller (`system-bus-name` subject) and returns the MAC over
the system bus. It avoids the setuid `pkexec` and can run under systemd's `DynamicUser`
with a sandbox. It also needs four installed files instead of two (D-Bus policy, D-Bus
service, systemd unit, polkit action), a server with an idle timeout, the bus's reply
timeout while the dialog is open, and bus reloads on install (dbus-broker on Fedora).
`pkexec` is already how the app's updater installs `.deb` and `.rpm` updates
(`tauri-plugin-updater` tries `pkexec dpkg -i` first), so it is on the machines that
update the app that way. If review prefers the service, the key design below doesn't
change, only the transport does.

## Where the key is kept, and what it costs

On Linux, once the login keyring is unlocked (at login, by PAM), **any program running as
the user can read any Secret Service item over D-Bus without a prompt**. GNOME Keyring has
no per-app access list like macOS's keychain. The app already keeps its nearby identity
key there (`nearby/mod.rs`); that's fine for a key whose loss isn't the vault.

Three designs, against the attackers that matter:

| Attacker                                                                                                 | Today: master password only                                                                                                                 | A. Key in the Secret Service, polkit yes/no in the app                          | B. Key held by the helper only                                    | **C. Helper MAC + Secret Service half (proposed)** |
| -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | ----------------------------------------------------------------- | -------------------------------------------------- |
| A program running as you **once** (a malicious package's install script) copying files and keyring items | the vault file; guessing the master password offline against Argon2id                                                                       | **the vault opens, at once, silently**                                          | as today                                                          | as today                                           |
| A program running as you **that stays**                                                                  | waits until you unlock: reads the app's memory where Yama allows it, or captures the master password (X11 key logging, a doctored launcher) | **at once, silently**                                                           | as today, and it can raise the system dialog hoping you answer it | as B                                               |
| …that also has your **login password** (logged from `sudo` or the lock screen)                           | still needs the master password; but if you are an admin, the login password is root (last row)                                             | at once                                                                         | **opens the vault** with a polkit text agent of its own           | as B                                               |
| Someone at your **unlocked, unattended** computer                                                        | needs the master password                                                                                                                   | needs your login password                                                       | needs your login password or finger                               | as B                                               |
| A **stolen disk without full-disk encryption**                                                           | guessing the master password offline (Argon2id)                                                                                             | guessing the login password offline (the keyring's much cheaper key derivation) | **the vault opens: the helper's secret is plain on disk**         | as A; with full-disk encryption, nothing           |
| Root                                                                                                     | everything                                                                                                                                  | everything                                                                      | everything (reads the helper's secret)                            | everything                                         |

- **A** is the simplest and works in the AppImage, but a one-shot copy of your files and
  keyring opens the vault. The Windows `Store` scheme was retired for exactly this
  ("any program of the user can read its stored key", `after_other_unlock`).
- **B** fixes that, but a stolen unencrypted disk then opens the vault with no guessing
  at all, which is worse than today.
- **C** takes the stronger of A and B in every row. Its cost, stated plainly in the
  setting's hint and in `SECURITY.md`: **your login password (or an enrolled finger) also
  opens the vault on this computer**, through a live polkit check in your active session;
  it can't be guessed offline from what a program running as you can read, because the
  helper's secret is out of its reach. Where you are an admin (the usual single-user
  desktop), the login password already gives root, and root can take the vault the next
  time you unlock it, so device unlock removes a wait, not a barrier. A stolen disk
  without full-disk encryption is in the same place as a Mac without FileVault: the
  login password can be guessed offline. With full-disk encryption it opens nothing.

What polkit adds on X11: the dialog asks for a secret, so a program can't answer it by
synthesizing clicks or keys unless it already knows the password. The fill question,
a plain yes/no dialog, has that weakness on X11 (`browser/prompt.rs`); the unlock doesn't.

**Proposal: C.** The slot key is `vault::bound_device_key(mac ‖ half, vault_id)`: the same
HKDF and the same per-vault challenge as Windows Hello, so `sshkm-core` doesn't change.

## When it is unavailable

Checked in this order, cached like today (30 s); the first that fails is the reason:

| Check                                                                                   | If it fails                                                                                                                                                 | Shown in Settings                                        |
| --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| The helper exists at its path                                                           | the AppImage (`$APPIMAGE` set) or an incomplete install                                                                                                     | yes: needs the `.deb` or `.rpm`                          |
| `pkexec` exists                                                                         | removed by the admin (Ubuntu 24.04 ships it as its own package)                                                                                             | yes: needs `pkexec`                                      |
| polkit lists our action (`EnumerateActions` on the system bus)                          | polkit not running, or the policy file missing                                                                                                              | yes: needs the `.deb` or `.rpm`                          |
| A non-interactive `CheckAuthorization` for the app's own process answers "challenge"    | "no": not an active local session (SSH, a switched-away seat, no logind session)                                                                            | no (hidden, as on macOS and Windows today)               |
| …and not "yes"                                                                          | "yes": a system rule lets the action run without a password (a JavaScript rule returning `YES`, "wheel may do anything", a `.pkla` with `ResultActive=yes`) | yes: a system rule lets it run without a password        |
| A Secret Service is on the session bus (`org.freedesktop.secrets` owned or activatable) | no keyring (some window managers)                                                                                                                           | yes: needs a keyring such as GNOME Keyring or KDE Wallet |

- **"Yes" without a password is unavailable, and turns device unlock off.** Then any
  program running as the user could run the helper silently and design C falls back to
  A. Rules can change at any time, so the same non-interactive check runs again right
  before every `pkexec` (turning on and every unlock), not only in the cached
  availability; a "yes" there stops with that reason and shows no dialog. Where device
  unlock is already on, a "yes" (in that check or in the status) also deletes the
  keyring's half at once, since the half is then all that stands between a program of
  the user and the vault, and the app removes the slot the next time the vault is
  opened another way. Turning it on again needs the rule gone.
- **A rule on `pkexec`'s details alone can't be seen**: `pkexec` tells polkit `user`,
  `program` and `command_line`, and a rule may say "yes" only when they name the
  helper. The check can't send them: polkit takes details only from trusted callers
  (root, or the action's owner) and refuses the whole call otherwise ("Only trusted
  callers … can use CheckAuthorization() and pass details"; seen in every container).
  Such a rule is written by root for this program; the containers pin that it isn't
  seen, so a change shows. A possible hardening, not built: polkit's
  `org.freedesktop.policykit.owner` annotation (in polkit since 0.103, Bug 41025, so
  22.04's 0.105 has it) can make the helper's user a trusted caller for this action;
  the helper could then run `pkcheck` with `pkexec`'s details on its parent process
  before answering, and refuse when a rule says yes without a password.
- **Passwordless at the PAM level can't be seen**: a `polkit-1` PAM stack that accepts
  an empty password (`nullok` with no password set) or lets anyone in (`pam_permit`)
  still makes polkit answer "challenge", and the dialog then asks for nothing that
  protects. That is the system's sign-in being open, which also opens `sudo` and the
  lock screen; `SECURITY.md` says so.
- **No polkit agent** (headless, some window managers) can't be seen ahead without
  registering as an agent ourselves, which we won't; process-name guessing is fragile
  (gnome-shell has it built in, KDE, LXQt, MATE, Xfce, Hyprland each have their own).
  The first try fails with "no authentication agent", and the app shows its message for
  "not available right now" ("Unlocking with the system password isn't available right
  now. Use the master password."; when turning on, "…Try again later."). A text of its
  own ("Your desktop has no system password dialog running") was dropped: the core
  reports this as unavailable like other passing causes, and the error carries no
  reason the interface could tell apart. Not remembered: at login the agent may simply
  start after the app.
- **A dialog left open** is stopped after three minutes and counts as dismissed, so a
  forgotten dialog doesn't hold the one-at-a-time guard below.
- **Only the user's answer is "didn't confirm it's you"**: a dismissal is cancelled, and
  polkit's "Not authorized" (a wrong password three times, a finger not recognised) is
  a failed confirmation. Every other `pkexec` or helper failure is unavailable, so a
  broken install never asks the user to try again. When the helper runs but fails in a
  way only reinstalling fixes (it refuses the request, can't keep its secret, isn't set
  up, or gives no usable answer), the install counts as incomplete until the helper's
  file changes (a reinstall) or the app restarts: Settings and the unlock screens then
  say to reinstall, and offer no device button meanwhile.
- Today Settings hides the row when the system offers nothing. On Linux it shows the
  row turned off and disabled, with the reason, for the reasons a user can fix or should
  know about (the "yes" rows). The friend on the AppImage then learns why.

### One dialog at a time

The extension's unlock request, the unlock window, the quick window and the main window's
unlock screen can all ask for device unlock, and `browser/unlock.rs` guards only its own
path today. On Linux one process-wide guard covers every caller of `unlock`: while a
`pkexec` is running, a second request waits for it instead of starting another, then
uses its outcome. Unlocked: the second request finds the vault unlocked and is done.
Dismissed or failed: the second gets the same answer; the unlock window and screen
offer the master password as after any failure. Never two system dialogs at once.

## What turns it off by itself

- **The Secret Service half is gone** (keyring reset after a forgotten password): device
  unlock is forgotten here, with the "no longer set up" message, before any dialog.
- **The helper's secret is gone or different** (package purged and reinstalled,
  `/var/lib` wiped, the home folder restored onto another computer): the MAC no longer
  opens the slot, and it is forgotten as when the slot is removed today.
- **The slot is removed** (new recovery key, turned off elsewhere): as today.
- **A rule that lets it run without a password** (above): the half is deleted and the
  slot goes at once if the vault is open, else at the next unlock with the master
  password.
- **The package is removed**: unavailable, but the link stays, so an upgrade (which
  replaces the files) or a reinstall brings it back. `apt purge` deletes the secrets;
  `dnf remove` keeps them (the `.rpm` has no post-remove script, and rpm has no purge):
  `sudo rm -r /var/lib/ssh-key-manager` deletes them by hand.
- **Not on fingerprint changes.** On macOS Touch ID is the only way in, so a new finger
  is a new key and device unlock turns off. Here the password always works too, and
  fprintd's enroll action needs the user's own authentication (`auth_self_keep`), so a
  new finger can only be added by someone who could already pass the dialog. fprintd also
  exposes only finger names, not enrolment identities, so re-enrolling the same finger
  couldn't be seen anyway.
- **Not on a login password change**: polkit checks the current password, as Windows
  Hello keeps working after a PIN change.

## What stays as it is on Linux

polkit's dialog text is fixed by the action, which is what makes it trustworthy, so it
can't say _what_ is approved. Two prompts exist to say exactly that:

- **Filling a login** ("fill _login_ on _site_ in _browser_") keeps the app's own dialog.
  A password per new site would also be heavy.
- **Adding an own device** ("add _computer_ to your devices", with the code) keeps the
  master password.

`biometrics::authenticate` (a yes/no with a reason) stays unavailable on Linux; the
status says the method can't confirm other things, and the nearby step offers "Confirm
with …" only when it can.

## Packaging

- `src-tauri/tauri.linux.conf.json` (Tauri merges it on Linux) adds to the `.deb` and
  `.rpm`: the helper at `/usr/libexec/ssh-key-manager/unlock-helper` and the policy at
  `/usr/share/polkit-1/actions/dev.sshkeymanager.desktop.policy`; `Recommends: pkexec |
  policykit-1` (deb; 22.04 has `policykit-1`) and `polkit` (rpm, which has `pkexec`
  in it); a post-install script that creates the system user and `/var/lib/ssh-key-manager`,
  and leaves device unlock off when an account of that name exists and isn't a local
  system account without a login; on deb purge, a post-remove script that deletes that
  folder. The `.rpm` has no post-remove script: `dnf remove` keeps the folder. `beforeBundleCommand`
  builds the helper (`cargo build --release -p sshkm-unlock-helper`), so `release.yml`
  and `build.yml` don't change.
- Updates: the updater installs the new `.deb`/`.rpm` with `pkexec`, so the helper and
  policy update with the app. The protocol is versioned (`v1`).
- The AppImage carries neither file. It works only where the `.deb` or `.rpm` installed
  them.
- Flatpak and Snap: not shipped (`release.yml` builds `.deb`, `.rpm` and AppImage). A
  Flatpak couldn't run the host's `pkexec` without a sandbox escape; that's for later.
- SELinux (Fedora): the helper runs unconfined from `pkexec`, its folder is `var_lib_t`;
  expected to work, to be checked.

## Wording

Drafts; `design:ux-copy` goes over them in the implementation PR. The `{{method}}`
strings don't fit common nouns (ru "Разблокировать через системный пароль", "…
выключен"), so the Linux methods get their own strings.

| Where                                                           | en                                                                                                                                            | ru                                                                                                                                           | uz                                                                                                                                         |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Setting, button                                                 | Unlock with system password                                                                                                                   | Разблокировать системным паролем                                                                                                             | Tizim paroli bilan ochish                                                                                                                  |
| …with a finger enrolled                                         | Unlock with fingerprint                                                                                                                       | Разблокировать отпечатком пальца                                                                                                             | Barmoq izi bilan ochish                                                                                                                    |
| Hint                                                            | Asks for the password you sign in to this computer with. Anyone who knows it can open the vault here.                                         | Спрашивает пароль, с которым вы входите в этот компьютер. Кто его знает, сможет открыть здесь хранилище.                                     | Kompyuterga kirish parolingizni soʻraydi. Uni bilgan har kim bu yerda omborni ocha oladi.                                                  |
| Unavailable: AppImage (the friend's case, the row's whole hint) | Needs the .deb or .rpm package: the AppImage can’t add the system dialog. Install the .deb or .rpm; your vault and settings stay as they are. | Нужен пакет .deb или .rpm: AppImage не может добавить системный диалог. Установите .deb или .rpm — хранилище и настройки останутся как есть. | .deb yoki .rpm paketi kerak: AppImage tizim oynasini qoʻsha olmaydi. .deb yoki .rpm ni oʻrnating — ombor va sozlamalar oʻz holicha qoladi. |
| Unavailable: a rule says yes                                    | A system rule lets this run without a password, so it can’t protect the vault.                                                                | Системное правило разрешает это без пароля, поэтому оно не защитит хранилище.                                                                | Tizim qoidasi buni parolsiz bajarishga ruxsat beradi, shuning uchun u omborni himoya qila olmaydi.                                         |
| Unavailable: no keyring                                         | Needs a keyring, such as GNOME Keyring or KDE Wallet.                                                                                         | Нужна связка ключей, например GNOME Keyring или KDE Wallet.                                                                                  | GNOME Keyring yoki KDE Wallet kabi kalitlar ombori kerak.                                                                                  |
| polkit dialog (policy file)                                     | SSH Key Manager wants to unlock your password vault.                                                                                          | SSH Key Manager хочет разблокировать хранилище паролей.                                                                                      | SSH Key Manager parollar omborini ochmoqchi.                                                                                               |

"Your vault and settings stay" holds: both copies keep everything under the app's
identifier, not the program's path: the vault, its key slots, the settings and
`device-unlock.json` in `~/.local/share/dev.sshkeymanager.desktop` (Tauri's
`app_data_dir`, also the browser bridge's folder); the keyring items under the same
service names; the browser pairings in the vault. The browsers' native-messaging
manifests are rewritten to `/usr/bin/sshkm-app` the first time the `.deb` copy starts.
One thing doesn't follow: the login entry `~/.config/autostart/…desktop` still starts
the `.AppImage` file. Settings shows "Open at login" on, since only the file's presence
is checked. Device unlock works even then, because the `.deb` installed the helper, but
the old copy runs at login. The implementation fixes that: a copy at a lasting path
rewrites a login entry that starts an `.AppImage` of this app. Until it ships, turning
"Open at login" off and on in the `.deb` copy does the same.

Fingerprint wording only when both hold: fprintd's default device lists an enrolled
finger for the user (`ListEnrolledFingers`, allowed without a prompt in an active
session), and the `polkit-1` PAM stack, following `@include`/`include`/`substack`,
has an `auth` line with `pam_fprintd.so`. Otherwise "system password", even with a
reader. Icons: the fingerprint icon for fingerprint, a password field for the system
password.

## Code

- `crates/sshkm-os/src/biometrics/linux.rs` (+ `polkit.rs`, `fprint.rs`, `pam.rs`),
  `cfg(target_os = "linux")`, replacing `unsupported.rs` there:
  `Kind::SystemPassword`, `Kind::Fingerprint`; `availability()` as above, with a reason
  code for the fixable cases; `create_bound_key` (new half in the Secret Service + one
  helper run), `sign_with_bound_key` (half first, then the helper), `delete_bound_key`
  (the half; the helper's secret stays). `BOUND_KEYS` becomes true on Linux. zbus is
  already a dependency.
- `crates/sshkm-unlock-helper`: the helper, its core a pure function tested anywhere.
- `src-tauri/src/device_unlock.rs`: `Scheme::Hello` becomes `Scheme::Bound` (reading
  `"hello"` still); on Linux, turning on is one dialog (Windows: two). Linux error
  messages.
- `src-tauri/src/types.rs`: `BiometricKind::SystemPassword`, `Fingerprint`;
  `DeviceUnlockStatus` gains the fixable reason and whether the method confirms other
  things.
- `browser/prompt.rs`: Touch ID or Windows Hello only, as today.
- UI: method names for the new kinds through i18n; the disabled Settings row; the
  unlock screen, unlock window, quick window and own-device step take the new kinds.
  `src/mocks/vault.ts` gets a switch for the kind and the reason, for screenshots. No
  new commands.
- `src-tauri/src/autostart.rs`: a login entry that starts an `.AppImage` of this app is
  rewritten by a copy at a lasting path (see Wording).
- `SECURITY.md` (the Linux line, with the trade-off, and "cancel a system password dialog
  you didn't expect"), `README.md`, `docs/architecture.md`, a changelog note.

## Tests

**Unit, no desktop** (`cargo test` on any system): the helper's MAC (domain separation,
input limits, refusing without `PKEXEC_UID`, file creation and modes in a temp folder);
pkexec exit codes to errors; the PAM walker on fixture files (Ubuntu `common-auth` with
and without fprintd, Fedora `authselect` with fingerprint, include loops); the
availability table from probe results; a slot made from `mac ‖ half` opens with it and
not with another mac or half; old links with `"hello"`.

**Container** (Docker here, Ubuntu 24.04 and 22.04, Fedora): system `dbus-daemon`,
`polkitd`, `pkexec`, the helper and policy, a test user with a known password, a polkit
rule (`.pkla` on 0.105) giving `auth_self` without a logind seat, which containers lack,
and `pkttyagent --process` fed the password through a pty as the agent (and, for dismissal,
which pkttyagent can't report, a small test agent that answers as a desktop's Cancel
does). Checked: the
action is listed; the non-interactive check says "challenge"; the helper returns the same
MAC twice and another for another uid; a wrong password gives `Failed`; a dismissed
dialog gives `Cancelled`; no agent gives `Unavailable`; a rule that says "yes" (a
JavaScript rule; a `.pkla` with `ResultActive=yes` on 0.105) makes availability and the
check before `pkexec` say unavailable, with no helper run; two unlocks at once start one
`pkexec`; `pkexec --user` to a no-shell system user works (else the helper runs as root,
and the PR says so); file modes; the
Secret Service half with `gnome-keyring-daemon` in a `dbus-run-session`. Also the
CI-built `.deb` installed with `dpkg -i` (amd64 under emulation): files, user,
post-install, purge.

**Can't be tested there:** the real GNOME and KDE dialogs, fingerprint readers, logind's
active-session rules, Wayland, timing at login, the updater.

**On the user's machine** (Ubuntu 24.04, GNOME, Wayland), with a `.deb` from `Build`
run on the branch (`gh workflow run Build --ref …`):

1. Install it over 0.12.1 (`sudo apt install ./…deb`). Settings → Passwords shows
   "Unlock with system password".
2. Turn it on: master password, then the GNOME dialog with the login password.
3. Lock; unlock with the button: the dialog; Cancel leaves it locked without an error;
   a wrong password three times: "The system dialog didn't confirm it's you", and the
   master password still works.
4. Log out and in (autostart), then fill a login in Firefox with the vault locked: the
   system dialog comes over Firefox, then the app's own "Fill … in Firefox?" question,
   and the login fills. Dismissed: the unlock window.
5. With a fingerprint reader: enrol a finger in Settings → Users; the setting now reads
   "Unlock with fingerprint", and the dialog takes the finger. After signing in to the
   computer with a finger, GNOME Keyring is still locked and asks for its password
   first, before the system dialog.
6. Turn it off and on again.
7. The AppImage without the `.deb`: the row shows, disabled, with the reason.
8. Optional: `sudo apt purge`, reinstall: the next unlock says device unlock is no
   longer set up.

The friend's desktop decides the second machine: KDE if they have it.

## Distros and desktops

| Where                             | Why                                                         | How                                          |
| --------------------------------- | ----------------------------------------------------------- | -------------------------------------------- |
| Ubuntu 24.04, GNOME, Wayland      | the user's machine; polkit 124, `pkexec` as its own package | real machine                                 |
| Ubuntu 24.04, GNOME on Xorg       | X11 path of the same dialog                                 | real machine, at the login screen            |
| Ubuntu 22.04                      | the build's baseline; polkit 0.105, `policykit-1`, `.pkla`  | container (helper, policy, `.deb`)           |
| Fedora with KDE Plasma 6          | polkit-kde-agent, dbus-broker, SELinux, `.rpm`              | container; a desktop only if someone has one |
| A window manager without an agent | the "no agent" message                                      | container (no agent running)                 |
| Flatpak, Snap                     | not shipped                                                 | —                                            |

## Decisions to confirm

Accepted by the orchestrator on 2026-12-11: 1, 4, 5, 7; 6 as a dedicated user. Waiting
for the user: 2 and 3.

1. polkit through `pkexec` and a helper of our own (one action, `auth_self` every time,
   unavailable when a rule says "yes" without a password), not a yes/no
   `CheckAuthorization` in the app and not a D-Bus system service.
2. Design C: the slot key from the helper's MAC and a random half in the Secret Service.
   The trade-off the user accepts: the login password (or an enrolled finger) also opens
   the vault on this computer, through the system dialog in an active session; a stolen
   disk without full-disk encryption lets the login password be guessed offline, as on a
   Mac without FileVault.
3. The AppImage: unavailable, the row shown disabled with the reason, unless the `.deb`
   or `.rpm` installed the helper. No installing system files from the AppImage.
4. Not tied to fingerprint enrolment on Linux.
5. Filling a login and adding an own device keep their Linux behaviour.
6. The helper runs as a dedicated system user `sshkey-manager`. Root only if the
   container proves `pkexec` can't run it so, and the implementation PR then says so.
7. The wording above, as the starting point for `design:ux-copy`.
