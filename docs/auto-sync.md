# Syncing automatically on the same network

Plan step 3 of own-device sync. Today a sync happens when the user presses "Sync now" on one
device; the other device, if its vault is unlocked and it lets the user's devices find it,
takes part without its user. This step lets two of the user's devices sync on their own when
they are on the same network, with the rules every sync already keeps: what only one side
changed goes across, and whatever needs the user (conflicts, risky changes, many deletions)
waits for them. Step 2 ([sync history](sync-history.md)) came first so that a sync nobody
watched can be seen and undone.

Status: proposed, for the user's review. Nothing is built yet.

## Decided already

From the plan of 2026-11-04 and the chat's design, not revisited here:

- Auto-sync is a switch of its own, **off by default**.
- A device is reachable by the user's devices only while its vault is unlocked, and the user
  can turn that off ("Let my devices find this computer"). It announces an opaque name that
  changes every ten minutes, to the user's devices only (`_sshkm-own._tcp`, `v=2`, Noise
  `XXpsk0` with the key own devices share).
- LAN only. No relay, nothing waits on a server.
- Conflicts are the user's choice. Risky directives and variables, and more than 5 deletions
  a day, need a yes on each device. Private keys never sync.
- On the phone, anything in the background is opt-in, off by default, and only after the user
  agrees.

## In one paragraph

An auto sync is the sync that exists, started by the app instead of the user, between two
devices that both have the switch on. It starts when a device of the user's comes onto the
network (which covers unlocking, waking and joining the Wi‑Fi) and shortly after something
changes here, never on a timer. Nobody reviews it: it does what the side that didn't connect
does today on both sides at once. It writes the changes nobody needs to look at, and leaves
conflicts, risky changes and deletions past the daily limit as they are, for the user's next
sync by hand. A new daily limit on changes made without anyone watching bounds what a device
can push. Each auto sync that changed something is kept in the history and can be undone, and
the user is told in a word, with "Undo…" one click away. The phone syncs this way while the
app is open, not in the background.

## 1. When an auto sync starts

| Trigger                                                                                                                                               | Recommended | Why                                                                                                                                                                                     |
| ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **One of the user's devices appears** on the network: its key wasn't among those found for 2 minutes                                                  | yes         | covers this device unlocking (it starts browsing), the other unlocking (it starts announcing), waking from sleep and joining the Wi‑Fi; whatever either changed while apart goes across |
| **Something changed here**: the vault was saved, `~/.ssh/config` or `known_hosts` changed (the app's watcher), an Undo, or a sync with a third device | yes         | a change reaches the other devices within a minute, without anyone pressing anything. A sync that wrote here makes the _other_ devices due, never the one it was with                   |
| Unlocking this device's vault                                                                                                                         | covered     | unlocking starts presence; the other devices appear then                                                                                                                                |
| Periodically (every N minutes) while both are present                                                                                                 | no          | every change here already triggers one, and the other device's changes trigger its own; a timer adds syncs that find nothing, each moving a copy of the vault both ways (up to 256 MiB) |

A device keeps, for each of the user's devices, whether a sync with it is **due**. A trigger
marks it due; a sync with that device that completes clears it. The app syncs due devices that are
present one at a time:

- **Quiet first**: 15 seconds after the last change here, so typing a password or editing
  several hosts makes one sync, not one per save.
- **At most one auto sync with a device every 2 minutes.** Changes during the wait make it
  due; it runs when the 2 minutes are up.
- **Retries** after a failure (unreachable, timed out, broken): 1, then 5, then 15 minutes,
  then only at the next trigger. After "busy" (the other device is in another conversation),
  a random 5–30 seconds.
- A device that **turns auto syncs away** (its switch is off, or its version doesn't know
  them) isn't tried again for an hour, or until it appears again or starts a sync itself.
- Rotating presence names don't count as appearing: the device is recognised by its key
  (`OwnKey::recognize`), as today.

Recommendation: the two triggers above, the limits as written.

## 2. What it can't decide alone

The conversation already knows how to sync without a user: the side that didn't connect
writes the changes nobody needs to look at and puts off the rest, its snapshot untouched for
them, until its user syncs from it (`sync::choose`, `summary.deferred`). An auto sync does the
same on the side that connected: it answers its own review at once with no choices, shows no
review and no system dialog.

| What the sync holds                                                                      | In a sync by hand                           | In an auto sync, on both sides                                           |
| ---------------------------------------------------------------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------ |
| Changes only one side made, within the limits                                            | written                                     | written                                                                  |
| Deletions within 5 a day from all other devices together (`MASS_DELETE`, `unasked.json`) | written                                     | written, counted in the same daily limit                                 |
| Conflicts (hosts and the vault's items)                                                  | the user of the side that connected chooses | left for later (`Settled::Later`): they come up in the next sync by hand |
| Risky host directives and variables                                                      | the review, then the system dialog          | held (`deferred`)                                                        |
| Deletions past the daily limit                                                           | "Delete them here too" in the review        | held                                                                     |
| **New**: changes past the daily limit of changes made without anyone watching (below)    | not counted                                 | held, all of that sync's changes, as deletions past their limit are      |
| Entries when a vault is in a cloud folder, or the other side's version is older          | hosts only, and the summary says why        | the same                                                                 |

**Apply the safe part, hold the rest**, rather than skip a sync that holds anything: one
conflict on one entry would otherwise stop every other change from going across, and the user
would learn of it only when something is missing on another device.

**The held part is shown, then reviewed by hand.** A sync writes what waits after it into the
device's state for that device (`SyncState.waits`: conflicts left, changes put off here, and
when). My devices shows it on the device's row, "3 changes wait for you", with **Review**: a
sync by hand with that device, whose review holds exactly those items (they are what still
differs from the snapshot). Conflicts are settled there; risky changes get their system
dialog; deletions get "Delete them here too". What waits on the _other_ device is reviewed
there, as today ("Sync from there to review them").

**A daily limit on changes nobody watched (new).** Today a sync by hand writes any number of
changes, and the history, the backups and Undo cover them (decision 4 of
[vault-sync](vault-sync.md)). Unattended, a device whose vault was tampered with could push
edit after edit until the history's oldest records and the entries' earlier versions are gone.
Recommendation: auto syncs write at most **100 items a day** (hosts and the vault's entries
added or changed, from all other devices together, kept like `unasked.json`); an auto sync
that would pass it holds all its changes for the user's review, and the device's row says so.
Syncs by hand don't count toward it and aren't limited by it.

## 3. Who connects, and one conversation at a time

**Who connects.** A sync goes both ways whoever starts it, so the role only matters for not
dialling each other at once.

- The device with something to send (a change here) connects.
- When both are due at the same moment (one appeared to the other, both unlocked), the device
  whose key sorts first connects at once; the other waits 20 seconds and connects only if no
  sync between the two started meanwhile. A device the other can't reach (its "Let my devices
  find this computer" is off, or it is a phone outside its Devices screen) doesn't wait: it
  connects at once, since the other can't.
- If both dial anyway, each finds the other busy (the conversation slot is taken by its own
  dial) and retries after a random 5–30 seconds.

**On the wire: one optional field.** `Own` in `Hello` gets `auto: bool` (`serde(default)`,
left out when false). From the side that connects it says "this is an auto sync"; from the
side that answers, "auto sync is on here". An auto sync goes past the two `Hello`s only if
both say `auto`; otherwise either side ends it there, before any manifest or vault copy, and
the side that answered shows nothing. An older version doesn't send the field, so it never
takes part in one; a sync by hand between versions is unchanged. No new message, no new
intent (an older version would turn an unknown intent away as a failed conversation).

**One at a time.** An auto sync takes the same conversation slot as any sync (`Nearby::claim`)
and never takes it from anything:

| While this goes on                                                     | An auto sync                                                                                                                                                                                                  |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A sync by hand, "Sync now" to all                                      | waits; the device stays due                                                                                                                                                                                   |
| Pairing, adding a device, the QR code for a phone                      | waits                                                                                                                                                                                                         |
| An Undo's preview or the Undo itself, a new recovery key (`hold`)      | waits; incoming auto syncs find this device busy. An Undo is a change here, so afterwards the other devices are due and get it within a minute                                                                |
| A chat                                                                 | runs as it does: chats are outside the slot                                                                                                                                                                   |
| **The other way round**: the user presses Sync while an auto sync runs | the sync by hand waits for it to end (usually seconds) and then runs, instead of failing with "busy". Recommended, since the user didn't start what's in the way                                              |
| The vault locks (by hand, auto-lock, sleep)                            | the auto sync fails at its next step that needs the vault (`VaultLocked`), as a sync by hand does; a write under way finishes first. Auto syncs **don't count as use**, so they never keep the vault unlocked |

## 4. What the user sees

Texts below are drafts in English; the UI PRs settle them with `design:ux-copy` in English,
Russian and Uzbek, in the terms each app already uses.

**Desktop**

- **After an auto sync that changed something here**, while the window is visible: the toast a
  sync started on another device already shows, "Synced with {{peer}}" with the summary line
  ("Passwords: 1 changed"), now with **Undo…**, which opens that sync's Undo preview. Nothing
  when only the other device changed something, nothing when the window is hidden: the history
  has it.
- **When something waits for the user**: the device's row in My devices, "{{count}} changes
  wait for you" with **Review**; a line in the tray menu, "Changes from {{peer}} wait for you",
  opening My devices; and, when the window isn't in front, one system notification per device
  a day, "{{peer}}: changes wait for you in SSH Key Manager", never saying what (as the chat's
  notifications).
- **When auto syncs with a device keep failing** (three tries in a row while it is present):
  its row says "Didn't sync automatically: {{reason}}", with the reasons syncs already give
  (not reached, no answer in time, broken connection, the other version needs an update). Not
  a toast each time: it retries on its own.
- **A device that turns auto syncs away**: its row says "Syncs only when you sync: automatic
  sync is off on {{name}}, or it needs the new version".
- **History**: a record gets `auto: true`. The list says "Automatic" where it says "Started
  here" or "Started on that device"; a record opens with "Synced automatically". Everything else
  (items, Undo) is as for any record.
- **Which syncs leave a record**: an auto sync keeps one only when something changed on either
  side. One that changed nothing and only found the same items still waiting keeps none, so
  repeated tries don't fill the history; what waits is in `SyncState.waits`.

**Phone**: the same on its screens. A snackbar after an auto sync that changed something here,
"Synced with {{peer}}: {{count}} changes" with **Undo…**; the Devices screen's rows for what
waits and what failed; "Automatic" in Sync history. No system notifications (it syncs only
while the app is open).

## 5. The phone

**Recommended: the phone auto-syncs only while the app is open and unlocked.**

- **When**: the vault unlocks, or the app comes to the front with the vault unlocked; and 15
  seconds after a change on the phone, while it is open. Each time it browses
  (`NsdManager`, the multicast lock on Android 10–13) for up to 30 seconds and syncs with each
  of the user's devices it finds that has auto sync on, one at a time, then stops browsing.
- **The phone connects; computers don't need to reach it.** It stays reachable only while its
  Devices screen is open, as decided in step E. So a computer's changes reach the phone when it
  is opened next, which is when they're needed.
- **Battery and data**: no wake lock, no background work, no browsing past the 30 seconds. A
  sync is local traffic and never uses mobile data, so a network Android calls metered (another
  phone's hotspot) makes no difference.
- **Permissions**: turning the switch on is when `ACCESS_LOCAL_NETWORK` is asked for (Android
  17), if it wasn't allowed already. Auto sync never asks on its own; denied, the switch says
  why and offers the system settings.
- **Auto-lock**: an auto sync doesn't count as use, as on a computer.

**Background sync is not in this step.** In the background the phone's vault is locked, and
applying a sync needs it open: a background sync would need the vault's key outside an
unlocked session (or a separate store of what to apply), which weakens the phone's model more
than the convenience is worth. If the user wants it later, it gets its own design, opt-in and
off by default, as decided.

## 6. Settings

- **Desktop**: in My devices, under "Let my devices find this computer": **"Sync
  automatically"**, with "With your devices on this network that sync automatically too, while
  the vault is unlocked. Conflicts, risky changes and more than 5 deletions a day still wait for
  you." Saved with the other Nearby settings (`nearby.json`, next to `reachable`).
- **Phone**: on the Devices screen, the same switch, with "When this app is open, with your
  devices on this network that sync automatically too."
- **Per device, not synced, and both must have it on.** Each device keeps its own switch; an
  auto sync happens between two devices only when both are on (the `auto` field above). So a
  shared or work computer can stay manual while the others sync among themselves. Syncing the
  setting through the device records would let one device turn it on everywhere, which is
  exactly what the user may not want on one of them.
- **With "Let my devices find this computer" off**, a device with auto on still starts auto
  syncs; it just can't be reached, so it connects to the others itself (section 3).

## 7. Security: what changes when nobody confirms

What a sync can do doesn't change: everything that needs a yes today still needs one, and an
auto sync never gives it. Two things change. The side that connects no longer has a user
watching (the side that answers never had one). And syncs come often, so a change spreads to
all the user's devices within minutes, before anyone looks.

| Threat                                                                     | What limits it                                                                                                                                                                                                                                                                                                       |
| -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A device of the user's, tampered with or buggy, pushes edits               | written as today on a device that answers a sync; each kept as a record with the items as they were before it, undone in a click; the toast says it happened; earlier versions stay in each entry; **new**: 100 changed items a day, then held                                                                       |
| The same device pushes deletions                                           | 5 a day from all devices together (unchanged); a kept backup before each sync's deletions; entries go to the recycle bin first                                                                                                                                                                                       |
| It pushes a host directive or variable that runs code                      | never written by an auto sync: held for the review and the system dialog                                                                                                                                                                                                                                             |
| It floods the history so the record of a bad change ages out               | records only for auto syncs that changed something; the changes limit bounds them per day; **recommended**: the history keeps up to 1,000 records instead of 100 (records hold no values and are small; the 256 MiB for copies stays)                                                                                |
| New passwords reach a device the user no longer trusts, faster than before | removing it, or marking a phone lost, ends its syncs here at once (a tombstone in the records), and the other devices learn of it at their next sync, which auto sync makes sooner. "Phone lost" already asks to change passwords only after marking it; the Remove dialog and the changelog note get the same order |
| Someone else on the network                                                | nothing new is announced or answered: the same rotating name, the same port that takes only a sync from one of the user's devices, `XXpsk0` with the own-device key. `auto` travels inside the encrypted session                                                                                                     |
| Auto syncs keep the vault open                                             | they don't count as use; locking ends them                                                                                                                                                                                                                                                                           |
| Turning auto sync on from another device                                   | the switch is local and never synced; no message changes it                                                                                                                                                                                                                                                          |
| A record edited to look like an auto sync, or the other way round          | records are sealed, as today                                                                                                                                                                                                                                                                                         |

**Not covered**, as in [vault-sync](vault-sync.md): a device that makes plausible edits within
the limits gets them written on the others. Auto sync makes that faster; the history, Undo and
the notices are the way back, and removing the device stops it.

**The "both on" rule is not a defence.** A tampered device can always ask for a sync by hand,
which a reachable device takes without its user, as today. The rule exists so that an honest
user's manual device isn't changed by routine syncs from the others. The boundary against a bad
device stays what it is: the vault unlocked, the device reachable, and the limits above.

## 8. Building it

Three PRs, each with its tests, in this order.

1. **Core** (`crates/sshkm-core`):
   - `p2p::protocol`: `Own.auto` (`serde(default)`, skipped when false).
   - `p2p::conversation`: an auto sync ends after the `Hello`s unless both say `auto`; on the
     side that connects it answers its own review with no choices, without showing it or asking
     the system dialogs; the changes limit (`sync/unattended.json`, like `unasked.json`);
     `SyncState.waits`; `SyncRecord.auto` (`serde(default)`, format stays 2: older versions
     read the record and ignore the field).
   - `sync::history`: keeps a record of an auto sync only when something changed; up to 1,000
     records.
   - `sync::auto` (new, no network, no clock of its own): which devices are due, quiet time,
     the 2 minutes, retries, who connects, what turned auto syncs away. One copy for the
     desktop and the phone.
2. **Desktop** (`src-tauri`, `src`):
   - `nearby/auto.rs`: a thread that feeds `sync::auto` from vault saves, the `~/.ssh` watcher,
     presence (devices appearing) and syncs ending, and starts syncs through the slot; "Sync
     now" waits for a running auto sync; `nearby_set_auto`; the setting in `nearby.json`.
   - UI: the switch, the device rows ("wait for you", "Didn't sync automatically", "only when
     you sync"), "Undo…" in the toast, the tray line, the notification, "Automatic" in the
     history; mocks (`?nearby=auto`).
   - Docs: `architecture.md`, `SECURITY.md` (Nearby), `PRIVACY.md` if it lists when data
     moves. A changelog note in en/ru/uz (a plain note: the switch is off by default).
3. **Phone** (`crates/sshkm-mobile`, `mobile/android`): the switch on the Devices screen and
   its permission, the 30-second browse on unlock and on coming to the front, the change
   trigger, the snackbar, the rows, "Automatic" in Sync history; a changelog note.

UI in PRs 2 and 3 follows CLAUDE.md: `design:design-system`, `design:ux-copy` in en/ru/uz,
then `design:accessibility-review` and `design:design-critique` on screenshots (the desktop's
mock backend, Android on this session's emulator), light and dark, in Uzbek.

**Tests**

- `sync::auto`, on a fake clock: a change makes devices due after 15 quiet seconds; edits keep
  pushing it back; 2 minutes between syncs with one device; a sync that wrote here makes the
  others due but not the one it was with; retries 1/5/15 minutes then none; busy → 5–30
  seconds; appearing after 2 minutes away, not on a new presence name; who connects by key,
  the other after 20 seconds; turned away → an hour.
- The conversation (`script.rs`, pipes): an auto sync between two new versions writes the safe
  part on both sides and leaves conflicts, risky changes and deletions past the limit, with
  `waits` right on both; no review or system dialog is asked; it ends after the `Hello`s when
  the other side's switch is off, and with an older `Hello` without `auto`, writing nothing and
  failing nothing on the side that answered; the changes limit holds a whole sync past 100; a
  sync by hand then shows exactly what waited; records: `auto` set, none when nothing changed;
  an older record without `auto` reads.
- Desktop (`nearby`): "Sync now" during an auto sync waits and runs; an Undo's hold makes auto
  syncs wait, and the Undo makes the others due; a lock ends an auto sync; auto syncs don't
  reset the auto-lock. `examples/nearby_peer.rs --sync --auto` as the other device. UI tests
  for the switch, the rows, the toast's Undo and the history label.
- Phone: unit tests for the trigger (unlock, to the front, a change, the 30 seconds, the switch
  off), the view models and the snackbar; a run on the emulator with `nearby_peer` as the
  computer.

## Compatibility

- One optional field (`Own.auto`). An older version never takes part in an auto sync and sees
  nothing of the attempt; syncs by hand between any versions are as before.
- `SyncRecord.auto` and `SyncState.waits` are `serde(default)`. A record keeps format 2. An
  older version that marks such a record undone writes it without `auto`, so it then reads as
  a sync by hand; nothing else changes.
- The setting is new and off, on every device, after the update.

## Questions for the user

Each with the recommendation the note is written for.

1. **Triggers.** Sync when one of your devices appears on the network and 15 seconds after a
   change here, at most once every 2 minutes with each device; no periodic sync.
   _Recommended as written._
2. **What it can't decide.** Write the changes nobody needs to look at and hold conflicts, risky
   changes and deletions past 5 a day for a sync by hand, rather than skip the whole sync.
   _Recommended: apply and hold._
3. **A new limit for unattended syncs.** At most 100 changed items a day from your other
   devices in automatic syncs; past it, that sync's changes wait for you. _Recommended: yes,
   100._
4. **Both devices on.** An automatic sync happens only between two devices that both have the
   switch on; each device has its own switch, not synced. _Recommended: yes._
5. **The phone.** Syncs automatically only while the app is open and unlocked (on unlock, on
   coming to the front, after a change there); no background sync in this step.
   _Recommended: foreground only._
6. **Telling you.** A toast with "Undo…" when the window is visible and something changed
   here; a system notification only when changes wait for you, at most once a day per device,
   never saying what; a tray line while they wait. _Recommended as written._
7. **History.** Keep a record only for automatic syncs that changed something, label them
   "Automatic", and keep up to 1,000 records instead of 100. _Recommended: yes._
8. **Sync by hand during an automatic one.** "Sync now" waits a moment for it and then runs,
   instead of saying the device is busy. _Recommended: wait._
9. **The vault stays lockable.** Automatic syncs don't count as use, so they never keep the vault
   unlocked, and locking stops them. _Recommended: yes._
10. **Order of work.** Three PRs: core, then desktop, then phone. _Recommended._
