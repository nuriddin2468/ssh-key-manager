# Syncing automatically on the same network

Plan step 3 of own-device sync. Today a sync happens when the user presses "Sync now" on one
device; the other device, if its vault is unlocked and it lets the user's devices find it,
takes part without its user. This step lets two of the user's devices sync on their own when
they are on the same network, with the rules every sync already keeps: what only one side
changed goes across, and whatever needs the user (conflicts, risky changes, many deletions)
waits for them. Step 2 ([sync history](sync-history.md)) came first so that a sync nobody
watched can be seen and undone.

Status: approved on 2026-12-14 with the recommended answer to each of the nine questions, now
listed under [Decided](#decided) at the end.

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
sync by hand. A daily limit on what a sync writes without this device's user bounds what one
device can push: every sync this device's user didn't start counts (decision 4). A sync
between two devices that already have the same vault sends no copy of it, so the syncs that
only echo a change cost a handshake. Each auto sync that changed something here is kept in
the history and can be undone, and the history and backups keep reaching as far back as they
do without auto sync. The user is told in a word, with "Undo…" one click away. The phone syncs
this way while the app is open, not in the background.

## 1. When an auto sync starts

| Trigger                                                                                                                                               | Decided | Why                                                                                                                                                                                                                            |
| ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **One of the user's devices appears** on the network: its key wasn't among those found for 2 minutes                                                  | yes     | covers this device unlocking (it starts browsing), the other unlocking (it starts announcing), waking from sleep and joining the Wi‑Fi; whatever either changed while apart goes across                                        |
| **Something changed here**: the vault was saved, `~/.ssh/config` or `known_hosts` changed (the app's watcher), an Undo, or a sync with a third device | yes     | a change reaches the other devices within a minute, without anyone pressing anything. A sync that wrote here makes the _other_ devices due, never the one it was with                                                          |
| Unlocking this device's vault                                                                                                                         | covered | unlocking starts presence; the other devices appear then                                                                                                                                                                       |
| Periodically (every N minutes) while both are present                                                                                                 | no      | every change here already triggers one, and the other device's changes trigger its own; a timer adds syncs that find nothing: a handshake and two manifests each, with the check below, and today a copy of the vault each way |

A device keeps, for each of the user's devices, whether a sync with it is **due**. A trigger
marks it due; a sync with that device that completes clears it. The app syncs due devices
that are present one at a time:

- **Quiet first**: 15 seconds after the last change here, so typing a password or editing
  several hosts makes one sync, not one per save.
- **At most one auto sync with a device every 2 minutes.** Changes during the wait make it
  due; it runs when the 2 minutes are up.
- **Retries** after a failure (unreachable, timed out, broken): 1, then 5, then 15 minutes,
  then only at the next trigger. After "busy" (the other device is in another conversation,
  so it hung up), a random 5–30 seconds.
- A device that **turns auto syncs away** (its switch is off, or its version doesn't know
  them) isn't tried again for an hour, or until it appears again or starts a sync itself.
- Rotating presence names don't count as appearing: the device is recognised by its key
  (`OwnKey::recognize`), as today.

**Echo syncs cost a handshake, not a vault copy (new, in the core PR).** With three devices,
one change makes A↔B write, then B↔C (B wrote), then C↔A, which finds nothing. A sync can't
tell that today before the copies cross: whenever both sides sync entries, each sends its
copy of the vault (`swap_vault`), up to 256 MiB, encrypted with the vault's key derivation on
each side, and only then plans. The core PR adds `vault: Option<String>` to `Manifest`
(`serde(default)`, left out when there is none): one digest over the digests of all this
side's items, the ones `Applied.vault` already carries (keyed with the key own devices share,
groups named through the pairs kept for that device). When both manifests carry one and they
are equal, both vaults hold the same items: no copy crosses, the vault's part is alike, and
each side's snapshot becomes its items as they are, as `agree` makes it when everything is
alike (so an edit both made the same way doesn't look like a conflict later). The manifests
already carry hosts, server keys and records, so C↔A costs a handshake and two manifests.
What waits for the next sync that carries a copy: the union of removal records
(`DeletedObjects`), which only matters for an item that comes back. A peer that sends no
digest gets the copies as today, and syncs by hand save the same.

**When, on a computer.** Auto syncs run while the app runs and the vault is unlocked: with the
window shown, or hidden with only the tray icon (Settings → Background). Nothing happens while
the app is quit or the vault is locked; sleep locks the vault, so after waking, the devices
sync once it is unlocked and they appear to each other. On battery or a metered connection
nothing changes: a sync starts only on the triggers above, never on a timer, and it moves data
only on the local network, never over the metered link.

Decided: the two triggers above, the limits as written (decision 2).

## 2. What it can't decide alone

The conversation already knows how to sync without a user: the side that didn't connect
writes the changes nobody needs to look at and puts off the rest, its snapshot untouched for
them, until its user syncs from it (`sync::choose`, `summary.deferred`). An auto sync does the
same on the side that connected: it answers its own review at once with no choices, shows no
review and no system dialog.

| What the sync holds                                                                        | In a sync by hand                              | In an auto sync, on both sides                                                        |
| ------------------------------------------------------------------------------------------ | ---------------------------------------------- | ------------------------------------------------------------------------------------- |
| Changes only one side made, within the limits                                              | written                                        | written                                                                               |
| Deletions within 5 a day from all other devices together (`MASS_DELETE`, `unasked.json`)   | written                                        | written, counted in the same daily limit                                              |
| Conflicts (hosts and the vault's items)                                                    | the user of the side that connected chooses    | left for later (`Settled::Later`): they come up in the next sync by hand              |
| Risky host directives and variables                                                        | the review, then the system dialog             | held (`deferred`)                                                                     |
| Deletions past the daily limit                                                             | "Delete them here too" in the review           | held                                                                                  |
| **New**: changes past the daily limit on what's written without this device's user (below) | on the side that answers: counted (decision 4) | counted; past it, held: all of that sync's changes, as deletions past their limit are |
| Entries when a vault is in a cloud folder, or the other side's version is older            | hosts only, and the summary says why           | the same                                                                              |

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

**A daily limit on what's written without this device's user (new; decision 4).** Today a sync
writes any number of changes, and the history, the backups and Undo cover them (decision 4 of
[vault-sync](vault-sync.md)). With nobody watching either side, a device whose vault was
tampered with could push edit after edit until the history's oldest records and the entries'
earlier versions are gone. The limit: **100 items a day** (hosts, server keys and the vault's
entries added or changed, from all the user's other devices together, kept in
`sync/unattended.json` like `unasked.json`). A sync that would pass it holds all its changes,
its snapshot untouched for them, and the device's row says "N changes wait for you" with
**Review**: a sync by hand from here, which writes them and lists them in its summary, with
Undo. Which syncs count was the user's choice between:

- **(a) Every sync this device's user didn't start**: the syncs it answers, by hand or
  automatic, and the auto syncs it starts. Only a sync its own user started by hand is exempt.
  This is the only form that bounds a tampered device, which can always ask for a sync by hand.
  Cost: it changes today's behaviour, with the switch on or off. After importing 300 entries
  on the laptop and pressing Sync there, the desktop holds them until its user presses Review;
  the laptop's summary says "300 changes wait for confirmation on Desktop. Sync from there to
  review them.", as it does for deletions today.
- **(b) Auto syncs only**: nothing changes for syncs by hand, from either side. Cost: it bounds
  what routine auto syncs carry (a runaway import, a bug), not a tampered device.

Decided: (a), every sync this device's user didn't start. A bulk import is rare and costs one
Review on each other device, while (b) would have widened the gap [vault-sync](vault-sync.md)
left open ("a device that makes many plausible edits"), because nobody watches either side
any more.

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
the side that answered shows nothing. No new message, no new intent (an older version would
turn an unknown intent away as a failed conversation).

**Never to an older version.** An older version doesn't send the field, but it would take an
auto sync for one by hand: answer it, show it, and fail when the other hangs up. So the
`Hello` also names a feature, `auto-sync/1`, and each device remembers per device whether
that device's `Hello` named it at the last sync between them, whoever started it
(`SyncState.knows_auto`). An auto sync starts only with a device that did: with any other it
ends after the handshake, before this device's `Hello`, and the other sees nothing. A device
put back to an older version is forgotten at the first auto sync after, which it sees once.
After both update, the first sync by hand between two devices teaches them; until then that
device syncs only when the user syncs. A sync by hand between versions is unchanged.

**One at a time.** An auto sync takes the same conversation slot as any sync (`Nearby::claim`)
and never takes it from anything:

| While this goes on                                                       | An auto sync                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A sync by hand, "Sync now" to all                                        | waits; the device stays due                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Pairing, adding a device, the QR code for a phone, "Show for 10 minutes" | waits: none starts here, and one another device starts is hung up on, which that device takes for busy. Turning the QR code or "Show for 10 minutes" on stops a running auto sync at its next step on the connection, so the phone or computer that comes for it finds the slot free                                                                                                                                                                                                                                                                                                                                                      |
| An Undo's preview or the Undo itself, a new recovery key (`hold`)        | waits; incoming auto syncs find this device busy. An Undo is a change here, so afterwards the other devices are due and get it within a minute                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| A chat                                                                   | runs as it does: chats are outside the slot                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| **The other way round**: the user presses Sync while an auto sync runs   | the sync by hand waits for it to end (usually seconds) and then runs, instead of failing with "busy", since the user didn't start what's in the way (decision 7). Its button shows that it waits. After 2 minutes (a big vault over slow Wi‑Fi) the auto sync is stopped as a cancel stops one, at its next step on the connection, never in the middle of a write; what the user started then runs. One not over 15 seconds after that fails as busy                                                                                                                                                                                     |
| A sync by hand's summary still open, or what the user started waiting    | waits, from either side: one another device starts is hung up on, as above                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| The vault locks (by hand, auto-lock, sleep)                              | the auto sync fails at its next step that needs the vault (`VaultLocked`), as a sync by hand does; a write under way finishes first. A lock here is no failure of the other device's: its row says nothing of it. Locked, this device has found none of the others, so after an unlock past 2 minutes each one found again appears and is synced with. What was due stays due through the lock: a change whose sync it cut off, or one still in its quiet time (edit, then close the lid), goes once the device is found again. Switched off, nothing stays due. Auto syncs **don't count as use**, so they never keep the vault unlocked |

## 4. What the user sees

The texts below are the ones `design:ux-copy` settled in English, Russian and Uzbek: the
desktop's in PR 2, the phone's in PR 3.

**Desktop**

- **After an auto sync that changed something here or left changes waiting**, while the
  window is visible: the toast a sync started on another device already shows, "Synced with
  {{peer}}", its description first "{{count}} changes wait for you" when something waits, then
  the summary line ("Passwords: 1 changed"), at most three lines (the history has the rest).
  When it changed something here it has **Undo…**, which opens that sync's Undo preview; a
  sync another device started gets the same Undo… when its record is kept. Nothing when only
  the other device changed something, nothing when the window is hidden: the history has it.
- **When something waits for the user**: the device's row in My devices, "{{count}} changes
  wait for you", and its Sync button reads **Review** (the same sync by hand, which shows what
  waits); a line in the tray menu, "Changes from {{peer}} wait for you" ("Changes from
  {{count}} devices wait for you" for several), opening My devices; and, when the window isn't
  in front, one system notification per device a day (by the local date, kept across
  restarts in `nearby.json`), "Changes from {{peer}} wait for you in My devices", never
  saying what (as the chat's notifications).
- **When auto syncs with a device keep failing** (three tries in a row while it is present):
  its row says "Didn't sync automatically: {{reason}}", the reason short: "can't reach it",
  "it stopped answering", "the connection broke", "its app needs updating", "its vault is
  locked" or "something went wrong". Not a toast each time: it retries on its own. A device
  that hangs up at once is taken for busy three times, then counts as failing: a device whose
  shared key is none this one knows hangs up the same way, before the
  handshake, so only an auto sync takes a hang-up for busy; a sync by hand or pairing says
  the connection broke, as before. The note goes
  when the device leaves: the page reads the rows again whenever a device comes or goes.
- **A device that turns auto syncs away** (its switch is off): its row says "Syncs only by
  hand: automatic sync is off there".
- **A device auto sync hasn't learnt about** (no sync with it since this version,
  `knows_auto` unknown): no auto sync ever dials it, and its row says "Syncs automatically
  after one sync by hand", with the row's Sync button as the way. Never the failure text of
  an older app for it: nothing was tried. Once a sync has taught both sides, the row reads as
  any other.
- **A device whose app doesn't know auto sync** (a sync since this version showed its `Hello`
  without `auto-sync/1`, `knows_auto` no: an older desktop, or the phone until PR 3): its row
  says "Syncs only by hand: its app needs updating", so the promise above isn't left standing.
  Its first sync after updating makes it "yes" by itself.
- **Only what's true while it's on**: with this computer's switch off, no row says anything of
  auto syncs; what waits still shows.
- **History**: a record gets `auto: true`. The list and the record's header say "Automatic"
  where they say "Started here" or "Started on that device". Everything else (items, Undo) is
  as for any record.
- **Which syncs leave a record**: an auto sync keeps one only when it changed something here
  (section 8). One that changed nothing here, or only found the same items still waiting, keeps
  none, so repeated tries don't fill the history; what waits is in `SyncState.waits`.

**Phone**: the same on its screens, in the same words.

- **A snackbar** on whatever screen is in front (one host for the whole app), after an auto
  sync that changed something here: "Synced with {{peer}}: {{count}} changes" with **Undo…**,
  which opens that sync's Undo preview. When it changed nothing here but left changes waiting:
  "Changes from {{peer}} wait for you in My devices" with **Open**, once per device until the
  vault locks; on My devices itself without Open, so a screen reader hears of the row that
  changed (WCAG 4.1.3). Nothing for a sync a
  computer started: the phone is reachable only on its Devices screen, which shows that sync
  as before.
- **The Devices screen's rows**: what waits (the Sync button reads **Review**, described as
  "Review changes from {{name}}"; otherwise "Sync with {{name}}", as on a computer), what failed (only while the device is here), the devices
  that turn auto syncs away or need updating, and those not yet taught (with their Sync
  button). Each note is a line under the row's subtitle with a small icon, in the warning
  colour for what waits or failed.
- **Sync history**: "Automatic" in the list's line and the record's header.
- No system notifications: it syncs only while the app is open.

## 5. The phone

**Decided: the phone auto-syncs only while the app is open and unlocked (decision 5).**

- **When**: the vault unlocks, or the app comes to the front with the vault unlocked; and 15
  seconds after a change on the phone, while it is open. "The front" is the app's own screens:
  autofill's over another app doesn't count. Each time it browses
  (`NsdManager`, the multicast lock on Android 10–13) for up to 30 seconds and syncs with each
  of the user's devices it finds that has auto sync on, one at a time, then stops browsing. A
  device it found that is due within 2 minutes (the 2 minutes between syncs with one device)
  keeps it browsing till then, so a change made soon after a sync still goes while the app is
  open; one due later waits for the next unlock, front or change. A change, or the app coming to
  the front, while it browses has it ask again and browse on for 30 seconds from then.
- **The phone connects; computers don't need to reach it.** It stays reachable only while its
  Devices screen is open, as decided in step E. So a computer's changes reach the phone when it
  is opened next, which is when they're needed.
- **Battery and data**: no wake lock, no background work, no browsing past the 30 seconds but
  for a device due within 2 minutes. A sync is local traffic and never uses mobile data, so a
  network Android calls metered (another phone's hotspot) makes no difference.
- **Permissions**: turning the switch on is when `ACCESS_LOCAL_NETWORK` is asked for (Android
  17), if it wasn't allowed already. Auto sync never asks on its own; denied, the screen's own
  note says why, above the switch, with Open settings (one message for both).
- **Switching apps**: coming to the front browses only if the last browse that ran its course
  ended more than 2 minutes ago (one cut short by leaving doesn't count), and a device synced in the last 2 minutes isn't synced again (the limit per
  device, section 1). Going back and forth between apps doesn't browse and sync each time.
- **Auto-lock**: an auto sync doesn't count as use, as on a computer.
- **What the user is looking at comes first** (section 3): no auto sync starts while a sync's
  summary or review is on the Devices screen, the QR scanner or the codes are open, or an Undo
  preview is; once they close, it browses again. Opening the scanner or the codes stops a
  running auto sync, the phone's or a computer's. A sync by hand (or an Undo) waits for one already running, as on a
  computer, and is turned away as busy only after the 2 minutes and 15 seconds; a computer's
  auto sync that comes while the user's own one shows is hung up on as busy.
- **Locking** ends a running auto sync and the browse, and keeps what was due for the next
  unlock. An auto sync the app stops (a lock, leaving the app, the scanner) ends as called off,
  however the hang-up shows: nothing is held against the other device. Its cancel stands from
  when the sync has the phone's one turn; the core then asks the app whether it still takes the
  sync, so a stop just before it is not lost. While locked nothing is dialled; with the switch off the phone neither browses nor
  sends its own-device identity for an auto sync.
- **Starting with it on**: the 15 seconds after turning the switch on (section 6) are only
  for the user's switch; an app that starts with the switch already on syncs with the devices
  it finds at the first unlock.

- **The time the phone sleeps counts**, in the 2 minutes and in all the other waits. The
  schedule's clock goes on in deep sleep (`now` in `device/auto.rs`), which Rust's `Instant`
  doesn't on Android and iOS.
- **The iPhone** does the same with what iOS has: Bonjour to browse, and no way for the app to
  tell whether local network access is allowed. Leaving the app always locks the vault, so
  opening it is the one trigger besides a change. [ios.md](ios.md#3-one-of-my-devices) has the
  rest.

**Background sync is not in this step.** In the background the phone's vault is locked, and
applying a sync needs it open: a background sync would need the vault's key outside an
unlocked session (or a separate store of what to apply), which weakens the phone's model more
than the convenience is worth. If the user wants it later, it gets its own design, opt-in and
off by default, as decided.

## 6. Settings

- **Desktop**: in My devices, under "Let my devices find this computer": **"Sync
  automatically"**, with "While the vault is unlocked, with your devices on this network that
  have it on too. Anything that needs your choice waits for you." Saved with the other Nearby
  settings (`nearby.json`, `auto`, next to `reachable`).
- **Turning it on starts no sync.** It changes what the next trigger does (section 1): a device
  appearing, a change here. Nothing is due from before it was on, so a sync waits for one.
  With announcing off, turning it on starts browsing; the devices found in the 15 seconds
  after count as there all along, not as appearing. What changes here in those seconds still
  makes them due, as at any time.
- **Only devices that know auto sync are dialled.** A device whose last sync with this one
  didn't show the feature (`knows_auto`) is never synced with automatically; its row asks for
  one sync by hand (section 4). The app never starts that sync itself to teach it: a sync the
  app starts isn't one the user started, and taking it for one would let it past this side's
  daily limit (decision 4). Only a sync the user pressed counts as by hand.
- **Phone**: on the Devices screen, under the hint and above the rows, the same switch, with
  "While this app is open and the vault is unlocked, with your devices on this network that
  have it on too. Anything that needs your choice waits for you." When Android doesn't allow
  local network access, the screen's note above it says so with Open settings; the switch
  adds no second message.
- **Per device, not synced, and both must have it on.** Each device keeps its own switch; an
  auto sync happens between two devices only when both are on (the `auto` field above). So a
  shared or work computer can stay manual while the others sync among themselves. Syncing the
  setting through the device records would let one device turn it on everywhere, which is
  exactly what the user may not want on one of them.
- **With "Let my devices find this computer" off**, a device with auto on still browses for the
  user's devices while its vault is unlocked (browsing announces nothing; today both stop
  together) and starts auto syncs; it just can't be reached, so it connects to the others
  itself (section 3).

## 7. Security: what changes when nobody confirms

What a sync can do doesn't change: everything that needs a yes today still needs one, and an
auto sync never gives it. Two things change. The side that connects no longer has a user
watching (the side that answers never had one). And syncs come often, so a change spreads to
all the user's devices within minutes, before anyone looks.

| Threat                                                                     | What limits it                                                                                                                                                                                                                                                                                                       |
| -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A device of the user's, tampered with or buggy, pushes edits               | written as today on a device that answers a sync; each kept as a record with the items as they were before it, undone in a click; the toast says it happened; earlier versions stay in each entry; **new**: at most 100 items a day written without this device's user, then the rest waits (decision 4)             |
| The same device pushes deletions                                           | 5 a day from all devices together (unchanged); a kept backup before each sync's deletions; entries go to the recycle bin first                                                                                                                                                                                       |
| It pushes a host directive or variable that runs code                      | never written by an auto sync: held for the review and the system dialog                                                                                                                                                                                                                                             |
| It floods the history so the record of a bad change ages out               | at most 100 unattended items a day, syncs by hand it asks for included, so at most 100 such records a day: with up to 1,000 records (section 8) the record of a bad change stays at least 10 days, and copies thin by day, not oldest first                                                                          |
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
device stays what it is: the vault unlocked, the device reachable, and the limits above; the
changes limit counts the syncs by hand it answers too (decision 4).

## 8. How far back Undo and the backups reach

Auto syncs write far more often than syncs by hand, and each way back is bounded by a count or
by bytes:

| Way back                            | Bound today                                                        | What fills it                                                                                                          |
| ----------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| Sync history (Undo)                 | 30 days, 100 records                                               | each sync that changed something on either side, or left something waiting                                             |
| A record's copy (Undo's vault part) | 256 MiB together, newest kept; past it the oldest records go whole | the items a sync changed or removed, as they were before it, with their earlier versions and attachments (`undo_copy`) |
| Rotating backups of the vault       | the 20 newest saves                                                | every save: the user's own edits and every sync that wrote                                                             |
| Kept backups (before deletions)     | the first of each day for 30 days, and the 16 newest               | each sync that deletes                                                                                                 |

A copy is not the vault: it holds only what that sync changed or removed. Its size follows
those entries, a few KiB to tens of KiB for a handful of logins, and much more only when they
carry large attachments. The vault's size matters for the rotating backups, not for copies.

Worked out for three devices, a "change" being what one sync carries (edits within 15
seconds), each reaching the other two devices once:

| Under auto sync, today's rules | Typical: 2 MiB vault, no large attachments, 10 changes a day | Large: 50 MiB vault, the changed entries carry a 10 MiB attachment, 30 changes a day |
| ------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------------------------------ |
| Records                        | about 13 a day per device: 100 reach back about 7 days       | about 40 a day: about 2½ days                                                        |
| Copies                         | tens of KiB each: the 256 MiB never binds                    | 10 MiB or more each: about 25, about a day; and each record goes with its copy       |
| Rotating backups               | about 10 saves a day: 20 reach back 2 days                   | about 30 saves a day: under a day, 1 GiB on disk                                     |
| Kept backups                   | 30 days, unchanged                                           | 30 days, unchanged                                                                   |

**Decided, so that auto sync doesn't shrink the window (decision 8):**

1. **Records only where there is something to undo.** An auto sync keeps a record on a device
   only when it changed something there. One that changed only the other device has nothing
   to undo here; the other device keeps its own record. Syncs by hand keep theirs as today.
2. **Up to 1,000 records**, for the same 30 days. Records hold no values and take hundreds of
   bytes to a few KiB each. With rule 1, that is about 7 a day per device in the typical case
   and 20 in the large one, so the 30 days bind, not the count, up to about 33 a day.
3. **A copy goes without its record, and copies thin by day.** Past the 256 MiB, a copy goes
   and its record stays: it still undoes its hosts, server keys and the items it added, and the
   preview says the vault's changes can't be put back (`noCopy`, as after a new recovery key).
   The copies that go first are the oldest of the day holding the most bytes, each day keeping
   its newest copy while the budget allows. A busy day thins itself instead of pushing out
   yesterday's. In the large case, one copy a day reaches back about 25 days.
4. **Auto syncs' backups rotate on their own.** An auto sync's save keeps its backup of the
   vault in a rotation of its own (`<vault>.<time>.auto.bak`), at most one an hour, the 10
   newest. The 20 backups of the user's own saves and syncs by hand then reach as far back as
   without auto sync, and the auto ones at least 10 hours. Disk: up to 10 more copies of the
   vault (500 MiB for a 50 MiB vault).
5. Kept backups stay as they are: the first of each day already stays 30 days.

With these, Undo reaches back the full 30 days in both cases, for everything but the vault's
part of syncs whose copies were thinned (large attachments only), and the user's own rotating
backups are untouched by auto syncs.

## 9. Building it

Three PRs, each with its tests, in this order.

1. **Core** (`crates/sshkm-core`):
   - `p2p::protocol`: `Own.auto` (`serde(default)`, skipped when false).
   - `sync::Manifest.vault`: the digest of all the vault's items; equal on both sides, no copy
     crosses (section 1).
   - `p2p::conversation`: an auto sync ends after the `Hello`s unless both say `auto`; on the
     side that connects it answers its own review with no choices, without showing it or asking
     the system dialogs; the changes limit (`sync/unattended.json`, like `unasked.json`),
     counting every sync this device's user didn't start; `SyncState.waits`;
     `SyncRecord.auto` (`serde(default)`, format stays 2: older versions read the record and
     ignore the field).
   - `sync::history`: an auto sync keeps a record only when it changed something here; up to
     1,000 records; past the copies' budget a copy goes without its record, the busiest day's
     oldest first (section 8).
   - `fsutil`: a rotation of its own for the backups auto syncs take (one an hour, the 10
     newest), which `Vault::save` uses when an auto sync saves.
   - `sync::auto` (new, no network, no clock of its own): which devices are due, quiet time,
     the 2 minutes, retries, who connects, what turned auto syncs away. One copy for the
     desktop and the phone.
2. **Desktop** (`src-tauri`, `src`), done:
   - `nearby/auto.rs`: a thread that feeds `sync::auto` from vault saves, the `~/.ssh` watcher,
     presence (devices appearing) and syncs ending, and starts syncs through the slot; "Sync
     now" waits for a running auto sync; `nearby_set_auto`; the setting in `nearby.json`.
   - `nearby/presence.rs`: with auto on, browsing for the user's devices goes on while the
     vault is unlocked even when announcing is off.
   - UI: the switch, the device rows ("wait for you" with Review, "Didn't sync
     automatically", "only by hand", "after one sync by hand"), "Undo…" in the toast, the tray
     line, the notification, "Automatic" in the history; mocks (`?nearby=auto`).
   - The backups of `~/.ssh/config` and `known_hosts` an auto sync takes rotate apart, one an
     hour, as the vault's do (`save_auto`).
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
  failing nothing on the side that answered; the changes limit holds a whole sync past 100, on
  the side that answers a sync by hand too; a sync by hand then
  shows exactly what waited; records: `auto` set, none when nothing changed here; an older
  record without `auto` reads.
- No copy for alike vaults: two devices with the same vault sync with no `Bytes` message on the
  pipe and their vault snapshots unchanged; after one entry changes on one side, the copies
  cross and it goes across; a peer whose manifest has no digest gets the copies as today.
- The way back (`sync::history`, `fsutil`): past the copies' budget a copy goes and its record
  stays, undoing hosts, keys and added items, with `noCopy` for the rest; a day of large copies
  thins itself and leaves each earlier day's newest copy; 1,000 records; auto syncs' backups
  rotate apart, one an hour and the 10 newest, and leave the 20 of the user's own saves as
  they were.
- Desktop (`nearby`): "Sync now" during an auto sync waits and runs; an Undo's hold makes auto
  syncs wait, and the Undo makes the others due; a lock ends an auto sync; auto syncs don't
  reset the auto-lock. `examples/nearby_peer.rs --sync --auto` as the other device. UI tests
  for the switch, the rows, the toast's Undo and the history label.
- Phone: unit tests for the trigger (unlock, to the front, a change, the 30 seconds, the switch
  off), the view models and the snackbar; a run on the emulator with `nearby_peer` as the
  computer.

## Compatibility

- Two optional fields, `Own.auto` and `Manifest.vault`, and a feature, `auto-sync/1`. An older
  version never takes part in an auto sync and sees nothing of the attempt: none starts with a
  device until its `Hello` at a sync named the feature (section 3). With it, syncs by hand send
  the vault copies as before. Between new versions, alike vaults send none.
- After the update, auto sync starts with a device only after one sync by hand with it, which
  shows both have the new version.
- `SyncRecord.auto`, `SyncState.waits` and `SyncState.knows_auto` are `serde(default)`. A record keeps format 2. An
  older version that marks such a record undone writes it without `auto`, so it then reads as
  a sync by hand; nothing else changes.
- The setting is new and off, on every device, after the update.

## Decided

The user's answers of 2026-12-14, each the recommended one. The order of the PRs (section 9)
was ours to settle.

1. **Both devices on.** An auto sync happens only between two devices that both have the switch
   on; each device has its own switch, not synced.
2. **When.** When one of the user's devices appears on the network, and 15 seconds after a
   change here; at most once every 2 minutes per device; no periodic sync.
3. **What it can't decide.** It writes what needs nobody and holds conflicts, risky changes and
   deletions past 5 a day for the user, rather than skip the whole sync.
4. **A limit on what's written without the user: 100 items a day**, for every sync this
   device's user didn't start, by hand or automatic (option (a)). A big import then waits for
   one Review on each other device.
5. **The phone** syncs automatically only while the app is open and unlocked; no background
   sync in this step.
6. **Telling the user.** A toast with "Undo…" when something changed here and the window is
   visible; a system notification only when changes wait, at most once a day per device; auto
   syncs marked "Automatic" in the history.
7. **A sync by hand during an automatic one** waits a moment and runs, rather than saying the
   device is busy.
8. **The way back.** Auto syncs keep a record only when they changed something here; up to
   1,000 records instead of 100; a copy that doesn't fit goes without its record, the busiest
   day's first; auto syncs' vault backups in a rotation of their own.
9. **The vault still locks.** Automatic syncs don't count as use, and locking stops them.
