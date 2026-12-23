# Sync history and Undo

Plan step 2 of own-device sync. Each device keeps a list of the syncs it took part in:
when, with which of the user's devices, and what each one changed here. From that list
the user sees one sync's changes and undoes it. It comes before step 3 (auto-sync on the
same network): once syncs happen without the user watching, Undo is the way back from one
they didn't see.

Status: approved on 2026-12-11 with the decisions at the end accepted as written, and three
additions written in below: what refers to an item that comes back under a new id follows
it, why `sync/undone-keys.json` needs no seal, and a record's copy goes when the record
does. The core PR's review then added, written in below: a copy's items bound to the record
by their hashes before the sync, new ids derived from the record so a second Undo brings
nothing back twice, more cases that are the user's choice (a later sync, a move or the bin
since, an added host given this computer's options), one lock over the history's files, a
record naming only the files a sync really wrote, and a server key's own line alone taken
out. The app PR (desktop screens) then settled the wording and placement below: the
summary's Undo sits under what changed here, not in the footer, and a record names its
device once ("Started on that device").

## In one paragraph

After a sync, the device writes a **record**: when, the other device, which side started
it, and per item what changed here (hosts, server keys, the vault's entries and folders:
added, changed with the names of the fields, deleted or moved to the recycle bin), the
conflicts and how they were settled, what waits, and what the other device said it
changed there. Ids, names and keyed hashes, no values. Next to the record, the vault's
items the sync changed or removed, **as they were before it**, in a small KDBX file
encrypted with the vault's secret, as the vault's backups are. **Undo** is the sync's own
three-way merge run once more on this device: "as it is now" against "as the sync left
it", with "as it was before the sync" as the other side. What nobody touched since goes
back; what changed since is the user's choice, item by item. Undo is a change like any
other and leaves the snapshots of the last syncs alone, so the next sync with each device
carries it there instead of bringing the old values back.

## What the user sees

- **After a sync**, the summary (`Summary` in `SyncDialog.tsx`) gets "Undo this sync…"
  under what changed here, when the sync was kept as a record.
- **My devices** gets "Sync history": the records, newest first. Each says when, with which
  device, who started it ("Started here" / "Started on that device"), and what changed here
  by kind ("Passwords: 1 added, 2 changed"), in two lines at most. A record that can't be
  read is listed, with why, and can't be opened. Opened, a record also says what the other
  device said it changed there.
  A record opens to its items by kind, each with what happened ("Changed: Password, URL",
  "Moved to the recycle bin"), the conflicts and how they were settled, what waits, and
  "Undo this sync".
- **Undo** shows what it will do before it does it: what goes back, what changed since
  with a choice per item, and what can't be undone and why. One button does it; then
  "Undone. Your other devices get this with their next sync.", or "Partly undone. …" when a
  part was left. The record says when it was undone, or that part of it was and the rest can
  still be ("Partly undone" in the list). The result, the list and the record follow one
  rule (below, _a part is done_). A preview that finds nothing left to write or to choose
  marks the record undone and says so.

A failure in any part is said apart from what was left as it is: "Couldn't be put back"
(an item Undo failed to write) is not "Changed while you looked, so left as it is" (an item
the user changed between the preview and the Undo). A part that couldn't be written at all
(the vault's that didn't save, `~/.ssh/config` or `known_hosts` changed meanwhile) says so,
and the rest still goes; that part stays to undo, and a later Undo of the record does only
it.

## A record

| Part        | What it holds                                                                                                                                                                                                                                                                                                                 |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Head        | format version (`2`; `1` had no parts undone on their own), id, when (RFC 3339, UTC), the other device's key and its name then, which side connected, the vault's root UUID                                                                                                                                                   |
| Hosts       | per host the sync added, changed or deleted here: its alias, the names of the options that changed, the block before (for a deleted host the whole block as it stood in `~/.ssh/config`, this computer's own options included) and after                                                                                      |
| Server keys | each key the sync added to `known_hosts`: host, port, type and the public key                                                                                                                                                                                                                                                 |
| Vault items | per entry or folder the sync added, changed, moved to the recycle bin, took out of it or deleted for good: its UUID, kind (login, environment, shared value, folder), what happened, the names of the fields that changed (`s:Password`, `s:DB_URL`, `group`), and its fields' keyed hashes before the sync and as it left it |
| Conflicts   | each conflict of the sync, hosts' and the vault's: id, kind, what each side did, the fields that differed, and how it was settled (this device's version kept, the other's taken, left for later, put off for the user here)                                                                                                  |
| Counts      | what changed here, by kind; what waits (conflicts left, changes put off here and there); devices learned of; and what the other device changed there (`Took`), or that it didn't say                                                                                                                                          |
| The copy    | the name of the KDBX file next to the record, when the vault's part has one                                                                                                                                                                                                                                                   |
| Undone      | when each part (hosts, server keys, the vault's) was undone, and when the record was, once no part is left                                                                                                                                                                                                                    |
| Seal        | HMAC-SHA256 of the rest, keyed with a key derived from this device's key (`Identity::derive_key`, a new label `sshkm sync history`)                                                                                                                                                                                           |

**No values.** No password, variable value, note, title, URL, username, 2FA secret or
attachment is in a record. The vault's items are named when the record is shown, from the
vault or from the copy. This is the rule `sync/` already keeps (ids, names, counts and
keyed hashes), with two additions that hold no secret: host blocks, which `~/.ssh/config`
holds in plain text anyway, and public server keys.

**Which syncs.** One where something changed on either side or something waits. A sync
that changed nothing anywhere leaves no record; My devices already says when each device
last synced.

**When it's written.** As soon as the files and the vault are written, before the last
message (`Applied`), so a sync that breaks off after writing still has its record. The
other device's counts are added when its `Applied` comes. When a write fails partway, no
`Applied` follows, and the record says the other device didn't say.

**Sealed.** A record that doesn't verify (edited, planted, or made under a device key this
device no longer has) is listed as "can't be read" and can't be undone. The copy is
authenticated by its own encryption and must open with this vault's secret and have this
vault's root. **Each of the copy's items is bound to the record**: it is used only if its
keyed hashes are the record's hashes of that item before the sync. A copy of another
record, or one put in its place, gives nothing: those items are listed as unavailable. The
folders a copy recreates around an item, and an entry's earlier versions in it, aren't
covered by those hashes; only someone who holds the vault's secret could make a copy that
changes them.

## Where it lives, how long

- `sync/history/<id>.json` and `<id>.kdbx` in the app's data folder, owner-only (0600, in
  the private `sync/` folder that already holds the snapshots); on the phone in
  `noBackupFilesDir/sync/history/`. Never in the vault, never in a copy of it, never
  synced, never sent.
- **30 days** (`fsutil::KEPT_DAYS`, as long as the kept backups) and **at most 1,000
  records** (`KEPT_RECORDS`): past either the oldest go first, each with its copy. An undone
  record stays until it ages out. An automatic sync ([auto-sync](auto-sync.md)) keeps a
  record only on a device where it changed something.
- **Copies together at most 256 MiB** (`MAX_COPIES`): past it a copy goes and its record
  stays. The first to go is the oldest copy of the day holding the most bytes among the days
  with more than one; once each day has one, the oldest day's. A busy day thins itself
  instead of pushing out the days before. Such a record still undoes the hosts, the server
  keys and the vault items the sync added; the preview says why the rest stays (`NoCopy`).
- **A new recovery key** re-encrypts the copies along with the backups; a copy that can't
  be rewritten is deleted, and its record can no longer undo the vault's part. The copies
  are rewritten under the history's lock (`history::reencrypt`), from listing them to the
  last rewrite, so none is kept or pruned in between. The app doesn't change the recovery
  key while a sync or Undo runs: a copy a sync made under the old secret and kept after
  would stay readable with the old key.
- **A copy never outlives its record.** When a record ages out, is pruned or is removed,
  its `.kdbx` goes with it, in the same step. A copy whose record is missing or doesn't verify
  is deleted by the next pruning, which runs whenever a record is kept or the list is read.
- **The vault removed from the device** (step 6) removes its history too, copies included.
- **One at a time.** Keeping, listing, reading a copy, pruning, marking undone, removing
  and re-encrypting the copies take one lock in the process, so a list read while a sync
  keeps its record never prunes the new copy.
- **Files that don't verify count apart**, at most 1,000 of them: newer files planted in the
  folder don't push a real record out. A record or copy is read only up to its size limit,
  and a copy only under a record's own id.
- **A new recovery key made on another device.** This device's copies are re-encrypted when it
  goes over to that key, at the unlock with its master password. One that can't be rewritten
  is deleted, as above: its record still undoes the hosts, the server keys and the vault
  items the sync added; what it changed or removed in the vault stays, and the preview says
  why (`NoCopy`, only when the record has such items).

## Where the earlier values come from

Undo needs, for each vault item the sync changed or removed, the item as it was before.
The record has none of it, by the rule above; it comes from **the copy**: the vault as the
sync found it, cut down to the entries and folders it changed or removed, with the folders
around them for their place. Each entry whole: its fields, its own earlier versions, its
attachments. It is made in memory from the snapshot `apply_sync` takes before it changes
anything (`Vault::snapshot`), written as KDBX 4 without compression (as the sync copy is,
so it is read with the same bounded reader), and kept only once the vault is saved.

**Why not the entry's history alone.** A changed entry's history does keep the version the
sync displaced, and the history still gets the version Undo replaces, as with any change.
But Undo can't rely on it:

- an entry deleted for good takes its history with it;
- folders have no history (a renamed or moved folder has no "before");
- the history drops versions past the vault's limit (10 by default; KeePassXC's
  maintenance too), and a later sync's union of histories, or a conflict kept, can push the
  displaced version out;
- finding the version again means matching its time and keyed hash.

So Undo would work for some items and not others. The copy holds what the vault's backups
hold already, fewer of the items, encrypted the same way.

## Undo

Undo works item by item, each a three-way merge against the record: what the sync left
(the snapshot), what is here now (this side), and the copy's version from before the sync
(the other side). For hosts the record's blocks play the copy's part.

| Since the sync, the item…                                                                                                                                                     | Undo                                                                                                    |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| wasn't touched                                                                                                                                                                | goes back to how it was before the sync                                                                 |
| changed only in fields the sync didn't touch                                                                                                                                  | the sync's fields go back, the later edits stay                                                         |
| changed in a field the sync changed too, was deleted, moved, put in or taken out of the bin (itself or with its folder), or a later sync touched it (a newer record names it) | the user's choice: "Keep as it is now" (chosen when they don't choose) or "Put back as before the sync" |

What "goes back" means, by what the sync did:

| The sync…                                                      | Undo                                                                                                                                                                                                                                                                                                                 |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| changed an entry                                               | its fields as before; the version it replaces goes into the entry's earlier versions                                                                                                                                                                                                                                 |
| added an entry                                                 | moves it to the recycle bin, never deletes it; one that something kept here still needs (a shared value an environment Undo doesn't touch uses) stays, and the preview says so                                                                                                                                       |
| moved an entry to the recycle bin                              | takes it out, back to its folder                                                                                                                                                                                                                                                                                     |
| took an entry out of the recycle bin                           | puts it back in the bin                                                                                                                                                                                                                                                                                              |
| deleted an entry for good                                      | brings it back from the copy **with a new id**, its earlier versions and attachments with it; a shared value comes back with the environments that used it, which that sync gave copies of its value and which now refer to it again, by its new id                                                                  |
| added a folder                                                 | deletes it if it is empty once the rest is done, else keeps it and says so                                                                                                                                                                                                                                           |
| renamed or moved a folder                                      | its name and place as before                                                                                                                                                                                                                                                                                         |
| deleted a folder                                               | brings it back from the copy, with a new id                                                                                                                                                                                                                                                                          |
| added a host                                                   | deletes its block (after a kept backup); one given options since (this computer's own, as `IdentityFile`) is the user's choice                                                                                                                                                                                       |
| changed a host                                                 | its options as before; this computer's own options (`IdentityFile` and the like), which a sync never touches, stay as they are                                                                                                                                                                                       |
| deleted a host                                                 | puts its whole block back, before `Host *`                                                                                                                                                                                                                                                                           |
| added a server key                                             | removes the line the sync wrote (that one host, that key; a line of the user's trusting the key for more hosts or by pattern stays) and notes the key as undone here (`sync/undone-keys.json`, see below): no sync adds it here again. If the user accepts it when `ssh` asks, it is theirs again, and the note goes |
| settled a conflict for the other device's version              | goes back like a change                                                                                                                                                                                                                                                                                              |
| settled a conflict for this device's version                   | nothing changed here, nothing to undo; the other version stays among the entry's earlier versions                                                                                                                                                                                                                    |
| put something off or left a conflict for later                 | nothing happened, nothing to undo                                                                                                                                                                                                                                                                                    |
| merged device, project or contact records, learned of a device | not undone: removing a device is My devices' own action, and projects are edited in Projects                                                                                                                                                                                                                         |

**Why a new id for what comes back from a deletion for good.** The device it was deleted on
keeps a removal record for the old id. By the merge rules (`docs/vault-sync.md`), an item
older than a removal record is deleted again by the next sync, and one changed after it is a
conflict on that device. Under a new id it is an added item everywhere, with nothing to ask.

**The new id is derived**, not drawn: keyed with this device's vault key over the record's
id and the old id (`Hasher::derive`). Undoing the same record again (after a crash before
it was marked undone, or a record file put back) finds the item back already and brings
nothing back twice. One brought back and deleted for good since has a removal record under
its new id: that counts as back too, so a replay doesn't bring it back for the next sync to
delete again.

**What refers to it follows the new id.** An entry is known by its id in a few places
outside itself, and each is pointed at the new id in the same change:

| What refers to the entry                                                                                       | After Undo                                                                                                                                                |
| -------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A project's record (`login:<id>`, `envid:<id>`)                                                                | the new id joins each live project that held the old one; an environment joins the one project that owned it. The record then syncs as any project change |
| Environments' variables that refer to a shared value (`{REF:P@I:<id>}`)                                        | point at the new id                                                                                                                                       |
| An environment's `.env` file bindings, all levels                                                              | kept on the entry itself (`sshkm.env.files`), so they come back with it                                                                                   |
| Where each bound file stands on this computer (`envs::files::SyncState`, app data, by environment id and file) | moved to the new id, so the file isn't taken for a conflict or written anew                                                                               |

What can't follow is said in the preview: a project that was removed since, or one that holds
another environment of the same part and stage now, doesn't take it back, and the entry
comes back in Personal. A finding the user dismissed in Audit about the old entry shows
again; nothing else is keyed by an entry's id.

**Undo is off** (with why) while the vault is locked, while a sync runs (one sync or Undo at
a time; a sync doesn't start while an Undo writes), and for a record already undone or one
that can't be read. The core refuses a part marked undone on its own: no hosts, keys or
vault items to undo (`VaultUndoOff::Undone`), whichever part it is. **The vault's part can't be undone** when the copy is gone or doesn't
open, or the record is of another vault: the preview says so, and the hosts' part still goes.

**Older records.** Undoing an older sync whose items a newer sync touched again: the newer
records name them (`history::touched_later`), and each is the user's choice, even when only
other fields changed since. Only the user's own later edits to other fields merge without
asking. No order is forced.

**Applying** goes as a sync's does:

- the vault is read again first; an item that changes while the preview is open is left
  alone, and said; one that can't be made (its id taken, as by an Undo of the same record
  at the same time) is said apart, as failed;
- the vault's part is one change in memory, dropped whole if it fails halfway or isn't
  saved (the database as it was before is put back in memory, so the next save doesn't write
  it), saved after a backup; a kept backup (`fsutil::keep_backup`) comes first when Undo
  moves entries to the bin or deletes folders. Where the environments' files stand follows
  an entry back under a new id in the same step (`EnvFiles::renewing`), before a round of
  them runs;
- `~/.ssh/config` and `known_hosts` are written only if they are as Undo read them
  (`ensure_revision`), with a kept backup first when hosts are deleted or server key lines
  removed;
- a part that fails leaves the others to go;
- **a part is done** when every item of it was written, was back already, or was kept by the
  user's choice ("Keep as it is now"); a part with nothing to do is done. It stays to undo
  when an item of it was skipped (changed while the user looked) or failed, when it couldn't
  be written (its file changed, the vault didn't save), or when the record is of another
  vault (for when that vault is open again). After every Undo the record is marked for the
  parts done, even when nothing was written, and it is undone once no part is left; a later
  Undo of it plans and does only the parts not marked, where a skipped item is the user's
  choice. Only the parts a record has are marked. An Undo that wrote something or settled a
  part leaves the record undone in part (`undoneParts.last`), which the result (`partly`),
  the list and the record say alike. On a retry after a crash between the vault's save and
  the mark, the vault's part is done already: the entries the sync added are in the bin by
  then, so they show as conflicts ("Keep as it is now" leaves them there, and the part is
  done).

**A record names what reached the disk.** `SyncStore::sync_write` says which files it
wrote (`Wrote`), each once it is saved. A sync that writes `~/.ssh/config` and then fails
still records its hosts; a file it didn't write isn't in the record.

**Confirmed in the page, no system dialog.** Undo writes only this device's own earlier
state, from a record sealed with this device's key and a copy only this vault opens. It
deletes no entry for good (entries go to the bin), and a host block only after a kept
backup. A risky host directive or variable that comes back is one this computer had.

**Undo isn't recorded.** It doesn't make a record of its own and can't itself be undone from
the history; what it replaced stays in the entries' earlier versions and the backups.

## How an Undo spreads

Undo leaves `sync/<device>.json`, the snapshot of the last sync with each device, alone. For
each device the next sync then sees an item **changed here** (by Undo) and **unchanged
there** since the last sync, so the device takes this one's version. The old values don't
come back: here is the side that changed.

> A and B sync, and B's new password for "Bank" comes to A. On A, Undo. When A and B next
> sync, A changed "Bank" back and B didn't touch it since, so B takes A's. Both have the
> earlier password; B's new one stays among the entry's earlier versions on both.

- **Through other devices.** C, which got the same change from B, takes A's version the same
  way when it syncs with A.
- **The other device changed it meanwhile**: a conflict in the next sync's review, as any.
- **Deletions.** What Undo deletes or moves to the bin is a deletion on the other devices:
  past 5 a day it needs a yes there (`MASS_DELETE`). Here it is the user's own act and isn't
  counted.
- **Risky changes.** A host directive or variable Undo brings back reaches the other devices
  as a change from another device: a risky one needs their review and system dialog.
- **Brought back with a new id**: an added item on every device.
- **Server keys don't spread.** `known_hosts` grows by syncs and shrinks only by hand on each
  device (decided in step 1), so an undone key stays on the devices that have it. Undo here
  keeps it from coming back here; undoing it there is the same on that device.

**`sync/undone-keys.json` isn't sealed.** Each line in it only keeps a sync from adding
one server key here. A line planted in it can do nothing more: `ssh` then asks about that
server's key on the first connection, as it does with no sync at all, and nothing is ever
added, changed or removed because of the file. A file that is too large (over 1 MiB) or
doesn't read counts as empty. Sealing it would protect nothing, so it stays plain JSON,
owner-only, like the rest of `sync/`.

## Safety

| Threat                                                   | What stops it                                                                                                                              |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Secrets left on disk by the history                      | records hold ids, names and keyed hashes; values only in the copy, encrypted with the vault's secret, re-encrypted with a new recovery key |
| Guessing passwords from a record's hashes                | keyed with a key derived from the device key, as the snapshots are                                                                         |
| A record planted or edited so that Undo writes something | sealed with a key derived from the device key; the copy opens only with the vault's secret and must have this vault's root                 |
| A script in the page pressing Undo                       | Undo writes only this device's own earlier state; entries go to the bin, never deleted for good; kept backups first; history kept          |
| Undo used to delete on the other devices                 | they count its deletions toward their daily limit                                                                                          |
| A copy built to exhaust memory                           | read with the sync copy's bounded reader (size, KDF bounds, no compression, XML scanned first)                                             |
| The history filling the disk                             | 30 days, 1,000 records, 256 MiB of copies                                                                                                  |

## The phone

- **Same core.** Records are made in the conversation and kept through `SyncStore`. The
  phone's side keeps them in `noBackupFilesDir/sync/history/` from the core PR on, so its
  syncs already have a history when it shows one.
- **The same Undo.** The preview, the writes and the rule for when a part is done are the
  core's (`sync/history/undo.rs`), used by the desktop and the phone alike. The phone
  writes its hosts through `HostStore::replace` at the revisions it read for the preview,
  with a kept backup of each file that loses lines (the host blocks, the server keys); a
  revision that changed since the preview leaves that part to undo (`hostsLeft`,
  `keysLeft`). It takes one task at a time: a sync or another Undo is refused while one
  runs (`Busy`).
- **After a new recovery key** the records' copies are re-encrypted with the vault, as on the
  computer; where one couldn't be, the preview says why the vault's changes stay (`noCopy`).
- **Its screen**: My devices → "Sync history" (and Undo in a sync's summary, until the
  sync is undone): the list, a record, the Undo preview with the choices, the result. The
  texts are the desktop's in the phone's terms ("this phone", Servers, Passwords). The
  preview is kept in the vault's session and dropped when it locks or the screen closes,
  without waiting for vault work; one worked out across either isn't kept. Back is off
  while the Undo writes, and what shows the vault reads it again even if the screen went.

## Compatibility

- **Nothing new on the wire.** The record is made from what a sync already exchanges; a peer
  of any version syncs as before.
- History starts with the update: syncs before it have no record.
- A record of a later format version is skipped (not shown, not undone, kept on disk) until
  it ages out. Format 2 added the parts undone on their own: a version of format 1 skips such
  a record instead of reading past them and undoing a part twice. A record marked by this
  version is rewritten in format 2.

## Code

Core (`crates/sshkm-core`):

- `sync/history.rs` (new): `SyncRecord` and its parts, the seal, and keeping, listing,
  pruning and marking undone in `sync/history/`, next to the snapshots' `conversation::store`.
- `p2p/conversation/sync.rs`: `talk` builds the record (hosts from `mine.hosts` against
  what was written, keys added, the vault's items from `VaultApplied`, conflicts with the
  decisions, counts), keeps it after the writes, and adds `there` after `Applied`.
  `SyncSummary` gets `record: Option<String>` for the summary's Undo.
- `p2p/conversation/side.rs`: `SyncStore::keep_record(record, copy)`, a default that keeps
  nothing (`examples/nearby_peer.rs` in its plain modes).
- `vault/sync/apply.rs`: `VaultApplied` gets `touched` (per item what happened, the fields,
  the keyed hashes before and after, by this vault's own ids) and `copy` (the cut-down
  KDBX), made from the snapshot it takes anyway.
- `vault/sync/undo.rs` (new): `Vault::undo_plan(copy, UndoOf { record, touched, later },
hasher)` runs `plan_sync`'s rules with the copy as the other side, the record's hashes as
  the snapshot, only the record's items whose copy matches their hashes before, the items
  later records touched asked, ids derived for what was deleted for good, and an entry to
  remove going to the bin; `Vault::undo_sync` makes it through `apply_sync`.
- `sync/hosts.rs`, `sync/host_keys.rs`: the hosts' Undo by `plan` the same way;
  `host_keys::merge` returns the keys it added (not only their count) and skips keys undone
  here.
- `vault/mod.rs`: `new_recovery_key_with(.., Some(data_dir))` re-encrypts the history's
  copies too, through `history::reencrypt` (under its lock).
- `vault/projects.rs`, `vault/envs/shared.rs`, `vault/envs/files.rs`: pointing a project's
  members, the references to a shared value and the files' state at an entry's new id.

App (`src-tauri`, `src`):

- `nearby/history.rs`: the commands `nearby_history`, `nearby_history_record(id)` (the
  items named, the copy opened for this one record), `nearby_undo_preview(id)`,
  `nearby_undo_close` and `nearby_undo(id, choices)`. The preview is planned after
  `Vault::refresh` and with the files' revisions read, passes `touched_later` to
  `vault_undo` and `undo_hosts`, and is kept in the app (dropped when the vault locks): the
  Undo does what was shown (`undo_parts`), and a part not written stays as it is
  (`vaultLeft`, `hostsLeft`, `keysLeft`) and to undo; `partly` says the record is undone in
  part. A preview with nothing left settles the record (`settled`). Then
  `sync-history-changed`, the
  vault's and projects' events, `EnvFiles::renewing` for entries back under a new id, and
  the `.env` files round, as after a sync. Registered in `build.rs` and `lib.rs`, mocked in
  `src/mocks/syncHistory.ts`.
- `nearby/mod.rs`: `Nearby::hold(Busy)` takes the conversation slot's place for an Undo or a
  new recovery key: a sync, another Undo or a new recovery key is refused until it ends
  (`claim_with` refuses too), with `ErrorCode::Busy`. `vault_new_recovery_key` holds it and passes the data folder
  to `new_recovery_key_with`, so the history's copies are re-encrypted with the backups.
- `AppSide::keep_record` (the derived key, then `sync-history-changed`) and
  `AppSide::undone_keys`.
- UI: `SyncHistoryDialog.tsx` (the list, a record, the Undo preview, the result; opened by
  `syncHistory.ts`), `SyncItems.tsx` (item titles and the host conflict table, shared with
  `SyncDialog.tsx`), `components/ui/Notice.tsx`, `SyncDialog.tsx` (Undo in the summary),
  `MyDevices.tsx` ("Sync history"), `model.ts`, locales.
- Docs: `architecture.md`, `SECURITY.md` (Nearby: the history, the copy, the seal),
  `PRIVACY.md` (what is kept on the device and for how long). A changelog note.

Core, shared by both (`crates/sshkm-core`):

- `sync/history/undo.rs` (new): `preview` (what an Undo would do, kept as `Pending`), `run`
  (each part through the device's writers: vault, hosts, server keys), the done-part rule
  and `settle`. The desktop's `nearby/history.rs` and the phone's run on it.

Phone (`crates/sshkm-mobile`, `mobile/android`):

- `device/history.rs` (new): `PhoneDevice::sync_history`, `sync_history_record(id)`,
  `undo_preview(id)`, `undo_close` and `undo(id, choices)` over UniFFI; the preview kept in
  the vault's session (`vault/mod.rs`); `SyncReport.record` for the summary's Undo.
- `history/` (new): `HistoryBridge` (Rust or, in a debug build with a `debug-history` file,
  made-up records), the view models and screens; `ui/components/Notes.kt` (notes in the
  desktop's Callout tones), `Choices.kt` (`ChoiceRow`, shared with the sync review),
  `Layout.kt` (`SectionHeading`); `DevicesScreens.kt` ("Sync history", Undo in the summary).

**PRs**: 1) core, with the phone keeping records; 2) app, UI, docs and changelog; 3) the
phone's screen, with the Undo moved into the core.

## Tests

Core:

- a record for each kind of change (hosts added, changed, deleted; keys added; each vault
  op; each way a conflict is settled; what waits); none for a sync that changed nothing; one
  kept when the connection breaks after the writes; `there` added after `Applied`; no value
  of the test vault anywhere in the record's JSON;
- the seal: an edited record and one sealed under another device key are refused;
- keeping: 30 days, 1,000 records, a copy past 256 MiB going before its record (the busiest
  day's first), an undone record kept, a later format skipped;
  a record's copy removed with it; a copy whose record is missing or doesn't verify removed
  by the next pruning;
- what refers to an entry brought back with a new id: an environment in a project, with a
  bound `.env` file and a reference to a shared value, deleted for good by a sync and then
  undone, is back in the same project with its binding, its file's state and its
  reference; a removed project is said in the preview and the entry lands in Personal;
- Undo, each row of both tables, for entries, folders and hosts; a later edit to another
  field kept; a field changed since asked; an item changed during the preview left alone;
- deleted for good: back with a new id, environments referring to it by that id; then a real
  two-vault sync through the copies' bytes: the other device takes it as added, no conflict;
- spreading: changes undone on A reach B with the next sync and don't come back; both files
  reopened, a second sync changes nothing; Undo's moves to the bin past 5 wait for a yes on B;
- server keys: undone, not added by the next sync, added again once accepted by hand;
- a new recovery key: the copies re-encrypted under the history's lock, the old secret
  opens none;
- another vault's record: the vault's part refused and left to undo, the hosts' part done.

Phone (`sshkm-mobile`): a record kept in a sync with the scripted computer side.

App: the commands over the core (`script.rs`); vitest for the list, a record and the
preview; screenshots from the preview's mock backend, light and dark, en, ru and uz.

## Decisions to confirm

1. Undo's values come from a small copy per record, encrypted with the vault's secret like
   the backups, not from the entries' own history alone (which can't bring back what was
   deleted for good, nor folders, and drops old versions).
2. An item changed since the sync: what doesn't overlap is merged, what does is the user's
   choice per item ("Keep as it is now" by default). One item never refuses the whole Undo.
3. Undo isn't itself recorded or undoable from the history; there is no Redo.
4. What a sync deleted for good comes back with a new id.
5. An undone server key is removed here and isn't taken again here; it stays on the other
   devices, as key removals never spread.
6. Records of devices, projects and contacts aren't undone.
7. Kept for 30 days, at most 1,000 records and 256 MiB of copies.
8. Undo is confirmed in the page, without a system dialog.
9. A sync that changed nothing on either side isn't recorded.
10. The phone keeps records from the core PR on; its screen comes in a later PR.
