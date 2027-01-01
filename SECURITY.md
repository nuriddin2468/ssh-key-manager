# Security

SSH Key Manager handles private keys, so its design keeps the attack surface small.

## Security model

- **Private keys never reach the UI.** The webview only receives metadata and public keys.
  Decrypted keys exist only inside the Rust process, are zeroized when dropped, and are
  passed straight to `ssh-agent`, and only to one that runs as you or as the system: on
  macOS and Linux the app asks the system which user serves the socket in
  `SSH_AUTH_SOCK` before it sends anything, and on Windows who serves the pipe.
- **Key passphrases are not stored**, unless you save them in the password vault. They
  travel from the form to the Rust process for one operation and are held in
  `secrecy::SecretString`. They are never logged. Adding a passphrase to a key that has
  none, or removing one, is confirmed in a system dialog, and so is writing an
  encrypted key out without one in the key converter.
- **Imported keys hold nothing but the key.** The key file is picked in a system dialog
  the app opens itself. A file with anything after the key, or one
  that isn't a well-formed key, is refused; the app writes the key and its public line
  out again rather than copying the file. Names OpenSSH reserves (`authorized_keys`,
  `rc`, `config`, …) are refused in any letter case. Keys that ask for more than 1024
  bcrypt rounds are refused before decrypting.
- **The password vault** (optional) is a standard KeePass file, `vault.kdbx`, in the
  app's data folder or a folder you choose.
  - Format: KDBX 4.1 with Argon2id key derivation and ChaCha20 encryption; password
    fields are additionally protected inside the file, as KeePass does.
  - Its password is a random 256-bit recovery key shown once when the vault is made.
    The master password does not encrypt the database directly: it opens a copy of
    the recovery key kept in `vault.keys`, encrypted with XChaCha20-Poly1305 under a
    key derived with Argon2id (128 MiB, 3 passes). There is no way back without the
    master password or the recovery key. Losing or damaging `vault.keys` loses
    nothing: the lock screen then asks for the recovery key, which opens the database
    alone and writes a new `vault.keys` (a damaged one is kept next to it, as
    `vault.keys.damaged-<time>`). A `vault.keys` written by a newer version of the app
    is left alone: the app asks to be updated instead of offering recovery.
  - Master password checks run one at a time, in whichever window or for whichever
    action they are made (unlocking; exporting, a new master password or recovery key,
    device unlock, adding an own device), and so do attempts with the recovery key or a
    KeePass file's password. After three wrong ones in a row, the next attempt is
    refused until a wait has passed: 1 second, doubling up to 30 seconds; a right one
    resets the count. The count is kept in memory and starts again with the app. It
    slows guessing through the app; someone with a copy of `vault.keys` is slowed only
    by Argon2id.
  - While unlocked, the decrypted database is held only by the Rust process and is
    dropped when the vault locks: on request, after inactivity (time the computer
    slept counts as inactivity), after sleep, when the screen locks, and optionally
    when the window is minimised or closed. With **Settings → Background**
    on, closing the window only hides it and the app goes on in the tray (the menu bar
    on macOS), so browser autofill keeps working; the vault then locks by the same
    rules, and the tray menu shows whether it is unlocked and locks it. Showing an
    entry or its 2FA code doesn't
    count as activity, so it doesn't keep the vault open. Lists and details sent to the
    interface carry no passwords or 2FA secrets; a password (or a key's passphrase)
    reaches the interface only when you choose to reveal it. A 2FA secret never does:
    only the current code, computed in the Rust process. Ten secrets (shown, or
    copied from the main window: passwords, secret variables, the vault's side of an
    import's comparison, a secret field of a sync's conflict) go without asking in a
    row, then one more every six minutes, about ten an hour; each one past that is
    asked for in a system dialog that names it, so the page can't read the vault out
    one secret after another.
  - Copying a password, a 2FA code or the recovery key goes from Rust straight to the
    clipboard, marked so clipboard history (and Windows' cloud clipboard) skip it, and
    is cleared after 30 seconds by default if nothing else was copied. Locking the vault
    or quitting the app clears it at once.
  - The secret generator on the Tools page makes its passwords, tokens and keys in Rust
    from the operating system's random number generator, as the vault does. It shows
    the value it made; copying it, or a `.env` line, an `export` or a connection URL
    around it, goes back through Rust to the clipboard in the same way. Nothing it makes
    is kept unless you save it to the vault, which needs the vault unlocked.
  - Changes are written atomically and the previous file is backed up (20 copies,
    still encrypted). A change to nothing but a paired browser's keys takes no backup,
    so the daily key change doesn't push out the backups taken before real changes. A
    write over a change made elsewhere is refused and saved as a separate copy; a write
    over key slots changed elsewhere is refused.
  - Key derivation settings read from `vault.keys` or a `.kdbx` header (memory, passes
    and lanes; each lane is a thread started for every quarter of every pass) are
    capped before use, so a tampered file can't make unlocking run for hours. A
    KeePass file's header is validated strictly before the file is parsed, and KeePass 1
    (`.kdb`) files are refused. A vault file replaced by one its key doesn't open locks
    the vault; a file that doesn't open isn't decrypted again until it changes.
  - The screen lock is noticed on macOS and Windows. On Linux it is noticed through
    systemd-logind: the session's `Lock` signal (which `loginctl lock-session` sends)
    and its `LockedHint` (which GNOME, KDE, Cinnamon, MATE, Xfce and light-locker set);
    without logind, through the desktop's screensaver service. A locker that tells
    neither, such as swaylock or i3lock started from a key binding, isn't noticed:
    there the vault locks after inactivity or sleep only.
  - A new recovery key on the screen (after making the vault, or in Settings) goes
    when the vault locks. Until you confirm it's saved, the app reminds you after each
    unlock, and keeps only a note of the vault's id meanwhile. Only the app sets that
    note, when it makes a key; the page can only clear it. The key is shown again only
    when you ask and say yes in a system dialog, every time: then it is read from the
    unlocked vault, whose password it is.
  - A 2FA secret the app can't make codes for (HOTP, a period of 0 or over 5 minutes,
    fewer than 6 or more than 10 digits), from an import, a contact or a KeePass file,
    is refused or kept as unreadable instead of crashing the app.
  - A new recovery key re-encrypts the app's backups, conflict copies and the copies its
    sync history keeps, so the old key stops opening them. While that goes on, `vault.keys`
    holds both keys, each encrypted under the master password, so a change cut short leaves
    a vault that opens with it; the next unlock with the master password finishes the
    change. In the app's own folder the old key then goes from `vault.keys`.
    - In any other folder it stays there until the next change, marked as the one before:
      another computer with that folder, offline meanwhile, may still save the vault under
      it. The vault then opens all the same, and the next save puts it back under the new
      key; until then the old key opens that file. A backup a sync took of it meanwhile goes
      under the new key with the next change. An unlock alone writes nothing: the file may
      also be the one from before the change, with the new one still on its way.
    - After a loss a file under the old key may be the lost device's. So a key made without a
      lost device that has the one before ends that one: `vault.keys` then holds it
      only under the new one, to know it by, and the master password opens no file under it.
      The app takes such a file only from a user who types the old key, each time.
    - Nobody gets to read anything new. The old key is encrypted there under the master
      password, and with a key derived (HKDF) from the new one: only those two, and device
      unlock through the new one, get to it. The old key never leads to the new one. But
      until the next change, unless the new key was made after a loss, whoever has the old
      key and can write to the folder can still put a vault of theirs there, which opens as
      such a late save.
    - The app can't tell a folder that Syncthing or a network drive shares from any other,
      so every folder but its own counts as shared here. If the folder brings only one of
      the two files, or an older `vault.keys`, the app says that they may still be syncing;
      the recovery key the vault is under opens it, so save a new one right away. If the app
      ended before it showed that key, only the newer `vault.keys` helps.
    - The vault can go back under the old key, and nothing says so: for example if both files
      come from before the change, if the user opens a late save with the old key and sets
      another master password, if a late save comes after the last step of the change failed
      (a full disk) and before the next unlock with the master password, or if version 0.13.0
      writes `vault.keys` in between, which knows nothing of all this.
    - Another computer with that folder re-encrypts none of the copies it keeps itself: the
      old key still opens those, until a new one is made there, and after two changes even
      then.
    - The user's other devices take the new key (see "The recovery key, on the other
      devices"). Exports, cloud versions and Time Machine copies made before still open with
      the old key. Changing the master password doesn't change the recovery key: an old copy
      of `vault.keys` still opens with the old master password, so make a new recovery key
      if the password may have leaked.
  - Turning off or loosening auto-lock, lock on sleep, screen lock or minimise, or
    clipboard clearing; turning off device unlock; and moving the vault or switching to
    another file are each confirmed in a system dialog, which the page can't answer or
    slip under a key press (see "Standard files only"). The folder or file is picked in
    a system dialog the app opens itself, the confirmation shows its path with control
    and invisible characters made visible, and a file switched to isn't opened before
    you confirm.
  - When it is used, a saved key passphrase goes from the vault straight to `ssh-agent`
    or `ssh` inside the Rust process; the interface receives it only when you choose to
    show it, like a password. Copying it goes from Rust straight to the clipboard. To
    say "saved, but the vault is locked", the interface remembers the fingerprints
    (public) of keys with saved passphrases in its local storage.
  - Device unlock (Touch ID, Windows Hello, Linux's system password) adds one slot per
    computer to `vault.keys`; a new recovery key removes every such slot.
    - **Windows**: the slot's key is derived (HKDF-SHA256) from a Windows Hello signature
      of a fixed per-vault challenge. The signing key is an RSA key Windows Hello keeps
      (in the TPM when there is one) and uses only after your PIN, face or fingerprint.
      Nothing that opens the slot is stored on disk or in the Credential Manager, so
      another program running as you can't unlock the vault silently: it would have to
      make Windows show the Hello prompt and get you to confirm it. Adding a fingerprint
      or face keeps the key; resetting Windows Hello (removing the PIN) destroys it, and
      device unlock must be turned on again. Slots made by earlier versions (a random key
      in the Credential Manager) are upgraded the first time they are used, and the old
      Credential Manager item is deleted.
    - **macOS**: the slot's key is random and kept in the login keychain. Only this app,
      as identified by its code signature, reads the item without macOS asking for the
      login keychain password. Touch ID is a confirmation the app asks for before
      reading it, not a lock on the item itself, so device unlock is as strong as your
      macOS login password. Device unlock turns itself off when fingerprints are added or
      removed. Binding the key to Touch ID itself needs the data-protection keychain,
      which requires a provisioning profile the app doesn't have yet.
    - **Linux** (the `.deb` and `.rpm`; the AppImage can't install what it needs): the
      slot's key is derived like Windows' from two halves. One is a MAC of the vault's
      challenge from `unlock-helper`, a small program the package installs, which pkexec
      runs as the system user `sshkey-manager` only after polkit confirmed you with your
      login password (or an enrolled fingerprint) in the desktop's own dialog. It keeps
      one random secret per user in `/var/lib/ssh-key-manager`, which no program running
      as you can read. The other half is random and kept in the Secret Service (GNOME
      Keyring, KWallet). Neither half alone opens the vault: a program running as you
      once, copying your files and keyring, gets nothing it can use, and one that stays
      can only raise the system dialog and hope you answer it. The cost: on this
      computer your login password (or finger) also opens the vault, through that live
      check in your active session; where you are an admin it already gives root, which
      can take the vault anyway. A stolen disk without full-disk encryption holds both
      halves, as a Mac without FileVault holds its keychain. A polkit rule that lets the
      action run without a password makes device unlock unavailable, checked again
      before every dialog; found while it is on, it turns it off (the keyring's half is
      deleted at once, the slot goes at once if the vault is open, else at the next
      unlock with the master password). A broken install is said as such, never as a
      failed sign-in. Not
      seen: a sign-in that is open at the PAM level (an empty password accepted,
      `pam_permit`), which leaves the vault as open as `sudo`, and a rule that lets only
      pkexec's run of the helper through by its details, which polkit doesn't show the
      app. A dialog left open is stopped
      after three minutes. Its text is the package's (`SSH Key Manager wants to unlock
      your password vault.`), which only root can change. If that dialog appears when you
      didn't just unlock the vault or fill a login, cancel it. Removing the `.deb` with
      `apt purge` deletes the helper's secrets; `dnf remove` keeps them in
      `/var/lib/ssh-key-manager`. Design and trade-offs: `docs/linux-device-unlock.md`.
  - Exports: the file is chosen in a system dialog the app opens itself, and both
    exports need the master password. The KeePass copy stays encrypted (it opens with
    the recovery key). The CSV export is plain text: it is readable only by you from the
    moment it is created (mode 0600 whatever file it replaces, never that file's mode;
    on Windows the file is created with an access list for you, SYSTEM and
    Administrators only, and no one else can open it while it is written). Both are
    written as a new file renamed onto the path you picked, so a link there is
    replaced, never written through. On a drive that can't keep such an access list
    (FAT or exFAT USB sticks, some network drives) both exports are refused and nothing
    is written. It is never written into `~/.ssh` or over the vault's own files
    (compared by file identity, so links and firmlinks don't get around it), and cells
    that a spreadsheet would run as a formula are defused, except passwords. Files to
    import are also picked in a system dialog. Imported CSV files can be moved to the
    Trash right after import.
  - Importing straight from a browser reads the logins it saved only after you confirm
    in a system dialog that names the browser and the profile: not every system asks
    before another app reads them (Firefox without a primary password never does, nor
    Chromium browsers on Windows or with an open Linux keyring). The yes holds for that
    profile until the import dialog closes or the vault locks. The logins read stay in
    the Rust process for the preview, which carries no passwords, and are wiped when
    they are imported, the dialog closes or the vault locks.
  - Secret environments (the **Environments** page) are entries of the same vault:
    one per environment, in the group `Environments/<project>`, with a custom field
    per variable; a secret variable's field is protected like a password. Lists,
    details, import previews and comparisons sent to the interface carry names, flags
    and notes, never values: a value reaches it only when you choose to show it (or
    load it to edit it), and copying goes from Rust straight to the clipboard,
    cleared like a password when the variable is secret. Secret values count toward
    the ten in a row above. Two environments are
    compared inside the Rust process; only the names that differ come out.
  - A `.env` file to import is picked in a system dialog the app opens itself and
    read again when you import, at most 1 MiB; nothing in it is expanded or run, and
    lines it can't read are reported by number, never quoted. The app never changes
    or deletes it.
  - Exporting an environment writes it in plain text (`.env`, JSON, YAML, shell
    `export` lines, a Docker env file, or a Kubernetes Secret, whose base64 hides
    nothing), to a file picked in a system save dialog, with the same protections as
    the CSV export: mode 0600 (or the private access list on Windows), a link at the
    path replaced rather than written through, never in `~/.ssh`, never over the
    vault's files. Shell lines quote every value in `'…'`,
    so sourcing the file runs nothing a value holds. When the file would be inside a
    Git working tree that doesn't ignore it (`git check-ignore`; without `git`, any
    working tree counts), nothing is written until you confirm in the app. A note,
    or an environment's name, that the app writes as a `#` comment line (in an
    export, or the first line a virtual file answers) stays on that one line:
    control characters and U+2028 and U+2029, which some readers end a line at
    (Node's `dotenv`, so Vite and Next.js, and YAML 1.1), become spaces, so the rest
    of a comment is never read as a variable.
  - **Managed `.env` files.** A `local` environment can be written to files in the
    folders of the projects that hold it; a `remote` one never is. The interface names
    a file only as a project folder and a path in it. The app takes plain names ending
    in a `.env` file's name, never a template to commit (`.env.example`), resolves
    links on the way and refuses a file whose folder isn't that project folder or one
    inside it (by file identity), a file that is a link, a pipe or a device, and
    anything in `~/.ssh` or over the vault's files. Writing an environment with secret
    values to a file (binding it, or taking a file under management into an existing
    environment) is confirmed in a system dialog that names the file and the
    environment, once per environment until the vault locks. A binding is checked again each
    time it is used, so one that arrives from another computer or an edited database
    is held to the same rules. A file is written by renaming a new private file over
    it (mode 0600, or the private access list on Windows), so a link put in its place
    is replaced, never written through; a file that isn't there is only ever created,
    never written over. It is read without following links, as a regular file only.
    Its folder is opened once and checked as it was opened: still the folder the file
    was found in, and inside the project folder (by file identity, walking up from the
    folder that was opened). The file is then read, written, made a pipe or deleted
    through that open folder, so a folder swapped meanwhile for a link or for another
    folder gets nothing; a level-2 file or a pipe removed later is looked at and
    removed through its folder held open in the same way, and only if it is still the
    file or pipe the app listed. On Windows the folder is held open, so it can't be
    renamed or deleted while the file is written, and checked by the path Windows
    gives for the folder held; the file is then written by its path. On macOS a new
    file or pipe is made in a folder of its own next to it, `<file>.sshkm-….tmp`
    (mode 0700, its access list emptied before anything is made in it, so nothing a
    folder's list hands down is on the file at any moment), under the file's own
    name, and then renamed into place: ignore rules that name the file (`.env`,
    `.env*`) cover it there, though not one anchored to the file's own path
    (`/.env`). On Linux and Windows it is made next to the file as
    `<file>.sshkm-….tmp`, which `.env*` covers but an exact `.env` doesn't. Either is
    there only while the file is written, and is listed before it is made, so one a
    crash leaves (with the values in it) is removed by the guard (below), or else by
    the next start or the next round; one left while a pipe was made holds only the
    pipe, and the next round removes it. A missing folder is never created.
    A file is bound at the interface's request, without a system dialog: any
    environment of a project, a remote one too (at level 2 or 3), to a `.env` path in
    that project's folders; any warning about it comes from the interface.
  - Managed files and the vault are kept in step both ways. Per file, each computer
    keeps a keyed hash of the variables both last agreed on (`env-files.json` in the
    app's data folder; the key is in the vault, so the hashes say nothing without it).
    The revision is kept with the identity of the file's folder, so a folder swapped
    for another (a link put in its place) is a conflict, not an edit. An edit of the
    file goes to the vault and can be undone, and the entry's history keeps the
    previous version (trimmed to the database's history limit, 10 by default); these
    saves skip the vault's backup, so an editor saving often doesn't push out the
    backups of real changes. A variable whose line is deleted and written again gets
    back its secret flag and note from the history. A change in the vault rewrites
    only the lines of the variables that changed, in quotes every loader reads the
    same (single quotes for a value with `$`, `` ` ``, `\` or `"`). When both
    changed, nothing changes until you keep one side, as you saw it in the compare
    dialog: a file changed since is left alone. A file whose lines can't all be read
    (a quote that never closes, a line naming a variable without `=`), or that would
    remove half its variables or more at once, changes nothing until you say so.
    Values never reach the interface, errors or logs; the compare dialog compares only
    an environment's own files. Whether Git ignores or has committed a file is asked of
    `git` (as are the files of a working tree for the leak scanner) so that a
    repository's own settings can't make it run a program. Git finds the repository as
    it always does, so its own check that the repository belongs to you applies
    (`safe.directory`), but a folder in the project laid out like a bare repository is
    never taken for one (`safe.bareRepository=explicit`, and a check of the app's own
    for Git older than 2.38, which doesn't know that setting). It runs no file system
    monitor (`core.fsmonitor` off), may use no transport at all, whatever the
    repository's settings say (`GIT_ALLOW_PROTOCOL`), so it fetches nothing, not even
    the objects a partial clone left out, and it gets none of the app's `GIT_*`
    environment. A line goes into `.gitignore` only when you ask.
  - An edit of a managed file goes to the vault, whoever made it: any program that can
    write in the folder (a build tool, an AI agent) changes what the vault holds, and,
    through a shared value, the files of every environment that uses it, in any
    project. Undo and the entry's history keep what it was.
  - **Files only while the vault is unlocked** (level 2) are written when the vault
    unlocks, and again whenever one is missing while it is unlocked. Before the vault
    locks, when the app quits and before an update is installed, one last round takes
    their edits to the vault and they are removed; one the vault couldn't take (both
    sides changed, lines it can't read), or one changed after that round, stays until
    the next unlock, and the app says so. Each is kept out of Time Machine, Dropbox
    and the File Provider folders (iCloud Drive, and OneDrive and Dropbox in
    `~/Library/CloudStorage`) by attributes set before it holds anything; on Linux
    only Dropbox's attribute, on Windows Dropbox's stream, set before the file takes
    its place. Limits: a file is removed by unlinking it, not overwritten first, so
    its contents can stay in free blocks of the disk; snapshots of the whole volume
    (the local APFS snapshots Time Machine takes, Btrfs or ZFS snapshots) and backup
    tools that don't read those attributes can keep a copy; and the files aren't
    removed before the computer sleeps, only when the vault locks (with locking after
    sleep on, as the computer wakes). The app keeps a list of them in
    `env-files-unlocked.json` in its data folder (each file's path, identity, size
    and time of change; no value, nor a hash of one), and lists each write before it
    makes it.
  - **Virtual files** (level 3, macOS and Linux) leave nothing on disk: in place of
    the file, a named pipe (mode 0600) the app answers while it runs, with the
    variables while the vault is unlocked and otherwise a comment saying why. Any
    program running as you can open the pipe and read the values while the vault is
    unlocked: a pipe doesn't say who reads it, and the app checks only that the pipe
    is its own (by its identity), never who the reader is. When the vault locks, an
    answer left unread in the pipe is taken out at once, and no more of one is
    written. A file saved over the pipe is taken like any edit, and the pipe comes
    back. The pipes go when the app quits, after the readers waiting are told that it
    isn't running; the list of them, `env-files-virtual.json`, holds where and which
    they are, no values.
  - **The guard.** While there are level-2 or virtual files, the app runs its own
    program a second time as a guard (on macOS and Linux in a process group of its
    own), given only the paths of those two lists, waiting on a pipe from the app.
    When the app goes without putting them away (it crashed, or was killed or forced
    to quit), the guard removes the listed level-2 files still as the app left them
    and the temporary files and folders of writes next to them, tells the readers
    waiting on the listed pipes that the app isn't running, removes the pipes that
    are still the app's, and exits. A file changed since stays. If there is no guard
    (it went too, in a power cut or with the whole session, or the app went during
    the round that would have started it), the app's next start does the same.
  - **AI tools' rules.** When you say so for a project folder, the app adds a line
    naming each of its managed files to the AI tools' ignore files (`.cursorignore`
    and the like in the folder, `.aiderignore` at the top of the Git working tree) and
    a deny rule naming it by full path to Claude Code's `~/.claude/settings.json`, and
    does so for files bound there later. They are added at the interface's request,
    without a system dialog; they only ever name the folder's managed files, and
    nothing else in those files changes. They are requests the tools honour, not
    access control: a tool that doesn't read them, or a command it runs, can still
    read the files.
  - **Run in terminal** starts your own shell (`$SHELL` as a login shell, or
    `%ComSpec%` on Windows) in the in-app terminal with the variables added to its
    environment. Nothing is written to disk, but the shell and everything it starts
    hold the values in their environment: other programs running as you can read a
    process's environment (`/proc/<pid>/environ` on Linux, `ps -E` on macOS), and the
    shell may save the commands you type in its history. Before an environment's secret
    values go into a shell (here or in a project's terminal), a system dialog names the
    environment and how many of its values are secret. It asks once per environment
    until the vault locks: a script in the page could type into a shell that already
    holds them, so asking for every shell would add clicks, not protection.
  - Some variables make a shell, or a program it starts, run code they name: shell
    startup files and prompts (`BASH_ENV`, `ENV`, `ZDOTDIR`, `HOME`, `XDG_CONFIG_HOME`,
    `PS0`–`PS4`, `PROMPT_COMMAND`, zsh's `PROMPT`/`RPROMPT`/`RPS1`…, `SHELLOPTS`,
    `BASH_FUNC_…`, `FPATH`, `PATH`, `IFS`, `MAILPATH`), the dynamic linker (`LD_…`,
    `DYLD_…`), Git (every `GIT_…` but `GIT_AUTHOR_…` and `GIT_COMMITTER_…`), pagers,
    editors and password prompts other tools start (`PAGER`, `LESS`, `LESSOPEN`,
    `EDITOR`, `VISUAL`, `BROWSER`, `SSH_ASKPASS`…), code a runtime loads before any
    script or where it looks for it (`NODE_OPTIONS`, `NODE_PATH`, `PYTHONSTARTUP`,
    `PYTHONPATH`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `DOTNET_STARTUP_HOOKS`…)
    and on Windows `COMSPEC`, `PATHEXT` and `PSModulePath`, in any case. The one list
    is in `crates/sshkm-core/src/vault/envs/startup.rs`. A shell still gets every
    variable of the environment, since projects rely on some of them
    (`NODE_OPTIONS=--max-old-space-size=…`); but when there is one of these, secret or
    not, the system dialog before the shell starts lists them with their values (a
    long value by its start and its end, every character that could hide something
    shown as `<U+…>`), and asks again once their names or values change. The shell
    gets the variables as the dialog showed them: a change made while it is open
    waits for the next shell, and its question. Importing a `.env` file keeps them.
- **Answering `ssh` prompts.** To log in with a password or one-time code, the app acts
  as `ssh`'s askpass program.
  - The secret goes over a local socket only this user can reach (a private 0700
    directory; on Windows a named pipe that refuses remote clients), and only to an
    `ssh` run holding that run's random token.
  - Host keys are never accepted this way, a rejected password is not retried, and a
    prompt that names another account, such as a `ProxyJump` host's, is refused.
  - A prompt the server writes (keyboard-interactive, which OpenSSH 8.5 and later marks
    with the account) can only ever get the host's password or one-time code: never a
    key passphrase, and never an answer to a host-key or yes/no question, whatever its
    text says. When only key passphrases are saved, a test or key install turns
    keyboard-interactive off, so the server can't ask anything.
  - Before OpenSSH 8.5 (Windows 10's built-in 8.1, Debian 11's 8.4) `ssh`'s own prompts
    and a server's look alike, so saved secrets are not filled in through a
    `ProxyJump` or `ProxyCommand`, and saved key passphrases are not filled in while
    keyboard-interactive is on. The terminal then shows those prompts, and with
    keyboard-interactive on any prompt that names another account, as the sender's
    quoted text, never as the app's password or passphrase dialog.
  - A program `ssh` runs on the way may run another, older `ssh` than the one the app
    checks the version of, whose prompts look like `ssh`'s own: a `ProxyCommand` of the
    host or of any `ProxyJump` hop (each hop read with its own `ssh -G`; one that
    can't be read counts), a `LocalCommand` that may run, or a `KnownHostsCommand`.
    Through one, the app asks in a system dialog before each password, 2FA code or
    passphrase it would fill in (saved, or typed into a form such as Install key), and
    only for a prompt `ssh`'s version lets it tell apart as the host's or `ssh`'s own.
    The dialog names the host, its user and `HostName`, and the program's line, shown
    as text and shortened; "Don't fill in" is the default, and Escape is the same.
    It asks for every prompt and remembers nothing, and at most three times a host a
    minute; past that nothing is filled in until the minute is over, and a test or key
    install says so. While the main window is hidden (a tunnel reconnecting from the
    tray) the dialog stands on its own rather than on the window. The time it stays
    open doesn't count against a test's or install's timeout. On "Don't fill in" the
    terminal and tunnels show the prompt as described above, and a test or key
    install stops and says so. A prompt for another account, a host-key or yes/no
    question, or one the app can't tell apart is never filled in and never asked
    about.
  - The in-app terminal uses the same channel with an interactive session. A saved
    secret is given once and only to prompts for the host's own account; everything else
    (a secret not saved, a rejected one, a jump host's password) is asked of you in a
    dialog that names the account the prompt is for. Text that comes from `ssh` or a
    server is shown quoted and is never presented as the app's own question.
  - A new host key is trusted only when you choose "Trust" after seeing its
    fingerprint, which answers `ssh`'s own question. Before OpenSSH 8.5, with
    keyboard-interactive on or through a `ProxyJump` or `ProxyCommand`, a server can
    send the same question: the dialog then says so and quotes the host and
    fingerprint, and "Trust" only answers "yes", which trusts the key only if `ssh`
    asked. A changed host key stops the
    connection, and so does a new key of another type for a host whose key is already
    known. Anything else `ssh` adds to the question is shown as a warning.
  - An answer you choose to save goes into the vault only after the session has signed
    in. On Windows, where the app can't tell when that happens, the terminal and
    tunnels never save answers. Terminal output and answers are never logged.
  - Tunnels (Tools → Tunnels) use the same interactive channel: a saved secret is
    given once, a new host key is trusted only after your "Trust", and anything else is
    asked of you on the Tunnels page. A tunnel that reconnects by itself gets saved
    secrets again but never trusts a host key without you. A tunnel counts as signed
    in only when `ssh` logs so in its own log, a new file only you can read in the
    temporary folder (`ssh -E`, removed when `ssh` ends): a server's banner or what a
    jump host or `ProxyCommand` prints never reaches it. Windows' OpenSSH lets no one
    read that file while it writes it, so there tunnels read `ssh`'s output instead and
    never offer to save an answer.
- **SSH tools.** The Tools page's SSH tools change nothing behind your back.
  - A tunnel is one `ssh -N` per forward, with `ExitOnForwardFailure` (no half-working
    tunnel) and no connection sharing (`ControlPath none`), so it neither rides on nor
    carries other `ssh` sessions. Local and SOCKS tunnels listen on `localhost` unless
    you pick "All addresses", which the app marks as open to your network. Saving a
    tunnel that listens beyond `localhost`, or any remote tunnel (the server reaches
    this computer, or what it reaches), asks first in a system dialog that says who can
    connect and what they reach; changing only its name or auto-reconnect doesn't ask
    again. Every value that reaches `ssh` (alias, address, host, port) is checked first. Tunnels stop when
    the app quits and keep running while the window is closed to the tray, where the
    menu counts them and stops them all. Their definitions are in `tunnels.json` in the
    app's data folder (mode 0600): hosts, ports, names, never a secret.
  - The ProxyJump wizard and "Add to ~/.ssh/config" of a tunnel edit `~/.ssh/config`
    through the host editor's path: a backup first, refused if the file changed
    meanwhile, and a native confirmation for lines that give access to this computer
    (every `RemoteForward`), open it to others (a forward on all addresses) or say which
    server gets access.
  - The key converter decrypts keys in Rust only; the page sees fingerprints and the
    public key. It reads only a file picked in a system dialog the app opens itself, or
    a private key in `~/.ssh`. Converted keys go into `~/.ssh` only as new files (0600), or where you
    pick in a system save dialog, as the CSV export is written: readable only by you
    from the first byte (mode 0600 whatever file it replaces, or the private access
    list on Windows, where a drive that can't keep one is refused), renamed onto the
    path itself so a link there is replaced, never written through. A converted key is
    never saved over a file in `~/.ssh`, compared by file identity, so a link or `..`
    in the path doesn't get around it. An encrypted key written out without a
    passphrase is confirmed in a system dialog that names both files. New passphrases use
    the formats' strong options (OpenSSH bcrypt, PuTTY v3 Argon2id, PKCS#8 PBES2 with
    PBKDF2-SHA256 and AES-256); PEM, whose encryption is one round of MD5, is written
    only without a passphrase, and the app says so. The key derivation settings a file
    asks for (PuTTY's Argon2, PKCS#8's PBKDF2) are bounded, as bcrypt rounds are.
  - An `authorized_keys` line is built and checked in Rust and read back as `sshd`
    reads it before it is shown or installed. Installing it goes over stdin through the
    same script as installing a key, and never replaces a line that has the key
    already.
- **Quick search.** A system-wide key combination (⇧⌘Space on macOS,
  Ctrl+Shift+Space elsewhere; it can be changed or turned off in **Settings → Quick
  search**) or the tray menu opens a small window to connect to a host, copy a
  password, user name or 2FA code, or unlock the vault.
  - The combination is registered with the system (`tauri-plugin-global-shortcut`),
    which reports that one combination and no other keys. Running the app with
    `--quick-search` opens the same window in the running app (for desktops that
    give apps no global shortcuts, such as Wayland); it shows nothing to the
    program that ran it. A combination without
    Ctrl, Alt or ⌘ / the Windows key is refused, so it can't take a key used for
    typing.
  - The window's capability (`capabilities/quick.json`) allows only what it does:
    the hosts and the vault's entries without their secrets (`quick_items`, which
    doesn't count as activity), the vault's own copy (`vault_copy`: out of
    clipboard history, cleared after 30 seconds by default), the three unlock
    commands, connecting and closing. It can't reveal a password, read an entry's
    details or the config, or change anything; a test checks this.
  - A password never reaches the window: it goes from Rust to the clipboard as
    when copied in the main window. Unlocking asks for the master password, or
    Touch ID / Windows Hello, in the window itself, as the unlock window does.
  - The window stays above others and closes on Escape, after a copy, and when it
    loses the focus, so it doesn't stay open with the vault's entry names behind
    other windows. After Escape or a copy, the app that was in front gets the focus
    back.
  - The in-app command palette (⌘K) and quick search remember recently run items
    by id (`host:<alias>:connect`, `entry:<uuid>:password`) in the webview's local
    storage; never a secret or a query.
- **Browser autofill** (optional, off by default) lets the SSH Key Manager extension for
  Chrome, Edge and Firefox fill and save logins from the vault. See
  [Browser autofill](#browser-autofill) below.
- **Hosts from the shell history** (off until you say yes on the Hosts page) suggest
  servers you connect to.
  - The zsh, bash, fish and PowerShell history files are read by the Rust process, on
    this computer, only when the Hosts page asks (opening it while this is on, or
    **Look again**), never in the background, and at most their last 16 MiB.
  - Only `ssh`, `autossh`, `mosh`, `scp` and `sftp` commands are looked at. Of those, only
    the target (user, host, port), `-i`, `-J`, `-A` and a short list of `-o` options
    reach the interface; remote commands, file names and every other argument stay in
    Rust. Options that run programs, choose who signs with your keys, give the server
    full control of the display, put the connection where others can reach it, or check
    servers less strictly (`ProxyCommand`, `LocalCommand`, `IdentityAgent`,
    `ForwardX11Trusted`, `ControlPath`, `StrictHostKeyChecking`, `UserKnownHostsFile`,
    …) are never suggested, and nothing in a command is expanded or run (`$VAR`,
    `$(…)`).
  - Passwords typed into those commands (`sshpass -p`, `ssh://user:password@`, a `-o`
    option or a variable named like a password, also inside a `ProxyCommand`) are
    dropped and only counted per file, so the app can tell you to remove them.
  - A suggestion becomes a host only through the Add Host dialog, which shows the whole
    block and asks the same confirmations as any other host.
  - Your answer and the suggestions you dismissed are kept in `shell-history.json` in
    the app's data folder (mode 0600): a dismissed host as an HMAC-SHA-256 of its user,
    host and port under a random key of that file, never as the host or the command.
    Turning it off in **Settings → Shell history** stops all reading.
- **Minimal network access.** The app sends none of your data anywhere (the optional
  breach check sends 5 hex characters of each password's hash). Its only requests are:
  - the update check, which downloads `latest.json` from this repository's GitHub
    Releases at startup and every six hours (can be turned off in Settings);
  - `ssh-keyscan` and `ssh` when you explicitly check a host key, test a connection or
    open a terminal session;
  - a DNS lookup when you ask where a name leads;
  - `ssh` for each tunnel you turn on, for as long as it is on;
  - after a failed connection, when you choose "Check port": one TCP connection to the
    host's port (or its first jump host's), closed at once without sending anything.
    The address comes from `ssh -G` for a host alias, never from the page, so the page
    can't point it elsewhere.
  - the audit's breach check, only after you turn it on (off by default; see below).
  - the network checks on the Tools page, each when you click it, in Rust with
    timeouts and without running other programs:
    - SSH ping and the port check open TCP connections to the host and port you name
      and close them before sending anything; SSH ping reads the line the server sends
      first.
    - The TLS check makes a handshake with the host and checks its certificate with the
      system's certificate store (on macOS and Windows that may ask the certificate's
      issuer whether it was revoked). The handshake goes on even with a certificate the
      system doesn't trust, so the certificate can be shown; nothing is sent after it,
      and the connection is closed, so a server that isn't who it claims gets nothing.
    - The DNS lookup asks the DNS servers your computer is set up with
      (`/etc/resolv.conf`, or the network adapters' settings on Windows) for the name
      you type. An answer counts only if it comes from the server asked, carries the
      random id of the query and repeats its question.
- **Why a connection failed.** A connection test runs `ssh -v`, so a failure can say
  which keys were offered. The extra lines go no further than the app's memory: what
  you read leaves them out (and the server's pre-login banner, as before), and the
  diagnosis keeps only the lines about the failure, since others can hold the values
  of environment variables `ssh` sends (`SendEnv`). Answers never pass through them:
  they go through askpass. The terminal runs `ssh` without `-v` and reads its usual
  messages. A fix never trusts a host key for you: it opens the host key check. One
  that turns an old algorithm back on (`HostKeyAlgorithms +ssh-rsa`, …) only changes
  the host's block in the editor, for you to review and save, which confirms it like
  any other change.
- **Breach check (optional, off by default).** The audit can look up saved passwords in
  Have I Been Pwned's Pwned Passwords, with k-anonymity. The page only turns it on or
  off and asks for a check; the rest happens in Rust, and passwords and their hashes
  never reach the page.
  - For each password the vault rates (outside the recycle bin, not empty), the app
    computes its SHA-1 hash and sends only the first 5 hex characters to
    `https://api.pwnedpasswords.com/range/<prefix>`, with `Add-Padding: true` and the
    user agent `SSH-Key-Manager`. The server answers with the hash suffixes it knows
    under that prefix (hundreds of them, padded with made-up ones so the size of the
    answer says nothing either), and the app compares the rest of the hash on this
    computer. The service sees your IP address and which ranges you asked for, never a
    password or a whole hash.
  - Requests go over HTTPS only (no redirects, certificates checked against the
    system's roots), one at a time and at most ten a second; an answer larger than
    1 MiB or not in the range format is discarded. A failure stops the check and is
    shown; the audit then waits five minutes before trying by itself again.
  - Results stay in memory, keyed by an HMAC-SHA-256 of each password under a random
    key that exists only in memory, so unchanged passwords aren't asked about again
    while the vault is unlocked (the audit asks again after a day, "Check now" at
    once). Locking the vault drops them, with that key. Nothing about the check is
    written to disk except whether it is on (`breaches.json` in the app's data
    folder), and range prefixes are never logged.
- **Signed updates.** An update is installed only if its signature matches the public key
  built into the app (`plugins.updater.pubkey` in `src-tauri/tauri.conf.json`), and only
  if it is newer than the running version.
  - The signature names the version it was made for, and the app refuses an update whose
    signature doesn't name the version `latest.json` offers (`requireSignedVersion`), so
    an older release can't be offered as a newer one. Every release so far carries it.
  - The update check runs in Rust. The page can ask for a check or an install, but can't
    change the server, proxy or headers.
  - Release builds use GitHub Actions pinned to commit SHAs, and restore no caches: CI
    saves its caches after running development tools, so a release builds from the
    lockfiles alone.
  - The updater signing key is a secret of the `release` environment, which only the
    signing job uses, and only on `v*` tags: pushing the tag is the maintainer's go-ahead,
    with no separate approval step (the Android key's `android-signing` environment is
    limited the same way, to `v*` tags and `main`). That job runs on
    a fresh runner that never builds or installs the app's code. It downloads each
    platform's bundles into a folder of their own and stops if a build made a file of
    another kind, or a file of the same name as another build's. One step gets the key:
    it runs the Tauri CLI pinned in the lockfile (installed beforehand by pnpm, without
    running any package scripts) with an exact version of Node, and nothing else. The
    job then checks that each signature is by the key the app trusts and names the
    release's version, and writes `latest.json`. Code that runs while building (build
    scripts, proc macros, npm packages) never shares a machine with the key, though it
    could still change what the build jobs produce: code running in one build job has
    that run's artifact access, so it could replace the files another platform's job
    uploads before they are signed.
  - Apple code signing and notarization, when set up, run in the macOS build job, with
    secrets of an environment that only that job uses and only version tags can reach.
    Windows installers aren't code-signed yet.
  - **The Android app** (`ssh-key-manager-android-<version>.apk`, attached to the same
    GitHub release) is signed with the project's release key, an RSA 4096 key kept as
    secrets of the `android-signing` environment, which only the job that signs the APK
    uses, and only main (for dry runs) and version tags can reach. Android installs an
    update only when it is signed with the same key, so this key is what keeps someone
    else's APK from replacing the app and reading the vault on a phone.
    - The APK is built unsigned in a job without secrets. The signing job runs on a fresh
      runner that builds nothing: one step gets the key, writes it to a folder only its
      user reads, runs the Android SDK's `apksigner` (APK Signature Schemes v2 and v3)
      and deletes it (`.github/scripts/android_release.sh`). Steps of a job on a hosted
      runner aren't walled off from each other, so the whole job counts as having the
      key: the only tool that reads the APK there is `apksigner`, which signs it and then
      verifies the signature. Nothing that reads the APK runs in a job with the updater
      key. Gradle never signs, so no Gradle plugin or Cargo build script sees the key.
    - `android-check`, a job with no secrets on a runner that never had the key, checks
      the APK once every job that runs build code is done: the application ID, version
      and ABI it claims, not debuggable, aligned, one signer for both schemes, and that
      signer's certificate the one whose SHA-256 is pinned in
      `mobile/android/signing-certificate.txt`. A release signed by any other key stops
      there. The release gets exactly the files it checked, by their SHA-256; its notes
      give that fingerprint and the APK's SHA-256, also attached as files.
    - A dry run (the workflow run by hand on main) keeps only the checksum and certificate
      of the APK it signed, not the APK: a release-signed build of unreleased code isn't
      left for download.
    - The key is made by the maintainer on their own computer
      (`scripts/android-release-key.sh`), with a password only they know, and kept with a
      backup away from it. Losing it would stop updates: the app would have to be removed
      and installed again under a new key. Once a fingerprint is pinned, the wizard won't
      make another key or give GitHub a keystore with a different one.
    - The app's update check (`mobile/android/.../update/`) reads `latest-android.json`
      from the latest release, which `publish` writes from the checked APK. The file isn't
      signed, so nothing in it is trusted: the core parses what it says about the APK
      strictly and within limits (`crates/sshkm-mobile/src/update.rs`), the APK's address
      must be this repository's release download for that exact version, and downloads
      start on github.com, over HTTPS, and follow at most five redirects, only to GitHub's
      content hosts (`*.githubusercontent.com`). The release notes in it are only shown:
      they are read leniently, so no note can stop phones from updating, and `publish`
      checks they are within what the app shows whole. The APK goes into
      the app's private cache and is refused unless its size and SHA-256 are the ones
      listed, Android reads it as this app, its version is the one offered and newer than
      the installed one, and its only signer is the installed app's certificate, which the
      file must name too. Only then is it handed to Android's installer, which itself
      refuses an APK signed by another key. The file is deleted whatever happens.
      From Android 12 on the installer may replace the app without a question: the user
      tapped **Update**, or turned on **Update automatically** (off unless they do). The
      permission for that (`UPDATE_PACKAGES_WITHOUT_USER_ACTION`) covers only an app
      updating itself. An automatic update goes through the same checks, and is never
      handed over while the app is on screen, the vault is unlocked or an SSH session is
      open. Debug builds can point the check at a test server; release builds can't,
      and CI checks that the code for it isn't in them.
  - CI checks the Rust dependencies with `cargo deny`: known advisories, crates from
    anywhere but crates.io, and licenses the app can't be shipped with (`deny.toml`).
- **Standard files only.** The app edits the OpenSSH files in place.
  - Writes are atomic: a temporary file next to the file, flushed to disk and renamed
    over it. What they keep depends on the file:
    - `config`, `known_hosts` and the app's own data files keep their permissions and
      follow symlinks, so a `~/.ssh/config` that links into a dotfiles repository
      stays a link and the repository file is updated.
    - A private key rewritten in place (a passphrase added, changed or removed)
      follows a symlink too, but keeps only its owner's permissions: a key others could
      read becomes 0600 (a 0400 key stays 0400); on Windows it gets the private access
      list as it is created.
    - Secrets written where you pick (vault and environment exports, converted keys)
      and managed `.env` files never follow a link at their path and never take the
      mode of a file they replace: a new file, readable only by you from its first
      byte, is renamed onto the path itself.
    - On macOS a folder's access list can hand entries down to what is made in it, and
      macOS checks them before the mode. A file the app makes for you alone (mode 0600
      or stricter), and a level-3 `.env` pipe, is therefore made in a new folder of its
      own next to where it goes (mode 0700, its access list emptied before anything is
      made in it) and then renamed into place, so it never carries such an entry, not
      even for the moment before its contents are written.
    - A temporary file a crash leaves behind is removed: in `~/.ssh` and the app's
      data folder at the next start, next to an export or converted key at the next
      write to that file.
  - Files the app reads (keys, `config`, `known_hosts`, a vault to switch to) are read
    only if they are regular files: a pipe or a device is refused without waiting for
    anything to be written to it (`/dev/null` reads as empty).
  - `config` and `known_hosts` are backed up before every write. An edit is tied to the
    version of the file it was made on and refused if the file changed meanwhile.
  - A change that adds or alters a directive that runs a program (here or on every
    server it applies to), loads a library, includes another file, or gives the server
    access (`ProxyCommand`, `LocalCommand`, `RemoteCommand`, `KnownHostsCommand`,
    `Match exec`, `PKCS11Provider`, `SecurityKeyProvider`, `Include`, `IdentityAgent`,
    `ForwardAgent`, `ForwardX11`, every `RemoteForward`, `SendEnv` of anything but the
    locale, …), a host name with shell syntax, a change of which server gets such
    access (`HostName`, `Port`, `User`, `ProxyJump`, `HostKeyAlias` or the `Host` line
    of a block it applies to), one that lets others use the connection (`GatewayPorts`,
    a `LocalForward` or `DynamicForward` on all addresses, a `ControlPath` outside your
    home folder), or one that checks servers less strictly (`StrictHostKeyChecking no`
    or `accept-new`, `UserKnownHostsFile`, `GlobalKnownHostsFile`,
    `VerifyHostKeyDNS yes`), is confirmed in a system dialog that shows it. Lines are read as OpenSSH reads them (only spaces and tabs separate
    words; quoted keywords count), and text with control characters other than tabs
    and line ends is refused.
  - A script in the page can't answer that dialog, and a yes given less than a second
    after a dialog appeared doesn't count: the dialog is asked again (three times at
    most, then the answer is no), so a script can't open one under a key press meant
    for the page. This holds for every confirmation dialog in the app. On Linux the
    app draws these dialogs itself with GTK, still outside the webview: their text is
    plain (never markup, so a name can't format or hide anything) and can't be
    selected, the question shows once, the default answer has the focus, Escape and
    closing the window are no, the dialog belongs to the main window while it is
    shown, and only one is open at a time.
  - Whatever the page asks, the app runs `ssh` (connection tests, key installs, the
    in-app and system terminal) only with a host alias of letters, digits and
    `. _ - @ : [ ]`, no part of which (around an `@` or `:`) starts with `-`. OpenSSH
    before 9.6 puts the name as it is into the commands that `ProxyCommand`,
    `ProxyJump` and `Match exec` run through the shell, so a name with shell syntax
    could run as a command, and a host starting with `-` could pass the program an
    option.
  - Private keys are deliberately not backed up, because a backup taken before adding a
    passphrase would leave an unencrypted copy behind.
- **Deletions are recoverable.** Removed keys go to the system Trash.
- **Rotating a key takes the old one away only where the new one works.**
  - The new key is added to a host by signing in as the host does now, with the old key.
  - Then the app signs in offering the new key first, with password and
    keyboard-interactive logins off, and counts the sign-in only if `ssh -v` logged
    that the server accepted the new key: the old key, still named in the config or
    held by the agent, would otherwise get in after the new one is turned down. The
    log goes to a new file only you can read in the temporary folder (`ssh -E`),
    removed right after, so nothing a jump host prints or a server sends as a banner
    reaches it. A server can still forge a line of it in a debug message, but only
    about itself.
  - Only then does the host's block in `~/.ssh/config` name the new key, through the
    usual edit with its revision check.
  - The old key comes off a server's `authorized_keys` only when you choose it, only
    for hosts whose new key passed that check and whose block names it, and never
    while another alias of the same account (same host name, port and user, or no
    user written) still signs in with the old key. It stays too while another of the
    user's computers said that it has the key, or may have and the vault, which tells, is
    locked. The file is read back after the change and a key still in it counts as not
    removed.
  - The old key file is offered for the Trash only once no host in the rotation and
    no block of the config still uses it; it is also removed from `ssh-agent`.
  - A rotation in progress is kept in the interface's local storage so it can go on
    later: key and host names, fingerprints, the old public key and how far each host
    got. Nothing secret.
- **Administrator rights only to save the hosts file, and only when you save.** The app
  itself never runs with administrator rights.
  - Changes to the hosts file are collected first and shown as a diff. Saving writes the
    approved text to a private temporary file and asks the system to run one fixed
    script with administrator rights: `osascript … with administrator privileges` on
    macOS, `pkexec` on Linux, a UAC prompt on Windows. On macOS the text of the password
    dialog is the app's own, never the page's: it says whether the file is being
    updated or restored from a backup, and names the hosts whose address changes (the
    first five, then how many more).
  - The script copies the text somewhere only an administrator can read or change (a
    file only root can read on macOS and Linux, memory on Windows), checks its length
    and SHA-256 against the text you approved and only then puts it in place, so another
    program cannot swap the temporary file in between, and whatever it swaps in is never
    readable by anyone else. It reads the temporary
    file only if it is a regular file, and at most one byte more than the approved text.
  - Right before replacing the hosts file it checks that the file is still the one your
    changes were made on. If another program changed it while the password prompt was
    open, nothing is written and the app shows the changes again over the new file.
  - Nothing you type goes into the script: it receives only paths, the length and
    checksums, as arguments on macOS and Linux (`quoted form of` on macOS, where the
    dialog's text goes to `with prompt`, never to the shell) and as
    Base64 text decoded inside the script on Windows.
  - A hosts file that is a symbolic link (managed by `NixOS`, a container runtime and
    the like) or not UTF-8 is never written.
  - The hosts file is backed up before every change, and any backup can be restored.
  - On Windows the elevated step runs Windows PowerShell, so the UAC prompt names
    Microsoft as the publisher. PowerShell, `pkexec`, `open`, `cmd.exe` and the other
    system tools the app starts are run from the system folders, never looked up on
    `PATH`. The programs that are yours to choose are found on `PATH`: OpenSSH (`ssh`,
    `ssh-keyscan`), Git, and the terminal that opens a session in a window (Windows
    Terminal, or the first terminal emulator found on Linux). On Windows the programs
    the app starts begin in your home folder and are told not to look for programs in
    the current folder, so a file dropped in the folder the app was started from is
    never run as `ssh.exe`.
- **Locked-down webview**
  - The page drives the in-app terminal, so a script running in the page could open a
    shell and run commands as you. The model therefore rests on no outside code ever
    running in the page: everything from outside (the SSH config, vault titles, names
    from contacts, server output) is rendered as text, nothing parses it as HTML (a
    test refuses HTML sinks in the app and the browser extension), and the Content
    Security Policy below lets only the app's own scripts run. The system dialogs and
    the rule that the page never names a file only limit what such a script could
    take in bulk from the vault and from browsers, or where it could move the vault.
    Without a dialog it could still read ten secrets, then about ten an hour, the values of
    environments you let into a shell or a file since the vault was unlocked, and,
    through a shell, anything you can read: the `.env` files the app already writes,
    an unencrypted private key, other programs' files. It can always run commands.
  - Strict Content Security Policy: only the app's own scripts run, and no `eval`.
  - Tauri's frozen JavaScript prototype (`freezePrototype`) is off: the terminal
    (xterm.js) assigns its own `toString` while loading, which a frozen prototype
    forbids, and the whole page then failed to start in 0.3.0.
  - Only the Tauri capabilities the UI needs are granted (`src-tauri/capabilities`),
    each window its own. Every command of the app needs a permission (`build.rs` lists
    them, and a test checks the list against the commands registered), so a window
    can call only what its capability names: the main window all of them, the
    browser's unlock window only the three that unlock the vault, the quick search
    window only what it lists and does (see "Quick search" above). Of Tauri's own
    commands and the plugins' the main window gets only what its page uses: listening to
    the app's events, moving and maximising the window, opening `http(s)` links and
    writing the clipboard. It can't change the tray or the menus, read images, send
    events to the app, or open a file dialog or the file manager at a path it names:
    files are picked, and shown in Finder, Explorer or Files, by the app's own commands,
    which find the path themselves.
  - The window only shows the app's own page: navigating elsewhere is refused and new
    windows can't open. Links open in your browser, and only `http` and `https` links.
    In the terminal a link opens only on ⌘-click (Ctrl-click on Windows and Linux), as
    in native terminals, and pointing at it shows where it really leads (international
    host names in their `xn--` form). Pasted text loses its escape and other control
    characters (tabs and line ends stay), so it can't end bracketed paste early and run
    what follows without your Enter.
  - Permission fixes apply only what the app's own audit found inside `~/.ssh`, and only
    ever remove permissions.
  - Config fixes from the audit apply only what its rules offer for the file at that
    moment, and to the version of the file the page saw: they remove a
    `StrictHostKeyChecking no`, `UserKnownHostsFile /dev/null` or `ForwardAgent` line,
    or add `IdentitiesOnly yes` to blocks the audit names. They never add a directive
    that needs the confirmation above.

## Browser autofill

```text
extension ──native messaging──▶ host (the app's executable) ──socket / pipe──▶ app
```

Turning on **Settings → Browser autofill** writes a native messaging manifest for each
installed browser. The manifest names the app's executable and only this extension
(by its Chrome ids and its Firefox add-on id). Turning it off removes the manifests and
stops the listener. Nothing listens while it is off. A manifest never points where
another user could later put a program of their own: an AppImage is registered by the
AppImage file itself, and a copy running from a temporary folder isn't registered at
all, nor on macOS one running from a volume under `/Volumes` (its disk image, a USB
drive, a network share: once it is ejected, anyone can mount another under the same
name) or from where macOS runs a downloaded app until it is moved (App Translocation).
Settings then asks to move the app to Applications.

**What the extension can get.**

- The app answers these questions, each about one page:
  - which logins belong to it: titles, usernames and whether each has 2FA;
  - the username and password of the one login the user picked there;
  - that login's current 2FA code, with how long it lasts. The app makes the code; the
    secret it is made from never goes to the browser;
  - whether a login the user typed there is new, changed or already saved;
  - saving or updating that login;
  - saving a 2FA secret the page showed to one of its logins, or as a new one. The app
    answers whether it is saved, was there already, or would replace another, and never
    with a secret;
  - changing the username or password of one of its logins, or moving one to the
    vault's recycle bin (the popup, and the "couldn't sign in?" banner).
- Saving, updating, changing or removing a login, and saving its 2FA, sends no secret
  back and asks nothing in the app: the old version stays in the entry's history, and a removed login stays
  in the recycle bin, where the app restores it. Nothing is ever deleted for good from
  the browser. The extension asks the user before it removes one, or replaces the 2FA a
  login has; the app replaces a 2FA secret only if told to. A browser may save,
  update, change or remove at most ten logins a minute, so a program holding its keys
  can't clear out a site's logins at once. Changes from the browsers back the vault up
  at most once an hour, so a burst of them doesn't push the older backups out; keeping
  on for a day would, but the entry's history and the recycle bin still hold what was
  changed. An app from
  before these questions can't read them and answers `invalid`, which the extension
  shows as "update the app".
- One more question needs no pairing and carries nothing from the vault: whether two
  origins are the same site, by the same rules as below. The extension asks it to tell
  how much a save offer may show on the page.
- Every lookup checks the login's address against the page's origin:
  - same registrable domain, compared exactly after IDNA normalisation, from the
    Public Suffix List with its private section (`github.io` users don't share
    logins);
  - a login saved for `https` is never offered on `http`;
  - ports must match;
  - IP addresses and single-label names must match exactly.
- Look-alike and punycode domains get nothing. A login picked by its id is checked
  again, so a browser cannot ask for another site's password by naming its id.
- While the vault is unlocked, a login the user picks fills without another question. **So
  a program that copied a connected browser's keys gets any password and 2FA code while
  the vault is unlocked**, until the copy is caught when the browser changes its keys. Any
  program running as the user can read the browser's own files, where the extension keeps
  them. Who wants a question against that turns on **Ask before filling** (below).
- With **Each new login and site** chosen there, before a login first fills a page the app
  asks the user, once for its password and its 2FA code together: with Touch ID or Windows Hello where the computer has it, otherwise in a native dialog. The question names
  the browser, the login and the page, and its text comes from the vault and the app;
  the page only picked the login. The system draws it outside the browser, so neither
  a page nor a program holding the extension's keys can answer it. (A program running
  as the user can click a plain dialog on Windows and under X11; macOS asks the user
  before it lets one, and Wayland doesn't let one.)
  - A yes covers both halves of the sign-in: the login's password and, if it has 2FA,
    its codes. The question says so if the login has 2FA when it is asked; a yes given
    before that covers the codes of 2FA added later, for as long as the yes lasts. **So a
    program holding the extension's keys gets both after that yes**, and can sign in with
    them; 2FA kept in the vault next to the password protects against a password that
    leaks elsewhere, not against this. The
    extension can also ask for a code without a question; the app then gives it only
    where the user allowed that login on that page already, and otherwise says that it
    would have to ask. The popup shows codes this way.
  - The answer covers that login on that page from that browser for the rest of the
    user's session: until the vault is locked by hand, the screen locks, the computer
    sleeps or the vault changes, and for at most 12 hours. Locking after inactivity or
    on minimise doesn't end it. Each end of a session is logged with its reason (no
    site, login or browser), and each question with the session it was asked in.
  - How often the app asks is a setting, **Ask before filling** in Settings → Browser
    autofill. It is kept in the vault, as database custom data, so a program running
    as the user can't loosen it without the unlocked vault and the user's yes in the
    app's dialog. It is each computer's own: database custom data never syncs to the
    user's other devices, and a vault moved to a new one (adding a computer, getting
    the vault from the phone) starts there at the default, whatever the sender's
    version put in. A vault file shared through a cloud folder carries it along, as it
    does the pairings.
    - **Each new login and site**: as above.
    - **Once after each unlock**: the first fill of each browser after the vault
      unlocks asks once, naming the browser, the login and the site (in the dialog and
      in the Touch ID or Windows Hello reason) and saying that a yes covers every
      login and 2FA code of that browser until the vault or the screen locks. A yes
      covers every login and page for that browser until the vault locks for any reason, after
      inactivity and on minimise included, or the session ends, and for at most 12
      hours: being broader, it lasts less than a yes to one login. Each paired browser
      asks for itself. This gives up the question for every other login: a program
      holding that browser's keys gets any password and 2FA code, each on its own
      site, once the user allowed the browser after unlocking.
    - **Never**, the default, for a vault where the user never chose: no question. A
      program holding a paired browser's keys gets any password and 2FA code while the
      vault is unlocked. It was **Each new login and site** up to 0.13, which stored that
      choice as nothing, so whoever kept it or went back to it there gets the new default.
      Everything else here still holds: the
      vault must be unlocked, the origin and look-alike checks, the limits on checks,
      questions and changes, and a copy of the keys is still caught when the browser
      changes them.
    - Asking less is confirmed in a native dialog that says what it gives up, as other
      weakened settings are; the page can only ask for the change. Asking more isn't
      confirmed. A change is saved only if the level is still the one it started from,
      so two changes at once can't turn a tightening into a loosening nobody confirmed.
      Changing the level forgets what browsers were allowed, and a yes to a question
      asked before the change allows only the fill it showed.
    - A value the app doesn't know reads as **Each new login and site**.
  - One question is open at a time. A browser waits at most a minute for the answer;
    a yes given later lets the next pick fill at once.
  - A browser may ask at most five times a minute, so a program holding its keys can't
    wear the user down with questions.
- Nothing is filled until the user picks a login in the menu with a real click or key
  press. Pages get no automatic fill on load.
  - The menu opens only when the user clicks a login field, moves to it with Tab or
    presses Down Arrow in it, and moves only on events the browser marks as the user's
    own. A page's own focus (`focus()`, `autofocus`) opens nothing, though the browser
    marks it as trusted; events a page script makes up are ignored.
  - A pick counts only once the menu has been on screen for half a second, uncovered at
    the point clicked, at the size and place it was put, and only while the page hasn't
    restyled, moved or hidden it, so a page can't slip it under a click or key press
    meant for something else. A CSS `zoom` on the page scales even the menu: the menu
    undoes it when it opens, and a page that zooms it after that gets no pick. A layer
    the page opens later over the menu sends the menu back to the front, and the wait
    starts again.
  - In Chrome and Edge the browser also confirms, for a click and a key press alike,
    that nothing covers the menu or fades it, not even a layer that lets clicks through
    or a see-through frame around it. Firefox has no way to tell that, so there a
    script on the site could still lay a see-through decoy over the menu, or show the
    site's own sign-in page in a see-through frame, and have the user pick that site's
    login without knowing. With **Each new login and site** chosen, the app's question
    names the login before it first fills that page; later fills of that login there in
    the same session aren't asked about. By default nothing asks.
  - Fields that are nearly transparent, smaller than 8 pixels, or outside the window get
    no menu.
- On a field for a 2FA code the menu works the same way: it opens and takes a pick by
  the same rules, and only that pick has the extension ask for the code, which goes
  into the field and nowhere else. The menu names the login and never shows the digits,
  since the page could read them off a surface it covers or measures. The form is never
  sent by itself. A field counts as one by `autocomplete="one-time-code"`, its name or
  label, or as six to ten one-character fields side by side; what the page says about it
  is read only so far, and changes nothing about which logins are offered.
- Nothing else of the vault is reachable: not other entries, 2FA secrets, notes, key
  passphrases or the vault's settings.

**Saving 2FA a page sets up.**

- When a page shows an `otpauth://` link, a QR code with one, or a setup key next to words
  about setting an authenticator app up, the top frame's banner asks whether to save it,
  and to which login. Nothing goes to the app before the user chooses **Save** there, by
  the same rules as a pick in the menu. If the page shows that key no more by then, the
  banner asks again; if it shows another one, or says only now whose it is, the banner
  offers it anew. The secret goes one way, from the page to the app; the banner doesn't
  show it.
- What the page says is untrusted. Only so much of its text is read, on the page
  itself. An address must be a TOTP one of at most 2048 characters, with one secret of
  16 to 256 base32 characters, 6 to 10 digits, a period of 1 to 300 seconds and a known
  algorithm. It is written anew from those parts, so nothing else in it gets into the
  vault. The background script and the app each check it again. A link goes before a QR
  code, and either before a bare key. With several different ones of a kind there is no
  banner, and the next kind isn't looked at.
- For a QR code, the content script draws a few square pictures that stand near words
  about 2FA (at most 30 at a time, 512 pixels a side, in grey), and the background script,
  which has the decoder, reads those of two shades, at most six at a time: only from the
  top frame, with their size checked, and a limited number per tab. It answers only with a
  2FA address, built as above; what any other QR code says goes nowhere. The pictures
  aren't kept. Nothing is fetched for this, and a picture from another site can't be read,
  as the browser doesn't let a page's scripts see its pixels.
- The name the page gives the account only suggests which login to choose; if it is none
  of the logins', none is chosen. The logins listed are this site's, by the origin the
  browser reports, and are drawn as in the menu. After a "not now", the page isn't asked
  about that key again until it loads anew.
- If the login has another 2FA secret, the banner asks separately before it replaces
  it, and the old one stays in the entry's history.
- Once saved, **Fill code** puts the first code in the page's field, under the same
  question in the app as any code.
- In the popup, **Scan QR code** takes a picture of what the tab shows, only when the
  user chooses it, with the `activeTab` permission that opening the popup gives. The
  picture is read in the popup by a decoder that ships with the extension, and dropped.
  Once saved there, the page's banner offers **Fill code** if the page has a field for it.

**Unlocking for the browser.**

- On a locked vault, **Unlock** in the login menu, and the save banner, ask the app to
  unlock it. The request (`unlock`) needs no pairing and carries nothing. The app then
  asks the user itself, never in the browser:
  - With Touch ID or Windows Hello set up for the vault, only the system prompt. Its
    text is the app's own, and an app in the tray stays there.
  - Otherwise, or if that prompt is dismissed or fails, a small window of the app's own
    asks for the master password (and offers Touch ID or Windows Hello again where it
    is set up). It stays above other windows, has no taskbar button, and closes once
    the vault is unlocked, whichever way that happened. The main window stays as it
    is.
  - A vault this computer opens only with its recovery key is unlocked in the main
    window, which comes forward on it.
- The master password is typed only in the app's own window. It never reaches the
  browser, the extension or the native host. A page can draw a look-alike of any
  dialog inside the browser, so the extension never asks for the password itself, and
  a page can't draw into the app's window. The window loads its own page
  (`unlock.html`), not the main window's, and has its own capability
  (`src-tauri/capabilities/unlock.json`): `vault_status`, `vault_unlock`,
  `vault_unlock_device` and closing itself, nothing else of the app.
- The browsers may bring up a prompt or a window at most five times a minute, all
  together: unlocking, **Open app**, and connecting while the vault is locked or
  missing. While the system prompt is up, asking again does nothing; while the window
  is open, asking again only brings it forward. So neither a page (the menu takes only
  the user's own clicks anyway) nor a program that can start the native host can bury
  the screen in windows or keep taking the focus.
- Where the system decides, the window may not get its way: on Windows a program in
  the background may be refused the focus (the app first sends a synthetic Alt key
  press, which Windows counts as the user's input to it), and on Wayland the
  compositor places windows and may keep the focus or the top for the browser. The
  window still opens; the user may have to click it.
- **Open app** in the extension's popup still brings the main window forward on the
  vault.
- Malware running as the user could draw a window that looks like the app's; as
  below, that is outside this model.

**Which page is asking.** The content script runs in each http(s) frame. The background
script names the page by the origin the browser reports for the sending frame, never
by what the page or the content script says. A frame from another site gets that
site's logins only. Opaque origins (`null`, `data:`, sandboxed frames) get nothing:
the background falls back to the frame's address only when the browser reports no
origin at all. The menu and the banners live in closed shadow roots on a plain `div`,
so page scripts can't reach the logins listed. A page's find-in-page (`window.find`)
does search closed shadow roots, so what comes from the vault (titles, usernames,
another site's name) is drawn as CSS generated content, which it doesn't search. The
menu is as tall whatever it shows, so its size doesn't tell how many logins the site
has. A password the user typed waits for the banner in the background's
`storage.session` (memory only). It is offered for at most three minutes, dropped at
the next page load after that or when the tab closes, and never goes back to a page.
It is saved for the origin it was typed on, and only the top frame's banner can save
or dismiss it. On a page of another site, for example after a sign-in that sends you
on, the banner names only the site where it was typed, not the username or the saved
login's title, and has no username field; a username sent from such a page counts for
nothing. Only a login the user put in themselves is sent to be checked: its password
typed, pasted or dropped into the field by the user (or filled by the extension) and
not set or changed by a page script since, and the form sent by the user's own Enter,
click or key press. A page that sets the values and calls `requestSubmit()` gets
nothing checked. A tab can send typed logins to check at most about once a second.
Whether the banner appears still tells the page whether the login the user just typed
there is saved, which is about a password the page was given anyway; the banner's size
is the same whether it offers to save or to update, whatever the saved login's title.
The banner's username is a field the user can change (a form may send a password
alone). It holds only a username the user typed on that site, so what the page could
learn from it (find-in-page matches field values in Chrome, and a page listening in
the capture phase sees the key presses, which stop at the banner otherwise) is the
username of its own login. A username the vault supplied is not put in it. A login
typed on another site gets no such field. The username sent with the first step of a
two-step login waits in `storage.session` for five minutes, for that tab only, and
names a password sent there without one on the same site.

A password-change form (a current password, then a new one and its copy) passes on the
new password, under the same rules: typed by the user and sent by them. A form that
names no username is matched to the login filled in that tab in the last ten minutes,
or to the site's only saved login; the banner then offers to update it. The title and
username of the login filled last in a tab (never its password) wait in
`storage.session` for that. If the user sends a form with a login the extension filled
and, within 20 seconds, the same origin shows its sign-in form again with an empty
password field and the same or no username, the top frame says the saved password may
be out of date: once per login per tab. **Update** only points the user at the page's
password field; **Remove from vault** asks first, and the background moves only the
login that banner named, on that page, to the recycle bin.

**The popup's logins.** With `activeTab`, the popup reads the address of the tab it was
opened on and lists that site's logins. Of the tab's content it sees only the picture
taken for **Scan QR code**, above. The origin comes from the browser, and the app
checks each change against it like any other lookup, so the popup can't touch another
site's login either. A new password is sent only if the user typed one. A login with 2FA
shows its current code there if the user allowed that login on the page already;
otherwise **Show 2FA code** has the app ask. **Copy** puts the code on the system
clipboard, where other programs, and a clipboard history, can read it: it isn't cleared
or marked as a secret, as the browser gives an extension no way to. It is good for the
seconds the popup shows.

**The browser's own suggestions.** The popup can turn off the browser's "Offer to save
passwords" (and in Chromium its address and earlier-entry suggestions) with the
optional `privacy` permission, which it asks for only when the user turns them off.
Turning them on again hands the settings back to the user's own choice. A setting the
user's organization or another extension controls is left alone.

**Pairing.**

- A browser must be paired before it gets anything but the vault's lock state.
- The extension makes a P-256 key pair and a random client id, and first sends only a
  hash of its public key. The app answers with a key pair it makes for this pairing;
  only then does the extension send its public key, which must match the hash. Both
  the extension and the app show a six-digit code computed from the client id and both
  public keys, and the user connects in the app after checking that the codes match.
  So something between the browser and the app (a program that took the host's place)
  can't make the codes match but by chance: it must choose the key it gives each side
  before it learns the other side's.
- Pairing needs an unlocked vault. Only one pairing waits at a time, for at most two
  minutes, and at most five pairings start a minute. An extension from before this way
  of pairing is refused, and the app says that it needs an update; browsers paired
  before keep working.
- Both sides derive two AES-256-GCM keys (requests, responses) with HKDF-SHA-256 from
  the ECDH secret. The app's key pair is used once and dropped.
- The app keeps a pairing in the vault's encrypted custom data
  (`sshkm.browser.<id>`), so it can only be checked while the vault is unlocked and it
  goes away with the vault.
- The extension keeps its keys in its IndexedDB as non-extractable `CryptoKey`s.
  Content scripts can't reach that database. Non-extractable only keeps scripts from
  reading them: they are in the browser profile on disk.
- The keys change once a day. The extension makes a new key pair and runs ECDH with a
  new key pair of the app over the sealed channel, as in pairing. The app keeps the new
  keys alongside the current ones until the extension first uses them, then retires the
  old ones; it keeps the last 30 retired keys. A request sealed with retired keys and
  sent after they were retired means someone else holds a copy of them: the app forgets
  the pairing at once and tells the user. One sent before (a late request of the
  extension itself) is refused, nothing more. The extension asks for new keys again
  only if it never got the answer, so it never uses keys a later change replaced: those
  are retired too, and a request sealed with them, whenever it was sent, revokes the
  pairing. So a program holding a copy can't change the keys over the extension's own
  change unnoticed. A browser may change its keys at most twice a minute. While the
  keys change, the extension holds back its other requests (a Web Lock shared by its
  background and its pages), so none goes out with the old keys afterwards. Key changes
  take no backup of the vault.
- **Settings → Browser autofill** lists paired browsers and can disconnect each one.
  The extension's own Disconnect also removes its pairing from the vault when the vault
  is unlocked; when it's locked, only the extension forgets its keys.

**Messages.**

- Every request after pairing is sealed with the request key, a random 96-bit nonce
  and the client id as associated data.
- A request is refused if:
  - it opens with no paired browser's key;
  - it is more than two minutes old or new;
  - its nonce was seen in the last five minutes. When too many nonces are held, the
    oldest makes room, and every request sent no later than it stays refused for as
    long as it would have been remembered.
- Each response is sealed with the response key and bound to the request's nonce.
- The native host and the browser see only ciphertext. The one secret that leaves the
  app is the password of the login being filled, sealed for that browser and opened by
  the extension's background script, which passes it to the content script of the
  frame that asked.
- Logs never contain messages.
- Listing logins and checking a typed login don't count as activity, so they don't
  keep the vault from locking itself; filling and saving do.
- A browser may check at most ten typed logins a minute. The answer tells whether a
  password is the saved one, so without the limit a program holding the extension's
  keys, or a compromised renderer, could guess saved passwords through it. A page
  script can't ask: the extension checks only logins the user typed and sent.

**The local channel.**

- The app listens on a Unix socket in a fresh private (0700) directory, or on Windows
  on a named pipe with a random name that rejects remote clients.
- It writes where to an endpoint file in its local data folder, which only this user
  can write. Other users therefore can't point the host somewhere else, or squat a
  well-known name.
- On macOS and Linux the host also checks that the socket's directory belongs to the
  user and is private. On Windows it checks, before it sends anything, that the pipe
  is owned and served by this user, so another user can't take over a pipe name left
  behind by a crash.
- The app checks the `ssh-agent` pipe on Windows the same way before it sends a key:
  it must be served by this user or by the system, and it is opened with
  identification-only impersonation.

**Outside this model.**

- Malware running as the same user can read the browser profile, including the
  extension's pairing keys. With them, while the vault is open, it learns the titles
  and usernames of the logins of any site it names and which have 2FA, and gets the
  passwords and 2FA codes of the logins the user allowed that browser to fill in this
  session (a yes to one gives both); any other login needs the user's yes. With **Ask
  before filling** set to **Once after each unlock**, that is every password and code
  once the user allowed the browser since the vault last unlocked; set to **Never**,
  every one while the vault is unlocked. It never gets a 2FA secret, so the codes end
  with the user's session. The setting is in the vault,
  so the malware can't loosen it without the unlocked vault and the user's yes in the
  app's dialog.
  Once the extension changed its keys, using the copy revokes the pairing, as
  does the extension's next request when the copy changed the keys over it. Where
  it can read the app's memory (on Windows a program of the same user can; macOS
  protects the signed app, and many Linux distributions allow it only to the app's
  parent) or click the app's dialog, it gets more. No password manager's browser integration
  protects fully against malware running as the user.
- A compromised browser renderer for a site can ask for that site's logins without a
  click, but no other site's, and gets a password or a 2FA code only after the user
  allowed that login in the app. It can also have typed logins checked against that site's, at most ten a
  minute, and learn from the banner whether one is saved. It can save 2FA of its
  own to that site's logins without a click, too, within the ten changes a minute; 2FA
  it replaces stays in the entry's history.
- A site you log in to sees the password and the 2FA code you fill there, as it would
  if you typed them.

## Nearby

Two copies of the app on the same local network pair, and later talk, over a direct
TCP connection. The cryptography and the conversation (pairing, sending, adding a
device, syncing) are in `sshkm_core::p2p`, the networking and the system dialogs in
`src-tauri/src/nearby/`.

- **Local network only.** The app connects only to an address on the local network,
  whether the user picked a computer from the list, typed an address, or a chat
  reaches a contact: a private
  (`10/8`, `172.16/12`, `192.168/16`) or link-local IPv4 address, a unique local
  (`fc00::/7`) or link-local IPv6 one, or one in a network this computer has an
  address in (no wider than a `/16`, or a `/48` for IPv6), checked after a name is
  resolved. Loopback, multicast and anything beyond are refused, and connections
  from such addresses are closed at once.

- **Ports.** Each listener below (being visible, a QR code, the user's own devices, and
  chats) takes a free TCP port between 28340 and 28359 at random, and any other only when
  all of those are taken, so that one firewall rule for the range is enough. On Linux,
  while `ufw` is on and no rule is known to open the range, the app shows the command that
  does; it reads `ufw`'s settings and changes nothing itself. The rule names no network, as
  a phone's hotspot has a new one each time: what keeps others out is the check of their
  address above and each listener's handshake, not the firewall.
- **Visible on request.** The app announces itself (mDNS, `_sshkm._tcp`) and accepts
  connections only for ten minutes after the user clicks **Show for 10 minutes** (or,
  without a vault, **Get it from my other computer**), under a random instance name
  with the device name in the TXT record; the device key is never announced. It
  browses for others only while the Nearby page is open. The user's own devices find
  each other another way (below).
- **Device key.** Each computer has a Curve25519 key pair, made on first use and kept
  in the system's credential store. Paired computers know each other by the public key.
  Each shows a computer it knows by the name it keeps for it in the vault, never by the
  name that computer gives itself now; only a computer it doesn't know yet is shown by
  its own name. Two contacts or devices of the same name are shown with the day each
  was paired. A device name loses control, invisible and direction-changing
  characters when it arrives, and every system dialog shows any such character in a
  name as `<U+…>`.
- **Encrypted session.** Every connection starts with a `Noise_XX_25519_ChaChaPoly_SHA256`
  handshake (prologue `sshkm-p2p/1`; between the user's own devices a variant with a
  key from the vault, below): each side proves it holds its device key, and
  everything after is encrypted and authenticated. Messages are JSON of at most 1 MiB.
- **Pairing code.** Two computers that don't know each other both show a six-digit
  code, and each user says whether the other screen shows the same one. The code comes
  from the handshake hash and a nonce from each side; the side that connected commits
  to its nonce (SHA-256) before it sees the other's, and the other sends its own before
  it sees the first. Someone in the middle runs a separate handshake with each side, so
  the two codes match only by chance, one time in a million: they can't try keys until
  the codes agree, as they could if the code came from the handshake hash alone. The
  side that connected can work out the other's code before it reveals its nonce, and
  could hang up and try again until the code is the one it wants; so a computer that
  was connected to counts such sessions, and after three while it is visible it hides
  and says why. That keeps it to a few tries in a million each time the user shows it.
- **Both must agree.** A computer becomes a contact only when both users said the codes
  match. A "no", a cancel or a dropped connection on either side saves nothing.
  Contacts are kept in the vault (`sshkm.contact.<device key>` in its custom data), so
  pairing needs it unlocked. A computer that was a contact already keeps the name it
  has here when the two pair again.
- **One at a time.** While a pairing, an adding or a sync goes on, other connections
  are closed at once. A connection takes that one place only after its first steps,
  the handshake and the other side's `Hello`, which have ten seconds in all however
  slowly the bytes come. At most four connections take their first steps at once on
  each port, at most two of them from one address: a connection that says nothing,
  or one computer opening many, holds up nothing.
  The users have three minutes to compare the codes.
- **Sending.** After pairing, or straight away between contacts, the side that
  connected may send one item: a vault entry, a secret environment, a host, a hosts
  file group or a public key. The UI only names it; the backend reads it from the vault, `~/.ssh` or the
  hosts file. First goes a summary with nothing secret in it (title and username,
  alias, address and jump host, a group's name, size and first names, or a key's name,
  type, fingerprint and comment); the item itself goes only after the other user
  accepts. Any computer can announce any name: when the user sends to a computer
  picked from the list and the one that answers is a contact (or one of the user's
  devices) the vault keeps under another name, the app asks whether to send to it all
  the same before even the summary goes; on a no nothing goes. A password or an
  environment goes only after the user allows it in a system dialog that names the
  item and the computer as the vault knows it: the page's word (that the codes match,
  which computer was picked) is never enough for a secret. The receiver checks
  that the item matches the summary and that every name in a host is made of name
  characters only, refuses a host block that would add a directive running a program,
  and gives an alias a number when `ssh` reaches that name already: a `Host` line of
  the config or of a file it includes names it, a `known_hosts` file `ssh` reads trusts
  a key for it (its own or a certificate authority's; `~/.ssh/known_hosts`,
  `known_hosts2`, the system's `ssh_known_hosts` and those `UserKnownHostsFile` and
  `GlobalKnownHostsFile` name), or a block that sets `HostName` or `HostKeyAlias`
  may cover it. A host with a number still leads where the sender's alias did. When
  settings already in the config would give the host's server access to this computer
  (a `ForwardAgent`, `ForwardX11` or `RemoteForward` of a block that covers the alias,
  `Host *` or a `Match` included), the host is saved only after the user allows it in
  a system dialog that lists those settings. It never adds a server key for a host
  one of those files trusts a key for already, since `ssh` would then accept the
  sender's key next to it; it keeps its own and warns instead. A 2FA secret
  goes only if the sender ticks it; a key's passphrase never goes.
- **A server's password is for the server it was sent for.** It goes with the alias
  and where that alias leads on the sender's computer (account, host name, port and
  jump hosts, as `ssh -G` works them out, and the fingerprints of the server keys its
  `known_hosts` files trust for it), all of it in the summary; with no such key, it
  goes for no host, and no summary names a host without one. The receiver saves it
  for one of its own aliases only if `ssh -G` says that alias leads to the same
  place and its own `known_hosts` files trust one of those keys for it (the alias it
  was sent for, or another, such as the host received with it under a number): the
  same name on two networks is two servers. Otherwise it saves it as a login for no
  host, so the terminal never gives it, or its 2FA code, to another server. A version
  whose `Hello` doesn't name this (`server-password/1`) would bind it to the alias
  whatever that leads to there, so it gets the password for no host. When two
  entries are for the same alias, the one made first is used, by the terminal and by
  the Hosts page alike, so a received entry never takes the place of one the vault
  had.
- **An environment arrives as a new one.** Its summary names the project, the
  environment, how many variables (and secrets) it has and the first three names;
  the values go only after the other user accepts. The receiver checks every name
  (variable names are letters, digits and `_`), refuses control characters other
  than line breaks and tabs in values, and takes at most 1000 variables and 384 KiB.
  Names and notes may hold no line or paragraph separator (U+2028, U+2029, U+0085)
  and no invisible or direction-changing character but the joiners emoji and some
  scripts need (U+200C, U+200D): some programs reading an exported file would take
  them for another line. Variables that make a shell or a
  program run code (the list under "Run in terminal") may be sent: the sender's
  system dialog names them as such. Where a whole environment arrives, nothing lets
  its user pick them one by one, so they are left out of it, and the app names the
  ones it left out; variables added from a chat show them flagged and not picked,
  and the system dialog before they are added names the ones picked. A version
  whose `Hello` doesn't name this (`env-code-vars/1`) would save them and set them
  in a shell without asking, so they stay on the sender's computer: the environment
  goes without them, and the sender's system dialog names them as staying.
  It is saved as a new environment: one of the same name in that project gets a
  number (`prod 2`), so a sender can never replace or add to an environment the
  receiver has.
- **A hosts file group is never written on arrival.** The hosts file decides where
  names lead for every program, so a received group only becomes a change on the
  Hosts file page: the user sees the diff and saves it with the administrator
  password, as any other change (see above). Its entries must be plain IP addresses
  (no `%scope`) and host names made of name characters, none of them one the system
  relies on (`localhost`, …); comments don't travel. At most 1000 entries come in
  one group. A group of the same name gets a number (`Staging 2`), so the sender
  can't add entries to a group already there.
- **A public key arrives as a key of someone else's.** Only the public half ever
  goes: the sender's private key is never read. The receiver parses the line as an
  OpenSSH public key (one line, not a certificate) and writes it out again from
  what was parsed, as `~/.ssh/<name>.pub`. A name either half of a pair has already
  gets a number, so a received key never pairs with a private key of this computer;
  a name `ssh` tries on its own (`id_ed25519`, …) gets the sender's device name
  added, since `ssh` would otherwise offer someone else's key to every server. A key
  that is there already is not written again. Its fingerprint is remembered in
  `nearby.json`, so the audit doesn't report it for having no private key.
- **Own devices.** The user's own computers are a separate, higher level of trust than
  contacts. They are listed in the vault (`sshkm.device.<device key>` in its custom
  data), this computer included, so every copy of the vault knows all of them; a
  removed one stays as a tombstone, which is final: a sync never brings it back, and
  neither does the removed computer asking to be added; only adding it again from a
  computer that still is one of the user's devices does. That holds on the devices whose user
  added it: the dates in records aren't trusted, so on one that only heard of it, an older
  removal that a third device still passes on can take it off again. Record times are checked
  as RFC 3339 UTC, and a record dated more than five minutes ahead of this computer's clock is
  not taken.
  A device a sync makes one of the user's is named in that sync's summary, and My
  devices says which device the sync was with. A device's name and kind change only by its
  own word, and a sync never fills the list (it stops at 224 of the 256 records). The "own device"
  part of a conversation goes only to a peer whose `Hello` says it knows about own
  devices; older versions see nothing new.
- **Same vault, without telling it.** In its `Hello` each side sends an HMAC-SHA256
  over the session's handshake hash and its role, keyed with a key derived (HKDF) from
  32 random bytes the vault keeps in its encrypted custom data (`sshkm.own.key`). The
  vault makes them when the user first adds a device, and they travel inside the vault
  file. They never come from the vault secret or a password, so a peer learns nothing
  from the proof, not even something to test a guessed KeePass password against. A
  peer with the same vault checks it in constant time, and it can't be replayed in
  another session. The key is renewed when a device is marked lost (below), or with a new
  recovery key if a lost device may still have it. In a sync only the key the session is under counts. When a device is added,
  one of the earlier keys kept counts too, so that a device that missed a new one is not taken
  for one with another vault; the code and both users' confirmation (below) decide, as always.
- **The keys a computer has.** Each computer writes into its own record the public halves
  of its SSH keys (`sshKeys`), by itself: once the vault is unlocked, when `~/.ssh`
  changes, and before a sync. These are the key pairs in `~/.ssh`, backup copies and those
  in its folders too (one level down, linked folders not followed), and the ones the config
  uses from elsewhere, each with its file's name; and the keys its SSH agents list (the
  session's, and those an `IdentityAgent` in the config names). Never a comment, a path or
  anything private. An agent that can't be asked counts as holding what it held last, for
  30 days. The record is in the encrypted vault and goes only to the user's own devices. At
  most 16 keys and 8 KiB are told, the main ones first. `sshKeysMore` says that there are,
  or may be, others: keys that don't fit, a key file the app can't read, a linked folder, an
  agent that doesn't answer and of which nothing is remembered. An entry that isn't a key is
  passed over, and the record still taken. Each computer remembers outside the vault, in
  `nearby.json`, the keys it saw in another's record, a phone's too (up to 64, for up to 64
  devices), and what a computer said itself in a sync, as any own device can send another's
  record. When
  there is no room for more, what other devices say pushes out nothing a computer said
  itself.
- **A lost device stays lost.** A device marked lost on this computer is noted in
  `nearby.json` too. If an older vault file is put back, or another computer with the same
  file writes one in which the device is still the user's, it is marked lost again before
  anything syncs with it. One added again after the loss is left alone.
- **A lost device, on the others.** The loss reaches the user's other devices with their next
  sync, and none of them takes another's word for it: each asks its user once which device is
  really lost, the one named, the one that says so, or neither, and shows how it knows both
  (added here, by a sync with which device, or only in the vault; when, under which name
  first). Until the
  answer it syncs with neither, whatever their versions, and takes the removal of neither from
  a third. Only the date noted as this device's user added a device stands against its loss.
  Marking one lost takes Touch ID / Windows Hello, the phone's fingerprint or the master
  password, checked by the app or the core. A loss of a device that isn't the user's here is
  taken without a question, and passed on as one only heard of, which asks nobody anything:
  a device tells as its own word only what its user marked or confirmed.
- **Renewing the shared key.** Each device on which one is marked lost makes a new
  `sshkm.own.key` at once, 32 new random bytes. In a sync another device gets it, inside
  the encrypted session, only if none of the devices the key was made without is the user's
  there; what goes before that is the key's name, an HMAC of it. Of the keys made after the same
  losses all devices end on one, and when neither of two was made without both lost devices, on
  a fresh one. An earlier key is never taken back, as a device found and lost again since may
  have got it: where it would stay, a fresh one takes its place. Two devices whose users
  answered differently go on under a key both have, an earlier one. The earlier keys stay next to the new one (`sshkm.own.keys`): eight, any a
  device is still on, and the oldest while it isn't known which one a device is on, so a
  device that hasn't got the new one yet is still met. None of this is in the copy a sync
  exchanges. My devices says which devices don't have the new key yet, and which came through
  one that is lost now. No key is made or taken this way while the vault's file is in a synced
  folder, where it would go to every computer with that folder; there a new recovery key
  replaces one a lost device may have. A key older than a loss (a version before this marked it, the file was in such
  a folder then, or an older file was put back) is renewed later: by a computer once its
  vault is unlocked or changes, by any device in a sync, and by a phone before it gives its
  vault to a new computer. Versions before this keep the key they have and are met under it.
- **The recovery key, on the other devices.** Each device's vault file is its own, so a new
  recovery key made on one first puts only that file under it. The others get it in their next
  sync, inside the encrypted session and from a device that is the user's there, after both
  proved the same vault and settled what is lost.
  - Nothing changes there yet. The key waits in the app's data folder (`sync/recovery.json`),
    encrypted with XChaCha20-Poly1305 under a key derived from the device's own key, bound to the device
    that gave it, to the vault and to what was told of it. It is used once the master password
    is typed on that device, at an unlock or from My devices, or a new one is set with the
    recovery key before: the vault's file and the copies
    the app keeps are then re-encrypted. Touch ID / Windows Hello or the fingerprint goes off
    with the old key; a computer turns it on again itself when the password was typed in My
    devices. A computer then says which device the key came from.
  - The computer that made a key gives it only once the user confirmed it as saved: until then
    the others stay under the one the user has. A device added meanwhile, or another computer
    with the same synced folder, has the new one with the vault, and doesn't know that.
  - What goes before the key says only its id, how many were made before it, and which
    devices were marked lost by then (`sshkm.recovery.key` in the vault's custom data). The
    id is 128 bits derived (HKDF-SHA256) from the key, which is 256 random bits: nothing
    leads back from it, and it can't be guessed. A vault under a password the user chose, as
    one from KeePass, tells no id. The id ties what is told to the key: where an older
    version made a new one and left the note as it was, the note counts for nothing, and a
    key other than the one told isn't taken. The vault also notes the id of the key before,
    to know which of two is the newer (see `vault.keys` above); no sync tells the others that.
    A device takes no key made without a device that is the user's there. Of two keys, the
    lost devices decide which stays: the one made without all of them that the other was
    made without, and at least one more. Those this device's own user marked or confirmed
    lost count first, then those it only heard are lost. Where that doesn't tell them apart,
    the later one stays. Two keys each made without a lost device that may have the other
    both stay, until the user makes one more. A device goes over all the same where its own
    user marked or confirmed the loss the other's key was made after, and it only heard of
    the one its own was. Where that is so on both, one of the two goes over. While a
    question about the device that gave it waits for an answer, the key isn't used; once
    that device is removed or lost, it is dropped. It is passed on only by a device whose
    own vault is under it.
  - The copies of the vault a sync exchanges are encrypted for that session, so devices under
    different recovery keys still sync. With a version before this they are encrypted with the
    recovery key, as before: between devices under different ones a sync with entries ends
    before anything changes, and says to update the app there.
  - A vault in a cloud service's folder, or one the user said a lost device has too, takes
    no key this way, as its file would change for every computer with the folder. The app
    can't tell one that Syncthing or a network drive shares: there a key that waits is taken
    as on any computer, and the others with that folder get it with the files. One that was
    offline can still save the vault under the old key (see `vault.keys` above). A key made
    in a synced folder, or whose vault synced from there, goes to the others, but never
    counts as made after a loss, also once the vault is moved: the lost computer may have
    the same folder. The same goes for a device that is found and added again: the others
    hear that it has the key in their next sync with one that knows.
- **A lost device's SSH keys.** Marking a device lost changes nothing on a server by itself.
  The dialog lists the keys it told, those this computer saw in its record before, and any
  the user finds on a server or pastes, and takes the ticked ones off the servers the user
  ticks. To take keys off, the page names them only by fingerprint; the app takes the keys
  themselves from what it knows of a device that is marked lost. A key the user finds or
  pastes gets there first, as a plain public key, and is held to the same rules.
  - A key that this computer has, or that another of the user's computers said it has, isn't
    taken off anywhere: it has to be replaced there first. For a computer that hasn't told
    all its keys the user says that it uses others. The app checks this again right before
    each server.
  - A record alone, which any of the user's devices can write, doesn't decide that: a lost
    key that another computer's record tells, or a removed device's, isn't ticked and says
    whose it may be, and goes only when the user ticks it. So is one of another phone's,
    whose record is all there is to know its key by. The app remembers the keys it saw in
    each record, in its own `nearby.json`: one written anew, or a removal another device
    sent, hides none of them.
  - A lost phone's key is held to these rules. For one that the user hasn't put on a server
    from this computer, they are asked about the computers that haven't told their keys as
    well.
  - Before a key comes off, this computer signs in with keys alone, over a connection of its
    own, and reads in `ssh -v`'s log (a new file, as for a key's replacement, below) which
    keys the server accepted. If a lost key is among them, or the log doesn't say, the
    server stays as it is, and the dialog says why. The other hosts of the config with that
    account are looked at too; one that can't sign in at all counts only if the server
    accepted a lost key for it.
  - The file is read back after the change: a lost key still in it counts as not removed.
  - Git services, whose keys aren't in an `authorized_keys`, are listed with their pages.
  - Which losses this computer is done with stays in its own `nearby.json`.
  - The phone marks a device lost too, with the fingerprint or the master password, but
    changes no server. It shows the keys' fingerprints and which other devices' records tell
    the same key, for the user to take them off on a computer.
- **Starting over.** A device that was found, was marked lost by mistake or is to be given
  away can start over ("Start over on this computer…" and "… on this phone…" in My devices):
  its vault goes, and it is added again as a new device. It takes the open vault, and a
  yes in a system dialog on a computer, the fingerprint or the master password on the
  phone. With the vault go its backups in the app's folder, the sync history, the chats,
  the paired browsers, device unlock and the device key; on the phone also the servers it
  carries and its SSH key in Keystore, so its new key has to be put on servers again.
  - `~/.ssh` stays as it is, and so do the backups of `config`, `known_hosts` and the
    system's hosts file. A vault in a folder the user chose is never deleted: the app
    stops using it and says where it is. If another vault is in the app's own folder then,
    it gets a name with the date, and its backups there go.
  - The app first lists what none of the user's other devices had as it is here at the last
    syncs: everything, on a device that never synced. A deletion or a change from another
    device that was put off or turned down here counts as not there, and so do projects and
    paired computers that the other device didn't say it kept. It names the devices that
    list rests on and when they last synced: whether they still have the vault, only the user
    knows. Not in the list: the recycle bin, folders, server keys, and what another device
    changed or deleted since that sync.
  - "Save a copy…" by the list on a computer makes the encrypted KeePass file, with all of the
    vault. It opens with the vault's recovery key, so one made here and not saved yet is shown
    first.
  - The vault goes in one step (its file or folder gets another name, or the settings stop
    naming it), and the rest as the app starts again, before anything reads it. Cut short
    before that step, the vault is as it was; after it, the next start finishes. A vault the
    device has got since is never touched, also while its file is away. What can't be
    deleted is listed and tried again at every start; once there is a vault again, only
    what was noted of the old one is (its file, its backups by name, its keys in the
    credential store), as every other name in the app's folder is the new one's. The old
    device key and the phone's old SSH key are never used again,
    also while the credential store or Keystore refuses to delete them.
  - The files are deleted, not overwritten, and the system's own backups (Time Machine) are
    out of the app's reach. Whoever had the device may have a copy of the vault too: against
    that, only marking the device lost, new passwords and a new recovery key help.
  - The servers in a found computer's `~/.ssh/config` go to the user's other devices with
    its first sync. After starting over, it lists those changed since its last sync. It makes
    that list itself, so the list is a help and not a guard: whoever changed the computer
    can have changed that too. What protects is the sync's report, with Undo, on the other
    devices, and that settings which can run commands are asked about there, as in any sync.
    Servers deleted on the other devices meanwhile come back, as the computer no longer
    knows what it synced.
- **Adding a device.** The computer with the vault connects to the other. Both users
  compare the code, always, even between contacts; then the first user confirms with
  Touch ID / Windows Hello or the master password. Only the app's own check of either
  counts: a yes from the page, or one left over from the code comparison, is never
  taken for it. Touch ID / Windows Hello names the other computer by the code both
  screens show (and by the name the vault keeps for it, if any), never by the name it
  gives itself; after the master password, which is typed into the page, a system
  dialog that names the code asks too. If the other computer has this vault already,
  its user confirms in a system dialog as well, and it is never added together with a
  computer the user removed. Only then does each record both
  computers as the user's devices. Two different vaults are never merged: the
  conversation stops before the code. If the other computer has no vault yet (it
  waits for one, `join=1` in its announcement, and takes nothing but being added),
  it gets the vault file in parts (its size and SHA-256 first, at most 256 MiB) and
  then the vault secret. The file is written for it without compression, and it reads it
  only within bounds, as a sync copy (below): KDBX 4 not compressed, its XML checked for
  depth and size before it is parsed; a compressed file, from an older version, is
  refused with "update the app". It checks that the secret opens the file, keeps both in
  memory only, and writes the file once its user has set a master password of its
  own. Someone else on the network who answers in place of that computer shows a
  code the user never sees on their own screen, and the real computer shows none.
- **Adding a phone** ([design](docs/phone-sync.md)). While the "Add a phone" dialog is open, the app
  listens on a port of its own and shows a QR code with that port, up to four of its
  IPv4 addresses on real local networks (no VPN tunnel's, no CGNAT), its device key and a
  one-time 128-bit token, which never shows as text. The phone connects; the computer starts a
  `Noise_XXpsk0_25519_ChaChaPoly_SHA256` handshake (prologue `sshkm-invite/1`) with a
  key derived from the token mixed in from the first message, so only who read the code
  completes it, and anyone else fails before this computer sends its device key; the
  phone checks that key is the one the code names. The first phone to complete the
  handshake while no other conversation goes on uses the code (the conversation's slot
  and the code are taken together, so a sync starting meanwhile leaves the code unused):
  the port closes, and it serves exactly one conversation,
  adding one of the user's devices from this computer's side, with the code compared
  on both screens and Touch ID or the master password, as above. The code lives at
  most ten minutes and goes when the dialog closes or the vault locks; a newer request
  replaces it and stops it. A connection that comes while another conversation goes on,
  or from beyond the local network, is closed before the handshake and uses nothing.
  While it shows, the window is kept out of screen captures and screen sharing on macOS
  and Windows; Linux has no such window property, and there the dialog says not to
  show the code in a screen share. Someone who photographs the code and connects first
  reaches the code comparison and no further: the user's phone can't connect any more
  and says so, and the computer's code is one their phone doesn't show. The phone reads
  a code strictly (exactly its fields, canonical base64url, a port) and connects only to
  its addresses on the phone's own local network, nowhere else. The phone is recorded with
  `kind: "phone"`.
- **Getting the vault from a phone** ([design](docs/phone-sync.md)). On a computer without a vault, "Get my vault from a phone" shows a join code
  (`sshkm:join`), with the same fields, rules and lifetime as an "Add a phone" code. The
  window is kept out of captures while it shows, and the code goes when the dialog closes,
  when the app quits, once used, or once a vault appears on the computer (a phone is
  admitted only while there is none, and is told of one that appeared, so it sends nothing). The phone connects and starts the handshake itself,
  as the side that gives the vault, with a prologue (`sshkm-join/1`) and a key (HKDF info
  `join v1`) of its own, so neither kind of code completes the other's handshake. It
  checks the computer's device key against the code's before it sends its own. The code
  comparison follows, then the phone user's fingerprint or master password, as the app
  checks them, then the vault file and its secret. On the computer they go through the
  same bounds and checks as a vault from another computer, and stay in memory until a
  master password is set. Meanwhile the computer shows which device the vault came from
  and what it holds, with "This isn't my vault", which throws it away: someone who
  photographed the code and connected first could otherwise hand over their own vault.
  The hosts and server keys come with the first sync, which the computer starts with
  that phone.
- **Reachable by own devices.** While the vault is unlocked, there is another own
  device, and the user didn't switch it off, the app listens on a port of its own
  and announces it as `_sshkm-own._tcp` under an HMAC of its device key and the
  current ten-minute window, with nothing else in the record but the version: one name for
  each shared key its devices may still be on, all with the one port. The
  names change every window, the port is picked anew, and neither says anything to others; the user's devices
  recognise them. The handshake there is `Noise_XXpsk0_25519_ChaChaPoly_SHA256`
  (prologue `sshkm-own/1`), with a key derived from the vault's `sshkm.own.key` mixed
  in from the first message (the listener tries every key it keeps): a
  computer without the vault fails at once, before this
  one sends anything, its device key included; the one that connects checks that the
  device key is the one it looked for before it sends its own. On that port only a sync is taken,
  and only from a device that is one of the user's and proves it has the vault.
  Devices on versions before this handshake can't sync with this one until they are
  updated. With automatic sync on and announcing switched off, the app still browses
  for the user's devices while the vault is unlocked (browsing announces nothing) and
  connects to them itself. A computer the user removed from their devices still has that key, as it
  has the vault: it gets through the handshake, and is turned away right after it as
  no longer one of the user's devices, until the key is renewed and every other device has
  the new one.
- **Syncing hosts.** Only `Host` blocks for single names go: never `Match`, `Host *`
  and other patterns, options before the first block or `Include`. A block goes
  without what belongs to the computer (`IdentityFile`, `CertificateFile`,
  `IdentityAgent`, `UseKeychain`, `IdentitiesOnly`, PKCS#11 and security key
  providers, control sockets, other `known_hosts` files) and without any value that
  names an absolute or home path. The receiver checks every id, keyword and value
  again, keeps its own options of the block where they are, and puts new blocks
  before `Host *`. What changed is told by a snapshot of each other device's last
  sync, kept as HMACs (keyed with a key derived from the device key) of each field,
  never the values. A change that would add a directive on the list under "Standard
  files only" above is never made unasked, and neither are deletions past five a day
  from the user's other devices, all of them together: those this computer made
  without asking in the last 24 hours count with a sync's own, so the limit holds over
  time, not per sync, and a device gets no more by syncing under other device keys or
  through another device. They are kept in a small file for this computer, written
  before the sync changes anything, so a sync that ends early counts too; a file that
  can't be read counts as at the limit, and is written so for a day. On the computer
  that didn't start the sync, the deletions the other user's choices on conflicts
  would make (moves to the recycle bin included) count as well. The user of the
  computer that started the sync decides there, and the other computer puts them off
  until its own user syncs from it. A change that adds such a directive, a conflict
  settled for the other computer's version included, is written only after
  that user allows it in a system dialog that lists the hosts and directives; on a no
  it waits for the next sync. A change turned down is not asked about again until it
  changes. A conflict is the user's choice too. Both files are backed up before a sync
  writes them, and a file changed meanwhile is not written. Before each sync that
  makes such deletions, the file is also kept as it was in a backup the rotation of
  the last 20 never removes: the first of each day for 30 days, and the 16 newest.
- **Chats.** Contacts and the user's own devices can chat: texts, secrets that
  expire, variables and the items above as cards ([design](docs/p2p-chat.md)).
  - _Only while both are online._ A computer is online while its vault is unlocked
    and Nearby is open in a visible window, and two minutes after (hiding to the tray
    counts as leaving). There is no outbox, no relay and no background listener.
  - _Presence only contacts recognise._ The app announces `_sshkm-chat._tcp` under a
    random name that changes every ten minutes, with one tag per contact: an
    HMAC-SHA256 of the announcing device, the name and the window, keyed with the
    _contact key_, HKDF over the X25519 of the two device keys (salt `sshkm contact`).
    Nothing is stored or exchanged for it, and it is gone once either side removes the
    other. The tags are shuffled and padded with random ones to 16, 32 or 64, so a
    stranger learns only that an app with Nearby open is there and that bucket.
  - _A knock before the handshake._ The chat port sends a random 16-byte challenge
    and waits up to 5 seconds for an HMAC of it with a contact key; anyone else is
    hung up on before the Noise handshake, so they never get the device key. The
    challenge and the knock are the handshake's prologue (`sshkm-chat/1` ‖ challenge ‖
    knock), so a chat session can't pass for a pairing one. Both `Hello`s must name
    `chat/1`; an older version is never connected to for a chat.
  - _Limits._ Frames of at most 1 MiB; texts and secrets of 16 KiB; terms from five
    minutes to seven days; 30 frames at once, then two a second (more closes the
    session and turns that contact away for a minute); three offers waiting; 16 chat
    sessions and 8 connections at the knock. A frame that doesn't pass the checks is
    refused; one that doesn't parse ends the session. Each message has a random id,
    and one received twice is kept once.
  - _Secrets._ Values reach the page only when the user clicks Show, one at a time,
    and hide again after 30 seconds; Copy goes through the app's clipboard, like a
    password. Both count against the same budget as the vault's passwords
    (`secret_gate::take_secret`: ten in a row, then one every six minutes, each one
    past that asked for in a native dialog naming the secret and the computer it came
    from). Each side wipes a value when its term ends (at the next unlock if the
    app was closed). The sender can wipe it earlier on both computers while the
    receiver is online: the wipe goes there first, and if it can't, nothing is wiped
    and the user is told. Offline, the sender can wipe it here only, which the button
    says; the receiver's copy then goes at its term. The receiver may have copied it
    before: the app says so. Secret frames are padded to 512 bytes,
    so their length doesn't tell a password's.
  - _Variables_ are added to an environment only after the user reviews them: new
    names are ticked, replacing a value never is, and names that change how programs
    start (`envs::risky_variable`: `PATH`, `LD_*`, `NODE_OPTIONS`, …) are flagged and
    never ticked. _Items_ go as in Sending above, with every check.
  - _Storage._ History is not in the vault file: each conversation is
    `chats/<id>.chat` in the app's data folder, XChaCha20-Poly1305 with a key derived
    from 32 random bytes the vault keeps for this computer (`sshkm.chat.<device key>`
    in its custom data), both devices' keys as associated data, and a name that is an
    HMAC of the other device's key. So it is readable only while the vault is
    unlocked, on this computer only; vault backups and a synced vault never carry it,
    and the sync between own devices keeps that custom data per computer. Deleting a
    chat or a value removes it from the app's files; copies the system made of the
    encrypted file before (Time Machine, snapshots) stay as safe as the vault.
  - _Asked natively._ Sending variables, offering a login or an environment,
    accepting one into the vault and adding received variables to an environment
    each wait for a system dialog the page can't answer (`confirm::require`, with
    its one-second rule). It names what goes and to or from whom, lists replaced
    values and risky names, and shows names from elsewhere with their hidden
    characters as `<U+…>`. Texts and secrets typed in the composer need none: the
    page has them already. The page never names a peer's address or marks one
    online; sends go only to a contact the backend recognised.
  - _Notifications_ say who wrote and how many messages, never what.
  - _Older versions._ Every `Hello` names what the app can do (`features`). A message,
    item or summary of a kind a version doesn't know parses as unknown and ends as
    "needs the new version"; an item that needs a feature the other side didn't name
    is never offered.
- **Syncing server keys.** `known_hosts` only grows: a computer adds the other's keys
  for a host it has no key for, counting a matching `@cert-authority` line as one, and
  never adds a key it marked `@revoked`; such keys are shown as a difference. A key or
  certificate authority trusted for the host in another file `ssh` reads
  (`known_hosts2`, the system's `ssh_known_hosts`, or one `UserKnownHostsFile` or
  `GlobalKnownHostsFile` names) counts too: nothing is written next to it. For a
  host it trusts another key of the same type for, it keeps its own and shows both
  fingerprints: one of the two may have met a server pretending. Only the user drops a
  key: on a computer in "Check a server's key" or the list of server keys, on a phone with
  "Forget keys" on the server's page, which asks first. The next sync then brings the
  other device's.
- **Syncing the vault.** When both computers sync the vault's entries and neither keeps
  its vault in a cloud folder (which keeps the file in step itself), each sends the
  other a copy of its database as bytes over the session: a KDBX file encrypted with the
  vault's secret, without the database's custom data (paired browsers, the key own
  devices share, the key of `.env` revisions, the chat's key, other programs'
  settings) and without entries or groups marked `sshkm.local`. The receiver opens it
  only with its own secret and only if its root is this vault's: two vaults are never
  merged. Each manifest first carries a digest of all the vault's items, a SHA-256 over
  their ids and keyed field hashes; when both are the same, no copy is sent either way
  and the snapshot is taken from the items as they are. A version before it sends none
  and gets the copies as before. The copy is written without compression, and the receiver refuses one that
  is compressed, decrypts it itself and checks it before the KeePass library parses
  anything: an outer header of at most 64 KiB, key derivation parameters each of its
  own type and within bounds as used, at most 65,536 attachments, its XML at most 96
  levels and 8,388,608 elements, no document type, no attachment stored compressed,
  and a list of local items no longer than any copy needs. So reading a copy never
  inflates, allocates or recurses beyond bounds. It refuses a copy over 256 MiB, with key derivation settings
  out of bounds, more than 65,536 entries, 8,192 groups, 64 levels or 262,144 removal
  records, or an entry with a group's id; leaves out an id that is an entry on one side
  and a group on the other; takes at most 64 earlier versions of an entry; counts a time
  more than five minutes ahead of its clock as now; and never reads the copy's custom
  data. Changes are found against a snapshot of keyed HMACs per field, never
  values, as for hosts. An entry or group only one side changed takes that side's
  fields; one both changed differently, or one deleted and the other changed, is the
  user's choice, which shows the names of the fields that differ. A text field's two
  values come only when the user asks, only for an item both computers changed while
  its review is open, at most 200 in a sync, and never a 2FA secret (`otp`,
  `TOTP Seed`, `TimeOtp-Secret-…`, `HmacOtp-Secret-…`). A secret one (a password, or a
  field protected on either computer) counts with the ten secrets in a row above, and
  past them is asked for in a system dialog. The other computer's copy is
  kept in memory only during the sync, and goes when the vault locks. The version not kept stays among
  the entry's earlier versions on both computers, whatever the history limit. A shared
  value goes only after the environments here
  that still use it got their own copies, and references still resolve only to shared
  values. Adding or changing a variable that makes programs load code (`LD_*`,
  `DYLD_*`, `NODE_OPTIONS`, `PATH`, `BASH_ENV`, `GIT_SSH_COMMAND`, …), or the value of a
  shared value such a variable uses, is a risky change: the user who started the sync
  decides on it and allows it in a system dialog that lists each variable with the
  value it would take, in full up to a thousand characters (past that its start and its
  end), runs of spaces as one, and invisible, direction-changing or line-breaking
  characters escaped; the other computer puts it off. Deletions and moves to the
  recycle bin count with hosts' toward the same limit of five a day, and the vault
  is kept as it was before each sync that makes them, as the config is. The other
  device's records (devices, projects, contacts) are saved as one change, then its
  entries and groups are applied in memory as another and saved once, each after a
  backup of the file, a conflict settled for this computer's version included; an
  entry the user changed while deciding is left for the next sync. A binding of a
  `.env` file comes with its environment's kind and level as one value, so a sync
  never lowers its protection: a level-3 file on a system without pipes, or a level-1
  file of a remote environment, is never written. What a computer keeps to itself
  (`sshkm.local`) goes in its copy as UUIDs only, without the custom icons only it
  uses, so the other side never takes it for deleted; one a copy carries all the same
  is left out. Here it blocks the deletion of its group and of a shared value it uses.
  After a merge, removal records stay within what a copy may carry, and entries and
  groups within the limits. Contacts sync as records, the one changed last winning; a
  removed one stays as a tombstone.
- **Changes this device's user didn't start.** A device writes at most 100 changes a day
  from syncs its own user didn't start, from all the user's other devices together: hosts
  and vault items added or changed, server keys added, and conflicts settled for the other
  device's version (deletions have their own limit above). That is every sync this device
  answers and every automatic one. They are counted over 24 hours in `sync/unattended.json`,
  written before the sync changes anything, as the deletions are; a file that can't be read
  counts as at the limit, and is written so for a day. A sync that would pass the limit
  writes none of them: they wait until this device's user syncs from it and sees them in
  the review, and what waits is kept with the other device's snapshot to be shown. The
  devices', projects' and contacts' records still sync.
- **Automatic syncs** ([design](docs/auto-sync.md)). One is started only with a device whose
  `Hello` at the last sync with it said it knows them (`auto-sync/1`); otherwise it ends
  after the handshake, before this device says anything, so a version before them never
  sees one. The device that starts one says so in the encrypted `Own` message, and the
  other says whether it has automatic sync on; unless both do, the sync ends after the
  `Hello`s, before any manifest, with nothing written. On
  the device that starts one nobody answers the review: it takes no choices, so conflicts,
  deletions past the daily limit and the risky changes above wait as on the device that
  answers, and no system dialog is shown. The switch is local and never synced. Such a sync
  keeps a record only where it changed something, and its saves of the vault,
  `~/.ssh/config` and `known_hosts` keep their backups in a rotation of their own
  (`<file>.<time>.auto.bak`, at most one an hour, the 10 newest), so they never push out
  the 20 backups of the user's own saves. On the desktop the app starts one only with a
  device that has it on and has learnt of it at a sync the user started; it never starts a
  sync that counts as by hand itself, so every sync the app starts stays within this
  device's daily limit. It never takes the conversation slot from what the user looks at,
  started here or by the other device (that one is hung up on): not from a sync by hand
  still open or one the user is starting, nor while a QR code or "Show for 10 minutes" is
  on; turning either on stops one running at its next step on the connection. The system notification that changes wait names only the device.
- **Sync history and Undo** ([design](docs/sync-history.md)). After each sync the
  computer keeps a record in `sync/history/` (owner-only, never synced, never sent): ids,
  names, the names of the fields and hashes keyed with a key derived from the device
  key, never a value. It is sealed with another key derived from the device key, so a
  record planted or edited in the folder is listed as one that can't be read and never
  undone. Host blocks before and after, and the public server keys added, are in it in
  plain text, as `~/.ssh/config` and `known_hosts` hold them. The vault's items as they
  were before the sync are kept next to it in a small KDBX encrypted with the vault's
  secret, read with the sync copy's bounded reader, used (for Undo, and for their titles)
  only for items whose hashes match the record, and re-encrypted with a new recovery key.
  Records are kept 30 days, at most 1,000. Past 256 MiB of copies a copy goes before its
  record, the busiest day's oldest first, so a burst of syncs can't age out the record of
  an earlier change; that record still undoes its hosts, server keys and the items it added.
  - _What Undo writes._ Only this computer's own earlier state, as a change like any other:
    the three-way merge runs again with the copy as the other side. What changed since
    the sync, or that a later sync touched, is the user's choice, item by item; nothing
    chosen stays as it is now. Entries go to the recycle bin, never deleted for good; a
    host block is removed only after a backup of the config; a server key's own line
    alone leaves `known_hosts`, and the key is noted as undone so no sync adds it back.
  - _As previewed._ The preview is planned after the vault is read again and the files'
    revisions are taken; the app keeps it until the Undo, until it is closed or until the
    vault locks, and Undo does exactly that. A file changed meanwhile, or a vault that
    doesn't save, leaves its part as it is, and the user is told; nothing of a vault part
    that wasn't saved stays in memory. Each part is marked undone on its own, so a later
    Undo does only what is left.
  - _One at a time._ An Undo or a new recovery key holds the conversation slot: a sync,
    another Undo or a new recovery key is refused until it ends, so no copy is kept
    under a secret that is being replaced.
  - _On the other devices_ an Undo is an ordinary change the next sync brings, its
    deletions counted toward their daily limit and confirmed past five.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through
[GitHub security advisories](https://github.com/nuriddin2468/ssh-key-manager/security/advisories/new).
You will get an answer within a few days.
