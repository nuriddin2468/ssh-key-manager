# Roadmap: projects and environments

Where the app goes after the in-app terminal and secret environments: a **project**
gathers everything one piece of work needs — its SSH hosts and keys, vault logins,
environments and their `.env` files, local folders and terminal — and the app becomes the
one place that manages and syncs those `.env` files, locally, without a cloud.

Each step lands as its own pull request (or a few). A pull request that finishes a step
ticks it here, with its link.

## Decisions

- **Audience: the broad public.** Individual developers first, small teams next. No
  server, no account: the vault and the local network (Nearby) carry everything.
- **Keep `.env` files; manage them.** The app is the source of truth and writes the files
  projects need, keeping them in sync both ways: an edit in an editor (or by an AI agent)
  lands in the vault, a change in the app lands in every file that uses it. Every tool,
  IDE and operating system keeps working.
- **Environments are `local` or `remote`.** `local` is the developer's own machine (what
  "dev" meant in the discussion). `remote` is everything else: a shared dev server,
  staging, production.
- **Protection levels per project**, chosen per environment file:

  | Level                               | On disk                                                      | Systems      | Default for |
  | ----------------------------------- | ------------------------------------------------------------ | ------------ | ----------- |
  | 1. File always                      | a regular `.env`                                             | all          | `local`     |
  | 2. File while the vault is unlocked | written on unlock, wiped on lock, sleep and quit             | all          | —           |
  | 3. Virtual file                     | nothing: a named pipe (FIFO) the app answers                 | macOS, Linux | —           |
  | No file                             | nothing; used through the app's terminal ("Run in terminal") | all          | `remote`    |

  A `remote` environment gets a file only when the user chooses level 2 for it, with a
  warning.
- **No CLI, no shell hook and no MCP server for now.** Files are the only channel; agents
  read them like any other tool. Agent protection rests on the agents' own ignore rules
  (added with consent) and on the leak scanner. MCP may come back later as an add-on.
- **Projects are labels, not folders.** An item can belong to several projects (a shared
  bastion, one GitHub key). **Personal** is everything in no project; it is never shared.
- **Projects are the main navigation.** A project's page is where things are _used_
  (connect, copy, run, open a terminal in its folder); the type sections — Keys, Servers,
  Passwords, Environments — become a library where things are _managed_. Projects must
  replace navigation, not add a dimension next to it.
- **Projects are suggested, not built by hand**: from environments' project names, Git
  folders and remotes, `ProxyJump` chains, host name prefixes and domains, KeePass groups.

## Steps

### 1. Choose the shell — done ([#33](https://github.com/nuriddin2468/ssh-key-manager/pull/33))

Local shells in the Terminal (Local shell, New session → This computer) and for
Environments' Run in terminal: PowerShell 7, Windows PowerShell, Command Prompt, Git Bash
and WSL distributions on Windows; the user's shell, `/etc/shells` and Homebrew's on macOS
and Linux. Settings → Terminal → Default shell. `src-tauri/src/terminal/shells.rs`.

### 2. Projects — done

The foundation for everything below.

1. **Model and storage** (`sshkm-core`): a project has a name, a color, folders, and
   members by reference — hosts by alias, keys by fingerprint, vault entries by KeePass
   tag, environments by their existing `Environments/<project>` group. Kept in the vault,
   so it syncs to the user's devices with it; a copy without secrets (names and
   references) shows projects while the vault is locked, as the SSH sections work then.
   Nothing is written into `~/.ssh/config` for membership. Done:
   [#34](https://github.com/nuriddin2468/ssh-key-manager/pull/34).
2. **Suggestions**: the app proposes projects from what it finds (see Decisions); the user
   confirms each. Done:
   [#35](https://github.com/nuriddin2468/ssh-key-manager/pull/35).
3. **Navigation and the project page**: projects (Personal first) at the top of the
   sidebar, the library below, system sections last. The project page: hosts (connect),
   environments (file state, run), logins (copy), keys (in the agent or not), folders
   (open a terminal there, in the default shell, with the `local` environment), tunnels,
   audit findings for the project. Adding items to a project from the library. Done:
   [#37](https://github.com/nuriddin2468/ssh-key-manager/pull/37).
4. **Project page polish**: cards show five rows, problems first, and Show all for the
   rest; two columns that don't push each other down; an item's name opens it in its
   Library section, with a way back to the project; Add also makes a new host, key, login
   or environment in the Library's own dialogs, and it joins the project; a project folder
   can be shown in Finder, Explorer or Files (the backend checks it is the project's).
   Done:
   [#39](https://github.com/nuriddin2468/ssh-key-manager/pull/39).
5. **Hosts file entries in projects**: a project holds names of the system hosts file
   (`hostsfile:<name>`, synced like its other members); its page shows their entries, name
   → address, each turned on or off through the hosts file's own review, admin rights and
   backups, and flags a name the file no longer has. Added from the Add menu or a Hosts
   file entry's menu; suggested from the names and domains of the project's hosts. One
   switch turns all of a project's entries on or off: one review that names what else it
   touches, one password, Undo through the backup. Lines that also list a system name
   (`127.0.0.1 localhost app.test`) are left as they are. Not yet: a name renamed in the
   Hosts file section isn't followed; the project flags the old one as gone. Done:
   [#41](https://github.com/nuriddin2468/ssh-key-manager/pull/41).
6. **All projects, the home screen**: the app opens on it and ⌘1 comes back (it was the
   project used last). A card per project, Personal first: what it holds, its problems
   (audit findings, members missing on this computer, `.env` files that need attention)
   and quick actions — a terminal in its first folder on this computer, that folder in
   Finder, Explorer or Files, a session to its first host with a shell. Above the cards:
   Audit's numbers (or "No issues found"), one Unlock prompt while the vault is locked,
   and the suggestions. The first run explains projects and leads with Generate key while
   there are no keys. Done:
   [#42](https://github.com/nuriddin2468/ssh-key-manager/pull/42).
7. **Environments by project**: an environment belongs to one project (or Personal) by
   its entry id, as logins do, and "group" leaves the app. Within a project it may have a
   part (`backend`, `frontend`), shown only when there is more than one; a stage is unique
   within a project and part. Nothing moves in KeePass: an environment from before keeps
   its group, whose name is its part, and gets the `project/<name>` tag; new ones are
   filed under `Environments/<project>/<part>`. The step from groups runs on every unlock,
   changes only project records and gives the same result on two devices at once; older
   versions keep seeing the groups. Core and app:
   [#44](https://github.com/nuriddin2468/ssh-key-manager/pull/44). The Environments page by
   project and part, creating with a part (naming the first when a project gets a
   second), Move to project… and Rename part…:
   [#45](https://github.com/nuriddin2468/ssh-key-manager/pull/45). Where a record put an
   environment, or took it out, is kept for good, so the step never brings one back after
   the 400 days other removals are kept; a suggestion that adds to a project of one part
   names the first part too, and shows environments by part and stage:
   [#46](https://github.com/nuriddin2468/ssh-key-manager/pull/46). A removed project's
   hold outranks one the step placed on a device that hadn't heard of it, so the
   environment stays in Personal:
   [#47](https://github.com/nuriddin2468/ssh-key-manager/pull/47).
8. **Environments follow folders**: a part of a project can have a folder of its own,
   one of the project's folders or a folder in it (`apps/api`), kept in the project's
   record as a member of its own kind, so it syncs with the project, the one set last
   wins on every device, and older versions pass it on. Without one, a part works where
   its local stage's `.env` file is, else in the project's first folder. Run in terminal
   opens there (every stage, remote ones too); Open terminal in a folder gets the local
   stage of the part that works there, and in a folder with several parts (a monorepo's
   root) asks which, or none. The project page's Folders card is a tree, folder → part
   subfolders → stages, with Folder… on each part; an environment shows its folder. New
   environment asks for the part's folder (folders with `.env` files, the project's, or
   another) and can take a `.env` file it finds there under management. Not yet: "Open in
   editor". In review:
   [#53](https://github.com/nuriddin2468/ssh-key-manager/pull/53).

### 3. Managed `.env` files — done

Environments get files, inside projects. Core, commands and mocks (local or remote,
bindings, safe writes, lossless editing, two-way sync, the management center's data):
[#38](https://github.com/nuriddin2468/ssh-key-manager/pull/38). The UI (file bindings in
the Environments pane, the Files view, Undo, conflicts):
[#40](https://github.com/nuriddin2468/ssh-key-manager/pull/40). The file-state line under
each environment on a project's page, `.env` files that need attention among a project's
problems on All projects, and the review's leftovers:
[#43](https://github.com/nuriddin2468/ssh-key-manager/pull/43).

- Bindings: environment → file(s) in the project's folders (`.env`, `.env.local`,
  `.env.development.local`…; several in a monorepo).
- Safe writes: atomic, owner-only permissions, never through a symbolic link, only inside
  the project's folder. Not ignored by Git → offer to add the line to `.gitignore`.
- Two-way sync: a file watcher picks up edits (editors that save by renaming included) and
  saves them to the vault with Undo; the app's changes rewrite the files. Edits change only
  the lines they touch — comments, order, quoting and `export` stay byte for byte. Both
  sides changed → the compare dialog. Files changed while the app was closed are caught
  at start by their hash. A removed line removes the variable, with Undo and the entry's
  history.
- Management center: per project and overall — files that differ from the vault, missing
  variables against `.env.example`, files Git doesn't ignore, files in cloud-synced
  folders, unmanaged `.env` files found on disk with "Take under management".

### 4. Protection — done

1. **Leak scanner — done** ([#36](https://github.com/nuriddin2468/ssh-key-manager/pull/36)): the vault knows the exact values, so it
   finds them without false positives — secret variables and entry passwords, as they are,
   escaped in JSON, percent-encoded or in base64, a private key by its lines; values too
   short or plain to mean anything are skipped. In AI tools' session history (Claude Code,
   Codex, Gemini CLI, Continue, Cline, Roo Code, Aider), the shell history, and folders the
   user picks: what Git would commit there, and `.env` files anywhere. In Audit, with
   rotation as the advice, Show file, and Redact in place for AI session files. No
   pre-commit check while there is no CLI. Cursor's chats (SQLite) aren't read yet.
   `crates/sshkm-core/src/leaks`, `src-tauri/src/commands/leaks.rs`.
2. **Level 2, backups, agents' ignore rules, shared secrets — done.**
   - Level 2, a file only while the vault is unlocked, chosen per file; the only kind a
     remote environment can have. Written on unlock; before every lock and on quit, one
     last round takes its edits to the vault and it is removed; a guard process (the
     app's own program) and the next start remove what a crash or a forced quit leaves,
     only if it is as the app wrote it. One the vault couldn't take stays until the next
     unlock, and the app says so. Kept out of Time Machine, Dropbox and the File
     Provider folders (iCloud Drive, OneDrive on macOS); level-1 files are left as they
     were. Older versions never see these files. Not yet: removing them _before_ the
     computer sleeps (they go when the vault locks right after it wakes):
     [#48](https://github.com/nuriddin2468/ssh-key-manager/pull/48).
   - AI tools' ignore rules, per project folder with the user's yes, once: a line per
     managed file where each tool reads them (`.cursorignore` and the like in the
     folder, `.aiderignore` at the top of the working tree, Claude Code's deny rules by
     full path in `~/.claude/settings.json`), followed for files added later:
     [#49](https://github.com/nuriddin2468/ssh-key-manager/pull/49).
   - Shared values: one value several environments of any project use, a KeePass entry
     of its own that their variables refer to (`{REF:P@I:…}`), so changing it once — in
     the app or in any of their files — changes every file, with Undo. The value lives
     in one entry, so syncing converges; references are resolved wherever values leave
     the vault: [#50](https://github.com/nuriddin2468/ssh-key-manager/pull/50).
3. **Level 3 — done**, the virtual `.env` on macOS and Linux: in place of the file, a named pipe
   (FIFO) the app serves while it runs, chosen per file like level 2 and kept in a list of
   its own that older versions don't read; a remote environment may have one too. Each
   open gets one whole answer, the values with shared ones resolved, or at once a comment
   while the vault is locked; it is written into the pipe in one go, so a reader that
   never reads holds up no one, and the pipe's time of change is put back after, so tools
   that watch `.env` (Vite, Next.js) don't take an answer for an edit. Readers at the very
   same instant share one answer (a pipe is one stream). Read-only: a file saved over the
   pipe goes to the vault like any edit (both sides changed → compare), and the pipe comes
   back; a tool writing into it in place waits for a reader, and what it wrote isn't kept. Pipes stay through a lock
   and go on quit, waiting readers answered first; the guard and the next start remove
   what a crash leaves. Adding one turns on running in the background; Settings says what
   turning that off would stop. Windows offers no level 3 and says why. Checked on macOS
   with Node `dotenv` 18, `python-dotenv` 1.2, Docker Compose 5.5, direnv 2.38, Vite 8
   (`loadEnv` and its dev server), Next.js 16 (`@next/env` and `next dev`), and `source`
   in bash and zsh. While the app serves a pipe it holds it (on Linux, `O_PATH`), so no
   other file takes its inode number; after a crash its time of birth tells it apart:
   [#56](https://github.com/nuriddin2468/ssh-key-manager/pull/56),
   [#57](https://github.com/nuriddin2468/ssh-key-manager/pull/57).

### 5. Teams — later

A project's things go from one app to another, peer to peer, the way Nearby already sends
a password, a host or a group of the hosts file: no file in the repository, nothing
committed (decided on 2026-11-13).

1. **Send a project** to a colleague through Nearby: its hosts with their server keys, so
   their first connection isn't blind, its environments, and the rest of what it gathers.
   Nothing is saved until they review it and accept; risky options are refused
   (`config/risky.rs`). What exactly goes (variable values, logins) is decided when this
   step is built.

### Later, maybe

- MCP server for AI agents (list, run without seeing values, ask the human for a value).
- CLI (`sshkm run`) and a shell hook.

## How each step is built

- UI work uses the design skills: `design:design-system` before building,
  `design:ux-copy` for wording (en, ru, uz), `design:accessibility-review` and
  `design:design-critique` on the result. The pull request says which ran.
- A user-visible change adds a note in `changelog/unreleased/` (see `changelog/README.md`);
  behaviour that changes on update without asking is a `notice`.
- Every command the page calls is registered in `src-tauri/build.rs` and `lib.rs` and has
  a mock in `src/mocks/` so the browser preview works; the change is checked there.
- Checks before a pull request: `cargo fmt`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`, `pnpm lint`, `pnpm typecheck`, `pnpm test`,
  `node scripts/changelog.mjs check`.
- Files the app writes or reads are named by the user (dialogs, bindings they made), never
  by the page; secrets reach the UI one at a time, when the user asks.
