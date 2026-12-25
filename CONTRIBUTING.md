# Contributing

Thanks for helping! This page covers building the app and the conventions that keep the
project easy to work on.

## Building from source

You need:

- Rust (stable);
- Node.js 22 or later;
- pnpm 10;
- the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your platform.

```bash
pnpm install
pnpm app:dev        # desktop app with hot reload
pnpm dev            # UI only, in a browser, backed by an in-memory mock
pnpm app:build      # release build with installers for your platform
```

`pnpm app:dev` uses your own data: the app's data folder, `~/.ssh` and the device key in
the system's credential store are the installed app's. To try something with data of its
own (syncing with a test phone, say), run a dev profile instead:

```bash
scripts/dev-profile.sh e2e    # its own data folder, home folder, credential store names
```

It runs next to the installed app, touching none of its files or the user's:

- its own identifier (`dev.sshkeymanager.desktop.e2e`): its own data folder and
  single-instance lock;
- `~/.sshkm-dev-profiles/e2e/home` as its home folder (`~/.ssh`, projects);
- the system `ssh` it runs (terminal, tunnels, remote commands, `ssh -G`) is given
  `-F <profile home>/.ssh/config` (`-F none` until there is one) and
  `-o UserKnownHostsFile=<profile home>/.ssh/known_hosts`, as `ssh` reads the account's
  own `~/.ssh` whatever `HOME` says. It still offers the account's default keys
  (`~/.ssh/id_*`) to a host whose block names no `IdentityFile`. And for a host reached
  through `ProxyJump`, `ssh` hands the jump host's `ssh` the `-F` but not the `-o`: the
  jump host's server key goes to the account's own `known_hosts` unless the jump host's
  block in the profile's config sets `UserKnownHostsFile` itself;
- its own names in the credential store ("SSH Key Manager nearby (dev profile e2e)"),
  and for its Touch ID / Windows Hello keys;
- browser autofill stays off: the bridge's endpoint file and the browsers' native
  messaging registrations are the installed app's;
- no ssh-agent.

Only builds with debug assertions read the variables it sets. Delete the profile's folder,
and its credential store items, to start over.

## Screenshots

The README screenshots come from `pnpm dev` with its sample data, so nothing from
your own `~/.ssh` ends up in them. With `pnpm dev` running and Google Chrome
installed, refresh them all with:

```bash
pnpm screenshots
```

## Checks

CI runs these on macOS, Windows and Linux, but only on `main`: a pull request gets no CI, so
run them before you push:

```bash
pnpm lint && pnpm typecheck && pnpm test
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
node scripts/changelog.mjs check --since origin/main
```

A change to the Android app also runs `./gradlew lint test assembleDebug assembleRelease` in
`mobile/android`; one to the iPhone app, the checks in
[mobile/ios/README.md](mobile/ios/README.md#checks). To run CI on a branch before merging
(say, a change that may behave differently on Windows): `gh workflow run CI --ref <branch>`,
and `gh workflow run "CI macOS" --ref <branch>` for macOS or `"CI iOS"` for the iPhone app.
If the branch had all of `main` when it passed, its merge isn't checked again: on `main`,
`ci.yml` and `ci-macos.yml` run only for files they haven't passed yet, or when the caches
they save there need renewing.

Every job of `ci.yml` should end within 5 minutes; split one that grows past that. macOS has
its own workflow, which can take longer: GitHub is short of Macs. So has the iPhone app.
Tests open their vaults with next to no key derivation (the `cheap-kdf` feature of
`sshkm-core`, on only for tests), so `cargo test --release` doesn't compile.

## Project layout

| Path                | What it is                                                                                              |
| ------------------- | ------------------------------------------------------------------------------------------------------- |
| `crates/sshkm-core` | Platform-aware core: keys, `ssh_config`, `known_hosts`, agent protocol, permissions, audit. No UI code. |
| `src-tauri`         | The desktop shell: Tauri commands over the core, menu bar, file watcher.                                |
| `src`               | React and TypeScript UI. `src/bindings` is generated from the Rust types.                               |
| `docs/`             | Architecture notes: see [docs/architecture.md](docs/architecture.md).                                   |

## Conventions

- **Where code goes.** Logic that touches OpenSSH files or the agent belongs in
  `crates/sshkm-core`, with tests. `src-tauri` only exposes it to the UI.
- **Changing types.** After changing a type the UI sees, run
  `cargo test --workspace --all-features` and commit the regenerated `src/bindings/`.
- **New strings.** Add every UI string to `src/i18n/locales/en.ts`, `ru.ts` and `uz.ts`.
  The locale test fails if one is missing.
- **Colours.** The app has a light and a dark theme. Use the colour tokens listed at the top
  of `src/styles/app.css` (`border-line`, `bg-fill`, `text-subtle`, `text-critical`…), never
  `white/…`, `black/…`, Tailwind's palette or hex values; `src/styles/tokens.test.ts` fails on
  those. A new token needs a light value too.
- **Secrets.** Never log or serialise key material or passphrases.
- **Commits and pull requests.** Keep them small and focused, and describe the user-visible
  change.
- **Release notes.** A pull request that changes what users see adds a note, in English,
  Russian and Uzbek, to `changelog/unreleased/`. The app shows these notes before it updates,
  so people know what changes and what to watch for. [changelog/README.md](changelog/README.md)
  says how to write one.

## License of contributions

SSH Key Manager is licensed under the [GNU AGPL v3](LICENSE) (`AGPL-3.0-only`) with an
[exception for app stores](APP-STORE-EXCEPTION.md), and your contribution comes under both. So
that the project can also be offered under other terms, an outside contribution is merged only
after you agree to a contributor license agreement; the pull request links to it.

The exception can't cover code of others, so the phone apps take no dependency and no copied
code under the GPL, LGPL or AGPL.

## Builds and releases

There are five workflows:

| Workflow       | Runs on                                 | What it does                                                                                             |
| -------------- | --------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `ci.yml`       | a push to `main`, or by hand            | runs the checks above on Windows and Linux, unless these files already passed                            |
| `ci-macos.yml` | the same                                | runs the Rust checks on macOS                                                                            |
| `ci-ios.yml`   | the same, for `mobile/ios` and `crates` | builds the iPhone app and runs its tests in the simulator                                                |
| `build.yml`    | by hand                                 | builds test installers and keeps them as artifacts for 30 days                                           |
| `release.yml`  | a `v*` tag                              | builds installers and publishes them as a GitHub Release, then sends the browser extension to the stores |

To publish a release:

1. Run `pnpm release 0.2.0`. It moves the notes in `changelog/unreleased/` into
   `changelog/releases.json` and `CHANGELOG.md`, and sets the version in `package.json`,
   `Cargo.toml`, `Cargo.lock`, `src-tauri/tauri.conf.json` and `extension/manifest.json`
   (the browser extension ships with the app). Read the notes it prints, then commit
   everything to `main` as `Release 0.2.0`. CI skips a commit whose message starts with
   `Release `, since `release.yml` builds it from the tag, and `release.yml` refuses a tag
   whose version has no notes. If it says the extension asks for new permissions, update the
   Chrome Web Store dashboard first
   ([extension/store/README.md](extension/store/README.md#later-updates)).
2. Push a tag:

   ```bash
   git tag v0.2.0 && git push origin v0.2.0
   ```

3. Wait for the workflow. The three platforms build first. Then the `sign` job, in the
   `release` environment (no approval step: the tag is the go-ahead, and the environment
   takes only `v*` tags), signs the update bundles and creates the draft
   release with the version's notes, and the release is published. Installed apps then
   offer the update within a few hours: they read `latest.json` from the latest release,
   which also carries the notes of the last 20 releases in every language. If a build fails, nothing
   is released: fix the problem and re-run the failed jobs, or delete the tag and push it
   again.
4. The extension goes to the stores by itself: once the release is published, the
   `extension-stores` job uploads the same version to each store whose secrets the
   `extension-stores` environment has, and submits it for review (see
   [extension/store/README.md](extension/store/README.md#automatic-publishing)). A store
   without its secrets is skipped; publish there by hand as that page describes.

Releases are signed for the in-app updater. The workflow needs the `TAURI_SIGNING_PRIVATE_KEY`
secret of the `release` environment (Settings → Environments → release; not a repository
secret, so only the signing job can read it), plus `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` if
the key has a password: the private
half of `plugins.updater.pubkey` in `src-tauri/tauri.conf.json`. If that key is lost,
installed apps can no longer update themselves, so keep a backup. The updater bundles are
only built with `--config src-tauri/tauri.release.conf.json`, so `pnpm app:build` works
without the key.

Code signing (Apple Developer ID, a Windows certificate) is optional. The secrets it needs
are listed at the top of `release.yml`.
