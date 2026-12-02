# Termux terminal emulator and view (vendored)

The terminal screen of the phone app draws with Termux's `terminal-emulator`
(VT100/xterm emulation, the screen buffer, keys) and `terminal-view` (the
Android view: drawing, scrolling, text selection, the keyboard), Apache
License 2.0. See `NOTICE` for where they come from and what changed.

## Why vendored

- **No third-party repository.** Termux publishes these libraries only
  through JitPack, which builds them from GitHub on its own servers. The app
  takes its dependencies from Google's Maven and Maven Central only.
- **No local process.** The published `terminal-emulator` starts a shell on
  a pseudo-terminal through its own native library. The app's sessions are
  SSH shells, and Android doesn't let the app run programs of its own, so
  `TerminalSession` here hands input to a `Transport` instead, and the
  native library isn't there at all.
- **Small changes in place**: see `NOTICE`. Each changed file says what
  changed where it did.

The sources are Java as Termux has them, with their own unit tests
(`./gradlew :termux:test`). Lint runs here with its defaults: its warnings
(old `SDK_INT` checks and the like, upstream's) don't fail the build, as the
app's do.

## Updating

Take the two folders from a newer termux-app release, replace
`src/main/java/com/termux` and `src/test/java/com/termux` here, and carry
the changes `NOTICE` lists over again. Then update the release and commit in
`NOTICE`, and run `./gradlew :termux:test` and the app's checks.
