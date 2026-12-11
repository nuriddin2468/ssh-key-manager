# sshkm-unlock-helper

Linux device unlock for SSH Key Manager: the program the app runs through
`pkexec` after the system password dialog. It holds one random secret per
user in `/var/lib/ssh-key-manager` (readable by its own system user only)
and prints the HMAC-SHA256 of the challenge it reads on stdin. The app joins
that with a second half from the user's keyring to open the vault's device
slot. Design and trade-off: [`docs/linux-device-unlock.md`](../../docs/linux-device-unlock.md).

```sh
pkexec --disable-internal-agent --user sshkey-manager \
    /usr/libexec/ssh-key-manager/unlock-helper v1 < challenge
```

The `.deb` and `.rpm` install it, with the polkit action
(`src-tauri/linux/dev.sshkeymanager.desktop.policy`) and the install script
that makes the user and the folder (`src-tauri/linux/postinst.sh`).
`scripts/build-unlock-helper.mjs` builds it before bundling.

It takes no path or name from the caller, reads at most 1 KiB, and refuses to
run unless `pkexec` started it (`PKEXEC_UID`) as the owner of a private state
folder. Exit codes: 0 with the MAC in hex, 64 usage, 65 bad challenge,
74 the secret can't be read or written, 77 not started by `pkexec`, 78 the
folder is missing or not private.

Tests: `cargo test -p sshkm-unlock-helper` (any Unix), and the container tests
with polkitd and pkexec: `scripts/linux-unlock-test/run.sh`.
