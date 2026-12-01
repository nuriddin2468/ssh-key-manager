#!/bin/sh
# Runs a dev build of the desktop app in a profile of its own, apart from the
# app installed on this computer and from the user's own files:
#
# - its own identifier, so its own data folder (vault, settings, sync state)
#   and its own single-instance lock: it runs next to the installed app;
# - its own home folder for ~/.ssh and project folders (SSHKM_DEV_HOME,
#   which only builds with debug assertions read);
# - the system ssh it runs reads that home's .ssh/config and known_hosts
#   (-F, -o UserKnownHostsFile), not the user's;
# - its own names in the system's credential store (SSHKM_DEV_PROFILE): it
#   never reads or overwrites the installed app's device key or its
#   Touch ID / Windows Hello keys;
# - browser autofill off (SSHKM_DEV_PROFILE): the bridge's endpoint and the
#   browsers' registrations are the installed app's;
# - no ssh-agent (SSH_AUTH_SOCK is empty).
#
#   scripts/dev-profile.sh e2e          # pnpm tauri dev in the profile "e2e"
#   SSHKM_PROFILES=/some/dir scripts/dev-profile.sh e2e
#
# The profile lives in $SSHKM_PROFILES/<name> (default ~/.sshkm-dev-profiles);
# delete that folder, and its Keychain items ("… (dev profile <name>)"), to
# start over.
set -eu

name="${1:?usage: scripts/dev-profile.sh <name>}"
case "$name" in
  *[!a-z0-9-]* | "") echo "a profile name is lowercase letters, digits and dashes" >&2; exit 1 ;;
esac
root="${SSHKM_PROFILES:-$HOME/.sshkm-dev-profiles}/$name"
# ssh is told the profile's known_hosts in double quotes.
case "$root" in
  *\"* | *\\*) echo "the profiles' folder can't have a double quote or a backslash in it" >&2; exit 1 ;;
esac
mkdir -p "$root/home/.ssh"
chmod 700 "$root" "$root/home" "$root/home/.ssh"

export SSHKM_DEV_PROFILE="$name"
export SSHKM_DEV_HOME="$root/home"
export SSH_AUTH_SOCK=""
exec pnpm tauri dev --config "{\"identifier\":\"dev.sshkeymanager.desktop.$name\",\"productName\":\"SSH Key Manager ($name)\"}"
