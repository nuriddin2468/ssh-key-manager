#!/usr/bin/env bash
# Checks one build of the Android app for what only debug builds may have:
#
#   scripts/android-debug-only.sh debug     everything below is there
#   scripts/android-debug-only.sh release   none of it is
#
# Debug builds can load a made-up vault (and tell a test its recovery key) and
# made-up hosts, run an SSH server for their own tests (the Rust features
# `test-vault`, `test-hosts` and `test-server`, and their Kotlin bindings), and
# check for updates on a test server. The debug check keeps the release one
# honest: a name that changed would otherwise never be found in a release build
# either.
#
# Run it after `./gradlew assembleDebug` or `assembleRelease`; one ABI,
# arm64-v8a, is enough to tell.
set -euo pipefail

build="${1:-}"
case "$build" in
  debug | release) ;;
  *) echo "usage: $0 debug|release" >&2; exit 2 ;;
esac

app="$(cd "$(dirname "$0")/.." && pwd)/mobile/android/app/build"
bindings="$app/rust/$build/kotlin/dev/sshkeymanager/android/core/sshkm_mobile.kt"
library="$app/rust/$build/jniLibs/arm64-v8a/libsshkm_mobile.so"
dex="$(mktemp -d)"
trap 'rm -rf "$dex"' EXIT
unzip -q "$app/outputs/apk/$build/"*.apk 'classes*.dex' -d "$dex"
# Without these a release build would pass for having nothing to look in.
for file in "$bindings" "$library" "$dex/classes.dex"; do
  [ -s "$file" ] || { echo "::error::$file is missing or empty."; exit 1; }
done

failed=0
# look <name> <file>...: is it in one of them, and may it be?
look() {
  local name="$1" found=no
  shift
  if grep -aqF -- "$name" "$@"; then found=yes; fi
  if [ "$build" = debug ] && [ "$found" = no ]; then
    echo "::error::The debug build has no $name; has it been renamed? This check looks for it."
    failed=1
  elif [ "$build" = release ] && [ "$found" = yes ]; then
    echo "::error::The release build has $name, which is for debug builds."
    failed=1
  fi
}

for name in receiveTestVault testVaultRecoveryKey seedTestHosts seedTestServer TestSshServer; do
  look "$name" "$bindings"
done
for name in receive_test_vault test_vault_recovery_key seed_test_hosts seed_test_server testsshserver; do
  look "$name" "$library"
done
# The debug build's test source for the app's own updates
# (DebugTools.updateSource), its made-up sync history (DebugTools.history) and
# devices (DebugTools.devices), each found by the file it reads.
for name in debug-update-source debug-history debug-devices; do
  look "$name" "$dex"/classes*.dex
done
exit "$failed"
