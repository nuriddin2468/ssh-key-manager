#!/usr/bin/env bash
# Builds the Rust core for iPhone: SshkmCoreFFI.xcframework and the Swift
# bindings UniFFI writes, both into mobile/ios/Core, which the Xcode project
# uses as a local package. Run it before opening the project, and again after a
# change in crates/.
#
#   scripts/build-core.sh [debug|release] [--simulator]
#
#   debug        Cargo's dev profile, with the made-up vault (`test-vault`)
#                that only debug builds of the app have. The default.
#   release      Cargo's release profile, with nothing made up in it.
#   --simulator  Only the simulator's library, not the iPhone's: half the work.
#
# An app built in the other configuration refuses the core (its "Check the
# core" build phase), so a release app never carries the made-up vault.
set -euo pipefail

usage() {
  sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//' >&2
  exit 2
}

flavor=debug
targets=(aarch64-apple-ios aarch64-apple-ios-sim)
for arg in "$@"; do
  case "$arg" in
    debug | release) flavor=$arg ;;
    --simulator) targets=(aarch64-apple-ios-sim) ;;
    *) usage ;;
  esac
done

ios=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$ios/../.." && pwd)
core=$ios/Core
cd "$root"

for target in "${targets[@]}"; do
  # Asked of rustc rather than rustup, which not every Rust comes with.
  if [[ ! -d "$(rustc --print sysroot)/lib/rustlib/$target" ]]; then
    echo "The Rust target $target is missing: rustup target add $target" >&2
    exit 1
  fi
done

# The app's oldest iOS, for the C code of the crates too.
IPHONEOS_DEPLOYMENT_TARGET=$(sed -n 's/^IPHONEOS_DEPLOYMENT_TARGET *= *//p' "$ios/Config/App.xcconfig")
export IPHONEOS_DEPLOYMENT_TARGET
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
[[ -n $IPHONEOS_DEPLOYMENT_TARGET && -n $version ]] || {
  echo "Couldn't read the iOS version or the app's version" >&2
  exit 1
}

if [[ $flavor == release ]]; then
  options=(--release)
  # Unwinding, as Android's release build: UniFFI turns a panic inside a call
  # into an error instead of closing the app. And only debug info goes, since
  # UniFFI reads what to write the bindings from out of the library.
  export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_STRIP=debuginfo
  profile=release
else
  options=(--features test-vault)
  export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}
  profile=debug
fi

# `staticlib` only here: the crate's own types serve Android and the tests.
for target in "${targets[@]}"; do
  cargo rustc --locked -p sshkm-mobile --lib --crate-type staticlib \
    --target "$target" "${options[@]}"
done
built=${CARGO_TARGET_DIR:-$root/target}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The bindings, from the library just built. The generator is a program for
# this Mac, so it is built apart and only once.
cargo run --quiet --locked -p sshkm-bindgen -- generate \
  --library "$built/${targets[0]}/$profile/libsshkm_mobile.a" \
  --language swift --no-format --out-dir "$work/swift"

mkdir "$work/headers"
mv "$work/swift/SshkmCoreFFI.h" "$work/headers/"
mv "$work/swift/SshkmCoreFFI.modulemap" "$work/headers/module.modulemap"

libraries=()
for target in "${targets[@]}"; do
  libraries+=(-library "$built/$target/$profile/libsshkm_mobile.a" -headers "$work/headers")
done
xcodebuild -create-xcframework "${libraries[@]}" \
  -output "$work/SshkmCoreFFI.xcframework" >/dev/null

# All in place at once, the flavor last: an interrupted run leaves none.
rm -rf "$core/flavor.txt" "$core/SshkmCoreFFI.xcframework"
mv "$work/SshkmCoreFFI.xcframework" "$core/"
# Nothing in this folder is in git, so a fresh checkout doesn't have it.
mkdir -p "$core/Sources/SshkmCore"
mv "$work/swift/SshkmCore.swift" "$core/Sources/SshkmCore/"
printf '// Written by scripts/build-core.sh.\nMARKETING_VERSION = %s\n' "$version" >"$core/Core.xcconfig"
echo "$flavor" >"$core/flavor.txt"
echo "The core $version ($flavor) for ${targets[*]} is in mobile/ios/Core"
