#!/usr/bin/env bash
# Runs the Rust tests of the crates the iPhone app is made of on a booted
# simulator, so on iOS's own system library, files and sockets.
#
#   scripts/test-core.sh [simulator's UDID]
set -euo pipefail

cd "$(dirname "$0")/../../.."
device=${1:-booted}
IPHONEOS_DEPLOYMENT_TARGET=$(sed -n 's/^IPHONEOS_DEPLOYMENT_TARGET *= *//p' mobile/ios/Config/App.xcconfig)
export IPHONEOS_DEPLOYMENT_TARGET
export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}
export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER="xcrun simctl spawn $device"

tests=(cargo test --locked --no-default-features --target aarch64-apple-ios-sim)

# Left out: tests that run programs iOS doesn't have (`mkfifo`, `sh`) to set
# up what they check, one whose socket's path is too long in the simulator's
# temporary folder, and one of `.env` files on a computer's disk. The app uses
# none of it.
"${tests[@]}" -p sshkm-core -- \
  --skip fsutil::tests::only_regular_files_are_read \
  --skip fsutil::tests::files_kept_out_of_copies_are_so_from_the_start \
  --skip hosts_file::install::tests::posix \
  --skip keys::tests::what_may_be_an_unlisted_key_is_said \
  --skip vault::location::tests::a_pipe_is_refused_without_waiting \
  --skip vault::projects::suggest::tests::a_git_config_that_isnt_a_regular_file_is_not_read
"${tests[@]}" -p sshkm-ssh -p sshkm-mobile
