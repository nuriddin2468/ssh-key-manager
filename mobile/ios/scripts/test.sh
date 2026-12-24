#!/usr/bin/env bash
# Runs the app's unit tests (AppTests) on a booted simulator, with the core
# that is in Core/.
#
#   scripts/test.sh [simulator's UDID]
#
# The tests run inside the app, which simctl starts with Xcode's own test
# library. `xcodebuild test` does the same through macOS's developer tools
# access, and waits for good on a Mac where that is off (`DevToolsSecurity
# -status`), as on a Mac that never asked for it.
set -euo pipefail

cd "$(dirname "$0")/.."
device=${1:-booted}
developer=$(xcode-select -p)/Platforms/iPhoneSimulator.platform/Developer
built=build/Build/Products/Debug-iphonesimulator/SSHKeyManager.app

xcodebuild build-for-testing -quiet -project SSHKeyManager.xcodeproj -scheme SSHKeyManager \
  -destination 'generic/platform=iOS Simulator' -derivedDataPath build ARCHS=arm64
bundle=$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$built/Info.plist")
xcrun simctl terminate "$device" "$bundle" 2>/dev/null || true
xcrun simctl install "$device" "$built"
app=$(xcrun simctl get_app_container "$device" "$bundle" app)

log=$(mktemp)
trap 'rm -f "$log"' EXIT
SIMCTL_CHILD_DYLD_INSERT_LIBRARIES=$developer/usr/lib/libXCTestBundleInject.dylib \
  SIMCTL_CHILD_DYLD_FRAMEWORK_PATH=$developer/Library/Frameworks:$developer/Library/PrivateFrameworks \
  SIMCTL_CHILD_DYLD_LIBRARY_PATH=$developer/usr/lib \
  SIMCTL_CHILD_XCTestBundlePath=$app/PlugIns/AppTests.xctest \
  SIMCTL_CHILD_XCInjectBundleInto=$app/SSHKeyManager \
  xcrun simctl launch --console-pty "$device" "$bundle" | tee "$log"

# simctl's exit code says nothing of the tests.
if grep -q 'Test run with .* failed' "$log" || ! grep -Eq 'Test run with [1-9][0-9]* tests? .* passed' "$log"; then
  echo "The tests failed" >&2
  exit 1
fi
