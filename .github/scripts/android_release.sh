#!/usr/bin/env bash
#
# Signs the Android app's release APK, and checks it, for .github/workflows/release.yml
# and for signing a build of your own (mobile/android/README.md, "Releases").
#
#   android_release.sh version
#     Prints the app's version, from [workspace.package] in Cargo.toml as Gradle
#     reads it. On a tag (GITHUB_REF_TYPE=tag), fails unless the tag is v<version>.
#
#   android_release.sh sign <folder> <version> <out-folder> [--keystore <file>]
#     Signs the one unsigned APK in <folder> with the release key, and only that:
#     check it afterwards, in a step (or a shell) without the key. The key comes
#     from the environment: ANDROID_KEYSTORE_BASE64 (the PKCS12 keystore, base64),
#     ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS, and ANDROID_KEY_PASSWORD for a
#     key with a password of its own. The keystore is written to a folder only its
#     owner reads, and deleted as soon as the APK is signed, whatever happens.
#     With --keystore, the keystore is that file instead, and apksigner asks for
#     its password unless ANDROID_KEYSTORE_PASSWORD is set; ANDROID_KEY_ALIAS can
#     be left out for a keystore with one key.
#
#   android_release.sh check <apk> [--pinned required|optional]
#     Checks a signed ssh-key-manager-android-<version>.apk: the app, version and
#     ABIs it says it is, not debuggable, aligned, signed with v2 and v3 by one
#     certificate, which is the one in mobile/android/signing-certificate.txt.
#     With `--pinned optional` (the default) an empty file there is only a warning;
#     a different certificate always fails. Then writes, next to the APK,
#     <apk>.sha256 and ssh-key-manager-android-<version>-certificate-sha256.txt.
#
#   android_release.sh verify <apk> [--pinned required|optional]
#     The signature part of `check` alone, with apksigner and nothing else, and
#     the same two files: for the runner that had the key, where no other tool
#     reads the APK. Run `check` afterwards, on a runner that never had it.
#
# Runs the Android SDK's build tools from BUILD_TOOLS (default
# $ANDROID_HOME/build-tools/36.0.0): apksigner, and for `check` aapt2 and
# zipalign. Nothing else is run, nothing from the build, and no secret is printed.

set -euo pipefail

APP_ID="dev.sshkeymanager.android"
ABIS="arm64-v8a"
MIN_SDK=29

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
pinned_file="$root/mobile/android/signing-certificate.txt"
tools="${BUILD_TOOLS:-${ANDROID_HOME:-}/build-tools/36.0.0}"

fail() {
  printf '::error::%s\n' "$1" >&2
  exit 1
}

warn() { printf '::warning::%s\n' "$1" >&2; }

tool() {
  [[ -x "$tools/$1" ]] || fail "no $1 in $tools (set BUILD_TOOLS)"
  printf '%s' "$tools/$1"
}

# The fingerprint pinned in mobile/android/signing-certificate.txt, or nothing.
pinned() {
  [[ -f "$pinned_file" ]] || return 0
  grep -v '^[[:space:]]*#' "$pinned_file" | tr -d ' \t\r:' | tr 'A-F' 'a-f' | grep -E . | head -n1 || true
}

# A plain file of ours, not a link: a name the release can carry as it is.
plain_file() {
  local path="$1" pattern="$2" name
  name=$(basename "$path")
  [[ "$name" =~ $pattern ]] || fail "unexpected file name: $name"
  [[ -f "$path" && ! -L "$path" ]] || fail "not a plain file: $name"
}

version() {
  local found
  found=$(awk 'previous == "[workspace.package]" && /^version = "[0-9]+\.[0-9]+\.[0-9]+"$/ {
      gsub(/^version = "|"$/, ""); print } { previous = $0 }' "$root/Cargo.toml")
  [[ "$found" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "no version in [workspace.package] of Cargo.toml"
  if [[ "${GITHUB_REF_TYPE:-}" == tag && "${GITHUB_REF_NAME:-}" != "v$found" ]]; then
    fail "tag ${GITHUB_REF_NAME:-}, app $found: they must agree"
  fi
  printf '%s\n' "$found"
}

# The SHA-256 of the one certificate that signs <apk> with <scheme> (v2, v3)
# for the Android versions the other arguments name.
signer() {
  local apk="$1" scheme="$2" name verify digests
  shift 2
  name=$(basename "$apk")
  verify=$("$(tool apksigner)" verify --verbose --print-certs "$@" "$apk" 2> /dev/null) ||
    fail "$name doesn't verify ($scheme)"
  grep -qxF "Verified using $scheme scheme (APK Signature Scheme $scheme): true" <<< "$verify" ||
    fail "$name isn't signed with APK Signature Scheme $scheme"
  grep -qxF 'Number of signers: 1' <<< "$verify" || fail "$name doesn't have exactly one signer ($scheme)"
  digests=$(sed -n 's/^Signer .*certificate SHA-256 digest: \([0-9a-f]\{64\}\)$/\1/p' <<< "$verify" | sort -u)
  [[ "$digests" =~ ^[0-9a-f]{64}$ ]] || fail "$name: not one signing certificate ($scheme): $digests"
  printf '%s' "$digests"
}

# check <apk> <required|optional> <all|signature>
check() {
  local apk="$1" require="$2" what="$3" name version major minor patch code badging package digest want
  plain_file "$apk" '^ssh-key-manager-android-([0-9]+)\.([0-9]+)\.([0-9]+)\.apk$'
  name=$(basename "$apk")
  version="${name#ssh-key-manager-android-}"
  version="${version%.apk}"
  IFS=. read -r major minor patch <<< "$version"
  code=$((10#$major * 1000000 + 10#$minor * 1000 + 10#$patch))

  if [[ "$what" == all ]]; then
    # What the APK says it is.
    badging=$("$(tool aapt2)" dump badging "$apk") || fail "aapt2 can't read $name"
    package=$(grep '^package:' <<< "$badging" || true)
    [[ "$package" == "package: name='$APP_ID' versionCode='$code' versionName='$version'"* ]] ||
      fail "$name isn't $APP_ID $version ($code): $package"
    grep -qxF "native-code: '$ABIS'" <<< "$badging" ||
      fail "$name has native code for $(grep '^native-code:' <<< "$badging"), not '$ABIS' alone"
    ! grep -q '^application-debuggable' <<< "$badging" || fail "$name is debuggable"

    # Native libraries stored uncompressed on 16 KB pages, as Android 15 and
    # newer phones with 16 KB pages load them.
    "$(tool zipalign)" -c -P 16 4 "$apk" > /dev/null || fail "$name isn't aligned"
  fi

  # Signed by one certificate, with v2 (which Android 7 to 8.1 read) and v3
  # (Android 9 and newer, so every phone the app runs on). apksigner reports
  # only the scheme it checks for the Android versions asked about, so it is
  # asked once for each: both must hold, by the same certificate.
  local v2 v3
  v2=$(signer "$apk" v2 --min-sdk-version 24 --max-sdk-version 27)
  v3=$(signer "$apk" v3 --min-sdk-version "$MIN_SDK")
  [[ "$v2" == "$v3" ]] || fail "$name is signed by $v2 with v2 and by $v3 with v3"
  digest="$v3"

  want=$(pinned)
  [[ -z "$want" || "$want" =~ ^[0-9a-f]{64}$ ]] ||
    fail "mobile/android/signing-certificate.txt holds no SHA-256 fingerprint: $want"
  if [[ -n "$want" ]]; then
    [[ "$digest" == "$want" ]] ||
      fail "$name is signed by certificate $digest, not by the pinned $want (mobile/android/signing-certificate.txt): Android wouldn't install it over the app people have"
  elif [[ "$require" == required ]]; then
    fail "no certificate pinned in mobile/android/signing-certificate.txt; $name is signed by $digest"
  else
    warn "no certificate pinned in mobile/android/signing-certificate.txt yet; $name is signed by $digest"
  fi

  # The files that go with it: its checksum as sha256sum and shasum write it,
  # and the certificate in the two ways tools show it.
  local folder sha colons
  folder=$(dirname "$apk")
  if command -v sha256sum > /dev/null; then
    sha=$(sha256sum "$apk" | cut -d' ' -f1)
  else
    sha=$(shasum -a 256 "$apk" | cut -d' ' -f1)
  fi
  printf '%s  %s\n' "$sha" "$name" > "$folder/$name.sha256"
  colons=$(tr 'a-f' 'A-F' <<< "$digest" | sed 's/../&:/g; s/:$//')
  {
    printf 'SHA-256 fingerprint of the certificate that signs %s:\n' "$name"
    printf '%s\n%s\n' "$digest" "$colons"
  } > "$folder/ssh-key-manager-android-$version-certificate-sha256.txt"

  printf '%s %s: signed by %s\nSHA-256 %s\n' "$APP_ID" "$version" "$colons" "$sha"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      printf '### %s\n\n' "$name"
      printf -- '- SHA-256: `%s`\n' "$sha"
      printf -- '- Signing certificate SHA-256: `%s`\n' "$colons"
      [[ -n "$want" ]] || printf -- '- Not pinned yet: put `%s` in `mobile/android/signing-certificate.txt`.\n' "$digest"
    } >> "$GITHUB_STEP_SUMMARY"
  fi
}

sign() {
  local folder="$1" version="$2" out="$3" keystore="$4" unsigned keystore_dir
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "unexpected version: $version"
  local found=("$folder"/*)
  [[ ${#found[@]} -eq 1 ]] || fail "expected one unsigned APK in $folder, found ${#found[@]} files"
  unsigned="${found[0]}"
  plain_file "$unsigned" "^ssh-key-manager-android-${version//./\\.}-unsigned\\.apk\$"

  # How apksigner gets the key: passwords by the variable's name, never on its
  # command line; without one (a keystore file of your own), it asks.
  local key=()
  if [[ -n "$keystore" ]]; then
    [[ -f "$keystore" ]] || fail "no keystore at $keystore"
  else
    for var in ANDROID_KEYSTORE_BASE64 ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_ALIAS; do
      [[ -n "${!var:-}" ]] || fail "$var isn't set: the release key's secrets are missing"
    done
  fi
  [[ -z "${ANDROID_KEY_ALIAS:-}" ]] || key+=(--ks-key-alias "$ANDROID_KEY_ALIAS")
  [[ -z "${ANDROID_KEYSTORE_PASSWORD:-}" ]] || key+=(--ks-pass env:ANDROID_KEYSTORE_PASSWORD)
  if [[ -n "${ANDROID_KEY_PASSWORD:-}" ]]; then
    key+=(--key-pass env:ANDROID_KEY_PASSWORD)
  elif [[ -n "${ANDROID_KEYSTORE_PASSWORD:-}" ]]; then
    key+=(--key-pass env:ANDROID_KEYSTORE_PASSWORD)
  fi

  mkdir -p "$out"
  local apk="$out/ssh-key-manager-android-$version.apk"
  [[ ! -e "$apk" ]] || fail "$apk is there already"

  if [[ -z "$keystore" ]]; then
    keystore_dir=$(umask 077 && mktemp -d)
    # shellcheck disable=SC2064 # the folder is known now
    trap "rm -rf '$keystore_dir'" EXIT
    keystore="$keystore_dir/release.p12"
    printf '%s' "$ANDROID_KEYSTORE_BASE64" | tr -d ' \t\r\n' | base64 --decode > "$keystore" ||
      fail "ANDROID_KEYSTORE_BASE64 isn't base64"
  fi

  "$(tool apksigner)" sign \
    --ks "$keystore" --ks-type PKCS12 ${key[@]+"${key[@]}"} \
    --min-sdk-version "$MIN_SDK" \
    --v1-signing-enabled false --v2-signing-enabled true \
    --v3-signing-enabled true --v4-signing-enabled false \
    --alignment-preserved true \
    --out "$apk" "$unsigned" || fail "apksigner couldn't sign with the release key"
  if [[ -n "${keystore_dir:-}" ]]; then
    rm -rf "$keystore_dir"
    trap - EXIT
  fi
  printf 'Signed %s; check it now, without the key in the environment.\n' "$(basename "$apk")"
}

# The value of an optional `--<name> <value>` pair; `$1` is its name.
option() {
  local name="$1"
  shift
  case "${1:-}" in
    "") ;;
    "--$name") [[ $# -eq 2 && -n "$2" ]] || fail "--$name takes one value"; printf '%s' "$2" ;;
    *) fail "unexpected argument: $1" ;;
  esac
}

case "${1:-}" in
  version)
    version
    ;;
  sign)
    [[ $# -ge 4 ]] || fail "usage: $0 sign <folder> <version> <out-folder> [--keystore <file>]"
    keystore=$(option keystore "${@:5}") || exit 1
    sign "$2" "$3" "$4" "$keystore"
    ;;
  check | verify)
    [[ $# -ge 2 ]] || fail "usage: $0 $1 <apk> [--pinned required|optional]"
    mode=$(option pinned "${@:3}") || exit 1
    what=all
    [[ "$1" == check ]] || what=signature
    case "${mode:-optional}" in
      required | optional) check "$2" "${mode:-optional}" "$what" ;;
      *) fail "--pinned takes required or optional" ;;
    esac
    ;;
  *)
    fail "usage: $0 version|sign|check|verify …"
    ;;
esac
