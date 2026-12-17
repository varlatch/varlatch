#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Signs the release's macOS CLI binaries with our Apple Developer ID and has
# Apple notarize them (go/release/README.md). Runs on macOS, in
# sign-macos.yml's signing job only, and runs none of the binaries.
#
# Usage: sign-macos.sh --version <version> --in <directory> --out <directory>
#
# Takes varlatch-<version>-darwin-{arm64,amd64} from --in and writes the
# signed ones, same names, to --out. Any failure stops the release, Apple's
# notary service being down included: there is no option to go on without a
# signature or notarization. Run the job again later instead.
#
# A bare binary cannot carry its notarization ticket (only apps, disk images
# and packages can be stapled), so macOS asks Apple for it at the first run
# of a browser download.
#
# Reads from the environment, and prints none of it:
#   APPLE_DEVELOPER_ID_P12_BASE64, APPLE_DEVELOPER_ID_P12_PASSWORD
#   APPLE_NOTARY_KEY_P8, APPLE_NOTARY_KEY_ID, APPLE_NOTARY_ISSUER_ID
set -euo pipefail
umask 077

stop() { printf 'sign-macos: %s\n' "$*" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=go/release/macos-identity.sh
. "$here/macos-identity.sh"

version='' in='' out=''
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=${2:?}; shift 2 ;;
    --in) in=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    *) stop "unknown option $1" ;;
  esac
done
[ -n "$version" ] && [ -d "$in" ] && [ -n "$out" ] || stop "--version, --in and --out are required"
for name in APPLE_DEVELOPER_ID_P12_BASE64 APPLE_DEVELOPER_ID_P12_PASSWORD \
  APPLE_NOTARY_KEY_P8 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID; do
  [ -n "${!name:-}" ] || stop "$name is not set (the apple-signing environment holds it)"
done

work=$(mktemp -d)
keychain="$work/signing.keychain-db"
cleanup() {
  security delete-keychain "$keychain" 2> /dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# The identity, in a keychain of its own that only codesign may use and that
# is deleted on exit.
keychain_password=$(openssl rand -hex 24)
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 7200 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
printf '%s' "$APPLE_DEVELOPER_ID_P12_BASE64" | base64 -D > "$work/identity.p12"
security import "$work/identity.p12" -k "$keychain" -f pkcs12 \
  -P "$APPLE_DEVELOPER_ID_P12_PASSWORD" -T /usr/bin/codesign > /dev/null
rm "$work/identity.p12"
security set-key-partition-list -S apple-tool:,apple: -s -k "$keychain_password" "$keychain" > /dev/null
previous=()
while IFS= read -r line; do previous+=("$line"); done \
  < <(security list-keychains -d user | sed -e 's/^ *"//' -e 's/"$//')
security list-keychains -d user -s "$keychain" ${previous[@]+"${previous[@]}"}
identity=$(security find-identity -v -p codesigning "$keychain" \
  | awk -v team="($TEAM_ID)" '/"Developer ID Application: / && index($0, team) { print $2; exit }')
[ -n "$identity" ] || stop "the keychain holds no valid Developer ID Application identity of team $TEAM_ID"

mkdir -p "$out" "$work/cli"
files=()
for arch in arm64 amd64; do
  file="varlatch-$version-darwin-$arch"
  cp "$in/$file" "$work/cli/$file"
  chmod 755 "$work/cli/$file"
  # The entitlement: the hardened runtime otherwise drops DYLD_* variables, so
  # `varlatch run` would no longer pass them on. Library validation stays on:
  # they cannot load anyone else's library into varlatch itself.
  # Apple's timestamp server now and then fails to answer.
  for attempt in 1 2 3; do
    if codesign --force --timestamp --options runtime --identifier "$CLI_IDENTIFIER" \
      --entitlements "$here/macos-cli.entitlements" \
      --sign "$identity" --keychain "$keychain" "$work/cli/$file"; then break; fi
    [ "$attempt" -lt 3 ] || stop "codesign failed on $file"
    sleep $((attempt * 20))
  done
  codesign --verify --strict --verbose=2 "$work/cli/$file"
  files+=("$file")
done

# The notary service takes an archive; its tickets are for the code inside.
(cd "$work/cli" && zip -q "$work/cli.zip" "${files[@]}")
printf '%s\n' "$APPLE_NOTARY_KEY_P8" > "$work/notary.p8"
notary=(--key "$work/notary.p8" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER_ID")
status=''
for attempt in 1 2 3; do
  # Read the answer whatever the exit code: a refusal may come with either.
  xcrun notarytool submit "$work/cli.zip" "${notary[@]}" --wait --timeout 30m --output-format json > "$work/notary.json" || true
  id=$(plutil -extract id raw "$work/notary.json" 2> /dev/null) || id=''
  status=$(plutil -extract status raw "$work/notary.json" 2> /dev/null) || status=''
  printf 'sign-macos: notarization: %s %s\n' "${status:-no answer}" "$id"
  [ -n "$status" ] || cat "$work/notary.json"
  # Apple's log says why it refused a file, and warns about one it accepted.
  [ -z "$id" ] || xcrun notarytool log "$id" "${notary[@]}" || true
  case "$status" in
    Accepted) break ;;
    Invalid | Rejected) stop "Apple refused the binaries" ;;
  esac
  sleep $((attempt * 30))
done
[ "$status" = Accepted ] || stop "Apple's notary service did not answer. Run this job again later; nothing was published."

for file in "${files[@]}"; do install -m 755 "$work/cli/$file" "$out/$file"; done
printf 'sign-macos: signed and notarized %s\n' "${files[*]}"
