#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks the release's macOS CLI binaries as a user's Mac will: signed by our
# Developer ID team as com.varlatch.cli, with a secure timestamp and the
# hardened runtime, notarized, and let through by Gatekeeper as a browser
# download. Runs on macOS, with network access and without secrets.
#
# Usage: check-macos.sh <directory> <version>
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=go/release/macos-identity.sh
. "$here/macos-identity.sh"

stop() { printf 'check-macos: %s\n' "$*" >&2; exit 1; }
[ $# = 2 ] || { echo "usage: check-macos.sh <directory> <version>" >&2; exit 64; }
dir=$1 version=$2

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Apple's Developer ID certificate chain, for this team and no other.
requirement="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$TEAM_ID\" and identifier \"$CLI_IDENTIFIER\""

for arch in arm64 amd64; do
  file="varlatch-$version-darwin-$arch"
  [ -f "$dir/$file" ] || stop "no $file"
  cli="$work/$file"
  cp "$dir/$file" "$cli"
  chmod 755 "$cli"
  codesign --verify --strict -R="$requirement" "$cli" || stop "$file is not signed as $CLI_IDENTIFIER by team $TEAM_ID"
  signature=$(codesign --display --verbose=4 "$cli" 2>&1)
  grep -qx "TeamIdentifier=$TEAM_ID" <<< "$signature" || stop "$file names another team"
  grep -q '^Timestamp=' <<< "$signature" || stop "$file has no secure timestamp"
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\(([a-z-]+,)*runtime(,[a-z-]+)*\)' <<< "$signature" || stop "$file lacks the hardened runtime"
  entitlements=$(codesign --display --entitlements - --xml "$cli" 2> /dev/null)
  grep -q com.apple.security.cs.allow-dyld-environment-variables <<< "$entitlements" \
    || stop "$file would drop the DYLD_* variables varlatch run passes on"
  # Asks Apple for the ticket, which a bare binary cannot carry. It can take
  # a moment to appear after notarization.
  for attempt in 1 2 3 4 5; do
    if codesign --verify --strict --check-notarization -R='notarized' "$cli"; then break; fi
    [ "$attempt" -lt 5 ] || stop "$file is not notarized"
    sleep $((attempt * 15))
  done
done

# Gatekeeper itself, on this Mac's architecture: run the file as a browser
# leaves it, quarantined. macOS holds a program it does not trust at a dialog
# nobody answers here, or kills it, so the wait is limited.
case "$(uname -m)" in arm64) arch=arm64 ;; *) arch=amd64 ;; esac
cli="$work/varlatch-$version-darwin-$arch"
xattr -w com.apple.quarantine "0083;$(printf '%x' "$(date +%s)");Safari;$(uuidgen)" "$cli"
answer=$(perl -e 'alarm 120; exec @ARGV' "$cli" --version) || stop "Gatekeeper did not let the quarantined $arch binary run"
[ "$answer" = "varlatch $version" ] || stop "the $arch binary says \"$answer\", not varlatch $version"
printf 'check-macos: varlatch %s for macOS is signed by %s as %s and notarized\n' "$version" "$TEAM_ID" "$CLI_IDENTIFIER"
