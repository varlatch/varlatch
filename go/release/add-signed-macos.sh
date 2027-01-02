#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Puts the signed macOS binaries into the release's assets and writes
# SHA256SUMS again: Apple's signature is part of the file. Everything is
# checked against the hashes the earlier jobs reported, so only the two
# macOS binaries change, and only into what the signing job made.
#
# Usage: add-signed-macos.sh --version <version> --assets <directory>
#          --sums <sha256> --signed <directory> --arm64 <sha256> --amd64 <sha256>
#
#   --assets   the directory build-assets.sh wrote, changed in place
#   --sums     the SHA-256 of its SHA256SUMS
#   --signed   the directory holding the signed binaries and nothing else
#   --arm64, --amd64   their SHA-256
set -euo pipefail

stop() { printf 'add-signed-macos: %s\n' "$*" >&2; exit 1; }

version='' assets='' sums='' signed='' arm64='' amd64=''
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || stop "$1 needs a value"
  case "$1" in
    --version) version=$2 ;;
    --assets) assets=$2 ;;
    --sums) sums=$2 ;;
    --signed) signed=$2 ;;
    --arm64) arm64=$2 ;;
    --amd64) amd64=$2 ;;
    *) stop "unknown option $1" ;;
  esac
  shift 2
done
[ -n "$version" ] && [ -d "$assets" ] && [ -d "$signed" ] || stop "--version, --assets and --signed are required"
for hash in "$sums" "$arm64" "$amd64"; do
  [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || stop "an earlier job reported no hash"
done

names() { (cd "$1" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort); }
hash_of() { sha256sum "$1" | cut -d' ' -f1; }

# The assets are exactly the ones built.
[ "$(hash_of "$assets/SHA256SUMS")" = "$sums" ] || stop "SHA256SUMS is not the one the build wrote"
(cd "$assets" && sha256sum --check --strict --quiet SHA256SUMS) || stop "an asset is not the one built"
[ "$( (cut -d' ' -f3 "$assets/SHA256SUMS"; echo SHA256SUMS) | LC_ALL=C sort)" = "$(names "$assets")" ] \
  || stop "$assets holds other files than SHA256SUMS lists"

[ "$(names "$signed")" = "varlatch-$version-darwin-amd64
varlatch-$version-darwin-arm64" ] || stop "$signed does not hold exactly the two macOS binaries"
for arch in arm64 amd64; do
  file="varlatch-$version-darwin-$arch"
  [ "$(hash_of "$signed/$file")" = "${!arch}" ] || stop "$file is not the one the signing job reported"
  ! cmp -s "$signed/$file" "$assets/$file" || stop "$file was not signed"
  cp "$signed/$file" "$assets/$file"
done

# As build-assets.sh writes it.
(
  cd "$assets"
  export LC_ALL=C
  rm SHA256SUMS
  files=()
  for f in *; do files+=("$f"); done
  sha256sum "${files[@]}" > SHA256SUMS
)
printf 'add-signed-macos: SHA256SUMS covers the signed macOS binaries of %s\n' "$version"
