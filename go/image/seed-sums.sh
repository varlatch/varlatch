#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Writes SEED-SHA256SUMS for a container image's seed release (ADR-0076
# Decision 1):
#
#   # varlatch seed manifest <version>
#   <sha256>  seed/release.json
#   <sha256>  seed/varlatch-<version>-linux-<arch>
#   <sha256>  seed/varlatchd-<version>-linux-<arch>
#   ...
#
# Entries are sorted in LC_ALL=C byte order. Every listed file must exist in
# --dir.
#
# Usage: seed-sums.sh --version <version> --dir <assets-dir> --arches <comma-list> --out <file>
set -euo pipefail

stop() { printf 'seed-sums: %s\n' "$*" >&2; exit 1; }
version='' dir='' arches='' out=''
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=${2:-}; shift 2 ;;
    --dir) dir=${2:-}; shift 2 ;;
    --arches) arches=${2:-}; shift 2 ;;
    --out) out=${2:-}; shift 2 ;;
    *) stop "unknown option $1" ;;
  esac
done
if [ -z "$version" ] || [ -z "$dir" ] || [ -z "$arches" ] || [ -z "$out" ]; then
  stop "usage: seed-sums.sh --version <v> --dir <dir> --arches <amd64,arm64> --out <file>"
fi
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]] \
  || stop "not a release version: $version"
[ -d "$dir" ] || stop "$dir is not a directory"

IFS=, read -ra arch_list <<< "$arches"
[ "${#arch_list[@]}" -gt 0 ] || stop "--arches is empty"

files=(release.json)
for arch in "${arch_list[@]}"; do
  case "$arch" in amd64 | arm64) ;; *) stop "unsupported arch: $arch" ;; esac
  files+=("varlatch-$version-linux-$arch" "varlatchd-$version-linux-$arch")
done

mapfile -t sorted < <(printf '%s\n' "${files[@]}" | LC_ALL=C sort -u)
for f in "${sorted[@]}"; do
  [ -f "$dir/$f" ] || stop "$dir has no $f"
done

tmp="${out}.tmp.$$"
trap 'rm -f "$tmp"' EXIT
{
  printf '# varlatch seed manifest %s\n' "$version"
  for f in "${sorted[@]}"; do
    hash=$(sha256sum "$dir/$f" | cut -d' ' -f1)
    printf '%s  seed/%s\n' "$hash" "$f"
  done
} > "$tmp"
mv "$tmp" "$out"
trap - EXIT
