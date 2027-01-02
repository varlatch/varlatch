#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Checks a container image's seed contents against a directory of Go release
# assets (ADR-0076 Decision 1, slice L1 release gate):
#
#   - refuses an image carrying /opt/varlatch/seed/UNSIGNED unless
#     --allow-unsigned is passed (the release workflow never passes it);
#   - for signed images, requires SEED-SHA256SUMS.sigstore.json and
#     /opt/varlatch/trusted_root.json to be present and valid JSON;
#   - checks that the image's /opt/varlatch/seed/{varlatchd,varlatch,
#     release.json,SEED-SHA256SUMS} are byte-identical to the corresponding
#     files in --assets;
#   - checks that SEED-SHA256SUMS matches the asset hashes and, when
#     SHA256SUMS exists in --assets, that SHA256SUMS lists SEED-SHA256SUMS
#     and matches every seed entry's hash.
#
# Usage: check-seed.sh --image <image> --assets <dir> --version <v> --arch <amd64|arm64> [--allow-unsigned]
set -euo pipefail

stop() { printf 'check-seed: %s\n' "$*" >&2; exit 1; }
image='' assets='' version='' arch='' allow_unsigned=false
while [ $# -gt 0 ]; do
  case "$1" in
    --image) image=${2:-}; shift 2 ;;
    --assets) assets=${2:-}; shift 2 ;;
    --version) version=${2:-}; shift 2 ;;
    --arch) arch=${2:-}; shift 2 ;;
    --allow-unsigned) allow_unsigned=true; shift ;;
    *) stop "unknown option $1" ;;
  esac
done
if [ -z "$image" ] || [ -z "$assets" ] || [ -z "$version" ] || [ -z "$arch" ]; then
  stop "usage: check-seed.sh --image <image> --assets <dir> --version <v> --arch <amd64|arm64> [--allow-unsigned]"
fi
case "$arch" in amd64 | arm64) ;; *) stop "unsupported arch: $arch" ;; esac
[ -d "$assets" ] || stop "$assets is not a directory"

tmp=$(mktemp -d)
cid=''
cleanup() {
  if [ -n "$cid" ]; then docker rm -fv "$cid" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

cid=$(docker create --platform "linux/$arch" "$image")
docker cp "$cid:/opt/varlatch/seed" "$tmp/seed"

if [ -e "$tmp/seed/UNSIGNED" ]; then
  if [ "$allow_unsigned" != true ]; then
    stop "$image carries /opt/varlatch/seed/UNSIGNED; refusing to publish an unsigned development image"
  fi
else
  if [ "$allow_unsigned" = true ]; then
    printf 'check-seed: note: %s has no UNSIGNED marker\n' "$image" >&2
  fi
fi

if [ "$allow_unsigned" != true ]; then
  [ -f "$tmp/seed/SEED-SHA256SUMS.sigstore.json" ] || stop "$image has no /opt/varlatch/seed/SEED-SHA256SUMS.sigstore.json"
  jq -e 'type == "object"' "$tmp/seed/SEED-SHA256SUMS.sigstore.json" >/dev/null \
    || stop "$image's SEED-SHA256SUMS.sigstore.json is not a JSON object"
  docker cp "$cid:/opt/varlatch/trusted_root.json" "$tmp/trusted_root.json" \
    || stop "$image has no /opt/varlatch/trusted_root.json"
  jq -e 'type == "object"' "$tmp/trusted_root.json" >/dev/null \
    || stop "$image's trusted_root.json is not a JSON object"
fi

# Seed bytes must equal release asset bytes.
cmp -s "$tmp/seed/varlatchd" "$assets/varlatchd-$version-linux-$arch" \
  || stop "seed/varlatchd in $image differs from $assets/varlatchd-$version-linux-$arch"
cmp -s "$tmp/seed/varlatch" "$assets/varlatch-$version-linux-$arch" \
  || stop "seed/varlatch in $image differs from $assets/varlatch-$version-linux-$arch"
cmp -s "$tmp/seed/release.json" "$assets/release.json" \
  || stop "seed/release.json in $image differs from $assets/release.json"
cmp -s "$tmp/seed/SEED-SHA256SUMS" "$assets/SEED-SHA256SUMS" \
  || stop "seed/SEED-SHA256SUMS in $image differs from $assets/SEED-SHA256SUMS"

# Header and entries in SEED-SHA256SUMS must match the asset hashes.
first_line=$(head -n1 "$tmp/seed/SEED-SHA256SUMS")
[ "$first_line" = "# varlatch seed manifest $version" ] \
  || stop "SEED-SHA256SUMS line 1 is $first_line, want '# varlatch seed manifest $version'"

for name in "release.json" "varlatchd-$version-linux-$arch" "varlatch-$version-linux-$arch"; do
  want=$(sha256sum "$assets/$name" | cut -d' ' -f1)
  got=$(awk -v entry="seed/$name" 'NR > 1 && $2 == entry { print $1; n++ } END { if (n != 1) exit 1 }' "$tmp/seed/SEED-SHA256SUMS") \
    || stop "SEED-SHA256SUMS does not list seed/$name exactly once"
  [ "$got" = "$want" ] || stop "SEED-SHA256SUMS hash for seed/$name ($got) != asset hash ($want)"
  if [ -f "$assets/SHA256SUMS" ]; then
    rel=$(awk -v entry="$name" '$2 == entry { print $1; n++ } END { if (n != 1) exit 1 }' "$assets/SHA256SUMS") \
      || stop "SHA256SUMS does not list $name exactly once"
    [ "$rel" = "$want" ] || stop "SHA256SUMS hash for $name ($rel) != SEED-SHA256SUMS ($want)"
  fi
done

if [ -f "$assets/SHA256SUMS" ]; then
  seed_sums_hash=$(sha256sum "$assets/SEED-SHA256SUMS" | cut -d' ' -f1)
  rel_seed_hash=$(awk '$2 == "SEED-SHA256SUMS" { print $1; n++ } END { if (n != 1) exit 1 }' "$assets/SHA256SUMS") \
    || stop "SHA256SUMS does not list SEED-SHA256SUMS exactly once"
  [ "$rel_seed_hash" = "$seed_sums_hash" ] || stop "SHA256SUMS hash for SEED-SHA256SUMS does not match"
fi

printf 'check-seed: %s (linux/%s) matches assets for %s\n' "$image" "$arch" "$version"
