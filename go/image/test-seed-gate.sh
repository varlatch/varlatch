#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Locally tests the seed-manifest and release-gate checks without signing or
# publishing:
#   1. builds an unsigned seed image for linux/<host-arch> from freshly built
#      varlatchd, varlatch, release.json, SEED-SHA256SUMS, and SHA256SUMS;
#   2. proves check-seed.sh --allow-unsigned passes (seed bytes == asset bytes);
#   3. proves check-seed.sh without --allow-unsigned REFUSES the image because
#      it carries /opt/varlatch/seed/UNSIGNED;
#   4. builds a derived image with one altered byte in /opt/varlatch/seed/varlatchd
#      and proves check-seed.sh --allow-unsigned REFUSES it.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "test-seed-gate: unsupported host arch $(uname -m)" >&2; exit 1 ;;
esac

version="0.50.0-seedgate.$$"
tag="vl-seed-gate-test:${version}"
tampered_tag="vl-seed-gate-tampered:${version}"
work=$(mktemp -d)
cleanup() {
  docker image rm -f "$tampered_tag" "$tag" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

assets="$work/assets"
mkdir -p "$assets"
ldflags="-s -w -buildid= -X github.com/varlatch/varlatch/go/lib/buildinfo.Version=$version"
for cmd in varlatchd varlatch; do
  (cd "$repo/go" && GOFLAGS='' CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false \
    -ldflags "$ldflags" -o "$assets/$cmd-$version-linux-$arch" "./cmd/$cmd")
done
(cd "$repo/go" && CGO_ENABLED=0 go run ./server/db/releasecheck manifest --version "$version") > "$assets/release.json"
"$repo/go/image/seed-sums.sh" --version "$version" --dir "$assets" --arches "$arch" --out "$assets/SEED-SHA256SUMS"
(
  cd "$assets"
  export LC_ALL=C
  sha256sum "release.json" "SEED-SHA256SUMS" "varlatch-$version-linux-$arch" "varlatchd-$version-linux-$arch" > SHA256SUMS
)

"$repo/go/image/build.sh" --version "$version" --assets "$assets" --tag "$tag" \
  --platforms "linux/$arch" --load --unsigned

# 1. With --allow-unsigned, seed bytes == asset bytes passes.
"$repo/go/image/check-seed.sh" --image "$tag" --assets "$assets" --version "$version" --arch "$arch" --allow-unsigned

# 2. Release gate (without --allow-unsigned) MUST refuse the UNSIGNED marker.
if "$repo/go/image/check-seed.sh" --image "$tag" --assets "$assets" --version "$version" --arch "$arch" >"$work/gate.out" 2>&1; then
  echo "test-seed-gate: FAIL: release gate accepted an image carrying UNSIGNED" >&2
  exit 1
fi
grep -q "UNSIGNED" "$work/gate.out" || { echo "test-seed-gate: FAIL: unexpected refusal: $(cat "$work/gate.out")" >&2; exit 1; }
echo "ok: release gate refused UNSIGNED image"

# 3. A derived image with one altered byte in the seed binary MUST fail.
cp "$assets/varlatchd-$version-linux-$arch" "$work/tampered"
printf '\0' >> "$work/tampered"
chmod 0555 "$work/tampered"
# Derive the image with create/cp/commit, not a FROM build: a
# docker-container buildx builder (as in CI) cannot see locally loaded images.
tamper_ctr=$(docker create "$tag")
docker cp "$work/tampered" "$tamper_ctr:/opt/varlatch/seed/varlatchd"
docker commit "$tamper_ctr" "$tampered_tag" >/dev/null
docker rm -f "$tamper_ctr" >/dev/null
if "$repo/go/image/check-seed.sh" --image "$tampered_tag" --assets "$assets" --version "$version" --arch "$arch" --allow-unsigned >"$work/tamper.out" 2>&1; then
  echo "test-seed-gate: FAIL: check-seed accepted an image with a tampered seed binary" >&2
  exit 1
fi
grep -q "differs from" "$work/tamper.out" || { echo "test-seed-gate: FAIL: unexpected tamper refusal: $(cat "$work/tamper.out")" >&2; exit 1; }
echo "ok: check-seed refused tampered seed binary"
echo "PASS: test-seed-gate"
