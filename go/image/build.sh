#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the single-container image (go/image/Dockerfile) from a directory
# of Go release assets, as go/release/build-assets.sh writes it.
#
#   build.sh --version <version> --assets <dir> --tag <image> --platforms <list> (--load | --check) [--unsigned]
#   build.sh ... --push --metadata-file <file> [--sbom]
#
#   --load      one platform, loaded into the local Docker (tests, the
#               conformance target)
#   --check     every platform built, nothing kept (a pull request)
#   --push      every platform built and pushed as one index under --tag,
#               with a build-provenance attestation (mode=max), and an SBOM
#               attestation with --sbom; the digest goes to --metadata-file
#               (buildx's metadata, containerimage.digest). Only the release
#               workflow pushes (.github/workflows/release.yml, go-image),
#               from the release's own assets; it signs what it pushed.
#   --unsigned  build an unsigned development image carrying
#               /opt/varlatch/seed/UNSIGNED and no signature bundle. Refused
#               with --push.
set -euo pipefail

stop() { printf 'image build: %s\n' "$*" >&2; exit 1; }
version='' assets='' tag='' platforms='' mode='' metadata='' sbom=false unsigned=false
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=${2:-}; shift 2 ;;
    --assets) assets=${2:-}; shift 2 ;;
    --tag) tag=${2:-}; shift 2 ;;
    --platforms) platforms=${2:-}; shift 2 ;;
    --metadata-file) metadata=${2:-}; shift 2 ;;
    --sbom) sbom=true; shift ;;
    --unsigned) unsigned=true; shift ;;
    --load | --check | --push) mode=$1; shift ;;
    *) stop "unknown option $1" ;;
  esac
done
if [ -z "$version" ] || [ -z "$assets" ] || [ -z "$tag" ] || [ -z "$platforms" ] || [ -z "$mode" ]; then
  stop "usage: build.sh --version <v> --assets <dir> --tag <image> --platforms <list> (--load | --check | --push --metadata-file <file> [--sbom]) [--unsigned]"
fi
if [ "$mode" = --push ]; then
  [ -n "$metadata" ] || stop "--push needs --metadata-file"
  [ "$unsigned" = false ] || stop "--unsigned cannot be used with --push"
else
  if [ -n "$metadata" ] || [ "$sbom" = true ]; then stop "--metadata-file and --sbom go with --push"; fi
fi
[[ "$version" =~ ^[0-9A-Za-z.+-]+$ ]] || stop "not a version: $version"
IFS=, read -ra list <<< "$platforms"
[ "$mode" != --load ] || [ "${#list[@]}" -eq 1 ] || stop "--load takes one platform"

arches=()
for p in "${list[@]}"; do
  case "$p" in linux/amd64 | linux/arm64) ;; *) stop "not a platform the image is built for: $p" ;; esac
  arch=${p#linux/}
  arches+=("$arch")
  for f in "varlatchd-$version-linux-$arch" "varlatch-$version-linux-$arch"; do
    [ -f "$assets/$f" ] || stop "$assets has no $f"
  done
done

repo=$(cd "$(dirname "$0")/../.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

for arch in "${arches[@]}"; do
  cp "$assets/varlatchd-$version-linux-$arch" "$stage/"
  cp "$assets/varlatch-$version-linux-$arch" "$stage/"
  if [ -f "$assets/launcher-$version-linux-$arch" ]; then
    cp "$assets/launcher-$version-linux-$arch" "$stage/"
  else
    (cd "$repo/go" && GOFLAGS='' CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid=" -o "$stage/launcher-$version-linux-$arch" ./cmd/launcher)
  fi
done

if [ -f "$assets/release.json" ]; then
  cp "$assets/release.json" "$stage/release.json"
elif [ "$unsigned" = true ]; then
  (cd "$repo/go" && CGO_ENABLED=0 go run ./server/db/releasecheck manifest --version "$version") > "$stage/release.json"
else
  stop "$assets has no release.json"
fi

if [ -f "$assets/SEED-SHA256SUMS" ]; then
  cp "$assets/SEED-SHA256SUMS" "$stage/SEED-SHA256SUMS"
elif [ "$unsigned" = true ]; then
  arch_csv=$(IFS=,; printf '%s' "${arches[*]}")
  "$repo/go/image/seed-sums.sh" --version "$version" --dir "$stage" --arches "$arch_csv" --out "$stage/SEED-SHA256SUMS"
else
  stop "$assets has no SEED-SHA256SUMS"
fi

if [ "$unsigned" = true ]; then
  [ ! -e "$assets/SEED-SHA256SUMS.sigstore.json" ] || stop "--unsigned cannot be used when $assets contains SEED-SHA256SUMS.sigstore.json"
else
  [ -f "$assets/SEED-SHA256SUMS.sigstore.json" ] || stop "$assets has no SEED-SHA256SUMS.sigstore.json (pass --unsigned for a development image)"
  [ -f "$assets/trusted_root.json" ] || stop "$assets has no trusted_root.json (pass --unsigned for a development image)"
  cp "$assets/SEED-SHA256SUMS.sigstore.json" "$stage/SEED-SHA256SUMS.sigstore.json"
  cp "$assets/trusted_root.json" "$stage/trusted_root.json"
fi

out=(--output type=cacheonly)
case "$mode" in
  --load) out=(--load) ;;
  --push) out=(--push --provenance=mode=max "--sbom=$sbom" --metadata-file "$metadata") ;;
esac
docker buildx build --file "$repo/go/image/Dockerfile" --build-context "assets=$stage" \
  --build-arg "VERSION=$version" --build-arg "UNSIGNED=$unsigned" --platform "$platforms" --tag "$tag" "${out[@]}" "$repo"
