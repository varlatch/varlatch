#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# From the repository root on Linux amd64, using Docker with BuildKit.
set -euo pipefail

tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT
cp go/install/swtpm/{Dockerfile,boot.sh,swtpm-test.service} go/install/varlatchd.service "$tmp/"
(cd go && export CGO_ENABLED=0 && go build -o "$tmp/probe" ./install/swtpm && go build -o "$tmp/varlatchd" ./cmd/varlatchd && go build -o "$tmp/varlatch" ./cmd/varlatch)
docker buildx build --progress=plain --no-cache-filter test --output=type=cacheonly "$tmp"
