#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Makes Go's caches small enough to save. A job restores the last build cache,
# adds to it and saves the sum, so without this it grows on every save until
# one job's cache fills most of the repository's 10 GB and GitHub evicts the
# other jobs' caches, which then compile from nothing.
#
# It deletes the build cache's entries this job neither made nor used, and
# the downloaded module zips (the build reads the unpacked modules). Go sets
# an entry's modification time when it uses one more than an hour old, so what
# this job used is newer than the longest job (80 minutes) plus that hour.
#
#   scripts/trim-go-caches.sh   (just before the caches are saved)
set -euo pipefail

build=$(go env GOCACHE)
mod=$(go env GOMODCACHE)
: "${build:?go env GOCACHE is empty}" "${mod:?go env GOMODCACHE is empty}"

du -sh "$build" "$mod" || true
if [ -d "$build" ]; then
  find "$build" -mindepth 2 -type f -mmin +150 -delete
fi
if [ -d "$mod/cache/download" ]; then
  find "$mod/cache/download" -type f -name '*.zip' -delete
fi
du -sh "$build" "$mod" || true
