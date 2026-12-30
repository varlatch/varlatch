#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Holds this release against each withdrawn release it passes over
# (go/release/withdrawn.json; README.md, "A broken release"): it keeps what
# that release brought (releasecheck carried). Run from go/.
#
#   check-withdrawn.sh <work-dir>
#
# Each withdrawn release is checked out from its tag into the work
# directory. Exit 0 when every one holds, or none is passed over.
set -eu

[ $# -eq 1 ] || { echo "usage: check-withdrawn.sh <work-dir>" >&2; exit 2; }
work=$1
versions=$(go run ./server/db/releasecheck withdrawn)
[ -n "$versions" ] || { echo "no withdrawn release is passed over"; exit 0; }
for v in $versions; do
  echo "withdrawn: $v"
  git rev-parse -q --verify "refs/tags/v$v^{commit}" > /dev/null || git fetch --no-tags --depth=1 origin "refs/tags/v$v:refs/tags/v$v"
  tree="$work/withdrawn-source-$v"
  git worktree add --detach "$tree" "v$v" > /dev/null
  # A release from before this command knows no `releasecheck steps`. That is
  # an error only when it brought a schema step: carried then says so.
  if ! (cd "$tree/go" && go run ./server/db/releasecheck steps) > "$work/withdrawn-steps-$v.json"; then
    echo '[]' > "$work/withdrawn-steps-$v.json"
  fi
  go run ./server/db/releasecheck carried --from "$tree/go/release/release.json" --steps "$work/withdrawn-steps-$v.json"
done
