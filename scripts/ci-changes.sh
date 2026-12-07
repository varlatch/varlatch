#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# What a change needs tested, shared by the changes job in
# .github/workflows/ci.yml and by scripts/verify.sh.
#
#   scripts/ci-changes.sh classify < paths
#       Reads the changed paths, one per line, and prints two lines:
#       code=false when every path is documentation that no check reads
#       (*.md and docs/; CHANGELOG.md and THIRD-PARTY-NOTICES.md are checked,
#       so they count as code), else code=true; tests=all when a path outside
#       the workspace packages is not documentation (the lockfile, the root
#       manifests, tsconfig.base.json, scripts/, infra/, CI itself), else
#       tests=affected. Here every *.md and docs/ path is documentation,
#       CHANGELOG.md included: no package's tests read one, and the checks
#       that do read them run on every pull request. The Go rewrite (go/ and
#       .github/workflows/go.yml, ADR-0059) counts as neither: go.yml checks
#       it, and the TypeScript jobs have nothing to test there. A pull
#       request that changes only Go files and documentation answers
#       code=false and tests=affected (no package), so it runs the test job's
#       repository-wide checks (licenses, notices, the changelog section,
#       the build) and the secret scan, and skips every TypeScript test. A
#       mixed change answers for its other paths. The exceptions are the Go
#       test data that a package's tests produce or read. varlatchd's (SHARED:
#       the authorization and audit vectors, the Node.js IDNA table, the HTTP
#       known differences) and packages/sync's (SYNC_SHARED) count as code,
#       in @varlatch/varlatchd and @varlatch/sync, so a change to them runs
#       the tests that check them against the TypeScript code (and the other
#       code=true jobs). The Go CLI's (CLI_SHARED: its vectors, transcripts
#       and inventory, which apps/cli's tests compare with what the
#       TypeScript CLI does) stay Go files here, but `affected` selects
#       @varlatch/cli for them, and with it @varlatch/accessor-python, as for
#       any CLI change. The paths behind each answer go to stderr.
#
#   scripts/ci-changes.sh affected <base>
#       Prints the names of the packages to test when tests=affected: those
#       with a changed file since <base> (committed or not), and every package
#       that depends on them, @varlatch/varlatchd for a SHARED file,
#       @varlatch/sync for a SYNC_SHARED one, @varlatch/cli for a CLI_SHARED
#       one, and @varlatch/accessor-python whenever @varlatch/cli is selected.
#       Documentation inside a package selects nothing.
#
# pnpm's own selector (`--filter "...[<base>]"`) maps a changed file outside
# every package to the workspace root project, which no package depends on
# and whose test script is `pnpm -r test`. Selecting the root would run every
# package's tests with no say over how; leaving it out would test nothing for
# a lockfile or shared tsconfig change. So `classify` decides "all" for those
# files, and `affected` never selects the root.
set -euo pipefail
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd -P)

# Documentation, and the documentation that CI checks or ships in images.
DOCS='\.md$|^docs/'
CHECKED_DOCS='^(CHANGELOG|THIRD-PARTY-NOTICES)\.md$'
# Local developer and agent helpers outside CI's TypeScript test graph: they
# still trigger repo-wide checks (license map, notices, secret scan) without
# forcing a full TypeScript package test run.
LOCAL_TOOLS='^scripts/(pre-pr-check|fast-check)\.sh$|^\.agents/|^\.claude/'
# The Go rewrite, which go.yml checks.
GO='^go/|^\.github/workflows/go\.yml$'
# Go test data that services/varlatchd's tests produce from the TypeScript
# server or Node.js, or read (go-authz-vectors, go-audit-vectors, go-write-vectors, go-parity,
# go-values-fixture, go-core-fixture through the parity kit, go-contract-vectors,
# go-timestamp-vectors, go-backup-vectors).
SHARED='^go/server/(authz|audit|write|custody)/testdata/ts-vectors\.json$|^go/lib/(contract|backup)/testdata/ts-vectors\.json$|^go/server/environments/testdata/pg-timestamps\.json$|^go/server/paritytest/testdata/[a-z0-9.-]+\.json$|^go/server/httpserver/testdata/known-differences\.json$|^go/server/values/testdata/values-v[0-9.]+\.json$|^go/lib/whatwg/(nodeidna_table\.go|testdata/node-idna\.json|testdata/nodeidna\.mjs)$'
# Go test data that packages/sync's tests produce and replay
# (go-vectors.test.ts).
SYNC_SHARED='^go/lib/sync/testdata/ts-exchanges\.json$'
# Go CLI test data that apps/cli's tests produce from the TypeScript CLI and
# compare (go-vectors-*.test.ts, go-transcripts.test.ts, cli-inventory.test.ts;
# internal docs/design/go-cli.md, decision 3). A stale file fails there.
CLI_SHARED='^go/cmd/varlatch/testdata/(cli-inventory\.json|built/[^/]+|vectors/[^/]+\.json|transcripts/[^/]+\.json)$|^go/lib/jsjson/testdata/ts-vectors\.json$'

# True when a path lies inside a workspace package (pnpm-workspace.yaml).
in_package() {
  local top name rest
  IFS=/ read -r top name rest <<< "$1"
  case $top in
    convex) [ -n "$name" ] ;;
    packages | services | apps) [ -n "$rest" ] && [ -f "$REPO_ROOT/$top/$name/package.json" ] ;;
    *) return 1 ;;
  esac
}

classify() {
  local path total=0 code=0 go=0 global=()
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    total=$((total + 1))
    if [[ $path =~ $SHARED ]] || [[ $path =~ $SYNC_SHARED ]]; then code=$((code + 1)); continue; fi
    if [[ $path =~ $GO ]]; then go=$((go + 1)); continue; fi
    if [[ $path =~ $LOCAL_TOOLS ]]; then continue; fi
    if [[ $path =~ $CHECKED_DOCS ]] || ! [[ $path =~ $DOCS ]]; then code=$((code + 1)); fi
    if ! [[ $path =~ $DOCS ]] && ! in_package "$path"; then global+=("$path"); fi
  done
  if [ "$code" -eq 0 ]; then
    echo "code=false"
    if [ "$go" -eq 0 ]; then
      echo "code: false, all $total changed file(s) are documentation that no check reads." >&2
    elif [ "$go" -eq "$total" ]; then
      echo "code: false, all $total changed file(s) are Go files, which go.yml checks." >&2
    else
      echo "code: false, $go of $total changed file(s) are Go files, which go.yml checks; the rest are documentation that no check reads." >&2
    fi
  else
    echo "code=true"
    echo "code: true, $code of $total changed file(s) are code or checked documentation." >&2
  fi
  if [ "${#global[@]}" -gt 0 ]; then
    echo "tests=all"
    printf 'tests: all, because of files outside the workspace packages:\n' >&2
    printf '  %s\n' "${global[@]}" >&2
  else
    echo "tests=affected"
    echo "tests: affected, only the changed packages and their dependents." >&2
  fi
}

affected() {
  local base=$1 line rest names=()
  # pnpm diffs with git's rename detection, so a file moved from one package
  # to another would select only the package it moved to. Without it, a move
  # is a deletion in one package and an addition in the other.
  local n=${GIT_CONFIG_COUNT:-0}
  local listing
  listing=$(cd "$REPO_ROOT" && env "GIT_CONFIG_COUNT=$((n + 1))" "GIT_CONFIG_KEY_$n=diff.renames" "GIT_CONFIG_VALUE_$n=false" \
    pnpm --filter "...[$base]" --filter '!{.}' --changed-files-ignore-pattern '**/*.md' ls --depth -1 --parseable --long)
  # Package lines read <directory>:<name>@<version>[:PRIVATE].
  while IFS= read -r line; do
    [[ $line == "$REPO_ROOT"/*:* ]] || continue
    rest=${line#*:}
    rest=${rest%%:*}
    names+=("${rest%@*}")
  done <<< "$listing"
  # varlatchd's tests check the shared Go test data (SHARED) against the
  # TypeScript server; pnpm sees those files as the workspace root's.
  if (cd "$REPO_ROOT" && { git diff --name-only "$base"; git ls-files --others --exclude-standard; }) | grep -E "$SHARED" >/dev/null &&
    [[ " ${names[*]} " != *" @varlatch/varlatchd "* ]]; then
    names+=("@varlatch/varlatchd")
  fi
  # packages/sync's tests replay its Go test data (SYNC_SHARED).
  if (cd "$REPO_ROOT" && { git diff --name-only "$base"; git ls-files --others --exclude-standard; }) | grep -E "$SYNC_SHARED" >/dev/null &&
    [[ " ${names[*]} " != *" @varlatch/sync "* ]]; then
    names+=("@varlatch/sync")
  fi
  # apps/cli's tests compare the Go CLI's test data (CLI_SHARED).
  if (cd "$REPO_ROOT" && { git diff --name-only "$base"; git ls-files --others --exclude-standard; }) | grep -E "$CLI_SHARED" >/dev/null &&
    [[ " ${names[*]} " != *" @varlatch/cli "* ]]; then
    names+=("@varlatch/cli")
  fi
  # The Python accessor's tests read the contract and accessor vectors and
  # run the CLI's generator without depending on those packages; each of them
  # selects the CLI, so the CLI stands in for all three.
  if [[ " ${names[*]} " == *" @varlatch/cli "* ]] && [[ " ${names[*]} " != *" @varlatch/accessor-python "* ]]; then
    names+=("@varlatch/accessor-python")
  fi
  if [ "${#names[@]}" -eq 0 ]; then
    echo "No package changed since ${base}." >&2
    return 0
  fi
  echo "Packages changed since ${base}, and their dependents:" >&2
  printf '  %s\n' "${names[@]}" >&2
  printf '%s\n' "${names[@]}"
}

case ${1:-} in
  classify) classify ;;
  affected)
    [ -n "${2:-}" ] || { echo "usage: $0 affected <base>" >&2; exit 2; }
    affected "$2"
    ;;
  *)
    echo "usage: $0 classify < paths | $0 affected <base>" >&2
    exit 2
    ;;
esac
