#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fast (<60s) inner validation loop designed to stay inside the 5-minute
# prompt-cache TTL while catching hygiene, conformance, crypto/contract/pathguard,
# and changed-package regressions immediately.
#
# Checks hygiene and changed Go formatting, exercises the audit and
# conformance harnesses, then runs the Go smoke suite and changed packages.
# Multi-minute suites need an explicit --run filter.
#
# Usage:
#   scripts/fast-check.sh [--base <ref>] [--run <go-test-regex>]
set -euo pipefail
# On a shared workstation, wait for one of its few heavy-work slots.
if [[ ! ${1:-} =~ ^(-h|--help)$ && -z ${CI:-}${HEAVY_HELD:-} ]] && command -v heavy >/dev/null; then exec heavy "$BASH" "$0" "$@"; fi

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT"

BASE_REF=""
TEST_RUN="${FAST_TEST_RUN:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --base)
      BASE_REF="${2:?--base requires a git ref}"
      shift 2
      ;;
    --run)
      TEST_RUN="${2:?--run requires a test regex}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,/^set -/ { /^#/p; }' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$BASE_REF" ]; then
  if git rev-parse -q --verify origin/main >/dev/null 2>&1; then
    BASE_REF=$(git merge-base origin/main HEAD)
  elif git rev-parse -q --verify main >/dev/null 2>&1; then
    BASE_REF=$(git merge-base main HEAD)
  else
    BASE_REF="HEAD"
  fi
fi

find_go() {
  if [ -n "${GO_BIN:-}" ] && [ -x "$GO_BIN" ]; then echo "$GO_BIN"; return; fi
  for cand in \
    "$HOME/.local/share/mise/installs/go/1.27.4/bin/go" \
    "$HOME/.cache/go-1.27.4/go/bin/go" \
    "$(command -v go 2>/dev/null || true)"; do
    if [ -n "$cand" ] && [ -x "$cand" ] && "$cand" version >/dev/null 2>&1; then
      echo "$cand"; return
    fi
  done
  echo "error: no working Go binary found (set GO_BIN)" >&2
  exit 1
}

GO=$(find_go)
START_TS=$SECONDS
tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT

# Bash time also measures shell functions. Keep the complete log until the
# step succeeds, including stdout from Node's test runner on failure.
step() {
  local name=$1 status=0 TIMEFORMAT='%3R' LC_NUMERIC=C
  shift
  local log="$tmp/$name.log"
  if [[ $name != pre-pr-check ]]; then echo "==> $name"; fi
  { time "$@" >"$log" 2>&1; } 2>"$log.time" || status=$?
  if (( status )); then
    cat "$log" >&2
    return "$status"
  fi
  if [[ $name == pre-pr-check ]]; then cat "$log"; fi
  printf '%s %s\n' "$(cat "$log.time")" "$name" >> "$tmp/steps"
  awk '$1 == "ok" && $3 ~ /^[0-9.]+s$/ {print $3 + 0, $2}' "$log" >> "$tmp/packages"
}

check_format() {
  local goroot
  git diff --name-only -z --diff-filter=ACMRT "$BASE_REF" -- '*.go' > "$tmp/files" || return
  git ls-files -z --others --exclude-standard -- '*.go' >> "$tmp/files" || return
  [[ -s "$tmp/files" ]] || return 0
  goroot=$("$GO" env GOROOT) || return
  xargs -0 "$goroot/bin/gofmt" -l -- < "$tmp/files" > "$tmp/unformatted" || return
  if [[ -s "$tmp/unformatted" ]]; then
    echo "Run gofmt -w on these files:"
    cat "$tmp/unformatted"
    return 1
  fi
}

in_go() (cd go && "$GO" "$@")

if [ -z "${GOMODCACHE:-}" ] && [ -d "$HOME/.cache/vl-gomod-nr" ]; then
  export GOMODCACHE="$HOME/.cache/vl-gomod-nr"
  export GOPROXY="${GOPROXY:-off}"
fi
if [ -z "${GOCACHE:-}" ] && [ -d "$HOME/.cache/varlatch-go-nr" ]; then
  export GOCACHE="$HOME/.cache/varlatch-go-nr"
fi

step "pre-pr-check" scripts/pre-pr-check.sh --base "$BASE_REF"
step "gofmt on changed files" check_format
step "secret audit ref selection" scripts/test-secret-audit.sh

# The conformance harness and Go smoke suite are independent. Wait for
# both even on failure, so no child outlives its log directory.
node_pid=
if command -v node >/dev/null 2>&1 && [ -d scripts/conformance/test ]; then
  if [ -d node_modules ]; then
    step "conformance harness" node --test scripts/conformance/test/ &
    node_pid=$!
  else
    echo "[SKIP] node_modules not present in this worktree (run pnpm install to include conformance JS tests)."
  fi
fi

FAST_PKGS=(
  ./lib/contract
  ./lib/envelope
  ./lib/jsjson
  ./lib/keyenv
  ./lib/pathguard
  ./lib/preread
  ./lib/targets
  ./lib/totp
  ./lib/whatwg
)
status=0
step "Go smoke tests" in_go test -short -count=1 -timeout 60s "${FAST_PKGS[@]}" || status=$?
if [[ -n "$node_pid" ]]; then
  wait "$node_pid" || status=$?
fi
if (( status )); then exit "$status"; fi

CHANGED_PKGS=$(
  {
    git diff --name-only "$BASE_REF" -- 'go/'
    git ls-files --others --exclude-standard -- 'go/'
  } | awk '/\.go$/ { sub(/^go\//, "./"); sub(/\/[^\/]+$/, ""); print }' | sort -u
)

if [ -z "$CHANGED_PKGS" ]; then
  echo "No changed Go packages."
else
  # Multi-minute suites that blow the 5-minute prompt-cache TTL when run unfiltered.
  SLOW_RE='^\./server/(daemon|httpserver|syncs)$|^\./cmd/varlatch/internal/cli$'
  VET_LIST=()
  FAST_CHANGED=()
  SLOW_CHANGED=()
  while IFS= read -r pkg; do
    [ -n "$pkg" ] || continue
    [ -d "go/${pkg#./}" ] || continue
    VET_LIST+=("$pkg")
    if printf '%s\n' "$pkg" | grep -qE "$SLOW_RE"; then
      SLOW_CHANGED+=("$pkg")
    else
      FAST_CHANGED+=("$pkg")
    fi
  done <<< "$CHANGED_PKGS"

  if [ "${#VET_LIST[@]}" -gt 0 ]; then
    step "go vet" in_go vet "${VET_LIST[@]}"
  fi
  if [ "${#FAST_CHANGED[@]}" -gt 0 ]; then
    step "changed Go packages" in_go test -race -short -count=1 -timeout 90s "${FAST_CHANGED[@]}"
  fi
  if [ "${#SLOW_CHANGED[@]}" -gt 0 ]; then
    if [ -n "$TEST_RUN" ]; then
      echo "Running targeted -run '$TEST_RUN' on slow package(s): ${SLOW_CHANGED[*]}"
      step "targeted Go tests" in_go test -race -count=1 -timeout 90s -run "$TEST_RUN" "${SLOW_CHANGED[@]}"
    else
      echo "[NOTE] Skipped unfiltered full run on slow package(s) to stay inside 5m cache TTL: ${SLOW_CHANGED[*]}"
      echo "       Run targeted tests with: scripts/fast-check.sh --run '<TestRegex>'"
    fi
  fi
fi

for kind in steps packages; do
  awk -v kind="${kind%s}" 'NR == 1 || $1 > max {max = $1; $1 = ""; name = $0}
    END {if (NR) printf "Slowest %s%s (%.3fs)\n", kind, name, max}' "$tmp/$kind"
done
ELAPSED=$(( SECONDS - START_TS ))
echo "==> fast-check passed in ${ELAPSED}s."
if [ "$ELAPSED" -gt 60 ]; then
  echo "[WARN] fast-check took ${ELAPSED}s (> 60s target; watch the 5m prompt-cache TTL)." >&2
fi
