#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fast (<60s) inner validation loop designed to stay inside the 5-minute
# prompt-cache TTL while catching hygiene, conformance, crypto/contract/pathguard,
# and changed-package regressions immediately.
#
# Runs:
#   1. scripts/pre-pr-check.sh (<1s)
#   2. Conformance harness unit tests (node --test scripts/conformance/test/, <1s)
#   3. Fast Go core lib smoke suite (contract, envelope, pathguard, totp,
#      whatwg, jsjson, keyenv, preread, targets; ~5s)
#   4. go vet + targeted tests on changed Go packages (skipping multi-minute
#      packages unless --run <regex> is supplied)
#
# Usage:
#   scripts/fast-check.sh [--base <ref>] [--run <go-test-regex>]
set -euo pipefail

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
      sed -n '2,17p' "$0"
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
START_TS=$(date +%s)

if [ -z "${GOMODCACHE:-}" ] && [ -d "$HOME/.cache/vl-gomod-nr" ]; then
  export GOMODCACHE="$HOME/.cache/vl-gomod-nr"
  export GOPROXY="${GOPROXY:-off}"
fi
if [ -z "${GOCACHE:-}" ] && [ -d "$HOME/.cache/varlatch-go-nr" ]; then
  export GOCACHE="$HOME/.cache/varlatch-go-nr"
fi

echo "==> [1/4] pre-pr-check"
scripts/pre-pr-check.sh --base "$BASE_REF"

echo "==> [2/4] conformance harness unit tests"
if command -v node >/dev/null 2>&1 && [ -d scripts/conformance/test ]; then
  if [ -d node_modules ]; then
    node --test scripts/conformance/test/ >/dev/null
    echo "[PASS] scripts/conformance/test passed."
  else
    echo "[SKIP] node_modules not present in this worktree (run pnpm install to include conformance JS tests)."
  fi
fi

echo "==> [3/4] fast Go core lib smoke suite"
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
(cd go && "$GO" test -short -count=1 -timeout 60s "${FAST_PKGS[@]}")

echo "==> [4/4] changed Go packages (vet + targeted tests)"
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
  SLOW_RE='^\./server/(daemon|httpserver|syncs)$|^\./cmd/varlatch/internal/cli$|^\./test/rehearsal$'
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
    (cd go && "$GO" vet "${VET_LIST[@]}")
  fi
  if [ "${#FAST_CHANGED[@]}" -gt 0 ]; then
    (cd go && "$GO" test -race -short -count=1 -timeout 90s "${FAST_CHANGED[@]}")
  fi
  if [ "${#SLOW_CHANGED[@]}" -gt 0 ]; then
    if [ -n "$TEST_RUN" ]; then
      echo "Running targeted -run '$TEST_RUN' on slow package(s): ${SLOW_CHANGED[*]}"
      (cd go && "$GO" test -race -count=1 -timeout 90s -run "$TEST_RUN" "${SLOW_CHANGED[@]}")
    else
      echo "[NOTE] Skipped unfiltered full run on slow package(s) to stay inside 5m cache TTL: ${SLOW_CHANGED[*]}"
      echo "       Run targeted tests with: scripts/fast-check.sh --run '<TestRegex>'"
    fi
  fi
fi

ELAPSED=$(( $(date +%s) - START_TS ))
echo "==> fast-check passed in ${ELAPSED}s."
if [ "$ELAPSED" -gt 90 ]; then
  echo "[WARN] fast-check took ${ELAPSED}s (> 90s target; watch the 5m prompt-cache TTL)." >&2
fi
