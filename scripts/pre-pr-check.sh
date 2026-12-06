#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fast, zero-token pre-PR hygiene and slice-size check.
# Run before opening a PR or starting a review loop to catch public-repo
# formatting issues, local path leaks, missing SPDX headers, timing-test
# registration drift, and oversized multi-subsystem diffs in under 2 seconds.
#
# Usage:
#   scripts/pre-pr-check.sh [--base <ref>] [--strict-size]
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT"

BASE_REF=""
STRICT_SIZE=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --base)
      BASE_REF="${2:?--base requires a git ref}"
      shift 2
      ;;
    --strict-size)
      STRICT_SIZE=1
      shift
      ;;
    -h|--help)
      sed -n '2,12p' "$0"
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

echo "==> pre-pr-check (base: ${BASE_REF:0:12})"
failures=0

# 1. Diff hygiene: no em dashes or local home paths in added lines, plus slice size.
set +e
python3 - "$BASE_REF" "$STRICT_SIZE" <<'PYEOF'
import os, re, subprocess, sys

base_ref = sys.argv[1]
strict_size = sys.argv[2] == "1"

# Collect tracked diff against base_ref (working tree included) + untracked files.
diff_cmd = [
    "git",
    "diff",
    "--no-color",
    "--no-ext-diff",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "-U0",
    base_ref,
]
diff_text = subprocess.check_output(diff_cmd, text=True, errors="replace")

untracked = subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard"], text=True
).splitlines()

EM_DASH = "\u2014"
HOME_PATH_RE = re.compile(r'(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/)')

def is_generated_or_vendor(path: str) -> bool:
    return any(
        tok in path
        for tok in (
            ".gen.go",
            ".sql.go",
            "/generated/",
            "pnpm-lock.yaml",
            "THIRD-PARTY-NOTICES.md",
            "fixtures/",
            "testdata/",
        )
    )

def is_test_or_doc(path: str) -> bool:
    return (
        path.endswith("_test.go")
        or path.endswith(".test.ts")
        or path.endswith(".test.tsx")
        or path.endswith(".test.mjs")
        or path.endswith(".md")
        or "/test/" in path
    )

em_dash_hits = []
home_path_hits = []
prod_added = 0
go_prod_pkgs = set()
touched_files = set()

cur_file = None
cur_line = 0
for raw in diff_text.splitlines():
    if raw.startswith("+++ b/"):
        cur_file = raw[6:]
        touched_files.add(cur_file)
        continue
    if raw.startswith("@@ "):
        m = re.search(r'\+(\d+)', raw)
        cur_line = int(m.group(1)) if m else 0
        continue
    if raw.startswith("+") and not raw.startswith("+++"):
        line = raw[1:]
        if cur_file and not is_generated_or_vendor(cur_file):
            if EM_DASH in line:
                em_dash_hits.append((cur_file, cur_line, line.strip()[:100]))
            if HOME_PATH_RE.search(line) and not is_test_or_doc(cur_file):
                home_path_hits.append((cur_file, cur_line, line.strip()[:100]))
            if not is_test_or_doc(cur_file):
                prod_added += 1
                if cur_file.startswith("go/") and cur_file.endswith(".go"):
                    go_prod_pkgs.add(os.path.dirname(cur_file))
        cur_line += 1

for path in untracked:
    if not os.path.isfile(path) or is_generated_or_vendor(path):
        continue
    touched_files.add(path)
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                if EM_DASH in line:
                    em_dash_hits.append((path, idx, line.strip()[:100]))
                if HOME_PATH_RE.search(line) and not is_test_or_doc(path):
                    home_path_hits.append((path, idx, line.strip()[:100]))
                if not is_test_or_doc(path):
                    prod_added += 1
                    if path.startswith("go/") and path.endswith(".go"):
                        go_prod_pkgs.add(os.path.dirname(path))
    except OSError:
        pass

failed = False
if em_dash_hits:
    failed = True
    print(f"[FAIL] Found {len(em_dash_hits)} em dash(es) in added lines (public repo rule):")
    for p, ln, txt in em_dash_hits[:10]:
        print(f"  {p}:{ln}: {txt}")
else:
    print("[PASS] No em dashes in added lines.")

if home_path_hits:
    failed = True
    print(f"[FAIL] Found {len(home_path_hits)} local home path(s) in added non-test code:")
    for p, ln, txt in home_path_hits[:10]:
        print(f"  {p}:{ln}: {txt}")
else:
    print("[PASS] No local home paths in added non-test code.")

size_warn = prod_added > 600 or len(go_prod_pkgs) > 4
status_label = "WARN"
if size_warn:
    if strict_size:
        failed = True
        status_label = "FAIL"
    print(
        f"[{status_label}] Slice size check: {prod_added} non-generated prod lines added across "
        f"{len(go_prod_pkgs)} Go package(s) (target <= 600 LOC, <= 4 Go packages). Consider splitting."
    )
else:
    print(
        f"[PASS] Slice size: {prod_added} non-generated prod lines added across "
        f"{len(go_prod_pkgs)} Go package(s)."
    )

sys.exit(1 if failed else 0)
PYEOF
py_status=$?
set -e
if [ "$py_status" -ne 0 ]; then
  failures=$((failures + 1))
fi

# 2. License header check (fast, no Docker).
if [ -f scripts/check-licenses.mjs ] && command -v node >/dev/null 2>&1; then
  if node scripts/check-licenses.mjs >/dev/null 2>&1; then
    echo "[PASS] License headers and maps match."
  else
    echo "[FAIL] scripts/check-licenses.mjs reported issues:"
    node scripts/check-licenses.mjs || true
    failures=$((failures + 1))
  fi
fi

# 3. Timing test registration check (when Go timing tests exist).
if [ -f scripts/check-timing-tests.sh ] && [ -f .github/workflows/go.yml ]; then
  timing_re=$(sed -nE 's/^[[:space:]]*TIMING_TESTS:[[:space:]]*["'\'']?([^"'\''#]+)["'\'']?.*/\1/p' .github/workflows/go.yml | head -n 1 | xargs || true)
  if [ -n "$timing_re" ]; then
    if TIMING_TESTS="$timing_re" scripts/check-timing-tests.sh >/dev/null 2>&1; then
      echo "[PASS] Timing tests match go.yml TIMING_TESTS."
    else
      echo "[FAIL] Timing test registration mismatch:"
      TIMING_TESTS="$timing_re" scripts/check-timing-tests.sh || true
      failures=$((failures + 1))
    fi
  fi
fi

if [ "$failures" -gt 0 ]; then
  echo "==> pre-pr-check failed ($failures check(s))." >&2
  exit 1
fi
echo "==> pre-pr-check passed."
