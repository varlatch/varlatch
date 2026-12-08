#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fast, zero-token pre-PR hygiene, suppression-ivy, rule-ceiling, and slice check.
# Run before opening a PR or starting a review loop to catch public-repo
# formatting issues, local path leaks, unexplained lint/test suppressions,
# oversized always-loaded rule files, missing SPDX headers, timing-test
# registration drift, and oversized multi-subsystem diffs in under 2 seconds.
#
# Usage:
#   scripts/pre-pr-check.sh [--base <ref>] [--strict-size] [--check-global]
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT"

BASE_REF=""
STRICT_SIZE=0
CHECK_GLOBAL=0
RULE_MAX_BYTES=${RULE_FILE_MAX_BYTES:-8192}
GLOBAL_CLAUDE_MAX_BYTES=${GLOBAL_CLAUDE_MAX_BYTES:-2560}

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
    --check-global)
      CHECK_GLOBAL=1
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

# 1. Diff hygiene: public text rules, suppressions, rule byte ceiling, raw EvalSymlinks, slice size.
set +e
python3 - "$BASE_REF" "$STRICT_SIZE" "$RULE_MAX_BYTES" "$CHECK_GLOBAL" "$GLOBAL_CLAUDE_MAX_BYTES" <<'PYEOF'
import os, re, subprocess, sys

base_ref = sys.argv[1]
strict_size = sys.argv[2] == "1"
rule_max_bytes = int(sys.argv[3])
check_global = sys.argv[4] == "1"
global_max_bytes = int(sys.argv[5])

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
SUPPRESSION_RE = re.compile(
    r'(?://\s*nolint\b|eslint-disable\b|@ts-ignore\b|@ts-expect-error\b|'
    r'\b(?:it|describe|test)\.skip\s*\()'
)
GO_SKIP_RE = re.compile(r'\bt\.Skip(?:f|Now)?\s*\(')
ALLOW_SKIP_RE = re.compile(r'(?:runtime\.GOOS|testing\.Short\s*\(\)|pre-pr:allow-skip)')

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

def is_self_script(path: str) -> bool:
    return path == "scripts/pre-pr-check.sh"

def has_skip_guard(path: str, line_no: int) -> bool:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        start = max(0, line_no - 4)
        end = min(len(lines), line_no + 1)
        return bool(ALLOW_SKIP_RE.search("".join(lines[start:end])))
    except OSError:
        return False

em_dash_hits = []
home_path_hits = []
suppression_hits = []
allowlist_hits = []
raw_eval_hits = []
prod_added = 0
go_prod_pkgs = set()

def inspect_added_line(path: str, line_no: int, line: str) -> None:
    global prod_added
    if not path or is_generated_or_vendor(path) or is_self_script(path):
        return
    if EM_DASH in line:
        em_dash_hits.append((path, line_no, line.strip()[:100]))
    if HOME_PATH_RE.search(line) and not is_test_or_doc(path):
        home_path_hits.append((path, line_no, line.strip()[:100]))
    if SUPPRESSION_RE.search(line) and "pre-pr:allow-suppress" not in line:
        suppression_hits.append((path, line_no, line.strip()[:100]))
    elif path.endswith("_test.go") and GO_SKIP_RE.search(line):
        if not has_skip_guard(path, line_no):
            suppression_hits.append((path, line_no, line.strip()[:100]))
    if path == "services/varlatchd/test/helpers/openapi-check.ts" and line.strip():
        allowlist_hits.append((path, line_no, line.strip()[:100]))
    if not is_test_or_doc(path):
        prod_added += 1
        if path.startswith("go/") and path.endswith(".go"):
            go_prod_pkgs.add(os.path.dirname(path))
            if "filepath.EvalSymlinks(" in line and "/pathguard/" not in path:
                raw_eval_hits.append((path, line_no, line.strip()[:100]))

cur_file = None
cur_line = 0
for raw in diff_text.splitlines():
    if raw.startswith("+++ b/"):
        cur_file = raw[6:]
        continue
    if raw.startswith("@@ "):
        m = re.search(r'\+(\d+)', raw)
        cur_line = int(m.group(1)) if m else 0
        continue
    if raw.startswith("+") and not raw.startswith("+++"):
        inspect_added_line(cur_file, cur_line, raw[1:])
        cur_line += 1

for path in untracked:
    if not os.path.isfile(path) or is_generated_or_vendor(path) or is_self_script(path):
        continue
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                inspect_added_line(path, idx, line)
    except OSError:
        pass

rule_files = subprocess.check_output(
    ["git", "ls-files", "*CLAUDE.md", "*AGENTS.md", "CLAUDE.md", "AGENTS.md"], text=True
).splitlines()
for u in untracked:
    if os.path.basename(u) in ("CLAUDE.md", "AGENTS.md"):
        rule_files.append(u)

rule_over = []
for rf in sorted(set(rule_files)):
    if os.path.isfile(rf):
        sz = os.path.getsize(rf)
        if sz > rule_max_bytes:
            rule_over.append((rf, sz, rule_max_bytes))

if check_global:
    gclaude = os.path.expanduser("~/.claude/CLAUDE.md")
    if os.path.isfile(gclaude):
        sz = os.path.getsize(gclaude)
        if sz > global_max_bytes:
            rule_over.append((gclaude, sz, global_max_bytes))

# Check GitHub Actions workflow hygiene: pull_request concurrency + job timeout-minutes.
wf_issues = []
wf_dir = ".github/workflows"
if os.path.isdir(wf_dir):
    for name in sorted(os.listdir(wf_dir)):
        if not (name.endswith(".yml") or name.endswith(".yaml")):
            continue
        wf_path = os.path.join(wf_dir, name)
        try:
            with open(wf_path, "r", encoding="utf-8", errors="ignore") as f:
                wf_txt = f.read()
        except OSError:
            continue
        has_pr = bool(re.search(r"^\s*pull_request(?:_target)?\s*:", wf_txt, re.M))
        has_conc = bool(re.search(r"^concurrency\s*:", wf_txt, re.M))
        has_cancel = "cancel-in-progress:" in wf_txt
        if has_pr and not (has_conc and has_cancel):
            wf_issues.append(f"{wf_path}: pull_request workflow missing concurrency cancel-in-progress")
        in_jobs = False
        cur_job = None
        jobs = {}
        for line in wf_txt.splitlines():
            if re.match(r"^jobs\s*:", line):
                in_jobs = True
                continue
            if in_jobs and re.match(r"^\S", line) and not line.startswith("#"):
                in_jobs = False
                continue
            if not in_jobs:
                continue
            m = re.match(r"^  ([A-Za-z0-9_-]+)\s*:", line)
            if m:
                cur_job = m.group(1)
                jobs[cur_job] = {"timeout": False, "uses": False}
            elif cur_job:
                if re.match(r"^    timeout-minutes\s*:", line):
                    jobs[cur_job]["timeout"] = True
                if re.match(r"^    uses\s*:", line):
                    jobs[cur_job]["uses"] = True
        missing_to = [j for j, v in jobs.items() if not v["timeout"] and not v["uses"]]
        if missing_to:
            wf_issues.append(f"{wf_path}: job(s) missing timeout-minutes: {', '.join(missing_to)}")

failed = False
if wf_issues:
    failed = True
    print("[FAIL] GitHub Actions workflow hygiene issues:")
    for item in wf_issues:
        print(f"  {item}")
else:
    print("[PASS] GitHub Actions workflows set PR concurrency and job timeouts.")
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

if suppression_hits:
    failed = True
    print(f"[FAIL] Found {len(suppression_hits)} unexplained lint/test suppression(s):")
    for p, ln, txt in suppression_hits[:10]:
        print(f"  {p}:{ln}: {txt}")
else:
    print("[PASS] No unexplained lint/test suppressions added.")

if rule_over:
    failed = True
    print("[FAIL] Always-loaded rule file(s) exceed byte ceiling:")
    for rf, sz, lim in rule_over:
        print(f"  {rf}: {sz} bytes (max {lim} bytes)")
else:
    print(f"[PASS] Always-loaded rule files within byte ceiling (<= {rule_max_bytes} B).")

if allowlist_hits:
    print(f"[WARN] Modified OpenAPI allowlist ({len(allowlist_hits)} added line(s)); confirm every entry is justified.")

if raw_eval_hits:
    print(f"[WARN] Added {len(raw_eval_hits)} raw filepath.EvalSymlinks call(s); prefer go/lib/pathguard:")
    for p, ln, txt in raw_eval_hits[:5]:
        print(f"  {p}:{ln}: {txt}")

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
