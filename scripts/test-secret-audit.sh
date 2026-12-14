#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise real Git history and capture exactly what would go to Gitleaks.
set -euo pipefail

audit=$(cd "$(dirname "$0")" && pwd)/secret-audit.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Do not inherit the caller's index, signing preferences or commit hooks.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR
export RUNNER_TEMP="$tmp" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q "$tmp/repo"
cd "$tmp/repo"
git config user.name Test
git config user.email test@example.org
git commit -qm defaults --allow-empty
git tag defaults
echo '# old' > .gitleaks.toml
git add .gitleaks.toml
git commit -qm old
git tag old
echo '# current' > .gitleaks.toml
git commit -qam shared
git tag -a shared -m shared
git commit -qm main --allow-empty
git update-ref refs/remotes/origin/main HEAD
git symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/main
git switch -q --detach shared
git commit -qm divergent --allow-empty
git update-ref refs/remotes/origin/topic HEAD
git tag unrelated "$(git commit-tree HEAD^{tree} -m unrelated)"

docker() {
  local arg
  for arg in "$@"; do
    if [[ $arg == --log-opts=* ]]; then
      printf '%s %s\n' "${arg#*=}" "$(head -1 "$RUNNER_TEMP/gitleaks.toml")" >> "$RUNNER_TEMP/scans"
      # A failure on one branch must fail the audit and still scan the tags.
      [[ $arg != *origin/topic ]]
      return
    fi
  done
  return 1
}
export -f docker
if "$audit" test > "$tmp/log"; then
  echo 'The audit should have reported the failed scan.' >&2
  exit 1
fi
grep -qx '::error::Secret scan failed for refs/remotes/origin/topic' "$tmp/log"
diff -u - "$tmp/scans" <<'EXPECTED'
refs/remotes/origin/main # current
refs/remotes/origin/main..refs/remotes/origin/topic # current
refs/tags/defaults [extend]
refs/tags/old # old
refs/tags/unrelated # current
EXPECTED
