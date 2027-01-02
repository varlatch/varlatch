#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run after fetching all branches and tags. A patch is covered only if it
# has already been scanned with exactly the same config.
set -euo pipefail

image=${1:?expected the pinned Gitleaks image}
main=refs/remotes/origin/main
cfg="$RUNNER_TEMP/gitleaks.toml"
failed=()

config_blob() {
  git ls-tree --format='%(objectname)' "$1" -- .gitleaks.toml
}

scan() {
  local ref=$1 blob=$2 range=$3
  # Always pass a config. Otherwise a ref without one would inherit the
  # checked-out tree's allowlist instead of the Gitleaks defaults.
  if [[ -n "$blob" ]]; then
    git cat-file blob "$blob" > "$cfg"
  else
    printf '[extend]\nuseDefault = true\n' > "$cfg"
  fi
  echo "::group::$range"
  if ! docker run --rm -v "$PWD:/repo:ro" -v "$cfg:/cfg/gitleaks.toml:ro" \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    "$image" git /repo --config /cfg/gitleaks.toml --log-opts="$range" --redact=100 --no-banner; then
    failed+=("$ref")
  fi
  echo "::endgroup::"
}

main_blob=$(config_blob "$main")
scan "$main" "$main_blob" "$main"
refs=$(git for-each-ref --format='%(refname)' refs/remotes/origin refs/tags)
while IFS= read -r ref; do
  [[ "$ref" != "$main" && "$ref" != refs/remotes/origin/HEAD ]] || continue
  if ! blob=$(config_blob "$ref"); then
    failed+=("$ref")
    continue
  fi
  range=$ref
  if [[ -n "$blob" && "$blob" == "$main_blob" ]]; then
    if git merge-base --is-ancestor "$ref" "$main"; then
      continue
    fi
    if git merge-base "$main" "$ref" >/dev/null; then
      range="$main..$ref"
    fi
  fi
  scan "$ref" "$blob" "$range"
done <<< "$refs"

if (( ${#failed[@]} )); then
  printf '::error::Secret scan failed for %s\n' "${failed[@]}"
  exit 1
fi
