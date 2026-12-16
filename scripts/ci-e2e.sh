#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the signed TypeScript release with its matching CLI in a disposable
# Compose project. Extra arguments go to the conformance runner, for example
# --report report.json, --suite values or --shard 2/3.
set -euo pipefail
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
exec node "$REPO_ROOT/scripts/conformance/run.mjs" --target ts-release:0.22.0 --cli 0.22.0 "$@"
