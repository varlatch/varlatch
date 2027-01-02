// SPDX-License-Identifier: Apache-2.0
// Go's caches grow on every save unless scripts/trim-go-caches.sh runs just
// before it; one untrimmed job is enough to fill the repository's 10 GB.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const WORKFLOWS = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", ".github/workflows");

test("every job trims Go's caches just before it saves them", () => {
  let saves = 0;
  for (const file of readdirSync(WORKFLOWS).filter((f) => /\.ya?ml$/.test(f))) {
    const steps = readFileSync(join(WORKFLOWS, file), "utf8").split(/^ {6}- /m);
    steps.forEach((step, i) => {
      if (!step.includes("actions/cache/save@") || !/^ +key: go-/m.test(step)) return;
      saves++;
      assert.match(steps[i - 1], /^ +run: scripts\/trim-go-caches\.sh$/m, `${file}: ${step.match(/key: .*/)?.[0]}`);
    });
  }
  assert.ok(saves > 0, "no job saves Go's caches");
});
