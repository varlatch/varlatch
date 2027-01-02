#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Checks infra/coolify/varlatchd.compose.yml (the single-container Go 0.50+
 * Coolify Compose file):
 *
 *   - `docker compose config` renders with VARLATCH_VARLATCHD_DIGEST set,
 *     default and custom VARLATCH_IMAGE_REGISTRY, user 65532:65532, read-only
 *     root filesystem, unless-stopped restart policy, a 30 s stop grace period
 *     (as the systemd unit's TimeoutStopSec), no published host ports,
 *     no container healthcheck (the image defines its own), only the allowed
 *     one-shot launcher environment variables (VARLATCH_RELEASES_ADOPT and
 *     VARLATCH_RELEASES_PRERELEASE, empty by default), the three bind mounts
 *     `varlatch migrate` expects (/var/lib/varlatch, /keys,
 *     /etc/varlatch/varlatchd.conf), and the named runtime volume
 *     (varlatch-runtime -> /var/lib/varlatch-runtime);
 *   - custom VARLATCH_DATA_DIR, VARLATCH_KEYS_DIR and VARLATCH_CONFIG_FILE
 *     override the three host bind paths;
 *   - `docker compose config` fails when VARLATCH_VARLATCHD_DIGEST is unset or
 *     empty, naming the variable;
 *   - infra/coolify/README.md documents the file and every variable it uses.
 *
 *   node infra/coolify/check-varlatchd-compose.mjs   (part of `pnpm compose:check`)
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const FILE = "infra/coolify/varlatchd.compose.yml";
const DIGEST = `sha256:${"1".repeat(64)}`;
const REQUIRED_MSG = "set VARLATCH_VARLATCHD_DIGEST to the release's varlatchd digest (coolify-image-digests.env)";
const PINNED_IMAGE_RE = /^[a-z0-9._-]+(?::\d+)?(?:\/[a-z0-9._-]+)+\/varlatchd@sha256:[0-9a-f]{64}$/;
const problems = [];

const PASSTHROUGH_ENV = ["PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_CONFIG"];
const BASE_ENV = Object.fromEntries(PASSTHROUGH_ENV.filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]]));

function render(env) {
  return spawnSync("docker", ["compose", "-f", join(ROOT, FILE), "config", "--format", "json"], {
    cwd: ROOT,
    env,
    encoding: "utf8",
  });
}

// 1. Default and custom registry render with digest pinned and expected service contract.
for (const registry of [undefined, "registry.pins.test/fork"]) {
  const env = {
    ...BASE_ENV,
    VARLATCH_VARLATCHD_DIGEST: DIGEST,
    ...(registry ? { VARLATCH_IMAGE_REGISTRY: registry } : {}),
  };
  const r = render(env);
  if (r.status !== 0) {
    problems.push(`${FILE}: failed to render (${registry ?? "default registry"}): ${r.stderr.trim().split("\n").pop()}`);
    continue;
  }
  const cfg = JSON.parse(r.stdout);
  const serviceNames = Object.keys(cfg.services ?? {});
  if (JSON.stringify(serviceNames) !== JSON.stringify(["varlatchd"])) {
    problems.push(`${FILE}: services are [${serviceNames.join(", ")}], expected [varlatchd]`);
    continue;
  }
  const svc = cfg.services.varlatchd;
  const wantImage = `${registry ?? "ghcr.io/varlatch"}/varlatchd@${DIGEST}`;
  if (svc.image !== wantImage) problems.push(`${FILE}: image is ${svc.image}, expected ${wantImage}`);
  if (!PINNED_IMAGE_RE.test(svc.image ?? "")) problems.push(`${FILE}: rendered image ${svc.image} is not a valid digest-pinned reference`);
  if (svc.build) problems.push(`${FILE}: varlatchd must not build from source`);
  if (svc.user !== "65532:65532") problems.push(`${FILE}: user is ${svc.user}, expected 65532:65532`);
  if (svc.read_only !== true) problems.push(`${FILE}: read_only must be true`);
  if (svc.restart !== "unless-stopped") problems.push(`${FILE}: restart is ${svc.restart}, expected unless-stopped`);
  if (svc.stop_grace_period !== "30s") problems.push(`${FILE}: stop_grace_period is ${svc.stop_grace_period}, expected 30s (varlatchd's stop takes up to 20 s; Docker's default is 10 s)`);
  if ((svc.ports ?? []).length > 0) problems.push(`${FILE}: must not publish host ports by default`);
  if (svc.healthcheck) problems.push(`${FILE}: distroless image must omit container healthcheck`);
  const expectedEnv = ["VARLATCH_RELEASES_ACCEPT", "VARLATCH_RELEASES_ADOPT", "VARLATCH_RELEASES_PRERELEASE"];
  const envKeys = Object.keys(svc.environment ?? {}).sort();
  if (JSON.stringify(envKeys) !== JSON.stringify(expectedEnv)) {
    problems.push(`${FILE}: environment keys are [${envKeys.join(", ")}], expected [${expectedEnv.join(", ")}]`);
  } else {
    for (const k of expectedEnv) {
      if ((svc.environment[k] ?? "") !== "") {
        problems.push(`${FILE}: ${k} must default to empty, got ${JSON.stringify(svc.environment[k])}`);
      }
    }
  }

  const mounts = (svc.volumes ?? []).map((v) => ({ type: v.type, source: v.source, target: v.target, read_only: Boolean(v.read_only) }));
  const expectedMounts = [
    { type: "bind", source: "/srv/varlatch/data", target: "/var/lib/varlatch", read_only: false },
    { type: "volume", source: "varlatch-runtime", target: "/var/lib/varlatch-runtime", read_only: false },
    { type: "bind", source: "/srv/varlatch/keys", target: "/keys", read_only: true },
    { type: "bind", source: "/srv/varlatch/varlatchd.conf", target: "/etc/varlatch/varlatchd.conf", read_only: true },
  ];
  for (const want of expectedMounts) {
    const found = mounts.find((m) => m.target === want.target);
    if (!found) {
      problems.push(`${FILE}: missing mount for ${want.target}`);
    } else if (found.type !== want.type || found.source !== want.source || found.read_only !== want.read_only) {
      problems.push(`${FILE}: mount ${want.target} is ${found.type}:${found.source} (ro=${found.read_only}), expected ${want.type}:${want.source} (ro=${want.read_only})`);
    }
  }
  if (mounts.length !== expectedMounts.length) {
    problems.push(`${FILE}: has ${mounts.length} mounts, expected ${expectedMounts.length}`);
  }
  if (!Object.prototype.hasOwnProperty.call(cfg.volumes ?? {}, "varlatch-runtime")) {
    problems.push(`${FILE}: missing top-level named volume varlatch-runtime`);
  }
}

// 2. Host bind path overrides.
{
  const r = render({
    ...BASE_ENV,
    VARLATCH_VARLATCHD_DIGEST: DIGEST,
    VARLATCH_DATA_DIR: "/data/custom/data",
    VARLATCH_KEYS_DIR: "/data/custom/keys",
    VARLATCH_CONFIG_FILE: "/data/custom/varlatchd.conf",
  });
  if (r.status !== 0) {
    problems.push(`${FILE}: failed to render with custom host paths: ${r.stderr.trim().split("\n").pop()}`);
  } else {
    const mounts = JSON.parse(r.stdout).services.varlatchd.volumes ?? [];
    for (const [target, source] of [
      ["/var/lib/varlatch", "/data/custom/data"],
      ["/keys", "/data/custom/keys"],
      ["/etc/varlatch/varlatchd.conf", "/data/custom/varlatchd.conf"],
    ]) {
      const found = mounts.find((m) => m.target === target);
      if (found?.source !== source) problems.push(`${FILE}: custom override for ${target} rendered ${found?.source}, expected ${source}`);
    }
  }
}

// 3. Unset or empty digest must fail with the exact required message.
for (const [label, env] of [
  ["unset", { ...BASE_ENV }],
  ["empty", { ...BASE_ENV, VARLATCH_VARLATCHD_DIGEST: "" }],
]) {
  const r = render(env);
  if (r.status === 0) {
    problems.push(`${FILE}: rendered with VARLATCH_VARLATCHD_DIGEST ${label}`);
  } else if (!r.stderr.includes(REQUIRED_MSG)) {
    problems.push(`${FILE}: refused ${label} digest without expected message (${REQUIRED_MSG}): ${r.stderr.trim()}`);
  }
}

// 4. Malformed digests (Compose itself interpolates any non-empty string) must be caught by image-ref validation.
for (const bad of ["latest", "sha256:not-hex", `sha256:${"A".repeat(64)}`, `sha256:${"1".repeat(63)}`]) {
  const r = render({ ...BASE_ENV, VARLATCH_VARLATCHD_DIGEST: bad });
  if (r.status === 0) {
    const rendered = JSON.parse(r.stdout).services?.varlatchd?.image ?? "";
    if (PINNED_IMAGE_RE.test(rendered)) {
      problems.push(`${FILE}: malformed digest ${bad} unexpectedly passed image-ref validation (${rendered})`);
    }
  }
}

// 5. Documentation names the file and every variable it interpolates.
const readme = readFileSync(join(ROOT, "infra/coolify/README.md"), "utf8");
for (const token of [
  "varlatchd.compose.yml",
  "VARLATCH_VARLATCHD_DIGEST",
  "VARLATCH_IMAGE_REGISTRY",
  "VARLATCH_DATA_DIR",
  "VARLATCH_KEYS_DIR",
  "VARLATCH_CONFIG_FILE",
  "VARLATCH_RELEASES_ACCEPT",
  "VARLATCH_RELEASES_ADOPT",
  "VARLATCH_RELEASES_PRERELEASE",
  "varlatch-runtime",
]) {
  if (!readme.includes(token)) problems.push(`infra/coolify/README.md does not name ${token}`);
}

if (problems.length > 0) {
  for (const p of problems) console.error(p);
  process.exit(1);
}
console.log("Coolify Go Compose file: varlatchd.compose.yml renders with digest, refuses without it, and matches image target mounts.");
