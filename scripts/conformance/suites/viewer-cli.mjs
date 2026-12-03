#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import "../../redact-tokens.mjs"; // public CI logs: mask Varlatch tokens in output
/**
 * The viewer Organization role with the CLI under test (ADR-0068):
 * against the Go server (`needs: ["go-server"]`), checks that the CLI
 * under test works against an Organization that has a viewer. CI runs it
 * in the go-binary cells: the CLI built from source, the released
 * TypeScript CLIs 0.22.4 and 0.23.0, and (go.yml) the Go CLI. The
 * TypeScript CLIs 0.21.0 and 0.22.0 run only against the TypeScript
 * targets, so this suite does not cover them:
 *
 *   - `invite <name> --role viewer` prints a real one-time enrollment link
 *     (older CLIs forward `--role` to the server);
 *   - once the viewer is enrolled, `member list` and `member exposure`, in
 *     text and JSON, run as an authorized caller without failing and show
 *     `viewer`;
 *   - `member role` moves between roles including `viewer` with the Go CLI,
 *     and is refused locally (exit 64) by older TypeScript CLIs without
 *     changing the viewer's role.
 *
 *   viewer-cli.mjs <origin> <api token>   (run by scripts/conformance/run.mjs)
 */
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { cliCommand, reporter } from "../suite-kit.mjs";

const [origin, token] = process.argv.slice(2);
if (!origin || !token) {
  console.error("Usage: viewer-cli.mjs <origin> <api token>");
  process.exit(64);
}
const { check, error, finish } = reporter({ detailOnFailure: true });
const repo = mkdtempSync(join(tmpdir(), "viewer-cli-repo-"));
const config = mkdtempSync(join(tmpdir(), "viewer-cli-cfg-"));
const org = `e2e-viewer-${randomBytes(4).toString("hex")}`;
const project = "smoke";
const ENROLL = fileURLToPath(new URL("../../../services/varlatchd/scripts/e2e-enroll-invitee.mjs", import.meta.url));
const isGoCli = process.env.VARLATCH_CLI_NATIVE === "1";

function cli(args) {
  const env = { PATH: process.env.PATH ?? "", HOME: config, VARLATCH_CONFIG_DIR: config, VARLATCH_ASSISTED: "0" };
  const r = spawnSync(...cliCommand(args), { cwd: repo, env, encoding: "utf8", timeout: 90_000 });
  return { code: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "", out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

function json(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function enroll(url, name) {
  const dir = mkdtempSync(join(tmpdir(), "viewer-cli-enroll-"));
  try {
    const r = spawnSync(process.execPath, [ENROLL, url, name, join(dir, "credential")], { encoding: "utf8", timeout: 120_000 });
    if (r.status !== 0) throw new Error(`enrolling ${name}: ${(r.stderr || r.stdout).trim().slice(-500)}`);
    return readFileSync(join(dir, "credential"), "utf8").trim();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function api(method, path, body) {
  const res = await fetch(`${origin}/v1${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  if (res.status >= 300) throw new Error(`${method} ${path}: ${res.status} ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
}

try {
  const login = cli(["login", "--server", origin, "--token", token]);
  if (login.code !== 0) throw new Error(`login exited ${login.code}: ${login.out.trim().slice(-400)}`);

  await api("POST", "/organizations", { slug: org, name: "E2E viewer" });
  await api("POST", `/organizations/${org}/projects`, { slug: project, name: "Smoke", contractAuthority: "git" });
  await api("POST", `/organizations/${org}/projects/${project}/environments`, { name: "development", tier: "development" });
  const init = cli(["init", "--org", org, "--project", project, "--server", origin, "--no-agent-files"]);
  if (init.code !== 0) throw new Error(`init exited ${init.code}: ${init.out.trim().slice(-400)}`);

  // invite --role viewer: accepted by the Go server from both the Go CLI and older TypeScript CLIs.
  const invited = cli(["invite", "Viewer Person", "--role", "viewer"]);
  const tokenMatch = /\/enroll#(vlt_invite_[A-Za-z0-9_-]+)\n/.exec(invited.stdout);
  check(
    "viewer-cli.invite-viewer",
    "invite --role viewer prints a one-time enrollment link for a viewer",
    invited.code === 0 && tokenMatch !== null && invited.stdout.includes("(viewer):"),
    `exit ${invited.code}: ${invited.out.trim().slice(-400)}`,
  );
  if (!tokenMatch) throw new Error(`invite --role viewer produced no link: ${invited.out.trim().slice(-400)}`);

  // Enroll the viewer so the Organization holds a live viewer membership.
  enroll(`${origin}/enroll#${tokenMatch[1]}`, "Viewer Person");
  const identities = (await api("GET", `/organizations/${org}/identities`))?.items ?? [];
  const viewer = identities.find((i) => i.kind === "human" && i.name === "Viewer Person" && i.orgRole === "viewer");
  if (!viewer) throw new Error(`enrolled viewer not found in identities: ${JSON.stringify(identities)}`);

  // member list in text and JSON.
  const listText = cli(["member", "list"]);
  check(
    "viewer-cli.member-list-text",
    "member list (text) succeeds against an Organization with a viewer and shows viewer",
    listText.code === 0 && listText.stdout.includes(`${viewer.id}  Viewer Person  (viewer,`),
    `exit ${listText.code}: ${listText.out.trim().slice(-400)}`,
  );

  const listJson = cli(["member", "list", "--json"]);
  const listDoc = json(listJson.stdout);
  check(
    "viewer-cli.member-list-json",
    "member list --json succeeds against an Organization with a viewer and reports role viewer",
    listJson.code === 0 && Boolean(listDoc?.members?.some((m) => m.id === viewer.id && m.name === "Viewer Person" && m.role === "viewer" && m.removedAt === null)),
    `exit ${listJson.code}: ${listJson.out.trim().slice(-400)}`,
  );

  // member exposure in text and JSON (NDJSON).
  const expText = cli(["member", "exposure", viewer.id]);
  check(
    "viewer-cli.member-exposure-text",
    "member exposure (text) succeeds for a viewer and shows viewer",
    expText.code === 0 && expText.stdout.includes("Exposure report for Viewer Person (viewer)."),
    `exit ${expText.code}: ${expText.out.trim().slice(-400)}`,
  );

  const expJson = cli(["member", "exposure", viewer.id, "--json"]);
  const expRecords = expJson.stdout.trim() ? expJson.stdout.trim().split("\n").map(json) : [];
  check(
    "viewer-cli.member-exposure-json",
    "member exposure --json succeeds for a viewer as NDJSON with role viewer",
    expJson.code === 0 &&
      expRecords.length >= 2 &&
      expRecords.every((r) => r !== null) &&
      expRecords[0].kind === "member" &&
      expRecords[0].identityId === viewer.id &&
      expRecords[0].role === "viewer" &&
      expRecords.at(-1).kind === "indirect",
    `exit ${expJson.code}: ${expJson.out.trim().slice(-400)}`,
  );

  // member role: Go CLI changes to and from viewer; older TypeScript CLIs refuse viewer locally (exit 64).
  if (isGoCli) {
    const promote = cli(["member", "role", viewer.id, "member"]);
    const afterPromote = json(cli(["member", "list", "--json"]).stdout);
    const demote = cli(["member", "role", viewer.id, "viewer"]);
    const afterDemote = json(cli(["member", "list", "--json"]).stdout);
    const noop = cli(["member", "role", viewer.id, "viewer"]);
    const ok =
      promote.code === 0 &&
      promote.stdout.includes(`Viewer Person is now a member of ${org}. Previous role: viewer.`) &&
      !promote.stdout.includes("Grants given to them") &&
      Boolean(afterPromote?.members?.some((m) => m.id === viewer.id && m.role === "member")) &&
      demote.code === 0 &&
      demote.stdout.includes(`Viewer Person is now a viewer of ${org}. Previous role: member.`) &&
      demote.stdout.includes("Grants given to them directly or through groups stay") &&
      Boolean(afterDemote?.members?.some((m) => m.id === viewer.id && m.role === "viewer")) &&
      noop.code === 0 &&
      noop.stdout.includes(`Viewer Person is already a viewer of ${org}. Nothing was changed.`);
    check(
      "viewer-cli.member-role",
      "member role moves between viewer and member with the Go CLI, or is refused locally by older CLIs",
      ok,
      JSON.stringify({
        promote: { code: promote.code, out: promote.out.trim() },
        demote: { code: demote.code, out: demote.out.trim() },
        noop: { code: noop.code, out: noop.out.trim() },
      }).slice(0, 500),
    );
  } else {
    const refused = cli(["member", "role", viewer.id, "viewer"]);
    const after = json(cli(["member", "list", "--json"]).stdout);
    check(
      "viewer-cli.member-role",
      "member role moves between viewer and member with the Go CLI, or is refused locally by older CLIs",
      refused.code === 64 && Boolean(after?.members?.some((m) => m.id === viewer.id && m.role === "viewer")),
      `exit ${refused.code}: ${refused.out.trim().slice(-400)}`,
    );
  }

  // Remove the viewer so the Organization also holds a removed former viewer
  // with authorityAtRemoval (role: "viewer", config.metadata.read provenance).
  await api("DELETE", `/organizations/${org}/members/${viewer.id}`);

  const expRemovedText = cli(["member", "exposure", viewer.id]);
  check(
    "viewer-cli.member-exposure-removed-text",
    "member exposure (text) succeeds for a removed former viewer and shows authority at removal",
    expRemovedText.code === 0 &&
      expRemovedText.stdout.includes("Exposure report for Viewer Person (former member, removed ") &&
      expRemovedText.stdout.includes("Could reach when removed") &&
      expRemovedText.stdout.includes("smoke / development: config.metadata.read"),
    `exit ${expRemovedText.code}: ${expRemovedText.out.trim().slice(-400)}`,
  );

  const expRemovedJson = cli(["member", "exposure", viewer.id, "--json"]);
  const expRemovedRecords = expRemovedJson.stdout.trim() ? expRemovedJson.stdout.trim().split("\n").map(json) : [];
  const authRecords = expRemovedRecords.filter((r) => r && r.kind === "authority");
  const hasViewerProvenance = authRecords.some(
    (a) =>
      Array.isArray(a.actions) &&
      a.actions.some(
        (act) =>
          act.action === "config.metadata.read" &&
          Array.isArray(act.sources) &&
          act.sources.some((s) => s.source === "role:viewer" && s.role === "viewer"),
      ),
  );
  check(
    "viewer-cli.member-exposure-removed-json",
    "member exposure --json succeeds for a removed former viewer as NDJSON with viewer role provenance",
    expRemovedJson.code === 0 &&
      expRemovedRecords.length >= 3 &&
      expRemovedRecords.every((r) => r !== null) &&
      expRemovedRecords[0].kind === "member" &&
      expRemovedRecords[0].identityId === viewer.id &&
      expRemovedRecords[0].role === null &&
      typeof expRemovedRecords[0].removedAt === "string" &&
      hasViewerProvenance &&
      expRemovedRecords.at(-1).kind === "indirect",
    `exit ${expRemovedJson.code}: ${expRemovedJson.out.trim().slice(-400)}`,
  );
} catch (err) {
  error(err instanceof Error ? err.message : String(err));
} finally {
  rmSync(repo, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
}
finish("viewer-cli check(s)");
