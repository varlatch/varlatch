// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import type { PlatformConnection, SyncTarget } from "@varlatch/protocol";
import {
  outboundRefusal,
  refetchWhileRunning,
  connectionHealth,
  isCredentialError,
  mappingSummary,
  targetDestination,
  targetStatus,
} from "../src/features/sync/status";

const target = (over: Partial<SyncTarget>): SyncTarget => ({
  id: "snt_1",
  organizationId: "org_1",
  projectId: "prj_1",
  environmentId: "env_1",
  connectionId: "pcn_1",
  destination: { repo: "api", environment: "production" },
  mapping: { kind: "wildcard" },
  removeOrphans: false,
  redeploy: false,
  state: "active",
  disabledReason: null,
  failureCount: 0,
  needsSync: false,
  lastAttemptAt: "2026-10-02T09:00:00Z",
  lastResult: "ok",
  lastNotes: null,
  createdAt: "2026-10-01T09:00:00Z",
  version: 1,
  updatedAt: null,
  ...over,
});

const github: PlatformConnection = {
  id: "pcn_1",
  organizationId: "org_1",
  platform: "github-actions",
  baseIdentity: "acme-org",
  name: "GitHub",
  createdAt: "2026-09-01T00:00:00Z",
  version: 1,
  updatedAt: null,
};

describe("targetStatus", () => {
  it("is in sync after a clean push", () => {
    expect(targetStatus(target({})).label).toBe("In sync");
  });

  it("is in sync when a pass finds nothing to change", () => {
    // varlatchd records "converged", not "ok", when the destination already matches.
    expect(targetStatus(target({ lastResult: "converged" }))).toMatchObject({ tone: "ok", label: "In sync" });
  });

  it("warns, without failing, when the values landed but the redeploy did not", () => {
    expect(targetStatus(target({ lastResult: "ok; redeploy failed (Coolify deploy failed (403))" }))).toMatchObject({
      tone: "warn",
      label: "Redeploy failed",
      error: "Coolify deploy failed (403)",
    });
  });

  it("offers a credential replacement when the platform refuses it", () => {
    const s = targetStatus(target({ failureCount: 3, lastResult: "AdapterError: GitHub public key fetch failed (401)" }));
    expect(s).toMatchObject({ tone: "error", label: "Failing", detail: "3 attempts", fix: "replace-credential" });
    expect(s.error).toBe("GitHub public key fetch failed (401)");
  });

  it("offers a retry for other failures", () => {
    expect(targetStatus(target({ failureCount: 1, lastResult: "TypeError: fetch failed" })).fix).toBe("retry");
  });

  it("reports paused and stopped targets", () => {
    expect(targetStatus(target({ state: "paused" })).label).toBe("Paused");
    expect(targetStatus(target({ state: "disabled", disabledReason: "connection-revoked" }))).toMatchObject({
      label: "Stopped",
      fix: "reconnect",
    });
  });

  it("shows a run that can still send: Pushing, and Pausing after a pause (ADR-0050)", () => {
    const started = "2026-10-30T10:00:00.000Z";
    expect(targetStatus(target({ drained: false, runStartedAt: started }))).toMatchObject({ label: "Pushing", at: started });
    expect(targetStatus(target({ state: "paused", drained: false }))).toMatchObject({ label: "Pausing", detail: "a push is finishing" });
    expect(targetStatus(target({ state: "paused", drained: true }))).toMatchObject({ label: "Paused", fix: "resume" });
    // An older server says nothing about runs: paused reads as paused.
    expect(targetStatus(target({ state: "paused" }))).toMatchObject({ label: "Paused" });
  });

  it("keeps refreshing a list while one of its Targets can still send", () => {
    expect(refetchWhileRunning({ items: [target({ drained: true }), target({ drained: false })] })).toBe(2000);
    expect(refetchWhileRunning({ items: [target({ drained: true }), target({})] })).toBe(false);
    expect(refetchWhileRunning(undefined)).toBe(false);
  });

  it("asks for re-affirmation when a mapped item became a secret", () => {
    expect(targetStatus(target({ lastResult: "degraded: re-affirmation required for API_KEY" })).fix).toBe("reaffirm");
  });

  it("waits for the first push", () => {
    expect(targetStatus(target({ lastAttemptAt: null, lastResult: null, needsSync: true })).label).toBe("Waiting for first push");
  });
});

describe("destinations and mappings", () => {
  it("joins the GitHub owner and repository", () => {
    expect(targetDestination(target({}), github)).toEqual({ primary: "acme-org/api", qualifier: "environment production" });
  });

  it("names a Coolify application once its name is known, with the UUID beside it", () => {
    const app = target({ destination: { applicationUuid: "k4s8w0c0o4kw" } });
    expect(targetDestination(app)).toEqual({ primary: "k4s8w0c0o4kw", qualifier: "application" });
    expect(targetDestination({ ...app, destinationName: "shop-api" })).toEqual({ primary: "shop-api", qualifier: "application k4s8w0c0o4kw" });
  });

  it("uses the deployment host for Convex", () => {
    expect(
      targetDestination(target({ destination: {} }), { ...github, platform: "convex", baseIdentity: "https://happy-animal-123.convex.cloud" }),
    ).toEqual({ primary: "happy-animal-123.convex.cloud" });
  });

  it("summarizes mappings", () => {
    expect(mappingSummary(target({ mapping: { kind: "wildcard", exclude: ["CONVEX_*"] } }))).toMatchObject({
      label: "Everything except",
      excluded: ["CONVEX_*"],
    });
    expect(
      mappingSummary(target({ mapping: { kind: "explicit", items: [{ name: "A", secretAffirmed: false }, { name: "B", rename: "C", secretAffirmed: false }] } })),
    ).toEqual({ label: "2 picked values", renames: 1 });
  });
});

describe("connectionHealth", () => {
  it("is healthy when every live target is in sync", () => {
    expect(connectionHealth([target({}), target({ state: "paused", failureCount: 4, lastResult: "401" })]).label).toBe("Healthy");
  });

  it("is healthy when passes find nothing to change", () => {
    expect(connectionHealth([target({ lastResult: "converged" }), target({ lastResult: "converged" })])).toMatchObject({
      tone: "ok",
      label: "Healthy",
    });
  });

  it("counts failed targets only", () => {
    expect(connectionHealth([target({ lastResult: "converged" }), target({ failureCount: 1, lastResult: "TypeError: fetch failed" })]).label).toBe(
      "1 integration failing",
    );
  });

  it("warns about a failed redeploy", () => {
    expect(connectionHealth([target({ lastResult: "converged" }), target({ lastResult: "ok; redeploy failed (Coolify deploy failed (500))" })])).toMatchObject({
      tone: "warn",
      label: "1 redeploy failed",
    });
  });

  it("reports a rejected credential", () => {
    expect(connectionHealth([target({ failureCount: 2, lastResult: "401 Unauthorized" })])).toMatchObject({
      tone: "error",
      credentialRejected: true,
    });
  });

  it("is unused without targets", () => {
    expect(connectionHealth([]).label).toBe("Not used yet");
  });

  it("recognizes credential errors", () => {
    expect(isCredentialError("Bad credentials")).toBe(true);
    expect(isCredentialError("fetch failed")).toBe(false);
  });
});

describe("a destination this installation refuses (ADR-0057)", () => {
  it("says so on the Target, with the policy's wording, without counting a failure or offering a fix", () => {
    const s = targetStatus(target({ lastResult: "outbound_refused: private_address", needsSync: true }));
    expect(s).toMatchObject({ tone: "warn", label: "Address blocked", detail: "by this server's settings" });
    expect(s.error).toContain("This address is on a private network");
    expect(s.error).toContain("outbound_allow in varlatchd.conf");
    expect(s.error).not.toContain("VARLATCH_OUTBOUND_ALLOW");
    expect(s.fix).toBeUndefined();
    // Even after earlier failures: the refusal is what holds it now.
    expect(targetStatus(target({ failureCount: 2, lastResult: "outbound_refused: scheme" })).error).toContain("Plain http");
  });

  it("keeps a paused Target paused", () => {
    expect(targetStatus(target({ state: "paused", lastResult: "outbound_refused: private_address" })).label).toBe("Paused");
  });

  it("words every reason, and a refusal without one", () => {
    expect(outboundRefusal("outbound_refused: host_only_address")).toContain("loopback or link-local");
    expect(outboundRefusal("outbound_refused: port")).toContain("another port");
    expect(outboundRefusal("outbound_refused")).toContain("outbound policy refuses this destination");
    // Without a reason, no promise that it can be allowed.
    expect(outboundRefusal("outbound_refused")).toContain("may be able to allow");
    expect(outboundRefusal("outbound_refused")).toContain("some addresses can never be used");
    expect(outboundRefusal("ok")).toBeUndefined();
    expect(outboundRefusal(null)).toBeUndefined();
  });

  it("marks the Connection, with the wording", () => {
    const h = connectionHealth([target({ lastResult: "converged" }), target({ lastResult: "outbound_refused: private_address" })]);
    expect(h).toMatchObject({ tone: "warn", label: "Blocked by this server", credentialRejected: false });
    expect(h.refusal).toContain("This address is on a private network");
    // A paused Target keeps its label; its recorded refusal is shown next to it.
    const paused = connectionHealth([target({ state: "paused", lastResult: "outbound_refused: private_address" })]);
    expect(paused).toMatchObject({ label: "All paused" });
    expect(paused.refusal).toContain("private network");
    expect(paused.refusalInLabel).toBeFalsy();
  });

  it("shows the installation's current refusal of the Connection whatever its Targets do", () => {
    const unused = connectionHealth([], "host_only_address");
    expect(unused).toMatchObject({ tone: "muted", label: "Not used yet" });
    expect(unused.refusal).toContain("loopback or link-local");
    expect(connectionHealth([target({ state: "paused" })], "private_address")).toMatchObject({ label: "All paused" });
    expect(connectionHealth([target({ state: "paused" })], "private_address").refusal).toContain("private network");
    // A Target that has not run since the refusal began still shows it.
    expect(connectionHealth([target({ lastResult: "converged" })], "private_address")).toMatchObject({
      tone: "warn",
      label: "Blocked by this server",
      refusalInLabel: true,
    });
    // Before an older credential error.
    expect(connectionHealth([target({ failureCount: 2, lastResult: "401 Unauthorized" })], "private_address").label).toBe("Blocked by this server");
    expect(connectionHealth([target({ lastResult: "converged" })], null).label).toBe("Healthy");
  });

  it("keeps a paused Target's recorded refusal next to a healthy active Target's status", () => {
    const h = connectionHealth([target({ state: "paused", lastResult: "outbound_refused: private_address" }), target({ lastResult: "converged" })]);
    expect(h).toMatchObject({ tone: "ok", label: "Healthy" });
    expect(h.refusal).toContain("This address is on a private network");
    expect(h.refusalInLabel).toBeFalsy();
    // And next to a failing one.
    const failing = connectionHealth([
      target({ state: "paused", lastResult: "outbound_refused: scheme" }),
      target({ failureCount: 1, lastResult: "TypeError: fetch failed" }),
    ]);
    expect(failing.label).toBe("1 integration failing");
    expect(failing.refusal).toContain("Plain http");
  });
});
