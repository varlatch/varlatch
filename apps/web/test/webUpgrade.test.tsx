// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { InstallationRelease, UpgradeRequestState } from "@varlatch/protocol";

/**
 * The one-click upgrade on a systemd host (ADR-0065 phase 2): the button
 * only when every pre-flight line passes, the helper's among them; the
 * confirmation with the downtime; the request (whose passkey step-up the
 * session's dialog handles); the progress, the cancel, "too late", and each
 * failure in words. And every dashboard's restart notice.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, (...args: never[]) => unknown>,
  capable: true,
  /** What /v1/meta answers, and how often it was asked and the page reloaded. */
  meta: "0.51.0",
  metaAsked: 0,
  reloads: 0,
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const g = globalThis;
  vi.stubGlobal("window", {
    setInterval: g.setInterval.bind(g),
    clearInterval: g.clearInterval.bind(g),
    setTimeout: g.setTimeout.bind(g),
    clearTimeout: g.clearTimeout.bind(g),
    location: { reload: () => void fake.reloads++ },
  });
  vi.stubGlobal("fetch", async (url: string) => {
    if (url !== "/v1/meta") throw new Error(`unexpected fetch ${url}`);
    fake.metaAsked++;
    return { ok: true, json: async () => ({ serverVersion: fake.meta }) };
  });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/features/projects/hooks", () => ({ useCapability: () => fake.capable }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, children, footer, title }: { open: boolean; children: React.ReactNode; footer?: React.ReactNode; title: React.ReactNode }) =>
    open ? (
      <div data-testid="dialog">
        <p>{title}</p>
        {children}
        {footer}
      </div>
    ) : null,
}));

import { VarlatchApiError } from "@varlatch/sdk";
import { ReleaseReport } from "../src/features/installation/ReleaseTab";
import { WebUpgrade } from "../src/features/installation/WebUpgrade";
import {
  IDLE_POLL_MS,
  POLL_MS,
  failedStep,
  newPlanId,
  newRequestId,
  offeredAfter,
  oneClickVersion,
  opened,
  outcomeText,
  pollEvery,
} from "../src/features/installation/webUpgradeStatus";
import { SignalStream, type EventSourceLike } from "../src/lib/sse";
import { SseContext } from "../src/lib/sseProvider";
import { RestartNotice } from "../src/components/RestartNotice";

const NOW = Date.now();
const ago = (ms: number) => new Date(NOW - ms).toISOString();
type Line = NonNullable<InstallationRelease["preflight"]>[number];
const pass = (id: Line["id"]): Line => ({ id, status: "pass", title: `${id} title`, detail: `${id} passes.`, remedy: null });
const IDS = ["release-check", "backup", "custody", "disk", "in-the-way", "rollback-safe", "helper"] as const;

const ready = (over: { deployment?: "systemd" | "image"; lines?: Line[]; previous?: string } = {}): InstallationRelease => ({
  running: "0.51.0",
  newer: true,
  latest: { version: "0.52.0", publishedAt: ago(86_400_000), url: "https://github.com/varlatch/varlatch/releases/tag/v0.52.0", repo: "varlatch/varlatch", releaseSet: true, checkedAt: ago(3600_000) },
  lastAttempt: { checkedAt: ago(3600_000), repo: "varlatch/varlatch", failed: null },
  unreadable: false,
  deployment: over.deployment ?? "systemd",
  schemaVersion: 7,
  target: {
    version: "0.52.0",
    checkedAt: ago(3600_000),
    failed: null,
    verified: { schemaVersion: 8, compatibleFrom: 7, rollbackSafe: true, previous: { version: over.previous ?? "0.51.0", schemaVersion: 7 }, endsRollbackWindow: false, image: "img" },
  },
  rollbackSafe: (over.previous ?? "0.51.0") === "0.51.0",
  preflight: over.lines ?? IDS.map(pass),
});

const state = (over: Partial<UpgradeRequestState> = {}): UpgradeRequestState => ({
  request: { id: "upr_" + "a".repeat(26), from: "0.51.0", version: "0.52.0", requestedBy: "idn_a", requestedAt: ago(10_000), expiresAt: ago(-590_000) },
  state: "waiting",
  reason: null,
  journalId: null,
  updatedAt: null,
  noAnswer: false,
  unreadable: [],
  ...over,
});
const none: UpgradeRequestState = { request: null, state: "none", reason: null, journalId: null, updatedAt: null, noAnswer: false, unreadable: [] };

describe("the result of an upgrade the launcher made", () => {
  const snapshot = { snapshotArchiveId: "arc_1", snapshotSha256: "ab12", snapshotPath: "snapshots/op_1/snapshot.vltbak" };
  const said = (over: Partial<UpgradeRequestState>) => outcomeText(state({ state: "done", ...over }), false, true)?.text;
  it("says where the snapshot is, in whole sentences", () => {
    expect(said(snapshot)).toMatch(/ Snapshot archive: arc_1 — SHA-256 ab12 \(path snapshots\/op_1\/snapshot\.vltbak\)\.$/);
    expect(said({ snapshotArchiveId: "arc_1" })).toMatch(/ Snapshot archive: arc_1\.$/);
    expect(said({ snapshotPath: snapshot.snapshotPath })).toMatch(/ Snapshot path: snapshots\/op_1\/snapshot\.vltbak\.$/);
  });
});

describe("one click is offered", () => {
  it("only on a systemd host with every line passing, the helper's among them, for one release's step", () => {
    expect(oneClickVersion(ready())).toBe("0.52.0");
    expect(oneClickVersion(ready({ deployment: "image" }))).toBeNull();
    expect(oneClickVersion(ready({ lines: IDS.filter((i) => i !== "helper").map(pass) }))).toBeNull();
    expect(oneClickVersion(ready({ lines: IDS.map((i) => (i === "helper" ? { ...pass(i), status: "fail" as const } : pass(i))) }))).toBeNull();
    expect(oneClickVersion(ready({ lines: IDS.map((i) => (i === "backup" ? { ...pass(i), status: "unknown" as const } : pass(i))) }))).toBeNull();
    expect(oneClickVersion(ready({ previous: "0.51.1" }))).toBeNull();
    expect(oneClickVersion({ ...ready(), newer: false })).toBeNull();
  });

  it("for the next release when the newest skips some", () => {
    const step = (version: string, rollbackSafe = true) => ({ version, rollbackSafe, image: "img" });
    const behind = (r: InstallationRelease, safe = true): InstallationRelease => ({ ...r, path: [step("0.51.1", safe), step("0.52.0")] });
    expect(oneClickVersion(behind(ready({ previous: "0.51.1" })))).toBe("0.51.1");
    expect(oneClickVersion(behind(ready({ previous: "0.51.1" }), false))).toBeNull();
    // In a container an irreversible next one is offered once that one is accepted.
    const launcher = { mode: "managed" as const, version: "0.51.0", signed: true, current: "0.51.0", previous: null, floor: null, undone: [] as string[], trust: null, warnings: [] };
    const lines = IDS.filter((i) => i !== "helper").map(pass).concat(pass("launcher"));
    const container: InstallationRelease = { ...ready({ deployment: "image", previous: "0.51.1", lines }), launcherMode: "managed", launcher };
    expect(oneClickVersion(behind(container))).toBe("0.51.1");
    expect(oneClickVersion(behind(container, false))).toBeNull();
    const accepting = (version: string) => ({ ...behind(container, false), launcher: { ...launcher, accept: { version, valid: true, used: false } } });
    expect(oneClickVersion(accepting("0.51.1"))).toBe("0.51.1");
    expect(oneClickVersion(accepting("0.52.0"))).toBeNull();
  });

  it("not for a version the host undid, nor the one a request just upgraded to", () => {
    expect(offeredAfter("0.52.0", undefined)).toBe("0.52.0");
    expect(offeredAfter("0.52.0", none)).toBe("0.52.0");
    expect(offeredAfter("0.52.0", state({ state: "undone", reason: "health" }))).toBeNull();
    expect(offeredAfter("0.52.0", state({ state: "refused", reason: "undone" }))).toBeNull();
    expect(offeredAfter("0.52.0", state({ state: "done" }))).toBeNull();
    // Undone before the stop (its backup failed): asked for again once put right.
    expect(offeredAfter("0.52.0", state({ state: "failed", reason: "backup" }))).toBe("0.52.0");
    // A newer release than the one undone is offered as usual.
    expect(offeredAfter("0.52.1", state({ state: "undone", reason: "health" }))).toBe("0.52.1");
    expect(offeredAfter(null, none)).toBeNull();
    // A managed container's launcher says which are undone: one cleared is offered again.
    for (const st of [state({ state: "undone", reason: "health" }), state({ state: "refused", reason: "undone" })]) {
      expect(offeredAfter("0.52.0", st, ["0.52.0"])).toBeNull();
      expect(offeredAfter("0.52.0", st, [])).toBe("0.52.0");
    }
    expect(offeredAfter("0.52.0", state({ state: "done" }), [])).toBeNull();
  });

  it("asks often while the host works, slowly while a click is offered, else not", () => {
    expect(pollEvery(state({ state: "verifying" }), null)).toBe(POLL_MS);
    expect(pollEvery(none, "0.52.0")).toBe(IDLE_POLL_MS);
    expect(pollEvery(undefined, "0.52.0")).toBe(IDLE_POLL_MS);
    expect(pollEvery(state({ state: "refused", reason: "pending" }), "0.52.0")).toBe(IDLE_POLL_MS);
    expect(pollEvery(none, null)).toBe(false);
  });

  it("makes request ids the server takes", () => {
    const id = newRequestId();
    expect(id).toMatch(/^upr_[a-z2-7]{26}$/);
    expect(newRequestId()).not.toBe(id);
  });
});

describe("what the host did, in words", () => {
  it("says each outcome, and where it stopped", () => {
    expect(outcomeText(state({ state: "done" }))?.text).toContain("Upgraded to 0.52.0");
    expect(outcomeText(state({ state: "refused", reason: "undone" }))?.text).toContain("already undid an upgrade to this version");
    expect(outcomeText(state({ state: "refused", reason: "no-backup-destination" }))?.text).toContain("no backup destination is configured");
    expect(outcomeText(state({ state: "failed", reason: "backup" }))?.text).toContain("Varlatch never stopped");
    expect(outcomeText(state({ state: "failed", reason: "verification" }))?.text).toContain("did not verify");
    expect(outcomeText(state({ state: "undone", reason: "health" }))?.text).toContain("0.51.0 serves, on its database as it was");
    expect(outcomeText(state({ state: "interrupted" }))?.text).toContain("finishes or undoes it at its next start, or with sudo varlatch upgrade");
    expect(outcomeText(state({ state: "taken" }), true)?.text).toContain("Too late to cancel: the host has taken this request");
    expect(outcomeText(state({ state: "verifying" }))).toBeNull();
    expect(failedStep(state({ state: "failed", reason: "backup" }))).toBe(2);
    expect(failedStep(state({ state: "undone", reason: "health" }))).toBe(4);
    expect(failedStep(state({ state: "done" }))).toBe(-1);
    expect(opened("0.51.0", "0.52.0")).toBe(true);
    expect(opened("0.51.0", "0.51.0")).toBe(false);
  });
});

let root: ReactTestRenderer | undefined;
afterEach(async () => {
  await act(async () => root?.unmount());
  root = undefined;
  fake.api = {};
  fake.capable = true;
  fake.meta = "0.51.0";
  fake.metaAsked = 0;
  fake.reloads = 0;
});
const all = (id: string) => root!.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const one = (id: string) => {
  const found = all(id);
  if (found.length !== 1) throw new Error(`${found.length} elements with data-testid ${id}`);
  return text(found[0]!);
};
const click = async (id: string) => act(async () => all(id)[0]!.props.onClick());
const flush = () => act(async () => new Promise((r) => setTimeout(r, 0)));

async function showTab(r: InstallationRelease) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ReleaseReport release={r} now={NOW} oneClick={<WebUpgrade release={r} />} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await flush();
}

describe("the Release tab's one click", () => {
  it("asks, with the downtime, then files the request and follows it", async () => {
    const requests: unknown[][] = [];
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgrade: async (...args: never[]) => (requests.push(args), state()),
      cancelUpgradeRequest: async () => ({ ...state({ state: "cancelled" }), cancelled: true }),
    };
    await showTab(ready());
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
    expect(all("release-upgrade-command")).toHaveLength(1); // the commands stay
    await click("web-upgrade-button");
    expect(one("web-upgrade-downtime")).toContain("unavailable for about a minute");
    expect(one("web-upgrade-confirm-steps")).toContain("delivers it to your backup destination and checks the delivered copy");
    await click("web-upgrade-confirm-button");
    await flush();
    expect(requests).toHaveLength(1);
    expect(requests[0]![0]).toBe("0.52.0");
    expect(String(requests[0]![1])).toMatch(/^upr_[a-z2-7]{26}$/);
    expect(all("web-upgrade-progress")[0]!.props["data-state"]).toBe("waiting");
    await click("web-upgrade-cancel");
    await flush();
    expect(one("web-upgrade-outcome")).toContain("Cancelled before the host took it");
  });

  it("says too late when the host had taken it", async () => {
    fake.api = {
      getUpgradeRequest: async () => state(),
      cancelUpgradeRequest: async () => ({ ...state({ state: "taken" }), cancelled: false }),
    };
    await showTab(ready());
    await click("web-upgrade-cancel");
    await flush();
    expect(one("web-upgrade-outcome")).toContain("Too late to cancel");
    expect(all("web-upgrade-cancel")).toHaveLength(0);
  });

  it("shows the host's steps, and when it does not answer", async () => {
    fake.api = { getUpgradeRequest: async () => state({ state: "backing-up", journalId: "0123456789abcdef", updatedAt: ago(5000) }) };
    await showTab(ready());
    expect(all("web-upgrade-step-0")[0]!.props["data-done"]).toBe(true);
    expect(all("web-upgrade-step-1")[0]!.props["data-done"]).toBe(true);
    expect(all("web-upgrade-step-2")[0]!.props["data-done"]).toBe(false);
    expect(all("web-upgrade-cancel")).toHaveLength(0);
    await act(async () => root?.unmount());
    fake.api = { getUpgradeRequest: async () => state({ noAnswer: true }) };
    await showTab(ready());
    expect(one("web-upgrade-no-answer")).toContain("sudo systemctl status varlatch-upgrade.path varlatch-upgrade.service");
  });

  it("shows a failure with what it changed", async () => {
    fake.api = { getUpgradeRequest: async () => state({ state: "undone", reason: "health", updatedAt: ago(60_000) }) };
    await showTab(ready());
    expect(one("web-upgrade-outcome")).toContain("0.51.0 serves");
    expect(all("web-upgrade-outcome")[0]!.props.role).toBe("alert");
    expect(all("web-upgrade-steps")[0]!.props["aria-live"]).toBe("polite");
    expect(all("web-upgrade-step-4")[0]!.props["data-done"]).toBe(false);
  });

  it("does not offer a version the host undid again, there or after the request is no longer shown", async () => {
    for (const undone of [state({ state: "undone", reason: "health", updatedAt: ago(60_000) }), state({ state: "refused", reason: "undone", updatedAt: ago(60_000) })]) {
      fake.api = { getUpgradeRequest: async () => undone };
      await showTab(ready());
      expect(all("web-upgrade-progress")).toHaveLength(1);
      expect(all("web-upgrade-button")).toHaveLength(0);
      await act(async () => root?.unmount());
      fake.api = { getUpgradeRequest: async () => ({ ...undone, updatedAt: ago(2 * 3600_000) }) };
      await showTab(ready());
      expect(all("web-upgrade-progress")).toHaveLength(0);
      expect(all("web-upgrade-button")).toHaveLength(0);
      await act(async () => root?.unmount());
    }
    // A backup that failed (before the stop) may be asked for again.
    fake.api = { getUpgradeRequest: async () => state({ state: "failed", reason: "backup", updatedAt: ago(60_000) }) };
    await showTab(ready());
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0 again");
    expect(all("web-upgrade-outcome")[0]!.props.role).toBe("alert");
  });

  it("says when the request's record cannot be read, and offers nothing until it ends", async () => {
    fake.api = { getUpgradeRequest: async () => ({ ...none, state: "waiting" as const, unreadable: ["last.json" as const] }) };
    await showTab(ready());
    expect(one("web-upgrade-unreadable")).toContain("The host has a request waiting");
    expect(all("web-upgrade-button")).toHaveLength(0);
    await act(async () => root?.unmount());
    fake.api = { getUpgradeRequest: async () => ({ ...none, unreadable: ["last.json" as const] }) };
    await showTab(ready());
    expect(all("web-upgrade-unreadable")).toHaveLength(0);
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
  });

  it("says what a step-up that was not given changed: nothing", async () => {
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgrade: async () => {
        throw new VarlatchApiError(403, { code: "STEP_UP_REQUIRED", message: "approve it", requestId: "req_1" } as never);
      },
    };
    await showTab(ready());
    await click("web-upgrade-button");
    await click("web-upgrade-confirm-button");
    await flush();
    expect(one("web-upgrade-error")).toBe("Nothing changed: this needs your approval with a trusted passkey, and it was not given.");
    expect(all("web-upgrade-progress")).toHaveLength(0);
  });
});

describe("the reload once the new release opens", () => {
  it("reloads once /v1/meta answers another release, from the stop on", async () => {
    fake.api = { getUpgradeRequest: async () => state({ state: "restarting", updatedAt: ago(5000) }) };
    fake.meta = "0.51.0";
    await showTab(ready());
    expect(fake.metaAsked).toBeGreaterThan(0);
    expect(fake.reloads).toBe(0);
    await act(async () => root?.unmount());
    fake.meta = "0.52.0";
    await showTab(ready());
    expect(fake.reloads).toBe(1);
  });

  it("reloads when the request says done before /v1/meta was asked, without offering it again meanwhile", async () => {
    fake.api = { getUpgradeRequest: async () => state({ state: "done", journalId: "0123456789abcdef", updatedAt: ago(1000) }) };
    fake.meta = "0.52.0";
    await showTab(ready());
    expect(fake.reloads).toBe(1);
    expect(one("web-upgrade-outcome")).toContain("Upgraded to 0.52.0");
    expect(all("web-upgrade-button")).toHaveLength(0);
  });

  it("does not reload again once the page is the new release's, nor for an undo", async () => {
    fake.api = { getUpgradeRequest: async () => state({ state: "done", updatedAt: ago(1000) }) };
    fake.meta = "0.52.0";
    await showTab({ ...ready(), running: "0.52.0", newer: false });
    expect(fake.metaAsked).toBe(0);
    expect(fake.reloads).toBe(0);
    await act(async () => root?.unmount());
    fake.api = { getUpgradeRequest: async () => state({ state: "undone", reason: "health", updatedAt: ago(1000) }) };
    fake.meta = "0.51.0";
    await showTab(ready());
    expect(fake.reloads).toBe(0);
  });

  it("shows no button when a line fails, or without the capability, and the commands stay", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(ready({ lines: IDS.map((i) => (i === "helper" ? { ...pass(i), status: "fail" as const, remedy: "Install it" } : pass(i))) }));
    expect(all("web-upgrade-button")).toHaveLength(0);
    expect(one("preflight-helper-remedy")).toContain("Upgrading from the web app");
    expect(one("release-upgrade-command")).toBe("sudo varlatch upgrade 0.52.0");
    await act(async () => root?.unmount());
    fake.capable = false;
    await showTab(ready());
    expect(all("web-upgrade-button")).toHaveLength(0);
  });
});

class FakeSource implements EventSourceLike {
  onerror: ((event: Event) => void) | null = null;
  private listeners = new Map<string, ((e: MessageEvent) => void)[]>();
  addEventListener(type: string, listener: (e: MessageEvent) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  close() {}
  emit(type: string, data: unknown) {
    for (const l of this.listeners.get(type) ?? []) l({ data: JSON.stringify(data) } as MessageEvent);
  }
}

describe("every dashboard's restart notice", () => {
  it("shows while the host restarts Varlatch, and goes with the next stream", async () => {
    const sources: FakeSource[] = [];
    const stream = new SignalStream({
      open: () => {
        const s = new FakeSource();
        sources.push(s);
        return s;
      },
      setTimer: () => 0,
      clearTimer: () => {},
    });
    stream.start();
    await act(async () => {
      root = create(
        <SseContext.Provider value={stream}>
          <RestartNotice />
        </SseContext.Provider>,
      );
    });
    expect(all("restart-notice")).toHaveLength(0);
    await act(async () => sources[0]!.emit("ready", { identityId: "idn_a" }));
    await act(async () => sources[0]!.emit("installation", { notice: "upgrade-restarting", version: "0.52.0" }));
    expect(one("restart-notice")).toContain("Varlatch is restarting for an upgrade to 0.52.0.");
    await act(async () => sources[0]!.emit("installation", { notice: null }));
    expect(all("restart-notice")).toHaveLength(0);
    await act(async () => sources[0]!.emit("installation", { notice: "upgrade-restarting", version: "0.52.0" }));
    // The server back: the stream's ready, and no notice stands.
    await act(async () => sources[0]!.emit("ready", { identityId: "idn_a" }));
    expect(all("restart-notice")).toHaveLength(0);
    stream.stop();
  });
});

/**
 * A hosted-only installation (ADR-0040): the dialog takes a read credential
 * for this one upgrade, sent once with the approved request (the SDK asks for
 * it only then), never kept: the field is cleared once it is sent, when the
 * request fails, and when the dialog closes; it is never browser-filled, and
 * the mutation carries no variables.
 */
describe("the read credential of a hosted-only installation", () => {
  const hostedOnly = (): InstallationRelease => ({ ...ready(), readCredential: true });
  const field = () => all("web-upgrade-read-credential-value")[0]!;
  const paste = async (v: string) => act(async () => field().props.onChange({ target: { value: v } }));
  const TOKEN = ["vlbt", "x".repeat(40)].join("_");

  it("is asked for only there, recommends a Download Token, and is never autofilled", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(ready());
    await click("web-upgrade-button");
    expect(all("web-upgrade-read-credential")).toHaveLength(0);
    await act(async () => root?.unmount());
    await showTab(hostedOnly());
    await click("web-upgrade-button");
    expect(one("web-upgrade-read-credential-why")).toContain("A Download Token is recommended");
    expect(field().props.autoComplete).toBe("new-password");
    expect(field().props.spellCheck).toBe(false);
    // Nothing to send without it.
    expect(all("web-upgrade-confirm-button")[0]!.props.disabled).toBe(true);
  });

  it("is read once, when the approved request is sent, then cleared", async () => {
    const sent: unknown[][] = [];
    let read: (() => { kind: string; value: string }) | undefined;
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgrade: async () => {
        throw new Error("requestUpgrade must not be used on a hosted-only installation");
      },
      requestUpgradeWithReadCredential: async (...args: never[]) => {
        sent.push(args.slice(0, 2));
        read = args[2] as unknown as typeof read;
        // The SDK reads it after the step-up, for the approved request.
        expect(field().props.value).toBe(TOKEN);
        const c = read!();
        expect(c).toEqual({ kind: "token", value: TOKEN });
        return state();
      },
    };
    await showTab(hostedOnly());
    await click("web-upgrade-button");
    await paste(TOKEN);
    expect(all("web-upgrade-confirm-button")[0]!.props.disabled).toBe(false);
    await click("web-upgrade-confirm-button");
    await flush();
    expect(sent).toHaveLength(1);
    expect(sent[0]![0]).toBe("0.52.0");
    expect(JSON.stringify(sent)).not.toContain(TOKEN);
    expect(all("web-upgrade-progress")[0]!.props["data-state"]).toBe("waiting");
  });

  it("sends the Archive Read Key's content as a key, and clears it when the request fails", async () => {
    const KEY = JSON.stringify({ kind: "varlatch-archive-read-key", version: 1, accessKeyId: "marker" });
    let got: { kind: string; value: string } | undefined;
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgradeWithReadCredential: async (...args: never[]) => {
        got = (args[2] as unknown as () => { kind: string; value: string })();
        throw new VarlatchApiError(409, { code: "STATE_CHANGED", message: "this key is for another installation or another archive store", requestId: "req_1" } as never);
      },
    };
    await showTab(hostedOnly());
    await click("web-upgrade-button");
    await click("web-upgrade-read-credential-key");
    await paste(KEY);
    await click("web-upgrade-confirm-button");
    await flush();
    expect(got).toEqual({ kind: "key", value: KEY });
    expect(one("web-upgrade-error")).toContain("another installation or another archive store");
    expect(one("web-upgrade-error")).not.toContain("marker");
    expect(field().props.value).toBe("");
  });

  it("is masked: the token as a password, the key hidden until shown", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(hostedOnly());
    await click("web-upgrade-button");
    expect(field().type).toBe("input");
    expect(field().props.type).toBe("password");
    expect(all("web-upgrade-read-credential-reveal")).toHaveLength(0);
    // The key: a password field until "Show", never text a browser renders as
    // it is.
    await click("web-upgrade-read-credential-key");
    const KEY = '{"kind": "varlatch-archive-read-key", "version": 1}';
    await paste(KEY);
    expect(field().type).toBe("input");
    expect(field().props.type).toBe("password");
    expect(field().props["data-hidden"]).toBe(true);
    expect(field().props.value).toBe(KEY);
    expect(all("web-upgrade-read-credential-value")).toHaveLength(1);
    await click("web-upgrade-read-credential-reveal");
    expect(field().type).toBe("textarea");
    expect(field().props["data-hidden"]).toBe(false);
    expect(field().props.value).toBe(KEY);
    await click("web-upgrade-read-credential-reveal");
    expect(field().type).toBe("input");
    expect(field().props.type).toBe("password");
    expect(field().props.value).toBe(KEY);
    // No masking that only some browsers honour.
    expect(JSON.stringify(root!.toJSON())).not.toContain("text-security");
  });

  it("is not offered when the server cannot tell whether it is needed", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const why = "Whether this upgrade needs a read credential cannot be decided: the backup destinations cannot be read.";
    await showTab({ ...ready(), readCredential: false, readCredentialError: why });
    expect(all("web-upgrade-button")).toHaveLength(0);
    expect(one("web-upgrade-read-credential-unknown")).toContain(why);
  });

  it("is cleared when the dialog closes, and when the step-up was not given", async () => {
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgradeWithReadCredential: async () => {
        throw new VarlatchApiError(403, { code: "STEP_UP_REQUIRED", message: "approve it", requestId: "req_1" } as never);
      },
    };
    await showTab(hostedOnly());
    await click("web-upgrade-button");
    await paste(TOKEN);
    await act(async () => root!.root.findAll((n) => n.type === "button" && text(n) === "Cancel")[0]!.props.onClick());
    await click("web-upgrade-button");
    expect(field().props.value).toBe("");
    await paste(TOKEN);
    await click("web-upgrade-confirm-button");
    await flush();
    expect(one("web-upgrade-error")).toBe("Nothing changed: this needs your approval with a trusted passkey, and it was not given.");
    expect(field().props.value).toBe("");
  });
});

const MANAGED_IDS = ["release-check", "backup", "custody", "disk", "in-the-way", "rollback-safe", "launcher"] as const;

const managedRelease = (
  over: {
    launcherMode?: "managed" | "pinned";
    lines?: Line[];
    rollbackSafe?: boolean;
    previous?: string;
    undone?: string[];
    newer?: boolean;
    accept?: NonNullable<InstallationRelease["launcher"]>["accept"];
    previousSnapshot?: NonNullable<InstallationRelease["launcher"]>["previousSnapshot"];
  } = {},
): InstallationRelease => {
  const mode = over.launcherMode ?? "managed";
  const base = ready({
    deployment: "image",
    previous: over.previous ?? "0.51.0",
    lines: over.lines ?? MANAGED_IDS.map(pass),
  });
  return {
    ...base,
    newer: over.newer ?? true,
    rollbackSafe: over.rollbackSafe ?? (over.previous ?? "0.51.0") === "0.51.0",
    launcherMode: mode,
    launcher: {
      mode,
      version: "0.51.0",
      signed: true,
      current: "0.51.0",
      previous: "0.50.0",
      floor: "0.49.0",
      undone: over.undone ?? [],
      trust: "built-in root",
      warnings: [],
      ...(over.accept ? { accept: over.accept } : {}),
      ...(over.previousSnapshot ? { previousSnapshot: over.previousSnapshot } : {}),
    },
  };
};

describe("container launcher Release tab states (ADR-0076)", () => {
  it("managed: shows managed mode, launcher pre-flight, Upgrade button, CLI remote guide, and daily check note", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const r = managedRelease();
    expect(oneClickVersion(r)).toBe("0.52.0");
    await showTab(r);
    expect(one("release-deployment")).toBe("Container, managed by the launcher.");
    expect(all("preflight-launcher")).toHaveLength(1);
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
    expect(one("release-guide-remote")).toContain("varlatch upgrade --remote 0.52.0");
    expect(one("release-check-how")).toContain("checks GitHub daily in managed mode");
    expect(all("release-adopt-managed")).toHaveLength(0);
  });

  it("pinned: shows pinned mode and adoption guide with no Upgrade button", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const r = managedRelease({ launcherMode: "pinned" });
    expect(oneClickVersion(r)).toBeNull();
    await showTab(r);
    expect(one("release-deployment")).toBe("Container, pinned image.");
    expect(all("web-upgrade-button")).toHaveLength(0);
    expect(one("release-adopt-managed")).toContain("VARLATCH_RELEASES_ADOPT=seed");
    expect(one("release-adopt-managed")).toContain("/var/lib/varlatch-runtime");
  });

  it("no destination: refuses one-click and shows the guided backup path", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const lines = MANAGED_IDS.map((id) =>
      id === "backup"
        ? { id, status: "fail" as const, title: "Backup destination", detail: "No off-host backup destination configured.", remedy: "Configure backup_destinations_file" }
        : pass(id),
    );
    const r = managedRelease({ lines });
    expect(oneClickVersion(r)).toBeNull();
    await showTab(r);
    expect(all("web-upgrade-button")).toHaveLength(0);
    expect(one("release-backup-guided")).toContain("backup_destinations_file");
    expect(one("release-backup-guided")).toContain("/keys");
    expect(all("release-guide-docker")).toHaveLength(1);
  });

  it("irreversible without ACCEPT: refuses one-click, explains why, and shows VARLATCH_RELEASES_ACCEPT", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const lines = MANAGED_IDS.map((id) =>
      id === "rollback-safe"
        ? { id, status: "fail" as const, title: "Rollback-safe", detail: "0.52.0 requires restoring a snapshot to roll back.", remedy: "Set VARLATCH_RELEASES_ACCEPT=0.52.0" }
        : pass(id),
    );
    const r = managedRelease({ rollbackSafe: false, lines });
    expect(oneClickVersion(r)).toBeNull();
    await showTab(r);
    expect(all("web-upgrade-button")).toHaveLength(0);
    expect(one("release-irreversible")).toContain("Not rollback-safe");
    expect(one("release-irreversible")).toContain("VARLATCH_RELEASES_ACCEPT=0.52.0");
    expect(one("release-irreversible")).toContain("Coolify field or Compose variable");
  });

  it("irreversible with matching ACCEPT: offers Upgrade with two-approval and backup warning (still guided if no backup dest)", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const r = managedRelease({
      rollbackSafe: false,
      accept: { version: "0.52.0", valid: true, used: false },
    });
    expect(oneClickVersion(r)).toBe("0.52.0");
    await showTab(r);
    expect(one("release-irreversible")).toContain("VARLATCH_RELEASES_ACCEPT=0.52.0");
    expect(one("release-irreversible")).toContain("Going back means restoring the backup taken during this upgrade; every change after it would be lost");
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
    await click("web-upgrade-button");
    expect(one("web-upgrade-irreversible-warning")).toContain("Going back means restoring the backup taken during this upgrade; every change after it would be lost");

    // No backup destination stays guided even with ACCEPT set.
    await act(async () => root?.unmount());
    const noBackupLines = MANAGED_IDS.map((id) =>
      id === "backup" ? { id, status: "fail" as const, title: "Backup", detail: "No destination.", remedy: "Configure one" } : pass(id),
    );
    const rNoDest = managedRelease({
      rollbackSafe: false,
      lines: noBackupLines,
      accept: { version: "0.52.0", valid: true, used: false },
    });
    expect(oneClickVersion(rNoDest)).toBeNull();
    await showTab(rNoDest);
    expect(all("web-upgrade-button")).toHaveLength(0);
  });

  it("waiting for second approval: shows backup warning, digests, cancel, and submits confirmUpgradeRequest", async () => {
    const confirmed: string[] = [];
    const reqId = "upr_" + "a".repeat(26);
    fake.api = {
      getUpgradeRequest: async () =>
        state({
          state: "awaiting-approval",
          launcherPhase: "awaiting-approval",
          class: "irreversible",
          operationId: "op_irr_web",
          snapshotArchiveId: "arc_pre_9",
          fromDigest: "a".repeat(64),
          toDigest: "b".repeat(64),
          updatedAt: ago(5_000),
        }),
      confirmUpgradeRequest: async (id: string) => {
        confirmed.push(id);
        return state({
          state: "restarting",
          launcherPhase: "stopping",
          class: "irreversible",
          operationId: "op_irr_web",
          updatedAt: ago(1_000),
        });
      },
    };
    await showTab(managedRelease({ rollbackSafe: false, accept: { version: "0.52.0", valid: true, used: false } }));
    expect(one("web-upgrade-second-approval")).toContain("Going back means restoring the backup taken during this upgrade; every change after it would be lost");
    expect(one("web-upgrade-second-approval")).toContain("op_irr_web");
    expect(one("web-upgrade-second-approval")).toContain("arc_pre_9");
    expect(all("web-upgrade-cancel")).toHaveLength(1);
    await click("web-upgrade-second-approval-button");
    await flush();
    expect(confirmed).toEqual([reqId]);
    expect(all("web-upgrade-second-approval")).toHaveLength(0);
  });

  it("rollback refusal with snapshot: shows snapshot archive id, SHA-256, path, and restore steps in Release tab and outcome", async () => {
    const sha = "c".repeat(64);
    fake.api = {
      getUpgradeRequest: async () =>
        state({
          request: { id: "upr_" + "r".repeat(26), kind: "rollback", from: "0.52.0", version: "0.51.0", requestedBy: "idn_a", requestedAt: ago(10_000), expiresAt: ago(-590_000) },
          state: "refused",
          reason: "rollback-refused",
          reasonDetail: `fast-path rollback refused; restore snapshot arc_snap_7 (SHA-256 ${sha}, kept at snapshots/op_7/snapshot.vltbak): stop the container, run docker run ... launcher restore op_7, start the container, then varlatchd admin restore resume`,
          snapshotArchiveId: "arc_snap_7",
          snapshotSha256: sha,
          snapshotPath: "snapshots/op_7/snapshot.vltbak",
          updatedAt: ago(5_000),
        }),
    };
    const r = managedRelease({
      newer: false,
      previousSnapshot: {
        operationId: "op_7",
        archiveId: "arc_snap_7",
        sha256: sha,
        path: "snapshots/op_7/snapshot.vltbak",
        class: "irreversible",
      },
    });
    await showTab(r);
    const tabRefusal = one("release-rollback-refused");
    expect(tabRefusal).toContain("arc_snap_7");
    expect(tabRefusal).toContain(sha);
    expect(tabRefusal).toContain("snapshots/op_7/snapshot.vltbak");
    expect(tabRefusal).toContain("stop the container");
    expect(tabRefusal).toContain("launcher restore op_7");
    expect(tabRefusal).toContain("varlatchd admin restore resume");
    expect(tabRefusal).not.toContain("--archive");
    expect(tabRefusal).not.toContain("docker exec");
    expect(one("web-upgrade-outcome")).toContain("arc_snap_7");
    expect(one("web-upgrade-outcome")).toContain("launcher restore op_7");
    expect(one("web-upgrade-outcome")).toContain("Restoring from a backup");
  });

  it("in progress: shows launcher phase progress and allows cancel before stopping, hides cancel at stopping", async () => {
    fake.api = {
      getUpgradeRequest: async () =>
        state({
          state: "backing-up",
          launcherPhase: "verified",
          updatedAt: ago(5_000),
        }),
    };
    await showTab(managedRelease());
    expect(one("web-upgrade-launcher-phase")).toContain("verified");
    expect(one("web-upgrade-backup-time")).toContain("keeps working while it backs up");
    expect(all("web-upgrade-cancel")).toHaveLength(1);
    expect(all("web-upgrade-step-2")[0]!.props["data-done"]).toBe(false);

    await act(async () => root?.unmount());
    fake.api = {
      getUpgradeRequest: async () =>
        state({
          state: "restarting",
          launcherPhase: "stopping",
          updatedAt: ago(2_000),
        }),
    };
    await showTab(managedRelease());
    expect(one("web-upgrade-launcher-phase")).toContain("stopping");
    expect(all("web-upgrade-backup-time")).toHaveLength(0);
    expect(all("web-upgrade-cancel")).toHaveLength(0);
  });

  it("undone: shows undone outcome with reasonDetail, snapshot id, undone versions list, and no button", async () => {
    fake.api = {
      getUpgradeRequest: async () =>
        state({
          state: "undone",
          reason: "health",
          reasonDetail: "new child failed /healthz",
          snapshotArchiveId: "arc_snap_42",
          updatedAt: ago(30_000),
        }),
    };
    const r = managedRelease({ undone: ["0.52.0"] });
    await showTab(r);
    expect(one("release-undone-versions")).toContain("0.52.0");
    expect(one("web-upgrade-outcome")).toContain("new child failed /healthz");
    expect(one("web-upgrade-outcome")).toContain("arc_snap_42");
    expect(all("web-upgrade-button")).toHaveLength(0);
  });

  it("L5: displays launcher TUF root version and expiry or built-in root, minimumLauncher image update callout, and offline --from-dir guidance", async () => {
    fake.api = { getUpgradeRequest: async () => none };

    // Built-in root by default
    await showTab(managedRelease());
    expect(one("release-launcher-trust")).toContain("built-in root");

    await act(async () => root?.unmount());

    // TUF root v15 + minimumLauncher > running launcher + outboundGitHubDenied
    const base = managedRelease({
      lines: MANAGED_IDS.map((i) =>
        i === "launcher"
          ? {
              id: "launcher",
              status: "fail" as const,
              title: "The container launcher is ready in managed mode",
              detail: "Mode managed (release 0.52.0 requires launcher 0.52.0 or newer (running 0.51.0)); trust TUF root v15.",
              remedy: "update the image to 0.52.0 (ghcr.io/varlatch/varlatchd:0.52.0@sha256:" + "a".repeat(64) + ")",
            }
          : pass(i),
      ),
    });
    const l5Release: InstallationRelease = {
      ...base,
      outboundGitHubDenied: true,
      launcher: {
        ...base.launcher!,
        version: "0.51.0",
        trust: "TUF root v15, expires 2027-06-01T00:00:00Z",
        trustState: {
          source: "tuf",
          version: 15,
          expiresAt: "2027-06-01T00:00:00Z",
          detail: "TUF root v15, expires 2027-06-01T00:00:00Z",
        },
      },
      target: {
        ...base.target!,
        verified: {
          ...base.target!.verified!,
          minimumLauncher: "0.52.0",
          securityFloor: "0.52.0",
          image: "ghcr.io/varlatch/varlatchd:0.52.0@sha256:" + "a".repeat(64),
        },
      },
    };
    await showTab(l5Release);
    expect(one("release-launcher-trust")).toContain("TUF root v15");
    expect(one("release-minimum-launcher")).toContain("Update the container image");
    expect(one("release-minimum-launcher")).toContain("VARLATCH_VARLATCHD_DIGEST=sha256:" + "a".repeat(64));
    expect(one("release-offline-upload")).toContain("--from-dir");
    expect(all("web-upgrade-button")).toHaveLength(0);
  });
});

describe("managed upgrade without an off-site copy (0.62.0)", () => {
  const warnLines = (): Line[] =>
    MANAGED_IDS.map((id) =>
      id === "backup"
        ? {
            id,
            status: "warn" as const,
            title: "Off-site backup: a destination, and a delivery in the last 24 hours",
            detail:
              "No off-site backup destination is configured (backup_destination). The upgrade can go ahead without an off-site copy once you confirm it. Varlatch keeps a backup on this server and goes back on its own if the new release does not come up. If this server's disk fails during the upgrade, there is no copy elsewhere.",
            remedy: "To keep an off-site copy, configure an S3-compatible destination",
          }
        : pass(id),
    );
  const type = async (id: string, value: string) => act(async () => all(id)[0]!.props.onChange({ target: { value } }));
  const confirmButton = () => all("web-upgrade-confirm-button")[0]!;

  it("offers the upgrade when only the backup line warns, and shows the line as a warning", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const r = managedRelease({ lines: warnLines() });
    expect(oneClickVersion(r)).toBe("0.52.0");
    await showTab(r);
    expect(all("preflight-backup")[0]!.props["data-status"]).toBe("warn");
    expect(all("release-backup-guided")).toHaveLength(0);
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
    // A warning elsewhere than the backup line, or on a systemd host, offers nothing.
    expect(oneClickVersion(managedRelease({ lines: MANAGED_IDS.map((id) => (id === "custody" ? { ...pass(id), status: "warn" as const } : pass(id))) }))).toBeNull();
    expect(oneClickVersion(ready({ lines: IDS.map((id) => (id === "backup" ? { ...pass(id), status: "warn" as const } : pass(id))) }))).toBeNull();
  });

  // A read credential is a host upgrade's only: a container whose one
  // destination is hosted goes without an off-site copy instead.
  it("asks a container for no read credential, whatever the answer says of it", async () => {
    const requests: unknown[][] = [];
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgrade: async (...args: never[]) => (requests.push(args), state()),
    };
    await showTab({ ...managedRelease({ lines: warnLines() }), readCredential: true, readCredentialError: "cannot tell" });
    expect(all("web-upgrade-read-credential-unknown")).toHaveLength(0);
    await click("web-upgrade-button");
    expect(all("web-upgrade-read-credential")).toHaveLength(0);
    await type("web-upgrade-offsite-confirm", "no off-site copy");
    expect(confirmButton().props.disabled).toBe(false);
    await act(async () => confirmButton().props.onClick());
    await flush();
    expect(requests).toHaveLength(1);
    expect(requests[0]![2]).toEqual({ withoutOffsiteBackup: true });
  });

  it("warns, gates the passkey step on the typed phrase, and files the request with the flag", async () => {
    const requests: unknown[][] = [];
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgrade: async (...args: never[]) => (requests.push(args), state()),
    };
    await showTab(managedRelease({ lines: warnLines() }));
    await click("web-upgrade-button");
    expect(one("web-upgrade-offsite-warning")).toContain("No off-site copy");
    expect(one("web-upgrade-offsite-warning")).toContain(
      "Varlatch keeps a backup on this server and goes back on its own if the new release does not come up. If this server's disk fails during the upgrade, there is no copy elsewhere.",
    );
    expect(one("web-upgrade-offsite-warning")).toContain("No off-site backup destination is configured");
    expect(one("web-upgrade-confirm-steps")).toContain("No copy goes off-site");
    // The input is labelled and described.
    const input = all("web-upgrade-offsite-confirm")[0]!;
    const label = root!.root.findAll((n) => n.type === "label" && n.props.htmlFor === input.props.id);
    expect(label).toHaveLength(1);
    expect(input.props["aria-describedby"]).toBeTruthy();
    // The approve button stays disabled until the phrase is typed.
    expect(confirmButton().props.disabled).toBe(true);
    await type("web-upgrade-offsite-confirm", "no off-site");
    expect(confirmButton().props.disabled).toBe(true);
    await act(async () => confirmButton().props.onClick());
    expect(requests).toHaveLength(0);
    await type("web-upgrade-offsite-confirm", "  No off-site copy ");
    expect(confirmButton().props.disabled).toBe(false);
    expect(text(confirmButton())).toContain("without an off-site copy");
    await click("web-upgrade-confirm-button");
    await flush();
    expect(requests).toHaveLength(1);
    expect(requests[0]![0]).toBe("0.52.0");
    expect(requests[0]![2]).toEqual({ withoutOffsiteBackup: true });
  });

  it("carries no flag and asks for no phrase when the off-site destination is usable", async () => {
    const requests: unknown[][] = [];
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgrade: async (...args: never[]) => (requests.push(args), state()),
    };
    await showTab(managedRelease());
    await click("web-upgrade-button");
    expect(all("web-upgrade-offsite-warning")).toHaveLength(0);
    expect(all("web-upgrade-offsite-confirm")).toHaveLength(0);
    expect(confirmButton().props.disabled).toBe(false);
    await click("web-upgrade-confirm-button");
    await flush();
    expect(requests).toHaveLength(1);
    expect(requests[0]![2]).toEqual({});
  });

  it("orders the waived irreversible checks, second approval, stop, snapshot and swap", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(managedRelease({ lines: warnLines(), rollbackSafe: false, accept: { version: "0.52.0", valid: true, used: false } }));
    await click("web-upgrade-button");
    const steps = all("web-upgrade-confirm-steps")[0]!.findAllByType("li").map(text);
    expect(steps.slice(1, 5)).toEqual([
      expect.stringContaining("No copy goes off-site"),
      expect.stringContaining("second passkey approval"),
      expect.stringMatching(/stops Varlatch, takes an offline snapshot.*checks that it restores/),
      expect.stringMatching(/After the snapshot passes its restore check.*swaps the release/),
    ]);
  });

  it("describes the local snapshot as future work while a waived upgrade awaits approval", async () => {
    const request = { ...state().request!, withoutOffsiteBackup: true };
    fake.api = {
      getUpgradeRequest: async () => state({ request, state: "awaiting-approval", launcherPhase: "awaiting-approval", class: "irreversible" }),
    };
    await showTab(managedRelease({ lines: warnLines(), rollbackSafe: false }));
    const callout = one("web-upgrade-second-approval");
    expect(callout).toContain("Pre-flight checks passed. No off-site copy.");
    expect(callout).toContain("After stopping Varlatch, the launcher takes and checks a local snapshot.");
    expect(callout).not.toContain("Pre-flight backup succeeded");
    expect(one("web-upgrade-launcher-phase")).toContain("local snapshot after stop");
  });

  it("names the waived step while the launcher works", async () => {
    fake.api = {
      getUpgradeRequest: async () =>
        state({ state: "backing-up", launcherPhase: "verified", request: { ...state().request!, withoutOffsiteBackup: true } }),
    };
    await showTab(managedRelease({ lines: warnLines() }));
    expect(one("web-upgrade-steps")).toContain("no off-site copy");
  });
});

describe("several releases with one approval", () => {
  const VERSIONS = ["0.52.0", "0.53.0", "0.54.0"];
  const path = (last = true) => VERSIONS.map((version, i) => ({ version, rollbackSafe: i < 2 || last, image: "img" }));
  const behind = (over: Partial<InstallationRelease> = {}, lines?: Line[]): InstallationRelease => {
    const r = managedRelease({ previous: "0.53.0", ...(lines ? { lines } : {}) });
    return { ...r, latest: { ...r.latest!, version: "0.54.0" }, target: { ...r.target!, version: "0.54.0" }, path: path(), together: VERSIONS, ...over };
  };
  type Plan = NonNullable<UpgradeRequestState["plan"]>;
  const rid = (i: number) => "upr_" + "abc"[i]!.repeat(26);
  const plan = (over: Partial<Plan> = {}): Plan => ({
    id: "upl_" + "a".repeat(26),
    from: "0.51.0",
    steps: VERSIONS.map((version, i) => ({ version, requestId: rid(i) })),
    reached: 0,
    requestedBy: "idn_a",
    requestedAt: ago(10_000),
    expiresAt: ago(-7_000_000),
    withoutOffsiteBackup: false,
    ended: null,
    reason: null,
    detail: null,
    endedAt: null,
    ...over,
  });
  const ended = (over: Partial<Plan>) => plan({ endedAt: ago(1000), ...over });
  const step = (i: number, over: Partial<UpgradeRequestState> = {}) => state({ request: { ...state().request!, id: rid(i), version: VERSIONS[i]! }, ...over });
  const mode = () => all("web-upgrade-choice")[0]!.props["data-mode"];

  it("opens on All together when one approval gets to the newest, and One by one stays a click away", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(behind());
    expect(mode()).toBe("together");
    expect(one("web-upgrade-plan-button")).toBe("Upgrade to 0.54.0 in 3 steps");
    expect(one("web-upgrade-plan")).toContain("you can go back to 0.53.0 without a restore, not further");
    expect(all("web-upgrade-plan-after")).toHaveLength(0);
    expect(all("release-one-at-a-time")).toHaveLength(0);
    expect(one("release-guide-remote")).toContain("one approval");
    await click("web-upgrade-one");
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
    expect(all("web-upgrade-plan-button")).toHaveLength(0);
  });

  it("opens on One by one when a release needs its own decision, and says which", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(behind({ path: path(false), together: VERSIONS.slice(0, 2) }));
    expect(mode()).toBe("one");
    await click("web-upgrade-together");
    expect(one("web-upgrade-plan-button")).toBe("Upgrade to 0.53.0 in 2 steps");
    expect(one("web-upgrade-plan-after")).toContain("0.54.0 comes after it and needs its own decision");
  });

  it("is the same choice on a systemd host, in the host's words", async () => {
    const host = (over: Partial<InstallationRelease> = {}): InstallationRelease => {
      const r = ready({ previous: "0.53.0" });
      return { ...r, latest: { ...r.latest!, version: "0.54.0" }, target: { ...r.target!, version: "0.54.0" }, path: path(), together: VERSIONS, ...over };
    };
    const asked: unknown[][] = [];
    fake.api = { getUpgradeRequest: async () => none, requestUpgradePlan: async (...args: never[]) => (asked.push(args), { ...none, plan: plan() }) };
    await showTab(host());
    expect(mode()).toBe("together");
    await click("web-upgrade-plan-button");
    expect(one("dialog")).toContain("a step that the host already took goes on");
    expect(one("dialog")).not.toContain("launcher");
    await click("web-upgrade-plan-confirm-button");
    await flush();
    expect(asked[0]!.slice(1)).toEqual([VERSIONS, {}]);
    expect(one("web-upgrade-plan-progress")).toContain("0.52.0Checking");
    expect(one("web-upgrade-plan-progress")).not.toContain("downloading");

    // A step the host is on, in the host's steps; then too late to cancel it.
    await act(async () => root?.unmount());
    const on = step(1, { state: "backing-up", updatedAt: ago(1000) });
    fake.api = { getUpgradeRequest: async () => ({ ...on, plan: plan({ reached: 1 }) }), cancelUpgradePlan: async () => ({ ...on, cancelled: false, plan: ended({ ended: "cancelled", reached: 1 }) }) };
    await showTab(host({ running: "0.52.0" }));
    expect(all("web-upgrade-steps")[0]!.props["aria-label"]).toBe("The host's steps");
    await click("web-upgrade-plan-cancel");
    await flush();
    expect(one("web-upgrade-plan-outcome")).toContain("too late to stop the step to 0.53.0");

    // Ended because each upgrade needs a read credential now: one by one asks for it.
    await act(async () => root?.unmount());
    const over = { ...step(0, { state: "done" }), plan: ended({ ended: "stopped", reason: "read-credential-needed", reached: 1 }) };
    fake.api = { getUpgradeRequest: async () => over };
    await showTab(host({ running: "0.52.0", path: path().slice(1), together: null, readCredential: true }));
    await click("web-upgrade-button");
    expect(one("dialog")).toContain("Download Token");
    await act(async () => root?.unmount());
    await showTab(host({ running: "0.52.0", path: path().slice(1), together: null, readCredentialError: "cannot be read" }));
    expect(all("web-upgrade-button")).toHaveLength(0);
    expect(one("web-upgrade-read-credential-unknown")).toContain("cannot be read");

    // A read credential for each upgrade: the server lists none together.
    await act(async () => root?.unmount());
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(host({ together: null, readCredential: true }));
    expect(all("web-upgrade-choice")).toHaveLength(0);
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
  });

  it("is not offered without the server's list, nor when a line fails", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    await showTab(behind({ together: null }));
    expect(all("web-upgrade-choice")).toHaveLength(0);
    expect(one("web-upgrade-button")).toBe("Upgrade to 0.52.0");
    await act(async () => root?.unmount());
    await showTab(behind({}, MANAGED_IDS.map((id) => (id === "disk" ? { ...pass(id), status: "fail" as const } : pass(id)))));
    expect(all("web-upgrade-choice")).toHaveLength(0);
    expect(all("web-upgrade-button")).toHaveLength(0);
  });

  it("names every step, the stops and the way back, then asks once", async () => {
    const asked: unknown[][] = [];
    fake.api = { getUpgradeRequest: async () => none, requestUpgradePlan: async (...args: never[]) => (asked.push(args), { ...none, plan: plan() }) };
    await showTab(behind());
    await click("web-upgrade-plan-button");
    expect(one("web-upgrade-plan-steps")).toBe("0.51.0 to 0.52.00.52.0 to 0.53.00.53.0 to 0.54.0");
    expect(one("web-upgrade-plan-downtime")).toContain("stops 3 times");
    expect(one("dialog")).toContain("you can go back to 0.53.0 without a restore");
    await click("web-upgrade-plan-confirm-button");
    await flush();
    expect(asked).toHaveLength(1);
    expect(asked[0]![0]).toMatch(/^upl_[a-z2-7]{26}$/);
    expect(asked[0]!.slice(1)).toEqual([VERSIONS, {}]);
    expect(one("web-upgrade-plan-progress")).toContain("0.52.0Checking and downloading");
    expect(newPlanId(() => new Uint8Array(26))).toBe("upl_" + "a".repeat(26));
  });

  it("without an off-site copy, asks for the phrase first and sends the choice", async () => {
    const asked: unknown[][] = [];
    fake.api = { getUpgradeRequest: async () => none, requestUpgradePlan: async (...args: never[]) => (asked.push(args), { ...none, plan: plan() }) };
    await showTab(behind({}, MANAGED_IDS.map((id) => (id === "backup" ? { ...pass(id), status: "warn" as const, detail: "No destination. More." } : pass(id)))));
    await click("web-upgrade-plan-button");
    expect(all("web-upgrade-plan-confirm-button")[0]!.props.disabled).toBe(true);
    await click("web-upgrade-plan-confirm-button");
    expect(asked).toHaveLength(0);
    await act(async () => all("web-upgrade-offsite-confirm")[0]!.props.onChange({ target: { value: "no off-site copy" } }));
    await click("web-upgrade-plan-confirm-button");
    await flush();
    expect(asked[0]![2]).toEqual({ withoutOffsiteBackup: true });
  });

  it("says why it was refused", async () => {
    fake.api = {
      getUpgradeRequest: async () => none,
      requestUpgradePlan: async () => {
        throw new VarlatchApiError(409, { code: "STATE_CHANGED", message: "These releases are not offered together now", requestId: "req_1" } as never);
      },
    };
    await showTab(behind());
    await click("web-upgrade-plan-button");
    await click("web-upgrade-plan-confirm-button");
    await flush();
    expect(one("web-upgrade-plan-error")).toContain("not offered together now");
  });

  it("follows the step under way, keeps asking between two, and offers nothing else", async () => {
    fake.api = { getUpgradeRequest: async () => ({ ...step(1, { state: "backing-up", launcherPhase: "verified" }), plan: plan({ reached: 1 }) }) };
    await showTab(behind({ running: "0.52.0" }));
    expect(all("web-upgrade-plan-release-0")[0]!.props["data-done"]).toBe(true);
    expect(all("web-upgrade-plan-release-1")[0]!.props["data-current"]).toBe(true);
    expect(one("web-upgrade-progress")).toContain("Upgrade to 0.53.0");
    // One cancel: the plan's.
    expect(all("web-upgrade-cancel")).toHaveLength(0);
    expect(all("web-upgrade-plan-cancel")).toHaveLength(1);
    expect(all("web-upgrade-choice")).toHaveLength(0);
    await act(async () => root?.unmount());
    // The step before is done, the next one not asked for yet.
    const between = { ...step(0, { state: "done" }), plan: plan({ reached: 1 }) };
    expect(pollEvery(between, null)).toBe(POLL_MS);
    expect(pollEvery({ ...between, plan: ended({ ended: "done" }) }, null)).toBe(false);
    fake.api = { getUpgradeRequest: async () => between };
    await showTab(behind({ running: "0.52.0" }));
    expect(all("web-upgrade-progress")).toHaveLength(0);
    expect(one("web-upgrade-plan-release-1")).toContain("Checking and downloading");
    expect(all("web-upgrade-button")).toHaveLength(0);
  });

  it("cancels the plan, and says when its step goes on", async () => {
    const cancelled: string[] = [];
    const running = step(0, { state: "restarting", launcherPhase: "stopping" });
    fake.api = {
      getUpgradeRequest: async () => ({ ...running, plan: plan() }),
      cancelUpgradePlan: async (id: string) => (cancelled.push(id), { ...running, cancelled: false, plan: ended({ ended: "cancelled" }) }),
    };
    await showTab(behind());
    await click("web-upgrade-plan-cancel");
    await flush();
    expect(cancelled).toEqual([plan().id]);
    expect(one("web-upgrade-plan-outcome")).toContain("too late to stop the step to 0.52.0");
    expect(all("web-upgrade-progress")).toHaveLength(1);
    expect(all("web-upgrade-plan-cancel")).toHaveLength(0);
    expect(all("web-upgrade-choice")).toHaveLength(0);
  });

  it("does not say too late while the step can still be cancelled, and shows a step undone after a cancel", async () => {
    const st = step(0, { state: "backing-up", launcherPhase: "verified" });
    fake.api = { getUpgradeRequest: async () => ({ ...st, plan: ended({ ended: "cancelled" }) }) };
    await showTab(behind());
    expect(one("web-upgrade-plan-outcome")).toContain("Cancelling the step to 0.52.0");
    expect(one("web-upgrade-plan-outcome")).not.toContain("too late");
    await act(async () => root?.unmount());
    fake.api = { getUpgradeRequest: async () => ({ ...step(0, { state: "undone", reasonDetail: "readyz did not answer" }), plan: ended({ ended: "cancelled" }) }) };
    await showTab(behind());
    expect(one("web-upgrade-outcome")).toContain("undid the upgrade to 0.52.0");
    expect(one("web-upgrade-plan-outcome")).toContain("Cancelled. 0 of 3");
  });

  it("says when the step's record cannot be read, not that it downloads", async () => {
    fake.api = { getUpgradeRequest: async () => ({ ...none, state: "restarting", launcherPhase: "stopping", unreadable: ["last.json"], plan: plan() }) };
    await showTab(behind());
    expect(all("web-upgrade-unreadable")).toHaveLength(1);
    expect(one("web-upgrade-plan-progress")).not.toContain("Checking and downloading");
  });

  it("says what the release after them needs", async () => {
    fake.api = { getUpgradeRequest: async () => none };
    const after = async (r: InstallationRelease) => {
      await act(async () => root?.unmount());
      await showTab(r);
      await click("web-upgrade-together");
      return one("web-upgrade-plan-after");
    };
    const two = VERSIONS.slice(0, 2);
    const needs = path().map((s, i) => (i === 2 ? { ...s, minimumLauncher: "0.54.0" } : s));
    expect(await after(behind({ path: needs, together: two }))).toContain("It needs launcher 0.54.0 or newer; this container has 0.51.0");
    const r = behind({ together: two });
    expect(await after({ ...r, launcher: { ...r.launcher!, undone: ["0.54.0"] } })).toContain("undone here before");
    expect(await after(r)).toContain("with an approval of its own");
  });

  it("says how it ended, and offers what is left", async () => {
    const show = async (p: Partial<Plan>, st: UpgradeRequestState, r = behind()) => {
      await act(async () => root?.unmount());
      fake.api = { getUpgradeRequest: async () => ({ ...st, plan: ended(p) }) };
      await showTab(r);
      return one("web-upgrade-plan-outcome");
    };
    expect(await show({ ended: "done", reached: 3 }, step(2, { state: "done" }), behind({ running: "0.54.0", newer: false, path: null, together: null }))).toContain(
      "Upgraded to 0.54.0 in 3 steps. You can go back to 0.53.0 without a restore.",
    );
    const undone = { ended: "stopped" as const, reason: "undone", detail: "readyz did not answer.", reached: 1 };
    expect(await show(undone, step(1, { state: "undone" }), behind({ running: "0.52.0", preflight: [], together: null }))).toBe(
      "Stopped: readyz did not answer. 1 of 3 steps is done, and Varlatch runs 0.52.0.",
    );
    expect(all("web-upgrade-progress")[0]!.props["data-state"]).toBe("undone");
    expect(await show({ ended: "expired" }, none)).toContain("The approval expired before the last step. 0 of 3 steps are done");
    expect(all("web-upgrade-choice")).toHaveLength(1);
    // Older than an hour: only the offer.
    await act(async () => root?.unmount());
    fake.api = { getUpgradeRequest: async () => ({ ...none, plan: ended({ ended: "expired", endedAt: ago(2 * 3600_000) }) }) };
    await showTab(behind());
    expect(all("web-upgrade-plan-progress")).toHaveLength(0);
    expect(all("web-upgrade-choice")).toHaveLength(1);
  });
});
