// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { InstallationWatcher } from "@varlatch/protocol";

/**
 * Installation → Watcher (ADR-0072 Decision 7): the coverage, this host's
 * own facts apart from what the watcher service said, and the pair command
 * when only pairing helps. Read-only, asked only by Installation Admins of
 * a server that reports it.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, (...args: never[]) => unknown> }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const g = globalThis;
  vi.stubGlobal("window", {
    setInterval: g.setInterval.bind(g),
    clearInterval: g.clearInterval.bind(g),
    setTimeout: g.setTimeout.bind(g),
    clearTimeout: g.clearTimeout.bind(g),
  });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));

import { PAIR_COMMAND, WatcherReport, serviceSaid, watcherSummary } from "../src/features/installation/WatcherTab";
import { InstallationPage } from "../src/features/installation/InstallationPage";

const WATCHED: InstallationWatcher = {
  enabled: true,
  endpoint: "https://watch.example",
  ready: true,
  held: false,
  lastSent: "2026-12-05T11:58:00Z",
  lastAccepted: "2026-12-05T11:58:01Z",
  lastError: "",
  credentialProblem: "",
  credentialMode: "",
  monitoring: "watching",
  reason: "",
  warning: "",
  pairAgain: "",
  coverage: "watched",
  watched: true,
  why: "",
};
const OFF: InstallationWatcher = {
  ...WATCHED,
  enabled: false,
  endpoint: undefined,
  ready: false,
  lastSent: "",
  lastAccepted: "",
  monitoring: "",
  coverage: "not watched",
  watched: false,
  why: "the watcher is off",
};
const with_ = (over: Partial<InstallationWatcher>): InstallationWatcher => ({ ...WATCHED, ...over });

let root: ReactTestRenderer | undefined;
afterEach(async () => {
  await act(async () => root?.unmount());
  root = undefined;
});
const all = (id: string) => root!.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const one = (id: string) => {
  const found = all(id);
  if (found.length !== 1) throw new Error(`${found.length} elements with data-testid ${id}`);
  return text(found[0]!);
};
async function show(st: InstallationWatcher) {
  await act(async () => {
    root = create(
      <MemoryRouter>
        <WatcherReport watcher={st} />
      </MemoryRouter>,
    );
  });
}

describe("watcherSummary", () => {
  it("names each state as doctor does, and asks for pairing only when that is what helps", () => {
    expect(watcherSummary(OFF)).toMatchObject({ tone: "muted", headline: "Off", pair: true });
    expect(watcherSummary(with_({ credentialProblem: "no such file", coverage: "not watched" }))).toMatchObject({ tone: "error", headline: "Not paired", pair: true });
    expect(watcherSummary(with_({ pairAgain: "REPAIR_NEEDED", coverage: "not watched" }))).toMatchObject({ tone: "error", headline: "Pair again", pair: true });
    expect(watcherSummary(WATCHED)).toMatchObject({ tone: "ok", headline: "Being watched", pair: false });
    expect(watcherSummary(with_({ coverage: "suspended", monitoring: "suspended", reason: "canaries", why: "the watcher service suspended monitoring (canaries)" }))).toMatchObject({
      tone: "warn",
      headline: "Monitoring suspended",
      pair: false,
    });
    expect(watcherSummary(with_({ coverage: "unknown", lastAccepted: "", why: "no beat has been accepted yet" }))).toMatchObject({
      tone: "muted",
      headline: "Not known yet",
      detail: "No beat has been accepted yet.",
    });
    expect(watcherSummary(with_({ coverage: "not watched", watched: false, why: "no beat has been accepted for 15 minutes" }))).toMatchObject({
      tone: "error",
      headline: "Not watched",
      detail: "No beat has been accepted for 15 minutes.",
      pair: false,
    });
  });

  it("says what the watcher service said apart from the host's facts", () => {
    expect(serviceSaid(WATCHED)).toBe("Watching");
    expect(serviceSaid(with_({ monitoring: "suspended", reason: "canaries" }))).toBe("Suspended (canaries)");
    expect(serviceSaid(with_({ monitoring: "" }))).toBe("Nothing yet");
    expect(serviceSaid(with_({ pairAgain: "CREDENTIAL_REVOKED" }))).toBe("Pair again (CREDENTIAL_REVOKED)");
  });
});

describe("Watcher tab", () => {
  it("shows a watched server's host facts and the service's answer apart, read-only, with no pair command", async () => {
    await show(WATCHED);
    expect(one("watcher-headline")).toBe("Being watched");
    expect(one("watcher-coverage")).toContain("on the server itself, not here");
    expect(one("watcher-host")).toContain("https://watch.example");
    expect(one("watcher-last-accepted")).not.toBe("Never");
    expect(one("watcher-service-said")).toBe("Watching");
    expect(all("watcher-pair")).toHaveLength(0);
    expect(root!.root.findAll((n) => n.type === "input" || n.type === "textarea" || n.type === "select" || n.type === "button")).toHaveLength(0);
  });

  it("gives the pair command when the credential was ended, and the last failure", async () => {
    await show(with_({ pairAgain: "REPAIR_NEEDED", coverage: "not watched", watched: false, lastError: "the watcher service refused the beat (REPAIR_NEEDED)" }));
    expect(one("watcher-headline")).toBe("Pair again");
    expect(one("watcher-detail")).toContain("REPAIR_NEEDED");
    expect(one("watcher-last-error")).toContain("refused the beat");
    expect(one("watcher-service-said")).toBe("Pair again (REPAIR_NEEDED)");
    expect(one("watcher-pair-command")).toContain(PAIR_COMMAND);
    expect(one("watcher-pair")).not.toContain("coming soon");
  });

  it("shows only the coverage and how to turn it on when off", async () => {
    await show(OFF);
    expect(one("watcher-headline")).toBe("Off");
    expect(all("watcher-host")).toHaveLength(0);
    expect(all("watcher-service")).toHaveLength(0);
    expect(one("watcher-pair")).toContain("Turn the watcher on");
    expect(one("watcher-pair")).toContain("Varlatch Cloud, our hosted off-site backup, is coming soon");
    expect(all("watcher-cloud-link")[0]?.props.href).toBe("https://varlatch.com/cloud");
  });

  it("names a credential file mode warning, and never prints more than the API gave", async () => {
    await show(with_({ credentialMode: "group- or world-readable (0644)" }));
    expect(one("watcher-credential-mode")).toContain("0644");
    expect(JSON.stringify(root!.toJSON())).not.toMatch(/vlwh_/);
  });
});

describe("the Installation page's Watcher tab", () => {
  let client: QueryClient;
  async function page(backups: () => Promise<unknown>, capabilities = ["installation.watcher"], watcher: () => Promise<InstallationWatcher> = async () => WATCHED, tab = "watcher") {
    const getInstallationWatcher = vi.fn(watcher);
    fake.api = {
      meta: async () => ({ apiMajor: 1, serverVersion: "0.58.0", capabilities }),
      getInstallationBackups: backups,
      getInstallationRelease: async () => ({ newer: false }),
      getInstallationWatcher,
    };
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={[`/installation/settings?tab=${tab}`]}>
            <InstallationPage />
          </MemoryRouter>
        </QueryClientProvider>,
      );
    });
    for (let i = 0; i < 5; i++) await act(async () => void (await new Promise((r) => setTimeout(r, 0))));
    return getInstallationWatcher;
  }

  it("asks nothing when the admin-only backups read is refused, and says why", async () => {
    expect(await page(async () => Promise.reject(new Error("Installation Admin required")))).not.toHaveBeenCalled();
    expect(one("watcher-error")).toContain("Only whoever administers this server can see this.");
  });

  it("asks once that read succeeded, lists the tab and shows the state", async () => {
    expect(await page(async () => ({ archives: [], warnings: [] }))).toHaveBeenCalledOnce();
    expect(all("installation-tab-watcher")).toHaveLength(1);
    expect(one("watcher-headline")).toBe("Being watched");
  });

  it("lists the tab on the other tabs once the watcher is set up, or when its state cannot be read, and not while it is off", async () => {
    const backups = async () => ({ archives: [], warnings: [] });
    const caps = ["installation.watcher"];
    const cases: [() => Promise<InstallationWatcher>, number][] = [
      [async () => WATCHED, 1],
      [async () => with_({ pairAgain: "REPAIR_NEEDED", coverage: "not watched" }), 1],
      [async () => Promise.reject(new Error("unavailable")), 1],
      [async () => OFF, 0],
    ];
    for (const [answer, tabs] of cases) {
      expect(await page(backups, caps, answer, "backups")).toHaveBeenCalledOnce();
      expect(all("installation-tab-watcher")).toHaveLength(tabs);
      await act(async () => root?.unmount());
    }
  });

  it("lists the tab once a later read fails, though the last answer was off", async () => {
    let failing = false;
    await page(async () => ({ archives: [], warnings: [] }), ["installation.watcher"], async () => (failing ? Promise.reject(new Error("unavailable")) : OFF), "backups");
    expect(all("installation-tab-watcher")).toHaveLength(0);
    failing = true;
    await act(async () => client.refetchQueries());
    for (let i = 0; i < 5; i++) await act(async () => void (await new Promise((r) => setTimeout(r, 0))));
    expect(all("installation-tab-watcher")).toHaveLength(1);
  });

  it("still says how to turn the watcher on at its own address while it is off", async () => {
    await page(async () => ({ archives: [], warnings: [] }), ["installation.watcher"], async () => OFF);
    expect(one("watcher-pair")).toContain("Turn the watcher on");
  });

  it("neither lists the tab nor asks a server without the capability", async () => {
    expect(await page(async () => ({ archives: [], warnings: [] }), [])).not.toHaveBeenCalled();
    expect(all("installation-tab-watcher")).toHaveLength(0);
    expect(one("watcher-error")).toContain("does not report an offline watcher");
  });
});
