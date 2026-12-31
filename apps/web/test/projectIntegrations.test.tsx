// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { flush } from "./harness";

/**
 * A project's Integrations tab puts what needs someone first, adds an
 * integration for the environment picked there, and changes which values an
 * integration sends without touching a change made meanwhile.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, (...args: never[]) => unknown>,
  project: undefined as unknown,
  confirmed: [] as { description?: unknown; signal?: AbortSignal }[],
  dismissed: 0,
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/lib/realtime", () => ({ useOrgRealtime: () => undefined }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => String(err) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {} }) }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, children, footer }: { open: boolean; children: React.ReactNode; footer?: React.ReactNode }) =>
    open ? (
      <div data-testid="dialog">
        {children}
        {footer}
      </div>
    ) : null,
  // Left open, as a person reading it would, until withdrawn.
  useConfirm: () => (options: { description?: unknown; signal?: AbortSignal }) => {
    fake.confirmed.push(options);
    return new Promise<boolean>((resolve) =>
      options.signal?.addEventListener("abort", () => {
        fake.dismissed += 1;
        resolve(false);
      }),
    );
  },
}));
const PROJECT = { id: "prj_1", slug: "api", name: "API" };
const ENV = { id: "env_1", name: "production", tier: "production", projectId: "prj_1" };
const DEV = { id: "env_2", name: "development", tier: "development", projectId: "prj_1" };
vi.mock("../src/features/projects/hooks", () => ({
  useMeta: () => ({ data: { capabilities: ["sync.targets"], syncAdapters: ["github-actions"] } }),
  useCapability: () => false,
  useEnvironmentContext: () => ({ org: "acme", project: PROJECT, environment: ENV, environments: [DEV, ENV] }),
  useProjectContext: () => ({ org: "acme", project: fake.project ?? PROJECT, environments: [DEV, ENV] }),
  keys: {
    orgSyncTargets: (org: string) => ["org-sync-targets", org],
    syncTargets: (org: string, project: string, env: string) => ["sync-targets", org, project, env],
    effectiveMeta: (org: string, project: string, env: string) => ["effective-meta", org, project, env],
    contract: (org: string, project: string) => ["contract", org, project],
  },
}));
vi.mock("../src/features/security-controls/IncidentFreeze", () => ({ useFrozen: () => false }));
vi.mock("../src/components/Select", async (original) => ({
  ...(await original<object>()),
  // Always open: its popover needs a real page.
  Menu: ({ items, "data-testid": id }: { items: { label: React.ReactNode; onSelect: () => void; "data-testid"?: string }[]; "data-testid"?: string }) => (
    <div data-testid={id}>
      {items.map((i, n) => (
        <button key={n} data-testid={i["data-testid"]} onClick={i.onSelect}>
          {i.label}
        </button>
      ))}
    </div>
  ),
}));
vi.mock("../src/features/moves/ProjectMoves", () => ({ ProjectMoves: () => null }));

import { VarlatchApiError } from "@varlatch/sdk";
import { ProjectIntegrations } from "../src/features/projects/ProjectIntegrations";

const CONNECTION = {
  id: "pcn_1",
  platform: "github-actions",
  baseIdentity: "acme",
  name: "acme on GitHub",
  credentialKind: "token",
  credentialExpiresAt: null,
  credentialExpirySeenAt: null,
  createdAt: "2026-11-01T00:00:00.000Z",
  updatedAt: null,
};
const TARGET = {
  id: "syt_1",
  projectId: "prj_1",
  environmentId: "env_1",
  connectionId: "pcn_1",
  state: "active",
  destination: { repo: "api" },
  mapping: { kind: "wildcard" },
  failureCount: 0,
  lastResult: null,
  lastAttemptAt: null,
  version: 1,
};
const listed = (items: unknown[]) => async () => ({ items, nextCursor: null });

let root: ReactTestRenderer;
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const one = (id: string) => {
  const found = all(id);
  expect(found, id).toHaveLength(1);
  return found[0]!;
};
const click = async (id: string) => {
  await act(async () => one(id).props.onClick());
  await flush(4);
};
const cards = () => root.root.findAll((n) => typeof n.type === "string" && n.props["data-sync-target"] !== undefined).map((n) => n.props["data-sync-target"] as string);
const updates: unknown[][] = [];
let targets: unknown[];

let clientOf: QueryClient;
const tree = (client: QueryClient) => (
  <QueryClientProvider client={client}>
    <MemoryRouter>
      <ProjectIntegrations />
    </MemoryRouter>
  </QueryClientProvider>
);
async function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  clientOf = client;
  await act(async () => {
    root = create(tree(client));
  });
  await flush(4);
  return client;
}

beforeEach(() => {
  updates.length = 0;
  fake.project = undefined;
  targets = [
    { ...TARGET, id: "syt_dev", environmentId: "env_2" },
    { ...TARGET, id: "syt_bad", failureCount: 3, lastResult: "HTTP 500" },
  ];
  fake.api = {
    listOrgSyncTargets: async () => ({ items: targets, nextCursor: null }),
    listPlatformConnections: async () => ({ items: [CONNECTION], nextCursor: null }),
    getSyncTarget: async () => ({ ...TARGET, names: [] }),
    effectiveConfiguration: async () => ({ items: [{ name: "API_KEY", sensitive: true }, { name: "LOG_LEVEL", sensitive: false }] }),
    getActiveContract: async () => ({ contract: { items: [] } }),
    listPlatformDestinations: async () => ({ check: { status: "ok", where: "connection", message: "ok" }, items: [], truncated: false }),
    updateSyncTarget: async (...args: unknown[]) => {
      updates.push(args);
      return {};
    },
  } as typeof fake.api;
});

describe("a project's Integrations tab", () => {
  it("lists a failing integration once, before the healthy ones", async () => {
    await mount();
    expect(cards()).toEqual(["syt_bad", "syt_dev"]);
  });

  it("keeps the edit dialog and its choice when its integration starts failing", async () => {
    const client = await mount();
    await click("edit-items-syt_dev");
    await click("mapping-mode-explicit");
    await act(async () => one("mapping-item-LOG_LEVEL").props.onChange({ target: { checked: true } }));
    targets = targets.map((t) => ({ ...(t as object), failureCount: 1, lastResult: "HTTP 500" }));
    await act(async () => void client.invalidateQueries({ queryKey: ["org-sync-targets", "acme"] }));
    await flush(4);
    expect(one("mapping-item-LOG_LEVEL").props.checked).toBe(true);
  });

  it("does not start Add integration over when the project gets its first one meanwhile", async () => {
    const some = targets;
    targets = [];
    const client = await mount();
    await click("add-integration-development");
    await click("connection-option-pcn_1");
    await click("wizard-next");
    targets = some;
    await act(async () => void client.invalidateQueries({ queryKey: ["org-sync-targets", "acme"] }));
    await flush(4);
    expect(cards()).toHaveLength(2);
    expect(all("dest-repo")).toHaveLength(1);
  });

  it("closes Add integration with the project it was opened on", async () => {
    const client = await mount();
    await click("add-integration-development");
    expect(all("dialog")).toHaveLength(1);
    fake.project = { id: "prj_2", slug: "web", name: "Web" };
    await act(async () => root.update(tree(client)));
    await flush(4);
    expect(all("dialog")).toEqual([]);
  });

  it("offers nothing to send while the names are not known, whatever was read before", async () => {
    await mount();
    await click("add-integration-development");
    await click("connection-option-pcn_1");
    await click("wizard-next");
    await act(async () => one("dest-repo").props.onChange({ target: { value: "api" } }));
    fake.api.effectiveConfiguration = async () => {
      throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "no", requestId: "r" });
    };
    await act(async () => void clientOf.invalidateQueries({ queryKey: ["effective-meta"] }));
    await flush(4);
    await click("wizard-next");
    expect(all("choosable-denied")).toHaveLength(1);
    expect(all("mapping-mode-wildcard")).toEqual([]);
    expect(one("wizard-next").props.disabled).toBe(true);
  });

  it("sends nothing until values are picked, for the environment picked", async () => {
    await mount();
    await click("add-integration-development");
    await click("connection-option-pcn_1");
    await click("wizard-next");
    await act(async () => one("dest-repo").props.onChange({ target: { value: "api" } }));
    await click("wizard-next");
    expect(one("wizard-next").props.disabled).toBe(true);
    await act(async () => one("mapping-item-LOG_LEVEL").props.onChange({ target: { checked: true } }));
    expect(one("wizard-next").props.disabled).toBe(false);
  });
});

describe("Edit on an integration's card", () => {
  it("saves the new choice against the version it opened on, keeping names given there", async () => {
    targets = [{ ...TARGET, id: "syt_x", version: 4, mapping: { kind: "explicit", items: [{ name: "API_KEY", rename: "KEY", secretAffirmed: true }] } }];
    const client = await mount();
    await click("edit-items-syt_x");
    await act(async () => one("mapping-item-LOG_LEVEL").props.onChange({ target: { checked: true } }));
    // Someone else changes the integration while the dialog is open.
    targets = [{ ...TARGET, id: "syt_x", version: 5 }];
    await act(async () => void client.invalidateQueries({ queryKey: ["org-sync-targets", "acme"] }));
    await flush(4);
    await click("save-items-syt_x");
    expect(updates).toHaveLength(1);
    expect(updates[0]!.slice(0, 4)).toEqual(["acme", "api", "production", "syt_x"]);
    expect(updates[0]![4]).toEqual({ expectedVersion: 4, mapping: { kind: "explicit", items: [{ name: "API_KEY", rename: "KEY" }, { name: "LOG_LEVEL" }] } });
  });

  it("does not approve a value that became a secret unless that is ticked", async () => {
    // LOG_LEVEL was no secret when it was picked, and neither is it now; API_KEY became one.
    targets = [
      {
        ...TARGET,
        id: "syt_x",
        version: 4,
        mapping: { kind: "explicit", items: [{ name: "API_KEY", secretAffirmed: false }, { name: "LOG_LEVEL", secretAffirmed: false }] },
      },
    ];
    await mount();
    await click("edit-items-syt_x");
    expect(one("save-items-syt_x").props.disabled).toBe(true);
    expect(all("agree-secret-LOG_LEVEL")).toEqual([]);
    // Left out: nothing to approve.
    await act(async () => one("mapping-item-API_KEY").props.onChange({ target: { checked: false } }));
    expect(one("save-items-syt_x").props.disabled).toBe(false);
    await act(async () => one("mapping-item-API_KEY").props.onChange({ target: { checked: true } }));
    expect(one("save-items-syt_x").props.disabled).toBe(true);
    await act(async () => one("agree-secret-API_KEY").props.onChange({ target: { checked: true } }));
    expect(one("save-items-syt_x").props.disabled).toBe(false);
  });
});
