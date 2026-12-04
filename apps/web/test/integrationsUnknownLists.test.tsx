// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * An environment's and a project's Integrations tabs when a list they read
 * is not known: integrations that failed to load with nothing loaded are
 * not "none", a refused list kept in the cache is not shown, and a
 * connection missing from a list that is not known is not "a revoked
 * connection". A list loaded before a failure of another kind still shows.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, (...args: never[]) => unknown> }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/lib/realtime", () => ({ useOrgRealtime: () => undefined }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => String(err) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {} }) }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: () => null,
  useConfirm: () => async () => false,
}));
const PROJECT = { id: "prj_1", slug: "api", name: "API" };
const ENV = { id: "env_1", name: "production", tier: "production", projectId: "prj_1" };
vi.mock("../src/features/projects/hooks", () => ({
  useMeta: () => ({ data: { capabilities: ["sync.targets"], syncAdapters: ["github-actions"] } }),
  useCapability: () => false,
  useEnvironmentContext: () => ({ org: "acme", project: PROJECT, environment: ENV, environments: [ENV] }),
  useProjectContext: () => ({ org: "acme", project: PROJECT, environments: [ENV] }),
  keys: {
    orgSyncTargets: (org: string) => ["org-sync-targets", org],
    syncTargets: (org: string, project: string, env: string) => ["sync-targets", org, project, env],
  },
}));
vi.mock("../src/features/security-controls/IncidentFreeze", () => ({ useFrozen: () => false }));
vi.mock("../src/features/moves/ProjectMoves", () => ({ ProjectMoves: () => null }));

import { VarlatchApiError } from "@varlatch/sdk";
import { IntegrationsPage } from "../src/features/sync/IntegrationsPage";
import { ProjectIntegrations } from "../src/features/projects/ProjectIntegrations";
import { connectionsKey } from "../src/features/sync/keys";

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
const refused = async () => {
  throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Permission denied", requestId: "req" });
};
const failed = async () => {
  throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
};

let root: ReactTestRenderer;
let client: QueryClient;
const settle = async () => {
  for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
async function mount(View: React.ComponentType) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <View />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await settle();
}
async function refresh(list: "listSyncTargets" | "listOrgSyncTargets" | "listPlatformConnections", answer: () => Promise<unknown>) {
  fake.api[list] = answer;
  await act(async () => void client.invalidateQueries());
  await settle();
}
const has = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id).length > 0;
const cards = () => root.root.findAll((n) => typeof n.type === "string" && n.props["data-sync-target"] === TARGET.id).length;
const shown = () => JSON.stringify(root.toJSON());

beforeEach(() => {
  fake.api = {
    listSyncTargets: listed([TARGET]),
    listOrgSyncTargets: listed([TARGET]),
    listPlatformConnections: listed([CONNECTION]),
    getSyncTarget: async () => ({ ...TARGET, names: [] }),
  };
});

describe("an environment's Integrations tab", () => {
  it("says the integrations could not be loaded when they failed with nothing loaded, not that nothing leaves", async () => {
    fake.api.listSyncTargets = failed;
    await mount(IntegrationsPage);
    expect(has("integrations-failed")).toBe(true);
    expect(has("integrations-empty")).toBe(false);
  });

  it("does not show the refused list kept in the cache after a refusal and then another failure", async () => {
    await mount(IntegrationsPage);
    expect(cards()).toBe(1);
    await refresh("listSyncTargets", refused);
    await refresh("listSyncTargets", failed);
    expect(cards()).toBe(0);
    expect(has("integrations-denied")).toBe(true);
  });

  it("keeps the list loaded before a failure of another kind", async () => {
    await mount(IntegrationsPage);
    await refresh("listSyncTargets", failed);
    expect(cards()).toBe(1);
    expect(shown()).toContain("acme on GitHub");
  });

  it("names a connection only from a known list, and never calls an unchecked one revoked", async () => {
    await mount(IntegrationsPage);
    expect(shown()).toContain("acme on GitHub");
    await refresh("listPlatformConnections", refused);
    await refresh("listPlatformConnections", failed);
    expect(cards()).toBe(1);
    expect(shown()).not.toContain("acme on GitHub");
    expect(shown()).not.toContain("a revoked connection");
    expect(shown()).toContain("a connection");
  });

  it("calls a connection revoked when the known list does not have it", async () => {
    fake.api.listPlatformConnections = listed([]);
    await mount(IntegrationsPage);
    expect(shown()).toContain("a revoked connection");
  });
});

describe("a project's Integrations tab", () => {
  it("says the integrations could not be loaded when they failed with nothing loaded, not that there are none", async () => {
    fake.api.listOrgSyncTargets = failed;
    await mount(ProjectIntegrations);
    expect(has("project-integrations-failed")).toBe(true);
    expect(has("project-integrations-empty")).toBe(false);
  });

  it("keeps the list loaded before a failure of another kind", async () => {
    await mount(ProjectIntegrations);
    expect(cards()).toBe(1);
    await refresh("listOrgSyncTargets", failed);
    expect(cards()).toBe(1);
  });

  it("does not name a connection from a refused list kept in the cache", async () => {
    await mount(ProjectIntegrations);
    expect(shown()).toContain("acme on GitHub");
    fake.api.listPlatformConnections = refused;
    await act(async () => void client.invalidateQueries({ queryKey: connectionsKey("acme") }));
    await settle();
    fake.api.listPlatformConnections = failed;
    await act(async () => void client.invalidateQueries({ queryKey: connectionsKey("acme") }));
    await settle();
    expect(cards()).toBe(1);
    expect(shown()).not.toContain("acme on GitHub");
    expect(shown()).not.toContain("a revoked connection");
  });
});
