// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { IncidentFreeze } from "@varlatch/sdk";

/**
 * The Connections page while the organization is frozen for an incident
 * (ADR-0055; review of #109): it stays, with the lists and revocation, and
 * leaves out what the freeze refuses: the GitHub App, new connections and
 * credential changes.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, (...args: never[]) => unknown>,
  capabilities: [] as string[],
  adapters: [] as string[],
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
  Dialog: ({ open, children, footer, "data-testid": id }: { open: boolean; children: React.ReactNode; footer?: React.ReactNode; "data-testid"?: string }) =>
    open ? (
      <div data-testid={id}>
        {children}
        {footer}
      </div>
    ) : null,
  useConfirm: () => async () => false,
}));
vi.mock("../src/components/Drawer", () => ({
  Drawer: ({ open, children, footer, "data-testid": id }: { open: boolean; children: React.ReactNode; footer?: React.ReactNode; "data-testid"?: string }) =>
    open ? (
      <div data-testid={id}>
        {children}
        {footer}
      </div>
    ) : null,
}));
vi.mock("../src/components/PageHeader", () => ({
  PageHeader: ({ actions }: { actions?: React.ReactNode }) => <header data-testid="page-header">{actions}</header>,
}));
vi.mock("../src/features/projects/hooks", () => ({
  useOrgName: () => "Acme",
  useMeta: () => ({ data: { capabilities: fake.capabilities, syncAdapters: fake.adapters } }),
  useProjects: () => ({ data: { items: [] } }),
  useCapability: () => true,
  keys: { orgSyncTargets: (org: string) => ["org-sync-targets", org] },
}));
vi.mock("../src/features/sync/useOrgEnvironments", () => ({ useOrgEnvironments: () => ({ byId: new Map() }) }));
vi.mock("../src/features/sync/GitHubApp", () => ({ GitHubAppPanel: () => <div data-testid="github-app-panel" /> }));

import { VarlatchApiError } from "@varlatch/sdk";
import { ConnectionsPage } from "../src/features/sync/ConnectionsPage";
import { connectionsKey } from "../src/features/sync/keys";
import { moveKeys } from "../src/features/moves/model";

const FREEZE: IncidentFreeze = {
  id: "ofz_1",
  frozenAt: "2026-11-11T10:00:00.000Z",
  frozenBy: { id: "idn_ada", name: "Ada" },
  reason: "A CI token leaked",
  liftedAt: null,
  liftedBy: null,
  liftMethod: null,
};
const CONNECTION = {
  id: "pcn_1",
  platform: "coolify",
  baseIdentity: "https://coolify.example.com",
  name: "prod coolify",
  credentialKind: "token",
  credentialExpiresAt: null,
  credentialExpirySeenAt: null,
  createdAt: "2026-11-01T00:00:00.000Z",
  updatedAt: null,
};

let root: ReactTestRenderer;
let client: QueryClient;
async function mount(path = "/o/acme/connections") {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/o/:org/connections" element={<ConnectionsPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
}
const all = (id: string) => root.root.findAll((n) => n.props["data-testid"] === id);
const menuSelect = (id: string) =>
  (all(`connection-menu-${CONNECTION.id}`)[0]!.props.items as { "data-testid": string; onSelect: () => void }[]).find((i) => i["data-testid"] === id)!.onSelect;
const menuItems = () => (all(`connection-menu-${CONNECTION.id}`)[0]!.props.items as { "data-testid": string }[]).map((i) => i["data-testid"]);

let open: IncidentFreeze | null;
beforeEach(() => {
  open = null;
  fake.capabilities = ["sync.targets", "organizations.incident-freeze"];
  fake.adapters = ["github-actions", "coolify"];
  fake.api = {
    incidentFreeze: async () => ({ freeze: open, resumingTargets: null, history: [] }),
    listPlatformConnections: async () => ({ items: [CONNECTION], nextCursor: null }),
    listOrgSyncTargets: async () => ({ items: [], nextCursor: null }),
  };
});

describe("the Connections page", () => {
  it("offers everything when not frozen", async () => {
    await mount();
    expect(all("connections-frozen")).toEqual([]);
    expect(all("github-app-panel")).toHaveLength(1);
    expect(all("new-connection").length).toBeGreaterThan(0);
    expect(menuItems()).toEqual([`replace-credential-${CONNECTION.id}`, `revoke-connection-${CONNECTION.id}`]);
  });

  it("while frozen, keeps the list and revocation, and leaves out the GitHub App, new connections and credential changes", async () => {
    open = FREEZE;
    await mount();
    expect(all("connections-frozen").length).toBeGreaterThan(0);
    expect(all("github-app-panel")).toEqual([]);
    expect(all("new-connection")).toEqual([]);
    expect(menuItems()).toEqual([`revoke-connection-${CONNECTION.id}`]);
  });
});

describe("import allowances on a Coolify connection", () => {
  beforeEach(() => {
    fake.capabilities = [...fake.capabilities, "organizations.permissions"];
    fake.api.myOrganizationPermissions = async () => ({ organizationId: "org_a", role: "admin", actions: [] });
    fake.api.listIdentities = async () => ({ items: [], nextCursor: null });
    fake.api.listConnectionImportAllowances = async () => ({ items: [], nextCursor: null });
  });
  const openDrawer = async () => {
    await act(async () => (all(`connection-allowances-${CONNECTION.id}`)[0]!.props.onClick as () => void)());
  };

  it("lets an Organization admin create one with outbound sync to Coolify on", async () => {
    await mount();
    await openDrawer();
    expect(all("connection-allowances-drawer").length).toBeGreaterThan(0);
    expect(all("connection-new-allowance").length).toBeGreaterThan(0);
  });

  const off: [string, () => void][] = [
    ["sync off", () => void (fake.capabilities = fake.capabilities.filter((c) => c !== "sync.targets"))],
    ["no Coolify adapter", () => void (fake.adapters = ["github-actions"])],
    ["frozen", () => void (open = FREEZE)],
  ];
  for (const [what, setup] of off) {
    it(`${what}: still lists them, and offers no new one`, async () => {
      setup();
      await mount();
      await openDrawer();
      expect(all("connection-allowances-empty").length).toBeGreaterThan(0);
      expect(all("connection-new-allowance")).toEqual([]);
    });
  }
});

describe("a Coolify connection's allowances when access to Connections changes", () => {
  beforeEach(() => {
    fake.capabilities = [...fake.capabilities, "organizations.permissions"];
    fake.api.myOrganizationPermissions = async () => ({ organizationId: "org_a", role: "admin", actions: [] });
    fake.api.listIdentities = async () => ({ items: [], nextCursor: null });
    fake.api.listConnectionImportAllowances = async () => ({ items: [], nextCursor: null });
  });
  const refreshConnections = async (answer: () => Promise<unknown>) => {
    fake.api.listPlatformConnections = answer;
    await act(async () => void client.invalidateQueries({ queryKey: connectionsKey("acme") }));
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
  };
  const listed = async () => ({ items: [CONNECTION], nextCursor: null });
  const refused = async () => {
    throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Permission denied", requestId: "req" });
  };
  const failed = async () => {
    throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
  };

  it("closes the open drawer when the list is refused, and keeps it closed when access returns", async () => {
    await mount();
    await act(async () => (all(`connection-allowances-${CONNECTION.id}`)[0]!.props.onClick as () => void)());
    expect(all("connection-allowances-drawer").length).toBeGreaterThan(0);
    await refreshConnections(refused);
    expect(all("connection-allowances-drawer")).toEqual([]);
    await refreshConnections(failed);
    expect(all("connection-allowances-drawer")).toEqual([]);
    await refreshConnections(listed);
    expect(all("connection-allowances-drawer")).toEqual([]);
  });

  it("keeps the list and its actions hidden after a refusal followed by a failure of another kind", async () => {
    await mount();
    expect(all("new-connection").length).toBeGreaterThan(0);
    await refreshConnections(refused);
    expect(all("connections-denied").length).toBeGreaterThan(0);
    await refreshConnections(failed);
    expect(all("connections-denied").length).toBeGreaterThan(0);
    expect(all("new-connection")).toEqual([]);
    expect(all(`connection-allowances-${CONNECTION.id}`)).toEqual([]);
    await refreshConnections(listed);
    expect(all("connections-denied")).toEqual([]);
    expect(all("new-connection").length).toBeGreaterThan(0);
  });

  it("closes the credential dialog on a refusal, and keeps it closed after a failure of another kind", async () => {
    await mount();
    await act(async () => menuSelect(`replace-credential-${CONNECTION.id}`)());
    expect(all(`replace-credential-dialog-${CONNECTION.id}`).length).toBeGreaterThan(0);
    await refreshConnections(refused);
    expect(all(`replace-credential-dialog-${CONNECTION.id}`)).toEqual([]);
    await refreshConnections(failed);
    expect(all(`replace-credential-dialog-${CONNECTION.id}`)).toEqual([]);
  });

  it("closes an open New connection form on a refusal, and it does not come back", async () => {
    await mount();
    await act(async () => (all("new-connection")[0]!.props.onClick as () => void)());
    expect(all("create-connection-form").length).toBeGreaterThan(0);
    await refreshConnections(refused);
    expect(all("create-connection-form")).toEqual([]);
    await refreshConnections(listed);
    expect(all("create-connection-form")).toEqual([]);
  });

  it("a ?replace= link opens nothing while the list stands refused", async () => {
    await mount();
    await refreshConnections(refused);
    await refreshConnections(failed);
    await act(async () => root.unmount());
    // A page mounted afresh, on the same client, from a ?replace= link.
    const kept = client;
    await act(async () => {
      root = create(
        <QueryClientProvider client={kept}>
          <MemoryRouter initialEntries={[`/o/acme/connections?replace=${CONNECTION.id}`]}>
            <Routes>
              <Route path="/o/:org/connections" element={<ConnectionsPage />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
    });
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
    expect(all("connections-denied").length).toBeGreaterThan(0);
    expect(all(`replace-credential-dialog-${CONNECTION.id}`)).toEqual([]);
  });

  it("keeps it open through a refresh that failed for another reason", async () => {
    await mount();
    await act(async () => (all(`connection-allowances-${CONNECTION.id}`)[0]!.props.onClick as () => void)());
    await refreshConnections(failed);
    expect(all("connection-allowances-drawer").length).toBeGreaterThan(0);
  });
});

describe("an open allowance form when the Connection's allowance list fails to refresh", () => {
  beforeEach(() => {
    fake.capabilities = [...fake.capabilities, "organizations.permissions"];
    fake.api.myOrganizationPermissions = async () => ({ organizationId: "org_a", role: "admin", actions: [] });
    fake.api.listIdentities = async () => ({ items: [], nextCursor: null });
    fake.api.listProjects = async () => ({ items: [], nextCursor: null });
    fake.api.listPlatformDestinations = async () => ({ check: { status: "ok" }, items: [], truncated: false });
    fake.api.listConnectionImportAllowances = async () => ({ items: [], nextCursor: null });
  });
  const settle = async () => {
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
  };
  const listIs = async (answer: () => Promise<unknown>) => {
    fake.api.listConnectionImportAllowances = answer;
    await act(async () => void client.invalidateQueries({ queryKey: moveKeys.connectionAllowances("acme", CONNECTION.id) }));
    await settle();
  };
  const field = () => root.root.find((n) => n.type === "input" && n.props["data-testid"] === "move-application");

  it("drops the list and closes the held form on a refusal right after a failure", async () => {
    await mount();
    await act(async () => (all(`connection-allowances-${CONNECTION.id}`)[0]!.props.onClick as () => void)());
    await act(async () => (all("connection-new-allowance")[0]!.props.onClick as () => void)());
    await settle();
    await listIs(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
    });
    expect(all("move-form-held").length).toBeGreaterThan(0);
    await listIs(async () => {
      throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Permission denied", requestId: "req" });
    });
    expect(all("import-allowance-dialog")).toEqual([]);
    expect(all("connection-allowances-drawer")).toEqual([]);
    expect(all(`connection-allowances-${CONNECTION.id}`)).toEqual([]);
  });

  it("keeps it and its draft, held, through a failure, and closes it on a refusal", async () => {
    await mount();
    await act(async () => (all(`connection-allowances-${CONNECTION.id}`)[0]!.props.onClick as () => void)());
    await act(async () => (all("connection-new-allowance")[0]!.props.onClick as () => void)());
    await settle();
    await act(async () => (field().props.onChange as (e: { target: { value: string } }) => void)({ target: { value: "k4s8w0c0o4kw" } }));
    expect(all("import-allowance-dialog").length).toBeGreaterThan(0);

    await listIs(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
    });
    expect(all("import-allowance-dialog").length).toBeGreaterThan(0);
    expect(all("move-form-held").length).toBeGreaterThan(0);
    expect(field().props.value).toBe("k4s8w0c0o4kw");
    expect(all("import-allowance-submit")[0]!.props.disabled).toBe(true);

    await listIs(async () => ({ items: [], nextCursor: null }));
    expect(all("move-form-held")).toEqual([]);
    expect(field().props.value).toBe("k4s8w0c0o4kw");

    await listIs(async () => {
      throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Permission denied", requestId: "req" });
    });
    expect(all("import-allowance-dialog")).toEqual([]);
  });
});
