// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Environment, Project } from "@varlatch/protocol";

/**
 * Dashboard views as an Organization Viewer sees them: health unavailable
 * when the Contract is unreadable, sensible read-only states on Contract,
 * Values, Access, Audit, Connections and Settings, and write actions hidden.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  capabilities: [] as string[],
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", {
    location: { origin: "https://varlatch.example" },
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    addEventListener: () => {},
    removeEventListener: () => {},
    scrollTo: () => {},
  });
  vi.stubGlobal("matchMedia", () => ({
    matches: true,
    addEventListener: () => {},
    removeEventListener: () => {},
  }));
  vi.stubGlobal("localStorage", {
    getItem: () => null,
    setItem: () => {},
    removeItem: () => {},
  });
  vi.stubGlobal("document", {
    getElementById: () => null,
    querySelector: () => null,
    activeElement: null,
    body: {},
  });
  vi.stubGlobal("CSS", { escape: (s: string) => s });
  vi.stubGlobal("IntersectionObserver", undefined);
});

vi.mock("react-router-dom", async (original) => ({
  ...(await original<typeof import("react-router-dom")>()),
  useBlocker: () => ({ state: "unblocked", proceed: () => {}, reset: () => {} }),
}));
vi.mock("../src/lib/session", () => ({
  useSession: () => ({ api: fake.api, identityId: "idn_viewer", accessChanged: () => {} }),
}));
vi.mock("../src/lib/realtime", () => ({
  useOrgRealtime: () => {},
  useRealtimeConnected: () => false,
  useMirrorInvalidation: () => {},
  useMirrorSignal: () => {},
  useMeSignal: () => {},
  useLiveUpdatesBack: () => {},
}));
vi.mock("../src/lib/tailnetConnection", () => ({
  TailnetUnreachableError: class extends Error {},
  tailnetReadKey: () => "off",
  useTailnetConnection: () => ({ connection: { status: "disconnected" }, client: null }),
}));
vi.mock("../src/shell/Shell", () => ({
  errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)),
  slugify: (s: string) => s.toLowerCase(),
}));
vi.mock("../src/components/Toast", () => ({
  useToast: () => ({ success: () => {}, error: () => {}, info: () => {}, undo: () => {} }),
}));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, title, children, footer, "data-testid": id }: Record<string, React.ReactNode> & { open: boolean; "data-testid"?: string }) =>
    open ? (
      <div data-testid={id}>
        <h2>{title}</h2>
        {children}
        {footer}
      </div>
    ) : null,
  useConfirm: () => async () => false,
  usePrompt: () => async () => null,
}));
vi.mock("../src/features/projects/hooks", async (original) => ({
  ...(await original<typeof import("../src/features/projects/hooks")>()),
  useCapability: (c: string) => fake.capabilities.includes(c),
  useMeta: () => ({ data: { apiMajor: 1, serverVersion: "0.55.0", capabilities: fake.capabilities, syncAdapters: ["github-actions"] } }),
  useOrgName: () => "Acme",
}));
vi.mock("../src/features/security-controls/IncidentFreeze", () => ({
  useFrozen: () => false,
}));
vi.mock("../src/features/security-controls/RefusedDestinationsCard", () => ({
  useRefusedDestinations: () => ({ data: undefined }),
}));

import { VarlatchApiError } from "@varlatch/sdk";
import { ProjectsPage } from "../src/features/projects/ProjectsPage";
import { EnvironmentLayout } from "../src/features/environments/EnvironmentLayout";
import { EditorPage } from "../src/features/environments/EditorPage";
import { ValuesGrid } from "../src/features/projects/ValuesGrid";
import { ContractPage } from "../src/features/projects/ContractPage";
import { SettingsPage } from "../src/features/settings/SettingsPage";
import { AuditPage } from "../src/features/audit/AuditPage";
import { MachinesTab } from "../src/features/access/MachinesTab";
import { RolesTab } from "../src/features/access/RolesTab";
import { GrantsTab } from "../src/features/access/GrantsTab";
import { AdvancedTab } from "../src/features/access/AdvancedTab";
import { ConnectionsPage } from "../src/features/sync/ConnectionsPage";
import type { EnvironmentContext, ProjectContext } from "../src/features/projects/hooks";

const denied = () => new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Not authorized for this action", requestId: "req_1" });
const denyFn = () =>
  vi.fn(async () => {
    throw denied();
  });

const PROJECT: Project = {
  id: "prj_1",
  organizationId: "org_a",
  slug: "api",
  name: "API",
  contractAuthority: "managed",
  activeContractRevisionId: "rev_1",
  createdAt: "2026-10-01T00:00:00.000Z",
};

const DEV_ENV: Environment = {
  id: "env_dev",
  projectId: "prj_1",
  name: "development",
  kind: "shared",
  tier: "development",
  parentEnvironmentId: null,
  ownerIdentityId: null,
  expiresAt: null,
  createdAt: "2026-10-01T00:00:00.000Z",
};

const PROD_ENV: Environment = {
  id: "env_prod",
  projectId: "prj_1",
  name: "production",
  kind: "shared",
  tier: "production",
  parentEnvironmentId: null,
  ownerIdentityId: null,
  expiresAt: null,
  createdAt: "2026-10-01T00:00:00.000Z",
};

let root: ReactTestRenderer;
let client: QueryClient;

async function mount(element: React.ReactElement, initialEntries = ["/o/acme/projects"]) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={initialEntries}>{element}</MemoryRouter>
      </QueryClientProvider>,
      { createNodeMock: () => ({ querySelector: () => null }) },
    );
  });
  for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
}

const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");

function viewerPerms() {
  return vi.fn(async () => ({
    organizationId: "org_a",
    role: "viewer" as const,
    actions: ["organization.read", "project.read"],
  }));
}

beforeEach(() => {
  fake.capabilities = [
    "organizations.permissions",
    "organizations.rename",
    "organizations.delete",
    "projects.rename",
    "projects.delete",
    "sync.targets",
    "audit.filters",
  ];
  fake.api = {
    myOrganizationPermissions: viewerPerms(),
    getOrganization: vi.fn(async () => ({ id: "org_a", slug: "acme", name: "Acme" })),
    listOrganizations: vi.fn(async () => ({ items: [{ id: "org_a", slug: "acme", name: "Acme" }], nextCursor: null })),
    listProjects: vi.fn(async () => ({ items: [PROJECT], nextCursor: null })),
    listEnvironments: vi.fn(async () => ({ items: [DEV_ENV, PROD_ENV], nextCursor: null })),
    getActiveContract: denyFn(),
    effectiveConfiguration: vi.fn(async (_org: string, _project: string, env: string) => ({
      environmentId: env === "development" ? DEV_ENV.id : PROD_ENV.id,
      items: [
        { name: "DATABASE_URL", sensitive: true, source: "self", versionId: "ver_1", value: null },
        { name: "LOG_LEVEL", sensitive: false, source: "self", versionId: "ver_2", value: null },
      ],
      callerView: {
        withheld: [{ name: "LOG_LEVEL", requires: "config.value.read", reason: "no-grant" }],
        unexpanded: [],
      },
    })),
    listSyncTargets: denyFn(),
    listOrgSyncTargets: denyFn(),
    listPlatformConnections: denyFn(),
    listIdentities: denyFn(),
    listGrants: denyFn(),
    listRoles: denyFn(),
    listGroups: denyFn(),
    listTeams: denyFn(),
    listRequirements: denyFn(),
    listCapabilities: denyFn(),
    listAuditEvents: denyFn(),
    listWebhooks: denyFn(),
    listEntryLinks: vi.fn(async () => ({ items: [], nextCursor: null })),
    getInstallationBackups: denyFn(),
    organizationDeletion: vi.fn(async () => null),
  };
});

afterEach(async () => {
  await act(async () => root?.unmount());
});

describe("project summary for a viewer", () => {
  it("shows present item count and health unavailable when the Contract is unreadable, and hides write controls", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/projects" element={<ProjectsPage />} />
      </Routes>,
      ["/o/acme/projects"],
    );
    expect(all("project-row")).toHaveLength(1);
    const unavailable = all("project-health-unavailable");
    expect(unavailable).toHaveLength(1);
    expect(text(unavailable[0]!)).toContain("2 items");
    expect(text(unavailable[0]!)).toContain("health unavailable");
    expect(all("new-project")).toHaveLength(0);
    expect(all("onboarding")).toHaveLength(0);
    // Env pills report unknown health rather than false valid/missing.
    const pills = root.root.findAll((n) => typeof n.type === "string" && n.props["data-env"] !== undefined);
    expect(pills.map((p) => p.props["data-health"])).toEqual(["unknown", "unknown"]);
  });

  it("shows a read-only empty state when there are no projects", async () => {
    fake.api.listProjects = vi.fn(async () => ({ items: [], nextCursor: null }));
    await mount(
      <Routes>
        <Route path="/o/:org/projects" element={<ProjectsPage />} />
      </Routes>,
      ["/o/acme/projects"],
    );
    expect(all("projects-empty")).toHaveLength(1);
    expect(all("new-project")).toHaveLength(0);
    expect(all("onboarding")).toHaveLength(0);
  });
});

describe("environment header for a viewer", () => {
  it("shows health unavailable instead of valid when the Contract is unreadable, and hides delete", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div data-testid="env-child" />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development"],
    );
    const health = all("environment-health");
    expect(health).toHaveLength(1);
    expect(text(health[0]!)).toBe("health unavailable");
    expect(health[0]!.props["data-health"]).toBe("unavailable");
    expect(all("environment-menu")).toHaveLength(0);
    expect(text(root.root)).toContain("2 items");
  });

  it("shows missing count when the Contract is readable and a required item is absent", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "member" as const,
      actions: ["organization.read", "project.read"],
    }));
    fake.api.getActiveContract = vi.fn(async () => ({
      id: "rev_1",
      contract: {
        items: [
          { name: "DATABASE_URL", sensitive: true, required: { kind: "always" } },
          { name: "MISSING_KEY", sensitive: false, required: { kind: "always" } },
        ],
      },
    }));
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development"],
    );
    const health = all("environment-health");
    expect(health).toHaveLength(1);
    expect(text(health[0]!)).toBe("1 missing");
    expect(health[0]!.props["data-health"]).toBe("missing");
    expect(all("environment-menu")).toHaveLength(1);
  });
});

describe("values grid and Contract page for a viewer", () => {
  function WithProjectContext({ project = PROJECT, children }: { project?: Project; children: React.ReactNode }) {
    const context: ProjectContext = { org: "acme", project, environments: [DEV_ENV, PROD_ENV] };
    return (
      <Routes>
        <Route path="/o/:org/p/:project/*" element={<Outlet context={context} />}>
          <Route index element={children} />
        </Route>
      </Routes>
    );
  }

  it("shows health unavailable on grid columns, withheld non-secret values, and hides AddItemForm", async () => {
    await mount(
      <WithProjectContext>
        <ValuesGrid />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );
    expect(text(all("column-status-development")[0]!)).toBe("health unavailable");
    expect(text(all("column-status-production")[0]!)).toBe("health unavailable");
    expect(text(root.root)).toContain("set · value hidden");
    // No add-item form footer for a viewer.
    expect(root.root.findAll((n) => n.type === "tfoot")).toHaveLength(0);
  });

  it("shows permission-denied on Contract page for both managed and git projects", async () => {
    await mount(
      <WithProjectContext project={{ ...PROJECT, contractAuthority: "managed" }}>
        <ContractPage />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );
    expect(all("contract-denied")).toHaveLength(1);
    expect(text(all("contract-denied")[0]!)).toContain("You do not have access to read this contract");
    await act(async () => root.unmount());

    await mount(
      <WithProjectContext project={{ ...PROJECT, contractAuthority: "git" }}>
        <ContractPage />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );
    expect(all("contract-denied")).toHaveLength(1);
    expect(text(all("contract-denied")[0]!)).toContain("schema also lives in the repository");
  });
});

describe("hidden write actions across Settings, Audit, Access and Connections for a viewer", () => {
  it("Settings shows read-only organization name and hides rename and delete forms", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/settings" element={<SettingsPage />} />
      </Routes>,
      ["/o/acme/settings"],
    );
    expect(all("org-name")).toHaveLength(0);
    expect(all("save-org-name")).toHaveLength(0);
    expect(all("delete-org")).toHaveLength(0);
    expect(text(all("settings-organization")[0]!)).toContain("Acme");
    expect(text(all("settings-danger")[0]!)).toContain("Only an admin of this organization can delete it.");
  });

  it("Audit hides Export NDJSON and webhooks and shows audit-denied", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/audit" element={<AuditPage />} />
      </Routes>,
      ["/o/acme/audit"],
    );
    expect(all("audit-export")).toHaveLength(0);
    expect(all("webhooks-section")).toHaveLength(0);
    expect(all("audit-denied")).toHaveLength(1);
  });

  it("Access tabs show denied states and hide write buttons", async () => {
    await mount(<MachinesTab org="acme" onGrant={() => {}} />);
    expect(all("machines-denied")).toHaveLength(1);
    expect(all("new-machine")).toHaveLength(0);
    await act(async () => root.unmount());

    await mount(<RolesTab org="acme" />);
    expect(all("roles-denied")).toHaveLength(1);
    expect(all("new-role")).toHaveLength(0);
    await act(async () => root.unmount());

    await mount(<GrantsTab org="acme" />);
    expect(all("grants-denied")).toHaveLength(1);
    expect(all("grants-section")).toHaveLength(0);
    await act(async () => root.unmount());

    await mount(<AdvancedTab org="acme" />);
    expect(all("requirements-denied")).toHaveLength(1);
    expect(all("capabilities-denied")).toHaveLength(1);
    expect(all("add-requirement")).toHaveLength(0);
  });

  it("Connections shows permission-denied and hides New connection", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/connections" element={<ConnectionsPage />} />
      </Routes>,
      ["/o/acme/connections"],
    );
    expect(all("connections-denied")).toHaveLength(1);
    expect(all("new-connection")).toHaveLength(0);
  });

  it("Environment editor hides write actions and does not misreport items as outside the contract", async () => {
    fake.capabilities = [...fake.capabilities, "values.totp", "values.entry-links"];
    const envContext: EnvironmentContext = {
      org: "acme",
      project: PROJECT,
      environments: [DEV_ENV, PROD_ENV],
      environment: DEV_ENV,
    };
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<Outlet context={envContext} />}>
          <Route index element={<EditorPage />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development?item=LOG_LEVEL"],
    );
    expect(all("edit-LOG_LEVEL")).toHaveLength(0);
    expect(all("add-code")).toHaveLength(0);
    expect(all("panel-edit")).toHaveLength(0);
    expect(all("panel-contract-unreadable")).toHaveLength(1);
    expect(text(root.root)).not.toContain("Not in the contract");
  });
});
