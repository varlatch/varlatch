// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Outlet, Route, Routes, useNavigate, useParams } from "react-router-dom";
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
  toastErrors: [] as { title: string; description?: string }[],
  toastSuccesses: [] as string[],
  confirmResult: false,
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
  useToast: () => ({
    success: (title: string) => fake.toastSuccesses.push(title),
    error: (title: string, opts?: { description?: string }) => fake.toastErrors.push({ title, description: opts?.description }),
    info: () => {},
    undo: () => {},
  }),
}));
// Drawers portal to document.body, which react-test-renderer has none of:
// render them in place.
vi.mock("../src/components/Drawer", async (original) => ({
  ...(await original<typeof import("../src/components/Drawer")>()),
  Drawer: ({ open, children, footer, "data-testid": testId }: { open: boolean; children: React.ReactNode; footer?: React.ReactNode; "data-testid"?: string }) =>
    open ? (
      <div data-testid={testId}>
        {children}
        {footer}
      </div>
    ) : null,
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
  useConfirm: () => async () => fake.confirmResult,
  usePrompt: () => async () => null,
}));
vi.mock("../src/features/projects/hooks", async (original) => ({
  ...(await original<typeof import("../src/features/projects/hooks")>()),
  useCapability: (c: string) => fake.capabilities.includes(c),
  useMeta: () => ({
    data: {
      apiMajor: 1,
      serverVersion: "0.55.0",
      capabilities: fake.capabilities,
      syncAdapters: ["github-actions"],
      semanticsVersions: [1, 2, 3],
    },
  }),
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
import { ProjectLayout } from "../src/features/projects/ProjectLayout";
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
import { keys, type EnvironmentContext, type ProjectContext } from "../src/features/projects/hooks";
import { myPermissionsKey } from "../src/features/security-controls/keys";
import { allByTestId, createTestQueryClient, deniedError, flush, textOfNode } from "./harness";

const denied = () => deniedError();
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
  client = createTestQueryClient();
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={initialEntries}>{element}</MemoryRouter>
      </QueryClientProvider>,
      { createNodeMock: () => ({ querySelector: () => null, focus: () => {} }) },
    );
  });
  await flush(4);
}

const all = (id: string) => allByTestId(root, id);
const text = textOfNode;

function viewerPerms() {
  return vi.fn(async () => ({
    organizationId: "org_a",
    role: "viewer" as const,
    actions: ["organization.read", "project.read"],
  }));
}

beforeEach(() => {
  fake.confirmResult = false;
  fake.toastErrors = [];
  fake.toastSuccesses = [];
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
  it("shows health unavailable instead of valid when the Contract is unreadable, and distinguishes 500 load failures", async () => {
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
    expect(health[0]!.props.title).toContain("does not include reading the contract");
    // Delete stays reachable because environment.manage / project.manage can be granted per resource.
    expect(all("environment-menu")).toHaveLength(1);
    expect(text(root.root)).toContain("2 items");
    await act(async () => root.unmount());

    // A 500 load failure reports load failure, not missing permission.
    fake.api.getActiveContract = vi.fn(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req_2" });
    });
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development"],
    );
    const errHealth = all("environment-health")[0]!;
    expect(text(errHealth)).toBe("health unavailable");
    expect(errHealth.props.title).toContain("could not be loaded");
    expect(errHealth.props.title).not.toContain("does not include reading");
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

describe("values grid, Contract page and scoped Grants", () => {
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

  it("shows health unavailable on grid columns and omits the Missing filter while Contract is loading or denied", async () => {
    let resolveContract!: (v: unknown) => void;
    fake.api.getActiveContract = vi.fn(() => new Promise((resolve) => (resolveContract = resolve)));

    await mount(
      <WithProjectContext>
        <ValuesGrid />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );
    // Values arrived before the Contract response: must show health unavailable, never valid, and omit Missing filter.
    expect(text(all("column-status-development")[0]!)).toBe("health unavailable");
    expect(text(all("column-status-production")[0]!)).toBe("health unavailable");
    expect(all("segment-missing")).toHaveLength(0);

    // Once the Contract resolves with a missing required item, health and Missing filter appear.
    await act(async () =>
      resolveContract({
        id: "rev_1",
        semanticsVersion: 3,
        contract: {
          items: [
            { name: "DATABASE_URL", type: "string", sensitive: true, required: { kind: "always" } },
            { name: "REQUIRED_NEW", type: "string", sensitive: false, required: { kind: "always" } },
          ],
        },
      }),
    );
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
    expect(text(all("column-status-development")[0]!)).toBe("1 missing");
    expect(all("segment-missing")).toHaveLength(1);
    await act(async () => root.unmount());

    // After a 403 denial: health unavailable, withheld values, and no misleading Missing filter.
    fake.api.getActiveContract = denyFn();
    await mount(
      <WithProjectContext>
        <ValuesGrid />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );
    expect(text(all("column-status-development")[0]!)).toBe("health unavailable");
    expect(text(all("column-status-production")[0]!)).toBe("health unavailable");
    expect(all("segment-missing")).toHaveLength(0);
    expect(text(root.root)).toContain("set · value hidden");
    expect(text(root.root)).not.toContain("Nothing is missing");
  });

  it("lets a viewer with config.value.write on development save there while surfacing refusal on ungranted production", async () => {
    const applyChangeSet = vi.fn(async (_org: string, _project: string, env: string) => {
      if (env === "production") throw denied();
      return { applied: 1 };
    });
    fake.api.applyChangeSet = applyChangeSet;
    await mount(
      <WithProjectContext>
        <ValuesGrid />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );

    // Draft a new item in development (granted) and save -> succeeds.
    await act(async () => all("add-name")[0]!.props.onChange({ target: { value: "NEW_DEV_KEY" } }));
    await act(async () => all("add-value")[0]!.props.onChange({ target: { value: "ok" } }));
    await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
    await act(async () => all("review-save")[0]!.props.onClick());
    await act(async () => all("commit-changes")[0]!.props.onClick());
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
    expect(applyChangeSet).toHaveBeenCalledWith("acme", "api", "development", expect.anything(), expect.anything());
    expect(all("editor-error")).toHaveLength(0);

    // Draft an item in production (ungranted) and save -> server refusal surfaces clearly.
    const envSelect = root.root.find((n) => n.props["data-testid"] === "add-env");
    await act(async () => envSelect.props.onChange("production"));
    await act(async () => all("add-name")[0]!.props.onChange({ target: { value: "NEW_PROD_KEY" } }));
    await act(async () => all("add-value")[0]!.props.onChange({ target: { value: "nope" } }));
    await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
    await act(async () => all("review-save")[0]!.props.onClick());
    await act(async () => all("production-confirm")[0]!.props.onChange({ target: { value: "production" } }));
    await act(async () => all("commit-changes")[0]!.props.onClick());
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
    expect(applyChangeSet).toHaveBeenCalledWith("acme", "api", "production", expect.anything(), expect.anything());
    expect(text(all("editor-error")[0]!)).toContain("Not authorized for this action");
  });

  it("keeps project-level rename, delete and new-environment reachable for a member with project-scoped project.manage", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "member" as const,
      // Org-level project.manage is denied, but the member can hold a project-scoped Grant.
      actions: ["organization.read", "project.read"],
    }));
    await mount(
      <Routes>
        <Route path="/o/:org/projects" element={<ProjectsPage />} />
      </Routes>,
      ["/o/acme/projects"],
    );
    // Org-level New project stays hidden (no project Grant can create a project).
    expect(all("new-project")).toHaveLength(0);
    // Project row menu keeps per-project actions reachable.
    const rowMenu = root.root.find((n) => n.props["data-testid"] === "project-menu");
    const rowIds = (rowMenu.props.items as { "data-testid"?: string }[]).map((i) => i["data-testid"]);
    expect(rowIds).toEqual(["menu-open-project", "menu-new-environment", "menu-rename-project", "menu-delete-project"]);
    await act(async () => root.unmount());

    // ProjectLayout header menu also keeps New environment, Rename and Delete reachable.
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project" element={<ProjectLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api"],
    );
    const headerMenu = root.root.find((n) => n.props["data-testid"] === "project-header-menu");
    const headerIds = (headerMenu.props.items as { "data-testid"?: string }[]).map((i) => i["data-testid"]);
    expect(headerIds).toEqual(["header-new-environment", "header-rename-project", "header-delete-project"]);
  });

  it("lets a new managed project add and publish its first Contract item using the newest rules version", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin" as const,
      actions: ["organization.read", "organization.manage", "project.read", "project.manage"],
    }));
    const pushContractRevision = vi.fn(async () => ({
      id: "rev_first",
      semanticsVersion: 3,
      contract: { schemaVersion: 1, items: [{ name: "PORT", type: "integer", sensitive: false, required: { kind: "always" } }] },
      createdAt: "2026-10-01T00:00:00.000Z",
    }));
    const activateContractRevision = vi.fn(async () => ({ id: "rev_first" }));
    fake.api.pushContractRevision = pushContractRevision;
    fake.api.activateContractRevision = activateContractRevision;

    const freshProject: Project = { ...PROJECT, slug: "fresh", name: "Fresh", activeContractRevisionId: null };
    await mount(
      <WithProjectContext project={freshProject}>
        <ContractPage />
      </WithProjectContext>,
      ["/o/acme/p/fresh"],
    );
    expect(fake.api.getActiveContract).not.toHaveBeenCalled();
    expect(all("managed-editor")).toHaveLength(1);
    expect(all("integer-unavailable")).toHaveLength(0);

    // Add an integer item (requires rules version 3) and publish the first revision.
    await act(async () => all("contract-item-name")[0]!.props.onChange({ target: { value: "PORT" } }));
    const typeSelect = root.root.find((n) => n.props["data-testid"] === "contract-item-type");
    await act(async () => typeSelect.props.onChange("integer"));
    await act(async () => all("contract-add-item")[0]!.props.onClick());
    await act(async () => all("contract-publish")[0]!.props.onClick());
    await act(async () => all("contract-publish-ack")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("contract-publish-confirm")[0]!.props.onClick());
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));

    expect(pushContractRevision).toHaveBeenCalledWith("acme", "fresh", {
      contract: {
        schemaVersion: 1,
        items: [expect.objectContaining({ name: "PORT", type: "integer", sensitive: false })],
      },
    });
    expect(activateContractRevision).toHaveBeenCalledWith("acme", "fresh", "rev_first");
  });

  it("supports a read-only Contract Grant and a publishing Contract Grant on separate projects for a viewer", async () => {
    const baseRevision = {
      id: "rev_1",
      semanticsVersion: 2,
      contract: {
        schemaVersion: 1,
        items: [{ name: "API_HOST", type: "string", sensitive: false, required: { kind: "always" } }],
      },
      createdAt: "2026-10-01T00:00:00.000Z",
    };
    fake.api.getActiveContract = vi.fn(async () => baseRevision);

    // Project A: read-only Grant (contract.read only) -> reads Contract; publish / move rules surface server 403.
    fake.api.pushContractRevision = denyFn();
    const readonlyProject: Project = { ...PROJECT, id: "prj_ro", slug: "ro-app", name: "RO App" };
    await mount(
      <WithProjectContext project={readonlyProject}>
        <ContractPage />
      </WithProjectContext>,
      ["/o/acme/p/ro-app"],
    );
    expect(all("contract-denied")).toHaveLength(0);
    expect(all("managed-editor")).toHaveLength(1);
    expect(all("move-rules")).toHaveLength(1);
    await act(async () => all("move-rules")[0]!.props.onClick());
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
    expect(fake.toastErrors.some((t) => t.title === "Could not push the revision" && t.description?.includes("Not authorized"))).toBe(true);
    // Publishing an edit is refused too, and the refusal is shown.
    fake.toastErrors = [];
    await act(async () => all("contract-add")[0]!.props.onClick());
    await act(async () => all("contract-item-name")[0]!.props.onChange({ target: { value: "RO_FLAG" } }));
    await act(async () => all("contract-add-item")[0]!.props.onClick());
    await act(async () => all("contract-publish")[0]!.props.onClick());
    await act(async () => all("contract-publish-ack")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("contract-publish-confirm")[0]!.props.onClick());
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
    expect(fake.toastErrors.some((t) => t.title === "Could not publish the revision" && t.description?.includes("Not authorized"))).toBe(true);
    await act(async () => root.unmount());

    // Project B: publishing Grant (contract.read + contract.submit + contract.activate) -> edits, publishes and moves rules.
    fake.toastErrors = [];
    const pushContractRevision = vi.fn(async () => ({ ...baseRevision, id: "rev_2", semanticsVersion: 3 }));
    const activateContractRevision = vi.fn(async () => ({ id: "rev_2" }));
    fake.api.pushContractRevision = pushContractRevision;
    fake.api.activateContractRevision = activateContractRevision;
    const writableProject: Project = { ...PROJECT, id: "prj_rw", slug: "rw-app", name: "RW App" };
    await mount(
      <WithProjectContext project={writableProject}>
        <ContractPage />
      </WithProjectContext>,
      ["/o/acme/p/rw-app"],
    );
    await act(async () => all("contract-add")[0]!.props.onClick());
    await act(async () => all("contract-item-name")[0]!.props.onChange({ target: { value: "NEW_FLAG" } }));
    await act(async () => all("contract-add-item")[0]!.props.onClick());
    await act(async () => all("contract-publish")[0]!.props.onClick());
    await act(async () => all("contract-publish-ack")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("contract-publish-confirm")[0]!.props.onClick());
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
    expect(pushContractRevision).toHaveBeenCalledWith(
      "acme",
      "rw-app",
      expect.objectContaining({
        contract: expect.objectContaining({
          items: expect.arrayContaining([expect.objectContaining({ name: "NEW_FLAG" })]),
        }),
      }),
    );
    expect(activateContractRevision).toHaveBeenCalledWith("acme", "rw-app", "rev_2");
  });

  it("puts a setting back on Cancel, and does not publish past one that is still being typed", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin" as const,
      actions: ["organization.read", "project.read", "project.manage"],
    }));
    fake.api.getActiveContract = vi.fn(async () => ({
      id: "rev_1",
      semanticsVersion: 3,
      contract: { schemaVersion: 1, items: [{ name: "API_HOST", type: "url", sensitive: true, required: { kind: "always" } }] },
      createdAt: "2026-10-01T00:00:00.000Z",
    }));
    fake.api.pushContractRevision = vi.fn();
    await mount(
      <WithProjectContext>
        <ContractPage />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );
    const click = (id: string) => act(async () => all(id)[0]!.props.onClick());
    const button = (label: string) => root.root.find((n) => n.type === "button" && text(n) === label);
    expect(text(all("contract-items")[0]!)).toContain("Secret URL, always required");
    await click("edit-item-API_HOST");
    const secret = root.root.find((n) => n.props["data-testid"] === "row-secret-API_HOST" && n.props.options);
    await act(async () => secret.props.onChange("no"));
    expect(all("contract-draft-bar")).toHaveLength(1);
    await act(async () => button("Cancel").props.onClick());
    expect(all("contract-draft-bar")).toHaveLength(0);

    await click("edit-item-API_HOST");
    await act(async () => all("row-description-API_HOST")[0]!.props.onChange({ target: { value: "Where the API is" } }));
    await click("contract-add");
    await act(async () => all("contract-item-name")[0]!.props.onChange({ target: { value: "HALF_TYPED" } }));
    await click("contract-publish");
    expect(fake.api.pushContractRevision).not.toHaveBeenCalled();
    expect(fake.toastErrors[0]!.title).toContain("HALF_TYPED is not in the list yet");
    // Without a name yet, it stays in view and counts as well.
    await act(async () => all("contract-item-name")[0]!.props.onChange({ target: { value: "" } }));
    await act(async () => all("contract-item-description")[0]!.props.onChange({ target: { value: "For billing" } }));
    await click("edit-item-API_HOST");
    expect(all("contract-item-description")[0]!.props.value).toBe("For billing");
    await click("contract-publish");
    expect(fake.api.pushContractRevision).not.toHaveBeenCalled();
  });

  it("follows a newer revision once a changed setting is put back, and shows what a changed one would undo", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin" as const,
      actions: ["organization.read", "project.read", "project.manage"],
    }));
    const item = (name: string, sensitive = false) => ({ name, type: "string", sensitive, required: { kind: "always" } });
    const revision = (id: string, items: unknown[]) => ({ id, semanticsVersion: 3, contract: { schemaVersion: 1, items }, createdAt: "2026-10-01T00:00:00.000Z" });
    fake.api.getActiveContract = vi.fn(async () => revision("rev_1", [item("A"), item("B")]));
    await mount(
      <WithProjectContext>
        <ContractPage />
      </WithProjectContext>,
      ["/o/acme/p/api"],
    );
    const click = (id: string) => act(async () => all(id)[0]!.props.onClick());
    const type = (value: string) => act(async () => all("row-description-A")[0]!.props.onChange({ target: { value } }));
    const stale = () => text(root.root).includes("Someone published a newer revision");
    await click("edit-item-A");
    await type("x");
    // Someone else makes B a secret and adds C.
    fake.api.getActiveContract = vi.fn(async () => revision("rev_2", [item("A"), item("B", true), item("C")]));
    await act(async () => client.invalidateQueries());
    await flush(4);
    expect(stale()).toBe(true);
    await click("contract-view-diff");
    expect(text(all("contract-diff")[0]!)).toContain("secret");
    expect(text(all("contract-diff")[0]!)).toContain("removed from the contract");
    await act(async () => root.root.find((n) => n.type === "button" && text(n) === "Cancel").props.onClick());
    await flush(2);
    expect(stale()).toBe(false);
    expect(all("edit-item-C")).toHaveLength(1);
    expect(text(all("contract-items")[0]!)).toContain("Secret text, always required");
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

  it("Environment editor omits Missing filter on Contract denial and distinguishes 403 from load failures in ItemPanel", async () => {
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
    expect(all("segment-missing")).toHaveLength(0);
    expect(all("panel-contract-unreadable")).toHaveLength(1);
    expect(text(all("panel-contract-unreadable")[0]!)).toBe("Your access does not include reading the contract.");
    expect(text(root.root)).not.toContain("Not in the contract");
    await act(async () => root.unmount());

    // A 500 error shows a neutral load-failure message, not missing permission.
    fake.api.getActiveContract = vi.fn(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req_3" });
    });
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<Outlet context={envContext} />}>
          <Route index element={<EditorPage />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development?item=LOG_LEVEL"],
    );
    expect(all("segment-missing")).toHaveLength(0);
    expect(all("panel-contract-unreadable")).toHaveLength(0);
    expect(all("panel-contract-error")).toHaveLength(1);
    expect(text(all("panel-contract-error")[0]!)).toBe("The contract could not be loaded.");
  });
});

describe("review round 2", () => {
  const settle = async () => {
    for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
  };
  const byProp = (id: string) => root.root.find((n) => n.props["data-testid"] === id);
  const failed = () => new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req_9" });
  const adminPerms = () =>
    vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin" as const,
      actions: ["organization.read", "project.read", "identity.read", "policy.read", "policy.manage"],
    }));

  it("keeps creation for a policy manager without policy.read, and gates only the lists", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "member" as const,
      actions: ["organization.read", "project.read", "identity.read", "policy.manage"],
    }));
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_eve", name: "Eve", kind: "human", disabled: false, orgRole: "member", removedAt: null }],
      nextCursor: null,
    }));

    await mount(<GrantsTab org="acme" />);
    expect(all("grants-section")).toHaveLength(1);
    expect(all("grants-denied")).toHaveLength(1);
    // The builder offers the people identity.read lists.
    const subjects = (byProp("grant-subject").props.options as { value: string }[]).map((o) => o.value);
    expect(subjects).toEqual(["idn:idn_eve"]);
    await act(async () => root.unmount());

    await mount(<RolesTab org="acme" />);
    expect(all("new-role")).toHaveLength(1);
    expect(all("new-group")).toHaveLength(1);
    expect(all("new-team")).toHaveLength(1);
    expect(all("roles-denied")).toHaveLength(1);
    expect(all("groups-denied")).toHaveLength(1);
    expect(all("teams-denied")).toHaveLength(1);
    await act(async () => root.unmount());

    await mount(<AdvancedTab org="acme" />);
    expect(all("add-requirement")).toHaveLength(1);
    expect(all("requirements-denied")).toHaveLength(1);
  });

  it("drops cached policy rows, editors and builder options when policy.read is revoked", async () => {
    let actions = ["organization.read", "project.read", "identity.read", "policy.read", "policy.manage"];
    fake.api.myOrganizationPermissions = vi.fn(async () => ({ organizationId: "org_a", role: "member" as const, actions }));
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_eve", name: "Eve", kind: "human", disabled: false, orgRole: "member", removedAt: null }],
      nextCursor: null,
    }));
    fake.api.listGrants = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listRoles = vi.fn(async () => ({ items: [{ id: "rol_deploy", name: "deployer", actions: ["project.read"] }], nextCursor: null }));
    fake.api.listGroups = vi.fn(async () => ({ items: [{ id: "grp_ops", name: "ops" }], nextCursor: null }));
    fake.api.listTeams = vi.fn(async () => ({ items: [{ id: "tem_web", name: "web" }], nextCursor: null }));
    const revoke = async () => {
      actions = ["organization.read", "project.read", "identity.read", "policy.manage"];
      await act(async () => void client.invalidateQueries({ queryKey: myPermissionsKey("acme") }));
      await settle();
    };

    // Roles & teams: rows and an open editor of an existing role go; New stays.
    await mount(<RolesTab org="acme" />);
    await settle();
    expect(root.root.findAll((n) => n.props["data-role"] === "deployer")).toHaveLength(1);
    await act(async () => byProp("open-role-rol_deploy").props.onClick());
    expect(all("role-drawer")).toHaveLength(1);
    await revoke();
    expect(root.root.findAll((n) => n.props["data-role"] === "deployer")).toHaveLength(0);
    expect(root.root.findAll((n) => n.props["data-group"] === "ops")).toHaveLength(0);
    expect(root.root.findAll((n) => n.props["data-team"] === "web")).toHaveLength(0);
    expect(all("role-drawer")).toHaveLength(0);
    expect(all("roles-denied")).toHaveLength(1);
    expect(all("new-role")).toHaveLength(1);
    await act(async () => root.unmount());

    // Grants builder: cached roles, groups and teams stop being offered.
    actions = ["organization.read", "project.read", "identity.read", "policy.read", "policy.manage"];
    await mount(<GrantsTab org="acme" />);
    await settle();
    const values = (id: string) => (byProp(id).props.options as { value: string }[]).map((o) => o.value);
    expect(values("grant-subject")).toEqual(["idn:idn_eve", "grp:grp_ops", "grp:tem_web"]);
    expect(values("grant-permission")).toContain("role:rol_deploy");
    expect(values("grant-scope")).toContain("team:tem_web");
    await revoke();
    expect(values("grant-subject")).toEqual(["idn:idn_eve"]);
    expect(values("grant-permission")).not.toContain("role:rol_deploy");
    expect(values("grant-scope")).not.toContain("team:tem_web");
  });

  it("preselects a ?subject= only when the caller can see it", async () => {
    let actions = ["organization.read", "project.read", "policy.read", "policy.manage"];
    fake.api.myOrganizationPermissions = vi.fn(async () => ({ organizationId: "org_a", role: "member" as const, actions }));
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_eve", name: "Eve", kind: "human", disabled: false, orgRole: "member", removedAt: null }],
      nextCursor: null,
    }));
    fake.api.listGrants = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.createGrant = vi.fn();
    const url = ["/o/acme/access?tab=grants&subject=idn_eve"];

    // identity.read denied: the people are not listed, and Eve is not chosen.
    await mount(<GrantsTab org="acme" />, url);
    await settle();
    expect((byProp("grant-subject").props.options as { value: string }[]).map((o) => o.value)).toEqual([]);
    expect(byProp("grant-subject").props.value).toBe("");
    expect(byProp("create-grant").props.disabled).toBe(true);
    await act(async () => root.unmount());

    // With identity.read, the same link chooses her.
    actions = ["organization.read", "project.read", "identity.read", "policy.read", "policy.manage"];
    await mount(<GrantsTab org="acme" />, url);
    await settle();
    expect(byProp("grant-subject").props.value).toBe("idn:idn_eve");
    expect(byProp("create-grant").props.disabled).toBe(false);
  });

  it("says a list failed to load, not that it is empty, and loads it again on request", async () => {
    fake.api.myOrganizationPermissions = adminPerms();
    fake.api.listIdentities = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listGrants = vi.fn(async () => {
      throw failed();
    });
    fake.api.listRoles = vi.fn(async () => {
      throw failed();
    });
    fake.api.listGroups = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listTeams = vi.fn(async () => ({ items: [], nextCursor: null }));

    await mount(<GrantsTab org="acme" />);
    expect(all("grants-load-failed")).toHaveLength(1);
    expect(text(root.root)).not.toContain("No grants yet");
    fake.api.listGrants = vi.fn(async () => ({ items: [], nextCursor: null }));
    await act(async () => byProp("grants-load-failed-retry").props.onClick());
    await settle();
    expect(all("grants-load-failed")).toHaveLength(0);
    expect(text(root.root)).toContain("No grants yet");
    await act(async () => root.unmount());

    await mount(<RolesTab org="acme" />);
    expect(all("roles-load-failed")).toHaveLength(1);
    expect(text(root.root)).not.toContain("No roles yet");
    fake.api.listRoles = vi.fn(async () => ({ items: [], nextCursor: null }));
    await act(async () => byProp("roles-load-failed-retry").props.onClick());
    await settle();
    expect(all("roles-load-failed")).toHaveLength(0);
    expect(text(root.root)).toContain("No roles yet");
    await act(async () => root.unmount());

    fake.api.listRequirements = vi.fn(async () => {
      throw failed();
    });
    await mount(<AdvancedTab org="acme" />);
    expect(all("requirements-load-failed")).toHaveLength(1);
    expect(text(root.root)).not.toContain("No network requirements");
  });

  it("reports a refused capability revocation", async () => {
    fake.api.myOrganizationPermissions = adminPerms();
    fake.api.listIdentities = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listRequirements = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listCapabilities = vi.fn(async () => ({
      items: [
        {
          id: "cap_1",
          agentIdentityId: "idn_agent",
          brokerIdentityId: "idn_broker",
          runId: "run_1",
          items: ["STRIPE_KEY"],
          destinations: [],
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          revokedAt: null,
        },
      ],
      nextCursor: null,
    }));
    fake.api.revokeCapability = denyFn();
    fake.confirmResult = true;

    await mount(<AdvancedTab org="acme" />);
    await act(async () => byProp("capability-project").props.onChange("api"));
    await settle();
    await act(async () => byProp("capability-environment").props.onChange("production"));
    await settle();
    await act(async () => byProp("revoke-capability-cap_1").props.onClick());
    await settle();
    expect(fake.api.revokeCapability).toHaveBeenCalledWith("acme", "api", "production", "cap_1");
    expect(fake.toastErrors).toContainEqual({ title: "Could not revoke the capability", description: "Not authorized for this action" });
  });

  it("stops reporting project health from a cached Contract once a refresh fails", async () => {
    fake.api.myOrganizationPermissions = adminPerms();
    fake.api.getActiveContract = vi.fn(async () => ({
      id: "rev_1",
      contract: { items: [{ name: "DATABASE_URL", sensitive: true, required: { kind: "always" } }] },
    }));
    await mount(
      <Routes>
        <Route path="/o/:org/projects" element={<ProjectsPage />} />
      </Routes>,
      ["/o/acme/projects"],
    );
    expect(all("project-health-unavailable")).toHaveLength(0);
    const pills = () => root.root.findAll((n) => typeof n.type === "string" && n.props["data-env"] !== undefined);
    expect(pills().map((p) => p.props["data-health"])).not.toContain("unknown");

    for (const [error, title] of [
      [denied(), "Your access does not include reading the contract"],
      [failed(), "The contract could not be loaded"],
    ] as const) {
      fake.api.getActiveContract = vi.fn(async () => {
        throw error;
      });
      await act(async () => void client.invalidateQueries({ queryKey: keys.contract("acme", "api") }));
      await settle();
      const unavailable = all("project-health-unavailable");
      expect(unavailable).toHaveLength(1);
      expect(unavailable[0]!.props.title).toContain(title);
      expect(pills().map((p) => p.props["data-health"])).toEqual(["unknown", "unknown"]);
    }
  });
});

describe("a page's own state", () => {
  // Drafts live in the page that holds them. The router keeps a page mounted
  // when only the project or the environment in its path changes.
  function Page() {
    const { project, env } = useParams();
    const [openedFor] = React.useState(`${project}/${env}`);
    const navigate = useNavigate();
    return (
      <button data-testid="probe" onClick={(to: unknown) => navigate(String(to))}>
        {openedFor}
      </button>
    );
  }
  const go = async (to: string) => {
    await act(async () => all("probe")[0]!.props.onClick(to));
    for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
  };

  it("does not follow to another environment or project", async () => {
    fake.api.listProjects = vi.fn(async () => ({ items: [PROJECT, { ...PROJECT, id: "prj_2", slug: "web" }], nextCursor: null }));
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project" element={<ProjectLayout />}>
          <Route index element={<Page />} />
        </Route>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<Page />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development"],
    );
    expect(text(all("probe")[0]!)).toBe("api/development");
    await go("/o/acme/p/api/e/production");
    expect(text(all("probe")[0]!)).toBe("api/production");
    await go("/o/acme/p/api");
    await go("/o/acme/p/web");
    expect(text(all("probe")[0]!)).toBe("web/undefined");
  });
});

describe("Move apps in on a grant", () => {
  const settle = async () => {
    for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
  };
  const byProp = (id: string) => root.root.find((n) => n.props["data-testid"] === id);
  const envGrant = {
    id: "grt_env",
    organizationId: "org_a",
    subjectIdentityId: "idn_eve",
    subjectGroupId: null,
    scope: { kind: "environments", projectId: "prj_1", selector: { kind: "tier", tier: "production" } },
    actions: ["project.read"],
    roleId: null,
    createdAt: "2026-12-01T00:00:00.000Z",
  };
  beforeEach(() => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin" as const,
      actions: ["organization.read", "project.read", "identity.read", "policy.read", "policy.manage"],
    }));
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_eve", name: "Eve", kind: "human", disabled: false, orgRole: "member", removedAt: null }],
      nextCursor: null,
    }));
    fake.api.listGrants = vi.fn(async () => ({ items: [envGrant], nextCursor: null }));
    fake.api.listRoles = vi.fn(async () => ({
      items: [
        { id: "rol_mover", name: "mover", actions: ["project.read", "config.sync.import"] },
        { id: "rol_reader", name: "reader", actions: ["project.read"] },
      ],
      nextCursor: null,
    }));
    fake.api.replaceGrant = vi.fn(async () => envGrant);
  });

  it("refuses an edit that adds it to an environments grant, as creation does", async () => {
    await mount(<GrantsTab org="acme" />, ["/o/acme/access?tab=grants"]);
    await settle();
    await act(async () => byProp("edit-grant-grt_env").props.onClick());
    expect(root.root.findAll((n) => n.props["data-testid"] === "edit-grant-import-scope-grt_env")).toHaveLength(0);
    expect(byProp("save-grant-grt_env").props.disabled).toBe(false);

    // Ticking Move apps in on the action picker.
    const tick = root.root.find((n) => n.props["data-edit-grant-action"] === "config.sync.import" && n.type === "button");
    await act(async () => tick.props.onClick());
    expect(text(byProp("edit-grant-import-scope-grt_env"))).toMatch(/a role holding it counts too/);
    expect(byProp("save-grant-grt_env").props.disabled).toBe(true);
  });

  it("refuses an edit to a role that holds it, and allows one that does not", async () => {
    await mount(<GrantsTab org="acme" />, ["/o/acme/access?tab=grants"]);
    await settle();
    await act(async () => byProp("edit-grant-grt_env").props.onClick());
    await act(async () => byProp("edit-grant-role-grt_env").props.onChange("rol_mover"));
    expect(root.root.findAll((n) => n.props["data-testid"] === "edit-grant-import-scope-grt_env").length).toBeGreaterThan(0);
    expect(byProp("save-grant-grt_env").props.disabled).toBe(true);
    await act(async () => byProp("edit-grant-role-grt_env").props.onChange("rol_reader"));
    expect(root.root.findAll((n) => n.props["data-testid"] === "edit-grant-import-scope-grt_env")).toHaveLength(0);
    expect(byProp("save-grant-grt_env").props.disabled).toBe(false);
  });
});
