// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Environment, Project, ProjectPermissions } from "@varlatch/protocol";

/**
 * Per-project and per-environment UI gating powered by
 * GET /v1/organizations/{org}/projects/{project}/permissions
 * (capability projects.permissions).
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  capabilities: [] as string[],
  toastErrors: [] as { title: string; description?: string }[],
  tailnetStatus: "disconnected" as "disconnected" | "connected",
  events: new EventTarget(),
}));

vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", {
    location: { origin: "https://varlatch.example" },
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    addEventListener: fake.events.addEventListener.bind(fake.events),
    removeEventListener: fake.events.removeEventListener.bind(fake.events),
    dispatchEvent: fake.events.dispatchEvent.bind(fake.events),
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
    documentElement: { dataset: { theme: "dark" } },
    getElementById: () => null,
    querySelector: () => null,
    createElement: () => ({ click() {}, remove() {} }),
    activeElement: null,
    body: { append() {} },
  });
  vi.stubGlobal("CSS", { escape: (s: string) => s });
  vi.stubGlobal("IntersectionObserver", undefined);
});

vi.mock("react-dom", async (original) => ({
  ...(await original<object>()),
  createPortal: (node: React.ReactNode) => node,
}));
vi.mock("react-router-dom", async (original) => ({
  ...(await original<typeof import("react-router-dom")>()),
  useBlocker: () => ({ state: "unblocked", proceed: () => {}, reset: () => {} }),
}));
vi.mock("../src/lib/session", () => ({
  useSession: () => ({ api: fake.api, identityId: "idn_caller", accessChanged: () => {} }),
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
  tailnetReadKey: () => fake.tailnetStatus,
  useTailnetConnection: () => ({
    connection: { status: fake.tailnetStatus },
    client: fake.tailnetStatus === "connected" ? fake.api : null,
  }),
}));
vi.mock("../src/shell/Shell", () => ({
  errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)),
  slugify: (s: string) => s.toLowerCase(),
}));
vi.mock("../src/components/Toast", () => ({
  useToast: () => ({
    success: () => {},
    error: (title: string, opts?: { description?: string }) => fake.toastErrors.push({ title, description: opts?.description }),
    info: () => {},
    undo: () => {},
  }),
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
  useMeta: () => ({
    data: {
      apiMajor: 1,
      serverVersion: "0.55.0",
      capabilities: fake.capabilities,
      syncAdapters: ["github-actions"],
      semanticsVersions: [1, 2, 3],
    },
    isSuccess: true,
    isError: false,
  }),
  useOrgName: () => "Acme",
}));

import { VarlatchApiError } from "@varlatch/sdk";
import { CommandPalette } from "../src/components/CommandPalette";
import { PaletteDialogs } from "../src/components/PaletteDialogs";
import { Menu } from "../src/components/Select";
import { ProjectsPage } from "../src/features/projects/ProjectsPage";
import { ProjectLayout } from "../src/features/projects/ProjectLayout";
import { NewEnvironmentDialog } from "../src/features/projects/NewEnvironmentDialog";
import { CreateStandardEnvironments, Onboarding, type OnboardingState } from "../src/features/projects/Onboarding";
import { ValuesGrid } from "../src/features/projects/ValuesGrid";
import { ContractPage } from "../src/features/projects/ContractPage";
import { EnvironmentLayout } from "../src/features/environments/EnvironmentLayout";
import { EditorPage } from "../src/features/environments/EditorPage";
import { useExport } from "../src/features/values/useExport";
import { keys, type EnvironmentContext, type ProjectContext } from "../src/features/projects/hooks";
import { projectPermissionsKey } from "../src/features/security-controls/keys";
import { forgetOrganizationView } from "../src/shell/roleView";

const denied = () => new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Not authorized for this action", requestId: "req_1" });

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

const DEV_DERIVED: Environment = {
  id: "env_dev_alex",
  projectId: "prj_1",
  name: "development/alex",
  kind: "personal",
  tier: "development",
  parentEnvironmentId: "env_dev",
  ownerIdentityId: "idn_caller",
  expiresAt: null,
  createdAt: "2026-10-01T00:00:00.000Z",
};

const STG_ENV: Environment = {
  id: "env_stg",
  projectId: "prj_1",
  name: "staging",
  kind: "shared",
  tier: "staging",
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

const ALL_ENVS = [DEV_ENV, DEV_DERIVED, STG_ENV, PROD_ENV];

const CONTRACT_REV = {
  id: "rev_1",
  semanticsVersion: 2,
  contract: {
    schemaVersion: 1,
    items: [
      { name: "DATABASE_URL", type: "string", sensitive: true, required: { kind: "always" } },
      { name: "LOG_LEVEL", type: "string", sensitive: false, required: { kind: "always" } },
      { name: "MISSING_KEY", type: "string", sensitive: false, required: { kind: "always" } },
    ],
  },
  createdAt: "2026-10-01T00:00:00.000Z",
};

const VIEWER_PERMS: ProjectPermissions = {
  organizationId: "org_a",
  projectId: "prj_1",
  role: "viewer",
  actions: ["project.read"],
  environments: ALL_ENVS.map((e) => ({ id: e.id, actions: ["environment.read", "config.metadata.read"], conditionalActions: [] })),
};

const VIEWER_DEV_WRITE_PERMS: ProjectPermissions = {
  organizationId: "org_a",
  projectId: "prj_1",
  role: "viewer",
  actions: ["project.read"],
  environments: [
    { id: "env_dev", actions: ["environment.read", "config.metadata.read", "config.value.write"], conditionalActions: [] },
    { id: "env_dev_alex", actions: ["environment.read", "config.metadata.read", "config.value.write"], conditionalActions: [] },
    { id: "env_stg", actions: ["environment.read", "config.metadata.read"], conditionalActions: [] },
    { id: "env_prod", actions: ["environment.read", "config.metadata.read"], conditionalActions: [] },
  ],
};

const MEMBER_PERMS: ProjectPermissions = {
  organizationId: "org_a",
  projectId: "prj_1",
  role: "member",
  actions: ["project.read", "contract.read"],
  environments: [
    {
      id: "env_dev",
      actions: ["environment.read", "environment.manage", "config.metadata.read", "config.value.read", "config.value.write", "secret.reveal"],
      conditionalActions: [],
    },
    {
      id: "env_dev_alex",
      actions: ["environment.read", "environment.manage", "config.metadata.read", "config.value.read", "config.value.write", "secret.reveal"],
      conditionalActions: [],
    },
    {
      id: "env_stg",
      actions: ["environment.read", "config.metadata.read", "config.value.read", "secret.reveal"],
      conditionalActions: [],
    },
    {
      id: "env_prod",
      actions: ["environment.read", "config.metadata.read"],
      conditionalActions: [],
    },
  ],
};

const ADMIN_PERMS: ProjectPermissions = {
  organizationId: "org_a",
  projectId: "prj_1",
  role: "admin",
  actions: ["project.read", "project.manage", "contract.read", "contract.submit", "contract.activate", "config.sync.manage"],
  environments: ALL_ENVS.map((e) => ({
    id: e.id,
    actions: [
      "environment.read",
      "environment.manage",
      "config.metadata.read",
      "config.value.read",
      "config.value.write",
      "secret.reveal",
      "secret.use",
      "config.sync.manage",
    ],
    conditionalActions: [],
  })),
};

let root: ReactTestRenderer;
let client: QueryClient;

async function settle() {
  for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
}

async function mount(element: React.ReactElement, initialEntries = ["/o/acme/p/api"]) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={initialEntries}>{element}</MemoryRouter>
      </QueryClientProvider>,
      { createNodeMock: () => ({ querySelector: () => null, focus: () => {}, select: () => {}, style: { height: "" }, scrollHeight: 32 }) },
    );
  });
  await settle();
}

const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");

function cellMenuLabels(name: string, envName: string): string[] {
  const menus = root.root.findAll((n) => n.type === Menu && n.props.label === `More for ${name} in ${envName}`);
  if (menus.length === 0) return [];
  return (menus[0]!.props.items as { label: string }[]).map((i) => i.label);
}

function WithProject({ project = PROJECT, environments = ALL_ENVS, children }: { project?: Project; environments?: Environment[]; children: React.ReactNode }) {
  const context: ProjectContext = { org: "acme", project, environments };
  return (
    <Routes>
      <Route path="/o/:org/p/:project/*" element={<Outlet context={context} />}>
        <Route index element={children} />
      </Route>
    </Routes>
  );
}

function WithEnv({ environment, children }: { environment: Environment; children: React.ReactNode }) {
  const context: EnvironmentContext = { org: "acme", project: PROJECT, environments: ALL_ENVS, environment };
  return (
    <Routes>
      <Route path="/o/:org/p/:project/e/:env/*" element={<Outlet context={context} />}>
        <Route index element={children} />
      </Route>
    </Routes>
  );
}

beforeEach(() => {
  fake.toastErrors = [];
  fake.tailnetStatus = "disconnected";
  fake.capabilities = [
    "organizations.permissions",
    "projects.permissions",
    "projects.rename",
    "projects.delete",
    "values.totp",
    "oauth.connections",
    "values.entry-links",
    "audit.filters",
  ];
  fake.api = {
    myOrganizationPermissions: vi.fn(async () => ({ organizationId: "org_a", role: "viewer", actions: ["organization.read", "project.read"] })),
    myProjectPermissions: vi.fn(async () => VIEWER_PERMS),
    listOrganizations: vi.fn(async () => ({ items: [{ id: "org_a", slug: "acme", name: "Acme" }], nextCursor: null })),
    listProjects: vi.fn(async () => ({ items: [PROJECT], nextCursor: null })),
    listEnvironments: vi.fn(async () => ({ items: ALL_ENVS, nextCursor: null })),
    createEnvironment: vi.fn(async (_org: string, _project: string, body: { name: string; tier?: string }) => ({
      ...DEV_ENV,
      id: `env_new_${body.name}`,
      name: body.name,
      tier: body.tier ?? "development",
    })),
    discloseSecrets: vi.fn(async (_org: string, _project: string, _env: string, body: { items?: string[]; all?: boolean }) => ({
      items: (body.items ?? ["DATABASE_URL"]).map((name) => ({ name, value: `revealed-${name}` })),
      withheld: [],
    })),
    getActiveContract: vi.fn(async () => CONTRACT_REV),
    effectiveConfiguration: vi.fn(async (_org: string, _project: string, env: string) => ({
      environmentId: ALL_ENVS.find((e) => e.name === env)?.id ?? "env_dev",
      items: [
        { name: "DATABASE_URL", sensitive: true, source: "self", versionId: "ver_1", value: null },
        { name: "LOG_LEVEL", sensitive: false, source: "self", versionId: "ver_2", value: "info" },
      ],
      callerView: { withheld: [], unexpanded: [] },
    })),
    listSyncTargets: vi.fn(async () => {
      throw denied();
    }),
    listOrgSyncTargets: vi.fn(async () => {
      throw denied();
    }),
    listPlatformConnections: vi.fn(async () => {
      throw denied();
    }),
    listAuditEvents: vi.fn(async () => {
      throw denied();
    }),
    listIdentities: vi.fn(async () => {
      throw denied();
    }),
    listEntryLinks: vi.fn(async () => ({ items: [], nextCursor: null })),
  };
});

afterEach(async () => {
  await act(async () => root?.unmount());
});

describe("viewer with no Grants sees no write controls", () => {
  it("hides project rename, project delete, and new environment in ProjectsPage and ProjectLayout", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/projects" element={<ProjectsPage />} />
      </Routes>,
      ["/o/acme/projects"],
    );
    const rowMenu = root.root.find((n) => n.props["data-testid"] === "project-menu");
    const rowIds = (rowMenu.props.items as { "data-testid"?: string }[]).map((i) => i["data-testid"]);
    expect(rowIds).toEqual(["menu-open-project"]);
    await act(async () => root.unmount());

    await mount(
      <Routes>
        <Route path="/o/:org/p/:project" element={<ProjectLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api"],
    );
    expect(all("project-header-menu")).toHaveLength(0);
  });

  it("hides environment delete in EnvironmentLayout and all value write controls in ValuesGrid and EditorPage", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development"],
    );
    expect(all("environment-menu")).toHaveLength(0);
    await act(async () => root.unmount());

    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    // Read content stays visible, while add/edit/delete/rotate/set/reveal controls are hidden.
    expect(text(root.root)).toContain("LOG_LEVEL");
    expect(text(root.root)).toContain("DATABASE_URL");
    expect(all("add-name")).toHaveLength(0);
    expect(all("set-development-MISSING_KEY")).toHaveLength(0);
    expect(all("set-production-MISSING_KEY")).toHaveLength(0);
    expect(all("reveal-menu")).toHaveLength(0);
    expect(all("reveal-column-development")).toHaveLength(0);
    expect(cellMenuLabels("LOG_LEVEL", "development")).toEqual([]);
    expect(cellMenuLabels("DATABASE_URL", "development")).toEqual([]);
    expect(cellMenuLabels("LOG_LEVEL", "production")).toEqual([]);
    await act(async () => root.unmount());

    await mount(
      <WithEnv environment={DEV_ENV}>
        <EditorPage />
      </WithEnv>,
      ["/o/acme/p/api/e/development?item=DATABASE_URL"],
    );
    expect(all("add-name")).toHaveLength(0);
    expect(all("add-code")).toHaveLength(0);
    expect(all("add-oauth")).toHaveLength(0);
    expect(all("edit-LOG_LEVEL")).toHaveLength(0);
    expect(all("panel-edit")).toHaveLength(0);
    expect(all("delete-DATABASE_URL")).toHaveLength(0);
    expect(all("rotate-DATABASE_URL")).toHaveLength(0);
    expect(all("entry-ask")).toHaveLength(0);
    expect(all("panel-reveal")).toHaveLength(0);
    expect(all("reveal-all")).toHaveLength(0);
  });

  it("hides Contract editor, publish, and move-rules when only contract.read is granted", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => ({
      ...VIEWER_PERMS,
      actions: ["project.read", "contract.read"],
    }));
    await mount(
      <WithProject>
        <ContractPage />
      </WithProject>,
    );
    expect(all("contract-items")).toHaveLength(1);
    expect(all("managed-editor")).toHaveLength(0);
    expect(all("contract-add-item")).toHaveLength(0);
    expect(all("move-rules")).toHaveLength(0);
    expect(all("contract-rules")).toHaveLength(1);
  });
});

describe("viewer with a development write Grant sees edit only in the development column", () => {
  it("shows edit/delete/rotate/set and AddItemForm for development only, never staging or production", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => VIEWER_DEV_WRITE_PERMS);
    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    // Development column has write actions; staging and production do not.
    expect(cellMenuLabels("LOG_LEVEL", "development")).toEqual(["Edit", "Rotate…", "Delete value"]);
    expect(cellMenuLabels("LOG_LEVEL", "staging")).toEqual([]);
    expect(cellMenuLabels("LOG_LEVEL", "production")).toEqual([]);
    expect(all("set-development-MISSING_KEY")).toHaveLength(1);
    expect(all("set-staging-MISSING_KEY")).toHaveLength(0);
    expect(all("set-production-MISSING_KEY")).toHaveLength(0);
    // AddItemForm appears targeted only at development (no env switcher needed for 1 writable env).
    expect(all("add-name")).toHaveLength(1);
    expect(all("add-env")).toHaveLength(0);
    // Clicking a production cell does not enter edit mode; clicking development does.
    const prodCell = root.root.find((n) => n.type === "td" && n.props["data-cell"] === "LOG_LEVEL:production:set");
    await act(async () =>
      prodCell.props.onClick({
        currentTarget: { contains: () => true },
        target: { closest: () => null },
      }),
    );
    expect(root.root.findAll((n) => (n.type === "input" || n.type === "textarea") && n.props["aria-label"] === "LOG_LEVEL in production")).toHaveLength(0);

    const devCell = root.root.find((n) => n.type === "td" && n.props["data-cell"] === "LOG_LEVEL:development:set");
    await act(async () =>
      devCell.props.onClick({
        currentTarget: { contains: () => true },
        target: { closest: () => null },
      }),
    );
    expect(root.root.findAll((n) => (n.type === "input" || n.type === "textarea") && n.props["aria-label"] === "LOG_LEVEL in development")).toHaveLength(1);
  });
});

describe("member keeps everything their role grants and hides ungranted controls", () => {
  beforeEach(() => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({ organizationId: "org_a", role: "member", actions: ["organization.read", "project.read"] }));
    fake.api.myProjectPermissions = vi.fn(async () => MEMBER_PERMS);
  });

  it("keeps development value editing, dev/staging reveal, derived dev environment creation/deletion, and read-only Contract", async () => {
    // ProjectLayout: New environment is available (derived under dev), Rename & Delete are hidden without project.manage.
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
    expect(headerIds).toEqual(["header-new-environment"]);
    // Opening New environment only offers derived kinds under development (never shared root or production).
    await act(async () => (headerMenu.props.items as { onSelect: () => void }[])[0]!.onSelect());
    const parentSelect = root.root.find((n) => n.props["data-testid"] === "new-environment-parent");
    expect((parentSelect.props.options as { value: string }[]).map((o) => o.value)).toEqual(["env_dev"]);
    expect(all("new-environment-tier")).toHaveLength(0);
    await act(async () => root.unmount());

    // EnvironmentLayout: can delete derived development/alex, cannot delete root development.
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development%2Falex"],
    );
    expect(all("environment-menu")).toHaveLength(1);
    await act(async () => root.unmount());

    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/development"],
    );
    expect(all("environment-menu")).toHaveLength(0);
    await act(async () => root.unmount());

    // ValuesGrid: dev editable + revealable, staging revealable only, production read-only metadata.
    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    expect(cellMenuLabels("LOG_LEVEL", "development")).toEqual(["Edit", "Rotate…", "Delete value"]);
    expect(cellMenuLabels("DATABASE_URL", "staging")).toEqual(["Reveal"]);
    expect(cellMenuLabels("LOG_LEVEL", "staging")).toEqual([]);
    expect(cellMenuLabels("DATABASE_URL", "production")).toEqual([]);
    expect(all("add-name")).toHaveLength(1);
    expect(all("reveal-column-development")).toHaveLength(1);
    expect(all("reveal-column-staging")).toHaveLength(1);
    expect(all("reveal-column-production")).toHaveLength(0);
    await act(async () => root.unmount());

    // ContractPage: member reads Contract but does not see managed editor or move-rules without Grant.
    await mount(
      <WithProject>
        <ContractPage />
      </WithProject>,
    );
    expect(all("contract-items")).toHaveLength(1);
    expect(all("managed-editor")).toHaveLength(0);
    expect(all("move-rules")).toHaveLength(0);
  });

  it("shows project rename, delete, and root environment creation when granted project-scoped project.manage", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => ({
      ...MEMBER_PERMS,
      actions: ["project.read", "project.manage", "contract.read"],
    }));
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
});

describe("admin keeps everything", () => {
  beforeEach(() => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin",
      actions: ["organization.read", "organization.manage", "project.read", "project.manage", "identity.read", "identity.manage", "policy.read", "policy.manage", "audit.read"],
    }));
    fake.api.myProjectPermissions = vi.fn(async () => ADMIN_PERMS);
  });

  it("shows all project, environment, values, and Contract controls", async () => {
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
    await act(async () => root.unmount());

    await mount(
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api/e/production"],
    );
    expect(all("environment-menu")).toHaveLength(1);
    await act(async () => root.unmount());

    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    expect(cellMenuLabels("LOG_LEVEL", "development")).toEqual(["Edit", "Rotate…", "Delete value"]);
    expect(cellMenuLabels("LOG_LEVEL", "staging")).toEqual(["Edit", "Rotate…", "Delete value"]);
    expect(cellMenuLabels("LOG_LEVEL", "production")).toEqual(["Edit", "Rotate…", "Delete value"]);
    expect(all("add-name")).toHaveLength(1);
    expect(all("add-env")).toHaveLength(1);
    expect(all("reveal-column-production")).toHaveLength(1);
    await act(async () => root.unmount());

    await mount(
      <WithProject>
        <ContractPage />
      </WithProject>,
    );
    expect(all("managed-editor")).toHaveLength(1);
    expect(all("contract-add-item")).toHaveLength(1);
    expect(all("move-rules")).toHaveLength(1);
  });
});

describe("loading state and role-reset cache clearing", () => {
  it("hides write controls while permissions are loading while keeping read content visible", async () => {
    let resolvePerms!: (v: ProjectPermissions) => void;
    fake.api.myProjectPermissions = vi.fn(() => new Promise<ProjectPermissions>((resolve) => (resolvePerms = resolve)));

    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    // Read content renders immediately; write controls stay hidden until permissions resolve.
    expect(text(root.root)).toContain("LOG_LEVEL");
    expect(text(root.root)).toContain("info");
    expect(all("add-name")).toHaveLength(0);
    expect(all("set-development-MISSING_KEY")).toHaveLength(0);
    expect(cellMenuLabels("LOG_LEVEL", "development")).toEqual([]);

    await act(async () => resolvePerms(ADMIN_PERMS));
    await settle();
    expect(all("add-name")).toHaveLength(1);
    expect(all("set-development-MISSING_KEY")).toHaveLength(1);
    expect(cellMenuLabels("LOG_LEVEL", "development")).toEqual(["Edit", "Rotate…", "Delete value"]);
  });

  it("clears cached project permissions on forgetOrganizationView", async () => {
    const qc = new QueryClient();
    qc.setQueryData(projectPermissionsKey("acme", "api"), ADMIN_PERMS);
    qc.setQueryData(projectPermissionsKey("other", "web"), ADMIN_PERMS);
    await forgetOrganizationView(qc, { id: "org_a", slug: "acme" });
    expect(qc.getQueryData(projectPermissionsKey("acme", "api"))).toBeUndefined();
    expect(qc.getQueryData(projectPermissionsKey("other", "web"))).toEqual(ADMIN_PERMS);
  });

  it("defaults NewEnvironmentDialog to shared for an admin when permissions resolve after ProjectLayout mounts", async () => {
    let resolvePerms!: (v: ProjectPermissions) => void;
    fake.api.myProjectPermissions = vi.fn(() => new Promise<ProjectPermissions>((resolve) => (resolvePerms = resolve)));

    await mount(
      <Routes>
        <Route path="/o/:org/p/:project" element={<ProjectLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api"],
    );
    // Header menu stays hidden while permissions load.
    expect(all("project-header-menu")).toHaveLength(0);

    await act(async () => resolvePerms(ADMIN_PERMS));
    await settle();
    const headerMenu = root.root.find((n) => n.props["data-testid"] === "project-header-menu");
    await act(async () => (headerMenu.props.items as { onSelect: () => void }[])[0]!.onSelect());
    await settle();

    // Admin gets Shared root by default, not Personal derived from development.
    expect(all("new-environment-dialog")).toHaveLength(1);
    expect(all("new-environment-tier")).toHaveLength(1);
    expect(all("new-environment-parent")).toHaveLength(0);

    await act(async () => all("new-environment-name")[0]!.props.onChange({ target: { value: "qa" } }));
    await act(async () => all("create-environment")[0]!.props.onClick());
    await settle();
    expect(fake.api.createEnvironment).toHaveBeenCalledWith("acme", "api", { name: "qa", tier: "development" });
    await act(async () => root.unmount());

    // Keeping NewEnvironmentDialog mounted across open=false -> open=true also resets kind from current canCreateRoot.
    const allRootIds = new Set([DEV_ENV.id, STG_ENV.id, PROD_ENV.id]);
    const renderDialog = (open: boolean, canCreateRoot: boolean) => (
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/o/acme/p/api"]}>
          <NewEnvironmentDialog
            org="acme"
            project="api"
            environments={ALL_ENVS}
            open={open}
            canCreateRoot={canCreateRoot}
            manageableParentIds={allRootIds}
            onClose={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>
    );
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(renderDialog(false, false));
    });
    await act(async () => {
      root.update(renderDialog(true, true));
    });
    expect(all("new-environment-tier")).toHaveLength(1);
    expect(all("new-environment-parent")).toHaveLength(0);
  });
});

describe("command palette environment creation and secret reveal gating", () => {
  const paletteEntry = (id: string) =>
    root.root.findAll((n) => typeof n.type === "string" && n.props["data-palette-entry"] === id);

  async function mountPalette(path: string) {
    await mount(
      <>
        <CommandPalette />
        <PaletteDialogs org="acme" />
      </>,
      [path],
    );
    await act(async () => void window.dispatchEvent(new Event("varlatch:open-palette")));
    await settle();
  }

  it("hides new project, new environment, and reveal secrets for a viewer", async () => {
    await mountPalette("/o/acme/p/api/e/development");
    expect(paletteEntry("action:new-project")).toHaveLength(0);
    expect(paletteEntry("action:new-environment")).toHaveLength(0);
    expect(paletteEntry("action:reveal")).toHaveLength(0);
  });

  it("gates new environment to derived development parents and hides new project and production reveal for a member", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({ organizationId: "org_a", role: "member", actions: ["organization.read", "project.read"] }));
    fake.api.myProjectPermissions = vi.fn(async () => MEMBER_PERMS);
    await mountPalette("/o/acme/p/api/e/production");
    expect(paletteEntry("action:new-project")).toHaveLength(0);
    expect(paletteEntry("action:reveal")).toHaveLength(0);
    expect(paletteEntry("action:new-environment")).toHaveLength(1);

    await act(async () => paletteEntry("action:new-environment")[0]!.props.onClick({ metaKey: false, ctrlKey: false }));
    await settle();
    expect(all("new-environment-dialog")).toHaveLength(1);
    const parentSelect = root.root.find((n) => n.props["data-testid"] === "new-environment-parent");
    expect((parentSelect.props.options as { value: string }[]).map((o) => o.value)).toEqual(["env_dev"]);
    expect(all("new-environment-tier")).toHaveLength(0);
    await act(async () => root.unmount());

    // On development, a member keeps Reveal secrets in the palette.
    await mountPalette("/o/acme/p/api/e/development");
    expect(paletteEntry("action:reveal")).toHaveLength(1);
    await act(async () => root.unmount());

    // Without any manageable root (e.g. only production exists), a member sees no new-environment action.
    fake.api.listEnvironments = vi.fn(async () => ({ items: [PROD_ENV], nextCursor: null }));
    await mountPalette("/o/acme/p/api");
    expect(paletteEntry("action:new-environment")).toHaveLength(0);
  });

  it("keeps new project, full environment creation, and production reveal for an admin, including conditional reveal on tailnet", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin",
      actions: ["organization.read", "organization.manage", "project.read", "project.manage"],
    }));
    fake.api.myProjectPermissions = vi.fn(async () => ADMIN_PERMS);
    await mountPalette("/o/acme/p/api/e/production");
    expect(paletteEntry("action:new-project")).toHaveLength(1);
    expect(paletteEntry("action:reveal")).toHaveLength(1);
    expect(paletteEntry("action:new-environment")).toHaveLength(1);

    await act(async () => paletteEntry("action:new-environment")[0]!.props.onClick({ metaKey: false, ctrlKey: false }));
    await settle();
    expect(all("new-environment-dialog")).toHaveLength(1);
    expect(all("new-environment-tier")).toHaveLength(1);
    await act(async () => root.unmount());

    // Conditional secret.reveal on a tailnet-only environment: hidden off tailnet, offered when connected.
    const tailnetProd = { ...PROD_ENV, tailnetRequired: true } as Environment;
    fake.api.listEnvironments = vi.fn(async () => ({ items: [DEV_ENV, tailnetProd], nextCursor: null }));
    fake.api.myProjectPermissions = vi.fn(async () => ({
      ...ADMIN_PERMS,
      environments: [
        { id: "env_dev", actions: ["environment.read", "environment.manage", "config.metadata.read", "config.value.read", "secret.reveal"], conditionalActions: [] },
        { id: "env_prod", actions: ["environment.read", "environment.manage", "config.metadata.read"], conditionalActions: ["config.value.read", "secret.reveal"] },
      ],
    }));
    fake.tailnetStatus = "disconnected";
    await mountPalette("/o/acme/p/api/e/production");
    expect(paletteEntry("action:reveal")).toHaveLength(0);
    await act(async () => root.unmount());

    fake.tailnetStatus = "connected";
    await mountPalette("/o/acme/p/api/e/production");
    expect(paletteEntry("action:reveal")).toHaveLength(1);
  });
});

describe("onboarding environment creation gating and permission invalidation", () => {
  const onboardingState = (environments: Environment[]): OnboardingState => ({
    visible: true,
    ready: true,
    target: PROJECT,
    done: { project: true, contract: true, environments: environments.some((e) => !e.parentEnvironmentId), values: false },
    doneCount: environments.some((e) => !e.parentEnvironmentId) ? 3 : 2,
    environments,
    roots: environments.filter((e) => !e.parentEnvironmentId),
    itemNames: ["LOG_LEVEL"],
    people: null,
  });

  it("hides onboarding for a viewer on ProjectsPage", async () => {
    fake.api.listEnvironments = vi.fn(async () => ({ items: [], nextCursor: null }));
    await mount(
      <Routes>
        <Route path="/o/:org/projects" element={<ProjectsPage />} />
      </Routes>,
      ["/o/acme/projects"],
    );
    expect(all("onboarding")).toHaveLength(0);
  });

  it("hides root creation for a member and restricts Another environment to manageable parents", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({ organizationId: "org_a", role: "member", actions: ["organization.read", "project.read"] }));
    fake.api.myProjectPermissions = vi.fn(async () => MEMBER_PERMS);

    // No environments yet: member cannot create roots and has no parent to derive from.
    await mount(<Onboarding org="acme" state={onboardingState([])} variant="page" onNewProject={() => {}} />, ["/o/acme/projects"]);
    expect(all("onboarding-create-environments")).toHaveLength(0);
    expect(all("onboarding-another-environment")).toHaveLength(0);
    await act(async () => root.unmount());

    // With development and production roots: member still cannot create missing staging root,
    // and Another environment only offers derived kinds under development.
    await mount(<Onboarding org="acme" state={onboardingState([DEV_ENV, PROD_ENV])} variant="page" onNewProject={() => {}} />, ["/o/acme/projects"]);
    // Expand the completed environments step.
    const envStep = root.root.find((n) => typeof n.type === "string" && n.props["data-testid"] === "onboarding-environments");
    const toggleBtn = envStep.findAll((n) => n.type === "button" && n.props["aria-controls"] === "onboarding-environments-body")[0]!;
    await act(async () => toggleBtn.props.onClick());
    expect(all("onboarding-create-environments")).toHaveLength(0);
    expect(all("onboarding-another-environment")).toHaveLength(1);

    await act(async () => all("onboarding-another-environment")[0]!.props.onClick());
    await settle();
    const parentSelect = root.root.find((n) => n.props["data-testid"] === "new-environment-parent");
    expect((parentSelect.props.options as { value: string }[]).map((o) => o.value)).toEqual(["env_dev"]);
    expect(all("new-environment-tier")).toHaveLength(0);
  });

  it("shows root and custom environment creation for an admin and invalidates projectPermissionsKey", async () => {
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin",
      actions: ["organization.read", "organization.manage", "project.read", "project.manage"],
    }));
    fake.api.myProjectPermissions = vi.fn(async () => ADMIN_PERMS);

    await mount(<Onboarding org="acme" state={onboardingState([])} variant="page" onNewProject={() => {}} />, ["/o/acme/projects"]);
    expect(all("onboarding-create-environments")).toHaveLength(1);
    expect(all("onboarding-another-environment")).toHaveLength(1);
    await act(async () => all("onboarding-another-environment")[0]!.props.onClick());
    await settle();
    expect(all("new-environment-tier")).toHaveLength(1);
    await act(async () => root.unmount());

    // CreateStandardEnvironments invalidates both environments and project permissions caches.
    await mount(<CreateStandardEnvironments org="acme" project="api" existing={[]} />, ["/o/acme/projects"]);
    const invalidate = vi.spyOn(client, "invalidateQueries");
    await act(async () => all("onboarding-create-environments")[0]!.props.onClick());
    await settle();
    expect(invalidate).toHaveBeenCalledWith({ queryKey: keys.environments("acme", "api") });
    expect(invalidate).toHaveBeenCalledWith({ queryKey: projectPermissionsKey("acme", "api") });
  });
});

describe("EditorPage ?reveal=1 gating", () => {
  it("reveals nothing and shows no toast for a viewer", async () => {
    await mount(
      <WithEnv environment={DEV_ENV}>
        <EditorPage />
      </WithEnv>,
      ["/o/acme/p/api/e/development?reveal=1"],
    );
    expect(fake.api.discloseSecrets).not.toHaveBeenCalled();
    expect(fake.toastErrors).toEqual([]);
  });

  it("reveals nothing and shows no toast for a member on production", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => MEMBER_PERMS);
    await mount(
      <WithEnv environment={PROD_ENV}>
        <EditorPage />
      </WithEnv>,
      ["/o/acme/p/api/e/production?reveal=1"],
    );
    expect(fake.api.discloseSecrets).not.toHaveBeenCalled();
    expect(fake.toastErrors).toEqual([]);
  });

  it("waits for permissions and reveals for an admin on production", async () => {
    let resolvePerms!: (v: ProjectPermissions) => void;
    fake.api.myProjectPermissions = vi.fn(() => new Promise<ProjectPermissions>((resolve) => (resolvePerms = resolve)));

    await mount(
      <WithEnv environment={PROD_ENV}>
        <EditorPage />
      </WithEnv>,
      ["/o/acme/p/api/e/production?reveal=1"],
    );
    // Values loaded before permissions settled: must wait before disclosing.
    expect(fake.api.discloseSecrets).not.toHaveBeenCalled();

    await act(async () => resolvePerms(ADMIN_PERMS));
    await settle();
    expect(fake.api.discloseSecrets).toHaveBeenCalledTimes(1);
    expect(text(root.root)).toContain("revealed-DATABASE_URL");
    expect(fake.toastErrors).toEqual([]);
  });
});

describe("Export .env gating by config.value.read and secret.reveal", () => {
  it("hides Export .env when no environment grants config.value.read", async () => {
    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    expect(all("export-menu")).toHaveLength(0);
  });

  it("lists only readable environments for a member and includes secrets where reveal is allowed", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => MEMBER_PERMS);
    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    const menu = root.root.find((n) => n.props["data-testid"] === "export-menu");
    const ids = (menu.props.items as { "data-testid"?: string }[]).map((i) => i["data-testid"]);
    expect(ids).toEqual(["export-development", "export-development/alex", "export-staging"]);

    // Open Export for development (where member holds secret.reveal): Include secrets is offered.
    await act(async () => (menu.props.items as { onSelect: () => void }[])[0]!.onSelect());
    await settle();
    expect(all("export-dialog")).toHaveLength(1);
    expect(all("export-include-secrets")).toHaveLength(1);
  });

  it("hides Include secrets when config.value.read is granted without secret.reveal", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => ({
      ...VIEWER_PERMS,
      environments: [
        { id: "env_dev", actions: ["environment.read", "config.metadata.read", "config.value.read"], conditionalActions: [] },
        { id: "env_dev_alex", actions: ["environment.read", "config.metadata.read", "config.value.read"], conditionalActions: [] },
        { id: "env_stg", actions: ["environment.read", "config.metadata.read"], conditionalActions: [] },
        { id: "env_prod", actions: ["environment.read", "config.metadata.read"], conditionalActions: [] },
      ],
    }));
    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    const menu = root.root.find((n) => n.props["data-testid"] === "export-menu");
    const ids = (menu.props.items as { "data-testid"?: string }[]).map((i) => i["data-testid"]);
    expect(ids).toEqual(["export-development", "export-development/alex"]);

    await act(async () => (menu.props.items as { onSelect: () => void }[])[0]!.onSelect());
    await settle();
    expect(all("export-dialog")).toHaveLength(1);
    expect(all("export-include-secrets")).toHaveLength(0);
    expect(fake.api.discloseSecrets).not.toHaveBeenCalled();
  });

  it("lists environments whose read/reveal actions are tailnet-conditional", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => ({
      ...VIEWER_PERMS,
      environments: [
        { id: "env_dev", actions: ["environment.read", "config.metadata.read"], conditionalActions: [] },
        { id: "env_dev_alex", actions: ["environment.read", "config.metadata.read"], conditionalActions: [] },
        { id: "env_stg", actions: ["environment.read", "config.metadata.read"], conditionalActions: [] },
        { id: "env_prod", actions: ["environment.read", "config.metadata.read"], conditionalActions: ["config.value.read", "secret.reveal"] },
      ],
    }));
    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    const menu = root.root.find((n) => n.props["data-testid"] === "export-menu");
    const ids = (menu.props.items as { "data-testid"?: string }[]).map((i) => i["data-testid"]);
    expect(ids).toEqual(["export-production"]);
  });

  it("defaults useExport canReveal to false so omitting it never discloses secrets", async () => {
    let hook!: ReturnType<typeof useExport>;
    function Probe() {
      hook = useExport("acme", "api", DEV_ENV);
      return null;
    }
    await mount(<Probe />, ["/o/acme/p/api"]);
    await act(async () => hook.setIncludeSecrets(true));
    expect(hook.includeSecrets).toBe(false);
    const built = await hook.build();
    expect(built.text).toContain("# DATABASE_URL: secret, not exported");
    expect(fake.api.discloseSecrets).not.toHaveBeenCalled();
  });
});

describe("older-server fallback without projects.permissions", () => {
  beforeEach(() => {
    fake.capabilities = fake.capabilities.filter((c) => c !== "projects.permissions");
  });

  it("keeps controls shown without calling myProjectPermissions and surfaces server refusals", async () => {
    await mount(
      <Routes>
        <Route path="/o/:org/p/:project" element={<ProjectLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>,
      ["/o/acme/p/api"],
    );
    expect(fake.api.myProjectPermissions).not.toHaveBeenCalled();
    const headerMenu = root.root.find((n) => n.props["data-testid"] === "project-header-menu");
    expect((headerMenu.props.items as { "data-testid"?: string }[]).map((i) => i["data-testid"])).toEqual([
      "header-new-environment",
      "header-rename-project",
      "header-delete-project",
    ]);
    await act(async () => root.unmount());

    await mount(
      <WithProject>
        <ValuesGrid />
      </WithProject>,
    );
    expect(fake.api.myProjectPermissions).not.toHaveBeenCalled();
    expect(all("add-name")).toHaveLength(1);
    expect(all("export-menu")).toHaveLength(1);
    expect(cellMenuLabels("LOG_LEVEL", "production")).toEqual(["Edit", "Rotate…", "Delete value"]);
    await act(async () => root.unmount());

    // Server 403 refusal is still surfaced to the caller.
    fake.api.discloseSecrets = vi.fn(async () => {
      throw denied();
    });
    await mount(
      <WithEnv environment={PROD_ENV}>
        <EditorPage />
      </WithEnv>,
      ["/o/acme/p/api/e/production"],
    );
    expect(fake.api.myProjectPermissions).not.toHaveBeenCalled();
    expect(all("reveal-all")).toHaveLength(1);
    await act(async () => all("reveal-all")[0]!.props.onClick());
    await settle();
    expect(fake.api.discloseSecrets).toHaveBeenCalledTimes(1);
    expect(fake.toastErrors).toEqual([{ title: "Could not reveal", description: "Not authorized for this action" }]);
  });
});
