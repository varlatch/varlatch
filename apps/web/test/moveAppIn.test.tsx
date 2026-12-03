// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Environment, ImportAllowance, PlatformConnection, Project, ProjectPermissions, SyncMove } from "@varlatch/protocol";

/**
 * Moving an existing Coolify application in, on the dashboard: the plan
 * (an admin's, and a member's through an import allowance), the planned
 * move's projection, import allowances on the project and on a Connection,
 * and who sees which control.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  capabilities: ["projects.permissions", "organizations.incident-freeze", "organizations.permissions"] as string[],
  confirm: true,
  projectContext: undefined as unknown,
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
  });
});

vi.mock("react-dom", async (original) => ({
  ...(await original<object>()),
  createPortal: (node: React.ReactNode) => node,
}));
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, identityId: "idn_caller" }) }));
vi.mock("../src/lib/realtime", () => ({ useOrgRealtime: () => {} }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {}, info: () => {}, undo: () => {} }) }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, title, children, footer, "data-testid": id }: Record<string, React.ReactNode> & { open: boolean; "data-testid"?: string }) =>
    open ? (
      <div data-testid={id}>
        <h2>{title}</h2>
        {children}
        {footer}
      </div>
    ) : null,
  useConfirm: () => async () => fake.confirm,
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
vi.mock("../src/features/projects/hooks", async (original) => ({
  ...(await original<typeof import("../src/features/projects/hooks")>()),
  useCapability: (c: string) => fake.capabilities.includes(c),
  useMeta: () => ({ data: { capabilities: fake.capabilities, syncAdapters: ["coolify"] }, isSuccess: true, isError: false }),
  useProjectContext: () => fake.projectContext,
}));

import { VarlatchApiError } from "@varlatch/sdk";
import { ProjectMoves } from "../src/features/moves/ProjectMoves";
import { MovePlanView } from "../src/features/moves/MovePlanView";
import { MovePage } from "../src/features/moves/MovePage";
import { ConnectionAllowancesDrawer, ConnectionAllowancesLine } from "../src/features/moves/ConnectionAllowances";
import { audienceSummary, observedSummary, planFailure, splitRows, sortAllowances } from "../src/features/moves/model";
import { ACTION_INFO, permissionPhrase, refusesImportScope } from "../src/features/access/model";
import { ALL_ACTIONS, PRESETS } from "../src/features/access/shared";

const PROJECT: Project = {
  id: "prj_1",
  organizationId: "org_a",
  slug: "api",
  name: "API",
  contractAuthority: "managed",
  activeContractRevisionId: "rev_1",
  createdAt: "2026-10-01T00:00:00.000Z",
};
const ENVS: Environment[] = [
  {
    id: "env_dev",
    projectId: "prj_1",
    name: "development",
    kind: "shared",
    tier: "development",
    parentEnvironmentId: null,
    ownerIdentityId: null,
    expiresAt: null,
    createdAt: "2026-10-01T00:00:00.000Z",
  },
];
const COOLIFY: PlatformConnection = {
  id: "pcn_c",
  platform: "coolify",
  baseIdentity: "https://coolify.example.com",
  name: "prod coolify",
  credentialKind: "token",
  credentialExpiresAt: null,
  credentialExpirySeenAt: null,
  createdAt: "2026-11-01T00:00:00.000Z",
  updatedAt: null,
} as PlatformConnection;

const ADMIN_ACTIONS: ProjectPermissions["actions"] = ["project.read", "project.manage", "config.sync.manage", "config.sync.import"];
const perms = (role: ProjectPermissions["role"], actions: ProjectPermissions["actions"]): ProjectPermissions => ({
  organizationId: "org_a",
  projectId: "prj_1",
  role,
  actions,
  environments: [],
});

const audience = (identities?: NonNullable<ImportAllowance["audience"]["identities"]>): ImportAllowance["audience"] => ({
  reveal: 2,
  use: 3,
  sync: 1,
  tailnetConditioned: 1,
  ...(identities ? { identities } : {}),
});
const allowance = (over: Partial<ImportAllowance> = {}): ImportAllowance => ({
  id: "sia_1",
  state: "open",
  connectionId: "pcn_c",
  applicationUuid: "k4s8w0c0o4kw",
  projectId: "prj_1",
  environmentName: "production",
  environmentTier: "production",
  createdBy: "idn_admin",
  createdAt: "2026-12-01T00:00:00.000Z",
  expiresAt: "2026-12-31T00:00:00.000Z",
  consumedByMove: null,
  consumedAt: null,
  revokedAt: null,
  revokedBy: null,
  audience: audience(),
  ...over,
});

const MOVE: SyncMove = {
  id: "smv_1",
  state: "staged",
  version: 1,
  projectId: "prj_1",
  environmentName: "production",
  environmentTier: "production",
  connectionId: "pcn_c",
  applicationUuid: "k4s8w0c0o4kw",
  coolifyVersion: "4.7.10",
  allowanceId: null,
  createdBy: "idn_caller",
  createdAt: "2026-12-03T00:00:00.000Z",
  expiresAt: "2027-01-02T00:00:00.000Z",
  rows: [
    { name: "DATABASE_URL", outcome: "adoptable", observed: "value", form: "literal", exposure: "runtime-only" },
    { name: "GITHUB_TOKEN", outcome: "adoptable", observed: "value", form: "default", exposure: "both" },
    { name: "STRIPE_KEY", outcome: "excluded", observed: "withheld", reason: "withheld" },
    { name: "EMPTY_ONE", outcome: "excluded", observed: "empty", reason: "empty" },
    { name: "SERVICE_FQDN_APP", outcome: "excluded", observed: "value", reason: "coolify-owned" },
    { name: "", outcome: "excluded", observed: "value", reason: "invalid-name" },
  ],
  adoptable: 2,
  excluded: 4,
  unnamedRows: 1,
  observed: { value: 4, empty: 1, null: 0, withheld: 1, locked: 0 },
  previewRows: 2,
  options: { platformExpands: ["GITHUB_TOKEN"], runtimeOnly: ["DATABASE_URL"], buildOnly: [] },
};

let root: ReactTestRenderer;
const flush = async () => {
  for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
async function mount(node: React.ReactElement, path = "/o/acme/p/api/integrations", page?: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/o/:org/p/:project/integrations" element={node} />
            <Route path="/o/:org/p/:project/moves/:move" element={page ?? <div data-testid="landed-on-move" />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await flush();
}
const all = (id: string) => root.root.findAll((n) => n.props["data-testid"] === id && typeof n.type === "string");
const one = (id: string) => {
  const found = root.root.findAll((n) => n.props["data-testid"] === id);
  if (found.length === 0) throw new Error(`no ${id}`);
  return found[0]!;
};
const text = (n: ReactTestInstance): string => n.children.map((c) => (typeof c === "string" ? c : text(c))).join("");
const click = async (id: string) => {
  await act(async () => {
    (one(id).props.onClick as () => void)();
  });
  await flush();
};
const type = async (id: string, value: string) => {
  await act(async () => {
    (one(id).props.onChange as (e: { target: { value: string } }) => void)({ target: { value } });
  });
  await flush();
};

function moves(connections: PlatformConnection[] | undefined = [COOLIFY]) {
  return <ProjectMoves org="acme" project={PROJECT} environments={ENVS} connections={connections} />;
}

beforeEach(() => {
  fake.confirm = true;
  fake.projectContext = { org: "acme", project: PROJECT, environments: ENVS };
  fake.api = {
    myProjectPermissions: vi.fn(async () => perms("admin", ADMIN_ACTIONS)),
    myOrganizationPermissions: vi.fn(async () => ({ organizationId: "org_a", role: "admin", actions: [] })),
    listProjectImportAllowances: vi.fn(async () => ({ items: [allowance()], nextCursor: null })),
    listConnectionImportAllowances: vi.fn(async () => ({ items: [allowance()], nextCursor: null })),
    incidentFreeze: vi.fn(async () => ({ freeze: null, resumingTargets: null, history: [] })),
    listIdentities: vi.fn(async () => ({ items: [{ id: "idn_admin", name: "Ada", kind: "human" }], nextCursor: null })),
    listProjects: vi.fn(async () => ({ items: [PROJECT], nextCursor: null })),
    listPlatformDestinations: vi.fn(async () => ({
      check: { status: "ok" },
      items: [
        { destination: { applicationUuid: "k4s8w0c0o4kw" }, label: "shop-api", detail: "https://shop.example.com" },
        { destination: { serviceUuid: "svc0000001" }, label: "a service", detail: "service" },
      ],
      truncated: false,
    })),
    planMove: vi.fn(async () => MOVE),
    createImportAllowance: vi.fn(async () => allowance({ id: "sia_2" })),
    revokeImportAllowance: vi.fn(async () => allowance({ state: "revoked" })),
  };
});

describe("the action vocabulary", () => {
  it("labels config.sync.import Move apps in, in the Sync group, with the preset the design names", () => {
    expect(ACTION_INFO["config.sync.import"]).toMatchObject({ label: "Move apps in", group: "Sync" });
    expect(ALL_ACTIONS).toContain("config.sync.import");
    const preset = PRESETS.find((p) => p.key === "move-apps-in");
    expect(preset?.actions).toEqual(["project.read", "environment.read", "config.metadata.read", "config.sync.import"]);
    expect(permissionPhrase(["config.sync.import", "project.read", "environment.read", "config.metadata.read"])).toBe("Move apps in");
  });

  it("refuses Move apps in on environments or a team's projects, as the server does", () => {
    const actions = ["project.read", "config.sync.import"];
    expect(refusesImportScope(actions, { kind: "organization" })).toBe(false);
    expect(refusesImportScope(actions, { kind: "project", projectId: "prj_1" })).toBe(false);
    expect(refusesImportScope(actions, { kind: "environments", projectId: "prj_1", selector: { kind: "tier", tier: "production" } })).toBe(true);
    expect(refusesImportScope(actions, { kind: "team", teamId: "tem_1" })).toBe(true);
    expect(refusesImportScope(["project.read"], { kind: "team", teamId: "tem_1" })).toBe(false);
  });
});

describe("the move model", () => {
  it("splits rows into taken over and left in Coolify, by reason, and summarizes what Coolify gave", () => {
    const { adoptable, excluded } = splitRows(MOVE);
    expect(adoptable.map((r) => r.name)).toEqual(["DATABASE_URL", "GITHUB_TOKEN"]);
    expect(excluded.map((g) => g.reason)).toEqual(["invalid-name", "coolify-owned", "empty", "withheld"]);
    expect(observedSummary(MOVE)).toBe("2 adoptable, 1 empty, 1 withheld from this token, 2 left in Coolify for another reason");
    expect(observedSummary({ ...MOVE, rows: [], adoptable: 0, excluded: 0, observed: { value: 0, empty: 0, null: 0, withheld: 0, locked: 0 } })).toBe(
      "no variables",
    );
  });

  it("explains each refusal of a plan in words", () => {
    const err = (code: string, details: Record<string, unknown>, message = "refused") =>
      new VarlatchApiError(code === "VALIDATION_FAILED" ? 422 : 409, { code: code as never, message, requestId: "req", details });
    const nothing = planFailure(err("VALIDATION_FAILED", { reason: "nothing-to-adopt", move: { ...MOVE, id: undefined } }));
    expect(nothing.title).toMatch(/Nothing in this application/);
    expect(nothing.body).toMatch(/Read sensitive/);
    expect(nothing.move?.rows).toHaveLength(MOVE.rows.length);
    expect(planFailure(err("VALIDATION_FAILED", { reason: "unsupported-version" })).body).toMatch(/Coolify 4\.7/);
    const read = planFailure(err("VALIDATION_FAILED", { reason: "platform-read-failed", step: "envs", readReason: "ability-denied" }));
    expect(read.body).toMatch(/^It stopped while reading the application's variables\. .*Read sensitive.* Nothing was staged\.$/);
    const unknownRead = planFailure(err("VALIDATION_FAILED", { reason: "platform-read-failed", step: "version", readReason: "new-thing" }, "Coolify did not answer the read"));
    expect(unknownRead.body).toBe("It stopped while reading Coolify's version. Coolify did not answer the read. Nothing was staged.");
    const wider = planFailure(err("ALLOWANCE_AUDIENCE_CHANGED", { reason: "audience-wider", widened: 2 }));
    expect(wider.needsAdmin).toBe(true);
    expect(wider.body).toMatch(/2 more identities/);
    expect(wider.body).toMatch(/Ask an admin for a new allowance/);
    expect(planFailure(err("CONSUMED", { reason: "allowance-consumed" })).title).toMatch(/used already/);
    expect(planFailure(err("EXPIRED", { reason: "allowance-revoked" })).title).toMatch(/revoked/);
    expect(planFailure(err("EXPIRED", { reason: "allowance-expired" })).title).toMatch(/expired/);
    expect(planFailure(err("VALIDATION_FAILED", { reason: "environment-name-taken" })).title).toMatch(/exists already/);
  });

  it("lists open allowances first, soonest to expire first, and summarizes an approved audience", () => {
    const items = [
      allowance({ id: "a", state: "consumed" }),
      allowance({ id: "b", expiresAt: "2026-12-30T00:00:00.000Z" }),
      allowance({ id: "c", expiresAt: "2026-12-10T00:00:00.000Z" }),
    ];
    expect(sortAllowances(items).map((a) => a.id)).toEqual(["c", "b", "a"]);
    expect(audienceSummary(audience())).toBe("2 could reveal, 3 could use, 1 could manage its integration, 1 of them only while a tailnet requirement holds");
  });
});

describe("the planned move's projection", () => {
  it("shows names and reasons, never asks for a value, and says how withheld values become readable", async () => {
    await mount(<MovePlanView move={MOVE} org="acme" applicationLabel="shop-api" canReplaceCredential />);
    const plan = text(one("move-plan"));
    expect(text(one("move-summary"))).toMatch(/^2 adoptable/);
    expect(text(one("move-adoptable"))).toContain("DATABASE_URL");
    expect(text(one("move-adoptable"))).toContain("runtime only");
    expect(text(one("move-adoptable"))).toContain("Coolify resolves it");
    expect(text(one("move-excluded"))).toContain("STRIPE_KEY");
    expect(text(one("move-excluded"))).toContain("Set by Coolify");
    expect(text(one("move-unnamed"))).toMatch(/^1 more/);
    expect(text(one("move-withheld"))).toMatch(/Read sensitive/);
    const replace = root.root.findAll((n) => typeof n.props.to === "string" && n.props.to.includes("replace=pcn_c"));
    expect(replace.length).toBeGreaterThan(0);
    expect(text(one("move-next-step"))).toMatch(/later release/);
    expect(plan).not.toMatch(/value:/i);
  });

  it("asks a member to have an admin replace the credential", async () => {
    await mount(<MovePlanView move={MOVE} org="acme" />);
    expect(text(one("move-withheld"))).toMatch(/ask an admin to replace/);
  });
});

describe("Move an app in, on the project", () => {
  it("offers an Organization admin the plan and new allowances, not the member's plan", async () => {
    await mount(moves());
    expect(all("project-moves")).toHaveLength(1);
    expect(all("move-app-in")).toHaveLength(1);
    expect(all("new-import-allowance")).toHaveLength(1);
    expect(all("plan-with-sia_1")).toEqual([]);
    expect(all("revoke-allowance-sia_1")).toHaveLength(1);
    expect(text(one("allowance-audience-sia_1"))).toMatch(/2 could reveal/);
  });

  it("offers someone with the admin permissions but not the admin role the plan, not new allowances", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ADMIN_ACTIONS));
    await mount(moves());
    expect(all("move-app-in")).toHaveLength(1);
    expect(all("new-import-allowance")).toEqual([]);
  });

  it("points an admin without a Coolify connection at the Connections page", async () => {
    await mount(moves([]));
    expect(all("move-app-in")).toEqual([]);
    expect(all("moves-no-coolify")).toHaveLength(1);
  });

  it("lets a member holding Move apps in plan with an open allowance alone, and opens the planned move", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ["project.read", "config.sync.import"]));
    fake.api.listProjectImportAllowances = vi.fn(async () => ({
      items: [allowance(), allowance({ id: "sia_old", state: "consumed", consumedAt: "2026-12-02T00:00:00.000Z" })],
      nextCursor: null,
    }));
    await mount(moves(undefined));
    expect(all("move-app-in")).toEqual([]);
    expect(all("new-import-allowance")).toEqual([]);
    expect(all("revoke-allowance-sia_1")).toEqual([]);
    expect(all("plan-with-sia_old")).toEqual([]);
    await click("plan-with-sia_1");
    expect(fake.api.planMove).toHaveBeenCalledWith("acme", "api", { allowanceId: "sia_1" });
    expect(all("landed-on-move")).toHaveLength(1);
  });

  it("explains a wider audience to a member in words", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ["project.read", "config.sync.import"]));
    fake.api.planMove = vi.fn(async () => {
      throw new VarlatchApiError(409, { code: "ALLOWANCE_AUDIENCE_CHANGED", message: "x", requestId: "req", details: { reason: "audience-wider", widened: 1 } });
    });
    await mount(moves(undefined));
    await click("plan-with-sia_1");
    expect(text(one("member-plan-error"))).toMatch(/more people or machines could reveal, use or sync/);
    expect(text(one("member-plan-error"))).toMatch(/Ask an admin for a new allowance/);
  });

  it("tells a member without allowances to ask an admin", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ["project.read", "config.sync.import"]));
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [], nextCursor: null }));
    await mount(moves(undefined));
    expect(text(one("allowances-empty"))).toMatch(/An admin creates one/);
  });

  it("is not shown, and not asked for, without either permission", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ["project.read"]));
    await mount(moves(undefined));
    expect(all("project-moves")).toEqual([]);
    expect(fake.api.listProjectImportAllowances).not.toHaveBeenCalled();
  });

  it("is not shown by a server that does not list allowances", async () => {
    fake.api.listProjectImportAllowances = vi.fn(async () => {
      throw new VarlatchApiError(404, { code: "RESOURCE_NOT_FOUND", message: "Not found", requestId: "req" });
    });
    await mount(moves());
    expect(all("project-moves")).toEqual([]);
  });

  it("while frozen, offers neither a plan nor a new allowance, and still revocation", async () => {
    fake.api.incidentFreeze = vi.fn(async () => ({ freeze: { id: "ofz_1" }, resumingTargets: null, history: [] }));
    await mount(moves());
    expect(all("moves-frozen")).toHaveLength(1);
    expect(all("move-app-in")).toEqual([]);
    expect(all("new-import-allowance")).toEqual([]);
    expect(all("revoke-allowance-sia_1")).toHaveLength(1);
  });

  it("plans an admin's move from the chosen Connection, application and environment, then opens it", async () => {
    await mount(moves());
    await click("move-app-in");
    expect(fake.api.listPlatformDestinations).toHaveBeenCalledWith("acme", { connectionId: "pcn_c" });
    // Applications only: the service is not offered.
    expect(all("destination-option-k4s8w0c0o4kw")).toHaveLength(1);
    expect(root.root.findAll((n) => n.props["data-testid"] === "destination-option-svc0000001")).toEqual([]);
    await click("destination-option-k4s8w0c0o4kw");
    await type("move-environment-name", "development");
    expect(one("move-plan-submit").props.disabled).toBe(true);
    await type("move-environment-name", "Production");
    expect(one("move-plan-submit").props.disabled).toBe(false);
    await click("move-plan-submit");
    expect(fake.api.planMove).toHaveBeenCalledWith("acme", "api", {
      connectionId: "pcn_c",
      applicationUuid: "k4s8w0c0o4kw",
      environmentName: "production",
      environmentTier: "production",
    });
    expect(all("landed-on-move")).toHaveLength(1);
  });

  it("shows what was read when nothing qualifies, with nothing staged", async () => {
    fake.api.planMove = vi.fn(async () => {
      throw new VarlatchApiError(422, {
        code: "VALIDATION_FAILED",
        message: "Nothing in this application can be moved in: no variable qualifies",
        requestId: "req",
        details: { reason: "nothing-to-adopt", move: { ...MOVE, id: undefined, state: undefined, adoptable: 0, rows: MOVE.rows.filter((r) => r.outcome === "excluded") } },
      });
    });
    await mount(moves());
    await click("move-app-in");
    await type("move-application", "k4s8w0c0o4kw");
    await type("move-environment-name", "production");
    await click("move-plan-submit");
    expect(text(one("move-plan-error"))).toMatch(/Read sensitive/);
    expect(text(one("move-excluded"))).toContain("STRIPE_KEY");
    expect(all("move-next-step")).toEqual([]);
    expect(all("landed-on-move")).toEqual([]);
  });

  it("creates an allowance for this project through the approval the client asks for", async () => {
    await mount(moves());
    await click("new-import-allowance");
    expect(text(one("import-allowance-approval-note"))).toMatch(/passkey/);
    await type("move-application", "k4s8w0c0o4kw");
    await type("move-environment-name", "production");
    await click("import-allowance-submit");
    expect(fake.api.createImportAllowance).toHaveBeenCalledWith("acme", "api", {
      connectionId: "pcn_c",
      applicationUuid: "k4s8w0c0o4kw",
      environmentName: "production",
      environmentTier: "production",
    });
  });

  it("revokes an open allowance after confirming", async () => {
    await mount(moves());
    await click("revoke-allowance-sia_1");
    expect(fake.api.revokeImportAllowance).toHaveBeenCalledWith("acme", "api", "sia_1");
  });
});

describe("import allowances on a Connection", () => {
  it("counts open allowances on the card", async () => {
    await mount(<ConnectionAllowancesLine connectionId="pcn_c" items={[allowance(), allowance({ id: "x", state: "expired" })]} onOpen={() => {}} />);
    expect(text(one("connection-allowances-pcn_c"))).toMatch(/1 open import allowance, 1 past/);
  });

  it("lists them by project with the approved audience by identity, and lets an admin create one", async () => {
    const identities = [{ id: "idn_bo", kind: "human" as const, name: "Bo", reveal: "always" as const, use: "tailnet" as const, sync: null }];
    await mount(
      <ConnectionAllowancesDrawer
        org="acme"
        connection={COOLIFY}
        items={[allowance({ audience: audience(identities) })]}
        environmentNamesOf={() => []}
        canCreate
        onClose={() => {}}
      />,
    );
    expect(text(one("connection-allowances-list"))).toContain("api /");
    await act(async () => {
      const toggle = root.root.findAll((n) => n.type === "button" && n.props["aria-expanded"] === false)[0]!;
      (toggle.props.onClick as () => void)();
    });
    expect(text(one("allowance-identities-sia_1"))).toContain("Bo");
    expect(text(one("allowance-identities-sia_1"))).toContain("on the tailnet");
    await click("connection-new-allowance");
    expect(all("import-allowance-dialog")).toHaveLength(1);
    expect(all("move-connection")).toEqual([]);
  });

  it("offers no new allowance to anyone else", async () => {
    await mount(<ConnectionAllowancesDrawer org="acme" connection={COOLIFY} items={[]} environmentNamesOf={() => []} canCreate={false} onClose={() => {}} />);
    expect(all("connection-allowances-empty")).toHaveLength(1);
    expect(all("connection-new-allowance")).toEqual([]);
  });
});

describe("a planned move's page", () => {
  it("reads the move back and shows its projection", async () => {
    fake.api.getMove = vi.fn(async () => MOVE);
    await mount(<div />, "/o/acme/p/api/moves/smv_1", <MovePage />);
    expect(fake.api.getMove).toHaveBeenCalledWith("acme", "api", "smv_1", expect.anything());
    expect(text(one("move-page"))).toContain("Planned");
    expect(text(one("move-adoptable"))).toContain("GITHUB_TOKEN");
  });

  it("says a plan is kept 30 days when it is gone", async () => {
    fake.api.getMove = vi.fn(async () => {
      throw new VarlatchApiError(404, { code: "RESOURCE_NOT_FOUND", message: "Move not found", requestId: "req" });
    });
    await mount(<div />, "/o/acme/p/api/moves/smv_gone", <MovePage />);
    expect(text(one("move-not-found"))).toMatch(/kept for 30 days/);
  });
});
