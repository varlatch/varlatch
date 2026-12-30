// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes, useNavigate, useParams } from "react-router-dom";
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
  capabilities: [] as string[],
  adapters: [] as string[],
  confirm: true,
  projectContext: undefined as unknown,
  // What each mounted view asked to refetch, by realtime domain.
  subscriptions: new Map<string, { domains: "*" | string[]; keys: unknown[][] }>(),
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
vi.mock("../src/lib/realtime", () => ({
  useOrgRealtime: (_org: string, domains: "*" | string[], keys: unknown[][]) => {
    fake.subscriptions.set(JSON.stringify([domains, keys]), { domains, keys });
  },
}));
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
  useMeta: () => ({ data: { capabilities: fake.capabilities, syncAdapters: fake.adapters }, isSuccess: true, isError: false }),
  useProjectContext: () => fake.projectContext,
}));

import { VarlatchApiError } from "@varlatch/sdk";
import { allByTestId, clickTestId, createTestQueryClient, flush as flushRender, oneByTestId, textOfNode, typeTestId } from "./harness";
import { ProjectMoves } from "../src/features/moves/ProjectMoves";
import { MovePlanView } from "../src/features/moves/MovePlanView";
import { MovePage } from "../src/features/moves/MovePage";
import { ConnectionAllowancesDrawer, ConnectionAllowancesLine } from "../src/features/moves/ConnectionAllowances";
import { allowanceState, audienceSummary, moveKeys, observedSummary, openCount, planFailure, planSummary, splitRows, sortAllowances } from "../src/features/moves/model";
import { allowanceFailure } from "../src/features/moves/MoveDialogs";
import { useMoveDestination, type MoveDestinationState } from "../src/features/moves/MoveFields";
import { ProjectIntegrations } from "../src/features/projects/ProjectIntegrations";
import { FreezeGate } from "../src/features/security-controls/IncidentFreeze";
import { connectionsKey } from "../src/features/sync/keys";
import { keys } from "../src/features/projects/hooks";
import { projectPermissionsKey } from "../src/features/security-controls/keys";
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

const inDays = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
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
  // Relative to the clock: an allowance past its expiry reads as expired.
  expiresAt: inDays(20),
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
let client: QueryClient;
const flush = () => flushRender(4);
async function mount(node: React.ReactElement, path = "/o/acme/p/api/integrations", page?: React.ReactElement) {
  client = createTestQueryClient();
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
const all = (id: string) => allByTestId(root, id);
const one = (id: string) => oneByTestId(root, id);
const text = textOfNode;
const click = (id: string) => clickTestId(root, id, 4);
const type = (id: string, value: string) => typeTestId(root, id, value, 4);

/** `null`: the organization's connections did not list (no org-wide config.sync.manage). */
function moves(connections: PlatformConnection[] | null = [COOLIFY]) {
  return <ProjectMoves org="acme" project={PROJECT} environments={ENVS} connections={connections ?? undefined} />;
}

beforeEach(() => {
  fake.subscriptions.clear();
  fake.capabilities = ["projects.permissions", "organizations.incident-freeze", "organizations.permissions", "sync.targets"];
  fake.adapters = ["coolify"];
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
    listMoves: vi.fn(async () => ({ items: [], nextCursor: null })),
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
    expect(observedSummary(MOVE)).toBe("2 can move, 1 empty, 1 hidden from Varlatch, 2 stay in Coolify for another reason");
    expect(observedSummary({ ...MOVE, rows: [], adoptable: 0, excluded: 0, observed: { value: 0, empty: 0, null: 0, withheld: 0, locked: 0 } })).toBe(
      "no variables",
    );
  });

  it("says in one line what moves in and what stays", () => {
    const say = (adoptable: number, excluded: number) => planSummary({ ...MOVE, adoptable, excluded });
    expect(say(22, 3)).toBe("22 settings move in, 3 stay in Coolify.");
    expect(say(1, 1)).toBe("1 setting moves in, 1 stays in Coolify.");
    expect(say(2, 0)).toBe("2 settings move in.");
    expect(say(0, 4)).toBe("Nothing moves in. 4 settings stay in Coolify.");
    expect(say(0, 0)).toBe("This application has no settings.");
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
      allowance({ id: "b", expiresAt: inDays(25) }),
      allowance({ id: "c", expiresAt: inDays(5) }),
    ];
    expect(sortAllowances(items).map((a) => a.id)).toEqual(["c", "b", "a"]);
    expect(audienceSummary(audience())).toBe("2 could see them, 3 could use, 1 could manage its integration, 1 of them only while a tailnet requirement holds");
  });
});

describe("the planned move's projection", () => {
  it("shows names and reasons, never asks for a value, and says how withheld values become readable", async () => {
    await mount(<MovePlanView move={MOVE} org="acme" applicationLabel="shop-api" canReplaceCredential staged />);
    const plan = text(one("move-plan"));
    expect(text(one("move-summary"))).toBe("2 settings move in, 4 stay in Coolify.");
    expect(text(one("move-adoptable"))).toContain("DATABASE_URL");
    expect(text(one("move-adoptable"))).toContain("runtime only");
    expect(text(one("move-adoptable"))).toContain("Coolify resolves it");
    expect(text(one("move-excluded"))).toContain("STRIPE_KEY");
    expect(text(one("move-excluded"))).toContain("Set by Coolify");
    expect(text(one("move-unnamed"))).toMatch(/^1 more/);
    expect(text(one("move-withheld"))).toMatch(/Read sensitive/);
    const replace = root.root.findAll((n) => typeof n.props.to === "string" && n.props.to.includes("replace=pcn_c"));
    expect(replace.length).toBeGreaterThan(0);
    expect(text(one("move-next-step"))).toMatch(/Nothing has changed yet/);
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
    expect(one("move-guide-link").props.href).toBe("https://docs.varlatch.com/move-an-app-in/");
    expect(all("move-app-in")).toHaveLength(1);
    expect(all("new-import-allowance")).toHaveLength(1);
    expect(all("plan-with-sia_1")).toEqual([]);
    expect(all("revoke-allowance-sia_1")).toHaveLength(1);
    expect(text(one("allowance-audience-sia_1"))).toMatch(/2 could see them/);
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
    await mount(moves(null));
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
    await mount(moves(null));
    await click("plan-with-sia_1");
    expect(text(one("member-plan-error"))).toMatch(/more people or machines could see, use or sync/);
    expect(text(one("member-plan-error"))).toMatch(/Ask an admin for a new allowance/);
  });

  it("tells a member without allowances to ask an admin", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ["project.read", "config.sync.import"]));
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [], nextCursor: null }));
    await mount(moves(null));
    expect(text(one("allowances-empty"))).toMatch(/An admin creates one/);
  });

  it("is not shown, and not asked for, without either permission", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ["project.read"]));
    await mount(moves(null));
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
    expect(text(one("connection-allowances-pcn_c"))).toMatch(/1 move allowed to others, 1 past/);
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

const MEMBER_ACTIONS: ProjectPermissions["actions"] = ["project.read", "config.sync.import"];
const denied = (details?: Record<string, unknown>) =>
  new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Permission denied", requestId: "req", ...(details ? { details } : {}) });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}
/** A realtime signal for `domain`: what every mounted view subscribed to it refetches. */
const signal = async (domain: string) => {
  await act(async () => {
    for (const { domains, keys: queryKeys } of fake.subscriptions.values()) {
      if (domains === "*" || domains.includes(domain)) for (const queryKey of queryKeys) void client.invalidateQueries({ queryKey });
    }
  });
  await flush();
};
const buttonNamed = (name: string) => root.root.findAll((n) => n.type === "button" && text(n) === name)[0]!;

describe("whose authority a move uses", () => {
  it("treats sync permissions granted on this project alone as a member's: an allowance's plan, no admin path, no revoke", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ADMIN_ACTIONS));
    // The organization's connections did not list: no org-wide config.sync.manage.
    await mount(moves(null));
    expect(all("move-app-in")).toEqual([]);
    expect(all("new-import-allowance")).toEqual([]);
    expect(all("moves-no-coolify")).toEqual([]);
    expect(all("revoke-allowance-sia_1")).toEqual([]);
    expect(all("plan-with-sia_1")).toHaveLength(1);
  });

  it("offers no path until the organization's connections answered", async () => {
    await mount(<ProjectMoves org="acme" project={PROJECT} environments={ENVS} connections={undefined} authorityKnown={false} />);
    expect(all("project-moves")).toEqual([]);
  });

  it("names what a plan needs on an environment of the requested tier, and what an allowance needs", () => {
    expect(planFailure(denied(), { tier: "staging" }).body).toMatch(/config\.sync\.manage on the whole organization.*an environment of the staging tier/);
    expect(planFailure(denied(), { member: true }).body).toMatch(/Move apps in \(config\.sync\.import\) on this project/);
    expect(allowanceFailure(denied(), "production")).toMatch(/an environment of the production tier/);
    expect(allowanceFailure(denied({ reason: "admin-only" }), "production")).toMatch(/Only an organization admin/);
    expect(allowanceFailure(denied({ reason: "dashboard-only" }), "production")).toMatch(/dashboard session/);
  });

  it("explains an admin's refused tier in the dialog, for the tier the request named", async () => {
    fake.api.planMove = vi.fn(async () => {
      throw denied();
    });
    await mount(moves());
    await click("move-app-in");
    await type("move-application", "k4s8w0c0o4kw");
    await type("move-environment-name", "production");
    await click("move-plan-submit");
    expect(text(one("move-plan-error"))).toMatch(/an environment of the production tier in this project/);
  });
});

describe("with outbound sync off, or no Coolify adapter", () => {
  const cases: [string, () => void][] = [
    ["sync off", () => void (fake.capabilities = fake.capabilities.filter((c) => c !== "sync.targets"))],
    ["no Coolify adapter", () => void (fake.adapters = ["github-actions"])],
  ];
  for (const [what, setup] of cases) {
    it(`${what}: offers an admin neither a plan nor an allowance, and still lists and revokes`, async () => {
      setup();
      await mount(moves());
      expect(all("moves-sync-off")).toHaveLength(1);
      expect(all("move-app-in")).toEqual([]);
      expect(all("new-import-allowance")).toEqual([]);
      expect(all("revoke-allowance-sia_1")).toHaveLength(1);
    });

    it(`${what}: shows a member the allowance without a plan button`, async () => {
      setup();
      fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
      await mount(moves(null));
      expect(all("moves-sync-off")).toHaveLength(1);
      expect(root.root.findAll((n) => n.props["data-allowance"] === "sia_1" && typeof n.type === "string")).toHaveLength(1);
      expect(all("plan-with-sia_1")).toEqual([]);
    });
  }
});

describe("a member's refused plan", () => {
  beforeEach(() => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
  });

  it("shows what was read when nothing qualifies, says nothing was staged, and who can fix the credential", async () => {
    fake.api.planMove = vi.fn(async () => {
      throw new VarlatchApiError(422, {
        code: "VALIDATION_FAILED",
        message: "Nothing in this application can be moved in",
        requestId: "req",
        details: { reason: "nothing-to-adopt", move: { ...MOVE, id: undefined, adoptable: 0, rows: MOVE.rows.filter((r) => r.outcome === "excluded") } },
      });
    });
    await mount(moves(null));
    await click("plan-with-sia_1");
    const callout = text(one("member-plan-error"));
    expect(callout).toMatch(/no plan was staged and the allowance is still open/);
    expect(callout).toMatch(/Ask an admin to give the token that permission/);
    expect(text(one("move-excluded"))).toContain("STRIPE_KEY");
    expect(text(one("move-withheld"))).toMatch(/ask an admin to replace/);
    expect(all("move-next-step")).toEqual([]);
    expect(all("landed-on-move")).toEqual([]);
  });

  it("says a wider audience staged no plan", () => {
    const wider = planFailure(
      new VarlatchApiError(409, { code: "ALLOWANCE_AUDIENCE_CHANGED", message: "x", requestId: "req", details: { reason: "audience-wider", widened: 1 } }),
      { member: true },
    );
    expect(wider.body).toMatch(/No plan was staged/);
    expect(wider.body).not.toMatch(/Nothing was read/);
  });

  it("says an admin can fix a credential the platform refused", () => {
    const read = planFailure(
      new VarlatchApiError(422, {
        code: "VALIDATION_FAILED",
        message: "Coolify refused the token.",
        requestId: "req",
        details: { reason: "platform-read-failed", step: "envs", readReason: "token-rejected" },
      }),
      { member: true },
    );
    expect(read.body).toMatch(/An admin of this organization can fix it\.$/);
  });
});

describe("a plan that is out", () => {
  it("holds the other allowances' plan buttons until it answers", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [allowance(), allowance({ id: "sia_2", expiresAt: inDays(10) })], nextCursor: null }));
    const pending = deferred<SyncMove>();
    fake.api.planMove = vi.fn(() => pending.promise);
    await mount(moves(null));
    await click("plan-with-sia_1");
    expect(one("plan-with-sia_1").props.loading).toBe(true);
    expect(one("plan-with-sia_2").props.disabled).toBe(true);
    await act(async () => pending.resolve(MOVE));
    await flush();
    expect(all("landed-on-move")).toHaveLength(1);
  });

  it("opens nothing once a member left the tab before it answered", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    const pending = deferred<SyncMove>();
    fake.api.planMove = vi.fn(() => pending.promise);
    let leave!: () => void;
    function Tab({ children }: { children: React.ReactNode }) {
      const [shown, setShown] = React.useState(true);
      leave = () => setShown(false);
      return shown ? <>{children}</> : <p data-testid="elsewhere" />;
    }
    await mount(<Tab>{moves(null)}</Tab>);
    await click("plan-with-sia_1");
    await act(async () => leave());
    await act(async () => pending.resolve(MOVE));
    await flush();
    expect(all("elsewhere")).toHaveLength(1);
    expect(all("landed-on-move")).toEqual([]);
  });

  it("holds an admin's fields while it is out, and opens nothing once the dialog closed", async () => {
    const pending = deferred<SyncMove>();
    fake.api.planMove = vi.fn(() => pending.promise);
    await mount(moves());
    await click("move-app-in");
    await type("move-application", "k4s8w0c0o4kw");
    await type("move-environment-name", "production");
    await click("move-plan-submit");
    expect(all("move-fields")[0]!.props.disabled).toBe(true);
    await act(async () => buttonNamed("Cancel").props.onClick());
    expect(all("move-in-dialog")).toEqual([]);
    await act(async () => pending.resolve(MOVE));
    await flush();
    expect(all("landed-on-move")).toEqual([]);
    expect(fake.api.planMove).toHaveBeenCalledTimes(1);
  });

  it("drops the application when a refresh drops the connection it was picked on", async () => {
    const OTHER = { ...COOLIFY, id: "pcn_d", name: "staging coolify" } as PlatformConnection;
    let state!: MoveDestinationState;
    let setConnections!: (c: PlatformConnection[]) => void;
    function Harness() {
      const [connections, set] = React.useState<PlatformConnection[]>([COOLIFY, OTHER]);
      setConnections = set;
      state = useMoveDestination(connections);
      return null;
    }
    await mount(<Harness />);
    await act(async () => state.setConnectionId("pcn_d"));
    await act(async () => state.setApplicationUuid("k4s8w0c0o4kw"));
    await act(async () => state.setEnvironmentName("production"));
    expect(state.value).toMatchObject({ connectionId: "pcn_d", applicationUuid: "k4s8w0c0o4kw" });
    expect(state.valid).toBe(true);
    await act(async () => setConnections([COOLIFY]));
    expect(state.value).toMatchObject({ connectionId: "pcn_c", applicationUuid: "" });
    expect(state.applicationInput).toBe("");
    expect(state.valid).toBe(false);

    // The connection comes back: neither it nor the application picked on it returns.
    await act(async () => setConnections([COOLIFY, OTHER]));
    expect(state.value).toMatchObject({ connectionId: "pcn_c", applicationUuid: "" });
    expect(state.valid).toBe(false);

    // A fresh choice on it counts, and switching connections drops it again.
    await act(async () => state.setConnectionId("pcn_d"));
    await act(async () => state.setApplicationUuid("k4s8w0c0o4kw"));
    expect(state.valid).toBe(true);
    await act(async () => state.setConnectionId("pcn_c"));
    await act(async () => state.setConnectionId("pcn_d"));
    expect(state.value).toMatchObject({ connectionId: "pcn_d", applicationUuid: "" });
  });
});

describe("an allowance past its expiry", () => {
  const stale = () => allowance({ expiresAt: inDays(-1) });

  it("reads as expired everywhere, whatever state the list gave", async () => {
    expect(allowanceState(stale(), Date.now())).toBe("expired");
    expect(openCount([stale(), allowance({ id: "sia_2" })], Date.now())).toBe(1);
    expect(sortAllowances([stale(), allowance({ id: "sia_2" })]).map((a) => a.id)).toEqual(["sia_2", "sia_1"]);

    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [stale()], nextCursor: null }));
    await mount(moves(null));
    const row = root.root.find((n) => n.props["data-allowance"] === "sia_1" && typeof n.type === "string");
    expect(row.props["data-state"]).toBe("expired");
    expect(text(row)).toContain("Expired");
    expect(all("plan-with-sia_1")).toEqual([]);
    expect(text(one("project-moves"))).not.toMatch(/open\)/);
  });

  it("offers an admin no revoke, and the Connection's card counts it as past", async () => {
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [stale()], nextCursor: null }));
    await mount(moves());
    expect(all("revoke-allowance-sia_1")).toEqual([]);
    await act(async () => root.unmount());
    await mount(<ConnectionAllowancesLine connectionId="pcn_c" items={[stale()]} onOpen={() => {}} />);
    expect(text(one("connection-allowances-pcn_c"))).toMatch(/Nobody else may move an app in, 1 past/);
  });
});

describe("the move fields' labels", () => {
  it("tie each label and its help or error text to its control", async () => {
    await mount(moves());
    await click("move-app-in");
    const control = (testId: string) => root.root.find((n) => typeof n.type === "string" && n.props["data-testid"] === testId);
    const labelFor = (id: string) => root.root.find((n) => n.type === "label" && n.props.htmlFor === id);
    const describedBy = (id: string) => root.root.find((n) => n.type === "p" && n.props.id === id);

    const app = control("move-application");
    expect(text(labelFor(app.props.id))).toBe("Application");
    expect(text(describedBy(app.props["aria-describedby"]))).toMatch(/paste its UUID/);
    const env = control("move-environment-name");
    expect(text(labelFor(env.props.id))).toBe("New environment");
    expect(text(describedBy(env.props["aria-describedby"]))).toMatch(/creates this root environment/);
    const tier = control("move-environment-tier-trigger");
    expect(text(labelFor(tier.props.id))).toBe("Tier");
    expect(text(describedBy(tier.props["aria-describedby"]))).toMatch(/Decides who can read the values/);

    await type("move-application", "not a uuid!");
    expect(text(describedBy(control("move-application").props["aria-describedby"]))).toMatch(/does not look like a Coolify application UUID/);
  });
});

describe("while frozen, through the freeze gate", () => {
  beforeEach(() => {
    fake.api.incidentFreeze = vi.fn(async () => ({
      freeze: {
        id: "ofz_1",
        frozenAt: "2026-12-03T10:00:00.000Z",
        frozenBy: { id: "idn_admin", name: "Ada" },
        reason: "A token leaked",
        liftedAt: null,
        liftedBy: null,
        liftMethod: null,
      },
      resumingTargets: null,
      history: [],
    }));
    fake.api.listOrgSyncTargets = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listPlatformConnections = vi.fn(async () => ({ items: [COOLIFY], nextCursor: null }));
    fake.api.getMove = vi.fn(async () => MOVE);
  });

  it("opens the project's Integrations tab with its allowances, and offers no plan or new allowance", async () => {
    await mount(
      <FreezeGate org="acme">
        <ProjectIntegrations />
      </FreezeGate>,
    );
    expect(text(one("incident-freeze-banner"))).not.toContain("This page is not available");
    expect(all("project-moves")).toHaveLength(1);
    expect(all("moves-frozen")).toHaveLength(1);
    expect(all("project-integrations-frozen")).toHaveLength(1);
    expect(all("move-app-in")).toEqual([]);
    expect(all("new-import-allowance")).toEqual([]);
    expect(all("revoke-allowance-sia_1")).toHaveLength(1);
  });

  it("opens a member's tab without a plan button", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listOrgSyncTargets = vi.fn(async () => {
      throw denied();
    });
    await mount(
      <FreezeGate org="acme">
        <ProjectIntegrations />
      </FreezeGate>,
    );
    expect(all("project-moves")).toHaveLength(1);
    expect(all("plan-with-sia_1")).toEqual([]);
  });

  it("opens a saved move's page", async () => {
    await mount(
      <div />,
      "/o/acme/p/api/moves/smv_1",
      <FreezeGate org="acme">
        <MovePage />
      </FreezeGate>,
    );
    expect(all("incident-freeze-banner")).toHaveLength(1);
    expect(text(one("move-adoptable"))).toContain("GITHUB_TOKEN");
  });
});

describe("authority a refresh withdraws", () => {
  beforeEach(() => {
    // Sync permissions on the organization, and Move apps in.
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ADMIN_ACTIONS));
    fake.api.listOrgSyncTargets = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listPlatformConnections = vi.fn(async () => ({ items: [COOLIFY], nextCursor: null }));
  });
  const refresh = async (queryKey: readonly unknown[]) => {
    await act(async () => void client.invalidateQueries({ queryKey }));
    await flush();
  };
  const adminControls = () => {
    expect(all("move-app-in")).toHaveLength(1);
    expect(all("revoke-allowance-sia_1")).toHaveLength(1);
    expect(all("plan-with-sia_1")).toEqual([]);
  };
  const memberControls = () => {
    expect(all("move-app-in")).toEqual([]);
    expect(all("revoke-allowance-sia_1")).toEqual([]);
    expect(all("plan-with-sia_1")).toHaveLength(1);
  };

  it("drops the admin path when the connections list is refused on refresh, and leaves the allowance's", async () => {
    await mount(<ProjectIntegrations />);
    adminControls();
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw denied();
    });
    await refresh(connectionsKey("acme"));
    memberControls();
  });

  it("drops it when the sync targets are refused on refresh", async () => {
    await mount(<ProjectIntegrations />);
    adminControls();
    fake.api.listOrgSyncTargets = vi.fn(async () => {
      throw denied();
    });
    await refresh(keys.orgSyncTargets("acme"));
    memberControls();
  });

  it("stays withdrawn through a refused refresh and then a failed one, until a success", async () => {
    await mount(<ProjectIntegrations />);
    adminControls();
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw denied();
    });
    await refresh(connectionsKey("acme"));
    memberControls();
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
    });
    await refresh(connectionsKey("acme"));
    memberControls();
    fake.api.listPlatformConnections = vi.fn(async () => ({ items: [COOLIFY], nextCursor: null }));
    await refresh(connectionsKey("acme"));
    adminControls();
  });

  it("stays withdrawn when the sync targets are refused and then fail otherwise", async () => {
    await mount(<ProjectIntegrations />);
    fake.api.listOrgSyncTargets = vi.fn(async () => {
      throw denied();
    });
    await refresh(keys.orgSyncTargets("acme"));
    memberControls();
    expect(all("project-integrations-denied")).toHaveLength(1);
    fake.api.listOrgSyncTargets = vi.fn(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
    });
    await refresh(keys.orgSyncTargets("acme"));
    memberControls();
    // The cached integrations stay hidden too, not only the move section.
    expect(all("project-integrations-denied")).toHaveLength(1);
    fake.api.listOrgSyncTargets = vi.fn(async () => ({ items: [], nextCursor: null }));
    await refresh(keys.orgSyncTargets("acme"));
    expect(all("project-integrations-denied")).toEqual([]);
    adminControls();
  });

  for (const domain of ["grant", "role", "membership"]) {
    it(`asks again on a ${domain} change, without waiting for a sync event`, async () => {
      await mount(<ProjectIntegrations />);
      adminControls();
      fake.api.listPlatformConnections = vi.fn(async () => {
        throw denied();
      });
      await signal(domain);
      memberControls();
    });
  }

  it("keeps it through a refresh that failed for another reason", async () => {
    await mount(<ProjectIntegrations />);
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
    });
    await refresh(connectionsKey("acme"));
    adminControls();
  });
});

describe("another project's tab while a plan is out", () => {
  const PROJECT_B: Project = { ...PROJECT, id: "prj_2", slug: "web", name: "Web" };
  let go!: (path: string) => void;
  const projectOf = (slug: string | undefined) => (slug === "web" ? PROJECT_B : PROJECT);
  // The Integrations route stays; only :project changes.
  function Tab() {
    const { project } = useParams();
    go = useNavigate();
    fake.projectContext = { org: "acme", project: projectOf(project), environments: ENVS };
    return <ProjectIntegrations />;
  }
  function BareMoves() {
    const { project } = useParams();
    go = useNavigate();
    return <ProjectMoves org="acme" project={projectOf(project)} environments={ENVS} connections={undefined} />;
  }
  const leaveForWeb = async () => {
    await act(async () => go("/o/acme/p/web/integrations"));
    await flush();
  };

  beforeEach(() => {
    fake.api.listOrgSyncTargets = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listPlatformConnections = vi.fn(async () => ({ items: [COOLIFY], nextCursor: null }));
  });

  it("opens nothing for a member's plan sent from the project left", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listOrgSyncTargets = vi.fn(async () => {
      throw denied();
    });
    const pending = deferred<SyncMove>();
    fake.api.planMove = vi.fn(() => pending.promise);
    await mount(<Tab />);
    await click("plan-with-sia_1");
    await leaveForWeb();
    // The other project starts afresh: nothing is out there.
    expect(one("plan-with-sia_1").props.loading).toBe(false);
    await act(async () => pending.resolve(MOVE));
    await flush();
    expect(fake.api.planMove).toHaveBeenCalledWith("acme", "api", { allowanceId: "sia_1" });
    expect(all("landed-on-move")).toEqual([]);
    expect(all("project-moves")).toHaveLength(1);
  });

  it("opens nothing for an admin's plan sent from the project left", async () => {
    const pending = deferred<SyncMove>();
    fake.api.planMove = vi.fn(() => pending.promise);
    await mount(<Tab />);
    await click("move-app-in");
    await type("move-application", "k4s8w0c0o4kw");
    await type("move-environment-name", "production");
    await click("move-plan-submit");
    await leaveForWeb();
    expect(all("move-in-dialog")).toEqual([]);
    await act(async () => pending.resolve(MOVE));
    await flush();
    expect(fake.api.planMove).toHaveBeenCalledWith("acme", "api", expect.objectContaining({ environmentName: "production" }));
    expect(all("landed-on-move")).toEqual([]);
  });

  it("checks the project an answer was sent for, even where the section is not remounted", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    const pending = deferred<SyncMove>();
    fake.api.planMove = vi.fn(() => pending.promise);
    await mount(<BareMoves />);
    await click("plan-with-sia_1");
    await leaveForWeb();
    await act(async () => pending.resolve(MOVE));
    await flush();
    expect(all("landed-on-move")).toEqual([]);
  });
});

describe("an open form whose permission goes away", () => {
  it("closes the project's allowance form when the organization is frozen, and keeps it closed", async () => {
    await mount(moves());
    await click("new-import-allowance");
    expect(all("import-allowance-dialog")).toHaveLength(1);
    fake.api.incidentFreeze = vi.fn(async () => ({ freeze: { id: "ofz_1" }, resumingTargets: null, history: [] }));
    await act(async () => void client.invalidateQueries());
    await flush();
    expect(all("import-allowance-dialog")).toEqual([]);
    expect(all("moves-frozen")).toHaveLength(1);
    fake.api.incidentFreeze = vi.fn(async () => ({ freeze: null, resumingTargets: null, history: [] }));
    await act(async () => void client.invalidateQueries());
    await flush();
    expect(all("new-import-allowance")).toHaveLength(1);
    expect(all("import-allowance-dialog")).toEqual([]);
  });

  it("closes the plan form the same way", async () => {
    await mount(moves());
    await click("move-app-in");
    expect(all("move-in-dialog")).toHaveLength(1);
    fake.api.incidentFreeze = vi.fn(async () => ({ freeze: { id: "ofz_1" }, resumingTargets: null, history: [] }));
    await act(async () => void client.invalidateQueries());
    await flush();
    expect(all("move-in-dialog")).toEqual([]);
  });

  it("returns a Connection's drawer to its list when creating stops being allowed", async () => {
    let setCanCreate!: (v: boolean | null) => void;
    function Drawer() {
      const [canCreate, set] = React.useState<boolean | null>(true);
      setCanCreate = set;
      return <ConnectionAllowancesDrawer org="acme" connection={COOLIFY} items={[allowance()]} environmentNamesOf={() => []} canCreate={canCreate} onClose={() => {}} />;
    }
    await mount(<Drawer />);
    await click("connection-new-allowance");
    expect(all("import-allowance-dialog")).toHaveLength(1);
    expect(all("connection-allowances-drawer")).toEqual([]);
    // Not known for a moment (a failed role check): the form and its draft stay, held.
    await type("move-application", "k4s8w0c0o4kw");
    await act(async () => setCanCreate(null));
    await flush();
    expect(all("import-allowance-dialog")).toHaveLength(1);
    expect(all("move-form-held")).toHaveLength(1);
    expect(one("move-application").props.value).toBe("k4s8w0c0o4kw");
    expect(one("import-allowance-submit").props.disabled).toBe(true);
    await act(async () => setCanCreate(false));
    await flush();
    expect(all("import-allowance-dialog")).toEqual([]);
    expect(all("connection-allowances-list")).toHaveLength(1);
    expect(all("connection-new-allowance")).toEqual([]);
    await act(async () => setCanCreate(true));
    await flush();
    expect(all("import-allowance-dialog")).toEqual([]);
    expect(all("connection-new-allowance")).toHaveLength(1);
  });
});

describe("a failed permissions check while a form is open", () => {
  const permissionsAre = async (answer: () => Promise<ProjectPermissions>) => {
    fake.api.myProjectPermissions = vi.fn(answer);
    await act(async () => void client.invalidateQueries({ queryKey: projectPermissionsKey("acme", "api") }));
    await flush();
  };
  const boom = async (): Promise<ProjectPermissions> => {
    throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });
  };

  it("keeps the plan form and its draft, held, and closes it only on a confirmed loss", async () => {
    await mount(moves());
    await click("move-app-in");
    await type("move-application", "k4s8w0c0o4kw");
    await type("move-environment-name", "production");
    await permissionsAre(boom);
    expect(all("move-in-dialog")).toHaveLength(1);
    expect(all("move-form-held")).toHaveLength(1);
    expect(one("move-application").props.value).toBe("k4s8w0c0o4kw");
    expect(one("move-plan-submit").props.disabled).toBe(true);

    await permissionsAre(async () => perms("admin", ADMIN_ACTIONS));
    expect(all("move-form-held")).toEqual([]);
    expect(one("move-plan-submit").props.disabled).toBe(false);
    expect(one("move-environment-name").props.value).toBe("production");

    await permissionsAre(async () => perms("admin", ["project.read", "config.sync.manage"]));
    expect(all("move-in-dialog")).toEqual([]);
  });

  it("closes the plan form when the permissions check is refused", async () => {
    await mount(moves());
    await click("move-app-in");
    await type("move-application", "k4s8w0c0o4kw");
    await permissionsAre(async () => {
      throw denied();
    });
    expect(all("move-in-dialog")).toEqual([]);
    expect(all("move-form-held")).toEqual([]);
  });

  it("keeps the plan form and its draft, held, through a failed allowance-list refresh, and drops it on a refusal", async () => {
    await mount(moves());
    await click("move-app-in");
    await type("move-application", "k4s8w0c0o4kw");
    const listIs = async (answer: () => Promise<unknown>) => {
      fake.api.listProjectImportAllowances = vi.fn(answer);
      await act(async () => void client.invalidateQueries({ queryKey: moveKeys.projectAllowances("acme", "api") }));
      await flush();
    };
    await listIs(boom);
    expect(all("project-moves")).toHaveLength(1);
    expect(all("move-in-dialog")).toHaveLength(1);
    expect(all("move-form-held")).toHaveLength(1);
    expect(one("move-application").props.value).toBe("k4s8w0c0o4kw");
    expect(one("move-plan-submit").props.disabled).toBe(true);
    await listIs(async () => ({ items: [allowance()], nextCursor: null }));
    expect(all("move-form-held")).toEqual([]);
    expect(one("move-application").props.value).toBe("k4s8w0c0o4kw");
    await listIs(async () => {
      throw denied();
    });
    expect(all("project-moves")).toEqual([]);
    expect(all("move-in-dialog")).toEqual([]);
  });

  const listIs = async (answer: () => Promise<unknown>) => {
    fake.api.listProjectImportAllowances = vi.fn(answer);
    await act(async () => void client.invalidateQueries({ queryKey: moveKeys.projectAllowances("acme", "api") }));
    await flush();
  };

  it("does not reopen a form closed by a refused allowance list when the list comes back", async () => {
    await mount(moves());
    await click("move-app-in");
    await listIs(async () => {
      throw denied();
    });
    expect(all("project-moves")).toEqual([]);
    await listIs(async () => ({ items: [allowance()], nextCursor: null }));
    expect(all("project-moves")).toHaveLength(1);
    expect(all("move-in-dialog")).toEqual([]);
  });

  it("closes a form held by a failed list refresh when the permissions check is then refused", async () => {
    await mount(moves());
    await click("move-app-in");
    await listIs(boom);
    expect(all("move-form-held")).toHaveLength(1);
    await permissionsAre(async () => {
      throw denied();
    });
    expect(all("move-in-dialog")).toEqual([]);
  });

  it("keeps the allowance form and its draft, held, the same way", async () => {
    await mount(moves());
    await click("new-import-allowance");
    await type("move-application", "k4s8w0c0o4kw");
    await permissionsAre(boom);
    expect(all("import-allowance-dialog")).toHaveLength(1);
    expect(all("move-form-held")).toHaveLength(1);
    expect(one("import-allowance-submit").props.disabled).toBe(true);
    await permissionsAre(async () => perms("member", ADMIN_ACTIONS));
    expect(all("import-allowance-dialog")).toEqual([]);
  });
});

describe("who could reach the values, by identity", () => {
  const BO = [{ id: "idn_bo", kind: "human" as const, name: "Bo", reveal: "always" as const, use: null, sync: null }];
  const detailed = () => ({ items: [allowance({ audience: audience(BO) })], nextCursor: null });
  const showWho = () => root.root.findAll((n) => n.type === "button" && text(n) === "Show who");

  it("shows only with confirmed organization-wide access, whatever a list holds", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listProjectImportAllowances = vi.fn(async () => detailed());
    await mount(moves(null));
    expect(all("project-moves")).toHaveLength(1);
    expect(showWho()).toEqual([]);
    await act(async () => root.unmount());
    await mount(<ProjectMoves org="acme" project={PROJECT} environments={ENVS} connections={undefined} orgAccess="denied" />);
    expect(showWho()).toEqual([]);
    await act(async () => root.unmount());
    await mount(moves());
    expect(showWho()).toHaveLength(1);
  });

  it("drops every cached allowance list once access is refused, so none renders on return", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", ADMIN_ACTIONS));
    fake.api.listOrgSyncTargets = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listPlatformConnections = vi.fn(async () => ({ items: [COOLIFY], nextCursor: null }));
    fake.api.listProjectImportAllowances = vi.fn(async () => detailed());
    let setShown!: (v: boolean) => void;
    function Tab() {
      const [shown, set] = React.useState(true);
      setShown = set;
      return shown ? <ProjectIntegrations /> : <p data-testid="elsewhere" />;
    }
    await mount(<Tab />);
    client.setQueryData(moveKeys.connectionAllowances("acme", "pcn_c"), detailed());
    expect(showWho()).toHaveLength(1);

    // Access withdrawn; the counts-only answer is still out.
    const pending = deferred<unknown>();
    fake.api.listProjectImportAllowances = vi.fn(() => pending.promise);
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw denied();
    });
    await act(async () => void client.invalidateQueries({ queryKey: connectionsKey("acme") }));
    await flush();
    expect(showWho()).toEqual([]);
    expect(client.getQueryData(moveKeys.projectAllowances("acme", "api"))).toBeUndefined();
    expect(client.getQueryData(moveKeys.connectionAllowances("acme", "pcn_c"))).toBeUndefined();

    // Away and back before it answers: nothing from before renders.
    await act(async () => setShown(false));
    await act(async () => setShown(true));
    await flush();
    expect(showWho()).toEqual([]);
    expect(all("allowance-identities-sia_1")).toEqual([]);

    await act(async () => pending.resolve({ items: [allowance()], nextCursor: null }));
    await flush();
    expect(all("project-moves")).toHaveLength(1);
    expect(showWho()).toEqual([]);
  });
});
