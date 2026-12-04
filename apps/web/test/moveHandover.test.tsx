// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Environment, ImportAllowance, PlatformConnection, Project, ProjectPermissions, SyncMove, SyncMoveUndo } from "@varlatch/protocol";

/**
 * After a move is planned, on the dashboard: the project's moves, the
 * review and the handover with its three outcomes, Undo and its report,
 * removing the environment an undone move created, discarding, and who is
 * offered which action.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  capabilities: [] as string[],
  adapters: [] as string[],
  confirm: true,
  confirmed: [] as Record<string, unknown>[],
  identityId: "idn_caller" as string | null,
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
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, identityId: fake.identityId }) }));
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
  useConfirm: () => async (options: Record<string, unknown>) => {
    fake.confirmed.push(options);
    return fake.confirm;
  },
}));
vi.mock("../src/features/projects/hooks", async (original) => ({
  ...(await original<typeof import("../src/features/projects/hooks")>()),
  useCapability: (c: string) => fake.capabilities.includes(c),
  useMeta: () => ({ data: { capabilities: fake.capabilities, syncAdapters: fake.adapters }, isSuccess: true, isError: false }),
  useProjectContext: () => fake.projectContext,
}));

import { VarlatchApiError } from "@varlatch/sdk";
import { MovePage } from "../src/features/moves/MovePage";
import { ProjectMoves } from "../src/features/moves/ProjectMoves";
import { MoveList } from "../src/features/moves/MoveList";
import {
  INVALID_REASON_TEXT,
  handoverFailure,
  invalidReasonText,
  moveActionFailure,
  moveKeys,
  oneStepFailure,
  undoCounts,
  undoFailure,
  undoItemText,
} from "../src/features/moves/model";
import { approvalOutcomeMessage } from "../src/features/security-controls/approval";

const PROJECT: Project = {
  id: "prj_1",
  organizationId: "org_a",
  slug: "api",
  name: "API",
  contractAuthority: "managed",
  activeContractRevisionId: "rev_1",
  createdAt: "2026-10-01T00:00:00.000Z",
};
const ENVS: Environment[] = [];
/** The environment a handed-over move created, as the project lists it. */
const MOVED_ENV = { id: "env_moved", name: "production" } as Environment;
const COOLIFY = {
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
const MEMBER_ACTIONS: ProjectPermissions["actions"] = ["project.read", "config.sync.import"];
const perms = (role: ProjectPermissions["role"], actions: ProjectPermissions["actions"], envWrite = true): ProjectPermissions => ({
  organizationId: "org_a",
  projectId: "prj_1",
  role,
  actions,
  environments: [{ id: "env_moved", actions: envWrite ? ["environment.read", "config.value.write"] : ["environment.read"], conditionalActions: [] }],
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
  environmentId: null,
  targetId: null,
  invalidReason: null,
  rows: [
    { name: "DATABASE_URL", outcome: "adoptable", observed: "value", form: "literal", exposure: "runtime-only" },
    { name: "GITHUB_TOKEN", outcome: "adoptable", observed: "value", form: "default", exposure: "both" },
    { name: "VITE_KEY", outcome: "adoptable", observed: "value", form: "literal", exposure: "build-only" },
    { name: "EMPTY_ONE", outcome: "excluded", observed: "empty", reason: "empty" },
  ],
  adoptable: 3,
  excluded: 1,
  unnamedRows: 0,
  observed: { value: 3, empty: 1, null: 0, withheld: 0, locked: 0 },
  previewRows: 0,
  options: { platformExpands: ["GITHUB_TOKEN"], runtimeOnly: ["DATABASE_URL"], buildOnly: ["VITE_KEY"] },
};
const ADOPTED: SyncMove = { ...MOVE, state: "adopted", version: 2, environmentId: "env_moved", targetId: "stg_1" };
const MEMBER_MOVE: SyncMove = { ...MOVE, allowanceId: "sia_1" };

const allowance = (identities?: NonNullable<ImportAllowance["audience"]["identities"]>): ImportAllowance => ({
  id: "sia_1",
  state: "open",
  connectionId: "pcn_c",
  applicationUuid: "k4s8w0c0o4kw",
  projectId: "prj_1",
  environmentName: "production",
  environmentTier: "production",
  createdBy: "idn_admin",
  createdAt: "2026-12-01T00:00:00.000Z",
  expiresAt: new Date(Date.now() + 20 * 86_400_000).toISOString(),
  consumedByMove: null,
  consumedAt: null,
  revokedAt: null,
  revokedBy: null,
  audience: { reveal: 2, use: 3, sync: 1, tailnetConditioned: 0, ...(identities ? { identities } : {}) },
});

const REPORT: SyncMoveUndo = {
  move: { ...ADOPTED, state: "undone", version: 3 },
  items: [
    { name: "DATABASE_URL", value: "removed", reason: null, attempts: 0, lastOutcome: null },
    { name: "GITHUB_TOKEN", value: "kept", reason: "edited", attempts: 2, lastOutcome: "confirmed" },
    { name: "VITE_KEY", value: "kept", reason: "in-use-by-another-target", attempts: 1, lastOutcome: "unknown" },
    { name: "GONE", value: "absent", reason: null, attempts: 1, lastOutcome: "failed" },
  ],
  environmentRemovable: true,
};

const apiError = (status: number, code: string, details?: Record<string, unknown>, message = "Refused") =>
  new VarlatchApiError(status, { code, message, requestId: "req", ...(details ? { details } : {}) });

let root: ReactTestRenderer;
let client: QueryClient;
const flush = async () => {
  for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
async function mount(node: React.ReactElement, path: string) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/o/:org/p/:project/integrations" element={node} />
            <Route path="/o/:org/p/:project/moves/:move" element={node} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await flush();
}
const openMove = (id = "smv_1") => mount(<MovePage />, `/o/acme/p/api/moves/${id}`);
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
/** A realtime signal for `domain`: what every mounted view subscribed to it refetches. */
const signal = async (domain: string) => {
  await act(async () => {
    for (const { domains, keys: queryKeys } of fake.subscriptions.values()) {
      if (domains === "*" || domains.includes(domain)) for (const queryKey of queryKeys) void client.invalidateQueries({ queryKey });
    }
  });
  await flush();
};
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}
const refused = () => apiError(403, "PERMISSION_DENIED");
const linksTo = (to: string) => root.root.findAll((n) => n.props.to === to && typeof n.type !== "string");

beforeEach(() => {
  fake.subscriptions.clear();
  fake.capabilities = ["projects.permissions", "organizations.incident-freeze", "organizations.permissions", "sync.targets"];
  fake.adapters = ["coolify"];
  fake.confirm = true;
  fake.confirmed = [];
  fake.identityId = "idn_caller";
  fake.projectContext = { org: "acme", project: PROJECT, environments: [MOVED_ENV] };
  fake.api = {
    myProjectPermissions: vi.fn(async () => perms("admin", ADMIN_ACTIONS)),
    myOrganizationPermissions: vi.fn(async () => ({ organizationId: "org_a", role: "admin", actions: [] })),
    incidentFreeze: vi.fn(async () => ({ freeze: null, resumingTargets: null, history: [] })),
    listPlatformConnections: vi.fn(async () => ({ items: [COOLIFY], nextCursor: null })),
    listProjectImportAllowances: vi.fn(async () => ({ items: [allowance()], nextCursor: null })),
    listIdentities: vi.fn(async () => ({ items: [], nextCursor: null })),
    listMoves: vi.fn(async () => ({ items: [], nextCursor: null })),
    listEnvironments: vi.fn(async () => ({ items: [MOVED_ENV], nextCursor: null })),
    getMove: vi.fn(async () => MOVE),
    handoverMove: vi.fn(async () => ADOPTED),
    undoMove: vi.fn(async () => REPORT),
    removeMoveEnvironment: vi.fn(async () => undefined),
    discardMove: vi.fn(async () => ({ ...MOVE, state: "discarded", version: 2 })),
  };
});

describe("the words for a move", () => {
  it("names every reason a handover can invalidate a move", () => {
    const reasons = Object.keys(INVALID_REASON_TEXT);
    expect(reasons).toEqual([
      "project-removed",
      "permission-lost",
      "allowance-ended",
      "audience-changed",
      "connection-changed",
      "environment-name-taken",
      "destination-claimed",
      "coolify-version-changed",
      "contract-changed",
      "rows-changed",
    ]);
    expect(invalidReasonText("rows-changed")).toMatch(/variables in Coolify changed/);
    expect(invalidReasonText("something-new")).toMatch(/changed since the move was planned/);
  });

  it("tells the three handover outcomes apart", () => {
    const changed = handoverFailure(apiError(409, "MOVE_CHANGED", { reason: "audience-changed" }), null);
    expect(changed.kind).toBe("changed");
    expect(changed.body).toMatch(/More people or machines.*Plan the move again/);
    expect(handoverFailure(apiError(409, "STATE_CHANGED", { reason: "move-not-staged" }), null).kind).toBe("stale");
    const refused = handoverFailure(apiError(403, "ORGANIZATION_FROZEN"), null);
    expect(refused.kind).toBe("refused");
    expect(refused.body).toMatch(/still planned/);
    const read = handoverFailure(apiError(422, "VALIDATION_FAILED", { reason: "platform-read-failed", step: "envs", readReason: "unreachable" }), null);
    expect(read.title).toBe("Coolify did not answer the read");
    expect(read.body).toMatch(/could not reach Coolify.*still planned/);
    expect(read.body).not.toMatch(/staged/);
    const allowanceGone = handoverFailure(apiError(410, "EXPIRED", { reason: "allowance-revoked" }), null, true);
    expect(allowanceGone.title).toMatch(/revoked/);
    expect(allowanceGone.body).toMatch(/Nothing changed/);
    expect(handoverFailure(apiError(403, "PERMISSION_DENIED", { reason: "planned-by-another" }), null).title).toMatch(/planner/);
    const notApproved = apiError(403, "STEP_UP_REQUIRED");
    const skipped = handoverFailure(notApproved, approvalOutcomeMessage(notApproved));
    expect(skipped.kind).toBe("refused");
    expect(skipped.body).toMatch(/needs your approval.*still planned/);
    expect(handoverFailure(apiError(429, "RATE_LIMITED"), null).kind).toBe("refused");
    // Not found: the move may have expired or gone, so it is not called still planned, and it is read again.
    const gone = handoverFailure(apiError(404, "RESOURCE_NOT_FOUND"), null);
    expect(gone).toMatchObject({ kind: "refused", title: "Nothing was handed over", reread: true });
    expect(gone.body).toMatch(/may have expired or been removed/);
    expect(gone.body).not.toMatch(/still planned/);
  });

  it("never says nothing changed when the answer was lost or the server failed", () => {
    for (const err of [new TypeError("Failed to fetch"), apiError(502, "BAD_GATEWAY"), apiError(500, "INTERNAL"), apiError(503, "VALIDATION_FAILED"), apiError(409, "SOMETHING_NEW")]) {
      const outcome = handoverFailure(err, null);
      expect(outcome.kind).toBe("unconfirmed");
      expect(outcome.title).toBe("The result could not be confirmed");
      expect(outcome.body).toMatch(/may or may not have been handed over/);
      expect(outcome.body).not.toMatch(/Nothing (was created|changed)/);
      expect(outcome.reread).toBe(true);
      const undo = undoFailure(err);
      expect(undo).toMatchObject({ kind: "unconfirmed", title: "The result could not be confirmed", reread: true });
      expect(undo.body).toMatch(/may have run in full, in part, or not at all/);
      expect(undo.body).toMatch(/Running Undo again is safe: an integration already revoked is not revoked again, and a Secret an earlier attempt removed is reported as already gone/);
      for (const action of ["discard", "remove"] as const) {
        const one = oneStepFailure(err, action);
        expect(one).toMatchObject({ kind: "unconfirmed", title: "The result could not be confirmed", reread: true });
        expect(one.body).toMatch(/may or may not have been (discarded|removed)/);
        expect(one.body).not.toMatch(/was not|Nothing/);
      }
    }
  });

  it("an Undo refused part way may have done part of its work, and says running it again is safe", () => {
    const partial = undoFailure(apiError(409, "STATE_CHANGED", { reason: "move-changed" }));
    expect(partial).toMatchObject({ kind: "partial", title: "The move may not be fully undone", reread: true });
    expect(partial.body).toMatch(/part of it may have run.*Running Undo again is safe/);
    // A rate limit comes before anything runs.
    expect(undoFailure(apiError(429, "RATE_LIMITED"))).toMatchObject({ kind: "refused", title: "The move was not undone" });
    // A discard or removal the server refused did not happen, and the move is read again.
    expect(oneStepFailure(refused(), "discard")).toMatchObject({ kind: "refused", title: "The move was not discarded", reread: true });
    expect(oneStepFailure(apiError(409, "STATE_CHANGED", { reason: "environment-not-move-owned", holds: "values" }), "remove")).toMatchObject({
      kind: "refused",
      title: "The environment was not removed",
      reread: true,
    });
  });

  it("says what Undo did with each item, and why a removal or discard was refused", () => {
    expect(REPORT.items.map(undoItemText)).toEqual([
      "Removed",
      "Kept: changed since the move",
      "Kept: another integration could push it",
      "Already gone (deleted since)",
    ]);
    expect(undoCounts(REPORT)).toEqual({ removed: 1, kept: 2, absent: 1 });
    const holds = (h: string) => moveActionFailure(apiError(409, "STATE_CHANGED", { reason: "environment-not-move-owned", holds: h }), "remove");
    expect(holds("capabilities")).toMatch(/capability issued for it is not revoked/);
    expect(holds("oauth-connections")).toMatch(/OAuth connection/);
    expect(holds("entry-links")).toMatch(/entry link/);
    expect(holds("contract")).toMatch(/active contract names it/);
    expect(holds("environment-not-move-owned")).toMatch(/holds more than the move wrote/);
    expect(moveActionFailure(apiError(403, "PERMISSION_DENIED", { reason: "target-changed" }), "undo")).toMatch(/integration was changed.*Organization admin/);
    expect(moveActionFailure(apiError(409, "STATE_CHANGED", { reason: "move-not-discardable" }), "discard")).toMatch(/undo it instead/);
    expect(moveActionFailure(refused(), "discard")).toMatch(/discarded by the member who planned it, while they hold Move apps in.*anyone else.*admin's plan needs/);
  });
});

describe("the project's moves", () => {
  const list = () => <MoveList org="acme" project="api" enabled movePath={(id) => `/o/acme/p/api/moves/${id}`} />;

  it("lists them newest first with their state, says why one is no longer valid, and links each", async () => {
    fake.api.listMoves = vi.fn(async () => ({
      items: [
        ADOPTED,
        { ...MOVE, id: "smv_2", state: "invalidated", invalidReason: "destination-claimed" },
        { ...MOVE, id: "smv_3", state: "discarded" },
      ],
      nextCursor: null,
    }));
    await mount(list(), "/o/acme/p/api/integrations");
    expect(fake.api.listMoves).toHaveBeenCalledWith("acme", "api", expect.objectContaining({ limit: 20 }));
    const rows = root.root.findAll((n) => typeof n.type === "string" && n.props["data-move"] !== undefined);
    expect(rows.map((r) => [r.props["data-move"], r.props["data-state"]])).toEqual([
      ["smv_1", "adopted"],
      ["smv_2", "invalidated"],
      ["smv_3", "discarded"],
    ]);
    expect(text(rows[0]!)).toContain("Moved in");
    expect(text(rows[2]!)).toContain("Discarded");
    expect(text(one("move-invalid-smv_2"))).toMatch(/Another integration pushes to this application/);
    expect(linksTo("/o/acme/p/api/moves/smv_2").length).toBeGreaterThan(0);
  });

  it("asks for older moves a page at a time", async () => {
    fake.api.listMoves = vi.fn(async (_org: string, _project: string, opts: { cursor?: string }) =>
      opts.cursor === "c2" ? { items: [{ ...MOVE, id: "smv_old" }], nextCursor: null } : { items: [MOVE], nextCursor: "c2" },
    );
    await mount(list(), "/o/acme/p/api/integrations");
    await click("moves-more");
    expect(fake.api.listMoves).toHaveBeenLastCalledWith("acme", "api", expect.objectContaining({ cursor: "c2" }));
    expect(root.root.findAll((n) => typeof n.type === "string" && n.props["data-move"] === "smv_old")).toHaveLength(1);
    expect(all("moves-more")).toEqual([]);
  });

  it("waits for a read again of the list before an older page, so rows read with earlier access do not stay", async () => {
    fake.api.listMoves = vi.fn(async (_org: string, _project: string, opts: { cursor?: string }) =>
      opts.cursor ? { items: [], nextCursor: null } : { items: [MOVE, { ...MOVE, id: "smv_restricted" }], nextCursor: "c2" },
    );
    await mount(list(), "/o/acme/p/api/integrations");
    const rows = () => root.root.findAll((n) => typeof n.type === "string" && n.props["data-move"] !== undefined).map((r) => r.props["data-move"]);
    expect(rows()).toEqual(["smv_1", "smv_restricted"]);
    // An access signal reads the list again; its answer is still out.
    const again = deferred<{ items: SyncMove[]; nextCursor: string | null }>();
    fake.api.listMoves = vi.fn((_org: string, _project: string, opts: { cursor?: string }) =>
      opts.cursor ? Promise.resolve({ items: [{ ...MOVE, id: "smv_old" }], nextCursor: null }) : again.promise,
    );
    await act(async () => void client.invalidateQueries({ queryKey: moveKeys.list("acme", "api") }));
    await flush();
    expect(one("moves-more").props.disabled).toBe(true);
    // Asked for anyway: the read again is not cancelled, and no older page is fetched on top of the pages it replaces.
    await click("moves-more");
    expect(fake.api.listMoves).toHaveBeenCalledTimes(1);
    expect(fake.api.listMoves).not.toHaveBeenCalledWith("acme", "api", expect.objectContaining({ cursor: "c2" }));
    await act(async () => again.resolve({ items: [MOVE], nextCursor: null }));
    await flush();
    expect(rows()).toEqual(["smv_1"]);
  });

  it("is hidden when the server refuses it, and offers a retry when it fails otherwise", async () => {
    fake.api.listMoves = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED");
    });
    await mount(list(), "/o/acme/p/api/integrations");
    expect(all("project-move-list")).toEqual([]);
    fake.api.listMoves = vi.fn(async () => {
      throw new Error("network down");
    });
    await mount(list(), "/o/acme/p/api/integrations");
    expect(text(one("moves-load-failed"))).toMatch(/network down/);
  });

  it("keeps a refusal: success, then refused, then a failure of another kind shows no rows, nor does a remount", async () => {
    await mount(list(), "/o/acme/p/api/integrations");
    expect(root.root.findAll((n) => typeof n.type === "string" && n.props["data-move"] !== undefined)).toHaveLength(0);
    fake.api.listMoves = vi.fn(async () => ({ items: [MOVE], nextCursor: null }));
    await act(async () => void client.refetchQueries({ queryKey: moveKeys.list("acme", "api") }));
    await flush();
    const rows = () => root.root.findAll((n) => typeof n.type === "string" && n.props["data-move"] !== undefined);
    expect(rows()).toHaveLength(1);
    fake.api.listMoves = vi.fn(async () => {
      throw refused();
    });
    await act(async () => void client.refetchQueries({ queryKey: moveKeys.list("acme", "api") }));
    await flush();
    expect(all("project-move-list")).toEqual([]);
    expect(client.getQueryData(moveKeys.list("acme", "api"))).toBeUndefined();
    fake.api.listMoves = vi.fn(async () => {
      throw apiError(500, "INTERNAL", undefined, "server failed");
    });
    await act(async () => void client.refetchQueries({ queryKey: moveKeys.list("acme", "api") }));
    await flush();
    expect(rows()).toEqual([]);
    expect(all("project-move-list")).toEqual([]);
    // Remounted on the same cache: nothing read before the refusal comes back.
    await act(async () => {
      root.update(
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={["/o/acme/p/api/integrations"]}>
            <Routes>
              <Route path="/o/:org/p/:project/integrations" element={<div key="again">{list()}</div>} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
    });
    await flush();
    expect(rows()).toEqual([]);
    // A success shows the list again.
    fake.api.listMoves = vi.fn(async () => ({ items: [MOVE], nextCursor: null }));
    await act(async () => void client.refetchQueries({ queryKey: moveKeys.list("acme", "api") }));
    await flush();
    expect(rows()).toHaveLength(1);
  });

  it("shows on the project's Integrations tab, for a member too", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listMoves = vi.fn(async () => ({ items: [MEMBER_MOVE], nextCursor: null }));
    await mount(<ProjectMoves org="acme" project={PROJECT} environments={ENVS} connections={undefined} />, "/o/acme/p/api/integrations");
    expect(all("project-move-list")).toHaveLength(1);
    expect(text(one("project-move-list"))).toContain("through an import allowance");
  });
});

describe("reviewing a planned move", () => {
  it("shows the forms, who could reach the Secrets, and what the integration may do afterwards", async () => {
    await openMove();
    const review = text(one("move-review"));
    const forms = root.root.findAll((n) => typeof n.type === "string" && n.props["data-group"] !== undefined);
    expect(forms.map((g) => [g.props["data-group"], text(g)])).toEqual([
      ["platform-expands", expect.stringContaining("GITHUB_TOKEN")],
      ["runtime-only", expect.stringContaining("DATABASE_URL")],
      ["build-only", expect.stringContaining("VITE_KEY")],
    ]);
    expect(text(one("move-review-audience"))).toMatch(/approval lists them by name and access mode/);
    const after = text(one("move-review-after"));
    expect(after).toMatch(/Ordinary writes to Coolify can begin at once/);
    expect(after).toMatch(/every six hours/i);
    expect(after).toMatch(/created again/);
    expect(review).toMatch(/approve with your passkey/i);
    expect(all("move-handover")).toHaveLength(1);
    expect(all("move-discard")).toHaveLength(1);
  });

  it("shows a member's move the audience the admin approved, by identity only with organization-wide access", async () => {
    const identities = [{ id: "idn_b", kind: "human" as const, name: "Bo", reveal: "always" as const, use: null, sync: null }];
    fake.api.getMove = vi.fn(async () => MEMBER_MOVE);
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [allowance(identities)], nextCursor: null }));
    await openMove();
    expect(text(one("move-review-audience"))).toMatch(/2 could reveal, 3 could use, 1 could manage its integration/);
    expect(all("move-review-identities")).toHaveLength(1);

    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED");
    });
    await openMove();
    expect(text(one("move-review-audience"))).toMatch(/2 could reveal/);
    expect(all("move-review-identities")).toEqual([]);
    expect(all("move-handover")).toHaveLength(1);
  });
});

describe("access withdrawn while a move's page is open", () => {
  const identities = [{ id: "idn_b", kind: "human" as const, name: "Bo", reveal: "always" as const, use: null, sync: null }];

  it("revalidates on the Integrations tab's access signals", async () => {
    await openMove();
    const sub = [...fake.subscriptions.values()][0]!;
    expect(sub.domains).toEqual(["sync", "grant", "role", "group", "team", "membership"]);
    expect(sub.keys).toEqual(
      expect.arrayContaining([["platform-connections", "acme"], ["import-allowances", "acme"], ["move", "acme", "api", "smv_1"]]),
    );
  });

  it("hides and drops the audience by identity once organization-wide sync authority is refused, for a planner who keeps Move apps in", async () => {
    fake.api.getMove = vi.fn(async () => MEMBER_MOVE);
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [allowance(identities)], nextCursor: null }));
    await openMove();
    expect(all("move-review-identities")).toHaveLength(1);

    // The admin's sync authority goes; Move apps in stays. The server now lists counts only.
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw refused();
    });
    fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [allowance()], nextCursor: null }));
    await signal("grant");
    expect(all("move-review-identities")).toEqual([]);
    expect(fake.api.listProjectImportAllowances).toHaveBeenCalled();
    const cached = client.getQueryData<{ items: ImportAllowance[] }>(moveKeys.projectAllowances("acme", "api"));
    expect(cached?.items[0]?.audience.identities).toBeUndefined();
    expect(text(one("move-review-audience"))).toMatch(/2 could reveal/);
    expect(all("move-handover")).toHaveLength(1);
  });

  it("withholds the move once its read is refused, and a later failure of another kind does not bring it back", async () => {
    await openMove();
    fake.api.getMove = vi.fn(async () => {
      throw refused();
    });
    await signal("grant");
    expect(all("move-not-found")).toHaveLength(1);
    expect(all("move-plan")).toEqual([]);
    expect(client.getQueryData(moveKeys.move("acme", "api", "smv_1"))).toBeUndefined();
    fake.api.getMove = vi.fn(async () => {
      throw apiError(500, "INTERNAL");
    });
    await signal("sync");
    expect(all("move-plan")).toEqual([]);
    expect(all("move-not-found")).toHaveLength(1);
    // That read can be tried again; only one that succeeds shows the move.
    fake.api.getMove = vi.fn(async () => MOVE);
    await click("move-reread");
    expect(all("move-not-found")).toEqual([]);
    expect(one("move-page").props["data-state"]).toBe("staged");
  });

  it("offers no retry while the latest read was itself refused", async () => {
    await openMove();
    fake.api.getMove = vi.fn(async () => {
      throw refused();
    });
    await signal("grant");
    expect(all("move-not-found")).toHaveLength(1);
    expect(all("move-reread")).toEqual([]);
  });
});

describe("a read refused while a write is out", () => {
  const rows = () => all("move-page");
  it("a handover answered after the move's read was refused: the answer is shown, the move's details are not, until a read succeeds", async () => {
    const answer = deferred<SyncMove>();
    fake.api.handoverMove = vi.fn(() => answer.promise);
    await openMove();
    await click("move-handover");
    fake.api.getMove = vi.fn(async () => {
      throw refused();
    });
    await signal("grant");
    expect(all("move-not-found")).toHaveLength(1);
    await act(async () => answer.resolve(ADOPTED));
    await flush();
    expect(client.getQueryData(moveKeys.move("acme", "api", "smv_1"))).toBeUndefined();
    expect(rows()).toEqual([]);
    expect(all("move-not-found")).toHaveLength(1);
    expect(text(one("handover-answered"))).toMatch(/can no longer be read with your access/);
    expect(all("handover-published")).toEqual([]);
    // Only a read that succeeds shows it again.
    fake.api.getMove = vi.fn(async () => ADOPTED);
    await signal("grant");
    expect(one("move-page").props["data-state"]).toBe("adopted");
    // The details are back, so the note that they were withheld goes.
    expect(all("handover-answered")).toEqual([]);
  });

  it("an Undo answered after the move's read was refused: neither the move nor its report shows", async () => {
    fake.api.getMove = vi.fn(async () => ADOPTED);
    const answer = deferred<SyncMoveUndo>();
    fake.api.undoMove = vi.fn(() => answer.promise);
    await openMove();
    await click("move-undo");
    fake.api.getMove = vi.fn(async () => {
      throw refused();
    });
    await signal("grant");
    await act(async () => answer.resolve(REPORT));
    await flush();
    expect(client.getQueryData(moveKeys.move("acme", "api", "smv_1"))).toBeUndefined();
    expect(client.getQueryData(moveKeys.undoReport("acme", "api", "smv_1"))).toBeUndefined();
    expect(rows()).toEqual([]);
    expect(all("undo-report")).toEqual([]);
    expect(all("undo-answered")).toHaveLength(1);
  });
});

describe("handing a move over", () => {
  it("published: says what was created and links the environment and its integration", async () => {
    await openMove();
    await click("move-handover");
    expect(fake.api.handoverMove).toHaveBeenCalledWith("acme", "api", "smv_1");
    expect(text(one("handover-published"))).toMatch(/production.*created with 3 Secrets, and an integration was created for k4s8w0c0o4kw/);
    expect(text(one("handover-published"))).not.toMatch(/keeps/);
    expect(one("moved-environment-link").props.to).toBe("/o/acme/p/api/e/production");
    expect(one("moved-target-link").props.to).toBe("/o/acme/p/api/e/production/integrations");
    expect(one("move-page").props["data-state"]).toBe("adopted");
    expect(all("move-review")).toEqual([]);
    expect(all("move-undo")).toHaveLength(1);
  });

  it("published, then undone by someone else: the result stays in the past tense, and the move's state says what it is now", async () => {
    await openMove();
    await click("move-handover");
    fake.api.getMove = vi.fn(async () => REPORT.move);
    await signal("sync");
    expect(one("move-page").props["data-state"]).toBe("undone");
    expect(text(one("handover-published"))).toMatch(/was created with 3 Secrets, and an integration was created for/);
    expect(text(one("move-page"))).not.toMatch(/keeps k4s8w0c0o4kw|integration keeps/);
    expect(all("move-undone")).toHaveLength(1);
  });

  it("refused: nothing changed, the move is still planned, and it can be tried again", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw apiError(409, "ALLOWANCE_AUDIENCE_CHANGED", { widened: 2 });
    });
    await openMove();
    await click("move-handover");
    expect(text(one("handover-refused"))).toMatch(/More people could reach.*Nothing changed/);
    expect(one("move-page").props["data-state"]).toBe("staged");
    expect(all("move-handover")).toHaveLength(1);
    expect(fake.api.getMove).toHaveBeenCalledTimes(1);
  });

  it("refused when the approval was not given", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw apiError(403, "STEP_UP_REQUIRED");
    });
    await openMove();
    await click("move-handover");
    expect(text(one("handover-refused"))).toMatch(/needs your approval with a trusted passkey/);
  });

  it("changed: says why in words, reads the move again, and offers planning again and discarding", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw apiError(409, "MOVE_CHANGED", { reason: "rows-changed", moveId: "smv_1", version: 2 });
    });
    await openMove();
    fake.api.getMove = vi.fn(async () => ({ ...MOVE, state: "invalidated", version: 2, invalidReason: "rows-changed" }));
    await click("move-handover");
    expect(text(one("handover-changed"))).toMatch(/variables in Coolify changed since the plan.*Plan the move again/);
    expect(fake.api.getMove).toHaveBeenCalled();
    expect(one("move-page").props["data-state"]).toBe("invalidated");
    // The outcome says why: the invalidated view does not say it twice.
    expect(all("move-invalid-reason")).toEqual([]);
    expect(all("move-discard")).toHaveLength(1);
    expect(linksTo("/o/acme/p/api/integrations").length).toBeGreaterThan(1);
  });

  for (const [what, failure] of [
    ["a lost answer", () => new TypeError("Failed to fetch")],
    ["a server failure", () => apiError(502, "BAD_GATEWAY", undefined, "Bad gateway")],
  ] as const) {
    it(`${what}: says the result is not confirmed, reads the move again, and offers the handover again only once it reads as still planned`, async () => {
      fake.api.handoverMove = vi.fn(async () => {
        throw failure();
      });
      await openMove();
      const reread = deferred<SyncMove>();
      fake.api.getMove = vi.fn(() => reread.promise);
      await click("move-handover");
      expect(text(one("handover-unconfirmed"))).toMatch(/may or may not have been handed over/);
      expect(text(one("handover-unconfirmed"))).not.toMatch(/Nothing changed|still planned: you can try again/);
      expect(all("handover-refused")).toEqual([]);
      // Held while the move is read again.
      expect(fake.api.getMove).toHaveBeenCalledTimes(1);
      expect(all("move-handover")).toEqual([]);
      expect(text(one("move-handover-blocked"))).toMatch(/Reading the move again/);
      await act(async () => reread.resolve(MOVE));
      await flush();
      expect(all("move-handover")).toHaveLength(1);
    });
  }

  it("an unconfirmed handover that did publish: the re-read shows it moved in, with no handover", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    await openMove();
    fake.api.getMove = vi.fn(async () => ADOPTED);
    await click("move-handover");
    expect(all("handover-unconfirmed")).toHaveLength(1);
    expect(one("move-page").props["data-state"]).toBe("adopted");
    expect(all("move-handover")).toEqual([]);
    expect(all("move-undo")).toHaveLength(1);
  });

  it("an unconfirmed handover whose re-read fails: keeps the outcome, offers no handover, and reads again on request", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    await openMove();
    fake.api.getMove = vi.fn(async () => {
      throw new Error("network down");
    });
    await click("move-handover");
    expect(all("handover-unconfirmed")).toHaveLength(1);
    expect(all("move-load-failed")).toHaveLength(1);
    expect(all("move-handover")).toEqual([]);
    fake.api.getMove = vi.fn(async () => MOVE);
    await click("move-reread");
    expect(all("move-handover")).toHaveLength(1);
  });

  it("changed, then the re-read is refused: keeps the reason and the way to plan again, and withholds the move", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw apiError(409, "MOVE_CHANGED", { reason: "permission-lost", moveId: "smv_1", version: 2 });
    });
    await openMove();
    fake.api.getMove = vi.fn(async () => {
      throw refused();
    });
    await click("move-handover");
    expect(text(one("handover-changed"))).toMatch(/A permission the move needs was taken away.*Plan the move again/);
    expect(linksTo("/o/acme/p/api/integrations").length).toBeGreaterThan(1);
    expect(all("move-not-found")).toHaveLength(1);
    expect(all("move-plan")).toEqual([]);
    expect(all("move-review")).toEqual([]);
  });

  it("not found: nothing was handed over, nothing is offered until the move reads as still there, and a gone move is withheld", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw apiError(404, "RESOURCE_NOT_FOUND", undefined, "Not found");
    });
    await openMove();
    const reread = deferred<SyncMove>();
    fake.api.getMove = vi.fn(() => reread.promise);
    await click("move-handover");
    const said = text(one("handover-refused"));
    expect(said).toMatch(/Nothing was handed over/);
    expect(said).toMatch(/may have expired or been removed/);
    expect(said).not.toMatch(/still planned/);
    expect(all("move-handover")).toEqual([]);
    expect(all("move-discard")).toEqual([]);
    expect(all("move-rereading")).toHaveLength(1);
    await act(async () => reread.reject(apiError(404, "RESOURCE_NOT_FOUND")));
    await flush();
    expect(all("move-not-found")).toHaveLength(1);
    expect(all("handover-refused")).toHaveLength(1);
    expect(all("move-review")).toEqual([]);
  });

  it("not found, and the move reads as still planned: offered again from that read", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw apiError(404, "RESOURCE_NOT_FOUND");
    });
    await openMove();
    await click("move-handover");
    expect(fake.api.getMove).toHaveBeenCalledTimes(2);
    expect(all("move-handover")).toHaveLength(1);
    expect(all("move-discard")).toHaveLength(1);
  });

  it("a read of the move that answers after the handover does not put the planned move back", async () => {
    await openMove();
    const late = deferred<SyncMove>();
    // The read the signal asked for answers late; a read made after the handover answers as the server is then.
    fake.api.getMove = vi.fn().mockImplementationOnce(() => late.promise).mockImplementation(async () => ADOPTED);
    await signal("sync");
    expect(fake.api.getMove).toHaveBeenCalledTimes(1);
    await click("move-handover");
    expect(one("move-page").props["data-state"]).toBe("adopted");
    // The cancelled read is asked again after the handover's answer is in.
    expect(fake.api.getMove).toHaveBeenCalledTimes(2);
    await act(async () => late.resolve(MOVE));
    await flush();
    expect(one("move-page").props["data-state"]).toBe("adopted");
    expect(client.getQueryData(moveKeys.move("acme", "api", "smv_1"))).toMatchObject({ state: "adopted" });
  });

  it("a move another request moved on: shows it as it is now", async () => {
    fake.api.handoverMove = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "move-not-staged" });
    });
    await openMove();
    fake.api.getMove = vi.fn(async () => ADOPTED);
    await click("move-handover");
    expect(all("handover-stale")).toHaveLength(1);
    expect(one("move-page").props["data-state"]).toBe("adopted");
  });
});

describe("who is offered what on a move", () => {
  it("offers the handover only to its planner", async () => {
    fake.identityId = "idn_other";
    await openMove();
    expect(all("move-handover")).toEqual([]);
    expect(text(one("move-handover-blocked"))).toMatch(/Only the person who planned/);
    expect(all("move-discard")).toHaveLength(1);
  });

  it("while frozen: no handover, but discarding still", async () => {
    fake.api.incidentFreeze = vi.fn(async () => ({ freeze: { id: "ofz_1" }, resumingTargets: null, history: [] }));
    await openMove();
    expect(all("move-handover")).toEqual([]);
    expect(text(one("move-handover-blocked"))).toMatch(/Frozen/);
    expect(all("move-discard")).toHaveLength(1);
  });

  it("with outbound sync off: no handover", async () => {
    fake.capabilities = fake.capabilities.filter((c) => c !== "sync.targets");
    await openMove();
    expect(all("move-handover")).toEqual([]);
    expect(text(one("move-handover-blocked"))).toMatch(/Outbound sync/);
  });

  it("an admin's move needs organization-wide sync authority: a grant on this project alone gets neither handover nor discard", async () => {
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED");
    });
    await openMove();
    expect(all("move-handover")).toEqual([]);
    expect(all("move-discard")).toEqual([]);
    expect(text(one("move-handover-blocked"))).toMatch(/config.sync.manage on the whole organization/);
  });

  it("a member's own move: handover and discard with Move apps in; another member's: neither", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED");
    });
    fake.api.getMove = vi.fn(async () => MEMBER_MOVE);
    await openMove();
    expect(all("move-handover")).toHaveLength(1);
    expect(all("move-discard")).toHaveLength(1);
    fake.identityId = "idn_other";
    await openMove();
    expect(all("move-handover")).toEqual([]);
    expect(all("move-discard")).toEqual([]);
  });

  for (const [state, closed, said] of [
    ["consumed", { state: "consumed", consumedByMove: "smv_9", consumedAt: "2026-12-02T00:00:00.000Z" }, /was used already/],
    ["revoked", { state: "revoked", revokedAt: "2026-12-02T00:00:00.000Z", revokedBy: "idn_admin" }, /An admin revoked/],
    ["expired", { expiresAt: "2026-12-02T00:00:00.000Z" }, /expired/],
  ] as const) {
    it(`a member's move whose allowance is ${state}: no handover, the reason in words, and discarding still`, async () => {
      fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
      fake.api.listPlatformConnections = vi.fn(async () => {
        throw apiError(403, "PERMISSION_DENIED");
      });
      fake.api.listProjectImportAllowances = vi.fn(async () => ({ items: [{ ...allowance(), ...closed }], nextCursor: null }));
      fake.api.getMove = vi.fn(async () => MEMBER_MOVE);
      await openMove();
      expect(all("move-handover")).toEqual([]);
      expect(text(one("move-allowance-closed"))).toMatch(said);
      expect(text(one("move-allowance-closed"))).toMatch(/cannot be handed over/);
      expect(all("move-discard")).toHaveLength(1);
    });
  }

  it("discarding a member's move: its planner needs Move apps in, whatever admin permissions they hold; anyone else, the admin's", async () => {
    // The planner kept the admin plan permissions but lost Move apps in: the server checks the planner's import permission only.
    fake.api.myProjectPermissions = vi.fn(async () => perms("admin", ["project.read", "project.manage", "config.sync.manage"]));
    fake.api.getMove = vi.fn(async () => MEMBER_MOVE);
    await openMove();
    expect(all("move-discard")).toEqual([]);
    // An admin who did not plan it discards it with the admin's permissions.
    fake.identityId = "idn_admin";
    await openMove();
    expect(all("move-discard")).toHaveLength(1);
    // The planner with Move apps in.
    fake.identityId = "idn_caller";
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS));
    await openMove();
    expect(all("move-discard")).toHaveLength(1);
  });

  it("Undo: an admin with config.value.write on the environment, or the member who made it", async () => {
    fake.api.getMove = vi.fn(async () => ADOPTED);
    await openMove();
    expect(all("move-undo")).toHaveLength(1);

    fake.api.myProjectPermissions = vi.fn(async () => perms("admin", ADMIN_ACTIONS, false));
    await openMove();
    expect(all("move-undo")).toEqual([]);

    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS, false));
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED");
    });
    fake.api.getMove = vi.fn(async () => ({ ...ADOPTED, allowanceId: "sia_1" }));
    await openMove();
    expect(all("move-undo")).toHaveLength(1);
    fake.identityId = "idn_other";
    await openMove();
    expect(all("move-undo")).toEqual([]);
  });

  it("Undo waits while frozen", async () => {
    fake.api.getMove = vi.fn(async () => ADOPTED);
    fake.api.incidentFreeze = vi.fn(async () => ({ freeze: { id: "ofz_1" }, resumingTargets: null, history: [] }));
    await openMove();
    expect(all("move-undo")).toEqual([]);
    expect(all("move-adopted")).toHaveLength(1);
  });
});

describe("undoing a move", () => {
  beforeEach(() => {
    fake.api.getMove = vi.fn(async () => ADOPTED);
  });

  it("says first what Undo does and does not do, and does nothing when cancelled", async () => {
    fake.confirm = false;
    await openMove();
    await click("move-undo");
    expect(fake.api.undoMove).not.toHaveBeenCalled();
    const asked = fake.confirmed[0]!;
    const said = (asked.consequences as { text: string }[]).map((c) => c.text).join(" ");
    expect(said).toMatch(/Revokes the integration/);
    expect(said).toMatch(/Never deletes or changes anything in Coolify/);
    expect(said).toMatch(/nobody changed since and that no other integration could push/);
  });

  it("reports per name what was removed, kept and why, and pushes since, with unknown explained", async () => {
    await openMove();
    await click("move-undo");
    expect(fake.api.undoMove).toHaveBeenCalledWith("acme", "api", "smv_1");
    expect(one("move-page").props["data-state"]).toBe("undone");
    expect(text(one("undo-counts"))).toBe("1 removed, 2 kept, 1 already gone");
    const rows = root.root.findAll((n) => typeof n.type === "string" && n.props["data-item"] !== undefined);
    expect(rows.map((r) => text(r))).toEqual([
      "DATABASE_URLRemoved0none",
      "GITHUB_TOKENKept: changed since the move2Confirmed",
      "VITE_KEYKept: another integration could push it1Unknown",
      "GONEAlready gone (deleted since)1Failed",
    ]);
    expect(text(one("undo-unknown"))).toMatch(/Coolify may or may not have applied it/);
    expect(text(one("undo-report"))).toMatch(/never what Coolify holds/);
  });

  it("offers removing the environment when it holds only what the move wrote, after its own confirm", async () => {
    await openMove();
    await click("move-undo");
    fake.api.getMove = vi.fn(async () => REPORT.move);
    fake.confirmed = [];
    await click("move-remove-environment");
    expect(String(fake.confirmed[0]!.title)).toMatch(/Remove the environment production/);
    expect(fake.api.removeMoveEnvironment).toHaveBeenCalledWith("acme", "api", "smv_1");
    expect(all("move-environment-removed")).toHaveLength(1);
    expect(all("move-remove-environment")).toEqual([]);
  });

  it("says in words what keeps the environment when the removal is refused, and checks again on request", async () => {
    fake.api.removeMoveEnvironment = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "environment-not-move-owned", holds: "capabilities" });
    });
    await openMove();
    await click("move-undo");
    const reread = deferred<SyncMove>();
    fake.api.getMove = vi.fn(() => reread.promise);
    await click("move-remove-environment");
    expect(text(one("remove-refused"))).toMatch(/kept: a capability issued for it is not revoked/);
    // Nothing offered until the move is read again.
    expect(all("move-remove-environment")).toEqual([]);
    await act(async () => reread.resolve(REPORT.move));
    await flush();
    expect(fake.api.getMove).toHaveBeenCalledTimes(1);
    // Still undone, the environment still there: the refusal stays, and the removal can be checked again.
    expect(all("remove-refused")).toHaveLength(1);
    expect(text(one("move-remove-environment"))).toBe("Check again and remove…");
    expect(client.getQueryData(moveKeys.undoReport("acme", "api", "smv_1"))).toMatchObject({ environmentRemovable: true });
    fake.api.getMove = vi.fn(async () => REPORT.move);
    fake.api.removeMoveEnvironment = vi.fn(async () => undefined);
    await click("move-remove-environment");
    expect(fake.api.removeMoveEnvironment).toHaveBeenCalledTimes(1);
    expect(all("move-environment-removed")).toHaveLength(1);
    expect(all("remove-refused")).toEqual([]);
  });

  it("drops the removal offer once the environment is gone", async () => {
    fake.api.removeMoveEnvironment = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "environment-not-move-owned", holds: "values" });
    });
    await openMove();
    await click("move-undo");
    fake.api.getMove = vi.fn(async () => REPORT.move);
    // Removed meanwhile by someone else: a read of the project's environments that succeeds no longer lists it.
    fake.api.listEnvironments = vi.fn(async () => ({ items: [], nextCursor: null }));
    await click("move-remove-environment");
    expect(fake.api.listEnvironments).toHaveBeenCalled();
    expect(all("move-remove-environment")).toEqual([]);
    expect(text(one("move-environment-removed"))).toMatch(/production is gone/);
  });

  it("keeps the removal on offer while the environments cannot be read: unknown is not gone", async () => {
    // The project's environments never load: no list at all, not an empty one.
    fake.api.listEnvironments = vi.fn(async () => {
      throw new Error("network down");
    });
    fake.api.removeMoveEnvironment = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "environment-not-move-owned", holds: "values" });
    });
    await openMove();
    await click("move-undo");
    expect(all("move-environment-removed")).toEqual([]);
    expect(text(one("move-remove-environment"))).toBe("Remove the environment…");
    fake.api.getMove = vi.fn(async () => REPORT.move);
    await click("move-remove-environment");
    expect(fake.api.listEnvironments).toHaveBeenCalled();
    expect(client.getQueryState(["environments", "acme", "api"])?.status).toBe("error");
    expect(all("move-environment-removed")).toEqual([]);
    expect(text(one("move-remove-environment"))).toBe("Check again and remove…");
  });

  it("a member's own removal that failed reads the move again too", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS, false));
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED");
    });
    fake.api.getMove = vi.fn(async () => ({ ...ADOPTED, allowanceId: "sia_1" }));
    fake.api.undoMove = vi.fn(async () => ({ ...REPORT, move: { ...REPORT.move, allowanceId: "sia_1" } }));
    fake.api.removeMoveEnvironment = vi.fn(async () => {
      throw apiError(500, "INTERNAL", undefined, "server failed");
    });
    await openMove();
    await click("move-undo");
    fake.api.getMove = vi.fn(async () => ({ ...REPORT.move, allowanceId: "sia_1" }));
    await click("move-remove-environment");
    expect(text(one("remove-unconfirmed"))).toMatch(/may or may not have been removed/);
    expect(fake.api.getMove).toHaveBeenCalledTimes(1);
    expect(all("move-remove-environment")).toHaveLength(1);
  });

  for (const [what, failure, kind] of [
    ["a network error", () => new TypeError("Failed to fetch"), "unconfirmed"],
    ["a rate limit", () => apiError(429, "RATE_LIMITED", undefined, "Too many requests"), "refused"],
  ] as const) {
    it(`keeps the removal on offer after ${what}, since the server checks again`, async () => {
      fake.api.removeMoveEnvironment = vi.fn(async () => {
        throw failure();
      });
      await openMove();
      await click("move-undo");
      fake.api.getMove = vi.fn(async () => REPORT.move);
      await click("move-remove-environment");
      expect(all(`remove-${kind}`)).toHaveLength(1);
      expect(fake.api.getMove).toHaveBeenCalledTimes(1);
      expect(all("move-remove-environment")).toHaveLength(1);
      expect(client.getQueryData(moveKeys.undoReport("acme", "api", "smv_1"))).toMatchObject({ environmentRemovable: true });
      fake.api.removeMoveEnvironment = vi.fn(async () => undefined);
      await click("move-remove-environment");
      expect(fake.api.removeMoveEnvironment).toHaveBeenCalledTimes(1);
      expect(all("move-environment-removed")).toHaveLength(1);
    });
  }

  it("offers no removal when the environment holds more", async () => {
    fake.api.undoMove = vi.fn(async () => ({ ...REPORT, environmentRemovable: false }));
    await openMove();
    await click("move-undo");
    expect(all("undo-report")).toHaveLength(1);
    expect(all("move-remove-environment")).toEqual([]);
  });

  it("an Undo that stopped part way: says part may have run, offers it again only from the re-read, and no longer says the integration keeps it in step", async () => {
    fake.api.undoMove = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "move-changed" });
    });
    await openMove();
    expect(text(one("move-adopted"))).toMatch(/an integration keeps/);
    const reread = deferred<SyncMove>();
    fake.api.getMove = vi.fn(() => reread.promise);
    await click("move-undo");
    const said = text(one("undo-partial"));
    expect(said).toMatch(/part of it may have run.*Running Undo again is safe/);
    expect(all("move-undo")).toEqual([]);
    // Still reads as handed over, though the integration may be revoked already.
    await act(async () => reread.resolve(ADOPTED));
    await flush();
    expect(all("undo-partial")).toHaveLength(1);
    expect(all("move-undo")).toHaveLength(1);
    const adopted = text(one("move-adopted"));
    expect(adopted).not.toMatch(/an integration keeps/);
    expect(text(one("move-adopted-unsettled"))).toMatch(/It was handed over.*is not confirmed.*Running Undo again is safe/);
    // A retry refused before anything ran does not make the integration's state known again.
    fake.api.undoMove = vi.fn(async () => {
      throw apiError(429, "RATE_LIMITED", undefined, "Too many requests");
    });
    fake.api.getMove = vi.fn(async () => ADOPTED);
    await click("move-undo");
    expect(text(one("undo-refused"))).toMatch(/nothing ran/);
    expect(one("move-page").props["data-state"]).toBe("adopted");
    expect(all("move-adopted-unsettled")).toHaveLength(1);
    expect(text(one("move-adopted"))).not.toMatch(/an integration keeps/);
    // An Undo that succeeds settles it.
    fake.api.undoMove = vi.fn(async () => REPORT);
    fake.api.getMove = vi.fn(async () => REPORT.move);
    await click("move-undo");
    expect(one("move-page").props["data-state"]).toBe("undone");
    expect(client.getQueryData(moveKeys.undoUnsettled("acme", "api", "smv_1"))).toBe(false);
  });

  it("a member's Undo refused because the integration changed: says so, changed nothing, and offers checking again until their access changes", async () => {
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS, false));
    fake.api.listPlatformConnections = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED");
    });
    const memberAdopted = { ...ADOPTED, allowanceId: "sia_1" };
    fake.api.getMove = vi.fn(async () => memberAdopted);
    fake.api.undoMove = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED", { reason: "target-changed" });
    });
    await openMove();
    expect(text(one("move-undo"))).toBe("Undo the move…");
    await click("move-undo");
    const said = text(one("undo-refused"));
    expect(said).toMatch(/integration was changed since the move.*Organization admin/);
    expect(said).toMatch(/This attempt changed nothing/);
    expect(all("undo-partial")).toEqual([]);
    expect(all("move-adopted-unsettled")).toEqual([]);
    // Read again: still handed over, with the same access.
    expect(fake.api.getMove).toHaveBeenCalledTimes(2);
    expect(text(one("move-undo"))).toBe("Check again and undo…");
    expect(text(one("move-undo-check-again"))).toMatch(/needs an Organization admin/);
    // A permission change: the plain Undo again.
    fake.api.myProjectPermissions = vi.fn(async () => perms("member", MEMBER_ACTIONS, true));
    await signal("grant");
    expect(text(one("move-undo"))).toBe("Undo the move…");
    expect(all("undo-refused")).toHaveLength(1);
  });

  it("a rate-limited Undo: nothing ran, and the move is read again as after any failure", async () => {
    fake.api.undoMove = vi.fn(async () => {
      throw apiError(429, "RATE_LIMITED", undefined, "Too many requests");
    });
    await openMove();
    await click("move-undo");
    expect(text(one("undo-refused"))).toMatch(/nothing ran/);
    expect(fake.api.getMove).toHaveBeenCalledTimes(2);
    expect(all("move-undo")).toHaveLength(1);
    expect(all("move-adopted-unsettled")).toEqual([]);
  });

  for (const [what, failure] of [
    ["a lost answer", () => new TypeError("Failed to fetch")],
    ["a server failure", () => apiError(500, "INTERNAL", undefined, "server failed")],
  ] as const) {
    it(`an Undo with ${what}: not confirmed, read again, and shown as it is now`, async () => {
      fake.api.undoMove = vi.fn(async () => {
        throw failure();
      });
      await openMove();
      const reread = deferred<SyncMove>();
      fake.api.getMove = vi.fn(() => reread.promise);
      await click("move-undo");
      const said = text(one("undo-unconfirmed"));
      expect(said).toMatch(/The result could not be confirmed/);
      expect(said).toMatch(/may have run in full, in part, or not at all.*Running Undo again is safe/);
      expect(said).not.toMatch(/was not undone/);
      expect(all("move-undo")).toEqual([]);
      // It did finish: the move reads as undone, and the outcome stays.
      await act(async () => reread.resolve(REPORT.move));
      await flush();
      expect(one("move-page").props["data-state"]).toBe("undone");
      expect(all("undo-unconfirmed")).toHaveLength(1);
    });
  }

  it("a read of the move that answers after the Undo does not put the handed-over move back", async () => {
    await openMove();
    const late = deferred<SyncMove>();
    fake.api.getMove = vi.fn().mockImplementationOnce(() => late.promise).mockImplementation(async () => REPORT.move);
    await signal("sync");
    await click("move-undo");
    expect(fake.api.getMove).toHaveBeenCalledTimes(2);
    expect(one("move-page").props["data-state"]).toBe("undone");
    await act(async () => late.resolve(ADOPTED));
    await flush();
    expect(one("move-page").props["data-state"]).toBe("undone");
  });

  it("an undone move opened later says the report showed at the Undo", async () => {
    fake.api.getMove = vi.fn(async () => REPORT.move);
    await openMove();
    expect(text(one("move-undone"))).toMatch(/shows only right after the Undo/);
    expect(all("move-remove-environment")).toEqual([]);
  });

  it("keeps the report for the session once it was answered", async () => {
    await openMove();
    await click("move-undo");
    expect(client.getQueryData(moveKeys.undoReport("acme", "api", "smv_1"))).toMatchObject({ environmentRemovable: true });
  });
});

describe("discarding a move", () => {
  it("discards a planned move after a confirm", async () => {
    await openMove();
    await click("move-discard");
    expect(String(fake.confirmed[0]!.title)).toMatch(/Discard this move/);
    expect(fake.api.discardMove).toHaveBeenCalledWith("acme", "api", "smv_1");
    expect(one("move-page").props["data-state"]).toBe("discarded");
    expect(text(one("move-closed"))).toMatch(/Nothing was created/);
  });

  it("does nothing when cancelled", async () => {
    fake.confirm = false;
    await openMove();
    await click("move-discard");
    expect(fake.api.discardMove).not.toHaveBeenCalled();
  });

  it("discards an invalidated move, which says why it is no longer valid", async () => {
    fake.api.getMove = vi.fn(async () => ({ ...MOVE, state: "invalidated", invalidReason: "permission-lost" }));
    await openMove();
    expect(text(one("move-invalid-reason"))).toMatch(/A permission the move needs was taken away/);
    expect(all("move-review")).toEqual([]);
    await click("move-discard");
    expect(fake.api.discardMove).toHaveBeenCalled();
  });

  it("says a move handed over meanwhile is undone instead", async () => {
    fake.api.discardMove = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "move-not-discardable" });
    });
    await openMove();
    fake.api.getMove = vi.fn(async () => ADOPTED);
    await click("move-discard");
    // The move reads as it is now: handed over, so the discard is gone with the review, and Undo is offered.
    expect(text(one("discard-refused"))).toMatch(/undo it instead/);
    expect(one("move-page").props["data-state"]).toBe("adopted");
    expect(fake.api.getMove).toHaveBeenCalled();
    expect(all("move-discard")).toEqual([]);
    expect(all("move-undo")).toHaveLength(1);
  });

  it("a discard with a lost answer: not confirmed, nothing offered until the move is read again", async () => {
    fake.api.discardMove = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    await openMove();
    const reread = deferred<SyncMove>();
    fake.api.getMove = vi.fn(() => reread.promise);
    await click("move-discard");
    expect(text(one("discard-unconfirmed"))).toMatch(/may or may not have been discarded/);
    expect(all("move-discard")).toEqual([]);
    expect(all("move-handover")).toEqual([]);
    await act(async () => reread.resolve({ ...MOVE, state: "discarded", version: 2 }));
    await flush();
    expect(one("move-page").props["data-state"]).toBe("discarded");
    expect(all("discard-unconfirmed")).toHaveLength(1);
  });

  it("a discard with a lost answer that did not happen: offered again from the re-read", async () => {
    fake.api.discardMove = vi.fn(async () => {
      throw apiError(503, "UNAVAILABLE", undefined, "Unavailable");
    });
    await openMove();
    await click("move-discard");
    expect(all("discard-unconfirmed")).toHaveLength(1);
    expect(all("move-discard")).toHaveLength(1);
    expect(all("move-handover")).toHaveLength(1);
  });
});
