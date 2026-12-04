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
  undoCounts,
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
  fake.projectContext = { org: "acme", project: PROJECT, environments: ENVS };
  fake.api = {
    myProjectPermissions: vi.fn(async () => perms("admin", ADMIN_ACTIONS)),
    myOrganizationPermissions: vi.fn(async () => ({ organizationId: "org_a", role: "admin", actions: [] })),
    incidentFreeze: vi.fn(async () => ({ freeze: null, resumingTargets: null, history: [] })),
    listPlatformConnections: vi.fn(async () => ({ items: [COOLIFY], nextCursor: null })),
    listProjectImportAllowances: vi.fn(async () => ({ items: [allowance()], nextCursor: null })),
    listIdentities: vi.fn(async () => ({ items: [], nextCursor: null })),
    listMoves: vi.fn(async () => ({ items: [], nextCursor: null })),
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
  });

  it("never says nothing changed when the answer was lost or the server failed", () => {
    for (const err of [new TypeError("Failed to fetch"), apiError(502, "BAD_GATEWAY"), apiError(500, "INTERNAL"), apiError(503, "VALIDATION_FAILED"), apiError(409, "SOMETHING_NEW")]) {
      const outcome = handoverFailure(err, null);
      expect(outcome.kind).toBe("unconfirmed");
      expect(outcome.title).toBe("The result could not be confirmed");
      expect(outcome.body).toMatch(/may or may not have been handed over/);
      expect(outcome.body).not.toMatch(/Nothing (was created|changed)/);
    }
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
  });
});

describe("handing a move over", () => {
  it("published: says what was created and links the environment and its integration", async () => {
    await openMove();
    await click("move-handover");
    expect(fake.api.handoverMove).toHaveBeenCalledWith("acme", "api", "smv_1");
    expect(text(one("handover-published"))).toMatch(/production.*created with 3 Secrets/);
    expect(one("moved-environment-link").props.to).toBe("/o/acme/p/api/e/production");
    expect(one("moved-target-link").props.to).toBe("/o/acme/p/api/e/production/integrations");
    expect(one("move-page").props["data-state"]).toBe("adopted");
    expect(all("move-review")).toEqual([]);
    expect(all("move-undo")).toHaveLength(1);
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

  it("says in words what keeps the environment when the removal is refused", async () => {
    fake.api.removeMoveEnvironment = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "environment-not-move-owned", holds: "capabilities" });
    });
    await openMove();
    await click("move-undo");
    fake.api.getMove = vi.fn(async () => REPORT.move);
    await click("move-remove-environment");
    expect(text(one("move-remove-error"))).toMatch(/kept: a capability issued for it is not revoked/);
    expect(all("move-remove-environment")).toEqual([]);
  });

  for (const [what, failure] of [
    ["a network error", () => new TypeError("Failed to fetch")],
    ["a rate limit", () => apiError(429, "RATE_LIMITED", undefined, "Too many requests")],
  ] as const) {
    it(`keeps the removal on offer after ${what}, since the server checks again`, async () => {
      fake.api.removeMoveEnvironment = vi.fn(async () => {
        throw failure();
      });
      await openMove();
      await click("move-undo");
      fake.api.getMove = vi.fn(async () => REPORT.move);
      await click("move-remove-environment");
      expect(all("move-remove-error")).toHaveLength(1);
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

  it("says why an Undo was refused", async () => {
    fake.api.undoMove = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED", { reason: "target-changed" });
    });
    await openMove();
    await click("move-undo");
    expect(text(one("move-undo-error"))).toMatch(/integration was changed since the move/);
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
    // The move reads as it is now: handed over, so the discard and its message are gone with the review.
    expect(one("move-page").props["data-state"]).toBe("adopted");
    expect(fake.api.getMove).toHaveBeenCalled();
  });
});
