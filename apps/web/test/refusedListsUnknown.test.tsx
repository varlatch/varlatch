// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * A list a view depends on is known, or it is not: while it loads, after a
 * refusal (a refusal followed by another failure included) and after a
 * failure with nothing loaded, it is unknown, and a view says it could not
 * check instead of "none". A list loaded before a failure of another kind
 * stays known.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, (...args: never[]) => unknown> }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => String(err) }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, children, footer }: { open: boolean; children: React.ReactNode; footer?: React.ReactNode }) =>
    open ? (
      <div>
        {children}
        {footer}
      </div>
    ) : null,
}));
vi.mock("../src/features/projects/hooks", () => ({
  useCapability: () => false,
  useProjects: () => ({ data: { items: [] } }),
  keys: {
    orgSyncTargets: (org: string) => ["org-sync-targets", org],
    syncTargets: (org: string, project: string, env: string) => ["sync-targets", org, project, env],
    environments: (org: string, project: string) => ["environments", org, project],
  },
}));

import { VarlatchApiError } from "@varlatch/sdk";
import type { Environment, SyncTarget } from "@varlatch/protocol";
import { trackDefinitiveAnswers, useKnownList } from "../src/features/access/shared";
import { useEnvSyncTargets, usePlatformConnections, useProjectSyncTargets } from "../src/features/values/queries";
import { RotateDialog } from "../src/features/values/RotateDialog";
import { ReviewDialog } from "../src/features/values/ReviewDialog";
import { ItemPanelBody } from "../src/features/environments/ItemPanel";
import { useAuditNames } from "../src/features/audit/useAuditNames";

const denied = () => new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Permission denied", requestId: "req" });
const failed = () => new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });

const CONNECTION = { id: "pcn_1", platform: "github-actions", baseIdentity: "acme", name: "acme on GitHub" };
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
} as unknown as SyncTarget;
const ENV = { id: "env_1", name: "production", tier: "production", projectId: "prj_1" } as unknown as Environment;

/** What the server answers next for each list: a value, or an error thrown. */
let nextConnections: () => unknown;
let nextTargets: () => unknown;
const listed = (items: unknown[]) => () => ({ items, nextCursor: null });
const throwing = (err: () => Error) => () => {
  throw err();
};
/** A request that never answers: the list stays pending. */
const hanging = () => new Promise(() => {});

let client: QueryClient;
const rendered: ReactTestRenderer[] = [];
async function flush() {
  for (let i = 0; i < 4; i++) await act(async () => new Promise((resolve) => setTimeout(resolve, 0)));
}
async function mount(node: React.ReactNode): Promise<ReactTestRenderer> {
  let r!: ReactTestRenderer;
  await act(async () => {
    r = create(<QueryClientProvider client={client}>{node}</QueryClientProvider>);
  });
  rendered.push(r);
  await flush();
  return r;
}
async function refetchAll() {
  await act(async () => {
    await client.refetchQueries().catch(() => undefined);
  });
  await flush();
}
const text = (node: ReactTestInstance): string => node.children.map((c) => (typeof c === "string" ? c : text(c))).join("");
const byId = (r: ReactTestRenderer, id: string) => r.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
/** Every text the view renders, as one string. */
const all = (r: ReactTestRenderer) => JSON.stringify(r.toJSON());

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  trackDefinitiveAnswers(client);
  nextConnections = listed([CONNECTION]);
  nextTargets = listed([TARGET]);
  fake.api = {
    listPlatformConnections: async () => nextConnections(),
    listOrgSyncTargets: async () => nextTargets(),
    listSyncTargets: async () => nextTargets(),
    listIdentities: async () => ({ items: [], nextCursor: null }),
    listRoles: async () => ({ items: [], nextCursor: null }),
    listGroups: async () => ({ items: [], nextCursor: null }),
    listTeams: async () => ({ items: [], nextCursor: null }),
    getSyncTarget: async () => ({ ...TARGET, names: [] }),
  };
});
afterEach(async () => {
  for (const r of rendered.splice(0)) await act(async () => r.unmount());
});

/** The three hooks the values screens read, as one line each. */
function Lists() {
  const connections = usePlatformConnections("acme");
  const project = useProjectSyncTargets("acme", "prj_1");
  const env = useEnvSyncTargets("acme", "api", "production");
  const show = (known: boolean, n: number) => (known ? String(n) : "unknown");
  return (
    <>
      <span data-testid="connections">{show(connections.known, connections.items.length)}</span>
      <span data-testid="project">{show(project.known, project.byEnv.get("env_1")?.length ?? 0)}</span>
      <span data-testid="env">{show(env.known, env.items.length)}</span>
    </>
  );
}
const states = (r: ReactTestRenderer) => ["connections", "project", "env"].map((id) => text(byId(r, id)[0]!));

describe("the lists the values screens read", () => {
  it("are unknown while they load, not empty", async () => {
    nextConnections = hanging;
    nextTargets = hanging;
    const r = await mount(<Lists />);
    expect(states(r)).toEqual(["unknown", "unknown", "unknown"]);
  });

  it("are unknown when refused, and when they failed with nothing loaded", async () => {
    nextConnections = throwing(denied);
    nextTargets = throwing(failed);
    const r = await mount(<Lists />);
    expect(states(r)).toEqual(["unknown", "unknown", "unknown"]);
  });

  it("are known once loaded", async () => {
    const r = await mount(<Lists />);
    expect(states(r)).toEqual(["1", "1", "1"]);
  });

  it("stay unknown after a refusal followed by another failure, although the earlier list is cached", async () => {
    const r = await mount(<Lists />);
    nextConnections = throwing(denied);
    nextTargets = throwing(denied);
    await refetchAll();
    expect(states(r)).toEqual(["unknown", "unknown", "unknown"]);
    nextConnections = throwing(failed);
    nextTargets = throwing(failed);
    await refetchAll();
    expect(states(r)).toEqual(["unknown", "unknown", "unknown"]);
    // Only a new success makes them known again.
    nextConnections = listed([CONNECTION]);
    nextTargets = listed([TARGET]);
    await refetchAll();
    expect(states(r)).toEqual(["1", "1", "1"]);
  });

  it("keep the list loaded before a failure of another kind", async () => {
    const r = await mount(<Lists />);
    nextConnections = throwing(failed);
    nextTargets = throwing(failed);
    await refetchAll();
    expect(states(r)).toEqual(["1", "1", "1"]);
  });
});

describe("useKnownList", () => {
  function Probe() {
    const query = useQuery({ queryKey: ["probe"], queryFn: async () => nextTargets() as { items: SyncTarget[] }, retry: false });
    const list = useKnownList(query, ["probe"]);
    return <span data-testid="probe">{`${list.known ? list.items.length : "unknown"}${list.denied ? " denied" : ""}`}</span>;
  }
  it("says a refusal is one, and a failure is not", async () => {
    nextTargets = throwing(denied);
    const r = await mount(<Probe />);
    expect(text(byId(r, "probe")[0]!)).toBe("unknown denied");
    nextTargets = throwing(failed);
    await refetchAll();
    expect(text(byId(r, "probe")[0]!)).toBe("unknown denied");
    nextTargets = listed([TARGET]);
    await refetchAll();
    expect(text(byId(r, "probe")[0]!)).toBe("1");
  });
});

describe("the rotate dialog", () => {
  const open = (targets: string[] | null) =>
    mount(<RotateDialog open item="API_KEY" project="api" env="production" targets={targets} onClose={() => {}} onRotate={async () => {}} />);

  it("says Varlatch could not check when the integrations are unknown, not that none pushes the item", async () => {
    const r = await open(null);
    expect(byId(r, "rotate-targets-unknown")).toHaveLength(1);
    expect(all(r)).toContain("Varlatch could not check which integrations push this item.");
    expect(all(r)).not.toContain("No integration pushes this item.");
  });

  it("still says none when the integrations are known and none pushes it", async () => {
    const r = await open([]);
    expect(all(r)).toContain("No integration pushes this item.");
    expect(byId(r, "rotate-targets-unknown")).toEqual([]);
  });

  it("names the integrations when known", async () => {
    const r = await open(["GitHub Actions acme/api"]);
    expect(all(r)).toContain("GitHub Actions acme/api");
  });
});

describe("the save review", () => {
  const open = (targets: string[] | null) =>
    mount(
      <ReviewDialog
        open
        groups={[{ env: ENV, rows: [{ name: "API_URL", op: "change", sensitive: false, oldText: "a", newText: "b" }], targets }]}
        saving={false}
        onClose={() => {}}
        onSave={() => {}}
      />,
    );

  it("says so for the environment when its integrations are unknown", async () => {
    const r = await open(null);
    expect(byId(r, "review-sync-unknown")).toHaveLength(1);
    expect(text(byId(r, "review-sync-unknown")[0]!)).toContain("Varlatch could not check which integrations push these changes.");
    expect(byId(r, "review-sync-callout")).toEqual([]);
  });

  it("says nothing when the integrations are known and none pushes the changes", async () => {
    const r = await open([]);
    expect(byId(r, "review-sync-unknown")).toEqual([]);
    expect(byId(r, "review-sync-callout")).toEqual([]);
  });

  it("names the integrations when known", async () => {
    const r = await open(["GitHub Actions acme/api"]);
    expect(text(byId(r, "review-sync-callout")[0]!)).toContain("GitHub Actions acme/api");
  });
});

describe("the item panel's Synced to", () => {
  const actions = { reveal() {}, hide() {}, edit() {}, revert() {}, remove() {}, rotate() {}, finishRotation() {}, changed() {} };
  const open = (targets: SyncTarget[] | null) =>
    mount(
      <ItemPanelBody
        org="acme"
        project="api"
        env={ENV}
        name="API_URL"
        server={undefined}
        contract={undefined}
        contractStatus="none"
        sensitive={false}
        state={"missing_optional" as never}
        draft={undefined}
        disclosed={undefined}
        withheld={false}
        rotationDeadline={undefined}
        targets={targets}
        connections={[]}
        busy={{}}
        actions={actions}
      />,
    );

  it("says Varlatch could not check when the integrations are unknown", async () => {
    const r = await open(null);
    expect(byId(r, "panel-sync-unknown")).toHaveLength(1);
    expect(all(r)).not.toContain("No integration pushes this item.");
  });

  it("says none when known and none pushes it", async () => {
    const r = await open([]);
    expect(byId(r, "panel-sync-unknown")).toEqual([]);
    expect(all(r)).toContain("No integration pushes this item.");
  });

  it("lists the integrations when known", async () => {
    const r = await open([TARGET]);
    expect(byId(r, "panel-sync")).toHaveLength(1);
  });
});

describe("names in the audit log", () => {
  function Names() {
    const { names } = useAuditNames("acme");
    return (
      <>
        <span data-testid="connection">{names.connection("pcn_1") ?? "none"}</span>
        <span data-testid="target">{names.target("syt_1") ?? "none"}</span>
      </>
    );
  }
  const shown = (r: ReactTestRenderer) => ["connection", "target"].map((id) => text(byId(r, id)[0]!));

  it("come from the lists while known, also after a failure of another kind", async () => {
    const r = await mount(<Names />);
    expect(shown(r)).toEqual(["acme on GitHub", "GitHub Actions acme/api"]);
    nextConnections = throwing(failed);
    nextTargets = throwing(failed);
    await refetchAll();
    expect(shown(r)).toEqual(["acme on GitHub", "GitHub Actions acme/api"]);
  });

  it("fall back to the neutral label after a refusal followed by another failure", async () => {
    const r = await mount(<Names />);
    nextConnections = throwing(denied);
    nextTargets = throwing(denied);
    await refetchAll();
    nextConnections = throwing(failed);
    nextTargets = throwing(failed);
    await refetchAll();
    expect(shown(r)).toEqual(["none", "none"]);
  });

  it("name a target neutrally when only the connections were refused", async () => {
    const r = await mount(<Names />);
    nextConnections = throwing(denied);
    await refetchAll();
    nextConnections = throwing(failed);
    await refetchAll();
    expect(shown(r)).toEqual(["none", "integration api"]);
  });
});
