// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The Connections page when the integrations that use each connection are
 * not known (still loading, refused, refused and then failed, or failed
 * with nothing loaded): the cards and the revoke confirmation say Varlatch
 * could not check, never "not used by any integration", and a refused list
 * kept in the cache is not shown. A list loaded before a failure of
 * another kind still is.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, (...args: never[]) => unknown>,
  confirmed: [] as { consequences?: { text: unknown }[] }[],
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
  useConfirm: () => async (options: { consequences?: { text: unknown }[] }) => {
    fake.confirmed.push(options);
    return false;
  },
}));
vi.mock("../src/components/PageHeader", () => ({
  PageHeader: ({ actions }: { actions?: React.ReactNode }) => <header data-testid="page-header">{actions}</header>,
}));
vi.mock("../src/features/projects/hooks", () => ({
  useOrgName: () => "Acme",
  useMeta: () => ({ data: { capabilities: ["sync.targets"], syncAdapters: ["coolify"] } }),
  useProjects: () => ({ data: { items: [] } }),
  useCapability: () => false,
  keys: { orgSyncTargets: (org: string) => ["org-sync-targets", org] },
}));
vi.mock("../src/features/sync/useOrgEnvironments", () => ({ useOrgEnvironments: () => ({ byId: new Map() }) }));
vi.mock("../src/features/sync/GitHubApp", () => ({ GitHubAppPanel: () => <div data-testid="github-app-panel" /> }));

import { VarlatchApiError } from "@varlatch/sdk";
import { ConnectionsPage } from "../src/features/sync/ConnectionsPage";
import { keys } from "../src/features/projects/hooks";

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
const TARGET = {
  id: "syt_1",
  projectId: "prj_1",
  environmentId: "env_1",
  connectionId: "pcn_1",
  state: "active",
  destination: { applicationUuid: "app-1" },
  mapping: { kind: "wildcard" },
  failureCount: 0,
  lastResult: null,
  lastAttemptAt: null,
  version: 1,
};
const listed = async () => ({ items: [TARGET], nextCursor: null });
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
async function mount() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/o/acme/connections"]}>
          <Routes>
            <Route path="/o/:org/connections" element={<ConnectionsPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await settle();
}
async function refreshTargets(answer: () => Promise<unknown>) {
  fake.api.listOrgSyncTargets = answer;
  await act(async () => void client.invalidateQueries({ queryKey: keys.orgSyncTargets("acme") }));
  await settle();
}
const text = (node: ReactTestInstance | string): string => (typeof node === "string" ? node : node.children.map(text).join(""));
const usedBy = () => text(root.root.findAll((n) => n.props["data-connection"] === CONNECTION.id)[0]!);
const askRevoke = async () => {
  const menu = root.root.findAll((n) => n.props["data-testid"] === `connection-menu-${CONNECTION.id}`)[0]!;
  const item = (menu.props.items as { "data-testid": string; onSelect: () => void }[]).find((i) => i["data-testid"] === `revoke-connection-${CONNECTION.id}`)!;
  await act(async () => item.onSelect());
  const options = fake.confirmed.at(-1)!;
  return (options.consequences ?? []).map((c) => (typeof c.text === "string" ? c.text : "(an integration)"));
};
const COULD_NOT_CHECK = "Varlatch could not check which integrations use this connection.";

beforeEach(() => {
  fake.confirmed = [];
  fake.api = {
    listPlatformConnections: async () => ({ items: [CONNECTION], nextCursor: null }),
    listOrgSyncTargets: listed,
  };
});

describe("a connection whose integrations are not known", () => {
  it("while they load, says Varlatch could not check", async () => {
    fake.api.listOrgSyncTargets = () => new Promise(() => {});
    await mount();
    expect(usedBy()).toContain(COULD_NOT_CHECK);
    expect(usedBy()).not.toContain("Not used by any integration");
    expect(await askRevoke()).toEqual([COULD_NOT_CHECK]);
  });

  it("when they failed with nothing loaded, says Varlatch could not check", async () => {
    fake.api.listOrgSyncTargets = failed;
    await mount();
    expect(usedBy()).toContain(COULD_NOT_CHECK);
    expect(usedBy()).not.toContain("Not used yet");
    expect(await askRevoke()).toEqual([COULD_NOT_CHECK]);
  });

  it("after a refusal and then another failure, does not show the refused list kept in the cache", async () => {
    await mount();
    expect(usedBy()).toContain("Used by 1 target");
    await refreshTargets(refused);
    expect(usedBy()).toContain(COULD_NOT_CHECK);
    await refreshTargets(failed);
    expect(usedBy()).toContain(COULD_NOT_CHECK);
    expect(usedBy()).not.toContain("Used by 1 target");
    expect(await askRevoke()).toEqual([COULD_NOT_CHECK]);
  });

  it("keeps the list loaded before a failure of another kind", async () => {
    await mount();
    await refreshTargets(failed);
    expect(usedBy()).toContain("Used by 1 target");
    const consequences = await askRevoke();
    expect(consequences[0]).toBe("1 integration stops pushing until pointed at another connection:");
  });

  it("says no integration uses it when that is known", async () => {
    fake.api.listOrgSyncTargets = async () => ({ items: [], nextCursor: null });
    await mount();
    expect(usedBy()).toContain("Not used by any integration");
    expect(await askRevoke()).toEqual(["No integration uses this connection."]);
  });
});
