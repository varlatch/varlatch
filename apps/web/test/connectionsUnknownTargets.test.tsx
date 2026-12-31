// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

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
  dismissed: 0,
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
  // Stays open until withdrawn, as a person reading it would leave it.
  useConfirm: () => (options: { consequences?: { text: unknown }[]; signal?: AbortSignal }) => {
    fake.confirmed.push(options);
    return new Promise<boolean>((resolve) => {
      options.signal?.addEventListener("abort", () => {
        fake.dismissed += 1;
        resolve(false);
      });
    });
  },
}));
vi.mock("../src/components/PageHeader", () => ({
  PageHeader: ({ actions, badges }: { actions?: React.ReactNode; badges?: React.ReactNode }) => (
    <header data-testid="page-header">
      <span data-testid="header-badges">{badges}</span>
      {actions}
    </header>
  ),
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
import { ConnectionCard, ConnectionsPage } from "../src/features/sync/ConnectionsPage";
import { keys } from "../src/features/projects/hooks";
import { connectionsKey } from "../src/features/sync/keys";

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
async function refreshConnections(answer: () => Promise<unknown>) {
  fake.api.listPlatformConnections = answer;
  await act(async () => void client.invalidateQueries({ queryKey: connectionsKey("acme") }));
  await settle();
}
const has = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id).length > 0;
const headerCount = () => text(root.root.findAll((n) => n.props["data-testid"] === "header-badges")[0]!);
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
  fake.dismissed = 0;
  fake.api = {
    listPlatformConnections: async () => ({ items: [CONNECTION], nextCursor: null }),
    listOrgSyncTargets: listed,
  };
});
// A tree left mounted keeps rendering after its test; one that logs while
// the worker closes fails the run with EnvironmentTeardownError.
afterEach(async () => {
  await act(async () => root?.unmount());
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
    expect(usedBy()).toContain("Used by 1 integration");
    await refreshTargets(refused);
    expect(usedBy()).toContain(COULD_NOT_CHECK);
    await refreshTargets(failed);
    expect(usedBy()).toContain(COULD_NOT_CHECK);
    expect(usedBy()).not.toContain("Used by 1 integration");
    expect(await askRevoke()).toEqual([COULD_NOT_CHECK]);
  });

  it("keeps the list loaded before a failure of another kind", async () => {
    await mount();
    await refreshTargets(failed);
    expect(usedBy()).toContain("Used by 1 integration");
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

describe("the revoke confirmation when a refusal arrives", () => {
  it("says Varlatch could not check when the integrations are refused at once", async () => {
    fake.api.listOrgSyncTargets = refused;
    await mount();
    expect(usedBy()).toContain(COULD_NOT_CHECK);
    expect(await askRevoke()).toEqual([COULD_NOT_CHECK]);
  });

  it("closes, answered as cancelled, when the integrations are refused while it is open", async () => {
    await mount();
    const consequences = await askRevoke();
    expect(consequences[0]).toBe("1 integration stops pushing until pointed at another connection:");
    expect(fake.dismissed).toBe(0);
    await refreshTargets(refused);
    expect(fake.dismissed).toBe(1);
    // Asked again, it says what is known now.
    expect(await askRevoke()).toEqual([COULD_NOT_CHECK]);
  });

  it("closes when the connections are refused while it is open, which removes the card", async () => {
    await mount();
    await askRevoke();
    expect(fake.dismissed).toBe(0);
    await refreshConnections(refused);
    expect(has("connections-denied")).toBe(true);
    expect(fake.dismissed).toBe(1);
  });

  it("stays open through a failure of another kind", async () => {
    await mount();
    await askRevoke();
    await refreshTargets(failed);
    expect(fake.dismissed).toBe(0);
  });
});

describe("the connections list itself when not known", () => {
  it("says the connections could not be loaded when they failed with nothing loaded, not that there are none", async () => {
    fake.api.listPlatformConnections = failed;
    await mount();
    expect(has("connections-failed")).toBe(true);
    expect(has("connections-empty")).toBe(false);
    expect(headerCount()).toBe("");
  });

  it("shows no count in the header after a refusal, although the earlier list is cached", async () => {
    await mount();
    expect(headerCount()).toBe("1");
    await refreshConnections(refused);
    expect(headerCount()).toBe("");
    await refreshConnections(failed);
    expect(headerCount()).toBe("");
    expect(has("connections-empty")).toBe(false);
  });

  it("keeps the count and the list loaded before a failure of another kind", async () => {
    await mount();
    await refreshConnections(failed);
    expect(headerCount()).toBe("1");
    expect(has("connections-failed")).toBe(false);
  });

  it("still says none when that is known", async () => {
    fake.api.listPlatformConnections = async () => ({ items: [], nextCursor: null });
    await mount();
    expect(has("connections-empty")).toBe(true);
    expect(has("connections-failed")).toBe(false);
  });
});

describe("an open revoke confirmation on a card that stays", () => {
  const card = (known: { targetsKnown: boolean; connectionsKnown: boolean }) => (
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ConnectionCard
          org="acme"
          connection={CONNECTION as never}
          targets={known.targetsKnown ? [TARGET as never] : []}
          envs={new Map()}
          onReplace={() => {}}
          onChanged={() => {}}
          {...known}
        />
      </MemoryRouter>
    </QueryClientProvider>
  );
  const open = async (known: { targetsKnown: boolean; connectionsKnown: boolean }) => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(card(known));
    });
    return askRevoke();
  };

  it("closes when the connections are refused although the integrations were already unknown when it opened", async () => {
    expect(await open({ targetsKnown: false, connectionsKnown: true })).toEqual([COULD_NOT_CHECK]);
    await act(async () => root.update(card({ targetsKnown: false, connectionsKnown: false })));
    expect(fake.dismissed).toBe(1);
  });

  it("closes when the integrations are refused although the connections were already unknown when it opened", async () => {
    await open({ targetsKnown: true, connectionsKnown: false });
    await act(async () => root.update(card({ targetsKnown: false, connectionsKnown: false })));
    expect(fake.dismissed).toBe(1);
  });

  it("stays open when a list unknown at opening becomes known", async () => {
    await open({ targetsKnown: false, connectionsKnown: true });
    await act(async () => root.update(card({ targetsKnown: true, connectionsKnown: true })));
    expect(fake.dismissed).toBe(0);
  });
});
