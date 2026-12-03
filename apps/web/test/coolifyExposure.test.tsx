// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PlatformConnection, SyncTarget } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";

/**
 * A Coolify application integration's runtime-only and build-only names
 * (capability sync.coolify-exposure): listed among the card's options, set
 * when the integration is added and edited from the card, validated as the
 * server does (env keys, at most 500, a name in one list only), and never
 * offered with buildTime, which sets every name's flag, nor by a server
 * that does not take them.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, (...args: never[]) => unknown> }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {}, info: () => {} }) }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ children, footer }: { children: React.ReactNode; footer?: React.ReactNode }) => (
    <div>
      {children}
      {footer}
    </div>
  ),
  useConfirm: () => async () => true,
}));

import { AddIntegrationDialog } from "../src/features/sync/AddIntegrationDialog";
import { TargetCard } from "../src/features/sync/TargetCard";
import { targetOptions } from "../src/features/sync/status";

let root: ReactTestRenderer;
async function mount(element: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter>{element}</MemoryRouter>
      </QueryClientProvider>,
    );
  });
}
afterEach(async () => {
  await act(async () => root?.unmount());
});
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const byTestId = (id: string): ReactTestInstance => {
  const found = all(id);
  if (found.length !== 1) throw new Error(`${found.length} elements with data-testid ${id}`);
  return found[0]!;
};
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const type = async (id: string, value: string) => act(async () => byTestId(id).props.onChange({ target: { value } }));
/** The card's menu items, by label. */
const menuItems = (targetId: string): { label: string; onSelect: () => void }[] =>
  root.root.find((n) => typeof n.type !== "string" && n.props["data-testid"] === `target-menu-${targetId}` && Array.isArray(n.props.items)).props.items;

const coolify: PlatformConnection = {
  id: "pcn_1",
  organizationId: "org_1",
  platform: "coolify",
  baseIdentity: "https://coolify.example.com",
  name: "Coolify",
  createdAt: "2026-09-01T00:00:00Z",
  version: 1,
  updatedAt: null,
};

const target = (over: Partial<SyncTarget>): SyncTarget => ({
  id: "snt_1",
  organizationId: "org_1",
  projectId: "prj_1",
  environmentId: "env_1",
  connectionId: "pcn_1",
  destination: { applicationUuid: "app1" },
  mapping: { kind: "wildcard" },
  removeOrphans: false,
  redeploy: false,
  state: "active",
  disabledReason: null,
  failureCount: 0,
  needsSync: false,
  lastAttemptAt: "2026-12-03T09:00:00Z",
  lastResult: "converged",
  lastNotes: [],
  createdAt: "2026-12-01T09:00:00Z",
  version: 4,
  updatedAt: null,
  ...over,
});

let capabilities: string[];
let updates: unknown[];
let created: { destination: Record<string, unknown> }[];
beforeEach(() => {
  capabilities = ["sync.targets", "sync.coolify-exposure"];
  updates = [];
  created = [];
  fake.api = {
    meta: (async () => ({ apiMajor: 1, serverVersion: "0.57.0", capabilities })) as never,
    updateSyncTarget: (async (...args: unknown[]) => {
      updates.push(args);
      return {};
    }) as never,
    getSyncTarget: (async () => ({ names: [] })) as never,
    checkPlatformAccess: (async () => ({ status: "ok", where: "destination", message: "The token can read application web123." })) as never,
    listPlatformDestinations: (async () => ({
      check: { status: "ok", where: "connection", message: "The token's team has 1 applications." },
      items: [{ destination: { applicationUuid: "web123" }, label: "web", detail: "web.example.com" }],
      truncated: false,
    })) as never,
    effectiveConfiguration: (async () => ({ items: [{ name: "DATABASE_URL", sensitive: true }] })) as never,
    getActiveContract: (async () => ({ contract: { items: [] } })) as never,
    createSyncTarget: (async (_o: string, _p: string, _e: string, input: { destination: Record<string, unknown> }) => {
      created.push(input);
      return {};
    }) as never,
  };
});

describe("the card's options", () => {
  it("lists the runtime-only and build-only names", () => {
    expect(targetOptions(target({ destination: { applicationUuid: "app1", runtimeOnly: "API_KEY,DATABASE_URL", buildOnly: "NPM_TOKEN" } }))).toEqual([
      "runtime only: API_KEY, DATABASE_URL",
      "build only: NPM_TOKEN",
    ]);
  });
});

describe("Add integration: runtime-only and build-only names", () => {
  async function toDestination() {
    await mount(
      <AddIntegrationDialog open onClose={() => {}} onCreated={() => {}} org="acme" project="api" envName="production" adapters={["coolify"]} connections={[coolify]} />,
    );
    await act(async () => byTestId("connection-option-pcn_1").props.onClick());
    await act(async () => byTestId("wizard-next").props.onClick());
    await act(async () => byTestId("destination-option-web123").props.onClick());
  }

  it("validates the lists, says so in the review, and sends them", async () => {
    await toDestination();
    await type("dest-runtime-only", "DATABASE_URL, 1BAD");
    expect(byTestId("wizard-next").props.disabled).toBe(true);
    await type("dest-runtime-only", "DATABASE_URL API_KEY, DATABASE_URL");
    await type("dest-build-only", "NPM_TOKEN, API_KEY");
    expect(byTestId("wizard-next").props.disabled).toBe(true);
    expect(text(root.root)).toContain("API_KEY is also runtime only: a name is one or the other.");
    await type("dest-build-only", "NPM_TOKEN");
    expect(byTestId("wizard-next").props.disabled).toBe(false);
    await act(async () => byTestId("wizard-next").props.onClick());
    await act(async () => byTestId("wizard-next").props.onClick());
    const review = text(byTestId("integration-review"));
    expect(review).toContain("New variables DATABASE_URL, API_KEY are available at runtime only.");
    expect(review).toContain(
      "New variables NPM_TOKEN are available at build time only. An older Coolify with a single build-time setting makes them available to the running app too.",
    );
    await act(async () => byTestId("confirm-integration").props.onClick());
    expect(created).toEqual([
      expect.objectContaining({ destination: { applicationUuid: "web123", runtimeOnly: ["DATABASE_URL", "API_KEY"], buildOnly: ["NPM_TOKEN"] } }),
    ]);
  });

  it("refuses more than 500 names", async () => {
    await toDestination();
    await type("dest-build-only", Array.from({ length: 501 }, (_, i) => `N${i}`).join(","));
    expect(text(root.root)).toContain("At most 500 names.");
    expect(byTestId("wizard-next").props.disabled).toBe(true);
  });

  it("hides them with a Target-wide build-time setting, and never sends them then", async () => {
    await toDestination();
    await type("dest-runtime-only", "DATABASE_URL");
    await act(async () => byTestId("dest-build-time").props.onChange({ target: { value: "false" } }));
    expect(all("dest-runtime-only")).toHaveLength(0);
    await act(async () => byTestId("wizard-next").props.onClick());
    await act(async () => byTestId("wizard-next").props.onClick());
    await act(async () => byTestId("confirm-integration").props.onClick());
    expect(created).toEqual([expect.objectContaining({ destination: { applicationUuid: "web123", buildTime: "false" } })]);
  });

  it("offers none on a server without the capability", async () => {
    capabilities = ["sync.targets"];
    await toDestination();
    expect(all("dest-runtime-only")).toHaveLength(0);
    expect(all("dest-build-only")).toHaveLength(0);
  });
});

describe("Integration card: editing the names", () => {
  const card = async (t: SyncTarget) => {
    await mount(<TargetCard org="acme" project="api" envName="production" target={t} connection={coolify} onChanged={() => {}} />);
    await act(async () => new Promise((resolve) => setTimeout(resolve, 0))); // /v1/meta answered
  };
  const offered = () => menuItems("snt_1").some((i) => i.label === "Runtime-only and build-only names");

  it("edits both lists, sending the whole destination; an emptied list clears it", async () => {
    await card(target({ destination: { applicationUuid: "app1", deployAction: "restart", runtimeOnly: "API_KEY,DATABASE_URL", buildOnly: "NPM_TOKEN" } }));
    await act(async () => menuItems("snt_1").find((i) => i.label === "Runtime-only and build-only names")!.onSelect());
    expect(byTestId("edit-runtime-only").props.value).toBe("API_KEY, DATABASE_URL");
    expect(byTestId("edit-build-only").props.value).toBe("NPM_TOKEN");
    await type("edit-build-only", "API_KEY");
    expect(byTestId("save-exposure-snt_1").props.disabled).toBe(true);
    await type("edit-runtime-only", "DATABASE_URL, SESSION_SECRET");
    await type("edit-build-only", "");
    expect(byTestId("save-exposure-snt_1").props.disabled).toBe(false);
    await act(async () => byTestId("save-exposure-snt_1").props.onClick());
    expect(updates).toEqual([
      [
        "acme",
        "api",
        "production",
        "snt_1",
        {
          expectedVersion: 4,
          destination: { applicationUuid: "app1", deployAction: "restart", runtimeOnly: ["DATABASE_URL", "SESSION_SECRET"], buildOnly: [] },
        },
      ],
    ]);
  });

  it("saves against the Target it opened on, even after a refresh while open", async () => {
    let refresh: (t: SyncTarget) => void = () => {};
    function Refreshing({ initial }: { initial: SyncTarget }) {
      const [t, setT] = React.useState(initial);
      refresh = setT;
      return <TargetCard org="acme" project="api" envName="production" target={t} connection={coolify} onChanged={() => {}} />;
    }
    await mount(<Refreshing initial={target({ destination: { applicationUuid: "app1", runtimeOnly: "API_KEY" } })} />);
    await act(async () => new Promise((resolve) => setTimeout(resolve, 0)));
    await act(async () => menuItems("snt_1").find((i) => i.label === "Runtime-only and build-only names")!.onSelect());
    await type("edit-build-only", "NPM_TOKEN");
    // Someone else changed the Target meanwhile; the card gets it live.
    await act(async () => refresh(target({ version: 5, destination: { applicationUuid: "app1", runtimeOnly: "OTHER", deployAction: "restart" } })));
    expect(byTestId("edit-runtime-only").props.value).toBe("API_KEY");
    await act(async () => byTestId("save-exposure-snt_1").props.onClick());
    // The version the lists were read at: the server answers a conflict.
    expect(updates).toEqual([
      ["acme", "api", "production", "snt_1", { expectedVersion: 4, destination: { applicationUuid: "app1", runtimeOnly: ["API_KEY"], buildOnly: ["NPM_TOKEN"] } }],
    ]);
  });

  it("says a push is running when the server refuses for that, keeping the dialog and what was typed", async () => {
    let running = true;
    fake.api.updateSyncTarget = (async (...args: unknown[]) => {
      updates.push(args);
      if (running) {
        throw new VarlatchApiError(409, {
          code: "STATE_CHANGED",
          message: "A push to this Sync Target is running",
          requestId: "req_1",
          details: { retryable: true, reason: "push-in-progress" },
        });
      }
      return {};
    }) as never;
    await card(target({}));
    await act(async () => menuItems("snt_1").find((i) => i.label === "Runtime-only and build-only names")!.onSelect());
    expect(all("exposure-busy-snt_1")).toHaveLength(0);
    await type("edit-runtime-only", "DATABASE_URL");
    await act(async () => byTestId("save-exposure-snt_1").props.onClick());
    await act(async () => new Promise((resolve) => setTimeout(resolve, 0))); // the refusal settled
    expect(text(byTestId("exposure-busy-snt_1"))).toContain("A push to app1 is running. Nothing was changed: try again in a moment");
    expect(byTestId("edit-runtime-only").props.value).toBe("DATABASE_URL");
    // Retried once the push has finished: saved, the dialog closes.
    running = false;
    await act(async () => byTestId("save-exposure-snt_1").props.onClick());
    expect(updates).toHaveLength(2);
    expect(all("edit-runtime-only")).toHaveLength(0);
  });

  it("is offered only for a Coolify application without buildTime, by a server that takes them", async () => {
    await card(target({}));
    expect(offered()).toBe(true);
    await act(async () => root.unmount());
    await card(target({ destination: { applicationUuid: "app1", buildTime: "true" } }));
    expect(offered()).toBe(false);
    await act(async () => root.unmount());
    await card(target({ destination: { serviceUuid: "svc1" } }));
    expect(offered()).toBe(false);
    await act(async () => root.unmount());
    capabilities = ["sync.targets"];
    await card(target({}));
    expect(offered()).toBe(false);
  });
});
