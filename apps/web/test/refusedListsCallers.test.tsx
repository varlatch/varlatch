// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Outlet, Route, Routes, useNavigate } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Environment, Project } from "@varlatch/protocol";

/**
 * The values screens read the integrations from lists that may be refused:
 * when they are (at once, or refused and then failed), the rotate dialog,
 * the save review, the item panel and the delete confirmation say Varlatch
 * could not check, through the real pages, never "none".
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  capabilities: [] as string[],
  toastErrors: [] as { title: string; description?: string }[],
  toastSuccesses: [] as string[],
  confirmResult: false,
  confirmed: [] as { consequences?: { text: unknown }[] }[],
  hold: false,
  dismissed: 0,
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
  useConfirm: () => (options: { consequences?: { text: unknown }[]; signal?: AbortSignal }) => {
    fake.confirmed.push(options);
    if (!fake.hold) return Promise.resolve(false);
    // Left open, as a person reading it would, until withdrawn.
    return new Promise<boolean>((resolve) =>
      options.signal?.addEventListener("abort", () => {
        fake.dismissed += 1;
        resolve(false);
      }),
    );
  },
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
import { ValuesGrid } from "../src/features/projects/ValuesGrid";
import { EditorPage } from "../src/features/environments/EditorPage";
import { EnvironmentLayout } from "../src/features/environments/EnvironmentLayout";
import { type EnvironmentContext, type ProjectContext } from "../src/features/projects/hooks";

const denied = () => new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Not authorized for this action", requestId: "req_1" });
const failed = () => new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req_2" });
const refuse = () =>
  vi.fn(async () => {
    throw denied();
  });
const fail = () =>
  vi.fn(async () => {
    throw failed();
  });

const PROJECT: Project = {
  id: "prj_1",
  organizationId: "org_a",
  slug: "api",
  name: "API",
  contractAuthority: "managed",
  activeContractRevisionId: null,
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
const CONNECTION = {
  id: "pcn_1",
  platform: "github-actions",
  baseIdentity: "acme",
  name: "acme on GitHub",
  credentialKind: "token",
  credentialExpiresAt: null,
  credentialExpirySeenAt: null,
  createdAt: "2026-11-01T00:00:00.000Z",
  updatedAt: null,
};
const TARGET = {
  id: "syt_1",
  projectId: "prj_1",
  environmentId: "env_dev",
  connectionId: "pcn_1",
  state: "active",
  destination: { repo: "api" },
  mapping: { kind: "wildcard" },
  failureCount: 0,
  lastResult: null,
  lastAttemptAt: null,
  version: 1,
};
const listed = (items: unknown[]) => vi.fn(async () => ({ items, nextCursor: null }));

let root: ReactTestRenderer;
let client: QueryClient;
const settle = async () => {
  for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
async function mount(element: React.ReactElement, path: string) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>{element}</MemoryRouter>
      </QueryClientProvider>,
      { createNodeMock: () => ({ querySelector: () => null, focus: () => {} }) },
    );
  });
  await settle();
}
/** The server answers the lists anew: every query is read again. */
async function answer(list: "listOrgSyncTargets" | "listSyncTargets" | "listPlatformConnections", fn: ReturnType<typeof vi.fn>) {
  fake.api[list] = fn;
  await act(async () => void client.invalidateQueries());
  await settle();
}
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const shown = () => JSON.stringify(root.toJSON());

beforeEach(() => {
  fake.confirmed = [];
  fake.hold = false;
  fake.dismissed = 0;
  fake.toastErrors = [];
  fake.toastSuccesses = [];
  fake.capabilities = ["sync.targets"];
  fake.api = {
    getOrganization: vi.fn(async () => ({ id: "org_a", slug: "acme", name: "Acme" })),
    listProjects: vi.fn(async () => ({ items: [PROJECT], nextCursor: null })),
    listEnvironments: vi.fn(async () => ({ items: [DEV_ENV], nextCursor: null })),
    effectiveConfiguration: vi.fn(async () => ({
      environmentId: DEV_ENV.id,
      items: [{ name: "API_KEY", sensitive: true, source: "self", versionId: "ver_1", value: null }],
      callerView: { withheld: [], unexpanded: [] },
    })),
    listSyncTargets: listed([TARGET]),
    listOrgSyncTargets: listed([TARGET]),
    listPlatformConnections: listed([CONNECTION]),
    getSyncTarget: vi.fn(async () => ({ ...TARGET, names: [] })),
    listAuditEvents: refuse(),
    listEntryLinks: vi.fn(async () => ({ items: [], nextCursor: null })),
  };
});
afterEach(async () => {
  await act(async () => root?.unmount());
});

const COULD_NOT_CHECK_ITEM = "Varlatch could not check which integrations push this item.";

describe("the values grid", () => {
  const view = () => {
    const context: ProjectContext = { org: "acme", project: PROJECT, environments: [DEV_ENV] };
    return (
      <Routes>
        <Route path="/o/:org/p/:project/*" element={<Outlet context={context} />}>
          <Route index element={<ValuesGrid />} />
        </Route>
      </Routes>
    );
  };
  const openRotate = async () => {
    const cell = root.root.find((n) => n.props.name === "API_KEY" && n.props.env?.name === "development" && n.props.actions);
    await act(async () => cell.props.actions.rotate());
  };
  const openReview = async () => {
    await act(async () => all("add-name")[0]!.props.onChange({ target: { value: "NEW_KEY" } }));
    await act(async () => all("add-value")[0]!.props.onChange({ target: { value: "v" } }));
    await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
    await act(async () => all("review-save")[0]!.props.onClick());
  };

  it("names the integrations in the rotate dialog and the save review while known", async () => {
    await mount(view(), "/o/acme/p/api");
    await openReview();
    expect(text(all("review-sync-callout")[0]!)).toContain("GitHub Actions acme/api");
    await openRotate();
    expect(all("rotate-targets-unknown")).toEqual([]);
    expect(text(all("rotate-dialog")[0]!)).toContain("GitHub Actions acme/api");
  });

  it("says Varlatch could not check when the integrations are refused", async () => {
    fake.api.listOrgSyncTargets = refuse();
    await mount(view(), "/o/acme/p/api");
    await openReview();
    expect(all("review-sync-unknown")).toHaveLength(1);
    expect(all("review-sync-callout")).toEqual([]);
    await openRotate();
    expect(all("rotate-targets-unknown")).toHaveLength(1);
    expect(shown()).not.toContain("No integration pushes this item.");
  });

  it("says Varlatch could not check after a refusal and then another failure, not the list from before", async () => {
    await mount(view(), "/o/acme/p/api");
    await answer("listOrgSyncTargets", refuse());
    await answer("listOrgSyncTargets", fail());
    await openReview();
    expect(all("review-sync-unknown")).toHaveLength(1);
    await openRotate();
    expect(all("rotate-targets-unknown")).toHaveLength(1);
    expect(shown()).not.toContain("GitHub Actions acme/api");
  });

  it("keeps the integrations loaded before a failure of another kind", async () => {
    await mount(view(), "/o/acme/p/api");
    await answer("listOrgSyncTargets", fail());
    await openRotate();
    expect(all("rotate-targets-unknown")).toEqual([]);
    expect(shown()).toContain("GitHub Actions acme/api");
  });
});

describe("the environment editor's item panel", () => {
  const view = () => {
    const context: EnvironmentContext = { org: "acme", project: PROJECT, environments: [DEV_ENV], environment: DEV_ENV };
    return (
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<Outlet context={context} />}>
          <Route index element={<EditorPage />} />
        </Route>
      </Routes>
    );
  };
  const path = "/o/acme/p/api/e/development?item=API_KEY";

  it("lists the integrations while known", async () => {
    await mount(view(), path);
    expect(all("panel-sync")).toHaveLength(1);
    expect(all("panel-sync-unknown")).toEqual([]);
  });

  it("says Varlatch could not check when the integrations are refused", async () => {
    fake.api.listSyncTargets = refuse();
    await mount(view(), path);
    expect(all("panel-sync-unknown")).toHaveLength(1);
    expect(text(all("panel-sync-unknown")[0]!)).toContain(COULD_NOT_CHECK_ITEM);
    expect(shown()).not.toContain("No integration pushes this item.");
  });

  it("keeps the list loaded before a failure of another kind", async () => {
    await mount(view(), path);
    expect(all("panel-sync")).toHaveLength(1);
    await answer("listSyncTargets", fail());
    expect(all("panel-sync")).toHaveLength(1);
    expect(all("panel-sync-unknown")).toEqual([]);
    expect(shown()).toContain("GitHub Actions acme/api");
  });

  it("says Varlatch could not check after a refusal and then another failure", async () => {
    await mount(view(), path);
    await answer("listSyncTargets", refuse());
    await answer("listSyncTargets", fail());
    expect(all("panel-sync")).toEqual([]);
    expect(all("panel-sync-unknown")).toHaveLength(1);
  });
});

describe("deleting an environment", () => {
  let navigateTo: (path: string) => void = () => {};
  function Navigator() {
    navigateTo = useNavigate();
    return null;
  }
  const view = () => (
    <>
      <Navigator />
      <Routes>
        <Route path="/o/:org/p/:project/e/:env" element={<EnvironmentLayout />}>
          <Route index element={<div />} />
        </Route>
      </Routes>
    </>
  );
  const STAGING_ENV: Environment = { ...DEV_ENV, id: "env_stg", name: "staging", tier: "staging" };
  const STAGING_TARGET = { ...TARGET, id: "syt_2", environmentId: "env_stg", destination: { repo: "web" } };
  /** Two environments, each with its own integration. */
  const twoEnvironments = () => {
    fake.api.listEnvironments = vi.fn(async () => ({ items: [DEV_ENV, STAGING_ENV], nextCursor: null }));
    fake.api.listSyncTargets = vi.fn(async (_org: string, _project: string, env: string) => ({
      items: [env === "staging" ? STAGING_TARGET : TARGET],
      nextCursor: null,
    }));
  };
  const go = async (path: string) => {
    await act(async () => navigateTo(path));
    await settle();
  };
  const askDelete = () => {
    const menu = root.root.find((n) => n.props["data-testid"] === "environment-menu" && Array.isArray(n.props.items));
    const item = (menu.props.items as { "data-testid": string; onSelect: () => void }[]).find((i) => i["data-testid"] === "menu-delete-environment")!;
    item.onSelect();
  };
  const consequences = () => (fake.confirmed.at(-1)?.consequences ?? []).map((c) => (typeof c.text === "string" ? c.text : "(other)"));

  it("names the integrations that stop while known", async () => {
    await mount(view(), "/o/acme/p/api/e/development");
    await act(async () => askDelete());
    await settle();
    expect(consequences()).toContain("1 integration stops pushing: GitHub Actions acme/api.");
  });

  it("says Varlatch could not check when a refusal arrives while it reads the environment's values", async () => {
    await mount(view(), "/o/acme/p/api/e/development");
    // The values request the confirmation waits for answers only after the refusal.
    const waiting: (() => void)[] = [];
    const effective = fake.api.effectiveConfiguration!;
    fake.api.effectiveConfiguration = vi.fn((...args: unknown[]) => new Promise((resolve) => waiting.push(() => resolve(effective(...args)))));
    await act(async () => askDelete());
    await answer("listSyncTargets", refuse());
    expect(fake.confirmed).toEqual([]);
    await act(async () => waiting.splice(0).forEach((release) => release()));
    await settle();
    expect(consequences()).toContain("Varlatch could not check which integrations push from it.");
    expect(consequences().join(" ")).not.toContain("GitHub Actions acme/api");
  });
  it("closes when the connections are refused while it is open, although the integrations stay known", async () => {
    await mount(view(), "/o/acme/p/api/e/development");
    fake.hold = true;
    await act(async () => askDelete());
    await settle();
    expect(consequences()).toContain("1 integration stops pushing: GitHub Actions acme/api.");
    expect(fake.dismissed).toBe(0);
    await answer("listPlatformConnections", refuse());
    expect(fake.dismissed).toBe(1);
  });

  it("closes when the integrations are refused while it is open", async () => {
    await mount(view(), "/o/acme/p/api/e/development");
    fake.hold = true;
    await act(async () => askDelete());
    await settle();
    await answer("listSyncTargets", refuse());
    expect(fake.dismissed).toBe(1);
  });

  it("stays open through a failure of another kind", async () => {
    await mount(view(), "/o/acme/p/api/e/development");
    fake.hold = true;
    await act(async () => askDelete());
    await settle();
    await answer("listPlatformConnections", fail());
    await answer("listSyncTargets", fail());
    expect(fake.dismissed).toBe(0);
  });
  it("closes when the integrations are refused although the connections were already unknown when it opened", async () => {
    fake.api.listPlatformConnections = refuse();
    await mount(view(), "/o/acme/p/api/e/development");
    fake.hold = true;
    await act(async () => askDelete());
    await settle();
    expect(consequences()).toContain("1 integration stops pushing: integration api.");
    await answer("listSyncTargets", refuse());
    expect(fake.dismissed).toBe(1);
  });

  it("does not open for the environment left while it read the values, nor with the next one's integrations", async () => {
    twoEnvironments();
    await mount(view(), "/o/acme/p/api/e/development");
    const waiting: (() => void)[] = [];
    const effective = fake.api.effectiveConfiguration!;
    fake.api.effectiveConfiguration = vi.fn((...args: unknown[]) => new Promise((resolve) => waiting.push(() => resolve(effective(...args)))));
    await act(async () => askDelete());
    await go("/o/acme/p/api/e/staging");
    await act(async () => waiting.splice(0).forEach((release) => release()));
    await settle();
    expect(fake.confirmed).toEqual([]);
  });

  it("closes when another environment is shown while it is open", async () => {
    twoEnvironments();
    await mount(view(), "/o/acme/p/api/e/development");
    fake.hold = true;
    await act(async () => askDelete());
    await settle();
    expect(consequences()).toContain("1 integration stops pushing: GitHub Actions acme/api.");
    expect(fake.dismissed).toBe(0);
    await go("/o/acme/p/api/e/staging");
    expect(fake.dismissed).toBe(1);
  });
});
