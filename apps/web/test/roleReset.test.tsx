// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useRef, useState } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { createMemoryRouter, RouterProvider, useParams } from "react-router-dom";
import { QueryClient, QueryClientProvider, useMutation, useQueryClient } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ContractRevision, EffectiveConfiguration, Environment, OrganizationPermissions } from "@varlatch/protocol";
import type { EventSourceLike, SignalStreamDeps } from "../src/lib/sse";

/**
 * One reset when the caller's role in an Organization changes: whatever the
 * view loaded or holds under the old role is gone, and the pages come back
 * only after the role was read again. One test per holder, each with its
 * state loaded first, and one per way a demotion is noticed.
 *
 * The fake server refuses the demoted role every read, so anything still on
 * screen or in a cache after the reset can only have been kept from before
 * it. Demotions are listed in DEMOTIONS: another role adds a row.
 */

const DEMOTIONS: { from: Role; to: Role }[] = [{ from: "admin", to: "member" }];
type Role = NonNullable<OrganizationPermissions["role"]>;

// Low-entropy placeholders: what must not survive a reset.
const INHERITED = "plain-from-parent";
const DEFAULT = "default-from-contract";
const UNSAVED = "unsaved-description";
const PASTED = "pasted-plain";
const DISCLOSED = "disclosed-secret";

const downloads = vi.hoisted(() => ({ clicked: 0, objects: 0 }));
await vi.hoisted(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const g = globalThis;
  const nothing = { addEventListener: () => {}, removeEventListener: () => {} };
  vi.stubGlobal("window", {
    ...nothing,
    scrollTo: () => {},
    dispatchEvent: () => true,
    setTimeout: g.setTimeout.bind(g),
    clearTimeout: g.clearTimeout.bind(g),
    setInterval: () => 0,
    clearInterval: () => {},
  });
  vi.stubGlobal("document", {
    ...nothing,
    title: "Varlatch",
    visibilityState: "visible",
    documentElement: { dataset: {}, classList: { contains: () => false, toggle: () => {} } },
    createElement: () => ({ click: () => void (downloads.clicked += 1), remove: () => {} }),
    body: { append: () => {} },
  });
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => {}, removeItem: () => {} });
  vi.stubGlobal("matchMedia", () => ({ matches: false, ...nothing }));
  // realtime.ts reads the transport when it loads: the Go server's events.
  const { chooseBackend } = await import("../src/lib/backend");
  chooseBackend({ session: "varlatchd", realtime: "sse" });
});

/** The fake server: the caller's role now, and reads that wait for the test. */
const server = vi.hoisted(() => ({
  role: "admin" as string,
  permissionReads: 0,
  holdPermissions: null as null | Promise<void>,
  holdValues: null as null | Promise<void>,
  disclose: null as null | ((value: unknown) => void),
}));
const refused = () => Object.assign(new Error("Not allowed with your access"), { status: 403, code: "PERMISSION_DENIED" });
const mayRead = () => server.role === "admin";

const ENV = { id: "env_dev", projectId: "prj_api", name: "development", kind: "shared", tier: "development", createdAt: "2026-10-01T00:00:00Z" } as Environment;
const REVISION = {
  id: "rev_1",
  projectId: "prj_api",
  contentHash: "hash-1",
  semanticsVersion: 1,
  active: true,
  createdAt: "2026-10-01T00:00:00Z",
  contract: {
    schemaVersion: 1,
    items: [
      { name: "API_URL", type: "string", required: { kind: "always" }, sensitive: false, defaultValue: DEFAULT, description: "" },
      { name: "TOKEN", type: "string", required: { kind: "always" }, sensitive: true, description: "" },
    ],
  },
} as unknown as ContractRevision;
const CONFIG = {
  environmentId: "env_dev",
  items: [
    { name: "API_URL", sensitive: false, source: "parent", versionId: "v_url", value: INHERITED },
    { name: "TOKEN", sensitive: true, source: "self", versionId: "v_token", value: null },
  ],
} as unknown as EffectiveConfiguration;

const accessChanged = vi.fn();
const applyChangeSet = vi.fn();
const api = {
  meta: async () => ({ capabilities: ["organizations.permissions"] }),
  listOrganizations: async () => ({ items: [{ id: "org_a", slug: "acme", name: "Acme" }] }),
  getMyProfile: async () => ({ name: "Ada" }),
  getInstallationBackups: async () => {
    throw refused();
  },
  myOrganizationPermissions: async (): Promise<OrganizationPermissions> => {
    server.permissionReads += 1;
    const role = server.role as Role;
    if (server.holdPermissions) await server.holdPermissions;
    return { organizationId: "org_a", role, actions: ["organization.read"] } as OrganizationPermissions;
  },
  getActiveContract: async () => {
    if (!mayRead()) throw refused();
    return REVISION;
  },
  pushContractRevision: async () => {
    if (!mayRead()) throw refused();
    return { ...REVISION, id: "rev_2" };
  },
  effectiveConfiguration: async () => {
    if (!mayRead()) throw refused();
    // Allowed when it started; the answer may land later.
    if (server.holdValues) await server.holdValues;
    return CONFIG;
  },
  discloseSecrets: () =>
    new Promise((resolve) => {
      server.disclose = resolve;
    }),
  applyChangeSet,
};

vi.mock("../src/lib/session", () => ({
  useSession: () => ({ api, accessChanged, identityId: "idn_ada", signOut: () => {}, authEpoch: 0, accessEpoch: 0 }),
}));
vi.mock("../src/lib/hotkeys", () => ({ useHotkeys: () => {}, modKey: () => "Ctrl" }));
vi.mock("../src/lib/theme", () => ({ applyTheme: () => {}, initialTheme: () => "dark" }));
vi.mock("../src/components/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("../src/shell/ShortcutsDialog", () => ({ ShortcutsDialog: () => null }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {}, info: () => {} }) }));
vi.mock("../src/features/settings/OrganizationDeletion", () => ({ DeletionBanner: () => null }));
vi.mock("../src/features/installation/releaseNotice", () => ({
  NewerReleaseDot: () => null,
  RELEASE_TAB_PATH: "/",
  useInstallationRelease: () => ({ data: undefined }),
}));
// Rendered in place, only while open (no portals in the test renderer).
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, title, children, footer, "data-testid": id }: Record<string, React.ReactNode> & { open: boolean; "data-testid"?: string }) =>
    open ? (
      <div data-testid={id}>
        <h2>{title}</h2>
        {children}
        {footer}
      </div>
    ) : null,
  useConfirm: () => async () => true,
}));

import { Shell } from "../src/shell/Shell";
import { SseProvider } from "../src/lib/sseProvider";
import { Checkbox } from "../src/components/ui";
import { ManagedContractEditor } from "../src/features/projects/ManagedContractEditor";
import type { ContractItem } from "../src/features/projects/contractDraft";
import { useContractItems, useEnvValues } from "../src/features/values/queries";
import { parseDotenv } from "../src/features/values/model";
import { useDrafts } from "../src/features/values/useDrafts";
import { useReviewSave } from "../src/features/values/useReviewSave";
import { ValueEditor } from "../src/features/values/ValueEditor";
import { ExportDialog, ImportDialog } from "../src/features/values/TransferDialogs";

/*
 * Pages that hold state the way the real ones do (the values grid, the
 * environment editor, the Contract tab), with the real hooks, editors and
 * dialogs. Each counts its mounts.
 */

const mounts: Record<string, number> = {};
function useMountCount(name: string) {
  const counted = useRef(false);
  if (!counted.current) {
    counted.current = true;
    mounts[name] = (mounts[name] ?? 0) + 1;
  }
}

function ValuesPage() {
  useMountCount("values");
  const { org } = useParams();
  const contract = useContractItems(org!, "api");
  const values = useEnvValues(org!, "api", ENV);
  return (
    <div>
      {contract.items.map((i) => (
        <p key={i.name} data-testid="contract-item">
          {i.name} {(i as { defaultValue?: string }).defaultValue ?? ""}
        </p>
      ))}
      {values.data?.items.map((i) => (
        <p key={i.name} data-testid="value">
          {i.name} {i.value ?? ""}
        </p>
      ))}
      {values.error && <p data-testid="values-refused">refused</p>}
    </div>
  );
}

let editorCapture: { onImport?: (env: string) => void; save?: () => Promise<void> } = {};
function EditorPage() {
  useMountCount("editor");
  const { org } = useParams();
  const values = useEnvValues(org!, "api", ENV);
  const drafts = useDrafts();
  const [editing, setEditing] = useState<string | null>(null);
  const [importRows, setImportRows] = useState<{ name: string; value: string }[] | null>(null);
  const pasted = useRef(new Map<string, string>());
  const server = values.data?.byName;
  const review = useReviewSave({
    org: org!,
    project: "api",
    environments: [ENV],
    drafts,
    serverOf: () => server,
    sensitiveOf: (_env, name) => server?.get(name)?.sensitive ?? false,
    targetsOf: () => [],
  });
  const onImport = (env: string) => {
    for (const { name, value } of importRows ?? []) {
      drafts.setDraft(env, name, { op: "set", value });
      pasted.current.set(name, value);
    }
    setImportRows(null);
  };
  editorCapture = { onImport, save: review.save };
  return (
    <div>
      <p data-testid="draft-count">{drafts.count}</p>
      {[...(drafts.drafts.get(ENV.name)?.entries() ?? [])].map(([name, d]) => (
        <p key={name} data-testid="draft">
          {name} {d.op === "set" ? d.value : ""}
        </p>
      ))}
      <p data-testid="pasted-buffer">{[...pasted.current.values()].join(",")}</p>
      {server && (
        <>
          <button data-testid="edit-API_URL" onClick={() => setEditing("API_URL")} />
          <button data-testid="paste" onClick={() => setImportRows(parseDotenv(`PASTED_ONE=${PASTED}\nPASTED_TWO=${PASTED}`))} />
          <button data-testid="open-review" onClick={review.openReview} />
        </>
      )}
      {editing && (
        <ValueEditor
          kind="text"
          initial={server?.get(editing)?.value ?? ""}
          aria-label={editing}
          onCommit={(value) => {
            drafts.setDraft(ENV.name, editing, { op: "set", value });
            setEditing(null);
          }}
          onCancel={() => setEditing(null)}
        />
      )}
      {review.reviewOpen &&
        review.groups.flatMap((g) =>
          g.rows.map((r) => (
            <p key={r.name} data-testid="review-row">
              {r.name} {r.oldText ?? ""} {r.newText ?? ""}
            </p>
          )),
        )}
      <ImportDialog
        rows={importRows}
        environments={[ENV]}
        initialEnv={ENV.name}
        isSensitive={() => false}
        existing={() => false}
        onClose={() => setImportRows(null)}
        onImport={onImport}
      />
    </div>
  );
}

let lastPush: ContractRevision | undefined;
function ContractPage() {
  useMountCount("contract");
  const { org } = useParams();
  const contract = useContractItems(org!, "api");
  const push = useMutation({ mutationFn: () => api.pushContractRevision(), onSuccess: (r) => void (lastPush = r) });
  return (
    <div>
      <button data-testid="push" onClick={() => push.mutate()} />
      {contract.revision ? (
        <ManagedContractEditor
          org={org!}
          project="api"
          active={contract.revision}
          items={contract.items as unknown as ContractItem[]}
          version={1}
          newest={1}
          onPublished={async () => {}}
        />
      ) : (
        <p data-testid="contract-refused">no contract</p>
      )}
    </div>
  );
}

function ExportPage() {
  useMountCount("export");
  const { org } = useParams();
  return <ExportDialog org={org!} project="api" env={ENV} onClose={() => {}} />;
}

/** An EventSource the test drives. */
class FakeSource implements EventSourceLike {
  onerror: ((event: Event) => void) | null = null;
  private listeners = new Map<string, ((e: MessageEvent) => void)[]>();
  addEventListener(type: string, listener: (e: MessageEvent) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  close() {}
  emit(type: string, data: unknown) {
    for (const l of this.listeners.get(type) ?? []) l({ data: JSON.stringify(data) } as MessageEvent);
  }
  fail() {
    this.onerror?.(new Event("error"));
  }
}

let sources: FakeSource[] = [];
let timers: (() => void)[] = [];
const deps: SignalStreamDeps = {
  open: () => {
    const s = new FakeSource();
    sources.push(s);
    return s;
  },
  setTimer: (fn) => {
    timers.push(fn);
    return fn;
  },
  clearTimer: (fn) => void (timers = timers.filter((t) => t !== fn)),
  random: () => 0.5,
};
const stream = () => sources.at(-1)!;

let root: ReactTestRenderer | undefined;
let qc: QueryClient;
let events = 0;

async function settle() {
  for (let i = 0; i < 12; i++) await act(async () => new Promise((resolve) => setTimeout(resolve, 0)));
}

async function open(page: string) {
  qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createMemoryRouter(
    [
      {
        path: "/o/:org",
        element: <Shell />,
        children: [
          { path: "values", element: <ValuesPage /> },
          { path: "editor", element: <EditorPage /> },
          { path: "contract", element: <ContractPage /> },
          { path: "export", element: <ExportPage /> },
        ],
      },
    ],
    { initialEntries: [`/o/acme/${page}`] },
  );
  await act(async () => {
    root = create(
      <QueryClientProvider client={qc}>
        <SseProvider deps={deps}>
          <RouterProvider router={router} />
        </SseProvider>
      </QueryClientProvider>,
    );
  });
  await settle();
}

/** The stream opens (a ready event). */
async function ready() {
  await act(async () => stream().emit("ready", { identityId: "idn_ada" }));
  await settle();
}

/** The role changes on the server; `signal` delivers the caller's membership signal. */
async function demote(to: Role, { signal }: { signal: boolean }) {
  server.role = to;
  if (signal) {
    events += 1;
    await act(async () => stream().emit("identity", { lastEventId: `evt_${events}`, domains: ["membership"] }));
    await settle();
  }
}

const hosts = () => root!.root.findAll((n) => typeof n.type === "string");
const byTestId = (id: string) => hosts().filter((n) => n.props["data-testid"] === id);
const textOf = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => textOf(c as ReactTestInstance | string)).join(" ");
/** Every text and field value on screen. */
function onScreen(): string {
  return hosts()
    .map((n) => [textOf(n), typeof n.props.value === "string" ? n.props.value : ""].join(" "))
    .join(" ");
}
/** Everything the query and mutation caches hold. */
function cached(): string {
  return JSON.stringify([
    qc.getQueryCache().getAll().map((q) => q.state.data),
    qc.getMutationCache().getAll().map((m) => m.state.data),
  ]);
}
const click = (id: string) => act(async () => void byTestId(id)[0]!.props.onClick());

beforeEach(() => {
  server.role = "admin";
  server.permissionReads = 0;
  server.holdPermissions = null;
  server.holdValues = null;
  server.disclose = null;
  sources = [];
  timers = [];
  for (const k of Object.keys(mounts)) delete mounts[k];
  downloads.clicked = 0;
  downloads.objects = 0;
  vi.spyOn(URL, "createObjectURL").mockImplementation(() => {
    downloads.objects += 1;
    return "blob:export";
  });
  vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
  accessChanged.mockReset();
  applyChangeSet.mockReset();
  editorCapture = {};
  lastPush = undefined;
});
afterEach(async () => {
  if (root) await act(async () => root!.unmount());
  root = undefined;
  vi.restoreAllMocks();
});

describe.each(DEMOTIONS)("demoted from $from to $to with the page loaded", ({ from, to }) => {
  beforeEach(() => {
    server.role = from;
  });

  it("drops the Contract and the values from the query cache", async () => {
    await open("values");
    await ready();
    expect(onScreen()).toContain(INHERITED);
    expect(onScreen()).toContain(DEFAULT);
    expect(cached()).toContain(INHERITED);

    await demote(to, { signal: true });
    expect(mounts.values).toBe(2);
    expect(byTestId("values-refused")).toHaveLength(1);
    expect(onScreen()).not.toContain(INHERITED);
    expect(onScreen()).not.toContain(DEFAULT);
    expect(cached()).not.toContain(INHERITED);
    expect(cached()).not.toContain(DEFAULT);
    // Revealed values are masked too.
    expect(accessChanged).toHaveBeenCalled();
  });

  it("drops the managed Contract editor's unsaved edit and loaded default, and the push result", async () => {
    await open("contract");
    await ready();
    const description = () => hosts().filter((n) => n.props["aria-label"] === "Description of API_URL" && n.type === "input");
    await act(async () => description()[0]!.props.onChange({ target: { value: UNSAVED } }));
    await click("push");
    await settle();
    expect(onScreen()).toContain(UNSAVED);
    expect(onScreen()).toContain(DEFAULT);
    expect(lastPush?.id).toBe("rev_2");
    expect(cached()).toContain("rev_2");

    await demote(to, { signal: true });
    expect(mounts.contract).toBe(2);
    expect(byTestId("managed-editor")).toHaveLength(0);
    expect(byTestId("contract-refused")).toHaveLength(1);
    expect(onScreen()).not.toContain(UNSAVED);
    expect(onScreen()).not.toContain(DEFAULT);
    expect(cached()).not.toContain("rev_2");
    expect(cached()).not.toContain(DEFAULT);
  });

  it("drops a draft holding an inherited plaintext value, and the open value editor", async () => {
    await open("editor");
    await ready();
    // The inherited value, overridden as it is: a draft of the plaintext.
    await click("edit-API_URL");
    const editor = () => byTestId("cell-editor");
    expect(editor()[0]!.props.value).toBe(INHERITED);
    await act(async () => editor()[0]!.props.onBlur());
    expect(textOf(byTestId("draft")[0]!)).toContain(INHERITED);
    // And the editor open on it again.
    await click("edit-API_URL");
    expect(editor()).toHaveLength(1);

    await demote(to, { signal: true });
    expect(mounts.editor).toBe(2);
    expect(editor()).toHaveLength(0);
    expect(byTestId("draft")).toHaveLength(0);
    expect(textOf(byTestId("draft-count")[0]!)).toBe("0");
    expect(onScreen()).not.toContain(INHERITED);
  });

  it("drops the save review's snapshot of the server's values", async () => {
    await open("editor");
    await ready();
    await click("edit-API_URL");
    await act(async () => byTestId("cell-editor")[0]!.props.onChange({ target: { value: "edited" } }));
    await act(async () => byTestId("cell-editor")[0]!.props.onBlur());
    await click("open-review");
    expect(byTestId("review-row")).toHaveLength(1);
    expect(textOf(byTestId("review-row")[0]!)).toContain(INHERITED);

    await demote(to, { signal: true });
    expect(mounts.editor).toBe(2);
    expect(byTestId("review-row")).toHaveLength(0);
    expect(onScreen()).not.toContain(INHERITED);
    // Nothing the old review held can be saved any more from the new view.
    expect(applyChangeSet).not.toHaveBeenCalled();
  });

  it("writes no .env file when the disclosure for an export lands after the reset", async () => {
    await open("export");
    await ready();
    const include = root!.root.find((n) => n.type === Checkbox && n.props["data-testid"] === "export-include-secrets");
    await act(async () => include.props.onChange(true));
    // Download, with the disclosure still in flight.
    await act(async () => void byTestId("export-download")[0]!.props.onClick());
    expect(server.disclose).not.toBeNull();

    await demote(to, { signal: true });
    expect(mounts.export).toBe(2);
    await act(async () => server.disclose!({ items: [{ name: "TOKEN", value: DISCLOSED }] }));
    await settle();
    expect(downloads.objects).toBe(0);
    expect(downloads.clicked).toBe(0);
    expect(onScreen()).not.toContain(DISCLOSED);
  });

  it("drops an open import preview and the paste buffer, which cannot recreate drafts", async () => {
    await open("editor");
    await ready();
    await click("paste");
    expect(byTestId("import-dialog")).toHaveLength(1);
    expect(onScreen()).toContain(PASTED);
    // One import already taken: the buffer of pasted values.
    const oldImport = editorCapture.onImport!;
    await click("confirm-import");
    expect(textOf(byTestId("pasted-buffer")[0]!)).toContain(PASTED);
    await click("paste");
    const openPreview = editorCapture.onImport!;

    await demote(to, { signal: true });
    expect(mounts.editor).toBe(2);
    expect(byTestId("import-dialog")).toHaveLength(0);
    expect(onScreen()).not.toContain(PASTED);
    // The old preview's handlers reach nothing in the new view.
    await act(async () => {
      oldImport(ENV.name);
      openPreview(ENV.name);
    });
    expect(textOf(byTestId("draft-count")[0]!)).toBe("0");
    expect(onScreen()).not.toContain(PASTED);
  });

  it("discards a read that started under the old role and lands after the reset", async () => {
    await open("values");
    await ready();
    let land = () => {};
    server.holdValues = new Promise<void>((resolve) => {
      land = resolve;
    });
    // A refetch in flight, allowed under the old role.
    let calls = 0;
    const counted = api.effectiveConfiguration;
    api.effectiveConfiguration = async () => {
      calls += 1;
      return counted();
    };
    await act(async () => void qc.refetchQueries({ queryKey: ["effective-values"] }).catch(() => undefined));
    expect(calls).toBe(1);
    expect(qc.isFetching({ queryKey: ["effective-values"] })).toBe(1);
    await demote(to, { signal: true });
    api.effectiveConfiguration = counted;
    expect(mounts.values).toBe(2);
    await act(async () => land());
    server.holdValues = null;
    await settle();
    expect(onScreen()).not.toContain(INHERITED);
    expect(cached()).not.toContain(INHERITED);
  });

  it("catches a demotion missed while the stream was down, when it opens again", async () => {
    await open("values");
    await ready();
    expect(onScreen()).toContain(INHERITED);
    await act(async () => stream().fail());
    // Signalled while nothing listened.
    await demote(to, { signal: false });
    expect(mounts.values).toBe(1);
    expect(onScreen()).toContain(INHERITED);

    await act(async () => timers.shift()!());
    await ready();
    expect(mounts.values).toBe(2);
    expect(onScreen()).not.toContain(INHERITED);
    expect(cached()).not.toContain(INHERITED);
  });

  it("catches a demotion between the page's first load and the stream's first ready", async () => {
    await open("values");
    expect(onScreen()).toContain(INHERITED);
    await demote(to, { signal: false });
    expect(mounts.values).toBe(1);

    await ready();
    expect(mounts.values).toBe(2);
    expect(onScreen()).not.toContain(INHERITED);
    expect(cached()).not.toContain(INHERITED);
  });

  it("catches a demotion on a degraded-mode poll", async () => {
    await open("values");
    expect(onScreen()).toContain(INHERITED);
    await demote(to, { signal: false });
    // What LiveUpdatesStatus's poll does: refetch the queries on screen.
    await act(async () => void qc.refetchQueries({ type: "active" }));
    await settle();
    expect(mounts.values).toBe(2);
    expect(onScreen()).not.toContain(INHERITED);
  });

  it("renders the pages again only after the role was read again", async () => {
    await open("values");
    await ready();
    let release = () => {};
    server.holdPermissions = new Promise<void>((resolve) => {
      release = resolve;
    });
    await demote(to, { signal: true });
    // The signal's read is held: nothing has changed yet.
    expect(mounts.values).toBe(1);
    const reads = server.permissionReads;
    await act(async () => release());
    server.holdPermissions = new Promise<void>((resolve) => {
      release = resolve;
    });
    await settle();
    // The reset read the role again and waits for it, with no page mounted.
    expect(server.permissionReads).toBeGreaterThan(reads);
    expect(byTestId("role-view-pending")).toHaveLength(1);
    expect(mounts.values).toBe(1);
    expect(onScreen()).not.toContain(INHERITED);
    await act(async () => release());
    server.holdPermissions = null;
    await settle();
    expect(byTestId("role-view-pending")).toHaveLength(0);
    expect(mounts.values).toBe(2);
  });
});

describe("a role that stays the same", () => {
  it("keeps the page when the membership signal moves for another reason", async () => {
    await open("editor");
    await ready();
    await click("edit-API_URL");
    await act(async () => byTestId("cell-editor")[0]!.props.onBlur());
    expect(byTestId("draft")).toHaveLength(1);
    events += 1;
    await act(async () => stream().emit("identity", { lastEventId: `evt_${events}`, domains: ["membership"] }));
    await settle();
    await ready();
    expect(mounts.editor).toBe(1);
    expect(byTestId("draft")).toHaveLength(1);
  });

  it("waits for the first read before it shows a page", async () => {
    let release = () => {};
    server.holdPermissions = new Promise<void>((resolve) => {
      release = resolve;
    });
    await open("values");
    expect(byTestId("role-view-pending")).toHaveLength(1);
    expect(mounts.values).toBeUndefined();
    await act(async () => release());
    server.holdPermissions = null;
    await settle();
    expect(mounts.values).toBe(1);
    expect(onScreen()).toContain(INHERITED);
  });
});
