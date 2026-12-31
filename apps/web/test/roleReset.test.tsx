// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useRef, useState } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { createMemoryRouter, RouterProvider, useParams } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Approval, ContractRevision, Environment, OrganizationPermissions } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import type { EventSourceLike, SignalStreamDeps } from "../src/lib/sse";
import { flush } from "./harness";

/**
 * One reset when the caller's role in an Organization changes: whatever the
 * view loaded or holds under the old role is gone, what it started has no
 * effect, and the pages come back only after the role was read again. One
 * test per holder, each with its state loaded first, and one per way a
 * change is noticed or a read fails.
 *
 * The fake server follows the real bundles: an admin reads everything; a
 * member reads the Contract and development values and reveals development
 * secrets, sees production names only, and cannot publish a Contract or
 * read the audit log; a viewer reads organization, project, environment and
 * item metadata only, with no Contract, no values and no writes. Everything
 * it returns names the role it was read under ("...-as-admin"), so a test
 * can tell what came from before the change from what was read again after
 * it. Demotions are rows of DEMOTIONS.
 */

type Role = NonNullable<OrganizationPermissions["role"]>;
type OrgAction = OrganizationPermissions["actions"][number];
interface Access {
  actions: OrgAction[];
  contract: boolean;
  publish: boolean;
  development: boolean;
  staging: boolean;
  production: boolean;
  writeDev: boolean;
  writeNonDev: boolean;
  audit: boolean;
}
const ALL_ORG_ACTIONS: OrgAction[] = [
  "organization.read",
  "organization.manage",
  "project.read",
  "project.manage",
  "identity.read",
  "identity.manage",
  "policy.read",
  "policy.manage",
  "audit.read",
];
const ACCESS: Record<Role, Access> = {
  admin: {
    actions: ALL_ORG_ACTIONS,
    contract: true,
    publish: true,
    development: true,
    staging: true,
    production: true,
    writeDev: true,
    writeNonDev: true,
    audit: true,
  },
  member: {
    actions: ["organization.read", "project.read"],
    contract: true,
    publish: false,
    development: true,
    staging: true,
    production: false,
    writeDev: true,
    writeNonDev: false,
    audit: false,
  },
  viewer: {
    actions: ["organization.read", "project.read"],
    contract: false,
    publish: false,
    development: false,
    staging: false,
    production: false,
    writeDev: false,
    writeNonDev: false,
    audit: false,
  },
};
const DEMOTIONS: { from: Role; to: Role }[] = [
  { from: "admin", to: "member" },
  { from: "admin", to: "viewer" },
  { from: "member", to: "viewer" },
];

const UNSAVED = "unsaved-description";
const PASTED = "pasted-plain";

const downloads = vi.hoisted(() => ({ files: [] as string[] }));
/** The window's timers, fired by the tests: retries, degraded polls. */
const clock = vi.hoisted(() => ({ timers: [] as { id: number; fn: () => void; ms: number; due: number }[], next: 1, now: 0 }));
/** The window's listeners, so a test can press a key or send an event through them. */
const keyboard = vi.hoisted(() => ({ listeners: [] as { type: string; fn: (e: unknown) => void; capture: boolean }[] }));
await vi.hoisted(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const nothing = { addEventListener: () => {}, removeEventListener: () => {} };
  vi.stubGlobal("window", {
    addEventListener: (type: string, fn: (e: unknown) => void, capture?: boolean) => {
      keyboard.listeners.push({ type, fn, capture: capture === true });
    },
    removeEventListener: (type: string, fn: (e: unknown) => void, capture?: boolean) => {
      keyboard.listeners = keyboard.listeners.filter((l) => l.type !== type || l.fn !== fn || l.capture !== (capture === true));
    },
    scrollTo: () => {},
    dispatchEvent: (e: { type: string }) => {
      for (const l of keyboard.listeners.filter((x) => x.type === e.type)) l.fn(e);
      return true;
    },
    setTimeout: (fn: () => void, ms = 0) => {
      const id = clock.next++;
      clock.timers.push({ id, fn, ms, due: clock.now + ms });
      return id;
    },
    clearTimeout: (id: number) => void (clock.timers = clock.timers.filter((t) => t.id !== id)),
    setInterval: () => 0,
    clearInterval: () => {},
  });
  vi.stubGlobal("document", {
    ...nothing,
    title: "Varlatch",
    visibilityState: "visible",
    activeElement: null,
    documentElement: { dataset: {}, classList: { contains: () => false, toggle: () => {} } },
    createElement: () => ({
      click(this: { download: string }) {
        downloads.files.push(this.download);
      },
      remove: () => {},
    }),
    body: { append: () => {} },
  });
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => {}, removeItem: () => {} });
  vi.stubGlobal("matchMedia", () => ({ matches: false, ...nothing }));
  // realtime.ts reads the transport when it loads: the Go server's events.
  const { chooseBackend } = await import("../src/lib/backend");
  chooseBackend({ session: "varlatchd", realtime: "sse" });
});

/** The fake server: each Organization's role for the caller, and reads the test holds. */
const server = vi.hoisted(() => ({
  roles: {} as Record<string, string | null>,
  permissionReads: 0,
  failPermissions: null as null | { status: number },
  holds: {} as Record<string, Promise<void>>,
  stepUp: null as null | ((approval: unknown, scope?: unknown) => Promise<boolean>),
  metaFails: false,
  pushes: 0,
  changeSets: [] as string[],
  envsRequested: [] as string[],
  envFails: false,
  frozen: false,
  /** Role reads answer this many (virtual) milliseconds late, when set. */
  permissionsDelayMs: 0,
  /** The abort signals the role reads were sent with. */
  permissionSignals: [] as (AbortSignal | undefined)[],
  revoked: [] as string[],
  revokeFails: false,
}));
const ORGS = [
  { id: "org_a", slug: "acme", name: "Acme" },
  { id: "org_b", slug: "beta", name: "Beta" },
];
const refused = (status = 403) =>
  new VarlatchApiError(status, { code: "PERMISSION_DENIED", message: "Not allowed with your access", requestId: "req_test" });
const roleIn = (org: string): Role => {
  const role = server.roles[org];
  if (!role) throw refused(404);
  return role as Role;
};
const can = (org: string, what: keyof Access) => ACCESS[roleIn(org)][what];
/** Rejects with the signal's reason once it aborts, as fetch does. */
function abortable<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return work;
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    work.then(resolve, reject);
  });
}

/** Held by a test until it lets the answer through. */
async function gate(name: string) {
  const held = server.holds[name];
  if (held) await held;
}
function hold(name: string): () => void {
  let release = () => {};
  server.holds[name] = new Promise<void>((resolve) => {
    release = () => {
      delete server.holds[name];
      resolve();
    };
  });
  return () => release();
}

const env = (name: "development" | "staging" | "production"): Environment =>
  ({ id: `env_${name}`, projectId: "prj_api", name, kind: "shared", tier: name, createdAt: "2026-10-01T00:00:00Z" }) as Environment;
const revision = (role: Role, id = "rev_1") =>
  ({
    id,
    projectId: "prj_api",
    contentHash: `hash-${id}`,
    semanticsVersion: 1,
    active: true,
    createdAt: "2026-10-01T00:00:00Z",
    contract: {
      schemaVersion: 1,
      items: [
        { name: "API_URL", type: "string", required: { kind: "always" }, sensitive: false, defaultValue: `default-as-${role}`, description: `read-as-${role}` },
        { name: "TOKEN", type: "string", required: { kind: "always" }, sensitive: true, description: "" },
      ],
    },
  }) as unknown as ContractRevision;

const accessChanged = vi.fn();
const cancelApproval = vi.fn(async () => undefined);
const named: Record<string, (...args: never[]) => unknown> = {
  meta: async () => {
    if (server.metaFails) throw refused(503);
    return { capabilities: ["organizations.permissions", ...(server.frozen ? ["organizations.incident-freeze"] : [])] };
  },
  incidentFreeze: async () => ({
    freeze: server.frozen
      ? { id: "ofz_1", frozenAt: "2026-12-01T10:00:00.000Z", frozenBy: { id: "idn_ada", name: "Ada" }, reason: "A token leaked", liftedAt: null, liftedBy: null, liftMethod: null }
      : null,
    resumingTargets: null,
  }),
  listOrganizations: async () => ({ items: ORGS.filter((o) => server.roles[o.slug]) }),
  getOrganization: async (org: string) => {
    roleIn(org);
    return ORGS.find((o) => o.slug === org);
  },
  getMyProfile: async () => ({ name: "Ada" }),
  getInstallationBackups: async () => {
    throw refused();
  },
  myOrganizationPermissions: async (org: string, opts: { signal?: AbortSignal } = {}): Promise<OrganizationPermissions> => {
    server.permissionReads += 1;
    server.permissionSignals.push(opts.signal);
    const n = server.permissionReads;
    // The answer is decided when the request arrives, whenever it lands.
    const failure = server.failPermissions;
    const role = failure ? null : roleIn(org);
    // An aborted request rejects at once, as fetch does.
    await abortable(
      (async () => {
        if (server.permissionsDelayMs) await new Promise((r) => window.setTimeout(r, server.permissionsDelayMs));
        await gate("permissions");
        await gate(`permissions:${n}`);
      })(),
      opts.signal,
    );
    if (failure) throw refused(failure.status);
    return { organizationId: ORGS.find((o) => o.slug === org)!.id, role, actions: ACCESS[role!].actions } as OrganizationPermissions;
  },
  getActiveContract: async (org: string) => {
    if (!can(org, "contract")) throw refused();
    return revision(roleIn(org));
  },
  pushContractRevision: async (org: string) => {
    server.pushes += 1;
    const role = roleIn(org);
    await gate("push");
    if (!ACCESS[role].publish) throw refused();
    return revision(role, "rev_2");
  },
  activateContractRevision: async (org: string) => {
    if (!can(org, "publish")) throw refused();
  },
  effectiveConfiguration: async (org: string, _project: string, envName: string) => {
    const role = roleIn(org);
    const tier = envName as "development" | "staging" | "production";
    await gate("values");
    const readable = ACCESS[role][tier];
    const items = [
      { name: "API_URL", sensitive: false, source: tier === "development" ? "parent" : "self", versionId: "v_url", value: readable ? `${tier}-as-${role}` : null },
      { name: "TOKEN", sensitive: true, source: "self", versionId: "v_token", value: null },
    ];
    return { environmentId: `env_${tier}`, items, callerView: { withheld: readable ? [] : [{ name: "API_URL" }] } };
  },
  discloseSecrets: async (org: string, _project: string, envName: string) => {
    const role = roleIn(org);
    if (!ACCESS[role][envName as "development" | "staging" | "production"]) throw refused();
    await gate("disclose");
    return { items: [{ name: "TOKEN", value: `secret-as-${role}` }], withheld: [] };
  },
  exportAuditEventsNdjson: async (org: string) => {
    if (!can(org, "audit")) throw refused();
    const role = roleIn(org);
    await gate("audit");
    return `{"event":"event-as-${role}"}\n`;
  },
  cancelApproval,
  createProject: async (org: string, body: { slug: string; name: string }) => {
    const role = roleIn(org);
    if (!ACCESS[role].actions.includes("project.manage")) throw refused();
    await gate("project");
    return { id: "prj_new", slug: body.slug, name: body.name, createdAt: "2026-12-01T00:00:00Z" };
  },
  createEnvironment: async (org: string, _project: string, body: { name: string; tier?: string; parentEnvironmentId?: string }) => {
    const role = roleIn(org);
    const tier = body.tier ?? body.name;
    // Every request is recorded, refused or not: the tests check what the
    // dashboard sends, not only what the server lets through.
    server.envsRequested.push(body.name);
    // A root environment is the project's structure, as on the real server:
    // project.manage (an admin). A child follows its tier's write access.
    if (!body.parentEnvironmentId) {
      if (!ACCESS[role].actions.includes("project.manage")) throw refused();
    } else if (tier === "development" ? !ACCESS[role].writeDev : !ACCESS[role].writeNonDev) throw refused();
    await gate("env");
    await gate(`env:${body.name}`);
    if (server.envFails) throw refused(500);
    return { id: `env_${body.name}`, name: body.name };
  },
  signOutOtherSessions: async () => undefined,
  // A change through the session's own client (an installation upgrade, say)
  // that needs a step-up approval: the session says it is its own.
  stepUpChange: async () => {
    await gate("step-up");
    return server.stepUp!(APPROVAL, SESSION_SCOPE);
  },
  revokeMyCredential: async (id: string) => {
    await gate(`revoke:${id}`);
    if (server.revokeFails) throw refused(500);
    server.revoked.push(id);
  },
  applyChangeSet: async (org: string, _project: string, envName: string) => {
    const role = roleIn(org);
    if (envName === "development" ? !ACCESS[role].writeDev : !ACCESS[role].writeNonDev) throw refused();
    server.changeSets.push(envName);
    await gate("save");
    return { items: [] };
  },
  reviewMember: async (org: string) => {
    roleIn(org);
    return { syncTargets: [], connections: [], webhooks: [], oidcBindings: [], credentials: [], personalEnvironments: [] };
  },
  changeMemberRole: async (org: string, identityId: string, nextRole: Role) => {
    const prev = roleIn(org);
    if (prev !== "admin") throw refused();
    server.roles[org] = nextRole;
    return { identityId, role: nextRole, previousRole: prev };
  },
};
// Any other read (lists on the pages around): empty.
const api = new Proxy(named, { get: (target, name: string) => target[name] ?? (async () => ({ items: [], nextCursor: null })) });

const setStepUpHandler = (fn: ((approval: unknown, scope?: unknown) => Promise<boolean>) | null) => void (server.stepUp = fn);
/**
 * The pages' client, as the session makes it for a view: a change that
 * needs a step-up approval asks for it as part of the view its request
 * started in (once the server answered, which a test may hold).
 */
const viewApi = (scope: { alive: boolean }) =>
  new Proxy(named, {
    get: (target, name: string) => {
      if (name === "stepUpChange")
        return async () => {
          await gate("step-up");
          return server.stepUp!(APPROVAL, scope);
        };
      const call = (target[name] ?? (async () => ({ items: [], nextCursor: null }))) as (...args: unknown[]) => Promise<unknown>;
      // As the real one: a request of an ended view is aborted, never sent.
      return async (...args: unknown[]) => {
        if (!scope.alive) throw new DOMException("The view ended", "AbortError");
        return call(...args);
      };
    },
  });
const session = { api, accessChanged, identityId: "idn_ada", signOut: () => {}, authEpoch: 0, accessEpoch: 0, setStepUpHandler, viewApi };
vi.mock("../src/lib/session", async () => {
  const React = await import("react");
  const { ViewApiContext } = await import("../src/lib/orgView");
  return {
    // As the real one: inside a view, its pages' client.
    useSession: () => {
      const pages = React.useContext(ViewApiContext);
      return pages ? { ...session, api: pages } : session;
    },
  };
});
// Portals render in place: the test renderer has no DOM.
vi.mock("react-dom", async (original) => ({ ...(await original<object>()), createPortal: (node: React.ReactNode) => node }));
vi.mock("../src/lib/hotkeys", () => ({ useHotkeys: () => {}, modKey: () => "Ctrl" }));
vi.mock("../src/lib/theme", () => ({ applyTheme: () => {}, initialTheme: () => "dark" }));
vi.mock("../src/shell/ShortcutsDialog", () => ({ ShortcutsDialog: () => null }));
vi.mock("../src/features/settings/OrganizationDeletion", () => ({ DeletionBanner: () => null }));
vi.mock("../src/features/installation/releaseNotice", () => ({
  NewerReleaseDot: () => null,
  RELEASE_TAB_PATH: "/",
  useInstallationRelease: () => ({ data: undefined }),
  useAdminRelease: () => ({ admin: false, release: undefined }),
  UpdateAvailableLink: () => null,
}));
vi.mock("../src/components/PageHeader", () => ({ PageHeader: ({ actions }: { actions?: React.ReactNode }) => <div>{actions}</div> }));
vi.mock("../src/features/audit/WebhooksSection", () => ({ WebhooksSection: () => null }));
vi.mock("../src/features/audit/useAuditNames", () => ({ useAuditNames: () => ({ names: {}, identities: [], identityById: new Map() }) }));

import { Shell } from "../src/shell/Shell";
import { REQUEST_TIME_LIMITS_MS, RETRY_START_MS, URGENT_DEADLINE_MS } from "../src/shell/roleView";
import { SESSION_SCOPE } from "../src/lib/orgView";
import { useSession } from "../src/lib/session";
import { Drawer } from "../src/components/Drawer";
import { SseProvider } from "../src/lib/sseProvider";
import { SseLiveUpdatesStatus } from "../src/components/LiveUpdatesStatus";
import { DialogProvider, useConfirm } from "../src/components/Dialog";
import { Checkbox } from "../src/components/ui";
import { ApprovalDialogProvider } from "../src/features/security-controls/approval";
import { AuditPage } from "../src/features/audit/AuditPage";
import { ChangeRoleDialog } from "../src/features/access/MemberDialogs";
import { ManagedContractEditor } from "../src/features/projects/ManagedContractEditor";
import type { ContractItem } from "../src/features/projects/contractDraft";
import { keys } from "../src/features/projects/hooks";
import { useContractItems, useEnvValues } from "../src/features/values/queries";
import { parseDotenv } from "../src/features/values/model";
import { useDisclosure } from "../src/features/values/useDisclosure";
import { useDrafts, useUnsavedGuard } from "../src/features/values/useDrafts";
import { ToastProvider, useSessionToast, useToast } from "../src/components/Toast";
import { openPaletteDialog } from "../src/components/PaletteDialogs";
import { CreateStandardEnvironments } from "../src/features/projects/Onboarding";
import { useReviewSave } from "../src/features/values/useReviewSave";
import { ValueEditor } from "../src/features/values/ValueEditor";
import { ExportDialog, ImportDialog } from "../src/features/values/TransferDialogs";
import { GRACE_MS, notifyLiveRefresh } from "../src/lib/liveUpdates";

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
  const { org, env: envName } = useParams();
  const contract = useContractItems(org!, "api");
  const values = useEnvValues(org!, "api", env(envName as "development"));
  return (
    <div>
      {contract.items.map((i) => (
        <p key={i.name} data-testid="contract-item">
          {i.name} {(i as { defaultValue?: string }).defaultValue ?? ""} {(i as { description?: string }).description ?? ""}
        </p>
      ))}
      {values.data?.items.map((i) => (
        <p key={i.name} data-testid="value">
          {i.name} {i.value ?? (values.data?.withheld.has(i.name) ? "(withheld)" : "")}
        </p>
      ))}
    </div>
  );
}

let editorCapture: { onImport?: (env: string) => void } = {};
function EditorPage() {
  useMountCount("editor");
  const { org } = useParams();
  const development = env("development");
  const values = useEnvValues(org!, "api", development);
  const drafts = useDrafts();
  const [editing, setEditing] = useState<string | null>(null);
  const [importRows, setImportRows] = useState<{ name: string; value: string }[] | null>(null);
  const pasted = useRef(new Map<string, string>());
  const server = values.data?.byName;
  const review = useReviewSave({
    org: org!,
    project: "api",
    environments: [development],
    drafts,
    serverOf: () => server,
    sensitiveOf: (_env, name) => server?.get(name)?.sensitive ?? false,
    targetsOf: () => [],
  });
  const onImport = (envName: string) => {
    for (const { name, value } of importRows ?? []) {
      drafts.setDraft(envName, name, { op: "set", value });
      pasted.current.set(name, value);
    }
    setImportRows(null);
  };
  editorCapture = { onImport };
  // Leaving with unsaved drafts asks first, as the real editor does.
  useUnsavedGuard(drafts.count > 0, "Drafts are not saved.");
  const toast = useToast();
  // Discard the drafts, with an undo that brings them back (as the real editor offers).
  const discard = () => {
    const kept = drafts.drafts;
    drafts.setDrafts(new Map());
    toast.undo("Drafts discarded", () => drafts.setDrafts(kept));
  };
  return (
    <div>
      <p data-testid="draft-count">{drafts.count}</p>
      <button data-testid="discard" onClick={discard} />
      {[...(drafts.drafts.get(development.name)?.entries() ?? [])].map(([name, d]) => (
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
            drafts.setDraft(development.name, editing, { op: "set", value });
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
        environments={[development]}
        initialEnv={development.name}
        isSensitive={() => false}
        existing={() => false}
        onClose={() => setImportRows(null)}
        onImport={onImport}
      />
    </div>
  );
}

/** The Contract tab: the managed editor and its own publish. */
function ContractPage() {
  useMountCount("contract");
  const { org } = useParams();
  const qc = useQueryClient();
  const contract = useContractItems(org!, "api");
  if (contract.revision) {
    return (
      <ManagedContractEditor
        org={org!}
        project="api"
        active={contract.revision}
        items={contract.items as unknown as ContractItem[]}
        version={1}
        newest={1}
        onPublished={() => qc.invalidateQueries({ queryKey: keys.contract(org!, "api") })}
      />
    );
  }
  if (contract.status === "denied") return <p data-testid="contract-denied">denied</p>;
  return <p data-testid="contract-loading">loading</p>;
}

function RevealPage() {
  useMountCount("reveal");
  const { org } = useParams();
  const disclosure = useDisclosure(org!, "api");
  return (
    <div>
      <button data-testid="reveal" onClick={() => void disclosure.reveal("development", ["TOKEN"]).catch(() => undefined)} />
      <p data-testid="revealed">{disclosure.shown("development", "TOKEN")?.value ?? "(masked)"}</p>
      {/* The item's side panel, a portal outside the page. */}
      <Drawer open={disclosure.isDisclosed("development", "TOKEN")} onClose={() => {}} title="TOKEN" data-testid="secret-drawer">
        <p>{disclosure.shown("development", "TOKEN")?.value}</p>
      </Drawer>
    </div>
  );
}

/** Drafts in two environments, saved one change set after the other (the save review). */
function SavePage() {
  useMountCount("save");
  const { org } = useParams();
  const envs = [env("development"), env("staging")];
  const drafts = useDrafts();
  const review = useReviewSave({
    org: org!,
    project: "api",
    environments: envs,
    drafts,
    serverOf: () => new Map(),
    sensitiveOf: () => false,
    targetsOf: () => [],
  });
  return (
    <div>
      <button
        data-testid="draft-both"
        onClick={() => {
          drafts.setDraft("development", "API_URL", { op: "set", value: "one" });
          drafts.setDraft("staging", "API_URL", { op: "set", value: "two" });
        }}
      />
      <button data-testid="open-review" onClick={review.openReview} />
      <button data-testid="save" onClick={() => void review.save()} />
    </div>
  );
}

/** "Sign out everywhere else" on the account's sessions page: the other credentials, one by one. */
function SessionsAccountPage() {
  const { api: client } = useSession();
  const toast = useToast();
  const signOutOthers = async () => {
    try {
      await client.signOutOtherSessions();
      for (const id of ["crd_1", "crd_2"]) await client.revokeMyCredential(id);
    } catch (err) {
      toast.error("Could not sign out everywhere else", { description: String(err) });
    }
  };
  return (
    <>
      <button data-testid="sign-out-others" onClick={() => void signOutOthers()} />
      <button data-testid="upgrade" onClick={() => void (client as unknown as { stepUpChange: () => Promise<boolean> }).stepUpChange()} />
    </>
  );
}

function OnboardingPage() {
  useMountCount("onboarding");
  const { org } = useParams();
  return <CreateStandardEnvironments org={org!} project="api" existing={[]} />;
}

/** Leaving an Organization: its acknowledgment outlives the view; the view's own toast does not. */
function AckPage() {
  useMountCount("ack");
  const toast = useToast();
  const sessionToast = useSessionToast();
  return (
    <>
      <button data-testid="ack-session" onClick={() => sessionToast.success("You left Acme")} />
      <button data-testid="ack-view" onClick={() => toast.success("Saved in Acme")} />
    </>
  );
}

/** Changing one's own role via the real dialog: its acknowledgment outlives the view reset. */
function SelfRoleChangePage() {
  useMountCount("selfRole");
  const { org } = useParams();
  const [open, setOpen] = useState(true);
  const toast = useToast();
  const names = { project: () => undefined, environment: () => undefined, team: () => undefined };
  return (
    <>
      <button data-testid="view-toast" onClick={() => toast.success("View-scoped notice")} />
      <ChangeRoleDialog
        org={org!}
        person={open ? { id: "idn_ada", name: "Ada", role: "admin" } : null}
        self
        grants={[]}
        grantsError={null}
        names={names}
        nameOf={String}
        roleName={() => null}
        onClose={() => setOpen(false)}
      />
    </>
  );
}

function ExportPage() {
  useMountCount("export");
  const { org } = useParams();
  return <ExportDialog org={org!} project="api" env={env("development")} canReveal onClose={() => {}} />;
}

const asked: { confirm: (boolean | string)[]; approval: (boolean | string)[] } = { confirm: [], approval: [] };
/** A removal that asks first, through the global confirmation dialog (as the audit storage card does). */
function ConfirmPage() {
  useMountCount("confirm");
  const { org } = useParams();
  const confirm = useConfirm();
  const contract = useContractItems(org!, "api");
  const bucket = contract.items[0]?.description ?? "";
  const ask = () => confirm({ title: `Remove the bucket ${bucket}?`, tone: "danger", confirmLabel: "Remove" }).then((ok) => asked.confirm.push(ok));
  return (
    <>
      <button data-testid="ask" onClick={() => void ask()} />
      {/* Asks once a read it started lands: possibly after its view ended. */}
      <button data-testid="ask-later" onClick={() => void gate("ask").then(ask)} />
    </>
  );
}

const APPROVAL = {
  id: "apr_1",
  operation: "audit_export.remove",
  organization: { id: "org_a", slug: "acme", name: "Acme" },
  summary: { title: "Remove the audit export bucket", changes: [] },
  state: "pending",
  closeReason: null,
  requestedBy: { credentialKind: "browser", client: null },
  url: null,
  interval: 2,
  createdAt: "2026-12-01T10:00:00Z",
  expiresAt: "2099-12-01T10:02:00Z",
  approvedAt: null,
} as unknown as Approval;
/** A change that needs a step-up approval: the view's client asks the approval provider. */
function ApprovalPage() {
  useMountCount("approval");
  const { api: pages } = useSession();
  return (
    <button
      data-testid="change"
      onClick={() => void (pages as unknown as { stepUpChange: () => Promise<boolean> }).stepUpChange().then((ok) => asked.approval.push(ok))}
    />
  );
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
let reconnects: (() => void)[] = [];
const deps: SignalStreamDeps = {
  open: () => {
    const s = new FakeSource();
    sources.push(s);
    return s;
  },
  setTimer: (fn) => {
    reconnects.push(fn);
    return fn;
  },
  clearTimer: (fn) => void (reconnects = reconnects.filter((t) => t !== fn)),
  random: () => 0.5,
};
const stream = () => sources.at(-1)!;

let root: ReactTestRenderer | undefined;
let qc: QueryClient;
let router: ReturnType<typeof createMemoryRouter>;
let events = 0;

async function settle() {
  await flush(4);
}

/**
 * Fires the window's pending timers from `minMs` up to a minute (a retry,
 * the grace period, a poll), not longer ones such as re-masking revealed
 * values after five minutes.
 */
/** Moves the window's clock on by `ms`, firing every timer due meanwhile, in order. */
async function advance(ms: number) {
  const until = clock.now + ms;
  for (;;) {
    const next = clock.timers.filter((t) => t.due <= until).sort((a, b) => a.due - b.due)[0];
    if (!next) break;
    clock.timers = clock.timers.filter((t) => t !== next);
    clock.now = next.due;
    await act(async () => next.fn());
    await settle();
  }
  clock.now = until;
}

async function fireTimers(minMs: number, maxMs = 60_000) {
  const fires = (t: { ms: number }) => t.ms >= minMs && t.ms <= maxMs;
  const due = clock.timers.filter(fires);
  clock.timers = clock.timers.filter((t) => !fires(t));
  await act(async () => {
    for (const t of due) t.fn();
  });
  await settle();
}

async function open(path: string) {
  qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  router = createMemoryRouter(
    [
      { path: "/", element: <p data-testid="home">home</p> },
      { path: "/device", element: <p data-testid="device">device</p> },
      // The account pages: the same shell, as a sibling route (app.tsx).
      {
        element: <Shell />,
        children: [
          { path: "/account", element: <p data-testid="account">account</p> },
          { path: "/account/sessions", element: <SessionsAccountPage /> },
        ],
      },
      {
        path: "/o/:org",
        element: <Shell />,
        children: [
          { path: "values/:env", element: <ValuesPage /> },
          { path: "editor", element: <EditorPage /> },
          { path: "contract", element: <ContractPage /> },
          { path: "reveal", element: <RevealPage /> },
          { path: "export", element: <ExportPage /> },
          { path: "save", element: <SavePage /> },
          { path: "onboarding", element: <OnboardingPage /> },
          { path: "ack", element: <AckPage /> },
          { path: "self-role", element: <SelfRoleChangePage /> },
          { path: "audit", element: <AuditPage /> },
          { path: "confirm", element: <ConfirmPage /> },
          { path: "approval", element: <ApprovalPage /> },
        ],
      },
    ],
    { initialEntries: [`/o/acme/${path}`] },
  );
  await act(async () => {
    root = create(
      <QueryClientProvider client={qc}>
        <ToastProvider>
        <DialogProvider>
          <ApprovalDialogProvider>
            <SseProvider deps={deps}>
              <SseLiveUpdatesStatus />
              <RouterProvider router={router} />
            </SseProvider>
          </ApprovalDialogProvider>
        </DialogProvider>
        </ToastProvider>
      </QueryClientProvider>,
    );
  });
  await settle();
}

async function go(path: string) {
  await act(async () => void router.navigate(path));
  await settle();
}

/** The stream opens (a ready event). */
async function ready() {
  await act(async () => stream().emit("ready", { identityId: "idn_ada" }));
  await settle();
}

/** Role reads fail (the server is unreachable) until `back()`; the membership signal's read fails, which hides the view. */
async function failReads() {
  server.failPermissions = { status: 503 };
  await membershipSignal();
}
function back() {
  server.failPermissions = null;
}

async function membershipSignal() {
  events += 1;
  await act(async () => stream().emit("identity", { lastEventId: `evt_${events}`, domains: ["membership"] }));
  await settle();
}

/** The role in `org` changes on the server; `signal` delivers the caller's membership signal. */
async function demote(to: Role, { signal, org = "acme" }: { signal: boolean; org?: string }) {
  server.roles[org] = to;
  if (signal) await membershipSignal();
}

const hosts = () => root!.root.findAll((n) => typeof n.type === "string");
const byTestId = (id: string) => hosts().filter((n) => n.props["data-testid"] === id);
const textOf = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => textOf(c as ReactTestInstance | string)).join(" ");
/** Every text and field value rendered, hidden or not. */
function rendered(): string {
  return hosts()
    .map((n) => [textOf(n), typeof n.props.value === "string" ? n.props.value : ""].join(" "))
    .join(" ");
}
/** Everything the query and mutation caches hold; with `org`, its queries only. */
function cached(org?: string): string {
  const queries = qc.getQueryCache().getAll().filter((q) => !org || JSON.stringify(q.queryKey).includes(JSON.stringify(org)));
  return JSON.stringify([queries.map((q) => q.state.data), qc.getMutationCache().getAll().map((m) => m.state.data)]);
}
/** The pages' boundary: shown, or hidden and inert. */
const orgView = () => byTestId("org-view")[0];
const shown = () => orgView()?.props.style.display === "contents" && orgView()?.props.inert === false;
const click = (id: string) => act(async () => void byTestId(id)[0]!.props.onClick());
/** Presses a key through the window's listeners: capture first, then bubble, as a browser does. */
async function press(key: string, mods: { ctrlKey?: boolean; metaKey?: boolean } = {}) {
  let stopped = false;
  const event = { key, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, ...mods, preventDefault() {}, stopPropagation: () => void (stopped = true) };
  await act(async () => {
    for (const phase of [true, false]) {
      for (const l of keyboard.listeners.filter((x) => x.type === "keydown" && x.capture === phase)) {
        if (stopped) return;
        l.fn(event);
      }
    }
  });
  await settle();
}

beforeEach(() => {
  server.roles = { acme: "admin", beta: "admin" };
  server.permissionReads = 0;
  server.failPermissions = null;
  server.holds = {};
  server.metaFails = false;
  server.pushes = 0;
  server.changeSets = [];
  server.envsRequested = [];
  server.envFails = false;
  server.frozen = false;
  server.permissionsDelayMs = 0;
  server.permissionSignals = [];
  server.revoked = [];
  server.revokeFails = false;
  keyboard.listeners = [];
  sources = [];
  reconnects = [];
  clock.timers = [];
  clock.now = 0;
  for (const k of Object.keys(mounts)) delete mounts[k];
  downloads.files = [];
  vi.spyOn(URL, "createObjectURL").mockImplementation(() => "blob:file");
  vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
  accessChanged.mockReset();
  cancelApproval.mockClear();
  editorCapture = {};
  asked.confirm = [];
  asked.approval = [];
});
afterEach(async () => {
  for (const name of Object.keys(server.holds)) delete server.holds[name];
  if (root) await act(async () => root!.unmount());
  root = undefined;
  vi.restoreAllMocks();
});

describe.each(DEMOTIONS)("from $from to $to, with the page loaded", ({ from, to }) => {
  const before = `-as-${from}`;
  const after = `-as-${to}`;
  beforeEach(() => {
    server.roles.acme = from;
  });

  it("drops the Contract and development values read under the old role, and reads them again", async () => {
    await open("values/development");
    await ready();
    expect(rendered()).toContain(`development${before}`);
    expect(rendered()).toContain(`default${before}`);

    await demote(to, { signal: true });
    expect(mounts.values).toBe(2);
    expect(rendered()).not.toContain(before);
    expect(cached()).not.toContain(before);
    // What the new role reads is read again; what it loses is withheld or refused.
    if (ACCESS[to].development) {
      expect(rendered()).toContain(`development${after}`);
    } else {
      expect(rendered()).not.toContain(`development${after}`);
      const values = byTestId("value").map((n) => textOf(n));
      expect(values.some((v) => v.includes("API_URL") && v.includes("(withheld)"))).toBe(true);
    }
    if (ACCESS[to].contract) {
      expect(rendered()).toContain(`default${after}`);
    } else {
      expect(byTestId("contract-item")).toHaveLength(0);
    }
    expect(accessChanged).toHaveBeenCalled();
  });

  it("on the production route, drops values only the old role could read and keeps the names", async () => {
    await open("values/production");
    await ready();
    if (ACCESS[from].production) expect(rendered()).toContain(`production${before}`);
    expect(rendered()).toContain(`default${before}`);

    await demote(to, { signal: true });
    expect(mounts.values).toBe(2);
    expect(rendered()).not.toContain(before);
    expect(cached()).not.toContain(before);
    const values = byTestId("value").map((n) => textOf(n));
    expect(values.some((v) => v.includes("API_URL") && v.includes(ACCESS[to].production ? `production${after}` : "(withheld)"))).toBe(true);
    if (!ACCESS[to].contract) expect(byTestId("contract-item")).toHaveLength(0);
  });
});

describe("from admin to viewer, reset mechanics", () => {
  const from: Role = "admin";
  const to: Role = "viewer";
  const before = `-as-${from}`;
  const after = `-as-${to}`;
  beforeEach(() => {
    server.roles.acme = from;
  });

  it("drops the managed Contract editor's unsaved edit and loaded default, and a publish still pending", async () => {
    await open("contract");
    await ready();
    const description = () => hosts().filter((n) => n.props["data-testid"] === "row-description-API_URL" && n.type === "input");
    await click("edit-item-API_URL");
    await act(async () => description()[0]!.props.onChange({ target: { value: UNSAVED } }));
    expect(rendered()).toContain(UNSAVED);
    expect(rendered()).toContain(`default${before}`);
    // Publish, its answer held while the demotion happens.
    const land = hold("push");
    await click("contract-publish");
    await settle();
    expect(qc.getMutationCache().getAll().some((m) => m.state.status === "pending")).toBe(true);

    await demote(to, { signal: true });
    expect(mounts.contract).toBe(2);
    expect(rendered()).not.toContain(UNSAVED);
    expect(rendered()).not.toContain(before);
    expect(qc.getMutationCache().getAll()).toHaveLength(0);
    // The old publish lands: nothing of it reaches the new view.
    await act(async () => land());
    await settle();
    expect(rendered()).not.toContain(UNSAVED);
    expect(rendered()).not.toContain(before);
    expect(cached()).not.toContain(before);
    expect(cached()).not.toContain("rev_2");
    if (ACCESS[to].contract) {
      expect(rendered()).toContain(`default${after}`);
    } else {
      expect(byTestId("contract-denied")).toHaveLength(1);
      expect(rendered()).not.toContain(`default${after}`);
      expect(byTestId("toast-error")).toHaveLength(0);
    }
  });

  it("drops a draft holding an inherited plaintext value, and the open value editor", async () => {
    await open("editor");
    await ready();
    // The inherited value, overridden as it is: a draft of the plaintext.
    await click("edit-API_URL");
    const editor = () => byTestId("cell-editor");
    expect(editor()[0]!.props.value).toBe(`development${before}`);
    await act(async () => editor()[0]!.props.onBlur());
    expect(textOf(byTestId("draft")[0]!)).toContain(`development${before}`);
    // And the editor open on it again.
    await click("edit-API_URL");
    expect(editor()).toHaveLength(1);

    await demote(to, { signal: true });
    expect(mounts.editor).toBe(2);
    expect(editor()).toHaveLength(0);
    expect(byTestId("draft")).toHaveLength(0);
    expect(textOf(byTestId("draft-count")[0]!)).toBe("0");
    expect(rendered()).not.toContain(before);
  });

  it("drops the save review's snapshot of the server's values", async () => {
    await open("editor");
    await ready();
    await click("edit-API_URL");
    await act(async () => byTestId("cell-editor")[0]!.props.onChange({ target: { value: "edited" } }));
    await act(async () => byTestId("cell-editor")[0]!.props.onBlur());
    await click("open-review");
    expect(byTestId("review-row")).toHaveLength(1);
    expect(textOf(byTestId("review-row")[0]!)).toContain(`development${before}`);

    await demote(to, { signal: true });
    expect(mounts.editor).toBe(2);
    expect(byTestId("review-row")).toHaveLength(0);
    expect(rendered()).not.toContain(before);
  });

  it("drops a revealed secret", async () => {
    await open("reveal");
    await ready();
    await click("reveal");
    await settle();
    expect(textOf(byTestId("revealed")[0]!)).toBe(`secret${before}`);

    await demote(to, { signal: true });
    expect(mounts.reveal).toBe(2);
    expect(textOf(byTestId("revealed")[0]!)).toBe("(masked)");
    expect(rendered()).not.toContain(before);
    expect(cached()).not.toContain(before);
  });

  it("writes no .env file when the disclosure for an export lands after the reset", async () => {
    await open("export");
    await ready();
    const include = root!.root.find((n) => n.type === Checkbox && n.props["data-testid"] === "export-include-secrets");
    await act(async () => include.props.onChange(true));
    const land = hold("disclose");
    // Download, with the disclosure still in flight.
    await act(async () => void byTestId("export-download")[0]!.props.onClick());

    await demote(to, { signal: true });
    expect(mounts.export).toBe(2);
    await act(async () => land());
    await settle();
    expect(downloads.files).toEqual([]);
    expect(rendered()).not.toContain(before);
  });

  it("writes no .env file whose disclosure lands in the same moment the change is noticed", async () => {
    await open("export");
    await ready();
    const include = root!.root.find((n) => n.type === Checkbox && n.props["data-testid"] === "export-include-secrets");
    await act(async () => include.props.onChange(true));
    const landDisclosure = hold("disclose");
    await act(async () => void byTestId("export-download")[0]!.props.onClick());
    server.roles.acme = to;
    const landRole = hold("permissions");
    await membershipSignal();
    // The new role and the secrets land together, before any re-render:
    // the dialog is still mounted when the file would be written.
    await act(async () => {
      landRole();
      for (let i = 0; i < 3; i++) await Promise.resolve();
      landDisclosure();
    });
    await settle();
    expect(downloads.files).toEqual([]);
    expect(mounts.export).toBe(2);
  });

  it("writes no audit export that lands in the same moment the change is noticed", async () => {
    await open("audit");
    await ready();
    if (!ACCESS[from].audit) {
      // Without audit.read, Export NDJSON is hidden both before and after the change.
      expect(byTestId("audit-export")).toHaveLength(0);
      await demote(to, { signal: true });
      expect(byTestId("audit-export")).toHaveLength(0);
      expect(downloads.files).toEqual([]);
      return;
    }
    const landExport = hold("audit");
    await click("audit-export");
    server.roles.acme = to;
    const landRole = hold("permissions");
    await membershipSignal();
    await act(async () => {
      landRole();
      for (let i = 0; i < 3; i++) await Promise.resolve();
      landExport();
    });
    await settle();
    expect(downloads.files).toEqual([]);
    if (!ACCESS[to].audit) expect(byTestId("audit-export")).toHaveLength(0);

    // Unchanged otherwise: an export the view lives through is written.
    server.roles.acme = from;
    await membershipSignal();
    await click("audit-export");
    await settle();
    expect(downloads.files).toEqual(["varlatch-audit-acme.ndjson"]);
  });

  it("drops an open import preview and the paste buffer, which cannot recreate drafts", async () => {
    await open("editor");
    await ready();
    await click("paste");
    expect(byTestId("import-dialog")).toHaveLength(1);
    expect(rendered()).toContain(PASTED);
    // One import already taken: the buffer of pasted values.
    const oldImport = editorCapture.onImport!;
    await click("confirm-import");
    expect(textOf(byTestId("pasted-buffer")[0]!)).toContain(PASTED);
    await click("paste");
    const openPreview = editorCapture.onImport!;

    await demote(to, { signal: true });
    expect(mounts.editor).toBe(2);
    expect(byTestId("import-dialog")).toHaveLength(0);
    expect(rendered()).not.toContain(PASTED);
    // The old preview's handlers reach nothing in the new view.
    await act(async () => {
      oldImport("development");
      openPreview("development");
    });
    expect(textOf(byTestId("draft-count")[0]!)).toBe("0");
    expect(rendered()).not.toContain(PASTED);
  });

  it("dismisses a confirmation the old view asked for, as cancelled", async () => {
    await open("confirm");
    await ready();
    await click("ask");
    expect(byTestId("confirm-dialog")).toHaveLength(1);
    expect(rendered()).toContain(`read${before}`);

    await demote(to, { signal: true });
    expect(byTestId("confirm-dialog")).toHaveLength(0);
    expect(asked.confirm).toEqual([false]);
    expect(rendered()).not.toContain(before);
  });

  it("withdraws an approval the old view asked for, as cancelled", async () => {
    await open("approval");
    await ready();
    await click("change");
    expect(byTestId("approval-dialog")).toHaveLength(1);

    await demote(to, { signal: true });
    expect(byTestId("approval-dialog")).toHaveLength(0);
    expect(asked.approval).toEqual([false]);
    expect(cancelApproval).toHaveBeenCalledWith("apr_1");
  });

  it("sends no further change set of a save once the view ended", async () => {
    await open("save");
    await ready();
    await click("draft-both");
    await click("open-review");
    const land = hold("save");
    await click("save");
    expect(server.changeSets).toEqual(["development"]);
    await demote(to, { signal: true });
    expect(mounts.save).toBe(2);
    await act(async () => land());
    await settle();
    expect(server.changeSets).toEqual(["development"]);
  });

  it("discards a read that started under the old role and lands after the reset", async () => {
    await open("values/development");
    await ready();
    const land = hold("values");
    await act(async () => void qc.refetchQueries({ queryKey: ["effective-values"] }).catch(() => undefined));
    expect(qc.isFetching({ queryKey: ["effective-values"] })).toBe(1);
    server.roles.acme = to;
    await membershipSignal();
    // The reset waits for nothing the old view started.
    expect(mounts.values).toBe(2);
    await act(async () => land());
    await settle();
    expect(rendered()).not.toContain(before);
    expect(cached()).not.toContain(before);
  });

  it("checks again before showing an Organization it was demoted in while the tab was elsewhere", async () => {
    await open("values/production");
    await ready();
    if (ACCESS[from].production) expect(rendered()).toContain(`production${before}`);
    expect(rendered()).toContain(`default${before}`);
    await go("/o/beta/values/production");
    // Demoted in acme while on beta: beta's role is unchanged.
    await demote(to, { signal: true });
    expect(mounts.values).toBe(2);

    const landRole = hold("permissions");
    // Its values, once read again, are held: what is on screen meanwhile is what was cached.
    const landValues = hold("values");
    await go("/o/acme/values/production");
    // Nothing of acme is shown until its role is read again.
    expect(byTestId("role-view-pending")).toHaveLength(1);
    expect(rendered()).not.toContain(before);
    await act(async () => landRole());
    await settle();
    expect(mounts.values).toBe(3);
    expect(rendered()).not.toContain(before);
    await act(async () => landValues());
    await settle();
    expect(rendered()).not.toContain(before);
    if (!ACCESS[to].contract) expect(byTestId("contract-item")).toHaveLength(0);
    // Beta's own data was read as admin; nothing of acme's is left from before.
    expect(cached("acme")).not.toContain(before);
    expect(mounts.values).toBe(3);
  });

  it("catches a demotion missed while the stream was down, when it opens again", async () => {
    await open("values/development");
    await ready();
    expect(rendered()).toContain(before);
    await act(async () => stream().fail());
    // Signalled while nothing listened.
    await demote(to, { signal: false });
    expect(mounts.values).toBe(1);
    expect(rendered()).toContain(before);

    await act(async () => reconnects.shift()!());
    await ready();
    expect(mounts.values).toBe(2);
    expect(rendered()).not.toContain(before);
    expect(cached()).not.toContain(before);
  });

  it("catches a demotion between the page's first load and the stream's first ready", async () => {
    await open("values/development");
    expect(rendered()).toContain(before);
    await demote(to, { signal: false });
    expect(mounts.values).toBe(1);

    await ready();
    expect(mounts.values).toBe(2);
    expect(rendered()).not.toContain(before);
    expect(cached()).not.toContain(before);
  });

  it("takes the role from a ready read, not from one sent before the change", async () => {
    // The first read, sent before the change, is held.
    const landOld = hold("permissions:1");
    await open("values/development");
    expect(mounts.values).toBeUndefined();
    server.roles.acme = to;
    // The first ready reads again; that answer lands first.
    await ready();
    expect(mounts.values).toBe(1);
    const expectNewRoleLoaded = () => {
      expect(rendered()).not.toContain(before);
      expect(qc.getQueryData<OrganizationPermissions>(["org-permissions", "acme"])?.role).toBe(to);
      if (ACCESS[to].development) {
        expect(rendered()).toContain(after);
      } else {
        expect(byTestId("contract-item")).toHaveLength(0);
        const values = byTestId("value").map((n) => textOf(n));
        expect(values.some((v) => v.includes("API_URL") && v.includes("(withheld)"))).toBe(true);
      }
    };
    expectNewRoleLoaded();
    // The old answer lands last, and decides nothing.
    await act(async () => landOld());
    await settle();
    expect(mounts.values).toBe(1);
    expectNewRoleLoaded();
    // The view was built for the new role: another read keeps it.
    await ready();
    expect(mounts.values).toBe(1);
    expectNewRoleLoaded();
  });

  it("catches a demotion on a degraded-mode poll", async () => {
    await open("values/development");
    await ready();
    await act(async () => stream().fail());
    await demote(to, { signal: false });
    // The grace period ends, then the first poll.
    await fireTimers(GRACE_MS);
    expect(byTestId("live-updates-status")).toHaveLength(1);
    expect(mounts.values).toBe(1);
    await fireTimers(GRACE_MS);
    expect(mounts.values).toBe(2);
    expect(rendered()).not.toContain(before);
  });

  it("renders the pages again only after the role was read again", async () => {
    await open("values/development");
    await ready();
    const landSignalRead = hold("permissions");
    await demote(to, { signal: true });
    expect(mounts.values).toBe(1);
    const reads = server.permissionReads;
    const landResetRead = hold(`permissions:${reads + 1}`);
    landSignalRead();
    await settle();
    // The reset read the role again and waits for it, with no page mounted.
    expect(server.permissionReads).toBeGreaterThan(reads);
    expect(byTestId("role-view-pending")).toHaveLength(1);
    expect(byTestId("org-view")).toHaveLength(0);
    expect(rendered()).not.toContain(before);
    await act(async () => landResetRead());
    await settle();
    expect(byTestId("role-view-pending")).toHaveLength(0);
    expect(mounts.values).toBe(2);
  });

  it("hides the view while reads fail, and resets it when the next read finds the new role", async () => {
    await open("values/development");
    await ready();
    await failReads();
    expect(shown()).toBe(false);
    expect(byTestId("role-view-unresolved")).toHaveLength(1);
    server.failPermissions = null;
    server.roles.acme = to;
    await fireTimers(1);
    expect(mounts.values).toBe(2);
    expect(shown()).toBe(true);
    expect(rendered()).not.toContain(before);
  });
});

describe("outside an Organization's view", () => {
  it("lets the account pages finish signing out elsewhere after going to an Organization", async () => {
    await open("values/development");
    await ready();
    await go("/account/sessions");
    const land = hold("revoke:crd_1");
    await click("sign-out-others");
    await go("/o/acme/values/development");
    await act(async () => land());
    await settle();
    expect(server.revoked).toEqual(["crd_1", "crd_2"]);
  });

  it("keeps an account page's error after going to an Organization", async () => {
    await open("values/development");
    await ready();
    await go("/account/sessions");
    server.revokeFails = true;
    const land = hold("revoke:crd_1");
    await click("sign-out-others");
    await go("/o/acme/values/development");
    await act(async () => land());
    await settle();
    expect(byTestId("toast-error")).toHaveLength(1);
  });

  it("keeps an acknowledgment of leaving after the view ends; drops the view's own toast", async () => {
    await open("ack");
    await ready();
    await click("ack-session");
    await click("ack-view");
    expect(byTestId("toast-success")).toHaveLength(2);
    server.roles.acme = "member";
    await membershipSignal();
    expect(mounts.ack).toBe(2);
    const left = byTestId("toast-success").map((n) => textOf(n));
    expect(left).toHaveLength(1);
    expect(left[0]).toContain("You left Acme");
  });

  it.each([
    ["viewer", "You are now a viewer"],
    ["member", "You are now a member"],
  ] as const)("keeps the self role-change acknowledgment (%s) after the view resets; drops the view's own toast", async (target, expected) => {
    await open("self-role");
    await ready();
    await click("view-toast");
    await click(`role-option-${target}`);
    await settle();
    await click("confirm-role-change");
    await settle();
    expect(byTestId("toast-success")).toHaveLength(2);
    await membershipSignal();
    expect(mounts.selfRole).toBe(2);
    const left = byTestId("toast-success").map((n) => textOf(n));
    expect(left).toHaveLength(1);
    expect(left[0]).toContain(expected);
  });
});

describe("the command palette's creation actions", () => {
  const openPalette = async () => {
    await act(async () => void window.dispatchEvent(new Event("varlatch:open-palette")));
    await settle();
  };
  const entry = (id: string) => hosts().filter((n) => n.props["data-palette-entry"] === id);

  it("are offered only once the view can show their dialog, not while the role is first read", async () => {
    const land = hold("permissions");
    await open("values/development");
    await openPalette();
    expect(byTestId("command-palette")).toHaveLength(1);
    expect(entry("action:new-project")).toHaveLength(0);
    await act(async () => land());
    await settle();
    await openPalette();
    expect(entry("action:new-project")).toHaveLength(1);
    await act(async () => entry("action:new-project")[0]!.props.onClick({ metaKey: false, ctrlKey: false }));
    await settle();
    expect(byTestId("new-project-dialog")).toHaveLength(1);
  });

  it("are not offered on a frozen page, where the view shows no page", async () => {
    server.frozen = true;
    await open("values/development");
    await ready();
    expect(byTestId("incident-freeze-banner")).toHaveLength(1);
    await openPalette();
    expect(byTestId("command-palette")).toHaveLength(1);
    expect(entry("action:new-project")).toHaveLength(0);
  });
});

describe("an approval the session's own client asks for", () => {
  it("is not adopted by the Organization on screen, and outlives a reset of its view", async () => {
    await open("values/development");
    await ready();
    await go("/account/sessions");
    const land = hold("step-up");
    // An installation-level change, answered with a step-up only later.
    await click("upgrade");
    await go("/o/acme/values/development");
    await act(async () => land());
    await settle();
    expect(byTestId("approval-dialog")).toHaveLength(1);
    // The Organization's view ends: the session's approval stays.
    server.roles.acme = "member";
    await membershipSignal();
    expect(mounts.values).toBe(3);
    expect(byTestId("approval-dialog")).toHaveLength(1);
    expect(cancelApproval).not.toHaveBeenCalled();
  });
});

describe("Organization writes that take several requests", () => {
  /** The cache invalidations from now on, by key. */
  const invalidations = () => {
    const keys: unknown[] = [];
    const original = qc.invalidateQueries.bind(qc);
    qc.invalidateQueries = ((filters?: { queryKey?: unknown }, options?: unknown) => {
      keys.push(filters?.queryKey);
      return original(filters as never, options as never);
    }) as typeof qc.invalidateQueries;
    return keys;
  };
  const startProject = async () => {
    await act(async () => openPaletteDialog({ kind: "project" }));
    await settle();
    await act(async () => byTestId("new-project-name")[0]!.props.onChange({ target: { value: "Shop" } }));
    await click("create-project");
    await settle();
  };

  it("touches nothing once the view ended while the project was being created", async () => {
    await open("values/development");
    await ready();
    const land = hold("project");
    await startProject();
    server.roles.acme = "member";
    await membershipSignal();
    const touched = invalidations();
    await act(async () => land());
    await settle();
    expect(touched.filter((k) => Array.isArray(k) && k[1] === "acme")).toEqual([]);
    expect(server.envsRequested).toEqual([]);
    expect(router.state.location.pathname).toBe("/o/acme/values/development");
  });

  it("touches nothing once the view ended while an environment request failed", async () => {
    await open("values/development");
    await ready();
    const land = hold("env:development");
    await startProject();
    server.roles.acme = "member";
    await membershipSignal();
    const touched = invalidations();
    server.envFails = true;
    await act(async () => land());
    await settle();
    expect(touched.filter((k) => Array.isArray(k) && k[1] === "acme")).toEqual([]);
    expect(byTestId("new-project-error")).toHaveLength(0);
  });

  it("says nothing of an onboarding environment request that failed after the view ended", async () => {
    await open("onboarding");
    await ready();
    const land = hold("env:development");
    await click("onboarding-create-environments");
    server.roles.acme = "member";
    await membershipSignal();
    const touched = invalidations();
    server.envFails = true;
    await act(async () => land());
    await settle();
    expect(byTestId("toast-error")).toHaveLength(0);
    expect(touched.filter((k) => Array.isArray(k) && k[1] === "acme")).toEqual([]);
  });

  it("creates no further environment of a palette project, and does not navigate, once the view ended", async () => {
    await open("values/development");
    await ready();
    await act(async () => openPaletteDialog({ kind: "project" }));
    await settle();
    expect(byTestId("new-project-dialog")).toHaveLength(1);
    await act(async () => byTestId("new-project-name")[0]!.props.onChange({ target: { value: "Shop" } }));
    // The last environment's request is sent; the view ends before it answers.
    const land = hold("env:production");
    await click("create-project");
    await settle();
    expect(server.envsRequested).toEqual(["development", "staging", "production"]);
    server.roles.acme = "member";
    await membershipSignal();
    expect(mounts.values).toBe(2);
    await act(async () => land());
    await settle();
    // No completion: no navigation from the ended view, no toast.
    expect(router.state.location.pathname).toBe("/o/acme/values/development");
    expect(byTestId("toast-success")).toHaveLength(0);
    expect(byTestId("new-project-dialog")).toHaveLength(0);
  });

  it("creates no further palette environment once the view ended", async () => {
    await open("values/development");
    await ready();
    await act(async () => openPaletteDialog({ kind: "project" }));
    await settle();
    await act(async () => byTestId("new-project-name")[0]!.props.onChange({ target: { value: "Shop" } }));
    const land = hold("env:development");
    await click("create-project");
    await settle();
    server.roles.acme = "member";
    await membershipSignal();
    await act(async () => land());
    await settle();
    expect(server.envsRequested).toEqual(["development"]);
    expect(router.state.location.pathname).toBe("/o/acme/values/development");
  });

  it("creates no further onboarding environment once the view ended, and says nothing of it", async () => {
    await open("onboarding");
    await ready();
    const land = hold("env");
    await click("onboarding-create-environments");
    expect(server.envsRequested).toEqual(["development"]);
    server.roles.acme = "member";
    await membershipSignal();
    expect(mounts.onboarding).toBe(2);
    await act(async () => land());
    await settle();
    expect(server.envsRequested).toEqual(["development"]);
    expect(byTestId("toast-success")).toHaveLength(0);
  });
});

describe("promoted from member to admin", () => {
  it("withdraws a step-up approval that a request of the old view asks for after the reset", async () => {
    server.roles.acme = "member";
    await open("approval");
    await ready();
    const land = hold("step-up");
    // The request started in the member's view; the server asks for an approval only later.
    await click("change");
    server.roles.acme = "admin";
    await membershipSignal();
    expect(mounts.approval).toBe(2);
    await act(async () => land());
    await settle();
    expect(asked.approval).toEqual([false]);
    expect(cancelApproval).toHaveBeenCalledWith("apr_1");
    expect(byTestId("approval-dialog")).toHaveLength(0);
  });
});

describe("downloads check the view they were started in", () => {
  it("writes no .env file when the view ended while its secrets were read, the dialog still open", async () => {
    server.roles.acme = "admin";
    const { ViewScope, ViewScopeContext } = await import("../src/lib/orgView");
    const scope = new ViewScope();
    qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(
        <QueryClientProvider client={qc}>
          <ViewScopeContext.Provider value={scope}>
            <ExportDialog org="acme" project="api" env={env("development")} canReveal onClose={() => {}} />
          </ViewScopeContext.Provider>
        </QueryClientProvider>,
      );
    });
    await settle();
    const include = root!.root.find((n) => n.type === Checkbox && n.props["data-testid"] === "export-include-secrets");
    await act(async () => include.props.onChange(true));
    const land = hold("disclose");
    await act(async () => void byTestId("export-download")[0]!.props.onClick());
    // The view ends (a reset begins) and the secrets land, before any re-render.
    await act(async () => {
      scope.end();
      land();
    });
    await settle();
    // Still mounted (the view ended, its dialog no longer rendered): only the guard stands in the way.
    expect(root!.root.findAllByType(ExportDialog)).toHaveLength(1);
    expect(downloads.files).toEqual([]);
  });
});

describe("a role that stays the same", () => {
  it("keeps the page when the membership signal moves for another reason", async () => {
    await open("editor");
    await ready();
    await click("edit-API_URL");
    await act(async () => byTestId("cell-editor")[0]!.props.onBlur());
    expect(byTestId("draft")).toHaveLength(1);
    await membershipSignal();
    await ready();
    expect(mounts.editor).toBe(1);
    expect(byTestId("draft")).toHaveLength(1);
  });

  it("waits for the first read before it shows a page", async () => {
    const land = hold("permissions");
    await open("values/development");
    expect(byTestId("role-view-pending")).toHaveLength(1);
    expect(mounts.values).toBeUndefined();
    await act(async () => land());
    await settle();
    expect(mounts.values).toBe(1);
    expect(rendered()).toContain("development-as-admin");
  });

  it("hides the view while reads fail, tries again, and shows it as it was once the role is confirmed", async () => {
    await open("editor");
    await ready();
    await click("edit-API_URL");
    await act(async () => byTestId("cell-editor")[0]!.props.onBlur());
    await failReads();
    // Hidden and inert, still mounted: nothing to see or reach.
    expect(shown()).toBe(false);
    expect(byTestId("role-view-unresolved")).toHaveLength(1);
    // Tried again by itself, with a backoff.
    const reads = server.permissionReads;
    await fireTimers(1);
    expect(server.permissionReads).toBe(reads + 1);
    expect(shown()).toBe(false);
    back();
    await fireTimers(1);
    expect(shown()).toBe(true);
    expect(mounts.editor).toBe(1);
    expect(byTestId("draft")).toHaveLength(1);
  });

  it("hides the view when the read after a membership signal has not answered within the deadline", async () => {
    await open("values/development");
    await ready();
    const land = hold("permissions");
    await membershipSignal();
    expect(shown()).toBe(true);
    await advance(URGENT_DEADLINE_MS);
    expect(shown()).toBe(false);
    await act(async () => land());
    await settle();
    expect(shown()).toBe(true);
    expect(mounts.values).toBe(1);
  });

  it("gives up on a stalled routine read after its time limit, so the next poll reads again", async () => {
    await open("values/development");
    await ready();
    const stalled = server.permissionReads + 1;
    const land = hold(`permissions:${stalled}`);
    await act(async () => notifyLiveRefresh());
    await settle();
    // Joined while it is in flight.
    await act(async () => notifyLiveRefresh());
    await settle();
    expect(server.permissionReads).toBe(stalled);
    // Unanswered within the limit: it counts as failed (a shown view lives through one).
    await advance(REQUEST_TIME_LIMITS_MS[0]);
    expect(shown()).toBe(true);
    await act(async () => notifyLiveRefresh());
    await settle();
    expect(server.permissionReads).toBe(stalled + 1);
    expect(shown()).toBe(true);
    await act(async () => land());
  });

  it("lets a slow but healthy server through: each retry waits longer, and the view comes back", async () => {
    await open("values/development");
    await ready();
    // Every answer now takes eleven seconds.
    server.permissionsDelayMs = 11_000;
    const reads = server.permissionReads;
    await membershipSignal();
    await advance(URGENT_DEADLINE_MS);
    expect(shown()).toBe(false);
    // The first request is aborted at its limit; the retry waits longer, and is answered.
    await advance(30_000);
    expect(server.permissionSignals[reads]?.aborted).toBe(true);
    expect(shown()).toBe(true);
    expect(mounts.values).toBe(1);
  });

  it("aborts the request of a read that a newer one replaced", async () => {
    await open("values/development");
    await ready();
    const land = hold("permissions");
    const first = server.permissionReads;
    await membershipSignal();
    await ready();
    expect(server.permissionSignals[first]?.aborted).toBe(true);
    expect(server.permissionSignals[first + 1]?.aborted).toBe(false);
    await act(async () => land());
    await settle();
    expect(shown()).toBe(true);
  });

  it("counts the urgent deadline from the first unanswered read, however often it is replaced", async () => {
    await open("values/development");
    await ready();
    const land = hold("permissions");
    await membershipSignal();
    // Live updates reconnect every few seconds, each replacing the read.
    await advance(3_000);
    await ready();
    expect(shown()).toBe(true);
    await advance(3_000);
    expect(shown()).toBe(false);
    await act(async () => land());
    await settle();
    expect(shown()).toBe(true);
    expect(mounts.values).toBe(1);
  });

  it("keeps a shown view through one failed routine read of a degraded period, then hides it", async () => {
    await open("values/development");
    await ready();
    server.failPermissions = { status: 503 };
    await act(async () => notifyLiveRefresh());
    await settle();
    expect(shown()).toBe(true);
    // The retry is routine too: its failure hides the view.
    await fireTimers(1);
    expect(shown()).toBe(false);
    back();
    await fireTimers(1);
    expect(shown()).toBe(true);
    expect(mounts.values).toBe(1);
  });

  it("joins a routine read to the one in flight; a membership signal replaces it", async () => {
    await open("values/development");
    await ready();
    const land = hold("permissions");
    const reads = server.permissionReads;
    await act(async () => notifyLiveRefresh());
    await act(async () => notifyLiveRefresh());
    await settle();
    expect(server.permissionReads).toBe(reads + 1);
    await membershipSignal();
    expect(server.permissionReads).toBe(reads + 2);
    await act(async () => land());
    await settle();
    expect(shown()).toBe(true);
  });

  it("while hidden, renders none of the view's drawers and confirmations, and shows them again after", async () => {
    await open("reveal");
    await ready();
    await click("reveal");
    await settle();
    expect(byTestId("secret-drawer")).toHaveLength(1);
    await failReads();
    expect(byTestId("secret-drawer")).toHaveLength(0);
    back();
    await fireTimers(1);
    expect(byTestId("secret-drawer")).toHaveLength(1);
    expect(mounts.reveal).toBe(1);

    await go("/o/acme/confirm");
    await click("ask");
    expect(byTestId("confirm-dialog")).toHaveLength(1);
    await failReads();
    expect(byTestId("confirm-dialog")).toHaveLength(0);
    expect(asked.confirm).toEqual([]);
    back();
    await fireTimers(1);
    expect(byTestId("confirm-dialog")).toHaveLength(1);
  });

  it("while hidden, Ctrl+S publishes nothing from the Contract editor; shown again, it does", async () => {
    await open("contract");
    await ready();
    const description = () => hosts().filter((n) => n.props["data-testid"] === "row-description-API_URL" && n.type === "input");
    await click("edit-item-API_URL");
    await act(async () => description()[0]!.props.onChange({ target: { value: UNSAVED } }));
    await failReads();
    await press("s", { ctrlKey: true });
    await press("s", { metaKey: true });
    expect(server.pushes).toBe(0);
    back();
    await fireTimers(1);
    await press("s", { ctrlKey: true });
    expect(server.pushes).toBe(1);
  });

  it("asks before leaving a contract with unpublished edits", async () => {
    await open("contract");
    await ready();
    await click("edit-item-API_URL");
    await act(async () => byTestId("row-description-API_URL")[0]!.props.onChange({ target: { value: UNSAVED } }));
    await go("/o/acme/values/development");
    expect(byTestId("confirm-dialog")).toHaveLength(1);
    expect(mounts.values).toBeUndefined();
  });

  it("lets navigation leave a hidden editor with unsaved drafts, and keeps asking when it is shown", async () => {
    await open("editor");
    await ready();
    await click("edit-API_URL");
    await act(async () => byTestId("cell-editor")[0]!.props.onBlur());
    // Shown: leaving asks first.
    await go("/o/acme/values/development");
    expect(byTestId("confirm-dialog")).toHaveLength(1);
    expect(mounts.values).toBeUndefined();
    await act(async () => byTestId("confirm-cancel")[0]!.props.onClick());
    await settle();
    // Hidden: the question would be hidden with the page, so leaving passes.
    await failReads();
    await go("/o/acme/values/development");
    expect(byTestId("confirm-dialog")).toHaveLength(0);
    expect(mounts.values).toBe(1);
  });

  it("offers no undo of discarded drafts while the view is hidden, and drops it when the view ends", async () => {
    await open("editor");
    await ready();
    await click("edit-API_URL");
    await act(async () => byTestId("cell-editor")[0]!.props.onBlur());
    await click("discard");
    const undo = () => hosts().filter((n) => n.type === "button" && textOf(n) === "Undo");
    expect(undo()).toHaveLength(1);
    await failReads();
    expect(undo()).toHaveLength(0);
    back();
    // The retry only (the toast's own six seconds have not run out).
    await fireTimers(1, RETRY_START_MS);
    expect(undo()).toHaveLength(1);
    // The role changes: the toast goes with the view, and its undo with it.
    server.roles.acme = "member";
    await membershipSignal();
    expect(mounts.editor).toBe(2);
    expect(undo()).toHaveLength(0);
    expect(byTestId("toast-info")).toHaveLength(0);
  });

  it("reads the role again before showing an Organization left for a page outside the shell", async () => {
    await open("values/production");
    await ready();
    expect(rendered()).toContain("production-as-admin");
    // A page outside the shell (the device approval page): the shell is gone.
    await go("/device");
    expect(byTestId("device")).toHaveLength(1);
    // Demoted there; the signal reaches no shell.
    server.roles.acme = "member";
    await membershipSignal();
    const land = hold("permissions");
    await go("/o/acme/values/production");
    expect(byTestId("role-view-pending")).toHaveLength(1);
    expect(rendered()).not.toContain("-as-admin");
    await act(async () => land());
    await settle();
    expect(rendered()).not.toContain("-as-admin");
    expect(cached("acme")).not.toContain("-as-admin");
  });

  it("asks the role when the server's capabilities could not be read, and keeps the view when they can again", async () => {
    server.metaFails = true;
    await open("values/development");
    expect(mounts.values).toBe(1);
    const reads = server.permissionReads;
    expect(reads).toBeGreaterThan(0);
    server.metaFails = false;
    await act(async () => void qc.refetchQueries({ queryKey: ["meta"] }));
    await settle();
    expect(mounts.values).toBe(1);
    expect(shown()).toBe(true);
  });

  it("ends the view when the shell leaves the Organization: an export landing later is not written", async () => {
    await open("audit");
    await ready();
    const land = hold("audit");
    await click("audit-export");
    await go("/account");
    expect(byTestId("account")).toHaveLength(1);
    await act(async () => land());
    await settle();
    expect(downloads.files).toEqual([]);
  });

  it("answers cancel at once to a confirmation its view asks for after it ended", async () => {
    await open("confirm");
    await ready();
    const land = hold("ask");
    await click("ask-later");
    server.roles.acme = "member";
    await membershipSignal();
    expect(mounts.confirm).toBe(2);
    await act(async () => land());
    await settle();
    expect(asked.confirm).toEqual([false]);
    expect(byTestId("confirm-dialog")).toHaveLength(0);
  });

  it("leaves an Organization the caller lost, when the read says so before the stream opened", async () => {
    await open("values/development");
    expect(rendered()).toContain("development-as-admin");
    // Removed; the signal was sent before the stream opened.
    server.roles.acme = null;
    await ready();
    expect(byTestId("home")).toHaveLength(1);
    expect(rendered()).not.toContain("-as-admin");
    expect(cached()).not.toContain("-as-admin");
  });
});
