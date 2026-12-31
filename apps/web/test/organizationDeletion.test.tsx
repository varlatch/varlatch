// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { OrganizationDeletion } from "@varlatch/protocol";

/**
 * Deleting projects and organizations in the dashboard (ADR-0051 Decision
 * 11): the name typed to confirm, the request with its approval state, who
 * may approve or cancel, and the banner of a frozen organization.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, (...args: never[]) => unknown>,
  me: "idn_ada",
  confirm: vi.fn(),
  toasts: [] as string[],
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, identityId: fake.me }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({
  useToast: () => ({ success: (t: string) => fake.toasts.push(t), error: (t: string) => fake.toasts.push(t) }),
}));
vi.mock("../src/components/Dialog", () => ({ useConfirm: () => fake.confirm }));

import { AUDIT_EXPORT_DRAIN, AUDIT_EXPORT_UNKNOWN, DeletionBanner, OrganizationDeletionCard, deletionState } from "../src/features/settings/OrganizationDeletion";
import { useDeleteProject } from "../src/features/projects/deleteProject";

const OPEN: OrganizationDeletion = {
  id: "odl_1",
  requestedBy: "idn_ada",
  scheduledAt: "2026-10-30T12:00:00.000Z",
  runAfter: "2026-11-06T12:00:00.000Z",
  approvalRequired: true,
  approvedBy: null,
  approvedAt: null,
  cancelledAt: null,
  completedAt: null,
};
const PEOPLE = [
  { id: "idn_ada", name: "Ada", kind: "human", orgRole: "admin", removedAt: null },
  { id: "idn_bob", name: "Bob", kind: "human", orgRole: "admin", removedAt: null },
  { id: "idn_eve", name: "Eve", kind: "human", orgRole: "member", removedAt: null },
];

let root: ReactTestRenderer;
async function mount(element: React.ReactElement, options: { createNodeMock?: (el: React.ReactElement) => unknown } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter>{element}</MemoryRouter>
      </QueryClientProvider>,
      options,
    );
  });
  await settle();
}
async function settle() {
  for (let i = 0; i < 3; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
}
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");

let open: OrganizationDeletion | null;
beforeEach(() => {
  open = null;
  fake.me = "idn_ada";
  fake.toasts = [];
  fake.confirm.mockReset();
  fake.api = {
    meta: async () => ({ apiMajor: 1, capabilities: ["organizations.delete", "projects.delete"] }),
    listIdentities: async () => ({ items: PEOPLE, nextCursor: null }),
    organizationDeletion: async () => open,
    scheduleOrganizationDeletion: vi.fn(async () => OPEN),
    approveOrganizationDeletion: vi.fn(async () => ({ ...OPEN, approvedBy: "idn_bob" })),
    cancelOrganizationDeletion: vi.fn(async () => ({ ...OPEN, cancelledAt: "2026-10-31T00:00:00.000Z" })),
    deleteProject: vi.fn(async () => ({ projectId: "prj_1", slug: "api", environments: 2, values: 3, versionsErased: 5, capabilitiesRevoked: 0, targetsRevoked: 1, teamLinksRemoved: 0 })),
  };
});

describe("the request's state", () => {
  it("says when an overdue request waits for approval, and never runs without it", () => {
    const name = (id: string) => id;
    expect(deletionState(OPEN, name, Date.parse("2026-11-01T00:00:00.000Z")).approval).toBe("It waits for another admin's approval.");
    expect(deletionState(OPEN, name, Date.parse("2026-11-07T00:00:00.000Z")).approval).toBe("It waits for another admin's approval and never runs without it.");
    expect(deletionState({ ...OPEN, approvedBy: "idn_bob" }, (id) => (id === "idn_bob" ? "Bob" : id), 0).approval).toBe("Approved by Bob.");
    expect(deletionState({ ...OPEN, approvalRequired: false }, name, 0).approval).toBeNull();
  });
});

describe("the Settings danger zone", () => {
  it("schedules after the slug is typed, with the waiting period and the approval it will need", async () => {
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    act(() => all("org-deletion-days")[0]!.props.onChange({ target: { value: "3" } }));
    fake.confirm.mockResolvedValue(true);
    await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
    await settle();
    const asked = fake.confirm.mock.calls[0]![0] as { typeToConfirm: string; consequences: { text: string }[]; body: React.ReactNode };
    expect(asked.typeToConfirm).toBe("acme");
    const said = asked.consequences.map((c) => c.text).join("\n");
    expect(said).toContain("and another admin's approval");
    // Every limit of Decision 10, under "What this doesn't erase".
    const notReached = renderToStaticMarkup(asked.body).replace(/&#x27;/g, "'");
    for (const limit of ["free pages and write-ahead log", "snapshots of its volume", "in memory", "in flight", "restoring one brings it back", "sent to other platforms", "Tokens already issued", "--deleted-org org_1"]) {
      expect(notReached, limit).toContain(limit);
    }
    expect(notReached).not.toContain("PostgreSQL");
    expect(fake.api.scheduleOrganizationDeletion).toHaveBeenCalledWith("acme", { afterDays: 3 });
    expect(fake.toasts).toEqual(["Deletion scheduled"]);
  });

  it("names the audit export's drain only when the organization has a live export, read when asked (ADR-0056 Decision 10)", async () => {
    const said = async () => {
      fake.confirm.mockReset();
      fake.confirm.mockResolvedValue(false);
      await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
      // Nothing is read on the page's load.
      expect(getAuditExport).not.toHaveBeenCalled();
      await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
      await settle();
      return (fake.confirm.mock.calls[0]![0] as { consequences: { text: string }[] }).consequences.map((c) => c.text);
    };
    const getAuditExport = vi.fn(async (): Promise<unknown> => ({ enabled: true, export: null }));
    fake.api.getAuditExport = getAuditExport;
    // Without the capability: as before, and never asked.
    const before = await said();
    expect(before).not.toContain(AUDIT_EXPORT_DRAIN);
    fake.api.meta = async () => ({ apiMajor: 1, capabilities: ["organizations.delete", "projects.delete", "audit.storage-export"] });
    expect(await said()).toEqual(before);
    expect(getAuditExport).toHaveBeenCalledTimes(1);
    getAuditExport.mockReset();
    getAuditExport.mockResolvedValue({ enabled: true, export: { state: "removed" } });
    expect(await said()).toEqual(before);
    getAuditExport.mockReset();
    getAuditExport.mockResolvedValue({ enabled: true, export: { state: "active" } });
    expect(await said()).toEqual([...before, AUDIT_EXPORT_DRAIN]);
    // A read that fails never leaves the disclosure out.
    getAuditExport.mockReset();
    getAuditExport.mockRejectedValue(new Error("network down"));
    expect(await said()).toEqual([...before, AUDIT_EXPORT_UNKNOWN]);
    expect(AUDIT_EXPORT_DRAIN).toBe(
      "The audit export's key stays readable by this installation for up to 30 days after deletion, to deliver the final audit events. Nothing else does.",
    );
  });

  it("before the server's capabilities are known, says the export's state could not be read", async () => {
    let answerMeta!: (v: unknown) => void;
    fake.api.meta = () => new Promise((resolve) => (answerMeta = resolve));
    fake.confirm.mockResolvedValue(false);
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
    await settle();
    const said = (fake.confirm.mock.calls[0]![0] as { consequences: { text: string }[] }).consequences.map((c) => c.text);
    expect(said).toContain(AUDIT_EXPORT_UNKNOWN);
    answerMeta({ apiMajor: 1, capabilities: ["organizations.delete", "projects.delete"] });
    await settle();
  });

  it("opens one confirmation at a time: a second submit while the state is read does nothing", async () => {
    fake.api.meta = async () => ({ apiMajor: 1, capabilities: ["organizations.delete", "projects.delete", "audit.storage-export"] });
    let answer!: (v: unknown) => void;
    fake.api.getAuditExport = vi.fn(() => new Promise((resolve) => (answer = resolve)));
    fake.confirm.mockResolvedValue(false);
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    const submit = () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} });
    await act(async () => {
      void submit();
    });
    await settle();
    // Busy, but never disabled: a disabled button would lose keyboard focus.
    expect(all("delete-org")[0]!.props["aria-busy"]).toBe(true);
    expect(all("delete-org")[0]!.props.disabled).toBe(false);
    await act(async () => {
      void submit();
    });
    await settle();
    expect(fake.api.getAuditExport).toHaveBeenCalledTimes(1);
    await act(async () => answer({ enabled: true, export: { state: "active" } }));
    await settle();
    expect(fake.confirm).toHaveBeenCalledTimes(1);
    expect(all("delete-org")[0]!.props.disabled).toBe(false);
    expect(all("delete-org")[0]!.props["aria-busy"]).toBeUndefined();
  });

  it("keeps the button enabled while the confirmation is open, and gives it focus back after Cancel", async () => {
    fake.api.meta = async () => ({ apiMajor: 1, capabilities: ["organizations.delete", "projects.delete", "audit.storage-export"] });
    fake.api.getAuditExport = vi.fn(async () => ({ enabled: true, export: null }));
    const button = { focus: vi.fn() };
    const form = { querySelector: vi.fn((selector: string) => (selector === "button[type=submit]" ? button : null)) };
    let disabledWhenOpen: unknown = "not asked";
    fake.confirm.mockImplementation(async () => {
      // The dialog captures the focused element when it opens: this button,
      // which was never disabled, so it kept focus.
      disabledWhenOpen = all("delete-org")[0]!.props.disabled;
      return false;
    });
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />, { createNodeMock: (el) => (el.type === "form" ? form : null) });
    await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
    await settle();
    expect(disabledWhenOpen).toBe(false);
    expect(button.focus).toHaveBeenCalledTimes(1);
    expect(fake.api.scheduleOrganizationDeletion).not.toHaveBeenCalled();
    // Confirmed: scheduling takes over, and focus is left to what follows.
    button.focus.mockClear();
    fake.confirm.mockResolvedValue(true);
    await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
    await settle();
    expect(fake.api.scheduleOrganizationDeletion).toHaveBeenCalled();
    expect(button.focus).not.toHaveBeenCalled();
  });

  it("a member's deletion card never asks for the audit export", async () => {
    fake.me = "idn_eve";
    fake.api.meta = async () => ({ apiMajor: 1, capabilities: ["organizations.delete", "projects.delete", "audit.storage-export"] });
    const getAuditExport = vi.fn(async () => ({ enabled: true, export: { state: "active" } }));
    fake.api.getAuditExport = getAuditExport;
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    expect(root.root.findAllByType("form")).toHaveLength(0);
    expect(getAuditExport).not.toHaveBeenCalled();
  });

  it("refuses an out-of-range waiting period, and offers nothing to a member", async () => {
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    act(() => all("org-deletion-days")[0]!.props.onChange({ target: { value: "31" } }));
    expect(all("delete-org")[0]!.props.disabled).toBe(true);
    fake.me = "idn_eve";
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    expect(all("delete-org")).toEqual([]);
    expect(text(root.root.findByProps({ "data-testid": "settings-danger" }))).toContain("Only an admin of this organization can delete it.");
  });

  it("shows the open request; another admin approves by typing the slug, any admin cancels", async () => {
    open = OPEN;
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    const request = text(all("org-deletion-request")[0]!);
    expect(request).toContain("Scheduled by you");
    expect(request).toContain("It waits for another admin's approval");
    // The requester cannot approve their own request.
    expect(all("approve-org-deletion")).toEqual([]);
    fake.confirm.mockResolvedValue(true);
    await act(async () => all("cancel-org-deletion")[0]!.props.onClick());
    await settle();
    expect(fake.api.cancelOrganizationDeletion).toHaveBeenCalledWith("acme", "odl_1");

    fake.me = "idn_bob";
    fake.confirm.mockReset().mockResolvedValue(true);
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    expect(text(all("org-deletion-request")[0]!)).toContain("Scheduled by Ada");
    await act(async () => all("approve-org-deletion")[0]!.props.onClick());
    await settle();
    expect((fake.confirm.mock.calls[0]![0] as { typeToConfirm: string }).typeToConfirm).toBe("acme");
    expect(fake.api.approveOrganizationDeletion).toHaveBeenCalledWith("acme", "odl_1");

    fake.me = "idn_eve";
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    expect(all("approve-org-deletion")).toEqual([]);
    expect(all("cancel-org-deletion")).toEqual([]);
  });

  it("does nothing when the confirmation is dismissed", async () => {
    open = OPEN;
    fake.me = "idn_bob";
    fake.confirm.mockResolvedValue(false);
    await mount(<OrganizationDeletionCard org="acme" slug="acme" id="org_1" />);
    await act(async () => all("approve-org-deletion")[0]!.props.onClick());
    await settle();
    expect(fake.api.approveOrganizationDeletion).not.toHaveBeenCalled();
  });
});

describe("the frozen banner", () => {
  it("appears while a deletion is open, linking to the request", async () => {
    await mount(<DeletionBanner org="acme" />);
    expect(all("org-deletion-banner")).toEqual([]);
    open = OPEN;
    await mount(<DeletionBanner org="acme" />);
    const banner = text(all("org-deletion-banner")[0]!);
    expect(banner).toContain("This organization is being deleted");
    expect(banner).toContain("nobody can change anything. Reading still works");
    expect(all("org-deletion-review")[0]!.props.href).toBe("/o/acme/settings#settings-danger");
  });
});

describe("deleting a project", () => {
  function Probe({ onReady }: { onReady: (run: ReturnType<typeof useDeleteProject>) => void }) {
    onReady(useDeleteProject("acme"));
    return null;
  }

  it("asks for the slug, deletes, and leaves the page before dropping its caches", async () => {
    let run!: ReturnType<typeof useDeleteProject>;
    await mount(<Probe onReady={(r) => (run = r)} />);
    const left = vi.fn();
    fake.confirm.mockResolvedValue(false);
    expect(await act(async () => run({ slug: "api" }, left))).toBe(false);
    expect(fake.api.deleteProject).not.toHaveBeenCalled();
    fake.confirm.mockResolvedValue(true);
    expect(await act(async () => run({ slug: "api" }, left))).toBe(true);
    const asked = fake.confirm.mock.calls[1]![0] as { typeToConfirm: string; consequences: { text: string }[] };
    expect(asked.typeToConfirm).toBe("api");
    const said = asked.consequences.map((c) => c.text).join("\n");
    for (const limit of ["free pages and write-ahead log", "snapshots of its volume", "in memory", "restoring one brings them back", "pushed to platforms"]) {
      expect(said, limit).toContain(limit);
    }
    expect(said).not.toContain("PostgreSQL");
    expect(fake.api.deleteProject).toHaveBeenCalledWith("acme", "api");
    expect(left).toHaveBeenCalledOnce();
    expect(fake.toasts).toEqual(["Project api deleted"]);
  });
});
