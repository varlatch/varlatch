// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { flush } from "./harness";

/**
 * Who reaches exposure reports from the Members tab and the audit log
 * (ADR-0052 Decision 6): anyone who may read the audit log, whatever their
 * role, and a failed check is said, with a way to try again.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, ReturnType<typeof vi.fn>>, capabilities: [] as string[], toasts: [] as string[] }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  // useNow ticks with window timers; the filter input listens for its hotkey.
  vi.stubGlobal("window", {
    location: { origin: "https://varlatch.example" },
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    // A fresh invite link's Copy button clears its timer when it goes.
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    addEventListener: () => {},
    removeEventListener: () => {},
  });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, identityId: "idn_me", accessChanged: () => {} }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({
  useToast: () => ({
    success: () => {},
    error: (title: string, o?: { description?: string }) => void fake.toasts.push(`${title}: ${o?.description ?? ""}`),
  }),
  useSessionToast: () => ({ success: () => {}, error: () => {} }),
}));
vi.mock("../src/features/projects/hooks", () => ({ useCapability: (c: string) => fake.capabilities.includes(c), useMeta: () => ({ data: { capabilities: fake.capabilities } }) }));
vi.mock("../src/features/access/useAccessNames", () => ({
  useAccessNames: () => ({ names: { project: () => undefined, environment: () => undefined, team: () => undefined }, nameOf: String, roleName: () => null }),
}));
vi.mock("../src/features/access/shared", async (original) => {
  const { useQuery } = await import("@tanstack/react-query");
  return { ...(await original<typeof import("../src/features/access/shared")>()), useIdentities: (org: string) => useQuery({ queryKey: ["identities", org], queryFn: () => fake.api.listIdentities!(org) }) };
});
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

import { VarlatchApiError, type OrgRole } from "@varlatch/sdk";
import { InviteDialog, MembersTab, REISSUE_NEEDS_GROUPS } from "../src/features/access/MembersTab";
import { ExposureButton } from "../src/features/access/ExposureDialog";

const denied = () => new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Not authorized for this action", requestId: "req_1" });
const REPORT = {
  member: { identityId: "idn_old", name: "Old", role: null, removedAt: "2026-10-01T10:00:00.000Z" },
  coverage: { complete: true },
  received: [],
  authorityAtRemoval: null,
  indirect: { syncTargets: [], connections: [], webhooks: [], oidcBindings: [], credentials: [], personalEnvironments: [] },
};

let root: ReactTestRenderer;
let client: QueryClient;
const wrap = (element: React.ReactElement) => (
  <QueryClientProvider client={client}>
    <MemoryRouter>{element}</MemoryRouter>
  </QueryClientProvider>
);
async function mount(element: React.ReactElement) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(wrap(element));
  });
  await flush(4);
}
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");

beforeEach(() => {
  fake.capabilities = ["members.lifecycle"];
  fake.api = {
    listIdentities: vi.fn(async () => ({
      items: [
        { id: "idn_me", name: "Me", kind: "human", disabled: false, orgRole: "member", removedAt: null },
        { id: "idn_old", name: "Old", kind: "human", disabled: false, orgRole: null, removedAt: "2026-10-01T10:00:00.000Z" },
      ],
      nextCursor: null,
    })),
    listGrants: vi.fn(async () => ({ items: [], nextCursor: null })),
    getOrganization: vi.fn(async () => ({ id: "org_a", slug: "acme", name: "Acme" })),
    listAuditEvents: vi.fn(async () => ({ items: [], nextCursor: null })),
    memberExposure: vi.fn(async () => REPORT),
    listInvitations: vi.fn(async () => ({ items: [], nextCursor: null })),
  };
});
afterEach(async () => {
  await act(async () => root?.unmount());
});

describe("reports from the Members tab", () => {
  it("are open to a member who may read the audit log, not only to admins", async () => {
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(fake.api.listAuditEvents).toHaveBeenCalledWith("acme", { limit: 1 });
    expect(all("exposure-idn_old")).toHaveLength(1);
    expect(all("audit-access-error")).toHaveLength(0);
  });

  it("are hidden from someone who may not read the audit log", async () => {
    fake.api.listAuditEvents = vi.fn(async () => {
      throw denied();
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(all("exposure-idn_old")).toHaveLength(0);
    expect(all("audit-access-error")).toHaveLength(0);
  });

  it("say when the check failed, and try again on request", async () => {
    fake.api.listAuditEvents = vi.fn(async () => {
      throw new Error("Network error");
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    const [callout] = all("audit-access-error");
    expect(text(callout!)).toContain("Could not check whether you may read exposure reports");
    expect(text(callout!)).not.toContain("Network error");
    fake.api.listAuditEvents = vi.fn(async () => ({ items: [], nextCursor: null }));
    const retry = callout!.findAll((n) => n.type === "button" || (typeof n.type !== "string" && typeof n.props.onClick === "function"))[0]!;
    await act(async () => retry.props.onClick());
    await flush(4);
    expect(fake.api.listAuditEvents).toHaveBeenCalled();
    expect(all("audit-access-error")).toHaveLength(0);
    expect(all("exposure-idn_old")).toHaveLength(1);
  });

  it("point to the audit log when people cannot be listed here", async () => {
    fake.api.listIdentities = vi.fn(async () => {
      throw denied();
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(text(all("reports-from-audit")[0]!)).toContain("open a report from an event in the audit log");
  });
});

describe("the Members tab for someone who may not read or invite", () => {
  const deny = () =>
    vi.fn(async () => {
      throw denied();
    });
  const may = (...actions: string[]) => vi.fn(async () => ({ organizationId: "org_a", role: "member", actions }));
  const page = () => text(root.root);
  const settle = async () => {
    await flush(4);
  };
  beforeEach(() => {
    fake.capabilities = ["members.lifecycle", "invitations.manage", "organizations.permissions"];
    fake.api.myOrganizationPermissions = may("organization.read", "identity.read");
  });

  it("says people cannot be seen, not that there are none, and offers no Invite", async () => {
    fake.api.listIdentities = deny();
    fake.api.listInvitations = deny();
    fake.api.myOrganizationPermissions = may("organization.read");
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(text(all("people-denied")[0]!)).toContain("You do not have access to see members");
    expect(page()).not.toContain("No members yet");
    expect(page()).not.toContain("0 persons");
    expect(all("open-invite")).toHaveLength(0);
    expect(page()).not.toContain("Invite");
  });

  it("offers Invite to someone the server says may invite, people readable or not", async () => {
    fake.api.myOrganizationPermissions = may("organization.read", "identity.manage");
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(fake.api.myOrganizationPermissions).toHaveBeenCalledWith("acme");
    expect(all("open-invite")).toHaveLength(1);
    await act(async () => root.unmount());
    fake.api.listIdentities = deny();
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(all("people-denied")).toHaveLength(1);
    expect(all("open-invite")).toHaveLength(1);
  });

  it("offers none to someone who may read people but not invite, whatever else answers", async () => {
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(fake.api.listInvitations).toHaveBeenCalled();
    expect(all("open-invite")).toHaveLength(0);
    expect(page()).toContain("Me");
  });

  it.each([
    ["refused", () => denied()],
    ["404", () => new VarlatchApiError(404, { code: "RESOURCE_NOT_FOUND", message: "Organization not found", requestId: "req_1" })],
    ["500", () => new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req_1" })],
    ["a network failure", () => new Error("Network error")],
  ])("offers none when the check ended in %s", async (_, error) => {
    fake.api.myOrganizationPermissions = vi.fn(async () => {
      throw error();
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(all("open-invite")).toHaveLength(0);
    expect(page()).toContain("Me");
  });

  it("takes Invite away when a later check fails, though an earlier one allowed it", async () => {
    fake.api.myOrganizationPermissions = may("identity.manage");
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(all("open-invite")).toHaveLength(1);
    fake.api.myOrganizationPermissions = vi.fn(async () => {
      throw new Error("Network error");
    });
    await act(async () => void client.invalidateQueries({ queryKey: ["org-permissions", "acme"] }));
    await settle();
    expect(all("open-invite")).toHaveLength(0);
  });

  it("offers none on a server that cannot be asked, or while its capabilities load", async () => {
    for (const capabilities of [["members.lifecycle", "invitations.manage"], []]) {
      fake.capabilities = capabilities;
      fake.api.myOrganizationPermissions = may("identity.manage");
      await mount(<MembersTab org="acme" onGrant={() => {}} />);
      expect(fake.api.myOrganizationPermissions).not.toHaveBeenCalled();
      expect(all("open-invite")).toHaveLength(0);
      await act(async () => root.unmount());
    }
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
  });

  it("never shows it on the way to an answer: read-only, with the capabilities arriving late", async () => {
    fake.capabilities = [];
    const seen: number[] = [];
    let answer!: (v: unknown) => void;
    fake.api.myOrganizationPermissions = vi.fn(() => new Promise((resolve) => (answer = resolve)));
    const tab = () => <MembersTab org="acme" onGrant={() => {}} />;
    await mount(tab());
    seen.push(all("open-invite").length);
    fake.capabilities = ["members.lifecycle", "invitations.manage", "organizations.permissions"];
    await act(async () => root.update(wrap(<MembersTab org="acme" onGrant={() => void 0} />)));
    await settle();
    seen.push(all("open-invite").length);
    await act(async () => answer({ organizationId: "org_a", role: "member", actions: ["organization.read", "identity.read"] }));
    await settle();
    seen.push(all("open-invite").length);
    expect(seen).toEqual([0, 0, 0]);
  });

  it("says neither while the people are on their way", async () => {
    fake.api.listIdentities = vi.fn(() => new Promise(() => {}));
    fake.api.myOrganizationPermissions = vi.fn(() => new Promise(() => {}));
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(all("people-loading")).toHaveLength(1);
    expect(page()).not.toContain("No members yet");
    expect(all("open-invite")).toHaveLength(0);
  });

  it("says when people could not be loaded, never with the server's words, and tries again on request", async () => {
    const PRIVATE = "relation identities of org_private at 10.0.0.7";
    fake.api.listIdentities = vi.fn(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: PRIVATE, requestId: "req_1" });
    });
    fake.api.listAuditEvents = vi.fn(async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: PRIVATE, requestId: "req_1" });
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(text(all("people-error")[0]!)).toContain("Members could not be loaded");
    expect(all("audit-access-error")).toHaveLength(1);
    expect(page()).not.toContain(PRIVATE);
    expect(page()).not.toContain("No members yet");
    fake.api.listIdentities = vi.fn(async () => ({ items: [], nextCursor: null }));
    const retry = all("people-error")[0]!.findAll((n) => n.type === "button")[0]!;
    await act(async () => retry.props.onClick());
    await settle();
    // Nobody at all, readable: that is when there are no members yet.
    expect(page()).toContain("No members yet");
  });
});

describe("reports from the audit log", () => {
  it("open with audit.read alone: no identity listing needed", async () => {
    fake.api.listIdentities = vi.fn(async () => {
      throw denied();
    });
    await mount(<ExposureButton org="acme" person={{ id: "idn_old", name: "idn_old" }} />);
    await act(async () => all("audit-exposure")[0]!.props.onClick());
    await flush(4);
    expect(fake.api.memberExposure).toHaveBeenCalledWith("acme", "idn_old");
    // The report names the person, whatever the event knew.
    expect(text(all("exposure-dialog")[0]!)).toContain("What Old received");
  });
});

describe("viewer badges and inviting with each role", () => {
  const settle = async () => {
    await flush(4);
  };

  it("renders role badges for admin, member and viewer with the viewer help text", async () => {
    fake.capabilities = ["members.lifecycle", "organizations.permissions"];
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin",
      actions: ["organization.read", "identity.read", "identity.manage", "policy.manage"],
    }));
    fake.api.listIdentities = vi.fn(async () => ({
      items: [
        { id: "idn_me", name: "Ada", kind: "human", disabled: false, orgRole: "admin", removedAt: null },
        { id: "idn_m", name: "Bob", kind: "human", disabled: false, orgRole: "member", removedAt: null },
        { id: "idn_v", name: "Eve", kind: "human", disabled: false, orgRole: "viewer", removedAt: null },
      ],
      nextCursor: null,
    }));
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    expect(text(all("role-badge-idn_me")[0]!)).toBe("admin");
    expect(text(all("role-badge-idn_m")[0]!)).toBe("member");
    expect(text(all("role-badge-idn_v")[0]!)).toBe("viewer");
    expect(all("access-of-idn_v")[0]!.props.title).toContain("By default, a viewer sees names and structure, never values");
    expect(text(all("access-of-idn_me")[0]!)).toBe("admin. Can do everything.");
    expect(text(all("access-of-idn_v")[0]!)).toBe("viewer. Sees names, never values.");
  });

  it("does not count what deleted groups and roles were given, and still knows everything else", async () => {
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_m", name: "Bob", kind: "human", disabled: false, orgRole: "member", removedAt: null }],
      nextCursor: null,
    }));
    const grant = { scope: { kind: "project", projectId: "prj_1" }, roleId: null, subjectIdentityId: null, subjectGroupId: null, createdAt: "" };
    fake.api.listGrants = vi.fn(async () => ({
      items: [
        { ...grant, id: "grt_gone", subjectGroupId: "grp_deleted", actions: ["secret.reveal"] },
        { ...grant, id: "grt_role", subjectIdentityId: "idn_m", roleId: "rol_deleted", actions: [] },
        { ...grant, id: "grt_1", subjectIdentityId: "idn_m", actions: ["policy.manage", "config.value.write"] },
      ],
      nextCursor: null,
    }));
    fake.api.listGroups = fake.api.listTeams = fake.api.listRoles = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listGroupMembers = vi.fn(async () => {
      throw new VarlatchApiError(404, { code: "RESOURCE_NOT_FOUND", message: "Group not found", requestId: "r" });
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    // Deciding who has access holds for the organization only, so a project grant does not say it.
    expect(text(all("access-of-idn_m")[0]!)).toMatch(/Can also change values in a project\.$/);
    expect(fake.api.listGroupMembers).not.toHaveBeenCalled();
  });

  it("says what someone has on top of their role, through a group too, and when that could not be read", async () => {
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_m", name: "Bob", kind: "human", disabled: false, orgRole: "member", removedAt: null }],
      nextCursor: null,
    }));
    const grant = { id: "grt_1", scope: { kind: "organization" }, roleId: null, subjectIdentityId: null, subjectGroupId: "oncall", createdAt: "" };
    fake.api.listGrants = vi.fn(async () => ({ items: [{ ...grant, actions: ["config.value.write", "secret.reveal"] }], nextCursor: null }));
    fake.api.listGroups = vi.fn(async () => ({ items: [{ id: "oncall", name: "oncall" }], nextCursor: null }));
    fake.api.listTeams = fake.api.listRoles = vi.fn(async () => ({ items: [], nextCursor: null }));
    fake.api.listGroupMembers = vi.fn(async () => ({ items: [{ identityId: "idn_m" }], nextCursor: null }));
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    expect(text(all("access-of-idn_m")[0]!)).toContain("Can also change values and see secrets everywhere (through oncall).");
    await act(async () => root.unmount());
    fake.api.listGroupMembers = vi.fn(async () => {
      throw new Error("Network error");
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    expect(text(all("access-of-idn_m")[0]!)).toContain("Could not check what else they were given.");
  });

  it.each<OrgRole>(["member", "viewer", "admin"])("invites a person with the %s role", async (role) => {
    const createInvitation = vi.fn(async () => ({ id: "inv_1", token: "invite-link-1" }));
    const onCreated = vi.fn();
    fake.api.createInvitation = createInvitation;
    await mount(<InviteDialog org="acme" open onClose={() => {}} onCreated={onCreated} />);

    // Default role is member.
    expect(all("invite-role-member")[0]!.props["aria-checked"]).toBe(true);

    const nameInput = all("invite-name")[0]!;
    await act(async () => nameInput.props.onChange({ target: { value: "Sam" } }));
    if (role !== "member") {
      await act(async () => all(`invite-role-${role}`)[0]!.props.onClick());
    }
    if (role === "viewer") {
      expect(text(all("invite-dialog")[0]!)).toContain("By default, a viewer sees names and structure, never values");
    }
    await act(async () => all("create-invite")[0]!.props.onClick());
    await settle();

    expect(createInvitation).toHaveBeenCalledWith("acme", { name: "Sam", role });
    expect(onCreated).toHaveBeenCalledWith({ name: "Sam", url: "https://varlatch.example/enroll#invite-link-1" });
  });

  it("derives the role-change dialog's current role from refreshed identities and forces reconfirmation on demotion", async () => {
    let eveRole: OrgRole = "viewer";
    fake.capabilities = ["members.lifecycle", "organizations.permissions"];
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin",
      actions: ["organization.read", "identity.read", "identity.manage", "policy.read", "policy.manage"],
    }));
    fake.api.listIdentities = vi.fn(async () => ({
      items: [
        { id: "idn_me", name: "Ada", kind: "human", disabled: false, orgRole: "admin", removedAt: null },
        { id: "idn_v", name: "Eve", kind: "human", disabled: false, orgRole: eveRole, removedAt: null },
      ],
      nextCursor: null,
    }));
    fake.api.listGrants = vi.fn(async () => ({
      items: [
        {
          id: "grt_eve",
          organizationId: "org_a",
          scope: { kind: "organization" },
          actions: ["audit.read"],
          roleId: null,
          subjectIdentityId: "idn_v",
          subjectGroupId: null,
          createdAt: "",
        },
      ],
      nextCursor: null,
    }));
    const changeMemberRole = vi.fn(async () => ({ identityId: "idn_v", role: "member", previousRole: "admin" }));
    fake.api.changeMemberRole = changeMemberRole;

    await mount(<MembersTab org="acme" onGrant={() => {}} />);

    // Open Change role... for Eve (currently viewer).
    const menu = root.root.find((n) => n.props.label === "Change Eve");
    const changeItem = (menu.props.items as { "data-testid"?: string; onSelect: () => void }[]).find(
      (i) => i["data-testid"] === "change-role-idn_v",
    )!;
    await act(async () => changeItem.onSelect());
    await settle();

    // Pick viewer -> member (promotion).
    await act(async () => all("role-option-member")[0]!.props.onClick());
    await settle();
    expect(all("confirm-role-change")[0]!.props.disabled).toBe(false);
    expect(all("role-changed-notice")).toHaveLength(0);

    // Another admin promotes Eve to admin; the identities query refreshes while the dialog is open.
    eveRole = "admin";
    await act(async () => void client.invalidateQueries({ queryKey: ["identities", "acme"] }));
    await settle();

    // The dialog picks up Eve's refreshed admin role, shows her staying Grant, and requires reconfirmation.
    expect(text(all("role-changed-notice")[0]!)).toContain("changed from viewer to admin");
    expect(text(all("role-change-staying")[0]!)).toContain("audit");
    expect(all("confirm-role-change")[0]!.props.disabled).toBe(true);

    await act(async () => all("reconfirm-role-change")[0]!.props.onChange({ target: { checked: true } }));
    await settle();
    expect(all("confirm-role-change")[0]!.props.disabled).toBe(false);
    await act(async () => all("confirm-role-change")[0]!.props.onClick());
    await settle();
    expect(changeMemberRole).toHaveBeenCalledWith("acme", "idn_v", "member");
  });

  it("keeps Confirm disabled until the person's role is read again, and offers to retry a failed read", async () => {
    let calls = 0;
    fake.capabilities = ["members.lifecycle", "organizations.permissions"];
    fake.api.myOrganizationPermissions = vi.fn(async () => ({
      organizationId: "org_a",
      role: "admin",
      actions: ["organization.read", "identity.read", "identity.manage", "policy.read", "policy.manage"],
    }));
    // The first read has Eve as a viewer; the refresh on opening the dialog
    // fails (another admin has since made her an admin); the retry reads it.
    fake.api.listIdentities = vi.fn(async () => {
      calls += 1;
      if (calls === 2) throw new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req_2" });
      return {
        items: [
          { id: "idn_me", name: "Ada", kind: "human", disabled: false, orgRole: "admin", removedAt: null },
          { id: "idn_v", name: "Eve", kind: "human", disabled: false, orgRole: calls === 1 ? "viewer" : "admin", removedAt: null },
        ],
        nextCursor: null,
      };
    });
    fake.api.listGrants = vi.fn(async () => ({ items: [], nextCursor: null }));
    const changeMemberRole = vi.fn(async () => ({ identityId: "idn_v", role: "member", previousRole: "admin" }));
    fake.api.changeMemberRole = changeMemberRole;

    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    const menu = root.root.find((n) => n.props.label === "Change Eve");
    const changeItem = (menu.props.items as { "data-testid"?: string; onSelect: () => void }[]).find((i) => i["data-testid"] === "change-role-idn_v")!;
    await act(async () => changeItem.onSelect());
    await settle();

    // The cached role says viewer, so member looks like a promotion; the failed refresh must not let it through.
    await act(async () => all("role-option-member")[0]!.props.onClick());
    await settle();
    expect(all("role-change-role-failed")).toHaveLength(1);
    expect(all("confirm-role-change")[0]!.props.disabled).toBe(true);

    // Trying again reads her as an admin: the demotion review and a fresh confirmation follow.
    await act(async () => root.root.find((n) => n.props["data-testid"] === "role-change-role-retry").props.onClick());
    await settle();
    expect(all("role-change-role-failed")).toHaveLength(0);
    expect(text(all("role-changed-notice")[0]!)).toContain("changed from viewer to admin");
    expect(all("confirm-role-change")[0]!.props.disabled).toBe(true);
    await act(async () => all("reconfirm-role-change")[0]!.props.onChange({ target: { checked: true } }));
    await settle();
    expect(all("confirm-role-change")[0]!.props.disabled).toBe(false);
    expect(changeMemberRole).not.toHaveBeenCalled();
  });
});

describe("inviting straight into groups and teams", () => {
  const settle = async () => {
    await flush(4);
  };
  const permissions = (...actions: string[]) => vi.fn(async () => ({ organizationId: "org_a", role: "admin", actions }));
  const group = (id: string, name: string, kind: "group" | "team") => ({ id, name, kind, version: 1, updatedAt: null });
  beforeEach(() => {
    fake.capabilities = ["members.lifecycle", "invitations.manage", "organizations.permissions", "invitations.groups"];
    fake.api.myOrganizationPermissions = permissions("organization.read", "identity.manage", "policy.manage");
    fake.api.listGroups = vi.fn(async () => ({ items: [group("grp_2", "Ops", "group"), group("grp_1", "Backend", "group")], nextCursor: null }));
    fake.api.listTeams = vi.fn(async () => ({ items: [group("tem_1", "Payments", "team")], nextCursor: null }));
    fake.api.meta = vi.fn(async () => ({ apiMajor: 1, capabilities: fake.capabilities }));
    fake.toasts = [];
  });
  const fillName = async (name: string) => {
    const nameInput = all("invite-name")[0]!;
    await act(async () => nameInput.props.onChange({ target: { value: name } }));
  };

  it("lists the groups and teams by name and sends the ones picked, any role", async () => {
    const createInvitation = vi.fn(async () => ({
      id: "inv_1",
      token: "invite-link-1",
      expiresAt: "2026-12-09T00:00:00.000Z",
      groups: [
        { id: "grp_1", name: "Backend", kind: "group", deleted: false, outcome: null, skipReason: null },
        { id: "tem_1", name: "Payments", kind: "team", deleted: false, outcome: null, skipReason: null },
      ],
    }));
    fake.api.createInvitation = createInvitation;
    const onCreated = vi.fn();
    await mount(<InviteDialog org="acme" open onClose={() => {}} onCreated={onCreated} />);
    await settle();
    const boxes = all("invite-groups")[0]!.findAll((n) => typeof n.type === "string" && typeof n.props["data-testid"] === "string" && n.props["data-testid"].startsWith("invite-group-"));
    expect(boxes.map((b) => b.props["data-testid"])).toEqual(["invite-group-grp_1", "invite-group-grp_2", "invite-group-tem_1"]);
    await fillName("Sam");
    await act(async () => all("invite-role-viewer")[0]!.props.onClick());
    await act(async () => all("invite-group-tem_1")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("invite-group-grp_1")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("invite-group-grp_2")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("invite-group-grp_2")[0]!.props.onChange({ target: { checked: false } }));
    await act(async () => all("create-invite")[0]!.props.onClick());
    await settle();
    expect(createInvitation).toHaveBeenCalledWith("acme", { name: "Sam", role: "viewer", groups: ["grp_1", "tem_1"] });
    expect(onCreated).toHaveBeenCalledWith({ name: "Sam", url: "https://varlatch.example/enroll#invite-link-1", groups: ["Backend", "Payments"] });
  });

  it.each([
    ["an older server without the capability", () => (fake.capabilities = fake.capabilities.filter((c) => c !== "invitations.groups"))],
    ["someone who may not add members to groups", () => (fake.api.myOrganizationPermissions = permissions("organization.read", "identity.manage"))],
    [
      "a group list that cannot be read",
      () =>
        (fake.api.listTeams = vi.fn(async () => {
          throw denied();
        })),
    ],
  ])("hides the picker for %s, and still invites", async (_what, arrange) => {
    arrange();
    const createInvitation = vi.fn(async () => ({ id: "inv_1", token: "invite-link-1" }));
    fake.api.createInvitation = createInvitation;
    const onCreated = vi.fn();
    await mount(<InviteDialog org="acme" open onClose={() => {}} onCreated={onCreated} />);
    await settle();
    expect(all("invite-groups")).toHaveLength(0);
    await fillName("Sam");
    await act(async () => all("create-invite")[0]!.props.onClick());
    await settle();
    expect(createInvitation).toHaveBeenCalledWith("acme", { name: "Sam", role: "member" });
    expect(onCreated).toHaveBeenCalledWith({ name: "Sam", url: "https://varlatch.example/enroll#invite-link-1" });
  });

  it("shows a pending invitation's groups, and a new link keeps the live ones", async () => {
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_me", name: "Ada", kind: "human", disabled: false, orgRole: "admin", removedAt: null }],
      nextCursor: null,
    }));
    fake.api.listInvitations = vi.fn(async () => ({
      items: [
        {
          id: "inv_1",
          name: "Sam",
          orgRole: "member",
          status: "pending",
          createdAt: "2026-12-02T00:00:00.000Z",
          expiresAt: "2026-12-09T00:00:00.000Z",
          createdByIdentityId: "idn_me",
          consumedAt: null,
          revokedAt: null,
          groups: [
            { id: "grp_1", name: "Backend", kind: "group", deleted: false, outcome: null, skipReason: null },
            { id: "grp_9", name: "Old", kind: "group", deleted: true, outcome: null, skipReason: null },
          ],
        },
      ],
      nextCursor: null,
      groupsReported: true,
    }));
    const createInvitation = vi.fn(async () => ({
      id: "inv_2",
      token: "invite-link-2",
      groups: [{ id: "grp_1", name: "Backend", kind: "group", deleted: false, outcome: null, skipReason: null }],
    }));
    fake.api.createInvitation = createInvitation;
    const revokeInvitation = vi.fn(async () => undefined);
    fake.api.revokeInvitation = revokeInvitation;
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    expect(text(all("invitation-groups-inv_1")[0]!)).toBe("Joins Backend, Old (deleted).");
    const newLink = root.root.find((n) => typeof n.props.onClick === "function" && text(n).includes("New link") && n.props.variant === "secondary");
    await act(async () => newLink.props.onClick());
    await settle();
    expect(createInvitation).toHaveBeenCalledWith("acme", { name: "Sam", role: "member", groups: ["grp_1"] });
    expect(revokeInvitation.mock.calls).toEqual([["acme", "inv_1"]]);
    expect(text(all("invite-url-groups")[0]!)).toBe("On accepting they join Backend.");
  });

  it("keeps the original invitation when the new link comes back without its groups", async () => {
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_me", name: "Ada", kind: "human", disabled: false, orgRole: "admin", removedAt: null }],
      nextCursor: null,
    }));
    fake.api.listInvitations = vi.fn(async () => ({
      items: [
        {
          id: "inv_1",
          name: "Sam",
          orgRole: "member",
          status: "pending",
          createdAt: "2026-12-02T00:00:00.000Z",
          expiresAt: "2026-12-09T00:00:00.000Z",
          createdByIdentityId: "idn_me",
          consumedAt: null,
          revokedAt: null,
          groups: [{ id: "grp_1", name: "Backend", kind: "group", deleted: false, outcome: null, skipReason: null }],
        },
      ],
      nextCursor: null,
      groupsReported: true,
    }));
    // A server that ignores groups (a rollback behind a cached capability).
    fake.api.createInvitation = vi.fn(async () => ({ id: "inv_2", token: "invite-link-2" }));
    const revokeInvitation = vi.fn(async () => undefined);
    fake.api.revokeInvitation = revokeInvitation;
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    const newLink = root.root.find((n) => typeof n.props.onClick === "function" && text(n).includes("New link") && n.props.variant === "secondary");
    await act(async () => newLink.props.onClick());
    await settle();
    expect(revokeInvitation.mock.calls).toEqual([["acme", "inv_2"]]);
    expect(all("invite-url")).toHaveLength(0);
  });

  it("says so when the server does not confirm the groups asked for", async () => {
    fake.api.createInvitation = vi.fn(async () => ({ id: "inv_1", token: "invite-link-1", expiresAt: "2026-12-09T00:00:00.000Z" }));
    const onCreated = vi.fn();
    await mount(<InviteDialog org="acme" open onClose={() => {}} onCreated={onCreated} />);
    await settle();
    await fillName("Sam");
    await act(async () => all("invite-group-grp_1")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("create-invite")[0]!.props.onClick());
    await settle();
    expect(onCreated).toHaveBeenCalledWith({ name: "Sam", url: "https://varlatch.example/enroll#invite-link-1", groupsMissing: ["Backend"] });
  });

  it("blocks the invitation when a picked group can no longer be confirmed, until retried or removed", async () => {
    const createInvitation = vi.fn(async () => ({ id: "inv_1", token: "invite-link-1" }));
    fake.api.createInvitation = createInvitation;
    const onCreated = vi.fn();
    await mount(<InviteDialog org="acme" open onClose={() => {}} onCreated={onCreated} />);
    await settle();
    await fillName("Sam");
    await act(async () => all("invite-group-tem_1")[0]!.props.onChange({ target: { checked: true } }));
    expect(all("create-invite")[0]!.props.disabled).toBe(false);

    // The team list fails on its next read: the pick cannot be confirmed.
    fake.api.listTeams = vi.fn(async () => {
      throw new Error("Network error");
    });
    await act(async () => void client.invalidateQueries({ queryKey: ["teams", "acme"] }));
    await settle();
    expect(all("invite-groups")).toHaveLength(0);
    expect(all("invite-groups-unverified")).toHaveLength(1);
    expect(all("create-invite")[0]!.props.disabled).toBe(true);
    await act(async () => all("create-invite")[0]!.props.onClick());
    await settle();
    expect(createInvitation).not.toHaveBeenCalled();

    // Trying again reads it: the pick is confirmed and sent.
    fake.api.listTeams = vi.fn(async () => ({ items: [group("tem_1", "Payments", "team")], nextCursor: null }));
    await act(async () => all("invite-groups-retry")[0]!.props.onClick());
    await settle();
    expect(all("invite-groups-unverified")).toHaveLength(0);
    expect(all("create-invite")[0]!.props.disabled).toBe(false);

    // Deleted meanwhile: blocked again, and removing it lets a plain invitation through.
    fake.api.listTeams = vi.fn(async () => ({ items: [], nextCursor: null }));
    await act(async () => void client.invalidateQueries({ queryKey: ["teams", "acme"] }));
    await settle();
    expect(all("create-invite")[0]!.props.disabled).toBe(true);
    await act(async () => all("invite-groups-drop")[0]!.props.onClick());
    await settle();
    expect(all("create-invite")[0]!.props.disabled).toBe(false);
    await act(async () => all("create-invite")[0]!.props.onClick());
    await settle();
    expect(createInvitation).toHaveBeenCalledWith("acme", { name: "Sam", role: "member" });
  });

  it("checks the answer against what was submitted, whatever the form shows meanwhile", async () => {
    let answer: (v: unknown) => void = () => {};
    fake.api.createInvitation = vi.fn(() => new Promise((resolve) => (answer = resolve)));
    const onCreated = vi.fn();
    await mount(<InviteDialog org="acme" open onClose={() => {}} onCreated={onCreated} />);
    await settle();
    await fillName("Sam");
    await act(async () => all("invite-group-grp_1")[0]!.props.onChange({ target: { checked: true } }));
    await act(async () => all("create-invite")[0]!.props.onClick());
    // Unchecked and renamed while the request is on its way.
    await act(async () => all("invite-group-grp_1")[0]!.props.onChange({ target: { checked: false } }));
    await fillName("Someone else");
    await act(async () => answer({ id: "inv_1", token: "invite-link-1" }));
    await settle();
    expect(fake.api.createInvitation).toHaveBeenCalledWith("acme", { name: "Sam", role: "member", groups: ["grp_1"] });
    expect(onCreated).toHaveBeenCalledWith({ name: "Sam", url: "https://varlatch.example/enroll#invite-link-1", groupsMissing: ["Backend"] });
  });

  const pendingWithGroups = () => {
    fake.api.listIdentities = vi.fn(async () => ({
      items: [{ id: "idn_me", name: "Ada", kind: "human", disabled: false, orgRole: "admin", removedAt: null }],
      nextCursor: null,
    }));
    fake.api.listInvitations = vi.fn(async () => ({
      items: [
        {
          id: "inv_1",
          name: "Sam",
          orgRole: "member",
          status: "pending",
          createdAt: "2026-12-02T00:00:00.000Z",
          expiresAt: "2026-12-09T00:00:00.000Z",
          createdByIdentityId: "idn_me",
          consumedAt: null,
          revokedAt: null,
        },
      ],
      nextCursor: null,
    }));
    fake.api.createInvitation = vi.fn(async () => ({ id: "inv_2", token: "invite-link-2" }));
    fake.api.revokeInvitation = vi.fn(async () => undefined);
  };
  const clickNewLink = async () => {
    const newLink = root.root.find((n) => typeof n.props.onClick === "function" && text(n).includes("New link") && n.props.variant === "secondary");
    await act(async () => newLink.props.onClick());
    await settle();
  };

  it("refuses New link from a listing that does not say it reports groups, even with the capability in /v1/meta", async () => {
    // An older server's listing (during an upgrade back from a rollback)
    // while /v1/meta already names invitations.groups.
    pendingWithGroups();
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    await clickNewLink();
    expect(fake.api.createInvitation).not.toHaveBeenCalled();
    expect(fake.api.revokeInvitation).not.toHaveBeenCalled();
    expect(fake.toasts).toEqual([`Could not create a new link: ${REISSUE_NEEDS_GROUPS}`]);
  });

  it("makes a New link from a listing that says it reports groups, the invitation naming none", async () => {
    pendingWithGroups();
    const page = await fake.api.listInvitations!();
    fake.api.listInvitations = vi.fn(async () => ({ ...page, groupsReported: true }));
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    await clickNewLink();
    expect(fake.api.createInvitation).toHaveBeenCalledWith("acme", { name: "Sam", role: "member" });
    expect(fake.api.revokeInvitation.mock.calls).toEqual([["acme", "inv_1"]]);
    expect(fake.toasts).toEqual([]);
  });

  it("refreshes the pending list when a replacement's cleanup fails", async () => {
    pendingWithGroups();
    fake.api.listInvitations = vi.fn(async () => ({
      items: [
        {
          id: "inv_1",
          name: "Sam",
          orgRole: "member",
          status: "pending",
          createdAt: "2026-12-02T00:00:00.000Z",
          expiresAt: "2026-12-09T00:00:00.000Z",
          createdByIdentityId: "idn_me",
          consumedAt: null,
          revokedAt: null,
          groups: [{ id: "grp_1", name: "Backend", kind: "group", deleted: false, outcome: null, skipReason: null }],
        },
      ],
      nextCursor: null,
      groupsReported: true,
    }));
    fake.api.revokeInvitation = vi.fn(async () => {
      throw new Error("Network error");
    });
    await mount(<MembersTab org="acme" onGrant={() => {}} />);
    await settle();
    const listed = fake.api.listInvitations.mock.calls.length;
    await clickNewLink();
    expect(fake.api.revokeInvitation.mock.calls).toEqual([["acme", "inv_2"]]);
    expect(fake.toasts[0]).toContain("Cancel the new link under Invited.");
    expect(fake.api.listInvitations.mock.calls.length).toBeGreaterThan(listed);
  });
});
