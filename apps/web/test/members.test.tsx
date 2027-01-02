// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Grant, MemberReview } from "@varlatch/protocol";
import { VarlatchApiError, type OrgRole } from "@varlatch/sdk";

/**
 * Removing a person, leaving, and demotion in the dashboard (ADR-0052), and
 * what the dashboard drops when the signed-in person loses an organization
 * (Decision 9).
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, (...args: never[]) => unknown>,
  navigate: vi.fn(),
  accessChanged: vi.fn(),
  toasts: [] as string[],
  sessionToasts: [] as string[],
  signal: () => {},
  back: () => {},
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, accessChanged: fake.accessChanged }) }));
vi.mock("../src/lib/realtime", () => ({
  useMeSignal: (_domains: string[], fn: () => void) => void (fake.signal = fn),
  useLiveUpdatesBack: (fn: () => void) => void (fake.back = fn),
}));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({
  useToast: () => ({ success: (t: string) => fake.toasts.push(t), error: (t: string) => fake.toasts.push(t) }),
  // Leaving an organization or changing one's own role uses a toast that outlives the view.
  useSessionToast: () => ({ success: (t: string) => fake.sessionToasts.push(t), error: (t: string) => fake.sessionToasts.push(t) }),
}));
vi.mock("react-router-dom", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-router-dom")>()),
  useNavigate: () => fake.navigate,
}));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, title, description, children, footer, "data-testid": id }: Record<string, React.ReactNode> & { open: boolean; "data-testid"?: string }) =>
    open ? (
      <div data-testid={id}>
        <h2>{title}</h2>
        <p>{description}</p>
        {children}
        {footer}
      </div>
    ) : null,
}));

import { dropLostOrganizations, lostOrganizations, mentionsOrganization, useMembershipWatcher } from "../src/lib/membership";
import { ChangeRoleDialog, RemoveMemberDialog, reviewCount, type RoleRead } from "../src/features/access/MemberDialogs";
import type { Names } from "../src/features/access/model";

const names: Names = {
  project: (id) => (id === "prj_1" ? ({ id, slug: "api" } as never) : undefined),
  environment: (id) => (id === "env_1" ? ({ id, name: "production" } as never) : undefined),
  team: () => undefined,
};

const EMPTY: MemberReview = { syncTargets: [], connections: [], webhooks: [], oidcBindings: [], credentials: [], personalEnvironments: [] };
const REVIEW: MemberReview = {
  ...EMPTY,
  syncTargets: [{ id: "snt_1", projectId: "prj_1", environmentId: "env_1", platform: "coolify", state: "active", changes: ["created"] }],
  webhooks: [{ id: "whk_1", host: "sink.example", revoked: true }],
  credentials: [{ id: "crd_1", name: "deploy", identityId: "idn_svc", identityName: "deployer", state: "valid" }],
};

let root: ReactTestRenderer;
let client: QueryClient;
async function mount(element: React.ReactElement) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter>{element}</MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await settle();
}
/** Lets queries resolve and the dialog render their results. */
async function settle() {
  for (let i = 0; i < 3; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
}
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const byTestId = (id: string): ReactTestInstance => {
  const found = all(id);
  if (found.length !== 1) throw new Error(`${found.length} elements with data-testid ${id}`);
  return found[0]!;
};
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");

beforeEach(() => {
  fake.api = {};
  fake.navigate.mockReset();
  fake.accessChanged.mockReset();
  fake.toasts = [];
  fake.sessionToasts = [];
});
afterEach(async () => {
  await act(async () => root?.unmount());
});

describe("losing an organization", () => {
  const acme = { id: "org_a", slug: "acme", name: "Acme" };
  const other = { id: "org_o", slug: "other", name: "Other" };

  it("finds the organizations no longer listed, and the queries that name them", () => {
    expect(lostOrganizations([acme, other], [other])).toEqual([acme]);
    expect(mentionsOrganization(["grants", "acme"], acme)).toBe(true);
    expect(mentionsOrganization(["environments", "acme", "api"], acme)).toBe(true);
    expect(mentionsOrganization(["mirror", { organizationId: "org_a" }], acme)).toBe(true);
    expect(mentionsOrganization(["grants", "acme-two"], acme)).toBe(false);
    expect(mentionsOrganization(["orgs"], acme)).toBe(false);
  });

  it("cancels and drops every query of a lost organization, and keeps the others", async () => {
    const qc = new QueryClient();
    qc.setQueryData(["orgs"], { items: [acme, other] });
    qc.setQueryData(["grants", "acme"], { items: [] });
    qc.setQueryData(["values", "acme", "api", "production"], { items: ["plain value"] });
    qc.setQueryData(["grants", "other"], { items: [] });
    const lost = await dropLostOrganizations(qc, async () => ({ items: [other] }));
    expect(lost).toEqual([acme]);
    expect(qc.getQueryData(["grants", "acme"])).toBeUndefined();
    expect(qc.getQueryData(["values", "acme", "api", "production"])).toBeUndefined();
    expect(qc.getQueryData(["grants", "other"])).toEqual({ items: [] });
    expect(qc.getQueryData(["orgs"])).toEqual({ items: [other] });
  });

  it("never joins a read of the list already in flight: it may predate the removal", async () => {
    const qc = new QueryClient();
    qc.setQueryData(["orgs"], { items: [acme, other] });
    let answerOld!: (v: { items: (typeof acme)[] }) => void;
    const inFlight = qc.fetchQuery({
      queryKey: ["orgs"],
      queryFn: () => new Promise<{ items: (typeof acme)[] }>((resolve) => (answerOld = resolve)),
      staleTime: 0,
    });
    const fresh = vi.fn(async () => ({ items: [other] }));
    const lost = await dropLostOrganizations(qc, fresh);
    answerOld({ items: [acme, other] });
    await inFlight.catch(() => undefined);
    expect(fresh).toHaveBeenCalledTimes(1);
    expect(lost).toEqual([acme]);
    expect(qc.getQueryData(["orgs"])).toEqual({ items: [other] });
  });

  it("counts the page's own organization as lost when the list no longer has it, even unseen before", async () => {
    const qc = new QueryClient();
    qc.setQueryData(["grants", "acme"], { items: [] });
    const lost = await dropLostOrganizations(qc, async () => ({ items: [other] }), "acme");
    expect(lost.map((o) => o.slug)).toEqual(["acme"]);
    expect(qc.getQueryData(["grants", "acme"])).toBeUndefined();
  });

  it.each([
    ["the membership signal", () => fake.signal()],
    ["live updates back after a gap, which may have lost that signal", () => fake.back()],
  ])("on %s: masks what is revealed, reads the organizations again and leaves a lost one", async (_why, happens) => {
    fake.accessChanged.mockClear();
    fake.navigate.mockClear();
    fake.toasts.length = 0;
    const lists = vi.fn().mockResolvedValue({ items: [other] });
    fake.api = { listOrganizations: lists };
    function Watcher() {
      useMembershipWatcher();
      return null;
    }
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={["/o/acme/projects"]}>
            <Routes>
              <Route path="/o/:org/*" element={<Watcher />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
    });
    expect(lists).not.toHaveBeenCalled();
    await act(async () => happens());
    await settle();
    expect(fake.accessChanged).toHaveBeenCalledOnce();
    expect(lists).toHaveBeenCalledOnce();
    expect(fake.navigate).toHaveBeenCalledExactlyOnceWith("/", { replace: true });
    expect(fake.toasts).toEqual(["You no longer have access to acme"]);
  });
});

describe("the remove dialog", () => {
  it("lists what the person set up, with states, before removing them", async () => {
    const removeMember = vi.fn(async () => ({ review: REVIEW }));
    fake.api = { reviewMember: vi.fn(async () => REVIEW), removeMember };
    await mount(<RemoveMemberDialog org="acme" orgName="Acme" person={{ id: "idn_bob", name: "Bob" }} self={false} names={names} onClose={() => {}} />);
    const dialog = byTestId("remove-member-dialog");
    expect(text(dialog)).toContain("Remove Bob from Acme?");
    expect(text(dialog)).toContain("3 things to review");
    const items = root.root.findAll((n) => typeof n.type === "string" && n.props["data-review-item"] !== undefined).map(text);
    expect(items).toEqual(["coolify for api / productioncreatedactive", "sink.examplerevoked", "deploy for deployervalid"]);
    expect(fake.api.reviewMember).toHaveBeenCalledWith("acme", "idn_bob");
    await act(async () => byTestId("confirm-remove-member").props.onClick());
    await settle();
    expect(removeMember).toHaveBeenCalledWith("acme", "idn_bob");
    expect(fake.toasts).toEqual(["Removed Bob from Acme"]);
    expect(fake.navigate).not.toHaveBeenCalled();
  });

  it("says when nothing needs review, and shows the server's refusal", async () => {
    fake.api = {
      reviewMember: vi.fn(async () => EMPTY),
      removeMember: vi.fn(async () => {
        throw new Error("This is the Organization's last admin. Make another member an admin first.");
      }),
    };
    await mount(<RemoveMemberDialog org="acme" orgName="Acme" person={{ id: "idn_me", name: "Me" }} self names={names} onClose={() => {}} />);
    expect(text(byTestId("remove-member-dialog"))).toContain("Leave Acme?");
    expect(text(byTestId("member-review-empty"))).toBe("Nothing you set up here needs review.");
    expect(fake.api.reviewMember).toHaveBeenCalledWith("acme", "me");
    await act(async () => byTestId("confirm-remove-member").props.onClick());
    await settle();
    expect(text(byTestId("remove-member-error"))).toContain("last admin");
    expect(fake.navigate).not.toHaveBeenCalled();
  });

  it("leaving drops the organization's data and leaves its pages", async () => {
    fake.api = {
      reviewMember: vi.fn(async () => EMPTY),
      removeMember: vi.fn(async () => ({ review: EMPTY })),
      listOrganizations: vi.fn(async () => ({ items: [] })),
    };
    await mount(<RemoveMemberDialog org="acme" orgName="Acme" person={{ id: "idn_me", name: "Me" }} self names={names} onClose={() => {}} />);
    client.setQueryData(["grants", "acme"], { items: [] });
    await act(async () => byTestId("confirm-remove-member").props.onClick());
    await settle();
    expect(fake.api.removeMember).toHaveBeenCalledWith("acme", "me");
    expect(client.getQueryData(["grants", "acme"])).toBeUndefined();
    expect(fake.navigate).toHaveBeenCalledWith("/", { replace: true });
    // Revealed values and the realtime token do not wait for the signal.
    expect(fake.accessChanged).toHaveBeenCalledTimes(1);
    expect(fake.sessionToasts).toEqual(["You left Acme"]);
    expect(fake.toasts).toEqual([]);
    expect(reviewCount(REVIEW)).toBe(3);
  });
});

describe("the role-change dialog", () => {
  const grant = (id: string, subject: { subjectIdentityId?: string; subjectGroupId?: string }): Grant =>
    ({ id, organizationId: "org_a", scope: { kind: "organization" }, actions: ["audit.read"], roleId: null, createdAt: "", subjectIdentityId: null, subjectGroupId: null, ...subject }) as Grant;

  const PERSONAL_REVIEW: MemberReview = {
    ...EMPTY,
    personalEnvironments: [{ id: "env_pers_1", projectId: "prj_1", name: "dev-bob" }],
  };

  const pairs: [OrgRole, OrgRole, string][] = [
    ["admin", "member", "Bob is now a member"],
    ["admin", "viewer", "Bob is now a viewer"],
    ["member", "viewer", "Bob is now a viewer"],
    ["viewer", "member", "Bob is now a member"],
    ["viewer", "admin", "Bob is now an admin"],
    ["member", "admin", "Bob is now an admin"],
  ];

  it.each(pairs)("changes role from %s to %s", async (from, to, expectedToast) => {
    const changeMemberRole = vi.fn(async () => ({ identityId: "idn_bob", role: to, previousRole: from }));
    const reviewMember = vi.fn(async () => PERSONAL_REVIEW);
    fake.api = {
      listGroupMembers: vi.fn(async (_org: string, group: string) => ({ items: group === "grp_in" ? [{ identityId: "idn_bob" }] : [] })),
      reviewMember,
      changeMemberRole,
    };
    const grants = [
      grant("grt_direct", { subjectIdentityId: "idn_bob" }),
      grant("grt_other", { subjectIdentityId: "idn_eve" }),
      grant("grt_in", { subjectGroupId: "grp_in" }),
      grant("grt_out", { subjectGroupId: "grp_out" }),
    ];
    await mount(
      <ChangeRoleDialog
        org="acme"
        person={{ id: "idn_bob", name: "Bob", role: from }}
        self={false}
        grants={grants}
        grantsError={null}
        names={names}
        nameOf={(id) => (id === "grp_in" ? "ops" : String(id))}
        roleName={() => null}
        onClose={() => {}}
      />,
    );
    // Confirm is disabled while the current role is still selected.
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);

    await act(async () => byTestId(`role-option-${to}`).props.onClick());
    await settle();

    const staying = root.root.findAll((n) => typeof n.type === "string" && n.props["data-grant"] !== undefined).map((n) => n.props["data-grant"]);
    expect(staying).toEqual(["grt_direct", "grt_in"]);
    expect(text(byTestId("role-change-staying"))).toContain("through ops");

    if (to === "viewer") {
      expect(reviewMember).toHaveBeenCalledWith("acme", "idn_bob");
      expect(text(byTestId("role-change-personal-envs"))).toContain("api / dev-bob");
      expect(text(byTestId("change-role-dialog"))).toContain("By default, a viewer sees names and structure, never values");
    } else {
      expect(reviewMember).not.toHaveBeenCalled();
      expect(all("role-change-personal-envs")).toHaveLength(0);
    }

    expect(byTestId("confirm-role-change").props.disabled).toBe(false);
    await act(async () => byTestId("confirm-role-change").props.onClick());
    await settle();
    expect(changeMemberRole).toHaveBeenCalledWith("acme", "idn_bob", to);
    expect(fake.toasts).toEqual([expectedToast]);
    expect(fake.sessionToasts).toEqual([]);
  });

  it.each<[OrgRole, OrgRole, string]>([
    ["admin", "viewer", "You are now a viewer"],
    ["admin", "member", "You are now a member"],
    ["viewer", "admin", "You are now an admin"],
  ])("acknowledges changing your own role from %s to %s with a session toast", async (from, to, expectedToast) => {
    const changeMemberRole = vi.fn(async () => ({ identityId: "idn_me", role: to, previousRole: from }));
    fake.api = {
      listGroupMembers: vi.fn(async () => ({ items: [] })),
      reviewMember: vi.fn(async () => EMPTY),
      changeMemberRole,
    };
    await mount(
      <ChangeRoleDialog
        org="acme"
        person={{ id: "idn_me", name: "Me", role: from }}
        self
        grants={[]}
        grantsError={null}
        names={names}
        nameOf={String}
        roleName={() => null}
        onClose={() => {}}
      />,
    );
    await act(async () => byTestId(`role-option-${to}`).props.onClick());
    await settle();
    await act(async () => byTestId("confirm-role-change").props.onClick());
    await settle();
    expect(changeMemberRole).toHaveBeenCalledWith("acme", "idn_me", to);
    expect(fake.sessionToasts).toEqual([expectedToast]);
    expect(fake.toasts).toEqual([]);
  });

  it("says when only the target defaults remain on demotion", async () => {
    fake.api = {
      listGroupMembers: vi.fn(async () => ({ items: [] })),
      reviewMember: vi.fn(async () => EMPTY),
    };
    await mount(
      <ChangeRoleDialog
        org="acme"
        person={{ id: "idn_me", name: "Me", role: "admin" }}
        initialRole="member"
        self
        grants={[]}
        grantsError={null}
        names={names}
        nameOf={String}
        roleName={() => null}
        onClose={() => {}}
      />,
    );
    expect(text(byTestId("role-change-no-grants"))).toBe("No other Grants: after this, you have the member defaults only.");
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);

    await act(async () => byTestId("role-option-viewer").props.onClick());
    await settle();
    expect(text(byTestId("role-change-no-grants"))).toBe("No other Grants: after this, you have the viewer defaults only.");
    expect(fake.api.reviewMember).toHaveBeenCalledWith("acme", "me");
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);
  });

  it("never reads a failed or missing lookup as no other Grants, and waits for personal environments when moving to viewer", async () => {
    fake.api = {
      listGroupMembers: vi.fn(async () => {
        throw new Error("group lookup failed");
      }),
      reviewMember: vi.fn(async () => EMPTY),
    };
    const props = {
      org: "acme",
      person: { id: "idn_bob", name: "Bob", role: "admin" as const },
      initialRole: "member" as const,
      self: false,
      names,
      nameOf: String,
      roleName: () => null,
      onClose: () => {},
    };
    await mount(<ChangeRoleDialog {...props} grants={[grant("grt_g", { subjectGroupId: "grp_x" })]} grantsError={null} />);
    expect(text(byTestId("role-change-lookup-failed"))).toContain("group lookup failed");
    expect(all("role-change-no-grants")).toHaveLength(0);
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    await act(async () => root.unmount());

    // The organization's Grants not read yet, or not readable.
    await mount(<ChangeRoleDialog {...props} grants={undefined} grantsError={null} />);
    expect(all("role-change-no-grants")).toHaveLength(0);
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    await act(async () => root.unmount());

    await mount(<ChangeRoleDialog {...props} grants={undefined} grantsError={new Error("grants unavailable")} />);
    expect(text(byTestId("role-change-lookup-failed"))).toContain("grants unavailable");
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    await act(async () => root.unmount());

    // Personal environments lookup fails when moving to viewer: fail closed.
    fake.api = {
      listGroupMembers: vi.fn(async () => ({ items: [] })),
      reviewMember: vi.fn(async () => {
        throw new Error("review failed");
      }),
    };
    await mount(<ChangeRoleDialog {...props} initialRole="viewer" grants={[]} grantsError={null} />);
    expect(text(byTestId("role-change-personal-envs-failed"))).toContain("review failed");
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
  });

  it("shows the step-up approval outcome message when approval is not given", async () => {
    fake.api = {
      listGroupMembers: vi.fn(async () => ({ items: [] })),
      changeMemberRole: vi.fn(async () => {
        throw new VarlatchApiError(403, { code: "STEP_UP_REQUIRED", message: "Approval required", requestId: "req_1" });
      }),
    };
    await mount(
      <ChangeRoleDialog
        org="acme"
        person={{ id: "idn_bob", name: "Bob", role: "viewer" }}
        initialRole="admin"
        self={false}
        grants={[]}
        grantsError={null}
        names={names}
        nameOf={String}
        roleName={() => null}
        onClose={() => {}}
      />,
    );
    await act(async () => byTestId("confirm-role-change").props.onClick());
    await settle();
    expect(text(byTestId("role-change-error"))).toContain("needs your approval with a trusted passkey");
  });

  it("re-renders the demotion review and requires reconfirmation when the target's role changes while open", async () => {
    const changeMemberRole = vi.fn(async () => ({ identityId: "idn_bob", role: "member", previousRole: "admin" }));
    fake.api = {
      listGroupMembers: vi.fn(async () => ({ items: [] })),
      changeMemberRole,
    };
    const grants = [grant("grt_direct", { subjectIdentityId: "idn_bob" })];
    const renderDialog = (role: OrgRole) => (
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <ChangeRoleDialog
            org="acme"
            person={{ id: "idn_bob", name: "Bob", role }}
            self={false}
            grants={grants}
            grantsError={null}
            names={names}
            nameOf={String}
            roleName={() => null}
            onClose={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>
    );

    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(renderDialog("viewer"));
    });
    await settle();

    // Open viewer -> member (promotion): confirm is enabled, no warning.
    await act(async () => byTestId("role-option-member").props.onClick());
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);
    expect(all("role-changed-notice")).toHaveLength(0);

    // Another admin promotes Bob to admin while this dialog is still open.
    await act(async () => {
      root.update(renderDialog("admin"));
    });
    await settle();

    // Now it is an admin -> member demotion: staying Grants and notice show, confirm is blocked until reconfirmed.
    expect(text(byTestId("role-changed-notice"))).toContain("changed from viewer to admin");
    expect(text(byTestId("role-change-staying"))).toContain("audit");
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);

    // Explicitly acknowledge the updated role change, then confirm.
    await act(async () => byTestId("reconfirm-role-change").props.onChange({ target: { checked: true } }));
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);
    await act(async () => byTestId("confirm-role-change").props.onClick());
    await settle();
    expect(changeMemberRole).toHaveBeenCalledWith("acme", "idn_bob", "member");
  });

  it("disables confirmation until the target's current role has been read again, and while that read failed", async () => {
    fake.api = { listGroupMembers: vi.fn(async () => ({ items: [] })) };
    const retry = vi.fn();
    const renderDialog = (roleRead: RoleRead) => (
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <ChangeRoleDialog
            org="acme"
            person={{ id: "idn_bob", name: "Bob", role: "member" }}
            initialRole="admin"
            self={false}
            roleRead={roleRead}
            grants={[]}
            grantsError={null}
            names={names}
            nameOf={String}
            roleName={() => null}
            onClose={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>
    );
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(renderDialog({ state: "loading" }));
    });
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    expect(all("role-change-role-loading")).toHaveLength(1);
    await act(async () => {
      root.update(renderDialog({ state: "failed", error: new Error("boom"), retry }));
    });
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    expect(text(byTestId("role-change-role-failed"))).toContain("Could not check their current role: boom");
    await act(async () => byTestId("role-change-role-retry").props.onClick());
    expect(retry).toHaveBeenCalled();
    await act(async () => {
      root.update(renderDialog({ state: "fresh" }));
    });
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);
  });

  it("disables confirmation while Grant, group-membership, or personal-environment refetches are in flight over cached success", async () => {
    let resolveGroupRefetch!: (v: { items: { identityId: string }[] }) => void;
    let groupCalls = 0;
    let resolveReviewRefetch!: (v: MemberReview) => void;
    let reviewCalls = 0;
    fake.api = {
      listGroupMembers: vi.fn(() => {
        groupCalls += 1;
        if (groupCalls === 1) return Promise.resolve({ items: [{ identityId: "idn_bob" }] });
        return new Promise((resolve) => {
          resolveGroupRefetch = resolve;
        });
      }),
      reviewMember: vi.fn(() => {
        reviewCalls += 1;
        if (reviewCalls === 1) return Promise.resolve(PERSONAL_REVIEW);
        return new Promise((resolve) => {
          resolveReviewRefetch = resolve;
        });
      }),
    };
    const grants = [grant("grt_in", { subjectGroupId: "grp_in" })];
    const renderDialog = (grantsFetching: boolean) => (
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <ChangeRoleDialog
            org="acme"
            person={{ id: "idn_bob", name: "Bob", role: "admin" }}
            initialRole="viewer"
            self={false}
            grants={grants}
            grantsError={null}
            grantsFetching={grantsFetching}
            names={names}
            nameOf={(id) => (id === "grp_in" ? "ops" : String(id))}
            roleName={() => null}
            onClose={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>
    );

    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => {
      root = create(renderDialog(false));
    });
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);

    // 1. Grants refetch in flight over cached grants disables confirmation.
    await act(async () => {
      root.update(renderDialog(true));
    });
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    await act(async () => {
      root.update(renderDialog(false));
    });
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);

    // 2. Group-membership refetch in flight over cached success disables confirmation until settled.
    await act(async () => {
      void client.invalidateQueries({ queryKey: ["group-members", "acme", "grp_in"] });
    });
    await settle();
    expect(groupCalls).toBe(2);
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    await act(async () => resolveGroupRefetch({ items: [{ identityId: "idn_bob" }] }));
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);

    // 3. Personal-environment review refetch in flight over cached success disables confirmation until settled.
    await act(async () => {
      void client.invalidateQueries({ queryKey: ["member-review", "acme", "idn_bob"] });
    });
    await settle();
    expect(reviewCalls).toBe(2);
    expect(byTestId("confirm-role-change").props.disabled).toBe(true);
    await act(async () => resolveReviewRefetch(PERSONAL_REVIEW));
    await settle();
    expect(byTestId("confirm-role-change").props.disabled).toBe(false);
  });
});
