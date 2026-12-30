// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { APPROVAL_HEADER, VarlatchApiError, VarlatchClient, type Approval, type SecurityControl } from "@varlatch/sdk";

/**
 * The Security page's controls section (ADR-0054 Decisions 1 and 2): every
 * control listed with its mode and version, tightening saved at once,
 * loosening approved first in the inline dialog, enforce shown as coming
 * later, a stale version reloaded, and nothing editable for a member. The
 * page around it is in orgSecurityPage.test.tsx.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, unknown>,
  me: "idn_ada",
  setStepUpHandler: vi.fn(),
  startAuthentication: vi.fn(),
  toasts: [] as string[],
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({
  useSession: () => ({ api: fake.api, identityId: fake.me, setStepUpHandler: fake.setStepUpHandler }),
}));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: fake.startAuthentication }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({
  useToast: () => ({ success: (t: string) => fake.toasts.push(t), error: (t: string) => fake.toasts.push(t) }),
}));
vi.mock("../src/components/Select", () => ({
  Menu: () => null,
  Select: ({ options, onChange, "data-testid": id }: { options: { value: string; disabled?: boolean }[]; onChange: (v: string) => void; "data-testid": string }) => (
    <div data-testid={id}>
      {options.map((o) => (
        <button key={o.value} data-testid={`${id}-${o.value}`} disabled={o.disabled} onClick={() => onChange(o.value)}>
          {o.value}
        </button>
      ))}
    </div>
  ),
}));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ open, title, children, onClose, "data-testid": id }: Record<string, unknown> & { open: boolean; onClose: () => void }) =>
    open ? (
      <div data-testid={id as string}>
        <h2>{title as React.ReactNode}</h2>
        {children as React.ReactNode}
        <button data-testid="dialog-x" onClick={onClose}>
          x
        </button>
      </div>
    ) : null,
}));

import { SecurityControlsCard, asDays, changeInput, loosens, parseLifetimes, protectionsSentence, securityControlsKey } from "../src/features/security-controls/SecurityControlsCard";
import { ApprovalDialogProvider } from "../src/features/security-controls/approval";

const control = (name: SecurityControl["control"], over: Partial<SecurityControl> = {}): SecurityControl => ({
  control: name,
  mode: "off",
  config: null,
  version: 0,
  changedAt: null,
  changedBy: null,
  ...over,
});
const LIFETIME = control("credential-lifetime", {
  mode: "report",
  config: { defaultTtlSeconds: 3600, maxTtlSeconds: 86400 },
  version: 2,
  changedAt: "2026-11-10T10:00:00.000Z",
  changedBy: { id: "idn_ada", name: "Ada" },
});
const CONTROLS = [control("requirement-protection"), control("admin-step-up"), control("passkey-verification"), LIFETIME];
const PEOPLE = [
  { id: "idn_ada", name: "Ada", kind: "human", orgRole: "admin", removedAt: null },
  { id: "idn_eve", name: "Eve", kind: "human", orgRole: "member", removedAt: null },
];

/** The section as the page renders it: the controls from their query, no counts. */
function Controls({ admin = true }: { admin?: boolean }) {
  const controls = useQuery({
    queryKey: securityControlsKey("acme"),
    queryFn: () => (fake.api.listSecurityControls as (org: string) => Promise<{ items: SecurityControl[]; availableModes: ("off" | "report" | "enforce")[] }>)("acme"),
  });
  return <SecurityControlsCard org="acme" admin={admin} controls={controls.data} report={null} />;
}

let root: ReactTestRenderer;
async function mount(element: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(<QueryClientProvider client={client}>{element}</QueryClientProvider>);
  });
  await settle();
}
const settle = async () => {
  for (let i = 0; i < 8; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const byTestId = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const one = (id: string) => {
  const found = byTestId(id);
  expect(found, id).toHaveLength(1);
  return found[0]!;
};
const click = async (id: string) => {
  await act(async () => one(id).props.onClick());
  await settle();
};
const type = (id: string, value: string) => act(() => one(id).props.onChange({ target: { value } }));

beforeEach(() => {
  fake.me = "idn_ada";
  fake.toasts = [];
  fake.setStepUpHandler.mockReset();
  fake.startAuthentication.mockReset();
  fake.startAuthentication.mockResolvedValue({ id: "cred" });
  fake.api = {
    meta: async () => ({ apiMajor: 1, capabilities: ["security.controls"] }),
    listIdentities: async () => ({ items: PEOPLE, nextCursor: null }),
    listSecurityControls: vi.fn(async () => ({ items: CONTROLS, availableModes: ["off", "report"] })),
    changeSecurityControl: vi.fn(async (_org: string, name: SecurityControl["control"]) => ({
      control: control(name, { mode: "report", version: 1 }),
      changed: true,
      loosened: false,
    })),
  };
});

describe("the classification the card shows", () => {
  it("calls a change loosening when the mode moves towards off, a lifetime grows, or lifetimes are cleared", () => {
    expect(loosens(LIFETIME, { mode: "off", config: LIFETIME.config })).toBe(true);
    expect(loosens(LIFETIME, { mode: "report", config: { defaultTtlSeconds: 3600, maxTtlSeconds: 172800 } })).toBe(true);
    expect(loosens(LIFETIME, { mode: "report", config: null })).toBe(true);
    // Mixed: a shorter default with a longer maximum is still loosening.
    expect(loosens(LIFETIME, { mode: "report", config: { defaultTtlSeconds: 60, maxTtlSeconds: 172800 } })).toBe(true);
    expect(loosens(LIFETIME, { mode: "report", config: { defaultTtlSeconds: 60, maxTtlSeconds: 3600 } })).toBe(false);
    expect(loosens(control("admin-step-up"), { mode: "report", config: null })).toBe(false);
  });

  it("takes days, keeps lifetimes left alone to the second, and sends only what changed with the version it read", () => {
    const kept = { defaultTtlSeconds: 3600, maxTtlSeconds: 86400 };
    expect(parseLifetimes("90", "365", null)).toEqual({ config: { defaultTtlSeconds: 90 * 86400, maxTtlSeconds: 365 * 86400 } });
    // An hour, set with the CLI, shows as a fraction of a day and is not rounded away.
    expect(parseLifetimes(asDays(3600), "1", kept)).toEqual({ config: kept });
    expect(parseLifetimes("0", "10", null)).toHaveProperty("error");
    expect(parseLifetimes("", "", null)).toHaveProperty("error");
    expect(parseLifetimes("1.5", "10", null)).toHaveProperty("error");
    expect(parseLifetimes("20", "10", null)).toEqual({ error: "The usual number of days can't be more than the most you allow." });
    expect(changeInput(LIFETIME, { mode: "report", config: LIFETIME.config })).toBeNull();
    expect(changeInput(LIFETIME, { mode: "off", config: LIFETIME.config })).toEqual({ expectedVersion: 2, mode: "off" });
    expect(changeInput(LIFETIME, { mode: "report", config: null })).toEqual({ expectedVersion: 2, config: null });
  });
});

describe("the Security controls section", () => {
  it("lists every control in plain words, with who changed one that does something", async () => {
    await mount(<Controls />);
    for (const c of CONTROLS) expect(byTestId(`security-control-${c.control}`)).toHaveLength(1);
    expect(text(one("security-control-since-credential-lifetime"))).toMatch(/^1 hour unless someone picks another number, 1 day at most\. Changed .* by Ada\.$/);
    expect(byTestId("security-control-since-admin-step-up")).toHaveLength(0);
    expect(protectionsSentence(CONTROLS)).toBe("None is on, 1 only counts.");
    expect(protectionsSentence(CONTROLS.map((c) => control(c.control)))).toBe("All four are off, which is how everyone starts.");
    expect(protectionsSentence(CONTROLS.map((c, i) => ({ ...c, mode: i === 0 ? "enforce" : "off" })))).toBe("1 of 4 is on.");
  });

  it("does not offer turning on what the server can't enforce", async () => {
    await mount(<Controls />);
    expect(one("security-control-select-admin-step-up-enforce").props.disabled).toBe(true);
    expect(one("security-control-select-admin-step-up-report").props.disabled).toBe(false);
  });

  it("says what turning one on changes, and does it with one button", async () => {
    fake.api.listSecurityControls = vi.fn(async () => ({
      items: CONTROLS.map((c) => ({ ...c, availableModes: c.control === "requirement-protection" ? ["off", "report", "enforce"] : ["off", "report"] })),
      availableModes: ["off", "report"],
    }));
    await mount(<Controls />);
    await click("security-control-select-requirement-protection-enforce");
    expect(text(one("security-control-enforce-note-requirement-protection"))).toContain("Changing or removing a network rule asks the person for a trusted passkey");
    expect(text(one("security-control-save-requirement-protection"))).toBe("Turn on");
    await click("security-control-save-requirement-protection");
    expect(fake.api.changeSecurityControl).toHaveBeenCalledWith("acme", "requirement-protection", { mode: "enforce", expectedVersion: 0 });
  });

  it("asks for the days when tokens are made to expire", async () => {
    fake.api.listSecurityControls = vi.fn(async () => ({
      items: [control("credential-lifetime", { availableModes: ["off", "report", "enforce"] })],
      availableModes: ["off", "report"],
    }));
    await mount(<Controls />);
    await click("security-control-select-credential-lifetime-enforce");
    await type("security-control-default-ttl", "30");
    await click("security-control-save-credential-lifetime");
    expect(fake.api.changeSecurityControl).toHaveBeenCalledWith("acme", "credential-lifetime", {
      mode: "enforce",
      config: { defaultTtlSeconds: 30 * 86400, maxTtlSeconds: 365 * 86400 },
      expectedVersion: 0,
    });
  });

  it("saves a tightening at once, with the version it read", async () => {
    await mount(<Controls />);
    await click("security-control-select-admin-step-up-report");
    expect(text(one("security-control-save-admin-step-up"))).toBe("Only count");
    expect(text(one("security-control-count-note-admin-step-up"))).toContain("It stops nothing.");
    await click("security-control-save-admin-step-up");
    expect(fake.api.changeSecurityControl).toHaveBeenCalledWith("acme", "admin-step-up", { mode: "report", expectedVersion: 0 });
    expect(fake.toasts).toEqual(["Protection saved"]);
  });

  it("marks a loosening as needing approval, and refuses lifetimes that do not fit", async () => {
    await mount(<Controls />);
    await click("security-control-days");
    expect(byTestId("security-control-weaker-credential-lifetime")).toHaveLength(0);
    await type("security-control-max-ttl", "2");
    expect(text(one("security-control-weaker-credential-lifetime"))).toContain("asks for your passkey");
    await type("security-control-default-ttl", "99");
    expect(text(one("security-control-input-error"))).toContain("can't be more than the most you allow");
    expect(one("security-control-save-credential-lifetime").props.disabled).toBe(true);
  });

  it("reloads after a version conflict and says so", async () => {
    fake.api.changeSecurityControl = vi.fn(async () => {
      throw new VarlatchApiError(409, { code: "VERSION_CONFLICT", message: "stale", requestId: "req_1" });
    });
    await mount(<Controls />);
    const loads = (fake.api.listSecurityControls as ReturnType<typeof vi.fn>).mock.calls.length;
    await click("security-control-select-passkey-verification-report");
    await click("security-control-save-passkey-verification");
    expect(fake.toasts).toEqual(["Not saved"]);
    expect((fake.api.listSecurityControls as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(loads);
  });

  it("explains a refused enforce", async () => {
    fake.api.changeSecurityControl = vi.fn(async () => {
      throw new VarlatchApiError(422, { code: "CONTROL_MODE_UNAVAILABLE", message: "no", requestId: "req_1" });
    });
    await mount(<Controls />);
    await click("security-control-select-admin-step-up-report");
    await click("security-control-save-admin-step-up");
    expect(text(one("security-control-error-admin-step-up"))).toContain("This server can't turn this on yet");
  });

  it("says what enforcing passkey-verification does and how to get back in, and explains a refusal of your own sign-in (ADR-0054 Decision 7)", async () => {
    fake.api.listSecurityControls = vi.fn(async () => ({
      items: CONTROLS.map((c) => ({ ...c, availableModes: c.control === "passkey-verification" ? ["off", "report", "enforce"] : ["off", "report"] })),
      availableModes: ["off", "report"],
    }));
    fake.api.changeSecurityControl = vi.fn(async () => {
      throw new VarlatchApiError(403, {
        code: "PASSKEY_VERIFICATION_REQUIRED", message: "no", requestId: "req_1",
        details: { control: "passkey-verification", reason: "not-user-verified", change: "refused" },
      });
    });
    await mount(<Controls />);
    await click("security-control-select-passkey-verification-enforce");
    const note = text(one("security-control-enforce-note-passkey-verification"));
    expect(note).toContain("admins included");
    expect(note).toContain("Choose Only count first");
    expect(note).toContain("varlatch admin security reset");
    await click("security-control-save-passkey-verification");
    expect(fake.api.changeSecurityControl).toHaveBeenCalledWith("acme", "passkey-verification", { mode: "enforce", expectedVersion: 0 });
    expect(text(one("security-control-error-passkey-verification"))).toContain("Your own sign-in would be refused, so nothing was changed");
  });

  it("says what enforcing admin-step-up does and how to get back in (ADR-0054 step 4.9)", async () => {
    fake.api.listSecurityControls = vi.fn(async () => ({
      items: CONTROLS.map((c) => ({ ...c, availableModes: ["off", "report", "enforce"] })),
      availableModes: ["off", "report"],
    }));
    await mount(<Controls />);
    await click("security-control-select-admin-step-up-enforce");
    const note = text(one("security-control-enforce-note-admin-step-up"));
    expect(note).toContain("Each of these asks the person for a trusted passkey");
    expect(note).toContain("A machine can't give a passkey");
    expect(note).toContain("Choose Only count first");
    expect(note).toContain("varlatch admin security reset");
    await click("security-control-save-admin-step-up");
    expect(fake.api.changeSecurityControl).toHaveBeenCalledWith("acme", "admin-step-up", { mode: "enforce", expectedVersion: 0 });
  });

  it("shows a member the controls without anything to change", async () => {
    await mount(<Controls admin={false} />);
    expect(byTestId("security-control-admin-step-up")).toHaveLength(1);
    expect(byTestId("security-control-select-admin-step-up")).toHaveLength(0);
    expect(byTestId("security-control-default-ttl")).toHaveLength(0);
    expect(byTestId("security-control-days")).toHaveLength(0);
    expect(text(one("security-control-mode-credential-lifetime"))).toBe("Only count");
  });
});

describe("loosening through the dashboard", () => {
  it("opens the approval dialog, then saves the same change with the approval", async () => {
    const calls: { method: string; path: string; approval: string | null; body: unknown }[] = [];
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    const pending: Approval = {
      id: "apr_7",
      operation: "security_control.change",
      organization: { id: "org_1", slug: "acme", name: "Acme" },
      summary: { title: "Turn credential-lifetime off in Acme", changes: [{ field: "mode", from: "report", to: "off", loosens: true }] },
      state: "pending",
      closeReason: null,
      requestedBy: { credentialKind: "browser", client: "Firefox on Linux" },
      url: "https://varlatch.test/approve/apr_7",
      interval: 5,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 120_000).toISOString(),
      approvedAt: null,
      consumedAt: null,
      closedAt: null,
    };
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      const path = new URL(url).pathname;
      const method = init.method ?? "GET";
      const headers = (init.headers ?? {}) as Record<string, string>;
      calls.push({ method, path, approval: headers[APPROVAL_HEADER] ?? null, body: init.body ? JSON.parse(String(init.body)) : undefined });
      if (path === "/v1/meta") return json(200, { apiMajor: 1, serverVersion: "test", semanticsVersions: [], capabilities: ["security.controls"] });
      if (path === "/v1/organizations/acme/identities") return json(200, { items: PEOPLE, nextCursor: null });
      if (path === "/v1/organizations/acme/security/controls") return json(200, { items: CONTROLS, availableModes: ["off", "report"] });
      if (path === "/v1/organizations/acme/security/controls/credential-lifetime" && method === "PATCH") {
        if (headers[APPROVAL_HEADER] === "apr_7") return json(200, { control: { ...LIFETIME, mode: "off", version: 3 }, changed: true, loosened: true });
        return json(403, { error: { code: "STEP_UP_REQUIRED", message: "approval needed", requestId: "req_1", details: { approval: pending } } });
      }
      if (path === "/v1/me/approvals/apr_7/options") return json(200, { publicKey: { challenge: "c7" } });
      if (path === "/v1/me/approvals/apr_7/approve") return json(200, { ...pending, state: "approved" });
      return json(404, { error: { code: "RESOURCE_NOT_FOUND", message: "no route", requestId: "req_1" } });
    }) as unknown as typeof fetch;
    fake.api = new VarlatchClient({
      server: "https://varlatch.test",
      fetch: fetchImpl,
      onStepUp: (a) => (fake.setStepUpHandler.mock.calls.at(-1)?.[0] as (a: Approval) => Promise<boolean>)(a),
    }) as unknown as Record<string, unknown>;

    await mount(
      <ApprovalDialogProvider>
        <Controls />
      </ApprovalDialogProvider>,
    );
    await click("security-control-select-credential-lifetime-off");
    expect(text(one("security-control-save-credential-lifetime"))).toBe("Turn off");
    await act(async () => void one("security-control-save-credential-lifetime").props.onClick());
    await settle();
    expect(text(one("approval-dialog"))).toContain("Turn credential-lifetime off in Acme");
    await click("approval-approve");
    await settle();
    const patches = calls.filter((c) => c.method === "PATCH");
    expect(patches.map((c) => c.approval)).toEqual([null, "apr_7"]);
    expect(patches[1]!.body).toEqual({ mode: "off", expectedVersion: 2 });
    expect(byTestId("approval-dialog")).toHaveLength(0);
    expect(fake.toasts).toEqual(["Protection saved"]);
  });
});
