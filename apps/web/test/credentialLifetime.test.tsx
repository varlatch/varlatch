// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { VarlatchApiError } from "@varlatch/sdk";

/**
 * credential-lifetime in Access, Machines (ADR-0054 step 4.3): while the
 * Organization enforces it, a new token gets its default, and a lifetime
 * above the maximum is never sent. The server decides either way
 * (CREDENTIAL_LIFETIME_EXCEEDED). And what a new machine is given.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, ReturnType<typeof vi.fn>>, capabilities: [] as string[] }));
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
  });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {} }) }));
vi.mock("../src/features/projects/hooks", () => ({ useCapability: (c: string) => fake.capabilities.includes(c) }));
vi.mock("../src/features/access/shared", async (original) => {
  const { useQuery } = await import("@tanstack/react-query");
  return {
    ...(await original<typeof import("../src/features/access/shared")>()),
    useIdentities: (org: string | undefined) =>
      useQuery({ queryKey: ["identities", org], queryFn: () => fake.api.listIdentities!(org), enabled: Boolean(org) }),
  };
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
  usePrompt: () => async () => null,
}));

import { daysError, enforcedLifetime } from "../src/features/access/credentialLifetime";
import { MachinesTab } from "../src/features/access/MachinesTab";

const LIFETIMES = { defaultTtlSeconds: 3600, maxTtlSeconds: 86_400 };
const control = (mode: "off" | "report" | "enforce", config: typeof LIFETIMES | null = LIFETIMES) => ({
  control: "credential-lifetime" as const, mode, config, version: 1, changedAt: null, changedBy: null,
});

describe("the helpers", () => {
  it("find the lifetimes only while credential-lifetime is enforced", () => {
    expect(enforcedLifetime(undefined)).toBeNull();
    expect(enforcedLifetime({ items: [control("report")] })).toBeNull();
    expect(enforcedLifetime({ items: [control("off", null)] })).toBeNull();
    expect(enforcedLifetime({ items: [control("enforce")] })).toEqual(LIFETIMES);
  });

  it("take whole days, up to the organization's maximum", () => {
    expect(daysError("0", null)).toBe("A whole number of days, at least 1.");
    expect(daysError("1.5", null)).toBeDefined();
    expect(daysError("1", LIFETIMES)).toBeUndefined();
    expect(daysError("2", LIFETIMES)).toBe("This organization allows at most 1 day.");
    expect(daysError("3650", null)).toBeUndefined();
  });
});

let root: ReactTestRenderer;
const settle = async () => {
  for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
const byTestId = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");

async function openNewMachine() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MachinesTab org="acme" onGrant={() => {}} />
      </QueryClientProvider>,
    );
  });
  await settle();
  await act(async () => byTestId("new-machine")[0]!.props.onClick());
  await settle();
  await act(async () => byTestId("machine-name")[0]!.props.onChange({ target: { value: "deploy-bot" } }));
}
const chooser = (id: string) => root.root.find((n) => n.props["data-testid"] === id && Array.isArray(n.props.options));
const choose = async (id: string, value: string) => act(async () => chooser(id).props.onChange(value));
const offered = (id: string) => (chooser(id).props.options as { value: string }[]).map((o) => o.value);
const dialog = () => text(byTestId("new-machine-dialog")[0]!);
const createDisabled = () => byTestId("create-machine")[0]!.props.disabled as boolean;

beforeEach(() => {
  fake.capabilities = ["identity.lifecycle", "security.controls"];
  fake.api = {
    listIdentities: vi.fn(async () => ({ items: [], nextCursor: null })),
    listGrants: vi.fn(async () => ({ items: [], nextCursor: null })),
    listGroups: vi.fn(async () => ({ items: [], nextCursor: null })),
    listTeams: vi.fn(async () => ({ items: [], nextCursor: null })),
    listRoles: vi.fn(async () => ({ items: [], nextCursor: null })),
    listProjects: vi.fn(async () => ({ items: [{ id: "prj_1", slug: "shop", name: "Shop" }], nextCursor: null })),
    listEnvironments: vi.fn(async () => ({
      items: [
        { id: "env_prod", projectId: "prj_1", name: "production", tier: "production", parentEnvironmentId: null },
        { id: "env_pr", projectId: "prj_1", name: "pr-1", tier: "development", parentEnvironmentId: "env_dev" },
      ],
      nextCursor: null,
    })),
    createIdentity: vi.fn(async () => ({ id: "idn_new", name: "deploy-bot", kind: "service", credential: "vlt_once", credentialExpiresAt: null })),
    createGrant: vi.fn(async () => ({})),
    listSecurityControls: vi.fn(async () => ({ items: [control("enforce")], availableModes: ["off", "report"] })),
  };
});
afterEach(async () => {
  await act(async () => root?.unmount());
});

describe("New machine", () => {
  const create = async () => {
    await act(async () => byTestId("create-machine")[0]!.props.onClick());
    await settle();
  };

  it("offers the organization's default and nothing above its maximum while credential-lifetime is enforced", async () => {
    await openNewMachine();
    await choose("machine-project", "none");
    expect(fake.api.listSecurityControls).toHaveBeenCalledWith("acme");
    expect(dialog()).toContain("This organization allows at most 1 day.");
    expect(offered("machine-ttl")).toEqual(["none", "other"]);
    expect(createDisabled()).toBe(false);
    await choose("machine-ttl", "other");
    expect(createDisabled()).toBe(true);
    const days = (value: string) => act(async () => byTestId("machine-ttl-days")[0]!.props.onChange({ target: { value } }));
    await days("2");
    expect(createDisabled()).toBe(true);
    await days("1");
    await create();
    expect(fake.api.createIdentity).toHaveBeenCalledWith("acme", { name: "deploy-bot", kind: "service", credentialTtlSeconds: 86_400 });
  });

  it("leaves the default to the server, which knows it best", async () => {
    await openNewMachine();
    await choose("machine-project", "none");
    await create();
    expect(fake.api.createIdentity).toHaveBeenCalledWith("acme", { name: "deploy-bot", kind: "service" });
  });

  it("ends after 90 days unless someone says never, without the control or on a server that has none", async () => {
    fake.api.listSecurityControls = vi.fn(async () => ({ items: [control("report")], availableModes: ["off", "report"] }));
    await openNewMachine();
    await choose("machine-project", "none");
    await create();
    expect(fake.api.createIdentity).toHaveBeenLastCalledWith("acme", { name: "deploy-bot", kind: "service", credentialTtlSeconds: 90 * 86_400 });
    await act(async () => root.unmount());

    fake.capabilities = ["identity.lifecycle"];
    fake.api.listSecurityControls = vi.fn();
    await openNewMachine();
    await choose("machine-project", "none");
    expect(fake.api.listSecurityControls).not.toHaveBeenCalled();
    await choose("machine-ttl", "none");
    await create();
    expect(fake.api.createIdentity).toHaveBeenLastCalledWith("acme", { name: "deploy-bot", kind: "service" });
  });

  it("gives it what was chosen, and nothing by itself", async () => {
    await openNewMachine();
    // Not before someone said what it may read.
    expect(createDisabled()).toBe(true);
    await choose("machine-project", "prj_1");
    expect(createDisabled()).toBe(true);
    expect(offered("machine-environment")).toEqual(["env_prod", "all"]);
    await choose("machine-environment", "env_prod");
    await create();
    expect(fake.api.createGrant).toHaveBeenCalledWith("acme", {
      subjectIdentityId: "idn_new",
      scope: { kind: "environments", projectId: "prj_1", selector: { kind: "environments", environmentIds: ["env_prod"] } },
      actions: expect.arrayContaining(["config.value.read", "secret.use"]),
    });
    expect(text(byTestId("one-time-credential")[0]!)).toContain("vlt_once");
    expect(byTestId("credential-not-given")).toHaveLength(0);
  });

  it("still shows the token when the access was refused, and says so", async () => {
    fake.api.createGrant = vi.fn(async () => {
      throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Not allowed", requestId: "r" });
    });
    await openNewMachine();
    await choose("machine-project", "prj_1");
    await choose("machine-environment", "all");
    await create();
    expect(text(byTestId("one-time-credential")[0]!)).toContain("vlt_once");
    expect(text(byTestId("credential-not-given")[0]!)).toContain("Not allowed");
    expect(byTestId("credential-grant")).toHaveLength(1);
  });

  it("does not claim it can read nothing when the answer never arrived", async () => {
    fake.api.createGrant = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    await openNewMachine();
    await choose("machine-project", "prj_1");
    await choose("machine-environment", "all");
    await create();
    const said = text(byTestId("one-time-credential")[0]!);
    expect(said).toContain("vlt_once");
    expect(said).toContain("may or may not have");
    expect(said).not.toContain("can't read anything");
    expect(byTestId("credential-grant")).toHaveLength(0);
  });

  it("offers no environment, not even all of them, while the list could not be loaded", async () => {
    fake.api.listEnvironments = vi.fn(async () => {
      throw new Error("Network error");
    });
    await openNewMachine();
    await choose("machine-project", "prj_1");
    await settle();
    expect(chooser("machine-environment").props.disabled).toBe(true);
    expect(text(byTestId("machine-choices-failed")[0]!)).toContain("Could not load the environments.");
  });

  it("waits for the organization's rule before a token can be asked for", async () => {
    fake.api.listSecurityControls = vi.fn(() => new Promise(() => {}));
    await openNewMachine();
    await choose("machine-project", "none");
    expect(createDisabled()).toBe(true);
  });
});
