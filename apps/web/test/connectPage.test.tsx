// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { allByTestId, apiError, clickTestId, createTestQueryClient, flush, oneByTestId, textOfNode } from "./harness";

/**
 * Connecting an app (/connect): nothing is asked or answered for an app the
 * operator did not name; the app's suggestion is only a first choice; the
 * server's sealed answer goes back to exactly the named address, in its
 * fragment, with the app's own state.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, ReturnType<typeof vi.fn>>, replace: vi.fn(), keep: vi.fn() }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { protocol: "https:", hostname: "varlatch.test", origin: "https://varlatch.test", replace: (to: string) => fake.replace(to) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, identityId: "idn_ann" }) }));
vi.mock("../src/shell/BrandMark", () => ({ BrandMark: () => null }));
vi.mock("../src/shell/AuthScreens", () => ({
  CenteredCard: ({ children, testId }: { children: React.ReactNode; testId?: string }) => <main data-testid={testId}>{children}</main>,
}));
vi.mock("../src/shell/Shell", () => ({
  NewOrgDialog: (p: { open: boolean; suggested?: string; onCreated: (slug: string, made: unknown) => void }) => (p.open ? <button data-testid="made-org" title={p.suggested} onClick={() => p.onCreated("mine", { slug: "mine", name: "Mine" })} /> : null),
}));
vi.mock("../src/components/Select", () => ({ Select: (p: Record<string, unknown>) => <select {...p} /> }));

import { ConnectPage } from "../src/features/connect/ConnectPage";
import { connectRequest } from "../src/features/connect/request";

const APP = "https://apps.example.com/connect/done";
const asked = { return_to: APP, label: "acme/shop/production", key: "k".repeat(1622), state: "s1", organization: "acme", project: "shop", environment: "production" };
const hash = (change: Partial<typeof asked> = {}) => `#${new URLSearchParams({ ...asked, ...change })}`;
const page = (items: unknown[]) => Promise.resolve({ items, nextCursor: null });

let root: ReactTestRenderer;
async function mount(at: string) {
  await act(async () => {
    root = create(
      <QueryClientProvider client={createTestQueryClient()}>
        <MemoryRouter initialEntries={[`/connect${at}`]}>
          <ConnectPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await flush(8);
}
const choose = async (id: string, value: string) => {
  await act(async () => (oneByTestId(root, id).props.onChange as (v: string) => void)(value));
  await flush(6);
};
const shown = () => textOfNode(oneByTestId(root, "connect-page"));

beforeEach(() => {
  fake.replace.mockReset();
  fake.api = {
    listConnectApps: vi.fn(() => page([{ returnTo: APP }])),
    listOrganizations: vi.fn(() => page([{ slug: "acme", name: "Acme" }, { slug: "other", name: "Other" }])),
    listProjects: vi.fn((org: string) => page(org === "acme" ? [{ slug: "shop", name: "Shop" }, { slug: "blog", name: "Blog" }] : [{ slug: "shop", name: "Shop" }])),
    listEnvironments: vi.fn(() => page([{ name: "production" }, { name: "staging" }])),
    createProject: vi.fn(() => Promise.resolve({})),
    createEnvironment: vi.fn(() => Promise.resolve({})),
    connectApp: vi.fn((organization: string, project: string, environment: string) =>
      Promise.resolve({ organization, project, environment, sealed: "c2VhbGVk", credentialExpiresAt: null, identityId: "idn_1", credentialId: "crd_1" }),
    ),
  };
});

describe("connecting an app", () => {
  it("goes back to the app with what the server sealed", async () => {
    await mount(hash());
    expect(shown()).toContain("Connect apps.example.com?");
    expect(textOfNode(oneByTestId(root, "connect-label"))).toBe("acme/shop/production");
    await clickTestId(root, "connect-approve");
    expect(fake.api.connectApp).toHaveBeenCalledExactlyOnceWith("acme", "shop", "production", { returnTo: APP, label: asked.label, publicKey: asked.key });
    expect(fake.replace).toHaveBeenCalledExactlyOnceWith(`${APP}#state=s1&organization=acme&project=shop&environment=production&sealed=c2VhbGVk&expires=`);
  });

  it("asks for entry links only when the app did, and says so", async () => {
    await mount(hash());
    expect(shown()).toContain("It cannot change anything.");
    await mount(`${hash()}&entry_links=1`);
    expect(shown()).toContain("send people of the organization to a page here");
    await clickTestId(root, "connect-approve");
    expect(fake.api.connectApp).toHaveBeenCalledExactlyOnceWith("acme", "shop", "production", { returnTo: APP, label: asked.label, publicKey: asked.key, entryLinks: true });
    expect(fake.replace).toHaveBeenCalledExactlyOnceWith(`${APP}#state=s1&organization=acme&project=shop&environment=production&sealed=c2VhbGVk&expires=&entry_links=1`);
  });

  describe("where values are still missing", () => {
    beforeEach(() => {
      vi.stubGlobal("window", { addEventListener: () => {} });
      vi.stubGlobal("sessionStorage", { getItem: () => null, setItem: fake.keep, removeItem: () => {} });
      fake.keep.mockReset();
      fake.api.listProjects = vi.fn(() => page([{ slug: "shop", name: "Shop", activeContractRevisionId: "rev_1" }]));
      fake.api.getActiveContract = vi.fn(() =>
        Promise.resolve({ id: "rev_1", semanticsVersion: 3, contract: { items: ["MAIL_KEY", "DATABASE_URL"].map((name) => ({ name, type: "string", sensitive: true, required: { kind: "always" } })) } }),
      );
      fake.api.effectiveConfiguration = vi.fn(() => Promise.resolve({ items: [{ name: "DATABASE_URL", sensitive: true, source: "self", versionId: "ver_1", value: null }] }));
    });
    const answer = `${APP}#state=s1&organization=acme&project=shop&environment=production&sealed=c2VhbGVk&expires=`;

    it("names them after the approval, and goes back when told to", async () => {
      await mount(hash());
      await clickTestId(root, "connect-approve");
      expect(fake.replace).not.toHaveBeenCalled();
      expect(shown()).toContain("one value is missing");
      expect(textOfNode(oneByTestId(root, "connect-lacking"))).toContain("MAIL_KEY");
      expect(shown()).not.toContain("DATABASE_URL");
      expect(JSON.parse(fake.keep.mock.calls[0]![1] as string)).toEqual({
        identityId: "idn_ann", org: "acme", project: "shop", environments: ["production"], returnTo: APP, address: answer, until: expect.any(Number) });
      await clickTestId(root, "connect-back");
      expect(fake.replace).toHaveBeenCalledExactlyOnceWith(answer);
    });

    it("goes straight back when that can't be found out", async () => {
      fake.api.effectiveConfiguration = vi.fn(() => Promise.reject(apiError(403, "PERMISSION_DENIED")));
      await mount(hash());
      await clickTestId(root, "connect-approve");
      expect(fake.replace).toHaveBeenCalledExactlyOnceWith(answer);
    });

    it("doesn't send anyone to add them when the answer could get lost", async () => {
      fake.keep.mockImplementation(() => {
        throw new Error("no storage");
      });
      await mount(hash());
      await clickTestId(root, "connect-approve");
      expect(allByTestId(root, "connect-add-values")).toHaveLength(0);
      expect(allByTestId(root, "connect-back").length).toBeGreaterThan(0);
    });
  });

  it("lets the person choose another place, and forgets what was below it", async () => {
    await mount(hash());
    await choose("connect-project", "blog");
    await choose("connect-environment", "staging");
    await clickTestId(root, "connect-approve");
    expect(fake.api.connectApp).toHaveBeenLastCalledWith("acme", "blog", "staging", expect.anything());
  });

  it("chooses nothing that isn't there", async () => {
    await mount(hash({ organization: "secret-org" }));
    expect(oneByTestId(root, "connect-organization").props.value).toBe("");
    expect(fake.api.listProjects).not.toHaveBeenCalled();
    expect(oneByTestId(root, "connect-approve").props.disabled).toBe(true);
  });

  it("asks nothing for an app the operator did not name", async () => {
    for (const to of ["https://evil.example/connect/done", `${APP}/more`, `${APP}?x`, "javascript:alert(1)"]) {
      await mount(hash({ return_to: to }));
      expect(textOfNode(oneByTestId(root, "connect-problem"))).toContain("This app may not ask for access");
      expect(allByTestId(root, "connect-approve")).toHaveLength(0);
    }
    fake.api.listConnectApps = vi.fn(() => Promise.reject(apiError(404, "RESOURCE_NOT_FOUND")));
    await mount(hash());
    expect(shown()).toContain("This app may not ask for access");
    expect(fake.replace).not.toHaveBeenCalled();
    expect(fake.api.listOrganizations).not.toHaveBeenCalled();
  });

  it("goes back without anything when the person cancels", async () => {
    await mount(hash());
    await clickTestId(root, "connect-cancel");
    expect(fake.api.connectApp).not.toHaveBeenCalled();
    expect(fake.replace).toHaveBeenCalledExactlyOnceWith(`${APP}#state=s1&error=cancelled`);
  });

  it("stays, and says why, when it was refused or not approved", async () => {
    fake.api.connectApp!.mockRejectedValueOnce(apiError(403, "PERMISSION_DENIED")).mockRejectedValueOnce(apiError(403, "STEP_UP_REQUIRED"));
    await mount(hash());
    await clickTestId(root, "connect-approve");
    expect(textOfNode(oneByTestId(root, "connect-error"))).toBe("Only an admin of this organization can connect an app to it. Nothing changed.");
    await clickTestId(root, "connect-approve");
    expect(textOfNode(oneByTestId(root, "connect-error"))).toContain("it was not given");
    expect(fake.replace).not.toHaveBeenCalled();
    expect(oneByTestId(root, "connect-approve").props.disabled).toBe(false);
  });
});

const options = (id: string) => (oneByTestId(root, id).props.options as { value: string; label: string }[]).map((o) => o.label);

describe("making what isn't there yet", () => {
  it("chooses the new project the app asked for, says what it makes, and makes it only on approval", async () => {
    await mount(hash({ project: "news" }));
    expect(options("connect-project")).toEqual(["Shop", "Blog", "Create project news"]);
    expect(oneByTestId(root, "connect-project").props.value).toBe("+new");
    expect(textOfNode(oneByTestId(root, "connect-new"))).toContain("project news with environment production");
    expect(textOfNode(oneByTestId(root, "connect-new"))).toContain("members see the names of what you add, not the values");
    expect(fake.api.listEnvironments).not.toHaveBeenCalled();
    expect(fake.api.createProject).not.toHaveBeenCalled();
    await clickTestId(root, "connect-approve");
    expect(fake.api.createProject).toHaveBeenCalledExactlyOnceWith("acme", { slug: "news", name: "news", contractAuthority: "managed" });
    expect(fake.api.createEnvironment).toHaveBeenCalledExactlyOnceWith("acme", "news", { name: "production", tier: "production" });
    expect(fake.api.connectApp).toHaveBeenCalledExactlyOnceWith("acme", "news", "production", expect.anything());
    expect(fake.replace.mock.calls[0]![0]).toContain("project=news&environment=production");
  });

  it("never takes another environment than the app asked for", async () => {
    await mount(hash({ environment: "preview" }));
    expect(options("connect-environment")).toEqual(["production", "staging", "Create environment preview"]);
    expect(oneByTestId(root, "connect-environment").props.value).toBe("");
    expect(oneByTestId(root, "connect-approve").props.disabled).toBe(true);
    await choose("connect-environment", "+new");
    await clickTestId(root, "connect-approve");
    expect(fake.api.createProject).not.toHaveBeenCalled();
    expect(fake.api.createEnvironment).toHaveBeenCalledExactlyOnceWith("acme", "shop", { name: "preview", tier: "development" });
    expect(fake.api.connectApp).toHaveBeenCalledExactlyOnceWith("acme", "shop", "preview", expect.anything());
  });

  it("asks again for something new when the place above it changes", async () => {
    await mount(hash({ project: "news", environment: "preview" }));
    await choose("connect-organization", "other");
    expect(oneByTestId(root, "connect-project").props.value).toBe("+new");
    await choose("connect-project", "shop");
    await choose("connect-environment", "+new");
    expect(oneByTestId(root, "connect-approve").props.disabled).toBe(false);
    await choose("connect-organization", "acme");
    expect(oneByTestId(root, "connect-environment").props.value).toBe("");
    expect(oneByTestId(root, "connect-approve").props.disabled).toBe(true);
  });

  it("says who can read a new environment, also when its project is new", async () => {
    await mount(hash({ project: "news", environment: "preview" }));
    await choose("connect-project", "+new");
    expect(textOfNode(oneByTestId(root, "connect-new"))).toContain("tier development: everyone in the organization except viewers can read and change");
    await mount(hash({ environment: "staging-2" }));
    await choose("connect-environment", "+new");
    expect(textOfNode(oneByTestId(root, "connect-new"))).toContain("tier production");
  });

  it("goes on when something was made and only the answer got lost", async () => {
    const projects = [{ slug: "shop", name: "Shop" }];
    fake.api.listProjects = vi.fn(() => page([...projects]));
    fake.api.listEnvironments = vi.fn(() => page([]));
    fake.api.createProject = vi.fn(() => (projects.push({ slug: "news", name: "news" }), Promise.reject(new Error("Failed to fetch"))));
    await mount(hash({ project: "news" }));
    await choose("connect-project", "+new");
    await clickTestId(root, "connect-approve");
    await flush(6);
    expect(options("connect-project")).toEqual(["Shop", "news"]);
    await choose("connect-project", "news");
    await choose("connect-environment", "+new");
    await clickTestId(root, "connect-approve");
    expect(fake.api.createProject).toHaveBeenCalledTimes(1);
    expect(fake.api.connectApp).toHaveBeenCalledExactlyOnceWith("acme", "news", "production", expect.anything());
  });

  it("treats a new environment as production, unless its name says otherwise", async () => {
    for (const [environment, tier] of [["prod", "production"], ["live", "production"], ["staging-2", "production"], ["test", "development"]]) {
      fake.api.createEnvironment!.mockClear();
      await mount(hash({ environment: environment! }));
      await choose("connect-environment", "+new");
      await clickTestId(root, "connect-approve");
      expect(fake.api.createEnvironment).toHaveBeenCalledExactlyOnceWith("acme", "shop", { name: environment, tier });
    }
  });

  it("offers nothing that is there, or that can't be made", async () => {
    await mount(hash());
    expect(options("connect-project")).toEqual(["Shop", "Blog"]);
    expect(options("connect-environment")).toEqual(["production", "staging"]);
    for (const bad of [{ project: "News!" }, { project: "+new" }, { project: "" }, { project: "news", environment: "a/b" }, { project: "news", environment: "" }]) {
      await mount(hash(bad));
      expect(options("connect-project"), JSON.stringify(bad)).toEqual(["Shop", "Blog"]);
      expect(oneByTestId(root, "connect-project").props.value).toBe("");
    }
  });

  it("says what is there already when it wasn't approved, and goes on from there", async () => {
    const projects = [{ slug: "shop", name: "Shop" }];
    const environments: { name: string }[] = [];
    fake.api.listProjects = vi.fn(() => page([...projects]));
    fake.api.listEnvironments = vi.fn(() => page([...environments]));
    fake.api.createProject = vi.fn((_: string, p: { slug: string }) => Promise.resolve(projects.push({ slug: p.slug, name: p.slug })));
    fake.api.createEnvironment = vi.fn((_org: string, _project: string, e: { name: string }) => Promise.resolve(environments.push({ name: e.name })));
    fake.api.createEnvironment.mockRejectedValueOnce(apiError(429, "RATE_LIMITED"));
    fake.api.connectApp!.mockRejectedValueOnce(apiError(403, "STEP_UP_REQUIRED"));
    await mount(hash({ project: "news" }));
    await choose("connect-project", "+new");

    await clickTestId(root, "connect-approve");
    expect(textOfNode(oneByTestId(root, "connect-error"))).toContain("The new project news is there now, and empty.");
    expect(fake.api.connectApp).not.toHaveBeenCalled();
    expect(oneByTestId(root, "connect-project").props.value).toBe("news");
    expect(oneByTestId(root, "connect-environment").props.value).toBe("+new");

    await clickTestId(root, "connect-approve");
    const text = textOfNode(oneByTestId(root, "connect-error"));
    expect(text).toContain("The app isn't connected");
    expect(text).toContain("The new environment production is there now, and empty.");
    expect(text).not.toContain("Nothing changed");
    expect(oneByTestId(root, "connect-environment").props.value).toBe("production");

    await clickTestId(root, "connect-approve");
    expect(fake.api.createProject).toHaveBeenCalledTimes(1);
    expect(fake.api.createEnvironment).toHaveBeenCalledTimes(2);
    expect(fake.api.connectApp).toHaveBeenCalledTimes(2);
    expect(fake.replace).toHaveBeenCalledTimes(1);
  });
});

describe("somebody without an organization", () => {
  it("can create one here, and goes on with what the app suggested", async () => {
    const organizations: { slug: string; name: string }[] = [];
    fake.api.listOrganizations = vi.fn(() => page([...organizations]));
    fake.api.listProjects = vi.fn(() => page([]));
    await mount(hash({ organization: "secret-org" }));
    expect(textOfNode(oneByTestId(root, "connect-no-organization"))).toContain("ask an admin there to invite you");
    expect(oneByTestId(root, "connect-organization").props.disabled).toBe(true);
    expect(allByTestId(root, "made-org")).toHaveLength(0);

    await clickTestId(root, "connect-create-organization");
    organizations.push({ slug: "mine", name: "Mine" });
    await clickTestId(root, "made-org");
    await flush(8);
    expect(allByTestId(root, "connect-no-organization")).toHaveLength(0);
    expect(oneByTestId(root, "connect-organization").props.value).toBe("mine");
    expect(options("connect-project")).toEqual(["Create project shop"]);
    expect(oneByTestId(root, "connect-project").props.value).toBe("+new");
    await clickTestId(root, "connect-approve");
    expect(fake.api.connectApp).toHaveBeenCalledExactlyOnceWith("mine", "shop", "production", expect.anything());
  });

  it("isn't asked to create another one when the list can't be loaded again", async () => {
    fake.api.listOrganizations = vi.fn(() => Promise.reject(new Error("Failed to fetch")));
    fake.api.listOrganizations.mockImplementationOnce(() => page([]));
    fake.api.listProjects = vi.fn(() => page([]));
    await mount(hash());
    await clickTestId(root, "connect-create-organization");
    await clickTestId(root, "made-org");
    await flush(8);
    expect(fake.api.listOrganizations.mock.calls.length).toBeGreaterThan(1);
    expect(allByTestId(root, "connect-no-organization")).toHaveLength(0);
    expect(oneByTestId(root, "connect-organization").props.value).toBe("mine");
    expect(options("connect-project")).toEqual(["Create project shop"]);
  });

  it("isn't told so before the list is there, or when it could not be loaded", async () => {
    fake.api.listOrganizations = vi.fn(() => new Promise(() => {}));
    await mount(hash());
    expect(allByTestId(root, "connect-no-organization")).toHaveLength(0);
    fake.api.listOrganizations = vi.fn(() => Promise.reject(new Error("Failed to fetch")));
    await mount(hash());
    expect(allByTestId(root, "connect-no-organization")).toHaveLength(0);
    expect(textOfNode(oneByTestId(root, "connect-error"))).toBe("Failed to fetch");
  });

  it("hears where to go when there is no project and the app suggests none", async () => {
    fake.api.listProjects = vi.fn(() => page([]));
    await mount(hash({ project: "" }));
    expect(textOfNode(oneByTestId(root, "connect-no-project"))).toContain("start again from apps.example.com");
    await mount(hash());
    expect(allByTestId(root, "connect-no-project")).toHaveLength(0);
  });
});

const encode = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const use = (environment: string) => ({ environment, runIdClaim: "job", machines: { issuer: "https://apps.example.com", subject: "machine:*", claims: { environment } } });
const access = { app: { issuer: "https://apps.example.com", subject: "workspace:w1" }, entryLinks: true, uses: [use("invoices"), use("shop-login")] };
const tokens = (change: Record<string, string> = {}) => `#${new URLSearchParams({ return_to: APP, label: "workspace one", state: "s1", project: "apps", access: encode(access), ...change })}`;

describe("an app that signs in with its own tokens", () => {
  const answer = { organization: "acme", project: "apps", audience: "https://varlatch.test/organizations/acme", identityId: "idn_1", connection: "con_é", uses: [] };
  beforeEach(() => {
    fake.api.listOrganizations = vi.fn(() => page([{ slug: "acme", name: "Acme" }]));
    fake.api.connectAppWithTokens = vi.fn(() => Promise.resolve(answer));
  });

  it("gets a new, empty place of its own with one confirmation", async () => {
    await mount(tokens());
    expect(oneByTestId(root, "connect-organization").props.value).toBe("acme");
    expect(oneByTestId(root, "connect-project").props.value).toBe("+new");
    expect(shown()).toContain("The machine that uses a secret does get its value.");
    expect(shown()).toContain("send people here to a page where they fill in or change one themselves");
    expect(textOfNode(oneByTestId(root, "connect-places"))).toContain("project apps with environments invoices, shop-login, empty");
    expect(fake.api.createProject).not.toHaveBeenCalled();
    await clickTestId(root, "connect-approve");
    expect(fake.api.createProject).toHaveBeenCalledExactlyOnceWith("acme", { slug: "apps", name: "apps", contractAuthority: "managed" });
    expect(fake.api.createEnvironment!.mock.calls.map((c) => c[2])).toEqual([{ name: "invoices", tier: "production" }, { name: "shop-login", tier: "production" }]);
    expect(fake.api.connectAppWithTokens).toHaveBeenCalledExactlyOnceWith("acme", "apps", { returnTo: APP, label: "workspace one", ...access });
    expect(fake.api.connectApp).not.toHaveBeenCalled();
    const to = String(fake.replace.mock.calls[0]![0]);
    expect(to.startsWith(`${APP}#state=s1&answer=`)).toBe(true);
    expect(JSON.parse(Buffer.from(new URLSearchParams(to.split("#")[1]).get("answer")!, "base64url").toString())).toEqual(answer);
  });

  it("can use an environment that is there, and each only once", async () => {
    await mount(tokens());
    await choose("connect-project", "shop");
    expect(oneByTestId(root, "connect-environment-0").props.value).toBe("+new");
    await choose("connect-environment-0", "production");
    await choose("connect-environment-1", "production");
    expect(allByTestId(root, "connect-twice")).toHaveLength(1);
    expect(oneByTestId(root, "connect-approve").props.disabled).toBe(true);
    await choose("connect-environment-1", "staging");
    expect(textOfNode(oneByTestId(root, "connect-places"))).toContain("every secret in production, staging, now and later");
    await clickTestId(root, "connect-approve");
    expect(fake.api.createEnvironment).not.toHaveBeenCalled();
    expect(fake.api.connectAppWithTokens).toHaveBeenCalledExactlyOnceWith("acme", "shop", {
      returnTo: APP, label: "workspace one", ...access, uses: [{ ...access.uses[0], environment: "production" }, { ...access.uses[1], environment: "staging" }],
    });
  });

  it("goes on from what was made when it wasn't approved", async () => {
    const projects: { slug: string; name: string }[] = [];
    const environments: { name: string }[] = [];
    fake.api.listProjects = vi.fn(() => page([...projects]));
    fake.api.listEnvironments = vi.fn(() => page([...environments]));
    fake.api.createProject = vi.fn((_: string, p: { slug: string }) => Promise.resolve(projects.push({ slug: p.slug, name: p.slug })));
    fake.api.createEnvironment = vi.fn((_o: string, _p: string, e: { name: string }) => Promise.resolve(environments.push({ name: e.name })));
    fake.api.connectAppWithTokens!.mockRejectedValueOnce(apiError(403, "STEP_UP_REQUIRED"));
    await mount(tokens());
    await clickTestId(root, "connect-approve");
    await flush(8);
    const text = textOfNode(oneByTestId(root, "connect-error"));
    expect(text).toContain("Made already, and empty: project apps, environment invoices, environment shop-login.");
    expect(text).not.toContain("Nothing changed");
    expect(fake.replace).not.toHaveBeenCalled();
    await clickTestId(root, "connect-approve");
    expect(fake.api.createProject).toHaveBeenCalledTimes(1);
    expect(fake.api.createEnvironment).toHaveBeenCalledTimes(2);
    expect(fake.replace).toHaveBeenCalledTimes(1);
  });

  it("chooses no organization when there are several and none was named", async () => {
    fake.api.listOrganizations = vi.fn(() => page([{ slug: "acme", name: "Acme" }, { slug: "other", name: "Other" }]));
    await mount(tokens());
    expect(oneByTestId(root, "connect-organization").props.value).toBe("");
    expect(oneByTestId(root, "connect-approve").props.disabled).toBe(true);
  });

  it("asks nothing for an app the operator did not name", async () => {
    await mount(tokens({ return_to: "https://evil.example/connect/done" }));
    expect(shown()).toContain("This app may not ask for access");
  });

  it("is asked for plainly, or not at all", () => {
    expect(connectRequest(tokens())?.access).toEqual(access);
    for (const bad of [
      { key: "k" }, { environment: "production" }, { access: "" }, { access: "e30" }, { access: "!" }, { access: encode({ ...access, uses: [] }) }, { access: encode({ ...access, more: 1 }) },
      { access: encode({ ...access, uses: [use("a"), use("a")] }) }, { access: encode({ ...access, uses: [use("a/b")] }) }, { access: encode({ ...access, entryLinks: "yes" }) },
      { access: encode({ ...access, app: { issuer: "https://apps.example.com" } }) }, { access: encode({ ...access, app: { ...access.app, claims: { a: 1 } } }) },
    ]) {
      expect(connectRequest(tokens(bad as Record<string, string>)), JSON.stringify(bad)).toBeNull();
    }
  });
});

describe("a request", () => {
  it("is complete and plain, or none at all", () => {
    expect(connectRequest(hash())).not.toBeNull();
    for (const bad of [{ label: "" }, { label: "shop‮(approved)" }, { label: "x".repeat(101) }, { key: "" }, { key: "a+b" }, { state: "" }, { state: "a&b" }, { return_to: "" }]) {
      expect(connectRequest(hash(bad)), JSON.stringify(bad)).toBeNull();
    }
    expect(connectRequest(`${hash()}&label=another`)).toBeNull();
    expect(connectRequest("")).toBeNull();
  });
});
