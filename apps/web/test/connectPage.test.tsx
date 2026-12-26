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

const fake = vi.hoisted(() => ({ api: {} as Record<string, ReturnType<typeof vi.fn>>, replace: vi.fn() }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { protocol: "https:", hostname: "varlatch.test", origin: "https://varlatch.test", replace: (to: string) => fake.replace(to) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/shell/BrandMark", () => ({ BrandMark: () => null }));
vi.mock("../src/shell/AuthScreens", () => ({
  CenteredCard: ({ children, testId }: { children: React.ReactNode; testId?: string }) => <main data-testid={testId}>{children}</main>,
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
