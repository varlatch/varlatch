// SPDX-License-Identifier: AGPL-3.0-or-later
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const fake = vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  return { api: { listOidcBindings: vi.fn(), createOidcBinding: vi.fn(), revokeOidcBinding: vi.fn() } };
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {} }) }));
vi.mock("../src/components/Dialog", () => ({ Dialog: () => null, useConfirm: () => async () => true, usePrompt: () => async () => null }));
vi.mock("../src/features/projects/hooks", () => ({ useCapability: () => true }));

import { OidcBindings, typedClaims } from "../src/features/access/MachinesTab";

/** A binding's claims and limits (ADR-0060), as the dashboard's form sends them. */

let root: ReactTestRenderer;
const settle = () => act(async () => void (await new Promise((r) => setTimeout(r, 0))));
const mount = async (kind: string) => {
  await act(async () => {
    root = create(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <OidcBindings org="acme" identity={{ id: "idn_1", name: "machines", kind } as never} />
      </QueryClientProvider>,
    );
  });
  await settle();
  await act(async () => one("add-oidc-binding").props.onClick());
};
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const one = (id: string) => all(id)[0]!;
const type = (id: string, value: string) => act(async () => one(id).props.onChange({ target: { value } }));
const tick = (id: string) => act(async () => one(id).props.onChange({ target: { checked: true } }));
const send = async () => {
  await act(async () => root.root.findByType("form").props.onSubmit({ preventDefault: () => {} }));
  await settle();
};
const place = async () => {
  await type("oidc-issuer", "https://tokens.example.com");
  await type("oidc-subject", "machine:*");
};
const sent = { issuer: "https://tokens.example.com", audience: "varlatch", subject: "machine:*" };

beforeEach(() => {
  fake.api.listOidcBindings.mockResolvedValue({ items: [], nextCursor: null });
  fake.api.createOidcBinding.mockReset().mockResolvedValue({});
});
afterEach(() => act(async () => root.unmount()));

describe("a new binding", () => {
  it("of a broker can be limited to the capabilities of one run", async () => {
    await mount("broker");
    await place();
    await type("oidc-claims", '{"workspace": "w1"}');
    await tick("oidc-exercise-only");
    await type("oidc-run-claim", "job_id");
    expect(all("oidc-single-exchange")).toEqual([]);
    await send();
    expect(fake.api.createOidcBinding).toHaveBeenCalledWith("acme", "idn_1", { ...sent, claims: { workspace: "w1" }, exerciseOnly: true, runIdClaim: "job_id" });
  });
  it("of another machine can take each token once, and says nothing it wasn't told", async () => {
    await mount("ci");
    expect(all("oidc-exercise-only")).toEqual([]);
    await place();
    await send();
    expect(fake.api.createOidcBinding).toHaveBeenLastCalledWith("acme", "idn_1", sent);
    await act(async () => one("add-oidc-binding").props.onClick());
    await place();
    await tick("oidc-single-exchange");
    await send();
    expect(fake.api.createOidcBinding).toHaveBeenLastCalledWith("acme", "idn_1", { ...sent, singleExchange: true });
  });
  it("isn't sent without the claims somebody mistyped", async () => {
    await mount("ci");
    await place();
    await type("oidc-claims", '{"workspace": 1}');
    expect(one("create-oidc-binding").props.disabled).toBe(true);
    await send();
    expect(fake.api.createOidcBinding).not.toHaveBeenCalled();
    expect([typedClaims(" "), typedClaims("{}"), typedClaims('{"a":"b"}')]).toEqual([undefined, undefined, { a: "b" }]);
    for (const bad of ["x", "[]", "null", '"a"', '{"a":null}']) expect(typedClaims(bad)).toBeInstanceOf(Error);
  });
});
