// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
vi.hoisted(() => {
  vi.stubGlobal("location", { origin: "https://varlatch.example", hostname: "varlatch.example" });
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
});
vi.mock("better-auth/client", () => ({ createAuthClient: () => ({ signOut: async () => {}, signIn: { passkey: async () => ({}) } }) }));
vi.mock("@better-auth/passkey/client", () => ({ passkeyClient: () => ({}) }));
import { SessionProvider, useSession } from "../src/lib/session";
import { SESSION_SCOPE, ViewScope } from "../src/lib/orgView";
let state: ReturnType<typeof useSession>;
let root: ReactTestRenderer;
const probe = () => { state = useSession(); return null; };
async function mount() {
  const client = new QueryClient();
  await act(async () => {
    root = create(<QueryClientProvider client={client}><SessionProvider>{React.createElement(probe)}</SessionProvider></QueryClientProvider>);
  });
  return client;
}
afterEach(async () => { if (root) await act(async () => root.unmount()); vi.unstubAllGlobals(); });
it("clears cached data on logout and rejects a late response from the old identity", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { origin: "https://varlatch.example" });
  let resolve!: (r: Response) => void;
  vi.stubGlobal("fetch", async (url: unknown) => String(url).includes("varlatch-token")
    ? Response.json({ token: "old-token", identityId: "old-id" })
    : new Promise<Response>(r => { resolve = r; }));
  const client = await mount();
  client.setQueryData(["values"], "private old values");
  const pending = state.api.listOrganizations();
  const denied = expect(pending).rejects.toMatchObject({ name: "AbortError" });
  await act(async () => state.signOut());
  expect(client.getQueryCache().getAll()).toHaveLength(0);
  expect(state.needsAuth).toBe(true);
  resolve(Response.json({ items: [{ id: "old-org" }] }));
  await denied;
});
it("clears caches when a silent refresh discovers a different identity", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { origin: "https://varlatch.example" });
  let exchanges = 0;
  vi.stubGlobal("fetch", async (url: unknown) => String(url).includes("varlatch-token")
    ? Response.json({ token: "token", identityId: ++exchanges === 1 ? "first" : "second" })
    : new Response(null, { status: 401 }));
  const client = await mount();
  client.setQueryData(["values"], "first identity values");
  await act(async () => { await expect(state.api.listOrganizations()).rejects.toMatchObject({ name: "AbortError" }); });
  expect(state.identityId).toBe("second");
  expect(client.getQueryCache().getAll()).toHaveLength(0);
});
it("shows maintenance, never sign-in, when the session exchange answers MAINTENANCE (ADR-0036 D6)", async () => {
  vi.useFakeTimers();
  try {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    vi.stubGlobal("location", { origin: "https://varlatch.example" });
    let open = false;
    vi.stubGlobal("fetch", async (url: unknown) => {
      if (!String(url).includes("varlatch-token")) return Response.json({ items: [] });
      return open
        ? Response.json({ token: "token", identityId: "me" })
        : Response.json({ error: { code: "MAINTENANCE", message: "Installation maintenance; retry later", requestId: "r" } },
            { status: 503, headers: { "Retry-After": "2" } });
    });
    await mount();
    expect(state.maintenance).toBe(true);
    expect(state.needsAuth).toBe(false);
    expect(state.identityId).toBeNull();
    // The exchange retries on its own once the window ends.
    open = true;
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    expect(state.identityId).toBe("me");
    expect(state.maintenance).toBe(false);
    expect(state.needsAuth).toBe(false);
  } finally { vi.useRealTimers(); }
});
it("notes a refusal by passkey-verification, offers to sign in again, and forgets it after a new sign-in (ADR-0054 Decision 7)", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { origin: "https://varlatch.example", hostname: "varlatch.example" });
  let exchanges = 0;
  vi.stubGlobal("fetch", async (url: unknown) => {
    if (String(url).includes("varlatch-token")) return Response.json({ token: `token-${++exchanges}`, identityId: "me" });
    return Response.json(
      { error: { code: "PASSKEY_VERIFICATION_REQUIRED", message: "Sign in again", requestId: "r", details: { control: "passkey-verification", reason: "not-user-verified" } } },
      { status: 403 },
    );
  });
  const { PasskeyVerificationBanner, VERIFICATION_GAP_TEXT } = await import("../src/shell/AuthScreens");
  const client = new QueryClient();
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <SessionProvider>
          {React.createElement(probe)}
          <PasskeyVerificationBanner />
        </SessionProvider>
      </QueryClientProvider>,
    );
  });
  const banner = () => root.root.findAll((n) => n.props["data-testid"] === "passkey-verification-required");
  expect(state.verificationRequired).toBeNull();
  expect(banner()).toHaveLength(0);
  await act(async () => { await expect(state.api.listOrganizations()).rejects.toMatchObject({ code: "PASSKEY_VERIFICATION_REQUIRED" }); });
  expect(state.verificationRequired).toBe("not-user-verified");
  expect(banner()).toHaveLength(1);
  const text = (node: { children: unknown[] }): string => node.children.map((c) => (typeof c === "string" ? c : text(c as { children: unknown[] }))).join("");
  expect(text(banner()[0]!)).toContain(VERIFICATION_GAP_TEXT["not-user-verified"]);
  // "Sign in again" signs out: the route-preserving sign-in screen follows.
  const again = root.root.findAll((n) => n.props["data-testid"] === "passkey-verification-sign-in-again" && typeof n.props.onClick === "function")[0]!;
  await act(async () => { again.props.onClick(); });
  expect(state.needsAuth).toBe(true);
  // The next sign-in starts without the note.
  await act(async () => { await state.signInWithPasskey(); });
  expect(state.needsAuth).toBe(false);
  expect(state.verificationRequired).toBeNull();
});
it("raises no banner for turning passkey-verification on from a sign-in it would refuse (details.change refused)", async () => {
  const { verificationGapOf } = await import("../src/lib/session");
  const answer = (details: Record<string, unknown>) =>
    Response.json({ error: { code: "PASSKEY_VERIFICATION_REQUIRED", message: "no", requestId: "r", details } }, { status: 403 });
  expect(await verificationGapOf(answer({ control: "passkey-verification", reason: "no-evidence", change: "refused" }))).toBeNull();
  expect(await verificationGapOf(answer({ control: "passkey-verification", reason: "untrusted-passkey" }))).toBe("untrusted-passkey");
  expect(await verificationGapOf(Response.json({ error: { code: "PERMISSION_DENIED", message: "no", requestId: "r" } }, { status: 403 }))).toBeNull();
});
it("never sends the upgrade's read credential again after a 401, though it re-exchanges for other requests", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { origin: "https://varlatch.example", hostname: "varlatch.example" });
  const approval = { id: "apr_" + "a".repeat(26), operation: "installation.upgrade" };
  let exchanges = 0;
  const credentialed: string[] = [];
  let listings = 0;
  vi.stubGlobal("fetch", async (url: unknown, init?: RequestInit) => {
    if (String(url).includes("varlatch-token")) return Response.json({ token: `token-${++exchanges}`, identityId: "me" });
    if (String(url).endsWith("/v1/organizations")) {
      // The first listing finds the bearer stale; the re-exchange's is good.
      return ++listings === 1 ? new Response(null, { status: 401 }) : Response.json({ items: [], nextCursor: null });
    }
    const body = JSON.parse(String(init?.body)) as { readCredential?: unknown };
    if (body.readCredential === undefined) {
      return Response.json({ error: { code: "STEP_UP_REQUIRED", message: "approve", requestId: "r", details: { approval } } }, { status: 403 });
    }
    credentialed.push((init?.headers as Record<string, string>).Authorization ?? "");
    return Response.json({ error: { code: "UNAUTHENTICATED", message: "expired", requestId: "r" } }, { status: 401 });
  });
  await mount();
  state.setStepUpHandler(async () => true);
  const before = exchanges;
  await act(async () => {
    await expect(state.api.requestUpgradeWithReadCredential("0.52.0", "upr_" + "b".repeat(26), () => ({ kind: "token", value: "pasted" }))).rejects.toMatchObject({
      status: 401,
    });
  });
  expect(credentialed).toEqual(["Bearer token-1"]);
  expect(exchanges).toBe(before);
  // The ordinary path still re-exchanges once and sends again.
  await act(async () => { await expect(state.api.listOrganizations()).resolves.toMatchObject({ items: [] }); });
  expect(listings).toBe(2);
  expect(exchanges).toBe(before + 1);
});

it("never sends an Organization view's write again after a token refresh once the view ended", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { origin: "https://varlatch.example" });
  let exchanges = 0;
  let release!: () => void;
  const writes: string[] = [];
  vi.stubGlobal("fetch", async (url: unknown, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("varlatch-token")) {
      exchanges += 1;
      // The page's first exchange answers at once; the refresh after a 401 waits.
      if (exchanges > 1) await new Promise<void>((r) => { release = r; });
      return Response.json({ token: `token-${exchanges}`, identityId: "me" });
    }
    if (init?.method === "POST") {
      writes.push(u);
      return new Response(null, { status: 401 });
    }
    return Response.json({ items: [] });
  });
  await mount();
  const view = new ViewScope();
  const api = state.viewApi(view);
  let failure: unknown;
  const write = api
    .applyChangeSet("acme", "api", "development", [{ op: "set", item: "API_URL", value: "edited" }], { idempotencyKey: "change-1" })
    .catch((e: unknown) => void (failure = e));
  for (let i = 0; i < 10 && exchanges < 2; i++) await act(async () => void (await new Promise((r) => setTimeout(r, 0))));
  // The write was refused for a stale token, and the refresh is under way.
  expect(writes).toHaveLength(1);
  expect(exchanges).toBe(2);
  // The view ends (its role changed) before the refresh lands.
  view.end();
  await act(async () => {
    release();
    await write;
  });
  expect(writes).toHaveLength(1);
  expect(failure).toMatchObject({ name: "AbortError" });
});

it("says whose a step-up approval is: the session's own client its own, a view's client that view", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { origin: "https://varlatch.example" });
  vi.stubGlobal("fetch", async (url: unknown, init?: RequestInit) => {
    if (String(url).includes("varlatch-token")) return Response.json({ token: "token", identityId: "me" });
    if (init?.method === "POST")
      return Response.json(
        { error: { code: "STEP_UP_REQUIRED", message: "Approve it", requestId: "req_1", details: { approval: { id: "apr_1" } } } },
        { status: 403 },
      );
    return Response.json({ items: [] });
  });
  await mount();
  const askedFor: unknown[] = [];
  state.setStepUpHandler((_approval, from) => {
    askedFor.push(from);
    return Promise.resolve(false);
  });
  const view = new ViewScope();
  const change = (client: typeof state.api) =>
    client.applyChangeSet("acme", "api", "development", [{ op: "set", item: "API_URL", value: "edited" }], { idempotencyKey: "change-1" }).catch(() => undefined);
  await act(async () => {
    await change(state.api);
    await change(state.viewApi(view));
  });
  expect(askedFor).toEqual([SESSION_SCOPE, view]);
});
