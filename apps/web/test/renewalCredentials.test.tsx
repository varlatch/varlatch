// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { chooseBackend } from "../src/lib/backend";
import { formatDateTime } from "../src/lib/time";

/**
 * Remote renewal on the account page (ADR-0074, the Go server): the
 * credential list's remote renewal column and off switch, revoking a chain
 * member in the ADR's words, and the banner
 * every page in the shell shows while a request is pending.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  confirm: vi.fn(),
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", {
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    addEventListener: () => {},
    removeEventListener: () => {},
  });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, signOut: vi.fn() }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => fake.toast }));
vi.mock("../src/components/Dialog", () => ({ useConfirm: () => fake.confirm }));
vi.mock("../src/features/projects/hooks", () => ({ useCapability: () => false }));

import { SessionsPage } from "../src/features/account/SessionsPage";
import { RenewalBanner } from "../src/features/renewal/RenewalRequests";

const later = new Date(Date.now() + 60 * 60_000).toISOString();
const earlier = new Date(Date.now() - 60 * 60_000).toISOString();
const twoDaysAgo = new Date(Date.now() - 2 * 24 * 60 * 60_000).toISOString();
const chainEnd = new Date(Date.now() + 6 * 24 * 60 * 60_000 + 60_000).toISOString();
const chain = (extra: Record<string, unknown> = {}) => ({
  chainId: "chn_1", renewedFrom: null, activatedAt: null, supersededAt: null, disabledAt: null, chainEndsAt: chainEnd, ...extra,
});
const cred = (id: string, kind: string, extra: Record<string, unknown> = {}) => ({
  id, kind, name: null, createdAt: earlier, expiresAt: later, revokedAt: null, maxUses: null, useCount: 0, current: false, client: null, ...extra,
});
const ITEMS = [
  cred("crd_this", "browser", { current: true }),
  cred("crd_tip", "cli", { name: "build-box", remoteRenewal: chain({ renewedFrom: "crd_source", activatedAt: earlier }) }),
  cred("crd_source", "cli", { name: "build-box", remoteRenewal: chain({ supersededAt: earlier }) }),
  cred("crd_off", "cli", { name: "laptop", remoteRenewal: chain({ chainId: "chn_2", disabledAt: earlier }) }),
  cred("crd_plain", "cli", { name: "desk" }),
  // Expired an hour ago: inside the 24-hour grace window, so the machine can still ask.
  cred("crd_lapsing", "cli", { name: "nas", expiresAt: earlier, remoteRenewal: chain({ chainId: "chn_3" }) }),
  cred("crd_old_plain", "cli", { name: "old", expiresAt: earlier }),
  // Expired two days ago: past the grace window, the server refuses it.
  cred("crd_beyond", "cli", { name: "attic", expiresAt: twoDaysAgo, remoteRenewal: chain({ chainId: "chn_4", chainEndsAt: later }) }),
  // Its chain reached its maximum age an hour ago (inside the grace window).
  cred("crd_capped", "cli", { name: "kiosk", expiresAt: earlier, remoteRenewal: chain({ chainId: "chn_5", chainEndsAt: earlier }) }),
];
const PENDING = { id: "rnw_1", credentialId: "crd_tip", machine: "build-box", requestedAt: earlier, expiresAt: later, estimateExpiresAt: later, requesterIp: "203.0.113.7", requesterUserAgent: null };

let root: ReactTestRenderer;
beforeEach(() => {
  chooseBackend({ session: "varlatchd", realtime: "none" });
  fake.confirm.mockReset();
  fake.confirm.mockResolvedValue(true);
  fake.toast.success.mockReset();
  fake.toast.error.mockReset();
  fake.api = {
    listMyCredentials: vi.fn(async () => ({ items: ITEMS, nextCursor: null })),
    revokeMyCredential: vi.fn(async () => undefined),
    signOutOtherSessions: vi.fn(async () => ({ endedSessions: 0 })),
    disableMyCredentialRemoteRenewal: vi.fn(async () => undefined),
    listMyRenewals: vi.fn(async () => ({ items: [PENDING] })),
  };
});
afterEach(async () => {
  chooseBackend({ session: "better-auth", realtime: "convex" });
  if (root) await act(async () => root.unmount());
});

async function mount(element: React.ReactElement, path = "/") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>{element}</MemoryRouter>
      </QueryClientProvider>,
    );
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

it("shows whether each CLI login has remote renewal on", async () => {
  await mount(<SessionsPage />);
  expect(one("remote-renewal-crd_tip").props["data-enrolled"]).toBe("true");
  expect(text(one("remote-renewal-crd_tip"))).toContain("on · renewed from your phone");
  expect(text(one("remote-renewal-crd_source"))).toContain("replaced by its renewal");
  expect(text(one("remote-renewal-crd_off"))).toContain("turned off");
  expect(one("remote-renewal-crd_plain").props["data-enrolled"]).toBe("false");
  expect(text(one("remote-renewal-crd_plain"))).toContain("not turned on");
  // A session replaced by its renewal is ended: nothing to revoke or turn off there.
  expect(byTestId("revoke-credential-crd_source")).toHaveLength(0);
  expect(byTestId("remote-renewal-off-crd_source")).toHaveLength(0);
  // The off switch is only where remote renewal is on.
  expect(byTestId("remote-renewal-off-crd_off")).toHaveLength(0);
  expect(byTestId("remote-renewal-off-crd_plain")).toHaveLength(0);
});

it("shows when an open chain ends, relative with the exact time on hover", async () => {
  await mount(<SessionsPage />);
  const ends = one("chain-ends-crd_tip");
  expect(text(ends)).toBe("chain ends in 6d");
  expect(ends.props.title).toBe(formatDateTime(chainEnd));
  // Inside the grace window the chain is still open, so its end still shows.
  expect(text(one("chain-ends-crd_lapsing"))).toBe("chain ends in 6d");
  // Not for a session replaced by its renewal, a chain turned off, or a login without one.
  expect(byTestId("chain-ends-crd_source")).toHaveLength(0);
  expect(byTestId("chain-ends-crd_off")).toHaveLength(0);
  expect(byTestId("chain-ends-crd_plain")).toHaveLength(0);
  // A chain past its maximum age says so: renewal is no longer available.
  expect(text(one("chain-ends-crd_capped"))).toBe("chain ended 1h ago");
});

it("offers nothing for a chain member expired longer than the grace window", async () => {
  await mount(<SessionsPage />);
  expect(byTestId("chain-ends-crd_beyond")).toHaveLength(0);
  expect(byTestId("remote-renewal-off-crd_beyond")).toHaveLength(0);
  expect(byTestId("revoke-credential-crd_beyond")).toHaveLength(0);
  await click("revoke-others");
  expect(fake.api.revokeMyCredential.mock.calls.map((c) => c[0])).not.toContain("crd_beyond");
});

it("turns remote renewal off with the disable route", async () => {
  await mount(<SessionsPage />);
  await click("remote-renewal-off-crd_tip");
  expect(fake.confirm).toHaveBeenCalledTimes(1);
  expect(fake.api.disableMyCredentialRemoteRenewal).toHaveBeenCalledWith("crd_tip");
  expect(fake.api.revokeMyCredential).not.toHaveBeenCalled();
  expect(fake.toast.success).toHaveBeenCalledWith("Remote renewal turned off", expect.anything());
});

it("revokes a chain member as this session and its renewals", async () => {
  await mount(<SessionsPage />);
  await click("revoke-credential-crd_tip");
  expect(fake.confirm.mock.calls[0]![0].title).toBe("Revoke this session and its renewals?");
  expect(fake.api.revokeMyCredential).toHaveBeenCalledWith("crd_tip");
  expect(fake.toast.success).toHaveBeenCalledWith("Revoked this session and its renewals");
});

it("revokes a CLI login without remote renewal as before, without the chain words", async () => {
  await mount(<SessionsPage />);
  await click("revoke-credential-crd_plain");
  expect(fake.confirm).not.toHaveBeenCalled();
  expect(fake.api.revokeMyCredential).toHaveBeenCalledWith("crd_plain");
  expect(fake.toast.success).not.toHaveBeenCalled();
});

it("sends several requests to Your machines, where the banner stays away", async () => {
  fake.api.listMyRenewals = vi.fn(async () => ({ items: [PENDING, { ...PENDING, id: "rnw_2", machine: "attic" }] }));
  await mount(<RenewalBanner />);
  expect(text(one("renewal-banner"))).toContain("2 machines ask for more time");
  expect(one("renewal-banner-review").props.href).toBe("/account/machines");
  await act(async () => root.unmount());
  await mount(<RenewalBanner />, "/account/machines");
  expect(byTestId("renewal-banner")).toHaveLength(0);
});

it("shows the banner while a request is pending, and not otherwise", async () => {
  await mount(<RenewalBanner />);
  expect(text(one("renewal-banner"))).toContain("build-box asks for more time");
  expect(one("renewal-banner-review").props.href).toBe("/me/renewals/rnw_1");
  await act(async () => root.unmount());
  fake.api.listMyRenewals = vi.fn(async () => ({ items: [] }));
  await mount(<RenewalBanner />);
  expect(byTestId("renewal-banner")).toHaveLength(0);
});

it("asks nothing of a server without remote renewal", async () => {
  chooseBackend({ session: "better-auth", realtime: "convex" });
  await mount(<RenewalBanner />);
  expect(fake.api.listMyRenewals).not.toHaveBeenCalled();
  expect(byTestId("renewal-banner")).toHaveLength(0);
});

it("keeps Turn off and Revoke on an expired chain member the machine can still renew from", async () => {
  await mount(<SessionsPage />);
  expect(text(root.root.find((n) => n.props["data-credential"] === "crd_lapsing"))).toContain("expired");
  expect(byTestId("remote-renewal-off-crd_lapsing")).toHaveLength(1);
  expect(byTestId("revoke-credential-crd_lapsing")).toHaveLength(1);
  // An expired login without remote renewal has nothing left to stop.
  expect(byTestId("revoke-credential-crd_old_plain")).toHaveLength(0);
  await click("revoke-credential-crd_lapsing");
  expect(fake.confirm.mock.calls[0]![0].title).toBe("Revoke this session and its renewals?");
  expect(fake.api.revokeMyCredential).toHaveBeenCalledWith("crd_lapsing");
});

it("says remote renewal is already off when revoking a chain whose renewal was turned off", async () => {
  await mount(<SessionsPage />);
  await click("revoke-credential-crd_off");
  expect(fake.confirm.mock.calls[0]![0].description).toContain("Remote renewal is already off for this machine");
  expect(fake.confirm.mock.calls[0]![0].description).toContain("every session of its renewal chain");
});

it("names the chains that signing out everywhere else revokes", async () => {
  await mount(<SessionsPage />);
  await click("revoke-others");
  expect(fake.confirm.mock.calls[0]![0].description).toContain("this session and its renewals");
  expect(fake.api.revokeMyCredential.mock.calls.map((c) => c[0])).toContain("crd_tip");
});

it("signs out a lapsing chain everywhere else, since the machine can still ask", async () => {
  await mount(<SessionsPage />);
  await click("revoke-others");
  const revoked = fake.api.revokeMyCredential.mock.calls.map((c) => c[0]);
  expect(revoked).toContain("crd_lapsing");
  // Ended credentials without an open chain stay out.
  expect(revoked).not.toContain("crd_old_plain");
  expect(revoked).not.toContain("crd_source");
});
