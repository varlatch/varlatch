// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { VarlatchApiError, type RenewalPage, type RenewalState } from "@varlatch/sdk";

/**
 * A remote renewal request's page (ADR-0074 Decision 3): the account and
 * dashboard address first, the machine, its session's time left, the
 * request's address and user agent as untrusted text, the exact quote, and
 * the sentence about the shortened source only when approving shortens it.
 * Approve takes a trusted passkey over the quote the page showed; Deny takes
 * none. Every close reason reads as the ADR words it, a stale quote reloads
 * the page, and another account's request shows a page that names no one.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  startAuthentication: vi.fn(),
  signOut: vi.fn(),
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
  vi.stubGlobal("location", { protocol: "https:", hostname: "varlatch.test", origin: "https://varlatch.test" });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, signOut: fake.signOut }) }));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: fake.startAuthentication }));
vi.mock("../src/shell/BrandMark", () => ({ BrandMark: () => null }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/shell/AuthScreens", () => ({
  CenteredCard: ({ children, testId }: { children: React.ReactNode; testId?: string }) => <main data-testid={testId}>{children}</main>,
}));

import { RenewalRequestPage } from "../src/features/renewal/RenewalRequestPage";
import { formatDateTime } from "../src/lib/time";

const minute = 60_000;
const at = (offsetMs: number) => new Date(Date.now() + offsetMs).toISOString();
const QUOTE = at(120 * minute);
const SOURCE = at(25 * minute);
const CAP = at(5 * 24 * 60 * minute);
const page = (request: Partial<RenewalState> = {}, over: Partial<RenewalPage> = {}): RenewalPage => ({
  request: { status: "pending", id: "rnw_1", requestedAt: at(-minute), expiresAt: at(9 * minute), estimateExpiresAt: QUOTE, rule: null, ...request } as RenewalState,
  machine: "build-box",
  client: "varlatch CLI 0.60.0 on Linux",
  email: "ada@example.test",
  dashboardUrl: "https://varlatch.example.test/team/",
  sourceExpiresAt: SOURCE,
  requesterIp: "203.0.113.7",
  requesterUserAgent: '<img src=x onerror="alert(1)"> varlatch/0.60.0',
  quotedExpiresAt: QUOTE,
  settingsVersion: 3,
  chainEndsAt: CAP,
  shortensSource: false,
  addressChanged: false,
  capped: false,
  ...over,
});
const apiError = (status: number, code: string, details?: Record<string, unknown>) =>
  new VarlatchApiError(status, { code: code as never, message: `${code} from the server`, requestId: "req_1", ...(details ? { details } : {}) });

let root: ReactTestRenderer;
async function mount(path = "/me/renewals/rnw_1") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/me/renewals/:id" element={<RenewalRequestPage />} />
          </Routes>
        </MemoryRouter>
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
const all = () => text(one("renewal-frame"));
const click = async (id: string) => {
  await act(async () => one(id).props.onClick());
  await settle();
};

beforeEach(() => {
  fake.startAuthentication.mockReset();
  fake.startAuthentication.mockResolvedValue({ id: "cred", response: {} });
  fake.signOut.mockReset();
  fake.api = {
    getMyRenewal: vi.fn(async () => page()),
    startRenewalApproval: vi.fn(async () => ({ publicKey: { challenge: "c1", userVerification: "required" } })),
    approveRenewal: vi.fn(async () =>
      page({ status: "approved", credential: { id: "crd_2", issuedAt: at(0), expiresAt: QUOTE, activated: false, expired: false } }),
    ),
    denyRenewal: vi.fn(async () => page({ status: "denied" })),
  };
});

describe("a pending request", () => {
  it("names the account and dashboard first, then the machine, its time left, the quote and the untrusted details", async () => {
    await mount();
    expect(fake.api.getMyRenewal).toHaveBeenCalledWith("rnw_1");
    expect(one("renewal-page").props["data-status"]).toBe("pending");
    expect(text(one("renewal-email"))).toBe("ada@example.test");
    expect(text(one("renewal-dashboard"))).toBe("on https://varlatch.example.test/team/");
    expect(all()).toContain("build-box asks for more time");
    expect(all()).toContain("build-box (varlatch CLI 0.60.0 on Linux)");
    expect(text(one("renewal-source"))).toMatch(/^Its session has 2[45] minutes left\.$/);
    expect(text(one("renewal-quote"))).toContain(`until ${formatDateTime(QUOTE)}`);
    // Untrusted text is shown as text, never as markup.
    expect(one("renewal-agent").props["data-untrusted"]).toBe("");
    expect(text(one("renewal-agent"))).toBe('<img src=x onerror="alert(1)"> varlatch/0.60.0');
    expect(root.root.findAll((n) => n.type === "img")).toHaveLength(0);
    expect(text(one("renewal-ip"))).toBe("203.0.113.7");
    expect(byTestId("renewal-shortens")).toHaveLength(0);
  });

  it("says how long ago the session expired", async () => {
    fake.api.getMyRenewal = vi.fn(async () => page({}, { sourceExpiresAt: at(-3 * 60 * minute) }));
    await mount();
    expect(text(one("renewal-source"))).toBe("Its session expired 3 hours ago.");
  });

  it("says the current session ends at the quote only when the source expires later", async () => {
    const later = at(6 * 60 * minute);
    fake.api.getMyRenewal = vi.fn(async () => page({}, { sourceExpiresAt: later, shortensSource: true }));
    await mount();
    expect(text(one("renewal-shortens"))).toBe(
      `build-box's current session will end at ${formatDateTime(QUOTE)} instead of ${formatDateTime(later)}; the machine switches to the renewed session the next time it reaches the server.`,
    );
  });

  it("offers no renewal time when the chain cap is too close, and closes the request without a passkey", async () => {
    fake.api.getMyRenewal = vi.fn(async () => page({}, { capped: true, chainEndsAt: at(5 * minute), quotedExpiresAt: at(5 * minute) }));
    fake.api.approveRenewal = vi.fn(async () => page({ status: "capped", rule: "chain-cap" }, { capped: true, chainEndsAt: at(5 * minute) }));
    await mount();
    expect(byTestId("renewal-quote")).toHaveLength(0);
    expect(byTestId("renewal-approve")).toHaveLength(0);
    expect(text(one("renewal-capped"))).toContain("This machine's renewals end at");
    expect(text(one("renewal-capped"))).toContain("Its current session stays live until");
    await click("renewal-close-capped");
    expect(fake.startAuthentication).not.toHaveBeenCalled();
    expect(fake.api.startRenewalApproval).not.toHaveBeenCalled();
    expect(fake.api.approveRenewal).toHaveBeenCalledWith("rnw_1", {});
    expect(one("renewal-page").props["data-status"]).toBe("capped");
  });
});

describe("closing a capped request", () => {
  const cappedPage = () => page({}, { capped: true, chainEndsAt: at(5 * minute), quotedExpiresAt: at(5 * minute) });

  it("reads the request again first, and posts nothing when it is no longer capped", async () => {
    fake.api.getMyRenewal = vi.fn(async () => cappedPage());
    await mount();
    const fresh = at(60 * minute);
    fake.api.getMyRenewal = vi.fn(async () => page({}, { quotedExpiresAt: fresh, chainEndsAt: at(6 * 24 * 60 * minute) }));
    await click("renewal-close-capped");
    expect(fake.api.getMyRenewal).toHaveBeenCalledTimes(1);
    expect(fake.api.approveRenewal).not.toHaveBeenCalled();
    expect(byTestId("renewal-close-capped")).toHaveLength(0);
    expect(text(one("renewal-quote"))).toContain(formatDateTime(fresh));
    expect(byTestId("renewal-notice")).toHaveLength(1);
  });

  it("reads the request again instead of showing a passkey error when the close is refused", async () => {
    fake.api.getMyRenewal = vi.fn(async () => cappedPage());
    fake.api.approveRenewal = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED", { reason: "challenge" });
    });
    await mount();
    const fresh = at(60 * minute);
    let reads = 0;
    fake.api.getMyRenewal = vi.fn(async () => (++reads === 1 ? cappedPage() : page({}, { quotedExpiresAt: fresh })));
    await click("renewal-close-capped");
    expect(fake.api.approveRenewal).toHaveBeenCalledTimes(1);
    expect(fake.api.getMyRenewal).toHaveBeenCalledTimes(2);
    expect(byTestId("renewal-error")).toHaveLength(0);
    expect(byTestId("renewal-close-capped")).toHaveLength(0);
    expect(text(one("renewal-quote"))).toContain(formatDateTime(fresh));
  });
});

describe("approving and denying", () => {
  it("approves with a trusted passkey over the quote the page showed", async () => {
    await mount();
    await click("renewal-approve");
    expect(fake.api.startRenewalApproval).toHaveBeenCalledWith("rnw_1", { quotedExpiresAt: QUOTE, settingsVersion: 3 });
    expect(fake.startAuthentication).toHaveBeenCalledWith({ optionsJSON: { challenge: "c1", userVerification: "required" } });
    expect(fake.api.approveRenewal).toHaveBeenCalledWith("rnw_1", { id: "cred", response: {} });
    expect(one("renewal-page").props["data-status"]).toBe("approved");
    expect(text(one("renewal-closed-text"))).toContain(`build-box gets a new session until ${formatDateTime(QUOTE)}`);
  });

  it("denies without a passkey", async () => {
    await mount();
    await click("renewal-deny");
    expect(fake.api.denyRenewal).toHaveBeenCalledWith("rnw_1");
    expect(fake.startAuthentication).not.toHaveBeenCalled();
    expect(text(one("renewal-closed-text"))).toContain("cannot ask again for an hour");
  });

  it("reloads the page with the new quote when the quote went stale", async () => {
    const fresh = at(90 * minute);
    fake.api.startRenewalApproval = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "quote-stale", quotedExpiresAt: fresh, settingsVersion: 4 });
    });
    await mount();
    fake.api.getMyRenewal = vi.fn(async () => page({}, { quotedExpiresAt: fresh, settingsVersion: 4 }));
    await click("renewal-approve");
    expect(fake.api.getMyRenewal).toHaveBeenCalledTimes(1);
    expect(fake.startAuthentication).not.toHaveBeenCalled();
    expect(fake.api.approveRenewal).not.toHaveBeenCalled();
    expect(text(one("renewal-quote"))).toContain(formatDateTime(fresh));
    expect(text(one("renewal-notice"))).toContain("was out of date, so the page was reloaded");
  });

  it("reloads too when the approval itself finds the quote stale", async () => {
    fake.api.approveRenewal = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { reason: "quote-stale" });
    });
    await mount();
    await click("renewal-approve");
    expect(byTestId("renewal-notice")).toHaveLength(1);
    expect(byTestId("renewal-error")).toHaveLength(0);
  });

  it("says nothing was approved when the passkey prompt is cancelled", async () => {
    fake.startAuthentication.mockRejectedValue(Object.assign(new Error("cancelled"), { name: "NotAllowedError" }));
    await mount();
    await click("renewal-approve");
    expect(fake.api.approveRenewal).not.toHaveBeenCalled();
    expect(text(one("renewal-error"))).toBe("The passkey prompt did not complete (NotAllowedError). Nothing was approved.");
    expect(one("renewal-page").props["data-status"]).toBe("pending");
  });

  it("explains a missing trusted passkey", async () => {
    fake.api.startRenewalApproval = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED", { reason: "no-trusted-passkey" });
    });
    await mount();
    await click("renewal-approve");
    expect(text(one("renewal-error"))).toContain("You have no trusted passkey");
  });

  it("shows the server's refusal of the passkey", async () => {
    fake.api.approveRenewal = vi.fn(async () => {
      throw apiError(403, "PERMISSION_DENIED", { reason: "user-verification-required" });
    });
    await mount();
    await click("renewal-approve");
    expect(text(one("renewal-error"))).toBe("PERMISSION_DENIED from the server. Nothing was approved.");
  });

  it("shows a request decided elsewhere in its state", async () => {
    fake.api.denyRenewal = vi.fn(async () => {
      throw apiError(409, "STATE_CHANGED", { status: "expired" });
    });
    await mount();
    fake.api.getMyRenewal = vi.fn(async () => page({ status: "expired" }));
    await click("renewal-deny");
    expect(one("renewal-page").props["data-status"]).toBe("expired");
    expect(byTestId("renewal-error")).toHaveLength(0);
  });
});

describe("every close reason", () => {
  const cases: [string, Partial<RenewalState>, Partial<RenewalPage>, string][] = [
    ["approved, in use", { status: "approved", credential: { id: "c", issuedAt: at(0), expiresAt: QUOTE, activated: true, expired: false } }, {}, "build-box is using the renewed session"],
    ["denied", { status: "denied" }, {}, "It cannot ask again for an hour."],
    ["expired", { status: "expired" }, {}, "A request lasts 10 minutes."],
    ["cancelled by the machine", { status: "cancelled", rule: null }, {}, "build-box withdrew this request."],
    ["cancelled by the off switch", { status: "cancelled", rule: "disabled" }, {}, "Remote renewal was turned off for build-box."],
    ["capped, session live", { status: "capped", rule: "chain-cap" }, {}, `This machine's renewals end at ${formatDateTime(CAP)}. Its current session stays live until ${formatDateTime(SOURCE)}.`],
    ["capped, session expired", { status: "capped", rule: "chain-cap" }, { sourceExpiresAt: at(-minute) }, "Its session has expired. Sign in at the machine to continue."],
    ["refused past the grace window", { status: "refused", rule: "sign-in-again" }, {}, "ended too long ago to be renewed"],
    ["refused, blocked", { status: "refused", rule: "blocked" }, {}, "blocked remote renewal on this installation"],
    ["refused, identity disabled", { status: "refused", rule: "identity-disabled" }, {}, "Your account is disabled."],
    ["chain ended", { status: "chain-ended" }, {}, "session was revoked, which ends its remote renewals"],
    ["lapsed", { status: "lapsed" }, {}, "did not use the renewed session before it expired"],
  ];
  it.each(cases)("%s", async (_name, request, over, words) => {
    fake.api.getMyRenewal = vi.fn(async () => page(request, over));
    await mount();
    expect(one("renewal-page").props["data-status"]).toBe(request.status);
    expect(text(one("renewal-closed-text"))).toContain(words);
    expect(byTestId("renewal-approve")).toHaveLength(0);
    expect(byTestId("renewal-deny")).toHaveLength(0);
    // The account stays named on every state.
    expect(text(one("renewal-email"))).toBe("ada@example.test");
  });
});

describe("another account", () => {
  it("names no email and does not say whether the request exists", async () => {
    fake.api.getMyRenewal = vi.fn(async () => {
      throw apiError(404, "RESOURCE_NOT_FOUND");
    });
    await mount();
    const shown = all();
    expect(shown).toContain("This request belongs to another account");
    expect(shown).toContain("Sign in with the account it was sent to.");
    expect(shown).not.toContain("@");
    expect(shown).not.toContain("RESOURCE_NOT_FOUND");
    expect(shown).not.toMatch(/expired|pending|not found/i);
    await click("renewal-switch-account");
    expect(fake.signOut).toHaveBeenCalledTimes(1);
  });
});

describe("duration", () => {
  it("never says 60 minutes", async () => {
    const { duration } = await import("../src/features/renewal/renewal");
    expect(duration(2 * 3600 - 10)).toBe("2 hours");
    expect(duration(12 * 3600 - 20)).toBe("12 hours");
    expect(duration(3600 + 30 * 60)).toBe("1 hour 30 minutes");
    expect(duration(59 * 60 + 40)).toBe("1 hour");
    expect(duration(25 * 60)).toBe("25 minutes");
    expect(duration(7 * 86_400)).toBe("7 days");
  });
});
