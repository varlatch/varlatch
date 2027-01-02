// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, expect, it, vi } from "vitest";
import { VarlatchApiError, type RenewalEnrollmentPage } from "@varlatch/sdk";

/**
 * Confirming a machine's enrollment (ADR-0074 Decisions 1 and 11): the
 * sentence that says what the machine will be able to do and for how long,
 * Confirm with a trusted passkey, and Test on this phone, which runs a
 * passkey prompt and sends nothing.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  startAuthentication: vi.fn(),
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
  vi.stubGlobal("location", { protocol: "https:", hostname: "varlatch.test", origin: "https://varlatch.test" });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, signOut: vi.fn() }) }));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: fake.startAuthentication }));
vi.mock("../src/shell/BrandMark", () => ({ BrandMark: () => null }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/shell/AuthScreens", () => ({
  CenteredCard: ({ children, testId }: { children: React.ReactNode; testId?: string }) => <main data-testid={testId}>{children}</main>,
}));

import { EnrollmentPage } from "../src/features/renewal/EnrollmentPage";

const at = (offsetSeconds: number) => new Date(Date.now() + offsetSeconds * 1000).toISOString();
const enrollmentPage = (status: RenewalEnrollmentPage["enrollment"]["status"] = "pending", over: Partial<RenewalEnrollmentPage> = {}): RenewalEnrollmentPage => ({
  enrollment: {
    id: "ren_1",
    credentialId: "crd_1",
    status,
    keyFingerprint: "ab12".repeat(16),
    createdAt: at(-30),
    expiresAt: at(570),
    chainId: status === "confirmed" ? "chn_1" : null,
    confirmUrl: "https://varlatch.test/me/renewal-enrollments/ren_1",
  },
  machine: "build-box",
  nameTaken: false,
  suggestedName: "build-box",
  client: "varlatch CLI 0.60.0 on Linux",
  email: "ada@example.test",
  chainMaxAgeSeconds: 7 * 86_400,
  blocked: false,
  canRemember: false,
  remembered: false,
  rememberedPeriodSeconds: 90 * 86_400,
  ...over,
});

let root: ReactTestRenderer;
async function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/me/renewal-enrollments/ren_1"]}>
          <Routes>
            <Route path="/me/renewal-enrollments/:id" element={<EnrollmentPage />} />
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
const click = async (id: string) => {
  await act(async () => one(id).props.onClick());
  await settle();
};

beforeEach(() => {
  fake.startAuthentication.mockReset();
  fake.startAuthentication.mockResolvedValue({ id: "cred", response: {} });
  fake.api = {
    getMyRenewalEnrollment: vi.fn(async () => enrollmentPage()),
    startRenewalEnrollmentConfirmation: vi.fn(async () => ({ publicKey: { challenge: "e1", userVerification: "required" } })),
    confirmRenewalEnrollment: vi.fn(async () => enrollmentPage("confirmed").enrollment),
  };
});

it("says what the machine will be able to do, for how long", async () => {
  await mount();
  expect(text(one("enrollment-sentence"))).toBe("build-box will be able to ask you for more time from your phone, for up to 7 days.");
  expect(text(one("enrollment-account"))).toContain("ada@example.test");
});

it("confirms with a trusted passkey", async () => {
  await mount();
  fake.api.getMyRenewalEnrollment = vi.fn(async () => enrollmentPage("confirmed"));
  await click("enrollment-confirm");
  expect(fake.api.startRenewalEnrollmentConfirmation).toHaveBeenCalledWith("ren_1", false);
  expect(fake.startAuthentication).toHaveBeenCalledWith({ optionsJSON: { challenge: "e1", userVerification: "required" } });
  expect(fake.api.confirmRenewalEnrollment).toHaveBeenCalledWith("ren_1", { id: "cred", response: {} }, "build-box", false);
  expect(one("enrollment-page").props["data-status"]).toBe("confirmed");
  expect(text(one("enrollment-done"))).toContain("build-box can ask you for more time from your phone, for up to 7 days");
});

it("tests the phone's passkey without confirming anything", async () => {
  await mount();
  await click("enrollment-test");
  expect(fake.startAuthentication).toHaveBeenCalledTimes(1);
  expect(fake.api.confirmRenewalEnrollment).not.toHaveBeenCalled();
  expect(one("enrollment-test-result").props["data-ok"]).toBe("true");
  expect(text(one("enrollment-test-result"))).toContain("Nothing was confirmed by this test.");
});

it("says what to do when the phone has no passkey that works", async () => {
  fake.startAuthentication.mockRejectedValue(Object.assign(new Error("no"), { name: "NotAllowedError" }));
  await mount();
  await click("enrollment-test");
  expect(one("enrollment-test-result").props["data-ok"]).toBe("false");
  expect(text(one("enrollment-test-result"))).toContain("add one under Account, Security");
  expect(fake.api.confirmRenewalEnrollment).not.toHaveBeenCalled();
});

it("shows a refused confirmation", async () => {
  fake.api.confirmRenewalEnrollment = vi.fn(async () => {
    throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "The passkey did not verify you", requestId: "r", details: { reason: "user-verification-required" } });
  });
  await mount();
  await click("enrollment-confirm");
  expect(text(one("enrollment-error"))).toBe("The passkey did not verify you. Nothing was confirmed.");
});

it("offers nothing while the installation blocks remote renewal", async () => {
  fake.api.getMyRenewalEnrollment = vi.fn(async () => enrollmentPage("pending", { blocked: true }));
  await mount();
  expect(byTestId("enrollment-blocked")).toHaveLength(1);
  expect(byTestId("enrollment-confirm")).toHaveLength(0);
});

it("shows another account's enrollment as the generic page", async () => {
  fake.api.getMyRenewalEnrollment = vi.fn(async () => {
    throw new VarlatchApiError(404, { code: "RESOURCE_NOT_FOUND", message: "nope", requestId: "r" });
  });
  await mount();
  expect(byTestId("renewal-other-account")).toHaveLength(1);
});

it("suggests a free name, takes the person's, and keeps the page when it is taken", async () => {
  fake.api.getMyRenewalEnrollment = vi.fn(async () => enrollmentPage("pending", { nameTaken: true, suggestedName: "build-box 2" }));
  await mount();
  expect(one("enrollment-name").props.value).toBe("build-box 2");
  expect(text(root.root)).toContain("Another machine of yours is already called build-box.");
  const type = (value: string) => act(async () => one("enrollment-name").props.onChange({ target: { value } }));
  await type("  ");
  expect(one("enrollment-confirm").props.disabled).toBe(true);
  await type("attic");
  fake.api.confirmRenewalEnrollment = vi.fn(async () => {
    throw new VarlatchApiError(422, { code: "VALIDATION_FAILED", message: "name: taken", requestId: "r", details: { reason: "name-taken" } });
  });
  await click("enrollment-confirm");
  expect(fake.api.confirmRenewalEnrollment).toHaveBeenCalledWith("ren_1", expect.anything(), "attic", false);
  expect(text(root.root)).toContain("Another machine of yours has this name. Choose a different one. Nothing was confirmed.");
  expect(one("enrollment-name").props.value).toBe("attic");
});

it("offers to remember the computer only where allowed, never ticked", async () => {
  await mount();
  expect(byTestId("enrollment-remember")).toHaveLength(0);
  await act(async () => root.unmount());
  fake.api.getMyRenewalEnrollment = vi.fn(async () => enrollmentPage("pending", { canRemember: true }));
  await mount();
  expect(one("enrollment-remember").props.checked).toBe(false);
  await act(async () => one("enrollment-remember").props.onChange({ target: { checked: true } }));
  expect(text(one("enrollment-sentence"))).toContain("for up to 90 days.");
  fake.api.getMyRenewalEnrollment = vi.fn(async () => enrollmentPage("confirmed", { canRemember: true, remembered: true }));
  await click("enrollment-confirm");
  expect(fake.api.startRenewalEnrollmentConfirmation).toHaveBeenCalledWith("ren_1", true);
  expect(fake.api.confirmRenewalEnrollment).toHaveBeenCalledWith("ren_1", { id: "cred", response: {} }, "build-box", true);
  expect(text(one("enrollment-done"))).toContain("It is remembered: it can ask for up to 90 days");
});
