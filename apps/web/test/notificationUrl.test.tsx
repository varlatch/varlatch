// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, expect, it, vi } from "vitest";
import { VarlatchApiError, type NotificationUrlState } from "@varlatch/sdk";

/**
 * The notification URL on the account page (ADR-0074 Decision 8): setting
 * and changing it take a trusted passkey bound to the URL, clearing it does
 * not, only its host is shown, and a URL the server can no longer read says
 * so and offers to set or clear it.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  startAuthentication: vi.fn(),
  confirm: vi.fn(),
  toast: { success: vi.fn(), error: vi.fn() },
  capability: true,
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis) });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: fake.startAuthentication }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Dialog", () => ({ useConfirm: () => fake.confirm }));
vi.mock("../src/components/Toast", () => ({ useToast: () => fake.toast }));
vi.mock("../src/features/projects/hooks", () => ({ useCapability: () => fake.capability }));

import { NotificationUrlCard } from "../src/features/renewal/NotificationUrlCard";

const URL = "https://ntfy.example.test/very-secret-topic-name";
const state = (over: Partial<NotificationUrlState> = {}): NotificationUrlState => ({
  configured: false,
  host: null,
  readable: true,
  updatedAt: null,
  ...over,
});
const set = state({ configured: true, host: "ntfy.example.test", updatedAt: new Date().toISOString() });

let root: ReactTestRenderer;
async function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <NotificationUrlCard />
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
const type = async (value: string) => {
  await act(async () => one("notification-url-input").props.onChange({ target: { value } }));
};
const submit = async () => {
  await act(async () => one("notification-url-form").props.onSubmit({ preventDefault: () => {} }));
  await settle();
};
const click = async (id: string) => {
  await act(async () => one(id).props.onClick());
  await settle();
};
const apiError = (status: number, code: string, reason: string) =>
  new VarlatchApiError(status, { code: code as never, message: `${code} from the server`, requestId: "r", details: { reason } });

beforeEach(() => {
  fake.capability = true;
  fake.startAuthentication.mockReset();
  fake.startAuthentication.mockResolvedValue({ id: "cred", response: {} });
  fake.confirm.mockReset();
  fake.confirm.mockResolvedValue(true);
  fake.toast.success.mockReset();
  fake.toast.error.mockReset();
  fake.api = {
    getMyNotificationUrl: vi.fn(async () => state()),
    startNotificationUrlChange: vi.fn(async () => ({ publicKey: { challenge: "n1", userVerification: "required" } })),
    setMyNotificationUrl: vi.fn(async () => set),
    clearMyNotificationUrl: vi.fn(async () => undefined),
  };
});

it("sets the URL with a trusted passkey bound to it, then shows its host only", async () => {
  await mount();
  await type(URL);
  await submit();
  expect(fake.api.startNotificationUrlChange).toHaveBeenCalledWith(URL);
  expect(fake.startAuthentication).toHaveBeenCalledWith({ optionsJSON: { challenge: "n1", userVerification: "required" } });
  expect(fake.api.setMyNotificationUrl).toHaveBeenCalledWith(URL, { id: "cred", response: {} });
  expect(text(one("notification-url-host"))).toContain("ntfy.example.test");
  expect(JSON.stringify(root.toJSON())).not.toContain("very-secret-topic-name");
});

it("changes the URL with a passkey too", async () => {
  fake.api.getMyNotificationUrl = vi.fn(async () => set);
  await mount();
  expect(text(one("notification-url-host"))).toContain("ntfy.example.test");
  await click("notification-url-change");
  await type(URL);
  await submit();
  expect(fake.startAuthentication).toHaveBeenCalledTimes(1);
  expect(fake.api.setMyNotificationUrl).toHaveBeenCalledTimes(1);
});

it("clears the URL without a passkey", async () => {
  fake.api.getMyNotificationUrl = vi.fn(async () => set);
  await mount();
  fake.api.getMyNotificationUrl = vi.fn(async () => state());
  await click("notification-url-clear");
  expect(fake.confirm).toHaveBeenCalledTimes(1);
  expect(fake.api.clearMyNotificationUrl).toHaveBeenCalledTimes(1);
  expect(fake.startAuthentication).not.toHaveBeenCalled();
  expect(byTestId("notification-url-form")).toHaveLength(1);
});

it("says when the stored URL can no longer be read, and lets it be set again or cleared", async () => {
  fake.api.getMyNotificationUrl = vi.fn(async () => state({ configured: true, readable: false }));
  await mount();
  expect(text(one("notification-url-unreadable"))).toContain("can no longer be read");
  expect(byTestId("notification-url-form")).toHaveLength(1);
  expect(byTestId("notification-url-clear")).toHaveLength(1);
  expect(byTestId("notification-url-host")).toHaveLength(0);
});

it("explains why the server refused the URL", async () => {
  fake.api.startNotificationUrlChange = vi.fn(async () => {
    throw apiError(400, "VALIDATION_FAILED", "private_address");
  });
  await mount();
  await type("https://10.0.0.5/topic");
  await submit();
  expect(fake.startAuthentication).not.toHaveBeenCalled();
  expect(JSON.stringify(root.toJSON())).toContain("resolves to a private address");
});

it("says nothing changed when the passkey prompt is cancelled or the challenge was for another URL", async () => {
  fake.startAuthentication.mockRejectedValueOnce(Object.assign(new Error("x"), { name: "NotAllowedError" }));
  await mount();
  await type(URL);
  await submit();
  expect(fake.api.setMyNotificationUrl).not.toHaveBeenCalled();
  expect(JSON.stringify(root.toJSON())).toContain("The passkey prompt did not complete (NotAllowedError). Nothing changed.");
  fake.api.setMyNotificationUrl = vi.fn(async () => {
    throw apiError(403, "PERMISSION_DENIED", "url-mismatch");
  });
  await submit();
  expect(JSON.stringify(root.toJSON())).toContain("The passkey confirmation was for another URL.");
});

it("is absent on a server without the capability", async () => {
  fake.capability = false;
  await mount();
  expect(byTestId("notification-url")).toHaveLength(0);
  expect(fake.api.getMyNotificationUrl).not.toHaveBeenCalled();
});
