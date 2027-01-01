// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from "node:fs";
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { VarlatchApiError, type PushBrowser, type PushState } from "@varlatch/sdk";

/** Phone notifications (ADR-0082 Decision 5): the card, what keeps a browser's subscription with its session, and the service worker. */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  startAuthentication: vi.fn(),
  toast: { success: vi.fn(), error: vi.fn() },
  capability: true,
  authEpoch: 1,
  browser: {} as Record<string, unknown>,
  subscription: null as null | { endpoint: string; unsubscribe: () => Promise<boolean>; toJSON: () => object },
  permission: "granted",
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("location", { protocol: "https:", hostname: "varlatch.test" });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, identityId: "idn_a", authEpoch: fake.authEpoch }) }));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: fake.startAuthentication }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => fake.toast }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ children, footer, title, "data-testid": id }: { children: React.ReactNode; footer: React.ReactNode; title: string; "data-testid"?: string }) => (
    <div data-testid={id}>
      {title}
      {children}
      {footer}
    </div>
  ),
}));
vi.mock("../src/components/ui", async (original) => ({
  ...(await original<object>()),
  Menu: ({ items }: { items: { label: string; onSelect: () => void; "data-testid": string }[] }) => (
    <>
      {items.map((i) => (
        <button key={i["data-testid"]} data-testid={i["data-testid"]} onClick={i.onSelect}>
          {i.label}
        </button>
      ))}
    </>
  ),
}));
vi.mock("../src/features/projects/hooks", () => ({ useCapability: () => fake.capability }));

import { deviceModel } from "../src/lib/push";
import { PhoneNotificationsCard } from "../src/features/renewal/PhoneNotificationsCard";
import { PushKeeper } from "../src/features/renewal/PushKeeper";

const ANDROID = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 Chrome/143.0.0.0 Mobile Safari/537.36";
const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 Version/26.0 Mobile/15E148 Safari/604.1";
const ENDPOINT = "https://push.example.test/send/abc";
const unsubscribe = vi.fn(async () => {
  fake.subscription = null;
  return true;
});
const subscribed = () => ({ endpoint: ENDPOINT, unsubscribe, toJSON: () => ({ endpoint: ENDPOINT, keys: { p256dh: "P", auth: "A" } }) });
const subscribe = vi.fn(async (_: object) => (fake.subscription = subscribed()));
const browser = (id: string, over: Partial<PushBrowser> = {}): PushBrowser => ({ id, name: "Chrome on Android", current: false, createdAt: "2027-01-01T00:00:00Z", lastSentAt: null, lastResult: null, ...over });
const state = (...subscriptions: PushBrowser[]): PushState => ({ publicKey: "KEY", subscriptions });

/** A browser with web push, or one without. */
function device(userAgent: string, push = true, model?: string) {
  const registration = { pushManager: { getSubscription: async () => fake.subscription, subscribe } };
  vi.stubGlobal("navigator", { userAgent, maxTouchPoints: 5, ...(model !== undefined && { userAgentData: { getHighEntropyValues: async () => ({ model }) } }), ...(push && { serviceWorker: { register: vi.fn(), ready: Promise.resolve(registration), getRegistration: async () => registration } }) });
  const Notification = { requestPermission: vi.fn(async () => fake.permission) };
  vi.stubGlobal("Notification", Notification);
  vi.stubGlobal("window", push ? { PushManager: class {}, Notification } : {});
}

let root: ReactTestRenderer;
async function mount(element: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter>{element}</MemoryRouter>
      </QueryClientProvider>,
    );
  });
  await settle();
}
const settle = async () => {
  for (let i = 0; i < 8; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
const text = (node: ReactTestInstance | string): string => (typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join(""));
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const one = (id: string) => {
  const found = all(id);
  expect(found, id).toHaveLength(1);
  return found[0]!;
};
const click = async (id: string) => {
  await act(async () => one(id).props.onClick());
  await settle();
};

beforeEach(() => {
  vi.clearAllMocks();
  Object.assign(fake, { capability: true, subscription: null, permission: "granted" });
  fake.startAuthentication.mockResolvedValue({ id: "cred" });
  device(ANDROID);
  fake.api = {
    getMyPush: vi.fn(async () => state()),
    startMyPushSubscription: vi.fn(async () => ({ publicKey: { challenge: "c" } })),
    addMyPushSubscription: vi.fn(async () => {
      fake.api.getMyPush = vi.fn(async () => state(browser("psh_1", { current: true })));
      return state();
    }),
    testMyPushSubscription: vi.fn(async () => ({ result: "delivered" })),
    removeMyPushSubscription: vi.fn(async () => undefined),
    renameMyPushSubscription: vi.fn(async () => undefined),
    keepMyPushSubscription: vi.fn(async () => ({ kept: true })),
  };
});

it("turns on with one button: the browser's question, then the passkey", async () => {
  device(ANDROID, true, "Pixel 9a");
  await mount(<PhoneNotificationsCard />);
  expect(text(one("push-allow"))).toBe("Allow notifications");
  await click("push-allow");
  expect(subscribe).toHaveBeenCalledWith({ userVisibleOnly: true, applicationServerKey: "KEY" });
  const sub = { endpoint: ENDPOINT, p256dh: "P", auth: "A" };
  expect(fake.api.startMyPushSubscription).toHaveBeenCalledWith(sub);
  expect(fake.api.addMyPushSubscription).toHaveBeenCalledWith(sub, { id: "cred" }, "Pixel 9a");
  expect(text(one("push-on"))).toBe("On for this phone, for all your computers.");
  expect(all("push-allow")).toHaveLength(0);
});

it.each([
  [ANDROID, "Pixel 9a", "Pixel 9a"],
  [ANDROID, "SM-S921B", "Samsung phone"],
  [ANDROID.replace(" Mobile", ""), "SM-X710", "Samsung tablet"],
  // A code is no clearer than "Chrome on Android".
  [ANDROID, "CPH2609", undefined],
  [ANDROID, "", undefined],
  [ANDROID, undefined, undefined],
  ["Mozilla/5.0 (X11; Linux x86_64) Chrome/143.0.0.0 Safari/537.36", "Some Model", undefined],
])("names a device by its model when that is a name: %s %s", async (userAgent, model, name) => {
  device(userAgent, true, model);
  expect(await deviceModel()).toBe(name);
});

it("renames a device in the list, and says why a name is refused", async () => {
  fake.subscription = subscribed();
  fake.api.getMyPush = vi.fn(async () => state(browser("psh_1", { current: true, name: "Pixel 9a" }), browser("psh_2", { name: "Chrome on Linux" })));
  await mount(<PhoneNotificationsCard />);
  expect(text(one("push-list"))).toMatch(/Pixel 9aThis phone.*Chrome on Linux/);
  await click("push-rename-psh_2");
  const type = (value: string) => act(async () => one("rename-input").props.onChange({ target: { value } }));
  await type("Work PC");
  fake.api.renameMyPushSubscription!.mockRejectedValueOnce(new VarlatchApiError(400, { code: "VALIDATION_FAILED" as never, message: "name: must be 1 to 64 visible characters", requestId: "r" }));
  await click("rename-save");
  expect(text(one("rename-device"))).toContain("Use 1 to 64 visible characters.");
  const reads = fake.api.getMyPush.mock.calls.length;
  await click("rename-save");
  expect(fake.api.renameMyPushSubscription).toHaveBeenLastCalledWith("psh_2", "Work PC");
  expect(all("rename-device")).toHaveLength(0);
  expect(fake.api.getMyPush.mock.calls.length).toBeGreaterThan(reads);
});

it("says what to do when notifications are blocked, and when the passkey is not given", async () => {
  fake.permission = "denied";
  await mount(<PhoneNotificationsCard />);
  await click("push-allow");
  expect(text(one("push-error"))).toContain("Allow them in the browser's settings");
  expect(fake.api.startMyPushSubscription).not.toHaveBeenCalled();

  fake.permission = "granted";
  fake.startAuthentication.mockRejectedValueOnce(new DOMException("no", "NotAllowedError"));
  await click("push-allow");
  expect(text(one("push-error"))).toContain("Notifications are still off. Tap the button again.");
  expect(fake.api.addMyPushSubscription).not.toHaveBeenCalled();
  expect(fake.subscription).toBeNull();

  fake.api.startMyPushSubscription!.mockRejectedValueOnce(new VarlatchApiError(403, { code: "PERMISSION_DENIED" as never, message: "no", requestId: "r", details: { reason: "no-trusted-passkey" } }));
  await click("push-allow");
  expect(text(one("push-error"))).toContain("You have no trusted passkey");
});

it("tests and turns off this device, and turns off another", async () => {
  fake.subscription = subscribed();
  fake.api.getMyPush = vi.fn(async () => state(browser("psh_1", { current: true }), browser("psh_2", { name: "Safari on iPhone" })));
  await mount(<PhoneNotificationsCard />);
  expect(text(one("push-list"))).toContain("Safari on iPhone");
  expect(text(one("push-list"))).toContain("Messages go to");
  expect(text(one("push-list"))).toContain("This phone");
  await click("push-test");
  expect(fake.api.testMyPushSubscription).toHaveBeenCalledWith("psh_1");
  // Another device's test shows which one it is; one that is gone leaves this device on.
  fake.api.testMyPushSubscription!.mockResolvedValueOnce({ result: "gone" });
  await click("push-test-psh_2");
  expect(fake.api.testMyPushSubscription).toHaveBeenLastCalledWith("psh_2");
  expect(unsubscribe).not.toHaveBeenCalled();
  expect(all("push-error")).toHaveLength(0);
  await click("push-remove-psh_2");
  expect(fake.api.removeMyPushSubscription).toHaveBeenLastCalledWith("psh_2");
  expect(unsubscribe).not.toHaveBeenCalled();
  await click("push-off");
  expect(fake.api.removeMyPushSubscription).toHaveBeenLastCalledWith("psh_1");
  expect(unsubscribe).toHaveBeenCalledTimes(1);
});

it("takes the newest of this session's subscriptions as this browser's", async () => {
  fake.subscription = subscribed();
  fake.api.getMyPush = vi.fn(async () => state(browser("psh_old", { current: true }), browser("psh_new", { current: true })));
  fake.api.testMyPushSubscription!.mockRejectedValueOnce(new VarlatchApiError(404, { code: "RESOURCE_NOT_FOUND" as never, message: "This device no longer gets notifications", requestId: "r" }));
  await mount(<PhoneNotificationsCard />);
  await click("push-test-psh_old");
  expect(all("push-error")).toHaveLength(0);
  await click("push-test");
  expect(fake.api.testMyPushSubscription).toHaveBeenLastCalledWith("psh_new");
  expect(unsubscribe).not.toHaveBeenCalled();
});

it("offers the button again when this browser lost its permission", async () => {
  fake.api.getMyPush = vi.fn(async () => state(browser("psh_1", { current: true })));
  await mount(<PhoneNotificationsCard />);
  one("push-allow");
  expect(all("push-on")).toHaveLength(0);
});

it("explains the Home Screen on an iPhone, and sends other browsers to a phone", async () => {
  device(IPHONE, false);
  await mount(<PhoneNotificationsCard />);
  expect(text(one("push-home-screen"))).toContain("Add to Home Screen");
  expect(all("push-allow")).toHaveLength(0);
  device("Mozilla/5.0 (X11; Linux x86_64) Old/1.0", false);
  await mount(<PhoneNotificationsCard />);
  expect(text(one("push-unsupported"))).toContain("Open this page on your phone");
  fake.capability = false;
  await mount(<PhoneNotificationsCard />);
  expect(root.toJSON()).toBeNull();
});

it("asks for nothing on a new computer when a phone already gets them", async () => {
  device("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143.0.0.0 Safari/537.36");
  fake.api.getMyPush!.mockResolvedValue(state(browser("psh_phone")));
  await mount(<PhoneNotificationsCard />);
  expect(text(one("push-elsewhere"))).toContain("Already on, for all your computers");
  expect(text(one("push-allow"))).toBe("Get them on this computer too");
  // Its own row, when this browser lost its permission, is no other device.
  await act(async () => root.unmount());
  fake.api.getMyPush!.mockResolvedValue(state(browser("psh_here", { current: true })));
  await mount(<PhoneNotificationsCard />);
  expect(all("push-elsewhere")).toHaveLength(0);
  expect(text(one("push-allow"))).toBe("Allow notifications");
  // A second phone is still offered the one button.
  await act(async () => root.unmount());
  device(ANDROID);
  await mount(<PhoneNotificationsCard />);
  expect(all("push-elsewhere")).toHaveLength(0);
  expect(text(one("push-allow"))).toBe("Allow notifications");
});

it("keeps this browser's subscription with the session, and drops one the server does not know", async () => {
  await mount(<PushKeeper />);
  expect(fake.api.keepMyPushSubscription).not.toHaveBeenCalled();
  fake.subscription = subscribed();
  await mount(<PushKeeper />);
  expect(fake.api.keepMyPushSubscription).toHaveBeenCalledWith(ENDPOINT, undefined);
  expect(unsubscribe).not.toHaveBeenCalled();
  fake.api.keepMyPushSubscription = vi.fn(async () => Promise.reject(new Error("offline")));
  await mount(<PushKeeper />);
  expect(unsubscribe).not.toHaveBeenCalled();
  fake.api.keepMyPushSubscription = vi.fn(async () => ({ kept: false }));
  await mount(<PushKeeper />);
  expect(unsubscribe).toHaveBeenCalledTimes(1);
});

it("shows the device as on once its subscription has moved to the new session", async () => {
  fake.subscription = subscribed();
  let moved = false;
  fake.api.getMyPush = vi.fn(async () => state(browser("psh_1", { current: moved })));
  fake.api.keepMyPushSubscription = vi.fn(async () => ({ kept: (moved = true) }));
  await mount(
    <>
      <PushKeeper />
      <PhoneNotificationsCard />
    </>,
  );
  one("push-on");
  expect(all("push-allow")).toHaveLength(0);
});

it("stays on in an open page when varlatch login signs this browser in again", async () => {
  fake.subscription = subscribed();
  let moved = true;
  fake.api.getMyPush = vi.fn(async () => state(browser("psh_1", { current: moved })));
  fake.api.keepMyPushSubscription = vi.fn(async () => ({ kept: (moved = true) }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const page = () => (
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <PushKeeper />
        <PhoneNotificationsCard />
      </MemoryRouter>
    </QueryClientProvider>
  );
  await act(async () => (root = create(page())));
  await settle();
  // The page's next credential comes from the new session.
  moved = false;
  fake.authEpoch++;
  await act(async () => root.update(page()));
  await act(async () => client.invalidateQueries());
  await settle();
  one("push-on");
  // One being turned on is not known yet: a renewed credential leaves it alone.
  fake.api.keepMyPushSubscription = vi.fn(async () => ({ kept: false }));
  fake.authEpoch++;
  await act(async () => root.update(page()));
  await settle();
  expect(fake.api.keepMyPushSubscription).toHaveBeenCalled();
  expect(unsubscribe).not.toHaveBeenCalled();
});

describe("the service worker", () => {
  const handlers: Record<string, (event: object) => void> = {};
  const showNotification = vi.fn(async (_title: string, _options: { data: { page: string } }) => undefined);
  const openWindow = vi.fn(async (_url: string) => null);
  const self = { location: { origin: "https://varlatch.test" }, registration: { showNotification }, clients: { openWindow }, addEventListener: (name: string, handle: (event: object) => void) => void (handlers[name] = handle) };
  new Function("self", readFileSync(new URL("../public/sw.js", import.meta.url), "utf8"))(self);
  const push = (json: () => unknown) => {
    handlers.push!({ data: { json }, waitUntil: () => undefined });
    return showNotification.mock.lastCall!;
  };

  it("shows a push and opens its page", () => {
    const [title, options] = push(() => ({ web_push: 8030, notification: { title: "box asks for more time", body: "b", tag: "rnr_1", navigate: "https://varlatch.test/me/renewals/rnr_1" } }));
    expect(title).toBe("box asks for more time");
    handlers.notificationclick!({ notification: { close: () => undefined, data: options.data }, waitUntil: () => undefined });
    expect(openWindow).toHaveBeenCalledWith("https://varlatch.test/me/renewals/rnr_1");
  });

  it("opens only this dashboard, shows what it cannot read, and handles no page request", () => {
    for (const navigate of ["https://evil.test/", "javascript:alert(1)", "//evil.test"]) {
      expect(push(() => ({ notification: { title: "t", navigate } }))[1].data.page).toBe("https://varlatch.test/account/machines");
    }
    const [title] = push(() => {
      throw new SyntaxError("not JSON");
    });
    expect(title).toBe("A computer asks for more time");
    expect(Object.keys(handlers).sort()).toEqual(["notificationclick", "push"]);
  });
});
