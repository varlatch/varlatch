// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { VarlatchApiError, type MyMachine, type RenewalPage } from "@varlatch/sdk";

/**
 * Your machines (ADR-0082 Decision 1): each machine with its state, the
 * waiting ones first and decided on the page at the exact time it shows;
 * rename, Turn off and Revoke; the command for sessions that cannot ask; and
 * no stale list, and no open question about it, once a read fails.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  confirm: vi.fn(),
  startAuthentication: vi.fn(),
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", {
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    addEventListener: () => {},
    removeEventListener: () => {},
  });
  vi.stubGlobal("location", { protocol: "https:", hostname: "varlatch.test", origin: "https://varlatch.test" });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/lib/realtime", () => ({ useMeRealtime: () => {} }));
vi.mock("@simplewebauthn/browser", () => ({ startAuthentication: fake.startAuthentication }));
vi.mock("../src/shell/Shell", () => ({
  errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)),
  useCurrentOrg: () => "acme",
}));
vi.mock("../src/components/Toast", () => ({ useToast: () => fake.toast }));
vi.mock("../src/components/Dialog", () => ({
  useConfirm: () => fake.confirm,
  Dialog: ({ children, footer, "data-testid": id }: { children: React.ReactNode; footer: React.ReactNode; "data-testid": string }) => (
    <div data-testid={id}>
      {children}
      {footer}
    </div>
  ),
}));
// The menu's items as buttons.
vi.mock("../src/components/Select", async (original) => ({
  ...(await original<object>()),
  Menu: ({ items }: { items: { label: string; onSelect: () => void; "data-testid": string }[] }) => (
    <>
      {items.map((i) => (
        <button key={i.label} data-testid={i["data-testid"]} onClick={i.onSelect}>
          {i.label}
        </button>
      ))}
    </>
  ),
}));

import { YourMachinesPage } from "../src/features/account/YourMachinesPage";
import { formatMoment } from "../src/lib/time";

const hour = 60 * 60_000;
const at = (ms: number) => new Date(Date.now() + ms).toISOString();
const machine = (id: string, over: Partial<MyMachine> = {}): MyMachine => ({
  id,
  credentialId: `crd_${id}`,
  name: id,
  named: true,
  system: "Linux",
  state: "signed-in",
  enrolledAt: at(-48 * hour),
  lastUsedAt: at(-hour / 6),
  sessionExpiresAt: at(hour),
  pickedUp: true,
  rule: null,
  askUntil: at(25 * hour),
  remembered: false,
  rememberRule: "remember-blocked",
  request: null,
  ...over,
});
const QUOTE = at(2 * hour);
const REQUEST = { id: "rnw_1", credentialId: "crd_thinkpad", machine: "thinkpad", requestedAt: at(-60_000), expiresAt: at(9 * 60_000), estimateExpiresAt: QUOTE, requesterIp: "203.0.113.7", requesterUserAgent: null };
const requestPage = (over: Partial<RenewalPage> = {}, request: object = {}): RenewalPage =>
  ({
    request: { status: "pending", id: "rnw_1", requestedAt: REQUEST.requestedAt, expiresAt: REQUEST.expiresAt, estimateExpiresAt: QUOTE, rule: null, ...request },
    machine: "thinkpad",
    client: "varlatch CLI 0.72.0 on Linux",
    email: "ada@example.test",
    dashboardUrl: "https://varlatch.test/",
    sourceExpiresAt: at(-hour),
    requesterIp: "203.0.113.7",
    requesterUserAgent: '<img src=x onerror="alert(1)">',
    quotedExpiresAt: QUOTE,
    settingsVersion: 3,
    chainEndsAt: at(72 * hour),
    shortensSource: false,
    addressChanged: false,
    capped: false,
    ...over,
  }) as RenewalPage;
const WAITING = machine("thinkpad", { state: "waiting", sessionExpiresAt: at(-hour), request: REQUEST });
const answer = (machines: MyMachine[], sessions: object[] = []) => vi.fn(async () => ({ machines, sessions, remembering: { allowed: true, periodSeconds: 90 * 86_400, sessionSeconds: 12 * 3600 } }));

let root: ReactTestRenderer;
let client: QueryClient;
beforeEach(() => {
  for (const f of [fake.confirm, fake.startAuthentication, fake.toast.success, fake.toast.error]) f.mockReset();
  fake.confirm.mockResolvedValue(true);
  fake.startAuthentication.mockResolvedValue({ id: "cred" });
  fake.api = {
    listMyMachines: answer([machine("attic")]),
    getMyRenewal: vi.fn(async () => requestPage()),
    startRenewalApproval: vi.fn(async () => ({ publicKey: { challenge: "c1" } })),
    approveRenewal: vi.fn(async () => requestPage({}, { status: "approved", credential: { id: "crd_2", issuedAt: at(0), expiresAt: QUOTE, activated: false, expired: false } })),
    denyRenewal: vi.fn(async () => requestPage({}, { status: "denied" })),
    renameMyMachine: vi.fn(async () => undefined),
    revokeMyCredential: vi.fn(async () => undefined),
    startRememberMyMachine: vi.fn(async () => ({ publicKey: { challenge: "r1" } })),
    rememberMyMachine: vi.fn(async () => undefined),
    forgetMyMachine: vi.fn(async () => undefined),
    disableMyCredentialRemoteRenewal: vi.fn(async () => undefined),
  };
});
afterEach(async () => {
  await act(async () => root.unmount());
});

async function mount() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <YourMachinesPage />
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
const row = (id: string) => text(root.root.find((n) => typeof n.type === "string" && n.props["data-machine"] === id));
const click = async (id: string) => {
  await act(async () => one(id).props.onClick());
  await settle();
};
const refresh = async () => {
  await act(async () => client.invalidateQueries({ queryKey: ["me-machines"] }));
  await settle();
};

it("says what each machine may do next", async () => {
  const soon = at(hour);
  fake.api.listMyMachines = answer([
    machine("attic", { sessionExpiresAt: soon }),
    machine("fresh", { sessionExpiresAt: soon, pickedUp: false, rule: "not-activated", askUntil: null }),
    machine("muted", { sessionExpiresAt: soon, rule: "disabled", askUntil: null }),
    machine("last", { sessionExpiresAt: soon, askUntil: at(hour / 2) }),
    machine("nas", { state: "can-ask", sessionExpiresAt: at(-hour), askUntil: soon }),
    machine("old", { state: "sign-in", sessionExpiresAt: at(-26 * hour), rule: "sign-in-again", askUntil: null, named: false }),
  ]);
  await mount();
  const until = formatMoment(soon);
  expect(row("attic")).toContain(`Signed inUntil ${until}, then it can ask you.`);
  expect(row("fresh")).toContain("Approved; it gets the extra time when it next connects.");
  expect(row("muted")).toContain("then it needs a sign-in: you turned asking off.");
  // Its session ends with its chain: it cannot ask once that is over.
  expect(row("last")).toContain(`Until ${until}, then it needs a sign-in: it has had all the time allowed.`);
  expect(row("nas")).toContain(`Can askSigned out 1h ago. It can ask until ${until}.`);
  expect(row("old")).toContain("Signed out");
  expect(byTestId("machine-name-it-old")).toHaveLength(1);
  expect(byTestId("machine-name-it-attic")).toHaveLength(0);
  // What is already off is not turned off again.
  expect(byTestId("machine-off-muted")).toHaveLength(0);
  expect(byTestId("machines-waiting")).toHaveLength(0);
  expect(one("access-machines-link").props.href).toBe("/o/acme/access?tab=machines");
});

it("approves a waiting machine at exactly the time it shows", async () => {
  fake.api.listMyMachines = answer([WAITING, machine("attic")]);
  await mount();
  expect(text(one("waiting-quote"))).toContain(formatMoment(QUOTE));
  expect(text(one("machines-waiting"))).toContain("203.0.113.7");
  // The machine's words are text, never markup.
  expect(root.root.findAll((n) => n.type === "img")).toHaveLength(0);
  fake.api.listMyMachines = answer([machine("thinkpad", { pickedUp: false }), machine("attic")]);
  await click("waiting-approve-rnw_1");
  expect(fake.api.startRenewalApproval).toHaveBeenCalledWith("rnw_1", { quotedExpiresAt: QUOTE, settingsVersion: 3 });
  expect(fake.api.approveRenewal).toHaveBeenCalledWith("rnw_1", { id: "cred" });
  expect(byTestId("machines-waiting")).toHaveLength(0);
  expect(row("thinkpad")).toContain("Approved");
});

it("denies without a passkey, and says when nothing was approved", async () => {
  fake.api.listMyMachines = answer([WAITING]);
  fake.startAuthentication.mockRejectedValue(Object.assign(new Error("no"), { name: "NotAllowedError" }));
  await mount();
  await click("waiting-approve-rnw_1");
  expect(text(one("waiting-failed"))).toContain("Nothing was approved.");
  expect(fake.api.approveRenewal).not.toHaveBeenCalled();
  await click("waiting-deny-rnw_1");
  expect(fake.api.denyRenewal).toHaveBeenCalledWith("rnw_1");
  expect(text(one("waiting-closed"))).toContain("Denied");
  expect(byTestId("waiting-approve-rnw_1")).toHaveLength(0);
});

it("offers no approval for a capped request, nor for one that cannot be read", async () => {
  fake.api.listMyMachines = answer([WAITING]);
  fake.api.getMyRenewal = vi.fn(async () => requestPage({ capped: true }));
  await mount();
  expect(byTestId("waiting-capped")).toHaveLength(1);
  expect(byTestId("waiting-quote")).toHaveLength(0);
  expect(byTestId("waiting-approve-rnw_1")).toHaveLength(0);
  await act(async () => root.unmount());
  fake.api.getMyRenewal = vi.fn(async () => {
    throw new Error("offline");
  });
  await mount();
  expect(text(one("waiting-error"))).toContain("offline");
  expect(byTestId("waiting-approve-rnw_1")).toHaveLength(0);
});

it("turns off and revokes the machine's newest credential, after a question", async () => {
  await mount();
  fake.confirm.mockResolvedValueOnce(false);
  await click("machine-off-attic");
  expect(fake.api.disableMyCredentialRemoteRenewal).not.toHaveBeenCalled();
  await click("machine-off-attic");
  expect(fake.api.disableMyCredentialRemoteRenewal).toHaveBeenCalledWith("crd_attic");
  expect(fake.api.revokeMyCredential).not.toHaveBeenCalled();
  await click("machine-revoke-attic");
  expect(fake.confirm.mock.lastCall![0].description).toContain("Commands there stop working at once");
  expect(fake.api.revokeMyCredential).toHaveBeenCalledWith("crd_attic");
});

it("renames, and keeps the dialog open when the name is taken", async () => {
  await mount();
  await click("machine-rename-attic");
  const type = (value: string) => act(async () => one("rename-input").props.onChange({ target: { value } }));
  await type("nas");
  fake.api.renameMyMachine = vi.fn(async () => {
    throw new VarlatchApiError(422, { code: "VALIDATION_FAILED", message: "name: taken", requestId: "r", details: { reason: "name-taken" } });
  });
  await click("rename-save");
  expect(text(one("rename-machine"))).toContain("Another machine of yours has this name.");
  fake.api.renameMyMachine = vi.fn(async () => undefined);
  await type("cellar");
  await click("rename-save");
  expect(fake.api.renameMyMachine).toHaveBeenCalledWith("attic", "cellar");
  expect(byTestId("rename-machine")).toHaveLength(0);
});

it("does not pass off an older CLI's label as a computer's name", async () => {
  fake.api.listMyMachines = answer([], [{ credentialId: "crd_9", name: "varlatch CLI 0.76.0 on Linux", system: "Linux", createdAt: at(-hour), lastUsedAt: null, expiresAt: at(hour) }]);
  await mount();
  expect(text(one("session-name"))).toBe("A Linux computer");
  await click("session-allow-crd_9");
  expect(text(one("session-command-crd_9"))).toContain("Run this on that computer, then confirm");
});

it("lists a computer that cannot ask with the others, and shows its command when asked", async () => {
  const desk = { credentialId: "crd_9", name: "desk", system: "macOS", createdAt: at(-hour), lastUsedAt: null, expiresAt: at(hour) };
  // The sign-in that desk had before, and another computer.
  fake.api.listMyMachines = answer([machine("attic"), machine("desk", { state: "sign-in", sessionExpiresAt: at(-hour), rule: "disabled", askUntil: null })], [desk]);
  await mount();
  const list = text(one("machines-list"));
  expect(list).toContain("attic");
  expect(list.split("desk")).toHaveLength(2);
  expect(list).not.toContain("remote-renewal enable");
  await click("session-allow-crd_9");
  expect(text(one("session-command-crd_9"))).toContain("Run this on desk, then confirm");
  expect(text(one("session-command-crd_9"))).toContain("varlatch session remote-renewal enable --server https://varlatch.test");
});

it("says how to sign in when there is no computer", async () => {
  fake.api.listMyMachines = answer([]);
  await mount();
  expect(text(one("machines-empty"))).toContain("varlatch login --server https://varlatch.test");
  expect(byTestId("machines-list")).toHaveLength(0);
});

it("shows no list, and closes its questions, once a read fails", async () => {
  fake.api.listMyMachines = answer([WAITING, machine("attic")]);
  await mount();
  let signal: AbortSignal | undefined;
  fake.confirm.mockImplementation(({ signal: s }: { signal: AbortSignal }) => {
    signal = s;
    return new Promise((resolve) => s.addEventListener("abort", () => resolve(false)));
  });
  await click("machine-revoke-attic");
  expect(signal?.aborted).toBe(false);
  fake.api.listMyMachines = vi.fn(async () => {
    throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "not allowed", requestId: "r" });
  });
  await refresh();
  expect(signal?.aborted).toBe(true);
  expect(fake.api.revokeMyCredential).not.toHaveBeenCalled();
  expect(text(one("machines-error"))).toContain("not allowed");
  for (const id of ["machines-list", "machines-waiting", "machines-empty"]) expect(byTestId(id)).toHaveLength(0);
});

it("remembers a machine with a passkey, and says what that means", async () => {
  fake.api.listMyMachines = answer([machine("attic", { rememberRule: null }), machine("nas", { remembered: true }), machine("kiosk")]);
  await mount();
  expect(byTestId("machine-remembered-nas")).toHaveLength(1);
  expect(byTestId("machine-remembered-attic")).toHaveLength(0);
  // Where an admin has not allowed it, nothing is offered.
  for (const id of ["machine-remember-it-kiosk", "machine-remember-kiosk", "machine-forget-kiosk"]) expect(byTestId(id)).toHaveLength(0);
  await click("machine-remember-it-attic");
  expect(text(one("remember-text"))).toBe("Even if it was off for a while, it can ask you for up to 90 days after it was last signed in. You still say yes every time.");
  fake.startAuthentication.mockRejectedValueOnce(Object.assign(new Error("no"), { name: "NotAllowedError" }));
  await click("remember-confirm");
  expect(text(one("remember-error"))).toContain("Nothing changed.");
  expect(fake.api.rememberMyMachine).not.toHaveBeenCalled();
  await click("remember-confirm");
  expect(fake.startAuthentication).toHaveBeenLastCalledWith({ optionsJSON: { challenge: "r1" } });
  expect(fake.api.rememberMyMachine).toHaveBeenCalledWith("attic", { id: "cred" });
  expect(byTestId("remember-machine")).toHaveLength(0);
});

it("says what an older machine needs before it can be remembered", async () => {
  fake.api.listMyMachines = answer([machine("attic", { rememberRule: "one-key" })]);
  await mount();
  expect(byTestId("machine-remember-it-attic")).toHaveLength(0);
  await click("machine-remember-attic");
  expect(text(one("remember-older"))).toContain("varlatch session remote-renewal enable --server https://varlatch.test");
  expect(byTestId("remember-confirm")).toHaveLength(0);
});

it("stops remembering after a question, without a passkey", async () => {
  fake.api.listMyMachines = answer([machine("nas", { remembered: true })]);
  await mount();
  fake.confirm.mockResolvedValueOnce(false);
  await click("machine-forget-nas");
  expect(fake.api.forgetMyMachine).not.toHaveBeenCalled();
  await click("machine-forget-nas");
  expect(fake.api.forgetMyMachine).toHaveBeenCalledWith("nas");
  expect(fake.startAuthentication).not.toHaveBeenCalled();
});

/** Machines "one", "two", "three", each waiting with request rnw_<name>. */
const waitingTogether = (names: string[], pages: Record<string, Partial<RenewalPage>> = {}) => {
  const page = (id: string, request: object = {}) => requestPage({ machine: id.slice(4), ...pages[id] }, { id, ...request });
  fake.api.listMyMachines = answer(names.map((n) => machine(n, { state: "waiting", request: { ...REQUEST, id: `rnw_${n}`, machine: n } })));
  fake.api.getMyRenewal = vi.fn(async (id: string) => page(id));
  return page;
};
const ask = (id: string) => ({ renewal: id, quotedExpiresAt: QUOTE, settingsVersion: 3 });
const tick = async (id: string, on = true) => {
  await act(async () => one(`waiting-tick-${id}`).props.onChange({ target: { checked: on } }));
  await settle();
};

it("approves the ticked machines with one passkey check, and nothing is ticked for you", async () => {
  const page = waitingTogether(["one", "two", "three"]);
  fake.api.startSeveralRenewalApprovals = vi.fn(async () => ({ publicKey: { challenge: "s1" }, renewals: ["rnw_one", "rnw_three"] }));
  fake.api.approveSeveralRenewals = vi.fn(async () => ({
    results: ["rnw_one", "rnw_three"].map((id) => ({ renewal: id, quoteStale: false, page: page(id, { status: "approved" }) })),
  }));
  await mount();
  for (const n of ["one", "two", "three"]) expect(one(`waiting-tick-rnw_${n}`).props.checked).toBe(false);
  // One way to approve: no button on the cards, and the one below waits for a tick.
  expect(byTestId("waiting-approve-rnw_one")).toHaveLength(0);
  expect(one("several-approve").props.disabled).toBe(true);
  await tick("rnw_one");
  await tick("rnw_two");
  await tick("rnw_three");
  await tick("rnw_two", false);
  expect(text(one("several-approve"))).toContain("Approve 2 computers with passkey");
  await click("several-approve");
  expect(fake.api.startSeveralRenewalApprovals).toHaveBeenCalledWith([ask("rnw_one"), ask("rnw_three")]);
  expect(fake.startAuthentication).toHaveBeenCalledTimes(1);
  expect(fake.api.approveSeveralRenewals).toHaveBeenCalledWith([ask("rnw_one"), ask("rnw_three")], { id: "cred" });
  expect(text(one("several-outcome"))).toContain("Approved: one, three");
});

it("says which were not approved, and never sends one the server left out", async () => {
  const page = waitingTogether(["one", "two", "three"]);
  fake.api.startSeveralRenewalApprovals = vi.fn(async () => ({ publicKey: {}, renewals: ["rnw_one", "rnw_two"] }));
  fake.api.approveSeveralRenewals = vi.fn(async () => ({
    results: [
      { renewal: "rnw_one", quoteStale: false, page: page("rnw_one", { status: "approved" }) },
      { renewal: "rnw_two", quoteStale: false, page: page("rnw_two", { status: "denied" }) },
    ],
  }));
  await mount();
  for (const n of ["one", "two", "three"]) await tick(`rnw_${n}`);
  await click("several-approve");
  expect(fake.api.approveSeveralRenewals.mock.lastCall![0]).toEqual([ask("rnw_one"), ask("rnw_two")]);
  const outcome = text(one("several-outcome"));
  expect(outcome).toContain("Approved: one");
  expect(outcome).toContain("Not approved: two: two is told the renewal was refused.");
  expect(outcome).toContain("Not approved: three: its request changed.");
});

it("does not claim that nothing was approved when the answer is lost", async () => {
  waitingTogether(["one", "two"]);
  fake.api.startSeveralRenewalApprovals = vi.fn(async () => ({ publicKey: {}, renewals: ["rnw_one"] }));
  fake.api.approveSeveralRenewals = vi.fn(async () => Promise.reject(new TypeError("fetch failed")));
  await mount();
  await tick("rnw_one");
  await click("several-approve");
  expect(text(one("several-failed"))).toContain("may have been approved");
  expect(text(one("several-failed"))).not.toContain("Nothing was approved");
});

it("approves nothing when the passkey prompt is dismissed, and keeps the ticks", async () => {
  waitingTogether(["one", "two"]);
  fake.api.startSeveralRenewalApprovals = vi.fn(async () => ({ publicKey: {}, renewals: ["rnw_one"] }));
  fake.api.approveSeveralRenewals = vi.fn();
  fake.startAuthentication.mockRejectedValue(Object.assign(new Error("no"), { name: "NotAllowedError" }));
  await mount();
  await tick("rnw_one");
  await click("several-approve");
  expect(text(one("several-failed"))).toContain("Nothing was approved.");
  expect(fake.api.approveSeveralRenewals).not.toHaveBeenCalled();
  expect(one("waiting-tick-rnw_one").props.checked).toBe(true);
});

it("offers ticks only where at least two can be approved, and notes another address", async () => {
  waitingTogether(["one", "two"], { rnw_two: { capped: true }, rnw_one: { addressChanged: true } });
  await mount();
  expect(byTestId("several-hint")).toHaveLength(0);
  expect(byTestId("waiting-tick-rnw_one")).toHaveLength(0);
  expect(byTestId("waiting-approve-rnw_one")).toHaveLength(1);
  expect(text(one("waiting-address-changed"))).toContain("a different internet address");
});
