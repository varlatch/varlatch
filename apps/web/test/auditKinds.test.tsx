// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from "node:fs";
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The audit log's segments (what was shown, changed or refused), the same
 * thing said once with how often, and webhooks told about groups of events.
 */

const fake = vi.hoisted(() => ({ api: {} as Record<string, ReturnType<typeof vi.fn>>, capabilities: new Set<string>() }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("matchMedia", () => ({ matches: true, addEventListener: () => {}, removeEventListener: () => {} }));
  vi.stubGlobal("window", { addEventListener: () => {}, removeEventListener: () => {}, setInterval: () => 0, clearInterval: () => {}, clearTimeout: () => {} });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/lib/realtime", () => ({ useMirrorInvalidation: () => {}, useMirrorSignal: () => {}, useMeSignal: () => {}, useRealtimeConnected: () => true }));
vi.mock("../src/features/audit/useAuditNames", () => ({ useAuditNames: () => ({ names: emptyResolver, identities: [], identityById: new Map() }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (e: Error) => e.message }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ error: () => {}, success: () => {} }) }));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ children, footer, dismissable, "data-testid": id }: Record<string, React.ReactNode>) => (
    <div data-testid={id as string} data-dismissable={String(dismissable)}>
      {children}
      {footer}
    </div>
  ),
  useConfirm: () => vi.fn(),
}));
vi.mock("../src/features/projects/hooks", () => ({
  useCapability: (c: string) => fake.capabilities.has(c),
  useProjects: () => ({ data: { items: [] } }),
}));

import { VarlatchApiError } from "@varlatch/sdk";
import { AuditTimeline, NO_FILTERS, serverFilters, useServerFiltering, type AuditFilterState } from "../src/features/audit/AuditTimeline";
import { describeEvent, emptyResolver } from "../src/features/audit/describe";
import { CHANGES, WEBHOOK_GROUPS, groupsOf, isOfKind } from "../src/features/audit/kinds";
import { WebhooksSection, chosenTypes } from "../src/features/audit/WebhooksSection";

let root: ReactTestRenderer;
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const text = (n: { children: unknown[] }): string => n.children.map((c) => (typeof c === "string" ? c : text(c as never))).join("");
async function mount(node: React.ReactNode) {
  await act(async () => {
    root = create(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter>{node}</MemoryRouter>
      </QueryClientProvider>,
    );
  });
  for (let i = 0; i < 4; i++) await act(async () => void (await new Promise((r) => setTimeout(r, 1))));
}
beforeEach(() => {
  fake.api = {};
  fake.capabilities = new Set(["audit.filters", "audit.attribution", "audit.filters.types"]);
});

// Noon, so that no two of them fall on different days.
const NOW = new Date().setHours(12, 0, 0, 0);
const event = (id: string, secondsAgo: number, over: Record<string, unknown> = {}) => ({
  eventId: id,
  eventType: "authorization.denied",
  decision: "deny",
  actorIdentityId: "idn_ci",
  occurredAt: new Date(NOW - secondsAgo * 1000).toISOString(),
  resource: {},
  metadata: { action: "secret.reveal" },
  ...over,
});
describe("the kinds of events", () => {
  it("asks the server for each", () => {
    expect(serverFilters({ ...NO_FILTERS, kind: "refused" }, {}, undefined)).toEqual({ decision: "deny" });
    expect(serverFilters({ ...NO_FILTERS, kind: "secrets" }, {}, undefined)).toEqual({ eventType: "secret.disclosed" });
    const changes = serverFilters({ ...NO_FILTERS, kind: "changes" }, {}, undefined).eventType!.split(",");
    expect(changes).toContain("grant.*");
    // The most the server takes in one filter.
    expect(changes.length).toBeLessThanOrEqual(50);
  });

  it("filters what is loaded on a server that takes one event type only", async () => {
    let used: boolean | undefined;
    const Probe = ({ kind }: { kind: AuditFilterState["kind"] }) => {
      used = useServerFiltering({ actor: "", kind });
      return null;
    };
    fake.capabilities.delete("audit.filters.types");
    await mount(<Probe kind="changes" />);
    expect(used).toBe(false);
    await mount(<Probe kind="refused" />);
    expect(used).toBe(true);
    expect(isOfKind("changes", { eventType: "grant.created", decision: "info" })).toBe(true);
    expect(isOfKind("changes", { eventType: "secret.disclosed", decision: "allow" })).toBe(false);
  });
});

describe("the same thing again", () => {
  it("is one line with how often; another person's, or another outcome, is not", async () => {
    const events = [event("e1", 1), event("e2", 2), event("e3", 3), event("e4", 4, { actorIdentityId: "idn_zoe" }), event("e5", 5)];
    fake.api["listAuditEvents"] = vi.fn().mockResolvedValue({ items: events, nextCursor: null });
    await mount(<AuditTimeline org="acme" filters={NO_FILTERS} onFiltersChange={() => {}} />);
    const rows = root.root.findAll((n) => n.type === "li" && n.props["data-audit-row"]);
    expect(rows).toHaveLength(3);
    expect(text(rows[0]!)).toContain("3 times");
    expect(text(rows[1]!)).not.toContain("times");
    // Opened, it says when the others were.
    await act(async () => rows[0]!.props.onClick());
    expect(text(all("audit-also-at")[0]!).split(", ")).toHaveLength(2);
  });

  it("is not folded away when it was about something else, and a word finds a folded one", async () => {
    const shown = (id: string, secondsAgo: number, items: string) => event(id, secondsAgo, { eventType: "secret.disclosed", decision: "allow", metadata: { items } });
    const events = [shown("e1", 1, "ALPHA@v2"), shown("e2", 2, "ALPHA@v1"), shown("e3", 3, "BETA@v1")];
    fake.api["listAuditEvents"] = vi.fn().mockResolvedValue({ items: events, nextCursor: null });
    const rows = () => root.root.findAll((n) => n.type === "li" && n.props["data-audit-row"]);
    await mount(<AuditTimeline org="acme" filters={NO_FILTERS} onFiltersChange={() => {}} />);
    expect(rows()).toHaveLength(2);
    await mount(<AuditTimeline org="acme" filters={{ ...NO_FILTERS, text: "alpha@v1" }} onFiltersChange={() => {}} />);
    expect(rows()).toHaveLength(1);
  });
});

describe("every type the server records", () => {
  const types = readFileSync(new URL("../../../go/server/audit/types.go", import.meta.url), "utf8").match(/"[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+"/g)!.map((t) => t.slice(1, -1));

  // A new type fails here until somebody decides whether a webhook tells about it.
  it("is in a group a webhook can be told about, or left out on purpose", () => {
    const grouped = new Set(WEBHOOK_GROUPS.flatMap((g) => g.types));
    const leftOut = [
      // Signing in, readings and checks: often, and nothing changed.
      /^authentication\./,
      /^value\.(disclosed|validated)$/,
      /^secret\.validated$/,
      /^capability\.(issued|exercised|revoked)$/,
      /^security_control\.would_block$/,
      /^sync\./,
      // About the server or one person, not this organization.
      /^(installation|bootstrap|recovery|setup|reenrollment|tailnet)\./,
      /^identity\.(profile_updated|notification_url_\w+|push_(subscribed|unsubscribed|renamed))$/,
      /^credential\.(expiry_capped|superseded)$/,
      /^audit_export\.stream_started$/,
      /^invitation\.group_skipped$/,
      /^organization\.(created|deleted)$/,
      /^(audit_tombstone|exposure)\./,
    ];
    expect([...grouped].filter((t) => !types.includes(t))).toEqual([]);
    expect(types.filter((t) => !grouped.has(t) && !leftOut.some((l) => l.test(t)))).toEqual([]);
    expect(CHANGES.filter((t) => !types.some((x) => (t.endsWith(".*") ? x.startsWith(t.slice(0, -1)) : x === t)))).toEqual([]);
  });

  it("says what happened to people and projects in words", () => {
    const say = (eventType: string, over: Record<string, unknown>) =>
      describeEvent({ eventType, decision: "info", actorIdentityId: "idn_a", ...over } as never)
        .segments.map((p) => (typeof p === "string" ? p : p.text))
        .join("");
    expect(say("membership.role_changed", { resource: { identityId: "idn_b" }, metadata: { previousRole: "viewer", role: "admin" } })).toBe("made someone an admin (was viewer)");
    expect(say("membership.removed", { resource: { identityId: "idn_a" } })).toBe("left the organization");
    expect(say("membership.removed", { resource: { identityId: "idn_b" } })).toBe("removed someone from the organization");
    expect(say("project.deleted", { resource: { projectSlug: "shop" }, metadata: { name: "Shop" } })).toBe("deleted project Shop");
  });
});

describe("webhooks", () => {
  it("shows stored types as the groups they make up, and keeps the rest", () => {
    const refused = WEBHOOK_GROUPS.find((g) => g.key === "refused")!.types;
    expect(groupsOf([...refused, "secret.validated"])).toEqual({ groups: ["refused"], rest: ["secret.validated"] });
    // Part of a group is not the group: saving must not widen it.
    expect(groupsOf(["authorization.denied"])).toEqual({ groups: [], rest: ["authorization.denied"] });
    expect(chosenTypes(false, ["refused"], "secret.validated, authorization.denied")).toEqual([...refused, "secret.validated"]);
    expect(chosenTypes(true, ["refused"], "x.y")).toBeNull();
  });

  it("every group together fits in one webhook", () => {
    expect(chosenTypes(false, WEBHOOK_GROUPS.map((g) => g.key), "")!.length).toBeLessThanOrEqual(100);
  });

  it("shows the signing secret of a new one once, and no old list after a failed refresh", async () => {
    fake.api["listWebhooks"] = vi.fn().mockResolvedValue({ items: [] });
    fake.api["createWebhook"] = vi.fn().mockResolvedValue({ secret: "whsec_1", url: "https://x.example" });
    await mount(<WebhooksSection org="acme" orgId="org_1" />);
    await act(async () => all("add-webhook")[0]!.props.onClick());
    await act(async () => all("webhook-url")[0]!.props.onChange({ target: { value: "https://x.example" } }));
    await act(async () => all("save-webhook")[0]!.props.onClick());
    for (let i = 0; i < 4; i++) await act(async () => void (await new Promise((r) => setTimeout(r, 1))));
    expect(fake.api["createWebhook"]).toHaveBeenCalledWith("acme", { url: "https://x.example", eventTypes: WEBHOOK_GROUPS[0]!.types });
    expect(text(all("webhook-secret-value")[0]!)).toBe("whsec_1");
    // A stray click or Escape must not lose it.
    expect(all("webhook-secret")[0]!.props["data-dismissable"]).toBe("false");
    await act(async () => all("dismiss-webhook-secret")[0]!.props.onClick());
    expect(JSON.stringify(root.toJSON())).not.toContain("whsec_1");

    fake.api["listWebhooks"] = vi.fn().mockRejectedValue(new Error("Offline"));
    await mount(<WebhooksSection org="acme" orgId="org_1" />);
    expect(text(all("webhooks-error")[0]!)).toContain("Offline");
    expect(all("webhooks-empty")).toHaveLength(0);
  });

  it("shows someone else's change instead of writing over it", async () => {
    const hook = { id: "whk_1", url: "https://x.example", eventTypes: ["secret.disclosed"], version: 1, createdAt: "2026-01-01T00:00:00Z" };
    fake.api["listWebhooks"] = vi.fn().mockResolvedValue({ items: [hook] });
    await mount(<WebhooksSection org="acme" orgId="org_1" />);
    await act(async () => all("edit-webhook-whk_1")[0]!.props.onClick());
    await act(async () => all("webhook-url")[0]!.props.onChange({ target: { value: "https://mine.example" } }));
    fake.api["listWebhooks"] = vi.fn().mockResolvedValue({ items: [{ ...hook, url: "https://theirs.example", version: 2 }] });
    fake.api["updateWebhook"] = vi.fn().mockRejectedValueOnce(new VarlatchApiError(409, { code: "VERSION_CONFLICT", message: "changed", requestId: "req_1" })).mockResolvedValue({});
    const save = async () => {
      await act(async () => all("save-webhook")[0]!.props.onClick());
      for (let i = 0; i < 4; i++) await act(async () => void (await new Promise((r) => setTimeout(r, 1))));
    };
    await save();
    expect(all("webhook-overtaken")).toHaveLength(1);
    expect(all("webhook-url")[0]!.props.value).toBe("https://theirs.example");
    await save();
    expect(fake.api["updateWebhook"]).toHaveBeenLastCalledWith("acme", "whk_1", { expectedVersion: 2, url: "https://theirs.example", eventTypes: ["secret.disclosed"] });
  });

  it("does not take a part of a name for an event", async () => {
    fake.api["listWebhooks"] = vi.fn().mockResolvedValue({ items: [] });
    await mount(<WebhooksSection org="acme" orgId="org_1" />);
    await act(async () => all("add-webhook")[0]!.props.onClick());
    await act(async () => all("webhook-url")[0]!.props.onChange({ target: { value: "https://x.example" } }));
    const type = (value: string) => act(async () => all("webhook-event-types")[0]!.props.onChange({ target: { value } }));
    await type("secret.*");
    expect(all("save-webhook")[0]!.props.disabled).toBe(true);
    await type("secret.validated");
    expect(all("save-webhook")[0]!.props.disabled).toBe(false);
  });
});
