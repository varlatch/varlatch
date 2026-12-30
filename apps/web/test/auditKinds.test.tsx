// SPDX-License-Identifier: AGPL-3.0-or-later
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
  Dialog: ({ children, footer, "data-testid": id }: Record<string, React.ReactNode>) => (
    <div data-testid={id as string}>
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

import { AuditTimeline, NO_FILTERS, serverFilters, useServerFiltering, type AuditFilterState } from "../src/features/audit/AuditTimeline";
import { emptyResolver } from "../src/features/audit/describe";
import { WEBHOOK_GROUPS, groupsOf, isOfKind } from "../src/features/audit/kinds";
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
    await act(async () => all("dismiss-webhook-secret")[0]!.props.onClick());
    expect(JSON.stringify(root.toJSON())).not.toContain("whsec_1");

    fake.api["listWebhooks"] = vi.fn().mockRejectedValue(new Error("Offline"));
    await mount(<WebhooksSection org="acme" orgId="org_1" />);
    expect(text(all("webhooks-error")[0]!)).toContain("Offline");
    expect(all("webhooks-empty")).toHaveLength(0);
  });
});
