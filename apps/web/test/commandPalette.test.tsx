// SPDX-License-Identifier: AGPL-3.0-or-later
import { readdirSync, readFileSync } from "node:fs";
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, type RouteObject } from "react-router-dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/** The command palette finds every page a person can open, tabs included. */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, unknown>,
  capabilities: [] as string[],
  renewal: true,
  events: new EventTarget(),
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const nothing = { addEventListener: () => {}, removeEventListener: () => {} };
  vi.stubGlobal("window", {
    location: { origin: "https://varlatch.example" },
    addEventListener: fake.events.addEventListener.bind(fake.events),
    removeEventListener: fake.events.removeEventListener.bind(fake.events),
    dispatchEvent: fake.events.dispatchEvent.bind(fake.events),
  });
  vi.stubGlobal("document", { documentElement: { dataset: { theme: "dark" } }, activeElement: null, body: {}, ...nothing });
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => {}, removeItem: () => {} });
  vi.stubGlobal("matchMedia", () => ({ matches: false, ...nothing }));
});
vi.mock("react-dom", async (original) => ({ ...(await original<object>()), createPortal: (node: React.ReactNode) => node }));
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api, identityId: "idn_ada" }), SessionProvider: () => null }));
vi.mock("../src/lib/realtime", async (original) => ({ ...(await original<object>()), useOrgRealtime: () => {} }));
vi.mock("../src/lib/backend", async (original) => ({
  ...(await original<object>()),
  backend: () => ({ session: fake.renewal ? "varlatchd" : "better-auth", realtime: "none" }),
}));
vi.mock("../src/lib/tailnetConnection", async (original) => ({
  ...(await original<object>()),
  useTailnetConnection: () => ({ connection: { status: "disconnected" }, client: null }),
}));
vi.mock("../src/features/projects/hooks", async (original) => ({
  ...(await original<object>()),
  useCapability: (c: string) => fake.capabilities.includes(c),
}));

import { routes } from "../src/app";
import { CommandPalette } from "../src/components/CommandPalette";
import { Shell } from "../src/shell/Shell";
import { ACCESS_TABS, ACCOUNT_TABS, ENVIRONMENT_TABS, PROJECT_TABS, SERVER_TABS } from "../src/shell/pages";
import { myPermissionsKey } from "../src/features/security-controls/keys";
import { createTestQueryClient, flush } from "./harness";

let root: ReactTestRenderer;

async function openPalette(path: string, { admin = false, actions }: { admin?: boolean; actions?: string[] } = {}) {
  const client = createTestQueryClient();
  // What the shell has read before the palette opens.
  if (admin) client.setQueryData(["installation-backups"], {});
  if (actions) client.setQueryData(myPermissionsKey("acme"), { actions, manageIntegrations: false });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>
          <CommandPalette currentOrg="acme" />
        </MemoryRouter>
      </QueryClientProvider>,
      { createNodeMock: () => ({ querySelector: () => null, focus: () => {} }) },
    );
  });
  await act(async () => void window.dispatchEvent(new Event("varlatch:open-palette")));
  await flush(4);
}

const pages = () =>
  root.root
    .findAll((n) => typeof n.type === "string" && String(n.props["data-palette-entry"]).startsWith("page:"))
    .map((n) => n.props["data-palette-entry"] as string);

async function search(text: string) {
  await act(async () => root.root.findByProps({ "data-testid": "palette-input" }).props.onChange({ target: { value: text } }));
  await flush(2);
  return pages();
}

/** Opens the first result in a new tab, and says where it leads. */
async function leadsTo(text: string) {
  const [first] = await search(text);
  const open = vi.fn();
  (window as unknown as { open: unknown }).open = open;
  await act(async () => root.root.find((n) => typeof n.type === "string" && n.props["data-palette-entry"] === first).props.onClick({ ctrlKey: true }));
  return open.mock.calls[0]?.[0] as string;
}

beforeEach(() => {
  fake.renewal = true;
  fake.capabilities = [];
  fake.api = {
    listProjects: async () => ({ items: [] }),
    listEnvironments: async () => ({ items: [] }),
    myOrganizationPermissions: async () => ({ actions: [] }),
    myProjectPermissions: async () => ({ actions: [], environments: [] }),
    getInstallationWatcher: async () => ({ enabled: true }),
  };
});
afterEach(async () => {
  await act(async () => root?.unmount());
});

const ALL_TABS = [...ACCOUNT_TABS, ...ACCESS_TABS, ...SERVER_TABS, ...PROJECT_TABS, ...ENVIRONMENT_TABS];

describe("the command palette's pages", () => {
  it("finds My computers", async () => {
    await openPalette("/o/acme/projects");
    expect(await search("my computers")).toEqual(["page:account:machines"]);
    expect(await leadsTo("my computers")).toBe("/account/machines");
  });

  it("opens on the main pages only", async () => {
    await openPalette("/o/acme/p/api", { admin: true });
    expect(pages()).toEqual([
      "page:projects", "page:access", "page:connections", "page:audit", "page:security", "page:settings", "page:account", "page:server",
    ]);
  });

  it("still finds the organization's pages from the account pages", async () => {
    await openPalette("/account/machines");
    expect(await leadsTo("audit log")).toBe("/o/acme/audit");
  });

  it("finds the tabs of Access and of the Server page", async () => {
    fake.capabilities = ["installation.watcher"];
    await openPalette("/o/acme/projects", { admin: true });
    expect(await leadsTo("roles and teams")).toBe("/o/acme/access?tab=roles");
    expect(await leadsTo("backups")).toBe("/installation/settings?tab=backups");
    expect(await search("watcher")).toEqual(["page:server:watcher"]);
  });

  it("offers no page that would only say it is closed", async () => {
    fake.renewal = false;
    await openPalette("/o/acme/projects", { actions: ["organization.read"] });
    for (const text of ["my computers", "roles and teams", "people", "backups", "server"]) expect(await search(text)).toEqual([]);
    await act(async () => root.unmount());

    // Loaded on an account page, where nothing else asks what the caller may do.
    fake.capabilities = ["organizations.permissions"];
    fake.api.myOrganizationPermissions = async () => ({ actions: ["organization.read"], manageIntegrations: false });
    await openPalette("/account/sessions");
    for (const text of ["roles and teams", "people", "audit log", "connections"]) expect(await search(text)).toEqual([]);
  });

  it("offers every page in the shell", async () => {
    // Not places to go to by name: a planned move, and where GitHub sends the browser back.
    const elsewhere = ["/o/acme/p/api/moves/:move", "/o/acme/connections/github-app"];
    const found: string[] = [];
    const walk = (list: RouteObject[], base: string, inShell: boolean) => {
      for (const r of list) {
        const shell = inShell || (r.element as React.ReactElement | undefined)?.type === Shell;
        const path = r.path?.startsWith("/") ? r.path : r.path ? `${base}/${r.path}` : base;
        if (r.children) walk(r.children, path, shell);
        else if (shell && r.path !== "*" && path !== "/o/:org") {
          found.push(path.replace(":org", "acme").replace(":project", "api").replace(":env", "dev"));
        }
      }
    };
    walk(routes, "", false);
    expect(found).toContain("/account/machines");

    await openPalette("/o/acme/p/api/e/dev", { admin: true });
    const offered = new Set<string>();
    const open = (to: string) => void offered.add(to.split("?")[0]!);
    (window as unknown as { open: unknown }).open = open;
    for (const text of ["", ...ALL_TABS.map((t) => t.label)]) {
      await search(text);
      for (const n of root.root.findAll((x) => typeof x.type === "string" && String(x.props["data-palette-entry"]).startsWith("page:"))) {
        await act(async () => n.props.onClick({ ctrlKey: true }));
      }
    }
    expect(found.filter((p) => !elsewhere.includes(p) && !offered.has(p))).toEqual([]);
  });

  it("knows every tab bar", () => {
    // Not pages: the same one-time command for a shell, GitHub Actions and Docker.
    const elsewhere = ["features/access/MachinesTab.tsx"];
    const src = new URL("../src/", import.meta.url);
    const own = (readdirSync(src, { recursive: true }) as string[]).filter((file) => {
      if (!file.endsWith(".tsx")) return false;
      const text = readFileSync(new URL(file, src), "utf8");
      return text.includes("<Tabs") && !text.includes("shell/pages");
    });
    expect(own).toEqual(elsewhere);
  });
});
