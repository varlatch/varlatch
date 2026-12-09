// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InstallationRelease } from "@varlatch/protocol";

/**
 * The sidebar's update icon beside the brand mark: for Installation Admins
 * only, when the last release check found a newer release. It names both
 * versions, leads to the Release tab, and stays when the sidebar is collapsed.
 */

const fake = vi.hoisted(() => ({
  collapsed: false,
  admin: true,
  release: null as InstallationRelease | null,
  getInstallationRelease: undefined as unknown as ReturnType<typeof vi.fn>,
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const nothing = { addEventListener: () => {}, removeEventListener: () => {} };
  const g = globalThis;
  vi.stubGlobal("window", {
    ...nothing,
    scrollTo: () => {},
    dispatchEvent: () => true,
    setInterval: g.setInterval.bind(g),
    clearInterval: g.clearInterval.bind(g),
    setTimeout: g.setTimeout.bind(g),
    clearTimeout: g.clearTimeout.bind(g),
  });
  vi.stubGlobal("document", { title: "Varlatch", documentElement: { dataset: {}, classList: { contains: () => false, toggle: () => {} } }, ...nothing });
  vi.stubGlobal("localStorage", { getItem: () => (fake.collapsed ? "collapsed" : null), setItem: () => {}, removeItem: () => {} });
  vi.stubGlobal("matchMedia", () => ({ matches: false, ...nothing }));
});
vi.mock("../src/lib/session", () => ({
  useSession: () => ({
    identityId: "idn_ada",
    signOut: () => {},
    api: {
      listOrganizations: async () => ({ items: [{ id: "org_a", slug: "acme", name: "Acme", role: "owner" }] }),
      incidentFreeze: async () => ({ freeze: null, resumingTargets: null }),
      meta: async () => ({ apiMajor: 1, serverVersion: "0.60.0", capabilities: ["installation.release"] }),
      getMyProfile: async () => ({ name: "Ada" }),
      getInstallationBackups: async () => {
        if (!fake.admin) throw new Error("Installation Admin required");
        return { archives: [], warnings: [] };
      },
      getInstallationRelease: (...args: unknown[]) => fake.getInstallationRelease(...args),
    },
  }),
}));
vi.mock("../src/lib/membership", () => ({ useMembershipWatcher: () => {} }));
vi.mock("../src/shell/roleView", async () => {
  const { ViewScope } = await import("../src/lib/orgView");
  const scope = new ViewScope();
  return { useRoleView: () => ({ key: "acme", scope, mounted: true, visible: true, unresolved: false, retry: () => {} }) };
});
vi.mock("../src/lib/hotkeys", () => ({ useHotkeys: () => {}, modKey: () => "Ctrl" }));
vi.mock("../src/lib/theme", () => ({ applyTheme: () => {}, initialTheme: () => "dark" }));
vi.mock("../src/components/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("../src/shell/ShortcutsDialog", () => ({ ShortcutsDialog: () => null }));
vi.mock("../src/components/Dialog", () => ({ Dialog: () => null, useConfirm: () => async () => true }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({ success: () => {}, error: () => {} }) }));
vi.mock("../src/features/settings/OrganizationDeletion", () => ({ DeletionBanner: () => null }));
vi.mock("../src/features/renewal/RenewalRequests", () => ({ RenewalBanner: () => null }));
// The portal cannot render here; inline, the tooltip's text can be read.
vi.mock("../src/components/Popover", () => ({
  Popover: ({ open, children }: { open: boolean; children: React.ReactNode }) => (open ? <div data-testid="popover">{children}</div> : null),
}));

import { Shell } from "../src/shell/Shell";

const release = (over: Partial<InstallationRelease> = {}): InstallationRelease => ({
  running: "0.60.0",
  newer: true,
  latest: {
    version: "0.63.0",
    publishedAt: "2026-12-01T10:00:00.000Z",
    url: "https://github.com/varlatch/varlatch/releases/tag/v0.63.0",
    repo: "varlatch/varlatch",
    releaseSet: true,
    checkedAt: "2026-12-08T10:00:00.000Z",
  },
  lastAttempt: null,
  unreadable: false,
  ...over,
});

let root: ReactTestRenderer;
beforeEach(() => {
  fake.collapsed = false;
  fake.admin = true;
  fake.release = release();
  fake.getInstallationRelease = vi.fn(async () => fake.release);
});
afterEach(async () => {
  await act(async () => root?.unmount());
});
async function open() {
  const router = createMemoryRouter([{ path: "/o/:org", element: <Shell />, children: [{ path: "projects", element: <p>page</p> }] }], {
    initialEntries: ["/o/acme/projects"],
  });
  await act(async () => {
    root = create(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );
  });
  for (let i = 0; i < 6; i++) await act(async () => new Promise((resolve) => setTimeout(resolve, 0)));
}
const icons = () => root.root.findAll((n) => n.type === "a" && n.props["data-testid"] === "sidebar-update-available");
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const tooltip = () => root.root.findAll((n) => n.type === "div" && n.props["data-testid"] === "popover").map((n) => text(n));

describe("the sidebar's update icon", () => {
  it("shows an Installation Admin the newer release, with both versions, linked to the Release tab", async () => {
    await open();
    const [icon, ...rest] = icons();
    expect(rest).toHaveLength(0);
    expect(icon!.props["aria-label"]).toBe("Update available: v0.60.0 to v0.63.0");
    expect(icon!.props.href).toBe("/installation/settings?tab=release");
    expect(tooltip()).toEqual([]);
    await act(async () => icon!.props.onFocus());
    expect(tooltip()).toEqual(["Update available: v0.60.0 → v0.63.0"]);
    await act(async () => icon!.props.onKeyDown({ key: "Escape" }));
    expect(tooltip()).toEqual([]);
    await act(async () => icon!.props.onMouseEnter());
    expect(tooltip()).toHaveLength(1);
    // Focus still holds after the pointer leaves; only losing both hides it.
    await act(async () => icon!.props.onMouseLeave());
    expect(tooltip()).toHaveLength(1);
    await act(async () => icon!.props.onBlur());
    expect(tooltip()).toEqual([]);
    // And the other way round: hover still holds after blur.
    await act(async () => icon!.props.onMouseEnter());
    await act(async () => icon!.props.onFocus());
    await act(async () => icon!.props.onBlur());
    expect(tooltip()).toHaveLength(1);
    await act(async () => icon!.props.onMouseLeave());
    expect(tooltip()).toEqual([]);
  });

  it("says only that an update is available when the latest version is unknown", async () => {
    fake.release = release({ latest: null });
    await open();
    expect(icons()[0]!.props["aria-label"]).toBe("Update available");
    await act(async () => icons()[0]!.props.onFocus());
    expect(tooltip()).toEqual(["Update available"]);
  });

  it("shows nothing when the check found nothing newer, or has not run", async () => {
    fake.release = release({ newer: false });
    await open();
    expect(fake.getInstallationRelease).toHaveBeenCalled();
    expect(icons()).toHaveLength(0);
    await act(async () => root.unmount());
    fake.release = release({ newer: null, latest: null });
    await open();
    expect(icons()).toHaveLength(0);
  });

  it("shows a member nothing, and never asks for the release", async () => {
    fake.admin = false;
    await open();
    expect(icons()).toHaveLength(0);
    expect(fake.getInstallationRelease).not.toHaveBeenCalled();
  });

  it("stays on the mark when the sidebar is collapsed", async () => {
    fake.collapsed = true;
    await open();
    expect(root.root.findAll((n) => n.type === "span" && text(n) === "Varlatch")).toHaveLength(0);
    const [icon] = icons();
    expect(icon!.props["aria-label"]).toBe("Update available: v0.60.0 to v0.63.0");
    expect(icon!.props.className).toContain("absolute");
  });
});
