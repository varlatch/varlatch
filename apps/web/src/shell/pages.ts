// SPDX-License-Identifier: AGPL-3.0-or-later
import { FolderClosed, Plug, ScrollText, Server, Settings, ShieldCheck, UserRound, Users, type LucideIcon } from "lucide-react";
import type { AccessView } from "../features/access/shared";

/**
 * Every page with a name: the menu, the tab bars, the "G" shortcuts and the
 * command palette are all made from these lists, so a page or tab added here
 * is in each of them. Its address is still a route of app.tsx;
 * commandPalette.test.tsx fails for a route or a tab bar that is not here.
 */

/** An Organization's pages, at /o/:org/<key>. Who sees which: `inMenu`. */
export const ORG_PAGES: readonly { key: string; label: string; menuLabel?: string; icon: LucideIcon; hotkey: string }[] = [
  { key: "projects", label: "Projects", icon: FolderClosed, hotkey: "p" },
  { key: "access", label: "Access", icon: Users, hotkey: "a" },
  { key: "connections", label: "Connections", icon: Plug, hotkey: "c" },
  { key: "audit", label: "Audit log", menuLabel: "Audit", icon: ScrollText, hotkey: "l" },
  { key: "security", label: "Security", icon: ShieldCheck, hotkey: "k" },
  { key: "settings", label: "Settings", icon: Settings, hotkey: "s" },
];
export const ACCOUNT_PAGE = { label: "My account", icon: UserRound, hotkey: "m", to: "/account" };
export const SERVER_PAGE = { label: "Server", icon: Server, to: "/installation/settings" };

/** What decides whether a tab is there. */
export type Shown = {
  sees: AccessView;
  /** This server has remote renewal (remoteRenewalAvailable). */
  renewal: boolean;
  /** The offline watcher is set up (useWatcherShown). */
  watcher: boolean;
};

export type PageTab = {
  key: string;
  label: string;
  /** What follows the page's own address. */
  path: string;
  testId: string;
  /** Other words the palette finds it by. */
  search?: string;
  /** Always there when left out. */
  shown?: (s: Shown) => boolean;
};

export const ACCOUNT_TABS = [
  { key: "profile", label: "Profile", path: "", testId: "account-tab-profile" },
  { key: "security", label: "Security", path: "/security", testId: "account-tab-security", search: "passkeys" },
  {
    key: "machines",
    label: "My computers",
    path: "/machines",
    testId: "account-tab-machines",
    search: "machines devices",
    shown: (s) => s.renewal,
  },
  { key: "sessions", label: "Sessions", path: "/sessions", testId: "account-tab-sessions" },
] as const satisfies readonly PageTab[];

/** `advanced`: the parts few need, together under one tab. */
export const ACCESS_TABS = [
  { key: "members", label: "People", path: "?tab=members", testId: "access-tab-members", advanced: false },
  { key: "machines", label: "Machines", path: "?tab=machines", testId: "access-tab-machines", advanced: false, shown: (s) => s.sees.identities },
  { key: "grants", label: "Who may do what", path: "?tab=grants", testId: "access-tab-grants", advanced: true, search: "advanced", shown: (s) => s.sees.policy },
  { key: "roles", label: "Roles and teams", path: "?tab=roles", testId: "access-tab-roles", advanced: true, search: "advanced", shown: (s) => s.sees.policy },
  { key: "advanced", label: "Network rules", path: "?tab=advanced", testId: "access-tab-rules", advanced: true, search: "advanced", shown: (s) => s.sees.policy },
] as const satisfies readonly (PageTab & { advanced: boolean })[];

export const SERVER_TABS = [
  {
    key: "backups",
    label: "Backups",
    path: "?tab=backups",
    testId: "installation-tab-backups",
    subtitle: "Could you get everything back if this server were lost?",
  },
  { key: "tailnet", label: "Tailnet", path: "?tab=tailnet", testId: "installation-tab-tailnet", subtitle: "How this server is reached over Tailscale." },
  {
    key: "release",
    label: "Updates",
    path: "?tab=release",
    testId: "installation-tab-release",
    subtitle: "Which version runs here, and whether there is a newer one.",
  },
  {
    key: "outbound",
    label: "Network",
    path: "?tab=outbound",
    testId: "installation-tab-outbound",
    subtitle: "Which private addresses this server may connect to.",
  },
  {
    key: "watcher",
    label: "Watcher",
    path: "?tab=watcher",
    testId: "installation-tab-watcher",
    subtitle: "Would anyone notice if this server went quiet?",
    shown: (s) => s.watcher,
  },
  {
    key: "renewal",
    label: "Phone approvals",
    path: "?tab=renewal",
    testId: "installation-tab-renewal",
    subtitle: "Whether people may give a computer more time from their phone.",
    shown: (s) => s.renewal,
  },
] as const satisfies readonly (PageTab & { subtitle: string })[];

export const PROJECT_TABS = [
  { key: "values", label: "Values", path: "", testId: "project-tab-values" },
  { key: "contract", label: "Contract", path: "/contract", testId: "project-tab-contract" },
  { key: "integrations", label: "Integrations", path: "/integrations", testId: "project-tab-integrations" },
  { key: "activity", label: "Activity", path: "/activity", testId: "project-tab-activity" },
] as const satisfies readonly PageTab[];

export const ENVIRONMENT_TABS = [
  { key: "values", label: "Values", path: "", testId: "env-tab-values" },
  { key: "integrations", label: "Integrations", path: "/integrations", testId: "integrations-link" },
  { key: "activity", label: "Activity", path: "/activity", testId: "env-tab-activity" },
] as const satisfies readonly PageTab[];

/** The tabs that are there, given what decides it for this page. */
export function shownTabs<T extends PageTab>(tabs: readonly T[], shown: Partial<Shown> = {}): T[] {
  const s: Shown = { sees: { identities: false, policy: false, audit: false, integrations: false }, renewal: false, watcher: false, ...shown };
  return tabs.filter((t) => t.shown?.(s) ?? true);
}

/** Tabs with addresses of their own, for a tab bar. */
export function linkTabs(tabs: readonly PageTab[], base: string, counts: Record<string, number> = {}) {
  return tabs.map((t) => ({
    key: t.key,
    label: t.label,
    to: `${base}${t.path}`,
    end: t.path === "",
    // A zero says nothing.
    count: counts[t.key] || undefined,
    "data-testid": t.testId,
  }));
}

export type TabbedPage = { key: string; hint: string; mono?: boolean; icon: LucideIcon; base: string; tabs: readonly PageTab[] };

/** Every page with tabs that can be opened from here, the nearest first. */
export function tabbedPages(at: { org?: string | undefined; project?: string | undefined; env?: string | undefined; access: boolean; admin: boolean }): TabbedPage[] {
  const { org, project, env } = at;
  const inProject = `/o/${org}/p/${project}`;
  return [
    ...(org && project && env
      ? [{ key: "environment", hint: `${project} / ${env}`, mono: true, icon: FolderClosed, base: `${inProject}/e/${encodeURIComponent(env)}`, tabs: ENVIRONMENT_TABS }]
      : []),
    ...(org && project ? [{ key: "project", hint: project, mono: true, icon: FolderClosed, base: inProject, tabs: PROJECT_TABS }] : []),
    { key: "account", hint: ACCOUNT_PAGE.label, icon: ACCOUNT_PAGE.icon, base: ACCOUNT_PAGE.to, tabs: ACCOUNT_TABS },
    ...(org && at.access ? [{ key: "access", hint: "Access", icon: Users, base: `/o/${org}/access`, tabs: ACCESS_TABS }] : []),
    ...(at.admin ? [{ key: "server", hint: SERVER_PAGE.label, icon: SERVER_PAGE.icon, base: SERVER_PAGE.to, tabs: SERVER_TABS }] : []),
  ];
}
