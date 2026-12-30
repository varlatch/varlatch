// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useMemo, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useMatches, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Building2,
  Check,
  ChevronsUpDown,
  FolderClosed,
  LogOut,
  Menu as MenuIcon,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Plus,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  Users,
} from "lucide-react";
import type { Organization } from "@varlatch/protocol";
import { useSession } from "../lib/session";
import { useMembershipWatcher } from "../lib/membership";
import { useRoleView } from "./roleView";
import { ViewApiContext, ViewScopeContext } from "../lib/orgView";
import { ViewTailnetClient } from "../lib/tailnetConnection";
import { displayEmail } from "../lib/identity";
import { applyTheme, initialTheme, type Theme } from "../lib/theme";
import { modKey, useHotkeys } from "../lib/hotkeys";
import { Avatar, Callout, Field, Input, Kbd, Skeleton, cn } from "../components/ui";
import { Menu } from "../components/Select";
import { Dialog } from "../components/Dialog";
import { Button } from "../components/ui";
import { CommandPalette } from "../components/CommandPalette";
import { PaletteDialogs } from "../components/PaletteDialogs";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { BrandMark } from "./BrandMark";
import { TAILNET_ONLY_GUIDANCE, isTailnetDenial } from "../lib/tailnet";
import { NewerReleaseDot, RELEASE_TAB_PATH, UpdateAvailableLink, useAdminRelease } from "../features/installation/releaseNotice";
import { DeletionBanner } from "../features/settings/OrganizationDeletion";
import { RenewalBanner } from "../features/renewal/RenewalRequests";
import { FreezeGate } from "../features/security-controls/IncidentFreeze";
import { isNotFound } from "./notFound";

const LAST_ORG_KEY = "varlatch:last-org";
const SIDEBAR_KEY = "varlatch:sidebar";

/** The org in the URL, else the last one visited (account and installation pages). */
export function useCurrentOrg(): string | undefined {
  const { org } = useParams();
  const { api } = useSession();
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: () => api.listOrganizations() });
  if (org) return org;
  const remembered = localStorage.getItem(LAST_ORG_KEY);
  const items = orgs.data?.items ?? [];
  if (remembered && items.some((o) => o.slug === remembered)) return remembered;
  return items[0]?.slug;
}

export function rememberOrg(slug: string): void {
  localStorage.setItem(LAST_ORG_KEY, slug);
}

export function lastOrg(): string | null {
  return localStorage.getItem(LAST_ORG_KEY);
}

const NAV = [
  { to: "projects", label: "Projects", icon: FolderClosed, key: "p" },
  { to: "access", label: "Access", icon: Users, key: "a" },
  { to: "connections", label: "Connections", icon: Plug, key: "c" },
  { to: "audit", label: "Audit", icon: ScrollText, key: "l" },
  { to: "security", label: "Security", icon: ShieldCheck, key: "k" },
  { to: "settings", label: "Settings", icon: Settings, key: "s" },
] as const;

const NARROW = "(max-width: 1023px)";
const PHONE = "(max-width: 639px)";

function useMedia(query: string): boolean {
  const [narrow, setNarrow] = useState(() => matchMedia(query).matches);
  useEffect(() => {
    const mq = matchMedia(query);
    const on = () => setNarrow(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [query]);
  return narrow;
}

export function Shell() {
  useMembershipWatcher();
  const org = useCurrentOrg();
  const { org: orgParam } = useParams();
  // The pages of an Organization, built for the caller's role in it (roleView.ts).
  const view = useRoleView(orgParam);
  // The pages' client: the step-up approvals their requests ask for belong to this view.
  const { viewApi } = useSession();
  const pagesApi = useMemo(() => (orgParam ? (viewApi?.(view.scope) ?? null) : null), [orgParam, viewApi, view.scope]);
  const navigate = useNavigate();
  const location = useLocation();
  const notFound = isNotFound(useMatches());
  const narrow = useMedia(NARROW);
  // A phone has no room for the sidebar: a bar on top opens it over the page.
  const phone = useMedia(PHONE);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const drawer = phone && menuOpen;
  const [pinnedCollapsed, setPinnedCollapsed] = useState(() => localStorage.getItem(SIDEBAR_KEY) === "collapsed");
  const collapsed = phone ? false : narrow || pinnedCollapsed;
  // Installation Admins only (ADR-0049): members never ask for the release.
  const update = useAdminRelease().release;
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  useEffect(() => {
    if (orgParam) rememberOrg(orgParam);
  }, [orgParam]);

  // The palette's "Keyboard shortcuts" action.
  useEffect(() => {
    const onShortcuts = () => setShortcutsOpen(true);
    window.addEventListener("varlatch:shortcuts", onShortcuts);
    return () => window.removeEventListener("varlatch:shortcuts", onShortcuts);
  }, []);

  useHotkeys(
    {
      "?": () => setShortcutsOpen(true),
      ...Object.fromEntries(NAV.map((n) => [`g ${n.key}`, () => org && navigate(`/o/${org}/${n.to}`)])),
      "g m": () => navigate("/account"),
    },
    true,
  );

  // Keep scroll position sane between pages.
  useEffect(() => {
    window.scrollTo({ top: 0 });
    setMenuOpen(false);
  }, [location.pathname]);

  // The open menu takes the focus, and gives it back when it closes.
  const sidebar = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!drawer) return;
    sidebar.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      menuButton.current?.focus({ preventScroll: true });
    };
  }, [drawer]);

  return (
    <div className={cn("min-h-screen", phone ? "block" : "flex")}>
      {phone && (
        <div className="sticky top-0 z-40 flex h-14 items-center justify-between border-b border-bd bg-raised pl-4 pr-2" data-testid="phone-bar" inert={drawer}>
          <Link to={org ? `/o/${org}/projects` : "/"} className="flex h-11 items-center gap-2.5" aria-label="Varlatch home">
            <BrandMark size={28} />
            <span className="text-[17px] font-semibold tracking-[-0.01em]">Varlatch</span>
          </Link>
          <button
            ref={menuButton}
            type="button"
            aria-label="Open menu"
            aria-expanded={drawer}
            data-testid="phone-menu"
            onClick={() => setMenuOpen(true)}
            className="flex size-11 cursor-pointer items-center justify-center rounded-lg text-muted hover:bg-hover hover:text-fg"
          >
            <MenuIcon size={20} />
          </button>
        </div>
      )}
      {drawer && <div className="fixed inset-0 z-40 animate-fade-in bg-overlay" aria-hidden="true" onClick={() => setMenuOpen(false)} />}
      <aside
        ref={sidebar}
        tabIndex={-1}
        // A link to the page already open changes no path, and closes it too.
        onClick={(e) => drawer && (e.target as Element).closest("a") && setMenuOpen(false)}
        {...(drawer ? { role: "dialog", "aria-modal": true, "aria-label": "Menu" } : {})}
        className={cn(
          "flex shrink-0 flex-col border-r border-bd bg-raised focus:outline-none",
          phone ? "fixed inset-y-0 left-0 z-50 w-[272px] shadow-pop" : "sticky top-0 h-screen transition-[width] duration-150",
          phone ? !menuOpen && "hidden" : collapsed ? "w-16" : "w-[248px]",
        )}
      >
        <div className={cn("flex items-center pt-4", collapsed ? "justify-center px-2" : "justify-between px-4")}>
          <div className="relative flex min-w-0 items-center gap-1.5">
            <Link
              to={org ? `/o/${org}/projects` : "/"}
              className="flex items-center gap-2.5 rounded-md"
              aria-label="Varlatch home"
            >
              <BrandMark size={collapsed ? 30 : 28} />
              {!collapsed && <span className="text-[17px] font-semibold tracking-[-0.01em]">Varlatch</span>}
            </Link>
            {/* Collapsed, it sits on the mark's corner so it still fits. */}
            {update?.newer === true && (
              <UpdateAvailableLink release={update} className={collapsed ? "absolute -right-1.5 -top-1.5 ring-2 ring-raised" : undefined} />
            )}
          </div>
          {!collapsed && !narrow && (
            <button
              type="button"
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              onClick={() => {
                setPinnedCollapsed(true);
                localStorage.setItem(SIDEBAR_KEY, "collapsed");
              }}
              className="cursor-pointer rounded-md p-1 text-subtle hover:bg-hover hover:text-fg"
            >
              <PanelLeftClose size={16} />
            </button>
          )}
        </div>

        <div className={cn("space-y-2 pt-4", collapsed ? "px-2" : "px-3")}>
          <OrgSwitcher org={org} collapsed={collapsed} />
          <button
            type="button"
            data-testid="nav-search"
            onClick={() => window.dispatchEvent(new CustomEvent("varlatch:open-palette"))}
            title={`Search (${modKey()} K)`}
            aria-label="Search"
            className={cn(
              "flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-lg border border-bd bg-inset text-sm text-muted transition-colors hover:border-bd-strong hover:text-fg",
              collapsed ? "justify-center" : "px-3",
            )}
          >
            <Search size={15} />
            {!collapsed && (
              <>
                <span className="flex-1 text-left">Search…</span>
                <Kbd>{modKey() === "⌘" ? "⌘K" : "Ctrl K"}</Kbd>
              </>
            )}
          </button>
        </div>

        <nav className={cn("flex-1 space-y-0.5 overflow-y-auto pt-4", collapsed ? "px-2" : "px-3")} aria-label="Main">
          {org &&
            NAV.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={`/o/${org}/${to}`}
                title={collapsed ? label : undefined}
                className={({ isActive }) =>
                  cn(
                    "group relative flex h-9 items-center gap-3 rounded-lg text-[14px] max-sm:h-11 font-medium transition-colors",
                    collapsed ? "justify-center" : "px-3",
                    isActive ? "bg-accent-dim text-fg" : "text-muted hover:bg-hover hover:text-fg",
                  )
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && <span className="absolute inset-y-1.5 left-0 w-[3px] rounded-r bg-accent" aria-hidden="true" />}
                    <Icon size={17} className={cn(isActive ? "text-accent" : "text-muted group-hover:text-fg")} />
                    {!collapsed && label}
                  </>
                )}
              </NavLink>
            ))}
          {collapsed && !narrow && (
            <button
              type="button"
              aria-label="Expand sidebar"
              title="Expand sidebar"
              onClick={() => {
                setPinnedCollapsed(false);
                localStorage.removeItem(SIDEBAR_KEY);
              }}
              className="mt-2 flex h-9 w-full cursor-pointer items-center justify-center rounded-lg text-subtle hover:bg-hover hover:text-fg"
            >
              <PanelLeftOpen size={16} />
            </button>
          )}
        </nav>

        <UserFooter collapsed={collapsed} />
      </aside>

      <main className="min-w-0 flex-1" inert={drawer}>
        <div className="mx-auto w-full max-w-[1480px] px-4 pb-24 pt-3.5 sm:px-8">
          <RenewalBanner />
          <DeletionBanner org={orgParam} />
          <FreezeGate org={orgParam} notFound={notFound}>
            {orgParam ? (
              // An Organization's pages live in its view (lib/orgView.ts):
              // their client, toasts, dialogs and downloads end with it.
              <ViewScopeContext.Provider value={view.scope}>
                <ViewApiContext.Provider value={pagesApi}>
                  <ViewTailnetClient view={view.scope}>
                    {view.mounted && (
                      // Hidden and inert, not unmounted, while the role is read
                      // again: the same role confirmed shows it as it was.
                      <div
                        key={view.key}
                        data-testid="org-view"
                        style={{ display: view.visible ? "contents" : "none" }}
                        inert={!view.visible}
                        aria-hidden={view.visible ? undefined : true}
                      >
                        <Outlet />
                        {/* The command palette's writes (new project, new environment) belong to the view too. */}
                        <PaletteDialogs org={orgParam} />
                      </div>
                    )}
                    {!view.visible && <PagePending unresolved={view.unresolved} onRetry={view.retry} />}
                  </ViewTailnetClient>
                </ViewApiContext.Provider>
              </ViewScopeContext.Provider>
            ) : (
              // Account and installation pages: the session's client and toasts, no view.
              <Outlet />
            )}
          </FreezeGate>
        </div>
      </main>
      <CommandPalette />
      <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
    </div>
  );
}

/** While the caller's role in the Organization is read: the pages wait for it. */
function PagePending({ unresolved, onRetry }: { unresolved: boolean; onRetry: () => void }) {
  return (
    <div data-testid="role-view-pending" aria-busy={!unresolved} className="space-y-3 pt-6">
      {unresolved ? (
        <Callout
          tone="warn"
          data-testid="role-view-unresolved"
          title="Checking your access to this organization"
        >
          <p>Varlatch could not confirm your access, so this page is hidden for now. It tries again by itself.</p>
          <div className="mt-3">
            <Button size="sm" data-testid="role-view-retry" onClick={onRetry}>
              Try again
            </Button>
          </div>
        </Callout>
      ) : (
        <>
          <Skeleton className="h-7 w-56" />
          <Skeleton className="h-4 w-96 max-w-full" />
          <Skeleton className="h-48 w-full" />
        </>
      )}
    </div>
  );
}

function OrgSwitcher({ org, collapsed }: { org: string | undefined; collapsed: boolean }) {
  const { api } = useSession();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: () => api.listOrganizations() });
  // Asked only once the admin-only backups read succeeded (ADR-0049).
  const { admin, release } = useAdminRelease();
  const newerRelease = release?.newer === true;
  const current = orgs.data?.items.find((o) => o.slug === org);
  const [creating, setCreating] = useState(false);

  return (
    <>
      <Menu
        data-testid="org-switcher"
        label="Switch organization"
        align="start"
        width="w-60"
        className="block w-full"
        buttonClassName={cn(
          "h-10 w-full rounded-lg border border-bd bg-raised text-fg hover:border-bd-strong hover:bg-hover",
          collapsed ? "justify-center" : "justify-between gap-2 px-3",
        )}
        header={<p className="text-[11px] font-medium uppercase tracking-wider text-subtle">Organizations</p>}
        items={[
          ...(orgs.data?.items ?? []).map((o) => ({
            label: o.name,
            icon: <Building2 size={15} />,
            hint: o.slug === org ? <Check size={14} className="text-accent" /> : undefined,
            onSelect: () => navigate(`/o/${o.slug}/projects`),
            "data-testid": `org-option-${o.slug}`,
          })),
          {
            label: "New organization…",
            icon: <Plus size={15} />,
            separatorBefore: true,
            onSelect: () => setCreating(true),
            "data-testid": "org-create",
          },
          ...(admin
            ? [
                {
                  label: "Installation settings",
                  icon: <Server size={15} />,
                  hint: newerRelease ? <NewerReleaseDot /> : undefined,
                  onSelect: () => navigate(newerRelease ? RELEASE_TAB_PATH : "/installation/settings"),
                  "data-testid": "installation-settings-link",
                },
              ]
            : []),
        ]}
      >
        {collapsed ? (
          <Building2 size={16} className="text-muted" />
        ) : (
          <>
            <span className="flex min-w-0 items-center gap-2.5">
              <Building2 size={16} className="shrink-0 text-muted" />
              <span className="truncate text-[14px] font-medium" data-testid="org-switcher-name">
                {current?.name ?? org ?? "…"}
              </span>
            </span>
            <ChevronsUpDown size={14} className="shrink-0 text-muted" />
          </>
        )}
      </Menu>
      <NewOrgDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={async (slug) => {
          setCreating(false);
          await qc.invalidateQueries({ queryKey: ["orgs"] });
          navigate(`/o/${slug}/projects`);
        }}
      />
    </>
  );
}

export function slugify(name: string): string {
  return name
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}

export function NewOrgDialog({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: (slug: string, made: Organization) => void;
}) {
  const { api } = useSession();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const effectiveSlug = slugTouched ? slug : slugify(name);
  const create = useMutation({
    mutationFn: () => api.createOrganization({ slug: effectiveSlug, name: name.trim() || effectiveSlug }),
    onSuccess: (org) => {
      setName("");
      setSlug("");
      setSlugTouched(false);
      onCreated(org.slug, org);
    },
  });
  return (
    <Dialog
      open={open}
      onClose={onClose}
      size="sm"
      title="New organization"
      description="Organizations hold projects, people and machines. Nothing is shared between them."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            data-testid="create-org"
            loading={create.isPending}
            disabled={!effectiveSlug}
            onClick={() => create.mutate()}
          >
            Create organization
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (effectiveSlug) create.mutate();
        }}
      >
        <Field label="Name">
          <Input data-autofocus data-testid="new-org-name" className="w-full" value={name} placeholder="Acme" onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Slug" hint="Used in URLs and CLI commands. It cannot be changed later.">
          <Input
            data-testid="new-org-slug"
            mono
            className="w-full"
            value={effectiveSlug}
            placeholder="acme"
            onChange={(e) => {
              setSlugTouched(true);
              setSlug(e.target.value.toLowerCase());
            }}
          />
        </Field>
        {create.error && <p className="text-sm text-deny">{errorMessage(create.error)}</p>}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}

export function errorMessage(err: unknown): string {
  if (isTailnetDenial(err)) return TAILNET_ONLY_GUIDANCE;
  if (err && typeof err === "object" && "message" in err) return String((err as { message: unknown }).message);
  return String(err);
}

function UserFooter({ collapsed }: { collapsed: boolean }) {
  const { api, identityId, signOut } = useSession();
  const [theme, setTheme] = useState<Theme>(initialTheme);
  useEffect(() => {
    const onTheme = (e: Event) => setTheme((e as CustomEvent<Theme>).detail);
    window.addEventListener("varlatch:theme", onTheme);
    return () => window.removeEventListener("varlatch:theme", onTheme);
  }, []);
  const profile = useQuery({ queryKey: ["me-profile"], queryFn: () => api.getMyProfile(), retry: false, staleTime: 60_000 });
  const name = profile.data?.name || (identityId ? `${identityId.slice(0, 12)}…` : "…");
  const toggleTheme = (
    <button
      type="button"
      aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
      title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
      onClick={() => applyTheme(theme === "dark" ? "light" : "dark")}
      className="flex size-8 cursor-pointer items-center justify-center rounded-md border border-bd text-muted hover:bg-hover hover:text-fg"
    >
      {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
    </button>
  );
  const signOutButton = (
    <button
      type="button"
      aria-label="Sign out"
      title="Sign out"
      data-testid="sign-out"
      onClick={() => void signOut()}
      className="flex size-8 cursor-pointer items-center justify-center rounded-md border border-bd text-muted hover:bg-deny/10 hover:text-deny"
    >
      <LogOut size={15} />
    </button>
  );
  return (
    <div className={cn("border-t border-bd py-3", collapsed ? "space-y-2 px-2" : "px-3")}>
      <div className={cn("flex items-center", collapsed ? "flex-col gap-2" : "gap-2")}>
        <NavLink
          to="/account"
          data-testid="nav-profile"
          title={collapsed ? `${name} (account)` : "Account settings"}
          className={({ isActive }) =>
            cn(
              "flex min-w-0 flex-1 items-center gap-2.5 rounded-lg p-1.5 transition-colors hover:bg-hover",
              isActive && "bg-hover",
              collapsed && "justify-center",
            )
          }
        >
          <Avatar name={profile.data?.name ?? identityId ?? "?"} image={profile.data?.image ?? null} size="md" />
          {collapsed && (
            <span className="sr-only" data-testid="whoami" title={`Signed in as ${identityId ?? ""}`}>
              {name}
            </span>
          )}
          {!collapsed && (
            <span className="min-w-0">
              <span className="block truncate text-[13px] font-medium text-fg" data-testid="whoami" title={`Signed in as ${identityId ?? ""}`}>
                {name}
              </span>
              <span className="block truncate text-xs text-muted">{displayEmail(profile.data?.email) ?? "Account settings"}</span>
            </span>
          )}
        </NavLink>
        {toggleTheme}
        {signOutButton}
      </div>
    </div>
  );
}
