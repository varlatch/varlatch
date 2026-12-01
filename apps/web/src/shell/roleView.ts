// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";
import type { OrganizationPermissions } from "@varlatch/protocol";
import { useSession } from "../lib/session";
import { mentionsOrganization, useAccessRecheck, type OrgSummary } from "../lib/membership";
import { onLiveRefresh } from "../lib/liveUpdates";
import { useLiveUpdatesBack, useLiveUpdatesReady, useMeSignal, useRealtimeConnected } from "../lib/realtime";
import {
  ViewScope,
  activeViewScope,
  distrustVerifiedRoles,
  forgetVerifiedRole,
  setActiveViewScope,
  setVerifiedRole,
  verifiedRole,
} from "../lib/orgView";
import { useMeta } from "../features/projects/hooks";
import { myPermissionsKey } from "../features/security-controls/keys";

/**
 * One reset when the caller's role in the Organization changes.
 *
 * An Organization's pages are built for the role the caller had when they
 * loaded: what the query cache holds, and what editors, drafts, previews,
 * reviews and dialogs keep in their own state. When that role changes, no
 * part of the view is kept: the shell ends the view (lib/orgView.ts: no
 * download it started is written, and a confirmation or an approval it
 * asked for is dismissed and withdrawn), unmounts the pages, cancels the
 * Organization's reads in flight, drops its cached queries and mutation
 * results, reads the role again, and only then mounts the pages again,
 * empty, through a new key.
 *
 * The role is the caller's own, from GET .../me/permissions (capability
 * organizations.permissions), always as a new request: a newer read
 * decides over one still in flight. The shell reads it whenever it opens
 * an Organization's pages, when the caller's membership signal arrives,
 * every time live updates open (the first time included: the stream does
 * not replay what was signalled before it opened), and on every refresh of
 * a degraded period. The reset is keyed on the role, never on the
 * membership signal itself, which also moves for changes that leave the
 * role as it was.
 *
 * The role an Organization's cached data was loaded under is kept with that
 * data (lib/orgView.ts). Coming back to an Organization shows its pages at
 * once only while that role is trusted: live updates are connected and
 * nothing since could have changed it unseen (no membership signal, no gap
 * in live updates). Otherwise, and on a first visit, the pages wait for a
 * fresh read. Either way the role is read again, and another role resets
 * the view.
 *
 * A read that fails is tried again with a backoff. A view already shown
 * stays shown through one failed read; after that, and on a first visit,
 * its pages stay mounted but hidden and inert, and the view's dialogs,
 * drawers, popovers and shortcuts with them, until a read answers. The same
 * role confirmed shows them again as they were, drafts included. A read
 * saying the caller is no longer in the Organization runs the removal check
 * (lib/membership.ts). A server without the capability keeps the pages as
 * before; one whose capabilities could not be read is asked anyway.
 */

type Phase = "checking" | "ready" | "unresolved" | "resetting";

interface View {
  org: string | undefined;
  phase: Phase;
  /** The pages are mounted (shown, or hidden while a read is retried). */
  mounted: boolean;
  /** Bumped by every reset: part of the key of the pages' boundary. */
  generation: number;
}

export interface RoleView {
  /** The key of the boundary around the pages. */
  key: string;
  /** The view's lifetime, for what it starts (downloads, dialogs, approvals). */
  scope: ViewScope;
  /** Whether the pages are mounted. */
  mounted: boolean;
  /** Whether they are shown: mounted, and the role confirmed. */
  visible: boolean;
  /** A read of the role failed and is being tried again. */
  unresolved: boolean;
  /** Read the role again now. */
  retry: () => void;
}

export const RETRY_START_MS = 1_000;
export const RETRY_MAX_MS = 30_000;
/** Consecutive failed reads a shown view lives through before it is hidden. */
export const FAILURES_BEFORE_HIDING = 2;

export function retryDelay(attempt: number): number {
  return Math.min(RETRY_START_MS * 2 ** attempt, RETRY_MAX_MS);
}

/** The caller is not, or no longer, in the Organization: the read is refused or the Organization hidden. */
function accessLost(err: unknown): boolean {
  const status = err && typeof err === "object" && "status" in err ? (err as { status: unknown }).status : undefined;
  return status === 403 || status === 404;
}

/**
 * Cancel and drop everything cached for `org`, and every mutation result:
 * a Contract push or a managed publish keeps the full revision in the
 * mutation cache. Mutations carry no Organization key; the only ones
 * mounted are this Organization's pages, which the reset unmounts.
 */
export async function forgetOrganizationView(qc: QueryClient, org: Pick<OrgSummary, "id" | "slug">): Promise<void> {
  const predicate = (q: { queryKey: QueryKey }) => mentionsOrganization(q.queryKey, org);
  forgetVerifiedRole(qc, org.slug);
  await qc.cancelQueries({ predicate });
  qc.removeQueries({ predicate });
  qc.getMutationCache().clear();
}

/** Opening an Organization's pages: at once with a trusted role, else after a read. */
function arrival(qc: QueryClient, org: string | undefined, generation: number, connected: boolean): View {
  const known = org ? verifiedRole(qc, org) : undefined;
  const now = Boolean(known?.trusted && connected);
  return { org, phase: now ? "ready" : "checking", mounted: now, generation };
}

export function useRoleView(org: string | undefined): RoleView {
  const qc = useQueryClient();
  const { api, accessChanged } = useSession();
  const recheck = useAccessRecheck();
  const connected = useRealtimeConnected();
  const meta = useMeta();
  const metaSettled = meta.isSuccess || meta.isError;
  // Capabilities that could not be read: ask anyway (a failed read is retried, never trusted).
  const supported = meta.isError || (meta.data?.capabilities ?? []).includes("organizations.permissions");
  const active = Boolean(org) && metaSettled && supported;

  const [view, setView] = useState<View>(() => arrival(qc, org, 0, connected));
  // Another Organization: a new view.
  const current: View = view.org === org ? view : arrival(qc, org, view.generation + 1, connected);
  if (current !== view) setView(current);

  // One scope per view. The one before ends once the new one is committed,
  // never during a render; a reset ends it at once (beginReset).
  const key = `${org ?? ""}\u0000${current.generation}`;
  const scope = useMemo(() => new ViewScope(), [key]);
  const committed = useRef<ViewScope | null>(null);
  useLayoutEffect(() => {
    committed.current = scope;
    return () => scope.end();
  }, [scope]);
  useEffect(() => {
    if (!current.mounted) return;
    setActiveViewScope(scope);
    return () => {
      if (activeViewScope() === scope) setActiveViewScope(null);
    };
  }, [scope, current.mounted]);

  const orgNow = useRef(org);
  orgNow.current = org;
  const activeNow = useRef(active);
  activeNow.current = active;
  const seq = useRef(0);
  const failures = useRef(0);
  const timer = useRef<number | undefined>(undefined);

  /** Ends the view at once (nothing it started has an effect any more), then unmounts and forgets it. */
  const beginReset = (target: string) => {
    if (orgNow.current === target) committed.current?.end();
    setView((v) => (v.org === target ? { ...v, phase: "resetting", mounted: false } : v));
  };

  const handlers = useRef({ onRead: (_t: string, _p: OrganizationPermissions) => {}, onFailure: (_t: string, _e: unknown) => {} });
  handlers.current = {
    onRead: (target, permissions) => {
      failures.current = 0;
      qc.setQueryData(myPermissionsKey(target), permissions);
      const known = verifiedRole(qc, target);
      if (known && known.role !== permissions.role) {
        beginReset(target);
        return;
      }
      setVerifiedRole(qc, target, permissions.role);
      setView((v) => (v.org === target && v.phase !== "resetting" ? { ...v, phase: "ready", mounted: true } : v));
    },
    onFailure: (target, err) => {
      const known = verifiedRole(qc, target);
      if (accessLost(err)) {
        failures.current = 0;
        if (known) {
          // Lost access to a view built for it: nothing of it stays, and the
          // removal check leaves the Organization's pages.
          beginReset(target);
          recheck();
          return;
        }
        // Never shown here, nothing to protect: the pages say what is wrong.
        setView((v) => (v.org === target && v.phase !== "resetting" ? { ...v, phase: "ready", mounted: true } : v));
        return;
      }
      // Not known now: tried again with a backoff. A shown view lives
      // through one failed read; then, or on a first visit, it is hidden.
      if (known) known.trusted = false;
      failures.current += 1;
      const hide = failures.current >= FAILURES_BEFORE_HIDING;
      setView((v) => {
        if (v.org !== target || v.phase === "resetting") return v;
        if (v.phase === "ready" && v.mounted && !hide) return v;
        return { ...v, phase: "unresolved" };
      });
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => check(), retryDelay(failures.current - 1));
    },
  };

  // A new request every time; only the newest one decides.
  const check = useCallback(() => {
    const target = orgNow.current;
    if (!activeNow.current || !target) return;
    window.clearTimeout(timer.current);
    timer.current = undefined;
    const mine = ++seq.current;
    api.myOrganizationPermissions(target).then(
      (permissions) => {
        if (mine === seq.current && orgNow.current === target) handlers.current.onRead(target, permissions);
      },
      (err: unknown) => {
        if (mine === seq.current && orgNow.current === target) handlers.current.onFailure(target, err);
      },
    );
  }, [api]);

  // What may have changed another Organization's role unseen: read it before showing it again.
  const distrustOthers = useCallback(() => distrustVerifiedRoles(qc, orgNow.current), [qc]);
  useMeSignal(["membership"], () => {
    distrustOthers();
    check();
  });
  useLiveUpdatesReady(check);
  useLiveUpdatesBack(distrustOthers);
  useEffect(() => {
    if (!connected) distrustVerifiedRoles(qc);
  }, [connected, qc]);
  useEffect(
    () =>
      onLiveRefresh(() => {
        distrustOthers();
        check();
      }),
    [check, distrustOthers],
  );
  useEffect(() => () => window.clearTimeout(timer.current), [org]);

  // Opening the Organization's pages, and after a reset: read again.
  useEffect(() => {
    failures.current = 0;
    check();
  }, [org, current.generation, active, check]);

  // The reset itself, once the pages are unmounted.
  useEffect(() => {
    if (current.phase !== "resetting" || !org) return;
    let stale = false;
    void (async () => {
      // Revealed values are masked, and the realtime token minted again.
      accessChanged();
      const listed = qc.getQueryData<{ items: OrgSummary[] }>(["orgs"])?.items.find((o) => o.slug === org);
      const id = qc.getQueryData<OrganizationPermissions>(myPermissionsKey(org))?.organizationId ?? listed?.id ?? org;
      await forgetOrganizationView(qc, { slug: org, id });
      if (stale) return;
      setView((v) => (v.org === org && v.phase === "resetting" ? { ...v, phase: "checking", generation: v.generation + 1 } : v));
    })();
    return () => {
      stale = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current.phase, org]);

  const result = ((): Omit<RoleView, "key" | "scope" | "retry"> => {
    if (!org || (metaSettled && !supported)) return { mounted: true, visible: true, unresolved: false };
    if (!metaSettled) return { mounted: false, visible: false, unresolved: false };
    return { mounted: current.mounted, visible: current.mounted && current.phase === "ready", unresolved: current.phase === "unresolved" };
  })();
  // What the view renders outside the pages (portals) and its shortcuts follow this.
  useLayoutEffect(() => scope.setVisible(result.visible), [scope, result.visible]);
  return { key, scope, retry: check, ...result };
}
