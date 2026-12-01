// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";
import type { OrganizationPermissions } from "@varlatch/protocol";
import { useSession } from "../lib/session";
import { mentionsOrganization, useAccessRecheck, type OrgSummary } from "../lib/membership";
import { onLiveRefresh } from "../lib/liveUpdates";
import { useLiveUpdatesReady, useMeSignal } from "../lib/realtime";
import {
  ViewScope,
  activeViewScope,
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
 * part of the view is kept: the shell ends the view (lib/orgView.ts: its
 * requests are aborted, no download it started is written, and a
 * confirmation, an approval or a toast it asked for is dismissed), unmounts
 * the pages, cancels the Organization's reads in flight, drops its cached
 * queries and mutation results, reads the role again, and only then mounts
 * the pages again, empty, through a new key.
 *
 * The role is the caller's own, from GET .../me/permissions (capability
 * organizations.permissions). The role an Organization's cached data was
 * loaded under is kept with that data (lib/orgView.ts), and its pages are
 * mounted only after a fresh read was compared with it: on opening them,
 * on coming back to them, and after a reset.
 *
 * Two kinds of read:
 *
 * - Urgent: opening the pages, the caller's membership signal, every time
 *   live updates open (the first time included: the stream does not replay
 *   what was signalled before it opened; a reconnect after a gap), a retry.
 *   An urgent read always sends a new request, which decides over any read
 *   already in flight. If it fails, or has not answered within
 *   URGENT_DEADLINE_MS of the first urgent read still unanswered, the view
 *   is hidden until a read answers.
 * - Routine: each refresh of a degraded period. It is skipped while another
 *   read is in flight, and a shown view lives through one failed routine
 *   read before it is hidden.
 *
 * Every read's request is aborted when a newer read replaces it, and when
 * it has not answered within its time limit (REQUEST_TIME_LIMITS_MS, longer
 * on each retry), which counts as a failure: a stalled read never holds the
 * next back, and a slow but healthy server still gets through.
 *
 * A hidden view keeps its pages mounted but hidden and inert, and the
 * view's dialogs, drawers, popovers, toast actions and shortcuts with them;
 * the same role confirmed shows everything again as it was, drafts
 * included. Another role resets it. A read saying the caller is no longer in
 * the Organization runs the removal check (lib/membership.ts). A server
 * without the capability keeps the pages as before; one whose capabilities
 * could not be read is asked anyway. The reset is keyed on the role, never
 * on the membership signal itself, which also moves for changes that leave
 * the role as it was.
 */

type Phase = "checking" | "ready" | "unresolved" | "resetting";
type ReadKind = "urgent" | "routine";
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
/** Consecutive failed routine reads a shown view lives through before it is hidden. */
export const ROUTINE_FAILURES_BEFORE_HIDING = 2;
/** An urgent read not answered by then hides the view until it is. */
export const URGENT_DEADLINE_MS = 5_000;
/**
 * How long a read's request may take before it is aborted and counts as
 * failed (so the next read is sent, and polling recovers): longer on each
 * retry, so an endpoint that is slow but answers gets through.
 */
export const REQUEST_TIME_LIMITS_MS = [10_000, 20_000, 30_000] as const;

export function requestTimeLimit(failures: number): number {
  return REQUEST_TIME_LIMITS_MS[Math.min(failures, REQUEST_TIME_LIMITS_MS.length - 1)]!;
}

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

/** Opening an Organization's pages: they wait for a fresh read of the role. */
const arrival = (org: string | undefined, generation: number): View => ({ org, phase: "checking", mounted: false, generation });

export function useRoleView(org: string | undefined): RoleView {
  const qc = useQueryClient();
  const { api, accessChanged } = useSession();
  const recheck = useAccessRecheck();
  const meta = useMeta();
  const metaSettled = meta.isSuccess || meta.isError;
  // Capabilities that could not be read: ask anyway (a failed read is retried, never trusted).
  const supported = meta.isError || (meta.data?.capabilities ?? []).includes("organizations.permissions");
  const active = Boolean(org) && metaSettled && supported;

  const [view, setView] = useState<View>(() => arrival(org, 0));
  // Another Organization: a new view.
  const current: View = view.org === org ? view : arrival(org, view.generation + 1);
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
    // Only an Organization's view: pages outside one are not tied to a view.
    if (!current.mounted || !org) return;
    setActiveViewScope(scope);
    return () => {
      if (activeViewScope() === scope) setActiveViewScope(null);
    };
  }, [scope, current.mounted, org]);

  const orgNow = useRef(org);
  orgNow.current = org;
  const activeNow = useRef(active);
  activeNow.current = active;
  const seq = useRef(0);
  /** The read in flight, if any. */
  const inFlight = useRef<number | null>(null);
  /** The request of the read in flight, aborted when replaced or too slow. */
  const request = useRef<AbortController | null>(null);
  const failures = useRef(0);
  const retryTimer = useRef<number | undefined>(undefined);
  const deadlineTimer = useRef<number | undefined>(undefined);

  /** Ends the view at once (nothing it started has an effect any more), then unmounts and forgets it. */
  const beginReset = (target: string) => {
    if (orgNow.current === target) committed.current?.end();
    setView((v) => (v.org === target ? { ...v, phase: "resetting", mounted: false } : v));
  };
  /** Hidden (pages kept) until a read answers. */
  const hide = (target: string) =>
    setView((v) => (v.org === target && v.phase !== "resetting" && v.phase !== "checking" ? { ...v, phase: "unresolved" } : v));

  const handlers = useRef({
    onRead: (_t: string, _p: OrganizationPermissions) => {},
    onFailure: (_t: string, _e: unknown, _k: ReadKind) => {},
  });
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
    onFailure: (target, err, kind) => {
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
      // Not known now: tried again with a backoff, as the same kind of read.
      failures.current += 1;
      if (kind === "urgent" || failures.current >= ROUTINE_FAILURES_BEFORE_HIDING) {
        setView((v) => (v.org !== target || v.phase === "resetting" ? v : { ...v, phase: "unresolved" }));
      }
      window.clearTimeout(retryTimer.current);
      retryTimer.current = window.setTimeout(() => check(kind), retryDelay(failures.current - 1));
    },
  };

  const check = useCallback(
    (kind: ReadKind = "urgent") => {
      const target = orgNow.current;
      if (!activeNow.current || !target) return;
      // A routine read joins the one in flight; an urgent one replaces it.
      if (kind === "routine" && inFlight.current !== null) return;
      window.clearTimeout(retryTimer.current);
      // The read it replaces is not waited for: its request is aborted.
      request.current?.abort(new DOMException("Replaced by a newer read", "AbortError"));
      const controller = new AbortController();
      request.current = controller;
      const timeLimit = window.setTimeout(
        () => controller.abort(new DOMException("The role read did not answer in time", "TimeoutError")),
        requestTimeLimit(failures.current),
      );
      const mine = ++seq.current;
      inFlight.current = mine;
      // Counted from the first urgent read still unanswered: replacing it
      // (live updates reconnecting every few seconds, say) does not move it.
      if (kind === "urgent" && deadlineTimer.current === undefined) {
        deadlineTimer.current = window.setTimeout(() => {
          deadlineTimer.current = undefined;
          if (inFlight.current !== null && orgNow.current === target) hide(target);
        }, URGENT_DEADLINE_MS);
      }
      const settle = (then: () => void) => {
        window.clearTimeout(timeLimit);
        if (mine !== seq.current) return;
        inFlight.current = null;
        request.current = null;
        window.clearTimeout(deadlineTimer.current);
        deadlineTimer.current = undefined;
        if (orgNow.current === target) then();
      };
      api.myOrganizationPermissions(target, { signal: controller.signal }).then(
        (permissions) => settle(() => handlers.current.onRead(target, permissions)),
        (err: unknown) => settle(() => handlers.current.onFailure(target, err, kind)),
      );
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [api],
  );
  const urgent = useCallback(() => check("urgent"), [check]);

  useMeSignal(["membership"], urgent);
  useLiveUpdatesReady(urgent);
  useEffect(() => onLiveRefresh(() => check("routine")), [check]);
  useEffect(
    () => () => {
      window.clearTimeout(retryTimer.current);
      window.clearTimeout(deadlineTimer.current);
      deadlineTimer.current = undefined;
      inFlight.current = null;
      request.current?.abort(new DOMException("The view changed", "AbortError"));
      request.current = null;
    },
    [org],
  );

  // Opening the Organization's pages, and after a reset: read again.
  useEffect(() => {
    failures.current = 0;
    urgent();
  }, [org, current.generation, active, urgent]);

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
  // What the view renders outside the pages (portals), its toasts and its shortcuts follow this.
  useLayoutEffect(() => scope.setVisible(result.visible), [scope, result.visible]);
  return { key, scope, retry: urgent, ...result };
}
