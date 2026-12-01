// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";
import type { OrganizationPermissions } from "@varlatch/protocol";
import { useSession } from "../lib/session";
import { mentionsOrganization, type OrgSummary } from "../lib/membership";
import { useLiveUpdatesReady, useMeSignal } from "../lib/realtime";
import { useMeta } from "../features/projects/hooks";
import { myPermissionsKey } from "../features/security-controls/keys";

/**
 * One reset when the caller's role in the Organization changes.
 *
 * An Organization's pages are built for the role the caller had when they
 * loaded: what the query cache holds, and what editors, drafts, previews,
 * reviews and dialogs keep in their own state. When that role changes, no
 * part of the view is kept: the shell cancels the Organization's reads in
 * flight, drops its cached queries and mutation results, reads the role
 * again, and only then mounts the pages again, empty, through a new key.
 *
 * The role is the caller's own, from GET .../me/permissions (capability
 * organizations.permissions). The shell reads it when the caller's
 * membership signal arrives, every time live updates open (the first time
 * included: the stream does not replay what was signalled before it
 * opened), and on every degraded-mode poll, which refetches the queries on
 * screen: this one stays on screen as long as the shell does. The reset is
 * keyed on the role, never on the membership signal itself, which also
 * moves for changes that leave the role as it was.
 *
 * Pages wait for the first read too, so a view is never built before the
 * role it is compared with is known. A server without the capability keeps
 * the pages as before.
 */

type Role = OrganizationPermissions["role"];
/** The role could not be read: a later successful read counts as a change. */
const UNKNOWN = "unknown" as const;
type Built = Role | typeof UNKNOWN;

interface View {
  org: string | undefined;
  /** The role the mounted view was built with; undefined while the first read is pending. */
  built: Built | undefined;
  /** Bumped by every reset: the key of the pages' boundary. */
  generation: number;
  resetting: boolean;
}

export interface RoleView {
  /** The key of the boundary around the pages. */
  key: string;
  /** Whether the pages may render: the role is known and no reset is running. */
  ready: boolean;
}

/** The queries of `org`, by its slug or its ID. */
function belongsTo(org: Pick<OrgSummary, "id" | "slug">) {
  return (q: { queryKey: QueryKey }) => mentionsOrganization(q.queryKey, org);
}

/**
 * Cancel and drop everything cached for `org`, and every mutation result:
 * a Contract push or a managed publish keeps the full revision in the
 * mutation cache. Mutations carry no Organization key; the only ones
 * mounted are this Organization's pages, which the reset unmounts.
 */
export async function forgetOrganizationView(qc: QueryClient, org: Pick<OrgSummary, "id" | "slug">): Promise<void> {
  const predicate = belongsTo(org);
  await qc.cancelQueries({ predicate });
  qc.removeQueries({ predicate });
  qc.getMutationCache().clear();
}

export function useRoleView(org: string | undefined): RoleView {
  const qc = useQueryClient();
  const { api, accessChanged } = useSession();
  const meta = useMeta();
  const metaSettled = meta.isSuccess || meta.isError;
  const supported = (meta.data?.capabilities ?? []).includes("organizations.permissions");
  const active = Boolean(org) && supported;
  const key = myPermissionsKey(org ?? "");
  const queryFn = useCallback(() => api.myOrganizationPermissions(org as string), [api, org]);
  // Active for as long as the shell is mounted, so a degraded-mode poll reads it too.
  const permissions = useQuery({ queryKey: key, queryFn, enabled: active, retry: false });

  const [view, setView] = useState<View>({ org, built: undefined, generation: 0, resetting: false });
  // Another Organization starts over (the boundary's key names it).
  const current: View = view.org === org ? view : { org, built: undefined, generation: view.generation, resetting: false };
  if (current !== view) setView(current);

  // A new read, never one already in flight: it may have started before the change.
  const read = useCallback(() => {
    if (!active) return;
    void qc.refetchQueries({ queryKey: key, exact: true }, { cancelRefetch: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [qc, active, org]);
  useMeSignal(["membership"], read);
  useLiveUpdatesReady(read);

  const settled = permissions.status !== "pending" && !permissions.isFetching;
  const observed: Built | undefined = !settled ? undefined : permissions.isSuccess ? permissions.data.role : UNKNOWN;

  // The first read builds the view; a later one with another role resets it.
  useEffect(() => {
    if (!active || observed === undefined || current.resetting) return;
    if (current.built === undefined) {
      setView((v) => (v.org === org && v.built === undefined ? { ...v, built: observed } : v));
      return;
    }
    // A failed read changes nothing on screen: pages show their own errors.
    if (observed === UNKNOWN || observed === current.built) return;
    setView((v) => (v.org === org ? { ...v, resetting: true } : v));
  }, [active, org, observed, current.built, current.resetting]);

  // The reset itself, once the pages are unmounted.
  const organizationId = useRef<string | undefined>(undefined);
  if (permissions.data?.organizationId) organizationId.current = permissions.data.organizationId;
  useEffect(() => {
    if (!current.resetting || !org) return;
    let stale = false;
    void (async () => {
      // Revealed values are masked, and the realtime token minted again.
      accessChanged();
      const listed = qc.getQueryData<{ items: OrgSummary[] }>(["orgs"])?.items.find((o) => o.slug === org);
      await forgetOrganizationView(qc, { slug: org, id: organizationId.current ?? listed?.id ?? org });
      let built: Built;
      try {
        built = (await qc.fetchQuery({ queryKey: myPermissionsKey(org), queryFn, staleTime: 0, retry: false })).role;
      } catch {
        built = UNKNOWN;
      }
      if (stale) return;
      setView((v) => (v.org === org ? { ...v, built, generation: v.generation + 1, resetting: false } : v));
    })();
    return () => {
      stale = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current.resetting, org]);

  const boundary = `${org ?? ""}\u0000${current.generation}`;
  if (!org) return { key: boundary, ready: true };
  if (!metaSettled) return { key: boundary, ready: false };
  if (!supported) return { key: boundary, ready: true };
  return { key: boundary, ready: current.built !== undefined && !current.resetting };
}
