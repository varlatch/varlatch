// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useMemo, useState } from "react";
import { useQueries } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import type { ImportAllowance, PlatformConnection } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { Drawer } from "../../components/Drawer";
import { Button } from "../../components/ui";
import { isDefinitiveDenial, useIdentities } from "../access/shared";
import { useProjects } from "../projects/hooks";
import { AllowanceList } from "./AllowanceList";
import { ImportAllowanceDialog } from "./MoveDialogs";
import { moveKeys, openCount } from "./model";
import { useNow } from "../../lib/time";

/** A Connection's import allowances, and whether its latest refresh answered (false after a failure of another kind). */
export interface ConnectionAllowanceList {
  items: ImportAllowance[];
  current: boolean;
}

/**
 * The import allowances of each Coolify Connection, by Connection ID. A
 * Connection whose list did not load, or was refused (an older server, no
 * permission), has no entry, so its card shows nothing about allowances.
 * A refresh that failed for another reason keeps the earlier list, marked
 * not current, so an open form is held rather than lost.
 */
export function useConnectionAllowances(org: string, connections: PlatformConnection[], enabled: boolean): Map<string, ConnectionAllowanceList> {
  const { api } = useSession();
  const coolify = connections.filter((c) => c.platform === "coolify");
  const queries = useQueries({
    queries: coolify.map((c) => ({
      queryKey: moveKeys.connectionAllowances(org, c.id),
      queryFn: ({ signal }: { signal: AbortSignal }) => api.listConnectionImportAllowances(org, c.id, { signal }),
      enabled,
      retry: false,
    })),
  });
  // Each answer, a failure included: a refusal after a failed refresh
  // leaves status and data as they were, and only the error says so.
  const stamp = queries.map((q) => `${q.status}:${q.dataUpdatedAt}:${q.errorUpdatedAt}`).join(",");
  return useMemo(() => {
    const map = new Map<string, ConnectionAllowanceList>();
    coolify.forEach((c, i) => {
      const q = queries[i];
      if (!q?.data || (q.isError && isDefinitiveDenial(q.error))) return;
      map.set(c.id, { items: q.data.items, current: q.isSuccess });
    });
    return map;
    // `queries` is a fresh array each render; `stamp` says when one changed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stamp, coolify.map((c) => c.id).join(",")]);
}

/** One line on a Coolify Connection's card: its open import allowances. */
export function ConnectionAllowancesLine({ items, onOpen, connectionId }: { items: ImportAllowance[]; onOpen: () => void; connectionId: string }) {
  const open = openCount(items, useNow(15_000));
  return (
    <button
      type="button"
      onClick={onOpen}
      data-testid={`connection-allowances-${connectionId}`}
      className="flex w-full cursor-pointer items-center gap-2 border-t border-bd px-5 py-2.5 text-left text-[13px] text-muted hover:bg-hover hover:text-fg"
    >
      <ShieldCheck size={14} />
      <span className="flex-1">
        {open === 0 ? "No open import allowance" : `${open} open import allowance${open === 1 ? "" : "s"}`}
        {items.length > open ? `, ${items.length - open} past` : ""}
      </span>
      <span className="text-xs">View</span>
    </button>
  );
}

/**
 * A Coolify Connection's import allowances, in a drawer: every state,
 * revocable while open, and an Organization admin creates one here for
 * any project.
 */
export function ConnectionAllowancesDrawer({
  org,
  connection,
  items,
  environmentNamesOf,
  canCreate,
  onClose,
}: {
  org: string;
  connection: PlatformConnection;
  items: ImportAllowance[];
  environmentNamesOf: (slug: string) => readonly string[];
  /**
   * An Organization admin, not frozen, with sync to Coolify on; null while
   * the role is asked again after a failed check (an open form stays, held).
   */
  canCreate: boolean | null;
  onClose: () => void;
}) {
  const [creating, setCreating] = useState(false);
  // A form left open when creating is confirmed not allowed any more (a
  // freeze, sync turned off, a role change) closes, back to the list, and
  // stays closed; while the role is not known, it stays with its draft, held.
  const showForm = creating && canCreate !== false;
  useEffect(() => {
    if (canCreate === false) setCreating(false);
  }, [canCreate]);
  const identities = useIdentities(org);
  const projects = useProjects(org).data?.items ?? [];
  const projectById = new Map(projects.map((p) => [p.id, p]));
  return (
    <>
      <Drawer
        open={!showForm}
        onClose={onClose}
        width="w-[640px]"
        title="Import allowances"
        subtitle={`Moves members may make from ${connection.name}, once each, within 30 days.`}
        data-testid="connection-allowances-drawer"
        footer={
          canCreate === true ? (
            <Button variant="primary" icon={<ShieldCheck size={15} />} data-testid="connection-new-allowance" onClick={() => setCreating(true)}>
              Allow a member to move an app in…
            </Button>
          ) : undefined
        }
      >
        {items.length === 0 ? (
          <p className="text-[13px] text-muted" data-testid="connection-allowances-empty">
            None yet. An allowance lets a member who holds Move apps in on a project move one application from this connection into it.
          </p>
        ) : (
          <AllowanceList
            org={org}
            data-testid="connection-allowances-list"
            items={items}
            projectOf={(id) => projectById.get(id)}
            showProject
            identityName={(id) => identities.data?.items.find((i) => i.id === id)?.name}
            canRevoke
            // Shown only while the Connections list answers (the page closes the drawer otherwise).
            showIdentities
          />
        )}
      </Drawer>
      {showForm && (
        <ImportAllowanceDialog
          org={org}
          projects={projects}
          connections={[connection]}
          fixedConnectionId={connection.id}
          held={canCreate === null}
          environmentNamesOf={environmentNamesOf}
          onClose={() => setCreating(false)}
        />
      )}
    </>
  );
}
