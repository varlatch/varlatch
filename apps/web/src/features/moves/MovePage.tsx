// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link, useLocation, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ArrowDownToLine } from "lucide-react";
import { VarlatchApiError } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { Button, EmptyState, Skeleton, Status } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { useProjectContext } from "../projects/hooks";
import { useProjectPermissions } from "../projects/permissions";
import { MovePlanView } from "./MovePlanView";
import { moveKeys } from "./model";

const STATE_LABEL: Record<string, { label: string; tone: "ok" | "warn" | "error" | "muted" }> = {
  staged: { label: "Planned", tone: "ok" },
  adopted: { label: "Moved in", tone: "ok" },
  invalidated: { label: "No longer valid", tone: "warn" },
  undone: { label: "Undone", tone: "muted" },
  discarded: { label: "Discarded", tone: "muted" },
  expired: { label: "Expired", tone: "muted" },
};

/**
 * One planned move, read back while its record lives (30 days). The plan
 * that was just made arrives in the cache, so it opens without a request.
 */
export function MovePage() {
  const { org, project } = useProjectContext();
  const { move: moveId } = useParams() as { move: string };
  const location = useLocation();
  const applicationLabel = (location.state as { applicationLabel?: string } | null)?.applicationLabel;
  const { api } = useSession();
  const perms = useProjectPermissions(org, project.slug);
  const move = useQuery({
    queryKey: moveKeys.move(org, project.slug, moveId),
    queryFn: ({ signal }) => api.getMove(org, project.slug, moveId, { signal }),
    retry: false,
    // Fresh on arrival from the plan; a later visit asks again.
    staleTime: 30_000,
  });
  const back = (
    <Link
      to={`/o/${org}/p/${project.slug}/integrations`}
      className="inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-fg"
      data-testid="move-back"
    >
      <ArrowLeft size={14} /> Integrations
    </Link>
  );

  if (move.isPending) {
    return (
      <div className="space-y-3">
        {back}
        <Skeleton className="h-6 w-64" />
        <Skeleton className="h-40 w-full rounded-xl" />
      </div>
    );
  }
  if (move.isError) {
    const gone = move.error instanceof VarlatchApiError && (move.error.status === 404 || move.error.code === "RESOURCE_NOT_FOUND");
    return (
      <div className="space-y-3">
        {back}
        <div className="rounded-xl border border-bd bg-raised">
          <EmptyState
            data-testid={gone ? "move-not-found" : "move-load-failed"}
            icon={<ArrowDownToLine size={20} />}
            title={gone ? "This planned move is not available" : "The planned move could not be loaded"}
            description={
              gone
                ? "A plan is kept for 30 days, and only people who may plan a move in this project, or the member who planned it, can read it. Plan the move again to see it."
                : errorMessage(move.error)
            }
            actions={
              gone ? undefined : (
                <Button size="sm" variant="secondary" onClick={() => void move.refetch()}>
                  Try again
                </Button>
              )
            }
          />
        </div>
      </div>
    );
  }
  const data = move.data;
  const state = data.state ? (STATE_LABEL[data.state] ?? { label: data.state, tone: "muted" as const }) : null;
  return (
    <div className="space-y-4" data-testid="move-page">
      {back}
      <div className="rounded-xl border border-bd bg-raised p-5">
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <h2 className="text-[17px] font-semibold text-fg">Planned move</h2>
          {state && <Status tone={state.tone}>{state.label}</Status>}
          {data.allowanceId && <span className="text-xs text-muted">through an import allowance</span>}
        </div>
        <MovePlanView
          move={data}
          org={org}
          applicationLabel={applicationLabel}
          canReplaceCredential={perms.canProject("config.sync.manage")}
          staged={data.state === "staged"}
        />
      </div>
    </div>
  );
}
