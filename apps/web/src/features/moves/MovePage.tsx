// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ArrowDownToLine } from "lucide-react";
import type { SyncMove } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { Button, Callout, EmptyState, Skeleton, Status } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { useDefinitiveAnswer } from "../access/shared";
import { useProjectContext } from "../projects/hooks";
import { useProjectPermissions, type ProjectPermissionCheck } from "../projects/permissions";
import { useFrozen } from "../security-controls/IncidentFreeze";
import { connectionsKey } from "../sync/keys";
import { HandoverOutcome, MoveAdopted, MoveInvalidated, MoveReview, MoveUndone, type MoveAbilities } from "./MoveActions";
import { MovePlanView } from "./MovePlanView";
import { useMovesWritable } from "./ProjectMoves";
import { moveStateBadge, moveKeys, type MoveOutcome } from "./model";

/** A move not handed over yet is a plan; after that, the badge says what became of it. */
const title = (state: string | undefined) => (state === "staged" || state === "invalidated" ? "Planned move" : "Move");

/**
 * What the caller may do with a move, from what the dashboard knows: the
 * move's path (an admin's, or a member's through an allowance), who planned
 * it, the caller's permissions, and whether writes can happen now. It only
 * decides what is offered; the server checks everything again.
 *
 * - Hand over: only its planner, on the move's path: organization-wide
 *   config.sync.manage and project.manage (the tier's permissions only the
 *   server can check), or config.sync.import on a member's move.
 * - Discard: the plan's permissions on its path, or the member who planned
 *   it; also while frozen or with sync off.
 * - Undo: organization-wide config.sync.manage and config.value.write on the
 *   move's environment, or the member who made it; removing the environment
 *   needs project.manage on top on the admin's path.
 */
export function moveAbilities(input: {
  move: SyncMove;
  me: string | null;
  perms: ProjectPermissionCheck;
  orgSync: boolean;
  frozen: boolean;
  syncOff: boolean;
}): MoveAbilities {
  const { move, me, perms, orgSync, frozen, syncOff } = input;
  const writable = !frozen && !syncOff;
  const mine = Boolean(me) && move.createdBy === me;
  const memberMove = Boolean(move.allowanceId);
  const adminPlan = orgSync && perms.canProject("project.manage");
  const memberOwn = memberMove && mine && perms.canProject("config.sync.import");
  const pathAllows = memberMove ? perms.canProject("config.sync.import") : adminPlan;
  const notHandedOver = move.state === "staged" || move.state === "invalidated";
  const env = move.environmentId ?? null;
  const adminUndo = orgSync && env !== null && perms.canEnv(env, "config.value.write");
  let handoverBlocked: string | null = null;
  if (move.state === "staged") {
    if (!mine) handoverBlocked = "Only the person who planned this move can hand it over.";
    else if (frozen) handoverBlocked = "Frozen for an incident: the handover waits until the freeze is lifted.";
    else if (syncOff) handoverBlocked = "Outbound sync with Coolify is off on this installation: the handover waits until an operator turns it on.";
    else if (!pathAllows && perms.known)
      handoverBlocked = memberMove
        ? "Handing it over needs Move apps in (config.sync.import) on this project."
        : "Handing it over needs config.sync.manage on the whole organization and project.manage on this project.";
  }
  return {
    handover: move.state === "staged" && mine && pathAllows && writable,
    discard: notHandedOver && (memberMove ? memberOwn || adminPlan : adminPlan),
    undo: move.state === "adopted" && (adminUndo || memberOwn) && writable,
    removeEnvironment: move.state === "undone" && ((adminUndo && perms.canProject("project.manage")) || memberOwn) && writable,
    handoverBlocked,
  };
}

/**
 * One move, read back while its record lives (30 days; a handed-over move
 * also while its environment does): what it takes over, and what can be
 * done with it in its state. A staged move is reviewed and handed over (or
 * discarded), an invalidated one discarded, a handed-over one undone, and
 * an undone one's environment removed. The plan that was just made arrives
 * in the cache, so it opens without a request.
 */
export function MovePage() {
  const { org, project } = useProjectContext();
  const { move: moveId } = useParams() as { move: string };
  const location = useLocation();
  const applicationLabel = (location.state as { applicationLabel?: string } | null)?.applicationLabel;
  const { api, identityId } = useSession();
  const perms = useProjectPermissions(org, project.slug);
  const frozen = useFrozen(org);
  const installation = useMovesWritable();
  // Organization-wide config.sync.manage, as the server last answered it:
  // it lists the organization's Connections only then.
  const connections = useQuery({
    queryKey: connectionsKey(org),
    queryFn: () => api.listPlatformConnections(org),
    retry: false,
  });
  const orgSync = useDefinitiveAnswer(connections) === "granted";
  const move = useQuery({
    queryKey: moveKeys.move(org, project.slug, moveId),
    queryFn: ({ signal }) => api.getMove(org, project.slug, moveId, { signal }),
    retry: false,
    // Fresh on arrival from the plan; a later visit asks again.
    staleTime: 30_000,
  });
  // What a handover answered in this view: published, refused or invalidated.
  const [outcome, setOutcome] = useState<MoveOutcome | { kind: "published" } | null>(null);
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
            title={gone ? "This move is not available" : "The move could not be loaded"}
            description={
              gone
                ? "A move is kept for 30 days (a handed-over one also while its environment lives), and only people who may plan a move in this project, or the member who planned it, can read it. Plan the move again to see it."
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
  const state = moveStateBadge(data.state);
  const abilities = moveAbilities({
    move: data,
    me: identityId,
    perms,
    orgSync,
    frozen,
    syncOff: installation.known && !installation.writable,
  });
  const slug = project.slug;
  return (
    <div className="space-y-4" data-testid="move-page" data-state={data.state}>
      {back}
      <div className="space-y-5 rounded-xl border border-bd bg-raised p-5">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-[17px] font-semibold text-fg">{title(data.state)}</h2>
          {state && <Status tone={state.tone}>{state.label}</Status>}
          {data.allowanceId && <span className="text-xs text-muted">through an import allowance</span>}
        </div>
        {outcome && <HandoverOutcome org={org} project={slug} move={data} outcome={outcome} />}
        {data.state === "adopted" && (
          <MoveAdopted org={org} project={slug} move={data} abilities={abilities} onUndone={() => setOutcome(null)} />
        )}
        {data.state === "undone" && <MoveUndone org={org} project={slug} move={data} abilities={abilities} />}
        {data.state === "invalidated" && (
          // Just invalidated by a handover here: the outcome above says why already.
          <MoveInvalidated org={org} project={slug} move={data} abilities={abilities} explained={outcome?.kind === "changed"} />
        )}
        {(data.state === "discarded" || data.state === "expired") && (
          <Callout tone="neutral" title={data.state === "discarded" ? "Discarded" : "Expired"} data-testid="move-closed">
            {data.state === "discarded"
              ? "What it staged was dropped. Nothing was created, and Coolify is unchanged."
              : "It was not handed over within 30 days, so what it staged was dropped. Nothing was created, and Coolify is unchanged."}{" "}
            <Link to={`/o/${org}/p/${slug}/integrations`} className="font-medium text-fg underline-offset-2 hover:underline">
              Plan the move again
            </Link>{" "}
            to move this application in.
          </Callout>
        )}
        <MovePlanView
          move={data}
          org={org}
          applicationLabel={applicationLabel}
          canReplaceCredential={perms.canProject("config.sync.manage")}
          staged={data.state === "staged"}
        />
        {data.state === "staged" && (
          <MoveReview
            org={org}
            project={slug}
            move={data}
            abilities={abilities}
            showIdentities={orgSync}
            onOutcome={setOutcome}
          />
        )}
      </div>
    </div>
  );
}
