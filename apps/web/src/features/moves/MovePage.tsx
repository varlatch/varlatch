// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowDownToLine } from "lucide-react";
import type { SyncMove } from "@varlatch/protocol";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { Button, Callout, EmptyState, Fold, Skeleton, Status } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { isDefinitiveDenial, useDefinitiveAnswer } from "../access/shared";
import { useProjectContext } from "../projects/hooks";
import { useProjectPermissions, type ProjectPermissionCheck } from "../projects/permissions";
import { useFrozen } from "../security-controls/IncidentFreeze";
import { projectPermissionsKey } from "../security-controls/keys";
import { connectionsKey } from "../sync/keys";
import { MoveOutcomeCallout, MoveAdopted, MoveInvalidated, MoveReview, MoveUndone, type MoveAbilities } from "./MoveActions";
import { MovePlanView } from "./MovePlanView";
import { useMovesWritable } from "./ProjectMoves";
import { moveStateBadge, moveKeys, type MoveResult } from "./model";

/** A move not handed over yet is a plan; after that, the badge says what became of it. */
const title = (state: string | undefined, app: string | undefined) => (state === "staged" || state === "invalidated" ? `Move ${app ?? "an app"} in` : `The move of ${app ?? "an app"}`);

/**
 * What the caller may do with a move, from what the dashboard knows: the
 * move's path (an admin's, or a member's through an allowance), who planned
 * it, the caller's permissions, and whether writes can happen now. It only
 * decides what is offered; the server checks everything again.
 *
 * - Hand over: only its planner, on the move's path: organization-wide
 *   config.sync.manage and project.manage (the tier's permissions only the
 *   server can check), or config.sync.import on a member's move.
 * - Discard: on a member's move, its planner with config.sync.import (the
 *   server checks the planner on that path only); anyone else, and on an
 *   admin's move, the admin plan's permissions. Also while frozen or with
 *   sync off.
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
    if (!mine) handoverBlocked = "Only the person who planned this move can move the app in.";
    else if (frozen) handoverBlocked = "Everything is frozen: the move waits until the freeze is lifted.";
    else if (syncOff) handoverBlocked = "Outbound sync with Coolify is off on this server: the move waits until whoever runs it turns it on.";
    else if (!pathAllows && perms.known)
      handoverBlocked = memberMove
        ? "Moving it in needs Move apps in (config.sync.import) on this project."
        : "Moving it in needs config.sync.manage on the whole organization and project.manage on this project.";
  }
  return {
    handover: move.state === "staged" && mine && pathAllows && writable,
    discard: notHandedOver && (memberMove && mine ? memberOwn : adminPlan),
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
  const qc = useQueryClient();
  const perms = useProjectPermissions(org, project.slug);
  const frozen = useFrozen(org);
  const installation = useMovesWritable();
  const moveKey = moveKeys.move(org, project.slug, moveId);
  // Access changes, as on the Integrations tab: a grant, role or membership
  // change can give or take what these answers stand for.
  useOrgRealtime(org, ["sync", "grant", "role", "group", "team", "membership"], [
    connectionsKey(org),
    moveKeys.all(org),
    moveKey,
    projectPermissionsKey(org, project.slug),
  ]);
  // Organization-wide config.sync.manage, as the server last answered it
  // definitively: it lists the organization's Connections only then.
  const connections = useQuery({
    queryKey: connectionsKey(org),
    queryFn: () => api.listPlatformConnections(org),
    retry: false,
  });
  const connectionsAnswer = useDefinitiveAnswer(connections, connectionsKey(org));
  const orgSync = connectionsAnswer === "granted";
  // Withdrawn: every allowance list read with it (an audience by identity)
  // is dropped, so none read with the earlier access renders again.
  useEffect(() => {
    if (connectionsAnswer === "denied") void qc.resetQueries({ queryKey: moveKeys.all(org) });
  }, [connectionsAnswer, qc, org]);
  // Whether the last read of the move was refused, kept in the cache where a
  // write's answer that arrives later (even after this page is left) checks
  // it: while it holds, the answer is not shown as the move. Set by the read
  // itself, so it holds from the moment the refusal arrives, and only a read
  // that succeeds lifts it.
  const deniedKey = moveKeys.readDenied(org, project.slug, moveId);
  useQuery({ queryKey: deniedKey, queryFn: () => false, enabled: false, staleTime: Infinity, gcTime: Infinity });
  // An Undo of this move that gave no clear answer or stopped part way: kept
  // per move, not by the last outcome, so a later refused attempt does not
  // say the integration keeps the application in step again.
  const unsettledKey = moveKeys.undoUnsettled(org, project.slug, moveId);
  const undoUnsettled =
    useQuery({ queryKey: unsettledKey, queryFn: () => false, enabled: false, staleTime: Infinity, gcTime: Infinity }).data === true;
  const move = useQuery({
    queryKey: moveKey,
    queryFn: async ({ signal }) => {
      try {
        const read = await api.getMove(org, project.slug, moveId, { signal });
        qc.setQueryData(deniedKey, false);
        if (read.state !== "adopted") qc.setQueryData(unsettledKey, false);
        return read;
      } catch (err) {
        if (isDefinitiveDenial(err)) qc.setQueryData(deniedKey, true);
        throw err;
      }
    },
    retry: false,
    // Fresh on arrival from the plan; a later visit asks again.
    staleTime: 30_000,
  });
  // A refused read drops the move from the cache, and the denial holds
  // until a read succeeds: a later failure of another kind does not bring
  // the details back.
  const moveAnswer = useDefinitiveAnswer(move, moveKey);
  const slug = project.slug;
  useEffect(() => {
    if (moveAnswer === "denied") void qc.resetQueries({ queryKey: moveKeys.move(org, slug, moveId), exact: true });
  }, [moveAnswer, qc, org, slug, moveId]);
  // What the last action in this view answered. It stays on screen
  // whatever a later read of the move answers, until another action ends.
  const [outcome, setOutcome] = useState<MoveResult | null>(null);
  // When it arrived: an "answered" outcome (details withheld with the
  // caller's access) gives way once a read made after it succeeds.
  const [outcomeAt, setOutcomeAt] = useState(0);
  const detailsBack = outcome?.kind === "answered" && move.isSuccess && moveAnswer === "granted" && move.dataUpdatedAt >= outcomeAt;
  useEffect(() => {
    if (detailsBack) setOutcome(null);
  }, [detailsBack]);
  // The caller's authority as last read: the permissions on the project and
  // organization-wide sync authority. An Undo refused because the
  // integration changed is held until this changes, or another action ends.
  const authority = JSON.stringify([perms.data ?? null, orgSync]);
  const [undoRefusedAt, setUndoRefusedAt] = useState<string | null>(null);
  // After an action that failed or could not be confirmed: nothing is
  // offered until a read of the move says what it is now. Another attempt
  // is offered only from that read.
  const [rereading, setRereading] = useState(false);
  const reread = () => {
    setRereading(true);
    void move.refetch().finally(() => setRereading(false));
  };
  const onOutcome = (o: MoveResult | null) => {
    setOutcome(o);
    setOutcomeAt(Date.now());
    setUndoRefusedAt(o && o.kind !== "published" && o.action === "undo" && o.reason === "target-changed" ? authority : null);
    if (o && o.kind !== "published" && o.reread) reread();
  };
  const back = (
    <Link
      to={`/o/${org}/p/${project.slug}/integrations`}
      className="inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-fg"
      data-testid="move-back"
    >
      <ArrowLeft size={14} /> Integrations
    </Link>
  );

  const shownOutcome = outcome && outcome.kind !== "published" && <MoveOutcomeCallout org={org} project={project.slug} outcome={outcome} />;
  if (move.isError || moveAnswer === "denied") {
    const gone = moveAnswer === "denied" || isDefinitiveDenial(move.error);
    return (
      <div className="space-y-3">
        {back}
        {shownOutcome}
        <div className="rounded-xl border border-bd bg-raised">
          <EmptyState
            data-testid={gone ? "move-not-found" : "move-load-failed"}
            icon={<ArrowDownToLine size={20} />}
            title={gone ? "This move is not available" : "The move could not be loaded"}
            description={
              gone
                ? "A plan is kept for 30 days (a finished move as long as its environment lives), and only people who may plan a move in this project, or the member who planned it, can read it. Plan the move again to see it."
                : errorMessage(move.error)
            }
            // A refusal stays in force until a read succeeds, but a read that
            // failed for another reason (or none yet) can be tried again.
            actions={
              isDefinitiveDenial(move.error) ? undefined : (
                <Button size="sm" variant="secondary" data-testid="move-reread" onClick={reread}>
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
  if (!data) {
    return (
      <div className="space-y-3">
        {back}
        <Skeleton className="h-6 w-64" />
        <Skeleton className="h-40 w-full rounded-xl" />
      </div>
    );
  }
  const state = moveStateBadge(data.state);
  const known = moveAbilities({
    move: data,
    me: identityId,
    perms,
    orgSync,
    frozen,
    syncOff: installation.known && !installation.writable,
  });
  const abilities: MoveAbilities = rereading
    ? {
        handover: false,
        discard: false,
        undo: false,
        removeEnvironment: false,
        handoverBlocked: known.handover ? "Reading the plan again before the app can move in…" : known.handoverBlocked,
      }
    : known;
  const plan = (
    <MovePlanView
      move={data}
      org={org}
      applicationLabel={applicationLabel}
      canReplaceCredential={perms.canProject("config.sync.manage")}
      staged={data.state === "staged"}
    />
  );
  return (
    <div className="space-y-4" data-testid="move-page" data-state={data.state}>
      {back}
      <div className="space-y-5 rounded-xl border border-bd bg-raised p-5">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="min-w-0 text-[17px] font-semibold text-fg [overflow-wrap:anywhere]">{title(data.state, applicationLabel ?? data.applicationName ?? data.applicationUuid)}</h2>
          {state && <Status tone={state.tone}>{state.label}</Status>}
          {data.allowanceId && <span className="text-xs text-muted">allowed by an admin</span>}
        </div>
        {outcome && !detailsBack && !(outcome.kind === "published" && data.state === "adopted") && <MoveOutcomeCallout org={org} project={slug} move={data} outcome={outcome} />}
        {rereading && (
          <p className="text-[13px] text-muted" data-testid="move-rereading">
            Reading the move again before anything else is offered…
          </p>
        )}
        {data.state === "adopted" && (
          <MoveAdopted
            org={org}
            project={slug}
            move={data}
            abilities={abilities}
            justNow={outcome?.kind === "published"}
            undoUnsettled={undoUnsettled}
            undoRefused={undoRefusedAt !== null && undoRefusedAt === authority}
            onOutcome={onOutcome}
          />
        )}
        {data.state === "undone" && (
          <MoveUndone
            org={org}
            project={slug}
            move={data}
            abilities={abilities}
            removalRefused={outcome?.action === "remove" && outcome.kind === "refused"}
            onOutcome={onOutcome}
          />
        )}
        {data.state === "invalidated" && (
          // Just invalidated by a handover here: the outcome above says why already.
          <MoveInvalidated
            org={org}
            project={slug}
            move={data}
            abilities={abilities}
            explained={outcome?.action === "handover" && outcome.kind === "changed"}
            onOutcome={onOutcome}
          />
        )}
        {(data.state === "discarded" || data.state === "expired") && (
          <Callout tone="neutral" title={data.state === "discarded" ? "This plan was thrown away" : "This plan expired"} data-testid="move-closed">
            {data.state === "discarded"
              ? "Nothing was created, and Coolify is unchanged."
              : "A plan lasts 30 days. Nothing was created, and Coolify is unchanged."}{" "}
            <Link to={`/o/${org}/p/${slug}/integrations`} className="font-medium text-fg underline-offset-2 hover:underline">
              Plan the move again
            </Link>{" "}
            to move this application in.
          </Callout>
        )}
        {data.state === "staged" ? (
          plan
        ) : (
          // What it is now comes first; the plan is history.
          <Fold title="What the plan was" data-testid="move-old-plan">
            {plan}
          </Fold>
        )}
        {data.state === "staged" && (
          <MoveReview
            org={org}
            project={slug}
            move={data}
            abilities={abilities}
            showIdentities={orgSync}
            onOutcome={onOutcome}
          />
        )}
      </div>
    </div>
  );
}
