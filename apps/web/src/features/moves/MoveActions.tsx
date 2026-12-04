// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Ban, CircleCheck, Fingerprint, ShieldCheck, Trash2, Undo2 } from "lucide-react";
import type { SyncMove, SyncMoveUndo } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useNow } from "../../lib/time";
import { useConfirm } from "../../components/Dialog";
import { Badge, Button, Callout, Mono, table, cn } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { keys, useEnvironments } from "../projects/hooks";
import { projectPermissionsKey } from "../security-controls/keys";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { AudienceTable } from "./AllowanceList";
import {
  AFTER_HANDOVER,
  LAST_OUTCOME_TEXT,
  UNDO_AGAIN,
  allowanceState,
  answeredUnreadable,
  audienceSummary,
  handoverFailure,
  invalidReasonText,
  moveKeys,
  oneStepFailure,
  undoCounts,
  undoFailure,
  undoItemText,
  type MoveResult,
} from "./model";

/** What the caller may do with a move, as far as the dashboard can tell; the server decides. */
export interface MoveAbilities {
  handover: boolean;
  discard: boolean;
  undo: boolean;
  removeEnvironment: boolean;
  /** Why handing over is not offered to someone who sees a staged move, in words; null when it is, or nothing to say. */
  handoverBlocked: string | null;
}

/** A report the session keeps for an undone move, with whether its environment was removed since. */
export type KeptUndoReport = SyncMoveUndo & { environmentRemoved?: boolean };

/**
 * After a write: the move as it is now everywhere it shows, and what the
 * write created or removed. With a move, the write's answer becomes the
 * move: a read still out, which started before the write, is cancelled
 * first, so it cannot put the earlier state back, and is made again after.
 * Not while the last read of the move was refused: only a read that
 * succeeds shows the move again, so the move is read again instead.
 * "kept": the move stays as shown, and the page reads it again itself
 * when it must. Answers whether the move may show as the write answered.
 */
function useMoveRefresh(org: string, project: string, moveId: string) {
  const qc = useQueryClient();
  const denied = () => qc.getQueryData<boolean>(moveKeys.readDenied(org, project, moveId)) === true;
  return async (move: SyncMove | "kept"): Promise<boolean> => {
    const key = moveKeys.move(org, project, moveId);
    let shown = !denied();
    if (move !== "kept" && shown) {
      const wasReading = qc.isFetching({ queryKey: key, exact: true }) > 0;
      await qc.cancelQueries({ queryKey: key, exact: true });
      // A refusal may have answered while the read was cancelled.
      shown = !denied();
      if (shown) {
        qc.setQueryData(key, move);
        // The cancelled read may have been asked for by an access change: ask again.
        if (wasReading) void qc.invalidateQueries({ queryKey: key, exact: true });
      }
    }
    if (move !== "kept" && !shown) void qc.invalidateQueries({ queryKey: key, exact: true });
    void qc.invalidateQueries({ queryKey: moveKeys.list(org, project) });
    void qc.invalidateQueries({ queryKey: keys.environments(org, project) });
    void qc.invalidateQueries({ queryKey: keys.orgSyncTargets(org) });
    void qc.invalidateQueries({ queryKey: projectPermissionsKey(org, project) });
    return shown;
  };
}

/** Where the moved-in environment and its integration open. */
export function environmentPath(org: string, project: string, environmentName: string): string {
  return `/o/${org}/p/${project}/e/${encodeURIComponent(environmentName)}`;
}

/**
 * Step 2 and 3 for a staged move: what the handover approves (the names
 * by form and exposure, who could reach them, and what the standing
 * integration may do afterwards), then the passkey approval and the
 * handover. The approval itself is the dashboard's: the client hands the
 * server's STEP_UP_REQUIRED to the approval dialog, which shows the
 * server's own summary, and repeats the request once approved.
 */
export function MoveReview({
  org,
  project,
  move,
  abilities,
  showIdentities,
  onOutcome,
}: {
  org: string;
  project: string;
  move: SyncMove;
  abilities: MoveAbilities;
  /** The allowance's audience by identity shows only with confirmed organization-wide access. */
  showIdentities: boolean;
  onOutcome: (outcome: MoveResult | null) => void;
}) {
  const { api } = useSession();
  const now = useNow(15_000);
  const refresh = useMoveRefresh(org, project, move.id ?? "");
  const member = Boolean(move.allowanceId);
  // A member's move: the audience the admin approved, from the project's allowances.
  const allowances = useQuery({
    queryKey: moveKeys.projectAllowances(org, project),
    queryFn: ({ signal }) => api.listProjectImportAllowances(org, project, { signal }),
    enabled: member,
    retry: false,
  });
  const allowance = member ? allowances.data?.items.find((a) => a.id === move.allowanceId) : undefined;
  const identities = showIdentities ? (allowance?.audience.identities ?? []) : [];
  // A member's allowance known to be closed (used, revoked or expired): the
  // handover would be refused, so it is not offered; discarding still is.
  const closed = allowance ? allowanceState(allowance, now) : "open";
  const allowanceClosed = closed !== "open" ? CLOSED_ALLOWANCE[closed] : null;
  const handover = useMutation({
    mutationFn: () => api.handoverMove(org, project, move.id ?? ""),
    onSuccess: async (moved) => {
      const shown = await refresh(moved);
      // A member's allowance is used now.
      if (member) void allowances.refetch();
      onOutcome(shown ? { action: "handover", kind: "published" } : { ...answeredUnreadable("handover"), action: "handover" });
    },
    onError: (err) => {
      // The page reads the move again whenever the outcome says so.
      void refresh("kept");
      if (member) void allowances.refetch();
      onOutcome({ ...handoverFailure(err, approvalOutcomeMessage(err), member), action: "handover" });
    },
  });
  const options = move.options;
  const groups: { id: string; title: string; hint: string; names: string[] }[] = options
    ? [
        {
          id: "platform-expands",
          title: "Coolify resolves references in",
          hint: "Kept in Coolify's default form. A later change in Varlatch must keep to its stricter rule: no quotes, backslashes or line breaks.",
          names: options.platformExpands,
        },
        { id: "runtime-only", title: "Runtime only", hint: "Coolify gives these to the running application, not to the build.", names: options.runtimeOnly },
        { id: "build-only", title: "Build only", hint: "Coolify gives these to the build, not to the running application.", names: options.buildOnly },
      ]
    : [];

  return (
    <section aria-label="Review and hand over" className="space-y-4 border-t border-bd pt-5" data-testid="move-review">
      <h3 className="text-[15px] font-semibold text-fg">Review and hand over</h3>

      {groups.some((g) => g.names.length > 0) && (
        <div className="grid gap-3 sm:grid-cols-3" data-testid="move-review-forms">
          {groups
            .filter((g) => g.names.length > 0)
            .map((g) => (
              <div key={g.id} data-group={g.id}>
                <p className="text-[13px] font-medium text-fg">
                  {g.title} ({g.names.length})
                </p>
                <p className="text-xs text-muted">{g.hint}</p>
                <ul className="mt-1.5 flex flex-wrap gap-1.5">
                  {g.names.map((n) => (
                    <li key={n}>
                      <Badge className="font-mono">{n}</Badge>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
        </div>
      )}

      <div data-testid="move-review-audience">
        <p className="text-[13px] font-medium text-fg">Who could reach the moved Secrets</p>
        {member ? (
          allowance ? (
            <>
              <p className="text-[13px] text-muted">
                As the admin approved it with the allowance: {audienceSummary(allowance.audience)}. If more people or machines could reach them now,
                the handover is refused and needs a new allowance.
              </p>
              {identities.length > 0 && <AudienceTable identities={identities} className="mt-2" data-testid="move-review-identities" />}
            </>
          ) : (
            <p className="text-[13px] text-muted">The approval lists them by name, as the project's grants stand when you hand the move over.</p>
          )
        ) : (
          <p className="text-[13px] text-muted">
            The approval lists them by name and access mode: who could reveal them, who could use them in runs or through a broker, and who
            could manage their integration, as the project's grants stand when you hand the move over. You see that list before your
            passkey is asked for, and can still cancel.
          </p>
        )}
      </div>

      <Callout tone="warn" title="What the integration may do afterwards" data-testid="move-review-after">
        <ul className="mt-1 list-disc space-y-1 pl-4">
          {AFTER_HANDOVER.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      </Callout>

      <Callout tone="info" icon={<ShieldCheck size={15} />} title="You approve with your passkey" data-testid="move-review-approval">
        The approval names the Secrets moved in, the integration the move leaves pushing to the application, and who could reveal, use or
        manage them. Varlatch then reads the application once more: if anything the approval binds changed since, nothing is created and the
        move must be planned again. Coolify is never written by the handover.
      </Callout>

      {abilities.handover && allowanceClosed ? (
        <>
          <p className="text-[13px] text-muted" data-testid="move-allowance-closed">
            {allowanceClosed}
          </p>
          {abilities.discard && <DiscardButton org={org} project={project} move={move} onOutcome={onOutcome} />}
        </>
      ) : abilities.handover ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="primary"
            icon={<Fingerprint size={15} />}
            data-testid="move-handover"
            loading={handover.isPending}
            onClick={() => handover.mutate()}
          >
            Approve and hand over
          </Button>
          {abilities.discard && <DiscardButton org={org} project={project} move={move} disabled={handover.isPending} onOutcome={onOutcome} />}
        </div>
      ) : (
        <>
          {abilities.handoverBlocked && (
            <p className="text-[13px] text-muted" data-testid="move-handover-blocked">
              {abilities.handoverBlocked}
            </p>
          )}
          {abilities.discard && <DiscardButton org={org} project={project} move={move} onOutcome={onOutcome} />}
        </>
      )}
    </section>
  );
}

/** Why a member's move cannot be handed over with its allowance, in words. */
const CLOSED_ALLOWANCE: Record<"consumed" | "revoked" | "expired", string> = {
  consumed: "The import allowance this move was planned with was used already, so it cannot be handed over. Ask an admin for a new allowance and plan again; you can discard this plan.",
  revoked: "An admin revoked the import allowance this move was planned with, so it cannot be handed over. Ask an admin for a new allowance and plan again; you can discard this plan.",
  expired: "The import allowance this move was planned with expired, so it cannot be handed over. Ask an admin for a new allowance and plan again; you can discard this plan.",
};

/** What an action answered on this page: a handover published, or an action refused, invalidated, or not confirmed. */
export function MoveOutcomeCallout({
  org,
  project,
  move,
  outcome,
}: {
  org: string;
  project: string;
  /** The move as read now; absent when it could not be read, which a failed outcome does not need. */
  move?: SyncMove | undefined;
  outcome: MoveResult;
}) {
  if (outcome.kind === "published") {
    if (!move) return null;
    return (
      <Callout tone="success" icon={<CircleCheck size={16} />} title="Handed over" data-testid="handover-published">
        <span className="font-mono">{move.environmentName}</span> was created with {move.adoptable} Secret{move.adoptable === 1 ? "" : "s"}, and an
        integration was created for <span className="font-mono">{move.applicationUuid}</span>. Nothing was sent to Coolify. What the move is now
        shows below.
        <MovedInLinks org={org} project={project} move={move} />
      </Callout>
    );
  }
  return (
    <Callout tone={outcome.kind === "refused" ? "danger" : outcome.kind === "answered" ? "neutral" : "warn"} title={outcome.title} data-testid={`${outcome.action}-${outcome.kind}`} role="alert">
      {outcome.body}
      {outcome.kind === "changed" && (
        <>
          {" "}
          <Link to={`/o/${org}/p/${project}/integrations`} className="font-medium text-fg underline-offset-2 hover:underline">
            Plan it again on the Integrations tab
          </Link>
          .
        </>
      )}
    </Callout>
  );
}

function MovedInLinks({ org, project, move }: { org: string; project: string; move: SyncMove }) {
  if (!move.environmentName) return null;
  const env = environmentPath(org, project, move.environmentName);
  return (
    <span className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
      <Link to={env} className="inline-flex items-center gap-1 font-medium text-fg underline-offset-2 hover:underline" data-testid="moved-environment-link">
        Open the environment <ArrowRight size={13} />
      </Link>
      <Link
        to={`${env}/integrations`}
        className="inline-flex items-center gap-1 font-medium text-fg underline-offset-2 hover:underline"
        data-testid="moved-target-link"
      >
        Open its integration <ArrowRight size={13} />
      </Link>
    </span>
  );
}

/** A handed-over move: where it went, and Undo. */
export function MoveAdopted({
  org,
  project,
  move,
  abilities,
  undoUnsettled,
  undoRefused,
  onOutcome,
}: {
  org: string;
  project: string;
  move: SyncMove;
  abilities: MoveAbilities;
  /** An Undo here gave no clear answer or stopped: the integration may be revoked already. */
  undoUnsettled: boolean;
  /** An Undo here was refused because the integration changed: the server is asked again, until the caller's access changes. */
  undoRefused: boolean;
  onOutcome: (outcome: MoveResult | null) => void;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const refresh = useMoveRefresh(org, project, move.id ?? "");
  const undo = useMutation({
    mutationFn: () => api.undoMove(org, project, move.id ?? ""),
    onSuccess: async (report) => {
      qc.setQueryData(moveKeys.undoUnsettled(org, project, move.id ?? ""), false);
      // The report first, so the undone move shows with it.
      const reportKey = moveKeys.undoReport(org, project, move.id ?? "");
      qc.setQueryData<KeptUndoReport>(reportKey, report);
      if (!(await refresh(report.move))) {
        // Not readable with the caller's access any more: neither is its report.
        qc.removeQueries({ queryKey: reportKey, exact: true });
        onOutcome({ ...answeredUnreadable("undo"), action: "undo" });
        return;
      }
      toast.success("Move undone", { description: `${move.environmentName}: the integration is revoked` });
      onOutcome(null);
    },
    onError: (err) => {
      // Part of it may have run: the page reads the move again.
      void refresh("kept");
      const outcome = undoFailure(err);
      // Unsettled for this move from now on, whatever a later attempt answers.
      if (outcome.kind === "unconfirmed" || outcome.kind === "partial") qc.setQueryData(moveKeys.undoUnsettled(org, project, move.id ?? ""), true);
      onOutcome({ ...outcome, action: "undo" });
    },
  });
  const askUndo = async () => {
    const ok = await confirm({
      title: "Undo this move?",
      tone: "danger",
      confirmLabel: "Undo the move",
      description: "Undo works in Varlatch only.",
      consequences: [
        { text: "Revokes the integration the move created, which stops a push in progress." },
        {
          text: "Removes each moved Secret that nobody changed since and that no other integration could push. Any other is kept, and the report says why.",
        },
        { text: "Never deletes or changes anything in Coolify: the application keeps the values it has now." },
        { text: "Does not bring back what Coolify held before, if a push changed it since the move." },
      ],
    });
    if (ok) undo.mutate();
  };
  return (
    <div className="space-y-3" data-testid="move-adopted">
      {undoUnsettled ? (
        <Callout tone="warn" title="Handed over, Undo not confirmed" data-testid="move-adopted-unsettled">
          It was handed over: its Secrets were created in <span className="font-mono">{move.environmentName}</span>, with an integration for{" "}
          <span className="font-mono">{move.applicationUuid}</span>. An Undo here did not finish with a clear answer, so whether that integration
          still keeps the application in step or is revoked already is not confirmed. {UNDO_AGAIN}
          <MovedInLinks org={org} project={project} move={move} />
        </Callout>
      ) : (
        <Callout tone="success" icon={<CircleCheck size={16} />} title="Moved in">
          Its Secrets live in <span className="font-mono">{move.environmentName}</span>, and an integration keeps{" "}
          <span className="font-mono">{move.applicationUuid}</span> in step with them.
          <MovedInLinks org={org} project={project} move={move} />
        </Callout>
      )}
      {abilities.undo && (
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="danger" icon={<Undo2 size={15} />} data-testid="move-undo" loading={undo.isPending} onClick={() => void askUndo()}>
            {undoRefused ? "Check again and undo…" : "Undo the move…"}
          </Button>
          {undoRefused && (
            <span className="text-xs text-muted" data-testid="move-undo-check-again">
              The integration changed since the handover, so the server refused this Undo to you: it needs an Organization admin. It checks again
              who may undo it.
            </span>
          )}
        </div>
      )}
    </div>
  );
}

/** An undone move: the report Undo answered in this session, and removing the environment it created. */
export function MoveUndone({
  org,
  project,
  move,
  abilities,
  removalRefused,
  onOutcome,
}: {
  org: string;
  project: string;
  move: SyncMove;
  abilities: MoveAbilities;
  /** The last removal here was refused: what keeps the environment can go away, so it can be checked again. */
  removalRefused: boolean;
  onOutcome: (outcome: MoveResult | null) => void;
}) {
  const { api } = useSession();
  // The project's environments with the state of their read: only a read
  // that succeeded and does not list it says the environment is gone.
  const environments = useEnvironments(org, project);
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const refresh = useMoveRefresh(org, project, move.id ?? "");
  const reportKey = moveKeys.undoReport(org, project, move.id ?? "");
  const report = useQuery<KeptUndoReport | null>({ queryKey: reportKey, queryFn: () => null, enabled: false, staleTime: Infinity, gcTime: Infinity }).data ?? null;
  const remove = useMutation({
    mutationFn: () => api.removeMoveEnvironment(org, project, move.id ?? ""),
    onSuccess: async () => {
      // The move stays as it is (undone); its record may end with the environment, so it is not read again.
      if (!(await refresh(move))) {
        onOutcome({ ...answeredUnreadable("remove"), action: "remove" });
        return;
      }
      qc.setQueryData<KeptUndoReport | null>(reportKey, (r) => (r ? { ...r, environmentRemovable: false, environmentRemoved: true } : r));
      toast.success("Environment removed", { description: move.environmentName });
      onOutcome(null);
    },
    onError: (err) => {
      // Refused or not confirmed: the page reads the move again, and the
      // environments are read again. The offer stays while the move is
      // undone and its environment is there: the server checks each attempt.
      void refresh("kept");
      onOutcome({ ...oneStepFailure(err, "remove"), action: "remove" });
    },
  });
  // Gone only when a read that succeeded leaves it out; while the list is
  // read or failed, what the move created is taken as still there.
  const environmentGone = environments.status === "success" && !environments.data.items.some((e) => e.id === move.environmentId);
  const askRemove = async () => {
    const ok = await confirm({
      title: `Remove the environment ${move.environmentName}?`,
      tone: "danger",
      confirmLabel: "Remove the environment",
      description:
        "It holds nothing but what the move wrote. This is checked again as it is removed: anything written to it since keeps it. Nothing is sent to Coolify.",
    });
    if (ok) remove.mutate();
  };
  return (
    <div className="space-y-3" data-testid="move-undone">
      <Callout tone="neutral" title="Undone">
        The move's integration is revoked. Nothing was deleted or changed in Coolify.
        {!report && " The report of what Undo removed and kept shows only right after the Undo; the audit log records it."}
      </Callout>
      {report && <UndoReport report={report} />}
      {report && (report.environmentRemoved || environmentGone) && (
        <p className="text-[13px] text-muted" data-testid="move-environment-removed">
          The environment <span className="font-mono">{move.environmentName}</span> {report.environmentRemoved ? "was removed" : "is gone"}.
        </p>
      )}
      {report?.environmentRemovable && !report.environmentRemoved && !environmentGone && abilities.removeEnvironment && (
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="danger" icon={<Trash2 size={15} />} data-testid="move-remove-environment" loading={remove.isPending} onClick={() => void askRemove()}>
            {removalRefused ? "Check again and remove…" : "Remove the environment…"}
          </Button>
          <span className="text-xs text-muted">
            {removalRefused
              ? "The server checks again what keeps it, and removes it only when it holds nothing but what the move wrote."
              : "It holds nothing but what the move wrote."}
          </span>
        </div>
      )}
    </div>
  );
}

/** Per item: what Undo did, and what Varlatch recorded since the handover. Never what Coolify holds. */
export function UndoReport({ report }: { report: SyncMoveUndo }) {
  const counts = undoCounts(report);
  const unknown = report.items.some((i) => i.lastOutcome === "unknown");
  return (
    <section aria-label="What Undo did" data-testid="undo-report">
      <p className="mb-2 text-[13px] font-medium text-fg" data-testid="undo-counts">
        {counts.removed} removed, {counts.kept} kept, {counts.absent} already gone
      </p>
      <div className={cn(table.wrap, "rounded-lg border border-bd")}>
        <table className={table.table}>
          <thead>
            <tr>
              <th className={table.th}>Name</th>
              <th className={table.th}>Undo</th>
              <th className={table.th}>Pushes since the handover</th>
              <th className={table.th}>Last push</th>
            </tr>
          </thead>
          <tbody>
            {report.items.map((i) => (
              <tr key={i.name} className={table.tr} data-item={i.name} data-value={i.value}>
                <td className={cn(table.td, "h-10")}>
                  <Mono>{i.name}</Mono>
                </td>
                <td className={cn(table.td, "h-10 text-[13px]", i.value === "kept" ? "text-warn" : "text-fg")}>{undoItemText(i)}</td>
                <td className={cn(table.td, "h-10 text-[13px]")}>{i.attempts}</td>
                <td className={cn(table.td, "h-10 text-[13px]")}>
                  {i.lastOutcome ? (
                    <span title={i.lastOutcome === "unknown" ? UNKNOWN_TEXT : undefined}>{LAST_OUTCOME_TEXT[i.lastOutcome] ?? i.lastOutcome}</span>
                  ) : (
                    <span className="text-muted">none</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-xs text-muted">
        This is what Varlatch recorded, never what Coolify holds. A kept Secret stays in the environment: it was changed since the move, or
        another integration could push it, so removing it could remove it in Coolify too.
        {unknown && <span data-testid="undo-unknown"> {UNKNOWN_TEXT}</span>}
      </p>
    </section>
  );
}

const UNKNOWN_TEXT = "Unknown: a push was attempted, but its run recorded no outcome, so Coolify may or may not have applied it.";

/** A move that cannot be handed over any more: why, and the way forward. */
export function MoveInvalidated({
  org,
  project,
  move,
  abilities,
  explained = false,
  onOutcome,
}: {
  org: string;
  project: string;
  move: SyncMove;
  abilities: MoveAbilities;
  /** The handover that invalidated it answered in this view, which said why. */
  explained?: boolean;
  onOutcome: (outcome: MoveResult | null) => void;
}) {
  return (
    <div className="space-y-3" data-testid="move-invalidated">
      {!explained && (
        <Callout tone="warn" title="No longer valid" data-testid="move-invalid-reason">
          {invalidReasonText(move.invalidReason)} Nothing was moved and Coolify is unchanged.{" "}
          <Link to={`/o/${org}/p/${project}/integrations`} className="font-medium text-fg underline-offset-2 hover:underline">
            Plan the move again
          </Link>
          .
        </Callout>
      )}
      {abilities.discard && <DiscardButton org={org} project={project} move={move} onOutcome={onOutcome} />}
    </div>
  );
}

/** Discard a move that was not handed over, after a confirm. */
function DiscardButton({
  org,
  project,
  move,
  disabled = false,
  onOutcome,
}: {
  org: string;
  project: string;
  move: SyncMove;
  disabled?: boolean;
  onOutcome: (outcome: MoveResult | null) => void;
}) {
  const { api } = useSession();
  const confirm = useConfirm();
  const toast = useToast();
  const refresh = useMoveRefresh(org, project, move.id ?? "");
  const discard = useMutation({
    mutationFn: () => api.discardMove(org, project, move.id ?? ""),
    onSuccess: async (discarded) => {
      if (!(await refresh(discarded))) {
        onOutcome({ ...answeredUnreadable("discard"), action: "discard" });
        return;
      }
      toast.success("Move discarded", { description: move.environmentName });
      onOutcome(null);
    },
    onError: (err) => {
      void refresh("kept");
      onOutcome({ ...oneStepFailure(err, "discard"), action: "discard" });
    },
  });
  const ask = async () => {
    const ok = await confirm({
      title: "Discard this move?",
      tone: "danger",
      confirmLabel: "Discard",
      description: "What it staged is dropped, and it can no longer be handed over. No environment was created, and Coolify is not changed.",
    });
    if (ok) discard.mutate();
  };
  return (
    <Button variant="secondary" icon={<Ban size={15} />} data-testid="move-discard" loading={discard.isPending} disabled={disabled} onClick={() => void ask()}>
      Discard…
    </Button>
  );
}
