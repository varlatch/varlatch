// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Ban, CircleCheck, Fingerprint, ShieldCheck, Trash2, Undo2 } from "lucide-react";
import type { SyncMove, SyncMoveUndo } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { useConfirm } from "../../components/Dialog";
import { Badge, Button, Callout, Mono, table, cn } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { keys } from "../projects/hooks";
import { projectPermissionsKey } from "../security-controls/keys";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { AudienceTable } from "./AllowanceList";
import {
  AFTER_HANDOVER,
  LAST_OUTCOME_TEXT,
  audienceSummary,
  handoverFailure,
  invalidReasonText,
  moveActionFailure,
  moveKeys,
  undoCounts,
  undoItemText,
  type MoveOutcome,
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

/** After a write: the move as it is now everywhere it shows, and what the write created or removed. */
function useMoveRefresh(org: string, project: string, moveId: string) {
  const qc = useQueryClient();
  /** With a move: it is the move now. "kept": the caller reads it again itself, or it stays as shown. Otherwise it is read again. */
  return (move?: SyncMove | "kept") => {
    if (move && move !== "kept") qc.setQueryData(moveKeys.move(org, project, moveId), move);
    else if (!move) void qc.invalidateQueries({ queryKey: moveKeys.move(org, project, moveId) });
    void qc.invalidateQueries({ queryKey: moveKeys.list(org, project) });
    void qc.invalidateQueries({ queryKey: keys.environments(org, project) });
    void qc.invalidateQueries({ queryKey: keys.orgSyncTargets(org) });
    void qc.invalidateQueries({ queryKey: projectPermissionsKey(org, project) });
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
  onOutcome: (outcome: MoveOutcome | { kind: "published" }) => void;
}) {
  const { api } = useSession();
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
  const handover = useMutation({
    mutationFn: () => api.handoverMove(org, project, move.id ?? ""),
    onSuccess: (moved) => {
      refresh(moved);
      // A member's allowance is used now.
      if (member) void allowances.refetch();
      onOutcome({ kind: "published" });
    },
    onError: (err) => {
      const outcome = handoverFailure(err, approvalOutcomeMessage(err), member);
      // Invalidated, or moved on by another request: read it again. Not
      // confirmed: the page reads it again before offering anything.
      if (outcome.kind === "changed" || outcome.kind === "stale") refresh();
      else if (outcome.kind === "unconfirmed") refresh("kept");
      onOutcome(outcome);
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

      {abilities.handover ? (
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
          {abilities.discard && <DiscardButton org={org} project={project} move={move} disabled={handover.isPending} />}
        </div>
      ) : (
        <>
          {abilities.handoverBlocked && (
            <p className="text-[13px] text-muted" data-testid="move-handover-blocked">
              {abilities.handoverBlocked}
            </p>
          )}
          {abilities.discard && <DiscardButton org={org} project={project} move={move} />}
        </>
      )}
    </section>
  );
}

/** What a handover answered, in this session: published, refused (still planned), or invalidated. */
export function HandoverOutcome({
  org,
  project,
  move,
  outcome,
}: {
  org: string;
  project: string;
  /** The move as read now; absent when it could not be read, which a failed outcome does not need. */
  move?: SyncMove | undefined;
  outcome: MoveOutcome | { kind: "published" };
}) {
  if (outcome.kind === "published") {
    if (!move) return null;
    return (
      <Callout tone="success" icon={<CircleCheck size={16} />} title="Moved in" data-testid="handover-published">
        <span className="font-mono">{move.environmentName}</span> was created with {move.adoptable} Secret{move.adoptable === 1 ? "" : "s"}, and an
        integration keeps <span className="font-mono">{move.applicationUuid}</span> in step with it. Nothing was sent to Coolify.
        <MovedInLinks org={org} project={project} move={move} />
      </Callout>
    );
  }
  return (
    <Callout tone={outcome.kind === "refused" ? "danger" : "warn"} title={outcome.title} data-testid={`handover-${outcome.kind}`} role="alert">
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
export function MoveAdopted({ org, project, move, abilities, onUndone }: { org: string; project: string; move: SyncMove; abilities: MoveAbilities; onUndone: () => void }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const refresh = useMoveRefresh(org, project, move.id ?? "");
  const [failure, setFailure] = useState<string | null>(null);
  const undo = useMutation({
    mutationFn: () => api.undoMove(org, project, move.id ?? ""),
    onSuccess: (report) => {
      qc.setQueryData<KeptUndoReport>(moveKeys.undoReport(org, project, move.id ?? ""), report);
      refresh(report.move);
      toast.success("Move undone", { description: `${move.environmentName}: the integration is revoked` });
      onUndone();
    },
    onError: (err) => {
      setFailure(moveActionFailure(err, "undo"));
      refresh();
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
    if (ok) {
      setFailure(null);
      undo.mutate();
    }
  };
  return (
    <div className="space-y-3" data-testid="move-adopted">
      <Callout tone="success" icon={<CircleCheck size={16} />} title="Moved in">
        Its Secrets live in <span className="font-mono">{move.environmentName}</span>, and an integration keeps{" "}
        <span className="font-mono">{move.applicationUuid}</span> in step with them.
        <MovedInLinks org={org} project={project} move={move} />
      </Callout>
      {abilities.undo && (
        <Button variant="danger" icon={<Undo2 size={15} />} data-testid="move-undo" loading={undo.isPending} onClick={() => void askUndo()}>
          Undo the move…
        </Button>
      )}
      {failure && (
        <Callout tone="danger" title="The move was not undone" data-testid="move-undo-error" role="alert">
          {failure}
        </Callout>
      )}
    </div>
  );
}

/** An undone move: the report Undo answered in this session, and removing the environment it created. */
export function MoveUndone({ org, project, move, abilities }: { org: string; project: string; move: SyncMove; abilities: MoveAbilities }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const refresh = useMoveRefresh(org, project, move.id ?? "");
  const reportKey = moveKeys.undoReport(org, project, move.id ?? "");
  const report = useQuery<KeptUndoReport | null>({ queryKey: reportKey, queryFn: () => null, enabled: false, staleTime: Infinity, gcTime: Infinity }).data ?? null;
  const [failure, setFailure] = useState<string | null>(null);
  const remove = useMutation({
    mutationFn: () => api.removeMoveEnvironment(org, project, move.id ?? ""),
    onSuccess: () => {
      qc.setQueryData<KeptUndoReport | null>(reportKey, (r) => (r ? { ...r, environmentRemovable: false, environmentRemoved: true } : r));
      // The move stays as it is (undone); its record may end with the environment, so it is not read again.
      refresh(move);
      toast.success("Environment removed", { description: move.environmentName });
    },
    onError: (err) => {
      setFailure(moveActionFailure(err, "remove"));
      if (err instanceof VarlatchApiError && err.code === "STATE_CHANGED") {
        // Kept for a reason the server named, or the move moved on: not removable from here any more.
        qc.setQueryData<KeptUndoReport | null>(reportKey, (r) => (r ? { ...r, environmentRemovable: false } : r));
        refresh();
      } else {
        // Anything else may pass on a retry, which the server checks again.
        refresh("kept");
      }
    },
  });
  const askRemove = async () => {
    const ok = await confirm({
      title: `Remove the environment ${move.environmentName}?`,
      tone: "danger",
      confirmLabel: "Remove the environment",
      description:
        "It holds nothing but what the move wrote. This is checked again as it is removed: anything written to it since keeps it. Nothing is sent to Coolify.",
    });
    if (ok) {
      setFailure(null);
      remove.mutate();
    }
  };
  return (
    <div className="space-y-3" data-testid="move-undone">
      <Callout tone="neutral" title="Undone">
        The move's integration is revoked. Nothing was deleted or changed in Coolify.
        {!report && " The report of what Undo removed and kept shows only right after the Undo; the audit log records it."}
      </Callout>
      {report && <UndoReport report={report} />}
      {report?.environmentRemoved && (
        <p className="text-[13px] text-muted" data-testid="move-environment-removed">
          The environment <span className="font-mono">{move.environmentName}</span> was removed.
        </p>
      )}
      {report?.environmentRemovable && abilities.removeEnvironment && (
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="danger" icon={<Trash2 size={15} />} data-testid="move-remove-environment" loading={remove.isPending} onClick={() => void askRemove()}>
            Remove the environment…
          </Button>
          <span className="text-xs text-muted">It holds nothing but what the move wrote.</span>
        </div>
      )}
      {failure && (
        <Callout tone="danger" title="The environment was not removed" data-testid="move-remove-error" role="alert">
          {failure}
        </Callout>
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
}: {
  org: string;
  project: string;
  move: SyncMove;
  abilities: MoveAbilities;
  /** The handover that invalidated it answered in this view, which said why. */
  explained?: boolean;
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
      {abilities.discard && <DiscardButton org={org} project={project} move={move} />}
    </div>
  );
}

/** Discard a move that was not handed over, after a confirm. */
function DiscardButton({ org, project, move, disabled = false }: { org: string; project: string; move: SyncMove; disabled?: boolean }) {
  const { api } = useSession();
  const confirm = useConfirm();
  const toast = useToast();
  const refresh = useMoveRefresh(org, project, move.id ?? "");
  const [failure, setFailure] = useState<string | null>(null);
  const discard = useMutation({
    mutationFn: () => api.discardMove(org, project, move.id ?? ""),
    onSuccess: (discarded) => {
      refresh(discarded);
      toast.success("Move discarded", { description: move.environmentName });
    },
    onError: (err) => {
      setFailure(moveActionFailure(err, "discard"));
      refresh();
    },
  });
  const ask = async () => {
    const ok = await confirm({
      title: "Discard this move?",
      tone: "danger",
      confirmLabel: "Discard",
      description: "What it staged is dropped, and it can no longer be handed over. No environment was created, and Coolify is not changed.",
    });
    if (ok) {
      setFailure(null);
      discard.mutate();
    }
  };
  return (
    <>
      <Button variant="secondary" icon={<Ban size={15} />} data-testid="move-discard" loading={discard.isPending} disabled={disabled} onClick={() => void ask()}>
        Discard…
      </Button>
      {failure && (
        <Callout tone="danger" title="The move was not discarded" className="basis-full" data-testid="move-discard-error" role="alert">
          {failure}
        </Callout>
      )}
    </>
  );
}
