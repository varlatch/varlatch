// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Undo2 } from "lucide-react";
import type { ImportAllowance, Project, Tier } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { formatDate, timeAgo, timeUntil, useNow } from "../../lib/time";
import { Badge, Button, Mono, Status, TierChip, cn } from "../../components/ui";
import { useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { KIND_LABEL } from "../access/model";
import { ALLOWANCE_STATE, allowanceState, audienceSummary, moveKeys, sortAllowances } from "./model";

type Access = "always" | "tailnet" | null;

function accessWord(mode: Access): string | null {
  if (mode === "always") return "yes";
  if (mode === "tailnet") return "on the tailnet";
  return null;
}

/**
 * Import allowances in every state, open ones first. An admin revokes an
 * open one; a member who holds Move apps in plans the move it allows. The
 * audience is the one the admin approved: by identity for an admin,
 * counts only for a member.
 */
export function AllowanceList({
  org,
  items,
  projectOf,
  connectionName,
  showProject = false,
  showConnection = false,
  identityName,
  canRevoke,
  showIdentities,
  onPlan,
  planningId,
  "data-testid": testId,
}: {
  org: string;
  items: ImportAllowance[];
  projectOf: (id: string) => Project | undefined;
  connectionName?: ((id: string) => string | undefined) | undefined;
  showProject?: boolean;
  showConnection?: boolean;
  identityName?: ((id: string) => string | undefined) | undefined;
  canRevoke: boolean;
  /**
   * Whether the audience may be shown by identity: only with confirmed
   * organization-wide sync access, whatever a cached list holds.
   */
  showIdentities: boolean;
  /** Plan the move an open allowance allows (a member's path). */
  onPlan?: ((allowance: ImportAllowance) => void) | undefined;
  /** The allowance a plan is out for: every plan button waits for it. */
  planningId?: string | null | undefined;
  "data-testid"?: string;
}) {
  // Ticks, so an allowance whose expiry passes while the page is open stops looking open.
  const now = useNow(15_000);
  const sorted = sortAllowances(items, now);
  return (
    <ul className="divide-y divide-bd rounded-lg border border-bd" data-testid={testId}>
      {sorted.map((a) => (
        <AllowanceRow
          key={a.id}
          org={org}
          allowance={a}
          project={projectOf(a.projectId)}
          connection={connectionName?.(a.connectionId)}
          showProject={showProject}
          showConnection={showConnection}
          creator={identityName?.(a.createdBy)}
          canRevoke={canRevoke}
          showIdentities={showIdentities}
          onPlan={onPlan}
          planning={planningId === a.id}
          busy={Boolean(planningId)}
          now={now}
        />
      ))}
    </ul>
  );
}

function AllowanceRow({
  org,
  allowance: a,
  project,
  connection,
  showProject,
  showConnection,
  creator,
  canRevoke,
  showIdentities,
  onPlan,
  planning,
  busy,
  now,
}: {
  org: string;
  allowance: ImportAllowance;
  project: Project | undefined;
  connection: string | undefined;
  showProject: boolean;
  showConnection: boolean;
  creator: string | undefined;
  canRevoke: boolean;
  showIdentities: boolean;
  onPlan: ((allowance: ImportAllowance) => void) | undefined;
  planning: boolean;
  busy: boolean;
  now: number;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const [showAudience, setShowAudience] = useState(false);
  const current = allowanceState(a, now);
  const state = ALLOWANCE_STATE[current] ?? { label: current, tone: "muted" as const };
  const open = current === "open";
  const revoke = useMutation({
    mutationFn: () => api.revokeImportAllowance(org, project?.slug ?? a.projectId, a.id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: moveKeys.all(org) });
      toast.success("Allowance taken back", { description: `${project?.slug ?? "the project"} / ${a.environmentName}` });
    },
    onError: (err) => {
      void qc.invalidateQueries({ queryKey: moveKeys.all(org) });
      toast.error("Could not take the allowance back", { description: errorMessage(err) });
    },
  });
  const askRevoke = async () => {
    const ok = await confirm({
      title: "Take this allowance back?",
      tone: "danger",
      confirmLabel: "Take it back",
      description: "Nobody can plan this move with it any more. A move needs a new allowance afterwards.",
    });
    if (ok) revoke.mutate();
  };
  const identities = showIdentities ? (a.audience.identities ?? []) : [];
  const when =
    current === "open"
      ? `expires ${timeUntil(a.expiresAt, now)} (${formatDate(a.expiresAt)})`
      : current === "consumed"
        ? `used ${timeAgo(a.consumedAt, now)}`
        : current === "revoked"
          ? `revoked ${timeAgo(a.revokedAt, now)}`
          : `expired ${formatDate(a.expiresAt)}`;
  return (
    <li className="px-4 py-3" data-allowance={a.id} data-state={current}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <Status tone={state.tone}>{state.label}</Status>
        <span className="inline-flex min-w-0 items-center gap-1.5 text-[13px]">
          {showProject && <Mono className="text-fg">{project?.slug ?? "a project"} /</Mono>}
          <Mono className="text-fg">{a.environmentName}</Mono>
          <TierChip tier={a.environmentTier as Tier} />
        </span>
        <span className="min-w-0 truncate text-xs text-muted" title={a.applicationUuid}>
          from {a.applicationName ?? <Mono>{a.applicationUuid}</Mono>}
          {showConnection && connection && <> through {connection}</>}
        </span>
        <span className="flex-1" />
        <span className={cn("text-xs", open ? "text-fg" : "text-muted")}>{when}</span>
        {open && onPlan && (
          <Button size="sm" variant="primary" data-testid={`plan-with-${a.id}`} loading={planning} disabled={busy && !planning} onClick={() => onPlan(a)}>
            Plan this move
          </Button>
        )}
        {open && canRevoke && (
          <Button size="sm" variant="danger" icon={<Undo2 size={13} />} data-testid={`revoke-allowance-${a.id}`} loading={revoke.isPending} onClick={() => void askRevoke()}>
            Take back
          </Button>
        )}
      </div>
      <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
        <span data-testid={`allowance-audience-${a.id}`}>Approved audience: {audienceSummary(a.audience)}</span>
        {identities.length > 0 && (
          <button
            type="button"
            className="inline-flex cursor-pointer items-center gap-1 text-fg hover:text-accent"
            aria-expanded={showAudience}
            onClick={() => setShowAudience((v) => !v)}
          >
            {showAudience ? "Hide who" : "Show who"}
            <ChevronDown size={12} className={cn("transition-transform", showAudience && "rotate-180")} />
          </button>
        )}
        <span>
          created {timeAgo(a.createdAt, now)}
          {creator ? ` by ${creator}` : ""}
        </span>
      </div>
      {showAudience && identities.length > 0 && (
        <AudienceTable identities={identities} className="mt-2" data-testid={`allowance-identities-${a.id}`} />
      )}
    </li>
  );
}

/** Who could reveal, use or manage the integration of the moved Secrets, by identity and access mode. */
export function AudienceTable({
  identities,
  className,
  "data-testid": testId,
}: {
  identities: NonNullable<ImportAllowance["audience"]["identities"]>;
  className?: string | undefined;
  "data-testid"?: string | undefined;
}) {
  return (
    <table className={cn("w-full text-xs", className)} data-testid={testId}>
      <thead>
        <tr className="text-left text-muted">
          <th className="py-1 font-medium">Who</th>
          <th className="py-1 font-medium">See</th>
          <th className="py-1 font-medium">Use</th>
          <th className="py-1 font-medium">Manage the integration</th>
        </tr>
      </thead>
      <tbody>
        {identities.map((i) => (
          <tr key={i.id} className="border-t border-bd">
            <td className="py-1 pr-2 text-fg">
              {i.name} {i.kind !== "human" && <Badge>{KIND_LABEL[i.kind] ?? i.kind}</Badge>}
            </td>
            <td className="py-1 pr-2">{accessWord(i.reveal as Access) ?? "no"}</td>
            <td className="py-1 pr-2">{accessWord(i.use as Access) ?? "no"}</td>
            <td className="py-1">{accessWord(i.sync as Access) ?? "no"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
