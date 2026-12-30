// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, ChevronDown, Lock, Plus, Snowflake, Upload } from "lucide-react";
import type { SyncPlatform, SyncTarget, Tier } from "@varlatch/protocol";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { Menu } from "../../components/Select";
import { Button, EmptyState, Mono, Skeleton, TierDot, cn } from "../../components/ui";
import { LoadFailed, isPermissionDeniedError, useDefinitiveAnswer, useKnownList } from "../access/shared";
import { AddIntegrationDialog } from "../sync/AddIntegrationDialog";
import { connectionsKey } from "../sync/keys";
import { TargetCard } from "../sync/TargetCard";
import { keys, useMeta, useProjectContext } from "./hooks";
import { refetchWhileRunning, targetStatus } from "../sync/status";
import { ProjectMoves } from "../moves/ProjectMoves";
import { moveKeys } from "../moves/model";
import { useFrozen } from "../security-controls/IncidentFreeze";

/**
 * Project Integrations: every sync target of the project. The ones that
 * need someone come first, whatever their environment; the rest follow by
 * environment. Adding one starts here too, by picking the environment whose
 * values it sends.
 */
export function ProjectIntegrations() {
  // Another project is another tab: a dialog open on the one left goes with it.
  return <Tab key={useProjectContext().project.id} />;
}

function Tab() {
  const { org, project, environments } = useProjectContext();
  const { api } = useSession();
  const qc = useQueryClient();
  // Access changes too: a grant, role or membership change can give or
  // take organization-wide config.sync.manage, which these lists answer.
  useOrgRealtime(org, ["sync", "grant", "role", "group", "team", "membership"], [
    keys.orgSyncTargets(org),
    connectionsKey(org),
    moveKeys.all(org),
  ]);
  const targets = useQuery({
    queryKey: keys.orgSyncTargets(org),
    queryFn: () => api.listOrgSyncTargets(org),
    retry: false,
    refetchInterval: (query) => refetchWhileRunning(query.state.data),
  });
  // Refused as the server last answered definitively: a refusal followed by
  // a failure of another kind still hides the cached integrations.
  const targetsAnswer = useDefinitiveAnswer(targets, keys.orgSyncTargets(org));
  const targetsDenied = isPermissionDeniedError(targets.error) || targetsAnswer === "denied";
  const connections = useQuery({
    queryKey: connectionsKey(org),
    queryFn: () => api.listPlatformConnections(org),
    enabled: !targetsDenied,
    retry: false,
  });
  // Organization-wide config.sync.manage, as the server last answered it
  // definitively: a refused refresh (of this list, or of the sync targets
  // that gate it) withdraws it although the earlier list stays cached, a
  // failure of another kind changes nothing, and only a new success after
  // a refusal gives it back.
  const connectionsAnswer = useDefinitiveAnswer(connections, connectionsKey(org));
  const orgSync = targetsAnswer !== "denied" && connectionsAnswer === "granted";
  const orgConnections = orgSync ? connections.data?.items : undefined;
  // Names from a known list only: a refused or unloaded list is not "revoked".
  const knownConnections = useKnownList(connections, connectionsKey(org));
  const byConnection = new Map(knownConnections.items.map((c) => [c.id, c]));
  const knownTargets = useKnownList(targets, keys.orgSyncTargets(org));
  const mine = knownTargets.items.filter((t) => t.projectId === project.id);
  const meta = useMeta();
  const adapters = (meta.data?.syncAdapters ?? []) as SyncPlatform[];
  const syncEnabled = (meta.data?.capabilities ?? []).includes("sync.targets");
  const [adding, setAdding] = useState<string | null>(null);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: keys.orgSyncTargets(org) });
    void qc.invalidateQueries({ queryKey: ["sync-targets", org, project.slug] });
  };
  const base = `/o/${org}/p/${project.slug}/e`;
  // Frozen for an incident: this tab stays for import allowances (listed
  // and revocable); the integrations' actions are refused, so they are
  // shown on Connections, which has a frozen view of its own.
  const frozen = useFrozen(org);
  // A dialog closed by a freeze or a refusal does not open again by itself.
  const closed = Boolean(frozen) || targetsDenied;
  useEffect(() => {
    if (closed) setAdding(null);
  }, [closed]);

  if (targets.isLoading) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-5 w-40" />
        <Skeleton className="h-20 w-full rounded-xl" />
        <Skeleton className="h-20 w-full rounded-xl" />
      </div>
    );
  }

  // Moving an app in: shown above the integrations once the server lists
  // the project's import allowances to the caller (a member holding "Move
  // apps in" sees it even without access to the integrations). Keyed by
  // project: another project's tab is the same route with another
  // :project, and starts afresh; an answer for the one left opens nothing.
  const moves = (
    <ProjectMoves
      key={project.id}
      org={org}
      project={project}
      environments={environments}
      connections={orgConnections}
      orgAccess={targetsAnswer === "denied" || connectionsAnswer === "denied" ? "denied" : connectionsAnswer}
      authorityKnown={targetsDenied || connections.isSuccess || connections.isError}
    />
  );

  if (frozen) {
    return (
      <div className="space-y-6">
        {moves}
        <div className="rounded-xl border border-bd bg-raised" data-testid="project-integrations-frozen">
          <EmptyState
            icon={<Snowflake size={20} />}
            title="Integrations wait while the organization is frozen"
            description={`They stop pushing until the freeze is lifted.${targetsDenied ? "" : " The Connections page lists them and lets you revoke them."}`}
            actions={
              targetsDenied ? undefined : (
                <Link
                  to={`/o/${org}/connections`}
                  className="inline-flex h-8 items-center gap-2 rounded-md border border-bd bg-raised px-3 text-sm text-fg hover:border-bd-strong hover:bg-hover"
                >
                  Open Connections <ArrowRight size={14} />
                </Link>
              )
            }
          />
        </div>
      </div>
    );
  }

  if (targetsDenied) {
    return (
      <div className="space-y-6">
        {moves}
        <div className="rounded-xl border border-bd bg-raised">
          <EmptyState
            data-testid="project-integrations-denied"
            icon={<Lock size={20} />}
            title="You do not have access to see integrations"
            description="Integrations need the config.sync.manage permission. Ask an admin of this organization if you need it."
          />
        </div>
      </div>
    );
  }

  if (!knownTargets.known) {
    return (
      <div className="space-y-6">
        {moves}
        <div className="rounded-xl border border-bd bg-raised">
          <LoadFailed what="Integrations" data-testid="project-integrations-failed" onRetry={() => void targets.refetch()} />
        </div>
      </div>
    );
  }

  const add = syncEnabled ? <AddTo environments={environments} onPick={setAdding} /> : undefined;
  // The environment may have been deleted meanwhile: its dialog goes too.
  const dialog = environments.some((e) => e.name === adding) && syncEnabled && (
    <AddIntegrationDialog
      open
      onClose={() => setAdding(null)}
      onCreated={() => {
        setAdding(null);
        refresh();
        void qc.invalidateQueries({ queryKey: connectionsKey(org) });
      }}
      org={org}
      project={project.slug}
      envName={adding!}
      adapters={adapters}
      connections={knownConnections.items}
      connectionsUnchecked={!knownConnections.known && (knownConnections.denied || connections.isError)}
    />
  );

  const troubled = mine.filter((t) => ["error", "warn"].includes(targetStatus(t).tone));
  const fine = mine.filter((t) => !troubled.includes(t));
  const card = (t: SyncTarget, envName: string, envLabel?: React.ReactNode) => (
    <TargetCard
      key={t.id}
      compact
      org={org}
      project={project.slug}
      envName={envName}
      envLabel={envLabel}
      target={t}
      connection={byConnection.get(t.connectionId)}
      connectionsKnown={knownConnections.known}
      onChanged={refresh}
    />
  );
  // One flat list, headings between the cards: a card that moves to or from
  // "Needs attention" stays the same card, with the dialog open on it.
  const rows: React.ReactNode[] = [];
  if (troubled.length > 0) {
    rows.push(
      <h2 key="attention" className="text-sm font-semibold text-fg" data-testid="integrations-attention">
        Needs attention
      </h2>,
      ...environments.flatMap((env) =>
        troubled.filter((t) => t.environmentId === env.id).map((t) => card(t, env.name, <Mono className="text-[13px] text-muted">{env.name} →</Mono>)),
      ),
    );
  }
  for (const env of environments) {
    const here = fine.filter((t) => t.environmentId === env.id);
    if (here.length === 0) continue;
    rows.push(
      <h2 key={env.id} className={cn("flex items-center gap-2.5", rows.length > 0 && "mt-4")}>
        <TierDot tier={env.tier as Tier} />
        <Link to={`${base}/${encodeURIComponent(env.name)}/integrations`} className="font-mono text-sm font-semibold text-fg hover:text-accent">
          {env.name}
        </Link>
        <span className="text-xs text-muted">
          {here.length} integration{here.length === 1 ? "" : "s"}
        </span>
      </h2>,
      ...here.map((t) => card(t, env.name)),
    );
  }

  // The dialog keeps its place whether or not there are integrations: one
  // that appears meanwhile does not start it over.
  return (
    <div className="space-y-7" data-testid="project-integrations">
      {mine.length === 0 ? (
        <div className="rounded-xl border border-dashed border-bd" data-testid="project-integrations-empty">
          <EmptyState
            icon={<Upload size={20} />}
            title="Nothing leaves this project"
            description="An integration keeps a copy of an environment's values up to date in GitHub Actions, Coolify or Convex."
            actions={add}
          />
        </div>
      ) : (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-3">
            <p className="min-w-[min(100%,16rem)] flex-1 text-sm text-muted">Varlatch keeps a copy of these values up to date in other places.</p>
            {add}
          </div>
          <div className="flex flex-col gap-2.5">{rows}</div>
        </div>
      )}
      {moves}
      {dialog}
    </div>
  );
}

/** Add integration, asking first which environment's values it sends (when there is a choice). */
function AddTo({ environments, onPick }: { environments: { id: string; name: string }[]; onPick: (envName: string) => void }) {
  const only = environments.length === 1 ? environments[0] : undefined;
  if (environments.length === 0) return null;
  if (only) {
    return (
      <Button variant="primary" data-testid="add-integration" icon={<Plus size={14} />} onClick={() => onPick(only.name)}>
        Add integration
      </Button>
    );
  }
  return (
    <Menu
      label="Add integration"
      data-testid="add-integration"
      header={<span className="text-xs text-muted">Send the values of</span>}
      buttonClassName="h-8 gap-2 bg-accent! px-3 text-sm font-semibold text-accent-fg! hover:bg-accent-strong!"
      items={environments.map((e) => ({ label: e.name, onSelect: () => onPick(e.name), "data-testid": `add-integration-${e.name}` }))}
    >
      <Plus size={14} /> Add integration <ChevronDown size={14} />
    </Menu>
  );
}
