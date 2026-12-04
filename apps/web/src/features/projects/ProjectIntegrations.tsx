// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Lock, Snowflake, Upload } from "lucide-react";
import type { Tier } from "@varlatch/protocol";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { EmptyState, Skeleton, TierDot } from "../../components/ui";
import { LoadFailed, isPermissionDeniedError, useDefinitiveAnswer, useKnownList } from "../access/shared";
import { connectionsKey } from "../sync/keys";
import { TargetCard } from "../sync/TargetCard";
import { keys, useProjectContext } from "./hooks";
import { refetchWhileRunning } from "../sync/status";
import { ProjectMoves } from "../moves/ProjectMoves";
import { moveKeys } from "../moves/model";
import { useFrozen } from "../security-controls/IncidentFreeze";

/**
 * Project Integrations: every sync target of the project, grouped by
 * environment. Adding one happens on an environment's Integrations tab,
 * where the review names that environment's values.
 */
export function ProjectIntegrations() {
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
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: keys.orgSyncTargets(org) });
    void qc.invalidateQueries({ queryKey: ["sync-targets", org, project.slug] });
  };
  const base = `/o/${org}/p/${project.slug}/e`;
  // Frozen for an incident: this tab stays for import allowances (listed
  // and revocable); the integrations' actions are refused, so they are
  // shown on Connections, which has a frozen view of its own.
  const frozen = useFrozen(org);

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

  if (mine.length === 0) {
    const first = environments.find((e) => e.tier === "production") ?? environments[0];
    return (
      <div className="space-y-6">
        {moves}
        <div className="rounded-xl border border-dashed border-bd" data-testid="project-integrations-empty">
          <EmptyState
            icon={<Upload size={20} />}
            title="No integrations in this project"
            description="Integrations push one environment's values to GitHub Actions, Coolify or Convex. Add one from that environment's Integrations tab."
            actions={
              first ? (
                <Link
                  to={`${base}/${encodeURIComponent(first.name)}/integrations`}
                  className="inline-flex h-8 items-center gap-2 rounded-md border border-bd bg-raised px-3 text-sm text-fg hover:border-bd-strong hover:bg-hover"
                >
                  Open <span className="font-mono">{first.name}</span> integrations <ArrowRight size={14} />
                </Link>
              ) : undefined
            }
          />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-7" data-testid="project-integrations">
      {moves}
      {environments
        .filter((env) => mine.some((t) => t.environmentId === env.id))
        .map((env) => (
          <section key={env.id} aria-label={env.name}>
            <header className="mb-2.5 flex items-center gap-2.5">
              <TierDot tier={env.tier as Tier} />
              <Link
                to={`${base}/${encodeURIComponent(env.name)}/integrations`}
                className="font-mono text-sm font-semibold text-fg hover:text-accent"
              >
                {env.name}
              </Link>
              <span className="text-xs text-muted">
                {mine.filter((t) => t.environmentId === env.id).length} integration
                {mine.filter((t) => t.environmentId === env.id).length === 1 ? "" : "s"}
              </span>
            </header>
            <div className="space-y-2.5">
              {mine
                .filter((t) => t.environmentId === env.id)
                .map((t) => (
                  <TargetCard
                    key={t.id}
                    compact
                    org={org}
                    project={project.slug}
                    envName={env.name}
                    target={t}
                    connection={byConnection.get(t.connectionId)}
                    connectionsKnown={knownConnections.known}
                    onChanged={refresh}
                  />
                ))}
            </div>
          </section>
        ))}
    </div>
  );
}
