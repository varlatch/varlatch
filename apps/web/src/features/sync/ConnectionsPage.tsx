// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Lock, MoreHorizontal, Plug, Plus, ShieldAlert, Trash2 } from "lucide-react";
import type { ImportAllowance, OutboundRefusalReason, PlatformConnection, SyncPlatform, SyncTarget, Tier } from "@varlatch/protocol";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { formatDate, formatDateTime, timeAgo, useNow } from "../../lib/time";
import { Button, Callout, Count, EmptyState, Field, Input, Menu, Mono, Skeleton, Status, TierDot, cn } from "../../components/ui";
import { PageHeader } from "../../components/PageHeader";
import { Dialog, useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { LoadFailed, isPermissionDeniedError, useDefinitiveAnswer, useKnownList, useOrganizationRoleState } from "../access/shared";
import { useDismissSignal } from "../../lib/dismissSignal";
import { keys, useMeta, useOrgName } from "../projects/hooks";
import { AccessCheckNotice } from "./AccessCheckNotice";
import { checkPasses } from "./accessCheck";
import { useBoundCheck } from "./useBoundCheck";
import { connectionsKey } from "./keys";
import { CredentialHint } from "./CredentialHint";
import { GitHubAppPanel } from "./GitHubApp";
import { credentialExpiry, expiryText, expiryTone } from "./credentialExpiry";
import { platformMeta } from "./platform-meta";
import { connectionHealth, refetchWhileRunning, targetDestination } from "./status";
import { PlatformTile } from "./TargetCard";
import { useOrgEnvironments, type EnvironmentRef } from "./useOrgEnvironments";
import { useFrozen } from "../security-controls/IncidentFreeze";
import { useRefusedDestinations } from "../security-controls/RefusedDestinationsCard";
import { refusedDestinationsKey } from "../security-controls/keys";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { ConnectionAllowancesDrawer, ConnectionAllowancesLine, useConnectionAllowances } from "../moves/ConnectionAllowances";
import { moveKeys } from "../moves/model";

/**
 * Platform connections: one credential per platform account or instance.
 * A connection discloses nothing by itself; the environments' integrations
 * that use it do. Replacing a credential re-authorizes every integration
 * that uses it at once, so the dependents are listed before it happens.
 */
export function ConnectionsPage() {
  const { org } = useParams() as { org: string };
  const { api } = useSession();
  const qc = useQueryClient();
  const orgName = useOrgName(org);
  // Access changes too: a lost organization-wide grant shows here at once.
  useOrgRealtime(org, ["sync", "grant", "role", "group", "team", "membership"], [
    connectionsKey(org),
    keys.orgSyncTargets(org),
    refusedDestinationsKey(org),
    moveKeys.all(org),
  ]);
  const meta = useMeta();
  const syncEnabled = (meta.data?.capabilities ?? []).includes("sync.targets");
  const adapters = (meta.data?.syncAdapters ?? []) as SyncPlatform[];
  const connections = useQuery({ queryKey: connectionsKey(org), queryFn: () => api.listPlatformConnections(org), retry: false });
  // Refused as the server last answered definitively: a refusal followed by
  // a failure of another kind still hides the cached list and its actions.
  const connectionsAnswer = useDefinitiveAnswer(connections, connectionsKey(org));
  const connectionsDenied = isPermissionDeniedError(connections.error) || connectionsAnswer === "denied";
  const targets = useQuery({
    queryKey: keys.orgSyncTargets(org),
    queryFn: () => api.listOrgSyncTargets(org),
    enabled: !connectionsDenied,
    retry: false,
    refetchInterval: (query) => refetchWhileRunning(query.state.data),
  });
  const envs = useOrgEnvironments(org);
  // Frozen for an incident (ADR-0055): the lists and revocation work; the
  // GitHub App, new connections and credential changes are refused, so they
  // are not offered.
  const frozen = useFrozen(org);
  // This installation's refusals as checked now (ADR-0057 Decision 8), for admins on a server that has them.
  const refused = useRefusedDestinations(org);
  const refusalOf = (id: string) =>
    refused.data?.items.find((d) => (d.kind === "coolify" || d.kind === "convex") && d.id === id)?.reason ?? null;
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: connectionsKey(org) });
    void qc.invalidateQueries({ queryKey: keys.orgSyncTargets(org) });
    void qc.invalidateQueries({ queryKey: ["sync-targets", org] });
    void qc.invalidateQueries({ queryKey: refusedDestinationsKey(org) });
  };

  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState<SyncPlatform | "pick" | null>(null);
  const [replacing, setReplacing] = useState<string | null>(null);
  const [rotatingApp, setRotatingApp] = useState(false);
  const [addingViaApp, setAddingViaApp] = useState(false);
  // A GitHub App Connection has no credential of its own: fixing one means rotating the App's key.
  const replaceOrRotate = (connection: PlatformConnection) =>
    connection.credentialKind === "github-app" ? setRotatingApp(true) : setReplacing(connection.id);
  // Integrations link here with ?replace=<connection> to fix a rejected credential.
  // Not while refused: the cached list is not shown then, so nothing in it opens.
  useEffect(() => {
    if (connectionsDenied) return;
    const id = params.get("replace");
    const connection = id ? connections.data?.items.find((c) => c.id === id) : undefined;
    if (connection) {
      replaceOrRotate(connection);
      params.delete("replace");
      setParams(params, { replace: true });
    }
  }, [params, setParams, connections.data, connectionsDenied]);

  // Known or not: a list refused, or failed with nothing loaded, is not "none"
  // (no count in the header, no "No connections yet").
  const knownConnections = useKnownList(connections, connectionsKey(org));
  const list = knownConnections.items;
  // Unknown (loading, refused, or failed with nothing loaded) is not "none":
  // the cards and confirmations say Varlatch could not check.
  const knownTargets = useKnownList(targets, keys.orgSyncTargets(org));
  const allTargets = knownTargets.items;
  const targetsKnown = knownTargets.known;
  const replacingConnection = list.find((c) => c.id === replacing);
  // Import allowances, per Coolify connection: listed while frozen too;
  // created by an Organization admin only, and not while frozen.
  const allowances = useConnectionAllowances(org, list, connections.isSuccess);
  const role = useOrganizationRoleState(org);
  const createBlocked = !syncEnabled || !adapters.includes("coolify") || frozen;
  // Creating one is refused with sync off, the Coolify adapter disabled or
  // while frozen; listing and revoking are not. Unknown (null) while the
  // role is asked again after a failed check.
  const canCreateAllowance = createBlocked ? false : role.settled ? role.role === "admin" : null;
  const [allowancesOf, setAllowancesOf] = useState<string | null>(null);
  // The drawer shows the Connections as the server last answered them
  // definitively: a refused refresh closes it although the list stays
  // cached, and it does not reopen when access comes back.
  useEffect(() => {
    if (connectionsAnswer !== "denied") return;
    setAllowancesOf(null);
    setReplacing(null);
    // A form open when access went away closes, and nothing reopens by itself.
    setCreating(null);
    setRotatingApp(false);
    setAddingViaApp(false);
    // Allowance lists read with that access name who could reach the
    // values: none of them stays cached to render again.
    void qc.resetQueries({ queryKey: moveKeys.all(org) });
  }, [connectionsAnswer, qc, org]);
  const allowancesConnection = connectionsAnswer === "granted" ? list.find((c) => c.id === allowancesOf) : undefined;
  const allowancesEntry = allowancesConnection ? allowances.get(allowancesConnection.id) : undefined;

  return (
    <>
      <PageHeader
        breadcrumbs={[{ label: orgName, to: `/o/${org}/projects` }, { label: "Connections" }]}
        title="Connections"
        badges={list.length > 0 ? <Count className="h-6 min-w-6 text-xs">{list.length}</Count> : undefined}
        subtitle="The accounts Varlatch may send values to. Their credentials are stored encrypted and never shown again."
        actions={
          syncEnabled && !frozen && !connectionsDenied && (
            <Button variant="primary" size="lg" data-testid="new-connection" icon={<Plus size={16} />} onClick={() => setCreating("pick")}>
              Add connection
            </Button>
          )
        }
      />

      {!syncEnabled && meta.data && !connectionsDenied && (
        <Callout tone="warn" className="mb-4" title="Outbound sync is off on this installation">
          Connections can be listed and revoked, but no integration pushes values until an operator enables sync.
        </Callout>
      )}

      {frozen && (
        <Callout tone="warn" className="mb-4" title="Frozen for an incident" data-testid="connections-frozen">
          You can review connections and revoke them. New connections, credential changes and the GitHub App wait until the freeze is lifted.
        </Callout>
      )}

      {syncEnabled && !frozen && !connectionsDenied && adapters.includes("github-actions") && (
        <GitHubAppPanel
          org={org}
          connections={list}
          connectionsKnown={knownConnections.known}
          targets={allTargets}
          targetsKnown={targetsKnown}
          envs={envs.byId}
          onChanged={refresh}
          rotating={rotatingApp}
          onRotate={() => setRotatingApp(true)}
          onRotateDone={() => setRotatingApp(false)}
          adding={addingViaApp}
          onAddingDone={() => setAddingViaApp(false)}
        />
      )}

      {connections.isLoading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-64 rounded-xl" />
          ))}
        </div>
      ) : connectionsDenied ? (
        <div className="rounded-xl border border-bd bg-raised">
          <EmptyState
            data-testid="connections-denied"
            icon={<Lock size={20} />}
            title="You do not have access to see connections"
            description="Connections need the config.sync.manage permission. Ask an admin of this organization if you need it."
          />
        </div>
      ) : !knownConnections.known ? (
        <div className="rounded-xl border border-bd bg-raised">
          <LoadFailed what="Connections" data-testid="connections-failed" onRetry={() => void connections.refetch()} />
        </div>
      ) : list.length === 0 ? (
        <div className="rounded-xl border border-dashed border-bd">
          <EmptyState
            icon={<Plug size={20} />}
            title={<span data-testid="connections-empty">No connections yet</span>}
            description={
              frozen
                ? "This organization has no connections."
                : syncEnabled
                  ? "Connect GitHub, Coolify or Convex so environments can push their values there."
                  : "Outbound sync is disabled on this installation."
            }
            actions={
              syncEnabled && !frozen ? (
                <div className="flex gap-2">
                  {adapters.map((a) => (
                    <button
                      key={a}
                      type="button"
                      onClick={() => setCreating(a)}
                      className="cursor-pointer rounded-lg transition-transform hover:scale-105"
                      aria-label={`Connect ${platformMeta(a).shortLabel}`}
                    >
                      <PlatformTile platform={a} size="lg" />
                    </button>
                  ))}
                </div>
              ) : undefined
            }
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {list.map((c) => (
            <ConnectionCard
              key={c.id}
              org={org}
              connection={c}
              targets={allTargets.filter((t) => t.connectionId === c.id)}
              targetsKnown={targetsKnown}
              connectionsKnown={knownConnections.known}
              refusal={refusalOf(c.id)}
              envs={envs.byId}
              onReplace={() => replaceOrRotate(c)}
              onChanged={refresh}
              frozen={frozen}
              allowances={allowances.get(c.id)?.items}
              onShowAllowances={() => setAllowancesOf(c.id)}
            />
          ))}
        </div>
      )}

      {creating && !frozen && !connectionsDenied && (
        <NewConnectionDialog
          org={org}
          adapters={adapters}
          initial={creating === "pick" ? null : creating}
          onClose={() => setCreating(null)}
          onGitHubApp={() => {
            setCreating(null);
            setAddingViaApp(true);
          }}
          onCreated={() => {
            setCreating(null);
            refresh();
          }}
        />
      )}
      {allowancesConnection && allowancesEntry && (
        <ConnectionAllowancesDrawer
          org={org}
          connection={allowancesConnection}
          items={allowancesEntry.items}
          environmentNamesOf={(slug) => [...envs.byId.values()].filter((r) => r.project.slug === slug).map((r) => r.environment.name)}
          // A list refresh that failed (not refused) holds an open form too.
          canCreate={allowancesEntry.current || canCreateAllowance === false ? canCreateAllowance : null}
          onClose={() => setAllowancesOf(null)}
        />
      )}
      {replacingConnection && !frozen && !connectionsDenied && (
        <ReplaceCredentialDialog
          org={org}
          connection={replacingConnection}
          targets={allTargets.filter((t) => t.connectionId === replacingConnection.id)}
          targetsKnown={targetsKnown}
          envs={envs.byId}
          onClose={() => setReplacing(null)}
          onReplaced={() => {
            setReplacing(null);
            refresh();
          }}
        />
      )}
    </>
  );
}

/**
 * A connection's health when its integrations could not be checked: only
 * this installation's refusal of its host, as checked now, is known.
 */
function unknownHealth(refusal: OutboundRefusalReason | null): ReturnType<typeof connectionHealth> {
  return { ...connectionHealth([], refusal), label: "Integrations not checked" };
}

/** Credential age in days: "today", "3d ago", "92d ago". */
function age(iso: string, now: number): string {
  const days = Math.floor((now - Date.parse(iso)) / 86_400_000);
  if (days < 1) return timeAgo(iso, now);
  return `${days}d ago`;
}

function targetEnv(t: SyncTarget, envs: Map<string, EnvironmentRef>) {
  return envs.get(t.environmentId);
}

/** "api / production" chip with the tier dot, linking to that environment's integrations. */
function EnvChip({ org, target, envs }: { org: string; target: SyncTarget; envs: Map<string, EnvironmentRef> }) {
  const ref = targetEnv(target, envs);
  const failing = target.state === "disabled" || target.failureCount > 0;
  const inner = (
    <>
      {ref ? <TierDot tier={ref.environment.tier as Tier} /> : <span className="size-2 rounded-full bg-subtle" />}
      <span className="truncate font-mono text-xs">
        {ref ? `${ref.project.slug} / ${ref.environment.name}` : "an environment"}
      </span>
      {failing && <span className="ml-auto shrink-0 text-[11px] text-deny">failing</span>}
      {target.state === "paused" && <span className="ml-auto shrink-0 text-[11px] text-muted">paused</span>}
    </>
  );
  const cls = "flex min-w-0 items-center gap-2 rounded-md border border-bd bg-inset px-2.5 py-1.5";
  return ref ? (
    <Link
      to={`/o/${org}/p/${ref.project.slug}/e/${encodeURIComponent(ref.environment.name)}/integrations`}
      className={cn(cls, "hover:border-bd-strong hover:bg-hover")}
      title={targetDestination(target).primary}
    >
      {inner}
    </Link>
  ) : (
    <span className={cls}>{inner}</span>
  );
}

export function ConnectionCard({
  org,
  connection,
  targets,
  targetsKnown = true,
  connectionsKnown = true,
  refusal = null,
  envs,
  onReplace,
  onChanged,
  frozen = false,
  allowances,
  onShowAllowances,
}: {
  org: string;
  connection: PlatformConnection;
  targets: SyncTarget[];
  /** Whether the integrations were checked; when not, `targets` is empty and means nothing. */
  targetsKnown?: boolean;
  /** Whether the Connections list it comes from is still known. */
  connectionsKnown?: boolean;
  /** This installation's refusal of the connection's host, as checked now; null when not refused or not known. */
  refusal?: OutboundRefusalReason | null;
  envs: Map<string, EnvironmentRef>;
  onReplace: () => void;
  onChanged: () => void;
  /** Frozen for an incident: only revocation is offered. */
  frozen?: boolean;
  /** A Coolify connection's import allowances, once listed. */
  allowances?: ImportAllowance[] | undefined;
  onShowAllowances?: (() => void) | undefined;
}) {
  const { api } = useSession();
  const confirm = useConfirm();
  // An open revoke confirmation closes when the integrations or the
  // connections become less known than when it opened (a refusal arrives),
  // or when the card goes: the name, count and destinations it shows no
  // longer hold.
  const revokeSignal = useDismissSignal([targetsKnown, connectionsKnown]);
  const toast = useToast();
  const now = useNow();
  const meta = platformMeta(connection.platform);
  const viaApp = connection.credentialKind === "github-app";
  const fixLabel = viaApp ? "Rotate the App's key" : "Replace credential";
  const health = targetsKnown ? connectionHealth(targets, refusal) : unknownHealth(refusal);
  const expiry = credentialExpiry(connection.credentialExpiresAt, now);
  // Where the first integration that fails says why.
  const failing = targets.find((t) => (t.state === "disabled" || t.failureCount > 0) && t.state !== "paused" && targetEnv(t, envs));
  const failingEnv = failing && targetEnv(failing, envs);
  const trouble = failingEnv && `/o/${org}/p/${failingEnv.project.slug}/e/${encodeURIComponent(failingEnv.environment.name)}/integrations`;
  const replaceSoon = health.credentialRejected || (expiry !== null && expiry.state !== "later");
  const revoke = useMutation({
    mutationFn: () => api.revokePlatformConnection(org, connection.id),
    onSuccess: () => {
      onChanged();
      toast.success("Connection revoked", {
        description: targetsKnown ? `${targets.length} integration${targets.length === 1 ? "" : "s"} stopped.` : "Integrations that used it stopped.",
      });
    },
    onError: (err) => toast.error("Could not revoke the connection", { description: approvalOutcomeMessage(err) ?? (err instanceof Error ? err.message : String(err)) }),
  });

  const askRevoke = async () => {
    const ok = await confirm({
      signal: revokeSignal(),
      title: `Revoke ${connection.name}?`,
      tone: "danger",
      confirmLabel: "Revoke connection",
      description: viaApp
        ? "Varlatch stops issuing tokens for this installation. The GitHub App and its other connections stay. Values already pushed stay on GitHub."
        : "Varlatch deletes the stored credential. Values already pushed stay on the platform.",
      consequences: !targetsKnown
        ? [{ text: "Varlatch could not check which integrations use this connection." }]
        : targets.length === 0
          ? [{ text: "No integration uses this connection." }]
          : [
              { text: `${targets.length} integration${targets.length === 1 ? " stops" : "s stop"} pushing until pointed at another connection:` },
              ...targets.map((t) => {
                const ref = targetEnv(t, envs);
                return {
                  icon: ref ? <TierDot tier={ref.environment.tier as Tier} className="mt-1" /> : undefined,
                  text: (
                    <span className="font-mono text-xs">
                      {ref ? `${ref.project.slug} / ${ref.environment.name}` : "an environment"} → {targetDestination(t, connection).primary}
                    </span>
                  ),
                };
              }),
            ],
    });
    if (ok) revoke.mutate();
  };

  return (
    <article data-connection={connection.id} className="flex flex-col rounded-xl border border-bd bg-raised">
      <div className="flex items-start gap-3.5 px-5 pt-5">
        <span title={meta.label}>
          <PlatformTile platform={connection.platform} size="lg" />
        </span>
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-[17px] font-semibold text-fg">{connection.name}</h2>
          <p className="mt-0.5 truncate font-mono text-[13px] text-muted" title={connection.baseIdentity}>
            {connection.platform === "coolify" || connection.platform === "convex" ? connection.baseIdentity.replace(/^https?:\/\//, "") : connection.baseIdentity}
          </p>
          {viaApp && (
            <p className="mt-0.5 text-xs text-muted" data-testid={`connection-via-app-${connection.id}`}>
              Through the GitHub App
            </p>
          )}
        </div>
        <Menu
          data-testid={`connection-menu-${connection.id}`}
          label={`Actions for ${connection.name}`}
          buttonClassName="size-8 justify-center border border-bd"
          items={[
            ...(frozen
              ? []
              : [
                  {
                    label: fixLabel,
                    icon: <KeyRound size={14} />,
                    "data-testid": `replace-credential-${connection.id}`,
                    onSelect: onReplace,
                  },
                ]),
            {
              label: "Revoke connection",
              danger: true,
              separatorBefore: !frozen,
              icon: <Trash2 size={14} />,
              "data-testid": `revoke-connection-${connection.id}`,
              onSelect: () => void askRevoke(),
            },
          ]}
        >
          <MoreHorizontal size={16} />
        </Menu>
      </div>
      <div className="space-y-2.5 px-5 pb-4 pt-3.5">
        <Status tone={health.tone} className="text-sm">
          {health.label}
          {health.at && health.tone === "error" && <span className="text-deny/80">· {timeAgo(health.at, now)}</span>}
        </Status>
        {health.refusal && (
          <div className="space-y-1" data-testid={`connection-refused-${connection.id}`}>
            {!health.refusalInLabel && (
              <Status tone="warn" className="text-sm">
                Blocked by this server
              </Status>
            )}
            <p className="text-xs text-muted">{health.refusal}</p>
          </div>
        )}
        {expiry && (
          <span
            className="block"
            data-testid={`credential-expiry-${connection.id}`}
            title={`${formatDateTime(expiry.expiresAt)}, as ${meta.shortLabel} said ${timeAgo(connection.credentialExpirySeenAt, now)}`}
          >
            <Status tone={expiryTone(expiry)} className="text-sm">
              {expiryText(expiry, formatDate(expiry.expiresAt))}
            </Status>
          </span>
        )}
        {health.tone === "error" && !health.credentialRejected && trouble && (
          <Link
            to={trouble}
            className="inline-flex h-7 items-center rounded-md border border-deny/40 px-2.5 text-xs text-deny hover:bg-deny/10"
            data-testid={`connection-trouble-${connection.id}`}
          >
            See what's wrong
          </Link>
        )}
        {replaceSoon && !frozen && (
          <div>
            <Button variant="danger" size="sm" onClick={onReplace} data-testid={`fix-connection-${connection.id}`}>
              {fixLabel}
            </Button>
          </div>
        )}
      </div>
      <div className="flex-1 border-t border-bd px-5 py-4">
        <p className="mb-2 text-[13px] text-muted">
          {!targetsKnown
            ? "Varlatch could not check which integrations use this connection."
            : targets.length === 0
              ? "Not used by any integration"
              : `Used by ${targets.length} integration${targets.length === 1 ? "" : "s"}`}
        </p>
        <div className="space-y-1.5" data-testid={`connection-targets-${connection.id}`}>
          {targets.map((t) => (
            <EnvChip key={t.id} org={org} target={t} envs={envs} />
          ))}
        </div>
      </div>
      {allowances && onShowAllowances && <ConnectionAllowancesLine items={allowances} onOpen={onShowAllowances} connectionId={connection.id} />}
      <p className="border-t border-bd px-5 py-3 text-xs text-muted" title={new Date(connection.updatedAt ?? connection.createdAt).toLocaleString()}>
        {viaApp
          ? `Tokens issued for each push · connected ${age(connection.createdAt, now)}`
          : `${connection.updatedAt ? "Credential replaced" : "Credential set"} ${age(connection.updatedAt ?? connection.createdAt, now)}`}
      </p>
    </article>
  );
}

export function NewConnectionDialog({
  org,
  adapters,
  initial,
  onClose,
  onCreated,
  onGitHubApp,
}: {
  org: string;
  adapters: SyncPlatform[];
  initial: SyncPlatform | null;
  onClose: () => void;
  /** Goes on with the organization's GitHub App instead of a token. */
  onGitHubApp: () => void;
  onCreated: () => void;
}) {
  const { api } = useSession();
  const toast = useToast();
  const [platform, setPlatform] = useState<SyncPlatform | null>(initial);
  const [baseIdentity, setBaseIdentity] = useState("");
  const [name, setName] = useState("");
  const [credential, setCredential] = useState("");
  const meta = platform ? platformMeta(platform) : null;
  const [withToken, setWithToken] = useState(false);
  const viaApp = platform === "github-actions" && !withToken;
  type Checked = { platform: SyncPlatform; baseIdentity: string; credential: string };
  const create = useMutation({
    mutationFn: (checked: Checked) => api.createPlatformConnection(org, { ...checked, name: name.trim() }),
    onSuccess: (c) => {
      toast.success("Connection created", { description: `${c.name} is ready for integrations.` });
      onCreated();
    },
    onError: (err) => toast.error("Could not create the connection", { description: approvalOutcomeMessage(err) ?? (err instanceof Error ? err.message : String(err)) }),
  });
  // Checked, read-only, before saving, and saved as checked. A failed check
  // (or one that could not run) shows until an input changes; meanwhile the
  // button saves anyway.
  const inputs: Checked = { platform: platform as SyncPlatform, baseIdentity: baseIdentity.trim(), credential };
  const access = useBoundCheck(inputs, (checked) => api.checkPlatformAccess(org, checked));
  const failed = access.result && !checkPasses(access.result) ? access.result : undefined;
  const skipCheck = Boolean(failed || access.error);
  const ready = Boolean(platform && baseIdentity.trim() && name.trim() && credential);

  return (
    <Dialog
      open
      onClose={onClose}
      title="Add connection"
      description="Where should Varlatch be able to send values?"
      size="md"
      data-testid="create-connection-form"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          {viaApp ? (
            <Button variant="primary" data-testid="connection-continue-app" onClick={onGitHubApp}>
              Continue
            </Button>
          ) : (
            <Button
              variant="primary"
              data-testid="save-connection"
              disabled={!ready}
              loading={access.pending || create.isPending}
              onClick={() =>
                skipCheck ? create.mutate(inputs) : access.run((result, checked) => checkPasses(result) && create.mutate(checked))
              }
            >
              {skipCheck ? "Save anyway" : "Add connection"}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-5">
        <div className="grid grid-cols-3 gap-2" role="radiogroup" aria-label="Platform" data-testid="connection-platform">
          {adapters.map((a) => {
            const m = platformMeta(a);
            return (
              <button
                key={a}
                type="button"
                role="radio"
                aria-checked={platform === a}
                data-testid={`platform-card-${a}`}
                onClick={() => setPlatform(a)}
                className={cn(
                  "flex cursor-pointer flex-col items-center gap-2 rounded-xl border bg-inset/40 px-3 py-4 text-center transition-colors",
                  platform === a ? "border-accent bg-accent/[0.06] ring-2 ring-accent/20" : "border-bd hover:border-bd-strong",
                )}
              >
                <PlatformTile platform={a} />
                <span className="text-sm font-medium text-fg">{m.shortLabel}</span>
              </button>
            );
          })}
        </div>
        {platform === "github-actions" && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="How Varlatch signs in to GitHub">
            {[
              { token: false, id: "connection-via-app", title: "With a GitHub App", hint: "Nothing to renew, and it is not tied to one person. An owner of the GitHub account sets it up once." },
              { token: true, id: "connection-via-token", title: "With an access token", hint: "Quick to try. It stops when the token expires." },
            ].map((o) => (
              <button
                key={o.id}
                type="button"
                role="radio"
                aria-checked={withToken === o.token}
                data-testid={o.id}
                onClick={() => setWithToken(o.token)}
                className={cn(
                  "cursor-pointer rounded-lg border bg-raised px-3.5 py-2.5 text-left transition-colors",
                  withToken === o.token ? "border-accent ring-2 ring-accent/20" : "border-bd hover:border-bd-strong",
                )}
              >
                <span className="block text-sm font-medium text-fg">{o.title}</span>
                <span className="mt-0.5 block text-xs text-muted">{o.hint}</span>
              </button>
            ))}
          </div>
        )}
        {meta && !viaApp && <p className="-mt-2 text-[13px] text-muted">{meta.description}</p>}
        {meta && !viaApp && (
          <div className="space-y-4">
            <Field label={meta.identityLabel} hint={`Fixed once created: another ${meta.identityNoun} is another connection.`}>
              <Input
                data-testid="connection-base-identity"
                mono
                className="w-full"
                placeholder={meta.identityPlaceholder}
                value={baseIdentity}
                onChange={(e) => setBaseIdentity(e.target.value)}
              />
            </Field>
            <Field label="Name">
              <Input
                data-testid="connection-display-name"
                className="w-full"
                placeholder={`${meta.shortLabel} production`}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <Field label={meta.credentialLabel} hint={<CredentialHint platform={platform as SyncPlatform} />}>
              <Input
                data-testid="connection-new-credential"
                mono
                type="password"
                autoComplete="off"
                className="w-full"
                placeholder={meta.credentialPlaceholder}
                value={credential}
                onChange={(e) => setCredential(e.target.value)}
              />
            </Field>
            <AccessCheckNotice pending={access.pending} check={failed} error={access.error} />
          </div>
        )}
      </div>
    </Dialog>
  );
}

export function ReplaceCredentialDialog({
  org,
  connection,
  targets,
  targetsKnown = true,
  envs,
  onClose,
  onReplaced,
}: {
  org: string;
  connection: PlatformConnection;
  targets: SyncTarget[];
  /** Whether the integrations were checked; when not, `targets` is empty and means nothing. */
  targetsKnown?: boolean;
  envs: Map<string, EnvironmentRef>;
  onClose: () => void;
  onReplaced: () => void;
}) {
  const { api } = useSession();
  const toast = useToast();
  const [credential, setCredential] = useState("");
  const meta = platformMeta(connection.platform);
  const replace = useMutation({
    mutationFn: (checked: string) =>
      api.replacePlatformCredential(org, connection.id, { credential: checked, expectedVersion: connection.version }),
    onSuccess: () => {
      toast.success("Credential replaced", { description: "Failing integrations retry with it now." });
      onReplaced();
    },
    onError: (err) => toast.error("The credential was not replaced", { description: approvalOutcomeMessage(err) ?? (err instanceof Error ? err.message : String(err)) }),
  });
  // The new credential is checked, read-only, against every destination
  // that will use it (or the account or instance when none does yet), and
  // replaced as checked. Any failure, or a check that could not run, shows
  // until the credential or the integrations change; the button then
  // replaces anyway.
  const inputs = { credential, destinations: targets.map((t) => ({ id: t.id, destination: t.destination })) };
  const access = useBoundCheck(inputs, (checked) =>
    Promise.all(
      (checked.destinations.length > 0 ? checked.destinations : [null]).map(async (target) => ({
        targetId: target?.id ?? null,
        check: await api.checkPlatformAccess(org, {
          connectionId: connection.id,
          credential: checked.credential,
          ...(target ? { destination: target.destination } : {}),
        }),
      })),
    ),
  );
  const failures = access.result?.filter((r) => !checkPasses(r.check)) ?? [];
  const skipCheck = failures.length > 0 || Boolean(access.error);
  return (
    <Dialog
      open
      onClose={onClose}
      title={`Replace the credential of ${connection.name}`}
      description={
        <>
          {meta.label} · <Mono>{connection.baseIdentity}</Mono>
        </>
      }
      size="md"
      data-testid={`replace-credential-dialog-${connection.id}`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            data-testid={`confirm-credential-${connection.id}`}
            disabled={!credential}
            loading={access.pending || replace.isPending}
            onClick={() =>
              skipCheck
                ? replace.mutate(credential)
                : access.run((results, checked) => results.every((r) => checkPasses(r.check)) && replace.mutate(checked.credential))
            }
          >
            {skipCheck ? "Replace anyway" : "Replace credential"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {!targetsKnown && (
          <Callout tone="warn" icon={<ShieldAlert size={16} />} title="This re-authorizes every integration that uses it" data-testid="replace-credential-targets-unknown">
            Varlatch could not check which integrations use this connection. You need integration authority over each of them,
            otherwise nothing changes.
          </Callout>
        )}
        {targets.length > 0 && (
          <Callout
            tone="warn"
            icon={<ShieldAlert size={16} />}
            title={targets.length === 1 ? "This re-authorizes the integration that uses it" : `This re-authorizes all ${targets.length} integrations at once`}
          >
            {targets.length === 1
              ? "You need integration authority over it, otherwise nothing changes."
              : "You need integration authority over every one of them, otherwise nothing changes."}
            <span className="mt-2 grid gap-1.5">
              {targets.map((t) => (
                <EnvChip key={t.id} org={org} target={t} envs={envs} />
              ))}
            </span>
          </Callout>
        )}
        <Field label={meta.credentialLabel} hint={<CredentialHint platform={connection.platform} />}>
          <Input
            data-testid={`new-credential-${connection.id}`}
            mono
            type="password"
            autoComplete="off"
            className="w-full"
            placeholder={meta.credentialPlaceholder}
            value={credential}
            onChange={(e) => setCredential(e.target.value)}
          />
        </Field>
        {access.pending || access.error ? (
          <AccessCheckNotice pending={access.pending} check={undefined} error={access.error} />
        ) : (
          failures.map(({ targetId, check }) => {
            const target = targets.find((t) => t.id === targetId);
            return (
              <div key={targetId ?? "connection"} className="space-y-1.5">
                {target && <EnvChip org={org} target={target} envs={envs} />}
                <AccessCheckNotice pending={false} check={check} error={null} />
              </div>
            );
          })
        )}
      </div>
    </Dialog>
  );
}

