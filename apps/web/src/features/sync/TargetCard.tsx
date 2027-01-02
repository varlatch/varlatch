// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  CircleCheck,
  CircleDashed,
  CirclePause,
  FileText,
  KeyRound,
  MoreHorizontal,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import type { PlatformConnection, SyncTarget } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { formatDate, timeAgo, useNow } from "../../lib/time";
import { Button, Menu, Mono, Spinner, cn } from "../../components/ui";
import { PlatformLogo } from "../../components/brand-logos";
import { useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { useCapability } from "../projects/hooks";
import { credentialExpiry, expiryText } from "./credentialExpiry";
import { connectionLabel, platformMeta } from "./platform-meta";
import { COOLIFY_EXPOSURE_CAPABILITY } from "./exposure";
import { EditItemsDialog } from "./EditItemsDialog";
import { ExposureDialog } from "./ExposureDialog";
import { mappingSummary, noteText, noteWarns, targetDestination, targetOptions, targetStatus, type TargetStatus } from "./status";
import { useDismissSignal } from "../../lib/dismissSignal";

/** Square logo tile used on integration and connection cards. */
export function PlatformTile({ platform, size = "md", className }: { platform: string; size?: "sm" | "md" | "lg"; className?: string }) {
  const box = size === "lg" ? "size-12 rounded-xl" : size === "sm" ? "size-8 rounded-lg" : "size-10 rounded-lg";
  const icon = size === "lg" ? 24 : size === "sm" ? 16 : 20;
  return (
    <span className={cn("flex shrink-0 items-center justify-center border border-bd bg-inset text-fg", box, className)}>
      <PlatformLogo platform={platform} size={icon} />
    </span>
  );
}

const STATUS_ICON: Record<TargetStatus["tone"], React.ReactNode> = {
  ok: <CircleCheck size={16} className="text-allow" />,
  error: <AlertTriangle size={16} className="text-deny" />,
  warn: <AlertTriangle size={16} className="text-warn" />,
  muted: <CirclePause size={16} className="text-muted" />,
  live: <RefreshCw size={14} className="animate-spin text-accent [animation-duration:2.4s]" />,
};

const STATUS_TEXT: Record<TargetStatus["tone"], string> = {
  ok: "text-allow",
  error: "text-deny",
  warn: "text-warn",
  muted: "text-muted",
  live: "text-accent",
};

export function TargetStatusLine({ status, className }: { status: TargetStatus; className?: string }) {
  const now = useNow();
  const parts: string[] = [];
  if (status.tone === "ok" && status.at) parts.push(`pushed ${timeAgo(status.at, now)}`);
  if (status.tone === "muted" && status.at) parts.push(timeAgo(status.at, now));
  if (status.detail) parts.push(status.detail);
  if (status.tone === "live" && status.at) parts.push(`last push ${timeAgo(status.at, now)}`);
  return (
    <span className={cn("flex min-w-0 items-center gap-2 text-[13px]", className)} data-status={status.label}>
      {STATUS_ICON[status.tone]}
      <span className={cn("shrink-0 font-medium", STATUS_TEXT[status.tone])}>{status.label}</span>
      {parts.map((p) => (
        <React.Fragment key={p}>
          <span className="text-subtle">·</span>
          <span className="shrink-0 text-muted">{p}</span>
        </React.Fragment>
      ))}
      {status.error && (
        <>
          <span className="text-subtle">·</span>
          <span className="truncate text-muted" title={status.error}>
            {status.error}
          </span>
        </>
      )}
    </span>
  );
}

/**
 * One sync target: destination, connection, health with its fix, mapping
 * summary, and the actions (sync now, pause or resume, revoke, re-affirm).
 */
export function TargetCard({
  org,
  project,
  envName,
  target,
  connection,
  connectionsKnown = true,
  onChanged,
  compact = false,
  envLabel,
}: {
  org: string;
  project: string;
  envName: string;
  target: SyncTarget;
  connection: PlatformConnection | undefined;
  /** Whether the connections were checked: a connection missing from an unchecked list is not a revoked one. */
  connectionsKnown?: boolean | undefined;
  onChanged: () => void;
  compact?: boolean | undefined;
  /** Shown before the destination on the project overview. */
  envLabel?: React.ReactNode | undefined;
}) {
  const { api } = useSession();
  const confirm = useConfirm();
  const toast = useToast();
  // A server that can wait for a run in progress to stop sending (ADR-0050).
  const pauseWaits = useCapability("sync.pause-wait");
  const [open, setOpen] = useState(false);
  // A Coolify application's runtime-only and build-only names, where the
  // server takes them; not with buildTime, which sets every name's.
  const exposureSettable = useCapability(COOLIFY_EXPOSURE_CAPABILITY);
  const [editingExposure, setEditingExposure] = useState(false);
  const [editingItems, setEditingItems] = useState(false);
  const detail = useQuery({
    queryKey: ["sync-target", org, project, envName, target.id, target.version, target.lastAttemptAt],
    queryFn: () => api.getSyncTarget(org, project, envName, target.id),
    staleTime: 30_000,
  });
  const status = targetStatus(target);
  const now = useNow();
  // Warned here too: the integration stops when its connection's token expires.
  const expiry = credentialExpiry(connection?.credentialExpiresAt, now);
  const dest = targetDestination(target, connection);
  const mapping = mappingSummary(target);
  const options = targetOptions(target);
  const platform = connection ? platformMeta(connection.platform) : undefined;
  // An open revoke confirmation names the destination (a GitHub owner from
  // the connection): it closes when the connections stop being known, and
  // when the card goes (the integrations were refused).
  const revokeSignal = useDismissSignal([connectionsKnown]);
  const names = (detail.data?.names ?? []).filter((n) => n.state !== "tombstone" && !n.state.endsWith("delete"));
  const there = names.filter((n) => n.state === "written").length;
  const notes = target.lastNotes ?? [];

  const act = useMutation({
    mutationFn: async (action: "push" | "pause" | "resume" | "revoke" | "reaffirm") => {
      if (action === "push") return api.pushSyncTarget(org, project, envName, target.id);
      if (action === "pause") return api.pauseSyncTarget(org, project, envName, target.id, { wait: pauseWaits });
      if (action === "resume") return api.resumeSyncTarget(org, project, envName, target.id);
      if (action === "reaffirm") {
        // Re-affirming resubmits the mapping as someone allowed to reveal
        // secrets, which restores pushes of items that became secrets.
        if (target.mapping.kind !== "explicit") return;
        return api.updateSyncTarget(org, project, envName, target.id, {
          expectedVersion: target.version,
          mapping: {
            kind: "explicit",
            items: target.mapping.items.map((i) => ({ name: i.name, ...(i.rename ? { rename: i.rename } : {}) })),
          },
        });
      }
      return api.revokeSyncTarget(org, project, envName, target.id);
    },
    onSuccess: (result, action) => {
      onChanged();
      if (action === "pause" && pauseWaits) {
        const paused = result as SyncTarget | undefined;
        if (paused && paused.state !== "paused") {
          // Resumed (or stopped) by someone else while the pause waited.
          toast.info("No longer paused", { description: `${dest.primary}: the integration changed while the pause waited.` });
        } else if (paused?.drained === false) {
          toast.info("Pausing", { description: `A push to ${dest.primary} is still finishing; this card shows when it has stopped.` });
        } else {
          // Requests a run had already sent may still land on the platform.
          toast.success("Paused", { description: `Varlatch starts no more requests to ${dest.primary}.` });
        }
      }
      if (action === "push") toast.success("Sync scheduled", { description: `${dest.primary} will be updated in a moment.` });
      if (action === "revoke") toast.success("Stopped sending", { description: `What ${dest.primary} already has stays there.` });
      if (action === "reaffirm") toast.success("It is sent again");
    },
    onError: (err) => toast.error("That did not work", { description: err instanceof Error ? err.message : String(err) }),
  });

  const revoke = async () => {
    const ok = await confirm({
      signal: revokeSignal(),
      title: `Stop sending to ${dest.primary}?`,
      tone: "danger",
      confirmLabel: "Stop sending",
      description: (
        <>
          The integration of <span className="font-mono text-fg">{envName}</span> is removed. To start again, add it again.
        </>
      ),
      consequences: [
        { text: `Changes here no longer reach ${dest.primary}${target.destinationName ? ` (${dest.qualifier})` : ""}.` },
        { text: "What it already has stays there; remove it there if it must go." },
      ],
    });
    if (ok) act.mutate("revoke");
  };

  // A held value that Coolify can resolve itself: list the name in the
  // destination's options (ADR-0031 amendment 2026-10-22), keeping the rest.
  const resolve = useMutation({
    mutationFn: async (name: string) => {
      const listed = (target.destination.platformExpands ?? "").split(",").filter(Boolean);
      return api.updateSyncTarget(org, project, envName, target.id, {
        expectedVersion: target.version,
        destination: { ...target.destination, platformExpands: [...new Set([...listed, name])].join(",") },
      });
    },
    onSuccess: (_r, name) => {
      onChanged();
      toast.success("Coolify resolves it now", { description: `${name} is stored as a Coolify variable from the next repair on.` });
    },
    onError: (err) => toast.error("That did not work", { description: err instanceof Error ? err.message : String(err) }),
  });

  const busy = act.isPending || resolve.isPending;
  const fixButton =
    status.fix === "replace-credential" ? (
      <Link
        to={`/o/${org}/connections?replace=${encodeURIComponent(target.connectionId)}`}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-deny/50 px-3 text-sm font-medium text-deny hover:bg-deny/10"
        data-testid={`fix-credential-${target.id}`}
      >
        <KeyRound size={14} /> {connection?.credentialKind === "github-app" ? "Rotate the App's key" : "Replace credential"}
      </Link>
    ) : status.fix === "reaffirm" && target.mapping.kind === "explicit" ? (
      <Button variant="secondary" data-testid={`reaffirm-${target.id}`} disabled={busy} onClick={() => act.mutate("reaffirm")} icon={<ShieldCheck size={14} />}>
        Send it again
      </Button>
    ) : status.fix === "reconnect" ? (
      <Link
        to={`/o/${org}/connections`}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-bd bg-raised px-3 text-sm text-fg hover:bg-hover"
      >
        Choose a connection
      </Link>
    ) : null;

  return (
    <article
      data-sync-target={target.id}
      className={cn("overflow-hidden rounded-xl border bg-raised", status.tone === "error" ? "border-deny/30" : "border-bd")}
    >
      <div className={cn("flex flex-wrap items-center gap-x-4 gap-y-3", compact ? "px-4 py-3" : "px-5 py-4")}>
        <PlatformTile platform={connection?.platform ?? ""} size={compact ? "sm" : "md"} />
        <div className="min-w-0 flex-[1_1_14rem]">
          <p className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
            {envLabel}
            <Mono className={cn("truncate font-semibold text-fg", compact ? "text-[13px]" : "text-[15px]")} title={target.destination.applicationUuid ?? target.destination.serviceUuid}>
              {dest.primary}
            </Mono>
            {dest.qualifier && (
              <span className="text-[13px] text-muted">
                · {dest.qualifier.split(" ")[0]}{" "}
                <Mono className="text-fg">{dest.qualifier.split(" ").slice(1).join(" ")}</Mono>
              </span>
            )}
          </p>
          <p className="mt-0.5 truncate text-[13px] text-muted">
            via {connection ? connectionLabel(connection) : (platform?.shortLabel ?? (connectionsKnown ? "a revoked connection" : "a connection"))}
            {connection?.credentialKind === "github-app" && <span> · GitHub App</span>}
          </p>
          {expiry && expiry.state !== "later" && (
            <p
              className={cn("mt-0.5 flex items-center gap-1.5 text-[13px]", expiry.state === "expired" ? "text-deny" : "text-warn")}
              data-testid={`credential-expiry-${target.id}`}
            >
              <KeyRound size={12} aria-hidden="true" />
              {expiryText(expiry, formatDate(expiry.expiresAt))}
              {" · "}
              <Link className="underline underline-offset-2" to={`/o/${org}/connections?replace=${encodeURIComponent(target.connectionId)}`}>
                Replace it
              </Link>
            </p>
          )}
        </div>
        <TargetStatusLine status={status} className="min-w-0 flex-[1_1_16rem]" />
        <div className="ml-auto flex shrink-0 items-center gap-2">
          {fixButton}
          {target.state === "active" && !fixButton && (
            <Button
              size={compact ? "sm" : "md"}
              data-testid={`push-now-${target.id}`}
              disabled={busy}
              onClick={() => act.mutate("push")}
              icon={<RefreshCw size={13} />}
            >
              {status.fix === "retry" ? "Try again" : "Sync now"}
            </Button>
          )}
          <Button size={compact ? "sm" : "md"} data-testid={`edit-items-${target.id}`} disabled={busy} onClick={() => setEditingItems(true)}>
            Edit
          </Button>
          {target.state === "active" ? (
            <button
              type="button"
              aria-label="Pause"
              title="Pause: stop sending for now"
              data-testid={`pause-${target.id}`}
              disabled={busy}
              onClick={() => act.mutate("pause")}
              className={cn(
                "inline-flex shrink-0 cursor-pointer items-center justify-center rounded-md border border-bd bg-raised text-muted transition-colors hover:border-bd-strong hover:bg-hover hover:text-fg disabled:cursor-not-allowed disabled:opacity-45",
                compact ? "size-7" : "size-8",
              )}
            >
              <Pause size={14} />
            </button>
          ) : (
            target.disabledReason !== "connection-revoked" && (
              <Button size={compact ? "sm" : "md"} data-testid={`resume-${target.id}`} disabled={busy} onClick={() => act.mutate("resume")} icon={<Play size={13} />}>
                Resume
              </Button>
            )
          )}
          <Menu
            label={`More actions for ${dest.primary}`}
            data-testid={`target-menu-${target.id}`}
            buttonClassName={cn("justify-center border border-bd", compact ? "size-7" : "size-8")}
            items={[
              ...(target.state === "active" && fixButton
                ? [{ label: "Sync now", icon: <RefreshCw size={14} />, onSelect: () => act.mutate("push") }]
                : []),
              {
                label: open ? "Hide the names it has" : "Show the names it has",
                icon: <FileText size={14} />,
                onSelect: () => setOpen((v) => !v),
              },
              ...(exposureSettable && target.destination.applicationUuid && !target.destination.buildTime
                ? [
                    {
                      label: "Runtime-only and build-only names",
                      icon: <SlidersHorizontal size={14} />,
                      "data-testid": `edit-exposure-${target.id}`,
                      onSelect: () => setEditingExposure(true),
                    },
                  ]
                : []),
              {
                label: "Stop sending",
                danger: true,
                separatorBefore: true,
                icon: <Trash2 size={14} />,
                "data-testid": `revoke-target-${target.id}`,
                onSelect: () => void revoke(),
              },
            ]}
          >
            <MoreHorizontal size={16} />
          </Menu>
        </div>
      </div>
      {target.lastDrift && (
        <p data-testid={`target-drift-${target.id}`} className={cn("pb-3 text-xs text-muted", compact ? "px-4" : "px-5")}>
          <span className="font-medium text-warn">Someone changed this in {platform?.shortLabel ?? "the app"} ({formatDate(target.lastDrift.at)}).</span>{" "}
          Varlatch writes back:{" "}
          <span className="font-mono text-fg/90">{target.lastDrift.names.join(", ")}</span>
          {target.lastDrift.count > target.lastDrift.names.length ? ` and ${target.lastDrift.count - target.lastDrift.names.length} more` : ""}. To keep a change, make it here.
        </p>
      )}
      {notes.length > 0 && (
        <ul
          data-testid={`target-notes-${target.id}`}
          aria-label="Notes"
          className={cn("space-y-1 border-t border-bd text-[13px]", compact ? "px-4 py-2" : "px-5 py-2.5")}
        >
          {notes.map((note) => (
            <li key={`${note.code} ${note.name ?? ""}`} className={cn("flex items-start gap-2", noteWarns(note) ? "text-fg/90" : "text-muted")}>
              {noteWarns(note) ? (
                <AlertTriangle size={13} className="mt-0.5 shrink-0 text-warn" aria-hidden="true" />
              ) : (
                <CircleDashed size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
              )}
              <span className="min-w-0">
                {noteText(note)}
                {note.code === "held" && note.fix === "platform-expands" && note.name && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-1 align-baseline"
                    data-testid={`resolve-${target.id}-${note.name}`}
                    disabled={busy}
                    onClick={() => resolve.mutate(note.name!)}
                  >
                    Let Coolify resolve it
                  </Button>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className={cn(
          "flex w-full cursor-pointer flex-wrap items-center gap-x-2 gap-y-1 border-t border-bd text-left text-[13px] text-muted hover:bg-hover/50",
          compact ? "px-4 py-2" : "px-5 py-2.5",
        )}
      >
        <FileText size={14} className="shrink-0" />
        <span className="text-fg/90">{mapping.label}</span>
        {mapping.excluded?.map((e) => (
          <Mono key={e} className="font-semibold text-fg">
            {e}
          </Mono>
        ))}
        {mapping.renames > 0 && <span>· {mapping.renames} renamed</span>}
        {there > 0 && <span>· {there} there now</span>}
        {options.map((o) => (
          <span key={o} className="min-w-0 [overflow-wrap:anywhere]">· {o}</span>
        ))}
        <ChevronDown size={14} className={cn("ml-auto shrink-0 transition-transform", open && "rotate-180")} />
      </button>
      {open && (
        <div className={cn("border-t border-bd bg-inset/40", compact ? "px-4 py-3" : "px-5 py-3")}>
          {detail.isLoading ? (
            <Spinner />
          ) : (detail.data?.names ?? []).length === 0 ? (
            <p className="text-[13px] text-muted">Nothing sent yet.</p>
          ) : (
            <ul className="flex flex-wrap gap-1.5">
              {detail.data!.names.map((n) => (
                <li
                  key={n.name}
                  data-sync-name={n.name}
                  title={`${n.state}${n.error ? `: ${n.error}` : ""} · ${new Date(n.updatedAt).toLocaleString()}`}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-md border border-bd bg-raised px-1.5 py-0.5 font-mono text-[11.5px]",
                    n.state === "written" && "text-fg",
                    n.state.startsWith("failed") && "border-deny/40 text-deny",
                    (n.state === "tombstone" || n.state.startsWith("intent")) && "text-muted",
                    n.state === "tombstone" && "line-through",
                  )}
                >
                  {n.state.startsWith("failed") ? (
                    <AlertTriangle size={11} />
                  ) : n.state === "written" ? (
                    <Check size={11} className="text-allow" />
                  ) : (
                    <CircleDashed size={11} />
                  )}
                  {n.name}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {editingItems && (
        <EditItemsDialog
          org={org}
          project={project}
          envName={envName}
          target={target}
          label={dest.primary}
          onClose={() => setEditingItems(false)}
          onChanged={onChanged}
        />
      )}
      {editingExposure && (
        <ExposureDialog
          org={org}
          project={project}
          envName={envName}
          target={target}
          label={dest.primary}
          onClose={() => setEditingExposure(false)}
          onChanged={onChanged}
        />
      )}
    </article>
  );
}
