// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Filter, Lock, Monitor, MoreHorizontal, Plus, Sparkles, Tag, User, Wifi } from "lucide-react";
import type { Requirement, Tier } from "@varlatch/protocol";
import { Destinations } from "./Destinations";
import { useSession } from "../../lib/session";
import { countdown, timeAgo, useNow } from "../../lib/time";
import {
  Badge,
  Button,
  Callout,
  EmptyState,
  Menu,
  SectionCard,
  Select,
  StatusDot,
  TierDot,
  cn,
} from "../../components/ui";
import { useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { LoadFailed, isPermissionDeniedError, useIdentities, useOrganizationPermission } from "./shared";
import { useAccessNames } from "./useAccessNames";
import { matchParts, requirementSentence, targetParts, type MatchPart, type TargetPart } from "./requirements";
import { RequirementEditor } from "./RequirementEditor";
import { approvalOutcomeMessage } from "../security-controls/approval";

/**
 * Advanced: mechanisms that never grant. Network requirements narrow where
 * secrets may be read from; agent capabilities are short-lived receipts a
 * broker issues for one run, shown here for oversight and revocation.
 */
export function AdvancedTab({ org }: { org: string }) {
  return (
    <div className="space-y-6">
      <Callout tone="info" icon={<Filter size={17} />}>
        Nothing here grants access. These rules only narrow or observe it: grants stay the single source of
        permission.
      </Callout>
      <RequirementsSection org={org} />
      <CapabilitiesSection org={org} />
    </div>
  );
}

function RequirementsSection({ org }: { org: string }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const policyRead = useOrganizationPermission(org, "policy.read");
  const mayManagePolicy = useOrganizationPermission(org, "policy.manage") !== "denied";
  const { names, environments } = useAccessNames(org);
  const reqs = useQuery({
    queryKey: ["requirements", org],
    queryFn: () => api.listRequirements(org),
    enabled: policyRead !== "denied",
    retry: false,
  });
  const reqsDenied = policyRead === "denied" || isPermissionDeniedError(reqs.error);
  const [adding, setAdding] = useState(false);
  // The requirement as it was when editing started: the editor checks the live one against its version.
  const [editing, setEditing] = useState<Requirement | null>(null);
  const invalidate = () => void qc.invalidateQueries({ queryKey: ["requirements", org] });
  const remove = useMutation({
    mutationFn: (id: string) => api.deleteRequirement(org, id),
    onSuccess: invalidate,
    // With requirement-protection enforced, removing one needs an approval (ADR-0054).
    onError: (err) => toast.error("Could not remove the requirement", { description: approvalOutcomeMessage(err) ?? errorMessage(err) }),
  });
  const items = reqs.data?.items ?? [];
  const editingGone = editing !== null && reqs.data !== undefined && !items.some((r) => r.id === editing.id);
  const editor = (req: Requirement | undefined) =>
    editing && (
      <RequirementEditor
        key={editing.id}
        org={org}
        base={editing}
        current={req}
        environments={environments}
        names={names}
        onDone={() => {
          setEditing(null);
          invalidate();
        }}
        onCancel={() => setEditing(null)}
      />
    );
  return (
    <SectionCard
      title="Network requirements"
      description="Values a requirement covers, secrets and non-secret config alike, can only be read from verified devices on your tailnet. A device passes a requirement by matching any one of its devices, tags or users. When several requirements cover the same value, every one must pass. Restrictive only: a requirement can take access away, never add it."
      data-testid="requirements-section"
      actions={
        !adding && mayManagePolicy && (
          <Button size="sm" variant="secondary" icon={<Plus size={13} />} data-testid="add-requirement" onClick={() => setAdding(true)}>
            Add requirement
          </Button>
        )
      }
    >
      {reqsDenied ? (
        <EmptyState
          data-testid="requirements-denied"
          icon={<Lock size={20} />}
          title="You do not have access to see network requirements"
          description="Ask an admin of this organization if you need it."
          className="py-8"
        />
      ) : reqs.isError ? (
        <LoadFailed data-testid="requirements-load-failed" what="Network requirements" compact onRetry={() => void reqs.refetch()} />
      ) : items.length === 0 && !adding && reqs.isSuccess ? (
        <EmptyState
          icon={<Wifi size={20} />}
          title="No network requirements"
          description="Reading values is governed by grants alone. Add one to require, for example, that production values are only read from devices tagged tag:prod."
          className="py-8"
        />
      ) : null}
      <ul>
        {items.map((req) => {
          return editing?.id === req.id ? (
            <li key={req.id} data-requirement={req.id} className="border-b border-bd px-5 py-4 last:border-b-0">
              {editor(req)}
            </li>
          ) : (
            <li
              key={req.id}
              data-requirement={req.id}
              title={requirementSentence(req, names)}
              className="group border-b border-bd px-5 py-3.5 text-[14px] last:border-b-0"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-muted">Values in</span>
                {targetParts(req.target, names).map((part) => (
                  <TargetChip key={part.kind === "tier" ? part.tier : part.id} part={part} />
                ))}
                <span className="text-muted">can only be read on</span>
                <Chip mono>{req.selector.tailnet}</Chip>
                <span className="flex-1" />
                {mayManagePolicy && (
                  <>
                    <Button size="sm" variant="ghost" data-testid={`edit-requirement-${req.id}`} onClick={() => setEditing(req)}>
                      Edit
                    </Button>
                    <Menu
                      label="Requirement actions"
                      items={[
                        {
                          label: "Remove…",
                          danger: true,
                          "data-testid": `delete-requirement-${req.id}`,
                          onSelect: async () => {
                            const ok = await confirm({
                              title: "Remove this requirement?",
                              description:
                                "This loosens access: the values it covers can then be read from anywhere a grant allows, unless another requirement still covers them. The change is audited.",
                              confirmLabel: "Remove requirement",
                              tone: "danger",
                            });
                            if (ok) remove.mutate(req.id);
                          },
                        },
                      ]}
                    >
                      <MoreHorizontal size={16} />
                    </Menu>
                  </>
                )}
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2" data-testid={`requirement-matches-${req.id}`}>
                <span className="text-muted">by a device that matches any of</span>
                {matchParts(req.selector).map((m) => (
                  <Chip key={`${m.kind}:${m.value}`} mono data-match={m.kind}>
                    <MatchIcon kind={m.kind} />
                    {m.value}
                  </Chip>
                ))}
              </div>
            </li>
          );
        })}
      </ul>
      {editingGone && <div className="border-t border-bd px-5 py-4">{editor(undefined)}</div>}
      {adding && (
        <div className="border-t border-bd px-5 py-4">
          <RequirementEditor
            org={org}
            environments={environments}
            names={names}
            onDone={() => {
              setAdding(false);
              invalidate();
            }}
            onCancel={() => setAdding(false)}
          />
        </div>
      )}
    </SectionCard>
  );
}

function Chip({ children, mono, ...props }: React.ComponentProps<"span"> & { mono?: boolean }) {
  return (
    <span
      className={cn("inline-flex items-center gap-1.5 rounded-md border border-bd bg-inset px-2 py-0.5 text-[13px]", mono && "font-mono text-[12.5px]")}
      {...props}
    >
      {children}
    </span>
  );
}

function TargetChip({ part }: { part: TargetPart }) {
  if (part.kind === "tier") {
    return (
      <Chip>
        <TierDot tier={part.tier} />
        {part.tier}
      </Chip>
    );
  }
  if (!part.name) {
    // Not visible to this viewer or deleted: the ID is all there is.
    return (
      <Chip mono data-target-environment={part.id}>
        {part.id}
      </Chip>
    );
  }
  return (
    <>
      <Chip mono data-target-environment={part.id}>
        {part.tier && <TierDot tier={part.tier} />}
        {part.project ? `${part.project} / ${part.name}` : part.name}
      </Chip>
      {part.includesDerived && <span className="text-[13px] text-muted">and environments derived from it</span>}
    </>
  );
}

function MatchIcon({ kind }: { kind: MatchPart["kind"] }) {
  const Icon = kind === "device" ? Monitor : kind === "tag" ? Tag : User;
  return <Icon size={12} aria-label={kind} className="text-muted" />;
}

function CapabilitiesSection({ org }: { org: string }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const policyRead = useOrganizationPermission(org, "policy.read");
  const mayManagePolicy = useOrganizationPermission(org, "policy.manage") !== "denied";
  const identityRead = useOrganizationPermission(org, "identity.read");
  const identities = useIdentities(identityRead === "denied" ? undefined : org);
  const now = useNow(1000);
  const projects = useQuery({ queryKey: ["projects", org], queryFn: () => api.listProjects(org), enabled: policyRead !== "denied" });
  const [projectSlug, setProjectSlug] = useState("");
  const envs = useQuery({
    queryKey: ["environments", org, projectSlug],
    queryFn: () => api.listEnvironments(org, projectSlug),
    enabled: policyRead !== "denied" && projectSlug !== "",
  });
  const [envName, setEnvName] = useState("");
  const key = ["capabilities", org, projectSlug, envName];
  const capabilities = useQuery({
    queryKey: key,
    queryFn: () => api.listCapabilities(org, projectSlug, envName),
    enabled: policyRead !== "denied" && projectSlug !== "" && envName !== "",
    retry: false,
    refetchInterval: 15_000,
  });
  const capabilitiesDenied = policyRead === "denied" || isPermissionDeniedError(capabilities.error);
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeCapability(org, projectSlug, envName, id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }),
    // The capability stays live when this is refused: say so.
    onError: (err) => toast.error("Could not revoke the capability", { description: approvalOutcomeMessage(err) ?? errorMessage(err) }),
  });
  const nameOf = (id: string) => identities.data?.items.find((i) => i.id === id)?.name ?? id;
  const items = capabilities.data?.items ?? [];
  const active = items.filter((c) => !c.revokedAt && new Date(c.expiresAt).getTime() > now);
  return (
    <SectionCard
      title={
        <span className="inline-flex items-center gap-2.5">
          Agent capabilities
          {envName && (
            <span className="inline-flex items-center gap-1.5 text-[13px] font-normal text-accent">
              <StatusDot tone="live" /> live
            </span>
          )}
        </span>
      }
      description="Short-lived receipts brokers issue so AI agents can use secrets without seeing them. The agent's own grant is re-checked on every use."
      data-testid="capabilities-section"
      actions={
        !capabilitiesDenied && (
          <div className="flex items-center gap-2">
            <Select
              data-testid="capability-project"
              className="min-w-36"
              value={projectSlug}
              onChange={(v) => {
                setProjectSlug(v);
                setEnvName("");
              }}
              placeholder="Project…"
              aria-label="Project"
              options={(projects.data?.items ?? []).map((p) => ({ value: p.slug, label: p.slug }))}
            />
            <Select
              data-testid="capability-environment"
              className="min-w-40"
              value={envName}
              onChange={setEnvName}
              disabled={projectSlug === ""}
              placeholder="Environment…"
              aria-label="Environment"
              options={(envs.data?.items ?? []).map((env) => ({ value: env.name, label: env.name, icon: <TierDot tier={env.tier as Tier} /> }))}
            />
          </div>
        )
      }
    >
      {capabilitiesDenied ? (
        <EmptyState
          data-testid="capabilities-denied"
          icon={<Lock size={20} />}
          title="You do not have access to see agent capabilities"
          description="Ask an admin of this organization if you need it."
          className="py-8"
        />
      ) : envName !== "" && capabilities.isError ? (
        <LoadFailed data-testid="capabilities-load-failed" what="Capabilities" compact onRetry={() => void capabilities.refetch()} />
      ) : envName === "" ? (
        <EmptyState icon={<Sparkles size={20} />} title="Pick a project and environment" description="Capabilities exist only while a broker-mediated agent run is in flight." className="py-8" />
      ) : items.length === 0 ? (
        <p className="px-5 py-6 text-center text-[13px] text-muted" data-testid="capabilities-empty">
          No capabilities issued for this environment. That's the normal state: they appear only while a broker-mediated agent run is in flight.
        </p>
      ) : (
        <ul>
          {items.map((c) => {
            const revoked = Boolean(c.revokedAt);
            const expired = !revoked && new Date(c.expiresAt).getTime() <= now;
            const live = !revoked && !expired;
            return (
              <li
                key={c.id}
                data-capability={c.id}
                className={cn("flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-bd px-5 py-3 last:border-b-0", !live && "opacity-55")}
              >
                <span className="flex min-w-48 items-center gap-2.5">
                  <Sparkles size={16} className={live ? "text-info" : "text-muted"} />
                  <span>
                    <span className={cn("font-medium", revoked && "line-through")}>{nameOf(c.agentIdentityId)}</span>
                    <span className="block text-xs text-muted">
                      via {nameOf(c.brokerIdentityId)} · run <span className="font-mono">{c.runId ?? "none"}</span>
                    </span>
                  </span>
                </span>
                <span className="flex flex-wrap gap-1.5">
                  {c.items.map((i) => (
                    <Badge key={i} className="font-mono">
                      {i}
                    </Badge>
                  ))}
                </span>
                <Destinations destinations={c.destinations} nameOf={nameOf} />
                <span className="flex-1" />
                {live ? (
                  <>
                    <span className="rounded-md border border-bd bg-inset px-2 py-0.5 font-mono text-xs tabular-nums text-fg" title={new Date(c.expiresAt).toLocaleString()}>
                      expires in {countdown(c.expiresAt, now)}
                    </span>
                    {mayManagePolicy && (
                      <Button
                        size="sm"
                        variant="danger"
                        data-testid={`revoke-capability-${c.id}`}
                        onClick={async () => {
                          const ok = await confirm({
                            title: "Revoke this capability?",
                            description: `${nameOf(c.agentIdentityId)} can no longer use ${c.items.join(", ")} in this run. Its very next use is denied.`,
                            confirmLabel: "Revoke capability",
                            tone: "danger",
                          });
                          if (ok) revoke.mutate(c.id);
                        }}
                      >
                        Revoke
                      </Button>
                    )}
                  </>
                ) : (
                  <span className="text-xs text-muted">{revoked ? `revoked ${timeAgo(c.revokedAt, now)}` : "expired"}</span>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {envName !== "" && items.length > 0 && (
        <p className="border-t border-bd px-5 py-2.5 text-xs text-muted">
          {active.length} active · refreshes every 15 seconds
        </p>
      )}
    </SectionCard>
  );
}
