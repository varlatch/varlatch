// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, ChevronDown, KeyRound, Lock, Pencil, Trash2 } from "lucide-react";
import type { Grant, GrantScope, Tier } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { timeAgo, useNow } from "../../lib/time";
import {
  Avatar,
  Badge,
  Button,
  EmptyState,
  IconButton,
  SectionCard,
  Select,
  TierDot,
  cn,
} from "../../components/ui";
import { useConfirm } from "../../components/Dialog";
import { FilterInput, matchesFilter } from "../../components/FilterInput";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { ALL_ACTIONS, LoadFailed, PRESETS, TIERS, isPermissionDeniedError, useIdentities, useOrganizationPermission } from "./shared";
import { myPermissionsKey, orgProjectPermissionsKey } from "../security-controls/keys";
import {
  ACTION_GROUPS,
  ACTION_INFO,
  KIND_LABEL,
  KindIcon,
  actionLabel,
  grantSentence,
  permissionPhrase,
  presetOf,
  refusesImportScope,
  scopeParts,
  type SubjectKind,
} from "./model";
import { useAccessNames } from "./useAccessNames";

/**
 * An error for the person. With admin-step-up enforced (ADR-0054), every
 * change here needs an approval: a step-up not given, or one the server
 * refused, gets its own words.
 */
const failureMessage = (err: unknown) => approvalOutcomeMessage(err) ?? errorMessage(err);

/**
 * Grants, under Advanced: the single source of permission. The builder reads as one
 * sentence (subject can permission on scope in environments); presets and
 * roles are conveniences that compile to an ordinary grant. Editing a grant
 * is an atomic replace that keeps subject and scope.
 */

type Permission = { kind: "preset"; key: string } | { kind: "role"; id: string } | { kind: "custom" };

export function GrantsTab({ org }: { org: string }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const [searchParams] = useSearchParams();
  const policyRead = useOrganizationPermission(org, "policy.read");
  const mayManagePolicy = useOrganizationPermission(org, "policy.manage") !== "denied";
  const identityRead = useOrganizationPermission(org, "identity.read");
  const identities = useIdentities(identityRead === "denied" ? undefined : org);
  const grants = useQuery({ queryKey: ["grants", org], queryFn: () => api.listGrants(org), enabled: policyRead !== "denied", retry: false });
  const roles = useQuery({ queryKey: ["roles", org], queryFn: () => api.listRoles(org), enabled: policyRead !== "denied", retry: false });
  const groups = useQuery({ queryKey: ["groups", org], queryFn: () => api.listGroups(org), enabled: policyRead !== "denied", retry: false });
  const teams = useQuery({ queryKey: ["teams", org], queryFn: () => api.listTeams(org), enabled: policyRead !== "denied", retry: false });
  // Cached lists outlive a revoked policy.read: offer their items only while
  // the caller may still read them (creation itself needs policy.manage).
  const policyReadable = policyRead !== "denied";
  const roleItems = policyReadable ? (roles.data?.items ?? []) : [];
  const groupItems = policyReadable ? (groups.data?.items ?? []) : [];
  const teamItems = policyReadable ? (teams.data?.items ?? []) : [];
  const grantsDenied = policyRead === "denied" || isPermissionDeniedError(grants.error);
  const { names, nameOf, roleName, projects, environments } = useAccessNames(org);
  const [filter, setFilter] = useState("");

  // Builder state.
  const [subject, setSubject] = useState("");
  const [permission, setPermission] = useState<Permission>({ kind: "preset", key: PRESETS[0]!.key });
  const [customActions, setCustomActions] = useState<string[]>(PRESETS[0]!.actions);
  // Chosen, never assumed: the whole organization is the last one offered.
  const [scope, setScope] = useState(""); // org | project:<id> | team:<id>
  const [envScope, setEnvScope] = useState("all"); // all | tier:<tier> | pick
  const [envIds, setEnvIds] = useState<string[]>([]);
  const [showActions, setShowActions] = useState(false);

  useEffect(() => {
    const s = searchParams.get("subject");
    if (s) setSubject(s.startsWith("grp_") || s.startsWith("tem_") ? `grp:${s}` : `idn:${s}`);
    const p = searchParams.get("project");
    if (p) setScope(`project:${p}`);
  }, [searchParams]);

  const subjectOptions = [
    ...(identities.data?.items ?? [])
      // Former members can be given nothing (ADR-0052).
      .filter((i) => !i.disabled && !i.removedAt)
      .map((i) => ({ value: `idn:${i.id}`, label: i.name, description: KIND_LABEL[i.kind], icon: <KindIcon kind={i.kind} size={15} /> })),
    ...groupItems.map((g) => ({ value: `grp:${g.id}`, label: g.name, description: "group", icon: <KindIcon kind="group" size={15} /> })),
    ...teamItems.map((t) => ({ value: `grp:${t.id}`, label: t.name, description: "team", icon: <KindIcon kind="team" size={15} /> })),
  ];
  // A subject is chosen only among those offered: a ?subject= the caller
  // cannot see (identity.read denied, a former member, a list not loaded
  // yet) preselects nothing, and nothing is granted to it.
  const chosenSubject = subjectOptions.some((o) => o.value === subject) ? subject : "";
  const permValue = permission.kind === "preset" ? `preset:${permission.key}` : permission.kind === "role" ? `role:${permission.id}` : "custom";
  const effectiveActions =
    permission.kind === "preset"
      ? PRESETS.find((p) => p.key === permission.key)!.actions
      : permission.kind === "role"
        ? (roleItems.find((r) => r.id === permission.id)?.actions ?? [])
        : customActions;
  const projectId = scope.startsWith("project:") ? scope.slice(8) : "";
  const projectEnvs = environments.filter((e) => e.projectId === projectId);

  const grantScope: GrantScope | null = (() => {
    if (scope === "org") return { kind: "organization" };
    if (scope.startsWith("team:")) return { kind: "team", teamId: scope.slice(5) };
    if (!projectId) return null;
    if (envScope === "all") return { kind: "project", projectId };
    if (envScope.startsWith("tier:")) return { kind: "environments", projectId, selector: { kind: "tier", tier: envScope.slice(5) as Tier } };
    if (envIds.length === 0) return null;
    return { kind: "environments", projectId, selector: { kind: "environments", environmentIds: envIds } };
  })();

  const create = useMutation({
    mutationFn: () => {
      const id = chosenSubject.slice(4);
      const subj = chosenSubject.startsWith("grp:") ? { subjectGroupId: id } : { subjectIdentityId: id };
      const perm = permission.kind === "role" ? { roleId: permission.id } : { actions: effectiveActions };
      return api.createGrant(org, { ...subj, scope: grantScope!, ...perm });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["grants", org] });
      void qc.invalidateQueries({ queryKey: myPermissionsKey(org) });
      void qc.invalidateQueries({ queryKey: orgProjectPermissionsKey(org) });
      toast.success("Access given", { description: `${subjectOptions.find((o) => o.value === chosenSubject)?.label ?? "Subject"} · ${permissionPhrase(effectiveActions, permission.kind === "role" ? roleName(permission.id) : null)}` });
    },
    onError: (err) => toast.error("Could not give access", { description: failureMessage(err) }),
  });
  const importScopeRefused = refusesImportScope(effectiveActions, grantScope);
  const ready = chosenSubject !== "" && grantScope !== null && effectiveActions.length > 0 && !importScopeRefused;

  const all = (grants.data?.items ?? []) as Grant[];
  const grouped = useMemo(() => {
    const map = new Map<string, Grant[]>();
    for (const g of all) {
      const key = g.subjectIdentityId ?? g.subjectGroupId ?? "unknown";
      map.set(key, [...(map.get(key) ?? []), g]);
    }
    return [...map.entries()];
  }, [all]);
  const visible = grouped
    .map(([key, list]) => [key, list.filter((g) => matchesFilter(filter, nameOf(key), permissionPhrase(g.actions, roleName(g.roleId)), scopeParts(g.scope, names).map((p) => p.label).join(" ")))] as const)
    .filter(([, list]) => list.length > 0);

  return (
    <div className="space-y-6">
      {mayManagePolicy && (
      <section className="rounded-xl border border-bd bg-raised p-5" data-testid="grants-section">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-2.5 text-[15px]">
          <SubjectIcon value={chosenSubject} identities={identities.data?.items ?? []} />
          <Select
            data-testid="grant-subject"
            aria-label="Who"
            className="min-w-52"
            value={chosenSubject}
            onChange={setSubject}
            placeholder="Choose who…"
            options={subjectOptions}
          />
          <span className="text-muted">can</span>
          <Select
            data-testid="grant-permission"
            aria-label="Permission"
            className="min-w-60"
            value={permValue}
            onChange={(v) => {
              if (v.startsWith("preset:")) {
                const key = v.slice(7);
                setPermission({ kind: "preset", key });
                setCustomActions(PRESETS.find((p) => p.key === key)!.actions);
              } else if (v.startsWith("role:")) setPermission({ kind: "role", id: v.slice(5) });
              else {
                setPermission({ kind: "custom" });
                setShowActions(true);
              }
            }}
            options={[
              ...PRESETS.map((p) => ({ value: `preset:${p.key}`, label: p.label, description: p.hint })),
              ...roleItems.map((r) => ({ value: `role:${r.id}`, label: r.name, description: "Role" })),
              { value: "custom", label: "Something else…", description: "Choose one by one" },
            ]}
          />
          <span className="text-muted">on</span>
          <Select
            data-testid="grant-scope"
            aria-label="Scope"
            className="min-w-44"
            placeholder="Choose where…"
            value={scope}
            onChange={(v) => {
              setScope(v);
              setEnvScope("all");
              setEnvIds([]);
            }}
            options={[
              ...projects.map((p) => (p.name !== p.slug ? { value: `project:${p.id}`, label: p.slug, description: p.name } : { value: `project:${p.id}`, label: p.slug })),
              ...teamItems.map((t) => ({ value: `team:${t.id}`, label: `${t.name}'s projects`, description: "Every project the team owns, now and later" })),
              { value: "org", label: "the whole organization", description: "Every project, new ones too" },
            ]}
          />
          {projectId && (
            <>
              <span className="text-muted">in</span>
              <Select
                data-testid="grant-env-scope"
                aria-label="Environments"
                className="min-w-44"
                value={envScope}
                onChange={(v) => {
                  setEnvScope(v);
                  setEnvIds([]);
                }}
                options={[
                  { value: "all", label: "all environments" },
                  ...TIERS.map((t) => ({ value: `tier:${t}`, label: `${t} tier`, icon: <TierDot tier={t} /> })),
                  { value: "pick", label: "specific environments…" },
                ]}
              />
            </>
          )}
          <span className="flex-1" />
          <Button variant="primary" data-testid="create-grant" disabled={!ready} loading={create.isPending} onClick={() => create.mutate()}>
            Give access
          </Button>
        </div>
        {projectId && envScope === "pick" && (
          <div data-testid="grant-environments" className="mt-3 flex flex-wrap items-center gap-2">
            {projectEnvs.map((env) => {
              const on = envIds.includes(env.id);
              return (
                <button
                  key={env.id}
                  type="button"
                  data-env={env.name}
                  aria-pressed={on}
                  onClick={() => setEnvIds((prev) => (on ? prev.filter((x) => x !== env.id) : [...prev, env.id]))}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1 font-mono text-[12.5px] transition-colors",
                    on ? "border-accent bg-accent/10 text-fg" : "border-bd text-muted hover:border-bd-strong hover:text-fg",
                  )}
                >
                  {on ? <Check size={13} className="text-accent" /> : <TierDot tier={env.tier as Tier} />}
                  {env.name}
                </button>
              );
            })}
            {projectEnvs.length === 0 && <span className="text-[13px] text-muted">This project has no environments yet.</span>}
          </div>
        )}
        {importScopeRefused && <ImportScopeNote className="mt-3" data-testid="grant-import-scope" />}
        <div className="mt-3 flex flex-wrap items-center gap-2 text-[13px] text-muted">
          {permission.kind === "role" && <span>Changing the role later changes this too.</span>}
          <button
            type="button"
            data-testid="toggle-advanced"
            onClick={() => setShowActions((v) => !v)}
            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-bd px-2 py-0.5 text-xs text-fg hover:bg-hover"
          >
            {showActions ? "Hide the exact actions" : "Show the exact actions"}
            <ChevronDown size={12} className={cn("transition-transform", showActions && "rotate-180")} />
          </button>
        </div>
        {showActions && (
          <ActionPicker
            testId="advanced-actions"
            dataAttr="action"
            value={effectiveActions}
            readOnly={permission.kind !== "custom"}
            onChange={(next) => {
              setPermission({ kind: "custom" });
              setCustomActions(next);
            }}
          />
        )}
      </section>
      )}

      <SectionCard
        title="Given so far"
        description="On top of what an admin, member or viewer can do anyway."
        actions={
          !grantsDenied && !grants.isError && all.length > 8 ? (
            <FilterInput
              className="w-72"
              value={filter}
              onChange={setFilter}
              placeholder="Filter grants…"
              aria-label="Filter grants"
            />
          ) : undefined
        }
      >
        {grantsDenied ? (
          <EmptyState
            data-testid="grants-denied"
            icon={<Lock size={20} />}
            title="You do not have access to see grants"
            description="Ask an admin of this organization if you need it."
          />
        ) : grants.isError ? (
          <LoadFailed data-testid="grants-load-failed" what="Grants" onRetry={() => void grants.refetch()} />
        ) : grants.isPending ? null : all.length === 0 ? (
          <EmptyState
            icon={<KeyRound size={20} />}
            title="Nothing given yet"
            description={mayManagePolicy ? "Nobody has more access than their role until you give it." : undefined}
          />
        ) : visible.length === 0 ? (
          <p className="px-5 py-6 text-center text-[13px] text-muted">No grant matches “{filter}”.</p>
        ) : (
          <div>
            {visible.map(([subjectId, list]) => (
              <SubjectGroup key={subjectId} org={org} subjectId={subjectId} grants={list} canManage={mayManagePolicy} />
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

function SubjectIcon({ value, identities }: { value: string; identities: { id: string; kind: SubjectKind }[] }) {
  const id = value.slice(4);
  const kind: SubjectKind | null = value.startsWith("idn:")
    ? (identities.find((i) => i.id === id)?.kind ?? null)
    : value.startsWith("grp:")
      ? "group"
      : null;
  return (
    <span className="flex size-9 items-center justify-center rounded-lg border border-bd bg-inset text-muted">
      {kind ? <KindIcon kind={kind} size={18} /> : <KeyRound size={17} />}
    </span>
  );
}

function SubjectGroup({ org, subjectId, grants, canManage }: { org: string; subjectId: string; grants: Grant[]; canManage: boolean }) {
  const identities = useIdentities(org);
  const { api } = useSession();
  const teams = useQuery({ queryKey: ["teams", org], queryFn: () => api.listTeams(org) });
  const { nameOf } = useAccessNames(org);
  const now = useNow();
  const identity = identities.data?.items.find((i) => i.id === subjectId);
  const isTeam = teams.data?.items.some((t) => t.id === subjectId);
  const kind: SubjectKind = identity?.kind ?? (isTeam ? "team" : "group");
  const name = nameOf(subjectId);
  return (
    <div data-grant-subject={name} className="border-b border-bd last:border-b-0">
      <div className="flex items-center gap-3 px-5 pb-1 pt-3.5">
        {identity?.kind === "human" ? (
          <Avatar name={identity.name} image={identity.image ?? null} size="sm" />
        ) : (
          <KindIcon kind={kind} size={17} className="text-muted" />
        )}
        <span className="font-semibold">{name}</span>
        <Badge className="font-mono">{KIND_LABEL[kind]}</Badge>
        {identity && (
          <span className="text-xs text-muted" title="The subject's last activity; grants do not record usage.">
            {identity.lastSeenAt ? `active ${timeAgo(identity.lastSeenAt, now)}` : "never active"}
          </span>
        )}
      </div>
      <ul className="pb-2">
        {grants.map((g) => (
          <GrantRow key={g.id} org={org} grant={g} subjectName={name} canManage={canManage} />
        ))}
      </ul>
    </div>
  );
}

function GrantRow({ org, grant: g, subjectName, canManage }: { org: string; grant: Grant; subjectName: string; canManage: boolean }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const roles = useQuery({ queryKey: ["roles", org], queryFn: () => api.listRoles(org) });
  const { names, roleName } = useAccessNames(org);
  const [editing, setEditing] = useState(false);
  const [editRoleId, setEditRoleId] = useState(g.roleId ?? "");
  const [editActions, setEditActions] = useState<string[]>(g.actions ?? []);
  const [oneByOne, setOneByOne] = useState(false);
  const preset = oneByOne ? undefined : presetOf(editActions);
  const phrase = permissionPhrase(g.actions, roleName(g.roleId));
  const parts = scopeParts(g.scope, names);
  const revoke = useMutation({
    mutationFn: () => api.deleteGrant(org, g.id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["grants", org] });
      void qc.invalidateQueries({ queryKey: myPermissionsKey(org) });
      void qc.invalidateQueries({ queryKey: orgProjectPermissionsKey(org) });
    },
    onError: (err) => toast.error("Could not take it away", { description: failureMessage(err) }),
  });
  const replace = useMutation({
    mutationFn: () =>
      api.replaceGrant(org, g.id, {
        ...(g.subjectIdentityId ? { subjectIdentityId: g.subjectIdentityId } : {}),
        ...(g.subjectGroupId ? { subjectGroupId: g.subjectGroupId } : {}),
        scope: g.scope,
        ...(editRoleId ? { roleId: editRoleId } : { actions: editActions }),
      }),
    onSuccess: () => {
      setEditing(false);
      void qc.invalidateQueries({ queryKey: ["grants", org] });
      void qc.invalidateQueries({ queryKey: myPermissionsKey(org) });
      void qc.invalidateQueries({ queryKey: orgProjectPermissionsKey(org) });
    },
  });
  const sentence = grantSentence(g, subjectName, phrase, names);
  // The same scope rule as creation: replacing keeps the scope, so Move
  // apps in (directly or through a role) cannot be added on environments
  // or a team's projects.
  const editEffectiveActions = editRoleId ? ((roles.data?.items ?? []).find((r) => r.id === editRoleId)?.actions ?? []) : editActions;
  const editImportRefused = refusesImportScope(editEffectiveActions, g.scope);
  return (
    <li className="group px-5">
      <div className="flex flex-wrap items-center gap-2 rounded-lg px-2 py-2 -mx-2 hover:bg-hover/60" title={sentence}>
        <span className="text-[13px] text-muted">can</span>
        <span className="rounded-md border border-bd bg-inset px-2 py-0.5 text-[13px] font-medium text-fg" title={(g.actions ?? []).join(", ")}>
          {phrase}
          {g.roleId && <span className="ml-1.5 text-xs font-normal text-muted">role</span>}
        </span>
        <span className="text-[13px] text-muted">on</span>
        {parts.map((p, i) => (
          <React.Fragment key={i}>
            {i === 1 && g.scope.kind !== "organization" && g.scope.kind !== "team" && <span className="text-[13px] text-muted">in</span>}
            <span className={cn("inline-flex items-center gap-1.5 rounded-md border border-bd bg-inset px-2 py-0.5 text-[13px]", p.mono && "font-mono text-[12.5px]")}>
              {p.tier && <TierDot tier={p.tier} />}
              {p.label}
            </span>
          </React.Fragment>
        ))}
        <span className="sr-only">{(g.actions ?? []).join(", ")}</span>
        <span className="flex-1" />
        {canManage && (
          <span className="flex items-center gap-1 opacity-60 transition-opacity group-hover:opacity-100 focus-within:opacity-100">
            <IconButton size="sm" label="Change" data-testid={`edit-grant-${g.id}`} onClick={() => setEditing((v) => !v)}>
              <Pencil size={14} />
            </IconButton>
            <IconButton
              size="sm"
              tone="danger"
              label="Take away"
              data-testid={`revoke-grant-${g.id}`}
              onClick={async () => {
                const ok = await confirm({
                  title: "Take this access away?",
                  description: sentence,
                  consequences: [{ text: "It stops with the next request. Anything else they were given stays." }],
                  confirmLabel: "Take away",
                  tone: "danger",
                });
                if (ok) revoke.mutate();
              }}
            >
              <Trash2 size={14} />
            </IconButton>
          </span>
        )}
      </div>
      {editing && (
        <div data-testid={`grant-editor-${g.id}`} className="mb-3 space-y-3 rounded-lg border border-bd bg-inset p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[13px] text-muted">{subjectName} can</span>
            <Select
              data-testid={`edit-grant-role-${g.id}`}
              className="min-w-52"
              value={editRoleId || (preset ? `preset:${preset.key}` : "")}
              onChange={(v) => {
                const chosen = PRESETS.find((p) => v === `preset:${p.key}`);
                setOneByOne(v === "");
                setEditRoleId(chosen ? "" : v);
                if (chosen) setEditActions(chosen.actions);
              }}
              aria-label="Permission"
              options={[
                ...PRESETS.map((p) => ({ value: `preset:${p.key}`, label: p.label, description: p.hint })),
                ...(roles.data?.items ?? []).map((r) => ({ value: r.id, label: r.name, description: "Role" })),
                { value: "", label: "Something else…", description: "Choose one by one" },
              ]}
            />
            <span className="flex-1" />
            <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              variant="primary"
              data-testid={`save-grant-${g.id}`}
              loading={replace.isPending}
              disabled={(!editRoleId && editActions.length === 0) || editImportRefused}
              onClick={() => replace.mutate()}
            >
              Save
            </Button>
          </div>
          {!editRoleId && !preset && (
            <ActionPicker
              dataAttr="edit-grant-action"
              value={editActions}
              onChange={(actions) => {
                // Ticked one by one: it stays that way when the ticks happen to match a preset.
                setOneByOne(true);
                setEditActions(actions);
              }}
            />
          )}
          {editImportRefused && <ImportScopeNote data-testid={`edit-grant-import-scope-${g.id}`} />}
          {replace.error && <p className="text-sm text-deny">{failureMessage(replace.error)}</p>}
        </div>
      )}
    </li>
  );
}

/** Why a grant holding Move apps in cannot have this scope; the server refuses it. */
export function ImportScopeNote({ className, "data-testid": testId }: { className?: string; "data-testid"?: string }) {
  return (
    <p className={cn("text-[13px] text-warn", className)} data-testid={testId}>
      Move apps in is granted on the whole organization or on all environments of a project, since a move creates its environment. Choose one
      of those, or leave Move apps in out (a role holding it counts too).
    </p>
  );
}

/** Actions grouped by area, labelled in plain English with the action name underneath. */
export function ActionPicker({
  value,
  onChange,
  readOnly = false,
  dataAttr,
  testId,
}: {
  value: string[];
  onChange: (next: string[]) => void;
  readOnly?: boolean;
  dataAttr: string;
  testId?: string;
}) {
  return (
    <div data-testid={testId} className="mt-3 grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-3">
      {ACTION_GROUPS.map((group) => {
        const actions = ALL_ACTIONS.filter((a) => ACTION_INFO[a]?.group === group);
        if (actions.length === 0) return null;
        return (
          <div key={group}>
            <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-subtle">{group}</p>
            <div className="space-y-1">
              {actions.map((a) => {
                const on = value.includes(a);
                return (
                  <button
                    key={a}
                    type="button"
                    {...{ [`data-${dataAttr}`]: a }}
                    aria-pressed={on}
                    disabled={readOnly}
                    title={ACTION_INFO[a]?.description}
                    onClick={() => onChange(on ? value.filter((x) => x !== a) : [...value, a])}
                    className={cn(
                      "flex w-full cursor-pointer items-start gap-2.5 rounded-md px-2 py-1.5 text-left transition-colors disabled:cursor-default",
                      on ? "bg-accent/[0.08]" : "hover:bg-hover",
                    )}
                  >
                    <span
                      className={cn(
                        "mt-0.5 flex size-4 shrink-0 items-center justify-center rounded border",
                        on ? "border-accent bg-accent text-accent-fg" : "border-bd-strong",
                      )}
                    >
                      {on && <Check size={11} strokeWidth={3} />}
                    </span>
                    <span className="min-w-0">
                      <span className="block text-[13px] text-fg">{actionLabel(a)}</span>
                      <span className="block font-mono text-[11px] text-muted">{a}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        );
      })}
    </div>
  );
}
