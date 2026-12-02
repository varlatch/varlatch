// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, Lock, Mail, MoreHorizontal, RefreshCw, ShieldAlert, UserPlus } from "lucide-react";
import type { Grant, Group, InvitationGroup } from "@varlatch/protocol";
import { VarlatchApiError, type OrgRole } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { displayEmail } from "../../lib/identity";
import { timeAgo, timeUntil, useNow } from "../../lib/time";
import {
  Avatar,
  Badge,
  Button,
  Callout,
  Checkbox,
  EmptyState,
  Field,
  Input,
  Menu,
  type MenuItem,
  SectionCard,
  Segmented,
  Skeleton,
  StatusDot,
  table,
  cn,
} from "../../components/ui";
import { CopyButton } from "../../components/CodeBlock";
import { Dialog, useConfirm } from "../../components/Dialog";
import { FilterInput, Highlight, matchesFilter } from "../../components/FilterInput";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { useCapability } from "../projects/hooks";
import { CLI_DOWNLOAD_CAPABILITY, installLine } from "../../lib/installCli";
import { useIdentities, useOrganizationPermission } from "./shared";
import { myPermissionsKey } from "../security-controls/keys";
import { permissionPhrase, scopeParts, type Names } from "./model";
import { useAccessNames } from "./useAccessNames";
import { ChangeRoleDialog, ROLE_ACCESS, RemoveMemberDialog, type MemberRef, type RoleMemberRef, type RoleRead } from "./MemberDialogs";
import { ExposureDialog, canReadAudit } from "./ExposureDialog";

export { ROLE_ACCESS };

/**
 * People: every human in the organization and the invite flow. Enrollment is
 * passkey-only: an invite is a one-time link, never an email with a secret.
 * The Access column sums up the built-in grants of each person's role plus their explicit grants.
 */
export function MembersTab({ org, onGrant }: { org: string; onGrant: (identityId: string) => void }) {
  const { api, identityId: me } = useSession();
  const identities = useIdentities(org);
  const grants = useQuery({ queryKey: ["grants", org], queryFn: () => api.listGrants(org) });
  const orgInfo = useQuery({ queryKey: ["org", org], queryFn: () => api.getOrganization(org) });
  const { names, nameOf, roleName } = useAccessNames(org);
  const lifecycle = useCapability("members.lifecycle");
  // Exposure reports follow audit.read, not the admin role (ADR-0052 Decision 6).
  const auditAccess = useQuery({
    queryKey: ["audit-access", org],
    queryFn: () => canReadAudit(api, org),
    enabled: lifecycle,
    staleTime: 60_000,
  });
  const reports = lifecycle && auditAccess.data === true;
  // Reading reports needs audit.read; listing people here needs identity.read.
  const peopleDenied = isDenied(identities.error);
  // Inviting needs identity.manage. Invite shows only once the server has
  // said this person has it: not while that is on its way, not when the
  // question failed, not on a server that cannot be asked.
  const mayInvite = useOrganizationPermission(org, "identity.manage") === "allowed";
  const mayManagePolicy = useOrganizationPermission(org, "policy.manage") !== "denied";
  const [filter, setFilter] = useState("");
  const [inviting, setInviting] = useState(false);
  const [freshLink, setFreshLink] = useState<FreshLink | null>(null);
  const [removing, setRemoving] = useState<MemberRef | null>(null);
  const [changingRoleId, setChangingRoleId] = useState<string | null>(null);
  // When the role dialog opened: only a read of the people that finished
  // after it counts as the target's current role.
  const [changingRoleSince, setChangingRoleSince] = useState(0);
  const [exposing, setExposing] = useState<MemberRef | null>(null);
  const now = useNow();

  const humans = (identities.data?.items ?? []).filter((i) => i.kind === "human");
  // Former members stay listed apart, so history keeps their names (ADR-0052).
  const people = humans.filter((p) => !p.removedAt);
  const former = humans.filter((p) => p.removedAt);
  const changingRole: RoleMemberRef | null = useMemo(() => {
    if (!changingRoleId) return null;
    const match = people.find((p) => p.id === changingRoleId);
    if (!match?.orgRole) return null;
    return { id: match.id, name: match.name, role: match.orgRole };
  }, [changingRoleId, people]);
  const myRole = people.find((p) => p.id === me)?.orgRole ?? null;
  const roleRead: RoleRead = identities.isFetching
    ? { state: "loading" }
    : identities.isError
      ? { state: "failed", error: identities.error, retry: () => void identities.refetch() }
      : identities.isSuccess && identities.dataUpdatedAt >= changingRoleSince
        ? { state: "fresh" }
        : { state: "loading" };
  const shown = people.filter((p) => matchesFilter(filter, p.name, displayEmail(p.email), p.orgRole));
  const actionsFor = (p: (typeof people)[number]): MenuItem[] => {
    const ref = { id: p.id, name: p.name };
    const items: MenuItem[] = [];
    if (mayManagePolicy) {
      items.push({ label: "Add a grant…", onSelect: () => onGrant(p.id) });
    }
    if (!lifecycle) return items;
    if (myRole === "admin" && p.orgRole) {
      items.push({
        label: "Change role…",
        "data-testid": `change-role-${p.id}`,
        onSelect: () => {
          setChangingRoleId(p.id);
          setChangingRoleSince(Date.now());
          void identities.refetch();
          void grants.refetch();
        },
      });
    }
    if (reports) {
      items.push({ label: "What they received…", "data-testid": `exposure-${p.id}`, onSelect: () => setExposing(ref) });
    }
    if (p.id === me) {
      items.push({ label: "Leave organization…", danger: true, separatorBefore: items.length > 0, "data-testid": "leave-organization", onSelect: () => setRemoving(ref) });
    } else if (myRole === "admin") {
      items.push({ label: "Remove from organization…", danger: true, separatorBefore: items.length > 0, "data-testid": `remove-${p.id}`, onSelect: () => setRemoving(ref) });
    }
    return items;
  };
  const grantsBySubject = useMemo(() => {
    const map = new Map<string, Grant[]>();
    for (const g of grants.data?.items ?? []) {
      if (!g.subjectIdentityId) continue;
      map.set(g.subjectIdentityId, [...(map.get(g.subjectIdentityId) ?? []), g]);
    }
    return map;
  }, [grants.data]);

  return (
    <div className="space-y-6">
      {(!peopleDenied || mayInvite) && (
        <div className="flex flex-wrap items-center gap-3">
          {!peopleDenied && (
            <FilterInput
              className="min-w-64 flex-1"
              value={filter}
              onChange={setFilter}
              placeholder="Filter people…"
              shown={shown.length}
              total={people.length}
              noun="person"
              aria-label="Filter people"
            />
          )}
          {mayInvite && (
            <Button variant="primary" icon={<UserPlus size={15} />} data-testid="open-invite" onClick={() => setInviting(true)}>
              Invite
            </Button>
          )}
        </div>
      )}

      {auditAccess.isError && (
        <Callout
          tone="warn"
          data-testid="audit-access-error"
          title="Could not check whether you may read exposure reports"
          actions={
            <Button size="sm" variant="secondary" onClick={() => void auditAccess.refetch()}>
              Try again
            </Button>
          }
        >
          The server did not answer as expected.
        </Callout>
      )}
      {reports && peopleDenied && (
        <Callout tone="info" data-testid="reports-from-audit" title="You may read what people received">
          Listing people needs more access than reading their reports: open a report from an event in the audit log about that
          person.
        </Callout>
      )}

      <SectionCard title="Members" data-testid="people-section" bodyClassName={table.wrap}>
        {peopleDenied ? (
          <EmptyState
            data-testid="people-denied"
            icon={<Lock size={20} />}
            title="You do not have access to see members"
            description="Ask an admin of this organization if you need it."
          />
        ) : identities.isError && !identities.data ? (
          <EmptyState
            data-testid="people-error"
            icon={<ShieldAlert size={20} />}
            title="Members could not be loaded"
            description="The server did not answer as expected. Try again in a moment."
            actions={
              <Button size="sm" variant="secondary" onClick={() => void identities.refetch()}>
                Try again
              </Button>
            }
          />
        ) : identities.isPending ? (
          <div className="space-y-3 p-5" data-testid="people-loading">
            {Array.from({ length: 3 }, (_, i) => (
              <Skeleton key={i} className="h-6 w-full" />
            ))}
          </div>
        ) : people.length === 0 ? (
          <EmptyState
            title="No members yet"
            description={mayInvite ? "Invite the first person: they open a one-time link on their own device and enroll a passkey." : undefined}
          />
        ) : (
          <table className={table.table}>
            <thead>
              <tr>
                <th className={table.th}>Member</th>
                <th className={table.th}>Org role</th>
                <th className={table.th}>Access</th>
                <th className={table.th}>Last seen</th>
                <th className={cn(table.th, "w-12")} aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {shown.map((p) => {
                const own = grantsBySubject.get(p.id) ?? [];
                const actions = actionsFor(p);
                return (
                  <tr key={p.id} data-identity={p.name} data-identity-id={p.id} className={cn(table.tr, table.trHover)}>
                    <td className={table.td}>
                      <span className="flex items-center gap-3">
                        <Avatar name={p.name} image={p.image ?? null} size="md" />
                        <span className="min-w-0">
                          <span className="flex items-center gap-2 font-medium">
                            <Highlight text={p.name} needle={filter} />
                            {p.id === me && <Badge tone="accent">you</Badge>}
                            {p.disabled && <Badge tone="danger">retired</Badge>}
                          </span>
                          {displayEmail(p.email) && (
                            <span className="block truncate text-xs text-muted">
                              <Highlight text={displayEmail(p.email)!} needle={filter} />
                            </span>
                          )}
                        </span>
                      </span>
                    </td>
                    <td className={table.td}>
                      {p.orgRole ? (
                        <Badge
                          tone={p.orgRole === "admin" ? "accent" : p.orgRole === "viewer" ? "info" : "mono"}
                          className="font-mono"
                          data-testid={`role-badge-${p.id}`}
                          data-role={p.orgRole}
                          title={ROLE_ACCESS[p.orgRole].long}
                        >
                          {p.orgRole}
                        </Badge>
                      ) : (
                        <span className="text-subtle">—</span>
                      )}
                    </td>
                    <td className={table.td}>
                      <AccessSummary orgRole={p.orgRole} grants={own} names={names} roleName={roleName} onGrant={mayManagePolicy ? () => onGrant(p.id) : undefined} />
                    </td>
                    <td className={cn(table.td, "whitespace-nowrap text-muted")} title={p.lastSeenAt ? new Date(p.lastSeenAt).toLocaleString() : "Never signed in"}>
                      <span className="inline-flex items-center gap-2">
                        <StatusDot tone={p.lastSeenAt && now - new Date(p.lastSeenAt).getTime() < 10 * 60_000 ? "ok" : "muted"} />
                        {timeAgo(p.lastSeenAt, now)}
                      </span>
                    </td>
                    <td className={cn(table.td, "text-right")}>
                      {actions.length > 0 && (
                        <Menu label={`Actions for ${p.name}`} items={actions}>
                          <MoreHorizontal size={16} />
                        </Menu>
                      )}
                    </td>
                  </tr>
                );
              })}
              {shown.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-[13px] text-muted">
                    Nobody matches “{filter}”.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </SectionCard>

      <PendingInvitations org={org} freshLink={freshLink} onDismissFresh={() => setFreshLink(null)} onReissued={setFreshLink} />

      {former.length > 0 && (
        <SectionCard
          title={
            <span>
              Former members<span className="font-normal text-muted"> · {former.length}</span>
            </span>
          }
          data-testid="former-members"
        >
          <ul>
            {former.map((p) => (
              <li key={p.id} data-former={p.name} className="flex items-center gap-3 border-b border-bd px-5 py-3 last:border-b-0">
                <Avatar name={p.name} image={p.image ?? null} size="md" />
                <span className="min-w-0 flex-1">
                  <span className="font-medium">{p.name}</span>
                  <span className="block text-xs text-muted" title={new Date(p.removedAt as string).toLocaleString()}>
                    Left {timeAgo(p.removedAt as string, now)}. They reach nothing here; history keeps their name.
                  </span>
                </span>
                {reports && (
                  <Button size="sm" variant="secondary" data-testid={`exposure-${p.id}`} onClick={() => setExposing({ id: p.id, name: p.name })}>
                    What they received
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </SectionCard>
      )}

      <RemoveMemberDialog
        org={org}
        orgName={orgInfo.data?.name ?? org}
        person={removing}
        self={removing?.id === me}
        names={names}
        onClose={() => setRemoving(null)}
      />
      <ExposureDialog org={org} person={exposing} names={names} onClose={() => setExposing(null)} />
      <ChangeRoleDialog
        org={org}
        person={changingRole}
        self={changingRole?.id === me}
        roleRead={roleRead}
        grants={grants.data?.items}
        grantsError={grants.error}
        grantsFetching={grants.isFetching}
        names={names}
        nameOf={nameOf}
        roleName={roleName}
        onClose={() => setChangingRoleId(null)}
      />

      <InviteDialog
        org={org}
        open={inviting}
        onClose={() => setInviting(false)}
        onCreated={(link) => {
          setInviting(false);
          setFreshLink(link);
        }}
      />
    </div>
  );
}

const isDenied = (err: unknown) => err instanceof VarlatchApiError && err.status === 403;

function AccessSummary({
  orgRole,
  grants,
  names,
  roleName,
  onGrant,
}: {
  orgRole: OrgRole | null;
  grants: Grant[];
  names: Names;
  roleName: (id: string | null | undefined) => string | null;
  onGrant: (() => void) | undefined;
}) {
  const g = grants[0];
  const base = orgRole ? ROLE_ACCESS[orgRole] : null;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
      {base && (
        <span className="rounded-md border border-bd bg-inset px-2 py-0.5" title={base.long}>
          {base.short}
        </span>
      )}
      {g && (
        <span title={`${grants.length} explicit grant${grants.length === 1 ? "" : "s"}`}>
          {base && <span className="text-muted">+ </span>}
          {permissionPhrase(g.actions, roleName(g.roleId))}
          <span className="text-muted"> on </span>
          {scopeParts(g.scope, names).map((p) => p.label).join(" · ")}
          {grants.length > 1 && <span className="text-muted"> +{grants.length - 1} more</span>}
        </span>
      )}
      {!g && !base && <span className="text-deny">No access yet</span>}
      {!g && orgRole !== "admin" && onGrant && (
        <Button size="sm" variant="ghost" onClick={onGrant}>
          Grant…
        </Button>
      )}
    </span>
  );
}

/**
 * An invite link just made, shown once. groups names what the server
 * confirmed the person joins on accepting; groupsMissing names what was
 * asked for and the server did not confirm (an older server ignores groups).
 */
export type FreshLink = { name: string; url: string; groups?: string[]; groupsMissing?: string[] };

/**
 * What the server confirmed of the groups an invitation asked for: the
 * names of the ones it returned, and the names of the ones it did not.
 */
export function confirmGroups(
  asked: { id: string; name: string }[],
  returned: InvitationGroup[] | undefined,
): { names: string[]; missing: string[] } {
  const back = new Map((returned ?? []).map((g) => [g.id, g.name]));
  return {
    names: asked.filter((g) => back.has(g.id)).map((g) => back.get(g.id) ?? g.name),
    missing: asked.filter((g) => !back.has(g.id)).map((g) => g.name),
  };
}

/** The server takes groups on an invitation (capability invitations.groups). */
export const INVITATION_GROUPS_CAPABILITY = "invitations.groups";

/**
 * The groups and teams the caller may invite someone straight into: every
 * live one when the server supports it and says the caller may add members
 * to groups (policy.manage, which adding a member to any group needs).
 * null hides the picker: an older server, no such permission, or a list that
 * could not be read.
 */
function useInvitableGroups(org: string, open: boolean): { groups: Group[] | null; retry: () => void } {
  const { api } = useSession();
  const qc = useQueryClient();
  const supported = useCapability(INVITATION_GROUPS_CAPABILITY);
  const mayAdd = useOrganizationPermission(org, "policy.manage", open && supported) === "allowed";
  const enabled = open && supported && mayAdd;
  const groups = useQuery({ queryKey: ["groups", org], queryFn: () => api.listGroups(org), enabled, retry: false });
  const teams = useQuery({ queryKey: ["teams", org], queryFn: () => api.listTeams(org), enabled, retry: false });
  const retry = () => {
    for (const key of [myPermissionsKey(org), ["groups", org], ["teams", org]]) void qc.invalidateQueries({ queryKey: key });
  };
  if (!enabled || !groups.isSuccess || !teams.isSuccess) return { groups: null, retry };
  return {
    groups: [...groups.data.items, ...teams.data.items].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id)),
    retry,
  };
}

/** An invitation as submitted: the name, the role and the groups picked, with their names. */
type InviteRequest = { name: string; role: OrgRole; groups: { id: string; name: string }[] };

/** Why "New link" is refused when the invitation's groups are not known for certain. */
export const REISSUE_NEEDS_GROUPS =
  "This server does not report invitations' groups now, so a new link could leave out the groups this invitation names. " +
  "The invitation was left as it is: revoke it and invite the person again.";

export function InviteDialog({
  org,
  open,
  onClose,
  onCreated,
}: {
  org: string;
  open: boolean;
  onClose: () => void;
  onCreated: (link: FreshLink) => void;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [role, setRole] = useState<OrgRole>("member");
  const [picked, setPicked] = useState<string[]>([]);
  const { groups: invitable, retry: retryGroups } = useInvitableGroups(org, open);
  const chosen = invitable ? invitable.filter((g) => picked.includes(g.id)) : [];
  // A pick that can no longer be confirmed (the list or the permission
  // failed to read again, or the group went) blocks the invitation rather
  // than being dropped from it: nothing is created without the groups the
  // person was shown.
  const unverified = picked.length > chosen.length;
  const canSubmit = Boolean(name.trim()) && !unverified;
  // What was submitted travels with the mutation: the request and the check
  // of the server's answer both use it, never the form as it is when the
  // answer arrives (a group unchecked or a list refetched meanwhile).
  const invite = useMutation({
    mutationFn: (v: InviteRequest) =>
      api.createInvitation(org, v.groups.length > 0 ? { name: v.name, role: v.role, groups: v.groups.map((g) => g.id) } : { name: v.name, role: v.role }),
    onSuccess: (r, v) => {
      const link: FreshLink = { name: v.name, url: `${window.location.origin}/enroll#${r.token}` };
      if (v.groups.length > 0) {
        // Only what the server returned counts as confirmed.
        const { names, missing } = confirmGroups(v.groups, r.groups);
        if (names.length > 0) link.groups = names;
        if (missing.length > 0) link.groupsMissing = missing;
      }
      onCreated(link);
      setName("");
      setRole("member");
      setPicked([]);
      void qc.invalidateQueries({ queryKey: ["invitations", org] });
    },
  });
  const submit = () => {
    if (canSubmit) invite.mutate({ name: name.trim(), role, groups: chosen.map((g) => ({ id: g.id, name: g.name })) });
  };
  const roleHint =
    role === "admin"
      ? ROLE_ACCESS.admin.long
      : role === "viewer"
        ? ROLE_ACCESS.viewer.long
        : `${ROLE_ACCESS.member.long} You can add grants later.`;
  return (
    <Dialog
      open={open}
      onClose={onClose}
      size="sm"
      data-testid="invite-dialog"
      title="Invite a person"
      description="Varlatch sends no email. You get a one-time link to share through a channel you trust; they enroll a passkey on their own device."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" data-testid="create-invite" loading={invite.isPending} disabled={!canSubmit} onClick={submit}>
            Create invite link
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Field label="Name">
          <Input data-autofocus data-testid="invite-name" className="w-full" placeholder="Mia Verhoeven" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Organization role" hint={roleHint}>
          <Segmented
            value={role}
            onChange={setRole}
            aria-label="Organization role"
            options={[
              { value: "viewer", label: "Viewer", "data-testid": "invite-role-viewer" },
              { value: "member", label: "Member", "data-testid": "invite-role-member" },
              { value: "admin", label: "Admin", "data-testid": "invite-role-admin" },
            ]}
          />
        </Field>
        {invitable && invitable.length > 0 && (
          <Field label="Groups and teams" hint="They join these when they accept the invitation. Optional.">
            <div data-testid="invite-groups" className="max-h-44 space-y-2 overflow-y-auto rounded-lg border border-bd p-3">
              {invitable.map((g) => (
                <Checkbox
                  key={g.id}
                  data-testid={`invite-group-${g.id}`}
                  checked={picked.includes(g.id)}
                  onChange={(on) => setPicked((now) => (on ? [...now, g.id] : now.filter((id) => id !== g.id)))}
                  label={
                    <span>
                      {g.name}
                      <span className="text-muted"> · {g.kind}</span>
                    </span>
                  }
                />
              ))}
            </div>
          </Field>
        )}
        {unverified && (
          <Callout
            tone="warn"
            data-testid="invite-groups-unverified"
            title="The groups you picked cannot be confirmed"
            actions={
              <>
                <Button size="sm" variant="secondary" data-testid="invite-groups-retry" onClick={retryGroups}>
                  Try again
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  data-testid="invite-groups-drop"
                  onClick={() => setPicked((now) => now.filter((id) => chosen.some((g) => g.id === id)))}
                >
                  Remove them
                </Button>
              </>
            }
          >
            The list of groups and teams, or your permission to add members to them, could not be read again, or a group was deleted.
            No invitation is created until they are confirmed or removed.
          </Callout>
        )}
        {invite.error && <p className="text-sm text-deny">{approvalOutcomeMessage(invite.error) ?? errorMessage(invite.error)}</p>}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}

/** What a pending invitation's groups read as: their names, a deleted one marked. */
function invitationGroupsLabel(groups: InvitationGroup[] | undefined): string | null {
  if (!groups || groups.length === 0) return null;
  return groups.map((g) => (g.deleted ? `${g.name} (deleted)` : g.name)).join(", ");
}

function PendingInvitations({
  org,
  freshLink,
  onDismissFresh,
  onReissued,
}: {
  org: string;
  freshLink: FreshLink | null;
  onDismissFresh: () => void;
  onReissued: (link: FreshLink) => void;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const manage = useCapability("invitations.manage");
  const servesCli = useCapability(CLI_DOWNLOAD_CAPABILITY);
  const { nameOf } = useAccessNames(org);
  const now = useNow();
  // Whether the listing could report each invitation's groups is read with
  // it: a listing without groups only means "none" from a server that has
  // them (capability invitations.groups).
  const groupAware = async () => {
    try {
      return (await api.meta()).capabilities.includes(INVITATION_GROUPS_CAPABILITY);
    } catch {
      return false;
    }
  };
  const invitations = useQuery({
    queryKey: ["invitations", org],
    queryFn: async () => {
      const [page, groupsKnown] = await Promise.all([api.listInvitations(org, { status: "pending" }), groupAware()]);
      return { ...page, groupsKnown };
    },
    enabled: manage,
  });
  const invalidate = () => qc.invalidateQueries({ queryKey: ["invitations", org] });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeInvitation(org, id),
    onSuccess: () => void invalidate(),
    onError: (err) => toast.error("Could not revoke the invitation", { description: errorMessage(err) }),
  });
  const reissue = useMutation({
    mutationFn: async (inv: { id: string; name: string; orgRole: OrgRole; groups?: InvitationGroup[]; groupsKnown: boolean }) => {
      // Its groups must be known for certain: listed by a server that
      // reports them, and that server still does (not rolled back since).
      // Otherwise a plain replacement could drop them.
      if (!inv.groupsKnown || !(await groupAware())) throw new Error(REISSUE_NEEDS_GROUPS);
      // The new link names the same groups, less any deleted since.
      const groups = (inv.groups ?? []).filter((g) => !g.deleted);
      const created = await api.createInvitation(
        org,
        groups.length > 0 ? { name: inv.name, role: inv.orgRole, groups: groups.map((g) => g.id) } : { name: inv.name, role: inv.orgRole },
      );
      const link: FreshLink = { name: inv.name, url: `${window.location.origin}/enroll#${created.token}` };
      if (groups.length > 0) {
        // The original is revoked only once the new one is known to carry
        // its groups; otherwise the new one goes and the original stays.
        const { names, missing } = confirmGroups(groups, created.groups);
        if (missing.length > 0) {
          let undone = false;
          if (created.id) {
            try {
              await api.revokeInvitation(org, created.id);
              undone = true;
            } catch {
              undone = false;
            }
          }
          throw new Error(
            `The server did not keep the groups on the new link (${missing.join(", ")}), so the original invitation still stands.` +
              (undone ? " The new link was revoked." : " Revoke the new link under Pending invitations."),
          );
        }
        link.groups = names;
      }
      await api.revokeInvitation(org, inv.id);
      return link;
    },
    onSuccess: (link) => {
      onReissued(link);
      void invalidate();
    },
    onError: (err) => {
      toast.error("Could not create a new link", { description: errorMessage(err) });
      // A new link may exist even so (its cleanup failed): show it.
      void invalidate();
    },
  });

  const pending = invitations.data?.items ?? [];
  if (!freshLink && (!manage || pending.length === 0)) return null;

  return (
    <SectionCard
      title={
        <span>
          Pending invitations{manage && <span className="font-normal text-muted"> · {pending.length}</span>}
        </span>
      }
      data-testid="invitations-section"
    >
      {freshLink && (
        <div className="border-b border-bd p-4">
          <Callout
            tone="success"
            icon={<CircleCheck size={18} />}
            data-testid="invite-url"
            title={`Invite link for ${freshLink.name} is ready`}
            actions={
              <>
                <CopyButton value={freshLink.url} data-testid="copy-invite">
                  Copy
                </CopyButton>
                <Button size="sm" variant="ghost" onClick={onDismissFresh}>
                  Done
                </Button>
              </>
            }
          >
            <p>Shown once. Share it over a channel you trust; it expires if unused.</p>
            <p className="mt-1.5 truncate font-mono text-[12.5px] text-fg">{freshLink.url}</p>
            {freshLink.groups && freshLink.groups.length > 0 && (
              <p className="mt-1.5" data-testid="invite-url-groups">
                On accepting they join {freshLink.groups.join(", ")}.
              </p>
            )}
            {freshLink.groupsMissing && freshLink.groupsMissing.length > 0 && (
              <p className="mt-1.5 font-medium text-deny" data-testid="invite-url-groups-missing">
                The server did not confirm {freshLink.groupsMissing.join(", ")}: they will not join{" "}
                {freshLink.groupsMissing.length === 1 ? "it" : "them"} on accepting. Add them once they join, or revoke this link and
                invite them again.
              </p>
            )}
            <p className="mt-1.5" data-testid="invite-next-steps">
              {servesCli ? (
                <>
                  The link then shows them how to install the CLI (
                  <span className="font-mono text-[12.5px] text-fg">{installLine(window.location.origin, "posix")}</span>), sign in, and run.
                </>
              ) : (
                "The link then shows them how to install the CLI, sign in, and run."
              )}
            </p>
          </Callout>
        </div>
      )}
      {manage && pending.length > 0 && (
        <ul>
          {pending.map((inv) => (
            <li key={inv.id} data-invitation={inv.name} className="flex flex-wrap items-center gap-4 border-b border-bd px-5 py-3 last:border-b-0">
              <span className="flex size-9 items-center justify-center rounded-lg border border-bd bg-inset text-muted">
                <Mail size={16} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="font-medium">{inv.name}</span>
                <span className="font-mono text-xs text-muted"> · {inv.orgRole}</span>
                <span className="block text-xs text-muted">
                  {inv.createdByIdentityId ? `invited by ${nameOf(inv.createdByIdentityId)} · ` : ""}
                  expires {timeUntil(inv.expiresAt, now)}
                </span>
                {invitationGroupsLabel(inv.groups) && (
                  <span className="block text-xs text-muted" data-testid={`invitation-groups-${inv.id}`}>
                    joins {invitationGroupsLabel(inv.groups)}
                  </span>
                )}
              </span>
              <Button
                size="sm"
                variant="secondary"
                icon={<RefreshCw size={13} />}
                loading={reissue.isPending && reissue.variables?.id === inv.id}
                onClick={() => reissue.mutate({ ...inv, groupsKnown: invitations.data?.groupsKnown === true })}
              >
                New link
              </Button>
              <Button
                size="sm"
                variant="danger"
                data-testid={`revoke-invitation-${inv.id}`}
                onClick={async () => {
                  const ok = await confirm({
                    title: `Revoke the invitation for ${inv.name}?`,
                    description: "The link stops working immediately. You can invite them again later.",
                    confirmLabel: "Revoke invitation",
                    tone: "danger",
                  });
                  if (ok) revoke.mutate(inv.id);
                }}
              >
                Revoke
              </Button>
            </li>
          ))}
        </ul>
      )}
    </SectionCard>
  );
}
