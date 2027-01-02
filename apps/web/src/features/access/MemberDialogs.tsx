// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import type { Grant, MemberReview } from "@varlatch/protocol";
import type { OrgRole } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { dropLostOrganizations } from "../../lib/membership";
import { Badge, Button, Callout, Checkbox, Field, Segmented, cn } from "../../components/ui";
import { Dialog } from "../../components/Dialog";
import { useSessionToast, useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { myPermissionsKey, orgProjectPermissionsKey } from "../security-controls/keys";
import { permissionPhrase, scopeParts, type Names } from "./model";

/**
 * Removing a person, leaving, and role changes.
 * Removal changes nothing that belongs to the organization: the dialog says
 * what the person set up that may keep working without them.
 */

export interface MemberRef {
  id: string;
  name: string;
}

export interface RoleMemberRef extends MemberRef {
  role: OrgRole;
}

/** Built-in grants of the organization roles, in words. */
export const ROLE_ACCESS: Record<OrgRole, { short: string; long: string }> = {
  admin: { short: "Can do everything.", long: "Admins can do every organization action, but network rules still apply." },
  member: {
    short: "Can change development and read staging. In production, sees names but no values.",
    long: "Development: read, write and show secrets. Staging: read and show secrets. Production: item names only; anything more needs a grant.",
  },
  viewer: {
    short: "Sees names, never values.",
    long: "By default, a viewer sees names and structure, never values. Anything more needs a grant.",
  },
};

const ROLE_RANK: Record<OrgRole, number> = { viewer: 0, member: 1, admin: 2 };
const roleArticle = (role: OrgRole) => (role === "admin" ? "an admin" : `a ${role}`);

const CHANGE_WORDS: Record<string, string> = {
  created: "created",
  repointed: "re-pointed",
  destination_changed: "destination changed",
  credential_replaced: "credential replaced",
};

/** The number of things a review lists. */
export function reviewCount(review: MemberReview): number {
  return (
    review.syncTargets.length +
    review.connections.length +
    review.webhooks.length +
    review.oidcBindings.length +
    review.credentials.length +
    review.personalEnvironments.length
  );
}

/** What the person set up that may keep working without them, by kind, with each thing's state. */
export function ReviewList({ review, names }: { review: MemberReview; names: Names }) {
  const where = (projectId: string, environmentId: string) => {
    const project = names.project(projectId)?.slug ?? "a project";
    const env = names.environment(environmentId)?.name ?? "an environment";
    return `${project} / ${env}`;
  };
  const changes = (c: string[]) => c.map((x) => CHANGE_WORDS[x] ?? x).join(", ");
  const sections: { title: string; hint?: string; items: { key: string; label: string; detail: string; state?: string; muted?: boolean }[] }[] = [
    {
      title: "Integrations",
      items: review.syncTargets.map((t) => ({
        key: t.id,
        label: `${t.platform} for ${where(t.projectId, t.environmentId)}`,
        detail: changes(t.changes),
        state: t.state,
        muted: t.state === "revoked",
      })),
    },
    {
      title: "Connections",
      items: review.connections.map((c) => ({
        key: c.id,
        label: `${c.name} (${c.platform}, ${c.credentialKind === "github-app" ? "GitHub App" : "token"})`,
        detail: changes(c.changes),
        ...(c.revoked ? { state: "revoked", muted: true } : {}),
      })),
    },
    {
      title: "Webhooks",
      hint: "Each signing secret was shown to its creator once.",
      items: review.webhooks.map((w) => ({
        key: w.id,
        label: w.host || "a webhook",
        detail: "",
        ...(w.revoked ? { state: "revoked", muted: true } : {}),
      })),
    },
    {
      title: "OIDC bindings",
      items: review.oidcBindings.map((b) => ({
        key: b.id,
        label: `${b.identityName} from ${b.issuer}`,
        detail: "",
        ...(b.revoked ? { state: "revoked", muted: true } : {}),
      })),
    },
    {
      title: "Machine credentials whose token they were shown",
      items: review.credentials.map((c) => ({
        key: c.id,
        label: `${c.name ?? "A credential"} for ${c.identityName}`,
        detail: "",
        state: c.state,
        muted: c.state !== "valid",
      })),
    },
    {
      title: "Personal environments",
      items: review.personalEnvironments.map((e) => ({
        key: e.id,
        label: `${names.project(e.projectId)?.slug ?? "a project"} / ${e.name}`,
        detail: "",
      })),
    },
  ].filter((s) => s.items.length > 0);
  return (
    <div className="space-y-3" data-testid="member-review">
      {sections.map((s) => (
        <div key={s.title}>
          <p className="text-[13px] font-medium">{s.title}</p>
          {s.hint && <p className="text-xs text-muted">{s.hint}</p>}
          <ul className="mt-1 space-y-1">
            {s.items.map((item) => (
              <li key={item.key} data-review-item={item.key} className="flex flex-wrap items-center gap-2 text-[13px]">
                <span className={cn("min-w-0 [overflow-wrap:anywhere]", item.muted && "text-muted")}>{item.label}</span>
                {item.detail && <span className="min-w-0 text-xs text-muted [overflow-wrap:anywhere]">{item.detail}</span>}
                {item.state && (
                  <Badge tone={item.muted ? "mono" : item.state === "valid" || item.state === "active" ? "warn" : "mono"} className="font-mono">
                    {item.state}
                  </Badge>
                )}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

/**
 * Remove someone, or leave (`self`). The review list is read before the
 * decision and returned again by the removal itself.
 */
export function RemoveMemberDialog({
  org,
  orgName,
  person,
  self,
  names,
  onClose,
}: {
  org: string;
  orgName: string;
  person: MemberRef | null;
  self: boolean;
  names: Names;
  onClose: () => void;
}) {
  const { api, accessChanged } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  // Leaving the Organization ends its view; the acknowledgment outlives it.
  const sessionToast = useSessionToast();
  const navigate = useNavigate();
  const target = self ? "me" : (person?.id ?? "");
  const review = useQuery({
    queryKey: ["member-review", org, target],
    queryFn: () => api.reviewMember(org, target),
    enabled: person !== null,
    staleTime: 0,
  });
  const remove = useMutation({
    mutationFn: () => api.removeMember(org, target),
    onSuccess: async () => {
      onClose();
      if (self) {
        // This organization's data and revealed values go now, and the
        // realtime token is minted again, whether or not the signal arrives
        // while a page that watches for it is still open.
        accessChanged();
        await dropLostOrganizations(qc, () => api.listOrganizations(), org);
        navigate("/", { replace: true });
        sessionToast.success(`You left ${orgName}`);
        return;
      }
      toast.success(`Removed ${person?.name ?? "them"} from ${orgName}`, {
        description: "Their exposure report, under Former members, lists what they received and which values Varlatch still serves.",
      });
      for (const key of ["identities", "grants", "groups", "teams", "invitations"]) {
        void qc.invalidateQueries({ queryKey: [key, org] });
      }
    },
  });
  const name = person?.name ?? "";
  const listed = review.data ? reviewCount(review.data) : 0;
  return (
    <Dialog
      open={person !== null}
      onClose={() => {
        remove.reset();
        onClose();
      }}
      size="lg"
      tone="danger"
      data-testid="remove-member-dialog"
      title={self ? `Leave ${orgName}?` : `Remove ${name} from ${orgName}?`}
      description={
        self
          ? "You lose access to this organization from your next request. Your sign-in and your other organizations are not affected. To come back, an admin has to invite you again."
          : "Their access ends from their next request: the membership ends, the Grants given to them directly are revoked, they leave every group and team, and the invitations they issued that are still pending are revoked. Their sign-in and their other organizations are not affected."
      }
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            long
            variant="danger"
            data-testid="confirm-remove-member"
            loading={remove.isPending}
            disabled={review.isLoading}
            onClick={() => remove.mutate()}
          >
            {self ? "Leave organization" : `Remove ${name}`}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {review.isLoading && <p className="text-[13px] text-muted">Looking up what {self ? "you" : "they"} set up here…</p>}
        {review.error && <p className="text-[13px] text-deny">Could not list what to review: {errorMessage(review.error)}</p>}
        {review.data && listed === 0 && (
          <p className="text-[13px] text-muted" data-testid="member-review-empty">
            Nothing {self ? "you" : "they"} set up here needs review.
          </p>
        )}
        {review.data && listed > 0 && (
          <>
            <Callout tone="warn" title={`${listed} thing${listed === 1 ? "" : "s"} to review`}>
              {self ? "You" : "They"} set these up or changed them. They belong to the organization and keep working; removal
              changes none of them. Removal also does not reach a credential, token or platform account held outside Varlatch.
            </Callout>
            <ReviewList review={review.data} names={names} />
          </>
        )}
        {remove.error && (
          <p className="text-[13px] text-deny" data-testid="remove-member-error">
            {errorMessage(remove.error)}
          </p>
        )}
      </div>
    </Dialog>
  );
}

/**
 * Change a person's organization role between any two of admin, member and
 * viewer. Demotions list the Grants that stay (direct and through groups or
 * teams), and moving to viewer also lists their personal environments so an
 * admin can revoke or adjust access as needed.
 */
/** How fresh the role-change target's current role is (see ChangeRoleDialog). */
export type RoleRead = { state: "fresh" } | { state: "loading" } | { state: "failed"; error: unknown; retry?: () => void };
const FRESH_ROLE: RoleRead = { state: "fresh" };

export function ChangeRoleDialog({
  org,
  person,
  self,
  initialRole,
  roleRead = FRESH_ROLE,
  grants,
  grantsError,
  grantsFetching = false,
  names,
  nameOf,
  roleName,
  onClose,
}: {
  org: string;
  person: RoleMemberRef | null;
  self: boolean;
  initialRole?: OrgRole;
  /**
   * Whether the target's current role has been read again since the dialog
   * opened. Confirm waits for a fresh read: a role cached from before, or
   * kept after a failed refresh, could make a demotion look like a promotion.
   */
  roleRead?: RoleRead;
  /** The organization's Grants; undefined until they are read. */
  grants: Grant[] | undefined;
  grantsError: unknown;
  /** True while the organization's Grants query has an in-flight fetch. */
  grantsFetching?: boolean;
  names: Names;
  nameOf: (id: string | null | undefined) => string;
  roleName: (id: string | null | undefined) => string | null;
  onClose: () => void;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  // A change of one's own role ends the view; its acknowledgment outlives it.
  const sessionToast = useSessionToast();
  const personId = person?.id ?? null;
  const personRole = person?.role ?? null;
  const [target, setTarget] = useState<OrgRole>(initialRole ?? person?.role ?? "member");
  const [openedFor, setOpenedFor] = useState<{ id: string; role: OrgRole } | null>(() =>
    person ? { id: person.id, role: person.role } : null,
  );
  const [reconfirmed, setReconfirmed] = useState<{ from: OrgRole; to: OrgRole } | null>(null);
  const { mutate, reset, isPending, error } = useMutation({
    mutationFn: (nextRole: OrgRole) => api.changeMemberRole(org, person?.id ?? "", nextRole),
    onSuccess: (_, nextRole) => {
      onClose();
      (self ? sessionToast : toast).success(`${self ? "You are" : `${person?.name ?? "They"} is`} now ${roleArticle(nextRole)}`);
      void qc.invalidateQueries({ queryKey: ["identities", org] });
      void qc.invalidateQueries({ queryKey: myPermissionsKey(org) });
      void qc.invalidateQueries({ queryKey: orgProjectPermissionsKey(org) });
    },
  });
  useEffect(() => {
    if (personId && personRole) {
      setTarget(initialRole ?? personRole);
      setOpenedFor({ id: personId, role: personRole });
      setReconfirmed(null);
      reset();
    } else {
      setOpenedFor(null);
      setReconfirmed(null);
    }
    // Only reset target and openedRole when opening for a (different) person,
    // not when the same person's role changes underneath an open dialog.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [personId, initialRole, reset]);

  useEffect(() => {
    if (personId && personRole && openedFor && openedFor.id === personId && personRole !== openedFor.role) {
      setReconfirmed(null);
      reset();
    }
  }, [personId, personRole, openedFor, reset]);

  const currentRole = person?.role ?? "member";
  const same = person !== null && target === currentRole;
  const demotion = person !== null && ROLE_RANK[target] < ROLE_RANK[currentRole];
  const promotion = person !== null && ROLE_RANK[target] > ROLE_RANK[currentRole];
  const toViewer = person !== null && target === "viewer" && currentRole !== "viewer";
  const roleChanged = person !== null && openedFor !== null && openedFor.id === person.id && currentRole !== openedFor.role;
  const reconfirmedCurrent = reconfirmed !== null && reconfirmed.from === currentRole && reconfirmed.to === target;
  const needsReconfirm = roleChanged && !same && !reconfirmedCurrent;

  // Grants to groups and teams count when the person is in them.
  const groupIds = [...new Set((grants ?? []).map((g) => g.subjectGroupId).filter((id): id is string => Boolean(id)))];
  const memberships = useQueries({
    queries: groupIds.map((id) => ({
      queryKey: ["group-members", org, id],
      queryFn: () => api.listGroupMembers(org, id),
      enabled: person !== null,
      staleTime: 0,
    })),
  });
  const inGroups = new Set(groupIds.filter((_, i) => memberships[i]?.data?.items.some((m) => m.identityId === person?.id)));
  const staying = (grants ?? []).filter((g) => g.subjectIdentityId === person?.id || (g.subjectGroupId && inGroups.has(g.subjectGroupId)));
  // The list is complete only when every Grant and every group lookup has
  // settled cleanly: a failed lookup or in-flight refetch must never satisfy
  // completeness checks using stale cached success.
  const grantsFailed = grantsError ?? memberships.find((m) => m.error)?.error ?? null;
  const grantsComplete =
    grants !== undefined &&
    !grantsFetching &&
    !grantsFailed &&
    memberships.every((m) => m.isSuccess && !m.isFetching);
  const grantsLoading = !grantsComplete && !grantsFailed;

  const reviewTarget = self ? "me" : (person?.id ?? "");
  const review = useQuery({
    queryKey: ["member-review", org, reviewTarget],
    queryFn: () => api.reviewMember(org, reviewTarget),
    enabled: toViewer,
    staleTime: 0,
  });
  const personalEnvs = review.data?.personalEnvironments ?? [];
  const reviewFailed = toViewer && review.error ? review.error : null;
  const reviewComplete = !toViewer || (review.isSuccess && !review.isFetching && !review.error);
  const reviewLoading = toViewer && !reviewComplete && !reviewFailed;
  const lookupsSettled = roleRead.state === "fresh" && (!demotion || grantsComplete) && reviewComplete;
  const canConfirm = person !== null && !same && !needsReconfirm && lookupsSettled;

  const title = same
    ? self
      ? "Change your role"
      : `Change ${person?.name ?? ""}'s role`
    : self
      ? `Make yourself ${roleArticle(target)}?`
      : `Make ${person?.name ?? ""} ${roleArticle(target)}?`;

  const description = (() => {
    if (same) return `Choose a new organization role for ${self ? "yourself" : (person?.name ?? "this member")}.`;
    if (demotion) {
      const loses =
        currentRole === "admin"
          ? `${self ? "You lose" : "They lose"} the admin role${target === "member" ? ": everything that only the admin role allowed" : ""}.`
          : `${self ? "You lose" : "They lose"} the member defaults.`;
      const viewerNote = target === "viewer" ? ` ${ROLE_ACCESS.viewer.long}` : "";
      return `${loses}${viewerNote} Grants given directly or through groups and teams stay, because access adds up.`;
    }
    if (target === "admin") {
      return `${ROLE_ACCESS.admin.long} Admins can also remove members and change their roles.`;
    }
    return ROLE_ACCESS.member.long;
  })();

  const handleClose = () => {
    reset();
    onClose();
  };

  return (
    <Dialog
      open={person !== null}
      onClose={handleClose}
      size="md"
      data-testid="change-role-dialog"
      title={title}
      description={description}
      footer={
        <>
          <Button variant="secondary" onClick={handleClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            data-testid="confirm-role-change"
            loading={isPending}
            disabled={!canConfirm}
            onClick={() => mutate(target)}
          >
            {same ? "Change role" : `Make ${target}`}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {roleChanged && (
          <Callout tone="warn" data-testid="role-changed-notice" title="Role changed while this dialog was open">
            <p>
              {self ? "Your" : `${person?.name ?? "Their"}'s`} role changed from {openedFor!.role} to {currentRole}.
              {same ? " No change is needed for the selected role." : " Review the updated access below before confirming."}
            </p>
          </Callout>
        )}

        {roleRead.state === "loading" && (
          <p className="text-[13px] text-muted" data-testid="role-change-role-loading">
            Checking {self ? "your" : "their"} current role…
          </p>
        )}
        {roleRead.state === "failed" && (
          <div className="flex items-center justify-between gap-3" data-testid="role-change-role-failed">
            <p className="text-[13px] text-deny">
              Could not check {self ? "your" : "their"} current role: {errorMessage(roleRead.error)}. Try again before changing it.
            </p>
            {roleRead.retry && (
              <Button size="sm" variant="secondary" data-testid="role-change-role-retry" onClick={roleRead.retry}>
                Try again
              </Button>
            )}
          </div>
        )}

        <Field label="Organization role" hint={ROLE_ACCESS[target].long}>
          <Segmented
            value={target}
            onChange={(next) => {
              reset();
              setTarget(next);
            }}
            aria-label="Organization role"
            options={[
              { value: "viewer", label: "Viewer", "data-testid": "role-option-viewer" },
              { value: "member", label: "Member", "data-testid": "role-option-member" },
              { value: "admin", label: "Admin", "data-testid": "role-option-admin" },
            ]}
          />
        </Field>

        {demotion && (
          <div className="space-y-2">
            {grantsLoading && <p className="text-[13px] text-muted">Looking up {self ? "your" : "their"} Grants…</p>}
            {grantsFailed !== null && (
              <p className="text-[13px] text-deny" data-testid="role-change-lookup-failed">
                Could not list the Grants {self ? "you" : "they"} keep: {errorMessage(grantsFailed)}. Try again before changing the role.
              </p>
            )}
            {grantsComplete && staying.length === 0 && (
              <p className="text-[13px] text-muted" data-testid="role-change-no-grants">
                No other Grants: after this, {self ? "you have" : "they have"} the {target} defaults only.
              </p>
            )}
            {grantsComplete && staying.length > 0 && (
              <>
                <p className="text-[13px]">Still granted after this change (revoke what should go on the Grants tab):</p>
                <ul className="space-y-1" data-testid="role-change-staying">
                  {staying.map((g) => (
                    <li key={g.id} data-grant={g.id} className="text-[13px]">
                      {permissionPhrase(g.actions, roleName(g.roleId))}
                      <span className="text-muted"> on </span>
                      {scopeParts(g.scope, names).map((p) => p.label).join(" · ")}
                      {g.subjectGroupId && <span className="text-muted"> through {nameOf(g.subjectGroupId)}</span>}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}

        {promotion && grantsComplete && staying.length > 0 && (
          <div className="space-y-2">
            <p className="text-[13px]">Existing Grants stay:</p>
            <ul className="space-y-1" data-testid="role-change-staying">
              {staying.map((g) => (
                <li key={g.id} data-grant={g.id} className="text-[13px]">
                  {permissionPhrase(g.actions, roleName(g.roleId))}
                  <span className="text-muted"> on </span>
                  {scopeParts(g.scope, names).map((p) => p.label).join(" · ")}
                  {g.subjectGroupId && <span className="text-muted"> through {nameOf(g.subjectGroupId)}</span>}
                </li>
              ))}
            </ul>
          </div>
        )}

        {toViewer && (
          <div className="space-y-2">
            {reviewLoading && <p className="text-[13px] text-muted">Looking up personal environments…</p>}
            {reviewFailed !== null && (
              <p className="text-[13px] text-deny" data-testid="role-change-personal-envs-failed">
                Could not list personal environments: {errorMessage(reviewFailed)}. Try again before changing the role.
              </p>
            )}
            {reviewComplete && personalEnvs.length > 0 && (
              <>
                <p className="text-[13px]">
                  Personal environments stay (reading their values will need a Grant):
                </p>
                <ul className="space-y-1" data-testid="role-change-personal-envs">
                  {personalEnvs.map((e) => (
                    <li key={e.id} data-personal-env={e.id} className="font-mono text-[13px]">
                      {names.project(e.projectId)?.slug ?? "a project"} / {e.name}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}

        {roleChanged && !same && (
          <Checkbox
            data-testid="reconfirm-role-change"
            checked={reconfirmedCurrent}
            disabled={!lookupsSettled}
            onChange={(checked) => setReconfirmed(checked ? { from: currentRole, to: target } : null)}
            label={`I have reviewed changing ${self ? "myself" : (person?.name ?? "this member")} from ${currentRole} to ${target}.`}
          />
        )}

        {error && (
          <p className="text-[13px] text-deny" data-testid="role-change-error">
            {approvalOutcomeMessage(error) ?? errorMessage(error)}
          </p>
        )}
      </div>
    </Dialog>
  );
}
