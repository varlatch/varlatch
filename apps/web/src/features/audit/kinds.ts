// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Event types by what a person would call them: for the audit log's
 * segments, and for what a webhook is told.
 */

const VALUES_CHANGED = ["value.written", "value.deleted", "value.rotation_started", "value.rotation_completed"];
const ACCESS_CHANGED = [
  "grant.created",
  "grant.revoked",
  "role.created",
  "role.updated",
  "role.deleted",
  "group.created",
  "group.updated",
  "group.deleted",
  "group.member_added",
  "group.member_removed",
  "team.created",
  "team.updated",
  "team.deleted",
  "team.member_added",
  "team.member_removed",
  "team.project_added",
  "team.project_removed",
  "invitation.issued",
  "invitation.accepted",
  "invitation.revoked",
  "membership.role_changed",
  "membership.removed",
  "identity.created",
  "identity.retired",
  "identity.reactivated",
  "credential.issued",
  "credential.revoked",
  "requirement.created",
  "requirement.updated",
  "requirement.revoked",
  "security_control.changed",
  "security_control.reset",
];
const INTEGRATIONS = [
  "sync.target_created",
  "sync.target_updated",
  "sync.target_paused",
  "sync.target_resumed",
  "sync.target_disabled",
  "sync.target_revoked",
  "sync.connection_created",
  "sync.connection_credential_replaced",
  "sync.connection_revoked",
  "sync.github_app_registered",
  "sync.github_app_key_rotated",
  "sync.github_app_removed",
  "sync.push_result",
  "sync.drift_detected",
];
const STRUCTURE = [
  "project.created",
  "project.renamed",
  "environment.created",
  "environment.deleted",
  "contract.revision_pushed",
  "contract.activated",
  "organization.renamed",
];

/** What a webhook can be told, in groups to tick. */
export const WEBHOOK_GROUPS: { key: string; label: string; types: string[] }[] = [
  { key: "refused", label: "Something was refused", types: ["authorization.denied", "authentication.failed", "capability.denied"] },
  { key: "secrets", label: "A secret was shown", types: ["secret.disclosed"] },
  { key: "values", label: "A value was changed", types: VALUES_CHANGED },
  { key: "access", label: "People, machines or access changed", types: ACCESS_CHANGED },
  { key: "integrations", label: "An integration changed or sent something", types: INTEGRATIONS },
  { key: "structure", label: "A project, environment or contract changed", types: STRUCTURE },
];

export type AuditKind = "" | "secrets" | "changes" | "refused";

/**
 * What "Changes" asks for: event types and prefixes that change something.
 * A list and not the rest, so that a new kind of reading never shows as a
 * change.
 */
export const CHANGES = [
  ...VALUES_CHANGED,
  "contract.*",
  "project.*",
  "environment.*",
  "organization.*",
  "grant.*",
  "role.*",
  "group.*",
  "team.*",
  "identity.*",
  "invitation.*",
  "credential.*",
  "requirement.*",
  "oidc_binding.*",
  "webhook.*",
  "membership.*",
  "security_control.changed",
  "security_control.reset",
  "capability.issued",
  "capability.revoked",
  "sync.target_created",
  "sync.target_updated",
  "sync.target_paused",
  "sync.target_resumed",
  "sync.target_disabled",
  "sync.target_revoked",
  "sync.connection_created",
  "sync.connection_credential_replaced",
  "sync.connection_revoked",
  "sync.import_allowance_created",
  "sync.import_allowance_revoked",
  "sync.move_handover",
  "sync.move_undone",
  "sync.github_app_registered",
  "sync.github_app_key_rotated",
  "sync.github_app_removed",
  "audit_export.*",
];

/** Whether an event is of the kind, for a server that cannot filter by it. */
export function isOfKind(kind: AuditKind, event: { eventType: string; decision: string }): boolean {
  if (kind === "") return true;
  if (kind === "refused") return event.decision === "deny";
  if (kind === "secrets") return event.eventType === "secret.disclosed" && event.decision !== "deny";
  return event.decision !== "deny" && CHANGES.some((t) => (t.endsWith(".*") ? event.eventType.startsWith(t.slice(0, -1)) : event.eventType === t));
}

/** A webhook's filter as the form shows it: the groups all of whose types it has, and the types left over. */
export function groupsOf(types: readonly string[]): { groups: string[]; rest: string[] } {
  const groups = WEBHOOK_GROUPS.filter((g) => g.types.every((t) => types.includes(t)));
  const covered = new Set(groups.flatMap((g) => g.types));
  return { groups: groups.map((g) => g.key), rest: types.filter((t) => !covered.has(t)) };
}
