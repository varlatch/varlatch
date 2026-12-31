// SPDX-License-Identifier: AGPL-3.0-or-later
import type { SecurityControlMode, SecurityControlName } from "@varlatch/protocol";
import { placeLabel, withoutTLS } from "../access/places";
import { CONTROL_LABEL, MODE_LABEL } from "../security-controls/words";

/**
 * Plain-English audit lines. Each event becomes an icon, a short title and a
 * sentence that follows the actor's name ("Dev Admin" + "revealed 2 secrets
 * in api / production"). Pure, so every event type is tested without
 * rendering. Names come from a resolver; when no name is known the sentence
 * falls back to a neutral noun, never to a raw ID.
 */

export type AuditEventLike = {
  eventId: string;
  eventType: string;
  occurredAt: string;
  decision: string;
  actorIdentityId?: string | null;
  credentialId?: string | null;
  /** The acting request's client, as the server summarized its User-Agent. */
  client?: string | null;
  action?: string | null;
  resource?: unknown;
  metadata?: unknown;
  authorization?: unknown;
  requestId?: string | null;
};

/** A sentence is text plus highlighted pieces: item names, places, people. */
export type Segment =
  | string
  | { kind: "mono"; text: string }
  | { kind: "place"; text: string }
  | { kind: "name"; text: string };

export type EventIcon =
  | "eye"
  | "file"
  | "shield"
  | "pencil"
  | "trash"
  | "rotate"
  | "user-plus"
  | "user"
  | "key"
  | "git"
  | "plug"
  | "upload"
  | "webhook"
  | "login"
  | "folder"
  | "layers"
  | "users"
  | "settings"
  | "alert"
  | "check"
  | "pause"
  | "play"
  | "mail"
  | "network"
  | "dot";

export interface Described {
  icon: EventIcon;
  /** Short heading for the detail panel, e.g. "Access denied". */
  title: string;
  segments: Segment[];
}

export interface NameResolver {
  identity(id: string | null | undefined): string | undefined;
  project(id: string | null | undefined): string | undefined;
  environment(id: string | null | undefined): { name: string; projectId: string } | undefined;
  connection(id: string | null | undefined): string | undefined;
  /** Destination label of a sync target, e.g. "GitHub Actions acme-org/api". */
  target(id: string | null | undefined): string | undefined;
  role(id: string | null | undefined): string | undefined;
  group(id: string | null | undefined): string | undefined;
}

export const emptyResolver: NameResolver = {
  identity: () => undefined,
  project: () => undefined,
  environment: () => undefined,
  connection: () => undefined,
  target: () => undefined,
  role: () => undefined,
  group: () => undefined,
};

type Rec = Record<string, unknown>;

function rec(v: unknown): Rec {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Rec) : {};
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

/** "A@ver,B@ver+old" -> ["A", "B"]. */
export function listedItems(meta: Rec): string[] {
  const raw = str(meta.items);
  if (!raw) return [];
  return raw
    .split(",")
    .map((entry) => entry.split("@")[0]!.trim())
    .filter(Boolean);
}

/** Readable names of actions, used in grants and denials. */
export const ACTION_LABELS: Record<string, string> = {
  "organization.read": "View the organization",
  "organization.manage": "Manage the organization",
  "project.read": "View projects",
  "project.manage": "Manage projects",
  "environment.read": "View environments",
  "environment.manage": "Manage environments",
  "config.metadata.read": "See item names",
  "config.value.read": "Read values",
  "config.value.write": "Write values",
  "secret.reveal": "Show secrets",
  "secret.use": "Use secrets",
  "capability.issue": "Issue capabilities for brokers",
  "entry-link.create": "Ask for values",
  "entry-link.create-open": "Ask anyone for values",
  "contract.read": "View the contract",
  "contract.submit": "Push contract revisions",
  "contract.activate": "Activate contract revisions",
  "identity.read": "View people and machines",
  "identity.manage": "Manage people and machines",
  "policy.read": "View access",
  "policy.manage": "Manage access",
  "audit.read": "Read the audit log",
  "config.sync.manage": "Manage integrations",
  "config.sync.import": "Move apps in",
};

const PLATFORM_LABELS: Record<string, string> = {
  "github-actions": "GitHub Actions",
  coolify: "Coolify",
  convex: "Convex",
};

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Item names when there are one or two of them, otherwise a count. */
function itemsPhrase(names: string[], noun: string, nouns = `${noun}s`): Segment[] {
  if (names.length === 0) return [nouns];
  if (names.length <= 2) {
    const out: Segment[] = [];
    names.forEach((n, i) => {
      if (i > 0) out.push(" and ");
      out.push({ kind: "mono", text: n });
    });
    return out;
  }
  return [plural(names.length, noun, nouns)];
}

/** "api / production", "api", or a neutral noun when nothing resolves. */
export function placeOf(resource: Rec, names: NameResolver): string | undefined {
  const env = names.environment(str(resource.environmentId));
  const projectId = str(resource.projectId) ?? env?.projectId;
  const project = names.project(projectId) ?? str(resource.projectSlug);
  const envName = env?.name ?? str(resource.environmentName);
  if (project && envName) return `${project} / ${envName}`;
  if (envName) return envName;
  return project;
}

function inPlace(resource: Rec, names: NameResolver, prep = "in"): Segment[] {
  const place = placeOf(resource, names);
  return place ? [` ${prep} `, { kind: "place", text: place }] : [];
}

function who(id: unknown, names: NameResolver, fallback = "an identity"): Segment {
  const name = names.identity(str(id));
  return name ? { kind: "name", text: name } : fallback;
}

/** Where a value was typed (ADR-0064), as the broker said: a page or an application; nothing for a host, as ever. */
function typedInto(metadata: Rec, names: NameResolver): Segment[] {
  const destination = str(metadata.destination);
  if (!destination || (metadata.destinationKind !== "web" && metadata.destinationKind !== "app")) return [];
  const insecure = withoutTLS(destination) || withoutTLS(str(metadata.topDestination) ?? "");
  return [
    metadata.destinationKind === "web" ? " at " : " in ",
    { kind: "mono", text: placeLabel(destination, (id) => names.identity(id) ?? "its machine") },
    ...(insecure ? [" (http: not encrypted)"] : []),
  ];
}

/** An action as it goes in a sentence: "view access"; one without words of its own keeps its name. */
function doing(action: string | null | undefined): Segment {
  const label = action ? ACTION_LABELS[action] : undefined;
  return label ? lower(label) : { kind: "mono", text: action ?? "do this" };
}

const ROLE_WORDS: Record<string, string> = { admin: "an admin", member: "a member", viewer: "a viewer" };

const lower = (label: string) => label.charAt(0).toLowerCase() + label.slice(1);

/** A protection as the Security page calls it; one this dashboard does not know keeps its name. */
const protection = (control: string): Segment => ({ kind: "name", text: control in CONTROL_LABEL ? `“${CONTROL_LABEL[control as SecurityControlName]}”` : control });
const setting = (mode: string): Segment => ({ kind: "name", text: MODE_LABEL[mode as SecurityControlMode] ?? mode });

/** Human summary of the decision recorded in `authorization`. */
export function authorizationSummary(event: AuditEventLike): string | undefined {
  const authz = rec(event.authorization);
  const denial = str(authz.denial);
  const action = event.action ?? "this action";
  if (event.decision === "deny") {
    if (denial === "no-grant") return `No grant covers ${action} here.`;
    if (denial === "requirement-failed") {
      const reqs = Array.isArray(authz.requirements) ? (authz.requirements as Rec[]) : [];
      const failed = reqs.find((r) => r.satisfied === false);
      const reason = str(failed?.reason);
      if (reason === "no-tailnet-context") return "A network rule applies and the request did not come from the tailnet.";
      if (reason === "tailnet-mismatch") return "A network rule applies and the request came from a different tailnet.";
      if (reason === "selector-mismatch") return "A network rule applies and the device does not match it.";
      return "A network rule was not met.";
    }
    const metaReason = str(rec(event.metadata).reason);
    if (metaReason) return `Refused: ${metaReason.replace(/[-_]/g, " ")}.`;
    return "The request was refused.";
  }
  if (event.decision === "allow") {
    const applied = Array.isArray(authz.applied) ? authz.applied.length : 0;
    const grants = Array.isArray(authz.grantIds) ? authz.grantIds.length : 0;
    const n = applied || grants;
    if (n > 0) return `Allowed by ${plural(n, "grant")}.`;
    if (str(authz.role)) return `Allowed as organization ${str(authz.role)}.`;
    return "Allowed.";
  }
  return undefined;
}

/**
 * The sentence for one event. Falls back to the event type itself for types
 * this dashboard does not know yet.
 */
export function describeEvent(event: AuditEventLike, names: NameResolver = emptyResolver): Described {
  const r = rec(event.resource);
  const m = rec(event.metadata);
  const t = event.eventType;
  const items = listedItems(m);
  const item = str(r.itemName);
  const target = names.target(str(r.targetId));
  const dest: Segment = target ? { kind: "name", text: target } : "an integration";

  // An OAuth connection's events (ADR-0062), under the types Platform Connections have.
  const oauthEvent = (icon: EventIcon, title: string, verb: string, after = "") => ({
    icon,
    title,
    segments: [
      verb,
      { kind: "mono" as const, text: item ?? "an item" },
      ...(str(m.account) ? [" of ", { kind: "name" as const, text: str(m.account)! }] : []),
      ...inPlace(r, names),
      ...(after ? [after] : []),
    ],
  });
  // Where its secrets go: named when it is made, changed and connected.
  const oauthHosts = str(m.endpointHosts) ? `, at ${str(m.endpointHosts)!.split(",").join(", ")}` : "";
  const oauthChecked = () => {
    const why = str(m.reason) ? `: ${str(m.reason)!.replace(/[-_]/g, " ")}` : "";
    switch (str(m.outcome)) {
      case "paused":
        return oauthEvent("pause", "OAuth connection paused", "paused ");
      case "resumed":
        return oauthEvent("play", "OAuth connection resumed", "resumed ");
      case "not-connected":
        return oauthEvent("alert", "OAuth connection not connected", "tried to connect ", why);
      case "needs-reconnect":
        return oauthEvent("alert", "OAuth connection needs a person", "could not refresh ", `${why}; it has to be connected again`);
      default:
        return oauthEvent("alert", "OAuth refresh failing", "could not refresh ", why);
    }
  };

  switch (t) {
    // ---- values and secrets
    case "value.written":
      return {
        icon: "pencil",
        // ADR-0061, ADR-0062: a seed of one-time codes, an OAuth connection.
        title: m.oauth === true ? (r.previousVersionId ? "OAuth connection changed" : "OAuth connection added") : m.totp === true ? "One-time code seed set" : r.previousVersionId ? "Value changed" : "Value set",
        segments: [m.oauth === true ? (r.previousVersionId ? "changed the OAuth connection " : "added the OAuth connection ") : m.totp === true ? "set the seed of " : r.previousVersionId ? "changed " : "set ", { kind: "mono", text: item ?? "an item" }, ...(str(m.entryLinkId) ? [" with a link"] : []), ...inPlace(r, names), ...(m.oauth === true && oauthHosts ? [oauthHosts] : [])],
      };
    case "value.deleted":
      return { icon: "trash", title: "Value removed", segments: ["removed ", { kind: "mono", text: item ?? "an item" }, ...inPlace(r, names, "from")] };
    case "value.rotation_started":
      return { icon: "rotate", title: "Rotation started", segments: ["started rotating ", { kind: "mono", text: item ?? "a secret" }, ...inPlace(r, names)] };
    case "value.rotation_completed":
      return { icon: "rotate", title: "Rotation finished", segments: ["finished rotating ", { kind: "mono", text: item ?? "a secret" }, ...inPlace(r, names)] };
    case "value.disclosed": {
      const mode = str(m.mode);
      const verb = mode === "reference-expansion" ? "read referenced " : "read ";
      const withheld = typeof m.withheld === "number" && m.withheld > 0 ? [`, ${m.withheld} withheld`] : [];
      // "export": read for an env file, which proves no file was saved (ADR-0053).
      const forExport = str(m.purpose) === "export" ? [" for export"] : [];
      return {
        icon: "file",
        title: forExport.length > 0 ? "Values read for export" : "Values read",
        segments: [verb, ...itemsPhrase(items, "value"), ...inPlace(r, names), ...forExport, ...withheld],
      };
    }
    case "secret.disclosed": {
      const forExport = str(m.purpose) === "export";
      return {
        icon: "eye",
        // ADR-0061: a disclosure that asked for seeds of one-time codes.
        title: forExport ? "Secrets read for export" : typeof m.totpSeeds === "number" ? "One-time code seed viewed" : "Secrets viewed",
        segments: [
          str(m.mode) === "strict-retrieval" ? "received " : forExport ? "read " : typeof m.totpSeeds === "number" ? "viewed the seed of " : "viewed ",
          ...itemsPhrase(items, "secret"),
          ...inPlace(r, names),
          ...(forExport ? [" for export"] : []),
        ],
      };
    }
    case "secret.validated":
    case "value.validated":
      return {
        icon: "check",
        title: "Values checked",
        segments: ["checked ", ...itemsPhrase(items, t === "secret.validated" ? "secret" : "value"), ...inPlace(r, names), " without disclosing them"],
      };

    // ---- access decisions
    case "authorization.denied":
      if (str(m.reason) === "exercise_only_credential") {
        return { icon: "shield", title: "Access denied", segments: ["wasn't allowed: its token is only for using secrets, not for this"] };
      }
      return { icon: "shield", title: "Access denied", segments: ["wasn't allowed to ", doing(event.action), ...inPlace(r, names, "in")] };
    case "authentication.failed":
      return {
        icon: "shield",
        title: "Sign-in failed",
        segments: [
          str(m.method) === "oidc"
            ? "failed to sign in with OIDC"
            : str(m.method) === "device-approval"
              ? "failed to confirm a CLI sign-in with a passkey"
              : str(m.method) === "passkey-confirmation"
                ? "failed to confirm a new passkey with a trusted one"
                : "failed to sign in",
          ...(str(m.reason) ? [` (${str(m.reason)!.replace(/[-_]/g, " ")})`] : []),
        ],
      };
    case "authentication.passkey_confirmed":
      return { icon: "key", title: "Passkey confirmed", segments: ["confirmed a new passkey with a trusted one, so it can approve"] };
    case "authentication.passkey_enrollment_started":
      return { icon: "key", title: "Passkey enrollment", segments: ["started adding a passkey"] };
    // ---- device sign-in (a CLI signs in after a person approves its code)
    case "authentication.device_requested":
      return { icon: "login", title: "CLI sign-in requested", segments: ["a CLI asked to sign in with a code"] };
    case "authentication.device_approved":
      return { icon: "login", title: "CLI sign-in approved", segments: ["approved a CLI sign-in with a passkey"] };
    case "authentication.device_denied":
      return { icon: "shield", title: "CLI sign-in denied", segments: ["denied a CLI sign-in"] };
    case "authentication.device_collected":
      return { icon: "key", title: "CLI signed in", segments: ["signed in a CLI with an approved code"] };
    case "authentication.device_code_rejected":
      return { icon: "shield", title: "Wrong sign-in code", segments: ["entered a sign-in code that matches no pending sign-in"] };
    case "authentication.device_code_locked":
      return {
        icon: "alert",
        title: "Sign-in code entry paused",
        segments: [
          str(m.scope) === "global"
            ? "reached the limit of wrong sign-in codes for everyone; code entry is paused"
            : str(m.scope) === "peer"
              ? "reached the limit of wrong sign-in codes from one address; code entry from it is paused"
              : "entered too many wrong sign-in codes; their code entry is paused",
        ],
      };
    case "capability.issued":
      // A link to enter a value with (ADR-0063).
      if (str(r.entryLinkId)) {
        return {
          icon: "key",
          title: "Entry link made",
          segments: [
            "asked ",
            str(m.identityId) ? who(m.identityId, names, "a person") : m.entryLink === "anyone" ? "anyone with a link" : "a member",
            m.replace === true ? " to replace " : " for ",
            { kind: "mono", text: item ?? "a secret" },
            ...inPlace(r, names),
          ],
        };
      }
      return {
        icon: "key",
        title: "Capability issued",
        segments: [
          "let ",
          who(r.agentIdentityId, names, "an agent"),
          " use ",
          ...itemsPhrase(items, "secret"),
          // Issued for another broker (ADR-0060).
          ...(str(r.brokerIdentityId) ? [" through ", who(r.brokerIdentityId, names, "a broker")] : []),
          ...(m.singleUse === true ? [" once"] : []),
          ...inPlace(r, names),
        ],
      };
    case "capability.exercised":
      return {
        icon: "key",
        title: "Capability used",
        segments: [typeof m.oauthTokens === "string" ? "got an access token, using " : typeof m.oneTimeCodes === "string" ? "got a one-time code, using " : "used ", ...itemsPhrase(items, "secret"), " for ", who(r.agentIdentityId, names, "an agent"), ...typedInto(m, names), ...inPlace(r, names)],
      };
    case "capability.denied":
      if (str(r.entryLinkId)) {
        return { icon: "shield", title: "Entry refused", segments: ["was refused to enter ", { kind: "mono", text: item ?? "a secret" }, " with a link", ...inPlace(r, names)] };
      }
      return { icon: "shield", title: "Capability refused", segments: ["was refused a capability use", ...typedInto(m, names), ...inPlace(r, names)] };
    case "capability.revoked":
      if (str(r.entryLinkId)) {
        // It ended with the credential that made it, which was revoked.
        const ended = str(m.reason) === "credential-ended";
        return {
          icon: "trash",
          title: ended ? "Entry link ended" : "Entry link cancelled",
          segments: [ended ? "ended, by revoking what made it, the link to enter " : "cancelled the link to enter ", { kind: "mono", text: item ?? "a secret" }, ...inPlace(r, names)],
        };
      }
      return { icon: "trash", title: "Capability revoked", segments: ["revoked a capability", ...inPlace(r, names)] };
    case "credential.issued": {
      const kind = str(m.kind);
      const self = str(r.identityId) === event.actorIdentityId;
      return {
        icon: "key",
        title: self ? "Signed in" : "Token made",
        segments: self
          ? [`signed in${kind ? ` (${kind === "cli" ? "CLI" : kind})` : ""}`]
          : ["made a token for ", who(r.identityId, names)],
      };
    }
    case "credential.revoked": {
      const self = str(r.identityId) === event.actorIdentityId;
      return {
        icon: "trash",
        title: "Credential revoked",
        segments: self ? ["revoked one of their credentials"] : ["revoked a credential of ", who(r.identityId, names)],
      };
    }

    // ---- grants, roles, groups
    case "grant.created": {
      const role = names.role(str(m.roleId));
      const actions = (str(m.actions) ?? "").split(",").filter(Boolean);
      const what: Segment[] = role
        ? ["the role ", { kind: "name", text: role }]
        : actions.length > 0 && actions.length <= 2
          ? [`the right to ${actions.map((a) => lower(ACTION_LABELS[a] ?? a)).join(" and ")}`]
          : [plural(actions.length, "permission")];
      const subject = r.subjectGroupId ? { kind: "name" as const, text: names.group(str(r.subjectGroupId)) ?? "a group" } : who(r.subjectIdentityId, names);
      return { icon: "user-plus", title: m.replaces ? "Access changed" : "Access given", segments: ["gave ", subject, " ", ...what] };
    }
    case "grant.revoked":
      return { icon: "trash", title: "Access ended", segments: [m.replacedBy ? "changed what someone may do" : "ended an access"] };
    case "role.created":
      return { icon: "users", title: "Role created", segments: ["created role ", { kind: "name", text: str(m.name) ?? names.role(str(r.roleId)) ?? "a role" }] };
    case "role.updated":
      return { icon: "users", title: "Role updated", segments: ["updated role ", { kind: "name", text: str(m.newName) ?? names.role(str(r.roleId)) ?? "a role" }] };
    case "role.deleted":
      return { icon: "trash", title: "Role deleted", segments: ["deleted a role"] };
    case "group.created":
    case "team.created":
      return { icon: "users", title: `${cap(t.split(".")[0]!)} created`, segments: [`created ${t.split(".")[0]} `, { kind: "name", text: str(m.name) ?? "a group" }] };
    case "group.updated":
    case "team.updated":
      return { icon: "users", title: `${cap(t.split(".")[0]!)} renamed`, segments: [`renamed ${t.split(".")[0]} `, { kind: "name", text: str(m.oldName) ?? "" }, " to ", { kind: "name", text: str(m.newName) ?? "" }] };
    case "group.deleted":
    case "team.deleted":
      return { icon: "trash", title: `${cap(t.split(".")[0]!)} deleted`, segments: [`deleted a ${t.split(".")[0]}`] };
    case "group.member_added":
    case "team.member_added":
      return {
        icon: "user-plus",
        title: "Member added",
        segments: ["added ", who(r.identityId, names), ` to ${t.split(".")[0]} `, { kind: "name", text: names.group(str(r.groupId)) ?? t.split(".")[0]! }],
      };
    case "group.member_removed":
    case "team.member_removed":
      return {
        icon: "user",
        title: "Member removed",
        segments: ["removed ", who(r.identityId, names), ` from ${t.split(".")[0]} `, { kind: "name", text: names.group(str(r.groupId)) ?? t.split(".")[0]! }],
      };
    case "team.project_added":
      return { icon: "folder", title: "Team project added", segments: ["gave team ", { kind: "name", text: names.group(str(r.groupId)) ?? "a team" }, " project ", { kind: "place", text: names.project(str(r.projectId)) ?? "a project" }] };
    case "team.project_removed":
      return { icon: "folder", title: "Team project removed", segments: ["removed project ", { kind: "place", text: names.project(str(r.projectId)) ?? "a project" }, " from team ", { kind: "name", text: names.group(str(r.groupId)) ?? "a team" }] };
    case "requirement.created":
      return { icon: "network", title: "Network rule added", segments: ["added a network rule", ...(str(m.tailnet) ? [" for tailnet ", { kind: "mono" as const, text: str(m.tailnet)! }] : [])] };
    case "requirement.updated":
      return { icon: "network", title: "Network rule changed", segments: ["changed a network rule"] };
    case "requirement.revoked":
      return { icon: "trash", title: "Network rule removed", segments: ["removed a network rule"] };

    // ---- identities and invitations
    case "identity.created":
      return { icon: "user-plus", title: "Identity created", segments: [`created ${str(m.kind) ? `${str(m.kind)} ` : ""}identity `, who(r.identityId, names)] };
    case "identity.renamed":
      return { icon: "user", title: "Identity renamed", segments: ["renamed ", { kind: "name", text: str(m.previousName) ?? "an identity" }, " to ", { kind: "name", text: str(m.name) ?? "" }] };
    case "identity.retired":
      return { icon: "user", title: "Identity retired", segments: ["retired ", who(r.identityId, names)] };
    case "identity.reactivated":
      return { icon: "user", title: "Identity reactivated", segments: ["reactivated ", who(r.identityId, names)] };
    case "identity.profile_updated":
      return { icon: "user", title: "Profile updated", segments: ["updated their profile"] };
    case "invitation.issued":
      return { icon: "mail", title: "Invitation sent", segments: ["invited ", { kind: "name", text: str(m.inviteeName) ?? "someone" }, ...(str(m.role) ? [` as ${str(m.role)}`] : [])] };
    case "invitation.revoked":
      return { icon: "trash", title: "Invitation revoked", segments: ["revoked the invitation for ", { kind: "name", text: str(m.inviteeName) ?? "someone" }] };
    case "invitation.accepted":
      return { icon: "user-plus", title: "Invitation accepted", segments: ["joined through an invitation"] };
    case "invitation.group_skipped": {
      const why =
        m.reason === "group-deleted"
          ? "it was deleted"
          : m.reason === "inviter-not-authorized"
            ? "the inviter may no longer add members to it"
            : m.reason === "approval-required"
              ? "admin step-up asks an approval for each join"
              : null;
      const kind = str(m.kind) ?? "group";
      return {
        icon: "user",
        title: "Invited into a group, not added",
        segments: [`was not added to ${kind} `, { kind: "name", text: names.group(str(r.groupId)) ?? kind }, ...(why ? [`: ${why}`] : [])],
      };
    }
    case "oidc_binding.created":
      return { icon: "key", title: "OIDC sign-in added", segments: ["let ", who(r.identityId, names), m.exerciseOnly === true ? " use capabilities, and nothing else, with OIDC" : " sign in with OIDC", ...(str(m.issuer) ? [" from ", { kind: "mono" as const, text: str(m.issuer)! }] : [])] };
    case "oidc_binding.revoked":
      return { icon: "trash", title: "OIDC sign-in removed", segments: ["removed an OIDC sign-in from ", who(r.identityId, names)] };

    case "membership.role_changed":
      return {
        icon: "users",
        title: "Role changed",
        segments: ["made ", who(r.identityId, names, "someone"), ` ${ROLE_WORDS[str(m.role) ?? ""] ?? str(m.role) ?? "something else"}`, ...(str(m.previousRole) ? [` (was ${str(m.previousRole)})`] : [])],
      };
    case "membership.removed":
      return str(r.identityId) !== undefined && str(r.identityId) === event.actorIdentityId
        ? { icon: "user", title: "Left the organization", segments: ["left the organization"] }
        : { icon: "user", title: "Person removed", segments: ["removed ", who(r.identityId, names, "someone"), " from the organization"] };
    case "credential.activated":
      return { icon: "key", title: "Sign-in renewed", segments: ["started using a renewed sign-in"] };
    case "setup.grant_rejected":
      return { icon: "alert", title: "Enrollment refused", segments: ["was refused: the invitation or setup link was used, has ended or was never valid"] };
    case "exposure.revocation_confirmed":
      return {
        icon: "check",
        title: "Old secret confirmed revoked",
        segments: ["confirmed that the old ", { kind: "mono", text: str(r.itemName) ?? "secret" }, " was revoked at its provider, after ", who(r.identityId, names, "someone"), " had received it"],
      };

    // ---- projects, environments, contracts
    case "organization.deletion_scheduled":
      return { icon: "trash", title: "Deletion of the organization scheduled", segments: ["scheduled the deletion of the organization"] };
    case "organization.deletion_approved":
      return { icon: "trash", title: "Deletion of the organization approved", segments: ["approved the deletion of the organization"] };
    case "organization.deletion_cancelled":
      return { icon: "settings", title: "Deletion of the organization cancelled", segments: ["cancelled the deletion of the organization"] };
    case "audit_tombstone.reader_removed":
      return { icon: "user", title: "Reader of the deletion record removed", segments: ["stopped ", who(r.identityId, names, "someone"), " from reading the record kept after the deletion"] };
    case "outbound.refused":
      return {
        icon: "alert",
        title: "Address refused",
        segments: ["was refused a connection to ", { kind: "mono", text: str(m.host) ?? "an address" }, " by this server's rules for outgoing connections", ...(typeof m.suppressed === "number" ? [` (and ${m.suppressed} more like it)`] : [])],
      };
    case "organization.created":
      return { icon: "settings", title: "Organization created", segments: ["created the organization"] };
    case "organization.frozen":
      return { icon: "shield", title: "Organization frozen", segments: ["froze the organization"] };
    case "organization.unfrozen":
      return { icon: "shield", title: "Freeze lifted", segments: ["lifted the freeze"] };
    case "organization.renamed":
      return { icon: "settings", title: "Organization renamed", segments: ["renamed the organization to ", { kind: "name", text: str(m.name) ?? "" }] };
    // ---- security controls (ADR-0054)
    case "security_control.changed": {
      const control = str(m.control) ?? str(r.control) ?? "a security control";
      const to = str(m.toMode);
      const from = str(m.fromMode);
      return {
        icon: "shield",
        title: m.loosened === true ? "Protection weakened" : "Protection changed",
        segments: [
          "changed the protection ",
          protection(control),
          ...(from && to && from !== to ? [" from ", setting(from), " to ", setting(to)] : []),
          ...(from && to && from === to ? [" (only the number of days)"] : []),
          ...(m.loosened === true ? [", approved with a passkey"] : []),
        ],
      };
    }
    case "security_control.reset": {
      const control = str(m.control) ?? str(r.control) ?? "a security control";
      const closed = typeof m.approvalsClosed === "number" ? m.approvalsClosed : 0;
      return {
        icon: "shield",
        title: "Protection turned off from the server",
        segments: [
          "turned off the protection ",
          protection(control),
          " (by whoever runs this server)",
          ...(closed > 0 ? [`, closing ${closed} pending approval${closed === 1 ? "" : "s"}`] : []),
        ],
      };
    }
    case "security_control.would_block": {
      // An hour's summary of what a control in report mode would have done
      // (ADR-0054 Decision 9); the actor is whose attempts were counted.
      const control = str(m.control) ?? str(r.control) ?? "a security control";
      const count = typeof m.count === "number" ? m.count : 0;
      return {
        icon: "shield",
        title: "Counted, not stopped",
        segments: [
          `would have been stopped ${count === 1 ? "once" : `${count} times`} by `,
          protection(control),
          ...(str(m.operation) ? [" doing ", { kind: "mono" as const, text: str(m.operation)! }] : []),
          ...(str(m.reason) ? [` (${str(m.reason)})`] : []),
        ],
      };
    }
    case "project.created":
      return { icon: "folder", title: "Project created", segments: ["created project ", { kind: "place", text: str(r.projectSlug) ?? names.project(str(r.projectId)) ?? "a project" }] };
    case "project.deleted":
      return { icon: "trash", title: "Project deleted", segments: ["deleted project ", { kind: "place", text: str(m.name) ?? str(r.projectSlug) ?? "a project" }] };
    case "project.renamed":
      return { icon: "folder", title: "Project renamed", segments: ["renamed project ", { kind: "place", text: str(r.projectSlug) ?? "a project" }, " to ", { kind: "name", text: str(m.name) ?? "" }] };
    case "environment.created":
      return { icon: "layers", title: "Environment created", segments: ["created environment ", ...placeSegment(r, names)] };
    case "environment.deleted":
      return { icon: "trash", title: "Environment deleted", segments: ["deleted environment ", ...placeSegment(r, names)] };
    case "contract.revision_pushed":
      return {
        icon: "git",
        title: "Contract revision pushed",
        segments: [
          "pushed a contract revision",
          ...inPlace(r, names, "for"),
          ...(typeof m.itemCount === "number" ? [` (${plural(m.itemCount, "item")})`] : []),
        ],
      };
    case "contract.activated":
      return {
        icon: "check",
        title: "Contract activated",
        segments: ["activated a contract revision", ...inPlace(r, names, "for"), ...(m.securityRelevant ? [" with security-relevant changes"] : [])],
      };

    // ---- integrations
    case "sync.connection_created":
      if (m.connection === "oauth") return oauthEvent("plug", "OAuth connection connected", "connected ", oauthHosts);
      return {
        icon: "plug",
        title: "Connection created",
        segments: ["connected ", PLATFORM_LABELS[str(m.platform) ?? ""] ?? "a platform", ...(str(m.baseIdentity) ? [" ", { kind: "mono" as const, text: str(m.baseIdentity)! }] : [])],
      };
    case "sync.connection_checked": {
      if (m.connection === "oauth") return oauthChecked();
      const status = str(m.status);
      const where = str(m.destination) ?? str(m.baseIdentity);
      return {
        icon: status === "ok" ? "check" : "alert",
        title: "Access checked",
        segments: [
          "checked access to ",
          PLATFORM_LABELS[str(m.platform) ?? ""] ?? "a platform",
          ...(where ? [" ", { kind: "mono" as const, text: where }] : []),
          ...(status && status !== "ok" ? [`: ${status.replace(/-/g, " ")}`] : []),
        ],
      };
    }
    case "sync.destinations_listed": {
      const status = str(m.status);
      const count = typeof m.count === "number" ? m.count : null;
      return {
        icon: status === "ok" ? "plug" : "alert",
        title: "Destinations listed",
        segments: [
          "listed what ",
          PLATFORM_LABELS[str(m.platform) ?? ""] ?? "a platform",
          ...(str(m.baseIdentity) ? [" ", { kind: "mono" as const, text: str(m.baseIdentity)! }] : []),
          " lets the credential see",
          ...(status && status !== "ok"
            ? [`: ${status.replace(/-/g, " ")}`]
            : count !== null
              ? [` (${count}${m.truncated === true ? "+" : ""})`]
              : []),
        ],
      };
    }
    case "sync.connection_credential_replaced":
      if (m.connection === "oauth")
        return str(m.outcome) === "refreshed"
          ? oauthEvent("rotate", "OAuth access token refreshed", "refreshed ")
          : oauthEvent("plug", "OAuth connection connected again", "connected ", `${m.accountChanged === true ? " to another account" : " again"}${oauthHosts}`);
      return { icon: "key", title: "Credential replaced", segments: ["replaced the credential of ", { kind: "name", text: names.connection(str(r.connectionId)) ?? "a connection" }] };
    case "sync.connection_revoked":
      if (m.connection === "oauth") return oauthEvent("trash", "OAuth connection disconnected", "disconnected ", str(m.atProvider) === "revoked" ? ", and revoked its tokens" : "");
      return { icon: "trash", title: "Connection revoked", segments: ["revoked connection ", { kind: "name", text: names.connection(str(r.connectionId)) ?? "a connection" }] };
    case "sync.github_app_registered": {
      const imported = str(m.via) === "import";
      return {
        icon: "plug",
        title: imported ? "GitHub App imported" : "GitHub App registered",
        segments: [imported ? "imported the GitHub App " : "registered the GitHub App ", { kind: "mono", text: str(m.slug) ?? "an App" }, ...(str(m.owner) ? [" on ", { kind: "mono" as const, text: str(m.owner)! }] : [])],
      };
    }
    case "sync.github_app_key_rotated": {
      const count = (str(m.reauthorizedTargets) ?? "").split(",").filter(Boolean).length;
      return {
        icon: "rotate",
        title: "GitHub App key rotated",
        segments: [
          "rotated the key of the GitHub App ",
          { kind: "mono", text: str(m.slug) ?? "an App" },
          `, re-authorizing ${count} integration${count === 1 ? "" : "s"}`,
        ],
      };
    }
    case "sync.github_app_removed": {
      const count = (str(m.revokedConnections) ?? "").split(",").filter(Boolean).length;
      return {
        icon: "trash",
        title: "GitHub App removed",
        segments: [
          "removed the GitHub App ",
          { kind: "mono", text: str(m.slug) ?? "an App" },
          `, revoking ${count} connection${count === 1 ? "" : "s"}`,
        ],
      };
    }
    case "sync.github_app_installations_listed": {
      const status = str(m.status);
      const count = typeof m.count === "number" ? m.count : null;
      return {
        icon: status === "ok" ? "plug" : "alert",
        title: "GitHub App installations listed",
        segments: [
          "listed where the GitHub App is installed",
          ...(status === "ok" && count !== null ? [`: ${count} installation${count === 1 ? "" : "s"}`] : []),
          ...(status && status !== "ok" ? [`: ${status.replace(/-/g, " ")}`] : []),
        ],
      };
    }
    case "sync.github_app_registration_abandoned":
      return {
        icon: "alert",
        title: "GitHub App registration abandoned",
        segments: [
          "deleted the key of the pending GitHub App ",
          { kind: "mono", text: str(m.slug) ?? "an App" },
          str(m.reason) === "discarded"
            ? ": discarded before it was attached"
            : str(m.reason) === "machine-credential"
              ? ": a machine credential cannot approve attaching it"
              : ": not attached within the hour",
        ],
      };
    case "sync.github_app_registration_refused":
      return {
        icon: "alert",
        title: "GitHub App refused",
        segments: [
          "refused the GitHub App ",
          { kind: "mono", text: str(m.slug) ?? "an App" },
          ...(str(m.reason) === "owner-mismatch" && str(m.owner) && str(m.account)
            ? [": GitHub created it on ", { kind: "mono" as const, text: str(m.owner)! }, ", not on ", { kind: "mono" as const, text: str(m.account)! }]
            : str(m.reason) === "organization-has-app"
              ? [": the organization already had one"]
              : str(m.reason) === "app-in-use"
                ? [": another organization uses it"]
                : []),
        ],
      };
    case "sync.platform_values_read": {
      // Moving an app in: Coolify's variables read with a Connection's
      // credential. Counts only, never a value.
      const rows = typeof m.rows === "number" ? m.rows : null;
      const failed = str(m.outcome) === "failed";
      return {
        icon: "eye",
        title: "Platform values read",
        segments: [
          failed ? "tried to read the variables of " : `read ${rows === null ? "the" : plural(rows, "variable")} of `,
          { kind: "mono", text: str(m.destination) ?? "an application" },
          " in Coolify",
          ...(names.connection(str(r.connectionId)) ? [" through ", { kind: "name" as const, text: names.connection(str(r.connectionId))! }] : []),
          ...inPlace(r, names, "to move into"),
          ...(failed && str(m.reason) ? [`: ${str(m.reason)!.replace(/-/g, " ")}`] : []),
        ],
      };
    }
    case "sync.move_planned": {
      const adopted = typeof m.adopted === "number" ? m.adopted : 0;
      const excluded = typeof m.excluded === "number" ? m.excluded : 0;
      return {
        icon: "layers",
        title: "Move planned",
        segments: [
          "planned moving ",
          { kind: "mono", text: str(m.destination) ?? "a Coolify application" },
          " into ",
          ...(str(m.environmentName) ? [{ kind: "mono" as const, text: str(m.environmentName)! }, " of "] : []),
          names.project(str(r.projectId)) ? { kind: "place", text: names.project(str(r.projectId))! } : "a project",
          `: ${adopted} to take over, ${excluded} left in Coolify`,
          ...(str(r.allowanceId) ? [", through an import allowance"] : []),
        ],
      };
    }
    case "sync.move_handover": {
      const adopted = typeof m.adopted === "number" ? m.adopted : 0;
      return {
        icon: "check",
        title: "Move handed over",
        segments: [
          "moved ",
          { kind: "mono", text: str(m.destination) ?? "a Coolify application" },
          " in as ",
          ...(str(m.environmentName) ? [{ kind: "mono" as const, text: str(m.environmentName)! }, " of "] : ["a new environment of "]),
          names.project(str(r.projectId)) ? { kind: "place", text: names.project(str(r.projectId))! } : "a project",
          `: ${plural(adopted, "Secret")}, and an integration that keeps the application in step`,
          ...(str(r.allowanceId) ? [", through an import allowance"] : []),
        ],
      };
    }
    case "sync.move_invalidated":
      return {
        icon: "alert",
        title: "Move invalidated",
        segments: [
          "handed over a move",
          ...inPlace(r, names, "into"),
          ", which was invalidated instead",
          ...(str(m.reason) ? [`: ${str(m.reason)!.replace(/-/g, " ")}`] : []),
        ],
      };
    case "sync.move_undone": {
      const count = (k: string) => (typeof m[k] === "number" ? (m[k] as number) : 0);
      return {
        icon: "rotate",
        title: "Move undone",
        segments: [
          "undid a move",
          ...inPlace(r, names, "into"),
          `: its integration revoked, ${count("removed")} removed, ${count("kept")} kept, ${count("absent")} already gone`,
        ],
      };
    }
    case "sync.move_discarded":
      return { icon: "trash", title: "Move discarded", segments: ["discarded a move", ...inPlace(r, names, "into"), " that was not handed over"] };
    case "sync.move_expired":
      return { icon: "trash", title: "Move expired", segments: ["a move", ...inPlace(r, names, "into"), " expired after 30 days"] };
    case "sync.import_allowance_created":
      return {
        icon: "shield",
        title: "Import allowance created",
        segments: [
          "allowed moving ",
          { kind: "mono", text: str(m.applicationUuid) ?? "a Coolify application" },
          " into ",
          ...(str(m.environmentName) ? [{ kind: "mono" as const, text: str(m.environmentName)! }, " of "] : []),
          names.project(str(r.projectId)) ? { kind: "place", text: names.project(str(r.projectId))! } : "a project",
          " once",
        ],
      };
    case "sync.import_allowance_revoked":
      return { icon: "trash", title: "Import allowance revoked", segments: ["revoked an import allowance", ...inPlace(r, names, "for")] };
    case "sync.import_allowance_consumed":
      return { icon: "check", title: "Import allowance used", segments: ["used an import allowance", ...inPlace(r, names, "for")] };
    case "sync.target_created":
      return { icon: "upload", title: "Integration added", segments: ["added an integration", ...inPlace(r, names, "from"), ...(str(m.destination) ? [" to ", { kind: "mono" as const, text: str(m.destination)! }] : [])] };
    case "sync.target_updated":
      return { icon: "upload", title: "Integration changed", segments: ["changed ", dest, ...inPlace(r, names, "for")] };
    case "sync.target_paused":
      return { icon: "pause", title: "Integration paused", segments: ["paused ", dest, ...inPlace(r, names, "for")] };
    case "sync.target_resumed":
      // A credential replacement resumes the integrations the old credential stopped (#57).
      return {
        icon: "play",
        title: "Integration resumed",
        segments: ["resumed ", dest, ...inPlace(r, names, "for"), ...(str(m.cause) === "credential_replaced" ? [" after the credential was replaced"] : [])],
      };
    case "sync.target_revoked":
      return { icon: "trash", title: "Integration revoked", segments: ["revoked ", dest, ...inPlace(r, names, "for")] };
    case "sync.target_disabled":
      return { icon: "alert", title: "Integration stopped", segments: ["stopped ", dest, " after repeated failures"] };
    case "sync.values_decrypted":
      return { icon: "file", title: "Values prepared for push", segments: ["prepared ", ...itemsPhrase(items, "value"), ...inPlace(r, names, "from"), " for ", dest] };
    case "sync.push_attempted":
      return {
        icon: "upload",
        title: "Push started",
        segments: [
          "started pushing ",
          ...itemsPhrase(items, "value"),
          ...inPlace(r, names, "from"),
          " to ",
          target ? dest : str(m.destination) ? { kind: "mono", text: str(m.destination)! } : dest,
        ],
      };
    case "sync.drift_detected": {
      // Names that differed from what Varlatch last wrote, found by a
      // repair before it put them back (ADR-0050). Usually a change made
      // on the platform; the event says what was observed, not who did it.
      const count = typeof m.count === "number" ? m.count : 0;
      const kinds = [
        str(m.changed) ? `changed: ${str(m.changed)}` : "",
        str(m.removed) ? `removed: ${str(m.removed)}` : "",
        str(m.recreated) ? `back after deletion: ${str(m.recreated)}` : "",
      ].filter(Boolean);
      return {
        icon: "alert",
        title: "Drift detected",
        segments: [
          `found ${plural(count, "name")} that differed from what Varlatch last wrote to `,
          target ? dest : str(m.destination) ? { kind: "mono", text: str(m.destination)! } : dest,
          ...(kinds.length > 0 ? [` (${kinds.join("; ")})`] : []),
        ],
      };
    }
    case "sync.push_result": {
      const failed = typeof m.failed === "number" ? m.failed : 0;
      const written = typeof m.written === "number" ? m.written : 0;
      return {
        icon: failed > 0 ? "alert" : "check",
        title: failed > 0 ? "Push degraded" : "Push finished",
        segments: [failed > 0 ? `pushed ${written}, ${failed} failed, to ` : `pushed ${plural(written, "value")} to `, dest],
      };
    }

    // ---- webhooks and installation
    case "webhook.created":
      return { icon: "webhook", title: "Webhook added", segments: ["added a webhook", ...(str(m.url) ? [" ", { kind: "mono" as const, text: str(m.url)! }] : [])] };
    case "webhook.updated":
      return { icon: "webhook", title: "Webhook changed", segments: ["changed a webhook"] };
    case "webhook.revoked":
      return { icon: "trash", title: "Webhook removed", segments: ["removed a webhook"] };
    case "bootstrap.completed":
      return { icon: "login", title: "Installation bootstrapped", segments: ["set up this installation"] };
    case "recovery.completed":
      return { icon: "login", title: "Recovery completed", segments: ["recovered access"] };
    // ---- upgrades (ADR-0065): the host's, and those asked for in the web app
    case "installation.upgraded": {
      const src = str(m.source);
      const how = src === "web" ? ", as asked in the web app" : src === "launcher" ? " via the container launcher" : " on the host";
      return {
        icon: "upload",
        title: "Varlatch upgraded",
        segments: [`upgraded Varlatch from ${str(m.from) ?? "?"} to ${str(m.to) ?? "?"}`, how],
      };
    }
    case "installation.upgrade_requested":
      return {
        icon: "upload",
        title: "Upgrade requested",
        segments: [
          str(m.source) === "upload"
            ? `uploaded and requested an offline upgrade from ${str(m.from) ?? "?"} to ${str(m.to) ?? "?"}, approved with a passkey`
            : `asked the host to upgrade Varlatch from ${str(m.from) ?? "?"} to ${str(m.to) ?? "?"}, approved with a passkey`,
        ],
      };
    case "installation.upgrade_uploaded":
      return {
        icon: "upload",
        title: "Release uploaded offline",
        segments: [`uploaded release ${str(m.to) ?? "?"} for an offline upgrade from ${str(m.from) ?? "?"}`],
      };
    case "installation.security_floor_raised":
      return {
        icon: "shield",
        title: "Security floor raised",
        segments: [`raised the launcher security floor from ${str(m.from) ?? "?"} to ${str(m.to) ?? "?"} on release ${str(m.release) ?? "?"}`],
      };
    case "installation.trust_updated":
      return {
        icon: "shield",
        title: "Trust root updated",
        segments: [`updated Sigstore TUF trust root from v${String(m.oldVersion ?? "?")} to v${String(m.newVersion ?? "?")}`],
      };
    case "installation.trust_update_refused":
      return {
        icon: "alert",
        title: "Trust root update refused",
        segments: [`refused Sigstore TUF trust update from v${String(m.oldVersion ?? "?")}: ${str(m.reason) ?? "verification failed"}`],
      };
    case "installation.upgrade_confirmed":
      return { icon: "upload", title: "Irreversible upgrade confirmed", segments: [`confirmed the irreversible upgrade from ${str(m.from) ?? "?"} to ${str(m.to) ?? "?"} with a second passkey approval after pre-flight backup`] };
    case "installation.upgrade_plan_approved": {
      const steps = Array.isArray(m.steps) ? m.steps.length : "?";
      return { icon: "upload", title: "Upgrade through several releases approved", segments: [`approved the upgrade from ${str(m.from) ?? "?"} to ${str(m.to) ?? "?"} in ${steps} steps`] };
    }
    case "installation.upgrade_plan_ended": {
      const upgrade = `the upgrade from ${str(m.from) ?? "?"} to ${str(m.to) ?? "?"}`;
      const reached = `${String(m.reached ?? "?")} of ${String(m.steps ?? "?")} steps`;
      switch (str(m.outcome)) {
        case "done":
          return { icon: "upload", title: "Upgrade through several releases done", segments: [`finished ${upgrade}, ${reached}`] };
        case "cancelled":
          return { icon: "pause", title: "Upgrade through several releases cancelled", segments: [`ended ${upgrade} after ${reached}`] };
        case "expired":
          return { icon: "pause", title: "Upgrade through several releases expired", segments: [`${upgrade} ended after ${reached}: its approval lasts two hours`] };
        default:
          return { icon: "alert", title: "Upgrade through several releases stopped", segments: [`${upgrade} stopped after ${reached}: ${str(m.detail) ?? (str(m.reason) ?? "unknown").replace(/-/g, " ")}`] };
      }
    }
    case "installation.upgrade_cancelled":
      return str(m.reason) === "expired"
        ? { icon: "pause", title: "Upgrade request expired", segments: [`the request to upgrade to ${str(m.to) ?? "?"} expired before the host took it`] }
        : { icon: "pause", title: "Upgrade request cancelled", segments: [`cancelled the request to upgrade to ${str(m.to) ?? "?"}`] };
    case "installation.upgrade_cancel_too_late":
      return { icon: "alert", title: "Too late to cancel", segments: [`tried to cancel the upgrade to ${str(m.to) ?? "?"}, which the host had taken`] };
    case "installation.upgrade_refused":
      return { icon: "alert", title: "Upgrade refused by the host", segments: [`the host refused the upgrade to ${str(m.to) ?? "?"}: ${(str(m.reason) ?? "").replace(/-/g, " ")}`] };
    case "installation.upgrade_backup_verified": {
      const passed = str(m.result) === "passed";
      return {
        icon: passed ? "upload" : "alert",
        title: passed ? "Pre-upgrade backup verified" : "Pre-upgrade backup not verified",
        segments: [
          passed
            ? "checked the pre-upgrade archive's hosted copy with the read credential pasted for the upgrade"
            : "could not check the pre-upgrade archive's hosted copy with the read credential pasted for the upgrade, so the upgrade stopped before Varlatch did",
        ],
      };
    }
    case "installation.upgrade_undone":
      return { icon: "rotate", title: "Upgrade undone", segments: [`a health check of ${str(m.to) ?? "?"} failed, so the host went back to ${str(m.from) ?? "?"}`] };
    // ---- the offline watcher (ADR-0072 Decision 7): the host's own, one per change
    case "installation.watcher_paired":
      return { icon: "plug", title: "Watcher paired", segments: [`this host was paired with the watcher service (generation ${typeof m.generation === "number" ? m.generation : "?"})`] };
    case "installation.watcher_unpaired":
      return { icon: "pause", title: "Watcher unpaired", segments: ["this host was unpaired from the watcher service: no heartbeat is sent"] };
    case "installation.watcher_pair_again":
      return { icon: "alert", title: "Watcher needs pairing again", segments: [`the watcher service ended this host's credential (${str(m.code) ?? "?"}): pair the host again`] };
    case "installation.watcher_watched":
      return { icon: "check", title: "Being watched", segments: ["the watcher service is watching this server"] };
    case "installation.watcher_suspended":
      return { icon: "pause", title: "Watching suspended", segments: [str(m.reason) || "the watcher service suspended monitoring"] };
    case "installation.watcher_unwatched":
      return { icon: "alert", title: "No longer watched", segments: [`this server is not being watched${str(m.reason) ? `: ${str(m.reason)}` : ""}`] };
  }

  // Unknown or rare types: the type itself, readable, plus the place.
  const [domain, verb] = t.split(".");
  return {
    icon: event.decision === "deny" ? "shield" : "dot",
    title: cap(`${domain ?? t} ${(verb ?? "").replace(/_/g, " ")}`.trim()),
    segments: [{ kind: "mono", text: t }, ...inPlace(r, names)],
  };
}

function placeSegment(r: Rec, names: NameResolver): Segment[] {
  const place = placeOf(r, names);
  return [{ kind: "place", text: place ?? "an environment" }];
}

function cap(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Plain text of a sentence, for filtering and accessible labels. */
export function segmentsText(segments: Segment[]): string {
  return segments.map((s) => (typeof s === "string" ? s : s.text)).join("");
}
