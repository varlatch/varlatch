// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ImportAllowance, SyncMove, SyncMoveRow, Tier } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";

/**
 * Moving an existing Coolify application in: words for what the server's
 * projection says. The projection holds names, counts, states and reasons,
 * never a value, and nothing here asks for one.
 */

export const moveKeys = {
  projectAllowances: (org: string, project: string) => ["import-allowances", org, "project", project] as const,
  connectionAllowances: (org: string, connection: string) => ["import-allowances", org, "connection", connection] as const,
  all: (org: string) => ["import-allowances", org] as const,
  move: (org: string, project: string, move: string) => ["move", org, project, move] as const,
};

export const TIERS: Tier[] = ["development", "staging", "production"];

/** A root environment's name, as the server takes it. */
export const ENVIRONMENT_NAME = /^[a-z0-9][a-z0-9._-]{0,62}$/;

/** Coolify's resource UUIDs (the Target form's rule). */
export const COOLIFY_UUID = /^[A-Za-z0-9][A-Za-z0-9-]{2,63}$/;

/** What Coolify gave for a variable, as a short phrase. */
export const OBSERVED_LABEL: Record<NonNullable<SyncMoveRow["observed"]>, string> = {
  value: "a value",
  empty: "empty",
  null: "null",
  withheld: "withheld from this token",
  locked: "locked (shown once)",
};

export type RowReason = NonNullable<SyncMoveRow["reason"]>;

/** Why a variable stays in Coolify, in words. */
export const REASON_TEXT: Record<RowReason, string> = {
  "invalid-name": "Not a name Varlatch can hold as an item.",
  "coolify-owned": "Set by Coolify itself (a SERVICE_ or COOLIFY_ name).",
  empty: "Empty in Coolify: there is nothing to take over.",
  null: "Coolify holds no value for it (null).",
  withheld:
    "Coolify did not show its value to this Connection's token. Coolify shows values only to a token with the Read sensitive (or root) permission, of a team admin or owner.",
  locked: "Locked in Coolify (shown once), so its value cannot be read back.",
  "contract-plain": "The project's contract marks it non-sensitive; a move takes over Secrets only.",
  "other-form":
    "Stored in a form the integration would rewrite, or neither build-time nor runtime, so taking it over could change it.",
  "value-rule": "Its value breaks a rule Coolify's integration keeps for values, so the integration could not write it as it is.",
  "invalid-value": "Its value is not text Varlatch can store (not UTF-8, or too long).",
  "render-mismatch": "Written back from Varlatch, it would not be exactly the same value.",
  "expands-limit": "More than 100 variables would be left for Coolify to resolve; this one is over the limit.",
  "mapping-limit": "More than 500 variables would be taken over; this one is over the limit.",
};

/** Short label for a reason, for a group heading. */
export const REASON_LABEL: Record<RowReason, string> = {
  "invalid-name": "Invalid name",
  "coolify-owned": "Set by Coolify",
  empty: "Empty",
  null: "Null",
  withheld: "Withheld from the token",
  locked: "Locked",
  "contract-plain": "Non-sensitive in the contract",
  "other-form": "Another form",
  "value-rule": "Value rule",
  "invalid-value": "Invalid value",
  "render-mismatch": "Would not round-trip",
  "expands-limit": "Over the resolve limit",
  "mapping-limit": "Over the item limit",
};

export const EXPOSURE_LABEL: Record<NonNullable<SyncMoveRow["exposure"]>, string> = {
  both: "build and runtime",
  "runtime-only": "runtime only",
  "build-only": "build only",
};

/** The rows a move takes over, and the ones it leaves, grouped by reason in a stable order. */
export function splitRows(move: SyncMove): {
  adoptable: SyncMoveRow[];
  excluded: { reason: RowReason | "unknown"; rows: SyncMoveRow[] }[];
} {
  const adoptable = move.rows.filter((r) => r.outcome === "adoptable");
  const order = Object.keys(REASON_TEXT) as RowReason[];
  const byReason = new Map<RowReason | "unknown", SyncMoveRow[]>();
  for (const r of move.rows) {
    if (r.outcome !== "excluded") continue;
    const key = r.reason && r.reason in REASON_TEXT ? r.reason : "unknown";
    byReason.set(key, [...(byReason.get(key) ?? []), r]);
  }
  const excluded = [...byReason.entries()]
    .map(([reason, rows]) => ({ reason, rows }))
    .sort((a, b) => rank(a.reason) - rank(b.reason));
  function rank(r: RowReason | "unknown") {
    const i = order.indexOf(r as RowReason);
    return i === -1 ? order.length : i;
  }
  return { adoptable, excluded };
}

/** "22 adoptable, 1 empty, 2 locked (shown once), 8 withheld from this token". */
export function observedSummary(move: SyncMove): string {
  const o = move.observed;
  if (!o) return `${move.adoptable} adoptable, ${move.excluded} left in Coolify`;
  const total = o.value + o.empty + o.null + o.withheld + o.locked;
  if (total === 0) return "no variables";
  const parts = [`${move.adoptable} adoptable`];
  if (o.empty) parts.push(`${o.empty} empty`);
  if (o.null) parts.push(`${o.null} null`);
  if (o.locked) parts.push(`${o.locked} locked (shown once)`);
  if (o.withheld) parts.push(`${o.withheld} withheld from this token`);
  const other = move.excluded - o.empty - o.null - o.locked - o.withheld;
  if (other > 0) parts.push(`${other} left in Coolify for another reason`);
  return parts.join(", ");
}

/** Why a read of Coolify stopped (details.readReason), in words. */
const READ_REASON_TEXT: Record<string, string> = {
  unreachable: "Varlatch could not reach Coolify. Check that the instance is up and reachable from this installation.",
  "token-rejected": "Coolify rejected the Connection's token. Replace the credential on the Connections page.",
  "ability-denied":
    "The Connection's token lacks a permission this read needs. Give the token the Read and Read sensitive permissions in Coolify, then replace the Connection's credential.",
  "scope-denied": "The Connection's token is limited to other Coolify projects than this application's.",
  "resource-policy-denied": "Coolify refused the token access to this application.",
  "api-disabled": "Coolify's API is turned off on that instance. Turn it on in Coolify's settings.",
  "address-not-allowed": "Coolify does not accept API requests from this installation's address. Allow it in Coolify's API settings.",
  forbidden: "Coolify refused the read.",
  "not-found": "Coolify does not know this application. It may have been deleted, or the token's team cannot see it.",
  "unexpected-status": "Coolify answered with an unexpected status.",
  "not-coolify": "The Connection's address did not answer like a Coolify instance.",
  "unsupported-version": "This Coolify version is not supported yet: moving an app in needs Coolify 4.7.",
  "wrong-application": "Coolify answered with another application than the one asked for.",
  malformed: "Coolify's list of variables could not be read exactly, so nothing was taken from it.",
  "ambiguous-key": "Two production variables in Coolify share a name, so Varlatch cannot tell which one to take over. Remove the duplicate in Coolify first.",
};

/** Read failures a member cannot fix: the Connection's credential or Coolify's settings. */
const ADMIN_FIXES = new Set(["token-rejected", "ability-denied", "scope-denied", "resource-policy-denied", "api-disabled", "address-not-allowed", "forbidden"]);

const STEP_TEXT: Record<string, string> = {
  version: "reading Coolify's version",
  application: "reading the application",
  envs: "reading the application's variables",
};

export interface PlanFailure {
  title: string;
  body: string;
  /** For nothing-to-adopt: the projection of what was read, never a value. */
  move?: SyncMove;
  /** Something an admin must do (a new allowance). */
  needsAdmin?: boolean;
}

/**
 * A refused plan in words. Unknown errors keep the server's message, which
 * never holds a value.
 */
export interface PlanContext {
  /** A member planning through an import allowance: what needs an admin says so. */
  member?: boolean | undefined;
  /** The tier asked for, to say which permissions an admin's plan needs. */
  tier?: Tier | undefined;
}

/** What an admin's plan needs, in words, for a refusal of permission. */
export function adminPlanNeeds(tier: Tier | undefined): string {
  const where = tier ? `an environment of the ${tier} tier` : "an environment of the chosen tier";
  return `Planning a move needs config.sync.manage on the whole organization, project.manage on this project, and config.value.write, secret.reveal and config.value.read on ${where} in this project (through grants on the organization, the project, or that tier). The new environment does not exist yet, so only the server can check the tier.`;
}

export function planFailure(err: unknown, ctx: PlanContext = {}): PlanFailure {
  if (!(err instanceof VarlatchApiError)) {
    return { title: "The move could not be planned", body: err instanceof Error ? err.message : String(err) };
  }
  const d = err.details ?? {};
  const reason = typeof d.reason === "string" ? d.reason : undefined;
  switch (err.code) {
    case "VALIDATION_FAILED":
      switch (reason) {
        case "nothing-to-adopt":
          return {
            title: "Nothing in this application can be moved in",
            body: [
              ctx.member ? "No variable qualifies, so no plan was staged and the allowance is still open." : "No variable qualifies, so no plan was staged.",
              "If variables show as withheld, Coolify did not give their values to the Connection's token: Coolify shows values only to a token with the Read sensitive (or root) permission, of a team admin or owner.",
              ctx.member
                ? "Ask an admin to give the token that permission and replace the Connection's credential, then plan again."
                : "Give the token that permission, replace the Connection's credential, and plan again.",
            ].join(" "),
            ...(isMove(d.move) ? { move: d.move } : {}),
          };
        case "unsupported-version":
          return {
            title: "This Coolify version is not supported yet",
            body: "Moving an app in needs Coolify 4.7. Nothing was read from the application.",
          };
        case "platform-read-failed": {
          const step = typeof d.step === "string" ? STEP_TEXT[d.step] : undefined;
          const read = typeof d.readReason === "string" ? READ_REASON_TEXT[d.readReason] : undefined;
          const why = read ?? `${err.message.replace(/\.$/, "")}.`;
          const admin = ctx.member && typeof d.readReason === "string" && ADMIN_FIXES.has(d.readReason) ? " An admin of this organization can fix it." : "";
          return { title: "Coolify did not answer the read", body: `${step ? `It stopped while ${step}. ` : ""}${why} Nothing was staged.${admin}` };
        }
        case "environment-name-taken":
          return { title: "That environment exists already", body: "The move creates a new environment. Choose a name this project does not use yet." };
        case "destination-claimed":
          return {
            title: "An integration already pushes to this application",
            body: "A move takes over an application no integration manages yet. Remove that integration first, or choose another application.",
          };
        case "connection-changed":
          return { title: "The Connection's credential changed during the read", body: "Plan the move again." };
        case "not-coolify-application":
          return { title: "Only a Coolify application can be moved in", body: "Choose an application, not a service." };
      }
      return { title: "The move could not be planned", body: err.message };
    case "ALLOWANCE_AUDIENCE_CHANGED": {
      const widened = typeof d.widened === "number" ? d.widened : null;
      return {
        title: "More people could reach these values than the admin approved",
        body: `Since the allowance was approved, access to this project changed${widened ? ` (${widened} more ${widened === 1 ? "identity" : "identities"}, or wider access for some)` : ""}: more people or machines could reveal, use or sync the moved Secrets than the admin agreed to. No plan was staged. Ask an admin for a new allowance, so they approve who can reach them now.`,
        needsAdmin: true,
      };
    }
    case "CONSUMED":
      return { title: "This allowance was used already", body: "An allowance moves one application once. Ask an admin for a new one.", needsAdmin: true };
    case "EXPIRED":
      return reason === "allowance-revoked"
        ? { title: "This allowance was revoked", body: "An admin revoked it. Ask an admin for a new one.", needsAdmin: true }
        : { title: "This allowance expired", body: "Allowances last 30 days. Ask an admin for a new one.", needsAdmin: true };
    case "PERMISSION_DENIED":
      return ctx.member
        ? {
            title: "You cannot plan this move",
            body: `${err.message.replace(/\.$/, "")}. Planning with an allowance needs Move apps in (config.sync.import) on this project, granted on the project or the whole organization.`,
          }
        : { title: "You cannot plan this move", body: adminPlanNeeds(ctx.tier) };
    case "RESOURCE_NOT_FOUND":
      return { title: "Not found", body: err.message };
  }
  return { title: "The move could not be planned", body: err.message };
}

function isMove(v: unknown): v is SyncMove {
  return Boolean(v) && typeof v === "object" && Array.isArray((v as SyncMove).rows);
}

export type AllowanceState = ImportAllowance["state"];

/**
 * An allowance's state as of `now`: one the server listed open but whose
 * expiry has passed since is expired, as the server would say on the next
 * read. Every view derives it here, so the status, the counts and the
 * actions agree.
 */
export function allowanceState(a: ImportAllowance, now: number): AllowanceState {
  return a.state === "open" && Date.parse(a.expiresAt) <= now ? "expired" : a.state;
}

export const ALLOWANCE_STATE: Record<AllowanceState, { label: string; tone: "ok" | "muted" | "warn" | "error" }> = {
  open: { label: "Open", tone: "ok" },
  consumed: { label: "Used", tone: "muted" },
  revoked: { label: "Revoked", tone: "muted" },
  expired: { label: "Expired", tone: "warn" },
};

/** Open allowances first (soonest to expire first), then the rest newest first, as the server lists them. */
export function sortAllowances(items: ImportAllowance[], now: number = Date.now()): ImportAllowance[] {
  const isOpen = (a: ImportAllowance) => allowanceState(a, now) === "open";
  const open = items.filter(isOpen).sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt));
  return [...open, ...items.filter((a) => !isOpen(a))];
}

/** How many allowances are open as of `now`. */
export function openCount(items: ImportAllowance[], now: number): number {
  return items.filter((a) => allowanceState(a, now) === "open").length;
}

/** "3 could reveal, 5 could use, 2 could manage its integration". */
export function audienceSummary(audience: ImportAllowance["audience"]): string {
  const parts = [
    `${audience.reveal} could reveal`,
    `${audience.use} could use`,
    `${audience.sync} could manage its integration`,
  ];
  const tail = audience.tailnetConditioned > 0 ? `, ${audience.tailnetConditioned} of them only while a tailnet requirement holds` : "";
  return parts.join(", ") + tail;
}
