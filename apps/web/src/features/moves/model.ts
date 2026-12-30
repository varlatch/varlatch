// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ImportAllowance, SyncMove, SyncMoveRow, SyncMoveUndo, SyncMoveUndoItem, Tier } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { isRateLimited } from "../../lib/apiError";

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
  /** A project's moves, page by page. Under ["import-allowances", org] so a withdrawn authority drops them too. */
  list: (org: string, project: string) => ["import-allowances", org, "moves", project] as const,
  /** The report an Undo answered, kept for this session: the server does not give it again. */
  undoReport: (org: string, project: string, move: string) => ["move-undo", org, project, move] as const,
  /**
   * True while the last read of a move was refused, until a read succeeds:
   * a write's answer is not shown as the move meanwhile. Outside
   * ["import-allowances", org], so dropping those does not forget it.
   */
  readDenied: (org: string, project: string, move: string) => ["move-read-denied", org, project, move] as const,
  /**
   * True once an Undo of a move gave no clear answer or stopped part way,
   * until an Undo succeeds or a read shows the move no longer handed over:
   * its integration may be revoked already, whatever a later attempt says.
   */
  undoUnsettled: (org: string, project: string, move: string) => ["move-undo-unsettled", org, project, move] as const,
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
  empty: "Empty in Coolify: there is nothing to move.",
  null: "Coolify holds no value for it (null).",
  withheld:
    "Coolify did not show its value to this Connection's token. Coolify shows values only to a token with the Read sensitive (or root) permission, of a team admin or owner.",
  locked: "Locked in Coolify (shown once), so its value cannot be read back.",
  "contract-plain": "The project's contract says it is not a secret; a move brings in secrets only.",
  "other-form":
    "Stored in a form the integration would rewrite, or neither build-time nor runtime, so moving it could change it.",
  "value-rule": "Its value breaks a rule Coolify's integration keeps for values, so the integration could not write it as it is.",
  "invalid-value": "Its value is not text Varlatch can store (not UTF-8, or too long).",
  "render-mismatch": "Written back from Varlatch, it would not be exactly the same value.",
  "expands-limit": "More than 100 variables would be left for Coolify to resolve; this one is over the limit.",
  "mapping-limit": "More than 500 variables would move in; this one is over the limit.",
};

/** Short label for a reason, for a group heading. */
export const REASON_LABEL: Record<RowReason, string> = {
  "invalid-name": "Invalid name",
  "coolify-owned": "Set by Coolify",
  empty: "Empty",
  null: "No value",
  withheld: "Hidden from Varlatch",
  locked: "Locked",
  "contract-plain": "Not a secret in the contract",
  "other-form": "Stored in a special form",
  "value-rule": "Cannot be written back",
  "invalid-value": "Not text",
  "render-mismatch": "Would not stay the same",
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

/** "22 settings move in, 3 stay in Coolify". */
export function planSummary(move: SyncMove): string {
  const settings = (n: number) => `${n} setting${n === 1 ? "" : "s"}`;
  const { adoptable, excluded } = move;
  if (adoptable === 0) return excluded === 0 ? "This application has no settings." : `Nothing moves in. ${settings(excluded)} ${excluded === 1 ? "stays" : "stay"} in Coolify.`;
  const moves = `${settings(adoptable)} ${adoptable === 1 ? "moves" : "move"} in`;
  return excluded === 0 ? `${moves}.` : `${moves}, ${excluded} ${excluded === 1 ? "stays" : "stay"} in Coolify.`;
}

/** What Coolify gave, by kind: "22 can move, 1 empty, 2 locked (shown once), 8 hidden from Varlatch". */
export function observedSummary(move: SyncMove): string {
  const o = move.observed;
  if (!o) return `${move.adoptable} can move, ${move.excluded} stay in Coolify`;
  const total = o.value + o.empty + o.null + o.withheld + o.locked;
  if (total === 0) return "no variables";
  const parts = [`${move.adoptable} can move`];
  if (o.empty) parts.push(`${o.empty} empty`);
  if (o.null) parts.push(`${o.null} null`);
  if (o.locked) parts.push(`${o.locked} locked (shown once)`);
  if (o.withheld) parts.push(`${o.withheld} hidden from Varlatch`);
  const other = move.excluded - o.empty - o.null - o.locked - o.withheld;
  if (other > 0) parts.push(`${other} stay in Coolify for another reason`);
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
  "ambiguous-key": "Two production variables in Coolify share a name, so Varlatch cannot tell which one to move. Remove the duplicate in Coolify first.",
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

/** The server's request limit (429, whatever its code): answered before the request is handled. */
const ASKED_TO_WAIT = "The server asked to wait before trying again.";

export function planFailure(err: unknown, ctx: PlanContext = {}): PlanFailure {
  if (isRateLimited(err)) return { title: "Too many requests", body: `${ASKED_TO_WAIT} Nothing was staged.` };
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
        body: `Since the allowance was approved, access to this project changed${widened ? ` (${widened} more ${widened === 1 ? "identity" : "identities"}, or wider access for some)` : ""}: more people or machines could see, use or sync the moved Secrets than the admin agreed to. No plan was staged. Ask an admin for a new allowance, so they approve who can reach them now.`,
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

/** "3 could see them, 5 could use, 2 could manage its integration". */
export function audienceSummary(audience: ImportAllowance["audience"]): string {
  const parts = [
    `${audience.reveal} could see them`,
    `${audience.use} could use`,
    `${audience.sync} could manage its integration`,
  ];
  const tail = audience.tailnetConditioned > 0 ? `, ${audience.tailnetConditioned} of them only while a tailnet requirement holds` : "";
  return parts.join(", ") + tail;
}

export type MoveState = NonNullable<SyncMove["state"]>;

/** A move's state, as a badge. */
export const MOVE_STATE: Record<MoveState, { label: string; tone: "ok" | "warn" | "error" | "muted" }> = {
  staged: { label: "Planned", tone: "ok" },
  adopted: { label: "Moved in", tone: "ok" },
  invalidated: { label: "No longer valid", tone: "warn" },
  undone: { label: "Undone", tone: "muted" },
  discarded: { label: "Thrown away", tone: "muted" },
  expired: { label: "Expired", tone: "muted" },
};

export function moveStateBadge(state: string | undefined): { label: string; tone: "ok" | "warn" | "error" | "muted" } | null {
  if (!state) return null;
  return MOVE_STATE[state as MoveState] ?? { label: state, tone: "muted" };
}

export type InvalidReason = NonNullable<SyncMove["invalidReason"]>;

/** Why a handover invalidated a move, in words. */
export const INVALID_REASON_TEXT: Record<InvalidReason, string> = {
  "project-removed": "The project was deleted.",
  "permission-lost": "A permission the move needs was taken away since it was planned or approved.",
  "allowance-ended": "The import allowance it was planned with was revoked, expired or used.",
  "audience-changed": "More people or machines could reach the moved Secrets than when the move was approved.",
  "connection-changed": "The Coolify Connection was replaced or removed since the plan.",
  "environment-name-taken": "An environment with this name was created in the project meanwhile.",
  "destination-claimed": "Another integration pushes to this application now.",
  "coolify-version-changed": "Coolify answered with another version than when the move was planned.",
  "contract-changed": "The project's contract changed, so which names count as Secrets may differ.",
  "rows-changed": "The application's variables in Coolify changed since the plan.",
};

export function invalidReasonText(reason: string | null | undefined): string {
  return (reason && INVALID_REASON_TEXT[reason as InvalidReason]) || "Something the approval bound changed since the move was planned.";
}

/** What the standing integration may do once the move is handed over, as the approval authorizes it. */
export const AFTER_HANDOVER: string[] = [
  "Change a value in Varlatch and it changes in Coolify too. Varlatch may write there from the first moment, also when you change nothing.",
  "Every six hours Varlatch checks the application. What someone changed in Coolify is put back, so change it here from now on.",
  "A setting someone deletes in Coolify comes back, as long as it is here. (Coolify adds a preview copy of it.)",
];

/** What can be done to a move from its page. */
export type MoveAction = "handover" | "undo" | "discard" | "remove";

export interface MoveOutcome {
  /**
   * refused: an explicit refusal before anything was written; changed:
   * invalidated (plan again); stale: another request moved it on;
   * unconfirmed: the answer was lost or the server failed, so it may or may
   * not have happened; partial: Undo stopped, possibly part way; answered:
   * the server answered that it ran, but the move can no longer be read
   * with the caller's access, so the answer is not shown as the move.
   */
  kind: "refused" | "changed" | "stale" | "unconfirmed" | "partial" | "answered";
  title: string;
  body: string;
  /** The reason the server gave with a refusal, when one matters later. */
  reason?: string;
  /** The move is read again, and nothing is offered until that read answers. */
  reread?: boolean;
}

/** An action's answer on a move's page: which action, and what came of it. */
export type MoveResult = (MoveOutcome & { action: MoveAction }) | { action: "handover"; kind: "published" };

/** Whether an error is a server's answer of a kind the action documents, rather than a lost answer or a failure. */
function documented(err: unknown, codes: ReadonlySet<string>): err is VarlatchApiError {
  return err instanceof VarlatchApiError && err.status < 500 && codes.has(err.code);
}

/**
 * The answer when the result of a handover is not known: no answer came
 * back (a lost connection, a timeout) or the server failed without saying
 * what it did. It may have published, so nothing here says it did not.
 */
export const HANDOVER_UNCONFIRMED: MoveOutcome = {
  kind: "unconfirmed",
  reread: true,
  title: "The result could not be confirmed",
  body: "No clear answer came back, so the move may or may not have happened. It shows as Varlatch reads it now: try again only if it is still planned.",
};

const CHANGED_CODES = new Set(["MOVE_CHANGED", "STATE_CHANGED"]);

/** Refusals the server gives before it writes anything: the move is still planned. */
const PRE_WRITE_REFUSALS = new Set([
  "PERMISSION_DENIED",
  "ORGANIZATION_FROZEN",
  "VALIDATION_FAILED",
  "ALLOWANCE_AUDIENCE_CHANGED",
  "CONSUMED",
  "EXPIRED",
  "RESOURCE_NOT_FOUND",
]);

/**
 * A handover that did not publish, in words: an explicit refusal before
 * anything changed (the move is still planned), invalidated (plan again), a
 * move another request moved on meanwhile, or a result that could not be
 * confirmed. Only an explicit refusal says nothing changed.
 */
export function handoverFailure(err: unknown, approval: string | null, member = false): MoveOutcome {
  if (err instanceof VarlatchApiError && err.status < 500 && err.code === "RESOURCE_NOT_FOUND") {
    // The move itself may have expired or gone: read it again before offering anything.
    return {
      kind: "refused",
      title: "Nothing was moved",
      body: "The move was not found: it may have expired or been removed. Varlatch reads it again before offering anything.",
      reread: true,
    };
  }
  const outcome = handoverFailureWords(err, approval, member);
  return outcome.kind === "refused" ? outcome : { ...outcome, reread: true };
}

function handoverFailureWords(err: unknown, approval: string | null, member: boolean): MoveOutcome {
  if (approval) return { kind: "refused", title: "Nothing changed", body: `${approval} The move is still planned; you can try again.` };
  const again = "Nothing was created, nothing was sent to Coolify, and the move is still planned: you can try again.";
  if (isRateLimited(err)) return { kind: "refused", title: "Too many requests", body: `${ASKED_TO_WAIT} ${again}` };
  if (!documented(err, PRE_WRITE_REFUSALS) && !documented(err, CHANGED_CODES)) return HANDOVER_UNCONFIRMED;
  const d = err.details ?? {};
  const reason = typeof d.reason === "string" ? d.reason : undefined;
  switch (err.code) {
    case "MOVE_CHANGED":
      return {
        kind: "changed",
        title: "This move is no longer valid",
        body: `${invalidReasonText(reason)} Nothing was moved and Coolify is unchanged. Plan the move again.`,
      };
    case "STATE_CHANGED":
      return { kind: "stale", title: "This move changed meanwhile", body: "Another request moved it in or ended it. It shows as it is now." };
    case "PERMISSION_DENIED":
      if (reason === "planned-by-another") return { kind: "refused", title: "Only the person who planned it can move it in", body: "This move was planned by someone else. Nothing changed." };
      if (reason === "dashboard-only") return { kind: "refused", title: "Move it in from the dashboard", body: "An app is moved in only from a dashboard session, with your passkey. Nothing changed." };
      return { kind: "refused", title: "You cannot move this app in", body: `${err.message.replace(/\.$/, "")}. ${again}` };
    case "ORGANIZATION_FROZEN":
      return { kind: "refused", title: "The organization is frozen", body: `Moves wait until the freeze is lifted. ${again}` };
    case "VALIDATION_FAILED":
      if (reason === "platform-read-failed" || reason === "unsupported-version") {
        const read = planFailure(err, { member });
        const why = read.body.replace(/ Nothing was (staged|read from the application)\./, "");
        return { kind: "refused", title: read.title, body: `${why} ${again}` };
      }
      if (reason === "environment-name-taken")
        return {
          kind: "refused",
          title: "That environment exists already",
          body: "An environment with this name exists in the project now, so this app cannot move in under it. Nothing changed. Throw this plan away and plan again with another name.",
        };
      break;
    case "ALLOWANCE_AUDIENCE_CHANGED":
    case "CONSUMED":
    case "EXPIRED": {
      const allowance = planFailure(err, { member: true });
      return { kind: "refused", title: allowance.title, body: `${allowance.body.replace(" No plan was staged.", "")} Nothing changed.` };
    }
  }
  return { kind: "refused", title: "The app was not moved in", body: `${err.message.replace(/\.$/, "")}. ${again}` };
}

/** What an Undo did with one item, in words. */
export function undoItemText(item: SyncMoveUndoItem): string {
  if (item.value === "removed") return "Removed";
  if (item.value === "absent") return "Already gone (deleted since)";
  if (item.reason === "edited") return "Kept: changed since the move";
  if (item.reason === "in-use-by-another-target") return "Kept: another integration could push it";
  return "Kept";
}

export const LAST_OUTCOME_TEXT: Record<NonNullable<SyncMoveUndoItem["lastOutcome"]>, string> = {
  confirmed: "Confirmed",
  failed: "Failed",
  unknown: "Unknown",
};

/** The counts of an Undo's report, for its heading. */
export function undoCounts(report: SyncMoveUndo): { removed: number; kept: number; absent: number } {
  const c = { removed: 0, kept: 0, absent: 0 };
  for (const i of report.items) c[i.value] += 1;
  return c;
}

/** What keeps an undone move's environment, in words (details.holds). */
const HOLDS_TEXT: Record<string, string> = {
  values: "it holds a value the move did not write, or one changed since",
  targets: "it has an integration besides the move's",
  "derived-environments": "an environment derived from it exists",
  capabilities: "a capability issued for it is not revoked",
  "oauth-connections": "an OAuth connection reaches it",
  "entry-links": "an entry link for it is still pending",
  contract: "an item of the active contract names it",
};

/** A refused Undo, removal or discard, in words. Unknown errors keep the server's message, which never holds a value. */
export function moveActionFailure(err: unknown, action: "undo" | "remove" | "discard"): string {
  if (isRateLimited(err)) return `${ASKED_TO_WAIT} Nothing changed.`;
  if (!(err instanceof VarlatchApiError)) return err instanceof Error ? err.message : String(err);
  const d = err.details ?? {};
  const reason = typeof d.reason === "string" ? d.reason : undefined;
  switch (err.code) {
    case "STATE_CHANGED":
      switch (reason) {
        case "environment-not-move-owned": {
          const holds = typeof d.holds === "string" ? HOLDS_TEXT[d.holds] : undefined;
          return `The environment was kept: ${holds ?? "it holds more than the move wrote"}. Nothing was removed. Review it and remove it as any environment if you still want it gone.`;
        }
        case "move-not-adopted":
          return "This app is not moved in (any more), so there is nothing to undo. It shows as it is now.";
        case "move-not-undone":
          return "Only the environment of an undone move can be removed here. It shows as it is now.";
        case "move-not-discardable":
          return "This app was moved in meanwhile, so the plan cannot be thrown away: undo the move instead. It shows as it is now.";
        default:
          return "This move changed meanwhile. It shows as it is now; try again if you still want to.";
      }
    case "PERMISSION_DENIED":
      if (reason === "target-changed")
        return "The move's integration was changed since the move, so undoing it needs an Organization admin's permissions (config.sync.manage on the organization and config.value.write on the environment).";
      if (err.message.includes("Outbound sync is disabled")) return "Outbound sync is off on this installation, so moves cannot be undone or their environment removed until an operator turns it on.";
      return action === "undo"
        ? `${err.message.replace(/\.$/, "")}. Undo needs config.sync.manage on the organization and config.value.write on the environment, or, for the member who made the move with an import allowance, Move apps in on this project.`
        : action === "remove"
          ? `${err.message.replace(/\.$/, "")}. Removing the environment needs config.sync.manage on the organization, project.manage on this project and config.value.write on the environment, or the member's own Undo.`
          : `${err.message.replace(/\.$/, "")}. A move planned with an import allowance is discarded by the member who planned it, while they hold Move apps in (config.sync.import) on this project; anyone else, and any other move, needs the permissions an admin's plan needs.`;
    case "ORGANIZATION_FROZEN":
      return "The organization is frozen for an incident: this waits until the freeze is lifted.";
    case "RESOURCE_NOT_FOUND":
      return "This move is not available any more.";
  }
  return err.message;
}

/** What makes running Undo again safe, as the server does it. */
export const UNDO_AGAIN =
  "Running Undo again is safe: an integration already revoked is not revoked again, and a Secret an earlier attempt removed is reported as already gone. Coolify is not changed either way.";

const UNDO_REFUSALS = new Set(["STATE_CHANGED", "PERMISSION_DENIED", "RESOURCE_NOT_FOUND", "ORGANIZATION_FROZEN"]);

/**
 * An Undo that did not answer its report, in words. Undo revokes the
 * integration and then removes one Secret at a time, so whatever stopped it
 * may have come after part of it ran: nothing here says nothing changed,
 * except a rate limit, which comes before the request is handled.
 */
export function undoFailure(err: unknown): MoveOutcome {
  if (isRateLimited(err)) {
    // Nothing ran, but the move is read again as after any other failure: it may have changed meanwhile.
    return {
      kind: "refused",
      title: "The move was not undone",
      body: "The server asked to wait before trying again: nothing ran. Try Undo again in a moment.",
      reread: true,
    };
  }
  if (documented(err, UNDO_REFUSALS) && err.code === "PERMISSION_DENIED" && (err.details ?? {}).reason === "target-changed") {
    // Checked before the integration is revoked, in the same step: this attempt changed nothing.
    return {
      kind: "refused",
      title: "The move was not undone",
      body: `${moveActionFailure(err, "undo")} This attempt changed nothing.`,
      reason: "target-changed",
      reread: true,
    };
  }
  if (!documented(err, UNDO_REFUSALS)) {
    return {
      kind: "unconfirmed",
      title: "The result could not be confirmed",
      body: `No clear answer came back, so Undo may have run in full, in part, or not at all: the integration may be revoked and some Secrets removed. It shows as Varlatch reads it now. ${UNDO_AGAIN}`,
      reread: true,
    };
  }
  return {
    kind: "partial",
    title: "The move may not be fully undone",
    body: `${moveActionFailure(err, "undo")} If this stopped it part way, part of it may have run: the integration may be revoked and some Secrets removed. It shows as Varlatch reads it now. ${UNDO_AGAIN}`,
    reread: true,
  };
}

/** A write the server answered as done while the move can no longer be read with the caller's access. */
export function answeredUnreadable(action: MoveAction): MoveOutcome {
  const title = { handover: "Moved in", undo: "Undone", discard: "Plan thrown away", remove: "Environment removed" }[action];
  return {
    kind: "answered",
    title,
    body: "The server answered that it ran, but this move can no longer be read with your access, so its details are not shown. Varlatch reads it again; they show once a read succeeds.",
    reread: true,
  };
}

const ONE_STEP_REFUSALS = new Set(["STATE_CHANGED", "PERMISSION_DENIED", "RESOURCE_NOT_FOUND", "ORGANIZATION_FROZEN", "RATE_LIMITED"]);

/**
 * A discard or an environment's removal that did not answer, in words. Each
 * is one write: a refusal the server gives means it did not happen, while a
 * lost answer or a failure may hide one that did. The move is read again
 * either way (the removal's refusal may name what keeps the environment).
 */
export function oneStepFailure(err: unknown, action: "discard" | "remove"): MoveOutcome {
  const what = action === "discard" ? "discarded" : "removed";
  if (!documented(err, ONE_STEP_REFUSALS)) {
    return {
      kind: "unconfirmed",
      title: "The result could not be confirmed",
      body: `No clear answer came back, so the ${action === "discard" ? "move" : "environment"} may or may not have been ${what}. It shows as Varlatch reads it now.`,
      reread: true,
    };
  }
  return {
    kind: "refused",
    title: action === "discard" ? "The move was not discarded" : "The environment was not removed",
    body: moveActionFailure(err, action),
    reread: true,
  };
}
