// SPDX-License-Identifier: AGPL-3.0-or-later
import type { InstallationRelease, UpgradePlan, UpgradeRequestState } from "@varlatch/protocol";
import { isManagedContainer, launcherAccepts, offeredRelease, offsiteWarning, verifiedTarget } from "./releaseStatus";

/**
 * The one-click upgrade on a systemd host (ADR-0065 phase 2, capability
 * installation.upgrade): the dashboard asks, the host helper acts. Offered
 * only when every pre-flight line passes, the helper's among them; the
 * request is one version, approved with a trusted passkey; what the host did
 * comes back as the request's state.
 */

export const DOCS_WEB_UPGRADE_URL = "https://docs.varlatch.com/operations/upgrade/#upgrading-from-the-web-app";

/** The version a click upgrades to, or null when one click is not offered. */
export function oneClickVersion(r: InstallationRelease): string | null {
  const target = verifiedTarget(r);
  const lines = r.preflight;
  if (!r.newer || !target || !lines || lines.length === 0) return null;
  if (r.deployment === "systemd") {
    if (!lines.some((l) => l.id === "helper")) return null;
  } else if (isManagedContainer(r)) {
    if (!lines.some((l) => l.id === "launcher")) return null;
  } else {
    return null;
  }
  // The backup line may warn (no usable off-site destination, managed only):
  // the upgrade button then asks the admin to confirm going without one.
  const waivable = offsiteWarning(r);
  if (lines.some((l) => l.status !== "pass" && l !== waivable)) return null;
  if (r.latest?.version !== target.version) return null;
  // Behind by several, the next release: the pre-flight is for that one.
  const { version, rollbackSafe } = offeredRelease(r)!;
  if (rollbackSafe !== true) {
    if (!isManagedContainer(r) || !launcherAccepts(r, version)) return null;
  }
  return version;
}

/**
 * The version a click upgrades to once the last request is known: not one
 * the host undid (Decision 6: the pre-flight says so too, once the tab's
 * release is asked again), and not the one a request just upgraded to (the
 * tab's release is the one before it until the page reloads). In a managed
 * container undoneHere is the launcher's own list, which decides: an entry can
 * be cleared, and an upgrade undone because its backup failed may not be on it.
 */
export function offeredAfter(version: string | null, st: UpgradeRequestState | undefined, undoneHere?: string[]): string | null {
  if (!version || st?.request?.version !== version) return version;
  const undone = undoneHere ? undoneHere.includes(version) : st.state === "undone" || (st.state === "refused" && st.reason === "undone");
  return undone || st.state === "done" ? null : version;
}

/**
 * What the admin types to confirm an upgrade without an off-site copy, in
 * the Release tab and in `varlatch upgrade --remote --without-offsite-backup`
 * alike (a fixed phrase: the installation has no name to type).
 */
export const OFFSITE_CONFIRM_PHRASE = "no off-site copy";

/** Whether typed matches the confirmation phrase (case and outer spaces ignored). */
export function offsiteConfirmed(typed: string): boolean {
  return typed.trim().toLowerCase() === OFFSITE_CONFIRM_PHRASE;
}

/** A fresh request id: upr_ and 26 base32 characters, from the browser's random source. */
export function newRequestId(random: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n))): string {
  return "upr_" + randomId(random);
}

/** A fresh plan id: upl_ and 26 base32 characters. */
export function newPlanId(random: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n))): string {
  return "upl_" + randomId(random);
}

function randomId(random: (n: number) => Uint8Array): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  return Array.from(random(26), (b) => alphabet[b % 32]).join("");
}

/** The releases one approval can cover, two or more, or null. */
export function planVersions(r: InstallationRelease): string[] | null {
  return r.together && r.together.length > 1 ? r.together : null;
}

/** The plan under way: its next step follows by itself. */
export function activePlan(st: UpgradeRequestState | undefined): UpgradePlan | null {
  return st?.plan && !st.plan.ended ? st.plan : null;
}

/** Whether the state's request is a step of the plan. */
export function isPlanStep(plan: UpgradePlan, st: UpgradeRequestState): boolean {
  return plan.steps.some((s) => s.requestId === st.request?.id);
}

/** How a plan ended, in words, with its tone; null while it is active. `running` is the release that serves. */
export function planOutcome(plan: UpgradePlan, st: UpgradeRequestState, running: string, managed = true): { tone: "ok" | "warn" | "danger" | "neutral"; text: string } | null {
  const n = plan.steps.length;
  const last = plan.steps[n - 1]!.version;
  const done = `${plan.reached} of ${n} steps ${plan.reached === 1 ? "is" : "are"} done, and Varlatch runs ${running}.`;
  switch (plan.ended) {
    case "done":
      return { tone: "ok", text: `Upgraded to ${last} in ${n} steps. You can go back to ${plan.steps[n - 2]!.version} without a restore.` };
    case "cancelled":
      if (isPlanStep(plan, st) && canCancelRequest(st, managed)) {
        return {
          tone: "neutral",
          text: `Cancelling the step to ${st.request!.version}. If Varlatch is already stopping for it, it finishes or undoes automatically. No step follows.`,
        };
      }
      return isPlanStep(plan, st) && !isOver(st.state)
        ? { tone: "warn", text: `Cancelled. It was too late to stop the step to ${st.request!.version}: it finishes or undoes automatically, and no step follows.` }
        : { tone: "neutral", text: `Cancelled. ${done}` };
    case "expired":
      return { tone: "warn", text: `The approval expired before the last step. ${done}` };
    case "stopped": {
      const why = (plan.detail || plan.reason || "a step did not succeed").replace(/\.$/, "");
      return { tone: plan.reason === "undone" || plan.reason === "failed" || plan.reason === "interrupted" ? "danger" : "warn", text: `Stopped: ${why}. ${done}` };
    }
  }
  return null;
}

type State = UpgradeRequestState["state"];

/** Whether the state ends the request. */
export function isOver(state: State): boolean {
  return ["none", "done", "refused", "failed", "undone", "interrupted", "cancelled", "expired"].includes(state);
}

/** How often the tab asks how far the host got, while it works. */
export const POLL_MS = 2_000;
/**
 * How often it asks while nothing runs and a click is offered: another
 * admin's request, its progress and its cancel show up here too.
 */
export const IDLE_POLL_MS = 10_000;

/** How often to ask for the request's state: often while one runs, slowly while a click is offered, else not. */
export function pollEvery(st: UpgradeRequestState | undefined, offered: string | null): number | false {
  if (st && (!isOver(st.state) || activePlan(st))) return POLL_MS;
  return offered ? IDLE_POLL_MS : false;
}

/** The steps the tab shows while the host works (Decision 8), in order. */
export const STEPS: { states: State[]; label: string }[] = [
  { states: ["waiting", "taken"], label: "Waiting for the host" },
  { states: ["verifying"], label: "Verifying the release" },
  { states: ["backing-up"], label: "Backing up, and checking the copy delivered to your backup destination" },
  { states: ["restarting"], label: "Restarting Varlatch" },
  { states: ["checking"], label: "Checking its health" },
  { states: ["done"], label: "Done" },
];

/** The index of the step a state is at; -1 for none. */
export function stepOf(state: State): number {
  return STEPS.findIndex((s) => s.states.includes(state));
}

/** The step a request that failed or was refused ended at; -1 for none. */
export function failedStep(st: UpgradeRequestState): number {
  switch (st.state) {
    case "refused":
      return st.reason === "disabled" || st.reason === "expired" ? 0 : 1;
    case "failed":
      return st.reason === "backup" ? 2 : st.reason === "undo" ? 4 : 1;
    case "undone":
      return 4;
  }
  return -1;
}

/** What a refusal's class means, in words. Nothing changed. */
const REFUSED: Record<string, string> = {
  disabled: "this host does not accept upgrade requests (sudo varlatch upgrade --enable-web turns them on)",
  expired: "the request expired before the host took it",
  "not-newer": "the version is not newer than the one installed",
  prerelease: "the version is a prerelease",
  superseded: "a newer release was published since: the next release check offers it",
  "not-latest": "the version is neither the newest release nor the next one on the way to it",
  "not-rollback-safe": "the release is not rollback-safe for the installed one: upgrade one release at a time, with the commands",
  "accept-required": "this irreversible upgrade requires VARLATCH_RELEASES_ACCEPT set to the target version in a Coolify field or Compose variable, then restart",
  "accept-used": "VARLATCH_RELEASES_ACCEPT was already used by an earlier operation and cannot be reused",
  "rollback-refused": "fast-path rollback cannot run; restore the pre-upgrade snapshot by hand",
  "ends-rollback-window": "the release would end the migration's rollback window",
  undone: "this host already undid an upgrade to this version: read why, then upgrade by hand with sudo varlatch upgrade",
  held: "the installation is held after a restore: resume it first (sudo varlatch admin restore resume)",
  pending: "another upgrade or rollback is not over: run sudo varlatch upgrade on the host",
  maintenance: "a maintenance gate is set",
  schema: "the database's schema is newer than the release's",
  "no-backup-destination": "no backup destination is configured: set one up first",
  unreachable: "the host could not ask GitHub which release is the newest, or download it",
};

const FAILED: Record<string, string> = {
  verification: "The release did not verify: its SHA256SUMS is not signed by the release workflow, or a file does not match it. Nothing was changed. Do not install it; verify it by hand.",
  backup: "The backup failed (the archive's check, the upload, or the check of the copy delivered to your backup destination). Nothing was changed, and Varlatch never stopped.",
  error: "The host stopped before anything was changed. sudo journalctl -u varlatch-upgrade.service says why.",
  undo: "A health check failed and the undo did not complete. Run sudo varlatch upgrade on the host, which says what is left and goes on with it.",
};

/** The steps the tab shows while the container launcher works (ADR-0076 Decision 7), in order. */
export const LAUNCHER_STEPS: { phases: string[]; states: State[]; label: string }[] = [
  { phases: [], states: ["waiting"], label: "Waiting for the launcher" },
  { phases: ["claimed"], states: ["taken", "verifying"], label: "Verifying the release signature and hashes" },
  { phases: ["verified"], states: ["backing-up"], label: "Backing up off-host before stopping Varlatch" },
  {
    phases: ["stopping", "stopped", "backed-up", "copied", "kept", "swap-intent", "swapped"],
    states: ["restarting"],
    label: "Snapshotting, swapping, and starting the new release",
  },
  {
    phases: ["held", "committed", "undoing", "putting-back", "put-back", "undo-held", "undo-blocked"],
    states: ["checking"],
    label: "Checking the new release's health",
  },
  { phases: [], states: ["done"], label: "Done" },
];

const LAUNCHER_IRREVERSIBLE_STEPS: { phases: string[]; states: State[]; label: string }[] = [
  ...LAUNCHER_STEPS.slice(0, 3),
  { phases: ["awaiting-approval"], states: ["awaiting-approval"], label: "Confirming irreversible upgrade with a second passkey approval" },
  ...LAUNCHER_STEPS.slice(3),
];

/** The pre-stop step's label when the admin confirmed upgrading without an off-site copy. */
const NO_OFFSITE_LABEL = "Checking before stopping Varlatch (no off-site copy; local snapshot after stop)";

/**
 * Steps for a container launcher request (adds second-approval step for
 * irreversible upgrades; renames the pre-stop backup step of an upgrade
 * without an off-site copy).
 */
export function launcherStepsFor(st: UpgradeRequestState): { phases: string[]; states: State[]; label: string }[] {
  const steps = st.class === "irreversible" || st.state === "awaiting-approval" ? LAUNCHER_IRREVERSIBLE_STEPS : LAUNCHER_STEPS;
  if (!st.request?.withoutOffsiteBackup) return steps;
  return steps.map((s) => {
    if (s.phases.includes("verified")) return { ...s, label: NO_OFFSITE_LABEL };
    if (s.phases.includes("awaiting-approval")) {
      return { ...s, label: "Pre-flight checks passed; awaiting second approval (no off-site copy; local snapshot after stop)" };
    }
    return s;
  });
}

/** The index of the step a container launcher request is at; -1 for none. */
export function launcherStepOf(st: UpgradeRequestState): number {
  const steps = launcherStepsFor(st);
  if (st.launcherPhase) {
    const byPhase = steps.findIndex((s) => s.phases.includes(st.launcherPhase!));
    if (byPhase >= 0) return byPhase;
  }
  return steps.findIndex((s) => s.states.includes(st.state));
}

/** The step a container launcher request that failed or was refused ended at; -1 for none. */
export function launcherFailedStep(st: UpgradeRequestState): number {
  const offset = st.class === "irreversible" ? 1 : 0;
  switch (st.state) {
    case "refused":
      return st.reason === "disabled" || st.reason === "expired" ? 0 : 1;
    case "failed":
      return st.reason === "backup" ? 2 : st.reason === "undo" ? 4 + offset : 1;
    case "undone":
      return 4 + offset;
  }
  return -1;
}

const LAUNCHER_CANCELLABLE_PHASES = new Set(["claimed", "verified", "awaiting-approval"]);

/** Whether the Cancel button is shown for this request. */
export function canCancelRequest(st: UpgradeRequestState, isManaged: boolean): boolean {
  if (isOver(st.state)) return false;
  if (!isManaged) return st.state === "waiting";
  if (st.state === "waiting") return true;
  if (st.launcherPhase) return LAUNCHER_CANCELLABLE_PHASES.has(st.launcherPhase);
  return st.state === "taken" || st.state === "verifying" || st.state === "backing-up" || st.state === "awaiting-approval";
}

/** Human-readable label for a raw launcher operation phase (go/cmd/launcher/record.go). */
export function launcherPhaseLabel(phase: string, withoutOffsite = false): string {
  switch (phase) {
    case "claimed":
      return "Claimed request; verifying signature and hashes";
    case "verified":
      return withoutOffsite ? "Release checks passed; no off-site copy; local snapshot after stop" : "Release verified; taking pre-flight backup";
    case "awaiting-approval":
      return withoutOffsite
        ? "Pre-flight checks passed; awaiting second passkey approval (no off-site copy; local snapshot after stop)"
        : "Pre-flight backup succeeded; awaiting second passkey approval";
    case "stopping":
      return "Stopping current server";
    case "stopped":
      return "Server stopped; taking offline snapshot";
    case "backed-up":
      return "Offline snapshot verified";
    case "copied":
      return "Migrating database copy";
    case "kept":
      return "Setting aside previous database";
    case "swap-intent":
      return "Preparing release swap";
    case "swapped":
      return "Active release swapped; starting new release";
    case "held":
      return "Verifying new release health";
    case "committed":
      return "Committing upgrade";
    case "undoing":
      return "Undoing upgrade";
    case "putting-back":
      return "Restoring previous database";
    case "put-back":
      return "Previous database restored";
    case "undo-held":
      return "Verifying previous release health";
    case "undo-blocked":
      return "Undo blocked; inspect launcher status";
    default:
      return phase;
  }
}

/** The outcome of a request that is over, in words, with its tone; null while it runs. */
export function outcomeText(st: UpgradeRequestState, tooLate = false, isManaged = false): { tone: "ok" | "warn" | "danger" | "neutral"; text: string } | null {
  const v = st.request?.version ?? "the release";
  if (isManaged) {
    const detail = st.reasonDetail ? `: ${st.reasonDetail}` : "";
    const snapshot = [
      st.snapshotArchiveId ? `Snapshot archive: ${st.snapshotArchiveId}` : "",
      st.snapshotSha256 ? `SHA-256 ${st.snapshotSha256}` : "",
    ]
      .filter(Boolean)
      .join(" — ");
    const path = st.snapshotPath ? (snapshot ? ` (path ${st.snapshotPath})` : `Snapshot path: ${st.snapshotPath}`) : "";
    const snap = snapshot || path ? ` ${snapshot}${path}.` : "";
    const warn = st.warning ? ` Warning: ${st.warning}` : "";
    if (tooLate && !isOver(st.state)) {
      return { tone: "warn", text: "Too late to cancel: the launcher has already begun stopping Varlatch. It finishes or undoes automatically." };
    }
    switch (st.state) {
      case "done":
        return {
          tone: "ok",
          text:
            st.request?.kind === "rollback"
              ? `Rolled back to ${v}. The audit log records it as installation.upgraded.${snap}${warn}`
              : `Upgraded to ${v}. The audit log records it as installation.upgraded.${snap}${warn}`,
        };
      case "refused": {
        const why = st.reasonDetail ?? REFUSED[st.reason ?? ""] ?? "see the container logs";
        const extraSnap = st.snapshotArchiveId && !why.includes(st.snapshotArchiveId) ? snap : "";
        return {
          tone: "warn",
          text: `The launcher refused: ${why}.${extraSnap} Nothing was changed.`,
        };
      }
      case "failed":
        return {
          tone: "danger",
          text: st.reasonDetail
            ? `The upgrade failed (${st.reasonDetail}). Run docker exec <container> launcher status for details.${snap}`
            : (FAILED[st.reason ?? ""] ?? "The container launcher stopped before anything changed. Run docker exec <container> launcher status for details."),
        };
      case "undone":
        return {
          tone: "danger",
          text: `The launcher undid the upgrade to ${v}${detail}. ${st.request?.from ?? "The previous release"} serves again.${snap} To try ${v} again, clear it first if it is listed under Undone releases.`,
        };
      case "interrupted":
        return {
          tone: "danger",
          text: `The upgrade was interrupted${detail}. The launcher finishes or undoes it automatically on start; inspect docker exec <container> launcher status.${snap}`,
        };
      case "cancelled":
        return { tone: "neutral", text: "Cancelled before the launcher stopped Varlatch. Nothing was changed." };
      case "expired":
        return { tone: "warn", text: "The launcher did not claim the request within 10 minutes, so it expired. Nothing was changed." };
    }
    return null;
  }
  if (tooLate && !isOver(st.state)) {
    return { tone: "warn", text: "Too late to cancel: the host has taken this request. It goes on, or refuses, as the steps below show." };
  }
  switch (st.state) {
    case "done":
      return { tone: "ok", text: `Upgraded to ${v}. The audit log records it as installation.upgraded.` };
    case "refused":
      return { tone: "warn", text: `The host refused: ${REFUSED[st.reason ?? ""] ?? "see the host's log"}. Nothing was changed.` };
    case "failed":
      return { tone: "danger", text: FAILED[st.reason ?? ""] ?? FAILED.error! };
    case "undone":
      return {
        tone: "danger",
        text: `A health check of ${v} failed, so the host went back: ${st.request?.from ?? "the previous release"} serves, on its database as it was. sudo cat /etc/varlatch/upgrade.json on the host says which check failed. ${v} is not offered here again; a newer release is.`,
      };
    case "interrupted":
      return { tone: "danger", text: "The upgrade was interrupted. The host finishes or undoes it at its next start, or with sudo varlatch upgrade." };
    case "cancelled":
      return { tone: "neutral", text: "Cancelled before the host took it. Nothing was changed." };
    case "expired":
      return { tone: "warn", text: "The host did not take the request within 10 minutes, so it expired. Nothing was changed." };
  }
  return null;
}

/** Whether the version a server answers is another than the one the tab began with: the new release opened. */
export function opened(running: string, serverVersion: string | undefined): boolean {
  return serverVersion !== undefined && serverVersion !== running;
}
