// SPDX-License-Identifier: AGPL-3.0-or-later
import type { InstallationBackups, InstallationReplication } from "@varlatch/protocol";
import { formatDateTime, timeAgo } from "../../lib/time";

type Archive = InstallationBackups["archives"][number];

export function archivePassed(a: Archive): boolean {
  const v = a.verification;
  return Boolean(v && v.integrity && v.compatibility && v.keyMatch);
}

/** One-line health summary for the backups cards, plus a 7-day strip. */
export function backupHealth(data: InstallationBackups, now: number) {
  const latest = data.archives[0];
  const verified = data.archives.filter((a) => a.verification).sort((a, b) => b.verification!.checkedAt.localeCompare(a.verification!.checkedAt))[0];
  const ageHours = latest ? (now - new Date(latest.createdAt).getTime()) / 3_600_000 : Infinity;
  const tone: "ok" | "warn" | "error" = data.warnings.length > 0 || ageHours > 48 ? (ageHours > 72 || !latest ? "error" : "warn") : "ok";
  const headline = latest
    ? `Last archive ${timeAgo(latest.createdAt, now)}${verified && archivePassed(verified) ? " · verified" : ""}`
    : "No archive yet";
  const detail = data.warnings[0] ?? (verified ? `Last verification ${timeAgo(verified.verification!.checkedAt, now)}` : "No archive has been verified yet");
  const lastWeek = Array.from({ length: 7 }, (_, i) => {
    const d = new Date(now - (6 - i) * 86_400_000);
    const day = d.toISOString().slice(0, 10);
    return { day, count: data.archives.filter((a) => a.createdAt.slice(0, 10) === day).length };
  });
  return { tone, headline, detail, lastWeek, latest, verified };
}

export function replicaDate(value: string | undefined): string | undefined {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) ? formatDateTime(value) : undefined;
}

export const replicaUnavailable = "Replication status is unavailable.";

const pauseDetails = new Map([
  ["wal_hook_unavailable", "The host could not start database change capture."],
  ["kek_rotation_in_progress", "Replication is paused during Root KEK rotation."],
  ["rate_limited", "The cloud rate limit delayed replica uploads."],
  ["cloud_maintenance", "Cloud maintenance delayed replica uploads."],
  ["cloud_brake", "The cloud temporarily paused replica uploads."],
  ["cloud_pressure", "Cloud storage is under pressure. The host will retry."],
  ["cloud_transient", "The cloud could not accept an upload. The host will retry."],
  ["validation_failed", "The cloud rejected a replica request. Check replication status on the host."],
]);

export function replicaHealth(data: InstallationReplication): {
  label: string;
  tone: "ok" | "warn" | "error" | "muted";
  warnings: string[];
  command: "enable" | "status";
} {
  if (data.enabled === false) return { label: "Off", tone: "muted", warnings: [], command: "enable" };
  const causes = new Set(Array.isArray(data.degraded) ? data.degraded : []);
  if (causes.has("unavailable") || data.reason === "replication_unavailable" || data.enabled !== true ||
      !["active", "paused", "stopped"].includes(data.shipping)) {
    return { label: "Unavailable", tone: "error", warnings: [replicaUnavailable], command: "status" };
  }
  const warnings: string[] = [];
  if (data.lagSec > 600 || causes.has("lag")) warnings.push("The last confirmed upload is more than 10 minutes old.");
  if (data.selfCheck?.status === "failed" || causes.has("self_check_failed")) warnings.push("The last replica self-check failed.");
  if (data.selfCheck?.status === "skipped_low_space") warnings.push("The last self-check was skipped because the host is low on disk space.");
  if (causes.has("base_mismatch")) warnings.push("A base comparison found a mismatch. Check the replacement replica.");
  if (data.forkWarning || causes.has("fork")) warnings.push("The cloud reported a conflicting replica chain.");
  if (causes.has("capture_off") || data.reason === "capture_disabled_by_operator") warnings.push("Capture is turned off on the host.");
  if (data.broken) warnings.push("The replica needs a new base.");
  const credentialProblem = causes.has("credential") || [
    "credential_missing", "credential_invalid", "credential_mismatch", "credential_mode", "credential_revoked",
  ].includes(data.reason ?? "");
  if (data.credentialNeedsPersistence) warnings.push("Save the Replication Credential on the host.");
  else if (credentialProblem) warnings.push("The host needs a valid Replication Credential.");
  if (causes.has("quota") || data.reason === "replica_quota" || data.reason === "replica_quota_base") warnings.push("Replica storage is full.");
  if (causes.has("base_too_large") || data.reason === "base_too_large") warnings.push("The database exceeds the replica size limit.");
  if (causes.has("not_entitled") || ["not_entitled", "replication_disabled_cloud", "decommissioned"].includes(data.reason ?? "")) {
    warnings.push("The cloud has paused replication for this installation.");
  }
  if (data.billingWarning === "past_due") warnings.push("The hosted service asks you to look at this installation's plan. See its portal.");
  const cutoff = replicaDate(data.cutoffAt);
  if (cutoff) warnings.push(`Replication cutoff: ${cutoff}.`);
  const pauseDetail = pauseDetails.get(data.reason ?? "");
  if (pauseDetail) warnings.push(pauseDetail);
  const paused = data.shipping === "paused" || data.shipping === "stopped";
  if (paused && warnings.length === 0) warnings.push("Shipping is paused. Check replication status on the host.");
  return {
    label: paused ? "Paused" : warnings.length > 0 ? "Warning" : "Active",
    tone: warnings.length > 0 ? "warn" : "ok",
    warnings,
    command: data.credentialNeedsPersistence || credentialProblem ? "enable" : "status",
  };
}
