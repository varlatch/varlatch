// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { useQuery } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";
import type { InstallationReplication } from "@varlatch/protocol";
import { Callout, SectionCard, Status } from "../../components/ui";
import { useSession } from "../../lib/session";
import { useDefinitiveAnswer } from "../access/shared";
import { useCapability } from "../projects/hooks";
import { replicaDate, replicaHealth, replicaUnavailable } from "./backupHealth";

const replicaStatusKey = ["installation-replication"] as const;

// Both callers mount this only after a successful Installation Admin backups read.
function useReplicaStatus() {
  const { api } = useSession();
  const supported = useCapability("installation.replication");
  const status = useQuery({
    queryKey: replicaStatusKey,
    queryFn: () => api.getInstallationReplication(),
    enabled: supported,
    staleTime: 0,
    refetchOnMount: "always",
    refetchInterval: 60_000,
    retry: false,
  });
  const answer = useDefinitiveAnswer(status, replicaStatusKey);
  return {
    supported,
    failed: status.isError || answer === "denied",
    data: supported && answer === "granted" && status.isSuccess && status.isFetchedAfterMount ? status.data : undefined,
  };
}

/** Only once replication is turned on, or when its state cannot be read. */
export function ReplicationCard() {
  const { supported, failed, data } = useReplicaStatus();
  if (!supported || (!failed && data?.enabled !== true)) return null;
  const health = data && replicaHealth(data);
  return (
    <SectionCard
      title="Replication"
      className="mt-6"
      actions={health && <Status tone={health.tone}>{health.label}</Status>}
      data-testid="installation-replication"
    >
      <div className="space-y-4 px-5 py-4">
        {failed && <Callout tone="warn">{replicaUnavailable}</Callout>}
        {data && health && (
          <>
            {health.tone !== "error" && <ReplicaFacts data={data} />}
            {health.warnings.length > 0 && (
              <Callout tone={health.tone === "error" ? "danger" : "warn"} icon={<TriangleAlert size={17} />}>
                <ul className="space-y-1">
                  {health.warnings.map((warning) => <li key={warning}>{warning}</li>)}
                </ul>
              </Callout>
            )}
            <p className="text-xs text-muted">
              Run on the host <code className="font-mono text-fg">sudo varlatch admin replication {health.command}</code>
            </p>
          </>
        )}
      </div>
    </SectionCard>
  );
}

export function ReplicationWarnings() {
  const { supported, failed, data } = useReplicaStatus();
  if (!supported) return null;
  const warnings = failed ? [replicaUnavailable] : data ? replicaHealth(data).warnings : [];
  if (warnings.length === 0) return null;
  return (
    <div className="border-t border-bd px-5 py-3" data-testid="settings-replication-warnings">
      <p className="flex items-center gap-2 text-sm font-medium">
        <TriangleAlert size={15} className="text-warn" aria-hidden="true" />
        Replication
      </p>
      <ul className="mt-1 space-y-1 text-xs text-muted">
        {warnings.map((warning) => <li key={warning}>{warning}</li>)}
      </ul>
    </div>
  );
}

function ReplicaFacts({ data }: { data: InstallationReplication }) {
  const checkAt = replicaDate(data.selfCheck?.lastAt);
  const check = data.selfCheck?.status === "ok" ? "Passed" : data.selfCheck?.status === "failed" ? "Failed"
    : data.selfCheck?.status === "skipped_low_space" ? "Skipped" : "No result yet";
  const queue = Number.isSafeInteger(data.spoolObjects) && data.spoolObjects >= 0
    ? data.spoolObjects === 0 ? "Empty" : `${data.spoolObjects} queued · ${size(data.spoolBytes)} · oldest ${age(data.spoolOldestAgeSec)}`
    : "Unknown";
  const facts = [
    ["Current chain age", data.chainAgeSec > 0 ? age(data.chainAgeSec) : "Unknown"],
    ["Last confirmed upload", replicaDate(data.lastRecordedAt) ?? "No upload confirmed yet"],
    ["Upload queue", queue],
    ["Last self-check", checkAt ? `${check} · ${checkAt}` : check],
  ];
  return (
    <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
      {facts.map(([label, fact]) => (
        <div key={label}>
          <dt className="text-xs text-muted">{label}</dt>
          <dd className="mt-1 text-sm font-medium">{fact}</dd>
        </div>
      ))}
    </dl>
  );
}

function age(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "unknown";
  if (seconds >= 86_400) return `${Math.floor(seconds / 86_400)}d`;
  if (seconds >= 3600) return `${Math.floor(seconds / 3600)}h`;
  if (seconds >= 60) return `${Math.floor(seconds / 60)}m`;
  return "<1m";
}

function size(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "size unknown";
  for (const [unit, scale] of [["GiB", 2 ** 30], ["MiB", 2 ** 20], ["KiB", 2 ** 10]] as const) {
    if (bytes >= scale) return `${(bytes / scale).toFixed(1)} ${unit}`;
  }
  return `${bytes} B`;
}
