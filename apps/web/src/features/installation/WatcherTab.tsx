// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { useQuery } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";
import type { InstallationWatcher } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { formatDateTime } from "../../lib/time";
import { Callout, SectionCard, Skeleton, Status } from "../../components/ui";
import { CodeBlock } from "../../components/CodeBlock";
import { errorMessage } from "../../shell/Shell";
import { useCapability } from "../projects/hooks";

export const installationWatcherKey = ["installation-watcher"] as const;

/** Where to hear when Varlatch Cloud opens. */
const CLOUD_URL = "https://varlatch.com/cloud";

/** The one command that pairs this host, run by root on it. */
export const PAIR_COMMAND = "sudo varlatch admin watcher pair";

type Tone = "ok" | "warn" | "error" | "muted";

/**
 * The watcher's headline, as doctor's watcher line says it: off, not
 * paired, pair again, being watched, monitoring suspended, not known yet,
 * or not watched. `pair` is true when only pairing again on the host
 * helps.
 */
export function watcherSummary(st: InstallationWatcher): { tone: Tone; headline: string; detail: string; pair: boolean } {
  if (!st.enabled) return { tone: "muted", headline: "Off", detail: "No heartbeat is sent. Pairing this host turns the watcher on.", pair: true };
  if (st.credentialProblem)
    return { tone: "error", headline: "Not paired", detail: `The Watcher Credential's file cannot be used: ${st.credentialProblem}`, pair: true };
  if (st.pairAgain)
    return { tone: "error", headline: "Pair again", detail: `The watcher service ended this host's credential (${st.pairAgain}). Nothing is watched until it is paired again.`, pair: true };
  switch (st.coverage) {
    case "watched":
      return { tone: "ok", headline: "Being watched", detail: "The watcher service accepted a beat within the last 15 minutes.", pair: false };
    case "suspended":
      return { tone: "warn", headline: "Monitoring suspended", detail: `${st.why}. The watcher service resumes it by itself; nothing to do on this host.`, pair: false };
    case "unknown":
      return { tone: "muted", headline: "Not known yet", detail: st.why ? `${capital(st.why)}.` : "No beat has been accepted yet.", pair: false };
    default:
      return { tone: "error", headline: "Not watched", detail: st.why ? `${capital(st.why)}.` : "No beat has been accepted.", pair: false };
  }
}

function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** What the watcher service said in its last accepted answer. */
export function serviceSaid(st: InstallationWatcher): string {
  if (st.pairAgain) return `Pair again (${st.pairAgain})`;
  if (!st.monitoring) return "Nothing yet";
  return `${capital(st.monitoring)}${st.reason ? ` (${st.reason})` : ""}`;
}

/**
 * The offline watcher's state, asked only by Installation Admins of a
 * server that reports it. `poll` asks again every minute: varlatchd beats
 * every 5 minutes, so that shows a change soon enough.
 */
function useWatcher(admin: boolean, poll: boolean) {
  const { api } = useSession();
  const supported = useCapability("installation.watcher");
  const watcher = useQuery({
    queryKey: installationWatcherKey,
    queryFn: () => api.getInstallationWatcher(),
    enabled: admin && supported,
    retry: false,
    refetchInterval: poll ? 60_000 : false,
  });
  return { supported, watcher };
}

/**
 * Whether the tab is worth showing: once the watcher is turned on, or when
 * its state cannot be read. Off says nothing the operator did not choose.
 */
export function useWatcherShown(admin: boolean): boolean {
  const { supported, watcher } = useWatcher(admin, false);
  return admin && supported && (watcher.isError || watcher.data?.enabled === true);
}

/**
 * The offline watcher (ADR-0072 Decision 7), for Installation Admins: the
 * coverage, this host's own facts apart from what the watcher service said,
 * and the command that pairs it. Read-only by design: pairing and
 * unpairing are root's, on the host, and the credential is never shown.
 */
export function WatcherTab({ admin, checking }: { admin: boolean; checking: boolean }) {
  const { supported, watcher } = useWatcher(admin, true);
  if (checking || watcher.isLoading) return <Skeleton className="h-48" />;
  if (!admin) {
    return (
      <Callout tone="danger" icon={<TriangleAlert size={17} />} title="The watcher's state is unavailable" data-testid="watcher-error">
        Installation Admin authority is required to see this installation's watcher.
      </Callout>
    );
  }
  if (!supported || watcher.isError || !watcher.data) {
    return (
      <Callout tone="danger" icon={<TriangleAlert size={17} />} title="The watcher's state is unavailable" data-testid="watcher-error">
        {watcher.error ? errorMessage(watcher.error) : "This server does not report an offline watcher."}
      </Callout>
    );
  }
  return <WatcherReport watcher={watcher.data} />;
}

function when(at: string): string {
  return at ? formatDateTime(at) : "Never";
}

export function WatcherReport({ watcher: st }: { watcher: InstallationWatcher }) {
  const summary = watcherSummary(st);
  return (
    <div className="space-y-6">
      <SectionCard
        title="Coverage"
        description="Whether the watcher service would notice this server going quiet. Pairing, unpairing and the watcher's settings are set on the host; they cannot be changed here."
        data-testid="watcher-coverage"
      >
        <div className="space-y-2 px-5 py-4 text-[14px]">
          <Status tone={summary.tone}>
            <span data-testid="watcher-headline">{summary.headline}</span>
          </Status>
          <p className="text-muted" data-testid="watcher-detail">
            {summary.detail}
          </p>
          {st.credentialMode && (
            <p className="text-warn" data-testid="watcher-credential-mode">
              Credential file: {st.credentialMode}
            </p>
          )}
        </div>
      </SectionCard>
      {st.enabled && (
        <div className="grid gap-6 lg:grid-cols-2">
          <SectionCard title="This host" description="What varlatchd saw and sent." data-testid="watcher-host">
            <dl className="grid gap-x-8 gap-y-3 px-5 py-4 text-[14px] sm:grid-cols-[max-content_1fr]">
              <dt className="text-muted">Watcher service</dt>
              <dd className="font-mono text-[13px]">{st.endpoint}</dd>
              <dt className="text-muted">Ready</dt>
              <dd>{st.ready ? "Yes" : "No"}</dd>
              <dt className="text-muted">Held</dt>
              <dd>{st.held ? "Yes (restored, not resumed)" : "No"}</dd>
              <dt className="text-muted">Last beat sent</dt>
              <dd data-testid="watcher-last-sent">{when(st.lastSent)}</dd>
              <dt className="text-muted">Last beat accepted</dt>
              <dd data-testid="watcher-last-accepted">{when(st.lastAccepted)}</dd>
              {st.lastError && (
                <>
                  <dt className="text-muted">Last failure</dt>
                  <dd className="text-deny" data-testid="watcher-last-error">
                    {st.lastError}
                  </dd>
                </>
              )}
            </dl>
          </SectionCard>
          <SectionCard title="The watcher service said" description="In its last accepted answer." data-testid="watcher-service">
            <dl className="grid gap-x-8 gap-y-3 px-5 py-4 text-[14px] sm:grid-cols-[max-content_1fr]">
              <dt className="text-muted">Monitoring</dt>
              <dd data-testid="watcher-service-said">{serviceSaid(st)}</dd>
              {st.warning && (
                <>
                  <dt className="text-muted">Warning</dt>
                  <dd className="text-warn" data-testid="watcher-warning">
                    {st.warning}
                  </dd>
                </>
              )}
            </dl>
          </SectionCard>
        </div>
      )}
      {summary.pair && (
        <SectionCard
          title={st.enabled ? "Pair this host again" : "Turn the watcher on"}
          description={
            st.enabled ? (
              "Get a Watcher Pairing Code in the watcher service's portal, then run this as root on the host. The credential it writes stays on the host."
            ) : (
              <>
                Offline monitoring is part of Varlatch Cloud. Varlatch Cloud, our hosted off-site backup, is coming soon.{" "}
                <a className="link" href={CLOUD_URL} target="_blank" rel="noreferrer" data-testid="watcher-cloud-link">
                  Hear when it opens
                </a>
                . Once it is open, get a Watcher Pairing Code there, then run this as root on the host. The credential it writes stays on the host.
              </>
            )
          }
          data-testid="watcher-pair"
        >
          <div className="px-5 py-4">
            <CodeBlock lines={[PAIR_COMMAND]} data-testid="watcher-pair-command" />
          </div>
        </SectionCard>
      )}
    </div>
  );
}
