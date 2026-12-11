// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Archive, CircleCheck, Clock, FileArchive, RotateCcw, Terminal, TriangleAlert } from "lucide-react";
import { formatDateTime, timeAgo, useNow } from "../../lib/time";
import { Badge, Button, Callout, EmptyState, SectionCard, Status, table, cn } from "../../components/ui";
import { CodeBlock } from "../../components/CodeBlock";
import { Dialog } from "../../components/Dialog";
import { PageHeader, Tabs } from "../../components/PageHeader";
import { FullPageLoading } from "../../shell/AuthScreens";
import { archivePassed, backupHealth } from "./backupHealth";
import { ReplicationCard } from "./ReplicationCard";
import { useInstallationBackups } from "./useInstallationBackups";
import { TailnetTab } from "./TailnetTab";
import { ReleaseTab } from "./ReleaseTab";
import { OutboundTab } from "./OutboundTab";
import { WatcherTab, useWatcherShown } from "./WatcherTab";
import { RemoteRenewalTab } from "./RemoteRenewalTab";
import { remoteRenewalAvailable } from "../renewal/renewal";
import { DeploymentChoice, hostCommand, type Deployment } from "./deployment";
import { NewerReleaseDot, useInstallationRelease } from "./releaseNotice";

/**
 * Installation settings, for Installation Admins: backups, Tailscale,
 * releases, the outbound policy and, once it is set up, the offline
 * watcher. The operator changes them all on the host (the API is
 * read-only by design), so the actions here explain the commands instead of
 * running them. Remote renewal (ADR-0074, the Go server only) is the
 * exception: an Installation Admin sets it here. Tabs live in `?tab=` so
 * links can deep-link.
 */

const TABS = ["backups", "tailnet", "release", "outbound", "watcher", "renewal"] as const;
type TabKey = (typeof TABS)[number];
const TAB_TEXT: Record<TabKey, { label: string; subtitle: string }> = {
  backups: { label: "Backups", subtitle: "Encrypted archives of this whole installation." },
  tailnet: { label: "Tailnet", subtitle: "Tailscale on this installation, as varlatchd checks it." },
  release: { label: "Release", subtitle: "Whether a newer release exists, as the host last checked." },
  outbound: { label: "Outbound", subtitle: "Which destinations Organizations may reach, as the host allows them." },
  watcher: { label: "Watcher", subtitle: "Whether an outside service would notice this server going quiet." },
  renewal: { label: "Remote renewal", subtitle: "Whether people may renew a machine's session from their phone, and for how long." },
};

export function InstallationPage() {
  const now = useNow();
  const [searchParams, setSearchParams] = useSearchParams();
  const raw = searchParams.get("tab");
  const renewal = remoteRenewalAvailable();
  const tab: TabKey = (TABS as readonly string[]).includes(raw ?? "") && (raw !== "renewal" || renewal) ? (raw as TabKey) : "backups";
  const backups = useInstallationBackups();
  const [howTo, setHowTo] = useState<"create" | "restore" | null>(null);
  // Asked only once the admin-only backups read succeeded (ADR-0049).
  const admin = Boolean(backups.data);
  const release = useInstallationRelease(admin);
  // The offline watcher's tab only once it is set up (ADR-0072).
  const watcherTab = useWatcherShown(admin);

  if (tab === "backups" && backups.isLoading) return <FullPageLoading />;
  const header = (
    <PageHeader
      breadcrumbs={[{ label: "Installation" }, { label: TAB_TEXT[tab].label }]}
      title="Installation"
      subtitle={TAB_TEXT[tab].subtitle}
      tabs={
        <Tabs
          aria-label="Installation sections"
          active={tab}
          onSelect={(key) => setSearchParams({ tab: key }, { replace: true })}
          items={[
            { key: "backups", label: "Backups", "data-testid": "installation-tab-backups" },
            { key: "tailnet", label: "Tailnet", "data-testid": "installation-tab-tailnet" },
            {
              key: "release",
              label: (
                <span className="inline-flex items-center gap-1.5">
                  Release
                  {release.data?.newer && <NewerReleaseDot />}
                </span>
              ),
              "data-testid": "installation-tab-release",
            },
            { key: "outbound", label: "Outbound", "data-testid": "installation-tab-outbound" },
            ...(watcherTab ? [{ key: "watcher", label: "Watcher", "data-testid": "installation-tab-watcher" }] : []),
            ...(renewal ? [{ key: "renewal", label: "Remote renewal", "data-testid": "installation-tab-renewal" }] : []),
          ]}
        />
      }
      actions={
        tab === "backups" &&
        admin && (
          <>
            <Button variant="secondary" icon={<RotateCcw size={15} />} onClick={() => setHowTo("restore")}>
              Run a restore drill
            </Button>
            <Button variant="primary" icon={<Archive size={15} />} onClick={() => setHowTo("create")}>
              Create an archive
            </Button>
          </>
        )
      }
    />
  );
  if (tab === "tailnet" || tab === "release" || tab === "outbound" || tab === "watcher" || tab === "renewal") {
    return (
      <>
        {header}
        <div role="tabpanel">
          {tab === "tailnet" ? (
            <TailnetTab />
          ) : tab === "release" ? (
            <ReleaseTab admin={admin} checking={backups.isLoading} error={backups.error} />
          ) : tab === "outbound" ? (
            <OutboundTab admin={admin} checking={backups.isLoading} />
          ) : tab === "watcher" ? (
            <WatcherTab admin={admin} checking={backups.isLoading} />
          ) : (
            <RemoteRenewalTab admin={admin} checking={backups.isLoading} />
          )}
        </div>
      </>
    );
  }
  if (!backups.data) {
    return (
      <>
        {header}
        <Callout tone="danger" icon={<TriangleAlert size={17} />} title="Backup status is unavailable">
          Installation Admin authority is required to see this installation's backups.
        </Callout>
      </>
    );
  }
  const data = backups.data;
  const health = backupHealth(data, now);
  const verifiedCount = data.archives.filter(archivePassed).length;

  return (
    <>
      {header}
      <div className="grid gap-4 sm:grid-cols-3">
        <Stat
          icon={health.latest ? <CircleCheck size={20} className={health.tone === "ok" ? "text-accent" : "text-warn"} /> : <TriangleAlert size={20} className="text-deny" />}
          label="Last archive"
          value={health.latest ? timeAgo(health.latest.createdAt, now) : "None yet"}
          hint={health.latest ? formatDateTime(health.latest.createdAt) : "Create the first archive on the host"}
        />
        <Stat
          icon={<CircleCheck size={20} className={health.verified && archivePassed(health.verified) ? "text-accent" : "text-muted"} />}
          label="Last verification"
          value={health.verified ? timeAgo(health.verified.verification!.checkedAt, now) : "Never"}
          hint={health.verified ? (archivePassed(health.verified) ? "All checks passed" : "Checks failed") : "Verify archives with --record"}
        />
        <Stat
          icon={<FileArchive size={20} className="text-muted" />}
          label="Archives on record"
          value={String(data.archives.length)}
          hint={`${verifiedCount} verified`}
        />
      </div>

      {data.warnings.length > 0 && (
        <div className="mt-6 space-y-2">
          {data.warnings.map((w) => (
            <Callout key={w} tone="warn" icon={<TriangleAlert size={17} />} role="alert">
              {w}
            </Callout>
          ))}
        </div>
      )}
      <Callout tone="neutral" icon={<Clock size={17} />} className="mt-6">
        Keep every required Root KEK version and the independent Backup Encryption Key for as long as you keep the
        archives that need them. Verifying a key here does not prove a separate off-host copy exists.
      </Callout>

      {backups.canShowReplica && <ReplicationCard />}

      <SectionCard title="Archives" className="mt-6" bodyClassName={table.wrap} data-testid="settings-backups">
        {data.archives.length === 0 ? (
          <EmptyState icon={<Archive size={20} />} title="No archives yet" description="Run the create command on the host; archives appear here once recorded." />
        ) : (
          <table className={table.table}>
            <thead>
              <tr>
                <th className={table.th}>Created</th>
                <th className={table.th}>Archive</th>
                <th className={table.th}>Release</th>
                <th className={table.th}>Keys</th>
                <th className={table.th}>Verification</th>
                <th className={table.th}>Off-host copy</th>
              </tr>
            </thead>
            <tbody>
              {data.archives.map((a) => (
                <tr key={a.archiveId} className={cn(table.tr, table.trHover)}>
                  <td className={cn(table.td, "whitespace-nowrap")} title={formatDateTime(a.createdAt)}>
                    {timeAgo(a.createdAt, now)}
                  </td>
                  <td className={table.td}>
                    <Badge className="font-mono">{a.archiveId.slice(0, 8)}</Badge>
                  </td>
                  <td className={cn(table.td, "font-mono text-[13px]")}>{a.release}</td>
                  <td className={cn(table.td, "font-mono text-[13px] text-muted")}>{a.requiredKeyVersions.join(", ")}</td>
                  <td className={table.td}>
                    {a.verification ? (
                      <Status tone={archivePassed(a) ? "ok" : "error"}>
                        {archivePassed(a) ? "verified" : "checks failed"}
                        <span className="text-xs text-muted">{timeAgo(a.verification.checkedAt, now)}</span>
                      </Status>
                    ) : (
                      <Status tone="muted">not verified</Status>
                    )}
                  </td>
                  <td className={cn(table.td, "text-[13px]")}>
                    {a.delivery ? (
                      <span>
                        {a.delivery.destination}
                        <span className="block text-xs text-muted">
                          {a.delivery.remoteVerification
                            ? a.delivery.remoteVerification.integrity && a.delivery.remoteVerification.compatibility && a.delivery.remoteVerification.keyMatch
                              ? "retrieval checked"
                              : "retrieval check failed"
                            : "retrieval not checked"}
                        </span>
                      </span>
                    ) : (
                      <span className="text-muted">none recorded</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </SectionCard>
      <HowToDialog kind={howTo} onClose={() => setHowTo(null)} />
    </>
  );
}

function Stat({ icon, label, value, hint }: { icon: React.ReactNode; label: string; value: string; hint: string }) {
  return (
    <div className="flex items-start gap-4 rounded-xl border border-bd bg-raised px-5 py-4">
      <span className="mt-1">{icon}</span>
      <span>
        <span className="block text-[13px] text-muted">{label}</span>
        <span className="block text-[22px] font-semibold tracking-tight">{value}</span>
        <span className="block text-xs text-muted">{hint}</span>
      </span>
    </div>
  );
}

const DOCS_BACKUP_URL = "https://docs.varlatch.com/operations/backup/";

function HowToDialog({ kind, onClose }: { kind: "create" | "restore" | null; onClose: () => void }) {
  const [deployment, setDeployment] = useState<Deployment>("host");
  if (!kind) return null;
  const create = kind === "create";
  return (
    <Dialog
      open
      onClose={onClose}
      size="lg"
      icon={
        <span className="flex size-9 items-center justify-center rounded-lg border border-bd bg-inset text-muted">
          <Terminal size={17} />
        </span>
      }
      title={create ? "Create an archive" : "Run a restore drill"}
      description={
        create
          ? "varlatchd makes and verifies archives on its schedule, with the keys that never reach the dashboard. Make one now, on the host:"
          : "A drill restores the latest archive onto a fresh host and checks the restored installation. Run it on a separate host where nothing else runs, never over the live one:"
      }
      footer={
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className="space-y-4">
        {create ? (
          <>
            <DeploymentChoice value={deployment} onChange={setDeployment} />
            <CodeBlock lines={[hostCommand(deployment, "varlatch admin backup run")]} data-testid="backup-create-lines" />
            <p className="text-[13px] text-muted">It verifies the archive and records the result, so this page shows it.</p>
          </>
        ) : (
          <CodeBlock
            data-testid="backup-restore-lines"
            lines={[
              "sudo varlatch setup --restore /recovery/ARCHIVE-ID.vltbak \\",
              "  --root-kek-file /recovery/root-kek --backup-key-file /recovery/backup-key",
            ]}
          />
        )}
        <p className="text-[13px] text-muted">
          The full procedure, including off-host destinations{create ? "" : ", the container image and keeping clients away"}, is in the operations guide:{" "}
          <a className="link" href={create ? DOCS_BACKUP_URL : `${DOCS_BACKUP_URL}#rehearse-a-restore`} target="_blank" rel="noreferrer">
            Backups and recovery
          </a>
        </p>
      </div>
    </Dialog>
  );
}
