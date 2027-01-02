// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Info, Loader2, RefreshCw, TriangleAlert } from "lucide-react";
import type { InstallationRelease, ReleasePathStep, UpgradePreflightLine, UpgradeRequestState } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useCapability } from "../projects/hooks";
import { formatDateTime, timeAgo, useNow } from "../../lib/time";
import { Button, Callout, Fold, SectionCard, Skeleton, Status, cn } from "../../components/ui";
import { CodeBlock } from "../../components/CodeBlock";
import { errorMessage } from "../../shell/Shell";
import { unanswered, useInstallationRelease } from "./releaseNotice";
import {
  DEFAULT_RELEASE_REPO,
  DOCS_BACKUP_URL,
  DOCS_CHECK_URL,
  DOCS_DIGEST_URL,
  DOCS_PREFLIGHT_URL,
  DOCS_RESTORE_URL,
  DOCS_SCHEDULE_URL,
  DOCS_UPGRADE_URL,
  checkLines,
  deploymentLabel,
  hasFailingBackupLine,
  isManagedContainer,
  isOutboundGitHubBlocked,
  isPinnedContainer,
  lastFailure,
  launcherAccepts,
  launcherTrustLabel,
  offeredRelease,
  preflightDocs,
  preflightTone,
  releaseSummary,
  reportedDeployment,
  requiresNewerLauncher,
  rollbackSentence,
  upgradeGuide,
  type UpgradeGuide,
} from "./releaseStatus";
import { DeploymentChoice, type Deployment } from "./deployment";
import { WebUpgrade } from "./WebUpgrade";
import { isOver, oneClickVersion } from "./webUpgradeStatus";

/**
 * Updates, for Installation Admins (ADR-0049, ADR-0065 phase 1): the host's
 * last look for a newer release, what it verified of it, the upgrade's
 * pre-flight checklist and the exact commands to run on the host; and, on a
 * systemd host whose helper is installed (phase 2), the button that asks the
 * host to upgrade, and how far it got. The dashboard never upgrades Varlatch
 * itself.
 */
export function ReleaseTab({ admin, checking, error }: { admin: boolean; checking: boolean; error: unknown }) {
  const release = useInstallationRelease(admin);
  const canUpgrade = useCapability("installation.upgrade");
  const now = useNow();
  if (checking || release.isLoading) return <Skeleton className="h-48" />;
  if (!admin) {
    if (unanswered(error)) return <NotAnswering error={error} />;
    return (
      <Callout tone="danger" icon={<TriangleAlert size={17} />} title="Updates are unavailable" data-testid="release-error">
        Only whoever administers this server can see its updates.
      </Callout>
    );
  }
  // A report already on the page stays there, its upgrade's progress too.
  const lost = release.isError && unanswered(release.error);
  if (release.isError && !lost) {
    return (
      <Callout tone="danger" icon={<TriangleAlert size={17} />} title="Updates are unavailable" data-testid="release-error">
        {errorMessage(release.error)}
      </Callout>
    );
  }
  return (
    <div className="space-y-4">
      {lost && <NotAnswering error={release.error} />}
      {release.data && <ReleaseReport release={release.data} now={now} oneClick={<WebUpgrade release={release.data} />} canUpgrade={canUpgrade} checkNow={<CheckNow />} />}
    </div>
  );
}

/** Nothing answers: most often Varlatch restarting during an upgrade. The page reads again until it does. */
function NotAnswering({ error }: { error: unknown }) {
  const last = useQueryClient().getQueryData<UpgradeRequestState>(["installation-upgrade-request"]);
  return (
    <Callout tone="warn" icon={<Loader2 size={17} className="animate-spin" />} title="Varlatch is not answering" data-testid="release-not-answering">
      {last?.request && !isOver(last.state)
        ? `It stops during the upgrade to ${last.request.version}, usually for about a minute, longer when its last backup takes longer. This page updates by itself when it is back.`
        : `It may be restarting. This page tries again every few seconds. (${errorMessage(error)})`}
    </Callout>
  );
}

/** Looks for a newer release now, on a server that can (capability installation.release-check). */
function CheckNow() {
  const { api } = useSession();
  const qc = useQueryClient();
  const supported = useCapability("installation.release-check");
  const check = useMutation({
    mutationFn: () => api.checkInstallationRelease(),
    onSuccess: (found) => qc.setQueryData(["installation-release"], found),
  });
  if (!supported) return null;
  return (
    <span className="inline-flex flex-wrap items-center justify-end gap-2">
      {check.error && (
        <span role="alert" className="text-[13px] text-danger" data-testid="release-check-error">
          {errorMessage(check.error)}
        </span>
      )}
      <Button variant="secondary" icon={<RefreshCw size={14} />} loading={check.isPending} data-testid="release-check-now" onClick={() => check.mutate()}>
        Check now
      </Button>
    </span>
  );
}

export function ReleaseReport({
  release,
  now,
  oneClick,
  canUpgrade = false,
  checkNow,
}: {
  release: InstallationRelease;
  now: number;
  oneClick?: React.ReactNode;
  /** The server takes upgrades from here (capability installation.upgrade). */
  canUpgrade?: boolean;
  checkNow?: React.ReactNode;
}) {
  const summary = releaseSummary(release, now);
  const failure = lastFailure(release, now);
  const { latest } = release;
  const reported = reportedDeployment(release);
  const [chosen, setDeployment] = useState<Deployment>("host");
  const deployment = reported ?? chosen;
  const repo = latest?.repo ?? release.lastAttempt?.repo ?? DEFAULT_RELEASE_REPO;
  return (
    <div className="space-y-6">
      <SectionCard
        title="Your version"
        data-testid="release-status"
        actions={
          <span className="inline-flex flex-wrap items-center justify-end gap-3">
            {latest && (
              <span className="text-[13px] text-muted" data-testid="release-checked-at" title={formatDateTime(latest.checkedAt)}>
                Checked {timeAgo(latest.checkedAt, now)}
              </span>
            )}
            {checkNow}
          </span>
        }
      >
        <div className="border-b border-bd px-5 py-3">
          <span data-testid="release-summary" data-tone={summary.tone}>
            <Status tone={summary.tone}>{summary.headline}</Status>
          </span>
          <span className="mt-1 block text-[13px] text-muted">{summary.detail}</span>
          {summary.tone === "muted" && !isManagedContainer(release) && (
            <div className="mt-3 space-y-2 pb-1">
              <p className="text-[13px]">To look now, run this on the server:</p>
              <CodeBlock lines={checkLines(deployment)} data-testid="release-look-command" />
            </div>
          )}
        </div>
        <dl className="grid grid-cols-1 gap-x-8 gap-y-3 px-5 py-4 text-[14px] sm:grid-cols-[max-content_1fr]">
          <dt className="text-muted">Running</dt>
          <dd className="font-mono text-[13px]" data-testid="release-running">{release.running}</dd>
          <dt className="text-muted">Latest release</dt>
          <dd data-testid="release-latest">
            {latest ? (
              <a href={latest.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-[13px] text-accent hover:underline">
                {latest.version}
                <ArrowUpRight size={13} />
              </a>
            ) : (
              <span className="text-muted">Unknown</span>
            )}
            {latest?.publishedAt && <span className="ml-2 text-xs text-muted">published {timeAgo(latest.publishedAt, now)}</span>}
          </dd>
          <dt className="text-muted">Checked in</dt>
          <dd className="font-mono text-[13px]" data-testid="release-repo">{repo}</dd>
          {release.launcher && (
            <>
              <dt className="text-muted">Trust root</dt>
              <dd
                className="font-mono text-[13px]"
                data-testid="release-launcher-trust"
                title={release.launcher.trustState?.expiresAt ? formatDateTime(release.launcher.trustState.expiresAt) : undefined}
              >
                {launcherTrustLabel(release)}
              </dd>
            </>
          )}
        </dl>
        {failure && (
          <Callout tone="warn" icon={<TriangleAlert size={17} />} className="mx-5 mb-4" data-testid="release-failure">
            {failure}
            {latest ? " The result above is from the last check that succeeded." : ""}
          </Callout>
        )}
        {isOutboundGitHubBlocked(release) && (
          <Callout tone="warn" icon={<TriangleAlert size={17} />} title="Offline or outbound-restricted container" className="mx-5 mb-4" data-testid="release-offline-upload">
            This container cannot reach GitHub under the current network or outbound policy. Download a release on another machine and upload it offline
            with <code className="font-mono text-xs">varlatch upgrade --remote --from-dir &lt;dir&gt;</code>, or deploy a newer container image by digest.
          </Callout>
        )}
      </SectionCard>

      {reported ? (
        <p className="text-[13px] text-muted" data-testid="release-deployment">
          {deploymentLabel(release, reported)}
        </p>
      ) : (
        <DeploymentChoice value={deployment} onChange={setDeployment} />
      )}

      {isManagedContainer(release) && release.launcher && release.launcher.undone.length > 0 && (
        <Callout tone="warn" icon={<TriangleAlert size={17} />} title="Undone releases" data-testid="release-undone-versions">
          The launcher previously undid: <span className="font-mono">{release.launcher.undone.join(", ")}</span>. They are not offered again
          until cleared, once what went wrong is put right:{" "}
          <code className="font-mono text-xs">docker exec &lt;container&gt; launcher clear-undone &lt;version&gt;</code>.
        </Callout>
      )}

      {isManagedContainer(release) && release.launcher?.previousSnapshot?.class === "irreversible" && (() => {
        const snap = release.launcher.previousSnapshot;
        const opId = snap.operationId || "<opID>";
        const relPath = snap.path || (snap.operationId ? `snapshots/${snap.operationId}/snapshot.vltbak` : "snapshots/<operation>/snapshot.vltbak");
        return (
          <Callout tone="warn" icon={<TriangleAlert size={17} />} title="Fast-path rollback is unavailable" data-testid="release-rollback-refused">
            The last upgrade ({release.launcher.previous ?? "previous"} → {release.running}) was irreversible, so{" "}
            <code className="font-mono text-xs">varlatch upgrade --remote --rollback</code> cannot run. Varlatch never restores automatically. To go
            back, restore the pre-upgrade snapshot archive{" "}
            <code className="font-mono text-xs">{snap.archiveId}</code> (SHA-256{" "}
            <code className="font-mono text-xs">{snap.sha256}</code>, kept at{" "}
            <code className="font-mono text-xs">{relPath}</code>): stop the container, run{" "}
            <code className="font-mono text-xs">
              docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v /srv/varlatch/data:/var/lib/varlatch -v
              /srv/varlatch/keys:/keys:ro -v /srv/varlatch/varlatchd.conf:/etc/varlatch/varlatchd.conf:ro -v
              varlatch-runtime:/var/lib/varlatch-runtime &lt;image&gt; launcher restore {opId}
            </code>
            , start the container, then run <code className="font-mono text-xs">varlatchd admin restore resume</code>.{" "}
            <DocsLink href={DOCS_RESTORE_URL}>Restoring from a backup</DocsLink>
          </Callout>
        );
      })()}

      {latest && release.newer ? (
        <UpgradeCard release={release} deployment={deployment} repo={repo} oneClick={oneClick} canUpgrade={canUpgrade} />
      ) : (
        isManagedContainer(release) && oneClick
      )}

      {isPinnedContainer(release) && (
        <SectionCard
          title="Adopt managed container upgrades"
          description="This container runs in pinned mode. Upgrades deploy a new image by digest until you adopt managed mode."
          data-testid="release-adopt-managed"
        >
          <div className="space-y-3 px-5 py-4 text-[13px]">
            <ol className="list-decimal space-y-2 pl-5 text-muted">
              <li>Mount a dedicated, writable, executable volume at <code className="font-mono text-xs">/var/lib/varlatch-runtime</code> (separate from the data volume).</li>
              <li>Set <code className="font-mono text-xs">releases = managed</code> in <code className="font-mono text-xs">varlatchd.conf</code> (requires Linux 6.2+ with Landlock ABI 3+).</li>
              <li>Start once with <code className="font-mono text-xs">VARLATCH_RELEASES_ADOPT=seed</code>, then remove that environment variable after adoption completes.</li>
            </ol>
            <CodeBlock
              lines={[
                "# In varlatchd.conf:",
                "releases = managed",
                "# First start only:",
                "VARLATCH_RELEASES_ADOPT=seed",
              ]}
            />
          </div>
        </SectionCard>
      )}

      <Fold title="How this page finds out about updates" data-testid="release-check-how">
        <div className="space-y-3 text-[13px]">
          <p className="text-muted">
            {isManagedContainer(release)
              ? "varlatchd checks GitHub daily in managed mode; your browser never does."
              : "The host checks GitHub; your browser never does. This server only downloads signed checksums from it, for an upgrade through several releases."}
          </p>
          <p className="text-muted">
            {isManagedContainer(release)
              ? "In managed mode, varlatchd runs the daily release check automatically under your outbound policy, so no host cron job is needed. You can also run a check on demand:"
              : "Run the check on the host, so this page stays current, and schedule it there once a day: it also verifies the newer release, as an upgrade would, for the checklist above."}
          </p>
          <CodeBlock lines={checkLines(deployment)} data-testid="release-check-command" />
          <p className="flex flex-wrap gap-4 text-muted">
            <DocsLink href={DOCS_SCHEDULE_URL}>Scheduling the release check</DocsLink>
            <DocsLink href={DOCS_CHECK_URL}>Newer releases in the dashboard</DocsLink>
          </p>
        </div>
      </Fold>

      <Callout tone="neutral" icon={<Info size={17} />}>
        Only the latest release receives fixes, security fixes included.
      </Callout>
    </div>
  );
}

/**
 * The upgrade to the newer release (ADR-0065 Decision 8): the target and its
 * rollback-safety, the pre-flight checklist, the one click when it is
 * offered (oneClick, phase 2), and the exact commands for this installation.
 */
function UpgradeCard({
  release,
  deployment,
  repo,
  oneClick,
  canUpgrade,
}: {
  release: InstallationRelease;
  deployment: Deployment;
  repo: string;
  oneClick?: React.ReactNode;
  canUpgrade: boolean;
}) {
  const offered = offeredRelease(release)!;
  const rollback = rollbackSentence(release);
  const guide = upgradeGuide(release, deployment);
  // With a button to upgrade, the commands are the other way: folded away.
  const clickable = canUpgrade && !release.readCredentialError && oneClickVersion(release) !== null;
  const managed = isManagedContainer(release);
  const noDest = managed && hasFailingBackupLine(release);
  const minLauncher = requiresNewerLauncher(release);
  const irreversible = managed && offered.rollbackSafe === false;
  const acceptMatched = irreversible && launcherAccepts(release, offered.version);
  const acceptUsed =
    irreversible && release.launcher?.accept?.version === offered.version && release.launcher?.accept?.used === true;
  return (
    <SectionCard
      title={release.path && release.together ? "Upgrade Varlatch" : `Upgrade to ${offered.version}`}
      description={
        managed
          ? "The container launcher verifies, snapshots, and upgrades from here or via varlatch upgrade --remote."
          : "Upgrading replaces varlatchd itself, so the host does it: from here when its helper is installed, or with the commands below."
      }
      data-testid="release-upgrade"
    >
      <div className="space-y-4 px-5 py-4 text-[13px]">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <a href={releaseUrl(repo, offered.version)} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">
            Release notes of {offered.version}
            <ArrowUpRight size={13} />
          </a>
          <span data-testid="release-rollback" data-tone={rollback.tone}>
            <Status tone={rollback.tone}>{rollback.text}</Status>
          </span>
        </div>
        {release.path && <Path path={release.path} repo={repo} />}
        {release.preflight && <Preflight lines={release.preflight} />}
        {minLauncher && (
          <Callout tone="warn" icon={<TriangleAlert size={17} />} title="Update the container image" data-testid="release-minimum-launcher">
            <p>
              Release <span className="font-mono">{minLauncher.version}</span> requires launcher{" "}
              <span className="font-mono">{minLauncher.required}</span> or newer (running{" "}
              <span className="font-mono">{minLauncher.running}</span>). Update the image by digest instead of upgrading in place.
            </p>
            {minLauncher.image && (
              <CodeBlock
                lines={[
                  minLauncher.image,
                  ...(minLauncher.image.includes("@sha256:")
                    ? [`VARLATCH_VARLATCHD_DIGEST=${minLauncher.image.slice(minLauncher.image.indexOf("@") + 1)}`]
                    : []),
                ]}
              />
            )}
          </Callout>
        )}
        {irreversible && !acceptMatched && (
          <Callout
            tone="warn"
            icon={<TriangleAlert size={17} />}
            title={acceptUsed ? "Irreversible upgrade acceptance already used" : "Irreversible upgrade requires container acceptance"}
            data-testid="release-irreversible"
          >
            <p>
              {rollback.text}{" "}
              {acceptUsed ? (
                <>
                  <code className="font-mono text-xs">VARLATCH_RELEASES_ACCEPT={offered.version}</code> was already used
                  {release.launcher?.accept?.operationId ? ` by operation ${release.launcher.accept.operationId}` : ""} and stays spent; removing the
                  variable does not retry it. If the earlier attempt ended before stopping, run{" "}
                  <code className="font-mono text-xs">docker exec &lt;container&gt; launcher clear-accept {offered.version}</code> to re-arm it;
                  otherwise wait for a newer release.
                </>
              ) : (
                <>
                  To run this irreversible upgrade from the dashboard or CLI, set{" "}
                  <code className="font-mono text-xs">VARLATCH_RELEASES_ACCEPT={offered.version}</code> in a Coolify field or Compose variable, then
                  restart the container. Remove it after the upgrade.
                </>
              )}
            </p>
            {!acceptUsed && <CodeBlock lines={[`VARLATCH_RELEASES_ACCEPT=${offered.version}`]} />}
          </Callout>
        )}
        {irreversible && acceptMatched && (
          <Callout
            tone="warn"
            icon={<TriangleAlert size={17} />}
            title="Irreversible upgrade accepted — two passkey approvals required"
            data-testid="release-irreversible"
          >
            {rollback.text} <code className="font-mono text-xs">VARLATCH_RELEASES_ACCEPT={offered.version}</code> is set and unused. Upgrading
            requires two passkey approvals (one before the pre-flight backup and one after it succeeds, before Varlatch stops). Going back means
            restoring the backup taken during this upgrade; every change after it would be lost.
          </Callout>
        )}
        {noDest && (
          <Callout tone="warn" icon={<TriangleAlert size={17} />} title="Put the off-host backup destination right" data-testid="release-backup-guided">
            The backup line above says what is wrong. <code className="font-mono text-xs">backup_destinations_file</code> and its credentials belong on
            the read-only configuration mount (<code className="font-mono text-xs">/etc/varlatch</code>) or the keys mount (
            <code className="font-mono text-xs">/keys</code>). Put it right first, or take a manual backup and follow the image-by-digest steps below.{" "}
            <DocsLink href={DOCS_BACKUP_URL}>S3-compatible destinations</DocsLink>
          </Callout>
        )}
        {oneClick}
        {guide?.oneAtATime && (
          <Callout tone="warn" icon={<TriangleAlert size={17} />} data-testid="release-one-at-a-time" title="Upgrade one release at a time">
            {guide.oneAtATime} <DocsLink href={`https://github.com/${repo}/releases`}>The releases in between</DocsLink>
          </Callout>
        )}
        {guide && (
          <Fold title={clickable ? "Or run the commands yourself" : "How to upgrade"} startOpen={!clickable || noDest} data-testid="release-guide">
            <Guide guide={guide} />
          </Fold>
        )}
        <p className="text-muted">
          The upgrade verifies the release again, takes an encrypted snapshot first, and keeps the new release only when its checks pass.{" "}
          <DocsLink href={deployment === "host" ? DOCS_UPGRADE_URL : DOCS_DIGEST_URL}>{deployment === "host" ? "Upgrading" : "Upgrading by digest"}</DocsLink>
        </p>
      </div>
    </SectionCard>
  );
}

/** The releases up to the newest, in the order they are upgraded to. */
function Path({ path, repo }: { path: ReleasePathStep[]; repo: string }) {
  return (
    <ol className="divide-y divide-bd rounded-lg border border-bd" aria-label="Releases up to the newest" data-testid="release-path">
      {path.map((step, i) => (
        <li key={step.version} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2">
          <span className="inline-flex items-center gap-2">
            <a href={releaseUrl(repo, step.version)} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-accent hover:underline">
              {step.version}
              <ArrowUpRight size={13} />
            </a>
            {i === 0 && <span className="font-medium">Next</span>}
          </span>
          <Status tone={step.rollbackSafe ? "ok" : "warn"}>{step.rollbackSafe ? "Going back needs no restore" : "Going back needs a restore"}</Status>
        </li>
      ))}
    </ol>
  );
}

const releaseUrl = (repo: string, version: string) => `https://github.com/${repo}/releases/tag/v${version}`;

function Preflight({ lines }: { lines: UpgradePreflightLine[] }) {
  // What needs a look first; what is fine is one line.
  const open = lines.filter((l) => l.status !== "pass");
  const fine = lines.filter((l) => l.status === "pass");
  const row = (line: UpgradePreflightLine) => {
    const docs = line.status === "pass" ? null : preflightDocs(line);
    return (
      <li key={line.id} className="space-y-1 px-4 py-2.5" data-testid={`preflight-${line.id}`} data-status={line.status}>
        <Status tone={preflightTone(line)}>
          <span className="text-fg">{line.title}</span>
          <span className="sr-only"> ({line.status})</span>
        </Status>
        <p className="pl-3.5 text-muted">{line.detail}</p>
        {line.remedy && (
          <p className="pl-3.5" data-testid={`preflight-${line.id}-remedy`}>
            {line.remedy}.{docs && <> <DocsLink href={docs.href}>{docs.label}</DocsLink></>}
          </p>
        )}
      </li>
    );
  };
  return (
    <div className="overflow-hidden rounded-lg border border-bd" data-testid="release-preflight">
      <div className="flex items-center justify-between gap-3 border-b border-bd px-4 py-2">
        <span className="font-medium">{open.length === 0 ? "Everything is ready for the upgrade" : "Look at this before you upgrade"}</span>
        <DocsLink href={DOCS_PREFLIGHT_URL}>What is checked</DocsLink>
      </div>
      {open.length > 0 && <ul className="divide-y divide-bd">{open.map(row)}</ul>}
      {fine.length > 0 && (
        <Fold
          title={fine.length === 1 ? "One check is fine" : `${fine.length} checks are fine`}
          className={cn("rounded-none border-0", open.length > 0 && "border-t")}
          data-testid="release-preflight-fine"
        >
          <ul className="-m-4 divide-y divide-bd">{fine.map(row)}</ul>
        </Fold>
      )}
    </div>
  );
}

function Guide({ guide }: { guide: UpgradeGuide }) {
  return (
    <div className="space-y-4">
      {guide.sections.map((section) => (
        <div key={section.testId} className="space-y-2" data-testid={section.testId}>
          <p className="font-medium">{section.title}</p>
          <ol className="list-decimal space-y-2 pl-5">
            {section.steps.map((step, i) => (
              <li key={i} className="space-y-1.5">
                <span className="text-muted">{step.title}</span>
                {step.lines && <CodeBlock lines={step.lines} data-testid={section.testId === "release-guide-host" && i === section.steps.length - 1 ? "release-upgrade-command" : undefined} />}
                {step.note && <span className="block text-muted">{step.note}</span>}
              </li>
            ))}
          </ol>
        </div>
      ))}
    </div>
  );
}

function DocsLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">
      {children}
      <ArrowUpRight size={13} />
    </a>
  );
}
