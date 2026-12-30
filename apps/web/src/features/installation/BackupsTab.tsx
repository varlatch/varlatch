// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import type { InstallationBackups } from "@varlatch/protocol";
import { CircleCheck, TriangleAlert } from "lucide-react";
import { formatDateTime, timeAgo, useNow } from "../../lib/time";
import { Button, SectionCard, Status, cn, table } from "../../components/ui";
import { CodeBlock } from "../../components/CodeBlock";
import { archivePassed, backupHealth } from "./backupHealth";
import { ReplicationCard } from "./ReplicationCard";
import { DeploymentChoice, hostCommand, type Deployment } from "./deployment";

const DOCS_BACKUP_URL = "https://docs.varlatch.com/operations/backup/";
const DOCS_KEYS_URL = "https://docs.varlatch.com/self-hosting/operate/#the-root-kek-is-your-responsibility";

/** Could we recover? The answer first, then what makes it so. */
export function BackupsTab({ data, showReplica }: { data: InstallationBackups; showReplica: boolean }) {
  const now = useNow();
  const health = backupHealth(data, now);
  const [deployment, setDeployment] = useState<Deployment>("host");
  // Without a backup the command is the page; with one it is a click away.
  const [asked, setAsked] = useState(false);
  const making = !health.latest || asked;
  const Icon = health.tone === "ok" ? CircleCheck : TriangleAlert;
  return (
    <div className="max-w-4xl space-y-6">
      <section
        className={cn(
          "rounded-xl border px-5 py-5",
          health.tone === "error" ? "border-deny/50 bg-deny/[0.08]" : health.tone === "warn" ? "border-warn/50 bg-warn/[0.07]" : "border-bd bg-raised",
        )}
        data-testid="backup-state"
        data-tone={health.tone}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex min-w-0 items-start gap-3">
            <Icon size={20} className={cn("mt-1 shrink-0", health.tone === "ok" ? "text-accent" : health.tone === "warn" ? "text-warn" : "text-deny")} aria-hidden="true" />
            <div className="min-w-0">
              <h2 className="text-[17px] font-semibold">{health.latest ? health.headline : "You have no backup"}</h2>
              {data.warnings.length > 0 ? (
                <ul className="mt-1 space-y-1 text-[13px]">
                  {data.warnings.map((w) => (
                    <li key={w} role="alert">
                      {w}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-[13px] text-muted">{health.latest ? health.detail : "Varlatch has no record of a backup here. Make one now, so that losing this server doesn't lose what is in it."}</p>
              )}
            </div>
          </div>
          {health.latest && !asked && (
            <Button variant="secondary" onClick={() => setAsked(true)} data-testid="backup-now">
              Make one now
            </Button>
          )}
        </div>
        {making && (
          <div className="mt-4 space-y-3" data-testid="backup-create">
            <p className="text-[13px]">Run this on the server. It makes a backup and checks it, and the backup shows up here when it is done.</p>
            <CodeBlock lines={[hostCommand(deployment, "varlatch admin backup run")]} data-testid="backup-create-lines" />
            <DeploymentChoice value={deployment} onChange={setDeployment} />
          </div>
        )}
      </section>

      <div className="overflow-hidden rounded-xl border border-bd bg-raised">
        <Task
          id="keys"
          title="Keep your two keys somewhere else"
          line="A backup can't be opened without the root key and the backup key. Keep old keys too, for as long as you keep backups made with them."
        >
          <p>
            Setup showed both keys once. On a server that <span className="font-mono">varlatch setup</span> made, unless they were encrypted with the machine, this shows them again. Put copies in a password manager or a safe, the two apart from each other, and never next to the backups.
          </p>
          <CodeBlock lines={["sudo cat /etc/varlatch/root-kek", "sudo cat /etc/varlatch/backup-key"]} data-testid="backup-key-lines" />
          <p className="text-muted">
            Varlatch can't see whether you have copies away from this server. <Docs href={DOCS_KEYS_URL}>More about the keys</Docs>
          </p>
        </Task>
        <Task
          id="test"
          title="Test a backup"
          line={health.latest ? "Put the last one on an empty server and see that it works." : "You can do this once you have one."}
          disabled={!health.latest}
        >
          <p>On a separate server where nothing else runs, never on this one:</p>
          <CodeBlock
            data-testid="backup-restore-lines"
            lines={[
              "sudo varlatch setup --restore /recovery/ARCHIVE-ID.vltbak \\",
              "  --root-kek-file /recovery/root-kek --backup-key-file /recovery/backup-key",
            ]}
          />
          <p className="text-muted">
            <Docs href={`${DOCS_BACKUP_URL}#rehearse-a-restore`}>All the steps</Docs>, also for the container and for keeping people away from the copy.
          </p>
        </Task>
      </div>

      {showReplica && <ReplicationCard />}
      {data.archives.length > 0 && <Archives data={data} now={now} />}
    </div>
  );
}

function Docs({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a className="text-accent hover:underline" href={href} target="_blank" rel="noreferrer">
      {children}
    </a>
  );
}

function Task({ id, title, line, disabled = false, children }: { id: string; title: string; line: string; disabled?: boolean; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-bd last:border-b-0" data-testid={`backup-task-${id}`}>
      <div className="flex items-center justify-between gap-4 px-5 py-4">
        <div className="min-w-0">
          <p className="text-[14px] font-medium">{title}</p>
          <p className="mt-0.5 text-[13px] text-muted">{line}</p>
        </div>
        {!disabled && (
          <Button size="sm" variant="secondary" className="shrink-0" aria-expanded={open} onClick={() => setOpen((v) => !v)} data-testid={`backup-task-${id}-open`}>
            {open ? "Hide" : "Show me how"}
          </Button>
        )}
      </div>
      {open && !disabled && <div className="space-y-3 border-t border-bd bg-inset px-5 py-4 text-[13px]">{children}</div>}
    </div>
  );
}

function Archives({ data, now }: { data: InstallationBackups; now: number }) {
  return (
    <SectionCard title="Your backups" bodyClassName={table.wrap} data-testid="installation-archives">
      <table className={table.table}>
        <thead>
          <tr>
            <th className={table.th}>Made</th>
            <th className={table.th}>Checked</th>
            <th className={table.th}>Copy elsewhere</th>
            <th className={table.th}>Version</th>
            <th className={table.th}>Root key</th>
            <th className={table.th}>Name</th>
          </tr>
        </thead>
        <tbody>
          {data.archives.map((a) => {
            const remote = a.delivery?.remoteVerification;
            return (
              <tr key={a.archiveId} className={cn(table.tr, table.trHover)}>
                <td className={cn(table.td, "whitespace-nowrap")} title={formatDateTime(a.createdAt)}>
                  {timeAgo(a.createdAt, now)}
                </td>
                <td className={table.td}>
                  {a.verification ? (
                    <Status tone={archivePassed(a) ? "ok" : "error"}>
                      {archivePassed(a) ? "Fine" : "Check failed"}
                      <span className="text-xs text-muted">{timeAgo(a.verification.checkedAt, now)}</span>
                    </Status>
                  ) : (
                    <Status tone="muted">Not checked</Status>
                  )}
                </td>
                <td className={cn(table.td, "text-[13px]")}>
                  {a.delivery ? (
                    <span>
                      {a.delivery.destination}
                      <span className="block text-xs text-muted">
                        {remote ? (remote.integrity && remote.compatibility && remote.keyMatch ? "fetched back and fine" : "fetched back, check failed") : "not fetched back yet"}
                      </span>
                    </span>
                  ) : (
                    <span className="text-muted">None</span>
                  )}
                </td>
                <td className={cn(table.td, "font-mono text-[13px]")}>{a.release}</td>
                <td className={cn(table.td, "font-mono text-[13px] text-muted")}>{a.requiredKeyVersions.join(", ")}</td>
                <td className={cn(table.td, "font-mono text-[13px] text-muted")} title={a.archiveId}>
                  {a.archiveId.slice(0, 8)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </SectionCard>
  );
}
