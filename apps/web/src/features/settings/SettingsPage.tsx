// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { InstallationBackups } from "@varlatch/protocol";
import { ArrowUpRight, Server, Settings2, TriangleAlert, Webhook } from "lucide-react";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { SOURCE_REPOSITORY, sourceUrl } from "../../lib/source";
import { useNow } from "../../lib/time";
import { Badge, Button, Fold, Input, Mono, SectionCard, Status, cn } from "../../components/ui";
import { CopyButton } from "../../components/CodeBlock";
import { PageHeader } from "../../components/PageHeader";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { useOrganizationPermission } from "../access/shared";
import { useCapability, useMeta, useOrgName } from "../projects/hooks";
import { backupHealth } from "../installation/backupHealth";
import { ReplicationWarnings } from "../installation/ReplicationCard";
import { useInstallationBackups } from "../installation/useInstallationBackups";
import { NewerReleaseDot, RELEASE_TAB_PATH, useInstallationRelease } from "../installation/releaseNotice";
import { WebhooksSection } from "../audit/WebhooksSection";
import { OrganizationDeletionCard, deletionKey } from "./OrganizationDeletion";
import { securityControlsKey } from "../security-controls/SecurityControlsCard";

/** Organization settings and facts about this installation. */

const SECTIONS = [
  { id: "general", label: "General", icon: Settings2 },
  { id: "webhooks", label: "Webhooks", icon: Webhook },
  { id: "server", label: "Server", icon: Server },
  { id: "danger", label: "Delete organization", icon: TriangleAlert },
] as const;

export function SettingsPage() {
  const { org } = useParams() as { org: string };
  const { api } = useSession();
  useOrgRealtime(org, ["organization", "security_control"], [["org", org], ["orgs"], deletionKey(org), securityControlsKey(org)]);
  const orgName = useOrgName(org);
  const orgQuery = useQuery({ queryKey: ["org", org], queryFn: () => api.getOrganization(org) });
  const { data: backupData, canShowReplica } = useInstallationBackups();
  const [active, setActive] = useState<string>("general");
  const canDelete = useCapability("organizations.delete");
  const canManage = useOrganizationPermission(org, "organization.manage") !== "denied";
  const { hash } = useLocation();

  // A link to a section (the deletion banner's) scrolls to it once it is there.
  useEffect(() => {
    if (hash.startsWith("#settings-")) document.getElementById(hash.slice(1))?.scrollIntoView({ block: "start" });
  }, [hash, canDelete, orgQuery.data]);

  // Highlight the section in view.
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const els = SECTIONS.map((s) => document.getElementById(`settings-${s.id}`)).filter(Boolean) as HTMLElement[];
    const io = new IntersectionObserver(
      (entries) => {
        const top = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
        if (top) setActive(top.target.id.replace("settings-", ""));
      },
      { rootMargin: "-20% 0px -60% 0px" },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, [canDelete, canManage]);

  const sections = SECTIONS.filter((s) => (s.id !== "danger" || canDelete) && (s.id !== "webhooks" || canManage));

  return (
    <>
      <PageHeader breadcrumbs={[{ label: orgName, to: `/o/${org}/projects` }, { label: "Settings" }]} title="Settings" />
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[200px_1fr]">
        <nav className="hidden lg:block" aria-label="Settings sections">
          <ul className="sticky top-6 space-y-0.5">
            {sections.map(({ id, label, icon: Icon }) => (
              <li key={id}>
                <a
                  href={`#settings-${id}`}
                  onClick={(e) => {
                    e.preventDefault();
                    document.getElementById(`settings-${id}`)?.scrollIntoView({ behavior: "smooth", block: "start" });
                    setActive(id);
                  }}
                  className={cn(
                    "relative flex h-9 items-center gap-2.5 rounded-lg px-3 text-[14px] font-medium transition-colors",
                    active === id ? "bg-accent-dim text-fg" : "text-muted hover:bg-hover hover:text-fg",
                  )}
                >
                  {active === id && <span className="absolute inset-y-1.5 left-0 w-[3px] rounded-r bg-accent" aria-hidden="true" />}
                  <Icon size={16} className={active === id ? "text-accent" : undefined} />
                  {label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <div className="min-w-0 space-y-6">
          <OrganizationCard org={org} name={orgQuery.data?.name} slug={orgQuery.data?.slug} id={orgQuery.data?.id} />
          {canManage && <WebhooksSection org={org} orgId={orgQuery.data?.id} />}
          <ServerCard backups={backupData} showReplica={canShowReplica} />
          {canDelete && <OrganizationDeletionCard org={org} slug={orgQuery.data?.slug} id={orgQuery.data?.id} />}
        </div>
      </div>
    </>
  );
}

function Row({ label, hint, children }: { label: string; hint?: string | undefined; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-1 items-center gap-x-6 gap-y-1.5 border-b border-bd px-5 py-3.5 last:border-b-0 sm:grid-cols-[180px_1fr]">
      <div>
        <p className="text-[13px] font-medium">{label}</p>
        {hint && <p className="text-xs text-muted">{hint}</p>}
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

function OrganizationCard({ org, name, slug, id }: { org: string; name: string | undefined; slug: string | undefined; id: string | undefined }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const mayManageOrg = useOrganizationPermission(org, "organization.manage") !== "denied";
  const canRename = useCapability("organizations.rename") && mayManageOrg;
  const [draft, setDraft] = useState<string | null>(null);
  const value = draft ?? name ?? "";
  const rename = useMutation({
    mutationFn: () => api.renameOrganization(org, value.trim()),
    onSuccess: async (updated) => {
      setDraft(null);
      await Promise.all([qc.invalidateQueries({ queryKey: ["orgs"] }), qc.invalidateQueries({ queryKey: ["org", org] })]);
      toast.success("Organization renamed", { description: updated.name });
    },
    onError: (err) => toast.error("Could not rename the organization", { description: errorMessage(err) }),
  });
  const dirty = draft !== null && draft.trim() !== "" && draft.trim() !== name;
  return (
    <SectionCard id="settings-general" title="Organization" className="scroll-mt-6" data-testid="settings-organization">
      <Row label="Name" hint={canRename ? "You can change it any time." : undefined}>
        {canRename ? (
          <form
            className="flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (dirty) rename.mutate();
            }}
          >
            <Input data-testid="org-name" className="w-full max-w-sm" value={value} onChange={(e) => setDraft(e.target.value)} />
            <Button type="submit" variant={dirty ? "primary" : "secondary"} disabled={!dirty} loading={rename.isPending} data-testid="save-org-name">
              Save
            </Button>
          </form>
        ) : (
          <span>{name}</span>
        )}
      </Row>
      <Row label="Short name" hint="In addresses and commands. It never changes.">
        {slug && (
          <span className="inline-flex items-center gap-1.5">
            <Mono className="rounded-md border border-bd bg-inset px-2 py-1">{slug}</Mono>
            <CopyButton value={slug} label="Copy short name" />
          </span>
        )}
      </Row>
      <Row label="ID">
        {id && (
          <span className="inline-flex items-center gap-1.5">
            <Mono className="rounded-md border border-bd bg-inset px-2 py-1 text-muted">{id}</Mono>
            <CopyButton value={id} label="Copy ID" />
          </span>
        )}
      </Row>
    </SectionCard>
  );
}

function ServerCard({ backups, showReplica }: { backups: InstallationBackups | undefined; showReplica: boolean }) {
  const meta = useMeta();
  const now = useNow();
  // Installation Admins only (ADR-0049): members cannot act on it.
  const admin = Boolean(backups);
  const release = useInstallationRelease(admin);
  const latest = release.data?.newer ? release.data.latest : null;
  const caps = meta.data?.capabilities ?? [];
  const health = backups ? backupHealth(backups, now) : null;
  return (
    <SectionCard
      id="settings-server"
      title="Server"
      className="scroll-mt-6"
      data-testid="settings-server"
      actions={
        admin && (
          <Link to="/installation/settings" className="inline-flex h-7 items-center rounded-md border border-bd px-2.5 text-xs font-medium text-fg hover:bg-hover">
            Open Server
          </Link>
        )
      }
    >
      <Row label="Version">
        <span className="inline-flex flex-wrap items-center gap-3">
          <Mono className="rounded-md border border-bd bg-inset px-2 py-1">{meta.data?.serverVersion ?? "…"}</Mono>
          {latest && (
            <Link to={RELEASE_TAB_PATH} className="inline-flex items-center gap-1.5 text-[13px] text-fg hover:text-accent" data-testid="settings-newer-release">
              <NewerReleaseDot />
              {latest.version} is available
            </Link>
          )}
        </span>
      </Row>
      {health && (
        <div data-testid="settings-backups" className="border-b border-bd">
          <Row label="Backups">
            <Status tone={health.tone}>{health.headline}</Status>
            <span className="mt-0.5 block text-xs text-muted">{health.detail}</span>
          </Row>
          {showReplica && <ReplicationWarnings />}
        </div>
      )}
      <Row label="Source code">
        <a
          href={sourceUrl(meta.data?.serverVersion)}
          target="_blank"
          rel="noreferrer"
          data-testid="source-link"
          className="inline-flex items-center gap-1 text-[13px] text-accent hover:underline"
        >
          {SOURCE_REPOSITORY.replace(/^https:\/\//, "")}
          <ArrowUpRight size={13} />
        </a>
        <span className="mt-0.5 block text-xs text-muted">Server and dashboard: AGPL-3.0-or-later. CLI and SDKs: Apache-2.0.</span>
      </Row>
      <div className="px-5 py-3.5">
        <Fold title="What this server can do, for scripts" data-testid="settings-capabilities">
          <p className="mb-3 text-[13px] text-muted">API {meta.data ? `v${meta.data.apiMajor}` : "…"}, with these capabilities:</p>
          <div className="flex flex-wrap gap-1.5">
            {caps.map((c) => (
              <Badge key={c} long className="font-mono">
                {c}
              </Badge>
            ))}
          </div>
        </Fold>
      </div>
    </SectionCard>
  );
}
