// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { useSearchParams } from "react-router-dom";
import { TriangleAlert } from "lucide-react";
import { Callout } from "../../components/ui";
import { PageHeader, Tabs } from "../../components/PageHeader";
import { FullPageLoading } from "../../shell/AuthScreens";
import { BackupsTab } from "./BackupsTab";
import { useInstallationBackups } from "./useInstallationBackups";
import { TailnetTab } from "./TailnetTab";
import { ReleaseTab } from "./ReleaseTab";
import { OutboundTab } from "./OutboundTab";
import { WatcherTab, useWatcherShown } from "./WatcherTab";
import { RemoteRenewalTab } from "./RemoteRenewalTab";
import { remoteRenewalAvailable } from "../renewal/renewal";
import { NewerReleaseDot, useInstallationRelease } from "./releaseNotice";
import { SERVER_TABS, shownTabs } from "../../shell/pages";

/**
 * The Server page, for Installation Admins: backups, Tailscale,
 * releases, the outbound policy and, once it is set up, the offline
 * watcher. The operator changes them all on the host (the API is
 * read-only by design), so the actions here explain the commands instead of
 * running them. Remote renewal (ADR-0074, the Go server only) is the
 * exception: an Installation Admin sets it here. Tabs live in `?tab=` so
 * links can deep-link.
 */

export function InstallationPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const raw = searchParams.get("tab");
  const renewal = remoteRenewalAvailable();
  // The watcher's address works before its tab is there: it says why.
  const open = shownTabs(SERVER_TABS, { renewal, watcher: true }).find((t) => t.key === raw) ?? SERVER_TABS[0];
  const tab = open.key;
  const backups = useInstallationBackups();
  // Asked only once the admin-only backups read succeeded (ADR-0049).
  const admin = Boolean(backups.data);
  const release = useInstallationRelease(admin);
  // The offline watcher's tab only once it is set up (ADR-0072).
  const watcherTab = useWatcherShown(admin);

  if (tab === "backups" && backups.isLoading) return <FullPageLoading />;
  const header = (
    <PageHeader
      breadcrumbs={[{ label: "Server" }, { label: open.label }]}
      title="Server"
      subtitle={open.subtitle}
      tabs={
        <Tabs
          aria-label="Server sections"
          active={tab}
          onSelect={(key) => setSearchParams({ tab: key }, { replace: true })}
          items={shownTabs(SERVER_TABS, { renewal, watcher: watcherTab }).map((t) => ({
            key: t.key,
            label:
              t.key === "release" ? (
                <span className="inline-flex items-center gap-1.5">
                  {t.label}
                  {release.data?.newer && <NewerReleaseDot />}
                </span>
              ) : (
                t.label
              ),
            "data-testid": t.testId,
          }))}
        />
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
          Only whoever administers this server can see its backups.
        </Callout>
      </>
    );
  }
  return (
    <>
      {header}
      <BackupsTab data={backups.data} showReplica={backups.canShowReplica} />
    </>
  );
}
