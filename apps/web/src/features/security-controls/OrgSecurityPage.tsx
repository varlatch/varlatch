// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, RefreshCw, ShieldOff, TriangleAlert } from "lucide-react";
import type { OrganizationPermissions } from "@varlatch/sdk";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { Button, Callout, EmptyState, Fold, SectionCard, Skeleton } from "../../components/ui";
import { PageHeader } from "../../components/PageHeader";
import { errorMessage } from "../../shell/Shell";
import { useCapability, useOrgName } from "../projects/hooks";
import { SecurityControlsCard, controlReportKey, protectionsSentence, securityControlsKey } from "./SecurityControlsCard";
import { ApprovalKeysCard, approvalKeysKey, approvalKeysTitle } from "./ApprovalKeysCard";
import { CredentialsCard, credentialReviewKey, credentialsTitle } from "./CredentialsCard";
import { RefusedDestinationsCard, refusedTitle } from "./RefusedDestinationsCard";
import { myPermissionsKey, orgProjectPermissionsKey, refusedDestinationsKey } from "./keys";
import { CHECKLIST } from "./checklist";
import { Group, LookRow } from "./Group";
import { IncidentFreezeCard, useIncidentFreeze } from "./IncidentFreeze";
import { AuditExportCard, auditExportKey } from "./AuditExportCard";

/**
 * The Organization's Security page (ADR-0054 Decision 11): the protections
 * with a choice each, what is worth a look (admins who cannot approve, the
 * credential review, blocked addresses (ADR-0057 Decision 8), the audit
 * export (ADR-0056 Decision 11), network rules), and the freeze for an
 * emergency. (The account's own passkeys live on /account/security.)
 *
 * Every member reads the controls (organization.read). The other parts
 * need what their endpoints need: the counts, the approval keys and the
 * refused destinations organization.manage, the credential review identity.manage, Requirements
 * policy.read. The page asks the server for the caller's own
 * organization-level permissions first (GET .../me/permissions, readable by
 * every member) and requests only what they allow, so a member's visit
 * collects no refusals and custom Grants work as in the CLI and the API. If
 * that lookup fails, the page says so instead of guessing.
 */

export { myPermissionsKey };

export function OrgSecurityPage() {
  const { org } = useParams() as { org: string };
  const { api } = useSession();
  const orgName = useOrgName(org) ?? org;
  const navigate = useNavigate();
  const supported = useCapability("security.controls");
  const hasReport = useCapability("security.report");
  const hasKeys = useCapability("security.approval-keys");
  const hasReview = useCapability("security.credential-review");
  const hasRefused = useCapability("security.refused-destinations");
  const hasAuditExport = useCapability("audit.storage-export");
  useOrgRealtime(
    org,
    ["security_control", "membership", "identity", "credential", "requirement", "grant", "role", "group", "team"],
    [securityControlsKey(org), controlReportKey(org), approvalKeysKey(org), credentialReviewKey(org), refusedDestinationsKey(org), ["requirements", org], myPermissionsKey(org), orgProjectPermissionsKey(org)],
  );
  const permissions = useQuery({ queryKey: myPermissionsKey(org), queryFn: () => api.myOrganizationPermissions(org), enabled: supported });
  const can = (action: OrganizationPermissions["actions"][number]) => permissions.data?.actions.includes(action) ?? false;
  const canManage = can("organization.manage");
  const canReview = can("identity.manage");
  const canPolicy = can("policy.read");
  const controls = useQuery({ queryKey: securityControlsKey(org), queryFn: () => api.listSecurityControls(org), enabled: supported });
  // The current hour is live: refresh while the page is open.
  const report = useQuery({
    queryKey: controlReportKey(org),
    queryFn: () => api.securityControlReport(org, { days: 30 }),
    enabled: supported && canManage && hasReport,
    refetchInterval: 60_000,
  });
  const keys = useQuery({ queryKey: approvalKeysKey(org), queryFn: () => api.securityApprovalKeys(org), enabled: supported && canManage && hasKeys });
  const review = useQuery({ queryKey: credentialReviewKey(org), queryFn: () => api.credentialReview(org), enabled: supported && canReview && hasReview });
  // Checked when asked (DNS lookups on the server), so not refreshed on a timer.
  const refused = useQuery({ queryKey: refusedDestinationsKey(org), queryFn: () => api.refusedDestinations(org), enabled: supported && canManage && hasRefused });
  const requirements = useQuery({ queryKey: ["requirements", org], queryFn: () => api.listRequirements(org), enabled: supported && canPolicy });
  // The export's lag and last write move on their own: refresh while the page is open.
  const auditExport = useQuery({
    queryKey: auditExportKey(org),
    queryFn: () => api.getAuditExport(org),
    enabled: supported && canManage && hasAuditExport,
    refetchInterval: 60_000,
  });

  // The whole page waits for the controls and the caller's permissions, so sections never pop in.
  const settled = !controls.isLoading && !permissions.isLoading;
  const items = controls.data?.items ?? [];
  // What the caller's access leaves out, said once instead of as errors.
  const hidden = [
    !canManage && hasReport && "what each protection counted",
    !canManage && hasKeys && "which admins can approve",
    !canReview && hasReview && "machine tokens to look at",
    !canManage && hasRefused && "blocked addresses",
    !canManage && hasAuditExport && "the copy of the audit log",
    !canPolicy && "network rules",
  ].filter((h): h is string => Boolean(h));
  const frozen = Boolean(useIncidentFreeze(org).data?.freeze);

  const header = (
    <PageHeader
      breadcrumbs={[{ label: orgName, to: `/o/${org}/projects` }, { label: "Security" }]}
      title="Security"
      subtitle={`Extra protection for ${orgName}.${items.length > 0 && !controls.error ? ` ${protectionsSentence(items)}` : ""}`}
    />
  );

  if (!supported) {
    return (
      <>
        {header}
        <SectionCard title="Protections" data-testid="security-unsupported">
          <EmptyState
            icon={<ShieldOff size={20} />}
            title="This server has no protections to choose yet"
            description="They arrive with a newer Varlatch release. Whoever runs this server can upgrade it."
          />
        </SectionCard>
      </>
    );
  }

  return (
    <>
      {header}
      <div className="max-w-4xl space-y-8" data-testid="security-page" data-manage={canManage ? "true" : "false"}>
        {!settled ? (
          <PageSkeleton />
        ) : permissions.error ? (
          <Callout
            tone="danger"
            icon={<TriangleAlert size={16} />}
            role="alert"
            data-testid="security-permissions-error"
            title="Could not find out what you may see here"
            actions={
              <Button size="sm" icon={<RefreshCw size={13} />} loading={permissions.isFetching} onClick={() => void permissions.refetch()} data-testid="security-permissions-retry">
                Try again
              </Button>
            }
          >
            {errorMessage(permissions.error)} Nothing is shown until this works, so that no part looks missing when it is not.
          </Callout>
        ) : (
          <>
            {frozen && <IncidentFreezeCard org={org} orgName={orgName} admin={canManage} />}
            {controls.error ? (
              <Group title="Protections" data-testid="security-controls-error">
                <p className="px-5 py-4 text-[13px] text-deny" role="alert">
                  {errorMessage(controls.error)}
                </p>
              </Group>
            ) : (
              <SecurityControlsCard
                org={org}
                admin={canManage}
                controls={controls.data}
                report={
                  canManage && hasReport
                    ? {
                        data: report.data ? { days: report.data.days, controls: report.data.controls } : null,
                        error: report.error,
                        loading: report.isLoading,
                        fetching: report.isFetching,
                        updatedAt: report.dataUpdatedAt,
                        retry: () => void report.refetch(),
                      }
                    : null
                }
              />
            )}
            {(canManage || canReview || canPolicy) && (
              <Group id="security-look" title="Worth a look" data-testid="security-look">
                <Part query={keys} enabled={canManage && hasKeys} what="which admins can approve" id="approval-keys">
                  {(data) => (
                    <LookRow
                      id="approval-keys"
                      state={data.summary.withoutTrustedKey > 0 ? "look" : "fine"}
                      title={approvalKeysTitle(data)}
                      line={data.summary.withoutTrustedKey > 0 ? "Turning a protection off, and lifting a freeze, need a passkey that is confirmed." : undefined}
                    >
                      <ApprovalKeysCard keys={data} />
                    </LookRow>
                  )}
                </Part>
                <Part query={review} enabled={canReview && hasReview} what="machine tokens" id="credentials">
                  {(data) => {
                    const title = credentialsTitle(data);
                    return title ? (
                      <LookRow id="credentials" state="look" title={title} action="Review">
                        <CredentialsCard org={org} review={data} />
                      </LookRow>
                    ) : (
                      <LookRow
                        id="credentials"
                        state="fine"
                        title={data.summary.reviewed === 0 ? "No machine has a token" : `Every machine token was used in the last ${data.idleDays} days and has an end date`}
                      />
                    );
                  }}
                </Part>
                <Part query={refused} enabled={canManage && hasRefused} what="blocked addresses" id="refused-destinations">
                  {(data) => {
                    const { title, fine } = refusedTitle(data);
                    return (
                      <LookRow id="refused-destinations" state={fine ? "fine" : "look"} title={title} line={fine ? undefined : "What goes there waits. Whoever runs this server decides."}>
                        {fine ? undefined : <RefusedDestinationsCard refused={data} />}
                      </LookRow>
                    );
                  }}
                </Part>
                {canManage && hasAuditExport && auditExport.data ? (
                  // It has forms: a refresh that fails must not close one someone is filling in.
                  <AuditExportCard
                    org={org}
                    status={auditExport.data}
                    problem={auditExport.error ? <Failed query={auditExport} what="the copy of the audit log" id="audit-export" /> : null}
                  />
                ) : (
                  <Part query={auditExport} enabled={canManage && hasAuditExport} what="the copy of the audit log" id="audit-export">
                    {() => null}
                  </Part>
                )}
                <Part query={requirements} enabled={canPolicy} what="network rules" id="requirements">
                  {(data) => (
                    <LookRow
                      id="requirements"
                      state="none"
                      title={
                        data.items.length === 0
                          ? "Values can be read from any network"
                          : `${data.items.length === 1 ? "One network rule limits" : `${data.items.length} network rules limit`} where values can be read`
                      }
                      action={data.items.length === 0 ? "Add a rule" : "Open"}
                      onAction={() => navigate(`/o/${org}/access?tab=advanced`)}
                    />
                  )}
                </Part>
              </Group>
            )}
            {hidden.length > 0 && (
              <p className="text-[13px] text-muted" data-testid="security-member-note">
                An admin looks after this. Not shown, because your access does not include it: {hidden.join(", ")}.
              </p>
            )}
            {!frozen && <IncidentFreezeCard org={org} orgName={orgName} admin={canManage} />}
            <ReadMore />
          </>
        )}
      </div>
    </>
  );
}

/**
 * One row's data: nothing when the server cannot give it or refuses it to
 * this person, a placeholder while it loads, and what could not be checked.
 * A refresh that fails says so too: an old "fine" is no answer.
 */
function Part<T>({
  query,
  enabled,
  what,
  id,
  children,
}: {
  query: { data: T | undefined; error: unknown; isLoading: boolean; isFetching: boolean; refetch: () => unknown };
  enabled: boolean;
  what: string;
  id: string;
  children: (data: T) => React.ReactNode;
}) {
  if (!enabled) return null;
  if (query.error) return <Failed query={query} what={what} id={id} />;
  if (query.data !== undefined) return <>{children(query.data)}</>;
  return (
    <div className="border-b border-bd px-5 py-4 last:border-b-0" data-testid={`security-${id}-loading`}>
      <Skeleton className="h-4 w-1/2" />
    </div>
  );
}

function Failed({ query, what, id }: { query: { error: unknown; isFetching: boolean; refetch: () => unknown }; what: string; id: string }) {
  const status = (query.error as { status?: number }).status;
  if (status === 403 || status === 404) return null;
  return (
    <LookRow
      id={id}
      state="look"
      title={`Could not check ${what}`}
      line={
        <span role="alert" data-testid={`security-${id}-error`}>
          {errorMessage(query.error)}
        </span>
      }
      action={query.isFetching ? "Trying…" : "Try again"}
      onAction={() => void query.refetch()}
    />
  );
}

function ReadMore() {
  return (
    <Fold title="More you can do" data-testid="security-checklist">
      <ul className="space-y-3">
        {CHECKLIST.map((item) => (
          <li key={item.id} data-testid={`security-checklist-${item.id}`}>
            <a href={item.url} target="_blank" rel="noreferrer" className="group block">
              <span className="block text-[14px] font-medium group-hover:text-accent">
                {item.title} <ArrowUpRight size={13} className="inline text-muted" aria-hidden="true" />
              </span>
              <span className="block text-[13px] text-muted">{item.why}</span>
            </a>
          </li>
        ))}
      </ul>
    </Fold>
  );
}

function PageSkeleton() {
  return (
    <div className="space-y-3 rounded-xl border border-bd bg-raised px-5 py-4" data-testid="security-loading">
      <Skeleton className="h-5 w-2/3" />
      <Skeleton className="h-5 w-1/2" />
      <Skeleton className="h-5 w-3/5" />
      <Skeleton className="h-5 w-1/2" />
    </div>
  );
}
