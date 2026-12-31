// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useRealtimeConnected } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { downloadIn, useViewScope } from "../../lib/orgView";
import { Button, Status } from "../../components/ui";
import { PageHeader } from "../../components/PageHeader";
import { useToast } from "../../components/Toast";
import { useOrganizationPermission } from "../access/shared";
import { useOrgName } from "../projects/hooks";
import { AuditTimeline, NO_FILTERS, rangeStart, serverFilters, useServerFiltering, type AuditFilterState } from "./AuditTimeline";
import { useAuditLiveRefresh } from "./liveRefresh";

/**
 * Audit log: one timeline over the authoritative /v1 store. The reactive
 * Convex mirror only signals that new events exist, so the page refreshes
 * without polling ("Live"). Export downloads the same filters as NDJSON.
 */
export function AuditPage() {
  const { org } = useParams() as { org: string };
  const { api } = useSession();
  const toast = useToast();
  const orgName = useOrgName(org);
  const mayReadAudit = useOrganizationPermission(org, "audit.read") !== "denied";
  const orgQuery = useQuery({ queryKey: ["org", org], queryFn: () => api.getOrganization(org) });
  // Not a plain invalidation: a refused read is an audit event too (liveRefresh.ts).
  useAuditLiveRefresh(orgQuery.data?.id, org);
  const live = useRealtimeConnected() && Boolean(orgQuery.data);

  const [params] = useSearchParams();
  const [filters, setFilters] = useState<AuditFilterState>(() => ({
    ...NO_FILTERS,
    actor: params.get("actor") ?? "",
    project: params.get("project") ?? "",
    kind: params.get("decision") === "deny" ? "refused" : "",
  }));
  const server = useServerFiltering(filters);
  // An older server filters by everything but the changes: those are left out of the file's filter, never the rest.
  const withoutKind = { ...filters, kind: "" as const };
  const serverWithoutKind = useServerFiltering(withoutKind);
  const exported = server ? filters : serverWithoutKind ? withoutKind : null;
  const [exporting, setExporting] = useState(false);
  const scope = useViewScope();

  const exportNdjson = async () => {
    setExporting(true);
    try {
      const body = await api.exportAuditEventsNdjson(org, exported ? serverFilters(exported, {}, rangeStart(exported.range)) : {});
      // Not written when the view ended meanwhile (the caller's role changed).
      downloadIn(scope, new Blob([body], { type: "application/x-ndjson" }), `varlatch-audit-${org}.ndjson`);
    } catch (err) {
      toast.error("Export failed", { description: err instanceof Error ? err.message : String(err) });
    } finally {
      setExporting(false);
    }
  };

  return (
    <>
      <PageHeader
        breadcrumbs={[{ label: orgName, to: `/o/${org}/projects` }, { label: "Audit" }]}
        title="Audit log"
        subtitle="Who did what, and when. Nothing here can be changed."
        actions={
          <>
            {!live && (
              <span data-testid="audit-live" title="New events show when you reload the page or change a filter.">
                <Status tone="muted">Not updating by itself</Status>
              </span>
            )}
            {mayReadAudit && (
              <Button
                data-testid="audit-export"
                icon={<Download size={14} />}
                loading={exporting}
                onClick={() => void exportNdjson()}
                title={
                  server
                    ? "Downloads everything you filtered on, however far back, as NDJSON. A word you look for is not a filter."
                    : exported
                      ? "Downloads everything you filtered on, however far back, as NDJSON, but not only the changes: this server cannot filter on those."
                      : "Downloads every event as NDJSON. This server does not filter exports."
                }
              >
                Export
              </Button>
            )}
          </>
        }
      />
      <AuditTimeline
        org={org}
        filters={filters}
        onFiltersChange={setFilters}
        emptyHint="Every sign-in, every change, every secret shown and everything refused is recorded here."
      />
    </>
  );
}
