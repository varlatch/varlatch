// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, Hourglass } from "lucide-react";
import { useSession } from "../../lib/session";
import { countdown, timeAgo, useNow } from "../../lib/time";
import { Callout, SectionCard, Spinner } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { remoteRenewalAvailable, renewalsKey } from "./renewal";

/** The person's pending renewal requests, read again every 30 seconds. */
export function usePendingRenewals() {
  const { api } = useSession();
  const available = remoteRenewalAvailable();
  return useQuery({
    queryKey: renewalsKey,
    queryFn: () => api.listMyRenewals(),
    enabled: available,
    retry: false,
    refetchInterval: 30_000,
    refetchOnWindowFocus: true,
  });
}

/**
 * Renewal requests on the account page (ADR-0074 Decision 3): each links to
 * its page, where it is approved or denied.
 */
export function RenewalRequestsCard() {
  const now = useNow(1000);
  const renewals = usePendingRenewals();
  if (!remoteRenewalAvailable()) return null;
  const items = renewals.data?.items ?? [];
  return (
    <SectionCard
      title="Renewal requests"
      description="Machines with remote renewal turned on ask here for more time. Each request lasts 10 minutes."
      data-testid="renewal-requests"
    >
      {renewals.isLoading ? (
        <div className="px-5 py-4">
          <Spinner />
        </div>
      ) : renewals.isError ? (
        <p className="px-5 py-4 text-[13px] text-deny">{errorMessage(renewals.error)}</p>
      ) : items.length === 0 ? (
        <p className="px-5 py-4 text-[13px] text-muted" data-testid="renewal-requests-empty">
          No machine is asking for more time.
        </p>
      ) : (
        <ul>
          {items.map((r) => (
            <li key={r.id} className="border-b border-bd last:border-b-0">
              <Link
                to={`/me/renewals/${encodeURIComponent(r.id)}`}
                data-testid={`renewal-request-${r.id}`}
                className="flex items-center gap-3 px-5 py-3 hover:bg-hover/50"
              >
                <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-bd bg-inset text-warn">
                  <Hourglass size={16} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block font-medium">{r.machine} asks for more time</span>
                  <span className="block truncate text-xs text-muted">
                    asked {timeAgo(r.requestedAt, now)} · answer within {countdown(r.expiresAt, now)}
                    {r.requesterIp ? ` · from ${r.requesterIp}` : ""}
                  </span>
                </span>
                <ChevronRight size={16} className="text-muted" />
              </Link>
            </li>
          ))}
        </ul>
      )}
    </SectionCard>
  );
}

/** Over every page in the shell while a request is pending. */
export function RenewalBanner() {
  const renewals = usePendingRenewals();
  const items = renewals.data?.items ?? [];
  if (!remoteRenewalAvailable() || items.length === 0) return null;
  const first = items[0]!;
  const many = items.length > 1;
  return (
    <Callout
      tone="warn"
      icon={<Hourglass size={16} />}
      title={many ? `${items.length} machines ask for more time` : `${first.machine} asks for more time`}
      className="mb-4"
      role="status"
      data-testid="renewal-banner"
      actions={
        <Link
          to={many ? "/account/sessions" : `/me/renewals/${encodeURIComponent(first.id)}`}
          className="text-[13px] font-medium underline-offset-2 hover:underline"
          data-testid="renewal-banner-review"
        >
          Review
        </Link>
      }
    >
      Approve with a passkey or deny. A request you do not answer expires after 10 minutes.
    </Callout>
  );
}
