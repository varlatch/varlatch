// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Hourglass } from "lucide-react";
import { useSession } from "../../lib/session";
import { Callout } from "../../components/ui";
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

/** Over every page in the shell while a request is pending, but Your machines, which shows the requests. */
export function RenewalBanner() {
  const renewals = usePendingRenewals();
  const { pathname } = useLocation();
  const items = renewals.data?.items ?? [];
  if (!remoteRenewalAvailable() || pathname === "/account/machines" || items.length === 0) return null;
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
          to={many ? "/account/machines" : `/me/renewals/${encodeURIComponent(first.id)}`}
          className="text-[13px] font-medium underline-offset-2 hover:underline max-sm:-my-2 max-sm:py-3"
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
