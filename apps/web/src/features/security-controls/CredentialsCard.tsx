// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { Link } from "react-router-dom";
import type { CredentialReview, ExpiringCredential, ReviewedCredential } from "@varlatch/sdk";
import { formatDate, formatDateTime, timeAgo, useNow } from "../../lib/time";
import { Badge, Status } from "../../components/ui";
import { credentialExpiry, expiryText, expiryTone, type CredentialExpiry } from "../sync/credentialExpiry";

export const credentialReviewKey = (org: string) => ["credential-review", org] as const;

const REASON_LABEL: Record<ReviewedCredential["reasons"][number], string> = {
  "never-used": "Never used",
  idle: "Not used lately",
  "no-expiry": "Never ends",
};

/** How many rows show before "Show all". */
const ROWS_SHOWN = 8;

type Row =
  | { kind: "expiry"; credential: ExpiringCredential }
  | { kind: "review"; credential: ReviewedCredential };

/** The server's word on soon or expired, with the days left counted here. */
export function serverExpiry(c: ExpiringCredential, now: number): CredentialExpiry | null {
  if (!c.expiresAt) return null;
  const computed = credentialExpiry(c.expiresAt, now, Number.POSITIVE_INFINITY);
  if (!computed) return null;
  return c.state === "expired" ? { state: "expired", days: 0, expiresAt: c.expiresAt } : { ...computed, state: "soon", days: Math.max(1, computed.days) };
}

/** What the review found, most pressing first; null when there is nothing to do. */
export function credentialsTitle(review: CredentialReview): string | null {
  // Servers before 0.21.0 send no expiry warnings.
  const expiry = (review.expiry as CredentialReview["expiry"] | undefined)?.summary;
  const parts = [
    [expiry?.expired ?? 0, "ended"],
    [expiry?.soon ?? 0, expiry?.soon === 1 ? "ends soon" : "end soon"],
    [review.summary.noExpiry, review.summary.noExpiry === 1 ? "never ends" : "never end"],
    [review.summary.neverUsed, review.summary.neverUsed === 1 ? "was never used" : "were never used"],
    [review.summary.idle, `not used for ${review.idleDays} days`],
  ].filter(([n]) => (n as number) > 0) as [number, string][];
  if (parts.length === 0) return null;
  const [[n, what], ...rest] = parts as [[number, string], ...[number, string][]];
  return [`${n} machine token${n === 1 ? "" : "s"} ${what}`, ...rest.map(([m, w]) => `${m} ${w}`)].join(", ");
}

/**
 * Machine credentials worth a look (ADR-0054 Decision 8): the credential
 * review (never used, idle for 30 days, no expiry) and the service
 * credentials that expire within 7 days or have expired. Reporting only:
 * acting on one happens in Access, Machines.
 */
export function CredentialsCard({ org, review }: { org: string; review: CredentialReview }) {
  const now = useNow();
  const [all, setAll] = useState(false);
  // Servers before 0.21.0 send no expiry warnings.
  const expiry = review.expiry as CredentialReview["expiry"] | undefined;
  const expiring = expiry?.items ?? [];
  const rows: Row[] = [
    ...expiring.map((credential) => ({ kind: "expiry" as const, credential })),
    ...review.items.map((credential) => ({ kind: "review" as const, credential })),
  ];
  const shown = all ? rows : rows.slice(0, ROWS_SHOWN);
  const machines = `/o/${org}/access?tab=machines`;
  return (
    <div data-testid="security-credentials">
      {rows.length > 0 && (
        <ul>
          {shown.map((row) => {
            const c = row.credential;
            const exp = row.kind === "expiry" ? serverExpiry(row.credential, now) : null;
            return (
              <li
                key={`${row.kind}-${c.id}`}
                className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1 border-b border-bd px-5 py-3 text-[13px] last:border-b-0"
                data-testid={`security-credential-${row.kind}-${c.id}`}
              >
                <div className="min-w-0">
                  <p>
                    <span className="font-medium">{c.name ?? "Unnamed token"}</span>
                    <span className="text-muted">
                      {" "}
                      of {c.identity.name}
                      {c.identity.state !== "live" ? ` (${c.identity.state})` : ""}
                    </span>
                  </p>
                  <p className="text-xs text-muted">
                    {c.lastUsedAt ? `Last used ${timeAgo(c.lastUsedAt, now)}` : "Never used"}
                    {row.kind === "review" && (c.expiresAt ? `, ends ${formatDate(c.expiresAt)}` : ", never ends")}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {exp ? (
                    <span title={formatDateTime(exp.expiresAt)}>
                      <Status tone={expiryTone(exp)} className="text-xs">
                        {expiryText(exp, formatDate(exp.expiresAt), "Token")}
                      </Status>
                    </span>
                  ) : (
                    row.kind === "review" &&
                    row.credential.reasons.map((r) => (
                      <Badge key={r} tone={r === "never-used" || r === "idle" ? "warn" : "neutral"}>
                        {REASON_LABEL[r]}
                      </Badge>
                    ))
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {rows.length > ROWS_SHOWN && (
        <button
          type="button"
          className="w-full cursor-pointer border-t border-bd px-5 py-2 text-left text-xs text-muted hover:text-fg"
          data-testid="security-credentials-toggle"
          onClick={() => setAll((v) => !v)}
        >
          {all ? "Show fewer" : `Show all ${rows.length}`}
        </button>
      )}
      <p className="border-t border-bd px-5 py-2.5 text-xs text-muted">
        To end one or make a new one, open the machine under{" "}
        <Link to={machines} className="text-accent hover:underline">
          Access, Machines
        </Link>
        .
      </p>
    </div>
  );
}
