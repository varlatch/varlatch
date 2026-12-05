// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { Fingerprint, ShieldAlert, ShieldCheck, ShieldX, TimerOff, UserX } from "lucide-react";
import { VarlatchApiError, type RenewalPage } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { countdown, formatDateTime, timeAgo, useNow } from "../../lib/time";
import { Button, Callout, Spinner } from "../../components/ui";
import { BrandMark } from "../../shell/BrandMark";
import { CenteredCard } from "../../shell/AuthScreens";
import { errorMessage } from "../../shell/Shell";
import { cappedText, closedText, duration, passkeyRefusal, promptFailed, reasonOf, renewalKey, renewalsKey, secureOrigin, sourceLeft } from "./renewal";

/**
 * A remote renewal request's page (ADR-0074 Decision 3), where the
 * notification links: a machine whose CLI session is running out asks for
 * more time. The person reads which account and installation it is for,
 * which machine asks and from where, and the exact expiry approving gives,
 * then approves with a trusted passkey or denies. Only the machine's own
 * person sees it; anyone else gets a page that names no one and does not
 * say whether the request exists.
 */
export function RenewalRequestPage() {
  const { id } = useParams() as { id: string };
  const { api } = useSession();
  const qc = useQueryClient();
  const now = useNow(1000);
  const loaded = useQuery({
    queryKey: renewalKey(id),
    queryFn: () => api.getMyRenewal(id),
    retry: false,
    refetchOnWindowFocus: true,
    // A pending request's quote and state move with time: read it again.
    refetchInterval: (q) => (q.state.data?.request.status === "pending" ? 30_000 : false),
  });
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!secureOrigin()) {
    return (
      <Frame>
        <Callout tone="danger" icon={<ShieldAlert size={16} />} title="This page needs HTTPS">
          Approving here would send the approval over an unencrypted connection. Open this address with https://.
        </Callout>
      </Frame>
    );
  }
  if (loaded.isLoading) {
    return (
      <Frame>
        <div className="flex justify-center py-6">
          <Spinner />
        </div>
      </Frame>
    );
  }
  if (loaded.error instanceof VarlatchApiError && loaded.error.code === "RESOURCE_NOT_FOUND") return <OtherAccount />;
  if (loaded.error || !loaded.data) {
    return (
      <Frame>
        <h1 className="text-[20px] font-semibold">Renewal request not available</h1>
        <p className="mt-3 text-[13px]" role="alert" data-testid="renewal-load-error">
          {errorMessage(loaded.error)}
        </p>
      </Frame>
    );
  }
  const page = loaded.data;

  const settle = (after: RenewalPage) => {
    qc.setQueryData(renewalKey(id), after);
    void qc.invalidateQueries({ queryKey: renewalsKey });
  };
  // A refusal that says the page is out of date shows the page again.
  const handle = async (err: unknown, nothing: string) => {
    if (err instanceof VarlatchApiError && err.code === "STATE_CHANGED") {
      await loaded.refetch();
      void qc.invalidateQueries({ queryKey: renewalsKey });
      if (reasonOf(err) === "quote-stale") {
        setNotice("The renewal time on this page was out of date, so the page was reloaded. Check the new time and approve again.");
      }
      return;
    }
    setError(`${passkeyRefusal(err) ?? `${errorMessage(err)}.`} ${nothing}`);
  };

  const changed = "This request changed since the page loaded, so the page was reloaded. Check it again.";
  const approve = async () => {
    setBusy("approve");
    setError(null);
    setNotice(null);
    try {
      // A capped request can only be closed: the server answers capped
      // before it looks at any passkey (Decision 3, step 3). Read it again
      // first: an admin may have raised the chain's maximum age since, and
      // closing a request that is no longer capped is a failed approval.
      if (page.capped) {
        const fresh = (await loaded.refetch()).data;
        if (!fresh?.capped || fresh.request.status !== "pending") {
          setNotice(changed);
          return;
        }
        try {
          settle(await api.approveRenewal(id, {}));
        } catch (err) {
          if (!(err instanceof VarlatchApiError && err.code === "PERMISSION_DENIED")) throw err;
          await loaded.refetch();
          setNotice(changed);
        }
        return;
      }
      let options;
      try {
        options = await api.startRenewalApproval(id, { quotedExpiresAt: page.quotedExpiresAt, settingsVersion: page.settingsVersion });
      } catch (err) {
        await handle(err, "Nothing was approved.");
        return;
      }
      let assertion: unknown;
      try {
        assertion = await startAuthentication({ optionsJSON: options.publicKey as unknown as PublicKeyCredentialRequestOptionsJSON });
      } catch (err) {
        setError(`${promptFailed(err)} Nothing was approved.`);
        return;
      }
      settle(await api.approveRenewal(id, assertion));
    } catch (err) {
      await handle(err, "Nothing was approved.");
    } finally {
      setBusy(null);
    }
  };

  const deny = async () => {
    setBusy("deny");
    setError(null);
    setNotice(null);
    try {
      settle(await api.denyRenewal(id));
    } catch (err) {
      await handle(err, "Nothing changed.");
    } finally {
      setBusy(null);
    }
  };

  const closed = closedText(page, now);
  return (
    <Frame>
      <div data-testid="renewal-page" data-status={page.request.status}>
        <Account page={page} />
        {closed ? (
          <Closed page={page} title={closed.title} body={closed.body} />
        ) : (
          <>
            <h1 className="text-[20px] font-semibold">{page.machine} asks for more time</h1>
            <Details page={page} now={now} />
            {page.capped ? (
              <Callout tone="warn" icon={<TimerOff size={16} />} className="mt-4" title="No more renewals for this machine" data-testid="renewal-capped">
                {cappedText(page, now)}
              </Callout>
            ) : (
              <div className="mt-4 rounded-lg border border-bd px-4 py-3 text-[14px] leading-relaxed" data-testid="renewal-quote">
                Approving gives {page.machine} a new session until <strong>{formatDateTime(page.quotedExpiresAt)}</strong> (
                {duration(Math.max(60, Math.round((new Date(page.quotedExpiresAt).getTime() - now) / 1000)))} from now).
                {page.shortensSource && (
                  <p className="mt-2 text-[13px] text-muted" data-testid="renewal-shortens">
                    {page.machine}'s current session will end at {formatDateTime(page.quotedExpiresAt)} instead of{" "}
                    {formatDateTime(page.sourceExpiresAt)}; the machine switches to the renewed session the next time it reaches the server.
                  </p>
                )}
              </div>
            )}
            {!page.capped && <p className="mt-4 text-[13px] font-medium">Approve only if you expect this machine to ask.</p>}
            {notice && (
              <p className="mt-3 text-[13px] text-warn" role="status" data-testid="renewal-notice">
                {notice}
              </p>
            )}
            {error && (
              <p className="mt-3 text-[13px] text-deny" role="alert" data-testid="renewal-error">
                {error}
              </p>
            )}
            <div className="mt-5 flex gap-2">
              {page.capped ? (
                <Button
                  variant="primary"
                  size="lg"
                  className="flex-1"
                  loading={busy === "approve"}
                  disabled={busy !== null}
                  data-testid="renewal-close-capped"
                  onClick={() => void approve()}
                >
                  Close the request
                </Button>
              ) : (
                <>
                  <Button
                    variant="primary"
                    size="lg"
                    className="flex-1"
                    icon={<Fingerprint size={18} />}
                    loading={busy === "approve"}
                    disabled={busy !== null}
                    data-testid="renewal-approve"
                    onClick={() => void approve()}
                  >
                    Approve with passkey
                  </Button>
                  <Button variant="danger" size="lg" loading={busy === "deny"} disabled={busy !== null} data-testid="renewal-deny" onClick={() => void deny()}>
                    Deny
                  </Button>
                </>
              )}
            </div>
          </>
        )}
      </div>
    </Frame>
  );
}

/** The account and installation, first: the phone may be signed in to several. */
function Account({ page }: { page: RenewalPage }) {
  return (
    <div className="mb-4 rounded-lg border border-bd bg-inset px-4 py-2.5 text-[13px]" data-testid="renewal-account">
      <span className="block text-muted">For</span>
      <span className="block [overflow-wrap:anywhere] font-medium" data-testid="renewal-email">
        {page.email ?? "your account"}
      </span>
      <span className="block [overflow-wrap:anywhere] font-mono text-[12.5px] text-muted" data-testid="renewal-dashboard">
        on {page.dashboardUrl ?? location.origin}
      </span>
    </div>
  );
}

function Details({ page, now }: { page: RenewalPage; now: number }) {
  const { request } = page;
  return (
    <>
      <p className="mt-2 text-[13px] text-muted" data-testid="renewal-source">
        {sourceLeft(page.sourceExpiresAt, now)}.
      </p>
      <dl className="mt-4 space-y-1.5 rounded-lg border border-bd bg-inset px-4 py-3 text-[13px]">
        <Detail label="Machine" value={page.client && page.client !== page.machine ? `${page.machine} (${page.client})` : page.machine} />
        <Detail label="Requested from" value={page.requesterIp ?? "unknown address"} testId="renewal-ip" untrusted />
        <Detail label="User agent" value={page.requesterUserAgent ?? "not given"} testId="renewal-agent" untrusted />
        {request.requestedAt && <Detail label="Asked" value={timeAgo(request.requestedAt, now)} />}
        {request.expiresAt && <Detail label="Answer within" value={countdown(request.expiresAt, now)} />}
      </dl>
      <p className="mt-1.5 text-xs text-muted">The address and user agent are what the request came with; they are not proof of which machine sent it.</p>
    </>
  );
}

function Detail({ label, value, testId, untrusted }: { label: string; value: string; testId?: string; untrusted?: boolean }) {
  return (
    <div className="flex gap-3">
      <dt className="w-28 shrink-0 text-muted">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere] font-mono text-[12.5px]" data-testid={testId} data-untrusted={untrusted ? "" : undefined}>
        {value}
      </dd>
    </div>
  );
}

function Closed({ page, title, body }: { page: RenewalPage; title: string; body: string }) {
  const status = page.request.status;
  const icon =
    status === "approved" ? (
      <ShieldCheck size={36} className="mx-auto text-accent" aria-hidden="true" />
    ) : status === "capped" || status === "expired" ? (
      <TimerOff size={36} className="mx-auto text-muted" aria-hidden="true" />
    ) : (
      <ShieldX size={36} className="mx-auto text-deny" aria-hidden="true" />
    );
  return (
    <div className="text-center" data-testid="renewal-closed">
      {icon}
      <h1 className="mt-4 text-[20px] font-semibold">{title}</h1>
      <p className="mt-2 text-[13px] text-muted" data-testid="renewal-closed-text">
        {body}
      </p>
    </div>
  );
}

/**
 * Decision 3's page for anyone but the machine's person, signed in under
 * another account: no email, and nothing that says the request exists.
 */
export function OtherAccount() {
  const { signOut } = useSession();
  return (
    <Frame>
      <div className="text-center" data-testid="renewal-other-account">
        <UserX size={36} className="mx-auto text-muted" aria-hidden="true" />
        <h1 className="mt-4 text-[20px] font-semibold">This request belongs to another account</h1>
        <p className="mt-2 text-[13px] text-muted">Sign in with the account it was sent to.</p>
        <Button variant="secondary" className="mt-5" data-testid="renewal-switch-account" onClick={() => void signOut()}>
          Sign out
        </Button>
      </div>
    </Frame>
  );
}

export function Frame({ children }: { children: React.ReactNode }) {
  return (
    <CenteredCard testId="renewal-frame">
      <div className="rounded-2xl border border-bd bg-raised px-6 pb-7 pt-8 shadow-pop sm:px-8">
        <div className="mb-5 flex justify-center">
          <BrandMark size={40} />
        </div>
        {children}
      </div>
    </CenteredCard>
  );
}
