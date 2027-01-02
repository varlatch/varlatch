// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { CircleCheck, Info, TriangleAlert } from "lucide-react";
import type { OAuthAuthorizationOutcome } from "@varlatch/protocol";
import { Card, Spinner, cn } from "../../components/ui";
import { useSession } from "../../lib/session";
import { errorMessage } from "../../shell/Shell";
import { takeArrival, takeFromAddress } from "./arrival";
import { recall, type Pending } from "./model";

/**
 * Where a provider sends the browser back to (ADR-0062): the dashboard sends
 * the code on (arrival.ts took it out of the address), in the person's
 * session, for the connection it was begun for.
 * The server decides about all of it.
 */
export function OAuthCallbackPage() {
  const { api } = useSession();
  const [pending, setPending] = useState<Pending | null | undefined>(undefined);
  const [outcome, setOutcome] = useState<OAuthAuthorizationOutcome | null>(null);
  const [error, setError] = useState("");
  // Once per visit: the state is single-use.
  const ran = useRef(false);
  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    takeFromAddress(); // where the page was come to without a load
    const answer = takeArrival();
    const p = answer?.state ? recall(answer.state) : null;
    setPending(p);
    if (!answer?.state || !p) return;
    const { state, code, error: said, iss, redirectUri } = answer;
    api
      .completeOAuthAuthorization(p.org, p.project, p.env, p.item, {
        state,
        redirectUri,
        ...(code !== undefined ? { code } : {}),
        ...(said !== undefined ? { error: said } : {}),
        ...(iss !== undefined ? { iss } : {}),
      })
      .then(setOutcome, (err) => setError(errorMessage(err)));
  }, [api]);

  const to = pending ? `/o/${encodeURIComponent(pending.org)}/p/${encodeURIComponent(pending.project)}/e/${encodeURIComponent(pending.env)}?item=${encodeURIComponent(pending.item)}` : "/";
  const back = (
    <Link
      className="inline-flex min-h-10 max-w-full items-center rounded-lg bg-accent px-4 py-1 [overflow-wrap:anywhere] text-sm font-semibold text-accent-fg hover:bg-accent-strong"
      to={to}
      data-testid="oauth-back"
    >
      {pending ? `Back to ${pending.item}` : "To the dashboard"}
    </Link>
  );
  let body: React.ReactNode;
  if (pending === undefined) body = <Spinner />;
  else if (pending === null)
    body = (
      <Result tone="neutral" title="Nothing to finish here" data-testid="oauth-callback" data-status="nothing" actions={back}>
        This page only finishes a connection you just started. Start it from the item, in this tab.
      </Result>
    );
  else if (error)
    body = (
      <Result tone="danger" title={`${pending.item} is not connected`} data-testid="oauth-callback" data-status="error" actions={back}>
        {error}
      </Result>
    );
  else if (!outcome)
    body = (
      <Result tone="neutral" icon={<Spinner />} title={`Connecting ${pending.item}…`} data-testid="oauth-callback" data-status="pending">
        This takes a moment.
      </Result>
    );
  else if (outcome.outcome === "connected")
    body = (
      <Result tone="success" title={`${pending.item} is connected`} data-testid="oauth-callback" data-status="connected" actions={back}>
        {outcome.connection?.account ? `It is ${outcome.connection.account.label}'s.` : "The provider does not say whose account it is."}
        {outcome.connection && outcome.connection.missingScopes.length > 0 && ` Not granted: ${outcome.connection.missingScopes.join(" ")}.`}
      </Result>
    );
  else
    body = (
      <Result tone={outcome.outcome === "refused" ? "danger" : "warn"} title={`${pending.item} is not connected`} data-testid="oauth-callback" data-status={outcome.reason} actions={back}>
        {outcome.message}
        {outcome.account && outcome.previousAccount && (
          <span className="mt-1 block">
            Connected before: {outcome.previousAccount.label}. Now: {outcome.account.label}.
          </span>
        )}
      </Result>
    );
  return <div className="mx-auto max-w-md px-4 py-[14vh]">{body}</div>;
}

/** One message in the middle of the page, with one way on. */
function Result({
  tone,
  title,
  children,
  actions,
  icon,
  ...props
}: {
  tone: "neutral" | "danger" | "success" | "warn";
  title: string;
  children: React.ReactNode;
  actions?: React.ReactNode;
  icon?: React.ReactNode;
  "data-testid": string;
  "data-status": string | undefined;
}) {
  const Icon = tone === "success" ? CircleCheck : tone === "neutral" ? Info : TriangleAlert;
  return (
    <Card className="px-6 py-8 text-center" role={tone === "danger" || tone === "warn" ? "alert" : "status"} {...props}>
      <span className={cn("inline-flex", { neutral: "text-muted", danger: "text-deny", success: "text-accent", warn: "text-warn" }[tone])}>{icon ?? <Icon size={32} />}</span>
      <h1 className="mt-3 text-lg font-semibold text-fg">{title}</h1>
      <div className="mt-1.5 text-sm text-muted">{children}</div>
      {actions && <div className="mt-6">{actions}</div>}
    </Card>
  );
}
