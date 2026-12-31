// SPDX-License-Identifier: AGPL-3.0-or-later
import { VarlatchApiError, type RenewalPage } from "@varlatch/sdk";
import { backend } from "../../lib/backend";
import { formatDateTime } from "../../lib/time";

/**
 * Remote renewal (ADR-0074): a machine whose CLI session is running out
 * asks for more time, and its person approves from a phone. The routes are
 * the Go server's only; the TypeScript server has none of them.
 */
export function remoteRenewalAvailable(): boolean {
  return backend().session === "varlatchd";
}

/** Pending requests, for the account page's list and the banner on every page. */
export const renewalsKey = ["me-renewals"] as const;
export const renewalKey = (id: string) => ["me-renewal", id] as const;

/** The person's machines (ADR-0082 Decision 1). */
export const machinesKey = ["me-machines"] as const;

/** What turns remote renewal on, at the machine. */
export const enableCommand = () => `varlatch session remote-renewal enable --server ${location.origin}`;

/** "2 hours", "30 minutes", "1 hour 30 minutes", "7 days". */
export function duration(seconds: number): string {
  const unit = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  if (seconds >= 86_400 && seconds % 86_400 === 0) return unit(seconds / 86_400, "day");
  const total = Math.round(seconds / 60);
  const hours = Math.floor(total / 60);
  const minutes = total % 60;
  if (hours === 0) return unit(minutes, "minute");
  if (hours >= 48) return unit(Math.round(seconds / 86_400), "day");
  return minutes === 0 ? unit(hours, "hour") : `${unit(hours, "hour")} ${unit(minutes, "minute")}`;
}

/** "expired 3 hours ago" or "has 25 minutes left", for the source session. */
export function sourceLeft(sourceExpiresAt: string, now: number): string {
  const seconds = Math.round((new Date(sourceExpiresAt).getTime() - now) / 1000);
  if (seconds <= 0) return `Its session expired ${duration(Math.max(60, -seconds))} ago`;
  return `Its session has ${duration(Math.max(60, seconds))} left`;
}

/**
 * The ADR's sentence for a closed request (Decision 3), or null while it is
 * pending. `now` decides only the capped wording's second half.
 */
export function closedText(page: RenewalPage, now: number): { title: string; body: string } | null {
  const { request, machine } = page;
  switch (request.status) {
    case "pending":
      return null;
    case "approved": {
      const c = request.credential;
      const until = c ? formatDateTime(c.expiresAt) : formatDateTime(page.quotedExpiresAt);
      if (c?.activated && c.expired) return { title: "Approved", body: `${machine} used the renewed session; it has since expired.` };
      if (c?.activated) return { title: "Approved", body: `${machine} is using the renewed session, which lasts until ${until}.` };
      return {
        title: "Approved",
        body: `${machine} gets a new session until ${until}. It switches to it the next time it reaches the server. You can close this page.`,
      };
    }
    case "denied":
      return { title: "Denied", body: `${machine} is told the renewal was refused. It cannot ask again for an hour.` };
    case "expired":
      return { title: "This request expired", body: "A request lasts 10 minutes. Nothing was renewed; the machine can ask again." };
    case "cancelled":
      return request.rule === "disabled"
        ? { title: "Cancelled", body: `Remote renewal was turned off for ${machine}. Nothing was renewed.` }
        : { title: "Cancelled", body: `${machine} withdrew this request. Nothing was renewed.` };
    case "capped":
      return { title: "No more renewals for this machine", body: cappedText(page, now) };
    case "refused":
      return { title: "Refused", body: refusedText(request.rule ?? null, machine) };
    case "chain-ended":
      return {
        title: "This machine's renewals ended",
        body: `${machine}'s session was revoked, which ends its remote renewals. Sign in at the machine again.`,
      };
    case "lapsed":
      return {
        title: "The approved session was never used",
        body: `${machine} did not use the renewed session before it expired, which ends its remote renewals. Sign in at the machine again.`,
      };
    default:
      return { title: "Closed", body: "This request is closed. Nothing more can be decided here." };
  }
}

/** Decision 3, step 3: what a capped request says. */
export function cappedText(page: RenewalPage, now: number): string {
  const live = new Date(page.sourceExpiresAt).getTime() > now;
  return (
    (page.chainEndsAt ? `This machine's renewals end at ${formatDateTime(page.chainEndsAt)}. ` : "This machine can get no more renewals. ") +
    (live ? `Its current session stays live until ${formatDateTime(page.sourceExpiresAt)}.` : "Its session has expired.") +
    " Sign in at the machine to continue."
  );
}

function refusedText(rule: string | null, machine: string): string {
  switch (rule) {
    case "sign-in-again":
      return `${machine}'s session ended too long ago to be renewed. Sign in at the machine again.`;
    case "blocked":
      return "An Installation Admin has blocked remote renewal on this installation. Nothing was renewed.";
    case "identity-disabled":
      return "Your account is disabled. Nothing was renewed.";
    case "superseded":
      return `${machine}'s session was already renewed. Nothing more was renewed.`;
    default:
      return "The server refused this renewal. Nothing was renewed; sign in at the machine again.";
  }
}

/** A note, not a warning: laptops move (ADR-0082 Decision 4). */
export const addressChangedText = "It asks from a different internet address than the last time you approved it. That is normal if you moved it.";

/** A refusal's details.reason, when the server gave one. */
export function reasonOf(err: unknown): string | null {
  if (err instanceof VarlatchApiError && typeof err.details?.reason === "string") return err.details.reason;
  return null;
}

/** What remembering a computer means, in one sentence, for its dialog and the confirmation page. */
export const rememberText = (periodSeconds: number) =>
  `Even if it was off for a while, it can ask you for up to ${duration(periodSeconds)} after it was last signed in. You still say yes every time.`;

/** The passkey prompt did not complete in the browser: nothing was sent. */
export function promptFailed(err: unknown): string {
  return `The passkey prompt did not complete (${err instanceof Error ? err.name : "cancelled"}).`;
}

/** Words for a PERMISSION_DENIED of a trusted-passkey ceremony. */
export function passkeyRefusal(err: unknown): string | null {
  if (!(err instanceof VarlatchApiError)) return null;
  if (err.code === "RATE_LIMITED") return "Too many attempts. Wait a few minutes and try again.";
  if (err.code !== "PERMISSION_DENIED") return null;
  if (reasonOf(err) === "no-trusted-passkey") {
    return "You have no trusted passkey. Confirm one under Account, Security, with a passkey that asks for your PIN, fingerprint or face.";
  }
  return `${err.message}.`;
}

/** The server's words for a name another machine holds, or null. */
export function nameRefusal(err: unknown): string | null {
  if (!(err instanceof VarlatchApiError) || err.code !== "VALIDATION_FAILED") return null;
  if (reasonOf(err) === "name-taken") return "Another machine of yours has this name. Choose a different one.";
  return /^name: /.test(err.message) ? "Use 1 to 64 visible characters." : null;
}

const LOOPBACK = new Set(["127.0.0.1", "[::1]", "localhost"]);

/** Passkeys and the request's details travel only over HTTPS (or to this machine itself). */
export function secureOrigin(): boolean {
  return location.protocol === "https:" || LOOPBACK.has(location.hostname);
}
