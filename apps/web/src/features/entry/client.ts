// SPDX-License-Identifier: AGPL-3.0-or-later
import type { EntryLinkView } from "@varlatch/protocol";
import * as varlatchd from "../../lib/varlatchdSession";

/**
 * What the entry page (ADR-0063) asks of varlatchd: the link's view, the one
 * submission, and a person's sign-in where the link needs one. It imports
 * nothing of the dashboard; the link's secret, the bearer and the value are
 * in this page's memory only, and go in request bodies and one header.
 */

/** How many links one address opens at most. */
const MAX_LINKS = 10;

/**
 * The links' secrets, taken out of the address before anything else happens:
 * one, or several with a dot between them, which are entered on one page.
 */
export function takeTokens(): Taken {
  const taken = decodeHash(window.location.hash);
  // No history entry keeps them, and nothing that reads the address sees them.
  if (window.location.hash !== "") window.history.replaceState(null, "", window.location.pathname);
  return taken;
}

/**
 * What an address holds. With a state, an app that opened the page wants the
 * person back: where to is never in the address, but what the server says of
 * who made the links (backTo).
 */
export type Taken = { tokens: string[]; state: string | null };

/** A link that can be used, and what the server says of it. */
export type OpenLink = { token: string; view: EntryLinkView };

function decodeHash(hash: string): Taken {
  const [links, state, ...more] = hash.replace(/^#/, "").split("&state=");
  const tokens = links!.split(".");
  const fine =
    tokens.length <= MAX_LINKS &&
    new Set(tokens).size === tokens.length &&
    tokens.every((raw) => /^vlt_entry_[A-Za-z0-9_-]{10,100}$/.test(raw)) &&
    more.length === 0 &&
    (state === undefined || /^[A-Za-z0-9_-]{1,200}$/.test(state));
  return fine ? { tokens, state: state ?? null } : { tokens: [], state: null };
}

/** An address a page can lead to; null for anything else. */
export const webAddress = (address: string | null | undefined): string | null => (address && /^https?:\/\//.test(address) ? address : null);

/** The address of the connected app that made these links; null when none did. */
export function backTo(links: OpenLink[]): string | null {
  const app = links[0]?.view.requestedBy?.connectedApp;
  return links.every((l) => l.view.requestedBy?.connectedApp === app) ? webAddress(app) : null;
}

/** A refusal, in the words the person reads. */
export class EntryRefusal extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly reason: string | null,
    /** The connected app that made the link, where a refusal says so. */
    readonly connectedApp: string | null = null,
  ) {
    super(message);
  }
}

async function post<T>(path: string, body: unknown, bearer: string | null): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method: "POST",
      // Cookies authenticate nothing here.
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      redirect: "error",
      headers: { "Content-Type": "application/json", Accept: "application/json", ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}) },
      body: JSON.stringify(body),
    });
  } catch {
    throw new EntryRefusal("Varlatch could not be reached. Nothing was entered as far as this page knows: try again.", "UNREACHABLE", null);
  }
  const json = (await res.json().catch(() => null)) as { error?: { code?: string; message?: string; details?: { reason?: string; connectedApp?: string } } } | null;
  if (!res.ok) {
    const code = json?.error?.code ?? `HTTP_${res.status}`;
    throw new EntryRefusal(json?.error?.message ?? "Varlatch did not answer as expected. Try again.", code, json?.error?.details?.reason ?? null, json?.error?.details?.connectedApp ?? null);
  }
  return json as T;
}

export const lookup = (token: string, bearer: string | null) => post<EntryLinkView>("/v1/entry-links/lookup", { token }, bearer);

export const submit = (token: string, bearer: string | null, value: { value: string } | { otpauth: string }) =>
  post<{ status: "entered" }>("/v1/entry-links/submit", { token, ...value }, bearer);

/** The bearer of whoever is signed in in this browser, null for nobody. */
export async function signedIn(): Promise<string | null> {
  const state = await varlatchd.browserSession(true);
  if (!state.identityId) return null;
  const res = await varlatchd.authPost("/auth/varlatch-token");
  if (!res.ok) return null;
  return ((await res.json()) as { token: string }).token;
}

/** Sign in with a passkey, as somebody else when somebody is. */
export async function signIn(asSomebodyElse: boolean): Promise<string> {
  if (asSomebodyElse) {
    await varlatchd.signOut();
    await varlatchd.browserSession(true);
  }
  await varlatchd.signInWithPasskey();
  const bearer = await signedIn();
  if (!bearer) throw new Error("the sign-in did not last; try again");
  return bearer;
}

/** What is odd about a value's ends, which a paste adds and nobody sees. */
export function strayEnds(value: string): boolean {
  return value !== "" && value !== value.trim();
}
