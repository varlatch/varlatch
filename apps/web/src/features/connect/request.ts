// SPDX-License-Identifier: AGPL-3.0-or-later

import type { ConnectAppWithTokensInput } from "@varlatch/protocol";

/**
 * What an app asks on /connect, in the address's fragment, which no server
 * or log on the way gets to see. Everything in it is the app's word: the
 * server knows which apps may ask (GET /v1/connect-apps), and the person
 * reads the rest before anything happens.
 */
export type ConnectRequest = {
  /** Where the browser goes back to, exactly as the operator named it. */
  returnTo: string;
  /** What the values are for, in the app's own words. */
  label: string;
  /** The key a credential is sealed to; "" with access. */
  publicKey: string;
  /** For an app that signs in with its own tokens: whose they are. */
  access: TokenAccess | null;
  /** Whether the app also wants to send people to a page here to enter or change a value; TokenAccess has its own. */
  entryLinks: boolean;
  /** The app's own mark on this request, given back as it came. */
  state: string;
  /**
   * What to choose at first, when it exists. When it doesn't, the person may
   * have it made, if its name is one that a new project or environment can have.
   */
  suggested: { organization: string; project: string; environment: string; newProject: boolean; newEnvironment: boolean };
};

type SignIn = ConnectAppWithTokensInput["app"];
/** What such an app asks: ConnectAppWithTokensInput, but for what the address already says. */
export type TokenAccess = Pick<ConnectAppWithTokensInput, "app" | "entryLinks" | "uses">;

const LABEL = /^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,99}$/;
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ENVIRONMENT = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const TOKEN = /^[A-Za-z0-9_-]+$/;

function base64urlJson(text: string): unknown {
  try {
    const bytes = Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
}

/** An object with exactly these members; those that end with ? may be left out. */
function members(v: unknown, names: string[]): Record<string, unknown> | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const known = names.map((n) => n.replace("?", ""));
  return Object.keys(v).every((k) => known.includes(k)) && names.every((n) => n.endsWith("?") || Object.hasOwn(v, n)) ? (v as Record<string, unknown>) : null;
}

function isSignIn(v: unknown): v is SignIn {
  const s = members(v, ["issuer", "subject", "claims?"]);
  if (!s || typeof s.issuer !== "string" || typeof s.subject !== "string") return false;
  return s.claims === undefined || (typeof s.claims === "object" && s.claims !== null && !Array.isArray(s.claims) && Object.values(s.claims).every((c) => typeof c === "string"));
}

/** What an app with its own tokens asks; the server checks what may be asked. */
function tokenAccess(text: string): TokenAccess | null {
  const a = TOKEN.test(text) && text.length <= 8192 ? members(base64urlJson(text), ["app", "uses", "entryLinks?"]) : null;
  if (!a || !isSignIn(a.app) || (a.entryLinks !== undefined && typeof a.entryLinks !== "boolean")) return null;
  if (!Array.isArray(a.uses) || a.uses.length < 1 || a.uses.length > 5) return null;
  const names = new Set<string>();
  for (const u of a.uses) {
    const use = members(u, ["environment", "machines", "runIdClaim"]);
    if (!use || typeof use.environment !== "string" || !ENVIRONMENT.test(use.environment) || typeof use.runIdClaim !== "string" || !isSignIn(use.machines)) return null;
    names.add(use.environment);
  }
  return names.size === a.uses.length ? (a as TokenAccess) : null;
}

/** The request in a fragment; null when it is none this page can answer. */
export function connectRequest(hash: string): ConnectRequest | null {
  const q = new URLSearchParams(hash.replace(/^#/, ""));
  const one = (name: string) => (q.getAll(name).length === 1 ? q.get(name)! : "");
  const r = { returnTo: one("return_to"), label: one("label"), publicKey: one("key"), state: one("state") };
  if (!r.returnTo || !LABEL.test(r.label) || !TOKEN.test(r.state) || r.state.length > 200) return null;
  const access = q.has("access") ? tokenAccess(one("access")) : null;
  // One or the other: a key for a credential, or the app's own tokens.
  if (q.has("access") ? !access || q.has("key") || q.has("environment") : !TOKEN.test(r.publicKey) || r.publicKey.length > 4096) return null;
  const suggested = { organization: one("organization"), project: one("project"), environment: one("environment") };
  const newEnvironment = ENVIRONMENT.test(suggested.environment);
  return { ...r, access, entryLinks: access === null && one("entry_links") === "1", suggested: { ...suggested, newEnvironment, newProject: (newEnvironment || access !== null) && SLUG.test(suggested.project) } };
}

/** The address the browser goes back to with the answer, in the fragment again. */
export function answerAddress(request: ConnectRequest, answer: Record<string, string>): string {
  return `${request.returnTo}#${new URLSearchParams({ state: request.state, ...answer })}`;
}

/** What was made, as one parameter: base64url of JSON, as the app asked. */
export function encodeAnswer(made: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(made));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
