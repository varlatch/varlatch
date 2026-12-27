// SPDX-License-Identifier: AGPL-3.0-or-later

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
  publicKey: string;
  /** The app's own mark on this request, given back as it came. */
  state: string;
  /**
   * What to choose at first, when it exists. When it doesn't, the person may
   * have it made, if its name is one that a new project or environment can have.
   */
  suggested: { organization: string; project: string; environment: string; newProject: boolean; newEnvironment: boolean };
};

const LABEL = /^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,99}$/;
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ENVIRONMENT = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const TOKEN = /^[A-Za-z0-9_-]+$/;

/** The request in a fragment; null when it is none this page can answer. */
export function connectRequest(hash: string): ConnectRequest | null {
  const q = new URLSearchParams(hash.replace(/^#/, ""));
  const one = (name: string) => (q.getAll(name).length === 1 ? q.get(name)! : "");
  const r = { returnTo: one("return_to"), label: one("label"), publicKey: one("key"), state: one("state") };
  if (!r.returnTo || !LABEL.test(r.label) || !TOKEN.test(r.publicKey) || r.publicKey.length > 4096 || !TOKEN.test(r.state) || r.state.length > 200) return null;
  const suggested = { organization: one("organization"), project: one("project"), environment: one("environment") };
  const newEnvironment = ENVIRONMENT.test(suggested.environment);
  return { ...r, suggested: { ...suggested, newEnvironment, newProject: newEnvironment && SLUG.test(suggested.project) } };
}

/** The address the browser goes back to with the answer, in the fragment again. */
export function answerAddress(request: ConnectRequest, answer: Record<string, string>): string {
  return `${request.returnTo}#${new URLSearchParams({ state: request.state, ...answer })}`;
}
