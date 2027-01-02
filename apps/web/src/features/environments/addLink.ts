// SPDX-License-Identifier: AGPL-3.0-or-later
import { ITEM_NAME_PATTERN } from "../values/model";

/**
 * A link that asks for values, in the fragment of an environment's address,
 * which no server or log gets to see: #add=STRIPE_KEY,MAIL_KEY, and
 * optionally &return_to= (an app's address as in connect_apps) with &state=.
 * Names only: a link never carries a value, and nothing is saved until the
 * person does it (docs/reference/connect-an-app.md, capability
 * values.add-link).
 */
export type AddLink = {
  names: string[];
  /** Where to go afterwards; the app's own mark on it comes back as it was. */
  back: { returnTo: string; address: string } | undefined;
};

const STATE = /^[A-Za-z0-9_-]{1,200}$/;

/** More than anybody fills in from one link. */
const MOST = 50;

/** What a fragment asks for; null when it asks for nothing that a value can be called. */
export function addLink(hash: string): AddLink | null {
  const q = new URLSearchParams(hash.replace(/^#/, ""));
  const names = [...new Set((q.get("add") ?? "").split(","))].filter((n) => n.length <= 200 && ITEM_NAME_PATTERN.test(n));
  if (names.length === 0) return null;
  const returnTo = q.get("return_to");
  const state = q.get("state") ?? "";
  const back = returnTo && STATE.test(state) ? { returnTo, address: `${returnTo}#${new URLSearchParams({ state, add: "done" })}` } : undefined;
  return { names: names.slice(0, MOST), back };
}
