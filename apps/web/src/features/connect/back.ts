// SPDX-License-Identifier: AGPL-3.0-or-later
import { useQuery } from "@tanstack/react-query";
import { useSession } from "../../lib/session";
import { useCapability } from "../projects/hooks";

/**
 * The way back to an app that sent somebody here, offered only when the
 * server's operator named that app's address (connect_apps): anything else
 * a link says is the word of whoever made it.
 */

/** An app that was just connected and waits for the answer. */
export type Waiting = {
  /** Who connected it: somebody else who signs in in this tab can't send their answer. */
  identityId: string;
  org: string;
  project: string;
  /** Every environment the app was given. */
  environments: string[];
  returnTo: string;
  /** Where to go: returnTo with the server's answer, which only the app can read, in its fragment. */
  address: string;
};

const KEY = "varlatch-connected-app";

/** How long apps are told to accept an answer (docs/reference/connect-an-app.md). */
const ACCEPTED_MS = 60 * 60_000;

/** Kept for this tab only, while the person adds values. One at a time: an app connected later replaces it. */
export function keepWaiting(waiting: Waiting): boolean {
  try {
    sessionStorage.setItem(KEY, JSON.stringify({ ...waiting, until: Date.now() + ACCEPTED_MS }));
    return true;
  } catch {
    return false;
  }
}

export function waitingAt(identityId: string | null, org: string, project: string, env: string): Waiting | null {
  try {
    const w = JSON.parse(sessionStorage.getItem(KEY) ?? "null") as (Waiting & { until: number }) | null;
    if (!w || !identityId || w.identityId !== identityId || !(w.until > Date.now())) return null;
    return w.org === org && w.project === project && w.environments.includes(env) && w.address.startsWith(`${w.returnTo}#`) ? w : null;
  } catch {
    return null;
  }
}

/**
 * Leaves for the app. The answer that went with it is forgotten once the
 * page is really gone; the function returned takes that back, for a page
 * that stayed.
 */
export function goBack(address: string): () => void {
  const gone = () => {
    try {
      const w = JSON.parse(sessionStorage.getItem(KEY) ?? "null") as Partial<Waiting> | null;
      if (w?.address === address) sessionStorage.removeItem(KEY);
    } catch {
      // It ends with the tab.
    }
  };
  window.addEventListener("pagehide", gone, { once: true });
  location.replace(address);
  return () => window.removeEventListener("pagehide", gone);
}

/** The host of an app's address, once the server says that the operator named it; null until then, and otherwise. */
export function useNamedApp(returnTo: string | undefined): string | null {
  const { api } = useSession();
  const supported = useCapability("apps.connect");
  const apps = useQuery({ queryKey: ["connect-apps"], queryFn: () => api.listConnectApps(), retry: false, enabled: supported && returnTo !== undefined });
  if (!returnTo || !apps.isSuccess || !apps.data.items.some((a) => a.returnTo === returnTo)) return null;
  return new URL(returnTo).host;
}
