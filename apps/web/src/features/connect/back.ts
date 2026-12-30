// SPDX-License-Identifier: AGPL-3.0-or-later
import { useQuery } from "@tanstack/react-query";
import { useSession } from "../../lib/session";
import { useCapability } from "../projects/hooks";

/**
 * The way back to an app that sent somebody here, offered only when the
 * server's operator named that app's address (connect_apps): anything else
 * a link says is the word of whoever made it.
 */

/** One environment: "acme/shop/production". */
export const placeOf = (org: string, project: string, env: string) => `${org}/${project}/${env}`;

/** An app that was just connected to a place and waits for the answer. */
export type Waiting = {
  place: string;
  returnTo: string;
  /** Where to go: returnTo with the server's answer, which only the app can read, in its fragment. */
  address: string;
};

const KEY = "varlatch-connected-app";

/** Kept for this tab only, so that adding values, or reloading, loses no answer. */
export function keepWaiting(waiting: Waiting): boolean {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(waiting));
    return true;
  } catch {
    return false;
  }
}

export function waitingAt(place: string): Waiting | null {
  try {
    const w = JSON.parse(sessionStorage.getItem(KEY) ?? "null") as Partial<Waiting> | null;
    return w && w.place === place && typeof w.returnTo === "string" && typeof w.address === "string" && w.address.startsWith(`${w.returnTo}#`) ? (w as Waiting) : null;
  } catch {
    return null;
  }
}

export function goBack(address: string): void {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    // It ends with the tab.
  }
  location.assign(address);
}

/** The host of an app's address, once the server says that the operator named it; null until then, and otherwise. */
export function useNamedApp(returnTo: string | undefined): string | null {
  const { api } = useSession();
  const supported = useCapability("apps.connect");
  const apps = useQuery({ queryKey: ["connect-apps"], queryFn: () => api.listConnectApps(), retry: false, enabled: supported && returnTo !== undefined });
  if (!returnTo || !apps.isSuccess || !apps.data.items.some((a) => a.returnTo === returnTo)) return null;
  return new URL(returnTo).host;
}
