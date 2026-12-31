// SPDX-License-Identifier: AGPL-3.0-or-later

/** The Server page's `?tab=` views, for the page itself and the command palette. */
export const SERVER_TABS = ["backups", "tailnet", "release", "outbound", "watcher", "renewal"] as const;
export type ServerTab = (typeof SERVER_TABS)[number];
export const SERVER_TAB_TEXT: Record<ServerTab, { label: string; subtitle: string }> = {
  backups: { label: "Backups", subtitle: "Could you get everything back if this server were lost?" },
  tailnet: { label: "Tailnet", subtitle: "How this server is reached over Tailscale." },
  release: { label: "Updates", subtitle: "Which version runs here, and whether there is a newer one." },
  outbound: { label: "Network", subtitle: "Which private addresses this server may connect to." },
  watcher: { label: "Watcher", subtitle: "Would anyone notice if this server went quiet?" },
  renewal: { label: "Phone approvals", subtitle: "Whether people may give a computer more time from their phone." },
};
