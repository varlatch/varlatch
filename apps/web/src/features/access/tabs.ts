// SPDX-License-Identifier: AGPL-3.0-or-later
import type { AccessView } from "./shared";

/** The Access page's `?tab=` views, for the page itself and the command palette. */
export const ACCESS_ADVANCED = [
  { key: "grants", label: "Who may do what" },
  { key: "roles", label: "Roles and teams" },
  { key: "advanced", label: "Network rules" },
] as const;

/** The views the caller's permissions open; the others would only say that they are closed. */
export function accessTabs(sees: AccessView): { key: string; label: string }[] {
  return [
    { key: "members", label: "People" },
    ...(sees.identities ? [{ key: "machines", label: "Machines" }] : []),
    ...(sees.policy ? ACCESS_ADVANCED : []),
  ];
}
