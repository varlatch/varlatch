// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Environment } from "@varlatch/protocol";
import type { EnvHealth } from "./health";

/**
 * Which part of the projects list a project belongs in, from metadata only.
 * "ok" only where every environment was checked against a contract; "unknown"
 * is all that cannot be said of: refused, not loaded, or no contract yet.
 */
export type ProjectKind = "loading" | "gap" | "empty" | "ok" | "unknown";

export function projectKind(input: {
  loading: boolean;
  /** The environments could not be loaded. */
  failed: boolean;
  /** Every environment's metadata could be read and none holds a value. */
  empty: boolean;
  health: { health: EnvHealth }[];
}): ProjectKind {
  if (input.failed) return "unknown";
  if (input.loading) return "loading";
  const states = input.health.map((h) => h.health.state);
  if (states.includes("missing")) return "gap";
  if (input.empty) return "empty";
  return states.every((s) => s === "ok") ? "ok" : "unknown";
}

const GROUPS: { kind: ProjectKind; title: string }[] = [
  { kind: "gap", title: "Missing values" },
  { kind: "ok", title: "All set" },
  { kind: "unknown", title: "Other projects" },
  { kind: "loading", title: "Other projects" },
  { kind: "empty", title: "Not set up yet" },
];

/** The projects by group, each in the order given; a title only where there is more than one group. */
export function groupProjects<T extends { id: string }>(
  projects: T[],
  kinds: ReadonlyMap<string, ProjectKind>,
): { title: string | null; projects: T[] }[] {
  const groups = new Map<string, T[]>();
  for (const { kind, title } of GROUPS) {
    const those = projects.filter((p) => (kinds.get(p.id) ?? "loading") === kind);
    if (those.length > 0) groups.set(title, [...(groups.get(title) ?? []), ...those]);
  }
  return [...groups].map(([title, those]) => ({ title: groups.size > 1 || title === "Missing values" ? title : null, projects: those }));
}

/** The environment to fill in first: production before the others, otherwise the first with a gap. */
export function firstGap<T extends { env: Environment; health: EnvHealth }>(health: T[]): T | undefined {
  const gaps = health.filter((h) => h.health.state === "missing");
  return gaps.find((h) => h.env.tier === "production") ?? gaps[0];
}

/** Whether the slug tells more than the name does: "billing-api" next to "Billing API" does not. */
export function slugSaysMore(name: string, slug: string): boolean {
  const plain = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-|-$/g, "");
  return plain(name) !== slug;
}
