// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import type { Environment } from "@varlatch/protocol";
import type { EnvHealth } from "../src/features/projects/health";
import { firstGap, groupProjects, projectKind, slugSaysMore } from "../src/features/projects/projectStatus";

const env = (name: string, tier = name) => ({ id: name, name, tier }) as unknown as Environment;
const missing = (...items: string[]): EnvHealth => ({ state: "missing", items });
const ok: EnvHealth = { state: "ok" };
const unknown: EnvHealth = { state: "unknown" };

describe("the projects list", () => {
  it("never calls a project all set when the caller cannot see what is missing", () => {
    const kind = (...h: EnvHealth[]) => projectKind({ loading: false, failed: false, empty: false, health: h.map((health) => ({ health })) });
    expect(kind(ok, ok)).toBe("ok");
    expect(kind(ok, unknown)).toBe("unknown");
    expect(kind(unknown, missing("A"))).toBe("gap");
    expect(kind({ state: "no-contract" }, { state: "no-contract" })).toBe("unknown");
    expect(projectKind({ loading: false, failed: true, empty: false, health: [] })).toBe("unknown");
    expect(projectKind({ loading: true, failed: false, empty: false, health: [{ health: ok }] })).toBe("loading");
  });

  it("asks for values where some are required, and otherwise calls an empty project not set up", () => {
    const empty = (health: EnvHealth) => projectKind({ loading: false, failed: false, empty: true, health: [{ health }] });
    expect(empty(missing("A"))).toBe("gap");
    expect(empty({ state: "no-contract" })).toBe("empty");
    expect(empty(ok)).toBe("empty");
  });

  it("puts projects with gaps first and loses none, whatever is known", () => {
    const projects = ["a", "b", "c", "d", "e"].map((id) => ({ id }));
    const groups = groupProjects(projects, new Map([["a", "ok"], ["b", "empty"], ["c", "gap"], ["d", "unknown"]]));
    expect(groups.map((g) => [g.title, g.projects.map((p) => p.id)])).toEqual([
      ["Missing values", ["c"]],
      ["All set", ["a"]],
      ["Other projects", ["d", "e"]],
      ["Not set up yet", ["b"]],
    ]);
    // One group needs no title, unless it says what to do.
    expect(groupProjects([{ id: "a" }], new Map([["a", "ok"]]))[0]!.title).toBeNull();
    expect(groupProjects([{ id: "a" }], new Map([["a", "gap"]]))[0]!.title).toBe("Missing values");
  });

  it("opens production's gap before another's", () => {
    const h = [
      { env: env("staging"), health: missing("A") },
      { env: env("live", "production"), health: missing("B") },
    ];
    expect(firstGap(h)!.env.name).toBe("live");
    expect(firstGap([h[0]!, { env: env("production"), health: ok }])!.env.name).toBe("staging");
    expect(firstGap([{ env: env("production"), health: ok }])).toBeUndefined();
  });

  it("shows the slug only where the name does not already say it", () => {
    expect(slugSaysMore("Billing API", "billing-api")).toBe(false);
    expect(slugSaysMore("web", "web")).toBe(false);
    expect(slugSaysMore("Web storefront", "web")).toBe(true);
  });
});
