// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { itemEventLabel } from "../src/features/environments/itemHistory";

describe("an item's history", () => {
  it("says what happened to an OAuth connection, not the event's name", () => {
    const oauth = (eventType: string, outcome?: string) => itemEventLabel({ eventType, metadata: { connection: "oauth", outcome } });
    expect(oauth("sync.connection_created")).toBe("connected it");
    expect(oauth("sync.connection_checked", "paused")).toBe("paused its connection");
    expect(oauth("sync.connection_checked", "needs-reconnect")).toMatch(/connected again/);
    expect(oauth("sync.connection_checked", "something-new")).toBe("could not refresh it");
  });

  it("tells an entry link from an agent's use", () => {
    expect(itemEventLabel({ eventType: "capability.issued", resource: { entryLinkId: "el_1" } })).toMatch(/entry link/);
    expect(itemEventLabel({ eventType: "capability.issued", resource: { agentIdentityId: "idn_1" } })).toBe("let an agent use it");
  });

  it("still shows an event it does not know", () => {
    expect(itemEventLabel({ eventType: "value.new_thing" })).toBe("value new thing");
  });
});
