// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { itemEventLabel, unnamedActor } from "../src/features/environments/itemHistory";

describe("an item's history", () => {
  it("says what happened to an OAuth connection, not the event's name", () => {
    const oauth = (eventType: string, outcome?: string) => itemEventLabel({ eventType, metadata: { connection: "oauth", outcome } });
    expect(oauth("sync.connection_created")).toBe("connected it");
    expect(oauth("sync.connection_checked", "paused")).toBe("paused its connection");
    expect(oauth("sync.connection_checked", "needs-reconnect")).toMatch(/connected again/);
    expect(oauth("sync.connection_credential_replaced", "refreshed")).toBe("refreshed its access token");
    expect(oauth("sync.connection_credential_replaced", "reconnected")).toBe("connected it again");
    expect(oauth("sync.connection_revoked", "disconnected")).toBe("disconnected it");
    expect(oauth("sync.connection_checked", "something-new")).toBe("could not refresh it");
  });

  it("tells an entry link from an agent's use", () => {
    expect(itemEventLabel({ eventType: "capability.issued", resource: { entryLinkId: "el_1" } })).toMatch(/entry link/);
    expect(itemEventLabel({ eventType: "capability.revoked", resource: { entryLinkId: "el_1" } })).toBe("ended its entry link");
    expect(itemEventLabel({ eventType: "capability.denied", resource: { entryLinkId: "el_1" } })).toMatch(/refused/);
    expect(unnamedActor({ eventType: "value.written", metadata: { entryLinkId: "el_1" } })).toBe("Someone with a link");
    expect(unnamedActor({ eventType: "sync.push_attempted" })).toBe("Varlatch");
    expect(itemEventLabel({ eventType: "capability.issued", resource: { agentIdentityId: "idn_1" } })).toBe("let an agent use it");
  });

  it("still shows an event it does not know", () => {
    expect(itemEventLabel({ eventType: "value.new_thing" })).toBe("value new thing");
  });
});
