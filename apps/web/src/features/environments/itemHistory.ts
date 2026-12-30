// SPDX-License-Identifier: AGPL-3.0-or-later

/** What an item's History needs of an audit event. */
export type ItemEvent = {
  eventType: string;
  resource?: unknown;
  metadata?: unknown;
};

const EVENT_LABEL: Record<string, string> = {
  "value.written": "set the value",
  "value.deleted": "deleted the value",
  "value.rotation_started": "started a rotation",
  "value.rotation_completed": "finished the rotation",
  "secret.disclosed": "viewed it",
  "value.disclosed": "read it",
  "secret.validated": "validated it",
  "value.validated": "validated it",
  "sync.push_attempted": "pushed it to an integration",
  "sync.drift_detected": "found it differed from what Varlatch last wrote to an integration",
  "capability.issued": "let an agent use it",
  "capability.exercised": "used it for an agent",
};

/** An OAuth connection's check (ADR-0062), by its outcome. */
const OAUTH_OUTCOME: Record<string, string> = {
  paused: "paused its connection",
  resumed: "resumed its connection",
  "not-connected": "tried to connect it",
  "needs-reconnect": "could not refresh it; it has to be connected again",
};

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" ? (v as Record<string, unknown>) : {});

/** An event of one item, in a few words after the actor's name. */
export function itemEventLabel(e: ItemEvent): string {
  const m = rec(e.metadata);
  if (m.connection === "oauth") {
    if (e.eventType === "sync.connection_created") return "connected it";
    if (e.eventType === "sync.connection_checked") return OAUTH_OUTCOME[String(m.outcome)] ?? "could not refresh it";
  }
  if (e.eventType === "capability.issued" && rec(e.resource).entryLinkId) return "asked for it with an entry link";
  return EVENT_LABEL[e.eventType] ?? e.eventType.replace(/[._]/g, " ");
}
