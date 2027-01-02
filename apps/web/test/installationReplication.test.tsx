// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
import type { InstallationReplication } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";

const fake = vi.hoisted(() => ({ api: {} as Record<string, () => Promise<unknown>> }));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("localStorage", { getItem: () => null });
  vi.stubGlobal("window", {
    setInterval, clearInterval, setTimeout, clearTimeout,
    addEventListener: () => {}, removeEventListener: () => {},
  });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/lib/realtime", () => ({ useOrgRealtime: () => {} }));
vi.mock("../src/components/Toast", () => ({ useToast: () => ({}) }));
vi.mock("../src/features/access/shared", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/features/access/shared")>(),
  useOrganizationPermission: () => "denied",
}));

import { InstallationPage } from "../src/features/installation/InstallationPage";
import { replicaHealth } from "../src/features/installation/backupHealth";
import { SettingsPage } from "../src/features/settings/SettingsPage";

const archives = { archives: [], warnings: ["Archive warning"] };
const active: InstallationReplication = {
  enabled: true, capture: "on", shipping: "active", chainAgeSec: 7200, lagSec: 60, broken: false,
  spoolObjects: 4, spoolBytes: 2 * 2 ** 20, spoolOldestAgeSec: 120, forkWarning: false,
  credentialNeedsPersistence: false, degraded: [], lastRecordedAt: "2026-12-09T12:00:00Z",
  selfCheck: { status: "ok", lastAt: "2026-12-09T11:00:00Z" },
};
const capability = ["installation.replication"];
const cardID = "installation-replication";
const needle = "vlrc_" + "Z".repeat(43);
const signedURL = "https://objects.example/replica?signature=storage-secret";

let root: ReactTestRenderer;
let client: QueryClient;
afterEach(async () => {
  await act(async () => root?.unmount());
  client?.clear();
});
function find(id: string) {
  return root.root.findAll((node) => typeof node.type === "string" && node.props["data-testid"] === id)[0];
}
function text(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map(text).join(" ");
}
async function until(assertion: () => void) {
  await vi.waitFor(async () => {
    await act(async () => {});
    assertion();
  });
}
type Options = {
  capabilities?: string[];
  backups?: () => Promise<unknown>;
  replica?: () => Promise<unknown>;
  cached?: boolean;
  settings?: boolean;
};
async function mount({
  capabilities = capability, backups = async () => archives, replica = async () => active, cached = false, settings = false,
}: Options = {}) {
  const getInstallationReplication = vi.fn(replica);
  fake.api = {
    meta: async () => ({ apiMajor: 1, capabilities }),
    getInstallationBackups: backups,
    getInstallationRelease: async () => ({ newer: false }),
    getInstallationReplication,
    getOrganization: async () => ({}),
    listOrganizations: async () => ({ items: [] }),
  };
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  if (cached) {
    client.setQueryData(["installation-backups"], archives);
    client.setQueryData(["installation-replication"], active);
  }
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter>{settings ? <SettingsPage /> : <InstallationPage />}</MemoryRouter>
      </QueryClientProvider>,
    );
  });
  return getInstallationReplication;
}

it("keeps backup health available on a server that does not advertise replication", async () => {
  const read = await mount({ capabilities: [] });
  await until(() => expect(text(root.root)).toContain("Archive warning"));
  expect(find(cardID)).toBeUndefined();
  expect(read).not.toHaveBeenCalled();
});

it("shows no card while replication is off, nor while that is not known yet", async () => {
  let answer: (data: InstallationReplication) => void = () => {};
  const read = await mount({ replica: () => new Promise((resolve) => { answer = resolve; }) });
  await until(() => expect(read).toHaveBeenCalledOnce());
  expect(find(cardID)).toBeUndefined();
  await act(async () => answer({ ...active, enabled: false }));
  await until(() => expect(client.getQueryData(["installation-replication"])).toMatchObject({ enabled: false }));
  expect(text(root.root)).toContain("Archive warning");
  expect(find(cardID)).toBeUndefined();
});

it("requires a fresh administrator backup read even when the previous reads are cached", async () => {
  const read = await mount({ cached: true, backups: async () => {
    throw new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Forbidden", requestId: "req_test" });
  } });
  await until(() => expect(text(root.root)).toContain("Backup status is unavailable"));
  expect(read).not.toHaveBeenCalled();
  expect(find(cardID)).toBeUndefined();
});

it("shows replica facts, then hides them when a refresh is denied", async () => {
  const reply = vi.fn(async () => active);
  const read = await mount({ replica: reply });
  await until(() => expect(text(find(cardID)!)).toContain("4 queued · 2.0 MiB · oldest 2m"));
  expect(read).toHaveBeenCalledOnce();
  const before = text(find(cardID)!);
  for (const fact of ["Active", "Current chain age", "2h", "Last confirmed upload", "Passed"]) expect(before).toContain(fact);
  reply.mockRejectedValueOnce(new VarlatchApiError(403, {
    code: "PERMISSION_DENIED", message: `Forbidden ${needle} ${signedURL}`, requestId: "req_test",
  }));
  await act(async () => { await client.invalidateQueries({ queryKey: ["installation-replication"] }); });
  await until(() => expect(text(find(cardID)!)).toContain("Replication status is unavailable."));
  expect(text(find(cardID)!)).not.toMatch(/Active|Off|queued|vlrc_|storage-secret/);
  expect(text(root.root)).toContain("Archive warning");

  reply.mockRejectedValueOnce(new Error("Network error"));
  await act(async () => { await client.invalidateQueries({ queryKey: ["installation-replication"] }); });
  expect(text(find(cardID)!)).toContain("Replication status is unavailable.");
  expect(text(find(cardID)!)).not.toContain("4 queued");

  await act(async () => { await client.invalidateQueries({ queryKey: ["installation-replication"] }); });
  await until(() => expect(text(find(cardID)!)).toContain("4 queued"));
});

it("renders only recognized replica facts and warnings", async () => {
  await mount({ replica: async () => ({
    ...active, reason: needle, cutoffAt: signedURL, billingWarning: needle, spoolObjects: needle,
    sha256: needle, downloadUrl: signedURL, selfCheck: { status: needle, lastAt: signedURL },
    degraded: ["base_mismatch", needle, signedURL],
  }) });
  await until(() => expect(text(find(cardID)!)).toContain("A base comparison found a mismatch"));
  expect(JSON.stringify(root.toJSON())).not.toMatch(/vlrc_|storage-secret/);
});

it("adds replica warnings to the Settings backup summary without replacing archive health", async () => {
  await mount({ settings: true, replica: async () => ({ ...active, lagSec: 601, selfCheck: { status: "failed" } }) });
  await until(() => expect(text(find("settings-replication-warnings")!)).toContain("self-check failed"));
  const summary = text(find("settings-backups")!);
  expect(summary).toContain("more than 10 minutes old");
  expect(summary).toContain("Archive warning");
});

it.each([false, true])("keeps archive status through a temporary error and hides it after denial (settings: %s)", async (settings) => {
  const backups = vi.fn(async () => archives);
  await mount({ settings, backups, replica: async () => ({ ...active, lagSec: 601 }) });
  const replicationID = settings ? "settings-replication-warnings" : cardID;
  await until(() => expect(text(find(replicationID)!)).toContain("more than 10 minutes old"));
  const refresh = async (error: Error) => {
    backups.mockRejectedValueOnce(error);
    await act(async () => { await client.invalidateQueries({ queryKey: ["installation-backups"] }); });
  };
  await refresh(new Error("network down"));
  await until(() => {
    expect(text(root.root)).toContain("Archive warning");
    expect(find(replicationID)).toBeUndefined();
  });
  await refresh(new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Forbidden", requestId: "req_test" }));
  await until(() => expect(text(root.root)).not.toContain("Archive warning"));
  await refresh(new Error("network down again"));
  expect(text(root.root)).not.toContain("Archive warning");
  expect(find(replicationID)).toBeUndefined();
});

it("distinguishes off, active, paused and unavailable and reports operator warnings", () => {
  expect(replicaHealth({ ...active, enabled: false }).label).toBe("Off");
  expect(replicaHealth({ ...active, lagSec: 600 }).label).toBe("Active");
  expect(replicaHealth({ ...active, degraded: ["unavailable"] }).label).toBe("Unavailable");
  const paused = replicaHealth({
    ...active, shipping: "paused", degraded: ["quota", "base_mismatch", "capture_off"], forkWarning: true,
    credentialNeedsPersistence: true, billingWarning: "past_due", cutoffAt: "2026-12-09T12:00:00Z",
    selfCheck: { status: "skipped_low_space" },
  });
  expect(paused).toMatchObject({ label: "Paused", command: "enable" });
  for (const warning of ["storage is full", "mismatch", "turned off", "conflicting", "Save the Replication Credential", "look at this installation's plan", "cutoff", "low on disk space"]) {
    expect(paused.warnings.join(" ")).toContain(warning);
  }
});
