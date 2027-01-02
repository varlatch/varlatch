// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { VarlatchApiError, type RemoteRenewalSettings } from "@varlatch/sdk";

/**
 * The installation's remote renewal settings (ADR-0074 Decisions 4 and 7):
 * allowed or blocked, the renewal length (30 minutes to 24 hours) and the
 * chain's maximum age (1 to 30 days). Saving sends the settings version the
 * form was read at; a change made meanwhile is reloaded, never overwritten.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, ReturnType<typeof vi.fn>>,
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/shell/Shell", () => ({ errorMessage: (err: unknown) => (err instanceof Error ? err.message : String(err)) }));
vi.mock("../src/components/Toast", () => ({ useToast: () => fake.toast }));

import { RemoteRenewalTab, parseRemoteRenewalForm } from "../src/features/installation/RemoteRenewalTab";

const settings = (over: Partial<RemoteRenewalSettings> = {}): RemoteRenewalSettings => ({
  mode: "allowed",
  lengthSeconds: 7200,
  chainMaxAgeSeconds: 7 * 86_400,
  remembered: "blocked",
  rememberedPeriodSeconds: 90 * 86_400,
  rememberedSessionSeconds: 12 * 3600,
  version: 4,
  ...over,
});

let root: ReactTestRenderer;
async function mount(admin = true) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <RemoteRenewalTab admin={admin} checking={false} />
      </QueryClientProvider>,
    );
  });
  await settle();
}
const settle = async () => {
  for (let i = 0; i < 8; i++) await act(async () => new Promise((resolve) => globalThis.setTimeout(resolve, 0)));
};
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const byTestId = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const one = (id: string) => {
  const found = byTestId(id);
  expect(found, id).toHaveLength(1);
  return found[0]!;
};
const change = async (id: string, value: string) => {
  await act(async () => one(id).props.onChange({ target: { value } }));
};
const save = async () => {
  const form = root.root.find((n) => n.type === "form");
  await act(async () => form.props.onSubmit({ preventDefault: () => {} }));
  await settle();
};

beforeEach(() => {
  fake.toast.success.mockReset();
  fake.api = {
    getRemoteRenewalSettings: vi.fn(async () => settings()),
    changeRemoteRenewalSettings: vi.fn(async (input: Record<string, unknown>) => settings({ ...input, version: 5 } as Partial<RemoteRenewalSettings>)),
  };
});

describe("the form", () => {
  it("shows the settings in minutes and days", async () => {
    await mount();
    expect(one("remote-renewal-length").props.value).toBe("120");
    expect(one("remote-renewal-max-age").props.value).toBe("7");
    expect(one("remote-renewal-allowed").props["aria-checked"]).toBe(true);
    expect(one("remote-renewal-save").props.disabled).toBe(true);
  });

  it("saves all three with the version it read", async () => {
    await mount();
    await act(async () => one("remote-renewal-blocked").props.onClick());
    await change("remote-renewal-length", "45");
    await change("remote-renewal-max-age", "3");
    await save();
    expect(fake.api.changeRemoteRenewalSettings).toHaveBeenCalledWith({
      mode: "blocked",
      lengthSeconds: 2700,
      chainMaxAgeSeconds: 3 * 86_400,
      remembered: "blocked",
      expectedVersion: 4,
    });
    expect(fake.toast.success).toHaveBeenCalledTimes(1);
  });

  it("reloads a change made meanwhile instead of overwriting it", async () => {
    fake.api.changeRemoteRenewalSettings = vi.fn(async () => {
      throw new VarlatchApiError(409, { code: "VERSION_CONFLICT", message: "changed", requestId: "r" });
    });
    await mount();
    fake.api.getRemoteRenewalSettings = vi.fn(async () => settings({ lengthSeconds: 3600, version: 5 }));
    await change("remote-renewal-length", "60");
    await change("remote-renewal-length", "90");
    await save();
    expect(fake.api.getRemoteRenewalSettings).toHaveBeenCalledTimes(1);
    expect(text(one("remote-renewal-save-error"))).toContain("Someone changed these settings meanwhile");
    expect(one("remote-renewal-length").props.value).toBe("60");
  });

  it("refuses values out of range before sending", async () => {
    await mount();
    await change("remote-renewal-length", "20");
    await save();
    expect(fake.api.changeRemoteRenewalSettings).not.toHaveBeenCalled();
    expect(text(one("remote-renewal-save-error"))).toContain("30 to 1440 minutes");
  });

  it("is unavailable to anyone but an Installation Admin", async () => {
    await mount(false);
    expect(byTestId("remote-renewal-error")).toHaveLength(1);
    expect(fake.api.getRemoteRenewalSettings).not.toHaveBeenCalled();
  });
});

describe("parseRemoteRenewalForm", () => {
  it("keeps the server's bounds", () => {
    expect(parseRemoteRenewalForm("30", "1")).toEqual({ lengthSeconds: 1800, chainMaxAgeSeconds: 86_400 });
    expect(parseRemoteRenewalForm("1440", "30")).toEqual({ lengthSeconds: 86_400, chainMaxAgeSeconds: 2_592_000 });
    expect(parseRemoteRenewalForm("1441", "7")).toMatch(/minutes/);
    expect(parseRemoteRenewalForm("29", "7")).toMatch(/minutes/);
    expect(parseRemoteRenewalForm("120", "0.5")).toMatch(/days/);
    expect(parseRemoteRenewalForm("120", "31")).toMatch(/days/);
    expect(parseRemoteRenewalForm("", "7")).toMatch(/minutes/);
  });
});

describe("remembered computers", () => {
  it("shows its numbers only when allowed, and sends them", async () => {
    await mount();
    expect(byTestId("remembered-period")).toHaveLength(0);
    await act(async () => one("remembered-allowed").props.onClick());
    expect(one("remembered-period").props.value).toBe("90");
    expect(one("remembered-session").props.value).toBe("12");
    await change("remembered-period", "3");
    await save();
    expect(text(one("remote-renewal-save-error"))).toBe("A remembered computer can ask for 7 to 365 days.");
    expect(fake.api.changeRemoteRenewalSettings).not.toHaveBeenCalled();
    await change("remembered-period", "30");
    await save();
    expect(fake.api.changeRemoteRenewalSettings).toHaveBeenCalledWith({
      mode: "allowed", lengthSeconds: 7200, chainMaxAgeSeconds: 7 * 86_400,
      remembered: "allowed", rememberedPeriodSeconds: 30 * 86_400, rememberedSessionSeconds: 12 * 3600, expectedVersion: 4,
    });
  });
});
