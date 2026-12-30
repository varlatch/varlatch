// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, describe, expect, it, vi } from "vitest";

/**
 * A confirmation asked with a signal closes, answered as cancelled, when the
 * signal is aborted: its content no longer holds. One asked with a signal
 * already aborted is never shown.
 */

vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const nothing = { addEventListener: () => {}, removeEventListener: () => {} };
  vi.stubGlobal("window", { ...nothing, setTimeout: () => 0, clearTimeout: () => {} });
  vi.stubGlobal("document", { ...nothing, activeElement: null, body: {} });
});
vi.mock("react-dom", async (original) => ({ ...(await original<object>()), createPortal: (node: React.ReactNode) => node }));

import { DialogProvider, useConfirm } from "../src/components/Dialog";

let ask!: ReturnType<typeof useConfirm>;
function Asker() {
  ask = useConfirm();
  return null;
}

let root: ReactTestRenderer | undefined;
async function mount() {
  await act(async () => {
    root = create(
      <DialogProvider>
        <Asker />
      </DialogProvider>,
    );
  });
}
const open = () => root!.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === "confirm-dialog").length > 0;

afterEach(async () => {
  if (root) await act(async () => root!.unmount());
  root = undefined;
});

describe("where a confirmation starts", () => {
  const startsOnCancel = () =>
    root!.root.findAll((n) => n.type === "button" && n.props["data-testid"] === "confirm-cancel" && n.props["data-autofocus"] !== undefined).length === 1;
  const show = async (options: Parameters<typeof ask>[0]) => {
    await mount();
    await act(async () => void ask(options));
    expect(open()).toBe(true);
  };

  it("is Cancel when it destroys something, so Enter alone does not", async () => {
    await show({ title: "Revoke?", tone: "danger" });
    expect(startsOnCancel()).toBe(true);
  });

  it("is the field when a name must be typed, and the action otherwise", async () => {
    await show({ title: "Delete?", tone: "danger", typeToConfirm: "api" });
    expect(startsOnCancel()).toBe(false);
    await act(async () => root!.unmount());
    await show({ title: "Send?" });
    expect(startsOnCancel()).toBe(false);
  });
});

describe("a confirmation with a signal", () => {
  it("closes and answers cancelled when the signal is aborted", async () => {
    await mount();
    const controller = new AbortController();
    let answer: boolean | undefined;
    await act(async () => {
      void ask({ title: "Revoke?", signal: controller.signal }).then((ok) => (answer = ok));
    });
    expect(open()).toBe(true);
    await act(async () => controller.abort());
    expect(open()).toBe(false);
    expect(answer).toBe(false);
  });

  it("is never shown when the signal is already aborted", async () => {
    await mount();
    const controller = new AbortController();
    controller.abort();
    let answer: boolean | undefined;
    await act(async () => {
      answer = await ask({ title: "Revoke?", signal: controller.signal });
    });
    expect(open()).toBe(false);
    expect(answer).toBe(false);
  });

  it("answers as the person chose when not aborted", async () => {
    await mount();
    const controller = new AbortController();
    let answer: boolean | undefined;
    await act(async () => {
      void ask({ title: "Revoke?", signal: controller.signal }).then((ok) => (answer = ok));
    });
    const ok = root!.root.find((n) => n.props["data-testid"] === "confirm-ok" && typeof n.props.onClick === "function");
    await act(async () => ok.props.onClick());
    expect(answer).toBe(true);
    // Aborting afterwards changes nothing.
    await act(async () => controller.abort());
    expect(answer).toBe(true);
  });
});
