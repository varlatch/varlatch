// SPDX-License-Identifier: AGPL-3.0-or-later
import { act, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient } from "@tanstack/react-query";
import { VarlatchApiError } from "@varlatch/sdk";

/**
 * Shared test helpers for @varlatch/web tests: QueryClient factory,
 * React/Query flushing, tree lookups, and API error builders.
 */

export function createTestQueryClient(): QueryClient {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

/** Flushes React state updates and TanStack Query waterfalls cleanly. */
export async function flush(turns = 4): Promise<void> {
  for (let i = 0; i < turns; i++) {
    await act(async () => {
      await new Promise<void>((resolve) => globalThis.setTimeout(resolve, 0));
    });
  }
}

export function allByTestId(root: ReactTestRenderer, id: string): ReactTestInstance[] {
  return root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
}

export function oneByTestId(root: ReactTestRenderer, id: string): ReactTestInstance {
  const found = root.root.findAll((n) => n.props["data-testid"] === id);
  if (found.length === 0) throw new Error(`no element with data-testid ${id}`);
  return found[0]!;
}

export function textOfNode(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map((c) => textOfNode(c as ReactTestInstance | string)).join("");
}

export async function clickTestId(root: ReactTestRenderer, id: string, turns = 4): Promise<void> {
  await act(async () => {
    (oneByTestId(root, id).props.onClick as () => void)();
  });
  await flush(turns);
}

export async function typeTestId(root: ReactTestRenderer, id: string, value: string, turns = 4): Promise<void> {
  await act(async () => {
    (oneByTestId(root, id).props.onChange as (e: { target: { value: string } }) => void)({ target: { value } });
  });
  await flush(turns);
}

export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

export function apiError(status: number, code: string, details?: Record<string, unknown>, message = "Refused"): VarlatchApiError {
  return new VarlatchApiError(status, { code, message, requestId: "req", ...(details ? { details } : {}) });
}

export function deniedError(message = "Not authorized for this action"): VarlatchApiError {
  return new VarlatchApiError(403, { code: "PERMISSION_DENIED", message, requestId: "req_1" });
}
