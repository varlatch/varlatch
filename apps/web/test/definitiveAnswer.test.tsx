// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import { VarlatchApiError } from "@varlatch/sdk";

/**
 * The definitive answer of a query that stands for an access is kept per
 * query key: a view that mounts afresh, or another view of the same key,
 * starts from it, and it lives as long as the query does.
 */

vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: {} }) }));

import { useDefinitiveAnswer } from "../src/features/access/shared";

const KEY = ["access-probe", "org"] as const;
const denied = () => new VarlatchApiError(403, { code: "PERMISSION_DENIED", message: "Permission denied", requestId: "req" });
const failed = () => new VarlatchApiError(500, { code: "INTERNAL_ERROR", message: "boom", requestId: "req" });

/** What the server answers next: a value grants, an error is thrown. */
let next: () => unknown = () => "ok";

function Probe({ id }: { id: string }) {
  const query = useQuery({ queryKey: KEY, queryFn: async () => next(), retry: false, staleTime: Infinity });
  const answer = useDefinitiveAnswer(query, KEY);
  return <span data-testid={id}>{answer ?? "unknown"}</span>;
}

function client() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

const rendered: ReactTestRenderer[] = [];
/** Lets a fetch that already settled reach the views. */
async function flush() {
  for (let i = 0; i < 3; i++) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  }
}
async function mount(qc: QueryClient, ids: string[]): Promise<ReactTestRenderer> {
  let r!: ReactTestRenderer;
  await act(async () => {
    r = create(
      <QueryClientProvider client={qc}>
        {ids.map((id) => (
          <Probe key={id} id={id} />
        ))}
      </QueryClientProvider>,
    );
  });
  rendered.push(r);
  await flush();
  return r;
}
const text = (r: ReactTestRenderer, id: string) => r.root.findByProps({ "data-testid": id }).children.join("");
async function refetch(qc: QueryClient, answer: () => unknown) {
  next = answer;
  await act(async () => {
    await qc.refetchQueries({ queryKey: KEY }).catch(() => undefined);
  });
  await flush();
}
async function unmount(r: ReactTestRenderer) {
  await act(async () => r.unmount());
}

afterEach(async () => {
  for (const r of rendered.splice(0)) await act(async () => r.unmount());
  next = () => "ok";
});

describe("useDefinitiveAnswer", () => {
  it("a view mounted afresh keeps a denial that a later failure of another kind did not undo", async () => {
    const qc = client();
    next = () => {
      throw denied();
    };
    const first = await mount(qc, ["a"]);
    expect(text(first, "a")).toBe("denied");
    await refetch(qc, () => {
      throw failed();
    });
    expect(text(first, "a")).toBe("denied");
    await unmount(first);

    // The cache now holds only the 500: the denial comes from the key.
    const again = await mount(qc, ["a"]);
    expect(text(again, "a")).toBe("denied");
    await refetch(qc, () => "ok");
    expect(text(again, "a")).toBe("granted");
  });

  it("a grant also survives a remount over a failure of another kind", async () => {
    const qc = client();
    const first = await mount(qc, ["a"]);
    expect(text(first, "a")).toBe("granted");
    await refetch(qc, () => {
      throw failed();
    });
    await unmount(first);
    const again = await mount(qc, ["a"]);
    expect(text(again, "a")).toBe("granted");
  });

  it("views of the same key agree", async () => {
    const qc = client();
    const r = await mount(qc, ["a", "b"]);
    expect([text(r, "a"), text(r, "b")]).toEqual(["granted", "granted"]);
    await refetch(qc, () => {
      throw denied();
    });
    expect([text(r, "a"), text(r, "b")]).toEqual(["denied", "denied"]);
  });

  it("clearing the client (a sign-out) forgets the answer", async () => {
    const qc = client();
    next = () => {
      throw denied();
    };
    const first = await mount(qc, ["a"]);
    expect(text(first, "a")).toBe("denied");
    await unmount(first);
    qc.clear();
    next = () => {
      throw failed();
    };
    const again = await mount(qc, ["a"]);
    expect(text(again, "a")).toBe("unknown");
  });

  it("a reset withdraws a grant until a read succeeds, and keeps a denial", async () => {
    const qc = client();
    const r = await mount(qc, ["a"]);
    expect(text(r, "a")).toBe("granted");
    await unmount(r);
    await act(async () => {
      await qc.resetQueries({ queryKey: KEY });
    });
    // Nothing observes it: the reset left it pending, with nothing read.
    next = () => new Promise(() => undefined);
    const pending = await mount(qc, ["a"]);
    expect(text(pending, "a")).toBe("unknown");
    await unmount(pending);

    const qc2 = client();
    next = () => {
      throw denied();
    };
    const d = await mount(qc2, ["a"]);
    expect(text(d, "a")).toBe("denied");
    next = () => new Promise(() => undefined);
    await act(async () => {
      void qc2.resetQueries({ queryKey: KEY });
    });
    await flush();
    expect(text(d, "a")).toBe("denied");
  });
});
