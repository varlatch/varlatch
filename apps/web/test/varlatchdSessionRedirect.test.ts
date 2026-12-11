// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => vi.unstubAllGlobals());

describe("a POST under /auth follows no redirect", () => {
  it("asks fetch for redirect: error, with the CSRF token it carries", async () => {
    const inits: [string, RequestInit][] = [];
    vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
      inits.push([path, init]);
      if (path === "/auth/session") return new Response(JSON.stringify({ csrfToken: "csrf-1", identityId: null }), { status: 200 });
      return new Response(JSON.stringify({ token: "t", identityId: "i" }), { status: 200 });
    });
    const { authPost } = await import("../src/lib/varlatchdSession");
    await authPost("/auth/varlatch-token");
    const post = inits.find(([p]) => p === "/auth/varlatch-token")?.[1];
    expect(post).toMatchObject({ method: "POST", credentials: "include", redirect: "error" });
    expect((post?.headers as Record<string, string>)["Varlatch-CSRF"]).toBe("csrf-1");
  });
});
