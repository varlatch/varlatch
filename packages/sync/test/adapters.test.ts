// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import nacl from "tweetnacl";
import { convexAdapter } from "../src/convex.js";
import { coolifyAdapter, doubleBraced } from "../src/coolify.js";
import { classifyComposeUsage } from "../src/coolifyCompose.js";
import { githubActionsAdapter, parseTokenExpiration } from "../src/github.js";
import { getAdapter, canonicalDestinationIdentity, OUTBOUND_REFUSED_CODE, policyRefusal } from "../src/index.js";
import { sealedBox, sealedBoxOpen } from "../src/sealedbox.js";
import { AdapterError, type AdapterRequest } from "../src/types.js";

function fakeFetch(
  handler: (url: string, init: RequestInit) => { status: number; body?: unknown; headers?: Record<string, string> },
  calls: { url: string; init: RequestInit }[] = [],
): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init: init ?? {} });
    const res = handler(url, init ?? {});
    return new Response(res.body !== undefined ? JSON.stringify(res.body) : null, {
      status: res.status,
      headers: { "Content-Type": "application/json", ...res.headers },
    });
  }) as typeof fetch;
}

describe("sealed box", () => {
  it("round-trips against a known recipient keypair (libsodium crypto_box_seal shape)", () => {
    const recipient = nacl.box.keyPair();
    const message = new TextEncoder().encode("postgres://user:pw@host/db");
    const sealed = sealedBox(message, recipient.publicKey);
    // epk (32) || ciphertext (msg + 16 MAC)
    expect(sealed.length).toBe(32 + message.length + 16);
    const opened = sealedBoxOpen(sealed, recipient.publicKey, recipient.secretKey);
    expect(opened).not.toBeNull();
    expect(new TextDecoder().decode(opened as Uint8Array)).toBe("postgres://user:pw@host/db");
  });

  it("uses a fresh ephemeral key per seal", () => {
    const recipient = nacl.box.keyPair();
    const a = sealedBox(new Uint8Array([1]), recipient.publicKey);
    const b = sealedBox(new Uint8Array([1]), recipient.publicKey);
    expect(Buffer.from(a).toString("hex")).not.toBe(Buffer.from(b).toString("hex"));
  });
});

describe("allowlist", () => {
  it("resolves only the closed set", () => {
    expect(getAdapter("github-actions").platform).toBe("github-actions");
    expect(getAdapter("coolify").platform).toBe("coolify");
    expect(getAdapter("convex").platform).toBe("convex");
    expect(() => getAdapter("generic-url")).toThrow(AdapterError);
  });

  it("canonical destination identity is platform + base + destination, never a connection", () => {
    const a = canonicalDestinationIdentity("coolify", "https://a.example", "app1");
    const b = canonicalDestinationIdentity("coolify", "https://b.example", "app1");
    expect(a).not.toBe(b);
    expect(a).toBe(canonicalDestinationIdentity("coolify", "https://a.example", "app1"));
  });
});

describe("github-actions adapter", () => {
  it("canonicalizes owner and repo, rejects junk", () => {
    expect(githubActionsAdapter.canonicalizeBaseIdentity(" @Acme-Org ")).toBe("acme-org");
    expect(() => githubActionsAdapter.canonicalizeBaseIdentity("not a login!")).toThrow(AdapterError);
    const { destination, key } = githubActionsAdapter.canonicalizeDestination({ repo: "API" });
    expect(destination.repo).toBe("api");
    expect(key).toBe("api");
    expect(
      githubActionsAdapter.canonicalizeDestination({ repo: "api", environment: "production" }).key,
    ).toBe("api#production");
    expect(() => githubActionsAdapter.canonicalizeDestination({ repo: "" })).toThrow(AdapterError);
  });

  it("rejects reserved and unstorable names, uppercases canonical names", () => {
    expect(githubActionsAdapter.validateName("DATABASE_URL")).toBeNull();
    expect(githubActionsAdapter.validateName("github_token")).toMatch(/reserved/);
    expect(githubActionsAdapter.validateName("1BAD")).toMatch(/digit/);
    expect(githubActionsAdapter.canonicalizeName("database_url")).toBe("DATABASE_URL");
  });

  it("encrypts values with the destination public key and PUTs per name", async () => {
    const recipient = nacl.box.keyPair();
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url) => {
      if (url.endsWith("/public-key")) {
        return {
          status: 200,
          body: { key_id: "k1", key: Buffer.from(recipient.publicKey).toString("base64") },
        };
      }
      return { status: 204 };
    }, calls);
    const req: AdapterRequest = {
      baseIdentity: "acme",
      destination: { repo: "api" },
      credential: "ghp_test",
      fetchImpl,
    };
    const outcomes = await githubActionsAdapter.writeValues(req, [
      { name: "DATABASE_URL", value: "postgres://x" },
    ]);
    expect(outcomes).toEqual([{ name: "DATABASE_URL", ok: true }]);
    const put = calls.find((c) => c.init.method === "PUT");
    expect(put?.url).toBe("https://api.github.com/repos/acme/api/actions/secrets/DATABASE_URL");
    const body = JSON.parse(put?.init.body as string) as { encrypted_value: string; key_id: string };
    expect(body.key_id).toBe("k1");
    // The wire body must be ciphertext the recipient key can open — never plaintext.
    expect(body.encrypted_value).not.toContain("postgres");
    const opened = sealedBoxOpen(
      new Uint8Array(Buffer.from(body.encrypted_value, "base64")),
      recipient.publicKey,
      recipient.secretKey,
    );
    expect(new TextDecoder().decode(opened as Uint8Array)).toBe("postgres://x");
  });

  it("scopes to a repository environment when configured", async () => {
    const recipient = nacl.box.keyPair();
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url) => {
      if (url.endsWith("/public-key")) {
        return { status: 200, body: { key_id: "k1", key: Buffer.from(recipient.publicKey).toString("base64") } };
      }
      return { status: 201 };
    }, calls);
    await githubActionsAdapter.writeValues(
      { baseIdentity: "acme", destination: { repo: "api", environment: "production" }, credential: "t", fetchImpl },
      [{ name: "PORT", value: "8080" }],
    );
    expect(calls[0]?.url).toBe(
      "https://api.github.com/repos/acme/api/environments/production/secrets/public-key",
    );
  });

  it("treats delete-of-absent as converged and reports per-name failures", async () => {
    const fetchImpl = fakeFetch((url) =>
      url.endsWith("/GONE") ? { status: 404 } : { status: 500 },
    );
    const req: AdapterRequest = { baseIdentity: "acme", destination: { repo: "api" }, credential: "t", fetchImpl };
    const outcomes = await githubActionsAdapter.deleteNames(req, ["GONE", "STUCK"]);
    expect(outcomes).toEqual([
      { name: "GONE", ok: true },
      { name: "STUCK", ok: false, error: "HTTP 500" },
    ]);
  });

  it("fails the whole write when the public key is unavailable", async () => {
    const fetchImpl = fakeFetch(() => ({ status: 401 }));
    await expect(
      githubActionsAdapter.writeValues(
        { baseIdentity: "acme", destination: { repo: "api" }, credential: "bad", fetchImpl },
        [{ name: "A", value: "1" }],
      ),
    ).rejects.toThrow(AdapterError);
  });
});

describe("coolify adapter", () => {
  const baseReq = (
    fetchImpl: typeof fetch,
    destination: Record<string, string> = { applicationUuid: "app123" },
  ): AdapterRequest => ({
    baseIdentity: "https://coolify.example.com",
    destination,
    credential: "tok",
    fetchImpl,
  });
  const bodyOf = (c: { init: RequestInit }) => JSON.parse(String(c.init.body)) as Record<string, unknown>;

  it("canonicalizes the instance origin and requires https, no userinfo, no path", () => {
    expect(coolifyAdapter.canonicalizeBaseIdentity("https://Coolify.Example.com/")).toBe(
      "https://coolify.example.com",
    );
    expect(() => coolifyAdapter.canonicalizeBaseIdentity("http://coolify.example.com")).toThrow(/https/);
    expect(() => coolifyAdapter.canonicalizeBaseIdentity("https://u:p@host")).toThrow(/userinfo/);
    expect(() => coolifyAdapter.canonicalizeBaseIdentity("https://host/api")).toThrow(/origin/);
  });

  it("canonicalizes per-target options without letting them into the identity", () => {
    const plain = coolifyAdapter.canonicalizeDestination({ applicationUuid: " app123 " });
    expect(plain).toEqual({ destination: { applicationUuid: "app123" }, key: "app123" });
    const withOptions = coolifyAdapter.canonicalizeDestination({
      applicationUuid: "app123",
      buildTime: true,
      deployAction: "restart",
    });
    expect(withOptions).toEqual({
      destination: { applicationUuid: "app123", buildTime: "true", deployAction: "restart" },
      key: "app123",
    });
    expect(
      coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", buildTime: "false", deployAction: "" })
        .destination,
    ).toEqual({ applicationUuid: "app123", buildTime: "false" });
    expect(() =>
      coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", buildTime: "yes" }),
    ).toThrow(/buildTime/);
    expect(() =>
      coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", deployAction: "stop" }),
    ).toThrow(/deployAction/);
  });

  it("creates missing keys, patches existing ones, deletes by env uuid", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
        return { status: 200, body: [{ uuid: "e1", key: "EXISTING", value: "old" }] };
      }
      return { status: 201 };
    }, calls);
    const req = baseReq(fetchImpl);
    const outcomes = await coolifyAdapter.writeValues(req, [
      { name: "EXISTING", value: "new" },
      { name: "FRESH", value: "v" },
    ]);
    expect(outcomes.every((o) => o.ok)).toBe(true);
    expect(calls.map((c) => `${c.init.method ?? "GET"} ${c.url}`)).toEqual([
      "GET https://coolify.example.com/api/v1/applications/app123/envs",
      "PATCH https://coolify.example.com/api/v1/applications/app123/envs",
      "POST https://coolify.example.com/api/v1/applications/app123/envs",
    ]);
    // No build-time option and no flag vocabulary on the rows: production
    // scope, and literal (the flag every version names); a create guesses
    // the current vocabulary, which also has multiline.
    expect(bodyOf(calls[1]!)).toEqual({ key: "EXISTING", value: "new", is_preview: false, is_literal: true });
    expect(bodyOf(calls[2]!)).toEqual({ key: "FRESH", value: "v", is_preview: false, is_literal: true, is_multiline: true });

    const del = await coolifyAdapter.deleteNames(req, ["EXISTING", "ABSENT"]);
    expect(del).toEqual([
      { name: "EXISTING", ok: true },
      { name: "ABSENT", ok: true },
    ]);
    expect(calls.some((c) => c.url.endsWith("/envs/e1") && c.init.method === "DELETE")).toBe(true);
  });

  it("ignores preview-deployment rows the env listing merges in", async () => {
    // The same key exists only as a preview row: it must be CREATED in
    // production (a PATCH would 404 against the production scope), read
    // back as absent, and never deleted by its preview uuid.
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
        return {
          status: 200,
          body: [
            { uuid: "prod1", key: "SHARED", value: "prod", is_preview: false },
            { uuid: "prev1", key: "SHARED", value: "preview", is_preview: true },
            { uuid: "prev2", key: "ONLY_PREVIEW", value: "p", is_preview: true },
          ],
        };
      }
      return { status: 201 };
    }, calls);
    const req = baseReq(fetchImpl);

    await coolifyAdapter.writeValues(req, [
      { name: "SHARED", value: "x" },
      { name: "ONLY_PREVIEW", value: "y" },
    ]);
    expect(calls.slice(1).map((c) => `${c.init.method} ${bodyOf(c).key}`)).toEqual([
      "PATCH SHARED",
      "POST ONLY_PREVIEW",
    ]);

    const values = await coolifyAdapter.readValues!(req);
    expect(values.get("SHARED")).toBe("prod");
    expect(values.has("ONLY_PREVIEW")).toBe(false);

    calls.length = 0;
    await coolifyAdapter.deleteNames(req, ["SHARED", "ONLY_PREVIEW"]);
    const deletes = calls.filter((c) => c.init.method === "DELETE").map((c) => c.url);
    expect(deletes).toEqual(["https://coolify.example.com/api/v1/applications/app123/envs/prod1"]);
  });

  it("mirrors an existing row's flags on PATCH, and makes the value literal and multiline (current vocabulary)", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
        return {
          status: 200,
          body: [
            {
              uuid: "e1",
              key: "VITE_API",
              value: "old",
              is_preview: false,
              is_literal: true,
              is_multiline: null,
              is_shown_once: false,
              is_buildtime: true,
              is_runtime: false,
            },
          ],
        };
      }
      return { status: 201 };
    }, calls);
    await coolifyAdapter.writeValues(baseReq(fetchImpl), [{ name: "VITE_API", value: "new" }]);
    expect(bodyOf(calls[1]!)).toEqual({
      key: "VITE_API",
      value: "new",
      is_preview: false,
      // Varlatch's values are delivered as stored: quoted, never expanded.
      is_literal: true,
      is_multiline: true,
      is_shown_once: false,
      is_buildtime: true,
      is_runtime: false,
    });
  });

  it("mirrors flags on PATCH in the legacy vocabulary, literal, and sends only fields legacy PATCH accepts", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
        return {
          status: 200,
          body: [
            {
              uuid: "e1",
              key: "VITE_API",
              value: "old",
              is_preview: false,
              is_literal: false,
              is_multiline: false,
              is_shown_once: false,
              is_build_time: true,
            },
          ],
        };
      }
      return { status: 201 };
    }, calls);
    await coolifyAdapter.writeValues(baseReq(fetchImpl), [{ name: "VITE_API", value: "new" }]);
    expect(bodyOf(calls[1]!)).toEqual({
      key: "VITE_API",
      value: "new",
      is_preview: false,
      is_literal: true,
      is_build_time: true,
    });
  });

  it("applies the buildTime option on create and on update, in the vocabulary the rows reveal", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
        return {
          status: 200,
          body: [{ uuid: "e1", key: "OLD", value: "v", is_preview: false, is_buildtime: false, is_runtime: true }],
        };
      }
      return { status: 201 };
    }, calls);
    const req = baseReq(fetchImpl, { applicationUuid: "app123", buildTime: "true" });
    await coolifyAdapter.writeValues(req, [
      { name: "OLD", value: "v2" },
      { name: "NEW", value: "n" },
    ]);
    expect(bodyOf(calls[1]!)).toMatchObject({ key: "OLD", is_buildtime: true, is_runtime: true });
    expect(bodyOf(calls[2]!)).toEqual({
      key: "NEW",
      value: "n",
      is_preview: false,
      is_literal: true,
      is_multiline: true,
      is_buildtime: true,
      is_runtime: true,
    });

    // Legacy instance: the flag has its old name, and only literal besides.
    calls.length = 0;
    const legacy = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
        return { status: 200, body: [{ uuid: "e1", key: "OLD", value: "v", is_build_time: false }] };
      }
      return { status: 201 };
    }, calls);
    await coolifyAdapter.writeValues(baseReq(legacy, { applicationUuid: "app123", buildTime: "true" }), [
      { name: "NEW", value: "n" },
    ]);
    expect(bodyOf(calls[1]!)).toEqual({ key: "NEW", value: "n", is_preview: false, is_literal: true, is_build_time: true });
  });

  it("buildTime=false keeps a key reachable at runtime", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
        return {
          status: 200,
          body: [{ uuid: "e1", key: "K", value: "v", is_buildtime: true, is_runtime: false }],
        };
      }
      return { status: 201 };
    }, calls);
    await coolifyAdapter.writeValues(baseReq(fetchImpl, { applicationUuid: "app123", buildTime: "false" }), [
      { name: "K", value: "v2" },
    ]);
    expect(bodyOf(calls[1]!)).toMatchObject({ is_buildtime: false, is_runtime: true });
  });

  it("falls back to the legacy vocabulary when an empty app rejects the current one", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") return { status: 200, body: [] };
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      // A legacy instance: unknown fields fail validation.
      return "is_buildtime" in body ? { status: 422 } : { status: 201 };
    }, calls);
    const outcomes = await coolifyAdapter.writeValues(
      baseReq(fetchImpl, { applicationUuid: "app123", buildTime: "true" }),
      [
        { name: "A", value: "1" },
        { name: "B", value: "2" },
      ],
    );
    expect(outcomes).toEqual([
      { name: "A", ok: true },
      { name: "B", ok: true },
    ]);
    const posts = calls.filter((c) => c.init.method === "POST").map(bodyOf);
    // A: current guess rejected, legacy retry; B: legacy straight away.
    expect(posts.map((b) => ("is_buildtime" in b ? "current" : "legacy"))).toEqual([
      "current",
      "legacy",
      "legacy",
    ]);
    expect(posts[2]).toEqual({ key: "B", value: "2", is_preview: false, is_literal: true, is_build_time: true });
  });

  it("falls back to the legacy vocabulary without a build-time option too, since multiline is always sent", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") return { status: 200, body: [] };
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      return "is_multiline" in body ? { status: 422 } : { status: 201 };
    }, calls);
    const outcomes = await coolifyAdapter.writeValues(baseReq(fetchImpl), [{ name: "A", value: "1" }]);
    expect(outcomes).toEqual([{ name: "A", ok: true }]);
    expect(calls.filter((c) => c.init.method === "POST").map(bodyOf).at(-1)).toEqual({ key: "A", value: "1", is_preview: false, is_literal: true });
  });

  it("stops a batch when shouldAbort reports lost authority", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => {
      if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") return { status: 200, body: [] };
      return { status: 201 };
    }, calls);
    let sent = 0;
    const req: AdapterRequest = {
      ...baseReq(fetchImpl),
      // Authority is lost after the first write goes out.
      shouldAbort: async () => sent++ >= 1,
    };
    const outcomes = await coolifyAdapter.writeValues(req, [
      { name: "A", value: "1" },
      { name: "B", value: "2" },
    ]);
    expect(outcomes).toEqual([{ name: "A", ok: true }]);
    expect(calls.filter((c) => c.init.method === "POST")).toHaveLength(1);
  });

  it("reads values back for verify-and-fix", async () => {
    const fetchImpl = fakeFetch(() => ({
      status: 200,
      body: [{ uuid: "e1", key: "A", value: "1" }, { uuid: "e2", key: "B", value: null }],
    }));
    const values = await coolifyAdapter.readValues!(baseReq(fetchImpl));
    expect(values.get("A")).toBe("1");
    expect(values.get("B")).toBe("");
  });

  it("reads a value Coolify withholds as unreadable, never as empty", async () => {
    // Without read:sensitive (or for a "shown once" variable) Coolify 4.4
    // lists the row without its value.
    const fetchImpl = fakeFetch(() => ({
      status: 200,
      body: [{ uuid: "e1", key: "HIDDEN", is_literal: false }, { uuid: "e2", key: "EMPTY", value: "" }],
    }));
    const values = await coolifyAdapter.readValues!(baseReq(fetchImpl));
    expect(values.has("HIDDEN")).toBe(true);
    expect(values.get("HIDDEN")).toBeNull();
    expect(values.get("EMPTY")).toBe("");
  });

  it("refuses a value Coolify would trim, and sends nothing for it", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => ((init.method ?? "GET") === "GET" ? { status: 200, body: [] } : { status: 201 }), calls);
    const outcomes = await coolifyAdapter.writeValues(baseReq(fetchImpl), [
      { name: "PEM", value: "-----BEGIN KEY-----\nabc\n-----END KEY-----\n" },
      { name: "PADDED", value: " token " },
      { name: "TAB", value: "\tx" },
      { name: "INNER", value: "a b\nc" },
      { name: "NBSP", value: " x" },
    ]);
    expect(outcomes.map((o) => [o.name, o.ok])).toEqual([
      ["PEM", false],
      ["PADDED", false],
      ["TAB", false],
      ["INNER", true],
      // PHP's trim() leaves a non-breaking space alone, so it is stored as given.
      ["NBSP", true],
    ]);
    expect(outcomes[0]!.error).toContain("whitespace");
    expect(calls.filter((c) => c.init.method === "POST").map((c) => bodyOf(c).key)).toEqual(["INNER", "NBSP"]);
  });

  it("refuses what Coolify's single-quoted .env cannot carry, and what it would interpret", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch((url, init) => ((init.method ?? "GET") === "GET" ? { status: 200, body: [] } : { status: 201 }), calls);
    const cases: [string, string, string | null][] = [
      ["QUOTE", "it's", "single quote"],
      ["BACKSLASH_END", "C:\\path\\", "backslash"],
      ["THREE_BACKSLASHES", "a\\\\\\", "backslash"],
      ["SHARED", "{{ environment.DB_URL }}", "shared variables"],
      ["VAULT", "x{{vault.KEY}}y", "shared variables"],
      ["JSON_DOLLAR", '{"a":"$b"}', "JSON"],
      ["JSON_HASH", '["a #b"]', "JSON"],
      ["JSON_LINES", '{\n"a": 1\n}', "JSON"],
      // Delivered as stored under literal quoting:
      ["DOLLARS", "pa$$word$HOME${X}", null],
      ["DOUBLE_QUOTES", 'say "hi"', null],
      ["BACKSLASH_PAIR", "a\\\\", null],
      ["HASH", "abc #x", null],
      ["PEM", "-----BEGIN KEY-----\nabc\n-----END KEY-----", null],
      ["JSON_PLAIN", '{"a":"b","n":1}', null],
      ["BRACES", "{{notatype}} {{ other.x }}", null],
    ];
    const outcomes = await coolifyAdapter.writeValues(
      baseReq(fetchImpl),
      cases.map(([name, value]) => ({ name, value })),
    );
    for (const [i, [name, , problem]] of cases.entries()) {
      const outcome = outcomes[i]!;
      expect(outcome.name).toBe(name);
      if (problem === null) expect(outcome).toEqual({ name, ok: true });
      else {
        expect(outcome.ok).toBe(false);
        expect(outcome.error).toContain(problem);
      }
    }
    // Nothing is sent for a refused value.
    expect(calls.filter((c) => c.init.method === "POST").map((c) => bodyOf(c).key)).toEqual(
      cases.filter(([, , p]) => p === null).map(([n]) => n),
    );
  });

  it("refuses $ in a service value its compose file copies in, where Compose would expand it", async () => {
    const fetchImpl = fakeFetch((url, init) => ((init.method ?? "GET") === "GET" ? { status: 200, body: [] } : { status: 201 }));
    const req = {
      ...baseReq(fetchImpl, { serviceUuid: "svc123" }),
      usage: { checked: true, names: new Map([["COPIED", { copiedIntoCompose: true }], ["PLAIN", {}]]) },
    };
    const outcomes = await coolifyAdapter.writeValues(req, [
      { name: "COPIED", value: "pa$word" },
      { name: "COPIED", value: "no-dollar" },
      { name: "PLAIN", value: "pa$word" },
    ]);
    expect(outcomes.map((o) => o.ok)).toEqual([false, true, true]);
    expect(outcomes[0]!.error).toContain("expands $");
  });

  it("refuses $ in any service value while the compose file's use of it is unknown", async () => {
    const svc = { serviceUuid: "svc123" };
    const unchecked = { checked: false, reason: "no read:sensitive", names: new Map([["A", {}]]) };
    const checked = (u: Record<string, unknown>) => ({ checked: true, names: new Map([["A", u]]) });
    const problem = (usage: Parameters<NonNullable<typeof coolifyAdapter.valueProblem>>[3], destination: Record<string, string> = svc) =>
      coolifyAdapter.valueProblem!(destination, "A", "pa$word", usage);
    expect(problem(null)).toMatch(/could not check whether the service's compose file copies this value/);
    expect(problem(unchecked)).toMatch(/read:sensitive/);
    expect(problem(checked({ unknownIn: ["web"] }))).toMatch(/could not check/);
    expect(problem(checked({ copiedIntoCompose: true }))).toMatch(/copies this value/);
    expect(problem(checked({}))).toBeNull();
    expect(problem(checked({ shadowedIn: ["web"] }))).toBeNull();
    // A container the classifier cannot read (a numeric mapping key) is unknown too.
    const numeric = classifyComposeUsage(
      'services:\n  app:\n    environment:\n      FOO: literal\n      "2": "FOO="\n',
      "services:\n  app:\n    env_file: [.env]\n",
      5,
      ["FOO"],
    );
    expect(coolifyAdapter.valueProblem!(svc, "FOO", "a$HOME-b", numeric)).toMatch(/could not check/);
    // A name the report does not cover is unknown.
    expect(coolifyAdapter.valueProblem!(svc, "B", "pa$word", checked({}))).toMatch(/could not check/);
    // Without $ nothing depends on the compose file; an application never copies.
    expect(coolifyAdapter.valueProblem!(svc, "A", "plain", null)).toBeNull();
    expect(problem(null, { applicationUuid: "app123" })).toBeNull();

    const fetchImpl = fakeFetch((url, init) => ((init.method ?? "GET") === "GET" ? { status: 200, body: [] } : { status: 201 }));
    const outcomes = await coolifyAdapter.writeValues(baseReq(fetchImpl, svc), [{ name: "A", value: "pa$word" }]);
    expect(outcomes).toEqual([{ name: "A", ok: false, error: expect.stringContaining("could not check") }]);
  });

  it("reads which stored rows lack the literal flags, so a matching value is still rewritten", async () => {
    const rows = [
      { uuid: "e1", key: "CURRENT_OK", value: "v", is_literal: true, is_multiline: true, is_buildtime: false, is_runtime: true },
      { uuid: "e2", key: "CURRENT_NOT_MULTILINE", value: "v", is_literal: true, is_multiline: false, is_buildtime: false, is_runtime: true },
      { uuid: "e3", key: "NOT_LITERAL", value: "$OTHER #x", is_literal: false, is_multiline: true, is_runtime: true },
      // Legacy vocabulary has no multiline flag to set: only literal counts.
      { uuid: "e4", key: "LEGACY_OK", value: "v", is_literal: true, is_multiline: false, is_build_time: false },
      // Flags the row does not report are not judged.
      { uuid: "e5", key: "NO_FLAGS", value: "v" },
    ];
    const app = await coolifyAdapter.readRemote!(baseReq(fakeFetch(() => ({ status: 200, body: rows }))));
    expect([...app.rewrite].sort()).toEqual(["CURRENT_NOT_MULTILINE", "NOT_LITERAL"]);
    expect(app.values.get("NOT_LITERAL")).toBe("$OTHER #x");
    const service = await coolifyAdapter.readRemote!(
      baseReq(fakeFetch(() => ({ status: 200, body: [{ uuid: "s1", key: "S", value: "v", is_literal: true, is_multiline: false }] })), { serviceUuid: "svc123" }),
    );
    expect([...service.rewrite]).toEqual(["S"]);
  });

  describe("names Coolify resolves (platformExpands, ADR-0031 amendment 2026-10-22)", () => {
    const listed = { applicationUuid: "app123", platformExpands: "GITHUB_TOKEN,VITE_BUILD_SHA" };

    it("canonicalizes the list as an option, never part of the identity", () => {
      expect(coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: ["VITE_BUILD_SHA", " GITHUB_TOKEN", "VITE_BUILD_SHA"] })).toEqual({
        destination: listed,
        key: "app123",
      });
      expect(coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: "VITE_BUILD_SHA,GITHUB_TOKEN" }).destination).toEqual(listed);
      // Empty is absent.
      for (const none of ["", [], " , ", null]) {
        expect(coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: none }).destination).toEqual({ applicationUuid: "app123" });
      }
      expect(() => coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: ["1BAD"] })).toThrow(/not an env key/);
      expect(() => coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: [7] })).toThrow(/list of env keys/);
      expect(() => coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: { a: 1 } })).toThrow(/list of env keys/);
      const many = Array.from({ length: 101 }, (_, i) => `N${i}`);
      expect(() => coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: many })).toThrow(/at most 100/);
      expect(coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: many.slice(0, 100) }).destination.platformExpands?.split(",")).toHaveLength(100);
      // A service takes none.
      expect(() => coolifyAdapter.canonicalizeDestination({ serviceUuid: "svc123", platformExpands: "A" })).toThrow(/platformExpands/);
      expect(coolifyAdapter.canonicalizeDestination({ serviceUuid: "svc123", platformExpands: [] }).destination).toEqual({ serviceUuid: "svc123" });
    });

    it("lets Coolify resolve a listed name's references, and still refuses them for any other name", () => {
      expect(coolifyAdapter.valueProblem!(listed, "GITHUB_TOKEN", "{{team.GITHUB_TOKEN}}")).toBeNull();
      expect(coolifyAdapter.valueProblem!(listed, "VITE_BUILD_SHA", "$SOURCE_COMMIT")).toBeNull();
      expect(coolifyAdapter.valueProblem!(listed, "VITE_BUILD_SHA", "sha-${SOURCE_COMMIT}-{{project.X}}")).toBeNull();
      expect(coolifyAdapter.valueProblem!(listed, "OTHER", "{{team.GITHUB_TOKEN}}")).toMatch(/shared variables/);
      expect(coolifyAdapter.valueProblem!({ applicationUuid: "app123" }, "GITHUB_TOKEN", "{{team.GITHUB_TOKEN}}")).toMatch(/shared variables/);
      // Only the expansion may change a listed value on the way.
      const refused: [string, RegExp][] = [
        [" {{team.X}}", /whitespace/],
        ["{{team.X}}\n", /whitespace/],
        ["a\nb", /line break/],
        ["a\rb", /escapes carriage returns/],
        ["a\tb", /escapes carriage returns/],
        ["a\0b", /escapes carriage returns/],
        ["a\\b", /backslashes and quotes/],
        ["it's", /backslashes and quotes/],
        ['say "x"', /backslashes and quotes/],
        ["$X #note", /comment/],
        ["[1,2]", /JSON/],
        // A linked secret manager's reference is not admitted by listing.
        ["{{vault.GITHUB_TOKEN}}", /secret manager/],
        ["x-{{ vault.K }}", /secret manager/],
      ];
      for (const [value, reason] of refused) {
        expect(coolifyAdapter.valueProblem!(listed, "GITHUB_TOKEN", value), JSON.stringify(value)).toMatch(reason);
      }
      // Characters the literal rule allows are fine for a listed name too,
      // and so is a {{…}} Coolify does not substitute.
      expect(coolifyAdapter.valueProblem!(listed, "GITHUB_TOKEN", "a#b {x}")).toBeNull();
      expect(coolifyAdapter.valueProblem!(listed, "GITHUB_TOKEN", "{{other.X}}")).toBeNull();
    });

    it("names the option that would let a held value through, only where it would", () => {
      const app = { applicationUuid: "app123" };
      expect(coolifyAdapter.heldFix!(app, "GITHUB_TOKEN", "{{team.GITHUB_TOKEN}}")).toBe("platform-expands");
      // Listing would not help: the listed rule refuses it too, it is listed already, or a service.
      expect(coolifyAdapter.heldFix!(app, "Q", "it's")).toBeNull();
      expect(coolifyAdapter.heldFix!(app, "V", "{{vault.X}}")).toBeNull();
      expect(coolifyAdapter.heldFix!(listed, "GITHUB_TOKEN", "{{team.GITHUB_TOKEN}}")).toBeNull();
      expect(coolifyAdapter.heldFix!({ serviceUuid: "svc123" }, "A", "pa$word")).toBeNull();
      // Only while the list can take one more name.
      const names = (n: number) => Array.from({ length: n }, (_, i) => `N${i}`).join(",");
      expect(coolifyAdapter.heldFix!({ applicationUuid: "app123", platformExpands: names(99) }, "GITHUB_TOKEN", "{{team.X}}")).toBe("platform-expands");
      expect(coolifyAdapter.heldFix!({ applicationUuid: "app123", platformExpands: names(100) }, "GITHUB_TOKEN", "{{team.X}}")).toBeNull();
      expect(() => coolifyAdapter.canonicalizeDestination({ applicationUuid: "app123", platformExpands: `${names(99)},GITHUB_TOKEN` })).not.toThrow();
    });

    it("stores a listed name as Coolify's default variable, and every other name literal", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const fetchImpl = fakeFetch((url, init) => {
        if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
          return {
            status: 200,
            body: [
              { uuid: "e1", key: "GITHUB_TOKEN", value: "{{team.GITHUB_TOKEN}}", is_preview: false, is_literal: true, is_multiline: true, is_shown_once: false, is_buildtime: true, is_runtime: true },
              { uuid: "e2", key: "PLAIN", value: "old", is_preview: false, is_literal: false, is_multiline: false, is_shown_once: false, is_buildtime: false, is_runtime: true },
            ],
          };
        }
        return { status: 201 };
      }, calls);
      const outcomes = await coolifyAdapter.writeValues(baseReq(fetchImpl, listed), [
        { name: "GITHUB_TOKEN", value: "{{team.GITHUB_TOKEN}}" },
        { name: "PLAIN", value: "new" },
        { name: "VITE_BUILD_SHA", value: "$SOURCE_COMMIT" },
      ]);
      expect(outcomes.every((o) => o.ok)).toBe(true);
      expect(bodyOf(calls[1]!)).toEqual({
        key: "GITHUB_TOKEN",
        value: "{{team.GITHUB_TOKEN}}",
        is_preview: false,
        is_literal: false,
        is_multiline: false,
        is_shown_once: false,
        is_buildtime: true,
        is_runtime: true,
      });
      expect(bodyOf(calls[2]!)).toMatchObject({ key: "PLAIN", is_literal: true, is_multiline: true });
      expect(bodyOf(calls[3]!)).toEqual({ key: "VITE_BUILD_SHA", value: "$SOURCE_COMMIT", is_preview: false, is_literal: false, is_multiline: false });

      // The legacy vocabulary has only the literal flag.
      const legacyCalls: { url: string; init: RequestInit }[] = [];
      const legacy = fakeFetch((url, init) =>
        url.endsWith("/envs") && (init.method ?? "GET") === "GET"
          ? { status: 200, body: [{ uuid: "e1", key: "GITHUB_TOKEN", value: "x", is_preview: false, is_literal: true, is_build_time: true }] }
          : { status: 201 },
      legacyCalls);
      await coolifyAdapter.writeValues(baseReq(legacy, listed), [{ name: "GITHUB_TOKEN", value: "{{team.GITHUB_TOKEN}}" }]);
      expect(bodyOf(legacyCalls[1]!)).toEqual({ key: "GITHUB_TOKEN", value: "{{team.GITHUB_TOKEN}}", is_preview: false, is_literal: false, is_build_time: true });
    });

    it("refuses a listed value the rule refuses, and sends nothing for it", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const fetchImpl = fakeFetch((url, init) => ((init.method ?? "GET") === "GET" ? { status: 200, body: [] } : { status: 201 }), calls);
      const outcomes = await coolifyAdapter.writeValues(baseReq(fetchImpl, listed), [{ name: "GITHUB_TOKEN", value: "it's" }]);
      expect(outcomes).toEqual([{ name: "GITHUB_TOKEN", ok: false, error: expect.stringContaining("escapes") }]);
      expect(calls.filter((c) => c.init.method === "POST" || c.init.method === "PATCH")).toHaveLength(0);
    });

    it("expects a listed name stored as Coolify's default, so it rewrites a literal or multiline row", async () => {
      const rows = [
        // As the operator created it: matches, nothing to rewrite.
        { uuid: "e1", key: "GITHUB_TOKEN", value: "{{team.GITHUB_TOKEN}}", is_literal: false, is_multiline: false, is_buildtime: true, is_runtime: true },
        { uuid: "e2", key: "VITE_BUILD_SHA", value: "$SOURCE_COMMIT", is_literal: true, is_multiline: true, is_buildtime: true, is_runtime: true },
        { uuid: "e3", key: "UNLISTED", value: "v", is_literal: false, is_multiline: false, is_runtime: true },
      ];
      const remote = await coolifyAdapter.readRemote!(baseReq(fakeFetch(() => ({ status: 200, body: rows })), listed));
      expect([...remote.rewrite].sort()).toEqual(["UNLISTED", "VITE_BUILD_SHA"]);
      expect(remote.values.get("GITHUB_TOKEN")).toBe("{{team.GITHUB_TOKEN}}");
      const multiline = await coolifyAdapter.readRemote!(
        baseReq(fakeFetch(() => ({ status: 200, body: [{ uuid: "e1", key: "GITHUB_TOKEN", value: "x", is_literal: false, is_multiline: true, is_runtime: true }] })), listed),
      );
      expect([...multiline.rewrite]).toEqual(["GITHUB_TOKEN"]);
      const legacy = await coolifyAdapter.readRemote!(
        baseReq(fakeFetch(() => ({ status: 200, body: [{ uuid: "e1", key: "GITHUB_TOKEN", value: "x", is_literal: false, is_build_time: true }] })), listed),
      );
      expect([...legacy.rewrite]).toEqual([]);
    });
  });

  it("redeploys with a forced rebuild by default, restarts on request, and reports failure", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const ok = fakeFetch(() => ({ status: 200, body: { message: "queued" } }), calls);
    await coolifyAdapter.triggerRedeploy!(baseReq(ok));
    await coolifyAdapter.triggerRedeploy!(baseReq(ok, { applicationUuid: "app123", deployAction: "restart" }));
    expect(calls.map((c) => `${c.init.method} ${c.url}`)).toEqual([
      "POST https://coolify.example.com/api/v1/applications/app123/start?force=true",
      "POST https://coolify.example.com/api/v1/applications/app123/restart",
    ]);

    // A restart is not a rebuild: build-time values stay stale, so the
    // adapter must never silently downgrade to it.
    const gone = fakeFetch(() => ({ status: 405, body: { message: "POST required" } }));
    await expect(coolifyAdapter.triggerRedeploy!(baseReq(gone))).rejects.toThrow(/deploy failed \(405\)/);
  });

  describe("services", () => {
    const svc = { serviceUuid: "svc123" };

    it("takes a service uuid as a separate claim, with no application options", () => {
      expect(coolifyAdapter.canonicalizeDestination({ serviceUuid: " svc123 " })).toEqual({
        destination: { serviceUuid: "svc123" },
        key: "service:svc123",
      });
      // Never equal to an application's claim on the same uuid.
      expect(coolifyAdapter.canonicalizeDestination({ applicationUuid: "svc123" }).key).not.toBe("service:svc123");
      expect(() => coolifyAdapter.canonicalizeDestination({ serviceUuid: "svc123", applicationUuid: "app123" })).toThrow(/not both/);
      expect(() => coolifyAdapter.canonicalizeDestination({ serviceUuid: "svc123", buildTime: "true" })).toThrow(/buildTime/);
      expect(() => coolifyAdapter.canonicalizeDestination({ serviceUuid: "svc123", deployAction: "restart" })).toThrow(/deployAction/);
      expect(() => coolifyAdapter.canonicalizeDestination({ serviceUuid: "../x" })).toThrow(/service UUID/);
      // Empty options are absent options.
      expect(coolifyAdapter.canonicalizeDestination({ serviceUuid: "svc123", buildTime: "", deployAction: null }).key).toBe("service:svc123");
    });

    it("refuses the names Coolify sets on a service, and only on a service", () => {
      for (const name of ["SERVICE_FQDN_APP", "SERVICE_URL_APP_3000", "SERVICE_NAME_DB", "COOLIFY_URL"]) {
        expect(coolifyAdapter.validateName(name, svc)).toMatch(/Coolify sets this name itself/);
        expect(coolifyAdapter.validateName(name, { applicationUuid: "app123" })).toBeNull();
        expect(coolifyAdapter.validateName(name)).toBeNull();
      }
      expect(coolifyAdapter.validateName("SERVICE_PASSWORD_POSTGRES", svc)).toBeNull();
      expect(coolifyAdapter.validateName("1BAD", svc)).toMatch(/letters/);
    });

    it("writes literal values, and deletes by env uuid, on the service's routes", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const fetchImpl = fakeFetch((url, init) => {
        if (url.endsWith("/envs") && (init.method ?? "GET") === "GET") {
          return { status: 200, body: [{ uuid: "e1", key: "EXISTING", value: "old", is_literal: true, is_multiline: false }] };
        }
        return { status: 201 };
      }, calls);
      const req = baseReq(fetchImpl, svc);
      const outcomes = await coolifyAdapter.writeValues(req, [
        { name: "EXISTING", value: "new" },
        { name: "FRESH", value: "v" },
      ]);
      expect(outcomes.every((o) => o.ok)).toBe(true);
      expect(calls.map((c) => `${c.init.method ?? "GET"} ${c.url}`)).toEqual([
        "GET https://coolify.example.com/api/v1/services/svc123/envs",
        "PATCH https://coolify.example.com/api/v1/services/svc123/envs",
        "POST https://coolify.example.com/api/v1/services/svc123/envs",
      ]);
      // Literal and multiline; a service PATCH keeps every other flag.
      expect(bodyOf(calls[1]!)).toEqual({ key: "EXISTING", value: "new", is_literal: true, is_multiline: true });
      expect(bodyOf(calls[2]!)).toEqual({ key: "FRESH", value: "v", is_literal: true, is_multiline: true });

      await coolifyAdapter.deleteNames(req, ["EXISTING"]);
      expect(calls.at(-1)).toMatchObject({ url: "https://coolify.example.com/api/v1/services/svc123/envs/e1", init: { method: "DELETE" } });
    });

    it("restarts the whole service, the only redeploy Coolify accepts for a running one", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      await coolifyAdapter.triggerRedeploy!(baseReq(fakeFetch(() => ({ status: 200, body: { message: "queued" } }), calls), svc));
      expect(calls.map((c) => `${c.init.method} ${c.url}`)).toEqual(["POST https://coolify.example.com/api/v1/services/svc123/restart"]);
      const refused = fakeFetch(() => ({ status: 400, body: { message: "Service is already running." } }));
      await expect(coolifyAdapter.triggerRedeploy!(baseReq(refused, svc))).rejects.toThrow(/restart failed \(400\)/);
    });

    it("inspects the service's compose files and returns only verdicts", async () => {
      const raw = "services:\n  backend:\n    environment:\n      API_KEY: sk_live_literal\n      DB_URL: ${DB_URL}\n";
      const generated = "services:\n  backend:\n    env_file:\n      - .env\n    environment:\n      DB_URL: postgres://secret@db\n";
      const calls: { url: string; init: RequestInit }[] = [];
      const fetchImpl = fakeFetch(
        () => ({
          status: 200,
          body: {
            uuid: "svc123",
            compose_parsing_version: 5,
            docker_compose_raw: raw,
            docker_compose: generated,
            destination: { server: { settings: { sentinel_token: "server-secret" } } },
          },
        }),
        calls,
      );
      const report = await coolifyAdapter.inspectUsage!(baseReq(fetchImpl, svc), ["API_KEY", "DB_URL", "OTHER"]);
      expect(calls.map((c) => `${c.init.method} ${c.url}`)).toEqual(["GET https://coolify.example.com/api/v1/services/svc123"]);
      expect(report?.checked).toBe(true);
      expect(report?.names.get("API_KEY")).toEqual({ shadowedIn: ["backend"] });
      expect(report?.names.get("DB_URL")).toEqual({ referenced: true });
      expect(report?.names.get("OTHER")).toEqual({});
      const text = JSON.stringify({ ...report, names: [...(report?.names ?? [])] });
      for (const secret of ["sk_live", "postgres://", "server-secret"]) expect(text).not.toContain(secret);
    });

    it("says why usage was not checked, and never throws", async () => {
      const hidden = fakeFetch(() => ({ status: 200, body: { uuid: "svc123", compose_parsing_version: 5, name: "convex" } }));
      const noSensitive = await coolifyAdapter.inspectUsage!(baseReq(hidden, svc), ["A"]);
      expect(noSensitive).toMatchObject({ checked: false });
      expect(noSensitive?.reason).toContain("read:sensitive");
      expect(noSensitive?.names.get("A")).toEqual({});

      const notFound = await coolifyAdapter.inspectUsage!(baseReq(fakeFetch(() => ({ status: 404 })), svc), ["A"]);
      expect(notFound).toMatchObject({ checked: false, reason: expect.stringContaining("404") });
      const other = await coolifyAdapter.inspectUsage!(baseReq(fakeFetch(() => ({ status: 200, body: { uuid: "other" } })), svc), ["A"]);
      expect(other?.checked).toBe(false);
      const down = (async () => {
        throw new TypeError("fetch failed");
      }) as typeof fetch;
      expect((await coolifyAdapter.inspectUsage!(baseReq(down, svc), ["A"]))?.checked).toBe(false);
      // An application has no compose notion here.
      expect(await coolifyAdapter.inspectUsage!(baseReq(hidden), ["A"])).toBeNull();
    });
  });
});

describe("convex adapter", () => {
  const baseReq = (fetchImpl: typeof fetch): AdapterRequest => ({
    baseIdentity: "https://happy-animal-123.convex.cloud",
    destination: {},
    credential: "convex-key-material",
    fetchImpl,
  });
  const bodyOf = (c: { init: RequestInit }) => JSON.parse(String(c.init.body)) as Record<string, unknown>;

  it("declares per-deployment credential scoping, read-back, and no redeploy", () => {
    expect(convexAdapter.credentialScopeUnit).toBe("destination");
    expect(convexAdapter.supportsReadBack).toBe(true);
    expect(convexAdapter.supportsRedeploy).toBe(false);
    expect(convexAdapter.triggerRedeploy).toBeUndefined();
  });

  it("canonicalizes the deployment URL origin and requires https, no userinfo, no path", () => {
    expect(convexAdapter.canonicalizeBaseIdentity(" https://Happy-Animal-123.Convex.Cloud/ ")).toBe(
      "https://happy-animal-123.convex.cloud",
    );
    expect(convexAdapter.canonicalizeBaseIdentity("https://convex.internal.example:3210")).toBe(
      "https://convex.internal.example:3210",
    );
    expect(() => convexAdapter.canonicalizeBaseIdentity("http://convex.example")).toThrow(/https/);
    expect(() => convexAdapter.canonicalizeBaseIdentity("https://u:p@convex.example")).toThrow(/userinfo/);
    expect(() => convexAdapter.canonicalizeBaseIdentity("https://convex.example/api")).toThrow(/origin/);
    expect(() => convexAdapter.canonicalizeBaseIdentity("happy-animal-123")).toThrow(AdapterError);
  });

  it("takes no destination: empty record, stable key, rejects stray fields", () => {
    expect(convexAdapter.canonicalizeDestination({})).toEqual({ destination: {}, key: "" });
    // Blank form fields are as good as absent.
    expect(convexAdapter.canonicalizeDestination({ project: "", extra: null })).toEqual({
      destination: {},
      key: "",
    });
    expect(() => convexAdapter.canonicalizeDestination({ project: "my-app" })).toThrow(/no fields/);
    const identity = canonicalDestinationIdentity(
      "convex",
      "https://happy-animal-123.convex.cloud",
      "",
    );
    expect(identity).toBe(
      canonicalDestinationIdentity("convex", "https://happy-animal-123.convex.cloud", ""),
    );
    expect(identity).not.toBe(
      canonicalDestinationIdentity("convex", "https://other-animal-456.convex.cloud", ""),
    );
  });

  it("validates names against Convex's rule and keeps them case-sensitive", () => {
    expect(convexAdapter.validateName("DATABASE_URL")).toBeNull();
    expect(convexAdapter.validateName("lowercase_ok")).toBeNull();
    expect(convexAdapter.validateName("_leading_underscore")).toBeNull();
    expect(convexAdapter.validateName("1BAD")).toMatch(/digit/);
    expect(convexAdapter.validateName("BAD-NAME")).toMatch(/letters/);
    expect(convexAdapter.validateName("A".repeat(257))).toMatch(/256/);
    expect(convexAdapter.validateName("CONVEX_CLOUD_URL")).toMatch(/reserved/);
    expect(convexAdapter.validateName("CONVEX_SITE_URL")).toMatch(/reserved/);
    // Only the two system names are reserved, not the whole prefix.
    expect(convexAdapter.validateName("CONVEX_WEBHOOK_SECRET")).toBeNull();
    expect(convexAdapter.canonicalizeName("Database_Url")).toBe("Database_Url");
  });

  it("writes and deletes through one batched update call with per-name outcomes", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch(() => ({ status: 200 }), calls);
    const req = baseReq(fetchImpl);

    const written = await convexAdapter.writeValues(req, [
      { name: "DATABASE_URL", value: "postgres://x" },
      { name: "API_KEY", value: "k" },
    ]);
    expect(written).toEqual([
      { name: "DATABASE_URL", ok: true },
      { name: "API_KEY", ok: true },
    ]);
    const deleted = await convexAdapter.deleteNames(req, ["STALE"]);
    expect(deleted).toEqual([{ name: "STALE", ok: true }]);

    expect(calls.map((c) => `${c.init.method} ${c.url}`)).toEqual([
      "POST https://happy-animal-123.convex.cloud/api/update_environment_variables",
      "POST https://happy-animal-123.convex.cloud/api/update_environment_variables",
    ]);
    expect(bodyOf(calls[0]!)).toEqual({
      changes: [
        { name: "DATABASE_URL", value: "postgres://x" },
        { name: "API_KEY", value: "k" },
      ],
    });
    // Deletion is value: null, exactly the CLI's env remove shape.
    expect(bodyOf(calls[1]!)).toEqual({ changes: [{ name: "STALE", value: null }] });
    for (const call of calls) {
      expect(new Headers(call.init.headers).get("Authorization")).toBe("Convex convex-key-material");
      expect(call.init.redirect).toBe("error");
    }
  });

  it("fails every name in the batch together and marks the status, never the credential", async () => {
    const fetchImpl = fakeFetch(() => ({ status: 403 }));
    const outcomes = await convexAdapter.writeValues(baseReq(fetchImpl), [
      { name: "A", value: "1" },
      { name: "B", value: "2" },
    ]);
    expect(outcomes).toEqual([
      { name: "A", ok: false, error: "HTTP 403" },
      { name: "B", ok: false, error: "HTTP 403" },
    ]);
    for (const o of outcomes) {
      expect(o.error).not.toContain("convex-key-material");
      expect(o.error).not.toContain("1");
    }
  });

  it("fails oversized values locally and still lands the valid remainder", async () => {
    // The batch is one transaction server-side: an 8 KiB+ value must never
    // enter it, or it would block every other name's write on each retry.
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch(() => ({ status: 200 }), calls);
    const big = "x".repeat(8 * 1024 + 1);
    const outcomes = await convexAdapter.writeValues(baseReq(fetchImpl), [
      { name: "HUGE", value: big },
      { name: "OK", value: "fits" },
      { name: "EDGE", value: "a".repeat(8 * 1024) }, // exactly the limit: allowed
    ]);
    expect(outcomes).toEqual([
      { name: "HUGE", ok: false, error: "value exceeds Convex's 8192-byte limit" },
      { name: "OK", ok: true },
      { name: "EDGE", ok: true },
    ]);
    expect(outcomes[0]?.error).not.toContain("x".repeat(10));
    expect(calls).toHaveLength(1);
    const changes = (bodyOf(calls[0]!) as { changes: { name: string }[] }).changes;
    expect(changes.map((c) => c.name)).toEqual(["OK", "EDGE"]);
  });

  it("measures the value limit in UTF-8 bytes and sends nothing when all values are oversized", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch(() => ({ status: 200 }), calls);
    // 4097 two-byte chars = 8194 bytes: over the limit despite < 8192 chars.
    const outcomes = await convexAdapter.writeValues(baseReq(fetchImpl), [
      { name: "MULTIBYTE", value: "é".repeat(4097) },
    ]);
    expect(outcomes).toEqual([
      { name: "MULTIBYTE", ok: false, error: "value exceeds Convex's 8192-byte limit" },
    ]);
    expect(calls).toHaveLength(0);
  });

  it("sends nothing once shouldAbort reports lost authority", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch(() => ({ status: 200 }), calls);
    const req: AdapterRequest = { ...baseReq(fetchImpl), shouldAbort: async () => true };
    expect(await convexAdapter.writeValues(req, [{ name: "A", value: "1" }])).toEqual([]);
    expect(await convexAdapter.deleteNames(req, ["A"])).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  it("stays visibly cut short when aborted with oversized items in the batch", async () => {
    // Locally failed oversized items must not pad the outcome list back to
    // full length: the engine detects a lost lease by truncation
    // (outcomes < items), and a padded list would hide the abort.
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch(() => ({ status: 200 }), calls);
    const req: AdapterRequest = { ...baseReq(fetchImpl), shouldAbort: async () => true };
    const outcomes = await convexAdapter.writeValues(req, [
      { name: "HUGE", value: "x".repeat(8 * 1024 + 1) },
      { name: "OK", value: "fits" },
    ]);
    expect(outcomes).toEqual([
      { name: "HUGE", ok: false, error: "value exceeds Convex's 8192-byte limit" },
    ]);
    expect(outcomes.length).toBeLessThan(2);
    expect(calls).toHaveLength(0);
  });

  it("reads values back through the CLI's env list system query", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch(() => ({
      status: 200,
      body: {
        status: "success",
        value: [
          { name: "DATABASE_URL", value: "postgres://x" },
          { name: "API_KEY", value: "k" },
        ],
      },
    }), calls);
    const values = await convexAdapter.readValues!(baseReq(fetchImpl));
    expect(values.get("DATABASE_URL")).toBe("postgres://x");
    expect(values.get("API_KEY")).toBe("k");
    expect(calls[0]?.url).toBe("https://happy-animal-123.convex.cloud/api/query");
    expect(bodyOf(calls[0]!)).toEqual({
      path: "_system/cli/queryEnvironmentVariables",
      args: {},
      format: "json",
    });
  });
  it("reads a value Convex does not return as a string as unknown, never as empty (ADR-0050)", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchImpl = fakeFetch(() => ({
      status: 200,
      body: {
        status: "success",
        value: [
          { name: "FLAG", value: true },
          { name: "COUNT", value: 3 },
          { name: "EMPTY", value: "" },
        ],
      },
    }), calls);
    const values = await convexAdapter.readValues!(baseReq(fetchImpl));
    expect(values.get("FLAG")).toBeNull();
    expect(values.get("COUNT")).toBeNull();
    expect(values.get("EMPTY")).toBe("");
  });


  it("maps auth failures to non-retryable errors carrying only the status", async () => {
    for (const status of [401, 403, 404]) {
      const fetchImpl = fakeFetch(() => ({ status }));
      const err = await convexAdapter.readValues!(baseReq(fetchImpl)).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(AdapterError);
      expect((err as AdapterError).retryable).toBe(false);
      expect((err as AdapterError).message).toBe(`Convex env query failed (${status})`);
    }
    const flaky = fakeFetch(() => ({ status: 500 }));
    const err = await convexAdapter.readValues!(baseReq(flaky)).catch((e: unknown) => e);
    expect((err as AdapterError).retryable).toBe(true);
  });

  it("treats a UDF-level error as a failure without echoing the server's message", async () => {
    const fetchImpl = fakeFetch(() => ({
      status: 200,
      body: { status: "error", errorMessage: "boom convex-key-material" },
    }));
    const err = await convexAdapter.readValues!(baseReq(fetchImpl)).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AdapterError);
    expect((err as AdapterError).message).not.toContain("convex-key-material");
  });

  it("refuses to follow redirects off the pinned deployment origin", async () => {
    // With redirect: "error", the runtime rejects a redirect response; the
    // adapter must surface it as a transport failure carrying no material.
    const fetchImpl = (async () => {
      throw new TypeError("unexpected redirect");
    }) as typeof fetch;
    const err = await convexAdapter
      .writeValues(baseReq(fetchImpl), [{ name: "A", value: "secret-value" }])
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AdapterError);
    expect((err as AdapterError).message).toBe("TypeError");
    expect((err as AdapterError).message).not.toContain("secret-value");
  });
});

describe("access checks", () => {
  const github = (fetchImpl: typeof fetch, destination: Record<string, string> = {}): AdapterRequest => ({
    baseIdentity: "acme",
    destination,
    credential: "github_pat_test",
    fetchImpl,
  });
  const coolify = (fetchImpl: typeof fetch, destination: Record<string, string> = {}): AdapterRequest => ({
    baseIdentity: "https://coolify.example.com",
    destination,
    credential: "tok",
    fetchImpl,
  });
  const convex = (fetchImpl: typeof fetch): AdapterRequest => ({
    baseIdentity: "https://happy-animal-123.convex.cloud",
    destination: {},
    credential: "convex-key-material",
    fetchImpl,
  });
  const failing = (err: Error) =>
    (async () => {
      throw err;
    }) as typeof fetch;

  it("every adapter checks access", () => {
    for (const platform of ["github-actions", "coolify", "convex"]) {
      expect(typeof getAdapter(platform).checkAccess).toBe("function");
    }
  });

  describe("github-actions", () => {
    it("checks the owner with the token, and nothing else, without a destination", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const result = await githubActionsAdapter.checkAccess(github(fakeFetch(() => ({ status: 200, body: { login: "acme" } }), calls)));
      expect(result.status).toBe("ok");
      expect(calls.map((c) => [c.init.method, c.url])).toEqual([["GET", "https://api.github.com/users/acme"]]);
      expect((calls[0]!.init.headers as Record<string, string>).Authorization).toBe("Bearer github_pat_test");
    });

    it("tells a rejected token from an unknown owner", async () => {
      expect((await githubActionsAdapter.checkAccess(github(fakeFetch(() => ({ status: 401 }))))).status).toBe(
        "credential-rejected",
      );
      const missing = await githubActionsAdapter.checkAccess(github(fakeFetch(() => ({ status: 404 }))));
      expect(missing).toMatchObject({ status: "not-found", httpStatus: 404, where: "connection" });
      expect(missing.message).toContain("acme");
    });

    it("reads the destination's public key, the request every push starts with", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const result = await githubActionsAdapter.checkAccess(
        github(
          fakeFetch((url) => ({ status: 200, body: url.endsWith("/users/acme") ? { login: "acme" } : { key_id: "k", key: "x" } }), calls),
          { repo: "api", environment: "production" },
        ),
      );
      expect(result.status).toBe("ok");
      expect(calls.map((c) => c.url)).toEqual([
        "https://api.github.com/users/acme",
        "https://api.github.com/repos/acme/api/environments/production/secrets/public-key",
      ]);
      expect(calls.every((c) => c.init.method === "GET")).toBe(true);
    });

    it("names the permission the destination needs", async () => {
      const refuse = fakeFetch((url) => (url.endsWith("/public-key") ? { status: 403 } : { status: 200, body: { login: "acme" } }));
      const repoSecrets = await githubActionsAdapter.checkAccess(github(refuse, { repo: "api" }));
      expect(repoSecrets.status).toBe("permission-missing");
      expect(repoSecrets.message).toContain("Secrets: Read and write");
      const envSecrets = await githubActionsAdapter.checkAccess(github(refuse, { repo: "api", environment: "production" }));
      expect(envSecrets.message).toContain("Environments: Read and write");
    });

    it("reads a rate limit as unreachable, not as a missing permission", async () => {
      const result = await githubActionsAdapter.checkAccess(
        github(
          fakeFetch((url) =>
            url.endsWith("/public-key") ? { status: 403, headers: { "x-ratelimit-remaining": "0" } } : { status: 200, body: { login: "acme" } },
          ),
          { repo: "api" },
        ),
      );
      expect(result.status).toBe("unreachable");
    });

    it("tells a missing environment from a repository the token cannot see", async () => {
      const noEnvironment = await githubActionsAdapter.checkAccess(
        github(fakeFetch((url) => (url.endsWith("/public-key") ? { status: 404 } : { status: 200, body: { login: "acme", name: "api" } })), {
          repo: "api",
          environment: "staging",
        }),
      );
      expect(noEnvironment).toMatchObject({ status: "not-found", where: "destination" });
      expect(noEnvironment.message).toContain("no environment named staging");
      const noRepo = await githubActionsAdapter.checkAccess(
        github(fakeFetch((url) => (url.endsWith("/users/acme") ? { status: 200, body: { login: "acme" } } : { status: 404 })), {
          repo: "api",
          environment: "staging",
        }),
      );
      expect(noRepo.message).toContain("cannot find acme/api");
    });

    it("does not take a 200 that is not GitHub's for GitHub", async () => {
      const page = (async () => new Response("<html>Sign in to the proxy</html>", { status: 200 })) as typeof fetch;
      expect(await githubActionsAdapter.checkAccess(github(page))).toMatchObject({ status: "failed", where: "connection" });
      const noKey = await githubActionsAdapter.checkAccess(
        github(fakeFetch((url) => ({ status: 200, body: url.endsWith("/users/acme") ? { login: "acme" } : { message: "ok" } })), {
          repo: "api",
        }),
      );
      expect(noKey).toMatchObject({ status: "failed", where: "destination" });
    });

    it("words a host's outbound policy refusal in the host's words, never 'could not reach' (ADR-0057)", async () => {
      // varlatchd's policy fetch rejects with an error carrying this code and its own fixed wording.
      const refusal = Object.assign(new Error("This address is on a private network, which this installation does not let Organizations reach."), {
        name: "OutboundRefusedError",
        code: OUTBOUND_REFUSED_CODE,
      });
      for (const req of [github(failing(refusal)), coolify(failing(refusal))]) {
        const adapter = req.baseIdentity.startsWith("https://") ? coolifyAdapter : githubActionsAdapter;
        const result = await adapter.checkAccess(req);
        expect(result).toMatchObject({ status: "unreachable", message: refusal.message });
      }
      // Also when the refusal is the cause of fetch's own TypeError.
      const wrapped = new TypeError("fetch failed", { cause: refusal });
      expect((await coolifyAdapter.checkAccess(coolify(failing(wrapped)))).message).toBe(refusal.message);
      expect(policyRefusal(new TypeError("fetch failed", { cause: new Error("ECONNREFUSED") }))).toBeNull();
    });

    it("never throws and never repeats what the platform said", async () => {
      const unreachable = await githubActionsAdapter.checkAccess(github(failing(new TypeError("fetch failed"))));
      expect(unreachable.status).toBe("unreachable");
      const odd = await githubActionsAdapter.checkAccess(
        github(fakeFetch(() => ({ status: 418, body: { message: "platform-composed text" } }))),
      );
      expect(odd).toMatchObject({ status: "failed", httpStatus: 418 });
      expect(odd.message).not.toContain("platform-composed text");
    });
  });

  describe("coolify", () => {
    it("checks the instance, then the application, read-only", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const result = await coolifyAdapter.checkAccess(
        coolify(
          fakeFetch((url) => ({ status: 200, body: url.endsWith("/version") ? "4.0.0-beta.420" : { uuid: "app123", name: "api" } }), calls),
          { applicationUuid: "app123" },
        ),
      );
      expect(result.status).toBe("ok");
      expect(calls.map((c) => [c.init.method, c.url])).toEqual([
        ["GET", "https://coolify.example.com/api/v1/version"],
        ["GET", "https://coolify.example.com/api/v1/applications/app123"],
      ]);
    });

    it("picks advice from Coolify's 403 reason without repeating it", async () => {
      const reasons: [string, string][] = [
        ["API is disabled.", "API is off"],
        ["You are not allowed to access the API.", "IP addresses"],
        ["Missing required permissions: read", "read and write"],
        ["This API token has permissions (write) that exceed your current role as a team member.", "team admin"],
      ];
      for (const [reason, advice] of reasons) {
        const result = await coolifyAdapter.checkAccess(coolify(fakeFetch(() => ({ status: 403, body: { message: reason } }))));
        expect(result.status).toBe("permission-missing");
        expect(result.message).toContain(advice);
        expect(result.message).not.toContain(reason);
      }
    });

    it("reports a rejected token, a wrong URL, and another team's application", async () => {
      expect((await coolifyAdapter.checkAccess(coolify(fakeFetch(() => ({ status: 401 }))))).status).toBe("credential-rejected");
      const wrongUrl = await coolifyAdapter.checkAccess(coolify(fakeFetch(() => ({ status: 404 }))));
      expect(wrongUrl).toMatchObject({ status: "not-found", where: "connection" });
      expect(wrongUrl.message).toContain("No Coolify API answered at coolify.example.com");
      const noApp = await coolifyAdapter.checkAccess(
        coolify(fakeFetch((url) => (url.endsWith("/version") ? { status: 200, body: "4.0.0" } : { status: 404 })), {
          applicationUuid: "app123",
        }),
      );
      expect(noApp).toMatchObject({ status: "not-found", httpStatus: 404, where: "destination" });
      expect(noApp.message).toContain("app123");
    });

    it("tells a redirect, an unknown host, a refusal, and an untrusted certificate apart", async () => {
      const transport = (cause: object) => Object.assign(new TypeError("fetch failed"), { cause });
      const cases: [object, string][] = [
        [{ message: "unexpected redirect" }, "redirect, which Varlatch does not follow"],
        [{ code: "ENOTFOUND", message: "getaddrinfo ENOTFOUND coolify.example.com" }, "No address was found for coolify.example.com"],
        [{ code: "ECONNREFUSED" }, "refused the connection"],
        [{ code: "DEPTH_ZERO_SELF_SIGNED_CERT" }, "does not trust the certificate"],
        [{ code: "ECONNRESET" }, "could not reach coolify.example.com"],
      ];
      for (const [cause, text] of cases) {
        const result = await coolifyAdapter.checkAccess(coolify(failing(transport(cause))));
        expect(result).toMatchObject({ status: "unreachable", where: "connection" });
        expect(result.message).toContain(text);
      }
    });

    it("does not take a sign-in page or another application for Coolify", async () => {
      const signIn = (async () => new Response("<!doctype html><title>Sign in</title>", { status: 200 })) as typeof fetch;
      const page = await coolifyAdapter.checkAccess(coolify(signIn, { applicationUuid: "app123" }));
      expect(page).toMatchObject({ status: "failed", where: "connection", httpStatus: 200 });
      expect(page.message).toContain("does not answer like a Coolify instance");
      const other = await coolifyAdapter.checkAccess(
        coolify(fakeFetch((url) => ({ status: 200, body: url.endsWith("/version") ? "4.0.0-beta.420" : { uuid: "other" } })), {
          applicationUuid: "app123",
        }),
      );
      expect(other).toMatchObject({ status: "failed", where: "destination" });
      expect(other.message).toContain("did not answer with application app123");
    });

    it("says when the address answers, but not like Coolify", async () => {
      const result = await coolifyAdapter.checkAccess(coolify(fakeFetch(() => ({ status: 410, body: { message: "Gone" } }))));
      expect(result).toMatchObject({ status: "failed", where: "connection", httpStatus: 410 });
      expect(result.message).toBe("coolify.example.com does not answer like a Coolify instance (HTTP 410). Check the address.");
    });

    it("checks a service, then its variables (the push's first request), and names its containers", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const service = {
        uuid: "svc123",
        name: "convex",
        applications: [{ name: "backend" }, { name: "dashboard" }],
        databases: [{ name: "postgres" }],
        docker_compose_raw: "API_KEY: sk_live_x",
      };
      const fetchImpl = fakeFetch((url) => {
        if (url.endsWith("/version")) return { status: 200, body: "4.4.6" };
        if (url.endsWith("/envs")) return { status: 200, body: [{ uuid: "e1", key: "A", value: "secret-value" }] };
        return { status: 200, body: service };
      }, calls);
      const result = await coolifyAdapter.checkAccess(coolify(fetchImpl, { serviceUuid: "svc123" }));
      expect(result).toMatchObject({ status: "ok", where: "destination" });
      expect(calls.map((c) => [c.init.method, c.url])).toEqual([
        ["GET", "https://coolify.example.com/api/v1/version"],
        ["GET", "https://coolify.example.com/api/v1/services/svc123"],
        ["GET", "https://coolify.example.com/api/v1/services/svc123/envs"],
      ]);
      expect(result.message).toContain("service convex");
      expect(result.message).toContain("(backend, dashboard, postgres), and any added later");
      expect(result.message).not.toContain("read:sensitive");
      for (const secret of ["secret-value", "sk_live"]) expect(result.message).not.toContain(secret);

      // Without read:sensitive the rows come without values: say what that costs.
      const withheld = fakeFetch((url) => {
        if (url.endsWith("/version")) return { status: 200, body: "4.4.6" };
        if (url.endsWith("/envs")) return { status: 200, body: [{ uuid: "e1", key: "A" }] };
        return { status: 200, body: { uuid: "svc123", name: "convex" } };
      });
      const limited = await coolifyAdapter.checkAccess(coolify(withheld, { serviceUuid: "svc123" }));
      expect(limited.status).toBe("ok");
      expect(limited.message).toContain("Coolify returned none of their values to this token (reading them takes its read:sensitive permission)");

      // Some withheld (shown once): counted, not blamed on a permission.
      const some = fakeFetch((url) => {
        if (url.endsWith("/version")) return { status: 200, body: "4.4.6" };
        if (url.endsWith("/envs")) return { status: 200, body: [{ uuid: "e1", key: "A" }, { uuid: "e2", key: "B", value: "x" }] };
        return { status: 200, body: { uuid: "svc123", name: "convex" } };
      });
      const partly = await coolifyAdapter.checkAccess(coolify(some, { serviceUuid: "svc123" }));
      expect(partly.message).toContain("withheld 1 of 2 values");
    });

    it("tells a member's token, another team's service, and a sub-resource uuid apart", async () => {
      const answer = (envs: { status: number; body?: unknown }, service: { status: number; body?: unknown } = { status: 200, body: { uuid: "svc123" } }) =>
        fakeFetch((url) => (url.endsWith("/version") ? { status: 200, body: "4.4.6" } : url.endsWith("/envs") ? envs : service));
      const member = await coolifyAdapter.checkAccess(coolify(answer({ status: 403, body: { message: "This action is unauthorized." } }), { serviceUuid: "svc123" }));
      expect(member).toMatchObject({ status: "permission-missing", where: "destination" });
      expect(member.message).toContain("only team admins and owners");
      expect(member.message).not.toContain("unauthorized");
      const missing = await coolifyAdapter.checkAccess(coolify(answer({ status: 200, body: [] }, { status: 404 }), { serviceUuid: "svc123" }));
      expect(missing).toMatchObject({ status: "not-found", where: "destination" });
      expect(missing.message).toContain("no service svc123");
      // A service's application uuid finds no service.
      const sub = await coolifyAdapter.checkAccess(coolify(answer({ status: 200, body: [] }, { status: 200, body: { uuid: "parent" } }), { serviceUuid: "svc123" }));
      expect(sub).toMatchObject({ status: "failed", where: "destination" });
      expect(sub.message).toContain("did not answer with service svc123");
    });

    it("reads server errors and timeouts as unreachable", async () => {
      expect((await coolifyAdapter.checkAccess(coolify(fakeFetch(() => ({ status: 502 }))))).status).toBe("unreachable");
      const timeout = Object.assign(new Error("aborted"), { name: "TimeoutError" });
      const result = await coolifyAdapter.checkAccess(coolify(failing(timeout)));
      expect(result).toMatchObject({ status: "unreachable" });
      expect(result.message).toContain("did not answer in time");
    });
  });

  describe("convex", () => {
    it("asks the deployment's key check, with GET and no body", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const result = await convexAdapter.checkAccess(
        convex(fakeFetch(() => ({ status: 200, body: { success: true, allowedOps: [], isReadOnly: false } }), calls)),
      );
      expect(result.status).toBe("ok");
      expect(calls).toHaveLength(1);
      expect(calls[0]!.url).toBe("https://happy-animal-123.convex.cloud/api/check_admin_key");
      expect(calls[0]!.init.method).toBe("GET");
      expect(calls[0]!.init.body).toBeUndefined();
    });

    it("refuses a key that may not set environment variables", async () => {
      const readOnly = await convexAdapter.checkAccess(
        convex(fakeFetch(() => ({ status: 200, body: { success: true, allowedOps: [], isReadOnly: true } }))),
      );
      expect(readOnly.status).toBe("permission-missing");
      const narrowed = await convexAdapter.checkAccess(
        convex(fakeFetch(() => ({ status: 200, body: { success: true, allowedOps: ["ViewData"], isReadOnly: false } }))),
      );
      expect(narrowed.status).toBe("permission-missing");
      const allowed = await convexAdapter.checkAccess(
        convex(fakeFetch(() => ({ status: 200, body: { success: true, allowedOps: ["WriteEnvironmentVariables"], isReadOnly: false } }))),
      );
      expect(allowed.status).toBe("ok");
    });

    it("accepts the March 2025 answer, and nothing that lacks success: true", async () => {
      expect((await convexAdapter.checkAccess(convex(fakeFetch(() => ({ status: 200, body: { success: true } }))))).status).toBe("ok");
      for (const body of [{}, { status: "ok" }, { allowedOps: [], isReadOnly: false }, [true]]) {
        const result = await convexAdapter.checkAccess(convex(fakeFetch(() => ({ status: 200, body }))));
        expect(result.status, JSON.stringify(body)).toBe("failed");
        expect(result.message).toContain("does not answer like a Convex deployment");
      }
      const old = await convexAdapter.checkAccess(convex(fakeFetch(() => ({ status: 404 }))));
      expect(old.message).toContain("before March 2025");
    });

    it("reports a key for another deployment, and a URL that is not one", async () => {
      expect((await convexAdapter.checkAccess(convex(fakeFetch(() => ({ status: 403 }))))).status).toBe("credential-rejected");
      expect((await convexAdapter.checkAccess(convex(fakeFetch(() => ({ status: 404 }))))).status).toBe("not-found");
      const notConvex = (async () => new Response("<html></html>", { status: 200 })) as typeof fetch;
      expect((await convexAdapter.checkAccess(convex(notConvex))).status).toBe("failed");
    });
  });
});

describe("destination listings", () => {
  const github = (fetchImpl: typeof fetch): AdapterRequest => ({ baseIdentity: "acme", destination: {}, credential: "github_pat_test", fetchImpl });
  const coolify = (fetchImpl: typeof fetch): AdapterRequest => ({
    baseIdentity: "https://coolify.example.com",
    destination: {},
    credential: "tok",
    fetchImpl,
  });
  const repo = (name: string, extra: Record<string, unknown> = {}) => ({ name, owner: { login: "acme" }, private: true, archived: false, ...extra });

  it("Convex has nothing to list: the deployment is the destination", () => {
    expect(convexAdapter.listDestinations).toBeUndefined();
  });

  describe("github-actions", () => {
    it("lists an organization's repositories, archived ones left out", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const listing = await githubActionsAdapter.listDestinations!(
        github(
          fakeFetch((url) => {
            if (url.endsWith("/users/acme")) return { status: 200, body: { login: "Acme", type: "Organization" } };
            return { status: 200, body: [repo("API"), repo("web", { private: false }), repo("old", { archived: true })] };
          }, calls),
        ),
      );
      expect(listing.check.status).toBe("ok");
      expect(listing.items).toEqual([
        { destination: { repo: "API" }, label: "API", detail: "private" },
        { destination: { repo: "web" }, label: "web", detail: "public" },
      ]);
      expect(listing.truncated).toBe(false);
      expect(calls.map((c) => c.url)).toEqual([
        "https://api.github.com/users/acme",
        "https://api.github.com/orgs/acme/repos?type=all&sort=full_name&per_page=100&page=1",
      ]);
      expect(calls.every((c) => c.init.method === "GET")).toBe(true);
    });

    it("lists a user's own and shared repositories, filtered to that owner, across pages", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const firstPage = [...Array.from({ length: 99 }, (_, i) => repo(`r${i}`)), repo("theirs", { owner: { login: "someone-else" } })];
      const listing = await githubActionsAdapter.listDestinations!(
        github(
          fakeFetch((url) => {
            if (url.endsWith("/users/acme")) return { status: 200, body: { login: "acme", type: "User" } };
            return { status: 200, body: url.endsWith("page=1") ? firstPage : [repo("last")] };
          }, calls),
        ),
      );
      expect(listing.items).toHaveLength(100);
      expect(listing.items.some((i) => i.label === "theirs")).toBe(false);
      expect(listing.items.at(-1)!.label).toBe("last");
      expect(calls[1]!.url).toBe("https://api.github.com/user/repos?affiliation=owner,collaborator&sort=full_name&per_page=100&page=1");
      expect(calls).toHaveLength(3);
    });

    it("stops at the cap and says the list is truncated", async () => {
      const full = Array.from({ length: 100 }, (_, i) => repo(`r${i}`));
      const listing = await githubActionsAdapter.listDestinations!(
        github(fakeFetch((url) => (url.endsWith("/users/acme") ? { status: 200, body: { login: "acme", type: "Organization" } } : { status: 200, body: full }))),
      );
      expect(listing.items).toHaveLength(1000);
      expect(listing.truncated).toBe(true);
    });

    it("stops after 30 pages even when none of them held the owner's repositories", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const others = Array.from({ length: 100 }, (_, i) => repo(`r${i}`, { owner: { login: "someone-else" } }));
      const listing = await githubActionsAdapter.listDestinations!(
        github(fakeFetch((url) => (url.endsWith("/users/acme") ? { status: 200, body: { login: "acme", type: "User" } } : { status: 200, body: others }), calls)),
      );
      expect(listing).toEqual({ check: expect.objectContaining({ status: "ok" }), items: [], truncated: true });
      expect(calls).toHaveLength(31);
    });

    it("fails like an access check, with no items", async () => {
      const rejected = await githubActionsAdapter.listDestinations!(github(fakeFetch(() => ({ status: 401 }))));
      expect(rejected).toEqual({ check: expect.objectContaining({ status: "credential-rejected" }), items: [], truncated: false });
      const missing = await githubActionsAdapter.listDestinations!(github(fakeFetch(() => ({ status: 404 }))));
      expect(missing.check).toMatchObject({ status: "not-found", where: "connection" });
      const page = (async () => new Response("<html>proxy</html>", { status: 200 })) as typeof fetch;
      expect((await githubActionsAdapter.listDestinations!(github(page))).check.status).toBe("failed");
      const down = (async () => {
        throw new TypeError("fetch failed");
      }) as typeof fetch;
      expect((await githubActionsAdapter.listDestinations!(github(down))).check.status).toBe("unreachable");
    });
  });

  describe("coolify", () => {
    it("lists the team's applications by name, keeping only uuid, name and address", async () => {
      const calls: { url: string; init: RequestInit }[] = [];
      const listing = await coolifyAdapter.listDestinations!(
        coolify(
          fakeFetch(
            (url) => ({
              status: 200,
              body: url.endsWith("/services")
                ? []
                : [
                    { uuid: "web123", name: "web", fqdn: "https://web.example.com,https://www.example.com", manual_webhook_secret_github: "s3cret" },
                    { uuid: "api123", name: "api", fqdn: null },
                    { uuid: "../bad", name: "invalid uuid" },
                  ],
            }),
            calls,
          ),
        ),
      );
      expect(calls.map((c) => [c.init.method, c.url])).toEqual([
        ["GET", "https://coolify.example.com/api/v1/applications"],
        ["GET", "https://coolify.example.com/api/v1/services"],
      ]);
      expect(listing.items).toEqual([
        { destination: { applicationUuid: "api123" }, label: "api" },
        { destination: { applicationUuid: "web123" }, label: "web", detail: "web.example.com" },
      ]);
      expect(JSON.stringify(listing)).not.toContain("s3cret");
    });

    it("lists services next to applications, by name, without anything else they carry", async () => {
      const listing = await coolifyAdapter.listDestinations!(
        coolify(
          fakeFetch((url) =>
            url.endsWith("/applications")
              ? { status: 200, body: [{ uuid: "web123", name: "web", fqdn: "https://web.example.com" }] }
              : { status: 200, body: [{ uuid: "svc123", name: "convex", docker_compose_raw: "KEY: sk_live_x" }, { uuid: "bad/uuid", name: "x" }] },
          ),
        ),
      );
      expect(listing.items).toEqual([
        { destination: { serviceUuid: "svc123" }, label: "convex", detail: "service" },
        { destination: { applicationUuid: "web123" }, label: "web", detail: "web.example.com" },
      ]);
      expect(listing.check.message).toBe("The token's team has 1 applications and 1 services on coolify.example.com.");
      expect(JSON.stringify(listing)).not.toContain("sk_live");
    });

    it("still lists the applications when only the services cannot be listed", async () => {
      const listing = await coolifyAdapter.listDestinations!(
        coolify(fakeFetch((url) => (url.endsWith("/applications") ? { status: 200, body: [{ uuid: "web123", name: "web" }] } : { status: 500 }))),
      );
      expect(listing.check.status).toBe("ok");
      expect(listing.check.message).toContain("Its services could not be listed (HTTP 500)");
      expect(listing.items).toEqual([{ destination: { applicationUuid: "web123" }, label: "web" }]);
    });

    it("fails like an access check, with no items", async () => {
      expect((await coolifyAdapter.listDestinations!(coolify(fakeFetch(() => ({ status: 401 }))))).check.status).toBe("credential-rejected");
      const off = await coolifyAdapter.listDestinations!(coolify(fakeFetch(() => ({ status: 403, body: { message: "API is disabled." } }))));
      expect(off.check.message).toContain("API is off");
      expect((await coolifyAdapter.listDestinations!(coolify(fakeFetch(() => ({ status: 404 }))))).check.status).toBe("not-found");
      const signIn = (async () => new Response("<!doctype html>", { status: 200 })) as typeof fetch;
      const page = await coolifyAdapter.listDestinations!(coolify(signIn));
      expect(page).toMatchObject({ check: { status: "failed" }, items: [] });
    });
  });
});

describe("credential expiry (GitHub)", () => {
  const EXPIRES = { "github-authentication-token-expiration": "2026-11-08 09:30:00 UTC" };
  const req = (fetchImpl: typeof fetch, destination: Record<string, string> = {}, onCredentialExpiry?: (d: string) => void): AdapterRequest => ({
    baseIdentity: "acme",
    destination,
    credential: "github_pat_test",
    fetchImpl,
    ...(onCredentialExpiry ? { onCredentialExpiry } : {}),
  });

  it("reads GitHub's header, and ignores what it cannot read", () => {
    expect(parseTokenExpiration("2026-06-03 19:52:44 UTC")).toBe("2026-06-03T19:52:44.000Z");
    expect(parseTokenExpiration("2026-06-03 19:52:44 +0200")).toBe("2026-06-03T17:52:44.000Z");
    expect(parseTokenExpiration("2026-06-03T19:52:44Z")).toBe("2026-06-03T19:52:44.000Z");
    for (const junk of [null, "", "never", "2026-13-45 99:99:99 UTC", "June 3rd"]) expect(parseTokenExpiration(junk)).toBeNull();
  });

  it("puts the expiry on a check, and says nothing when GitHub does not", async () => {
    const seen: string[] = [];
    const withHeader = await githubActionsAdapter.checkAccess(
      req(fakeFetch(() => ({ status: 200, body: { login: "acme" }, headers: EXPIRES })), {}, (d) => seen.push(d)),
    );
    expect(withHeader).toMatchObject({ status: "ok", credentialExpiresAt: "2026-11-08T09:30:00.000Z" });
    expect(seen[0]).toBe("2026-11-08T09:30:00.000Z");
    const without = await githubActionsAdapter.checkAccess(req(fakeFetch(() => ({ status: 200, body: { login: "acme" } }))));
    expect(without).not.toHaveProperty("credentialExpiresAt");
  });

  it("reports the expiry even when the check fails, and on a listing", async () => {
    const rejected = await githubActionsAdapter.checkAccess(
      req(fakeFetch((url) => (url.endsWith("/users/acme") ? { status: 200, body: { login: "acme" }, headers: EXPIRES } : { status: 403, headers: EXPIRES })), {
        repo: "api",
      }),
    );
    expect(rejected).toMatchObject({ status: "permission-missing", credentialExpiresAt: "2026-11-08T09:30:00.000Z" });
    const listing = await githubActionsAdapter.listDestinations!(
      req(fakeFetch((url) => ({ status: 200, body: url.endsWith("/users/acme") ? { login: "acme", type: "User" } : [], headers: EXPIRES }))),
    );
    expect(listing.check.credentialExpiresAt).toBe("2026-11-08T09:30:00.000Z");
  });

  it("reports the expiry while pushing", async () => {
    const recipient = nacl.box.keyPair();
    const seen: string[] = [];
    await githubActionsAdapter.writeValues(
      req(
        fakeFetch((url) =>
          url.endsWith("/public-key")
            ? { status: 200, body: { key_id: "k", key: Buffer.from(recipient.publicKey).toString("base64") }, headers: EXPIRES }
            : { status: 204, headers: EXPIRES },
        ),
        { repo: "api" },
        (d) => seen.push(d),
      ),
      [{ name: "PORT", value: "8080" }],
    );
    expect(seen).toEqual(["2026-11-08T09:30:00.000Z", "2026-11-08T09:30:00.000Z"]);
  });
});

describe("GitHub App connections (ADR-0047 Decision 4)", () => {
  const EXPIRES = { "github-authentication-token-expiration": "2026-11-08 09:30:00 UTC" };
  const app = (fetchImpl: typeof fetch, destination: Record<string, string> = {}, onCredentialExpiry?: (d: string) => void): AdapterRequest => ({
    baseIdentity: "acme",
    destination,
    credential: "ghs_minted_for_this_use",
    credentialKind: "github-app",
    fetchImpl,
    ...(onCredentialExpiry ? { onCredentialExpiry } : {}),
  });
  const repo = (name: string, extra: Record<string, unknown> = {}) => ({ name, owner: { login: "acme" }, private: true, archived: false, ...extra });

  it("checks the Connection alone through the installation's own listing, read as an object", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const check = await githubActionsAdapter.checkAccess(
      app(fakeFetch(() => ({ status: 200, body: { total_count: 2, repositories: [repo("api")], repository_selection: "selected" } }), calls)),
    );
    expect(check).toEqual({ status: "ok", where: "connection", message: "The GitHub App is installed on acme, with access to 2 repositories." });
    expect(calls.map((c) => c.url)).toEqual(["https://api.github.com/installation/repositories?per_page=1"]);
    expect(new Headers(calls[0]!.init.headers).get("authorization")).toBe("Bearer ghs_minted_for_this_use");
  });

  it("reads a refused minted token, a refusal, and an answer that is not the installation's", async () => {
    expect(await githubActionsAdapter.checkAccess(app(fakeFetch(() => ({ status: 401 }))))).toMatchObject({
      status: "credential-rejected",
      where: "connection",
      httpStatus: 401,
      message: expect.stringContaining("had just issued for the App's installation"),
    });
    expect(await githubActionsAdapter.checkAccess(app(fakeFetch(() => ({ status: 403 }))))).toMatchObject({ status: "failed", httpStatus: 403 });
    for (const body of [[repo("api")], { repositories: [] }, { total_count: 1 }, "<html>"]) {
      expect(await githubActionsAdapter.checkAccess(app(fakeFetch(() => ({ status: 200, body }))))).toMatchObject({ status: "failed", where: "connection" });
    }
    const unreachable = await githubActionsAdapter.checkAccess(app((async () => { throw new TypeError("fetch failed"); }) as typeof fetch));
    expect(unreachable.status).toBe("unreachable");
  });

  it("checks a destination exactly as for a token: the owner, then the public key", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const check = await githubActionsAdapter.checkAccess(
      app(
        fakeFetch((url) => (url.endsWith("/users/acme") ? { status: 200, body: { login: "acme", type: "Organization" } } : { status: 200, body: { key_id: "k", key: "a2V5" } }), calls),
        { repo: "api" },
      ),
    );
    expect(check.status).toBe("ok");
    expect(calls.map((c) => c.url)).toEqual(["https://api.github.com/users/acme", "https://api.github.com/repos/acme/api/actions/secrets/public-key"]);
  });

  it("lists exactly the installation's repositories, across pages, without archived ones or other owners", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const page1 = Array.from({ length: 100 }, (_, i) => repo(`r${String(i).padStart(3, "0")}`));
    const page2 = [repo("api"), repo("old", { archived: true }), { name: "theirs", owner: { login: "someone" } }, repo("web", { private: false })];
    const listing = await githubActionsAdapter.listDestinations!(
      app(
        fakeFetch((url) => {
          const page = new URL(url).searchParams.get("page");
          return { status: 200, body: { total_count: 104, repositories: page === "1" ? page1 : page2, repository_selection: "selected" } };
        }, calls),
      ),
    );
    expect(calls.map((c) => c.url)).toEqual([
      "https://api.github.com/installation/repositories?per_page=100&page=1",
      "https://api.github.com/installation/repositories?per_page=100&page=2",
    ]);
    expect(listing.truncated).toBe(false);
    expect(listing.check).toMatchObject({ status: "ok", message: "The GitHub App's installation includes 102 repositories in acme." });
    expect(listing.items.slice(-2)).toEqual([
      { destination: { repo: "api" }, label: "api", detail: "private" },
      { destination: { repo: "web" }, label: "web", detail: "public" },
    ]);
  });

  it("fails a listing whose page is not the installation's object", async () => {
    for (const body of [[repo("api")], { repositories: [repo("api")] }, { total_count: 1 }]) {
      const listing = await githubActionsAdapter.listDestinations!(app(fakeFetch(() => ({ status: 200, body }))));
      expect(listing).toMatchObject({ check: { status: "failed", where: "connection" }, items: [], truncated: false });
    }
  });

  it("never reports a minted token's expiry: not on a check, a listing, or a push", async () => {
    const seen: string[] = [];
    const check = await githubActionsAdapter.checkAccess(
      app(fakeFetch(() => ({ status: 200, body: { total_count: 1, repositories: [repo("api")] }, headers: EXPIRES })), {}, (d) => seen.push(d)),
    );
    expect(check).not.toHaveProperty("credentialExpiresAt");
    const destination = await githubActionsAdapter.checkAccess(
      app(fakeFetch((url) => ({ status: 200, body: url.endsWith("/users/acme") ? { login: "acme" } : { key_id: "k", key: "a2V5" }, headers: EXPIRES })), { repo: "api" }, (d) => seen.push(d)),
    );
    expect(destination).not.toHaveProperty("credentialExpiresAt");
    const listing = await githubActionsAdapter.listDestinations!(
      app(fakeFetch(() => ({ status: 200, body: { total_count: 1, repositories: [repo("api")] }, headers: EXPIRES })), {}, (d) => seen.push(d)),
    );
    expect(listing.check).not.toHaveProperty("credentialExpiresAt");
    const recipient = nacl.box.keyPair();
    await githubActionsAdapter.writeValues(
      app(
        fakeFetch((url) =>
          url.endsWith("/public-key")
            ? { status: 200, body: { key_id: "k", key: Buffer.from(recipient.publicKey).toString("base64") }, headers: EXPIRES }
            : { status: 204, headers: EXPIRES },
        ),
        { repo: "api" },
        (d) => seen.push(d),
      ),
      [{ name: "PORT", value: "8080" }],
    );
    expect(seen).toEqual([]);
  });
});

describe("Coolify's {{…}} in a value", () => {
  it("reads them as its former regular expression did, in one pass", () => {
    const former = (value: string): string[] => [...value.matchAll(/\{\{(.*?)\}\}/g)].map((m) => m[1] ?? "");
    const pieces = ["{", "}", "{{", "}}", "a", ".", " ", "\n", "\r", "\u2028", "\u2029", "vault", "x"];
    const next = seeded(11);
    const seen = new Set<string>();
    let matched = 0;
    let crossed = 0; // a "{{" whose next "}}" is on a later line
    for (let round = 0; round < 20000; round++) {
      let value = "";
      for (let k = next(20); k >= 0; k--) value += pieces[next(pieces.length)];
      seen.add(value);
      const want = former(value);
      expect([...doubleBraced(value)], JSON.stringify(value)).toEqual(want);
      if (want.length > 0) matched++;
      if (/\{\{[^}]*[\n\r\u2028\u2029][^]*\}\}/.test(value)) crossed++;
    }
    // The corpus cannot quietly shrink to a few easy cases.
    expect(seen.size).toBeGreaterThan(15_000);
    expect(matched).toBeGreaterThan(1_000);
    expect(crossed).toBeGreaterThan(1_000);
    expect([...doubleBraced("{{a.b}}".repeat(50_000))]).toEqual(Array(50_000).fill("a.b"));
  });

  it("reads in linear time the runs its former expression backtracked on", { timeout: 120_000 }, () => {
    const long: ((n: number) => string)[] = [(n) => "{{".repeat(n / 2), (n) => "{{{{a".repeat(n / 5), (n) => "{{".repeat(n / 2) + "\n}}"];
    // The bounded scaling check first: code that backtracks fails it
    // instead of hanging on the long inputs after it.
    for (const make of long) {
      expect(
        growsLinearly((n) => [...doubleBraced(make(n))], 2_500),
        make(10),
      ).toBe(true);
    }
    for (const make of long) expect([...doubleBraced(make(200_000))]).toEqual([]);
  });

  it("gives the first one before it reads on, so a caller that stops there reads no further", () => {
    // A string that counts what is looked up in it.
    class Counted extends String {
      lookups = 0;
      override indexOf(search: string, position?: number): number {
        this.lookups++;
        return super.indexOf(search, position);
      }
    }
    const value = new Counted("{{vault.KEY}}" + "{{x}}".repeat(10_000));
    const found = doubleBraced(value as unknown as string);
    expect(found.next()).toEqual({ value: "vault.KEY", done: false });
    expect(value.lookups).toBeLessThanOrEqual(2);
    expect([...found]).toHaveLength(10_000);
    expect(value.lookups).toBeGreaterThan(10_000);
  });
});

/**
 * Whether run's time grows about linearly with n: the best of five runs at
 * 8n takes at most 20 times the best at n (linear code takes about 8 times,
 * quadratic code about 64), times under a millisecond counted as one. A
 * pause on a busy machine can spoil one measurement, so it is taken up to
 * three times; quadratic code fails all three.
 */
function growsLinearly(run: (n: number) => void, n: number): boolean {
  const best = (size: number): number => {
    let min = Infinity;
    for (let k = 0; k < 5; k++) {
      const start = performance.now();
      run(size);
      min = Math.min(min, performance.now() - start);
    }
    return min;
  };
  run(n);
  for (let attempt = 0; attempt < 3; attempt++) {
    if (best(8 * n) <= 20 * Math.max(best(n), 1)) return true;
  }
  return false;
}

/** mulberry32: a seeded 32-bit generator (the same sequence on every run), giving a whole number below n. */
function seeded(seed: number): (n: number) => number {
  let a = seed >>> 0;
  return (n) => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) % n;
  };
}
