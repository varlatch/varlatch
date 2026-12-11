// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { isSendOnce, SEND_ONCE, VarlatchClient } from "../src/index.js";

/** The requests the SDK builds, checked against a recording fetch. */
function recorder(response: () => Response = () => new Response(JSON.stringify({ items: [], nextCursor: null }))) {
  const requests: { method: string; url: string; headers: Record<string, string>; body: unknown }[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    requests.push({
      method: init?.method ?? "GET",
      url: String(input),
      headers: { ...(init?.headers as Record<string, string> | undefined) },
      body: init?.body === undefined ? undefined : JSON.parse(String(init.body)),
    });
    return response();
  };
  return { requests, client: new VarlatchClient({ server: "https://v.example/", token: "vlt_cli_x", fetch: fetchImpl }) };
}

describe("invitations", () => {
  it("lists with status, limit, and cursor, and revokes by ID", async () => {
    const { requests, client } = recorder();
    await client.listInvitations("acme");
    await client.listInvitations("acme", { status: "all", limit: 20, cursor: "abc" });
    const revoking = recorder(() => new Response(null, { status: 204 }));
    await expect(revoking.client.revokeInvitation("acme", "sgr_1")).resolves.toBeUndefined();
    expect(requests.map((r) => [r.method, r.url])).toEqual([
      ["GET", "https://v.example/v1/organizations/acme/invitations"],
      ["GET", "https://v.example/v1/organizations/acme/invitations?status=all&limit=20&cursor=abc"],
    ]);
    expect(revoking.requests.map((r) => [r.method, r.url])).toEqual([
      ["DELETE", "https://v.example/v1/organizations/acme/invitations/sgr_1"],
    ]);
  });
});

describe("invitations into groups", () => {
  it("sends groups only when it names some", async () => {
    const created = { id: "sgr_1", token: "t", expiresAt: "2026-12-09T00:00:00.000Z" };
    const { requests, client } = recorder(() => new Response(JSON.stringify(created), { status: 201 }));
    await client.createInvitation("acme", { name: "Ada", role: "viewer", groups: ["grp_1", "grp_2"] });
    await client.createInvitation("acme", { name: "Bo", role: "member", groups: [] });
    await client.createInvitation("acme", { name: "Cy", role: "admin" });
    expect(requests.map((r) => [r.method, r.url, r.body])).toEqual([
      ["POST", "https://v.example/v1/organizations/acme/invitations", { name: "Ada", role: "viewer", groups: ["grp_1", "grp_2"] }],
      ["POST", "https://v.example/v1/organizations/acme/invitations", { name: "Bo", role: "member" }],
      ["POST", "https://v.example/v1/organizations/acme/invitations", { name: "Cy", role: "admin" }],
    ]);
  });
});

describe("organization rename", () => {
  it("patches the organization with its new name", async () => {
    const { requests, client } = recorder(() => new Response(JSON.stringify({ id: "org_1", slug: "acme", name: "Acme" })));
    await expect(client.renameOrganization("acme", "Acme")).resolves.toMatchObject({ slug: "acme", name: "Acme" });
    expect(requests).toMatchObject([
      { method: "PATCH", url: "https://v.example/v1/organizations/acme", body: { name: "Acme" } },
    ]);
  });
});

describe("whoami", () => {
  it("gets /v1/me with the client's credential and returns the caller", async () => {
    const caller = {
      identity: { id: "idn_1", name: "runner-macmini", kind: "service", email: null },
      organization: { id: "org_1", slug: "acme", name: "Acme", createdAt: "2026-10-01T00:00:00.000Z" },
      credential: { id: "crd_1", name: "desktop-runner", kind: "service", expiresAt: null },
      listener: "tailnet",
      tailnet: { recognized: true, tailnet: "example.ts.net", nodeId: "nRunner", nodeName: "macmini", tags: ["tag:desktop-runner"] },
    };
    const { requests, client } = recorder(() => new Response(JSON.stringify(caller)));
    await expect(client.whoami()).resolves.toEqual(caller);
    expect(requests).toMatchObject([
      { method: "GET", url: "https://v.example/v1/me", headers: { Authorization: "Bearer vlt_cli_x" }, body: undefined },
    ]);
  });
});

describe("machine credential issuance", () => {
  it("posts the name and the optional limits to the identity's credentials", async () => {
    const issued = { id: "crd_1", kind: "service", name: "backup job", token: "vlt_svc_x", expiresAt: null, maxUses: null };
    const { requests, client } = recorder(() => new Response(JSON.stringify(issued), { status: 201 }));
    await expect(client.issueMachineCredential("acme", "idn_1", { name: "backup job" })).resolves.toEqual(issued);
    await client.issueMachineCredential("acme", "idn 2", { name: "metrics", ttlSeconds: 600, maxUses: 5 });
    expect(requests).toMatchObject([
      { method: "POST", url: "https://v.example/v1/organizations/acme/identities/idn_1/credentials", body: { name: "backup job" } },
      { method: "POST", url: "https://v.example/v1/organizations/acme/identities/idn%202/credentials", body: { name: "metrics", ttlSeconds: 600, maxUses: 5 } },
    ]);
  });
});

describe("audit filters", () => {
  const filters = {
    decision: "deny",
    eventType: "value.*",
    actorIdentityId: "idn_1",
    projectId: "prj_1",
    environmentId: "env_1",
    item: "DB_URL",
    since: "2026-10-01T00:00:00+02:00",
    until: "2026-10-02T00:00:00Z",
  } as const;
  const query =
    "decision=deny&eventType=value.*&actorIdentityId=idn_1&projectId=prj_1&environmentId=env_1&item=DB_URL" +
    "&since=2026-10-01T00%3A00%3A00%2B02%3A00&until=2026-10-02T00%3A00%3A00Z";

  it("sends the filters with the listing, after limit and cursor, and stays compatible without them", async () => {
    const { requests, client } = recorder();
    await client.listAuditEvents("acme");
    await client.listAuditEvents("acme", { limit: 10, cursor: "c1" });
    await client.listAuditEvents("acme", { limit: 10, cursor: "c1", ...filters });
    expect(requests.map((r) => r.url)).toEqual([
      "https://v.example/v1/organizations/acme/audit-events",
      "https://v.example/v1/organizations/acme/audit-events?limit=10&cursor=c1",
      `https://v.example/v1/organizations/acme/audit-events?limit=10&cursor=c1&${query}`,
    ]);
  });

  it("sends the filters with the export", async () => {
    const { requests, client } = recorder(() => new Response('{"eventId":"evt_1"}\n'));
    await client.exportAuditEventsNdjson("acme");
    await client.exportAuditEventsNdjson("acme", filters);
    expect(requests.map((r) => r.url)).toEqual([
      "https://v.example/v1/organizations/acme/audit-events/export",
      `https://v.example/v1/organizations/acme/audit-events/export?${query}`,
    ]);
  });
});

describe("userAgent", () => {
  it("sends the User-Agent on every request when given, and none otherwise", async () => {
    const seen: (string | undefined)[] = [];
    const fetchImpl: typeof fetch = async (_input, init) => {
      seen.push((init?.headers as Record<string, string>)["User-Agent"]);
      return new Response("{}");
    };
    const ua = "varlatch-cli/0.14.0 (linux; x64)";
    const client = new VarlatchClient({ server: "https://v.example", token: "t", fetch: fetchImpl, userAgent: ua });
    await client.exchangeCliCredential();
    await client.meta();
    await client.exportAuditEventsNdjson("acme");
    await new VarlatchClient({ server: "https://v.example", fetch: fetchImpl }).meta();
    expect(seen).toEqual([ua, ua, ua, undefined]);
  });
});

describe("GitHub App", () => {
  it("builds each request on the Organization's github-app routes, and creates an App Connection by installation", async () => {
    const { requests, client } = recorder(() => new Response(JSON.stringify({})));
    await client.getGitHubApp("acme");
    await client.startGitHubAppRegistration("acme", { login: "acme-gh", type: "organization" });
    await client.completeGitHubAppRegistration("acme", { state: "s", code: "c" });
    await client.importGitHubApp("acme", { appId: 5254113, privateKey: "KEY" });
    await client.listGitHubAppInstallations("acme");
    await client.rotateGitHubAppKey("acme", { privateKey: "NEW", expectedVersion: 2 });
    await client.createAppConnection("acme", { installationId: 169698431, name: "GitHub (acme-gh)" });
    const removing = recorder(() => new Response(null, { status: 204 }));
    await expect(removing.client.removeGitHubApp("acme", "gha_1")).resolves.toBeUndefined();
    expect(requests.map((r) => [r.method, r.url, r.body])).toEqual([
      ["GET", "https://v.example/v1/organizations/acme/github-app", undefined],
      ["POST", "https://v.example/v1/organizations/acme/github-app/registrations", { account: { login: "acme-gh", type: "organization" } }],
      ["POST", "https://v.example/v1/organizations/acme/github-app/registrations/complete", { state: "s", code: "c" }],
      ["POST", "https://v.example/v1/organizations/acme/github-app/import", { appId: 5254113, privateKey: "KEY" }],
      ["GET", "https://v.example/v1/organizations/acme/github-app/installations", undefined],
      ["POST", "https://v.example/v1/organizations/acme/github-app/key", { privateKey: "NEW", expectedVersion: 2 }],
      [
        "POST",
        "https://v.example/v1/organizations/acme/platform-connections",
        { credentialKind: "github-app", installationId: 169698431, name: "GitHub (acme-gh)" },
      ],
    ]);
    expect(removing.requests.map((r) => [r.method, r.url])).toEqual([["DELETE", "https://v.example/v1/organizations/acme/github-app?appId=gha_1"]]);
  });
});

describe("credential expiry notice", () => {
  const header = { "Varlatch-Credential-Expires": "2026-11-12T08:00:00.000Z" };

  it("hands the header's value to onCredentialExpires, on success and on error responses", async () => {
    const seen: string[] = [];
    const responses = [
      new Response(JSON.stringify({ items: [], nextCursor: null }), { headers: header }),
      new Response(JSON.stringify({ error: { code: "PERMISSION_DENIED", message: "no", requestId: "r" } }), { status: 403, headers: header }),
      new Response(JSON.stringify({ items: [], nextCursor: null })),
    ];
    const client = new VarlatchClient({
      server: "https://v.example",
      token: "vlt_svc_x",
      fetch: async () => responses.shift()!,
      onCredentialExpires: (at) => seen.push(at),
    });
    await client.listOrganizations();
    await expect(client.listOrganizations()).rejects.toMatchObject({ status: 403 });
    await client.listOrganizations();
    expect(seen).toEqual(["2026-11-12T08:00:00.000Z", "2026-11-12T08:00:00.000Z"]);
  });
});

describe("GitHub App registration under a step-up (ADR-0054 amendment D)", () => {
  const approval = { id: "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", operation: "github_app.register" };
  const stepUp = () =>
    new Response(
      JSON.stringify({ error: { code: "STEP_UP_REQUIRED", message: "approve", requestId: "r", details: { approval, registrationId: "ghr_1" } } }),
      { status: 403 },
    );

  function client(onStepUp?: () => Promise<boolean>) {
    const requests: { method: string; url: string; headers: Record<string, string> }[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      requests.push({ method: init?.method ?? "GET", url, headers: { ...(init?.headers as Record<string, string> | undefined) } });
      if (url.endsWith("/registrations/complete")) return stepUp();
      return new Response(JSON.stringify({ outcome: "registered", app: { id: "gha_1" } }), { status: 201 });
    };
    return { requests, client: new VarlatchClient({ server: "https://v.example", token: "t", fetch: fetchImpl, ...(onStepUp ? { onStepUp } : {}) }) };
  }

  it("never repeats the callback: once approved, it attaches the registration with the approval", async () => {
    const { requests, client: c } = client(async () => true);
    await expect(c.completeGitHubAppRegistration("acme", { state: "s", code: "c" })).resolves.toMatchObject({ outcome: "registered" });
    expect(requests.map((r) => [r.method, r.url, r.headers["Varlatch-Approval"] ?? null])).toEqual([
      ["POST", "https://v.example/v1/organizations/acme/github-app/registrations/complete", null],
      ["POST", "https://v.example/v1/organizations/acme/github-app/registrations/ghr_1/attach", approval.id],
    ]);
  });

  it("surfaces STEP_UP_REQUIRED, naming the registration, when the approval is not given", async () => {
    const { requests, client: c } = client(async () => false);
    await expect(c.completeGitHubAppRegistration("acme", { state: "s", code: "c" })).rejects.toMatchObject({
      code: "STEP_UP_REQUIRED",
      details: { registrationId: "ghr_1" },
    });
    expect(requests).toHaveLength(1);
  });

  it("attaches and discards on the registration's routes", async () => {
    const { requests, client: c } = client();
    await c.attachGitHubAppRegistration("acme", "ghr_1");
    await c.discardGitHubAppRegistration("acme", "ghr_1");
    expect(requests.map((r) => [r.method, r.url])).toEqual([
      ["POST", "https://v.example/v1/organizations/acme/github-app/registrations/ghr_1/attach"],
      ["DELETE", "https://v.example/v1/organizations/acme/github-app/registrations/ghr_1"],
    ]);
  });
});

describe("an export whose read went stale under its approval (ADR-0054 amendment C)", () => {
  const error = (status: number, code: string, details: Record<string, unknown>) =>
    new Response(JSON.stringify({ error: { code, message: code, requestId: "req_1", details } }), { status });
  const approval = { id: "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", operation: "secret.export" };
  const disclosed = () => new Response(JSON.stringify({ items: [{ name: "API_KEY", versionId: "ver_2", value: "v" }], withheld: [] }));
  const scripted = (answers: (() => Response)[]) => {
    const requests: Record<string, string>[] = [];
    const fetchImpl: typeof fetch = async (_input, init) => {
      requests.push({ ...(init?.headers as Record<string, string> | undefined) });
      return answers.shift()!();
    };
    const client = new VarlatchClient({ server: "https://v.example", token: "vlt_x", fetch: fetchImpl, onStepUp: async () => true });
    return { requests, client };
  };
  const stale = () => error(409, "STATE_CHANGED", { reason: "stale-capture", approvalId: approval.id });

  it("repeats the request with the same approval, which reads afresh", async () => {
    const { requests, client } = scripted([() => error(403, "STEP_UP_REQUIRED", { approval }), stale, disclosed]);
    await expect(client.discloseSecrets("acme", "api", "dev", { items: ["API_KEY"], purpose: "export" })).resolves.toMatchObject({ items: [{ name: "API_KEY" }] });
    expect(requests.map((h) => h["Varlatch-Approval"] ?? null)).toEqual([null, approval.id, approval.id]);
  });

  it("gives up after two repeats, and never repeats another STATE_CHANGED or a request without an approval", async () => {
    const twice = scripted([() => error(403, "STEP_UP_REQUIRED", { approval }), stale, stale, stale]);
    await expect(twice.client.discloseSecrets("acme", "api", "dev", { items: ["API_KEY"], purpose: "export" })).rejects.toMatchObject({ code: "STATE_CHANGED" });
    expect(twice.requests).toHaveLength(4);
    const other = scripted([() => error(403, "STEP_UP_REQUIRED", { approval }), () => error(409, "STATE_CHANGED", {})]);
    await expect(other.client.discloseSecrets("acme", "api", "dev", { items: ["API_KEY"], purpose: "export" })).rejects.toMatchObject({ code: "STATE_CHANGED" });
    expect(other.requests).toHaveLength(2);
    const plain = scripted([stale]);
    await expect(plain.client.discloseSecrets("acme", "api", "dev", { items: ["API_KEY"] })).rejects.toMatchObject({ code: "STATE_CHANGED" });
    expect(plain.requests).toHaveLength(1);
  });
});

describe("a web upgrade's read credential on a hosted-only installation (ADR-0040)", () => {
  const approval = { id: "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", operation: "installation.upgrade" };
  const stepUp = () =>
    new Response(JSON.stringify({ error: { code: "STEP_UP_REQUIRED", message: "approve", requestId: "r", details: { approval } } }), { status: 403 });
  const filed = () => new Response(JSON.stringify({ request: null, state: "waiting" }), { status: 201 });
  const scripted = (answers: (() => Response)[], approve: boolean) => {
    const requests: { headers: Record<string, string>; body: Record<string, unknown> }[] = [];
    const fetchImpl: typeof fetch = async (_input, init) => {
      requests.push({ headers: { ...(init?.headers as Record<string, string> | undefined) }, body: JSON.parse(String(init?.body)) });
      return answers.shift()!();
    };
    return { requests, client: new VarlatchClient({ server: "https://v.example", token: "t", fetch: fetchImpl, onStepUp: async () => approve }) };
  };
  const TOKEN = ["vlbt", "y".repeat(40)].join("_");

  it("sends it once, with the approved request only, and reads it only then", async () => {
    const { requests, client } = scripted([stepUp, filed], true);
    let reads = 0;
    await client.requestUpgradeWithReadCredential("0.52.0", "upr_" + "a".repeat(26), () => (reads++, { kind: "token", value: TOKEN }));
    expect(reads).toBe(1);
    expect(requests).toHaveLength(2);
    expect(requests[0]!.headers["Varlatch-Approval"]).toBeUndefined();
    expect(requests[0]!.body).toEqual({ version: "0.52.0", requestId: "upr_" + "a".repeat(26) });
    expect(requests[1]!.headers["Varlatch-Approval"]).toBe(approval.id);
    expect(requests[1]!.body.readCredential).toEqual({ kind: "token", value: TOKEN });
  });

  it("never sends it when the step-up is not given, nor repeats it after a refusal", async () => {
    const refused = scripted([stepUp], false);
    let reads = 0;
    await expect(refused.client.requestUpgradeWithReadCredential("0.52.0", "upr_" + "a".repeat(26), () => (reads++, { kind: "key", value: "{}" }))).rejects.toMatchObject({
      code: "STEP_UP_REQUIRED",
    });
    expect(reads).toBe(0);
    expect(refused.requests).toHaveLength(1);
    const maintenance = () =>
      new Response(JSON.stringify({ error: { code: "MAINTENANCE", message: "m", requestId: "r" } }), { status: 503, headers: { "Retry-After": "0" } });
    const once = scripted([stepUp, maintenance, filed], true);
    await expect(once.client.requestUpgradeWithReadCredential("0.52.0", "upr_" + "a".repeat(26), () => ({ kind: "token", value: TOKEN }))).rejects.toMatchObject({
      code: "MAINTENANCE",
    });
    expect(once.requests.filter((r) => r.body.readCredential !== undefined)).toHaveLength(1);
  });

  it("marks the request that carries it SEND_ONCE, and no other", async () => {
    const marks: boolean[] = [];
    const answers = [stepUp, filed];
    const fetchImpl: typeof fetch = async (_input, init) => {
      marks.push(isSendOnce(init));
      return answers.shift()!();
    };
    const client = new VarlatchClient({ server: "https://v.example", token: "t", fetch: fetchImpl, onStepUp: async () => true });
    await client.requestUpgradeWithReadCredential("0.52.0", "upr_" + "a".repeat(26), () => ({ kind: "token", value: TOKEN }));
    expect(marks).toEqual([false, true]);
    expect(SEND_ONCE).toBe(Symbol.for("varlatch.sdk.sendOnce"));
    expect(isSendOnce(undefined)).toBe(false);
    expect(isSendOnce({ method: "POST" })).toBe(false);
  });
});

describe("a request that sends something follows no redirect", () => {
  const approval = { id: "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", operation: "installation.upgrade" };
  const stepUp = () =>
    new Response(JSON.stringify({ error: { code: "STEP_UP_REQUIRED", message: "approve", requestId: "r", details: { approval } } }), { status: 403 });
  const TOKEN = ["vlbt", "z".repeat(40)].join("_");
  const requestId = "upr_" + "b".repeat(26);

  it("asks fetch for redirect: error on the read credential's request, and refuses a 307/308 handed back without a second request", async () => {
    for (const status of [307, 308]) {
      const inits: RequestInit[] = [];
      const answers = [stepUp, () => new Response(null, { status, headers: { Location: "https://elsewhere.example/v1/installation/upgrade-request" } })];
      const fetchImpl: typeof fetch = async (_input, init) => {
        inits.push(init ?? {});
        return answers.shift()!();
      };
      const client = new VarlatchClient({ server: "https://v.example", token: "t", fetch: fetchImpl, onStepUp: async () => true });
      await expect(client.requestUpgradeWithReadCredential("0.52.0", requestId, () => ({ kind: "token", value: TOKEN }))).rejects.toMatchObject({
        name: "RedirectRefusedError",
        status,
        location: "https://elsewhere.example/v1/installation/upgrade-request",
      });
      expect(inits).toHaveLength(2);
      expect(inits.every((i) => i.redirect === "error")).toBe(true);
      expect(String(inits[1]!.body)).toContain(TOKEN);
    }
  });

  it("asks for redirect: error on every request with a method that sends, and leaves reads alone", async () => {
    const inits: RequestInit[] = [];
    const fetchImpl: typeof fetch = async (_input, init) => {
      inits.push(init ?? {});
      return new Response(JSON.stringify({}), { status: 200 });
    };
    const client = new VarlatchClient({ server: "https://v.example", token: "t", fetch: fetchImpl });
    await client.requestUpgrade("0.52.0", requestId);
    await client.cancelUpgradeRequest(requestId);
    await client.getUpgradeRequest();
    expect(inits.map((i) => [i.method, i.redirect])).toEqual([
      ["POST", "error"],
      ["POST", "error"],
      ["GET", undefined],
    ]);
  });

  it("sends nothing to the second origin through a real fetch", async () => {
    const http = await import("node:http");
    const listen = (handler: Parameters<typeof http.createServer>[1]) =>
      new Promise<{ server: import("node:http").Server; origin: string }>((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, "127.0.0.1", () => {
          const addr = server.address() as import("node:net").AddressInfo;
          resolve({ server, origin: `http://127.0.0.1:${addr.port}` });
        });
      });
    // Only a request with a body counts at the second origin (a local
    // port prober may GET a new port).
    const second: string[] = [];
    const b = await listen((req, res) => {
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        if (req.method !== "GET") second.push(`${req.method} ${body}`);
        res.writeHead(201, { "Content-Type": "application/json" }).end(JSON.stringify({ request: null, state: "waiting" }));
      });
    });
    let status = 307;
    let first = 0;
    const a = await listen((req, res) => {
      req.resume();
      req.on("end", () => {
        first++;
        if (req.headers["varlatch-approval"] === undefined) {
          res.writeHead(403, { "Content-Type": "application/json" }).end(JSON.stringify({ error: { code: "STEP_UP_REQUIRED", message: "approve", requestId: "r", details: { approval } } }));
          return;
        }
        res.writeHead(status, { Location: `${b.origin}/v1/installation/upgrade-request` }).end();
      });
    });
    try {
      for (status of [307, 308]) {
        first = 0;
        const client = new VarlatchClient({ server: a.origin, token: "t", onStepUp: async () => true });
        await expect(client.requestUpgradeWithReadCredential("0.52.0", requestId, () => ({ kind: "token", value: TOKEN }))).rejects.toBeInstanceOf(Error);
        expect(first).toBe(2);
      }
      expect(second).toEqual([]);
    } finally {
      a.server.close();
      b.server.close();
    }
  });
});

describe("the caller's own permissions", () => {
  it("passes the abort signal to the request", async () => {
    const inits: (RequestInit | undefined)[] = [];
    const client = new VarlatchClient({
      server: "https://v.example/",
      token: "vlt_cli_x",
      fetch: async (_input, init) => {
        inits.push(init);
        return new Response(JSON.stringify({ organizationId: "org_1", role: "member", actions: [] }));
      },
    });
    const signal = new AbortController().signal;
    await client.myOrganizationPermissions("acme", { signal });
    await client.myOrganizationPermissions("acme");
    expect(inits[0]).toMatchObject({ method: "GET", signal });
    expect(inits[1]?.signal).toBeUndefined();
  });
});

describe("moving an app in", () => {
  it("plans, reads back, and manages import allowances on the documented routes", async () => {
    const { requests, client } = recorder(() => new Response(JSON.stringify({ items: [], nextCursor: null }), { status: 200 }));
    await client.planMove("acme", "api", { connectionId: "pcn_1", applicationUuid: "app1", environmentName: "prod", environmentTier: "production" });
    await client.planMove("acme", "api", { allowanceId: "sia_1" });
    await client.getMove("acme", "api", "smv_1");
    await client.listProjectImportAllowances("acme", "api");
    await client.listConnectionImportAllowances("acme", "pcn_1");
    await client.createImportAllowance("acme", "api", { connectionId: "pcn_1", applicationUuid: "app1", environmentName: "prod", environmentTier: "production" });
    await client.revokeImportAllowance("acme", "api", "sia_1");
    expect(requests.map((r) => [r.method, r.url, r.body])).toEqual([
      ["POST", "https://v.example/v1/organizations/acme/projects/api/moves", { connectionId: "pcn_1", applicationUuid: "app1", environmentName: "prod", environmentTier: "production" }],
      ["POST", "https://v.example/v1/organizations/acme/projects/api/moves", { allowanceId: "sia_1" }],
      ["GET", "https://v.example/v1/organizations/acme/projects/api/moves/smv_1", undefined],
      ["GET", "https://v.example/v1/organizations/acme/projects/api/import-allowances", undefined],
      ["GET", "https://v.example/v1/organizations/acme/platform-connections/pcn_1/import-allowances", undefined],
      ["POST", "https://v.example/v1/organizations/acme/projects/api/import-allowances", { connectionId: "pcn_1", applicationUuid: "app1", environmentName: "prod", environmentTier: "production" }],
      ["POST", "https://v.example/v1/organizations/acme/projects/api/import-allowances/sia_1/revoke", undefined],
    ]);
  });

  it("lists moves a page at a time, and hands over, undoes, removes and discards on the documented routes", async () => {
    const { requests, client } = recorder(() => new Response(JSON.stringify({ items: [], nextCursor: null }), { status: 200 }));
    await client.listMoves("acme", "api");
    await client.listMoves("acme", "api", { limit: 20, cursor: "c 1" });
    await client.handoverMove("acme", "api", "smv_1");
    await client.undoMove("acme", "api", "smv_1");
    await client.removeMoveEnvironment("acme", "api", "smv_1");
    await client.discardMove("acme", "api", "smv/2");
    expect(requests.map((r) => [r.method, r.url, r.body])).toEqual([
      ["GET", "https://v.example/v1/organizations/acme/projects/api/moves", undefined],
      ["GET", "https://v.example/v1/organizations/acme/projects/api/moves?limit=20&cursor=c+1", undefined],
      ["POST", "https://v.example/v1/organizations/acme/projects/api/moves/smv_1/handover", undefined],
      ["POST", "https://v.example/v1/organizations/acme/projects/api/moves/smv_1/undo", undefined],
      ["POST", "https://v.example/v1/organizations/acme/projects/api/moves/smv_1/remove-environment", undefined],
      ["POST", "https://v.example/v1/organizations/acme/projects/api/moves/smv%2F2/discard", undefined],
    ]);
  });
});
