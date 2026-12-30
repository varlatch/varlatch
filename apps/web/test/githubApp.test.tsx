// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { flush } from "./harness";
import { VarlatchApiError } from "@varlatch/sdk";
import type { GitHubApp, PlatformConnection, SyncTarget } from "@varlatch/protocol";

/**
 * The dashboard's GitHub App (ADR-0047 implementation step 5): register it
 * through GitHub's manifest flow, finish the registration where GitHub sends
 * the browser back (registered, refused, failed, expired), import one,
 * connect an installation, rotate the key, and remove the App. App
 * Connections lead to key rotation, not to a credential replacement.
 */

const fake = vi.hoisted(() => ({
  api: {} as Record<string, (...args: never[]) => unknown>,
  toasts: [] as { kind: string; title: string; description?: string }[],
  confirmed: [] as unknown[],
  // Leave a confirmation open (as a person reading it would) instead of answering yes.
  hold: false,
  dismissed: 0,
}));
vi.hoisted(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("window", { setInterval: globalThis.setInterval.bind(globalThis), clearInterval: globalThis.clearInterval.bind(globalThis), open: () => null });
});
vi.mock("../src/lib/session", () => ({ useSession: () => ({ api: fake.api }) }));
vi.mock("../src/components/Toast", () => ({
  useToast: () => ({
    success: (title: string, o?: { description?: string }) => fake.toasts.push({ kind: "success", title, ...(o?.description ? { description: o.description } : {}) }),
    error: (title: string, o?: { description?: string }) => fake.toasts.push({ kind: "error", title, ...(o?.description ? { description: o.description } : {}) }),
  }),
}));
vi.mock("../src/components/Dialog", () => ({
  Dialog: ({ children, footer }: { children: React.ReactNode; footer?: React.ReactNode }) => (
    <div>
      {children}
      {footer}
    </div>
  ),
  useConfirm: () => (o: { signal?: AbortSignal }) => {
    fake.confirmed.push(o);
    if (!fake.hold) return Promise.resolve(true);
    return new Promise<boolean>((resolve) =>
      o.signal?.addEventListener("abort", () => {
        fake.dismissed += 1;
        resolve(false);
      }),
    );
  },
}));
vi.mock("../src/features/projects/hooks", () => ({ useOrgName: () => "Acme", useMeta: () => ({ data: undefined }), keys: {} }));

import {
  ConnectInstallationDialog,
  DiscardOutcome,
  GitHubAppCallbackPage,
  GitHubAppPanel,
  ImportAppDialog,
  RegisterAppDialog,
  RotateKeyDialog,
  appSettingsUrl,
} from "../src/features/sync/GitHubApp";
import { ConnectionCard } from "../src/features/sync/ConnectionsPage";

const APP: GitHubApp = {
  id: "gha_1",
  organizationId: "org_1",
  githubAppId: 5254113,
  slug: "varlatch-acme",
  clientId: "Iv23li",
  owner: { login: "acme-gh", id: 1009, type: "organization" },
  htmlUrl: "https://github.com/apps/varlatch-acme",
  version: 3,
  createdAt: "2026-10-09T00:00:00Z",
  updatedAt: null,
};
const appConnection: PlatformConnection = {
  id: "pcn_app",
  organizationId: "org_1",
  platform: "github-actions",
  baseIdentity: "acme-gh",
  name: "GitHub (acme-gh)",
  createdAt: "2026-10-09T00:00:00Z",
  version: 1,
  updatedAt: null,
  credentialExpiresAt: null,
  credentialExpirySeenAt: null,
  credentialKind: "github-app",
  githubAppId: "gha_1",
  installationId: 169698431,
};
const notFound = () => new VarlatchApiError(404, { code: "RESOURCE_NOT_FOUND", message: "This Organization has no GitHub App", requestId: "req_1" });
const deferred = <T,>() => {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
};

let root: ReactTestRenderer;
let client: QueryClient;
const submitted: string[] = [];
async function mount(element: React.ReactElement, path = "/") {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await act(async () => {
    root = create(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}>{element}</MemoryRouter>
      </QueryClientProvider>,
      // The manifest form's submit(), as the browser would post it to GitHub.
      { createNodeMock: (el) => (el.type === "form" ? { submit: () => submitted.push(String(el.props.action)) } : null) },
    );
  });
}
// A few ticks: a query that starts after another settles (the App check after a refused completion) needs more than one.
const settle = () => flush(4);
beforeEach(() => {
  fake.api = {};
  fake.toasts = [];
  fake.confirmed = [];
  fake.hold = false;
  fake.dismissed = 0;
  submitted.length = 0;
});
afterEach(async () => {
  await act(async () => root?.unmount());
});
const all = (id: string) => root.root.findAll((n) => typeof n.type === "string" && n.props["data-testid"] === id);
const byTestId = (id: string): ReactTestInstance => {
  const found = all(id);
  if (found.length !== 1) throw new Error(`${found.length} elements with data-testid ${id}`);
  return found[0]!;
};
const text = (node: ReactTestInstance | string): string =>
  typeof node === "string" ? node : node.children.map((c) => text(c as ReactTestInstance | string)).join("");
const click = (id: string) => act(async () => byTestId(id).props.onClick());
const type = (id: string, value: string) => act(async () => byTestId(id).props.onChange({ target: { value } }));
const menuItem = (id: string) => root.root.findAll((n) => Array.isArray(n.props.items)).flatMap((n) => n.props.items as { "data-testid"?: string; onSelect: () => void }[]).find((i) => i["data-testid"] === id)!;

/** The Connections page after Add connection chose the App: the choice is handed on once. */
function Adding({ done }: { done: () => void }) {
  const [adding, setAdding] = React.useState(true);
  return (
    <GitHubAppPanel
      org="acme"
      connections={[]}
      targets={[]}
      envs={new Map()}
      onChanged={() => {}}
      rotating={false}
      onRotate={() => {}}
      onRotateDone={() => {}}
      adding={adding}
      onAddingDone={() => {
        setAdding(false);
        done();
      }}
    />
  );
}

describe("the GitHub App panel", () => {
  it("shows nothing without an App, until Add connection chooses one: then it creates it, or takes an existing one", async () => {
    fake.api.getGitHubApp = async () => {
      throw notFound();
    };
    const done = vi.fn();
    await mount(<GitHubAppPanel org="acme" connections={[]} targets={[]} envs={new Map()} onChanged={() => {}} rotating={false} onRotate={() => {}} onRotateDone={() => {}} />);
    await settle();
    expect(all("github-app-panel")).toHaveLength(0);
    expect(all("github-app-continue")).toHaveLength(0);
    await mount(<Adding done={done} />);
    await settle();
    expect(all("github-app-continue")).toHaveLength(1);
    expect(done).toHaveBeenCalled();
    await click("github-app-import");
    expect(all("github-app-continue")).toHaveLength(0);
    expect(all("github-app-import-submit")).toHaveLength(1);
  });

  it("says so when the App cannot be loaded, and opens nothing by itself once it can", async () => {
    let fails = true;
    fake.api.getGitHubApp = async () => {
      if (fails) throw new VarlatchApiError(500, { code: "INTERNAL", message: "down", requestId: "r" });
      return APP;
    };
    const done = vi.fn();
    await mount(<Adding done={done} />);
    await settle();
    expect(done).toHaveBeenCalled();
    expect(fake.toasts.at(-1)).toMatchObject({ kind: "error", title: "Could not load the GitHub App" });
    fails = false;
    await click("github-app-reload");
    await settle();
    expect(all("github-app-panel")).toHaveLength(1);
    expect(all("github-app-connect-submit")).toHaveLength(0);
  });

  it("goes on to choosing an account when Add connection chooses the App there already is", async () => {
    fake.api.getGitHubApp = async () => APP;
    fake.api.listGitHubAppInstallations = (async () => ({ check: { status: "ok", where: "connection", message: "ok" }, items: [], truncated: false })) as never;
    await mount(<Adding done={() => {}} />);
    await settle();
    expect(all("github-app-connect-submit")).toHaveLength(1);
    expect(all("github-app-continue")).toHaveLength(0);
  });

  it("shows the App, how many installations are connected, and connects another", async () => {
    fake.api.getGitHubApp = async () => APP;
    await mount(<GitHubAppPanel org="acme" connections={[appConnection]} targets={[]} envs={new Map()} onChanged={() => {}} rotating={false} onRotate={() => {}} onRotateDone={() => {}} />);
    await settle();
    expect(text(byTestId("github-app-summary"))).toBe("varlatch-acme on acme-gh · 1 account connected");
    expect(all("github-app-connect")).toHaveLength(1);
  });

  it("removes the App after saying what it revokes, and that the App stays on GitHub", async () => {
    fake.api.getGitHubApp = async () => APP;
    const removed: string[][] = [];
    fake.api.removeGitHubApp = (async (org: string, appId: string) => {
      removed.push([org, appId]);
    }) as never;
    const target = { id: "snt_1", connectionId: "pcn_app", environmentId: "env_1" } as SyncTarget;
    await mount(<GitHubAppPanel org="acme" connections={[appConnection]} targets={[target]} envs={new Map()} onChanged={() => {}} rotating={false} onRotate={() => {}} onRotateDone={() => {}} />);
    await settle();
    await act(async () => menuItem("github-app-remove").onSelect());
    await settle();
    expect(removed).toEqual([["acme", "gha_1"]]);
    const asked = fake.confirmed[0] as { description: string; consequences: { text: string }[] };
    expect(asked.description).toContain("The App itself stays on GitHub");
    expect(asked.consequences.map((c) => c.text)).toEqual([
      "1 connection revoked: GitHub (acme-gh)",
      "1 integration stops pushing until pointed at another connection.",
    ]);
    expect(fake.toasts[0]).toMatchObject({ kind: "success", title: "GitHub App removed" });
  });
});

describe("the GitHub App panel when a list it reads is not known", () => {
  const target = { id: "snt_1", connectionId: "pcn_app", environmentId: "env_1" } as SyncTarget;
  const panel = (props: { connections: PlatformConnection[]; connectionsKnown?: boolean; targets: SyncTarget[]; targetsKnown?: boolean }) => (
    <GitHubAppPanel org="acme" envs={new Map()} onChanged={() => {}} rotating={false} onRotate={() => {}} onRotateDone={() => {}} {...props} />
  );
  const removing = async () => {
    fake.api.removeGitHubApp = (async () => {}) as never;
    await act(async () => menuItem("github-app-remove").onSelect());
    await settle();
    return (fake.confirmed[0] as { consequences: { text: string }[] }).consequences.map((c) => c.text);
  };

  it("does not count the integrations that stop when they could not be checked", async () => {
    fake.api.getGitHubApp = async () => APP;
    await mount(panel({ connections: [appConnection], targets: [], targetsKnown: false }));
    await settle();
    expect(await removing()).toEqual([
      "1 connection revoked: GitHub (acme-gh)",
      "Varlatch could not check which integrations stop pushing.",
    ]);
  });

  it("claims no connection and no installation when the connections could not be checked", async () => {
    fake.api.getGitHubApp = async () => APP;
    await mount(panel({ connections: [], connectionsKnown: false, targets: [target] }));
    await settle();
    expect(text(byTestId("github-app-summary"))).toBe("varlatch-acme on acme-gh");
    expect(await removing()).toEqual([
      "Varlatch could not check which connections use this App.",
      "Varlatch could not check which integrations stop pushing.",
    ]);
  });

  it("does not count the integrations a key rotation re-authorizes when they could not be checked", async () => {
    fake.api.getGitHubApp = async () => APP;
    await mount(
      <GitHubAppPanel org="acme" connections={[appConnection]} targets={[]} targetsKnown={false} envs={new Map()} onChanged={() => {}} rotating onRotate={() => {}} onRotateDone={() => {}} />,
    );
    await settle();
    expect(all("github-app-rotate-targets-unknown")).toHaveLength(1);
    expect(text(byTestId("github-app-rotate-scope"))).not.toContain("0 integrations");
  });
});

describe("an open Remove App confirmation", () => {
  const INSTALLATIONS = {
    check: { status: "ok", where: "connection", message: "listed" },
    items: [{ installationId: 169698431, account: { login: "acme-gh", id: 1, type: "organization" }, repositorySelection: "selected", suspended: false }],
    truncated: false,
  };
  function Host({ shown, connectionsKnown, targetsKnown }: { shown: boolean; connectionsKnown: boolean; targetsKnown: boolean }) {
    return shown ? (
      <GitHubAppPanel
        org="acme"
        connections={connectionsKnown ? [appConnection] : []}
        connectionsKnown={connectionsKnown}
        targets={[]}
        targetsKnown={targetsKnown}
        envs={new Map()}
        onChanged={() => {}}
        rotating={false}
        onRotate={() => {}}
        onRotateDone={() => {}}
      />
    ) : null;
  }
  const host = (props: { shown: boolean; connectionsKnown: boolean; targetsKnown: boolean }) => (
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Host {...props} />
      </MemoryRouter>
    </QueryClientProvider>
  );
  const openRemove = async () => {
    fake.api.getGitHubApp = async () => APP;
    fake.hold = true;
    await mount(<Host shown connectionsKnown targetsKnown />);
    await settle();
    await act(async () => menuItem("github-app-remove").onSelect());
    expect(fake.confirmed).toHaveLength(1);
    expect(fake.dismissed).toBe(0);
  };

  const openRemoveWith = async (known: { connectionsKnown: boolean; targetsKnown: boolean }) => {
    fake.api.getGitHubApp = async () => APP;
    fake.hold = true;
    await mount(<Host shown {...known} />);
    await settle();
    await act(async () => menuItem("github-app-remove").onSelect());
    expect(fake.dismissed).toBe(0);
  };

  it("closes when the connections are refused although the integrations were already unknown when it opened", async () => {
    await openRemoveWith({ connectionsKnown: true, targetsKnown: false });
    await act(async () => root.update(host({ shown: true, connectionsKnown: false, targetsKnown: false })));
    expect(fake.dismissed).toBe(1);
  });

  it("closes when the integrations are refused although the connections were already unknown when it opened", async () => {
    await openRemoveWith({ connectionsKnown: false, targetsKnown: true });
    await act(async () => root.update(host({ shown: true, connectionsKnown: false, targetsKnown: false })));
    expect(fake.dismissed).toBe(1);
  });

  it("closes when the panel goes away (the Connections list was refused)", async () => {
    await openRemove();
    await act(async () => root.update(host({ shown: false, connectionsKnown: true, targetsKnown: true })));
    expect(fake.dismissed).toBe(1);
  });

  it("closes when the connections stop being known", async () => {
    await openRemove();
    await act(async () => root.update(host({ shown: true, connectionsKnown: false, targetsKnown: true })));
    expect(fake.dismissed).toBe(1);
  });

  it("closes when the integrations stop being known", async () => {
    await openRemove();
    await act(async () => root.update(host({ shown: true, connectionsKnown: true, targetsKnown: false })));
    expect(fake.dismissed).toBe(1);
  });

  it("does not prompt for a first installation when the connections could not be checked", async () => {
    fake.api.getGitHubApp = async () => APP;
    await mount(<Host shown connectionsKnown={false} targetsKnown />);
    await settle();
    expect(JSON.stringify(root.toJSON())).not.toContain("Install the App on GitHub");
  });

  it("still prompts for a first installation when it is known that none is connected", async () => {
    fake.api.getGitHubApp = async () => APP;
    await mount(
      <GitHubAppPanel org="acme" connections={[]} targets={[]} envs={new Map()} onChanged={() => {}} rotating={false} onRotate={() => {}} onRotateDone={() => {}} />,
    );
    await settle();
    expect(JSON.stringify(root.toJSON())).toContain("Install the App on GitHub");
  });

  it("does not mark installations as unconnected when the connections could not be checked, and says so", async () => {
    fake.api.listGitHubAppInstallations = async () => INSTALLATIONS;
    await mount(<ConnectInstallationDialog org="acme" app={APP} connections={[]} connectionsKnown={false} onClose={() => {}} onCreated={() => {}} />);
    await settle();
    expect(all("github-app-installations-unchecked")).toHaveLength(1);
  });

  it("says what to do when every account is connected already, and not while that is unknown", async () => {
    fake.api.listGitHubAppInstallations = async () => INSTALLATIONS;
    await mount(<ConnectInstallationDialog org="acme" app={APP} connections={[appConnection]} onClose={() => {}} onCreated={() => {}} />);
    await settle();
    expect(all("github-app-all-connected")).toHaveLength(1);
    await mount(<ConnectInstallationDialog org="acme" app={APP} connections={[appConnection]} connectionsKnown={false} onClose={() => {}} onCreated={() => {}} />);
    await settle();
    expect(all("github-app-all-connected")).toEqual([]);
  });

  it("says nothing extra when the connections are known", async () => {
    fake.api.listGitHubAppInstallations = async () => INSTALLATIONS;
    await mount(<ConnectInstallationDialog org="acme" app={APP} connections={[]} onClose={() => {}} onCreated={() => {}} />);
    await settle();
    expect(all("github-app-installations-unchecked")).toEqual([]);
  });
});

describe("removing an App that was replaced meanwhile", () => {
  it("says so and removes nothing", async () => {
    fake.api.getGitHubApp = async () => APP;
    fake.api.removeGitHubApp = (async () => {
      throw new VarlatchApiError(409, { code: "STATE_CHANGED", message: "changed", requestId: "r" });
    }) as never;
    await mount(<GitHubAppPanel org="acme" connections={[appConnection]} targets={[]} envs={new Map()} onChanged={() => {}} rotating={false} onRotate={() => {}} onRotateDone={() => {}} />);
    await settle();
    await act(async () => menuItem("github-app-remove").onSelect());
    await settle();
    expect(fake.toasts).toEqual([{ kind: "error", title: "The GitHub App changed", description: expect.stringContaining("Nothing was removed") }]);
  });
});

describe("registering through GitHub's manifest flow", () => {
  it("starts the registration for the account named, then posts the manifest to GitHub", async () => {
    const calls: unknown[] = [];
    fake.api.startGitHubAppRegistration = (async (org: string, account: unknown) => {
      calls.push([org, account]);
      return {
        state: "s1",
        action: "https://github.com/organizations/acme-gh/settings/apps/new?state=s1",
        manifest: { name: "Varlatch acme", public: false },
        account,
        expiresAt: "2026-10-10T01:00:00Z",
      };
    }) as never;
    await mount(<RegisterAppDialog org="acme" onClose={() => {}} />);
    expect(text(byTestId("github-app-owner-note"))).toContain("offers to create the App for your own account, stop there");
    await type("github-app-login", " acme-gh ");
    await click("github-app-continue");
    await settle();
    expect(calls).toEqual([["acme", { login: "acme-gh", type: "organization" }]]);
    const form = byTestId("github-app-manifest-form");
    expect(form.props).toMatchObject({ method: "post", action: "https://github.com/organizations/acme-gh/settings/apps/new?state=s1" });
    const input = form.findByType("input");
    expect(input.props).toMatchObject({ type: "hidden", name: "manifest", value: JSON.stringify({ name: "Varlatch acme", public: false }) });
    expect(submitted).toEqual(["https://github.com/organizations/acme-gh/settings/apps/new?state=s1"]);
  });

  it("registers on a personal account too, without the organization note", async () => {
    const calls: unknown[] = [];
    fake.api.startGitHubAppRegistration = (async (_org: string, account: unknown) => {
      calls.push(account);
      return { state: "s", action: "https://github.com/settings/apps/new?state=s", manifest: {}, account, expiresAt: "" };
    }) as never;
    await mount(<RegisterAppDialog org="acme" onClose={() => {}} />);
    await click("github-app-type-user");
    expect(all("github-app-owner-note")).toHaveLength(0);
    await type("github-app-login", "jeremy");
    await click("github-app-continue");
    await settle();
    expect(calls).toEqual([{ login: "jeremy", type: "user" }]);
  });
});

describe("where GitHub sends the browser back", () => {
  const callback = (query: string) =>
    mount(
      // StrictMode runs effects twice in development: the state is single-use, so completion must run once.
      <React.StrictMode>
        <Routes>
          <Route path="/o/:org/connections/github-app" element={<GitHubAppCallbackPage />} />
        </Routes>
      </React.StrictMode>,
      `/o/acme/connections/github-app${query}`,
    );
  const status = () => byTestId("github-app-callback").props["data-status"];

  it("completes once with the state and code, and says to install the App next", async () => {
    const calls: unknown[] = [];
    fake.api.completeGitHubAppRegistration = (async (org: string, input: unknown) => {
      calls.push([org, input]);
      return { outcome: "registered", app: APP };
    }) as never;
    await callback("?code=c1&state=s1");
    await settle();
    expect(calls).toEqual([["acme", { state: "s1", code: "c1" }]]);
    expect(status()).toBe("registered");
    expect(byTestId("github-app-install").props.href).toBe("https://github.com/apps/varlatch-acme/installations/new");
  });

  it("explains an App GitHub created on the person's own account, and where to delete it", async () => {
    fake.api.completeGitHubAppRegistration = (async () => ({
      outcome: "refused",
      reason: "owner-mismatch",
      app: { githubAppId: 1, slug: "varlatch-acme", owner: { login: "jeremy", type: "user" } },
      account: { login: "acme-gh", type: "organization" },
      deleteUrl: "https://github.com/settings/apps/varlatch-acme/advanced",
      message: "GitHub created the App varlatch-acme on jeremy's own account, not on acme-gh.",
    })) as never;
    await callback("?code=c1&state=s1");
    await settle();
    expect(status()).toBe("owner-mismatch");
    expect(text(byTestId("github-app-callback"))).toContain("GitHub created the App on another account");
    expect(text(byTestId("github-app-callback"))).toContain("on jeremy's own account, not on acme-gh");
    expect(byTestId("github-app-delete").props.href).toBe("https://github.com/settings/apps/varlatch-acme/advanced");
  });

  it("offers to try again when GitHub could not be reached, with the same code", async () => {
    const answers = [
      { outcome: "failed", retryable: true, message: "Varlatch could not reach api.github.com." },
      { outcome: "registered", app: APP },
    ];
    let calls = 0;
    fake.api.completeGitHubAppRegistration = (async () => answers[calls++]) as never;
    await callback("?code=c1&state=s1");
    await settle();
    expect(status()).toBe("retryable");
    await click("github-app-retry");
    await settle();
    expect(calls).toBe(2);
    expect(status()).toBe("registered");
  });

  it("tells how to recover when the registration did not finish, or was already finished", async () => {
    fake.api.completeGitHubAppRegistration = (async () => ({ outcome: "failed", retryable: false, httpStatus: 404, message: "GitHub did not hand over the App (HTTP 404)." })) as never;
    await callback("?code=c1&state=s1");
    await settle();
    expect(status()).toBe("failed");
    expect(text(byTestId("github-app-recovery"))).toContain("If GitHub created the App, it is still there");
    await act(async () => root.unmount());

    // A used link, and no App in Varlatch: the earlier attempt stopped partway.
    fake.api.completeGitHubAppRegistration = (async () => {
      throw new VarlatchApiError(410, { code: "CONSUMED", message: "already", requestId: "r" });
    }) as never;
    fake.api.getGitHubApp = async () => {
      throw notFound();
    };
    await callback("?code=c1&state=s1");
    await settle();
    expect(status()).toBe("CONSUMED");
    expect(byTestId("github-app-callback").props["data-app"]).toBe("absent");
    expect(text(byTestId("github-app-callback"))).toContain("the earlier attempt stopped partway");
    expect(all("github-app-recovery")).toHaveLength(1);
  });

  it("never sends anyone to delete the App a refresh shows was saved", async () => {
    fake.api.completeGitHubAppRegistration = (async () => {
      throw new VarlatchApiError(410, { code: "CONSUMED", message: "already", requestId: "r" });
    }) as never;
    fake.api.getGitHubApp = async () => APP;
    await callback("?code=c1&state=s1");
    await settle();
    expect(byTestId("github-app-callback").props["data-app"]).toBe("present");
    expect(text(byTestId("github-app-callback"))).toContain("This organization's GitHub App is varlatch-acme");
    expect(all("github-app-recovery")).toHaveLength(0);
    expect(byTestId("github-app-install").props.href).toBe("https://github.com/apps/varlatch-acme/installations/new");
  });

  it("keeps the live App when an expired link is opened, and does not offer deletion when the App cannot be checked", async () => {
    fake.api.completeGitHubAppRegistration = (async () => {
      throw new VarlatchApiError(410, { code: "EXPIRED", message: "expired", requestId: "r" });
    }) as never;
    fake.api.getGitHubApp = async () => APP;
    await callback("?code=c1&state=s1");
    await settle();
    expect(byTestId("github-app-callback").props["data-app"]).toBe("present");
    expect(text(byTestId("github-app-callback"))).toContain("keep it");
    expect(all("github-app-recovery")).toHaveLength(0);
    await act(async () => root.unmount());

    fake.api.getGitHubApp = async () => {
      throw new VarlatchApiError(500, { code: "INTERNAL", message: "boom", requestId: "r" });
    };
    await callback("?code=c1&state=s1");
    await settle();
    expect(byTestId("github-app-callback").props["data-app"]).toBe("unknown");
    expect(text(byTestId("github-app-callback"))).toContain("Open Connections before deleting anything on GitHub");
    expect(all("github-app-recovery")).toHaveLength(0);
  });

  it("says an expired or unknown registration should start again, and does nothing without a code", async () => {
    fake.api.completeGitHubAppRegistration = (async () => {
      throw new VarlatchApiError(410, { code: "EXPIRED", message: "expired", requestId: "r" });
    }) as never;
    fake.api.getGitHubApp = async () => {
      throw notFound();
    };
    await callback("?code=c1&state=s1");
    await settle();
    expect(text(byTestId("github-app-callback"))).toContain("GitHub's code lasts an hour");
    expect(all("github-app-recovery")).toHaveLength(1);
    await act(async () => root.unmount());

    let calls = 0;
    fake.api.completeGitHubAppRegistration = (async () => {
      calls++;
    }) as never;
    await callback("");
    await settle();
    expect(calls).toBe(0);
    expect(all("github-app-callback")).toHaveLength(0);
  });
});

describe("discarding a pending registration (ADR-0054 amendment D)", () => {
  const callback = (query: string) =>
    mount(
      <Routes>
        <Route path="/o/:org/connections/github-app" element={<GitHubAppCallbackPage />} />
      </Routes>,
      `/o/acme/connections/github-app${query}`,
    );
  const status = () => byTestId("github-app-callback").props["data-status"];
  const pending = () =>
    new VarlatchApiError(410, {
      code: "CONSUMED",
      message: "This GitHub App registration is waiting to be attached; attach it from Connections",
      requestId: "r",
      details: { registrationId: "ghr_1", pending: true },
    });

  it("an attachment whose answer was lost: Discard says it was attached, discards nothing and offers no delete link", async () => {
    fake.api.completeGitHubAppRegistration = (async () => {
      throw pending();
    }) as never;
    const discards: unknown[] = [];
    fake.api.discardGitHubAppRegistration = (async (org: string, id: string) => {
      discards.push([org, id]);
      return { discarded: false, state: "attached", deleteUrl: null, app: { githubAppId: 5254113, slug: "varlatch-acme" } };
    }) as never;
    await callback("?code=c1&state=s1");
    await settle();
    expect(status()).toBe("pending-attachment");
    await click("github-app-discard");
    await settle();
    expect(discards).toEqual([["acme", "ghr_1"]]);
    expect(status()).toBe("attached");
    expect(text(byTestId("github-app-callback"))).toContain("Nothing was discarded");
    expect(text(byTestId("github-app-callback"))).not.toContain("deleted the key");
    expect(all("github-app-delete")).toHaveLength(0);
  });

  it("says what each answer means, and links to GitHub only for an App Varlatch did not keep", async () => {
    const app = { githubAppId: 5254113, slug: "varlatch-acme" };
    const url = "https://github.com/organizations/acme-gh/settings/apps/varlatch-acme/advanced";
    const show = (outcome: Parameters<typeof DiscardOutcome>[0]["outcome"]) => mount(<DiscardOutcome outcome={outcome} />);

    await show({ discarded: true, state: "discarded", deleteUrl: url, app });
    expect(status()).toBe("discarded");
    expect(text(byTestId("github-app-callback"))).toContain("Varlatch deleted the key");
    expect(byTestId("github-app-delete").props.href).toBe(url);
    await act(async () => root.unmount());

    await show({ discarded: false, state: "ended", deleteUrl: url, app });
    expect(status()).toBe("ended");
    expect(text(byTestId("github-app-callback"))).toContain("Nothing was discarded now");
    expect(byTestId("github-app-delete").props.href).toBe(url);
    await act(async () => root.unmount());

    await show({ discarded: false, state: "waiting", deleteUrl: null, app: null });
    expect(status()).toBe("waiting");
    expect(all("github-app-delete")).toHaveLength(0);
    await act(async () => root.unmount());

    // Even if a server sent a link for an attached registration, none is shown.
    await show({ discarded: false, state: "attached", deleteUrl: url, app });
    expect(status()).toBe("attached");
    expect(all("github-app-delete")).toHaveLength(0);
  });
});

describe("importing an App", () => {
  it("names the permissions Varlatch needs, and shows why GitHub refused the pair", async () => {
    fake.api.importGitHubApp = (async () => ({
      outcome: "failed",
      status: "credential-rejected",
      where: "connection",
      httpStatus: 401,
      message: "GitHub refused the App's key, though the request was valid at GitHub's time.",
    })) as never;
    let imported = 0;
    await mount(<ImportAppDialog org="acme" onClose={() => {}} onImported={() => imported++} />);
    expect(text(byTestId("github-app-key-reach"))).toContain("the key itself keeps everything the App holds");
    await type("github-app-id", "5254113");
    await type("github-app-key", "-----BEGIN RSA PRIVATE KEY-----");
    await click("github-app-import-submit");
    await settle();
    expect(byTestId("access-check").props["data-status"]).toBe("credential-rejected");
    expect(imported).toBe(0);
  });

  it("closes once imported", async () => {
    const calls: unknown[] = [];
    fake.api.importGitHubApp = (async (_org: string, input: unknown) => {
      calls.push(input);
      return { outcome: "registered", app: APP };
    }) as never;
    let imported = 0;
    await mount(<ImportAppDialog org="acme" onClose={() => {}} onImported={() => imported++} />);
    await type("github-app-id", "5254113");
    await type("github-app-key", "KEY");
    await click("github-app-import-submit");
    await settle();
    expect(calls).toEqual([{ appId: 5254113, privateKey: "KEY" }]);
    expect(imported).toBe(1);
  });
});

describe("connecting an installation", () => {
  it("lists the App's installations, keeps suspended and connected ones out of reach, and connects the chosen one", async () => {
    fake.api.listGitHubAppInstallations = async () => ({
      check: { status: "ok", where: "connection", message: "listed" },
      items: [
        { installationId: 169698431, account: { login: "acme-gh", id: 1, type: "organization" }, repositorySelection: "selected", suspended: false },
        { installationId: 2, account: { login: "acme-labs", id: 2, type: "organization" }, repositorySelection: "all", suspended: false },
        { installationId: 3, account: { login: "acme-old", id: 3, type: "organization" }, repositorySelection: "all", suspended: true },
      ],
      truncated: false,
    });
    const created: unknown[] = [];
    fake.api.createAppConnection = (async (_org: string, input: unknown) => {
      created.push(input);
      return { ...appConnection, id: "pcn_2", name: "GitHub (acme-labs)" };
    }) as never;
    let done = 0;
    await mount(<ConnectInstallationDialog org="acme" app={APP} connections={[appConnection]} onClose={() => {}} onCreated={() => done++} />);
    await settle();
    expect(all("github-app-all-connected")).toEqual([]);
    expect(byTestId("github-app-installation-169698431").props.disabled).toBe(true);
    expect(byTestId("github-app-installation-3").props.disabled).toBe(true);
    expect(byTestId("github-app-connect-submit").props.disabled).toBe(true);
    await click("github-app-installation-2");
    expect(byTestId("github-app-connection-name").props.value).toBe("GitHub (acme-labs)");
    await click("github-app-connect-submit");
    await settle();
    expect(created).toEqual([{ installationId: 2, name: "GitHub (acme-labs)" }]);
    expect(done).toBe(1);
  });

  it("shows why the installations could not be listed", async () => {
    fake.api.listGitHubAppInstallations = async () => ({
      check: { status: "failed", where: "connection", httpStatus: 401, message: "This server's clock is about 15 minutes ahead of GitHub's." },
      items: [],
      truncated: false,
    });
    await mount(<ConnectInstallationDialog org="acme" app={APP} connections={[]} onClose={() => {}} onCreated={() => {}} />);
    await settle();
    expect(text(byTestId("access-check"))).toContain("about 15 minutes ahead");
  });
});

describe("rotating the App's key", () => {
  const targets = [{ id: "snt_1", connectionId: "pcn_app", environmentId: "env_1" } as SyncTarget];

  it("links to the App's key pairs, sends the version shown, and says to delete the old key", async () => {
    const calls: unknown[] = [];
    fake.api.rotateGitHubAppKey = (async (_org: string, input: unknown) => {
      calls.push(input);
      return { outcome: "rotated", app: { ...APP, version: 4 } };
    }) as never;
    let rotated = 0;
    await mount(<RotateKeyDialog org="acme" app={APP} connections={[appConnection]} targets={targets} envs={new Map()} onClose={() => {}} onRotated={() => rotated++} />);
    expect(text(byTestId("github-app-rotate-steps"))).toContain("Credentials, Key pairs, New key");
    expect(byTestId("github-app-rotate-steps").findByType("a").props.href).toBe("https://github.com/organizations/acme-gh/settings/apps/varlatch-acme");
    expect(text(byTestId("github-app-rotate-scope"))).toContain("This re-authorizes 1 integration");
    await type("github-app-key", "NEW KEY");
    await click("github-app-rotate-submit");
    await settle();
    expect(calls).toEqual([{ privateKey: "NEW KEY", expectedVersion: 3 }]);
    expect(rotated).toBe(1);
    expect(fake.toasts[0]).toMatchObject({ title: "Key rotated", description: expect.stringContaining("delete the old key on GitHub") });
  });

  it("shows GitHub's refusal of the key, and a stale or refused rotation", async () => {
    fake.api.rotateGitHubAppKey = (async () => ({ outcome: "failed", status: "credential-rejected", where: "connection", httpStatus: 401, message: "GitHub refused the App's key." })) as never;
    await mount(<RotateKeyDialog org="acme" app={APP} connections={[]} targets={[]} envs={new Map()} onClose={() => {}} onRotated={() => {}} />);
    await type("github-app-key", "K");
    await click("github-app-rotate-submit");
    await settle();
    expect(byTestId("access-check").props["data-status"]).toBe("credential-rejected");
    await act(async () => root.unmount());

  });

  it("re-reads the App after a version conflict, and asks again only with the new version", async () => {
    // The server's App moves from version 3 to 4 while the dialog is open.
    let serverVersion = 3;
    const reread = deferred<GitHubApp>();
    let reads = 0;
    fake.api.getGitHubApp = (async () => (++reads === 1 ? { ...APP, version: serverVersion } : reread.promise)) as never;
    const sent: number[] = [];
    fake.api.rotateGitHubAppKey = (async (_org: string, input: { expectedVersion: number }) => {
      sent.push(input.expectedVersion);
      if (input.expectedVersion !== serverVersion) throw new VarlatchApiError(409, { code: "VERSION_CONFLICT", message: "changed", requestId: "r" });
      return { outcome: "rotated", app: { ...APP, version: serverVersion + 1 } };
    }) as never;
    await mount(<GitHubAppPanel org="acme" connections={[appConnection]} targets={[]} envs={new Map()} onChanged={() => {}} rotating onRotate={() => {}} onRotateDone={() => {}} />);
    await settle();
    serverVersion = 4;
    await type("github-app-key", "K");
    await click("github-app-rotate-submit");
    await settle();
    // Refused at 3; reading again: nothing to submit until the new version is in.
    expect(sent).toEqual([3]);
    expect(byTestId("github-app-rotate-conflict").props["data-status"]).toBe("reloading");
    expect(byTestId("github-app-rotate-submit").props.disabled).toBe(true);
    await act(async () => reread.resolve({ ...APP, version: 4 }));
    await settle();
    expect(byTestId("github-app-rotate-conflict").props["data-status"]).toBe("reloaded");
    expect(byTestId("github-app-rotate-submit").props.disabled).toBe(false);
    await click("github-app-rotate-submit");
    await settle();
    expect(sent).toEqual([3, 4]);
  });

  it("counts a version loaded while the refused request was in flight as new, and asks with it", async () => {
    // Reverse order: the App is re-read (version 4) before version 3's rejection arrives.
    let version = 3;
    fake.api.getGitHubApp = (async () => ({ ...APP, version })) as never;
    const pending = deferred<never>();
    const sent: number[] = [];
    fake.api.rotateGitHubAppKey = (async (_org: string, input: { expectedVersion: number }) => {
      sent.push(input.expectedVersion);
      if (sent.length === 1) return pending.promise;
      return { outcome: "rotated", app: { ...APP, version: input.expectedVersion + 1 } };
    }) as never;
    await mount(<GitHubAppPanel org="acme" connections={[appConnection]} targets={[]} envs={new Map()} onChanged={() => {}} rotating onRotate={() => {}} onRotateDone={() => {}} />);
    await settle();
    await type("github-app-key", "K");
    await click("github-app-rotate-submit");
    version = 4;
    await act(async () => client.invalidateQueries({ queryKey: ["github-app", "acme"] }));
    await settle();
    await act(async () => pending.reject(new VarlatchApiError(409, { code: "VERSION_CONFLICT", message: "changed", requestId: "r" })));
    await settle();
    expect(sent).toEqual([3]);
    expect(byTestId("github-app-rotate-conflict").props["data-status"]).toBe("reloaded");
    expect(byTestId("github-app-rotate-submit").props.disabled).toBe(false);
    await click("github-app-rotate-submit");
    await settle();
    expect(sent).toEqual([3, 4]);
  });

  it("points a personal account's App to the personal settings", () => {
    expect(appSettingsUrl({ slug: "varlatch-me", owner: { login: "jeremy", id: 1, type: "user" } })).toBe("https://github.com/settings/apps/varlatch-me");
  });
});

describe("an App Connection's card", () => {
  it("says one integration stops, in the singular, when it is revoked", async () => {
    fake.api.revokePlatformConnection = (async () => undefined) as never;
    const target = { id: "snt_1", connectionId: "pcn_app", environmentId: "env_1", state: "active", failureCount: 0, destination: { repo: "api" } } as unknown as SyncTarget;
    await mount(<ConnectionCard org="acme" connection={appConnection} targets={[target]} envs={new Map()} onReplace={() => {}} onChanged={() => {}} />);
    await act(async () => menuItem("revoke-connection-pcn_app").onSelect());
    await settle();
    const asked = fake.confirmed[0] as { description: string; consequences: { text: unknown }[] };
    expect(asked.consequences[0]!.text).toBe("1 integration stops pushing until pointed at another connection:");
    expect(asked.description).toContain("Varlatch stops issuing tokens for this installation");
  });


  it("says it goes through the App, has no credential age, and leads to key rotation", async () => {
    const failing = { id: "snt_1", connectionId: "pcn_app", environmentId: "env_1", state: "active", failureCount: 3, lastResult: "GitHub App: GitHub refused the App's key", lastAttemptAt: "2026-10-09T10:00:00Z" } as unknown as SyncTarget;
    await mount(<ConnectionCard org="acme" connection={appConnection} targets={[failing]} envs={new Map()} onReplace={() => {}} onChanged={() => {}} />);
    expect(text(byTestId("connection-via-app-pcn_app"))).toBe("Through the GitHub App");
    expect(root.root.findAll((n) => typeof n.type === "string" && text(n).startsWith("Tokens issued for each push"))).not.toHaveLength(0);
    const item = menuItem("replace-credential-pcn_app") as unknown as { label: string };
    expect(item.label).toBe("Rotate the App's key");
    expect(all("credential-expiry-pcn_app")).toHaveLength(0);
  });
});
