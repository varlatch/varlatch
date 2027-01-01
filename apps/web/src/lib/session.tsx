// SPDX-License-Identifier: AGPL-3.0-or-later
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import { createAuthClient } from "better-auth/client";
import { passkeyClient } from "@better-auth/passkey/client";
import { VarlatchClient, isSendOnce, type Approval } from "@varlatch/sdk";
import { backend } from "./backend";
import { dropLocalSubscription } from "./push";
import { SESSION_SCOPE, ViewApiContext, viewFetch, type ViewScope } from "./orgView";
import * as varlatchd from "./varlatchdSession";

/**
 * Session lifecycle (design R2 §Q4): the /v1 bearer lives in memory only.
 * A 401 silently re-exchanges once through the httpOnly Better Auth session;
 * if that fails, `needsAuth` flips and the shell renders a route-preserving
 * sign-in interstitial. Server-disclosed plaintext never survives the auth
 * boundary (owners of disclosed state subscribe to `authEpoch`).
 *
 * Isolating maintenance (restore, schema migration; ADR-0036 D6) answers
 * 503 MAINTENANCE — including to the session exchange. That is never shown
 * as being signed out: `maintenance` flips instead, the exchange retries on
 * its own, and any normal answer clears it.
 *
 * Two session clients (lib/backend.ts): Better Auth's for the TypeScript
 * server, and the Go server's own (/auth/session, lib/varlatchdSession.ts)
 * when /v1/meta lists auth.session. Both end in the same bearer exchange,
 * POST /auth/varlatch-token.
 */

let betterAuthClient: ReturnType<typeof makeAuthClient> | null = null;
function makeAuthClient() {
  return createAuthClient({
    baseURL: `${location.origin}/auth`,
    plugins: [passkeyClient()],
  });
}
/** Better Auth's client, for the TypeScript server only; created on first use. */
function authClient() {
  return (betterAuthClient ??= makeAuthClient());
}

interface SessionState {
  identityId: string | null;
  needsAuth: boolean;
  /** The installation answered MAINTENANCE and has not answered normally since. */
  maintenance: boolean;
  /** Increments on every (re-)authentication: disclosed state must reset. */
  authEpoch: number;
  /**
   * Increments when the signed-in person's access changed (ADR-0052
   * Decision 9: removed from an organization, or a new role): disclosed
   * state resets and the realtime token is minted again.
   */
  accessEpoch: number;
  accessChanged: () => void;
  /**
   * An organization refused this sign-in for passkey-verification (ADR-0054
   * Decision 7): what the sign-in lacks, until the person signs in again.
   * The shell shows it with a way to sign in again.
   */
  verificationRequired: VerificationGap | null;
  dismissVerificationRequired: () => void;
  api: VarlatchClient;
  /** fetch with this session's bearer and its one silent re-exchange on 401, for another origin of this installation. */
  fetch: typeof fetch;
  mintConvexToken: () => Promise<string | null>;
  /**
   * Who handles a step-up approval the server asks for (ADR-0054 Decision
   * 3): the approval dialog registers itself here. It resolves true once
   * the person approved, and `api` then repeats the request once with the
   * approval. With no handler the STEP_UP_REQUIRED error surfaces.
   */
  setStepUpHandler: (handler: StepUpHandler | null) => void;
  /**
   * The registered handler, for another client of this session (the
   * tailnet endpoint's, for an export, ADR-0054 amendment C): resolves
   * false when none is registered.
   */
  onStepUp: StepUpHandler;
  /**
   * A client for one Organization view's pages (lib/orgView.ts): its
   * requests carry the view's signal, so none is sent again once the view
   * ended (sessionFetch checks it before resending after a token refresh),
   * and its step-up approvals carry the view, so one asked for after the
   * view ended is withdrawn, never approved.
   */
  viewApi: (scope: ViewScope) => VarlatchClient;
  signInWithPasskey: () => Promise<void>;
  /**
   * Ends this browser's session (the cookie sign-out). With throwOnFailure,
   * the server ends it first and a refusal is thrown, the session kept;
   * otherwise this page forgets it whatever the server answers.
   */
  signOut: (options?: { throwOnFailure?: boolean }) => Promise<void>;
}

/** `scope`: the Organization view the request started in, when it came from one. */
export type StepUpHandler = (approval: Approval, scope?: ViewScope) => Promise<boolean>;

/** Why passkey-verification refused a sign-in (details.reason of PASSKEY_VERIFICATION_REQUIRED). */
export type VerificationGap = "no-evidence" | "not-user-verified" | "untrusted-passkey";

/**
 * The reason a PASSKEY_VERIFICATION_REQUIRED answer carries, or null for any
 * other response. Not for turning the control on from a sign-in it would
 * refuse (details.change "refused"): nothing refused the person there, and
 * the Security page explains it where they saved.
 */
export async function verificationGapOf(res: Response): Promise<VerificationGap | null> {
  if (res.status !== 403) return null;
  const body = (await res.clone().json().catch(() => null)) as { error?: { code?: string; details?: { reason?: string; change?: string } } } | null;
  if (body?.error?.code !== "PASSKEY_VERIFICATION_REQUIRED") return null;
  if (body.error.details?.change === "refused") return null;
  const reason = body.error.details?.reason;
  return reason === "not-user-verified" || reason === "untrusted-passkey" ? reason : "no-evidence";
}

const SessionContext = createContext<SessionState | null>(null);

/**
 * Add a passkey to the signed-in person, through Better Auth's registration
 * ceremony. It starts unconfirmed (ADR-0054 Decision 4): listing, removing
 * and confirming passkeys go through /v1/me/passkeys (the SDK).
 */
export async function addPasskey(name: string): Promise<void> {
  if (backend().session === "varlatchd") return varlatchd.addPasskey(name);
  const result = await authClient().passkey.addPasskey({ name });
  if (result?.error) throw new Error(result.error.message ?? "passkey enrollment failed");
}

/**
 * A "Passkey not found" verify failure means the authenticator holds a
 * credential whose server row is gone (e.g. the database was reset). Signal
 * the browser to forget it (WebAuthn Signal API, where supported) so the
 * stale passkey stops being offered, and explain what happened.
 */
async function signInPasskeyWithStaleCleanup(client: ReturnType<typeof makeAuthClient>): Promise<void> {
  const result = await client.signIn.passkey({ returnWebAuthnResponse: true });
  if (!result?.error) return;
  const stale =
    ("code" in result.error && result.error.code === "PASSKEY_NOT_FOUND") ||
    result.error.message === "Passkey not found";
  const credentialId = (result as { webauthn?: { response?: { id?: string } } }).webauthn
    ?.response?.id;
  if (stale && credentialId) {
    try {
      await (
        PublicKeyCredential as unknown as {
          signalUnknownCredential?: (o: { rpId: string; credentialId: string }) => Promise<void>;
        }
      ).signalUnknownCredential?.({ rpId: location.hostname, credentialId });
    } catch {
      // Best-effort: older browsers simply keep offering the stale passkey.
    }
    throw new Error(
      "this passkey is no longer registered with the server (it may have been reset). " +
        "It was removed from your authenticator where supported — use another passkey or re-enroll.",
    );
  }
  throw new Error(result.error.message ?? "sign-in failed");
}

type Exchange =
  | { kind: "ok"; token: string; identityId: string }
  | { kind: "signed-out" }
  | { kind: "maintenance"; retryAfterMs: number };

async function isMaintenance(res: Response): Promise<boolean> {
  if (res.status !== 503) return false;
  const body = (await res.clone().json().catch(() => null)) as { error?: { code?: string } } | null;
  return body?.error?.code === "MAINTENANCE";
}

/**
 * Wait for `promise`, but stop at once when `signal` aborts, with its
 * reason. What it waits for goes on (others may share it); this caller
 * does not.
 */
function untilAborted<T>(promise: Promise<T>, signal: AbortSignal | null | undefined): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

async function exchange(): Promise<Exchange> {
  let res: Response;
  if (backend().session === "varlatchd") {
    // The Go server: the session state first (no exchange without one),
    // then the exchange with the CSRF token.
    try {
      const state = await varlatchd.browserSession(true);
      if (!state.identityId) return { kind: "signed-out" };
    } catch (err) {
      if (err instanceof varlatchd.SessionRequestError && (await isMaintenance(err.response))) {
        const after = Number(err.response.headers.get("Retry-After"));
        return { kind: "maintenance", retryAfterMs: (Number.isFinite(after) && after > 0 ? after : 5) * 1000 };
      }
      return { kind: "signed-out" };
    }
    res = await varlatchd.authPost("/auth/varlatch-token");
  } else {
    res = await fetch("/auth/varlatch-token", { method: "POST", credentials: "include" });
  }
  if (res.ok) return { kind: "ok", ...((await res.json()) as { token: string; identityId: string }) };
  if (await isMaintenance(res)) {
    const after = Number(res.headers.get("Retry-After"));
    return { kind: "maintenance", retryAfterMs: (Number.isFinite(after) && after > 0 ? after : 5) * 1000 };
  }
  return { kind: "signed-out" };
}

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const bearer = useRef<string | null>(null);
  const currentIdentity = useRef<string | null>(null);
  const generation = useRef(0);
  const refreshing = useRef<ReturnType<typeof exchange> | null>(null);
  const clearSession = useCallback(() => {
    generation.current++;
    refreshing.current = null;
    bearer.current = null;
    currentIdentity.current = null;
    void queryClient.cancelQueries();
    queryClient.clear();
    setIdentityId(null);
    setNeedsAuth(true);
    setAuthEpoch(n => n + 1);
  }, [queryClient]);
  const [identityId, setIdentityId] = useState<string | null>(null);
  const [needsAuth, setNeedsAuth] = useState(false);
  const [maintenance, setMaintenance] = useState(false);
  const [checked, setChecked] = useState(false);
  const [authEpoch, setAuthEpoch] = useState(0);
  const [accessEpoch, setAccessEpoch] = useState(0);
  const accessChanged = useCallback(() => setAccessEpoch((n) => n + 1), []);
  const [verificationRequired, setVerificationRequired] = useState<VerificationGap | null>(null);
  const dismissVerificationRequired = useCallback(() => setVerificationRequired(null), []);

  const adopt = useCallback((token: string, id: string) => {
    if (currentIdentity.current !== id) {
      generation.current++;
      void queryClient.cancelQueries();
      queryClient.clear();
    }
    currentIdentity.current = id;
    bearer.current = token;
    // A new bearer may come from a new sign-in: ask again when refused.
    setVerificationRequired(null);
    setIdentityId(id);
    setNeedsAuth(false);
    setAuthEpoch((n) => n + 1);
  }, [queryClient]);

  useEffect(() => {
    const started = generation.current;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const attempt = () => {
      void exchange().then((r) => {
        if (started !== generation.current) return;
        if (r.kind === "maintenance") {
          setMaintenance(true);
          // Never "signed out" during maintenance: try again on its own.
          timer = setTimeout(attempt, r.retryAfterMs * (0.8 + 0.4 * Math.random()));
        } else {
          setMaintenance(false);
          if (r.kind === "ok") adopt(r.token, r.identityId);
          else setNeedsAuth(true);
        }
        setChecked(true);
      });
    };
    attempt();
    return () => clearTimeout(timer);
  }, [adopt]);

  /**
   * Fetch with bearer injection and one silent re-exchange on 401. A request
   * marked SEND_ONCE (one that carries a pasted read credential) is never
   * sent again: its 401 goes back to the caller as it is.
   */
  const sessionFetch = useCallback<typeof fetch>(
    async (input, init) => {
      const started = generation.current;
      const assertCurrent = () => {
        if (started !== generation.current) throw new DOMException("Session changed", "AbortError");
      };
      const doFetch = () =>
        globalThis.fetch(input, {
          ...init,
          headers: {
            ...(init?.headers as Record<string, string>),
            ...(bearer.current ? { Authorization: `Bearer ${bearer.current}` } : {}),
          },
        });
      let res = await doFetch();
      assertCurrent();
      if (res.status === 401 && !isSendOnce(init)) {
        const pending = refreshing.current ??= exchange();
        pending
          .finally(() => {
            if (refreshing.current === pending) refreshing.current = null;
          })
          .catch(() => {});
        // A caller's deadline covers the re-exchange too, and a request
        // given up on is never sent again once it lands.
        const refreshed = await untilAborted(pending, init?.signal);
        assertCurrent();
        if (refreshed.kind === "ok") {
          adopt(refreshed.token, refreshed.identityId);
          assertCurrent();
          if (init?.signal?.aborted) throw init.signal.reason;
          res = await doFetch();
          assertCurrent();
        } else if (refreshed.kind === "signed-out") {
          clearSession();
        }
        // Maintenance: keep the session; the SDK retries the request.
      }
      // Observed on every response the dashboard makes; the SDK rides out
      // the window itself (ADR-0036 D6).
      if (await isMaintenance(res)) setMaintenance(true);
      else if (res.ok) setMaintenance(false);
      // An organization that enforces passkey-verification refused this
      // sign-in: the shell offers to sign in again.
      const gap = await verificationGapOf(res);
      if (gap) setVerificationRequired(gap);
      return res;
    },
    [adopt, clearSession],
  );

  const stepUp = useRef<StepUpHandler | null>(null);
  const setStepUpHandler = useCallback((handler: StepUpHandler | null) => {
    stepUp.current = handler;
  }, []);
  const onStepUp = useCallback<StepUpHandler>(
    (approval, scope) => (stepUp.current ? stepUp.current(approval, scope) : Promise.resolve(false)),
    [],
  );
  const viewApi = useCallback(
    (scope: ViewScope) =>
      new VarlatchClient({ server: location.origin, fetch: viewFetch(sessionFetch, scope), onStepUp: (approval) => onStepUp(approval, scope) }),
    [sessionFetch, onStepUp],
  );
  const api = useMemo(
    () =>
      new VarlatchClient({
        server: location.origin,
        fetch: sessionFetch,
        // The session's own requests: their approvals are never a view's.
        onStepUp: (approval) => onStepUp(approval, SESSION_SCOPE),
      }),
    [sessionFetch, onStepUp],
  );

  const signInWithPasskey = useCallback(async () => {
    const started = generation.current;
    if (backend().session === "varlatchd") await varlatchd.signInWithPasskey();
    else await signInPasskeyWithStaleCleanup(authClient());
    const r = await exchange();
    if (started !== generation.current) throw new DOMException("Session changed", "AbortError");
    if (r.kind === "maintenance") throw new Error("Varlatch is in maintenance; try again in a moment");
    if (r.kind !== "ok") throw new Error("session exchange failed");
    adopt(r.token, r.identityId);
  }, [adopt]);

  const mintConvexToken = useCallback(async () => {
    const res = await sessionFetch("/v1/tokens/convex", { method: "POST" });
    if (!res.ok) return null;
    const body = (await res.json()) as { token: string };
    return body.token;
  }, [sessionFetch]);

  const signOut = useCallback(async (options?: { throwOnFailure?: boolean }) => {
    // The server ends this browser's phone notifications with its session.
    if (options?.throwOnFailure) {
      if (backend().session === "varlatchd") await varlatchd.signOut();
      else {
        const res = (await authClient().signOut()) as { error?: { message?: string } | null } | undefined;
        if (res?.error) throw new Error(res.error.message ?? "The server did not sign this browser out");
      }
      clearSession();
      void dropLocalSubscription();
      return;
    }
    clearSession();
    void dropLocalSubscription();
    if (backend().session === "varlatchd") await varlatchd.signOut().catch(() => undefined);
    else await authClient().signOut().catch(() => undefined);
  }, [clearSession]);

  const value = useMemo(
    () => ({ identityId, needsAuth, maintenance, authEpoch, accessEpoch, accessChanged, verificationRequired, dismissVerificationRequired, api, fetch: sessionFetch, mintConvexToken, setStepUpHandler, onStepUp, viewApi, signInWithPasskey, signOut }),
    [identityId, needsAuth, maintenance, authEpoch, accessEpoch, accessChanged, verificationRequired, dismissVerificationRequired, api, sessionFetch, mintConvexToken, setStepUpHandler, onStepUp, viewApi, signInWithPasskey, signOut],
  );

  if (!checked) return <p className="p-8 text-muted">Loading…</p>;
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionState {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error("useSession outside SessionProvider");
  // Inside an Organization view, its pages' client (lib/orgView.ts).
  const viewApi = useContext(ViewApiContext);
  return useMemo(() => (viewApi ? { ...ctx, api: viewApi } : ctx), [ctx, viewApi]);
}
