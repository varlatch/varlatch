// SPDX-License-Identifier: Apache-2.0
import type {
  Approval,
  ApprovalOptions,
  AuditExport,
  AuditExportChange,
  AuditExportChangeInput,
  AuditExportCheck,
  AuditExportCheckInput,
  AuditExportCreateInput,
  AuditExportCredentialChange,
  AuditExportStatus,
  SecurityControlChange,
  SecurityControlChangeInput,
  SecurityControlList,
  SecurityControlName,
  SecurityControlReport,
  ApprovalKeys,
  RefusedDestinations,
  OrganizationPermissions,
  ProjectPermissions,
  AuditCredential,
  AuditEventFilters,
  InstallationBackups,
  InstallationRelease,
  UpgradeRequestState,
  InstallationOutbound,
  InstallationReplication,
  InstallationWatcher,
  InstallationListeners,
  TailnetDevice,
  TailnetEndpoint,
  ApiError,
  CapabilityExercise,
  OneTimeCode,
  ConnectAppInput,
  ConnectAppWithTokensInput,
  ConnectedApp,
  ConnectedAppWithTokens,
  CreatedEntryLink,
  EntryLink,
  EntryLinkInput,
  OAuthAuthorization,
  OAuthAuthorizationAnswer,
  OAuthAuthorizationOutcome,
  OAuthConnection,
  OAuthConnectionChange,
  OAuthConnectionInput,
  OAuthDisconnection,
  OAuthDiscovery,
  OAuthGrant,
  OAuthProviderInput,
  OAuthRefresh,
  CapabilitySummary,
  ConfigItemSearchResult,
  ContractRevision,
  CreatedIdentity,
  CredentialReview,
  DeviceSignInLookup,
  DeviceSignInStarted,
  GrantReplacement,
  IssuedCliCredential,
  ExposureConfirmation,
  ExposureReport,
  MachineReach,
  MemberRemoval,
  MemberReview,
  OrganizationDeletion,
  IncidentFreeze,
  IncidentFreezeLift,
  IncidentFreezeState,
  OwnCredential,
  OwnPasskey,
  NotificationUrlState,
  PushState,
  MyMachine,
  MyMachineRemembering,
  MyMachineSession,
  PendingRenewal,
  RemoteRenewalSettings,
  RenewalEnrollment,
  RenewalEnrollmentPage,
  RenewalPage,
  RenewalResult,
  ChosenRenewal,
  PasskeyConfirmationOptions,
  Requirement,
  IssuedAgentCredential,
  IssuedMachineCredential,
  IssuedCapability,
  EffectiveConfiguration,
  Environment,
  ErrorCode,
  Grant,
  GrantScope,
  Invitation,
  InvitationGroup,
  OrgRole,
  Group,
  Role,
  Meta,
  Organization,
  Profile,
  Project,
  Tier,
  ValidationReport,
  StateManifest,
  CallerView,
  DisclosurePurpose,
  StrictRetrieval,
  ValueVersion,
  ValueRotation,
  WhoAmI,
  Webhook,
  CreatedWebhook,
  OidcBinding,
  IssuedOidcCredential,
  AccessCheck,
  DestinationListing,
  PlatformConnection,
  GitHubAccount,
  GitHubApp,
  GitHubAppImportFailed,
  GitHubAppInstallationListing,
  GitHubAppRegistrationFailed,
  GitHubAppRegistrationRefused,
  GitHubAppRegistrationRegistered,
  GitHubAppRegistrationStart,
  SyncLedgerName,
  SyncMappingInput,
  SyncPlatform,
  SyncTarget,
  SyncMove,
  SyncMoveUndo,
  ImportAllowance,
} from "@varlatch/protocol";

/** A response's media type for a diagnostic, without parameters. */
function contentType(res: Response): string {
  return res.headers.get("Content-Type")?.split(";")[0]?.trim() || "no content type";
}

export class VarlatchApiError extends Error {
  override name = "VarlatchApiError";
  readonly code: ErrorCode;
  readonly status: number;
  readonly requestId: string;
  readonly details: Record<string, unknown> | undefined;
  constructor(status: number, body: ApiError["error"]) {
    super(body.message);
    this.status = status;
    this.code = body.code;
    this.requestId = body.requestId;
    this.details = body.details;
  }
}

/**
 * A device sign-in request answered with a redirect (ADR-0043 device
 * sign-in transport rule). The device code is a bearer, so the body is
 * never resent to another location; `location` is where the server
 * pointed, for the message.
 */
export class DeviceSignInRedirectError extends Error {
  override name = "DeviceSignInRedirectError";
  constructor(readonly status: number, readonly location: string | null) {
    super(`The server answered ${status} with a redirect${location ? ` to ${location}` : ""}; device sign-in follows no redirect`);
  }
}

/**
 * A request that sends something answered with a redirect, which the SDK
 * never follows (its body, a value or a credential, would go to wherever
 * the redirect points). A fetch that honours `redirect: "error"` rejects
 * before this; this is the answer of one that hands the redirect back.
 */
export class RedirectRefusedError extends Error {
  override name = "RedirectRefusedError";
  constructor(readonly status: number, readonly location: string | null) {
    super(`The server answered ${status} with a redirect${location ? ` to ${location}` : ""}; the request was not sent again`);
  }
}

/** A redirect handed back to a request that sends something: refused. */
function redirectRefused(method: string, res: Response): void {
  if (method === "GET" || method === "HEAD") return;
  // Browsers report a manual redirect as an opaque response (status 0).
  if ((res.status >= 300 && res.status < 400) || res.type === "opaqueredirect") {
    throw new RedirectRefusedError(res.status, res.headers.get("Location"));
  }
}

/** One poll of a device sign-in (POST /v1/auth/device/token). */
export type DeviceSignInPoll =
  | { state: "issued"; credential: IssuedCliCredential }
  | { state: "pending"; interval: number }
  | { state: "slow_down"; interval: number }
  | { state: "denied" }
  | { state: "expired" }
  | { state: "consumed"; credentialId: string | null };

export interface VarlatchClientOptions {
  server: string;
  /** Opaque Varlatch bearer credential; cookies never authenticate /v1. */
  token?: string;
  fetch?: typeof fetch;
  /**
   * How long to ride out 503 MAINTENANCE responses (restore and migration
   * windows, ADR-0036 D6) before surfacing them, honoring Retry-After (with
   * jitter) between attempts. The budget belongs to the client, not to each
   * call: a command that makes several calls waits at most this long across
   * one maintenance window. It starts at the first MAINTENANCE response and
   * resets once the server answers normally. Default 180000; 0 disables retry.
   */
  maintenanceRetryMs?: number;
  /** Called before each maintenance wait, e.g. to tell a user why nothing happens. */
  onMaintenance?: (wait: MaintenanceWait) => void;
  /**
   * A User-Agent header for every request, for clients that identify
   * themselves (the CLI sends `varlatch-cli/<version> (<platform>; <arch>)`,
   * plus `; assisted` in assisted mode). The server summarizes it as a
   * credential's client label and as the client of each audit event a
   * request records. Browsers may ignore it; omit it there.
   */
  userAgent?: string;
  /**
   * Called with the `Varlatch-Credential-Expires` header's value whenever a
   * response carries it: the server names the expiry of a machine's service
   * credential in its last 7 days on every response to it, errors
   * included. The CLI warns on stderr with it when the credential
   * came from VARLATCH_TOKEN.
   */
  onCredentialExpires?: (expiresAt: string) => void;
  /**
   * Called when the server answers STEP_UP_REQUIRED (ADR-0054 Decision 3):
   * the operation needs the person's approval with a trusted passkey, and
   * the server stored a pending approval for exactly this request. The
   * handler shows `approval.url` and waits (the CLI polls getApproval; the
   * dashboard shows its approval dialog). Resolve true once it is approved:
   * the client then repeats the identical request once, with the
   * Varlatch-Approval header. Resolve false, or throw, to surface the
   * STEP_UP_REQUIRED error instead. Without a handler the error surfaces.
   */
  onStepUp?: (approval: Approval) => Promise<boolean>;
  /**
   * An approved approval's id, sent as the Varlatch-Approval header with
   * every request that is not a GET: for a client that resumes after the
   * person approved (`varlatch ... --approval <id>`). An operation that
   * needs no approval ignores it.
   */
  approval?: string;
}

/** The pending approval a STEP_UP_REQUIRED error carries, or null for any other error. */
export function stepUpApproval(err: unknown): Approval | null {
  if (!(err instanceof VarlatchApiError) || err.code !== "STEP_UP_REQUIRED") return null;
  const approval = err.details?.approval as Approval | undefined;
  return approval && typeof approval.id === "string" ? approval : null;
}

/** Carries an approved step-up approval's id with the request it approves (ADR-0054 Decision 3). */
export const APPROVAL_HEADER = "Varlatch-Approval";

/** Names the presenting machine credential's expiry in its last 7 days (server side, ADR-0054 Decision 8). */
export const CREDENTIAL_EXPIRES_HEADER = "Varlatch-Credential-Expires";

/**
 * Set (true) on the RequestInit of a request that must reach the server at
 * most once, such as one that carries a pasted read credential. A custom
 * `fetch` (the dashboard's session fetch) must then never send it again: not
 * after a 401 and a refreshed session, nor for any other reason. It hands
 * the first response back as it is. `fetch` itself ignores the property.
 */
export const SEND_ONCE: unique symbol = Symbol.for("varlatch.sdk.sendOnce");

/** Whether `init` asks for SEND_ONCE: a custom fetch reads this before it would send a request again. */
export function isSendOnce(init: RequestInit | undefined): boolean {
  return (init as { [SEND_ONCE]?: unknown } | undefined)?.[SEND_ONCE] === true;
}

export interface MaintenanceWait {
  /** How long this wait lasts. */
  retryInMs: number;
  /** What remains of the client's maintenance budget after it. */
  remainingMs: number;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export interface OrgIdentity {
  id: string;
  name: string;
  kind: "human" | "service" | "workload" | "ci" | "broker" | "agent";
  disabled: boolean;
  /** A live member's built-in role; null for machines and former members. */
  orgRole: OrgRole | null;
  /** When a former member was removed or left (capability members.lifecycle); null otherwise. */
  removedAt?: string | null;
  /**
   * Most recent successful authentication by any of the identity's
   * credentials, ~60s granularity (ADR-0034). Null when never seen.
   */
  lastSeenAt?: string | null;
  /** Better Auth account email for humans; null/absent for machines. */
  email?: string | null;
  /** Avatar image (data or https URL) for humans; null/absent for machines. */
  image?: string | null;
}

/** The credential review (capability security.credential-review, ADR-0054 Decision 8). */
export type { CredentialExpiryReview, CredentialReview, ExpiringCredential, ReviewedCredential } from "@varlatch/protocol";
/** The approval keys of an Organization's admins (capability security.approval-keys, ADR-0054 Decision 4). */
export type { AdminApprovalKeys, ApprovalKey, ApprovalKeys } from "@varlatch/protocol";
/** The caller's own organization-level permissions (capability organizations.permissions). */
export type { OrganizationPermissions } from "@varlatch/protocol";
/** The caller's own permissions on a Project and each of its live Environments (capability projects.permissions). */
export type { EnvironmentPermissions, ProjectPermissions } from "@varlatch/protocol";
/** Refused outbound destinations (capabilities security.refused-destinations and installation.outbound, ADR-0057 Decision 8). */
export type {
  InstallationOutbound,
  InstallationRefusedDestination,
  OutboundDestinationKind,
  RefusedDestination,
  RefusedDestinations,
} from "@varlatch/protocol";
/** The offline watcher's state (capability installation.watcher, ADR-0072 Decision 7). */
export type { InstallationWatcher } from "@varlatch/protocol";
/** Client-side replica health (capability installation.replication, ADR-0075). */
export type { InstallationReplication } from "@varlatch/protocol";
import { refusedHeader, refusedUrl } from "./userinfo.js";

/** Diagnostics never print credential values (userinfo.ts). */
export { maskServer, maskUserinfo, maskUserinfoInText, refusedHeader, refusedUrl } from "./userinfo.js";

/**
 * fetch's own refusals, made before it is called, so that its message never
 * quotes a header value (the credential) or a URL's user name and password.
 * The errors are the same TypeErrors fetch throws, with those values left out.
 */
function checkRequest(url: string, headers: Record<string, string>): void {
  const badUrl = refusedUrl(url);
  if (badUrl) throw badUrl;
  for (const [name, value] of Object.entries(headers)) {
    const badHeader = refusedHeader(name, value);
    if (badHeader) throw badHeader;
  }
}

/** Credential metadata (ADR-0034 §2); never includes token material. */
export interface IdentityCredential {
  id: string;
  kind: "service" | "cli" | "browser" | "agent-run" | "oidc";
  name: string | null;
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  /**
   * Readable client summary, such as "Firefox on Linux"; null when unknown
   * or for kinds other than browser and cli, absent from older servers.
   */
  client?: string | null;
  /** An exercise-only credential (ADR-0060), and the run it is tied to, if any. */
  exerciseOnly?: boolean;
  runId?: string;
}

/**
 * A page of the audit listing. `credentials` describes the credentials its
 * events name, by ID (capability audit.attribution); absent from older
 * servers. Merge it across pages: each page describes its own events only.
 */
export interface AuditEventPage extends Page<Record<string, unknown>> {
  credentials?: Record<string, AuditCredential>;
}

export type {
  AuditExport,
  AuditExportChange,
  AuditExportChangeInput,
  AuditExportCheck,
  AuditExportCheckInput,
  AuditExportCreateInput,
  AuditExportCredentialChange,
  AuditExportCredentialInput,
  AuditExportDestination,
  AuditExportDestinationInput,
  AuditExportRetention,
  AuditExportStatus,
} from "@varlatch/protocol";
export type { Approval, ApprovalChange, ApprovalOptions, CredentialLifetimeConfig, SecurityControl, SecurityControlChange, SecurityControlChangeInput, SecurityControlList, SecurityControlMode, SecurityControlName } from "@varlatch/protocol";
export type { SecurityControlCounts, SecurityControlReport, SecurityReportEntry, SecurityReportReason } from "@varlatch/protocol";
export type { AuditCredential, AuditEventFilters, DeviceSignInLookup, DeviceSignInStarted, ExposureConfirmation, ExposureReport, Invitation, InvitationGroup, MachineReach, OrgRole, ReachAction, MemberRemoval, MemberReview, OrganizationDeletion, IncidentFreeze, IncidentFreezeLift, IncidentFreezeState, ResumingTarget, OwnCredential, OwnPasskey, PasskeyConfirmationOptions, IssuedCliCredential, Profile, TailnetDevice, TailnetEndpoint, WhoAmI } from "@varlatch/protocol";
/** Remote renewal (ADR-0074) and the notification URL its requests are announced at. */
/** A browser's web push subscription, as PushSubscription.toJSON() gives it. */
export interface PushSubscriptionInput {
  endpoint: string;
  p256dh: string;
  auth: string;
}
export type { ChosenRenewal, RenewalResult, MyMachine, MyMachineRemembering, MyMachineSession, NotificationUrlState, PendingRenewal, PushBrowser, PushState, RemoteRenewalSettings, RenewalEnrollment, RenewalEnrollmentPage, RenewalPage, RenewalState } from "@varlatch/protocol";

const AUDIT_FILTERS = [
  "decision",
  "eventType",
  "actorIdentityId",
  "actor",
  "projectId",
  "environmentId",
  "item",
  "since",
  "until",
] as const satisfies readonly (keyof AuditEventFilters)[];

function setAuditFilters(params: URLSearchParams, filters: AuditEventFilters): void {
  for (const name of AUDIT_FILTERS) {
    const value = filters[name];
    if (value) params.set(name, value);
  }
}

/** s without the slashes at its end, in one pass (a regular expression for it backtracks on a long run of them). */
function withoutTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 0x2f) end--;
  return s.slice(0, end);
}

/** What an aborted signal rejects with: its reason (null included), as fetch rejects. */
function abortReason(signal: AbortSignal): unknown {
  return signal.reason === undefined ? new DOMException("This operation was aborted", "AbortError") : signal.reason;
}

/** Waits ms, or rejects as soon as signal aborts (abortReason). */
function waitUnlessAborted(ms: number, signal: AbortSignal | undefined): Promise<void> {
  if (!signal) return new Promise((resolve) => setTimeout(resolve, ms));
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(abortReason(signal));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortReason(signal));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export class VarlatchClient {
  readonly server: string;
  private readonly token: string | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly maintenanceRetryMs: number;
  private readonly onMaintenance: ((wait: MaintenanceWait) => void) | undefined;
  private readonly userAgent: string | undefined;
  private readonly onCredentialExpires: ((expiresAt: string) => void) | undefined;
  private readonly onStepUp: ((approval: Approval) => Promise<boolean>) | undefined;
  private readonly approval: string | undefined;
  /** End of the current maintenance budget; null while the server answers normally. */
  private maintenanceDeadline: number | null = null;

  constructor(options: VarlatchClientOptions) {
    this.server = withoutTrailingSlashes(options.server);
    this.token = options.token;
    this.maintenanceRetryMs = options.maintenanceRetryMs ?? 180_000;
    this.onMaintenance = options.onMaintenance;
    this.userAgent = options.userAgent;
    this.onCredentialExpires = options.onCredentialExpires;
    this.onStepUp = options.onStepUp;
    this.approval = options.approval;
    // Bind to globalThis: browsers throw "Illegal invocation" when window
    // fetch is called with a foreign `this`.
    this.fetchImpl = options.fetch ?? ((...args) => globalThis.fetch(...args));
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
    signal?: AbortSignal,
  ): Promise<T> {
    const sent = this.approval && method !== "GET" && !(APPROVAL_HEADER in headers)
      ? { ...headers, [APPROVAL_HEADER]: this.approval }
      : headers;
    try {
      return await this.requestApproved<T>(method, path, body, sent, signal);
    } catch (err) {
      // A step-up approval (ADR-0054 Decision 3): wait for the person, then
      // repeat the identical request once, carrying the approval.
      const approval = stepUpApproval(err);
      if (!approval || !this.onStepUp || APPROVAL_HEADER in sent) throw err;
      if (!(await this.onStepUp(approval))) throw err;
      return this.requestApproved<T>(method, path, body, { ...sent, [APPROVAL_HEADER]: approval.id }, signal);
    }
  }

  /**
   * A request carrying an approval whose read the server found stale (an
   * export's values changed between its snapshot and the approval's use,
   * ADR-0054 amendment C) left the approval unused: repeat it, with the same
   * approval, at most twice. Each repeat reads afresh.
   */
  private async requestApproved<T>(
    method: string,
    path: string,
    body: unknown,
    headers: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<T> {
    for (let repeats = 0; ; repeats++) {
      try {
        return await this.requestRiding<T>(method, path, body, headers, signal);
      } catch (err) {
        const stale = err instanceof VarlatchApiError && err.code === "STATE_CHANGED" && err.details?.reason === "stale-capture";
        if (!stale || !(APPROVAL_HEADER in headers) || repeats >= 2) throw err;
      }
    }
  }

  private async requestRiding<T>(
    method: string,
    path: string,
    body: unknown,
    headers: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<T> {
    // Installation maintenance that must isolate (restore, schema migration)
    // rejects requests before processing them with a retryable 503
    // MAINTENANCE + Retry-After. Ride out the window here so every consumer
    // — CI, scripts, status bars — survives it without special handling.
    // Bounded, per client: a wedged installation still surfaces as
    // MAINTENANCE, just not instantly, and never as an auth failure.
    for (;;) {
      const res = await this.requestOnce(method, path, body, headers, signal);
      if (res.status !== 503) {
        this.maintenanceDeadline = null;
        return this.finish<T>(res);
      }
      const parsed = await res
        .clone()
        .json()
        .catch(() => undefined);
      if ((parsed as ApiError | undefined)?.error?.code !== "MAINTENANCE") return this.finish<T>(res);
      const deadline = (this.maintenanceDeadline ??= Date.now() + this.maintenanceRetryMs);
      const remaining = deadline - Date.now();
      if (remaining <= 0) return this.finish<T>(res);
      const after = Number(res.headers.get("Retry-After"));
      const base = (Number.isFinite(after) && after >= 0 ? after : 5) * 1000;
      // ±20% jitter: clients released by one window don't return in lockstep.
      const retryInMs = Math.min(Math.round(base * (0.8 + 0.4 * Math.random())), remaining);
      if (signal?.aborted) throw abortReason(signal);
      this.onMaintenance?.({ retryInMs, remainingMs: remaining - retryInMs });
      // The request's signal ends the wait too, as it would the request.
      await waitUnlessAborted(retryInMs, signal);
    }
  }

  private async requestOnce(
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
    signal?: AbortSignal,
    once = false,
  ): Promise<Response> {
    const sent = {
      ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      ...(this.userAgent ? { "User-Agent": this.userAgent } : {}),
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...headers,
    };
    checkRequest(`${this.server}${path}`, sent);
    const init: RequestInit & { [SEND_ONCE]?: true } = {
      method,
      headers: sent,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      // A request that sends something (a value, a credential, an
      // approval) never follows a redirect: fetch repeats a 307/308 with
      // its body and its headers but the bearer to wherever Location
      // points. The API never redirects, so a redirect fails the request,
      // with nothing sent again (redirectRefused).
      ...(method !== "GET" && method !== "HEAD" ? { redirect: "error" as const } : {}),
      ...(signal ? { signal } : {}),
    };
    if (once) init[SEND_ONCE] = true;
    const res = await this.fetchImpl(`${this.server}${path}`, init);
    this.noticeCredentialExpiry(res);
    redirectRefused(method, res);
    return res;
  }

  /** Hands the presenting credential's announced expiry to onCredentialExpires, before the response is read. */
  private noticeCredentialExpiry(res: Response): void {
    const expiresAt = this.onCredentialExpires ? res.headers.get(CREDENTIAL_EXPIRES_HEADER) : null;
    if (expiresAt) this.onCredentialExpires?.(expiresAt);
  }

  private async finish<T>(res: Response): Promise<T> {
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    // A body that is not JSON (a reverse proxy's HTML error page, a captive
    // portal) keeps its HTTP status as a VarlatchApiError instead of
    // surfacing as a SyntaxError; its content is never echoed.
    let parsed: unknown;
    let json = true;
    try {
      parsed = text ? (JSON.parse(text) as unknown) : undefined;
    } catch {
      json = false;
    }
    const fallback = (message: string) =>
      new VarlatchApiError(res.status, {
        code: "INTERNAL",
        message,
        requestId: res.headers.get("X-Request-Id") ?? "unknown",
      });
    if (!res.ok) {
      const err = (parsed as ApiError | undefined)?.error;
      if (json && err) throw new VarlatchApiError(res.status, err);
      throw fallback(json ? `HTTP ${res.status}` : `HTTP ${res.status}; the response is not a Varlatch API error (${contentType(res)})`);
    }
    if (!json) throw fallback(`HTTP ${res.status}; the response is not JSON (${contentType(res)})`);
    return parsed as T;
  }

  meta(): Promise<Meta> {
    return this.request("GET", "/v1/meta");
  }

  /** Where a browser reads tailnet-protected values; null when this installation serves none (capability tailnet.browser-reads). */
  tailnetEndpoint(): Promise<TailnetEndpoint> {
    return this.request("GET", "/v1/tailnet/endpoint");
  }

  /** The caller's device as the tailnet browser endpoint verified it; only that endpoint serves this. */
  tailnetContext(): Promise<TailnetDevice> {
    return this.request("GET", "/v1/tailnet/context");
  }

  listOrganizations(): Promise<Page<Organization>> {
    return this.request("GET", "/v1/organizations");
  }

  createOrganization(input: { name: string; slug: string }): Promise<Organization> {
    return this.request("POST", "/v1/organizations", input);
  }

  getOrganization(org: string): Promise<Organization> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}`);
  }

  /** Rename an organization's display name; its slug never changes (capability organizations.rename). */
  renameOrganization(org: string, name: string): Promise<Organization> {
    return this.request("PATCH", `/v1/organizations/${encodeURIComponent(org)}`, { name });
  }

  listProjects(org: string): Promise<Page<Project>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/projects`);
  }

  createProject(
    org: string,
    input: { name: string; slug: string; contractAuthority: "git" | "managed" },
  ): Promise<Project> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects`, input);
  }

  /** Rename a project's display name; its slug never changes (capability projects.rename). */
  renameProject(org: string, project: string, name: string): Promise<Project> {
    return this.request(
      "PATCH",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}`,
      { name },
    );
  }

  /** The Organization's open deletion request, or null (capability organizations.delete). */
  async organizationDeletion(org: string): Promise<OrganizationDeletion | null> {
    const res = await this.request<{ deletion: OrganizationDeletion | null }>("GET", `/v1/organizations/${encodeURIComponent(org)}/deletion`);
    return res.deletion;
  }

  /** Schedule the Organization's deletion; it freezes the Organization (capability organizations.delete). */
  scheduleOrganizationDeletion(org: string, opts: { afterDays?: number } = {}): Promise<OrganizationDeletion> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/deletion`, opts);
  }

  /** A second admin's approval of this deletion request. */
  approveOrganizationDeletion(org: string, deletionId: string): Promise<OrganizationDeletion> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/deletion/${encodeURIComponent(deletionId)}/approve`, {});
  }

  /**
   * The Organization's open incident freeze, or null, the Sync Targets that
   * resume pushing when it is lifted, and the last freezes (capability
   * organizations.incident-freeze, ADR-0055). Readable while frozen.
   */
  incidentFreeze(org: string): Promise<IncidentFreezeState> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/incident-freeze`);
  }

  /**
   * Freeze the Organization for an incident: every read and write of its
   * members and machines is refused (ORGANIZATION_FROZEN) except inspection,
   * audit, recovery and the lift. A person's credential with
   * organization.manage; no approval.
   */
  freezeOrganization(org: string, reason: string): Promise<IncidentFreeze> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/incident-freeze`, { reason });
  }

  /**
   * Lift this freeze. Always needs a step-up approval with a trusted
   * passkey: the server answers STEP_UP_REQUIRED, which onStepUp handles
   * (or the error surfaces).
   */
  liftIncidentFreeze(org: string, freezeId: string): Promise<IncidentFreezeLift> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/incident-freeze/${encodeURIComponent(freezeId)}/lift`, {});
  }

  /** Cancel this deletion request; what it suspended comes back. */
  cancelOrganizationDeletion(org: string, deletionId: string): Promise<OrganizationDeletion> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/deletion/${encodeURIComponent(deletionId)}/cancel`, {});
  }

  /** A deleted Organization's audit log, for its readers. */
  listDeletedOrganizationAuditEvents(
    organizationId: string,
    opts: { limit?: number; cursor?: string } = {},
  ): Promise<Pick<AuditEventPage, "items" | "nextCursor">> {
    const params = new URLSearchParams();
    if (opts.limit) params.set("limit", String(opts.limit));
    if (opts.cursor) params.set("cursor", opts.cursor);
    const query = params.size ? `?${params}` : "";
    return this.request("GET", `/v1/deleted-organizations/${encodeURIComponent(organizationId)}/audit-events${query}`);
  }

  /**
   * Delete a project (capability projects.delete): tombstones it and its
   * environments and erases every value version from the live database.
   */
  deleteProject(
    org: string,
    project: string,
  ): Promise<{
    projectId: string;
    slug: string;
    environments: number;
    values: number;
    versionsErased: number;
    capabilitiesRevoked: number;
    targetsRevoked: number;
    teamLinksRemoved: number;
  }> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}`);
  }

  listEnvironments(org: string, project: string): Promise<Page<Environment>> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments`,
    );
  }

  createEnvironment(
    org: string,
    project: string,
    input: {
      name: string;
      tier?: Tier;
      kind?: "shared" | "personal" | "preview";
      parentEnvironmentId?: string;
      expiresAt?: string;
    },
  ): Promise<Environment> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments`,
      input,
    );
  }

  deleteEnvironment(org: string, project: string, environment: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}`,
    );
  }

  /** The apps that may ask a person to connect them (capability apps.connect). */
  listConnectApps(): Promise<Page<{ returnTo: string }>> {
    return this.request("GET", "/v1/connect-apps");
  }

  /**
   * Let an app read every value of an environment (capability apps.connect).
   * Always needs the person's approval; the credential is sealed to the
   * app's key.
   */
  connectApp(org: string, project: string, environment: string, input: ConnectAppInput): Promise<ConnectedApp> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/connected-apps`, input);
  }

  /**
   * Let an app that signs in with its own OIDC tokens have secrets used
   * (capability apps.connect-tokens). Always needs the person's approval;
   * makes no credential.
   */
  connectAppWithTokens(org: string, project: string, input: ConnectAppWithTokensInput): Promise<ConnectedAppWithTokens> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/connected-apps`, input);
  }

  /**
   * Make a link a person enters one Secret's value with, once (capability
   * values.entry-links, ADR-0063). The address is in this answer only.
   */
  createEntryLink(org: string, project: string, environment: string, input: EntryLinkInput): Promise<CreatedEntryLink> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/entry-links`, input);
  }

  /** The environment's entry links: a machine's own, a person's all (config.value.write). */
  listEntryLinks(org: string, project: string, environment: string): Promise<Page<EntryLink>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/entry-links`);
  }

  /** One entry link: its status says whether the value was entered. */
  getEntryLink(org: string, project: string, environment: string, entryLinkId: string): Promise<EntryLink> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/entry-links/${encodeURIComponent(entryLinkId)}`);
  }

  /** Cancel a pending entry link. */
  cancelEntryLink(org: string, project: string, environment: string, entryLinkId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/entry-links/${encodeURIComponent(entryLinkId)}`);
  }

  /** The environment's own OAuth connections (capability oauth.connections, ADR-0062): no secret and no token of them. */
  listOAuthConnections(
    org: string,
    project: string,
    environment: string,
  ): Promise<Page<OAuthConnection> & { redirectBase?: string | null }> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections`);
  }

  createOAuthConnection(org: string, project: string, environment: string, input: OAuthConnectionInput): Promise<OAuthConnection> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections`, input);
  }

  /** What a connection to this provider would pin, and the redirect URI to register there. */
  discoverOAuthProvider(
    org: string,
    project: string,
    environment: string,
    input: { provider: OAuthProviderInput; grant?: OAuthGrant },
  ): Promise<OAuthDiscovery> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections/discovery`, input);
  }

  getOAuthConnection(org: string, project: string, environment: string, item: string): Promise<OAuthConnection> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections/${encodeURIComponent(item)}`);
  }

  updateOAuthConnection(
    org: string,
    project: string,
    environment: string,
    item: string,
    change: OAuthConnectionChange,
  ): Promise<OAuthConnection> {
    return this.request("PATCH", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections/${encodeURIComponent(item)}`, change);
  }

  /** Begin connecting: where to send the browser. A person in their dashboard session only. */
  startOAuthAuthorization(
    org: string,
    project: string,
    environment: string,
    item: string,
    input: { confirmAccountChange?: boolean; expectedVersionId?: string } = {},
  ): Promise<OAuthAuthorization> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections/${encodeURIComponent(item)}/authorizations`, input);
  }

  completeOAuthAuthorization(
    org: string,
    project: string,
    environment: string,
    item: string,
    answer: OAuthAuthorizationAnswer,
  ): Promise<OAuthAuthorizationOutcome> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections/${encodeURIComponent(item)}/authorizations/complete`, answer);
  }

  refreshOAuthConnection(org: string, project: string, environment: string, item: string): Promise<OAuthRefresh> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections/${encodeURIComponent(item)}/refresh`);
  }

  /** Revokes its tokens at the provider, unless told not to, and forgets them here in every case. */
  disconnectOAuthConnection(
    org: string,
    project: string,
    environment: string,
    item: string,
    input: { revokeAtProvider?: boolean } = {},
  ): Promise<OAuthDisconnection> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/oauth-connections/${encodeURIComponent(item)}/disconnect`, input);
  }

  setValue(
    org: string,
    project: string,
    environment: string,
    item: string,
    /** A value, or the seed of one-time codes as an otpauth:// URI (capability values.totp; an older server refuses it). */
    input: ({ value: string } | { otpauth: string }) & { expectedVersionId?: string },
    opts: { idempotencyKey?: string } = {},
  ): Promise<ValueVersion> {
    return this.request(
      "PUT",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/values/${encodeURIComponent(item)}`,
      input,
      opts.idempotencyKey ? { "Idempotency-Key": opts.idempotencyKey } : {},
    );
  }

  deleteValue(org: string, project: string, environment: string, item: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/values/${encodeURIComponent(item)}`,
    );
  }

  /** Begin a dual-phase rotation (ADR-0027): new primary + retiring overlap. */
  beginRotation(
    org: string,
    project: string,
    environment: string,
    item: string,
    /** Of a seed of one-time codes, to another seed: otpauth (capability values.totp). */
    input: ({ value: string } | { otpauth: string }) & { expectedVersionId?: string; graceSeconds?: number },
  ): Promise<ValueRotation> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/values/${encodeURIComponent(item)}/rotations`,
      input,
    );
  }

  /** Complete a rotation early, dropping the retiring value. */
  completeRotation(
    org: string,
    project: string,
    environment: string,
    item: string,
  ): Promise<ValueRotation> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/values/${encodeURIComponent(item)}/rotations/complete`,
      {},
    );
  }

  effectiveConfiguration(
    org: string,
    project: string,
    environment: string,
    /** `purpose` (capability `disclosure.purpose.export`) is recorded with the values read. */
    opts: { includeValues?: boolean; purpose?: DisclosurePurpose } = {},
  ): Promise<EffectiveConfiguration> {
    const params = [
      ...(opts.includeValues ? ["include=values"] : []),
      ...(opts.purpose ? [`purpose=${encodeURIComponent(opts.purpose)}`] : []),
    ];
    const query = params.length > 0 ? `?${params.join("&")}` : "";
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/effective-configuration${query}`,
    );
  }

  /**
   * Explicit Secret disclosure. `purpose` (capability
   * secrets.disclosure-purpose) is recorded in the audit events and changes
   * nothing else; a server without the capability ignores it.
   */
  discloseSecrets(
    org: string,
    project: string,
    environment: string,
    request:
      | (({ items: string[] } | { scope: "all-authorized-secrets" }) & { purpose?: DisclosurePurpose; totpSeeds?: undefined })
      /** Also the seeds of one-time codes among the items, each as its otpauth:// URI (capability values.totp). */
      | { items: string[]; totpSeeds: true },
  ): Promise<{
    items: {
      name: string;
      versionId: string;
      value: string;
      retiring?: { versionId: string; value: string };
      /** Present when value is a seed. */
      totp?: OneTimeCode;
    }[];
    withheld: string[];
    /** Present when the caller also holds config.metadata.read. */
    manifest?: StateManifest;
    stateDigest?: string;
    callerView?: CallerView;
  }> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/disclosures`,
      request,
    );
  }

  /**
   * Strict retrieval (capability retrieval.strict): every value this caller
   * may receive, the state manifest, the caller view, the Contract, and the
   * validation of exactly those values, from one snapshot, in one request.
   */
  strictRetrieval(
    org: string,
    project: string,
    environment: string,
    mode: "strict" | "preflight" = "strict",
  ): Promise<StrictRetrieval> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/retrievals`,
      { mode },
    );
  }

  applyChangeSet(
    org: string,
    project: string,
    environment: string,
    changes: (
      | { op: "set"; item: string; value: string; expectedVersionId?: string }
      /** The seed of one-time codes (capability values.totp). */
      | { op: "set"; item: string; otpauth: string; expectedVersionId?: string }
      | { op: "delete"; item: string; expectedVersionId?: string }
    )[],
    opts: { idempotencyKey?: string } = {},
  ): Promise<{ changeSetId: string; results: { item: string; op: "set" | "delete"; versionId: string | null }[] }> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/changes`,
      { changes },
      opts.idempotencyKey ? { "Idempotency-Key": opts.idempotencyKey } : {},
    );
  }

  validateEnvironment(org: string, project: string, environment: string): Promise<ValidationReport> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/validate`,
      {},
    );
  }

  getActiveContract(org: string, project: string): Promise<ContractRevision> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/contract`,
    );
  }

  /** One stored revision by ID, active or not (capability contracts.revision-by-id). */
  getContractRevision(org: string, project: string, revisionId: string): Promise<ContractRevision> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/contract/revisions/${encodeURIComponent(revisionId)}`,
    );
  }

  pushContractRevision(
    org: string,
    project: string,
    input: { contract: unknown; provenance?: Record<string, string> },
  ): Promise<ContractRevision> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/contract/revisions`,
      input,
    );
  }

  activateContractRevision(org: string, project: string, revisionId: string): Promise<ContractRevision> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/contract/revisions/${encodeURIComponent(revisionId)}/activate`,
      {},
    );
  }

  /**
   * The token is returned once; `id` (servers with invitations.manage) is what list and revoke use.
   * `groups` are group and team IDs the invitee joins when they accept (capability
   * invitations.groups; naming any needs policy.manage too). An older server ignores them:
   * check the capability before offering it. Left out when empty, so the request is the one
   * any server accepts.
   */
  createInvitation(
    org: string,
    input: { name: string; role: OrgRole; groups?: string[] },
  ): Promise<{ id?: string; token: string; expiresAt: string; groups?: InvitationGroup[] }> {
    const { groups, ...rest } = input;
    const body = groups && groups.length > 0 ? { ...rest, groups } : rest;
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/invitations`, body);
  }

  /**
   * The organization's invitations, newest first (capability
   * invitations.manage): pending only unless `status` is "all". Metadata
   * only, never a token. `groupsReported` is true from a server that reports
   * each invitation's groups (an item without `groups` then names none);
   * an older server omits it.
   */
  listInvitations(
    org: string,
    opts: { status?: "pending" | "all"; limit?: number; cursor?: string } = {},
  ): Promise<{ items: Invitation[]; nextCursor: string | null; groupsReported?: boolean }> {
    const params = new URLSearchParams();
    if (opts.status) params.set("status", opts.status);
    if (opts.limit) params.set("limit", String(opts.limit));
    if (opts.cursor) params.set("cursor", opts.cursor);
    const query = params.size ? `?${params}` : "";
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/invitations${query}`);
  }

  /** Revoke a pending invitation; its token stops working at once (capability invitations.manage). */
  revokeInvitation(org: string, invitationId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/invitations/${encodeURIComponent(invitationId)}`,
    );
  }

  /**
   * Remove a person from the Organization, or leave it with "me" (capability
   * members.lifecycle, ADR-0052). Returns what to review: removal changes
   * nothing that belongs to the Organization.
   */
  removeMember(org: string, member: string): Promise<MemberRemoval> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/members/${encodeURIComponent(member)}`,
    );
  }

  /**
   * Admin, member or viewer (capability members.lifecycle): a higher role is
   * a promotion, refused while the Organization is frozen; the last admin
   * cannot be demoted.
   */
  changeMemberRole(
    org: string,
    member: string,
    role: OrgRole,
  ): Promise<{ identityId: string; role: OrgRole; previousRole: OrgRole }> {
    return this.request(
      "PATCH",
      `/v1/organizations/${encodeURIComponent(org)}/members/${encodeURIComponent(member)}`,
      { role },
    );
  }

  /**
   * What a current or former member received, could reach at removal, and
   * set up (capability members.lifecycle; needs audit.read). Never a value.
   */
  memberExposure(org: string, member: string): Promise<ExposureReport> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/members/${encodeURIComponent(member)}/exposure`,
    );
  }

  /** Record that an exposed version was revoked at its provider; once per version. */
  confirmExposureRevocation(org: string, member: string, versionId: string): Promise<ExposureConfirmation> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/members/${encodeURIComponent(member)}/exposure/confirmations`,
      { versionId },
    );
  }

  /** What a live member set up that may keep working without them (capability members.lifecycle). */
  reviewMember(org: string, member: string): Promise<MemberReview> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/members/${encodeURIComponent(member)}/review`,
    );
  }

  listRequirements(org: string): Promise<Page<Requirement>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/requirements`);
  }

  /**
   * Edit a Requirement in place. While the Organization enforces
   * requirement-protection, an edit that changes anything needs a step-up
   * approval: STEP_UP_REQUIRED, which onStepUp handles.
   */
  updateRequirement(
    org: string,
    requirementId: string,
    patch: {
      expectedVersion: number;
      target?: { kind: "tier"; tier: Tier } | { kind: "environments"; environmentIds: string[] };
      selector?: { tailnet: string; tags?: string[]; users?: string[]; nodes?: string[] };
    },
  ): Promise<Requirement> {
    return this.request(
      "PATCH",
      `/v1/organizations/${encodeURIComponent(org)}/requirements/${encodeURIComponent(requirementId)}`,
      patch,
    );
  }

  createTailnetRequirement(
    org: string,
    input: {
      target: { kind: "tier"; tier: Tier } | { kind: "environments"; environmentIds: string[] };
      selector: { tailnet: string; tags?: string[]; users?: string[]; nodes?: string[] };
    },
  ): Promise<{ id: string }> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/requirements`, {
      kind: "tailnet",
      ...input,
    });
  }

  /**
   * Revoke a Requirement. While the Organization enforces
   * requirement-protection, the server answers STEP_UP_REQUIRED, which
   * onStepUp handles (or the error surfaces).
   */
  deleteRequirement(org: string, requirementId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/requirements/${encodeURIComponent(requirementId)}`,
    );
  }

  /**
   * Create a machine identity; a service, workload or broker identity gets
   * its first credential, returned once. While the Organization enforces
   * credential-lifetime, that credential gets its default lifetime when no
   * credentialTtlSeconds is given, and one above its maximum is refused with
   * CREDENTIAL_LIFETIME_EXCEEDED.
   */
  createIdentity(
    org: string,
    input: {
      name: string;
      kind: "service" | "workload" | "ci" | "broker" | "agent";
      credentialTtlSeconds?: number;
      credentialMaxUses?: number;
    },
  ): Promise<CreatedIdentity> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/identities`, input);
  }

  issueCapability(
    org: string,
    project: string,
    environment: string,
    input: {
      agentIdentityId: string;
      items: string[];
      /** Hosts; or pages (web:https://host/path) and applications (app:name@broker), capability capabilities.destination-kinds. */
      destinations: string[];
      /** Per item, 1 to 4 substitution targets (header:, query:, json:, form:; pipe: and field:, capability capabilities.target-kinds). */
      targets: Record<string, string[]>;
      ttlSeconds: number;
      runId?: string;
      /** The Broker it is for, when not the caller (capability capabilities.delegate). */
      brokerIdentityId?: string;
      /** Exercised once (capability capabilities.single-use; an older server ignores it). */
      singleUse?: boolean;
      /** Agent-safe strict preflight: the state the preflight retrieval saw. */
      precondition?: {
        projectId: string;
        environmentId: string;
        stateDigest: string;
        stateDigests: StrictRetrieval["stateDigests"];
      };
    },
  ): Promise<IssuedCapability> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/capabilities`,
      input,
    );
  }

  listCapabilities(org: string, project: string, environment: string): Promise<Page<CapabilitySummary>> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/capabilities`,
    );
  }

  revokeCapability(org: string, project: string, environment: string, capabilityId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/capabilities/${encodeURIComponent(capabilityId)}`,
    );
  }

  exerciseCapability(
    org: string,
    project: string,
    environment: string,
    capabilityId: string,
    input: {
      capabilitySecret: string;
      /**
       * Where the values go: a host, or (capability capabilities.destination-kinds, ADR-0064) the page whose field
       * it is, as the browser has its address, or an application on this machine. Report what is there, not what
       * should be. An older server refuses the last two.
       */
      destination: { host: string; port: number } | { url: string; topUrl?: string } | { app: string };
      /** Each substitution the Broker will make: an item and one of its recorded targets. */
      placements: { item: string; target: string }[];
      /**
       * Still valid for this long: one-time codes among the items, else the next one (capability values.totp), and
       * access tokens of OAuth connections, else refreshed first (capability oauth.connections).
       */
      minValiditySeconds?: number;
      /** One-time codes among the items: none given before, else RATE_LIMITED (capability values.totp). */
      fresh?: boolean;
    },
  ): Promise<CapabilityExercise> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}/capabilities/${encodeURIComponent(capabilityId)}/exercises`,
      input,
    );
  }

  issueAgentCredential(
    org: string,
    identityId: string,
    input: { ttlSeconds: number; runId?: string },
  ): Promise<IssuedAgentCredential> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/credentials`,
      input,
    );
  }

  revokeAgentCredential(org: string, identityId: string, credentialId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/credentials/${encodeURIComponent(credentialId)}`,
    );
  }

  // ---- Machine identity lifecycle (ADR-0034; capability identity.lifecycle).

  listIdentityCredentials(org: string, identityId: string): Promise<Page<IdentityCredential>> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/credentials`,
    );
  }

  /**
   * Issue another service credential for an in-org service, workload, or
   * broker identity (identity.manage; capability identity.credentials.issue).
   * The token is in the response only: it is never retrievable again. While
   * the Organization enforces credential-lifetime, a request without
   * ttlSeconds gets its default lifetime, and one above its maximum is
   * refused with CREDENTIAL_LIFETIME_EXCEEDED.
   */
  issueMachineCredential(
    org: string,
    identityId: string,
    input: { name: string; ttlSeconds?: number; maxUses?: number },
  ): Promise<IssuedMachineCredential> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/credentials`,
      input,
    );
  }

  /** The Organization's Security Controls (capability security.controls). */
  listSecurityControls(org: string): Promise<SecurityControlList> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/security/controls`);
  }

  /**
   * What the Security Controls in report mode counted: per control, the
   * last `days` days (1 to 30, 30 by default), the current hour's live
   * counts, and entries per operation, reason and actor
   * (organization.manage; capability security.report).
   */
  securityControlReport(org: string, opts: { days?: number } = {}): Promise<SecurityControlReport> {
    const query = opts.days === undefined ? "" : `?days=${encodeURIComponent(String(opts.days))}`;
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/security/control-report${query}`);
  }

  /**
   * The caller's own role and organization-level actions in `org`
   * (organization.read; capability organizations.permissions). `signal`
   * aborts the request (the dashboard gives up on one that a newer read
   * replaced, or that took too long).
   */
  myOrganizationPermissions(org: string, options: { signal?: AbortSignal } = {}): Promise<OrganizationPermissions> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/me/permissions`, undefined, {}, options.signal);
  }

  /**
   * The caller's own role, project-scoped actions, and per-environment
   * actions on `project` in `org` (project.read; capability
   * projects.permissions). Actions constrained by an active Tailnet
   * Requirement appear in `conditionalActions`.
   */
  myProjectPermissions(org: string, project: string, options: { signal?: AbortSignal } = {}): Promise<ProjectPermissions> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/permissions`,
      undefined,
      {},
      options.signal,
    );
  }

  /**
   * The approval keys of the Organization's admins: per admin, trusted and
   * unconfirmed passkeys by name, never key material (organization.manage;
   * capability security.approval-keys).
   */
  securityApprovalKeys(org: string): Promise<ApprovalKeys> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/security/approval-keys`);
  }

  /**
   * The Organization's configured destinations this installation's outbound
   * policy refuses: kind, name, host, reason and since when
   * (organization.manage; capability security.refused-destinations). Never
   * the host's allow list or a resolved address.
   */
  refusedDestinations(org: string): Promise<RefusedDestinations> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/security/refused-destinations`);
  }

  /**
   * Change one Security Control. Loosening needs a step-up approval: the
   * server answers STEP_UP_REQUIRED, which onStepUp handles (or the error
   * surfaces). enforce is accepted only for a control this server can
   * enforce (capability security.enforce.<control>, the control's
   * availableModes); for the others it is refused with
   * CONTROL_MODE_UNAVAILABLE.
   */
  changeSecurityControl(
    org: string,
    control: SecurityControlName,
    input: SecurityControlChangeInput,
  ): Promise<SecurityControlChange> {
    return this.request(
      "PATCH",
      `/v1/organizations/${encodeURIComponent(org)}/security/controls/${encodeURIComponent(control)}`,
      input,
    );
  }

  /**
   * The Organization's audit export to object storage and its status, and
   * whether the host operator left audit export on (organization.manage;
   * capability audit.storage-export, ADR-0056). Never the key.
   */
  getAuditExport(org: string): Promise<AuditExportStatus> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/audit-export`);
  }

  /** Create the Organization's audit export; the destination is probed first. Needs no approval. */
  createAuditExport(org: string, input: AuditExportCreateInput): Promise<AuditExport> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/audit-export`, input);
  }

  /**
   * Change the export's destination or retention. A destination change, a
   * shorter or removed retention, or compliance to governance always needs
   * a step-up approval (STEP_UP_REQUIRED, handled by onStepUp).
   */
  changeAuditExport(org: string, input: AuditExportChangeInput): Promise<AuditExportChange> {
    return this.request("PATCH", `/v1/organizations/${encodeURIComponent(org)}/audit-export`, input);
  }

  /** Replace the export's key: always needs a step-up approval. */
  replaceAuditExportCredential(org: string, input: AuditExportCredentialChange): Promise<AuditExport> {
    return this.request("PUT", `/v1/organizations/${encodeURIComponent(org)}/audit-export/credential`, input);
  }

  /** Remove the export: always needs a step-up approval. What was delivered stays at the destination. */
  removeAuditExport(org: string, expectedVersion: number): Promise<AuditExport> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/audit-export?expectedVersion=${encodeURIComponent(String(expectedVersion))}`);
  }

  /** Probe a destination without saving anything: with the key given, or the live export's own key for its own destination. */
  checkAuditExport(org: string, input: AuditExportCheckInput): Promise<AuditExportCheck> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/audit-export/check`, input);
  }

  /**
   * The Organization's machine credentials never used, idle for 30 days, or
   * without expiry, with identity and last use, and the service credentials
   * expiring within 7 days or expired (identity.manage; capability
   * security.credential-review). Reporting only; never a token.
   */
  credentialReview(org: string): Promise<CredentialReview> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/security/credential-review`);
  }

  /** Revoke a service/oidc credential of an in-org machine identity (identity.manage). */
  revokeIdentityCredential(org: string, identityId: string, credentialId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/credentials/${encodeURIComponent(credentialId)}`,
    );
  }

  renameIdentity(org: string, identityId: string, name: string): Promise<{ id: string; name: string }> {
    return this.request(
      "PATCH",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}`,
      { name },
    );
  }

  /** Disables the identity and revokes all of its credentials transactionally. */
  retireIdentity(org: string, identityId: string): Promise<{ id: string; disabled: boolean }> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/retire`,
    );
  }

  /**
   * What a machine identity's Grants allow, per Project and Environment,
   * with the Tailnet Requirements that would constrain each action as
   * conditions (capability identity.reach; needs identity.read and
   * policy.read). Read-only: never evaluated against a request, never stored.
   */
  machineReach(org: string, identityId: string): Promise<MachineReach> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/reach`,
    );
  }

  /** Clears disabled only; the identity has zero working credentials afterwards. */
  reactivateIdentity(org: string, identityId: string): Promise<{ id: string; disabled: boolean }> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/reactivate`,
    );
  }

  createOidcBinding(
    org: string,
    identityId: string,
    input: {
      issuer: string;
      audience: string;
      subject: string;
      claims?: Record<string, string>;
      /** Limits (capability auth.oidc.limits; an older server ignores them). */
      exerciseOnly?: boolean;
      runIdClaim?: string;
      singleExchange?: boolean;
    },
  ): Promise<OidcBinding> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/oidc-bindings`,
      input,
    );
  }

  listOidcBindings(org: string, identityId: string): Promise<Page<OidcBinding>> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/oidc-bindings`,
    );
  }

  revokeOidcBinding(org: string, identityId: string, bindingId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/identities/${encodeURIComponent(identityId)}/oidc-bindings/${encodeURIComponent(bindingId)}`,
    );
  }

  /**
   * Trade the short-lived browser-handoff bearer (ADR-0024) for a
   * longer-lived CLI credential. The presenting bearer is revoked.
   */
  exchangeCliCredential(input: { ttlSeconds?: number; name?: string } = {}): Promise<IssuedCliCredential> {
    return this.request("POST", "/v1/me/credentials/cli", input);
  }

  /**
   * The CLI's device sign-in calls (capability auth.device). One request
   * each: no maintenance retry, and no redirect followed (the body carries
   * the device code, a bearer), so a redirect throws
   * DeviceSignInRedirectError. `signal` bounds the request.
   */
  private async deviceRequest(path: string, body: unknown, signal: AbortSignal | undefined): Promise<Response> {
    const sent = {
      ...(this.userAgent ? { "User-Agent": this.userAgent } : {}),
      "Content-Type": "application/json",
    };
    checkRequest(`${this.server}${path}`, sent);
    const res = await this.fetchImpl(`${this.server}${path}`, {
      method: "POST",
      headers: sent,
      body: JSON.stringify(body),
      redirect: "manual",
      ...(signal ? { signal } : {}),
    });
    // Browsers report a manual redirect as an opaque response (status 0).
    if ((res.status >= 300 && res.status < 400) || res.type === "opaqueredirect") {
      throw new DeviceSignInRedirectError(res.status, res.headers.get("Location"));
    }
    return res;
  }

  /** Start a device sign-in. Unauthenticated; keep `deviceCode` private. */
  async startDeviceSignIn(
    input: { ttlSeconds?: number; name?: string } = {},
    options: { signal?: AbortSignal } = {},
  ): Promise<DeviceSignInStarted> {
    return this.finish(await this.deviceRequest("/v1/auth/device", input, options.signal));
  }

  /** Poll a device sign-in once: its state, or the issued credential (exactly once). */
  async pollDeviceSignIn(deviceCode: string, options: { signal?: AbortSignal } = {}): Promise<DeviceSignInPoll> {
    const res = await this.deviceRequest("/v1/auth/device/token", { deviceCode }, options.signal);
    if (res.status === 201) return { state: "issued", credential: await this.finish<IssuedCliCredential>(res) };
    if (res.ok) {
      throw new VarlatchApiError(res.status, {
        code: "INTERNAL",
        message: `HTTP ${res.status}; not a device sign-in answer`,
        requestId: res.headers.get("X-Request-Id") ?? "unknown",
      });
    }
    try {
      return await this.finish<never>(res);
    } catch (err) {
      if (!(err instanceof VarlatchApiError)) throw err;
      const interval = Number(err.details?.interval);
      switch (err.code) {
        case "AUTHORIZATION_PENDING":
          return { state: "pending", interval: Number.isFinite(interval) && interval > 0 ? interval : 5 };
        case "SLOW_DOWN":
          return { state: "slow_down", interval: Number.isFinite(interval) && interval > 0 ? interval : 10 };
        case "ACCESS_DENIED":
          return { state: "denied" };
        case "EXPIRED":
          return { state: "expired" };
        case "CONSUMED":
          return { state: "consumed", credentialId: typeof err.details?.credentialId === "string" ? err.details.credentialId : null };
        default:
          throw err;
      }
    }
  }

  /** The dashboard's lookup of a typed code: the pending sign-in and a fresh approval challenge. */
  lookupDeviceSignIn(userCode: string): Promise<DeviceSignInLookup> {
    return this.request("POST", "/v1/auth/device/lookup", { userCode });
  }

  /** Approve (with a passkey assertion over the lookup's challenge) or deny a device sign-in. */
  decideDeviceSignIn(input: { userCode: string; decision: "approve" | "deny"; assertion?: unknown }): Promise<{ decision: "approved" | "denied" }> {
    return this.request("POST", "/v1/auth/device/approve", input);
  }

  /** Unauthenticated: the external OIDC token is the proof of identity. */
  exchangeOidcToken(input: { organization: string; token: string; ttlSeconds?: number }): Promise<IssuedOidcCredential> {
    return this.request("POST", "/v1/oidc/token", input);
  }

  createWebhook(
    org: string,
    input: { url: string; eventTypes?: string[] },
  ): Promise<CreatedWebhook> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/webhooks`, input);
  }

  listWebhooks(org: string): Promise<Page<Webhook>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/webhooks`);
  }

  updateWebhook(
    org: string,
    webhookId: string,
    patch: { expectedVersion: number; url?: string; eventTypes?: string[] | null },
  ): Promise<Webhook> {
    return this.request(
      "PATCH",
      `/v1/organizations/${encodeURIComponent(org)}/webhooks/${encodeURIComponent(webhookId)}`,
      patch,
    );
  }

  revokeWebhook(org: string, webhookId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/webhooks/${encodeURIComponent(webhookId)}`,
    );
  }

  // ---- Sync Targets (ADR-0031)

  private envPath(org: string, project: string, environment: string): string {
    return `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}/environments/${encodeURIComponent(environment)}`;
  }

  listPlatformConnections(org: string): Promise<Page<PlatformConnection>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/platform-connections`);
  }

  createPlatformConnection(
    org: string,
    input: { platform: SyncPlatform; baseIdentity: string; name: string; credential: string },
  ): Promise<PlatformConnection> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/platform-connections`, input);
  }

  /**
   * Read-only access check: a new credential (platform, baseIdentity,
   * credential), or a Connection's stored one (connectionId), optionally
   * replaced by a candidate; with a destination, checks that too.
   */
  checkPlatformAccess(
    org: string,
    input: { destination?: Record<string, unknown> } & (
      | { connectionId: string; credential?: string }
      | { platform: SyncPlatform; baseIdentity: string; credential: string }
    ),
  ): Promise<AccessCheck> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/platform-connections/check`, input);
  }

  /**
   * The destinations a credential can see, for a picker: a new credential
   * (platform, baseIdentity, credential), or a Connection's stored one
   * (connectionId), optionally replaced by a candidate.
   */
  listPlatformDestinations(
    org: string,
    input: { connectionId: string; credential?: string } | { platform: SyncPlatform; baseIdentity: string; credential: string },
  ): Promise<DestinationListing> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/platform-connections/destinations`, input);
  }

  getPlatformConnection(
    org: string,
    connectionId: string,
  ): Promise<PlatformConnection & { targets: SyncTarget[] }> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/platform-connections/${encodeURIComponent(connectionId)}`,
    );
  }

  replacePlatformCredential(
    org: string,
    connectionId: string,
    input: { credential: string; expectedVersion: number },
  ): Promise<PlatformConnection> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/platform-connections/${encodeURIComponent(connectionId)}/credential`,
      input,
    );
  }

  /** A Connection on an installation of the Organization's GitHub App: no credential, only the installation. */
  createAppConnection(org: string, input: { installationId: number; name: string }): Promise<PlatformConnection> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/platform-connections`, {
      credentialKind: "github-app",
      ...input,
    });
  }

  // ---- GitHub App (one per Organization)

  /** The Organization's GitHub App; RESOURCE_NOT_FOUND when it has none. */
  getGitHubApp(org: string): Promise<GitHubApp> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/github-app`);
  }

  /** Start GitHub's manifest flow: the manifest, where the browser posts it, and a single-use state. */
  startGitHubAppRegistration(org: string, account: GitHubAccount): Promise<GitHubAppRegistrationStart> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/github-app/registrations`, { account });
  }

  /**
   * Complete it with the state and GitHub's code. The callback is never
   * repeated: when the attachment needs a step-up approval (ADR-0054
   * amendment D), the server answers STEP_UP_REQUIRED naming the
   * registration, and once onStepUp resolves true, the attachment is
   * repeated on its own route with the approval. Without a handler, or when
   * it resolves false, the STEP_UP_REQUIRED error surfaces, its details
   * naming `registrationId` for attachGitHubAppRegistration.
   */
  async completeGitHubAppRegistration(
    org: string,
    input: { state: string; code: string },
  ): Promise<GitHubAppRegistrationRegistered | GitHubAppRegistrationRefused | GitHubAppRegistrationFailed> {
    const path = `/v1/organizations/${encodeURIComponent(org)}/github-app/registrations/complete`;
    try {
      // Never with an approval, and never repeated by the step-up handler.
      return await this.requestRiding("POST", path, input, {});
    } catch (err) {
      const approval = stepUpApproval(err);
      const registrationId = (err as VarlatchApiError).details?.registrationId;
      if (!approval || !this.onStepUp || typeof registrationId !== "string") throw err;
      if (!(await this.onStepUp(approval))) throw err;
      return this.request("POST", this.attachPath(org, registrationId), undefined, { [APPROVAL_HEADER]: approval.id });
    }
  }

  private attachPath(org: string, registrationId: string): string {
    return `/v1/organizations/${encodeURIComponent(org)}/github-app/registrations/${encodeURIComponent(registrationId)}/attach`;
  }

  /**
   * Attach a pending registration (ADR-0054 amendment D): after an
   * approval was not given at completion, or to try again after a
   * transient failure. Asks for its own approval when one is needed.
   */
  attachGitHubAppRegistration(
    org: string,
    registrationId: string,
  ): Promise<GitHubAppRegistrationRegistered | GitHubAppRegistrationRefused> {
    return this.request("POST", this.attachPath(org, registrationId));
  }

  /**
   * Discard a pending registration: its key is deleted; the App stays on
   * GitHub. `state` says what the server found under the registration's
   * lock: `attached` means the App is this organization's (no `deleteUrl`).
   */
  discardGitHubAppRegistration(
    org: string,
    registrationId: string,
  ): Promise<{
    discarded: boolean;
    state: "discarded" | "attached" | "ended" | "waiting";
    deleteUrl: string | null;
    app: { githubAppId: number; slug: string } | null;
  }> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/github-app/registrations/${encodeURIComponent(registrationId)}`);
  }

  importGitHubApp(org: string, input: { appId: number; privateKey: string }): Promise<GitHubAppRegistrationRegistered | GitHubAppImportFailed> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/github-app/import`, input);
  }

  listGitHubAppInstallations(org: string): Promise<GitHubAppInstallationListing> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/github-app/installations`);
  }

  /** Rotate the App's key: a new disclosure grant for every integration on its Connections. */
  rotateGitHubAppKey(
    org: string,
    input: { privateKey: string; expectedVersion: number },
  ): Promise<{ outcome: "rotated"; app: GitHubApp } | GitHubAppImportFailed> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/github-app/key`, input);
  }

  /**
   * Remove the App from Varlatch: its Connections are revoked and its key
   * deleted. GitHub is not touched. `appId` is the App the caller confirmed:
   * STATE_CHANGED when another App has replaced it since.
   */
  removeGitHubApp(org: string, appId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/github-app?appId=${encodeURIComponent(appId)}`);
  }

  revokePlatformConnection(org: string, connectionId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/platform-connections/${encodeURIComponent(connectionId)}`,
    );
  }

  // ---- Moving an existing app in

  private projectPath(org: string, project: string): string {
    return `/v1/organizations/${encodeURIComponent(org)}/projects/${encodeURIComponent(project)}`;
  }

  /**
   * Plan moving an existing Coolify application into a new root environment
   * of `project`: read-only on the platform, it stages the move and answers
   * its projection (names, states and reasons, never a value). An admin
   * names the Connection, the application and the new environment; a member
   * holding config.sync.import names an import allowance only.
   */
  planMove(
    org: string,
    project: string,
    input:
      | { connectionId: string; applicationUuid: string; environmentName: string; environmentTier: Tier }
      | { allowanceId: string },
  ): Promise<SyncMove> {
    return this.request("POST", `${this.projectPath(org, project)}/moves`, input);
  }

  /** A planned move, while its record lives (30 days). */
  getMove(org: string, project: string, moveId: string, options: { signal?: AbortSignal } = {}): Promise<SyncMove> {
    return this.request("GET", `${this.projectPath(org, project)}/moves/${encodeURIComponent(moveId)}`, undefined, {}, options.signal);
  }

  /** The project's moves the caller may see, newest first, in every state, a page at a time. */
  listMoves(
    org: string,
    project: string,
    opts: { limit?: number; cursor?: string; signal?: AbortSignal } = {},
  ): Promise<Page<SyncMove>> {
    const params = new URLSearchParams();
    if (opts.limit) params.set("limit", String(opts.limit));
    if (opts.cursor) params.set("cursor", opts.cursor);
    const query = params.size ? `?${params}` : "";
    return this.request("GET", `${this.projectPath(org, project)}/moves${query}`, undefined, {}, opts.signal);
  }

  /**
   * Hand a staged move over: the environment, its Secrets and the Sync
   * Target are created when nothing changed since the plan. Only its
   * planner, from a dashboard session, and always with a step-up approval:
   * STEP_UP_REQUIRED, which onStepUp handles. MOVE_CHANGED when the move
   * was invalidated instead.
   */
  handoverMove(org: string, project: string, moveId: string): Promise<SyncMove> {
    return this.request("POST", `${this.projectPath(org, project)}/moves/${encodeURIComponent(moveId)}/handover`);
  }

  /** Undo a handed-over move, in Varlatch only; answers the undone move and a report per item. */
  undoMove(org: string, project: string, moveId: string): Promise<SyncMoveUndo> {
    return this.request("POST", `${this.projectPath(org, project)}/moves/${encodeURIComponent(moveId)}/undo`);
  }

  /** Remove the environment an undone move created, when it holds nothing but what the move wrote. */
  removeMoveEnvironment(org: string, project: string, moveId: string): Promise<void> {
    return this.request("POST", `${this.projectPath(org, project)}/moves/${encodeURIComponent(moveId)}/remove-environment`);
  }

  /** Discard a move that was not handed over (staged, or invalidated by a handover). */
  discardMove(org: string, project: string, moveId: string): Promise<SyncMove> {
    return this.request("POST", `${this.projectPath(org, project)}/moves/${encodeURIComponent(moveId)}/discard`);
  }

  /** The project's import allowances, newest first, in every state. */
  listProjectImportAllowances(org: string, project: string, options: { signal?: AbortSignal } = {}): Promise<Page<ImportAllowance>> {
    return this.request("GET", `${this.projectPath(org, project)}/import-allowances`, undefined, {}, options.signal);
  }

  /** The import allowances for applications behind one Connection, newest first. */
  listConnectionImportAllowances(org: string, connectionId: string, options: { signal?: AbortSignal } = {}): Promise<Page<ImportAllowance>> {
    return this.request(
      "GET",
      `/v1/organizations/${encodeURIComponent(org)}/platform-connections/${encodeURIComponent(connectionId)}/import-allowances`,
      undefined,
      {},
      options.signal,
    );
  }

  /**
   * Allow a member to move one application into `project`, once. Only an
   * Organization admin, from a dashboard session, and always with a
   * step-up approval: STEP_UP_REQUIRED, which onStepUp handles.
   */
  createImportAllowance(
    org: string,
    project: string,
    input: { connectionId: string; applicationUuid: string; environmentName: string; environmentTier: Tier },
  ): Promise<ImportAllowance> {
    return this.request("POST", `${this.projectPath(org, project)}/import-allowances`, input);
  }

  /** Revoke an import allowance nobody used yet. */
  revokeImportAllowance(org: string, project: string, allowanceId: string): Promise<ImportAllowance> {
    return this.request("POST", `${this.projectPath(org, project)}/import-allowances/${encodeURIComponent(allowanceId)}/revoke`);
  }

  listOrgSyncTargets(org: string): Promise<Page<SyncTarget>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/sync-targets`);
  }

  listSyncTargets(org: string, project: string, environment: string): Promise<Page<SyncTarget>> {
    return this.request("GET", `${this.envPath(org, project, environment)}/sync-targets`);
  }

  createSyncTarget(
    org: string,
    project: string,
    environment: string,
    input: {
      connectionId: string;
      destination: Record<string, unknown>;
      mapping: SyncMappingInput;
      removeOrphans?: boolean;
      redeploy?: boolean;
    },
  ): Promise<SyncTarget> {
    return this.request("POST", `${this.envPath(org, project, environment)}/sync-targets`, input);
  }

  getSyncTarget(
    org: string,
    project: string,
    environment: string,
    targetId: string,
  ): Promise<SyncTarget & { names: SyncLedgerName[] }> {
    return this.request(
      "GET",
      `${this.envPath(org, project, environment)}/sync-targets/${encodeURIComponent(targetId)}`,
    );
  }

  updateSyncTarget(
    org: string,
    project: string,
    environment: string,
    targetId: string,
    patch: {
      expectedVersion: number;
      connectionId?: string;
      destination?: Record<string, unknown>;
      mapping?: SyncMappingInput;
      removeOrphans?: boolean;
      redeploy?: boolean;
    },
  ): Promise<SyncTarget> {
    return this.request(
      "PATCH",
      `${this.envPath(org, project, environment)}/sync-targets/${encodeURIComponent(targetId)}`,
      patch,
    );
  }

  pushSyncTarget(
    org: string,
    project: string,
    environment: string,
    targetId: string,
  ): Promise<{ scheduled: boolean }> {
    return this.request(
      "POST",
      `${this.envPath(org, project, environment)}/sync-targets/${encodeURIComponent(targetId)}/push`,
    );
  }

  /**
   * Pauses a Target. With `wait` (capability `sync.pause-wait`), the answer
   * comes once the Target is drained, or after 30 s with `drained: false`.
   */
  pauseSyncTarget(
    org: string,
    project: string,
    environment: string,
    targetId: string,
    opts: { wait?: boolean } = {},
  ): Promise<SyncTarget> {
    return this.request(
      "POST",
      `${this.envPath(org, project, environment)}/sync-targets/${encodeURIComponent(targetId)}/pause${opts.wait ? "?wait=true" : ""}`,
    );
  }

  resumeSyncTarget(
    org: string,
    project: string,
    environment: string,
    targetId: string,
  ): Promise<SyncTarget> {
    return this.request(
      "POST",
      `${this.envPath(org, project, environment)}/sync-targets/${encodeURIComponent(targetId)}/resume`,
    );
  }

  revokeSyncTarget(
    org: string,
    project: string,
    environment: string,
    targetId: string,
  ): Promise<void> {
    return this.request(
      "DELETE",
      `${this.envPath(org, project, environment)}/sync-targets/${encodeURIComponent(targetId)}`,
    );
  }

  listIdentities(org: string): Promise<Page<OrgIdentity>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/identities`);
  }

  listGrants(org: string): Promise<Page<Grant>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/grants`);
  }

  deleteGrant(org: string, grantId: string): Promise<void> {
    return this.request(
      "DELETE",
      `/v1/organizations/${encodeURIComponent(org)}/grants/${encodeURIComponent(grantId)}`,
    );
  }

  getInstallationBackups(): Promise<InstallationBackups> {
    return this.request("GET", "/v1/installation/backups");
  }

  /**
   * Installation Admin only: the host's last look for a newer release, as
   * `varlatch upgrade --check` recorded it (capability installation.release).
   */
  getInstallationRelease(): Promise<InstallationRelease> {
    return this.request("GET", "/v1/installation/release");
  }

  /**
   * Installation Admin only: look for a newer release now (a
   * launcher-managed container, capability installation.release-check);
   * answers the release as getInstallationRelease does.
   */
  checkInstallationRelease(): Promise<InstallationRelease> {
    return this.request("POST", "/v1/installation/release/check");
  }

  /**
   * Installation Admin only: the last upgrade request the web app filed and
   * how far the host got with it (capability installation.upgrade, ADR-0065
   * phase 2).
   */
  getUpgradeRequest(): Promise<UpgradeRequestState> {
    return this.request("GET", "/v1/installation/upgrade-request");
  }

  /**
   * Installation Admin only, from the dashboard: ask the host to upgrade to
   * `version`, the release the Release tab offers, as request `requestId`
   * (a fresh `upr_` id). Always a step-up approval with a trusted passkey
   * (STEP_UP_REQUIRED, which onStepUp handles), bound to this request.
   * `withoutOffsiteBackup` (managed container only) carries the admin's
   * confirmation to upgrade without an off-site copy; the approval is bound
   * to it, and the server accepts it only when no off-site destination can
   * be used.
   */
  requestUpgrade(version: string, requestId: string, opts: { withoutOffsiteBackup?: boolean } = {}): Promise<UpgradeRequestState> {
    const body: { version: string; requestId: string; withoutOffsiteBackup?: true } = { version, requestId };
    if (opts.withoutOffsiteBackup) body.withoutOffsiteBackup = true;
    return this.request("POST", "/v1/installation/upgrade-request", body);
  }

  /**
   * requestUpgrade on a hosted-only installation (the release's
   * `readCredential` is true; ADR-0040): the upgrade gate checks the
   * pre-upgrade archive's hosted copy with a read credential pasted for this
   * one upgrade, a Download Token or an Archive Read Key file's content. It
   * travels once, with the approved request: the request is first sent
   * without it (STEP_UP_REQUIRED, which onStepUp handles), and
   * `readCredential` is called for it only then, so the caller can clear its
   * copy as soon as it is sent.
   */
  async requestUpgradeWithReadCredential(
    version: string,
    requestId: string,
    readCredential: () => { kind: "token" | "key"; value: string },
  ): Promise<UpgradeRequestState> {
    const path = "/v1/installation/upgrade-request";
    try {
      return await this.requestApproved<UpgradeRequestState>("POST", path, { version, requestId }, {});
    } catch (err) {
      const approval = stepUpApproval(err);
      if (!approval || !this.onStepUp) throw err;
      if (!(await this.onStepUp(approval))) throw err;
      // Exactly once: never repeated, not even through a maintenance window,
      // and SEND_ONCE tells a custom fetch never to send it again either.
      const res = await this.requestOnce(
        "POST",
        path,
        { version, requestId, readCredential: readCredential() },
        { [APPROVAL_HEADER]: approval.id },
        undefined,
        true,
      );
      return this.finish<UpgradeRequestState>(res);
    }
  }

  /**
   * Installation Admin only: cancel the pending request; `cancelled` is false
   * when the host had taken it already.
   */
  cancelUpgradeRequest(requestId: string): Promise<UpgradeRequestState> {
    return this.request("POST", `/v1/installation/upgrade-request/${encodeURIComponent(requestId)}/cancel`);
  }

  /**
   * Installation Admin only (capability installation.upgrade-plan): upgrade through `versions`, the
   * start of the release's `together`, one after the other, with one step-up
   * approval that names them all. `planId` is a fresh `upl_` id;
   * `withoutOffsiteBackup` is as for requestUpgrade, for every step.
   */
  requestUpgradePlan(planId: string, versions: string[], opts: { withoutOffsiteBackup?: boolean } = {}): Promise<UpgradeRequestState> {
    const body: { planId: string; versions: string[]; withoutOffsiteBackup?: true } = { planId, versions };
    if (opts.withoutOffsiteBackup) body.withoutOffsiteBackup = true;
    return this.request("POST", "/v1/installation/upgrade-plan", body);
  }

  /**
   * Installation Admin only: end the plan, and cancel its step under way
   * where that is still possible; `cancelled` is false when that step goes on.
   */
  cancelUpgradePlan(planId: string): Promise<UpgradeRequestState> {
    return this.request("POST", `/v1/installation/upgrade-plan/${encodeURIComponent(planId)}/cancel`);
  }

  /**
   * Installation Admin only: submit the second passkey step-up approval for an
   * irreversible container upgrade after its pre-flight backup succeeds
   * (ADR-0076 Decisions 4 and 6).
   */
  confirmUpgradeRequest(requestId: string): Promise<UpgradeRequestState> {
    return this.request("POST", `/v1/installation/upgrade-request/${encodeURIComponent(requestId)}/confirm`);
  }

  /**
   * Installation Admin only: VARLATCH_OUTBOUND_ALLOW as parsed, with
   * doctor's warnings, and every refused destination by Organization, with
   * the value that would allow the refused names (capability
   * installation.outbound). Read-only: the allow list is set on the host.
   */
  getInstallationOutbound(): Promise<InstallationOutbound> {
    return this.request("GET", "/v1/installation/outbound");
  }

  /**
   * Installation Admins: the offline watcher's state as the running
   * varlatchd holds it (capability installation.watcher, ADR-0072 Decision
   * 7): this host's own facts (ready, held, the last beat sent and
   * accepted, the last failure) apart from what the watcher service said
   * (monitoring, reason, a pair-again code), and the coverage. Read-only:
   * pairing is root's, on the host. Never a credential.
   */
  getInstallationWatcher(): Promise<InstallationWatcher> {
    return this.request("GET", "/v1/installation/watcher");
  }

  /** Installation Admins: client-side replica health, including the last self-check. */
  getInstallationReplication(): Promise<InstallationReplication> {
    return this.request("GET", "/v1/installation/replication");
  }

  /**
   * Installation Admins: the tailnet listeners as configured and as
   * varlatchd last observed them, with the time of that check. `tailnet` is
   * null when varlatchd serves no tailnet listener. Server-side checks only:
   * whether a device reaches a listener, only that device can tell.
   */
  getInstallationListeners(): Promise<InstallationListeners> {
    return this.request("GET", "/v1/installation/listeners");
  }

  /**
   * Who the caller is (capability identity.whoami): the identity this
   * client's credential belongs to, human or machine, its organization
   * (null for humans), the credential itself (never its token), and the
   * listener the request came in on. Needs no Grant. Servers without the
   * capability answer 404.
   */
  whoami(): Promise<WhoAmI> {
    return this.request("GET", "/v1/me");
  }

  /** The caller's own profile (humans only; machines get RESOURCE_NOT_FOUND). */
  getMyProfile(): Promise<Profile> {
    return this.request("GET", "/v1/me/profile");
  }

  /** Update display name and/or avatar image (data:image/… or https URL, ≤100KB; null clears). */
  updateMyProfile(patch: { name?: string; image?: string | null }): Promise<Profile> {
    return this.request("PATCH", "/v1/me/profile", patch);
  }

  listMyCredentials(): Promise<Page<OwnCredential>> {
    return this.request("GET", "/v1/me/credentials");
  }

  revokeMyCredential(credentialId: string): Promise<void> {
    return this.request("DELETE", `/v1/me/credentials/${encodeURIComponent(credentialId)}`);
  }

  /**
   * Signs out every other browser of the caller: ends each of its browser
   * sessions but the one the presenting browser bearer comes from. CLI
   * credentials and tokens are left alone.
   */
  signOutOtherSessions(): Promise<{ endedSessions: number }> {
    return this.request("POST", "/v1/me/sessions/sign-out-others");
  }

  /**
   * One of the caller's own step-up approvals (capability security.controls);
   * the CLI polls it while it waits. `signal` aborts the request (the CLI
   * stops a poll at once on Ctrl-C).
   */
  getApproval(approvalId: string, options: { signal?: AbortSignal } = {}): Promise<Approval> {
    return this.request("GET", `/v1/me/approvals/${encodeURIComponent(approvalId)}`, undefined, {}, options.signal);
  }

  /** Start approving: request options for the caller's trusted passkeys, user verification required (dashboard session bearer). */
  startApproval(approvalId: string): Promise<ApprovalOptions> {
    return this.request("POST", `/v1/me/approvals/${encodeURIComponent(approvalId)}/options`);
  }

  /** Approve with an assertion by a trusted passkey over the started challenge (dashboard session bearer). */
  approveApproval(approvalId: string, assertion: unknown): Promise<Approval> {
    return this.request("POST", `/v1/me/approvals/${encodeURIComponent(approvalId)}/approve`, { assertion });
  }

  /** Cancel a pending or approved, unused approval (the dashboard's Deny, the CLI on Ctrl-C). */
  cancelApproval(approvalId: string): Promise<Approval> {
    return this.request("POST", `/v1/me/approvals/${encodeURIComponent(approvalId)}/cancel`);
  }

  /** The caller's passkeys with their provenance, trusted or unconfirmed (capability account.passkeys). */
  listMyPasskeys(): Promise<Page<OwnPasskey>> {
    return this.request("GET", "/v1/me/passkeys");
  }

  /** Remove one of the caller's passkeys (dashboard session bearer; capability account.passkeys). */
  removeMyPasskey(passkeyId: string): Promise<void> {
    return this.request("DELETE", `/v1/me/passkeys/${encodeURIComponent(passkeyId)}`);
  }

  /** Start confirming an unconfirmed passkey: request options for the caller's trusted passkeys, user verification required. */
  startPasskeyConfirmation(passkeyId: string): Promise<PasskeyConfirmationOptions> {
    return this.request("POST", `/v1/me/passkeys/${encodeURIComponent(passkeyId)}/confirmation/options`);
  }

  /** Confirm an unconfirmed passkey with an assertion by a trusted one over the started challenge. */
  confirmMyPasskey(passkeyId: string, assertion: unknown): Promise<OwnPasskey> {
    return this.request("POST", `/v1/me/passkeys/${encodeURIComponent(passkeyId)}/confirmation`, { assertion });
  }

  /** The caller's machines and their CLI sessions without remote renewal (ADR-0082 Decision 1; varlatchd only). */
  listMyMachines(): Promise<{ machines: MyMachine[]; sessions: MyMachineSession[]; remembering: MyMachineRemembering }> {
    return this.request("GET", "/v1/me/machines");
  }

  /** Rename one of the caller's machines; a name another holds is VALIDATION_FAILED, reason name-taken. */
  renameMyMachine(machineId: string, name: string): Promise<void> {
    return this.request("PATCH", `/v1/me/machines/${encodeURIComponent(machineId)}`, { name });
  }

  /** Start remembering one of the caller's machines (ADR-0082 Decision 2): a challenge over the caller's trusted passkeys. */
  startRememberMyMachine(machineId: string): Promise<ApprovalOptions> {
    return this.request("POST", `/v1/me/machines/${encodeURIComponent(machineId)}/remember/options`);
  }

  /** Remember a machine with an assertion over the started challenge: it can then ask long after its session ended. */
  rememberMyMachine(machineId: string, assertion: unknown): Promise<void> {
    return this.request("POST", `/v1/me/machines/${encodeURIComponent(machineId)}/remember`, { assertion });
  }

  /** Stop remembering a machine; no passkey. */
  forgetMyMachine(machineId: string): Promise<void> {
    return this.request("DELETE", `/v1/me/machines/${encodeURIComponent(machineId)}/remember`);
  }

  /** The caller's pending remote renewal requests, newest first (ADR-0074 Decision 3; varlatchd only). */
  listMyRenewals(): Promise<{ items: PendingRenewal[] }> {
    return this.request("GET", "/v1/me/renewals");
  }

  /**
   * One of the caller's renewal requests, with the quote approving it would
   * give. Another account's, or none, is RESOURCE_NOT_FOUND, which never says
   * whether it exists.
   */
  getMyRenewal(renewalId: string): Promise<RenewalPage> {
    return this.request("GET", `/v1/me/renewals/${encodeURIComponent(renewalId)}`);
  }

  /** Start approving: a challenge over the caller's trusted passkeys, bound to the quote the page showed. */
  startRenewalApproval(renewalId: string, quote: { quotedExpiresAt: string; settingsVersion: number }): Promise<ApprovalOptions> {
    return this.request("POST", `/v1/me/renewals/${encodeURIComponent(renewalId)}/options`, quote);
  }

  /** Approve with an assertion over the started challenge; answers the request's page after the attempt. */
  approveRenewal(renewalId: string, assertion: unknown): Promise<RenewalPage> {
    return this.request("POST", `/v1/me/renewals/${encodeURIComponent(renewalId)}/approve`, { assertion });
  }

  /** One challenge for several requests (ADR-0082 Decision 4): `renewals` names those it is for; the others are no longer pending or show an outdated time. */
  startSeveralRenewalApprovals(requests: ChosenRenewal[]): Promise<ApprovalOptions & { renewals: string[] }> {
    return this.request("POST", "/v1/me/renewal-approvals/options", { requests });
  }

  /** Approve exactly the requests startSeveralRenewalApprovals named; each is answered by itself. */
  approveSeveralRenewals(requests: ChosenRenewal[], assertion: unknown): Promise<{ results: RenewalResult[] }> {
    return this.request("POST", "/v1/me/renewal-approvals", { requests, assertion });
  }

  /** Deny a renewal request; no passkey. */
  denyRenewal(renewalId: string): Promise<RenewalPage> {
    return this.request("POST", `/v1/me/renewals/${encodeURIComponent(renewalId)}/deny`);
  }

  /** One of the caller's machine enrollments, for its confirmation page. */
  getMyRenewalEnrollment(enrollmentId: string): Promise<RenewalEnrollmentPage> {
    return this.request("GET", `/v1/me/renewal-enrollments/${encodeURIComponent(enrollmentId)}`);
  }

  /** Start confirming a machine enrollment: a challenge over the caller's trusted passkeys, user verification required. */
  startRenewalEnrollmentConfirmation(enrollmentId: string, remember = false): Promise<ApprovalOptions> {
    return this.request("POST", `/v1/me/renewal-enrollments/${encodeURIComponent(enrollmentId)}/options${remember ? "?remember=true" : ""}`);
  }

  /** Confirm a machine enrollment with an assertion over the started challenge. */
  confirmRenewalEnrollment(enrollmentId: string, assertion: unknown, name?: string, remember = false): Promise<RenewalEnrollment> {
    return this.request("POST", `/v1/me/renewal-enrollments/${encodeURIComponent(enrollmentId)}/confirm`, { assertion, ...(name === undefined ? {} : { name }), ...(remember ? { remember } : {}) });
  }

  /** Turn remote renewal off for the chain of one of the caller's credentials. */
  disableMyCredentialRemoteRenewal(credentialId: string): Promise<void> {
    return this.request("POST", `/v1/me/credentials/${encodeURIComponent(credentialId)}/remote-renewal/disable`);
  }

  /** The caller's notification URL: whether one is set, and its host only (capability account.notification-url). */
  getMyNotificationUrl(): Promise<NotificationUrlState> {
    return this.request("GET", "/v1/me/notification-url");
  }

  /** Start setting or changing the notification URL: a challenge over the caller's trusted passkeys, bound to this URL. */
  startNotificationUrlChange(url: string): Promise<ApprovalOptions> {
    return this.request("POST", "/v1/me/notification-url/options", { url });
  }

  /** Set or change the notification URL with an assertion over the challenge started for it. */
  setMyNotificationUrl(url: string, assertion: unknown): Promise<NotificationUrlState> {
    return this.request("PUT", "/v1/me/notification-url", { url, assertion });
  }

  /** Clear the notification URL; no passkey. */
  clearMyNotificationUrl(): Promise<void> {
    return this.request("DELETE", "/v1/me/notification-url");
  }

  /** The caller's phone notifications: the browsers they go to, and the key a browser subscribes with (capability account.push). */
  getMyPush(): Promise<PushState> {
    return this.request("GET", "/v1/me/push");
  }

  /** Start notifying this browser: a challenge over the caller's trusted passkeys, bound to this subscription. */
  startMyPushSubscription(subscription: PushSubscriptionInput): Promise<ApprovalOptions> {
    return this.request("POST", "/v1/me/push/options", subscription);
  }

  /** Notify this browser, with an assertion over the challenge started for it. model is the device's ("Pixel 9a"), when known. */
  addMyPushSubscription(subscription: PushSubscriptionInput, assertion: unknown, model?: string): Promise<PushState> {
    return this.request("POST", "/v1/me/push", { ...subscription, assertion, model });
  }

  /** This browser signed in again with its subscription. kept is false when the server has none for it. */
  keepMyPushSubscription(endpoint: string, model?: string): Promise<{ kept: boolean }> {
    return this.request("PUT", "/v1/me/push/session", { endpoint, model });
  }

  /** Rename one of the browsers the caller's messages go to. */
  renameMyPushSubscription(id: string, name: string): Promise<void> {
    return this.request("PATCH", `/v1/me/push/${encodeURIComponent(id)}`, { name });
  }

  /** Stop notifying one of the caller's browsers; no passkey. */
  removeMyPushSubscription(id: string): Promise<void> {
    return this.request("DELETE", `/v1/me/push/${encodeURIComponent(id)}`);
  }

  /** Send one of the caller's browsers a test notification now. */
  testMyPushSubscription(id: string): Promise<{ result: "delivered" | "failed" | "gone" }> {
    return this.request("POST", `/v1/me/push/${encodeURIComponent(id)}/test`);
  }

  /** Installation Admin only: the remote renewal settings (ADR-0074 Decisions 4 and 7). */
  getRemoteRenewalSettings(): Promise<RemoteRenewalSettings> {
    return this.request("GET", "/v1/installation/remote-renewal");
  }

  /** Installation Admin only: change the remote renewal settings; a changed expectedVersion is VERSION_CONFLICT. */
  changeRemoteRenewalSettings(input: {
    mode: RemoteRenewalSettings["mode"];
    lengthSeconds: number;
    chainMaxAgeSeconds: number;
    remembered?: RemoteRenewalSettings["remembered"];
    rememberedPeriodSeconds?: number;
    rememberedSessionSeconds?: number;
    expectedVersion?: number;
  }): Promise<RemoteRenewalSettings> {
    return this.request("PUT", "/v1/installation/remote-renewal", input);
  }

  createGrant(
    org: string,
    input: {
      subjectIdentityId?: string;
      subjectGroupId?: string;
      scope: GrantScope;
      actions?: string[];
      roleId?: string;
    },
  ): Promise<Grant> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/grants`, input);
  }

  /**
   * Atomic revoke-and-replace (ADR-0029): Grant declarations are immutable,
   * so "editing" a Grant is one server operation that revokes the original
   * and creates the successor with linked audit events.
   */
  replaceGrant(
    org: string,
    grantId: string,
    declaration: {
      subjectIdentityId?: string;
      subjectGroupId?: string;
      scope: GrantScope;
      actions?: string[];
      roleId?: string;
    },
  ): Promise<GrantReplacement> {
    return this.request(
      "POST",
      `/v1/organizations/${encodeURIComponent(org)}/grants/${encodeURIComponent(grantId)}/replace`,
      declaration,
    );
  }

  /**
   * Cross-project Config Item name search (ADR-0030, capability
   * search.items): literal case-insensitive substring over item names the
   * caller may read metadata for. Never matches or returns Values.
   */
  searchConfigItems(
    org: string,
    opts: { q: string; limit?: number; cursor?: string },
  ): Promise<Page<ConfigItemSearchResult>> {
    const params = new URLSearchParams({ q: opts.q });
    if (opts.limit) params.set("limit", String(opts.limit));
    if (opts.cursor) params.set("cursor", opts.cursor);
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/config-items?${params}`);
  }

  // Roles, Groups, Teams (ADR-0028).
  listRoles(org: string): Promise<Page<Role>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/roles`);
  }
  createRole(org: string, input: { name: string; actions: string[] }): Promise<Role> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/roles`, input);
  }
  updateRole(
    org: string,
    roleId: string,
    patch: { expectedVersion: number; name?: string; actions?: string[] },
  ): Promise<Role> {
    return this.request("PATCH", `/v1/organizations/${encodeURIComponent(org)}/roles/${encodeURIComponent(roleId)}`, patch);
  }
  deleteRole(org: string, roleId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/roles/${encodeURIComponent(roleId)}`);
  }
  listGroups(org: string): Promise<Page<Group>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/groups`);
  }
  createGroup(org: string, input: { name: string }): Promise<Group> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/groups`, input);
  }
  updateGroup(org: string, groupId: string, patch: { expectedVersion: number; name?: string }): Promise<Group> {
    return this.request("PATCH", `/v1/organizations/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}`, patch);
  }
  deleteGroup(org: string, groupId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}`);
  }
  listGroupMembers(org: string, groupId: string): Promise<Page<{ identityId: string }>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/members`);
  }
  addGroupMember(org: string, groupId: string, identityId: string): Promise<void> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/members`, { identityId });
  }
  removeGroupMember(org: string, groupId: string, identityId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(identityId)}`);
  }
  listTeams(org: string): Promise<Page<Group>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/teams`);
  }
  createTeam(org: string, input: { name: string }): Promise<Group> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/teams`, input);
  }
  updateTeam(org: string, teamId: string, patch: { expectedVersion: number; name?: string }): Promise<Group> {
    return this.request("PATCH", `/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(teamId)}`, patch);
  }
  deleteTeam(org: string, teamId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(teamId)}`);
  }
  addTeamMember(org: string, teamId: string, identityId: string): Promise<void> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(teamId)}/members`, { identityId });
  }
  removeTeamMember(org: string, teamId: string, identityId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(teamId)}/members/${encodeURIComponent(identityId)}`);
  }
  listTeamProjects(org: string, teamId: string): Promise<Page<{ projectId: string }>> {
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(teamId)}/projects`);
  }
  addTeamProject(org: string, teamId: string, projectId: string): Promise<void> {
    return this.request("POST", `/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(teamId)}/projects`, { projectId });
  }
  removeTeamProject(org: string, teamId: string, projectId: string): Promise<void> {
    return this.request("DELETE", `/v1/organizations/${encodeURIComponent(org)}/teams/${encodeURIComponent(teamId)}/projects/${encodeURIComponent(projectId)}`);
  }

  /**
   * Security Audit Events, newest first. The filters (capability
   * audit.filters) are ANDed; pass the same ones with each cursor. A server
   * without the capability ignores them, so check /v1/meta first.
   */
  listAuditEvents(
    org: string,
    opts: { limit?: number; cursor?: string } & AuditEventFilters = {},
  ): Promise<AuditEventPage> {
    const params = new URLSearchParams();
    if (opts.limit) params.set("limit", String(opts.limit));
    if (opts.cursor) params.set("cursor", opts.cursor);
    setAuditFilters(params, opts);
    const query = params.size ? `?${params}` : "";
    return this.request("GET", `/v1/organizations/${encodeURIComponent(org)}/audit-events${query}`);
  }

  /** Every matching event as NDJSON, oldest first; same filters as {@link listAuditEvents}. */
  async exportAuditEventsNdjson(org: string, opts: AuditEventFilters = {}): Promise<string> {
    const params = new URLSearchParams();
    setAuditFilters(params, opts);
    const query = params.size ? `?${params}` : "";
    return this.ndjson(`/v1/organizations/${encodeURIComponent(org)}/audit-events/export${query}`);
  }

  /** A deleted Organization's audit log as NDJSON, oldest first, for its readers. */
  exportDeletedOrganizationAuditEventsNdjson(organizationId: string): Promise<string> {
    return this.ndjson(`/v1/deleted-organizations/${encodeURIComponent(organizationId)}/audit-events/export`);
  }

  private async ndjson(path: string): Promise<string> {
    const sent = {
      ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      ...(this.userAgent ? { "User-Agent": this.userAgent } : {}),
    };
    checkRequest(`${this.server}${path}`, sent);
    const res = await this.fetchImpl(`${this.server}${path}`, { headers: sent });
    this.noticeCredentialExpiry(res);
    if (!res.ok) {
      const body = (await res.json().catch(() => undefined)) as ApiError | undefined;
      throw new VarlatchApiError(
        res.status,
        body?.error ?? { code: "INTERNAL", message: `HTTP ${res.status}`, requestId: "unknown" },
      );
    }
    return res.text();
  }
}
