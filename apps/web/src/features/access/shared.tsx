// SPDX-License-Identifier: AGPL-3.0-or-later
import { hashKey, useQuery, useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";
import { RotateCw } from "lucide-react";
import type { OrganizationPermissions, Tier } from "@varlatch/protocol";
import { VarlatchApiError, type OrgRole } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { Button, EmptyState } from "../../components/ui";
import { useCapability } from "../projects/hooks";
import { myPermissionsKey } from "../security-controls/keys";

/** Constants and hooks shared across the Access tabs. */

export const TIERS: Tier[] = ["development", "staging", "production"];

/** Presets compile to plain Grants; nothing in the policy model knows them. */
export const PRESETS: { key: string; label: string; hint: string; actions: string[] }[] = [
  {
    key: "read-config",
    label: "See settings, not secrets",
    hint: "Projects, environments, contracts and values that are not secret",
    actions: [
      "organization.read",
      "project.read",
      "environment.read",
      "contract.read",
      "config.metadata.read",
      "config.value.read",
    ],
  },
  {
    key: "write-config",
    label: "Change values",
    hint: "Set and remove values, secrets too, and manage environments. Does not show secrets",
    actions: [
      "organization.read",
      "project.read",
      "environment.read",
      "contract.read",
      "config.metadata.read",
      "config.value.read",
      "config.value.write",
      "environment.manage",
    ],
  },
  {
    key: "use-secrets",
    label: "Read values, for running software",
    hint: "Servers, apps and pipelines. Never shown in the dashboard",
    actions: [
      "organization.read",
      "project.read",
      "environment.read",
      "contract.read",
      "config.metadata.read",
      "config.value.read",
      "secret.use",
    ],
  },
  {
    key: "agent",
    label: "Use secrets as an AI agent",
    hint: "Names and settings; secrets only through a broker, never shown",
    actions: ["config.metadata.read", "config.value.read", "secret.use"],
  },
  {
    key: "reveal-secrets",
    label: "Show secrets",
    hint: "In the dashboard and the command line. Each time is recorded",
    actions: [
      "organization.read",
      "project.read",
      "environment.read",
      "contract.read",
      "config.metadata.read",
      "config.value.read",
      "secret.use",
      "secret.reveal",
    ],
  },
  {
    key: "move-apps-in",
    label: "Move apps in",
    hint: "Move an app an admin allowed into a project. Names only, no values",
    actions: ["project.read", "environment.read", "config.metadata.read", "config.sync.import"],
  },
];

export const ALL_ACTIONS = [
  "organization.read",
  "organization.manage",
  "project.read",
  "project.manage",
  "environment.read",
  "environment.manage",
  "config.metadata.read",
  "config.value.read",
  "config.value.write",
  "contract.read",
  "contract.submit",
  "contract.activate",
  "secret.use",
  "capability.issue",
  "entry-link.create",
  "entry-link.create-open",
  "secret.reveal",
  "identity.read",
  "identity.manage",
  "policy.read",
  "policy.manage",
  "audit.read",
  "config.sync.manage",
  "config.sync.import",
];

/**
 * A list that could not be loaded for a reason other than a missing
 * permission: says so, never "none yet", and offers to try again.
 */
export function LoadFailed({ what, onRetry, compact = false, "data-testid": testId }: { what: string; onRetry: () => void; compact?: boolean; "data-testid"?: string }) {
  return (
    <EmptyState
      data-testid={testId}
      icon={<RotateCw size={20} />}
      title={`${what} could not be loaded`}
      description="Try again in a moment."
      className={compact ? "py-6" : undefined}
      actions={
        <Button size="sm" variant="secondary" data-testid={testId ? `${testId}-retry` : undefined} onClick={onRetry}>
          Try again
        </Button>
      }
    />
  );
}

/** True when an API error is a 403 permission denial. */
export function isPermissionDeniedError(err: unknown): boolean {
  return err instanceof VarlatchApiError && err.status === 403;
}

/**
 * Whether the caller has an organization-wide permission, as the server
 * answers it (GET .../me/permissions). Three answers: "unknown" until the
 * server has said, after a failed check, and on a server that cannot be
 * asked; a control that needs the permission shows on "allowed" only.
 */
export function useOrganizationPermission(
  org: string | undefined,
  action: OrganizationPermissions["actions"][number],
  enabled = true,
): "unknown" | "allowed" | "denied" {
  const { api } = useSession();
  const supported = useCapability("organizations.permissions");
  const permissions = useQuery({
    queryKey: myPermissionsKey(org ?? ""),
    queryFn: () => api.myOrganizationPermissions(org as string),
    enabled: enabled && Boolean(org) && supported,
  });
  // isSuccess, not data: an answer kept from before a failed check is not one.
  if (!enabled || !org || !supported || !permissions.isSuccess) return "unknown";
  return permissions.data.actions.includes(action) ? "allowed" : "denied";
}

/**
 * Which parts of Access, and of the menu, are closed to the caller. Only a
 * refusal the server stated closes one: while it has not answered, or on a
 * server that cannot be asked, everything shows and each part says for
 * itself what it cannot show.
 */
export type AccessView = { identities: boolean; policy: boolean; audit: boolean; integrations: boolean };

export function useAccessView(org: string | undefined): AccessView {
  const { api } = useSession();
  const tellsSync = useCapability("organizations.permissions.sync");
  // Reads what the shell and the pages were told; it asks nothing itself.
  const permissions = useQuery({ queryKey: myPermissionsKey(org ?? ""), queryFn: () => api.myOrganizationPermissions(org as string), enabled: false });
  const may = (...actions: OrganizationPermissions["actions"][number][]) =>
    !permissions.isSuccess || actions.some((a) => permissions.data.actions.includes(a));
  return {
    identities: may("identity.read", "identity.manage"),
    policy: may("policy.read", "policy.manage"),
    audit: may("audit.read"),
    // Older servers never name this permission, not even to an admin.
    integrations: !tellsSync || may("config.sync.manage"),
  };
}

/** Whether a page belongs in the caller's menu: not when it could only say that it is closed. */
export function inMenu(page: string, sees: AccessView): boolean {
  if (page === "access") return sees.identities || sees.policy;
  if (page === "audit") return sees.audit;
  if (page === "connections") return sees.integrations;
  return true;
}

/**
 * The caller's built-in organization role from GET .../me/permissions, or
 * null until the server answers (or when unsupported).
 */
export function useOrganizationRole(org: string): OrgRole | null {
  return useOrganizationRoleState(org).role;
}

/**
 * The organization role with whether it is settled: false while it loads
 * and after a check that failed for a reason other than a refusal, when
 * the role is not known either way.
 */
export function useOrganizationRoleState(org: string): { role: OrgRole | null; settled: boolean } {
  const { api } = useSession();
  const supported = useCapability("organizations.permissions");
  const permissions = useQuery({ queryKey: myPermissionsKey(org), queryFn: () => api.myOrganizationPermissions(org), enabled: supported });
  if (!supported) return { role: null, settled: true };
  if (!permissions.isSuccess) return { role: null, settled: isDefinitiveDenial(permissions.error) };
  return { role: permissions.data.role, settled: true };
}

/** A refusal the server means: not signed in, not allowed, or not there for the caller. */
export function isDefinitiveDenial(err: unknown): boolean {
  return err instanceof VarlatchApiError && (err.status === 401 || err.status === 403 || err.status === 404);
}

type Answer = "granted" | "denied";

/**
 * The definitive answers, per query client and query key, recorded from the
 * query cache's own events, so an answer reaches every view of that key
 * whichever view's request received it. They live as long as their query
 * does: removing it (a sign-out clears the client, an unused query is
 * collected, a view removes it) forgets the answer, and resetting it
 * withdraws a grant, so a reset list has to be read again before it grants.
 * A denial survives a reset: it holds until a read succeeds.
 */
const answersByClient = new WeakMap<QueryClient, Map<string, Answer>>();

/**
 * Starts recording definitive answers for a query client. The app calls it
 * as it creates its client, so no answer is missed; a view that asks first
 * starts it too.
 */
export function trackDefinitiveAnswers(qc: QueryClient): Map<string, Answer> {
  let answers = answersByClient.get(qc);
  if (!answers) {
    const created = new Map<string, Answer>();
    answers = created;
    answersByClient.set(qc, created);
    qc.getQueryCache().subscribe((event) => {
      const hash = event.query.queryHash;
      if (event.type === "removed") {
        created.delete(hash);
        return;
      }
      if (event.type !== "updated") return;
      const { action } = event;
      if (action.type === "success") created.set(hash, "granted");
      else if (action.type === "error" && isDefinitiveDenial(action.error)) created.set(hash, "denied");
      else if (
        action.type === "setState" &&
        event.query.state.status === "pending" &&
        event.query.state.data === undefined &&
        created.get(hash) === "granted"
      ) {
        created.delete(hash);
      }
    });
  }
  return answers;
}

/**
 * What the server last answered definitively for a query that stands for
 * an access: a success grants, a 401, 403 or 404 denies, and any other
 * failure (a 500, the network) keeps the earlier answer. The query cache
 * keeps the last data through a failed refresh and replaces one error
 * with the next, so neither says this on its own: a 403 followed by a
 * 500 still denies, and only a new success grants again. Undefined until
 * the first definitive answer.
 *
 * The answer is kept per query key, not per mounted view, so a view that
 * mounts afresh (navigating back to a page) starts from the last
 * definitive answer for that key, and views that read the same key agree.
 * Pass the same key the query uses.
 */
export function useDefinitiveAnswer(
  query: { status: "pending" | "error" | "success"; error: unknown },
  queryKey: QueryKey,
): Answer | undefined {
  const answers = trackDefinitiveAnswers(useQueryClient());
  const hash = hashKey(queryKey);
  let answer = answers.get(hash);
  if (query.status === "success") answer = "granted";
  else if (query.status === "error" && isDefinitiveDenial(query.error)) answer = "denied";
  if (answer !== undefined) answers.set(hash, answer);
  return answer;
}

/**
 * A list a view depends on, as far as it is known. `known` is false while
 * it loads, after a refusal (the latest error, or the last definitive
 * answer for the key, so a refusal followed by another failure still
 * counts) and after a failure with nothing loaded before; `items` is then
 * empty and means nothing. A view never reads an unknown list as "none":
 * it says it could not check. A list kept from an earlier success through
 * a failure of another kind stays known. `denied` is the refusal alone.
 */
export type KnownList<T> = { items: T[]; known: boolean; denied: boolean };

const NO_ITEMS: never[] = [];

export function useKnownList<T>(
  query: { status: "pending" | "error" | "success"; error: unknown; data?: { items: T[] } | undefined },
  queryKey: QueryKey,
): KnownList<T> {
  const answer = useDefinitiveAnswer(query, queryKey);
  const denied = isDefinitiveDenial(query.error) || answer === "denied";
  const items = query.data?.items;
  return items && !denied ? { items, known: true, denied } : { items: NO_ITEMS, known: false, denied };
}

export function useIdentities(org: string | undefined) {
  const { api } = useSession();
  // No slug yet (the account pages before the organizations load): no
  // request, rather than GET /v1/organizations//identities.
  return useQuery({
    queryKey: ["identities", org],
    queryFn: () => api.listIdentities(org as string),
    enabled: Boolean(org),
  });
}
