// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useRef, useState, type RefCallback } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import type { Environment, Project } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { isPermissionDeniedError } from "../access/shared";
import { contractStatusOf } from "../values/queries";
import { contractItems, environmentHealth, itemCount, type ContractItemMeta, type EnvHealth } from "./health";
import { keys, sortEnvironments } from "./hooks";
import { projectKind } from "./projectStatus";

/**
 * Metadata a project row needs: environments, the active contract and which
 * items each root environment has. Names and presence only, never values.
 * Every query uses the shared keys, so the values grid and this list share
 * one cache, and `enabled` lets rows load lazily as they scroll into view.
 */
export function useProjectSummary(org: string, project: Project, enabled: boolean) {
  const { api } = useSession();
  const envs = useQuery({
    queryKey: keys.environments(org, project.slug),
    queryFn: () => api.listEnvironments(org, project.slug),
    enabled,
  });
  // A project without an active revision has nothing to fetch.
  const hasContract = project.activeContractRevisionId !== null;
  const contract = useQuery({
    queryKey: keys.contract(org, project.slug),
    queryFn: () => api.getActiveContract(org, project.slug),
    enabled: enabled && hasContract,
    retry: false,
  });
  const all = sortEnvironments(envs.data?.items ?? []);
  const roots = all.filter((e) => !e.parentEnvironmentId);
  const presence = useQueries({
    queries: roots.map((env) => ({
      queryKey: keys.effectiveMeta(org, project.slug, env.name),
      queryFn: () => api.effectiveConfiguration(org, project.slug, env.name),
      enabled,
      retry: false,
    })),
  });

  // Not yet enabled (a row out of view): its disabled query reads as loading.
  const status = contractStatusOf(contract, project.activeContractRevisionId);
  const contractState: "loading" | "none" | "unreadable" | "failed" | ContractItemMeta[] =
    status === "ready" && contract.data
      ? contractItems(contract.data.contract)
      : status === "none"
        ? "none"
        : status === "loading"
          ? "loading"
          : status === "error"
            ? "failed"
            : "unreadable";

  // A refused or failed refetch wins over the answer cached before it, as for the contract.
  const presenceSets = presence.map((q) =>
    q.isPending
      ? ("loading" as const)
      : q.isError
        ? isPermissionDeniedError(q.error) ? ("unreadable" as const) : ("failed" as const)
        : new Set(q.data.items.map((i) => i.name)),
  );
  const health: { env: Environment; health: EnvHealth }[] = roots.map((env, i) => ({
    env,
    health: environmentHealth({ contract: contractState, presence: presenceSets[i] ?? "loading", env }),
  }));
  const readable = presenceSets.filter((p): p is Set<string> => p instanceof Set);
  const settled = presenceSets.every((p) => p !== "loading");
  const itemsLoading = envs.isPending || !settled || contractState === "loading";
  const items =
    envs.isSuccess && settled
      ? Array.isArray(contractState) || contractState === "none"
        ? itemCount(Array.isArray(contractState) ? contractState : [], readable)
        : readable.length > 0
          ? itemCount([], readable)
          : undefined
      : undefined;

  // Nothing set anywhere, as far as every environment's own answer goes.
  const empty = envs.isSuccess && settled && readable.length === roots.length && readable.every((p) => p.size === 0);

  return {
    environments: all,
    roots,
    derived: all.length - roots.length,
    envsLoading: envs.isPending,
    envsError: envs.isError,
    itemsLoading,
    contract: contractState,
    health,
    items,
    empty,
    /** What the list says about the project (projectStatus.ts). */
    kind: projectKind({ loading: itemsLoading, failed: envs.isError, empty, health }),
  };
}

/** True once the element has come near the viewport; stays true. */
export function useSeen<T extends Element>(margin = "200px"): [RefCallback<T>, boolean] {
  const [seen, setSeen] = useState(false);
  const observer = useRef<IntersectionObserver | null>(null);
  useEffect(() => () => observer.current?.disconnect(), []);
  const ref = useCallback((el: T | null) => {
    observer.current?.disconnect();
    if (!el || seen) return;
    if (typeof IntersectionObserver === "undefined") {
      setSeen(true);
      return;
    }
    observer.current = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setSeen(true);
          observer.current?.disconnect();
        }
      },
      { rootMargin: margin },
    );
    observer.current.observe(el);
  }, [seen, margin]);
  return [ref, seen];
}
