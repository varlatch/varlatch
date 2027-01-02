// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import type { Environment, EnvironmentPermissions, ProjectPermissions } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { projectPermissionsKey } from "../security-controls/keys";
import { useMeta } from "./hooks";
import { isDefinitiveDenial } from "../access/shared";

export type ProjectPermissionAction = ProjectPermissions["actions"][number];
export type EnvironmentPermissionAction = EnvironmentPermissions["actions"][number];

export interface ProjectPermissionCheck {
  /** True while waiting for /v1/meta or the project permissions response. */
  isLoading: boolean;
  /** True once the server answered with the caller's project permissions. */
  known: boolean;
  /** True when the last check was refused (401, 403 or 404): none, not merely unknown. */
  denied: boolean;
  /** True when the server does not advertise projects.permissions (older server fallback). */
  unsupported: boolean;
  /** Whether a project-scoped action is allowed. False while loading or on error; true on unsupported servers. */
  canProject: (action: ProjectPermissionAction) => boolean;
  /** Whether an environment-scoped action is unconditionally allowed on `envId`. */
  canEnv: (envId: string, action: EnvironmentPermissionAction) => boolean;
  /** Whether an environment-scoped action is allowed unconditionally or subject to a Tailnet Requirement. */
  canEnvOrConditional: (envId: string, action: EnvironmentPermissionAction) => boolean;
  /** Raw response once loaded. */
  data: ProjectPermissions | undefined;
}

/**
 * The caller's own permissions on `project` and each of its live environments
 * (GET .../projects/{project}/permissions, capability projects.permissions).
 *
 * Uses the Organization view's API client (useSession) so requests abort when
 * the view ends, and keys its cache under ["project-permissions", org, project]
 * so role resets (shell/roleView.ts) and org removals drop it automatically.
 * While loading (or on a failed fetch), write controls stay hidden so buttons
 * never flash; servers that do not advertise projects.permissions fall back to
 * letting the server enforce.
 */
export function useProjectPermissions(org: string, project: string, enabled = true): ProjectPermissionCheck {
  const { api } = useSession();
  const meta = useMeta();
  const metaKnown = Boolean(meta.data) || Boolean(meta.isError);
  const supported = (meta.data?.capabilities ?? []).includes("projects.permissions");
  const unsupported = metaKnown && !supported;
  const query = useQuery({
    queryKey: projectPermissionsKey(org, project),
    queryFn: ({ signal }) => api.myProjectPermissions(org, project, { signal }),
    enabled: enabled && supported && Boolean(project),
    retry: false,
  });
  const isLoading = enabled && (!metaKnown || (supported && query.isPending));
  const known = supported && query.isSuccess;
  const denied = supported && query.isError && isDefinitiveDenial(query.error);
  const data = known ? query.data : undefined;
  const envById = useMemo(() => {
    const map = new Map<string, EnvironmentPermissions>();
    for (const e of data?.environments ?? []) map.set(e.id, e);
    return map;
  }, [data]);
  return useMemo<ProjectPermissionCheck>(
    () => ({
      isLoading,
      known,
      denied,
      unsupported,
      data,
      canProject: (action) => {
        if (unsupported) return true;
        if (!data) return false;
        return data.actions.includes(action);
      },
      canEnv: (envId, action) => {
        if (unsupported) return true;
        const env = envById.get(envId);
        return env ? env.actions.includes(action) : false;
      },
      canEnvOrConditional: (envId, action) => {
        if (unsupported) return true;
        const env = envById.get(envId);
        if (!env) return false;
        return env.actions.includes(action) || (env.conditionalActions as readonly string[]).includes(action);
      },
    }),
    [isLoading, known, denied, unsupported, data, envById],
  );
}

/**
 * Root and derived environment creation access for a project: creating a root
 * requires project.manage, and deriving from a root requires environment.manage
 * on that root.
 */
export function environmentCreationAccess(
  perms: ProjectPermissionCheck,
  environments: readonly Environment[],
): { canCreateRoot: boolean; manageableParentIds: Set<string>; canCreateEnv: boolean } {
  const canCreateRoot = perms.canProject("project.manage");
  const manageableParentIds = new Set(
    environments
      .filter((e) => !e.parentEnvironmentId && perms.canEnv(e.id, "environment.manage"))
      .map((e) => e.id),
  );
  return { canCreateRoot, manageableParentIds, canCreateEnv: canCreateRoot || manageableParentIds.size > 0 };
}
