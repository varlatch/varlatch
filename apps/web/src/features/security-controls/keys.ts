// SPDX-License-Identifier: AGPL-3.0-or-later

/** The caller's own organization-level permissions (GET .../me/permissions). */
export const myPermissionsKey = (org: string) => ["org-permissions", org] as const;

/** Prefix for all cached project-permission queries in `org`. */
export const orgProjectPermissionsKey = (org: string) => ["project-permissions", org] as const;

/** The caller's own permissions on `project` and its live environments (GET .../projects/{project}/permissions). */
export const projectPermissionsKey = (org: string, project: string) => ["project-permissions", org, project] as const;

/** The Organization's refused outbound destinations (GET .../security/refused-destinations). */
export const refusedDestinationsKey = (org: string) => ["security-refused-destinations", org] as const;
