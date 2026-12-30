// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMemo } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import type { Grant } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import type { Names } from "./model";
import { useAccessNames } from "./useAccessNames";

/**
 * What someone was given, in the words you would use: "change values and see
 * secrets in Shop, production". For the lists of people and machines; the
 * exact actions are under Advanced.
 */

/** Strongest first. The first of a row that applies speaks for the ones after it. */
const ABILITIES: readonly (readonly [action: string, words: string])[][] = [
  [["organization.manage", "run the organization"]],
  [["policy.manage", "decide who has access"]],
  [["config.value.write", "change values"]],
  [
    ["secret.reveal", "see secrets"],
    ["secret.use", "read values"],
    ["config.value.read", "read settings (not secrets)"],
    ["config.metadata.read", "see names (not values)"],
  ],
  [["capability.issue", "let AI agents use secrets"]],
  [["entry-link.create-open", "ask people for values"], ["entry-link.create", "ask people for values"]],
  [["identity.manage", "manage people and machines"]],
  [["config.sync.manage", "manage integrations"]],
  [["config.sync.import", "move apps in"]],
  [["contract.activate", "change the contract"], ["contract.submit", "propose contract changes"]],
  [["project.manage", "manage projects"]],
  [["environment.manage", "manage environments"]],
  [["audit.read", "read the audit log"]],
];
const MOST = 3;

const list = (words: string[]) => (words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);

/** What a set of actions lets someone do. */
export function abilityWords(actions: readonly string[]): string {
  const said = ABILITIES.flatMap((row) => row.find(([action]) => actions.includes(action))?.[1] ?? []);
  if (said.length === 0) return actions.length > 0 ? "look around, without seeing values" : "do what a role allows";
  return said.length > MOST ? list([...said.slice(0, MOST - 1), "more"]) : list(said);
}

/** Where a grant holds. */
export function placeWords(scope: Grant["scope"], names: Names): string {
  if (scope.kind === "organization") return "everywhere";
  if (scope.kind === "team") return `in the projects of ${names.team(scope.teamId) ?? "a team"}`;
  const project = names.project(scope.projectId)?.name ?? "a project";
  if (scope.kind === "project") return `in ${project}`;
  if (scope.selector.kind === "tier") return `in ${project}, every ${scope.selector.tier} environment`;
  return `in ${project}, ${list(scope.selector.environmentIds.map((id) => names.environment(id)?.name ?? "an environment"))}`;
}

/** A grant someone has, and the group or team it came through. */
export type Given = { grant: Grant; via: string | null };

/**
 * Everyone's grants, those of their groups and teams included. `known` is
 * false until all of it was read: then nobody is said to have nothing.
 */
export function useGiven(org: string, enabled = true): { known: boolean; failed: boolean; of: (identityId: string) => Given[]; names: Names; actionsOf: (g: Grant) => string[] } {
  const { api } = useSession();
  const { names, nameOf } = useAccessNames(org);
  const grants = useQuery({ queryKey: ["grants", org], queryFn: () => api.listGrants(org), enabled, retry: false });
  const roles = useQuery({ queryKey: ["roles", org], queryFn: () => api.listRoles(org), enabled, retry: false });
  const items = grants.data?.items;
  const groupIds = useMemo(() => [...new Set((items ?? []).flatMap((g) => g.subjectGroupId ?? []))], [items]);
  const members = useQueries({
    queries: groupIds.map((id) => ({ queryKey: ["group-members", org, id], queryFn: () => api.listGroupMembers(org, id), enabled, retry: false })),
  });
  // A grant through a role may leave what it allows to the role.
  const unnamed = (items ?? []).some((g) => !g.actions?.length);
  const byIdentity = new Map<string, Given[]>();
  const add = (id: string, given: Given) => byIdentity.set(id, [...(byIdentity.get(id) ?? []), given]);
  for (const grant of items ?? []) {
    if (grant.subjectIdentityId) add(grant.subjectIdentityId, { grant, via: null });
    const at = grant.subjectGroupId ? groupIds.indexOf(grant.subjectGroupId) : -1;
    if (at >= 0) for (const m of members[at]?.data?.items ?? []) add(m.identityId, { grant, via: nameOf(grant.subjectGroupId) });
  }
  return {
    known: grants.isSuccess && members.every((m) => m.isSuccess) && (roles.isSuccess || !unnamed),
    failed: grants.isError || members.some((m) => m.isError) || (roles.isError && unnamed),
    of: (id) => byIdentity.get(id) ?? [],
    names,
    actionsOf: (g) => (g.actions?.length ? g.actions : (roles.data?.items.find((r) => r.id === g.roleId)?.actions ?? [])),
  };
}

/** "Can also change values in Shop, production." for up to two grants, and how many more there are. */
export function givenSentence(given: Given[], start: string, names: Names, actionsOf: (g: Grant) => string[]): string {
  const said = given.slice(0, 2).map(({ grant, via }) => {
    const what = `${abilityWords(actionsOf(grant))} ${placeWords(grant.scope, names)}`;
    return via ? `${what} (through ${via})` : what;
  });
  if (said.length === 0) return "";
  const more = given.length - said.length;
  return `${start} ${said.join("; ")}.${more > 0 ? ` And ${more} more.` : ""}`;
}
