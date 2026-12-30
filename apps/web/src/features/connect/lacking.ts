// SPDX-License-Identifier: AGPL-3.0-or-later
import type { VarlatchClient } from "@varlatch/sdk";
import { cellStateOf, contractItemsOf } from "../values/model";

/** What an environment's contract asks for and nobody has filled in. */
export type Lacking = { environment: string; names: string[] };

type Reads = Pick<VarlatchClient, "listProjects" | "listEnvironments" | "getActiveContract" | "effectiveConfiguration">;

/** The environments among these that miss values. */
export async function lackingIn(api: Reads, org: string, project: string, environments: string[]): Promise<Lacking[]> {
  const revision = (await api.listProjects(org)).items.find((p) => p.slug === project)?.activeContractRevisionId;
  if (!revision) return [];
  const [contract, there] = await Promise.all([api.getActiveContract(org, project), api.listEnvironments(org, project)]);
  const found = await Promise.all(
    environments.map(async (name) => {
      const environment = there.items.find((e) => e.name === name);
      if (!environment) throw new Error(`${name} is not listed`);
      const { items } = await api.effectiveConfiguration(org, project, name);
      const names = contractItemsOf(contract).filter((c) => cellStateOf(items.find((i) => i.name === c.name), c, environment) === "missing_required");
      return { environment: name, names: names.map((c) => c.name) };
    }),
  );
  return found.filter((f) => f.names.length > 0);
}

/** Longer than this, the app gets its answer first: it is waiting for it. */
const PATIENCE_MS = 5_000;

/** The same right after connecting: nothing when that can't be found out, as the app is connected either way. */
export function lackingNow(api: Reads, org: string, project: string, environments: string[]): Promise<Lacking[]> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tooLate = new Promise<Lacking[]>((resolve) => {
    timer = setTimeout(() => resolve([]), PATIENCE_MS);
  });
  return Promise.race([lackingIn(api, org, project, environments).catch(() => []), tooLate]).finally(() => clearTimeout(timer));
}
