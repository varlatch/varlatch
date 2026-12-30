// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import type { VarlatchClient } from "@varlatch/sdk";
import { Button } from "../../components/ui";
import { cellStateOf, contractItemsOf } from "../values/model";
import { goBack, keepWaiting, placeOf } from "./back";
import { Frame } from "./parts";

/** What an environment's contract asks for and nobody has filled in. */
export type Lacking = { environment: string; names: string[] };

/** Longer than this, the app gets its answer first: it is waiting for it. */
const PATIENCE_MS = 5_000;

/**
 * The environments among these that miss values. Nothing is said when that
 * can't be found out: the app is connected either way, and gets its answer.
 */
export async function lackingIn(
  api: Pick<VarlatchClient, "listProjects" | "listEnvironments" | "getActiveContract" | "effectiveConfiguration">,
  org: string,
  project: string,
  environments: string[],
): Promise<Lacking[]> {
  const look = async (): Promise<Lacking[]> => {
    const revision = (await api.listProjects(org)).items.find((p) => p.slug === project)?.activeContractRevisionId;
    if (!revision) return [];
    const [contract, there] = await Promise.all([api.getActiveContract(org, project), api.listEnvironments(org, project)]);
    const found = await Promise.all(
      environments.map(async (name) => {
        const environment = there.items.find((e) => e.name === name);
        if (!environment) return { environment: name, names: [] };
        const { items } = await api.effectiveConfiguration(org, project, name);
        const names = contractItemsOf(contract).filter((c) => cellStateOf(items.find((i) => i.name === c.name), c, environment) === "missing_required");
        return { environment: name, names: names.map((c) => c.name) };
      }),
    );
    return found.filter((f) => f.names.length > 0);
  };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tooLate = new Promise<Lacking[]>((resolve) => {
    timer = setTimeout(() => resolve([]), PATIENCE_MS);
  });
  return Promise.race([look().catch(() => []), tooLate]).finally(() => clearTimeout(timer));
}

/** Names shown before the rest is a number. */
const SHOWN = 6;

/** After the approval, when values are still missing: add them first, or go back now. */
export function Connected({ org, project, lacking, returnTo, address }: { org: string; project: string; lacking: Lacking[]; returnTo: string; address: string }) {
  const navigate = useNavigate();
  const host = new URL(returnTo).host;
  const first = lacking[0]!;
  const many = lacking.reduce((n, l) => n + l.names.length, 0);
  // Without this tab's storage the answer would be lost on the way.
  const [kept] = useState(() => keepWaiting({ place: placeOf(org, project, first.environment), returnTo, address }));
  return (
    <Frame>
      <h1 className="text-[20px] font-semibold">Connected, but {many === 1 ? "one value is" : `${many} values are`} missing</h1>
      <p className="mt-3 text-[14px] leading-relaxed">
        <strong>{host}</strong> gets its access when you go back there. It will not find {many === 1 ? "this value" : "these values"} yet:
      </p>
      <dl className="mt-4 space-y-3 rounded-lg border border-bd bg-inset px-4 py-3 text-[13px]" data-testid="connect-lacking">
        {lacking.map((l) => (
          <div key={l.environment}>
            <dt className="text-muted">
              {project} / {l.environment}
            </dt>
            <dd className="mt-0.5 break-words font-mono text-[12.5px]">
              {l.names.slice(0, SHOWN).join(", ")}
              {l.names.length > SHOWN && <span className="font-sans"> and {l.names.length - SHOWN} more</span>}
            </dd>
          </div>
        ))}
      </dl>
      <div className="mt-5 flex flex-col gap-2">
        {kept && (
          <Button variant="primary" size="lg" data-testid="connect-add-values" onClick={() => navigate(`/o/${org}/p/${project}/e/${encodeURIComponent(first.environment)}`)}>
            Add {many === 1 ? "it" : "them"} now
          </Button>
        )}
        <Button variant={kept ? "secondary" : "primary"} size="lg" data-testid="connect-back" onClick={() => goBack(address)}>
          Back to {host}
        </Button>
      </div>
      {kept && <p className="mt-4 text-[13px] text-muted">When you add {many === 1 ? "it" : "them"} now, a button there takes you back to {host}.</p>}
    </Frame>
  );
}
