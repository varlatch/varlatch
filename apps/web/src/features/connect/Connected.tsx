// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Button } from "../../components/ui";
import { useSession } from "../../lib/session";
import { goBack, keepWaiting } from "./back";
import type { Lacking } from "./lacking";
import { Frame } from "./parts";

/** Names shown before the rest is a number. */
const SHOWN = 6;

/** After the approval, when values are still missing: add them first, or go back now. */
export function Connected({
  org,
  project,
  environments,
  lacking,
  returnTo,
  address,
}: {
  org: string;
  project: string;
  /** Every environment the app was given, whether or not it misses something. */
  environments: string[];
  lacking: Lacking[];
  returnTo: string;
  address: string;
}) {
  const { identityId } = useSession();
  const navigate = useNavigate();
  const host = new URL(returnTo).host;
  const first = lacking[0]!;
  const many = lacking.reduce((n, l) => n + l.names.length, 0);
  // Without this tab's storage the answer would be lost on the way.
  const [kept] = useState(() => identityId !== null && keepWaiting({ identityId, org, project, environments, returnTo, address }));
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
          <Button variant="primary" size="lg" data-testid="connect-add-values" onClick={() => navigate(`/o/${org}/p/${project}/e/${encodeURIComponent(first.environment)}`, { replace: true })}>
            Add {many === 1 ? "it" : "them"} now
          </Button>
        )}
        <Button long variant={kept ? "secondary" : "primary"} size="lg" data-testid="connect-back" onClick={() => goBack(address)}>
          Back to {host}
        </Button>
      </div>
      {kept && <p className="mt-4 text-[13px] text-muted">When you add {many === 1 ? "it" : "them"} now, a button there takes you back to {host}.</p>}
    </Frame>
  );
}
