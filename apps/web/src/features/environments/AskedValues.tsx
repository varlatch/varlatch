// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useMemo } from "react";
import { ArrowLeft, Link2, PlugZap } from "lucide-react";
import { Button, Callout } from "../../components/ui";
import { goBack, placeOf, useNamedApp, waitingAt } from "../connect/back";
import type { AddLink } from "./addLink";

/**
 * Why someone is here when an app sent them: it was just connected and waits
 * for them to come back, or its link asks for values by name. Says where the
 * names come from, and offers the way back only to an app the operator named.
 */
export function AskedValues({
  org,
  project,
  env,
  asked,
  has,
  missing,
  canWrite,
  onDismiss,
}: {
  org: string;
  project: string;
  env: string;
  asked: AddLink | null;
  /** Whether a name has a value here; undefined while the values are not known. */
  has: ((name: string) => boolean) | undefined;
  /** How many values the contract still misses; undefined when not known. */
  missing: number | undefined;
  /** Undefined while the permissions load. */
  canWrite: boolean | undefined;
  onDismiss: () => void;
}) {
  const waiting = useMemo(() => waitingAt(placeOf(org, project, env)), [org, project, env]);
  const connected = useNamedApp(waiting?.returnTo);
  const sender = useNamedApp(asked?.back?.returnTo);
  const way = (host: string, address: string, primary: boolean) => (
    <Button variant={primary ? "primary" : "secondary"} icon={<ArrowLeft size={14} />} data-testid="back-to-app" onClick={() => goBack(address)}>
      Back to {host}
    </Button>
  );
  const open = asked && has ? asked.names.filter((n) => !has(n)) : undefined;
  const there = asked && has ? asked.names.filter(has) : [];
  return (
    <>
      {waiting && connected && (
        <Callout tone="info" icon={<PlugZap size={16} />} title={`Go back to ${connected} to finish connecting it`} data-testid="app-waiting" actions={way(connected, waiting.address, missing === 0)}>
          {missing === undefined
            ? "It gets its access once you are back there."
            : missing === 0
              ? "Nothing is missing here. It gets its access once you are back there."
              : `${missing === 1 ? "1 value is" : `${missing} values are`} still missing here. You can add ${missing === 1 ? "it" : "them"} first.`}
        </Callout>
      )}
      {asked && open && canWrite !== undefined && (
        <Callout
          tone="info"
          icon={<Link2 size={16} />}
          title={open.length === 0 ? "Everything this link asks for has a value" : `This link asks for ${open.length === 1 ? "a value" : `${open.length} values`}`}
          data-testid="asked-values"
          actions={
            <>
              {asked.back && sender && way(sender, asked.back.address, open.length === 0)}
              <Button variant="ghost" data-testid="asked-dismiss" onClick={onDismiss}>
                {open.length === 0 ? "Close" : "Ignore"}
              </Button>
            </>
          }
        >
          {open.length > 0 && (
            <p>
              <span className="break-words font-mono text-[12.5px] text-fg">{open.join(", ")}</span>
            </p>
          )}
          {open.length > 0 && (
            <p className="mt-1">
              {canWrite
                ? "The names come from the link. Only fill in what you expected to be asked for. Nothing is saved until you save it."
                : "The names come from the link. You can't add values here: ask an admin of this organization."}
            </p>
          )}
          {there.length > 0 && open.length > 0 && (
            <p className="mt-1">
              <span className="break-words font-mono text-[12.5px]">{there.join(", ")}</span> {there.length === 1 ? "has a value" : "have values"} already.
            </p>
          )}
        </Callout>
      )}
    </>
  );
}
