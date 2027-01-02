// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Link2, PlugZap } from "lucide-react";
import { Button, Callout } from "../../components/ui";
import { useSession } from "../../lib/session";
import { useNamedApp, waitingAt, type Waiting } from "../connect/back";
import { lackingIn } from "../connect/lacking";
import { envPath, plural } from "../values/model";
import type { AddLink } from "./addLink";

function BackToApp({ host, primary, onClick }: { host: string; primary: boolean; onClick: () => void }) {
  return (
    <Button long variant={primary ? "primary" : "secondary"} icon={<ArrowLeft size={14} />} data-testid="back-to-app" onClick={onClick}>
      Back to {host}
    </Button>
  );
}

/** An app that was just connected waits for them, and may lack values here or in another environment it was given. */
function WaitingApp({ waiting, env, missing, onBack }: { waiting: Waiting; env: string; missing: number | undefined; onBack: (address: string) => void }) {
  const { api } = useSession();
  const host = useNamedApp(waiting.returnTo);
  const { org, project } = waiting;
  const elsewhere = waiting.environments.filter((e) => e !== env);
  // Asked anew each time: values were just added there.
  const others = useQuery({
    queryKey: ["connect-lacking", org, project, elsewhere],
    queryFn: () => lackingIn(api, org, project, elsewhere),
    enabled: host !== null && elsewhere.length > 0,
    retry: false,
    gcTime: 0,
    staleTime: 0,
  });
  if (!host) return null;
  const rest = others.isSuccess ? others.data : [];
  const complete = missing === 0 && (elsewhere.length === 0 || (others.isSuccess && rest.length === 0));
  return (
    <Callout
      tone="info"
      icon={<PlugZap size={16} />}
      title={`Go back to ${host} to finish connecting it`}
      data-testid="app-waiting"
      actions={<BackToApp host={host} primary={complete} onClick={() => onBack(waiting.address)} />}
    >
      {complete ? (
        <p>Nothing is missing. It gets its access once you are back there.</p>
      ) : (
        <>
          {missing === undefined && <p>It gets its access once you are back there.</p>}
          {missing === 0 && <p>Nothing is missing in {env}.</p>}
          {missing !== undefined && missing > 0 && (
            <p>
              {missing === 1 ? "1 value is" : `${missing} values are`} still missing here. You can add {missing === 1 ? "it" : "them"} first.
            </p>
          )}
          {rest.map((l) => (
            <p key={l.environment} data-testid="app-waiting-elsewhere">
              <Link className="text-accent hover:underline" to={envPath(org, project, l.environment)}>
                {l.environment}
              </Link>{" "}
              misses {plural(l.names.length, "value")} too.
            </p>
          ))}
          {others.isError && <p>Could not check {elsewhere.join(", ")}.</p>}
        </>
      )}
    </Callout>
  );
}

/** A link asks for values by name. */
function AskedByLink({
  asked,
  has,
  canWrite,
  onBack,
  onDismiss,
}: {
  asked: AddLink;
  has: ((name: string) => boolean) | undefined;
  canWrite: boolean | "unknown";
  onBack: (address: string) => void;
  onDismiss: () => void;
}) {
  const sender = useNamedApp(asked.back?.returnTo);
  const open = has ? asked.names.filter((n) => !has(n)) : asked.names;
  const there = has ? asked.names.filter(has) : [];
  const { back } = asked;
  return (
    <Callout
      tone="info"
      icon={<Link2 size={16} />}
      title={open.length === 0 ? "Everything this link asks for has a value" : `This link asks for ${open.length === 1 ? "a value" : `${open.length} values`}`}
      data-testid="asked-values"
      actions={
        <>
          {back && sender && <BackToApp host={sender} primary={open.length === 0} onClick={() => onBack(back.address)} />}
          <Button variant="ghost" data-testid="asked-dismiss" onClick={onDismiss}>
            {open.length === 0 ? "Close" : "Ignore"}
          </Button>
        </>
      }
    >
      {open.length > 0 && (
        <>
          <p className="break-words font-mono text-[12.5px] text-fg">{open.join(", ")}</p>
          <p className="mt-1">
            The names come from the link.{" "}
            {!has
              ? "Could not check which of them have a value here."
              : canWrite === "unknown"
                ? "Could not check whether you can add values here. Reload the page to try again."
                : canWrite
                  ? "Only fill in what you expected to be asked for. Nothing is saved until you save it."
                  : "You can't add values here: ask an admin of this organization."}
          </p>
        </>
      )}
      {there.length > 0 && open.length > 0 && (
        <p className="mt-1">
          <span className="break-words font-mono text-[12.5px]">{there.join(", ")}</span> {there.length === 1 ? "has a value" : "have values"} already.
        </p>
      )}
    </Callout>
  );
}

/**
 * Why someone is here when an app sent them. Says where names come from, and
 * offers the way back only to an app the operator named.
 */
export function AskedValues({
  org,
  project,
  env,
  asked,
  has,
  unread,
  missing,
  canWrite,
  onBack,
  onDismiss,
}: {
  org: string;
  project: string;
  env: string;
  asked: AddLink | null;
  /** Whether a name has a value here; undefined while the values are not known. */
  has: ((name: string) => boolean) | undefined;
  /** The values could not be read. */
  unread: boolean;
  /** How many values the contract still misses; undefined when not known. */
  missing: number | undefined;
  /** Undefined while the permissions load, "unknown" when they could not be read. */
  canWrite: boolean | "unknown" | undefined;
  onBack: (address: string) => void;
  onDismiss: () => void;
}) {
  const { identityId } = useSession();
  const waiting = useMemo(() => waitingAt(identityId, org, project, env), [identityId, org, project, env]);
  return (
    <>
      {waiting && <WaitingApp waiting={waiting} env={env} missing={missing} onBack={onBack} />}
      {asked && (has || unread) && canWrite !== undefined && <AskedByLink asked={asked} has={has} canWrite={canWrite} onBack={onBack} onDismiss={onDismiss} />}
    </>
  );
}
