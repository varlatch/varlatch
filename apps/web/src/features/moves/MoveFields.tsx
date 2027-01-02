// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useId, useState } from "react";
import type { PlatformConnection, Tier } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { Field, Input, Select, TierDot } from "../../components/ui";
import { DestinationPicker } from "../sync/DestinationPicker";
import { useBoundCheck } from "../sync/useBoundCheck";
import { COOLIFY_UUID, ENVIRONMENT_NAME, TIERS } from "./model";

/** What a move, or an allowance for one, names: the application and the new root environment. */
export interface MoveDestination {
  connectionId: string;
  applicationUuid: string;
  environmentName: string;
  environmentTier: Tier;
}

export function useMoveDestination(
  connections: PlatformConnection[],
  options: { fixedConnectionId?: string | undefined; existingNames?: readonly string[] | undefined } = {},
) {
  const { fixedConnectionId, existingNames = [] } = options;
  const coolify = connections.filter((c) => c.platform === "coolify");
  const [connectionId, setConnectionId] = useState(fixedConnectionId ?? coolify[0]?.id ?? "");
  // The application is bound to the connection it was picked or typed for:
  // another connection is another instance, so when the effective
  // connection changes (picked, or a refresh dropped the chosen one) the
  // application no longer counts.
  const [application, setApplication] = useState<{ connectionId: string; uuid: string }>({ connectionId: "", uuid: "" });
  const [environmentName, setEnvironmentName] = useState("");
  const [environmentTier, setEnvironmentTier] = useState<Tier>("production");
  // The first connection once the list arrives, or when the chosen one is gone.
  const effectiveConnectionId = fixedConnectionId ?? (coolify.some((c) => c.id === connectionId) ? connectionId : (coolify[0]?.id ?? ""));
  const applicationUuid = application.connectionId === effectiveConnectionId ? application.uuid : "";
  // Once the effective connection changed, the old choice is gone for good:
  // a connection that comes back after a refresh does not bring back the
  // application picked on it, nor take over from the one now shown.
  useEffect(() => {
    if (!fixedConnectionId) setConnectionId((chosen) => (chosen === effectiveConnectionId ? chosen : effectiveConnectionId));
    setApplication((a) => (a.connectionId && a.connectionId !== effectiveConnectionId ? { connectionId: "", uuid: "" } : a));
  }, [effectiveConnectionId, fixedConnectionId]);
  const value: MoveDestination = {
    connectionId: effectiveConnectionId,
    applicationUuid: applicationUuid.trim(),
    environmentName,
    environmentTier,
  };
  const appError = value.applicationUuid && !COOLIFY_UUID.test(value.applicationUuid) ? "That does not look like a Coolify application UUID." : null;
  const nameError =
    environmentName && !ENVIRONMENT_NAME.test(environmentName) ? "Lowercase letters, digits, dots, dashes and underscores; start with a letter or digit." : null;
  // An environment of that name exists already: the move creates a new one.
  const taken = existingNames.includes(environmentName);
  const valid = Boolean(value.connectionId && value.applicationUuid && !appError && environmentName && !nameError && !taken);
  return {
    coolify,
    taken,
    value,
    /** What the application field holds, untrimmed. */
    applicationInput: applicationUuid,
    valid,
    appError,
    nameError,
    setConnectionId,
    setApplicationUuid: (uuid: string) => setApplication({ connectionId: effectiveConnectionId, uuid }),
    setEnvironmentName: (v: string) => setEnvironmentName(v.toLowerCase()),
    setEnvironmentTier,
  };
}

export type MoveDestinationState = ReturnType<typeof useMoveDestination>;

/**
 * The fields: the Coolify Connection (unless fixed), the application,
 * picked from what the Connection's token can see (the listing the
 * integration form uses) or typed, and the new environment's name and tier.
 * `disabled` holds them while a request made with them is out.
 */
export function MoveFields({
  org,
  state,
  showConnection = true,
  disabled = false,
  tierHint = "Decides who can read the values, through the project's grants.",
  onApplicationLabel,
}: {
  org: string;
  state: MoveDestinationState;
  showConnection?: boolean;
  disabled?: boolean;
  tierHint?: string;
  /** The picked application's name, when the listing knows it. */
  onApplicationLabel?: (label: string | undefined) => void;
}) {
  const { api } = useSession();
  const ids = useId();
  const id = (name: string) => `${ids}-${name}`;
  const { value } = state;
  const listInput = { connectionId: value.connectionId };
  const destinations = useBoundCheck(listInput, (checked) => api.listPlatformDestinations(org, checked));
  const listKey = JSON.stringify(listInput);
  const runListing = destinations.run;
  useEffect(() => {
    if (value.connectionId && !destinations.settled && !destinations.pending) runListing();
  }, [value.connectionId, listKey, destinations.settled, destinations.pending, runListing]);
  // Applications only: a service cannot be moved in.
  const listing = {
    ...destinations,
    result: destinations.result && {
      ...destinations.result,
      items: destinations.result.items.filter((o) => Boolean(o.destination.applicationUuid)),
    },
  };
  const label = listing.result?.items.find((o) => o.destination.applicationUuid === value.applicationUuid)?.label;
  useEffect(() => onApplicationLabel?.(label), [label, onApplicationLabel]);
  const { taken } = state;
  const nameError = state.nameError ?? (taken ? "This project has an environment with this name already: the move creates a new one." : undefined);

  return (
    // A disabled fieldset disables every control inside, the pickers included.
    <fieldset disabled={disabled} className="min-w-0 space-y-4" data-testid="move-fields">
      {showConnection && (
        <Field label="Coolify connection" htmlFor={id("connection")} helpId={id("connection-help")} hint={state.coolify.length === 0 ? "This organization has no Coolify connection yet." : undefined}>
          <Select
            id={id("connection")}
            aria-describedby={state.coolify.length === 0 ? id("connection-help") : undefined}
            className="w-full"
            data-testid="move-connection"
            aria-label="Coolify connection"
            value={value.connectionId}
            onChange={state.setConnectionId}
            disabled={disabled}
            options={state.coolify.map((c) => ({ value: c.id, label: c.name, description: c.baseIdentity.replace(/^https?:\/\//, "") }))}
          />
        </Field>
      )}
      <Field
        label="Application"
        htmlFor={id("application")}
        helpId={id("application-help")}
        error={state.appError}
        hint={label ? `${label}. Only an application can be moved in, not a service.` : "Pick it below, or paste its UUID from the application's URL in Coolify."}
      >
        <Input
          id={id("application")}
          aria-describedby={id("application-help")}
          data-testid="move-application"
          mono
          className="w-full"
          placeholder="k4s8w0c0o4kw"
          value={state.applicationInput}
          invalid={Boolean(state.appError)}
          onChange={(e) => state.setApplicationUuid(e.target.value)}
        />
      </Field>
      {value.connectionId && (
        <DestinationPicker
          noun={{ one: "application", many: "applications" }}
          value={value.applicationUuid}
          valueOf={(o) => o.destination.applicationUuid ?? ""}
          listing={listing}
          onPick={(o) => state.setApplicationUuid(o.destination.applicationUuid ?? "")}
          onRetry={() => runListing()}
        />
      )}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Field label="New environment" htmlFor={id("environment")} helpId={id("environment-help")} error={nameError} hint="The move creates this root environment and fills it.">
          <Input
            id={id("environment")}
            aria-describedby={id("environment-help")}
            data-testid="move-environment-name"
            mono
            className="w-full"
            placeholder="production"
            value={value.environmentName}
            invalid={Boolean(nameError)}
            onChange={(e) => state.setEnvironmentName(e.target.value)}
          />
        </Field>
        <Field label="Tier" htmlFor={id("tier")} helpId={id("tier-help")} hint={tierHint}>
          <Select
            id={id("tier")}
            aria-describedby={id("tier-help")}
            className="w-full"
            data-testid="move-environment-tier"
            aria-label="Environment tier"
            value={value.environmentTier}
            onChange={(v) => state.setEnvironmentTier(v as Tier)}
            disabled={disabled}
            options={TIERS.map((t) => ({ value: t, label: t, icon: <TierDot tier={t} /> }))}
          />
        </Field>
      </div>
    </fieldset>
  );
}
