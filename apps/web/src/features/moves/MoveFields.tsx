// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from "react";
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
  const [applicationUuid, setApplicationUuid] = useState("");
  const [environmentName, setEnvironmentName] = useState("");
  const [environmentTier, setEnvironmentTier] = useState<Tier>("production");
  // The first connection once the list arrives.
  const effectiveConnectionId = fixedConnectionId ?? (coolify.some((c) => c.id === connectionId) ? connectionId : (coolify[0]?.id ?? ""));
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
    valid,
    appError,
    nameError,
    setConnectionId: (id: string) => {
      // Another connection is another instance: a picked application does not carry over.
      if (id !== effectiveConnectionId) setApplicationUuid("");
      setConnectionId(id);
    },
    setApplicationUuid,
    setEnvironmentName: (v: string) => setEnvironmentName(v.toLowerCase()),
    setEnvironmentTier,
  };
}

export type MoveDestinationState = ReturnType<typeof useMoveDestination>;

/**
 * The fields: the Coolify Connection (unless fixed), the application,
 * picked from what the Connection's token can see (the listing the
 * integration form uses) or typed, and the new environment's name and tier.
 */
export function MoveFields({
  org,
  state,
  showConnection = true,
  onApplicationLabel,
}: {
  org: string;
  state: MoveDestinationState;
  showConnection?: boolean;
  /** The picked application's name, when the listing knows it. */
  onApplicationLabel?: (label: string | undefined) => void;
}) {
  const { api } = useSession();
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

  return (
    <div className="space-y-4">
      {showConnection && (
        <Field label="Coolify connection" hint={state.coolify.length === 0 ? "This organization has no Coolify connection yet." : undefined}>
          <Select
            className="w-full"
            data-testid="move-connection"
            aria-label="Coolify connection"
            value={value.connectionId}
            onChange={state.setConnectionId}
            options={state.coolify.map((c) => ({ value: c.id, label: c.name, description: c.baseIdentity.replace(/^https?:\/\//, "") }))}
          />
        </Field>
      )}
      <Field label="Application" error={state.appError} hint={label ? `${label}. Only an application can be moved in, not a service.` : "Pick it below, or paste its UUID from the application's URL in Coolify."}>
        <Input
          data-testid="move-application"
          mono
          className="w-full"
          placeholder="k4s8w0c0o4kw"
          value={value.applicationUuid}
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
      <div className="grid gap-4 sm:grid-cols-2">
        <Field
          label="New environment"
          error={state.nameError ?? (taken ? "This project has an environment with this name already: the move creates a new one." : undefined)}
          hint="The move creates this root environment and fills it."
        >
          <Input
            data-testid="move-environment-name"
            mono
            className="w-full"
            placeholder="production"
            value={value.environmentName}
            invalid={Boolean(state.nameError) || taken}
            onChange={(e) => state.setEnvironmentName(e.target.value)}
          />
        </Field>
        <Field label="Tier" hint="Decides who can read the values, through the project's grants.">
          <Select
            className="w-full"
            data-testid="move-environment-tier"
            aria-label="Environment tier"
            value={value.environmentTier}
            onChange={(v) => state.setEnvironmentTier(v as Tier)}
            options={TIERS.map((t) => ({ value: t, label: t, icon: <TierDot tier={t} /> }))}
          />
        </Field>
      </div>
    </div>
  );
}
