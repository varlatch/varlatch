// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Check, Lock, Plus, ShieldAlert } from "lucide-react";
import type { PlatformConnection, SyncMappingInput, SyncPlatform } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { Dialog } from "../../components/Dialog";
import { Button, Callout, Checkbox, Field, Input, Mono, Segmented, Select, cn } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { keys, useCapability } from "../projects/hooks";
import { AccessCheckNotice } from "./AccessCheckNotice";
import { DestinationPicker } from "./DestinationPicker";
import { useBoundCheck } from "./useBoundCheck";
import { CredentialHint } from "./CredentialHint";
import { checkPasses, fixStep } from "./accessCheck";
import { connectionLabel, platformMeta } from "./platform-meta";
import { hostOf } from "./status";
import { PlatformTile } from "./TargetCard";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { BUILD_ONLY_CAVEAT, BUILD_ONLY_HINT, COOLIFY_EXPOSURE_CAPABILITY, EXPOSURE_EXISTING, RUNTIME_ONLY_HINT, exposureErrors, nameList } from "./exposure";

/**
 * Add an integration in four steps: connection, destination, items, and a
 * review that says in plain words what leaves Varlatch and where. Creating
 * one is a standing, audited disclosure; nothing is on by default. The
 * review checks, read-only, that the credential reaches the destination,
 * so a wrong token or name shows up here rather than on the first push.
 */

const STEPS = ["Connection", "Destination", "Items", "Review"] as const;
const GITHUB_REPO = /^[A-Za-z0-9._-]{1,100}$/;
const COOLIFY_UUID = /^[A-Za-z0-9][A-Za-z0-9-]{2,63}$/;
const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;

type Item = { name: string; sensitive: boolean };

/** Names in running text: monospace, comma-separated. */
function namesInline(names: string[]): React.ReactNode {
  return names.map((n, i) => (
    <span key={n}>
      {i > 0 && ", "}
      <Mono>{n}</Mono>
    </span>
  ));
}

function excluded(patterns: string[], name: string): boolean {
  return patterns.some((p) => (p.endsWith("*") ? name.startsWith(p.slice(0, -1)) : name === p));
}

export function AddIntegrationDialog({
  open,
  onClose,
  onCreated,
  org,
  project,
  envName,
  adapters,
  connections: listed,
  connectionsUnchecked = false,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
  org: string;
  project: string;
  envName: string;
  adapters: SyncPlatform[];
  connections: PlatformConnection[];
  /**
   * The connections could not be checked (refused, or failed with nothing
   * loaded): `connections` is empty and means nothing, so New connection is
   * not chosen for the user, and the step says so.
   */
  connectionsUnchecked?: boolean | undefined;
}) {
  const { api } = useSession();
  const toast = useToast();
  const [step, setStep] = useState(0);
  // A connection this dialog created: missing from a list read before it,
  // not gone. It stays chosen when its integration was then not created
  // (an approval not given), so trying again uses it.
  const createdHere = useRef<PlatformConnection | null>(null);
  // Whether the last try got as far as the integration on that connection.
  const onlyTargetLeft = useRef(false);
  const connections = createdHere.current && !listed.some((c) => c.id === createdHere.current?.id) ? [...listed, createdHere.current] : listed;
  const [connectionId, setConnectionId] = useState(connections.length === 0 && !connectionsUnchecked ? "__new" : "");
  // New connection chosen for the user (no connection was listed yet) and
  // not touched since: withdrawn if the list then turns out unchecked.
  const [autoNew, setAutoNew] = useState(connectionId === "__new");
  useEffect(() => {
    if (!connectionsUnchecked || !autoNew) return;
    setAutoNew(false);
    setConnectionId((id) => (id === "__new" ? "" : id));
  }, [connectionsUnchecked, autoNew]);
  const [platform, setPlatform] = useState<SyncPlatform | null>(null);
  const [baseIdentity, setBaseIdentity] = useState("");
  const [connectionName, setConnectionName] = useState("");
  const [credential, setCredential] = useState("");
  const [repo, setRepo] = useState("");
  const [ghEnvironment, setGhEnvironment] = useState("");
  const [appUuid, setAppUuid] = useState("");
  // A Coolify destination is an application or a service (ADR-0031
  // amendment 2026-10-21): a Compose stack whose variables reach all of its
  // containers.
  const [coolifyKind, setCoolifyKind] = useState<"application" | "service">("application");
  const [serviceUuid, setServiceUuid] = useState("");
  // Coolify per-target options (adapter-owned, never part of the identity).
  const [buildTime, setBuildTime] = useState<"" | "true" | "false">("");
  const [deployAction, setDeployAction] = useState<"deploy" | "restart">("deploy");
  // Names Coolify resolves itself ({{team.X}}, $VAR), stored as its own
  // variables instead of literal text (ADR-0031 amendment 2026-10-22).
  const [expandsText, setExpandsText] = useState("");
  // Names Varlatch creates as runtime-only or build-only variables, where
  // the server takes them; not with buildTime, which sets every name's.
  const exposureSettable = useCapability(COOLIFY_EXPOSURE_CAPABILITY);
  const [runtimeOnlyText, setRuntimeOnlyText] = useState("");
  const [buildOnlyText, setBuildOnlyText] = useState("");
  const [redeploy, setRedeploy] = useState(false);
  const [mappingMode, setMappingMode] = useState<"wildcard" | "explicit">("wildcard");
  const [excludeText, setExcludeText] = useState("");
  const [picked, setPicked] = useState<Record<string, { on: boolean; rename: string }>>({});
  const [removeOrphans, setRemoveOrphans] = useState(false);
  const [showAll, setShowAll] = useState(false);

  const isNew = connectionId === "__new";
  const selected = connections.find((c) => c.id === connectionId);
  const effectivePlatform: SyncPlatform | null = isNew ? platform : (selected?.platform ?? null);
  const meta = effectivePlatform ? platformMeta(effectivePlatform) : null;
  const owner = isNew ? baseIdentity.trim() : (selected?.baseIdentity ?? "");

  // Items of this environment (names and secrecy only), plus contract items
  // without a value yet: both can be mapped.
  const effective = useQuery({
    queryKey: keys.effectiveMeta(org, project, envName),
    queryFn: () => api.effectiveConfiguration(org, project, envName),
    enabled: open,
  });
  const contract = useQuery({
    queryKey: keys.contract(org, project),
    queryFn: () => api.getActiveContract(org, project),
    enabled: open,
    retry: false,
  });
  const items: Item[] = useMemo(() => {
    const map = new Map<string, Item>();
    for (const i of effective.data?.items ?? []) map.set(i.name, { name: i.name, sensitive: i.sensitive });
    const contractItems = ((contract.data?.contract as { items?: { name: string; sensitive: boolean }[] } | undefined)?.items ?? []);
    for (const i of contractItems) if (!map.has(i.name)) map.set(i.name, { name: i.name, sensitive: i.sensitive });
    return [...map.values()].sort((a, b) => a.name.localeCompare(b.name));
  }, [effective.data, contract.data]);
  const withValue = new Set((effective.data?.items ?? []).map((i) => i.name));

  const excludes = excludeText
    .split(/[\n,]/)
    .map((e) => e.trim())
    .filter(Boolean);
  const explicitItems = items
    .filter((i) => picked[i.name]?.on)
    .map((i) => ({ name: i.name, ...(picked[i.name]?.rename.trim() ? { rename: picked[i.name]!.rename.trim() } : {}) }));
  const mapping: SyncMappingInput =
    mappingMode === "wildcard"
      ? { kind: "wildcard", ...(excludes.length ? { exclude: excludes } : {}) }
      : { kind: "explicit", items: explicitItems };
  const pushed: Item[] =
    mappingMode === "wildcard"
      ? items.filter((i) => withValue.has(i.name) && !excluded(excludes, i.name))
      : items.filter((i) => picked[i.name]?.on);
  const secrets = pushed.filter((i) => i.sensitive).length;

  const expandsList = [...new Set(expandsText.split(/[\s,]+/).filter(Boolean))];
  const expandsError = expandsList.find((n) => !ENV_KEY.test(n))
    ? "Env keys only: letters, digits and _, not starting with a digit, separated by commas."
    : expandsList.length > 100
      ? "At most 100 names."
      : null;
  const exposureShown = exposureSettable && buildTime === "";
  const runtimeOnlyList = exposureShown ? nameList(runtimeOnlyText) : [];
  const buildOnlyList = exposureShown ? nameList(buildOnlyText) : [];
  const exposureError = exposureErrors(runtimeOnlyList, buildOnlyList);

  const destination =
    effectivePlatform === "github-actions"
      ? { repo: repo.trim(), ...(ghEnvironment.trim() ? { environment: ghEnvironment.trim() } : {}) }
      : effectivePlatform === "coolify"
        ? coolifyKind === "service"
          ? // A service takes no options: it always restarts, and has no build time.
            { serviceUuid: serviceUuid.trim() }
          : {
              applicationUuid: appUuid.trim(),
              ...(buildTime ? { buildTime } : {}),
              ...(redeploy && deployAction === "restart" ? { deployAction } : {}),
              ...(expandsList.length > 0 ? { platformExpands: expandsList } : {}),
              ...(runtimeOnlyList.length > 0 ? { runtimeOnly: runtimeOnlyList } : {}),
              ...(buildOnlyList.length > 0 ? { buildOnly: buildOnlyList } : {}),
            }
        : // Convex: the connection's deployment is the destination.
          {};

  const repoError =
    repo.includes("/") ? "Enter the repository name only; the owner comes from the connection." : repo && !GITHUB_REPO.test(repo.trim()) ? "Letters, digits, dots, dashes and underscores only." : null;
  const appError = appUuid && !COOLIFY_UUID.test(appUuid.trim()) ? "That does not look like a Coolify application UUID." : null;
  const serviceError = serviceUuid && !COOLIFY_UUID.test(serviceUuid.trim()) ? "That does not look like a Coolify service UUID." : null;

  const stepValid = [
    isNew ? Boolean(platform && baseIdentity.trim() && connectionName.trim() && credential) : Boolean(selected),
    effectivePlatform === "github-actions"
      ? Boolean(repo.trim()) && !repoError
      : effectivePlatform === "coolify"
        ? coolifyKind === "service"
          ? Boolean(serviceUuid.trim()) && !serviceError
          : Boolean(appUuid.trim()) && !appError && !expandsError && !exposureError.runtime && !exposureError.build
        : effectivePlatform !== null,
    mappingMode === "wildcard" || explicitItems.length > 0,
    true,
  ];

  // The destinations the chosen connection can see, for the Destination
  // step's picker: listed on arrival, again when the connection changes, and
  // bound like the access check, so a slow listing for another connection
  // never fills this one's list.
  const listable = effectivePlatform === "github-actions" || effectivePlatform === "coolify";
  const listInput = isNew ? { platform: platform as SyncPlatform, baseIdentity: baseIdentity.trim(), credential } : { connectionId };
  const destinations = useBoundCheck(listInput, (checked) => api.listPlatformDestinations(org, checked));
  const listKey = JSON.stringify(listInput);
  const runListing = destinations.run;
  useEffect(() => {
    if (step === 1 && listable && !destinations.settled && !destinations.pending) runListing();
  }, [step, listable, listKey, destinations.settled, destinations.pending, runListing]);
  // Another connection, platform, or base identity is another account or
  // instance: a destination picked for the previous one does not carry over.
  const clearDestination = () => {
    setRepo("");
    setGhEnvironment("");
    setAppUuid("");
    setServiceUuid("");
  };
  const chooseConnection = (id: string) => {
    setAutoNew(false);
    if (id !== connectionId) clearDestination();
    setConnectionId(id);
  };

  const coolifyUuid = coolifyKind === "service" ? serviceUuid.trim() : appUuid.trim();
  const coolifyField = coolifyKind === "service" ? "serviceUuid" : "applicationUuid";
  const pickedAppName = destinations.result?.items.find((o) => o.destination[coolifyField] === coolifyUuid)?.label;
  const destLabel =
    effectivePlatform === "github-actions"
      ? `${owner ? `${owner}/` : ""}${repo.trim()}`
      : effectivePlatform === "coolify"
        ? pickedAppName
          ? `${pickedAppName} (${coolifyUuid})`
          : coolifyUuid
        : hostOf(owner);
  // The picker offers the chosen kind only: one listing holds both.
  const coolifyListing = {
    ...destinations,
    result: destinations.result && {
      ...destinations.result,
      items: destinations.result.items.filter((o) => Boolean(o.destination[coolifyField])),
    },
  };

  // Read-only, nothing saved: a new credential is checked as typed, an
  // existing connection with its stored one. The outcome is bound to these
  // inputs, and Create waits for it: an integration is never created while
  // its check is still out.
  const access = useBoundCheck(
    isNew
      ? { platform: platform as SyncPlatform, baseIdentity: baseIdentity.trim(), credential, destination }
      : { connectionId, destination },
    (checked) => api.checkPlatformAccess(org, checked),
  );
  const checkAccess = access.run;
  useEffect(() => {
    // Every arrival at the review checks again: earlier steps may have changed.
    if (step === STEPS.length - 1) checkAccess();
  }, [step, checkAccess]);
  // GitHub does not repeat the expiry on every answer: for an existing
  // connection, the date already known for its stored token stands in. A
  // new connection's typed token never borrows one.
  const reviewCheck =
    access.result && !isNew && !access.result.credentialExpiresAt && selected?.credentialExpiresAt
      ? { ...access.result, credentialExpiresAt: selected.credentialExpiresAt }
      : access.result;
  const fix = reviewCheck ? fixStep(reviewCheck) : null;

  const accessFailed = Boolean((reviewCheck && !checkPasses(reviewCheck)) || access.error);

  // The existing connection chosen is no longer in a list Varlatch could
  // check (it was refused, or failed): what it pushes with and to cannot be
  // shown, so the review cannot stand. Back to the connection step, which
  // says the connections could not be checked; the choice, the destination
  // picked for it and its access check go with it.
  const chosenUnchecked = connectionsUnchecked && !isNew && connectionId !== "" && !selected;
  useEffect(() => {
    if (!chosenUnchecked) return;
    setConnectionId("");
    clearDestination();
    setStep(0);
  }, [chosenUnchecked]);

  const create = useMutation({
    mutationFn: async () => {
      onlyTargetLeft.current = false;
      let cid = connectionId;
      if (isNew) {
        const created = await api.createPlatformConnection(org, {
          platform: platform as SyncPlatform,
          baseIdentity: baseIdentity.trim(),
          name: connectionName.trim(),
          credential,
        });
        cid = created.id;
        createdHere.current = created;
        setConnectionId(created.id);
      }
      onlyTargetLeft.current = cid === createdHere.current?.id;
      await api.createSyncTarget(org, project, envName, {
        connectionId: cid,
        destination,
        mapping,
        removeOrphans,
        // Convex has no redeploy; a toggle left from another platform must not travel.
        redeploy: effectivePlatform === "convex" ? false : redeploy,
      });
    },
    onSuccess: () => {
      toast.success("Integration created", { description: `The first push to ${destLabel} starts in a moment.` });
      onCreated();
    },
    onError: (err) => {
      const approval = approvalOutcomeMessage(err);
      toast.error("Could not create the integration", {
        // With admin-step-up enforced, a new connection and its integration
        // are approved one after the other: the connection may be there.
        description:
          approval && onlyTargetLeft.current
            ? "The connection was added, but the integration was not: it needs an approval of its own with a trusted passkey. Create it again to approve it."
            : (approval ?? (err instanceof Error ? err.message : String(err))),
      });
    },
  });

  // The review checked the credential as typed. Once the connection was
  // added and its integration was not, a next try uses the stored one: it is
  // checked again before Create is offered.
  const createFailed = create.isError;
  useEffect(() => {
    if (createFailed && onlyTargetLeft.current) checkAccess();
  }, [createFailed, checkAccess]);

  const next = () => {
    if (stepValid[step]) setStep((s) => Math.min(STEPS.length - 1, s + 1));
  };

  const stepSummary = [
    isNew
      ? platform
        ? `New ${platformMeta(platform).shortLabel} connection`
        : undefined
      : selected
        ? connectionLabel(selected)
        : undefined,
    stepValid[1] ? `${destLabel}${ghEnvironment.trim() && effectivePlatform === "github-actions" ? ` · ${ghEnvironment.trim()}` : ""}` : undefined,
    stepValid[2]
      ? mappingMode === "wildcard"
        ? excludes.length
          ? `All except ${excludes.join(", ")}`
          : "All items"
        : `${explicitItems.length} item${explicitItems.length === 1 ? "" : "s"}`
      : undefined,
  ];

  const shown = showAll ? pushed : pushed.slice(0, 6);

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Add integration"
      size="lg"
      data-testid="add-integration-dialog"
      className="max-w-[860px]"
    >
      <div className="-mx-6 -mb-2 -mt-4 flex min-h-[460px] border-t border-bd max-sm:flex-col">
        <ol className="w-56 shrink-0 space-y-1 border-r border-bd px-4 py-5 max-sm:w-full max-sm:border-b max-sm:border-r-0">
          {STEPS.map((label, i) => {
            const done = i < step;
            const current = i === step;
            const reachable = i <= step || stepValid.slice(0, i).every(Boolean);
            return (
              <li key={label} className="relative">
                {i < STEPS.length - 1 && (
                  <span aria-hidden="true" className="absolute left-[15px] top-9 h-[calc(100%-1.75rem)] w-px bg-bd max-sm:hidden" />
                )}
                <button
                  type="button"
                  disabled={!reachable}
                  onClick={() => setStep(i)}
                  data-testid={`wizard-step-${i + 1}`}
                  aria-current={current ? "step" : undefined}
                  className={cn(
                    "flex w-full cursor-pointer items-start gap-3 rounded-lg px-0 py-1.5 text-left disabled:cursor-not-allowed",
                  )}
                >
                  <span
                    className={cn(
                      "flex size-[31px] shrink-0 items-center justify-center rounded-full border text-[13px] font-semibold",
                      current ? "border-accent bg-accent text-accent-fg" : done ? "border-bd-strong text-fg" : "border-bd text-muted",
                    )}
                  >
                    {i + 1}
                  </span>
                  <span className="min-w-0 pt-1">
                    <span className={cn("flex items-center gap-1.5 text-sm font-medium", current || done ? "text-fg" : "text-muted")}>
                      {label}
                      {done && <Check size={14} className="text-accent" />}
                    </span>
                    {done && stepSummary[i] && <span className="mt-0.5 block truncate text-xs text-muted">{stepSummary[i]}</span>}
                  </span>
                </button>
              </li>
            );
          })}
        </ol>

        <div className="flex min-w-0 flex-1 flex-col px-7 py-6">
          <div className="min-h-0 flex-1 space-y-5">
            {step === 0 && (
              <>
                <StepTitle title="Which account should Varlatch push with?" hint="A connection holds one platform credential. Several integrations can share it." />
                {connectionsUnchecked && (
                  <Callout tone="warn" data-testid="connections-unchecked" title="Varlatch could not check the existing connections">
                    One of them may already hold this account's credential. Add a new connection only if none does.
                  </Callout>
                )}
                <div className="grid gap-2" role="radiogroup" aria-label="Connection">
                  {connections.map((c) => (
                    <ChoiceCard
                      key={c.id}
                      selected={connectionId === c.id}
                      onSelect={() => chooseConnection(c.id)}
                      testId={`connection-option-${c.id}`}
                      icon={<PlatformTile platform={c.platform} size="sm" />}
                      title={c.name}
                      subtitle={
                        <>
                          {platformMeta(c.platform).label} · <Mono>{c.baseIdentity}</Mono>
                        </>
                      }
                    />
                  ))}
                  <ChoiceCard
                    selected={isNew}
                    onSelect={() => chooseConnection("__new")}
                    testId="connection-option-new"
                    icon={
                      <span className="flex size-8 items-center justify-center rounded-lg border border-dashed border-bd-strong text-muted">
                        <Plus size={15} />
                      </span>
                    }
                    title="New connection"
                    subtitle="Add a platform credential now"
                  />
                </div>
                {isNew && (
                  <div className="space-y-4 rounded-xl border border-bd bg-inset/40 p-4">
                    <div className="grid grid-cols-3 gap-2" role="radiogroup" aria-label="Platform">
                      {adapters.map((a) => (
                        <button
                          key={a}
                          type="button"
                          role="radio"
                          aria-checked={platform === a}
                          data-testid={`platform-card-${a}`}
                          onClick={() => {
                            setAutoNew(false);
                            if (a !== platform) clearDestination();
                            setPlatform(a);
                          }}
                          className={cn(
                            "flex cursor-pointer items-center gap-2.5 rounded-lg border bg-raised px-3 py-2.5 text-left text-sm font-medium transition-colors",
                            platform === a ? "border-accent ring-2 ring-accent/20" : "border-bd hover:border-bd-strong",
                          )}
                        >
                          <PlatformTile platform={a} size="sm" />
                          {platformMeta(a).shortLabel}
                        </button>
                      ))}
                    </div>
                    {platform && meta && (
                      <div className="grid gap-4 sm:grid-cols-2">
                        <Field label={meta.identityLabel} hint={`Fixed once created: another ${meta.identityNoun} is another connection.`}>
                          <Input
                            data-testid="base-identity"
                            mono
                            className="w-full"
                            placeholder={meta.identityPlaceholder}
                            value={baseIdentity}
                            onChange={(e) => {
                              // Another account or instance: a destination picked for the
                              // previous one does not carry over.
                              if (e.target.value.trim().toLowerCase() !== baseIdentity.trim().toLowerCase()) clearDestination();
                              setBaseIdentity(e.target.value);
                            }}
                          />
                        </Field>
                        <Field label="Name" hint="How this connection shows up in Varlatch.">
                          <Input
                            data-testid="connection-name"
                            className="w-full"
                            placeholder={`${meta.shortLabel} production`}
                            value={connectionName}
                            onChange={(e) => setConnectionName(e.target.value)}
                          />
                        </Field>
                        <Field label={meta.credentialLabel} hint={<CredentialHint platform={platform} />} className="sm:col-span-2">
                          <Input
                            data-testid="connection-credential"
                            mono
                            type="password"
                            autoComplete="off"
                            className="w-full"
                            placeholder={meta.credentialPlaceholder}
                            value={credential}
                            onChange={(e) => setCredential(e.target.value)}
                          />
                        </Field>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}

            {step === 1 && meta && (
              <>
                <StepTitle title={`Where in ${meta.shortLabel}?`} hint={meta.description} />
                {effectivePlatform === "github-actions" && (
                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field label="Repository" error={repoError} hint={owner ? `In ${owner}.` : undefined}>
                      <Input
                        data-testid="dest-repo"
                        mono
                        className="w-full"
                        placeholder="api"
                        value={repo}
                        invalid={Boolean(repoError)}
                        onChange={(e) => setRepo(e.target.value)}
                      />
                    </Field>
                    <Field label="GitHub environment" hint="Optional. Empty writes repository secrets.">
                      <Input
                        data-testid="dest-gh-environment"
                        mono
                        className="w-full"
                        placeholder={envName}
                        value={ghEnvironment}
                        onChange={(e) => setGhEnvironment(e.target.value)}
                      />
                    </Field>
                  </div>
                )}
                {effectivePlatform === "github-actions" && (
                  <DestinationPicker
                    noun={{ one: "repository", many: "repositories" }}
                    seenBy={!isNew && selected?.credentialKind === "github-app" ? "installation" : "credential"}
                    omitsArchived
                    value={repo}
                    valueOf={(o) => o.destination.repo ?? ""}
                    listing={destinations}
                    onPick={(o) => setRepo(o.destination.repo ?? "")}
                    onRetry={() => runListing()}
                  />
                )}
                {effectivePlatform === "coolify" && (
                  <Segmented
                    aria-label="Coolify destination"
                    value={coolifyKind}
                    onChange={(kind) => {
                      setCoolifyKind(kind);
                      // A restart choice made for one kind does not carry over.
                      setRedeploy(false);
                    }}
                    options={[
                      { value: "application", label: "Application", "data-testid": "dest-kind-application" },
                      { value: "service", label: "Service", "data-testid": "dest-kind-service" },
                    ]}
                  />
                )}
                {effectivePlatform === "coolify" && coolifyKind === "service" && (
                  <>
                    <Field label="Service UUID" error={serviceError} hint="Pick it below, or paste it from the service's URL in Coolify.">
                      <Input
                        data-testid="dest-service"
                        mono
                        className="w-full"
                        placeholder="yk8g0g4k04os0kcwcwowg084"
                        value={serviceUuid}
                        invalid={Boolean(serviceError)}
                        onChange={(e) => setServiceUuid(e.target.value)}
                      />
                    </Field>
                    <Callout tone="neutral" data-testid="dest-service-scope">
                      A service's variables reach all of its containers, its databases included, and any container added later.
                      Coolify sets some names itself (<Mono>SERVICE_URL_*</Mono>, <Mono>SERVICE_FQDN_*</Mono>, <Mono>SERVICE_NAME_*</Mono>,{" "}
                      <Mono>COOLIFY_*</Mono>): those cannot be pushed. With Coolify's read:sensitive permission, Varlatch also notes where the
                      service's compose file overrides a value.
                    </Callout>
                  </>
                )}
                {effectivePlatform === "coolify" && coolifyKind === "application" && (
                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field label="Application UUID" error={appError} hint="Pick it below, or paste it from the application's URL in Coolify.">
                      <Input
                        data-testid="dest-app"
                        mono
                        className="w-full"
                        placeholder="k4s8w0c0o4kw"
                        value={appUuid}
                        invalid={Boolean(appError)}
                        onChange={(e) => setAppUuid(e.target.value)}
                      />
                    </Field>
                    <Field
                      label="Build time"
                      hint="Values baked into a build (VITE_*, NEXT_PUBLIC_*) need it. Build-time values end up in image layers."
                    >
                      <Select
                        data-testid="dest-build-time"
                        className="w-full"
                        value={buildTime}
                        onChange={(v) => setBuildTime(v as "" | "true" | "false")}
                        options={[
                          { value: "", label: "Coolify default" },
                          { value: "true", label: "Available at build time" },
                          { value: "false", label: "Runtime only" },
                        ]}
                      />
                    </Field>
                    <Field
                      className="sm:col-span-2"
                      label="Names Coolify resolves"
                      error={expandsError}
                      hint="Optional. For values that point at Coolify itself, such as {{team.GITHUB_TOKEN}} or $SOURCE_COMMIT: Coolify resolves them, as it does its own variables. Every other value is stored as text."
                    >
                      <Input
                        data-testid="dest-platform-expands"
                        mono
                        className="w-full"
                        placeholder="GITHUB_TOKEN, VITE_BUILD_SHA"
                        value={expandsText}
                        invalid={Boolean(expandsError)}
                        onChange={(e) => setExpandsText(e.target.value)}
                      />
                    </Field>
                    {exposureShown && (
                      <>
                        <Field label="Runtime-only names" error={exposureError.runtime} hint={RUNTIME_ONLY_HINT}>
                          <Input
                            data-testid="dest-runtime-only"
                            mono
                            className="w-full"
                            placeholder="DATABASE_URL, API_KEY"
                            value={runtimeOnlyText}
                            invalid={Boolean(exposureError.runtime)}
                            onChange={(e) => setRuntimeOnlyText(e.target.value)}
                          />
                        </Field>
                        <Field label="Build-only names" error={exposureError.build} hint={BUILD_ONLY_HINT}>
                          <Input
                            data-testid="dest-build-only"
                            mono
                            className="w-full"
                            placeholder="NPM_TOKEN"
                            value={buildOnlyText}
                            invalid={Boolean(exposureError.build)}
                            onChange={(e) => setBuildOnlyText(e.target.value)}
                          />
                        </Field>
                        {(runtimeOnlyList.length > 0 || buildOnlyList.length > 0) && (
                          <p className="text-[13px] text-muted sm:col-span-2">{EXPOSURE_EXISTING}</p>
                        )}
                      </>
                    )}
                  </div>
                )}
                {effectivePlatform === "coolify" && (
                  <DestinationPicker
                    noun={coolifyKind === "service" ? { one: "service", many: "services" } : { one: "application", many: "applications" }}
                    value={coolifyUuid}
                    valueOf={(o) => o.destination[coolifyField] ?? ""}
                    listing={coolifyListing}
                    onPick={(o) => (coolifyKind === "service" ? setServiceUuid : setAppUuid)(o.destination[coolifyField] ?? "")}
                    onRetry={() => runListing()}
                  />
                )}
                {effectivePlatform === "convex" && (
                  <Callout tone="neutral" data-testid="dest-convex">
                    The connection's deployment <Mono className="text-fg">{hostOf(owner)}</Mono> is the destination. Nothing else to set.
                  </Callout>
                )}
                {effectivePlatform === "convex" ? (
                  <p className="text-[13px] text-muted">Convex functions pick up new values at once; there is no redeploy.</p>
                ) : (
                  <div className="space-y-3">
                    {effectivePlatform === "coolify" && coolifyKind === "service" ? (
                      <Checkbox
                        data-testid="redeploy"
                        checked={redeploy}
                        onChange={setRedeploy}
                        label="Restart the service after changes"
                        description="Restarts every container of the service, its databases included. Coolify queues the restart; a refused one shows on the integration, and the values still land."
                      />
                    ) : (
                      <Checkbox
                        data-testid="redeploy"
                        checked={redeploy}
                        onChange={setRedeploy}
                        label="Redeploy after changes"
                        description="Where the platform supports it. A failed redeploy shows on the integration; the values still land."
                      />
                    )}
                    {effectivePlatform === "coolify" && coolifyKind === "application" && redeploy && (
                      <Select
                        data-testid="dest-deploy-action"
                        className="ml-6.5 w-80"
                        value={deployAction}
                        onChange={(v) => setDeployAction(v as "deploy" | "restart")}
                        options={[
                          { value: "deploy", label: "Deploy", description: "Forced rebuild; re-bakes build-time values." },
                          { value: "restart", label: "Restart only", description: "Runtime values, no rebuild." },
                        ]}
                      />
                    )}
                  </div>
                )}
              </>
            )}

            {step === 2 && (
              <>
                <StepTitle title="Which items?" hint="Choose everything, with exceptions, or an explicit list. Secrets are included only when you say so." />
                <Segmented
                  aria-label="Items to push"
                  value={mappingMode}
                  onChange={setMappingMode}
                  options={[
                    { value: "wildcard", label: "All items", "data-testid": "mapping-mode-wildcard" },
                    { value: "explicit", label: "Explicit list", "data-testid": "mapping-mode-explicit" },
                  ]}
                />
                {mappingMode === "wildcard" ? (
                  <div className="space-y-3">
                    <p className="text-[13px] text-muted">Every current item with a value, and every item added later, except:</p>
                    <Input
                      data-testid="mapping-exclude"
                      mono
                      className="w-full"
                      placeholder="CONVEX_*, INTERNAL_KEY"
                      value={excludeText}
                      onChange={(e) => setExcludeText(e.target.value)}
                    />
                    <p className="text-xs text-muted">Exact names or prefixes ending in *, separated by commas.</p>
                    {excludes.length > 0 && (
                      <p className="text-xs text-muted">
                        Excluded now:{" "}
                        {items.filter((i) => excluded(excludes, i.name)).map((i) => i.name).join(", ") || "nothing yet"}
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="max-h-72 overflow-y-auto rounded-xl border border-bd" data-testid="mapping-items">
                    {items.length === 0 && <p className="p-4 text-[13px] text-muted">This environment has no items yet.</p>}
                    {items.map((i) => {
                      const p = picked[i.name] ?? { on: false, rename: "" };
                      return (
                        <div key={i.name} className="flex items-center gap-3 border-b border-bd px-3 py-2 last:border-b-0">
                          <input
                            type="checkbox"
                            data-testid={`mapping-item-${i.name}`}
                            aria-label={`Push ${i.name}`}
                            checked={p.on}
                            onChange={(e) => setPicked({ ...picked, [i.name]: { ...p, on: e.target.checked } })}
                            className="size-4 cursor-pointer accent-[var(--accent)]"
                          />
                          <span className="flex min-w-0 flex-1 items-center gap-1.5">
                            {i.sensitive && <Lock size={12} className="shrink-0 text-tier-production" aria-label="secret" />}
                            <Mono className="truncate">{i.name}</Mono>
                            {!withValue.has(i.name) && <span className="text-xs text-subtle">no value yet</span>}
                          </span>
                          {p.on && (
                            <Input
                              mono
                              aria-label={`Destination name for ${i.name}`}
                              className="h-7 w-44 text-xs"
                              placeholder="same name"
                              value={p.rename}
                              onChange={(e) => setPicked({ ...picked, [i.name]: { ...p, rename: e.target.value.toUpperCase() } })}
                            />
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </>
            )}

            {step === 3 && meta && (
              <div data-testid="integration-review" className="space-y-4">
                <h3 className="text-lg font-semibold">Review what leaves Varlatch</h3>
                <p className="text-[15px] leading-relaxed text-fg/90">
                  Push {pushed.length} value{pushed.length === 1 ? "" : "s"}
                  {secrets > 0 && ` (${secrets} secret${secrets === 1 ? "" : "s"})`} from <Chip>{project}</Chip> / <Chip>{envName}</Chip> to{" "}
                  {meta.label} <Chip>{destLabel}</Chip>
                  {effectivePlatform === "github-actions" && ghEnvironment.trim() && (
                    <>
                      , environment <Chip>{ghEnvironment.trim()}</Chip>
                    </>
                  )}
                  {mappingMode === "wildcard" ? ", and every item added later." : "."}
                  {effectivePlatform === "coolify" && coolifyKind === "service" && (
                    <> Each value reaches every container of the service, its databases included, and any container added later.</>
                  )}
                  {effectivePlatform === "coolify" && coolifyKind === "application" && expandsList.length > 0 && (
                    <>
                      {" "}
                      Coolify resolves{" "}
                      {expandsList.map((n, i) => (
                        <span key={n}>
                          {i > 0 && ", "}
                          <Mono>{n}</Mono>
                        </span>
                      ))}{" "}
                      itself; every other value is stored as text.
                    </>
                  )}
                  {effectivePlatform === "coolify" && coolifyKind === "application" && runtimeOnlyList.length > 0 && (
                    <> New variables {namesInline(runtimeOnlyList)} are available at runtime only.</>
                  )}
                  {effectivePlatform === "coolify" && coolifyKind === "application" && buildOnlyList.length > 0 && (
                    <>
                      {" "}
                      New variables {namesInline(buildOnlyList)} are available at build time only. {BUILD_ONLY_CAVEAT}
                    </>
                  )}
                </p>
                <AccessCheckNotice
                  pending={!access.settled}
                  check={reviewCheck}
                  error={access.error}
                  actions={
                    accessFailed ? (
                      <>
                        {fix !== null && (
                          <Button size="sm" variant="secondary" data-testid="access-fix" onClick={() => setStep(fix)}>
                            {fix === 0 ? "Change connection" : "Change destination"}
                          </Button>
                        )}
                        {/* A token's permissions can change on the platform without a new token. */}
                        <Button size="sm" variant="ghost" data-testid="access-retry" onClick={() => checkAccess()}>
                          Check again
                        </Button>
                      </>
                    ) : undefined
                  }
                />
                {pushed.length > 0 && (
                  <div className="rounded-xl border border-bd bg-inset/40 px-3 py-2">
                    <ul className="divide-y divide-bd">
                      {shown.map((i) => (
                        <li key={i.name} className="flex items-center gap-2.5 py-1.5">
                          <span className="flex w-4 justify-center">
                            {i.sensitive && <Lock size={13} className="text-tier-production" aria-label="secret" />}
                          </span>
                          <Mono>{i.name}</Mono>
                          {mappingMode === "explicit" && picked[i.name]?.rename.trim() && (
                            <span className="text-xs text-muted">
                              as <Mono>{picked[i.name]!.rename.trim()}</Mono>
                            </span>
                          )}
                        </li>
                      ))}
                    </ul>
                    {pushed.length > 6 && (
                      <button type="button" className="cursor-pointer py-1.5 pl-6.5 text-xs text-muted hover:text-fg" onClick={() => setShowAll((v) => !v)}>
                        {showAll ? "Show fewer" : `+ ${pushed.length - 6} more`}
                      </button>
                    )}
                  </div>
                )}
                <Callout tone="warn" icon={<ShieldAlert size={16} />}>
                  Once pushed, a value's protection is {meta.shortLabel}'s. Revoking this integration stops future pushes; it does not delete
                  values already there. Every push is audited before values leave.
                </Callout>
                <Checkbox
                  data-testid="remove-orphans"
                  checked={removeOrphans}
                  onChange={setRemoveOrphans}
                  label="Remove destination names that leave this environment"
                />
              </div>
            )}
          </div>

          <div className="mt-6 flex items-center justify-end gap-2">
            {step > 0 && (
              <Button variant="secondary" data-testid="wizard-back" onClick={() => setStep((s) => s - 1)}>
                Back
              </Button>
            )}
            {step < STEPS.length - 1 ? (
              <Button variant="primary" data-testid="wizard-next" disabled={!stepValid[step]} onClick={next}>
                Continue
              </Button>
            ) : (
              <Button
                variant="primary"
                data-testid="confirm-integration"
                disabled={!access.settled || chosenUnchecked}
                loading={create.isPending}
                onClick={() => {
                  // Same render as the reset above: never submit a connection
                  // that could no longer be checked.
                  if (chosenUnchecked) return;
                  create.mutate();
                }}
              >
                {accessFailed ? "Create anyway" : "Create integration"}
              </Button>
            )}
          </div>
        </div>
      </div>
    </Dialog>
  );
}

function StepTitle({ title, hint }: { title: string; hint?: string }) {
  return (
    <div>
      <h3 className="text-lg font-semibold">{title}</h3>
      {hint && <p className="mt-1 text-[13px] text-muted">{hint}</p>}
    </div>
  );
}

function Chip({ children }: { children: React.ReactNode }) {
  return <span className="whitespace-nowrap rounded-md border border-bd bg-inset px-1.5 py-0.5 font-mono text-[13px] text-fg">{children}</span>;
}

function ChoiceCard({
  selected,
  onSelect,
  icon,
  title,
  subtitle,
  testId,
}: {
  selected: boolean;
  onSelect: () => void;
  icon: React.ReactNode;
  title: React.ReactNode;
  subtitle: React.ReactNode;
  testId?: string;
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={selected}
      data-testid={testId}
      onClick={onSelect}
      className={cn(
        "flex w-full cursor-pointer items-center gap-3 rounded-lg border bg-raised px-3 py-2.5 text-left transition-colors",
        selected ? "border-accent ring-2 ring-accent/20" : "border-bd hover:border-bd-strong",
      )}
    >
      {icon}
      <span className="min-w-0 flex-1">
        <span className="block truncate text-sm font-medium text-fg">{title}</span>
        <span className="block truncate text-xs text-muted">{subtitle}</span>
      </span>
      <span className={cn("flex size-4 shrink-0 items-center justify-center rounded-full border", selected ? "border-accent bg-accent" : "border-bd-strong")}>
        {selected && <span className="size-1.5 rounded-full bg-accent-fg" />}
      </span>
    </button>
  );
}
