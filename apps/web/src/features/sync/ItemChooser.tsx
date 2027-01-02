// SPDX-License-Identifier: AGPL-3.0-or-later
import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Lock } from "lucide-react";
import type { SyncMapping, SyncMappingInput } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { Input, Mono, Spinner, cn } from "../../components/ui";
import { LoadFailed, isDefinitiveDenial, useKnownList } from "../access/shared";
import { keys } from "../projects/hooks";

/**
 * Which values an integration keeps up to date: the ones picked, or
 * everything the environment holds now and gets later. Shared by the Add
 * integration dialog and Edit values on an integration's card.
 */

/** `sensitive` is null for a picked name the environment does not hold: nothing says what it would be. */
export type ChoosableItem = { name: string; sensitive: boolean | null };

export type ItemChoice = {
  mode: "wildcard" | "explicit";
  /** Names or trailing-* prefixes left out of "everything", as typed. */
  excludeText: string;
  picked: Record<string, { on: boolean; rename: string }>;
};

/** Nothing leaves until someone picks it. */
export const NOTHING_CHOSEN: ItemChoice = { mode: "explicit", excludeText: "", picked: {} };

export function excluded(patterns: string[], name: string): boolean {
  return patterns.some((p) => (p.endsWith("*") ? name.startsWith(p.slice(0, -1)) : name === p));
}

export function excludesOf(choice: ItemChoice): string[] {
  return choice.excludeText
    .split(/[\n,]/)
    .map((e) => e.trim())
    .filter(Boolean);
}

export function choiceOf(mapping: SyncMapping): ItemChoice {
  if (mapping.kind === "wildcard") return { mode: "wildcard", excludeText: (mapping.exclude ?? []).join(", "), picked: {} };
  return {
    mode: "explicit",
    excludeText: "",
    picked: Object.fromEntries(mapping.items.map((i) => [i.name, { on: true, rename: i.rename ?? "" }])),
  };
}

export function mappingOf(choice: ItemChoice): SyncMappingInput {
  if (choice.mode === "wildcard") {
    const exclude = excludesOf(choice);
    return { kind: "wildcard", ...(exclude.length ? { exclude } : {}) };
  }
  return {
    kind: "explicit",
    items: Object.entries(choice.picked)
      .filter(([, p]) => p.on)
      .map(([name, p]) => ({ name, ...(p.rename.trim() ? { rename: p.rename.trim() } : {}) }))
      .sort((a, b) => a.name.localeCompare(b.name)),
  };
}

/** Something is chosen: an explicit list with nothing in it sends nothing. */
export function choiceValid(choice: ItemChoice): boolean {
  return choice.mode === "wildcard" || Object.values(choice.picked).some((p) => p.on);
}

/** An environment's names, as far as they are known: not until they were read here, and not after a refusal. */
export type Choosable = {
  items: ChoosableItem[];
  /** The names that hold a value now. */
  withValue: ReadonlySet<string>;
  state: "loading" | "failed" | "denied" | "known";
  retry: () => void;
};

/**
 * An environment's items (names and secrecy only), with contract items that
 * have no value yet: both can be chosen. Read when the dialog opens: a list
 * from before may miss that a value became a secret.
 */
export function useChoosableItems(org: string, project: string, envName: string, enabled = true): Choosable {
  const { api } = useSession();
  const [openedAt] = useState(() => Date.now());
  const effectiveKey = keys.effectiveMeta(org, project, envName);
  const effective = useQuery({
    queryKey: effectiveKey,
    queryFn: () => api.effectiveConfiguration(org, project, envName),
    enabled,
    refetchOnMount: "always",
  });
  const contract = useQuery({
    queryKey: keys.contract(org, project),
    queryFn: () => api.getActiveContract(org, project),
    enabled,
    retry: false,
    refetchOnMount: "always",
  });
  const values = useKnownList(effective, effectiveKey);
  // No contract is an answer too. One this person may not read is not: it
  // says which names are secret.
  const noContract = contract.error instanceof VarlatchApiError && contract.error.status === 404;
  const contractFresh = contract.dataUpdatedAt >= openedAt && !isDefinitiveDenial(contract.error);
  const contractAnswered = contractFresh || noContract;
  const fresh = values.known && effective.dataUpdatedAt >= openedAt;
  const state = values.denied || (isDefinitiveDenial(contract.error) && !noContract)
    ? "denied"
    : fresh && contractAnswered
      ? "known"
      : (effective.isError && !fresh) || (contract.isError && !contractAnswered)
        ? "failed"
        : "loading";
  const contractData = contractFresh ? contract.data : undefined;
  const items: ChoosableItem[] = useMemo(() => {
    if (state !== "known") return [];
    const map = new Map<string, ChoosableItem>();
    for (const i of values.items) map.set(i.name, { name: i.name, sensitive: i.sensitive });
    const contractItems = (contractData?.contract as { items?: { name: string; sensitive: boolean }[] } | undefined)?.items ?? [];
    for (const i of contractItems) if (!map.has(i.name)) map.set(i.name, { name: i.name, sensitive: i.sensitive });
    return [...map.values()].sort((a, b) => a.name.localeCompare(b.name));
  }, [state, values.items, contractData]);
  const withValue = useMemo(() => new Set(state === "known" ? values.items.map((i) => i.name) : []), [state, values.items]);
  const retry = () => {
    void effective.refetch();
    void contract.refetch();
  };
  return { items, withValue, state, retry };
}

/** The listed names with the picked ones the environment no longer holds: those are still sent if they come back. */
function withGone(choice: ItemChoice, items: ChoosableItem[]): ChoosableItem[] {
  const gone = Object.keys(choice.picked).filter((name) => choice.picked[name]?.on && !items.some((i) => i.name === name));
  return gone.length ? [...items, ...gone.map((name) => ({ name, sensitive: null }))] : items;
}

/** What the choice sends: now, and for picked names once they have a value. */
export function chosenItems(choice: ItemChoice, items: ChoosableItem[], withValue: ReadonlySet<string>): ChoosableItem[] {
  const out = excludesOf(choice);
  return choice.mode === "wildcard"
    ? items.filter((i) => withValue.has(i.name) && !excluded(out, i.name))
    : withGone(choice, items).filter((i) => choice.picked[i.name]?.on);
}

/** The names, or why there are none to show. */
export function ChoosableState({ state, retry }: Pick<Choosable, "state" | "retry">) {
  if (state === "loading")
    return (
      <p className="flex items-center gap-2 py-4 text-[13px] text-muted" data-testid="choosable-loading">
        <Spinner /> Loading this environment's names…
      </p>
    );
  if (state === "denied")
    return (
      <p className="py-4 text-[13px] text-muted" data-testid="choosable-denied">
        You do not have access to this environment's names, so you cannot choose what is sent.
      </p>
    );
  return state === "failed" ? <LoadFailed compact what="This environment's names" data-testid="choosable-failed" onRetry={retry} /> : null;
}

export function ItemChooser({
  items: listed,
  withValue,
  state,
  retry,
  choice,
  onChange,
}: Choosable & {
  choice: ItemChoice;
  onChange: (choice: ItemChoice) => void;
}) {
  const { mode, picked } = choice;
  const excludes = excludesOf(choice);
  // Without the names there is nothing to choose from, and nothing to say about what would leave.
  if (state !== "known") return <ChoosableState state={state} retry={retry} />;
  const items = withGone(choice, listed);
  const now = listed.filter((i) => withValue.has(i.name));
  const secrets = now.filter((i) => i.sensitive).length;
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Values to send">
        <ModeCard
          selected={mode === "explicit"}
          onSelect={() => onChange({ ...choice, mode: "explicit" })}
          testId="mapping-mode-explicit"
          title="Only the ones I pick"
          subtitle="Nothing else is sent, not even what you add later."
        />
        <ModeCard
          selected={mode === "wildcard"}
          onSelect={() => onChange({ ...choice, mode: "wildcard" })}
          testId="mapping-mode-wildcard"
          title="Everything, now and later"
          subtitle={`${now.length} value${now.length === 1 ? "" : "s"} today, ${secrets} of them secret${secrets === 1 ? "" : "s"}, and all you add later.`}
        />
      </div>
      {mode === "wildcard" ? (
        <div className="space-y-2">
          <label className="block text-[13px] font-medium" htmlFor="mapping-exclude">
            Except these <span className="font-normal text-muted">(optional)</span>
          </label>
          <Input
            id="mapping-exclude"
            data-testid="mapping-exclude"
            mono
            className="w-full"
            placeholder="INTERNAL_KEY, CONVEX_*"
            value={choice.excludeText}
            onChange={(e) => onChange({ ...choice, excludeText: e.target.value })}
          />
          <p className="text-xs text-muted">
            Names separated by commas. A * at the end leaves out every name that starts that way.
            {excludes.length > 0 && (
              <> Left out now: {listed.filter((i) => excluded(excludes, i.name)).map((i) => i.name).join(", ") || "nothing yet"}.</>
            )}
          </p>
        </div>
      ) : (
        <div className="max-h-72 overflow-y-auto rounded-xl border border-bd" data-testid="mapping-items">
          {items.length === 0 && <p className="p-4 text-[13px] text-muted">This environment has no values yet.</p>}
          {items.map((i) => {
            const p = picked[i.name] ?? { on: false, rename: "" };
            const set = (next: Partial<typeof p>) => onChange({ ...choice, picked: { ...picked, [i.name]: { ...p, ...next } } });
            return (
              <div key={i.name} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-bd px-3 py-2 last:border-b-0">
                <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-3">
                  <input
                    type="checkbox"
                    data-testid={`mapping-item-${i.name}`}
                    aria-label={`Send ${i.name}`}
                    checked={p.on}
                    onChange={(e) => set({ on: e.target.checked })}
                    className="size-4 shrink-0 cursor-pointer accent-[var(--accent)]"
                  />
                  <span className="flex min-w-0 items-center gap-1.5">
                    {i.sensitive && <Lock size={12} className="shrink-0 text-tier-production" aria-label="secret" />}
                    <Mono className="truncate">{i.name}</Mono>
                    {!withValue.has(i.name) && <span className="shrink-0 text-xs text-muted">{i.sensitive === null ? "not here now" : "no value yet"}</span>}
                  </span>
                </label>
                {p.on && (
                  <Input
                    mono
                    aria-label={`Name of ${i.name} there`}
                    className="h-7 w-44 text-xs max-sm:ml-7 max-sm:w-full"
                    placeholder="same name there"
                    value={p.rename}
                    onChange={(e) => set({ rename: e.target.value.toUpperCase() })}
                  />
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function ModeCard({ selected, onSelect, title, subtitle, testId }: { selected: boolean; onSelect: () => void; title: string; subtitle: string; testId: string }) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={selected}
      data-testid={testId}
      onClick={onSelect}
      className={cn(
        "cursor-pointer rounded-lg border bg-raised px-3.5 py-2.5 text-left transition-colors",
        selected ? "border-accent ring-2 ring-accent/20" : "border-bd hover:border-bd-strong",
      )}
    >
      <span className="block text-sm font-medium text-fg">{title}</span>
      <span className="mt-0.5 block text-xs text-muted">{subtitle}</span>
    </button>
  );
}
