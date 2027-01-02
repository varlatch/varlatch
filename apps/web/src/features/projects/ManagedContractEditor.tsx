// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { ChevronRight, Lock, Plus, RotateCcw, ShieldAlert, Trash2, Undo2 } from "lucide-react";
import type { ContractRevision, Tier } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useViewActive } from "../../lib/orgView";
import { modKey } from "../../lib/hotkeys";
import { Dialog } from "../../components/Dialog";
import { FilterInput, Highlight, matchesFilter } from "../../components/FilterInput";
import { Badge, Button, Callout, Checkbox, Field, Input, Mono, Select, TierDot, cn } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { useUnsavedGuard } from "../values/useDrafts";
import {
  changeCount,
  diffItems,
  graceHours,
  draftItems,
  requiredFromKey,
  requiredKey,
  rowProblem,
  rowState,
  rowsFrom,
  settingSentence,
  TYPE_WORDS,
  type Change,
  type ContractItem,
  type DraftRow,
  type Requiredness,
} from "./contractDraft";
import { typeOffer } from "./semanticsMove";

/** What each kind of value accepts; shown in the picker. */
const TYPE_HELP: Record<string, string> = {
  string: "Anything.",
  number: "Such as -12 or 3.5.",
  integer: "Such as -12 or 3000.",
  boolean: "true, false, 1 or 0.",
  url: "With its scheme, such as https://…",
  email: "Such as team@example.com",
  enum: "Only the values you list.",
};

const REQUIRED_OPTIONS = [
  { value: "always", label: "Always", description: "Every environment needs it." },
  { value: "tier:production", label: "In production", description: "Other environments can do without." },
  { value: "tier:staging", label: "In staging", description: "Other environments can do without." },
  { value: "tier:development", label: "In development", description: "Other environments can do without." },
  { value: "never", label: "Never, it is optional", description: "Its value is still checked when there is one." },
];

const SECRET_OPTIONS = [
  { value: "yes", label: "Yes, hide it", description: "Hidden until someone shows it, which is recorded." },
  { value: "no", label: "No", description: "Everyone who may read values here sees it." },
];

function requiredIcon(key: string): React.ReactNode {
  if (key.startsWith("tier:")) return <TierDot tier={key.slice(5) as Tier} />;
  if (key === "always") return <span className="inline-block size-2 rounded-full bg-info" />;
  return <span className="inline-block size-2 rounded-full border border-muted" />;
}

function requiredOptions(current: Requiredness) {
  const opts = REQUIRED_OPTIONS.map((o) => ({ ...o, icon: requiredIcon(o.value) }));
  if (requiredKey(current) === "environments") {
    opts.push({
      value: "environments",
      label: "In some environments",
      description: "In the environments named when it was pushed with the CLI.",
      icon: <span className="inline-block size-2 rounded-full bg-muted" />,
    });
  }
  return opts;
}

function typeOptions(version: number | undefined, newest: number) {
  return Object.keys(TYPE_HELP).map((t) => {
    const offer = typeOffer(t, version, newest);
    return offer.enabled
      ? { value: t, label: TYPE_WORDS[t] ?? t, description: TYPE_HELP[t] }
      : { value: t, label: TYPE_WORDS[t] ?? t, disabled: true, description: offer.reason };
  });
}

const EMPTY_NEW: ContractItem = { name: "", type: "string", required: { kind: "always" }, sensitive: false };
/** The form of a setting that is not in the list yet. */
const NEW = "new";
/** From this many settings on, there is a filter. */
const LONG_LIST = 9;

/**
 * Managed contract editor: the settings this app needs, each a sentence, one
 * open at a time as four questions. What is typed goes straight into a draft
 * (changed rows marked, removals struck through) until "Publish revision"
 * pushes and activates a new revision. Security-relevant changes (secret,
 * required, type, items added or removed) need an explicit acknowledgement
 * first.
 */
export function ManagedContractEditor({
  org,
  project,
  active,
  items,
  version,
  newest,
  onPublished,
}: {
  org: string;
  project: string;
  active: ContractRevision | undefined;
  items: ContractItem[];
  /** The version a published revision gets: edits keep the active one's. */
  version: number | undefined;
  newest: number;
  onPublished: () => Promise<unknown>;
}) {
  const { api } = useSession();
  const viewActive = useViewActive();
  const toast = useToast();
  const [rows, setRows] = useState<DraftRow[]>(() => rowsFrom(items));
  const [baseId, setBaseId] = useState(active?.id ?? null);
  const [filter, setFilter] = useState("");
  const [draftNew, setDraftNew] = useState(EMPTY_NEW);
  // The open form, by row key, and the item as it was then, for Cancel.
  const [open, setOpen] = useState<string | null>(items.length === 0 ? NEW : null);
  const [before, setBefore] = useState<ContractItem | null>(null);
  const [addError, setAddError] = useState<string | null>(null);
  const [review, setReview] = useState<"view" | "publish" | null>(null);
  const [ack, setAck] = useState(false);
  const newKey = useRef(0);
  const section = useRef<HTMLElement>(null);
  // Where the keyboard goes once a form has opened or closed.
  const [focus, setFocus] = useState<{ selector: string } | null>(null);
  useEffect(() => {
    if (focus) section.current?.querySelector<HTMLElement>(focus.selector)?.focus();
  }, [focus]);

  const changes = changeCount(rows);
  const dirty = changes > 0;
  const activeId = active?.id ?? null;
  const stale = baseId !== activeId;
  // Something is typed for a setting that is not added yet.
  const unfinished = JSON.stringify(draftNew) !== JSON.stringify(EMPTY_NEW);

  // The revision this editor just published: when it becomes active, the
  // draft starts over from it.
  const published = useRef<string | null>(null);
  // A newer active revision replaces a clean draft, also one that is clean
  // again later; a dirty one, or a setting that is open, is kept and flagged.
  const editingRow = open !== null && open !== NEW;
  useEffect(() => {
    if (activeId === baseId) return;
    if ((!dirty && !editingRow) || (activeId !== null && activeId === published.current)) {
      published.current = null;
      setRows(rowsFrom(items));
      setBaseId(activeId);
      setOpen((o) => (o === NEW ? o : null));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeId, dirty, editingRow]);

  useUnsavedGuard(dirty || unfinished, `You have changes to the contract of ${project} that are not published.`);

  const pushed = useMemo(() => draftItems(rows), [rows]);
  // Against what is active now, so a newer revision this draft would undo shows.
  const diff = useMemo(() => diffItems(items, pushed), [items, pushed]);
  const security = diff.some((c) => c.securityRelevant);
  const nameCounts = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of rows) if (!r.removed) m.set(r.item.name, (m.get(r.item.name) ?? 0) + 1);
    return m;
  }, [rows]);
  const problems = rows.filter((r) => !r.removed && rowProblem(r.item, nameCounts));
  const integerOffer = typeOffer("integer", version, newest);
  const typeNote = !integerOffer.enabled && version !== undefined ? `Whole number: ${integerOffer.reason}` : undefined;
  const types = typeOptions(version, newest);

  const update = (key: string, patch: Partial<ContractItem>) =>
    setRows((all) => all.map((r) => (r.key === key ? { ...r, item: { ...r.item, ...patch } } : r)));
  const setRow = (key: string, fn: (r: DraftRow) => DraftRow) => setRows((all) => all.map((r) => (r.key === key ? fn(r) : r)));

  const publish = useMutation({
    mutationFn: async () => {
      const revision = await api.pushContractRevision(org, project, { contract: { schemaVersion: 1, items: pushed } });
      if (revision.id === activeId) return { unchanged: true };
      published.current = revision.id;
      await api.activateContractRevision(org, project, revision.id);
      await onPublished();
      return { unchanged: false, revision };
    },
    onSuccess: (r) => {
      setReview(null);
      setAck(false);
      if (r.unchanged) {
        toast.info("Nothing to publish", { description: "The draft matches the active revision." });
      } else {
        toast.success("Revision published", { description: `${pushed.length} items, now active in every environment.` });
      }
    },
    onError: (err) => toast.error("Could not publish the revision", { description: err instanceof Error ? err.message : String(err) }),
  });

  const show = (row: DraftRow) => {
    // Cancel goes back to when it was opened, also after a refused publish.
    if (open !== row.key) setBefore(row.item);
    setOpen(row.key);
    setFocus({ selector: "[data-setting-form] input" });
  };
  const close = (row: DraftRow) => {
    setOpen(null);
    setFocus({ selector: `[data-row-key="${CSS.escape(row.key)}"] [data-row-action]` });
  };

  const startPublish = () => {
    if (publish.isPending) return;
    if (unfinished) {
      toast.error(`${draftNew.name || "The new setting"} is not in the list yet`, { description: "Add it, or cancel it, then publish." });
      return;
    }
    if (!dirty) return;
    if (problems.length > 0) {
      show(problems[0]!);
      toast.error("Fix the setting in red first", { description: rowProblem(problems[0]!.item, nameCounts) ?? undefined });
      return;
    }
    if (security) {
      setAck(false);
      setReview("publish");
    } else publish.mutate();
  };

  // ⌘S / Ctrl+S publishes (through the review when it needs one).
  const startRef = useRef(startPublish);
  startRef.current = startPublish;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        // Not while the Organization view is hidden (lib/orgView.ts).
        if (!viewActive()) return;
        e.preventDefault();
        startRef.current();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const addItem = () => {
    const existing = rows.find((r) => r.item.name === draftNew.name);
    if (existing && !existing.removed) return setAddError(`${draftNew.name} is already in the list; edit it there.`);
    const problem = rowProblem(draftNew, new Map());
    if (problem) return setAddError(`${problem}.`);
    const offer = typeOffer(draftNew.type, version, newest);
    if (!offer.enabled) return setAddError(offer.reason);
    if (existing) {
      setRow(existing.key, (r) => ({ ...r, removed: false, item: { ...r.item, ...draftNew } }));
    } else {
      newKey.current += 1;
      setRows((all) => [...all, { key: `new:${newKey.current}`, item: draftNew, origin: null, removed: false }]);
    }
    closeNew();
  };
  const closeNew = () => {
    setDraftNew(EMPTY_NEW);
    setAddError(null);
    setOpen(null);
    setFocus({ selector: '[data-testid="contract-add"]' });
  };

  const discard = () => {
    const snapshot = { rows, baseId, draftNew };
    setRows(rowsFrom(items));
    setBaseId(activeId);
    setDraftNew(EMPTY_NEW);
    setAddError(null);
    setOpen(null);
    toast.undo("Draft discarded", () => {
      setRows(snapshot.rows);
      setBaseId(snapshot.baseId);
      setDraftNew(snapshot.draftNew);
    });
  };

  const visible = rows.filter((r) => r.key === open || matchesFilter(filter, r.item.name, r.item.description, r.item.type));
  const adding = open === NEW || unfinished;

  return (
    <>
      {stale && (dirty || editingRow) && (
        <Callout
          tone="warn"
          className="mb-3"
          title="Someone published a newer revision while you were editing"
          actions={
            <Button size="sm" onClick={discard}>
              Start over from it
            </Button>
          }
        >
          Publishing this draft replaces it. See changes shows what that undoes.
        </Callout>
      )}
      {/* Nothing typed while publishing would survive it. */}
      <section ref={section} data-testid="managed-editor" inert={publish.isPending}>
        <header className="mb-4 flex flex-wrap items-center gap-3" data-testid="contract-authority" data-authority="managed">
          <h2 className="text-[15px] text-muted">The settings this app needs to run.</h2>
          <span className="flex-1" />
          {(rows.length >= LONG_LIST || filter !== "") && (
            <FilterInput
              value={filter}
              onChange={setFilter}
              placeholder="Find a setting…"
              className="w-full max-w-xs"
              aria-label="Find a setting"
              {...(filter ? { shown: visible.length, total: rows.length } : {})}
            />
          )}
          <Button
            className="max-sm:w-full"
            icon={<Plus size={15} />}
            data-testid="contract-add"
            onClick={() => {
              setOpen(NEW);
              setFocus({ selector: '[data-testid="contract-item-name"]' });
            }}
          >
            Add a setting
          </Button>
        </header>
        <ul className="overflow-hidden rounded-xl border border-bd bg-raised" data-testid="contract-items">
          {adding && (
            <li className="border-b border-bd bg-hover/40 px-5 py-4 last:border-b-0 max-sm:px-4">
              <SettingForm
                item={draftNew}
                nameable
                ids="contract-item"
                problem={addError}
                types={types}
                typeNote={typeNote}
                doneLabel="Add"
                onChange={(patch) => {
                  setDraftNew((d) => ({ ...d, ...patch }));
                  setAddError(null);
                }}
                onDone={addItem}
                onCancel={closeNew}
              />
            </li>
          )}
          {visible.map((r) => {
            const problem = r.removed ? null : rowProblem(r.item, nameCounts);
            return (
              <SettingRow key={r.key} row={r} filter={filter} problem={problem} open={open === r.key} onOpen={() => show(r)}
                onRestore={() => {
                  setRow(r.key, (x) => ({ ...x, removed: false }));
                  close(r);
                }}
                onUndo={() => {
                  setRow(r.key, (x) => ({ ...x, item: x.origin ?? x.item }));
                  close(r);
                }}
              >
                <SettingForm
                  item={r.item}
                  nameable={!r.origin}
                  ids="row"
                  problem={problem}
                  types={types}
                  typeNote={typeNote}
                  requiredFrom={r.origin?.required}
                  doneLabel="Done"
                  onChange={(patch) => update(r.key, patch)}
                  onDone={() => {
                    if (!problem) close(r);
                  }}
                  onCancel={() => {
                    if (before) setRow(r.key, (x) => ({ ...x, item: before }));
                    close(r);
                  }}
                  onRemove={() => {
                    close(r);
                    if (r.origin) setRow(r.key, (x) => ({ ...x, removed: true }));
                    else {
                      setRows((all) => all.filter((x) => x.key !== r.key));
                      setFocus({ selector: '[data-testid="contract-add"]' });
                    }
                  }}
                />
              </SettingRow>
            );
          })}
          {visible.length === 0 && !adding && (
            <li className="px-5 py-8 text-center text-[13px] text-muted">
              {filter ? `No setting matches “${filter}”.` : "Nothing here yet. Add what this app needs, such as DATABASE_URL."}
            </li>
          )}
        </ul>
      </section>

      {dirty && (
        <div className="pointer-events-none sticky bottom-6 z-30 mt-4 flex justify-end">
          <div
            className="pointer-events-auto flex animate-pop-in flex-wrap items-center gap-2 rounded-xl border border-bd bg-raised py-2 pl-4 pr-2 shadow-pop"
            data-testid="contract-draft-bar"
          >
            <span className="mr-2 flex items-center gap-2 text-sm text-warn">
              <span className="size-2.5 rounded-full bg-warn" />
              Draft · {changes} change{changes === 1 ? "" : "s"}
            </span>
            <span className="mx-1 h-6 w-px bg-bd" />
            <Button variant="ghost" onClick={discard}>
              Discard
            </Button>
            <Button data-testid="contract-view-diff" onClick={() => setReview("view")}>
              See changes
            </Button>
            <Button
              variant="primary"
              data-testid="contract-publish"
              loading={publish.isPending}
              onClick={startPublish}
              title={`Publish revision (${modKey()}+S)`}
            >
              Publish revision
            </Button>
          </div>
        </div>
      )}

      {review && (
        <DiffDialog
          diff={diff}
          names={pushed.map((i) => i.name)}
          mode={review}
          security={security}
          ack={ack}
          onAck={setAck}
          publishing={publish.isPending}
          onClose={() => setReview(null)}
          onPublish={() => {
            if (problems.length > 0) {
              setReview(null);
              startPublish();
            } else publish.mutate();
          }}
        />
      )}
    </>
  );
}

/** One setting as a sentence, or its form while open. */
function SettingRow({
  row,
  filter,
  problem,
  open,
  onOpen,
  onRestore,
  onUndo,
  children,
}: {
  row: DraftRow;
  filter: string;
  problem: string | null;
  open: boolean;
  onOpen: () => void;
  onRestore: () => void;
  onUndo: () => void;
  children: React.ReactNode;
}) {
  const state = rowState(row);
  const { item, removed } = row;
  return (
    <li
      data-contract-item={item.name}
      data-row-state={state}
      data-row-key={row.key}
      className={cn(
        "relative border-b border-bd px-5 py-4 transition-colors last:border-b-0 max-sm:px-4",
        open ? "bg-hover/40" : state === "edited" ? "bg-warn/[0.04]" : state === "new" ? "bg-allow/[0.04]" : removed && "bg-deny/[0.04]",
      )}
    >
      {state !== "unchanged" && (
        <span aria-hidden="true" className={cn("absolute inset-y-0 left-0 w-[3px]", state === "edited" ? "bg-warn" : state === "new" ? "bg-allow" : "bg-deny")} />
      )}
      {open ? (
        children
      ) : (
        <div className="flex items-center gap-x-4 gap-y-2.5 max-sm:flex-wrap">
          <div className="min-w-0 flex-1 max-sm:basis-full">
            <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className={cn("break-all font-mono text-[13px] font-semibold text-fg", removed && "text-muted line-through")}>
                <Highlight text={item.name} needle={filter} />
              </span>
              {item.sensitive && <Lock size={13} className="shrink-0 text-muted" aria-hidden="true" />}
              {state === "edited" && <Badge tone="warn">changed</Badge>}
              {state === "new" && <Badge tone="accent">new</Badge>}
              {removed && <Badge tone="danger">removed</Badge>}
            </p>
            {item.description && <p className="mt-1 text-[13.5px] text-muted">{item.description}</p>}
            {problem && <p className="mt-1 text-[13px] text-deny">{problem}</p>}
          </div>
          <span className="min-w-0 text-[13.5px] text-muted [overflow-wrap:anywhere] max-sm:flex-1 sm:max-w-[45%] sm:text-right">{settingSentence(item)}</span>
          <span className="flex shrink-0 gap-1.5">
            {state === "edited" && (
              <Button size="sm" variant="ghost" icon={<Undo2 size={13} />} aria-label={`Undo changes to ${item.name}`} onClick={onUndo}>
                Undo
              </Button>
            )}
            {removed ? (
              <Button size="sm" data-row-action icon={<RotateCcw size={13} />} aria-label={`Put ${item.name} back`} onClick={onRestore}>
                Put back
              </Button>
            ) : (
              <Button size="sm" data-row-action data-testid={`edit-item-${item.name}`} aria-label={`Edit ${item.name}`} onClick={onOpen}>
                Edit
              </Button>
            )}
          </span>
        </div>
      )}
    </li>
  );
}

/** Four questions about a setting; what is rare folds away. */
function SettingForm({
  item,
  nameable,
  ids,
  problem,
  types,
  typeNote,
  requiredFrom,
  doneLabel,
  onChange,
  onDone,
  onCancel,
  onRemove,
}: {
  item: ContractItem;
  /** Not published yet, so its name can still change. */
  nameable: boolean;
  /** "contract-item" for the one being added, "row" for one in the list. */
  ids: "contract-item" | "row";
  problem: string | null;
  types: ReturnType<typeof typeOptions>;
  typeNote: string | undefined;
  /** The published answer to when it is required, which stays on offer. */
  requiredFrom?: Requiredness | undefined;
  doneLabel: string;
  onChange: (patch: Partial<ContractItem>) => void;
  onDone: () => void;
  onCancel: () => void;
  onRemove?: () => void;
}) {
  const uid = useId();
  const [more, setMore] = useState(Boolean(item.defaultValue || item.rotationHint || item.rotationGraceSeconds !== undefined));
  const testId = (field: string) => (ids === "row" ? `row-${field}-${item.name}` : `contract-item-${field}`);
  const named = item.name || "the new setting";
  return (
    <div
      data-setting-form
      // Enter in any text field is Done.
      onKeyDown={(e) => {
        if (e.key !== "Enter" || (e.target as HTMLElement).tagName !== "INPUT") return;
        e.preventDefault();
        onDone();
      }}
    >
      {!nameable && <p className="mb-4 break-all font-mono text-[13px] font-semibold text-fg">{item.name}</p>}
      <div className="grid grid-cols-1 gap-x-4 gap-y-4 sm:grid-cols-2">
        {nameable && (
          <Field label="What is it called?" htmlFor={`${uid}-name`} className="sm:col-span-2">
            <Input
              id={`${uid}-name`}
              data-testid={testId("name")}
              mono
              className="w-full"
              placeholder="DATABASE_URL"
              value={item.name}
              invalid={Boolean(problem)}
              onChange={(e) => onChange({ name: e.target.value.toUpperCase().replace(/[^A-Z0-9_]/g, "_") })}
            />
          </Field>
        )}
        <Field label="What is it for?" htmlFor={`${uid}-for`}>
          <Input
            id={`${uid}-for`}
            data-testid={testId("description")}
            className="w-full"
            placeholder="A few words for whoever has to fill it in"
            value={item.description ?? ""}
            onChange={(e) => onChange({ description: e.target.value })}
          />
        </Field>
        <Field label="What kind of value?" hint={typeNote && <span data-testid="integer-unavailable">{typeNote}</span>}>
          <Select
            aria-label={`What kind of value? ${named}`}
            data-testid={testId("type")}
            className="w-full"
            value={item.type}
            onChange={(type) => onChange({ type, ...(type === "enum" && !item.enumValues ? { enumValues: [] } : {}) })}
            options={types.map((t) => (ids === "row" && t.value === item.type ? { ...t, disabled: false } : t))}
          />
          {item.type === "enum" && (
            <Input
              mono
              className="mt-1.5 w-full"
              aria-label={`Allowed values of ${named}`}
              placeholder="The allowed values: debug, info, warn"
              value={(item.enumValues ?? []).join(", ")}
              onChange={(e) => onChange({ enumValues: e.target.value.split(",").map((v) => v.trimStart()) })}
              onBlur={(e) => onChange({ enumValues: e.target.value.split(",").map((v) => v.trim()).filter(Boolean) })}
            />
          )}
        </Field>
        <Field label="When is it required?">
          <Select
            aria-label={`When is it required? ${named}`}
            data-testid={testId("required")}
            className="w-full"
            value={requiredKey(item.required)}
            onChange={(key) => onChange({ required: requiredFromKey(key, requiredFrom ?? item.required) })}
            options={requiredOptions(requiredFrom ?? item.required)}
          />
        </Field>
        <Field label="Is it a secret?">
          <Select
            aria-label={`Is it a secret? ${named}`}
            data-testid={testId("secret")}
            className="w-full"
            value={item.sensitive ? "yes" : "no"}
            onChange={(v) => onChange({ sensitive: v === "yes" })}
            options={SECRET_OPTIONS}
          />
        </Field>
      </div>
      <button
        type="button"
        aria-expanded={more}
        data-testid={testId("more")}
        className="mt-4 flex cursor-pointer items-center gap-1.5 rounded-md text-[13px] text-muted hover:text-fg"
        onClick={() => setMore((m) => !m)}
      >
        <ChevronRight size={14} className={cn("transition-transform", more && "rotate-90")} />
        More: default value, how to replace it
      </button>
      {more && (
        <div className="mt-3 grid grid-cols-1 gap-x-4 gap-y-4 sm:grid-cols-2">
          <Field label="Default value" htmlFor={`${uid}-default`} helpId={`${uid}-default-help`} hint="Used where nothing is set. Everyone who may read the contract sees it.">
            <Input
              id={`${uid}-default`}
              aria-describedby={`${uid}-default-help`}
              data-testid={testId("default")}
              mono
              className="w-full"
              placeholder="none"
              value={item.defaultValue ?? ""}
              onChange={(e) => onChange({ defaultValue: e.target.value })}
            />
          </Field>
          <Field label="Hours the old value keeps working" hint="When it is replaced with Rotate. Empty means no suggestion.">
            <GraceInput
              name={named}
              testId={testId("rotation-grace")}
              seconds={item.rotationGraceSeconds}
              disabled={false}
              onChange={(rotationGraceSeconds) => onChange({ rotationGraceSeconds })}
            />
          </Field>
          <Field label="How to replace it" htmlFor={`${uid}-hint`} helpId={`${uid}-hint-help`} hint="Shown to whoever replaces it. Never write a secret here." className="sm:col-span-2">
            <Input
              id={`${uid}-hint`}
              aria-describedby={`${uid}-hint-help`}
              data-testid={testId("rotation-hint")}
              className="w-full"
              placeholder="Make a new key under Developers, API keys"
              value={item.rotationHint ?? ""}
              onChange={(e) => onChange({ rotationHint: e.target.value })}
            />
          </Field>
        </div>
      )}
      {problem && (
        <p role="alert" className="mt-4 text-[13px] text-deny" data-testid={testId("problem")}>
          {problem}
        </p>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        {onRemove && (
          <Button size="sm" variant="ghost" className="text-muted hover:text-deny" icon={<Trash2 size={13} />} data-testid={`remove-item-${item.name}`} onClick={onRemove}>
            Remove
          </Button>
        )}
        <span className="flex-1" />
        <Button onClick={onCancel}>Cancel</Button>
        <Button variant="primary" data-testid={ids === "row" ? `done-item-${item.name}` : "contract-add-item"} disabled={ids === "contract-item" && !item.name} onClick={onDone}>
          {doneLabel}
        </Button>
      </div>
    </div>
  );
}

/**
 * The default rotation grace window, typed in hours. The text is kept as
 * typed, so "0." on the way to "0.5" survives; seconds are reported when it
 * parses, and an empty field means no default.
 */
export function GraceInput({
  name,
  testId = `row-rotation-grace-${name}`,
  seconds,
  disabled,
  onChange,
}: {
  name: string;
  testId?: string;
  seconds: number | undefined;
  disabled: boolean;
  onChange: (seconds: number | undefined) => void;
}) {
  const [text, setText] = useState(seconds !== undefined && !Number.isNaN(seconds) ? graceHours(seconds) : "");
  useEffect(() => {
    // Follow outside changes (undo, restore), not our own echo: text that
    // parses to what the row holds, NaN for unfinished input such as "."
    // included, stays as typed.
    setText((current) => (Object.is(graceSeconds(current), seconds) ? current : seconds !== undefined && !Number.isNaN(seconds) ? graceHours(seconds) : ""));
  }, [seconds]);
  return (
    <Input
      inputMode="decimal"
      className="w-full"
      placeholder="24"
      aria-label={`Hours the old value of ${name} keeps working`}
      data-testid={testId}
      disabled={disabled}
      value={text}
      onChange={(e) => {
        setText(e.target.value);
        onChange(graceSeconds(e.target.value));
      }}
    />
  );
}

/** Typed hours as seconds: undefined when empty, NaN when not (yet) a number. */
function graceSeconds(text: string): number | undefined {
  const t = text.trim();
  if (t === "") return undefined;
  return /^\d+(\.\d*)?$|^\.\d+$/.test(t) ? Math.round(Number(t) * 3600) : Number.NaN;
}

function changeText(c: Change): React.ReactNode {
  const arrow = (from: string | undefined, to: string | undefined) => (
    <>
      <span className="text-muted line-through decoration-muted/60">{from || "none"}</span>
      <span className="mx-1.5 text-subtle">→</span>
      <span className="text-fg">{to || "none"}</span>
    </>
  );
  switch (c.kind) {
    case "added":
      return <span className="text-allow">added · {c.to}</span>;
    case "removed":
      return <span className="text-deny">removed from the contract</span>;
    case "secret":
      return <>secret: {arrow(c.from, c.to)}</>;
    case "required":
      return <>required: {arrow(c.from, c.to)}</>;
    case "type":
      return <>type: {arrow(c.from, c.to)}</>;
    case "enum":
      return <>allowed values: {arrow(c.from, c.to)}</>;
    case "default":
      return <>default: {arrow(c.from, c.to)}</>;
    case "description":
      return <>description: {arrow(c.from, c.to)}</>;
    case "rotation":
      return <>rotation: {arrow(c.from, c.to)}</>;
    default:
      return <>other details changed</>;
  }
}

function DiffDialog({
  diff,
  names,
  mode,
  security,
  ack,
  onAck,
  publishing,
  onClose,
  onPublish,
}: {
  diff: Change[];
  names: string[];
  mode: "view" | "publish";
  security: boolean;
  ack: boolean;
  onAck: (v: boolean) => void;
  publishing: boolean;
  onClose: () => void;
  onPublish: () => void;
}) {
  const relevant = diff.filter((c) => c.securityRelevant);
  const other = diff.filter((c) => !c.securityRelevant);
  const list = (changes: Change[]) => (
    <ul className="divide-y divide-bd rounded-lg border border-bd">
      {changes.map((c, i) => (
        <li key={`${c.name}:${c.kind}:${i}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-3 py-2 text-[13px]" data-change={c.kind}>
          <Mono className="font-medium">{c.name}</Mono>
          <span className="min-w-0 break-words">{changeText(c)}</span>
        </li>
      ))}
    </ul>
  );
  return (
    <Dialog
      open
      onClose={onClose}
      size="md"
      data-testid="contract-diff"
      title={mode === "publish" ? "Publish this revision?" : "Draft changes"}
      description={`${diff.length} change${diff.length === 1 ? "" : "s"} against the active revision. Publishing activates the new revision for every environment at once.`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            {mode === "publish" ? "Back to editing" : "Close"}
          </Button>
          <Button
            variant="primary"
            data-testid="contract-publish-confirm"
            disabled={(security && !ack) || diff.length === 0}
            loading={publishing}
            onClick={onPublish}
          >
            Publish revision
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {relevant.length > 0 && (
          <div className="space-y-2">
            <h3 className="flex items-center gap-1.5 text-[13px] font-semibold text-warn">
              <ShieldAlert size={14} /> Security-relevant
            </h3>
            {list(relevant)}
          </div>
        )}
        {other.length > 0 && (
          <div className="space-y-2">
            <h3 className="text-[13px] font-semibold">Defaults and descriptions</h3>
            {list(other)}
          </div>
        )}
        {diff.length === 0 && <p className="text-[13px] text-muted">The draft matches the active revision.</p>}
        <p className="text-xs text-muted" data-testid="contract-draft-names">
          The new revision lists {names.length} item{names.length === 1 ? "" : "s"}: <span className="font-mono">{names.join(", ")}</span>
        </p>
        {security && (
          <Checkbox
            data-testid="contract-publish-ack"
            checked={ack}
            onChange={onAck}
            label="I understand this changes which values are protected, required or accepted"
            description="Secrets are masked and audited by this flag; required items gate validation in every environment."
          />
        )}
      </div>
    </Dialog>
  );
}
