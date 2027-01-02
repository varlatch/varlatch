// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useId, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, EyeOff } from "lucide-react";
import { Button, Callout, IconButton, Input, Select } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { useSession } from "../../lib/session";
import { EntryLinkDialog } from "../entry/EntryLinksPanel";
import { editorKind, parseDotenv, type ContractItemMeta } from "../values/model";

export type Gap = {
  name: string;
  contract: ContractItemMeta | undefined;
  sensitive: boolean;
  /** What was typed here and is not saved yet. */
  draft: string | undefined;
  /** It has a value by now: someone else was first. */
  taken: boolean;
  /** Only a link asks for it: the contract doesn't need it. */
  extra?: boolean;
};

/** Empty fields shown before the rest folds away: a new environment can miss dozens. */
const SHOWN = 3;

/** A line such as KEY=value; not the "==" a base64 line can end with. */
const ENV_LINE = /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=(?!=*\s*$)/m;

/**
 * What this environment still needs, first on the page, each with its own
 * field. What is typed is an unsaved change at once, like any other, and the
 * field stays where it is until it is saved: nothing moves or gets lost
 * under the hands. Without the right to write, only the names.
 */
export function MissingValues({
  gaps,
  checked,
  canWrite,
  onChange,
  onImport,
  asking,
}: {
  gaps: Gap[];
  /** Whether these are all: false while the values or the contract could not be read. */
  checked: boolean;
  canWrite: boolean;
  /** The unsaved value, or null for none. */
  onChange: (name: string, value: string | null) => void;
  /** KEY=value lines were pasted: preview them all. */
  onImport: (rows: { name: string; value: string }[]) => void;
  /** Where a link for someone else to enter a secret with belongs; without it, none is offered. */
  asking: { org: string; project: string; env: string } | undefined;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const [all, setAll] = useState(false);
  const [ask, setAsk] = useState<string | null>(null);
  const box = useRef<HTMLDivElement>(null);
  // A field once shown stays shown, whatever is found missing next to it.
  const seen = useRef(new Set<string>());
  const todo = gaps.filter((g) => g.draft === undefined && !g.taken);
  for (const g of todo) {
    if (todo.filter((t) => seen.current.has(t.name)).length >= SHOWN) break;
    seen.current.add(g.name);
  }
  const shown = gaps.filter((g) => all || g.extra || g.draft !== undefined || seen.current.has(g.name));
  const extra = todo.some((g) => g.extra);
  // The same query as the item's panel, where a link can be cancelled.
  const linksKey = ["entry-links", asking?.org, asking?.project, asking?.env];
  const links = useQuery({
    queryKey: linksKey,
    queryFn: () => api.listEntryLinks(asking!.org, asking!.project, asking!.env),
    enabled: asking !== undefined && gaps.some((g) => g.sensitive),
    retry: false,
    refetchInterval: 15_000,
  });
  const waiting = new Set(links.isSuccess ? links.data.items.filter((l) => l.status === "pending").map((l) => l.item) : []);
  // Enter goes to the next field that is still empty.
  const next = (from: string) => {
    const inputs = [...(box.current?.querySelectorAll<HTMLInputElement>("[data-gap] input") ?? [])];
    const at = inputs.findIndex((i) => i.closest("[data-gap]")?.getAttribute("data-gap") === from);
    [...inputs.slice(at + 1), ...inputs.slice(0, at)].find((i) => i.value === "")?.focus();
  };
  const rest = gaps.length - shown.length;
  return (
    <>
      {gaps.length > 0 && (
        <Callout
          tone={!checked || todo.some((g) => !g.extra) ? "danger" : "info"}
          data-testid="missing-values"
          className="px-5 py-4"
          title={
            <span className="text-[15px] font-semibold">
              {!checked
                ? "Could not check what else is missing"
                : extra
                  ? todo.length === 1 ? "1 value to fill in" : `${todo.length} values to fill in`
                : todo.length === 0
                  ? "Nothing is missing once you save"
                  : todo.length === 1
                    ? "1 value is missing"
                    : `${todo.length} values are missing`}
            </span>
          }
        >
          {canWrite ? (
            <div ref={box} className="mt-3 space-y-4">
              {shown.map((g) => (
                <GapField
                  key={g.name}
                  gap={g}
                  onChange={(value) => onChange(g.name, value)}
                  onImport={onImport}
                  onNext={() => next(g.name)}
                  waiting={waiting.has(g.name)}
                  onAsk={asking && g.sensitive ? () => setAsk(g.name) : undefined}
                />
              ))}
              {rest > 0 && (
                <Button size="sm" variant="ghost" data-testid="more-missing" onClick={() => setAll(true)}>
                  Show {rest} more
                </Button>
              )}
            </div>
          ) : (
            <span className="break-words font-mono text-[12.5px]">{gaps.map((g) => g.name).join(", ")}</span>
          )}
        </Callout>
      )}
      {/* Outlives the card: the address of a link is shown once. */}
      {asking && (
        <EntryLinkDialog
          open={ask !== null}
          {...asking}
          item={ask ?? ""}
          has={false}
          seed={false}
          onClose={() => setAsk(null)}
          onMade={() => void qc.invalidateQueries({ queryKey: linksKey })}
        />
      )}
    </>
  );
}

function GapField({
  gap,
  onChange,
  onImport,
  onNext,
  waiting,
  onAsk,
}: {
  gap: Gap;
  onChange: (value: string | null) => void;
  onImport: (rows: { name: string; value: string }[]) => void;
  onNext: () => void;
  /** A link for it is out and not used yet. */
  waiting: boolean;
  onAsk: (() => void) | undefined;
}) {
  const toast = useToast();
  const id = useId();
  const [show, setShow] = useState(false);
  const flavour = editorKind(gap.sensitive, gap.contract);
  const label = `Value for ${gap.name}`;
  const text = gap.draft ?? "";
  const lines = text.includes("\n") ? text.trimEnd().split("\n").length : 0;
  const set = (value: string) => onChange(value === "" ? null : value);
  const paste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData("text");
    const rows = parseDotenv(pasted);
    if (rows?.length === 1 && rows[0]!.name === gap.name) {
      // Its own line of a .env file: the value is what follows the name.
      e.preventDefault();
      set(rows[0]!.value);
      return;
    }
    // A one-line field would drop the line breaks of a key or certificate.
    if (!pasted.trimEnd().includes("\n")) return;
    e.preventDefault();
    if (rows && rows.length > 0) onImport(rows);
    else if (ENV_LINE.test(pasted)) {
      toast.error("Nothing was pasted", {
        description: "This looks like a .env file, and one of its lines is not NAME=value.",
        action: { label: "Use it as the value", onClick: () => set(pasted) },
      });
    } else {
      const { selectionStart, selectionEnd } = e.currentTarget;
      set(text.slice(0, selectionStart ?? text.length) + pasted + text.slice(selectionEnd ?? text.length));
    }
  };
  return (
    <div data-gap={gap.name}>
      <p className="flex flex-wrap items-baseline gap-x-2.5">
        <label htmlFor={id} className="break-all font-mono text-[13px] font-semibold text-fg">
          {gap.name}
        </label>
        {gap.contract?.description && <span className="text-[13px] text-muted">{gap.contract.description}</span>}
      </p>
      <div className="mt-2">
        {flavour.kind === "options" ? (
          <Select
            id={id}
            className="w-full max-w-md"
            aria-label={label}
            data-testid={`gap-${gap.name}`}
            placeholder="Choose a value"
            value={text}
            onChange={set}
            options={flavour.options.map((o) => ({ value: o, label: o }))}
          />
        ) : lines > 1 ? (
          <span className="flex h-8 items-center gap-3 text-[13px] text-fg">
            {lines} lines pasted
            <Button size="sm" aria-label={`Clear ${gap.name}`} data-testid={`gap-clear-${gap.name}`} onClick={() => onChange(null)}>
              Clear
            </Button>
          </span>
        ) : (
          <span className="relative block">
            <Input
              id={id}
              mono
              className="w-full pr-9"
              aria-label={label}
              data-testid={`gap-${gap.name}`}
              type={flavour.kind === "secret" && !show ? "password" : "text"}
              autoComplete={flavour.kind === "secret" ? "new-password" : "off"}
              spellCheck={false}
              placeholder="Paste the value"
              value={text}
              onChange={(e) => set(e.target.value)}
              onKeyDown={(e) => {
                if (e.key !== "Enter") return;
                e.preventDefault();
                onNext();
              }}
              onPaste={paste}
            />
            {flavour.kind === "secret" && (
              <IconButton
                size="sm"
                label={`${show ? "Hide" : "Show"} what you typed for ${gap.name}`}
                className="absolute right-1 top-1/2 -translate-y-1/2"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => setShow((v) => !v)}
              >
                {show ? <EyeOff size={14} /> : <Eye size={14} />}
              </IconButton>
            )}
          </span>
        )}
      </div>
      {/* The same height with or without a value: nothing below moves while typing. */}
      {(gap.draft !== undefined || gap.taken || onAsk) && (
        <p className="mt-1.5 text-[12.5px] text-muted">
          {gap.draft !== undefined ? (
            gap.taken ? "Someone else has set it by now. Saving replaces their value." : "Not saved yet."
          ) : gap.taken ? (
            "Someone else has set it by now."
          ) : (
            <>
              {waiting && "Waiting for someone to enter it. "}
              <button
                type="button"
                className="link cursor-pointer"
                aria-label={`${waiting ? "Ask someone else too" : "Ask someone else for it"}: ${gap.name}`}
                data-testid={`gap-ask-${gap.name}`}
                onClick={onAsk}
              >
                {waiting ? "Ask someone else too" : "Ask someone else for it"}
              </button>
            </>
          )}
        </p>
      )}
    </div>
  );
}
