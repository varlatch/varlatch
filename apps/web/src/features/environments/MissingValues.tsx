// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, EyeOff } from "lucide-react";
import { Button, Callout, IconButton, Input, Select } from "../../components/ui";
import { useSession } from "../../lib/session";
import { EntryLinkDialog } from "../entry/EntryLinksPanel";
import { editorKind, type ContractItemMeta } from "../values/model";

export type Gap = { name: string; contract: ContractItemMeta | undefined; sensitive: boolean };

/** Fields shown before the rest folds away: a new environment can miss dozens. */
const SHOWN = 3;

/**
 * What this environment still needs, first on the page, each with its own
 * field. Adding makes a draft like any other: nothing is saved before the
 * review. Without the right to write, only the names.
 */
export function MissingValues({
  gaps,
  canWrite,
  onAdd,
  onPaste,
  asking,
}: {
  gaps: Gap[];
  canWrite: boolean;
  onAdd: (name: string, value: string) => void;
  /** Returns true when the paste was several KEY=value lines, taken as an import. */
  onPaste: (text: string) => boolean;
  /** Where a link for someone else to enter a secret with belongs; without it, none is offered. */
  asking: { org: string; project: string; env: string } | undefined;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const [all, setAll] = useState(false);
  const [ask, setAsk] = useState<string | null>(null);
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
  const box = useRef<HTMLDivElement>(null);
  // After one is added with the keyboard, the next field is next.
  const next = useRef(false);
  useEffect(() => {
    if (!next.current) return;
    next.current = false;
    box.current?.querySelector<HTMLElement>("[data-gap] input")?.focus();
  });
  if (gaps.length === 0) return null;
  const shown = all ? gaps : gaps.slice(0, SHOWN);
  const rest = gaps.length - shown.length;
  return (
    <Callout
      tone="danger"
      data-testid="missing-values"
      className="px-5 py-4"
      title={<span className="text-[15px] font-semibold">{gaps.length === 1 ? "1 value is missing" : `${gaps.length} values are missing`}</span>}
    >
      {canWrite ? (
        <div ref={box} className="mt-3 space-y-4">
          {shown.map((g) => (
            <GapField
              key={g.name}
              gap={g}
              onAdd={(value, keyboard) => {
                next.current = keyboard;
                onAdd(g.name, value);
              }}
              onPaste={onPaste}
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
    </Callout>
  );
}

function GapField({
  gap,
  onAdd,
  onPaste,
  waiting,
  onAsk,
}: {
  gap: Gap;
  onAdd: (value: string, keyboard: boolean) => void;
  onPaste: (text: string) => boolean;
  /** A link for it is out and not used yet. */
  waiting: boolean;
  onAsk: (() => void) | undefined;
}) {
  const [text, setText] = useState("");
  const [show, setShow] = useState(false);
  const flavour = editorKind(gap.sensitive, gap.contract);
  const label = `Value for ${gap.name}`;
  // Leaving the field keeps what was typed, as in the list below.
  const add = (keyboard: boolean) => {
    if (text !== "") onAdd(text, keyboard);
  };
  const paste = (e: React.ClipboardEvent) => {
    const pasted = e.clipboardData.getData("text");
    // A one-line field would drop the line breaks of a key or certificate.
    if (!pasted.trimEnd().includes("\n")) return;
    e.preventDefault();
    if (!onPaste(pasted)) onAdd(pasted, false);
  };
  return (
    <div data-gap={gap.name}>
      <p className="flex flex-wrap items-baseline gap-x-2.5">
        <span className="break-all font-mono text-[13px] font-semibold text-fg">{gap.name}</span>
        {gap.contract?.description && <span className="text-[13px] text-muted">{gap.contract.description}</span>}
      </p>
      <form
        className="mt-2 flex items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          add(true);
        }}
      >
        {flavour.kind === "options" ? (
          <Select
            className="w-full max-w-md"
            aria-label={label}
            data-testid={`gap-${gap.name}`}
            placeholder="Choose a value"
            value=""
            onChange={(v: string) => onAdd(v, false)}
            options={flavour.options.map((o) => ({ value: o, label: o }))}
          />
        ) : (
          <>
            <span className="relative min-w-0 flex-1">
              <Input
                mono
                className="w-full pr-9"
                aria-label={label}
                data-testid={`gap-${gap.name}`}
                type={flavour.kind === "secret" && !show ? "password" : "text"}
                autoComplete={flavour.kind === "secret" ? "new-password" : "off"}
                spellCheck={false}
                placeholder="Paste the value"
                value={text}
                onChange={(e) => setText(e.target.value)}
                onBlur={() => add(false)}
                onPaste={paste}
              />
              {flavour.kind === "secret" && (
                <IconButton
                  size="sm"
                  tabIndex={-1}
                  label={show ? "Hide what you typed" : "Show what you typed"}
                  className="absolute right-1 top-1/2 -translate-y-1/2"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => setShow((v) => !v)}
                >
                  {show ? <EyeOff size={14} /> : <Eye size={14} />}
                </IconButton>
              )}
            </span>
            <Button type="submit" variant="primary" disabled={text === ""} data-testid={`gap-add-${gap.name}`} onMouseDown={(e) => e.preventDefault()}>
              Add
            </Button>
          </>
        )}
      </form>
      {onAsk && (
        <p className="mt-1.5 text-[12.5px] text-muted">
          {waiting && "Waiting for someone to enter it. "}
          <button type="button" className="link cursor-pointer" data-testid={`gap-ask-${gap.name}`} onClick={onAsk}>
            {waiting ? "Ask someone else too" : "Ask someone else for it"}
          </button>
        </p>
      )}
    </div>
  );
}
