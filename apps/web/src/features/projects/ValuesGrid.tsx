// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Download, Eye, EyeOff, Layers, Lock, Plus, TriangleAlert } from "lucide-react";
import type { Environment, Tier } from "@varlatch/protocol";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { useViewActive } from "../../lib/orgView";
import { PHONE, useMedia } from "../../lib/useMedia";
import { useToast } from "../../components/Toast";
import { FilterInput, Highlight, matchesFilter } from "../../components/FilterInput";
import { Menu } from "../../components/Select";
import {
  Button,
  Callout,
  EmptyState,
  IconButton,
  Segmented,
  Skeleton,
  TierDot,
  cn,
} from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { keys, useProjectContext } from "./hooks";
import { environmentCreationAccess, useProjectPermissions } from "./permissions";
import { NewEnvironmentDialog } from "./NewEnvironmentDialog";
import { ValuesGridCell, type CellActions } from "./ValuesGridCell";
import {
  cellStateOf,
  envPath,
  groupEnvironments,
  isSensitive,
  listNames,
  parseDotenv,
  plural,
  storedText,
  type ContractItemMeta,
} from "../values/model";
import {
  markTailnetOnly,
  tailnetAccess,
  useContractItems,
  useManyEnvValues,
  usePlatformConnections,
  useProjectSyncTargets,
  type ContractStatus,
} from "../values/queries";
import { useDisclosure } from "../values/useDisclosure";
import { useDrafts, useUnsavedGuard } from "../values/useDrafts";
import { useReviewSave } from "../values/useReviewSave";
import { ReviewDialog } from "../values/ReviewDialog";
import { RotateDialog } from "../values/RotateDialog";
import { ExportDialog, ImportDialog, PASTE_SAVED_CHECKLIST, savedPastedValue } from "../values/TransferDialogs";
import { AddItemForm } from "../values/AddItemForm";
import { DisclosureNotice, SaveBar } from "../values/bits";
import { TailnetConnectPrompt, TailnetOnlyBadge } from "../values/TailnetOnly";
import { TAILNET_ONLY_GUIDANCE, isTailnetOnly } from "../../lib/tailnet";
import type { CommitHow } from "../values/ValueEditor";
import { targetCoversItem, targetLabel } from "../sync/syncStatus";

/**
 * The project's Values tab: one grid, rows = config items, columns = root
 * environments in tier order (derived environments grouped under their
 * root). Non-secret values show in place; Secrets stay masked until an
 * explicit, audited reveal. Cells edit inline into drafts; nothing is saved
 * until the review. What is missing is said first, with a way to fill it in.
 * A phone shows one environment at a time: the name, and its value below it.
 */

type Segment = "all" | "missing" | "secrets";
type Pos = { row: string; col: number };

type Row = { name: string; contract: ContractItemMeta | undefined; sensitive: boolean; type: string | undefined };

export function ValuesGrid() {
  const { org, project, environments } = useProjectContext();
  const slug = project.slug;
  useOrgRealtime(
    org,
    ["value", "environment", "contract"],
    [["effective-values", org, slug], ["effective-meta", org, slug], keys.contract(org, slug)],
  );
  const { api } = useSession();
  const viewActive = useViewActive();
  const qc = useQueryClient();
  const toast = useToast();
  const navigate = useNavigate();

  const groups = useMemo(() => groupEnvironments(environments), [environments]);
  const roots = useMemo(() => groups.map((g) => g.root), [groups]);
  const perms = useProjectPermissions(org, slug);
  const { canCreateRoot, manageableParentIds } = environmentCreationAccess(perms, environments);
  const writableRoots = useMemo(() => roots.filter((env) => perms.canEnv(env.id, "config.value.write")), [roots, perms]);
  const contract = useContractItems(org, slug, project.activeContractRevisionId);
  const columns = useManyEnvValues(org, slug, roots);
  const targetsByEnv = useProjectSyncTargets(org, project.id);
  const connections = usePlatformConnections(org);
  const drafts = useDrafts();
  // Columns a Tailnet Requirement covers: read through the tailnet endpoint
  // once this tab has connected, otherwise held back (`restricted`).
  const access = roots.map((env, i) => tailnetAccess(env, columns[i]?.data));
  const restrictedKey = roots
    .filter((_, i) => access[i]!.blocked)
    .map((env) => env.name)
    .join("\u0000");
  const protectedKey = roots
    .filter((_, i) => access[i]!.isProtected)
    .map((env) => env.name)
    .join("\u0000");
  const restricted = useMemo(() => new Set(restrictedKey ? restrictedKey.split("\u0000") : []), [restrictedKey]);
  const protectedEnvs = useMemo(() => new Set(protectedKey ? protectedKey.split("\u0000") : []), [protectedKey]);
  const disclosure = useDisclosure(org, slug, restricted, {
    protectedEnvs,
    onTailnetOnly: (env) => markTailnetOnly(qc, org, slug, env),
  });

  const [filter, setFilter] = useState("");
  const [segment, setSegment] = useState<Segment>("all");
  const [active, setActivePos] = useState<Pos | null>(null);
  const [editing, setEditing] = useState<Pos | null>(null);
  const [importRows, setImportRows] = useState<{ rows: { name: string; value: string }[]; env: string } | null>(null);
  // Values pasted into drafts, by environment and name, for the checklist after saving.
  const pastedEnvs = useRef(new Map<string, Map<string, string>>());
  // By id: the dialog follows the environment as it is now, protection included.
  const [exportEnvId, setExportEnvId] = useState<string | null>(null);
  const exportEnv = exportEnvId ? (environments.find((e) => e.id === exportEnvId) ?? null) : null;
  const [rotating, setRotating] = useState<{ env: Environment; item: string } | null>(null);
  const [newEnvOpen, setNewEnvOpen] = useState(false);
  const phone = useMedia(PHONE);
  // The environment a phone shows, by id; until it is picked, the one that needs something.
  // It follows the active cell, so that one stays in view when the window gets narrow.
  const [picked, setPicked] = useState<string | null>(null);
  const setActive = useCallback(
    (p: Pos | null) => {
      setActivePos(p);
      const env = p && roots[p.col];
      if (env) setPicked(env.id);
    },
    [roots],
  );
  const tableRef = useRef<HTMLTableElement>(null);
  const pendingFocus = useRef<Pos | null>(null);

  const serverOf = useCallback(
    (envName: string) => {
      const i = roots.findIndex((r) => r.name === envName);
      return i >= 0 ? columns[i]?.data?.byName : undefined;
    },
    [roots, columns],
  );

  // Rows: contract items, values present anywhere, then new drafted names.
  const rows: Row[] = useMemo(() => {
    const names = new Set<string>(contract.items.map((i) => i.name));
    for (const c of columns) for (const item of c.data?.items ?? []) names.add(item.name);
    const known = [...names].sort();
    const added: string[] = [];
    for (const env of roots) for (const n of drafts.drafts.get(env.name)?.keys() ?? []) if (!names.has(n) && !added.includes(n)) added.push(n);
    return [...known, ...added].map((name) => {
      const c = contract.byName.get(name);
      const server = columns.map((col) => col.data?.byName.get(name)).find(Boolean);
      return { name, contract: c, sensitive: isSensitive(server, c), type: c?.type };
    });
  }, [contract.items, contract.byName, columns, drafts.drafts, roots]);

  const stats = useMemo(
    () =>
      roots.map((env, i) => {
        const col = columns[i];
        // A refused or failed refetch wins over the answer kept from before it.
        const byName = col?.isError ? undefined : col?.data?.byName;
        const missing: string[] = [];
        const secrets: string[] = [];
        for (const r of rows) {
          const server = byName?.get(r.name);
          if (byName && cellStateOf(server, r.contract, env) === "missing_required") missing.push(r.name);
          if (server && !server.totp && !server.oauth && isSensitive(server, r.contract)) secrets.push(r.name);
        }
        return {
          missing,
          secrets,
          loading: col?.isPending ?? true,
          error: col?.isError ?? false,
          // A Tailnet Requirement covers the column: no value can be read here.
          tailnetOnly: restricted.has(env.name),
        };
      }),
    [roots, columns, rows, restricted],
  );

  // Gaps no draft fills yet, by column: what the notice counts and opens.
  const gaps = contract.known
    ? roots.flatMap((env, col) =>
        stats[col]!.missing.filter((n) => drafts.drafts.get(env.name)?.get(n)?.op !== "set").map((row) => ({ row, col, env })),
      )
    : [];
  const loadingAll = contract.isLoading || columns.some((c) => c.isPending);
  const needy = (gaps.find((g) => g.env.tier === "production") ?? gaps[0])?.env.id;
  useEffect(() => {
    if (phone && !loadingAll && picked === null && roots.length > 0) setPicked(needy ?? roots[0]!.id);
  }, [phone, loadingAll, picked, needy, roots]);
  const pickedCol = Math.max(0, roots.findIndex((env) => env.id === picked));
  const shownCols = phone ? roots.map((_, i) => i).filter((i) => i === pickedCol) : roots.map((_, i) => i);

  const missingRows = contract.known
    ? rows.filter((r) =>
        shownCols.some((i) => stats[i]!.missing.includes(r.name)),
      )
    : [];
  const secretRows = rows.filter((r) => r.sensitive);
  const activeSegment: Segment = contract.known || segment !== "missing" ? segment : "all";
  const visible = rows.filter(
    (r) =>
      // The row someone types in stays, whatever a refetch says meanwhile.
      r.name === editing?.row ||
      (matchesFilter(filter, r.name) &&
        (activeSegment === "all" || (activeSegment === "missing" ? missingRows.includes(r) : r.sensitive))),
  );

  const nothingMissing = shownCols.some((i) => stats[i]!.loading)
    ? "Still checking what is missing."
    : shownCols.some((i) => stats[i]!.error)
      ? "Could not check everything: not every environment could be loaded."
      : "Nothing is missing.";
  const shownGaps = gaps.filter((g) => shownCols.includes(g.col));
  // A new setting on a phone starts where the page is looking.
  const addable = !phone || writableRoots.some((env) => env.id === roots[pickedCol]?.id) ? writableRoots : [];
  // From the top of the grid down.
  const fillable = missingRows
    .flatMap((r) => shownGaps.filter((g) => g.row === r.name))
    .find((g) => perms.canEnv(g.env.id, "config.value.write"));
  const fillIn = () => {
    if (!fillable) return;
    setFilter("");
    setSegment("missing");
    const p = { row: fillable.row, col: fillable.col };
    setActive(p);
    setEditing(p);
  };

  // Keep the active cell on screen and focused after keyboard moves.
  useEffect(() => {
    const p = pendingFocus.current;
    if (!p) return;
    pendingFocus.current = null;
    tableRef.current?.querySelector<HTMLElement>(`[data-pos="${CSS.escape(`${p.row}:${p.col}`)}"]`)?.focus();
  });
  const focusCell = useCallback((p: Pos) => {
    setActive(p);
    pendingFocus.current = p;
  }, [setActive]);

  const move = (from: Pos, dRow: number, dCol: number, wrap = false) => {
    let r = visible.findIndex((x) => x.name === from.row);
    // Among the columns shown: a phone has one.
    let c = shownCols.indexOf(from.col) + dCol;
    if (wrap && c >= shownCols.length) {
      c = 0;
      r++;
    } else if (wrap && c < 0) {
      c = shownCols.length - 1;
      r--;
    }
    r = Math.max(0, Math.min(visible.length - 1, r + dRow));
    const col = shownCols[Math.max(0, Math.min(shownCols.length - 1, c))];
    const row = visible[r];
    if (row && col !== undefined) focusCell({ row: row.name, col });
  };

  const review = useReviewSave({
    org,
    project: slug,
    environments: roots,
    drafts,
    serverOf,
    sensitiveOf: (env, item) => isSensitive(serverOf(env)?.get(item), contract.byName.get(item)),
    targetsOf: (env, items) =>
      targetsByEnv.known
        ? (targetsByEnv.byEnv.get(env.id) ?? [])
            .filter((t) => t.state === "active" && items.some((i) => targetCoversItem(t, i)))
            .map((t) => targetLabel(t, connections.items))
        : null,
    onSaved: (envs, saved) => {
      envs.forEach(disclosure.maskEnv);
      // A value saved exactly as pasted, in any saved environment: its source
      // is a copy (ADR-0053). Every saved environment's record is cleared.
      let hit = false;
      for (const env of envs) {
        if (savedPastedValue(pastedEnvs.current.get(env), saved.get(env))) hit = true;
        pastedEnvs.current.delete(env);
      }
      if (hit) toast.info("Pasted values saved", { description: PASTE_SAVED_CHECKLIST });
    },
  });

  // A new setting typed under the grid and not added yet.
  const [adding, setAdding] = useState(false);
  useUnsavedGuard(
    drafts.count > 0 || adding,
    drafts.count > 0 ? `You have ${plural(drafts.count, "unsaved change")} in ${slug}.` : `You typed a new setting for ${slug} and did not add it.`,
  );

  // Cmd/Ctrl+S opens the review from anywhere on the page.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.key.toLowerCase() !== "s") return;
      // Not while the Organization view is hidden (lib/orgView.ts).
      if (!viewActive()) return;
      e.preventDefault();
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      review.openReview();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [review]);

  const commit = (p: Pos, value: string, how: CommitHow) => {
    const env = roots[p.col];
    if (!env) return;
    const server = serverOf(env.name)?.get(p.row);
    const row = rows.find((r) => r.name === p.row);
    const sensitive = isSensitive(server, row?.contract);
    if (sensitive && value === "") {
      // Blind overwrite: an empty secret field means "no change".
    } else if (!sensitive && server?.source === "self" && value === storedText(server)) {
      drafts.setDraft(env.name, p.row, null);
    } else {
      drafts.setDraft(env.name, p.row, { op: "set", value });
    }
    setEditing(null);
    if (how === "tab") move(p, 0, 1, true);
    else if (how === "shift-tab") move(p, 0, -1, true);
    else if (how === "enter") focusCell(p);
    else if (how === "save") {
      focusCell(p);
      window.setTimeout(() => review.openReview(), 0);
    }
  };

  const reveal = async (env: Environment, items: string[]) => {
    if (items.length === 0) return;
    if (stats[roots.indexOf(env)]?.tailnetOnly ?? isTailnetOnly(env)) {
      toast.info(`Not shown in ${env.name}`, { description: TAILNET_ONLY_GUIDANCE });
      return;
    }
    try {
      const result = await disclosure.reveal(env.name, items);
      if (result.withheld.length > 0) {
        toast.error(`Not shown: ${result.withheld.join(", ")}`, {
          description: "Your access does not include seeing these secrets.",
        });
      }
    } catch (err) {
      toast.error(`Could not show secrets in ${env.name}`, { description: errorMessage(err) });
    }
  };

  const refreshEnv = (env: string) => qc.invalidateQueries({ queryKey: keys.effectiveValues(org, slug, env) });

  const actionsFor = (row: Row, env: Environment, col: number): CellActions => {
    const p = { row: row.name, col };
    return {
      edit: () => {
        setActive(p);
        setEditing(p);
      },
      commit: (value, how) => commit(p, value, how),
      cancel: () => {
        setEditing(null);
        focusCell(p);
      },
      focus: () => setActive(p),
      reveal: () => void reveal(env, [row.name]),
      hide: () => disclosure.toggleLocal(env.name, row.name),
      revert: () => drafts.setDraft(env.name, row.name, null),
      remove: () => drafts.setDraft(env.name, row.name, { op: "delete" }),
      rotate: () => setRotating({ env, item: row.name }),
      finishRotation: () => {
        void api
          .completeRotation(org, slug, env.name, row.name)
          .then(() => {
            toast.success(`Finished rotating ${row.name}`, { description: `${env.name}: the previous value no longer works.` });
            return refreshEnv(env.name);
          })
          .catch((err) => toast.error(`Could not finish rotating ${row.name}`, { description: errorMessage(err) }));
      },
    };
  };

  const onGridKey = (e: React.KeyboardEvent) => {
    if (editing || !active) return;
    if (!(e.target as HTMLElement).hasAttribute("data-pos")) return;
    const map: Record<string, [number, number]> = {
      ArrowUp: [-1, 0],
      ArrowDown: [1, 0],
      ArrowLeft: [0, -1],
      ArrowRight: [0, 1],
    };
    const d = map[e.key];
    if (d) {
      e.preventDefault();
      move(active, d[0], d[1]);
      return;
    }
    if (e.key === "Enter" || e.key === "e" || e.key === "E") {
      e.preventDefault();
      const env = roots[active.col];
      const col = columns[active.col];
      const held = col?.data?.byName.get(active.row);
      if (env && perms.canEnv(env.id, "config.value.write") && col?.data && !held?.totp && !held?.oauth) setEditing(active);
    } else if (e.key === "Home") {
      e.preventDefault();
      focusCell({ ...active, col: shownCols[0]! });
    } else if (e.key === "End") {
      e.preventDefault();
      focusCell({ ...active, col: shownCols.at(-1)! });
    }
  };

  const discard = () => {
    const saved = drafts.drafts;
    const n = drafts.count;
    drafts.setDrafts(new Map());
    setEditing(null);
    toast.undo(`Discarded ${plural(n, "change")}`, () => drafts.setDrafts(saved));
  };

  const existsIn = (env: string, name: string) =>
    Boolean(serverOf(env)?.get(name) || drafts.drafts.get(env)?.has(name));

  const handlePaste = (text: string, env: string) => {
    const parsed = parseDotenv(text);
    if (!parsed || parsed.length < 2) return false;
    setImportRows({ rows: parsed, env });
    return true;
  };

  const dirtyEnvs = roots.filter((e) => drafts.drafts.get(e.name)?.size).map((e) => e.name);

  if (roots.length === 0) {
    return (
      <>
        <EmptyState
          className="rounded-xl border border-dashed border-bd"
          icon={<Layers size={20} />}
          title="No environments yet"
          description={
            canCreateRoot
              ? `Create development, staging and production for ${slug}: each holds its own values against the shared contract.`
              : `Environments for ${slug} appear here once created.`
          }
          actions={
            canCreateRoot ? (
              <Button variant="primary" icon={<Plus size={14} />} data-testid="empty-new-environment" onClick={() => setNewEnvOpen(true)}>
                New environment
              </Button>
            ) : undefined
          }
        />
        {newEnvOpen && (
          <NewEnvironmentDialog
            org={org}
            project={slug}
            environments={environments}
            open
            canCreateRoot={canCreateRoot}
            manageableParentIds={manageableParentIds}
            onClose={() => setNewEnvOpen(false)}
          />
        )}
      </>
    );
  }

  const revealable = roots.filter(
    (env, i) => perms.canEnvOrConditional(env.id, "secret.reveal") && (stats[i]?.secrets.length ?? 0) > 0 && !stats[i]?.tailnetOnly,
  );
  const exportable = environments.filter((env) => perms.canEnvOrConditional(env.id, "config.value.read"));

  const tools = (
    <>
      {revealable.length > 0 && (
        <Menu
          label="Show secrets"
          data-testid="reveal-menu"
          align="start"
          width="w-64"
          header={<p className="text-xs text-muted">Each time is recorded in the audit log.</p>}
          buttonClassName="h-8 gap-2 border border-bd bg-raised px-3 text-sm hover:border-bd-strong"
          items={revealable.map((env) => {
            const i = roots.indexOf(env);
            return {
              label: (
                <span className="flex items-center gap-2">
                  <TierDot tier={env.tier as Tier} />
                  <span className="font-mono text-[13px]">{env.name}</span>
                </span>
              ),
              hint: plural(stats[i]?.secrets.length ?? 0, "secret"),
              onSelect: () => void reveal(env, stats[i]?.secrets ?? []),
              "data-testid": `reveal-in-${env.name}`,
            };
          })}
        >
          <Eye size={14} />
          <span className="text-fg">Show secrets</span>
        </Menu>
      )}
      {exportable.length > 0 && (
        <Menu
          label="Export .env"
          data-testid="export-menu"
          width="w-60"
          header={<p className="text-xs text-muted">Non-secret values; secrets only if you choose.</p>}
          buttonClassName="h-8 gap-2 border border-bd bg-raised px-3 text-sm hover:border-bd-strong"
          items={exportable.map((env) => ({
            label: (
              <span className={cn("flex items-center gap-2", env.parentEnvironmentId && "pl-4")}>
                <TierDot tier={env.tier as Tier} />
                <span className="truncate font-mono text-[13px]">{env.name}</span>
              </span>
            ),
            ...(isTailnetOnly(env) ? { hint: "tailnet only" } : {}),
            onSelect: () => setExportEnvId(env.id),
            "data-testid": `export-${env.name}`,
          }))}
        >
          <Download size={14} />
          <span className="text-fg">Export .env</span>
          <ChevronDown size={13} />
        </Menu>
      )}
    </>
  );

  return (
    <div className="flex flex-col gap-4">
      {phone && roots.length > 1 && (
        <Segmented
          value={roots[pickedCol]!.id}
          onChange={(id) => {
            setPicked(id);
            setEditing(null);
            setActive(null);
          }}
          aria-label="Environment"
          className="max-w-full self-start overflow-x-auto"
          options={roots.map((env) => ({
            value: env.id,
            label: env.name,
            icon: <TierDot tier={env.tier as Tier} />,
            "data-testid": `pick-${env.name}`,
          }))}
        />
      )}
      {shownGaps.length > 0 && !loadingAll && (
        <MissingNotice
          gaps={shownGaps}
          byName={phone || roots.length === 1}
          onFill={fillable ? fillIn : undefined}
        />
      )}
      <div className="flex flex-wrap items-center gap-2.5">
        <FilterInput
          className="w-full max-w-sm sm:w-72"
          value={filter}
          onChange={setFilter}
          placeholder="Find a setting…"
          data-testid="values-filter"
          aria-label="Find a setting"
          {...(filter ? { shown: visible.length, total: rows.length } : {})}
          onKeyDown={(e) => {
            if ((e.key === "ArrowDown" || e.key === "Enter") && visible[0]) {
              e.preventDefault();
              focusCell({ row: visible[0].name, col: active?.col ?? shownCols[0]! });
            }
          }}
        />
        <Segmented
          value={activeSegment}
          onChange={setSegment}
          aria-label="Show"
          options={[
            { value: "all", label: "All", "data-testid": "segment-all" },
            ...(contract.known
              ? [{ value: "missing" as const, label: "Missing", count: missingRows.length, "data-testid": "segment-missing" }]
              : []),
            { value: "secrets", label: "Secrets", count: secretRows.length, "data-testid": "segment-secrets" },
          ]}
        />
        {!phone && (
          <>
            <div className="flex-1" />
            {tools}
          </>
        )}
      </div>

      <TailnetConnectPrompt envs={[...restricted]} />
      <DisclosureNotice envs={disclosure.revealedEnvs} onMaskAll={disclosure.maskAll} />
      {review.error && (
        <Callout
          tone="danger"
          icon={<TriangleAlert size={15} />}
          data-testid="editor-error"
          actions={
            <Button size="sm" variant="ghost" onClick={review.clearError}>
              Dismiss
            </Button>
          }
        >
          {review.error}
        </Callout>
      )}

      <div
        className="overflow-x-auto rounded-xl border border-bd bg-raised"
        // Whoever has started here is not moved to another environment when a slow one loads.
        onFocus={() => phone && setPicked((p) => p ?? roots[pickedCol]!.id)}
      >
        <table
          ref={tableRef}
          data-testid="matrix"
          role="grid"
          aria-label={`${slug} values`}
          className={cn("w-full text-sm", phone ? "block" : "table-fixed border-collapse")}
          style={phone ? undefined : { minWidth: 240 + roots.length * 220 }}
          onKeyDown={onGridKey}
        >
          {!phone && (
            <colgroup>
              <col style={{ width: "max(22%, 240px)" }} />
              {roots.map((env) => (
                <col key={env.id} />
              ))}
            </colgroup>
          )}
          <thead className={phone ? "block" : undefined}>
            <tr className={phone ? "block" : undefined}>
              {!phone && (
                <th className="sticky left-0 z-10 border-b border-bd bg-raised px-4 text-left text-[13px] font-medium text-fg">Name</th>
              )}
              {groups.map(({ root, derived }, i) => shownCols.includes(i) && (
                <ColumnHeader
                  key={root.id}
                  org={org}
                  project={slug}
                  env={root}
                  derived={derived}
                  stacked={phone}
                  stat={stats[i]!}
                  open={gaps.filter((g) => g.col === i).length}
                  contractStatus={contract.status}
                  tailnetBadge={
                    protectedEnvs.has(root.name) && (
                      <TailnetOnlyBadge org={org} project={project} env={root} environments={environments} compact />
                    )
                  }
                  revealed={stats[i]!.secrets.length > 0 && stats[i]!.secrets.every((s) => disclosure.isDisclosed(root.name, s))}
                  canReveal={perms.canEnvOrConditional(root.id, "secret.reveal")}
                  onReveal={() => void reveal(root, stats[i]!.secrets)}
                  onMask={() => disclosure.maskEnv(root.name)}
                  onOpenDerived={(e) => navigate(envPath(org, slug, e.name))}
                />
              ))}
            </tr>
          </thead>
          <tbody className={phone ? "block" : undefined}>
            {loadingAll && rows.length === 0 &&
              [0, 1, 2, 3].map((i) => (
                <tr key={i} className={phone ? "block" : undefined}>
                  <td className={cn("h-[52px] border-b border-bd px-4", phone && "flex items-center")}>
                    <Skeleton className="h-4 w-36" />
                  </td>
                  {!phone && roots.map((env) => (
                    <td key={env.id} className="border-b border-l border-bd px-4">
                      <Skeleton className="h-4 w-24" />
                    </td>
                  ))}
                </tr>
              ))}
            {!loadingAll && rows.length === 0 && (
              <tr className={phone ? "block" : undefined}>
                <td colSpan={roots.length + 1} className={cn("border-b border-bd", phone && "block")}>
                  <EmptyState
                    title={!contract.known ? "No values set yet" : "Nothing here yet"}
                    description={
                      contract.status === "denied"
                        ? "Settings appear here once they have values. You can't see the contract, the list of settings this app needs."
                        : contract.status === "error"
                          ? "Settings appear here once they have values. The contract, the list of settings this app needs, could not be loaded."
                          : writableRoots.length > 0
                            ? "Add a setting below, or paste a whole .env file into it."
                            : "No values have been set in this project yet."
                    }
                  />
                </td>
              </tr>
            )}
            {rows.length > 0 && visible.length === 0 && (
              <tr className={phone ? "block" : undefined}>
                <td colSpan={roots.length + 1} className={cn("border-b border-bd px-4 py-8 text-center text-[13px] text-muted", phone && "block")}>
                  {filter ? `No setting matches “${filter}”.` : activeSegment === "missing" ? nothingMissing : "No secrets."}
                </td>
              </tr>
            )}
            {visible.map((row) => (
              <tr key={row.name} data-grid-row={row.name} className={phone ? "block border-b border-bd" : "hover:bg-hover/30"}>
                <th
                  scope="row"
                  className={cn("text-left font-normal", phone ? "block px-4 pt-3" : "sticky left-0 z-10 h-[52px] border-b border-bd bg-raised px-4")}
                  title={[row.contract?.description, row.type && `Type: ${row.type}`].filter(Boolean).join("\n") || undefined}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <span className={cn("font-mono text-[13px] font-semibold text-fg", phone ? "break-all" : "truncate")}>
                      <Highlight text={row.name} needle={filter} />
                    </span>
                    {row.sensitive && <Lock size={13} className="shrink-0 text-muted" aria-label="Secret" />}
                  </span>
                </th>
                {roots.map((env, col) => {
                  if (!shownCols.includes(col)) return null;
                  const column = columns[col];
                  const server = column?.data?.byName.get(row.name);
                  const isActive = active?.row === row.name && active.col === col;
                  return (
                    <ValuesGridCell
                      key={env.id}
                      name={row.name}
                      stacked={phone}
                      env={env}
                      pos={`${row.name}:${col}`}
                      server={server}
                      contract={row.contract}
                      sensitive={isSensitive(server, row.contract)}
                      state={cellStateOf(server, row.contract, env)}
                      draft={drafts.drafts.get(env.name)?.get(row.name)}
                      disclosed={disclosure.shown(env.name, row.name)}
                      withheld={column?.data?.withheld.has(row.name) ?? false}
                      tailnetOnly={stats[col]?.tailnetOnly ?? false}
                      loading={column?.isPending ?? true}
                      unavailable={column?.isError ?? false}
                      conflict={review.conflicts.has(`${env.name}\u0000${row.name}`)}
                      active={isActive}
                      tabbable={isActive || (!active && col === shownCols[0] && row === visible[0])}
                      editing={editing?.row === row.name && editing.col === col}
                      historyHref={envPath(org, slug, env.name, row.name)}
                      canWrite={perms.canEnv(env.id, "config.value.write")}
                      canReveal={perms.canEnvOrConditional(env.id, "secret.reveal")}
                      actions={actionsFor(row, env, col)}
                    />
                  );
                })}
              </tr>
            ))}
          </tbody>
          {addable.length > 0 && (
            <tfoot className={phone ? "block" : undefined}>
              <tr className={phone ? "block" : undefined}>
                <td colSpan={roots.length + 1} className={cn("bg-inset/30 px-4 py-3", phone && "block")}>
                  <AddItemForm
                    environments={addable}
                    initialEnv={(phone ? roots[pickedCol]! : addable[0]!).name}
                    exists={existsIn}
                    onAdd={(env, name, value) => drafts.setDraft(env, name, { op: "set", value })}
                    onPaste={handlePaste}
                    onPending={setAdding}
                  />
                </td>
              </tr>
            </tfoot>
          )}
        </table>
      </div>

      {phone && <div className="flex flex-wrap gap-2.5">{tools}</div>}

      <SaveBar count={drafts.count} envs={dirtyEnvs} onDiscard={discard} onReview={review.openReview} />

      <ReviewDialog
        open={review.reviewOpen}
        groups={review.groups}
        saving={review.saving}
        onClose={review.closeReview}
        onSave={() => void review.save()}
      />
      <ImportDialog
        rows={importRows?.rows ?? null}
        environments={writableRoots.length > 0 ? writableRoots : roots}
        initialEnv={importRows?.env ?? writableRoots[0]?.name ?? roots[0]!.name}
        isSensitive={(env, name) => isSensitive(serverOf(env)?.get(name), contract.byName.get(name))}
        existing={existsIn}
        onClose={() => setImportRows(null)}
        onImport={(env) => {
          const pasted = pastedEnvs.current.get(env) ?? new Map<string, string>();
          for (const { name, value } of importRows?.rows ?? []) {
            drafts.setDraft(env, name, { op: "set", value });
            pasted.set(name, value);
          }
          pastedEnvs.current.set(env, pasted);
          toast.success(`Imported ${plural(importRows?.rows.length ?? 0, "item")} as drafts`, {
            description: `Review and save them to write ${env}.`,
          });
          setImportRows(null);
        }}
      />
      <ExportDialog
        org={org}
        project={slug}
        env={exportEnv}
        canReveal={exportEnv ? perms.canEnvOrConditional(exportEnv.id, "secret.reveal") : false}
        onClose={() => setExportEnvId(null)}
      />
      {rotating && (
        <RotateDialog
          open
          item={rotating.item}
          project={slug}
          env={rotating.env.name}
          defaultGraceSeconds={contract.byName.get(rotating.item)?.rotationGraceSeconds}
          rotationHint={contract.byName.get(rotating.item)?.rotationHint}
          targets={
            targetsByEnv.known
              ? (targetsByEnv.byEnv.get(rotating.env.id) ?? [])
                  .filter((t) => t.state === "active" && targetCoversItem(t, rotating.item))
                  .map((t) => targetLabel(t, connections.items))
              : null
          }
          onClose={() => setRotating(null)}
          onRotate={async (value, graceSeconds) => {
            await api.beginRotation(org, slug, rotating.env.name, rotating.item, { value, graceSeconds });
            toast.success(`Rotation of ${rotating.item} started`, {
              description: `${rotating.env.name}: finish it once consumers use the new value.`,
            });
            setRotating(null);
            await refreshEnv(rotating.env.name);
          }}
        />
      )}
    </div>
  );
}

/** What is missing and where, and the button that starts filling it in. */
function MissingNotice({
  gaps,
  byName,
  onFill,
}: {
  gaps: { row: string; env: Environment }[];
  /** One environment: say which settings; otherwise how many in each. */
  byName: boolean;
  onFill: (() => void) | undefined;
}) {
  const counts = new Map<string, number>();
  for (const g of gaps) counts.set(g.env.name, (counts.get(g.env.name) ?? 0) + 1);
  const one = gaps.length === 1;
  return (
    <Callout
      tone="danger"
      data-testid="missing-notice"
      className="items-center px-5 py-4 max-sm:flex-col max-sm:items-stretch"
      title={<span className="text-[15px] font-semibold">{one ? "1 value is missing" : `${gaps.length} values are missing`}</span>}
      actions={
        onFill && (
          <Button variant="primary" className="max-sm:w-full" data-testid="fill-missing" onClick={onFill}>
            {one ? "Fill it in" : "Fill them in"}
          </Button>
        )
      }
    >
      {byName ? (
        <span className="break-words font-mono text-[12.5px]">{gaps.map((g) => g.row).join(", ")}</span>
      ) : (
        `${listNames([...counts].map(([env, n]) => `${n} in ${env}`))}.`
      )}
    </Callout>
  );
}

function ColumnHeader({
  org,
  project,
  env,
  derived,
  stacked,
  stat,
  open,
  contractStatus,
  tailnetBadge,
  revealed,
  canReveal,
  onReveal,
  onMask,
  onOpenDerived,
}: {
  org: string;
  project: string;
  env: Environment;
  derived: Environment[];
  /** On a phone: the one environment shown, over its values. */
  stacked: boolean;
  stat: { missing: string[]; secrets: string[]; loading: boolean; error: boolean; tailnetOnly: boolean };
  /** How many of the missing values no unsaved change fills in yet. */
  open: number;
  contractStatus: ContractStatus;
  tailnetBadge: React.ReactNode;
  revealed: boolean;
  canReveal: boolean;
  onReveal: () => void;
  onMask: () => void;
  onOpenDerived: (env: Environment) => void;
}) {
  const contractKnown = contractStatus === "ready" || contractStatus === "none";
  const unavailableTitle =
    contractStatus === "denied"
      ? "You can't see the contract, the list of settings this app needs, so not what is missing either"
      : contractStatus === "error"
        ? "The contract, the list of settings this app needs, could not be loaded"
        : "Waiting for the contract, the list of settings this app needs";
  return (
    <th
      className={cn("border-b border-bd py-2.5 pl-4 pr-3 text-left align-top font-normal", stacked ? "block" : "border-l")}
      data-column={env.name}
    >
      <div className="flex min-w-0 items-center gap-2">
        <TierDot tier={env.tier as Tier} className="size-2.5 shrink-0" />
        <Link
          to={envPath(org, project, env.name)}
          className="min-w-0 truncate font-mono text-[13.5px] font-semibold text-fg hover:text-accent"
          title={env.name}
          data-testid={`column-${env.name}`}
        >
          {env.name}
        </Link>
        <span className="flex-1" />
        {canReveal && stat.secrets.length > 0 && !stat.tailnetOnly && (
          <IconButton
            size="sm"
            label={revealed ? `Hide secrets in ${env.name}` : `Show ${plural(stat.secrets.length, "secret")} in ${env.name} (audited)`}
            data-testid={`reveal-column-${env.name}`}
            onClick={revealed ? onMask : onReveal}
            className="-mr-1.5"
          >
            {revealed ? <EyeOff size={14} /> : <Eye size={14} />}
          </IconButton>
        )}
      </div>
      <div className="mt-1 flex min-h-5 min-w-0 flex-wrap items-center gap-x-2 gap-y-1 pl-[18px] text-[12.5px] leading-5 text-muted">
        {!stat.loading &&
          (stat.error ? (
            <span>Could not be loaded</span>
          ) : !contractKnown ? (
            <span data-testid={`column-status-${env.name}`} data-health="unavailable" title={unavailableTitle}>
              {contractStatus === "denied" ? "You can't see gaps" : contractStatus === "error" ? "Gaps not checked" : "Checking…"}
            </span>
          ) : stat.missing.length > 0 ? (
            <span className={cn("font-medium", open > 0 && "text-deny")} data-testid={`column-status-${env.name}`}>
              {open > 0 ? `${open} missing` : "Not saved yet"}
            </span>
          ) : contractStatus === "none" ? null : (
            <span data-testid={`column-status-${env.name}`} title="Everything this app needs has a value or a default">
              All set
            </span>
          ))}
        {tailnetBadge}
        {derived.length > 0 && (
          <Menu
            label={`Environments based on ${env.name}`}
            data-testid={`derived-${env.name}`}
            width="w-64"
            header={<p className="text-xs text-muted">Based on {env.name}: they use its values and override some.</p>}
            buttonClassName="-mx-1 h-5 shrink-0 gap-1 whitespace-nowrap rounded-md px-1 text-[12px] font-medium"
            items={derived.map((d) => ({
              label: <span className="font-mono text-[13px]">{d.name}</span>,
              hint: isTailnetOnly(d) ? `${d.kind} · tailnet only` : d.kind,
              onSelect: () => onOpenDerived(d),
            }))}
          >
            +{derived.length} more
          </Menu>
        )}
      </div>
    </th>
  );
}
