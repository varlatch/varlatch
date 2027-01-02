// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Eye, KeyRound, Link2, Lock, TriangleAlert } from "lucide-react";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { useViewActive } from "../../lib/orgView";
import { useMedia } from "../../lib/useMedia";
import { MissingValues } from "./MissingValues";
import { addLink, type AddLink } from "./addLink";
import { AskedValues } from "./AskedValues";
import { goBack } from "../connect/back";
import { useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { FilterInput, Highlight, matchesFilter } from "../../components/FilterInput";
import { Drawer, SidePanel } from "../../components/Drawer";
import { CopyButton } from "../../components/CodeBlock";
import { Button, Callout, EmptyState, Segmented, Skeleton, cn } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { formatDateTime, timeAgo, useNow } from "../../lib/time";
import { keys, useCapability, useEnvironmentContext } from "../projects/hooks";
import { useProjectPermissions } from "../projects/permissions";
import {
  cellStateOf,
  codeLabel,
  draftKind,
  editorKind,
  isSensitive,
  parseDotenv,
  plural,
  storedText,
  type CellState,
  type ContractItemMeta,
  type ServerItem,
} from "../values/model";
import {
  markTailnetOnly,
  tailnetAccess,
  useContractItems,
  useEnvSyncTargets,
  useEnvValues,
  useItemChanges,
  usePlatformConnections,
} from "../values/queries";
import { useDisclosure } from "../values/useDisclosure";
import { useDrafts, useUnsavedGuard } from "../values/useDrafts";
import { useReviewSave } from "../values/useReviewSave";
import { ReviewDialog } from "../values/ReviewDialog";
import { RotateDialog } from "../values/RotateDialog";
import { ImportDialog, PASTE_SAVED_CHECKLIST, savedPastedValue } from "../values/TransferDialogs";
import { AddItemForm } from "../values/AddItemForm";
import { OAuthDialog } from "../oauth/OAuthDialog";
import { CAPABILITY as OAUTH, connectionLabel } from "../oauth/model";
import { SeedDialog } from "../values/SeedDialog";
import { CodeValue, ConnectionValue, DisclosureNotice, DraftMarker, RefHint, RotatingMarker, SaveBar, SecretMask } from "../values/bits";
import { ValueEditor, type CommitHow } from "../values/ValueEditor";
import { targetCoversItem, targetLabel } from "../sync/syncStatus";
import { ItemPanelBody, panelHeading, type PanelActions } from "./ItemPanel";
import { TailnetOnlyNotice, TailnetReadNote } from "../values/TailnetOnly";
import { TAILNET_ONLY_GUIDANCE } from "../../lib/tailnet";

/**
 * One environment's values: a list of items with an inline panel for the
 * selected one. Same draft -> review -> save flow as the project grid.
 * `?item=NAME` selects an item (palette deep link); `?reveal=1` reveals all
 * authorized Secrets here once, as the explicit action chosen in the palette.
 */

type Row = {
  name: string;
  server: ServerItem | undefined;
  contract: ContractItemMeta | undefined;
  sensitive: boolean;
  state: CellState;
};
type Segment = "all" | "secrets";

/** How long leaving for an app may take before this page counts as still in use. */
const LEAVING_MS = 10_000;

export function EditorPage() {
  const { org, project, environment, environments } = useEnvironmentContext();
  const slug = project.slug;
  const envName = environment.name;
  useOrgRealtime(
    org,
    ["value", "contract", "sync"],
    [
      ["effective-values", org, slug],
      ["effective-meta", org, slug],
      keys.contract(org, slug),
      keys.syncTargets(org, slug, envName),
      ["item-changes", org, environment.id],
      ["audit-item", org, environment.id],
    ],
  );
  const { api } = useSession();
  const viewActive = useViewActive();
  const qc = useQueryClient();
  const toast = useToast();
  const wide = useMedia("(min-width: 1200px)");

  const values = useEnvValues(org, slug, environment);
  const perms = useProjectPermissions(org, slug);
  const confirm = useConfirm();
  const canWrite = perms.canEnv(environment.id, "config.value.write");
  const canReveal = perms.canEnvOrConditional(environment.id, "secret.reveal");
  // A Tailnet Requirement covers this environment: its values are read
  // through the tailnet endpoint once this tab has connected, and otherwise
  // not at all (`tailnetOnly`: held back here).
  const access = tailnetAccess(environment, values.data);
  const tailnetOnly = access.blocked;
  const restricted = useMemo(() => new Set(tailnetOnly ? [envName] : []), [tailnetOnly, envName]);
  const protectedEnvs = useMemo(() => new Set(access.isProtected ? [envName] : []), [access.isProtected, envName]);
  const contract = useContractItems(org, slug, project.activeContractRevisionId);
  const targets = useEnvSyncTargets(org, slug, envName);
  const connections = usePlatformConnections(org);
  const changes = useItemChanges(org, environment.id);
  const now = useNow(60_000);
  const drafts = useDrafts();
  const disclosure = useDisclosure(org, slug, restricted, {
    protectedEnvs,
    onTailnetOnly: (env) => markTailnetOnly(qc, org, slug, env),
  });

  const [params, setParams] = useSearchParams();
  const [selected, setSelected] = useState<string | null>(() => params.get("item"));
  const [active, setActive] = useState<string | null>(() => params.get("item"));
  const [editing, setEditing] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  // What was typed in the fields of missing values, above the list.
  const [typedAbove, setTypedAbove] = useState<ReadonlySet<string>>(new Set());
  // A new setting typed under the list and not added yet.
  const [adding, setAdding] = useState(false);
  const [segment, setSegment] = useState<Segment>("all");
  const [rotateItem, setRotateItem] = useState<string | null>(null);
  // The item whose seed is replaced, "" to add one.
  const [seedItem, setSeedItem] = useState<string | null>(null);
  const codesSupported = useCapability("values.totp");
  const oauthSupported = useCapability(OAUTH);
  const entryLinks = useCapability("values.entry-links");
  const [addingOAuth, setAddingOAuth] = useState(false);
  const [deadlines, setDeadlines] = useState<Map<string, string>>(() => new Map());
  const [importRows, setImportRows] = useState<{ name: string; value: string }[] | null>(null);
  // Values pasted into this environment's drafts, by name, for the checklist after saving.
  const pastedRef = useRef(new Map<string, string>());
  const [busy, setBusy] = useState<{ reveal?: boolean; finish?: boolean }>({});
  const listRef = useRef<HTMLDivElement>(null);
  const pendingFocus = useRef<string | null>(null);

  // Deep links from the palette.
  const itemParam = params.get("item");
  useEffect(() => {
    if (itemParam) {
      setSelected(itemParam);
      setActive(itemParam);
    }
  }, [itemParam]);
  // What a link asks for (addLink.ts). Kept here: choosing an item rewrites the address.
  const { hash } = useLocation();
  const [asked, setAsked] = useState<AddLink | null>(() => addLink(hash));
  useEffect(() => {
    const link = addLink(hash);
    if (link) setAsked(link);
  }, [hash]);
  const revealParam = params.get("reveal") === "1";
  const revealedOnce = useRef(false);

  const serverByName = values.data?.byName;
  const serverOf = useCallback(() => serverByName, [serverByName]);

  const rows: Row[] = useMemo(() => {
    // A name only a link asks for is there while its field is.
    const names = new Set<string>([...contract.items.map((i) => i.name), ...(values.data?.items ?? []).map((i) => i.name), ...(asked && values.isSuccess && canWrite ? asked.names : [])]);
    const known = [...names].sort();
    const added = [...(drafts.drafts.get(envName)?.keys() ?? [])].filter((n) => !names.has(n));
    return [...known, ...added].map((name) => {
      const server = serverByName?.get(name);
      const c = contract.byName.get(name);
      return { name, server, contract: c, sensitive: isSensitive(server, c), state: cellStateOf(server, c, environment) };
    });
  }, [contract.items, contract.byName, values.data, serverByName, drafts.drafts, envName, environment, asked, values.isSuccess, canWrite]);

  // Said first and filled in there. One typed there stays there until it is
  // saved, whatever a refetch says meanwhile; one changed elsewhere (its
  // panel, an import) is in the list. A refused or failed refetch wins over
  // older values.
  const draftOf = (name: string) => {
    const d = drafts.get(envName, name);
    return d?.op === "set" ? d.value : undefined;
  };
  const gapsChecked = contract.known && values.isSuccess;
  const isAsked = (r: Row) => canWrite && values.isSuccess && r.server === undefined && (asked?.names.includes(r.name) ?? false);
  const gaps = rows.filter((r) => {
    if (editing === r.name) return false;
    if (typedAbove.has(r.name)) return true;
    if (draftOf(r.name) !== undefined) return false;
    return (gapsChecked && r.state === "missing_required") || isAsked(r);
  });
  const secretCount = rows.filter((r) => r.sensitive).length;
  const gapsAbove = canWrite && filter === "" && segment === "all";
  const visible = rows.filter(
    (r) =>
      matchesFilter(filter, r.name) &&
      (segment === "all" || r.sensitive) &&
      !(gapsAbove && gaps.includes(r)),
  );
  const authorizedSecrets = rows.filter((r) => r.sensitive && r.server && !r.server.totp && !r.server.oauth).map((r) => r.name);

  // Unknown (loading, refused, or failed with nothing loaded) is not "none".
  const envTargets = targets.known ? targets.items : null;
  const targetsFor = useCallback(
    (items: string[]) =>
      envTargets
        ? envTargets
            .filter((t) => t.state === "active" && items.some((i) => targetCoversItem(t, i)))
            .map((t) => targetLabel(t, connections.items))
        : null,
    [envTargets, connections.items],
  );

  const review = useReviewSave({
    org,
    project: slug,
    environments: [environment],
    drafts,
    serverOf,
    sensitiveOf: (_env, item) => isSensitive(serverByName?.get(item), contract.byName.get(item)),
    targetsOf: (_env, items) => targetsFor(items),
    onSaved: (_envs, saved) => {
      disclosure.maskEnv(envName);
      setTypedAbove(new Set());
      // A value saved exactly as pasted: its source is a copy (ADR-0053).
      const hit = savedPastedValue(pastedRef.current, saved.get(envName));
      if (saved.has(envName)) pastedRef.current = new Map();
      if (hit) toast.info("Pasted values saved", { description: PASTE_SAVED_CHECKLIST });
    },
  });
  // Going back to an app leaves the dashboard: asked here first, so that the
  // browser doesn't ask again.
  const [leaving, setLeaving] = useState<string | null>(null);
  const unsaved = drafts.count > 0 || adding;
  const whatIsUnsaved = drafts.count > 0 ? `You have ${plural(drafts.count, "unsaved change")} in ${envName}.` : `You typed a new setting for ${envName} and did not add it.`;
  useUnsavedGuard(unsaved && leaving === null, whatIsUnsaved);
  useEffect(() => {
    if (!leaving) return;
    const stay = goBack(leaving);
    // Still here after this: the browser was stopped, or the app doesn't answer.
    const timer = setTimeout(() => {
      stay();
      setLeaving(null);
    }, LEAVING_MS);
    return () => clearTimeout(timer);
  }, [leaving]);
  const backToApp = async (address: string) => {
    const go =
      !unsaved ||
      (await confirm({
        title: "Go back without saving?",
        description: `${whatIsUnsaved} Going back now discards what you did not save.`,
        tone: "danger",
        confirmLabel: "Discard and go back",
        cancelLabel: "Keep editing",
      }));
    if (go) setLeaving(address);
  };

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

  const reveal = useCallback(
    async (request: string[] | "all", seeds = false) => {
      if (tailnetOnly) {
        toast.info(`Not shown in ${envName}`, { description: TAILNET_ONLY_GUIDANCE });
        return;
      }
      setBusy((b) => ({ ...b, reveal: true }));
      try {
        const result = await disclosure.reveal(envName, request, seeds);
        if (result.withheld.length > 0) {
          toast.error(`Not shown: ${result.withheld.join(", ")}`, {
            description: "Your access does not include seeing these secrets.",
          });
        }
      } catch (err) {
        toast.error("Could not show the secrets", { description: errorMessage(err) });
      } finally {
        setBusy((b) => ({ ...b, reveal: false }));
      }
    },
    [disclosure, envName, toast, tailnetOnly],
  );

  // ?reveal=1: one audited reveal-all, then the flag leaves the URL. Wait for
  // permissions so callers without secret.reveal never trigger an audited
  // disclosure attempt; in a tailnet-only environment reveal() explains
  // instead of disclosing.
  useEffect(() => {
    if (!revealParam || revealedOnce.current || !values.data || perms.isLoading) return;
    revealedOnce.current = true;
    if (canReveal) void reveal("all");
    setParams(
      (p) => {
        const next = new URLSearchParams(p);
        next.delete("reveal");
        return next;
      },
      { replace: true },
    );
  }, [revealParam, values.data, perms.isLoading, canReveal, reveal, setParams]);

  // Focus follows keyboard moves; the selection scrolls into view.
  useEffect(() => {
    const name = pendingFocus.current;
    if (!name) return;
    pendingFocus.current = null;
    listRef.current?.querySelector<HTMLElement>(`[data-row="${CSS.escape(name)}"]`)?.focus();
  });
  useEffect(() => {
    if (!selected || !values.data) return;
    const el = listRef.current?.querySelector(`[data-row="${CSS.escape(selected)}"]`);
    const r = el?.getBoundingClientRect();
    if (el && r && (r.top < 0 || r.bottom > window.innerHeight)) el.scrollIntoView({ block: "center" });
  }, [selected, values.data]);

  const select = (name: string | null) => {
    setSelected(name);
    if (name) setActive(name);
    setParams(
      (p) => {
        const next = new URLSearchParams(p);
        if (name) next.set("item", name);
        else next.delete("item");
        return next;
      },
      { replace: true },
    );
  };
  const focusRow = (name: string) => {
    setActive(name);
    pendingFocus.current = name;
  };

  const commit = (row: Row, value: string, how: CommitHow) => {
    if (row.sensitive && value === "") {
      // Blind overwrite: an empty secret field means "no change".
    } else if (!row.sensitive && row.server?.source === "self" && value === storedText(row.server)) {
      drafts.setDraft(envName, row.name, null);
    } else {
      drafts.setDraft(envName, row.name, { op: "set", value });
    }
    setEditing(null);
    setTypedAbove((s) => new Set([...s].filter((n) => n !== row.name)));
    const i = visible.findIndex((r) => r.name === row.name);
    if (how === "tab") focusRow(visible[Math.min(visible.length - 1, i + 1)]?.name ?? row.name);
    else if (how === "shift-tab") focusRow(visible[Math.max(0, i - 1)]?.name ?? row.name);
    else if (how === "enter") focusRow(row.name);
    else if (how === "save") {
      focusRow(row.name);
      window.setTimeout(() => review.openReview(), 0);
    }
  };

  const refresh = () => qc.invalidateQueries({ queryKey: keys.effectiveValues(org, slug, envName) });

  const panelActions = (row: Row): PanelActions => ({
    reveal: () => void reveal([row.name], Boolean(row.server?.totp)),
    hide: () => disclosure.toggleLocal(envName, row.name),
    edit: () => {
      if (row.server?.totp) {
        setSeedItem(row.name);
        return;
      }
      // What an OAuth connection is, is changed in its panel.
      if (row.server?.oauth) return;
      // On narrow screens the panel is a modal drawer: close it to edit in the list.
      if (!wide) select(null);
      setActive(row.name);
      setEditing(row.name);
    },
    revert: () => drafts.setDraft(envName, row.name, null),
    remove: () => drafts.setDraft(envName, row.name, { op: "delete" }),
    rotate: () => setRotateItem(row.name),
    changed: () => void refresh(),
    finishRotation: () => {
      setBusy((b) => ({ ...b, finish: true }));
      void api
        .completeRotation(org, slug, envName, row.name)
        .then(async () => {
          setDeadlines((m) => {
            const next = new Map(m);
            next.delete(row.name);
            return next;
          });
          toast.success(`Finished rotating ${row.name}`, { description: "The previous value no longer works." });
          await refresh();
        })
        .catch((err) => toast.error(`Could not finish rotating ${row.name}`, { description: errorMessage(err) }))
        .finally(() => setBusy((b) => ({ ...b, finish: false })));
    },
  });

  const onListKey = (e: React.KeyboardEvent) => {
    if (editing) return;
    const target = e.target as HTMLElement;
    const name = target.getAttribute("data-row");
    if (!name) return;
    const i = visible.findIndex((r) => r.name === name);
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = visible[Math.max(0, Math.min(visible.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)))];
      if (next) {
        focusRow(next.name);
        if (selected) select(next.name);
      }
    } else if (e.key === "Enter") {
      e.preventDefault();
      select(name);
    } else if ((e.key === "e" || e.key === "E") && canWrite) {
      e.preventDefault();
      if (serverByName?.get(name)?.oauth) select(name);
      else if (serverByName?.get(name)?.totp) setSeedItem(name);
      else if (draftKind(drafts.get(envName, name), serverByName?.get(name)) !== "deleted") setEditing(name);
    } else if (e.key === "Escape" && selected) {
      e.preventDefault();
      select(null);
    }
  };

  const discard = () => {
    const saved = drafts.drafts;
    const n = drafts.count;
    drafts.setDrafts(new Map());
    setEditing(null);
    setTypedAbove(new Set());
    toast.undo(`Discarded ${plural(n, "change")}`, () => drafts.setDrafts(saved));
  };

  const takePaste = (text: string) => {
    const parsed = parseDotenv(text);
    if (!parsed || parsed.length < 2) return false;
    setImportRows(parsed);
    return true;
  };
  const existsIn = (_env: string, name: string) => Boolean(serverByName?.get(name) || drafts.drafts.get(envName)?.has(name));
  // Not after a failed refetch, unless a value is being typed in the list.
  const listed = values.isSuccess || (values.data !== undefined && editing !== null);
  const selectedRow = selected ? rows.find((r) => r.name === selected) : undefined;
  const revealedHere = disclosure.revealedEnvs.includes(envName);

  const panel = selectedRow ? (
    (() => {
      const { icon, badges } = panelHeading(selectedRow.sensitive, selectedRow.contract?.type);
      const body = (
        <ItemPanelBody
          org={org}
          project={slug}
          env={environment}
          name={selectedRow.name}
          server={selectedRow.server}
          contract={selectedRow.contract}
          contractStatus={contract.status}
          sensitive={selectedRow.sensitive}
          state={selectedRow.state}
          draft={drafts.get(envName, selectedRow.name)}
          disclosed={disclosure.shown(envName, selectedRow.name)}
          withheld={values.data?.withheld.has(selectedRow.name) ?? false}
          tailnetOnly={tailnetOnly}
          rotationDeadline={deadlines.get(selectedRow.name)}
          targets={envTargets ? envTargets.filter((t) => targetCoversItem(t, selectedRow.name)) : null}
          connections={connections.items}
          busy={busy}
          canWrite={canWrite}
          canReveal={canReveal}
          actions={panelActions(selectedRow)}
        />
      );
      return wide ? (
        <SidePanel
          data-testid="item-panel"
          title={selectedRow.name}
          icon={icon}
          badges={badges}
          onClose={() => select(null)}
          className="sticky top-4"
        >
          {body}
        </SidePanel>
      ) : (
        <Drawer
          open
          data-testid="item-panel"
          onClose={() => select(null)}
          title={
            <span className="inline-flex flex-wrap items-center gap-2">
              <span className="text-muted">{icon}</span>
              <span className="font-mono">{selectedRow.name}</span>
              {badges}
            </span>
          }
        >
          <div className="space-y-6">{body}</div>
        </Drawer>
      );
    })()
  ) : null;

  return (
    <div className="space-y-4">
      <AskedValues
        org={org}
        project={slug}
        env={envName}
        asked={asked}
        has={values.isSuccess ? (name) => serverByName?.has(name) ?? false : undefined}
        unread={values.isError}
        missing={gapsChecked ? rows.filter((r) => r.state === "missing_required").length : undefined}
        canWrite={perms.isLoading ? undefined : perms.known || perms.denied || perms.unsupported ? canWrite : "unknown"}
        onBack={(address) => void backToApp(address)}
        onDismiss={() => setAsked(null)}
      />
      {(gapsAbove || !canWrite) && (
        <MissingValues
          gaps={gaps.map((r) => ({
            name: r.name,
            contract: r.contract,
            sensitive: r.sensitive,
            draft: draftOf(r.name),
            taken: r.server !== undefined,
            extra: r.state !== "missing_required" && isAsked(r),
          }))}
          checked={gapsChecked}
          canWrite={canWrite}
          onChange={(name, value) => {
            setTypedAbove((s) => (s.has(name) ? s : new Set(s).add(name)));
            drafts.setDraft(envName, name, value === null ? null : { op: "set", value });
          }}
          onImport={setImportRows}
          asking={entryLinks && canWrite ? { org, project: slug, env: envName } : undefined}
        />
      )}
      <div className="flex flex-wrap items-center gap-2.5">
        <FilterInput
          className="w-full max-w-sm sm:w-72"
          value={filter}
          onChange={setFilter}
          placeholder="Find a setting…"
          aria-label="Find a setting"
          data-testid="values-filter"
          {...(filter ? { shown: visible.length, total: rows.length } : {})}
          onKeyDown={(e) => {
            if ((e.key === "ArrowDown" || e.key === "Enter") && visible[0]) {
              e.preventDefault();
              focusRow(visible[0].name);
              if (e.key === "Enter") select(visible[0].name);
            }
          }}
        />
        <Segmented
          value={segment}
          onChange={setSegment}
          aria-label="Show"
          options={[
            { value: "all", label: "All", "data-testid": "segment-all" },
            { value: "secrets", label: "Secrets", count: secretCount, "data-testid": "segment-secrets" },
          ]}
        />
        <div className="flex-1" />
        {canReveal &&
          authorizedSecrets.length > 0 &&
          !revealedHere &&
          !tailnetOnly && (
            <Button
              icon={<Eye size={14} />}
              data-testid="reveal-all"
              loading={busy.reveal}
              onClick={() => void reveal("all")}
              title="Requests every secret you may see here. Recorded in the audit log."
            >
              Show all secrets
            </Button>
          )}
      </div>

      {tailnetOnly && (
        <TailnetOnlyNotice org={org} project={project} env={environment} environments={environments} deviceRefused={access.deviceRefused} />
      )}
      {access.readable && access.device && <TailnetReadNote device={access.device} />}
      <DisclosureNotice envs={revealedHere ? [envName] : []} onMaskAll={disclosure.maskAll} />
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

      <div className={cn("grid items-start gap-5", wide && selectedRow ? "grid-cols-[minmax(0,1fr)_440px]" : "grid-cols-1")}>
        <div className="min-w-0 overflow-hidden rounded-xl border border-bd bg-raised">
          <div
            ref={listRef}
            role="listbox"
            aria-label={`${envName} values`}
            data-testid="values-table"
            onKeyDown={onListKey}
          >
            {values.isLoading &&
              [0, 1, 2, 3].map((i) => (
                <div key={i} className="flex h-14 items-center gap-4 border-b border-bd px-5">
                  <Skeleton className="h-4 w-40" />
                  <Skeleton className="h-4 w-28" />
                </div>
              ))}
            {values.isError && (
              <EmptyState title="Values unavailable" description={errorMessage(values.error)} />
            )}
            {listed && rows.length === 0 && (
              <EmptyState
                title="No values yet"
                description={
                  contract.status === "denied"
                    ? "Settings appear here once they have values. You can't see the contract, the list of settings this app needs."
                    : contract.status === "error"
                      ? "Settings appear here once they have values. The contract, the list of settings this app needs, could not be loaded."
                      : canWrite
                        ? "Add a setting below, or paste a whole .env file into it."
                        : "No values have been set in this environment yet."
                }
              />
            )}
            {listed && rows.length > 0 && visible.length === 0 && (
              <p className="px-5 py-8 text-center text-[13px] text-muted">
                {filter ? `No setting matches “${filter}”.` : segment === "secrets" ? "No secrets." : "Nothing is set here yet."}
              </p>
            )}
            {listed && visible.map((row) => (
              <ValueRow
                key={row.name}
                row={row}
                filter={filter}
                draft={drafts.get(envName, row.name)}
                disclosed={disclosure.shown(envName, row.name)}
                isDisclosed={disclosure.isDisclosed(envName, row.name)}
                withheld={values.data?.withheld.has(row.name) ?? false}
                tailnetOnly={tailnetOnly}
                selected={selected === row.name}
                active={active === row.name || (!active && row === visible[0])}
                editing={editing === row.name}
                conflict={review.conflicts.has(`${envName}\u0000${row.name}`)}
                changedAt={row.server?.source === "self" ? changes.data?.[row.name] : undefined}
                now={now}
                canWrite={canWrite}
                canReveal={canReveal}
                onSelect={() => select(row.name)}
                onEdit={() => {
                  setActive(row.name);
                  if (row.server?.oauth) select(row.name);
                  else if (row.server?.totp) setSeedItem(row.name);
                  else setEditing(row.name);
                }}
                onCommit={(value, how) => commit(row, value, how)}
                onCancel={() => {
                  setEditing(null);
                  focusRow(row.name);
                }}
                onEye={() =>
                  disclosure.isDisclosed(envName, row.name)
                    ? disclosure.toggleLocal(envName, row.name)
                    : void reveal([row.name])
                }
              />
            ))}
          </div>
          {canWrite && (
            <div className="border-t border-bd bg-inset/30 px-5 py-3 max-sm:px-4">
              <AddItemForm
                environments={[environment]}
                initialEnv={envName}
                exists={existsIn}
                onAdd={(_env, name, value) => drafts.setDraft(envName, name, { op: "set", value })}
                onPaste={takePaste}
                onPending={setAdding}
              />
              {codesSupported && (
                <Button size="sm" variant="ghost" className="mt-2" icon={<KeyRound size={13} />} data-testid="add-code" onClick={() => setSeedItem("")}>
                  Add a one-time code…
                </Button>
              )}
              {oauthSupported && (
                <Button size="sm" variant="ghost" className="mt-2" icon={<Link2 size={13} />} data-testid="add-oauth" onClick={() => setAddingOAuth(true)}>
                  Add an OAuth connection…
                </Button>
              )}
            </div>
          )}
        </div>
        {panel}
      </div>

      <SaveBar count={drafts.count} envs={[envName]} onDiscard={discard} onReview={review.openReview} />

      <ReviewDialog
        open={review.reviewOpen}
        groups={review.groups}
        saving={review.saving}
        onClose={review.closeReview}
        onSave={() => void review.save()}
      />
      <ImportDialog
        rows={importRows}
        environments={[environment]}
        initialEnv={envName}
        isSensitive={(_env, name) => isSensitive(serverByName?.get(name), contract.byName.get(name))}
        existing={existsIn}
        onClose={() => setImportRows(null)}
        onImport={() => {
          for (const { name, value } of importRows ?? []) {
            drafts.setDraft(envName, name, { op: "set", value });
            pastedRef.current.set(name, value);
          }
          setImportRows(null);
        }}
      />
      {addingOAuth && (
        <OAuthDialog
          open
          org={org}
          project={slug}
          env={envName}
          exists={(name) => existsIn(envName, name)}
          onClose={() => setAddingOAuth(false)}
          onSaved={async (name) => {
            toast.success(`Added ${name}`, { description: "Connect it next." });
            setAddingOAuth(false);
            await refresh();
            select(name);
          }}
        />
      )}
      {seedItem !== null && (
        <SeedDialog
          open
          item={seedItem || undefined}
          project={slug}
          env={envName}
          exists={(name) => existsIn(envName, name)}
          onClose={() => setSeedItem(null)}
          onSave={async (name, otpauth) => {
            const server = serverByName?.get(name);
            await api.setValue(org, slug, envName, name, {
              otpauth,
              ...(server?.source === "self" && server.versionId ? { expectedVersionId: server.versionId } : {}),
            });
            toast.success(seedItem ? `Replaced the seed of ${name}` : `Added ${name}`);
            setSeedItem(null);
            disclosure.maskEnv(envName);
            await refresh();
          }}
        />
      )}
      {rotateItem && (
        <RotateDialog
          open
          seed={Boolean(serverByName?.get(rotateItem)?.totp)}
          item={rotateItem}
          project={slug}
          env={envName}
          defaultGraceSeconds={contract.byName.get(rotateItem)?.rotationGraceSeconds}
          rotationHint={contract.byName.get(rotateItem)?.rotationHint}
          targets={targetsFor([rotateItem])}
          onClose={() => setRotateItem(null)}
          onRotate={async (value, graceSeconds) => {
            const seed = Boolean(serverByName?.get(rotateItem)?.totp);
            const result = await api.beginRotation(org, slug, envName, rotateItem, { ...(seed ? { otpauth: value.trim() } : { value }), graceSeconds });
            if (result.rotationDeadline) {
              setDeadlines((m) => new Map(m).set(rotateItem, result.rotationDeadline as string));
            }
            toast.success(`Rotation of ${rotateItem} started`, { description: "Finish it once consumers use the new value." });
            setRotateItem(null);
            await refresh();
          }}
        />
      )}
    </div>
  );
}

function ValueRow({
  row,
  filter,
  draft,
  disclosed: revealed,
  isDisclosed,
  withheld,
  tailnetOnly,
  selected,
  active,
  editing,
  conflict,
  changedAt,
  now,
  canWrite,
  canReveal,
  onSelect,
  onEdit,
  onCommit,
  onCancel,
  onEye,
}: {
  row: Row;
  filter: string;
  draft: ReturnType<ReturnType<typeof useDrafts>["get"]>;
  disclosed: { value: string } | undefined;
  isDisclosed: boolean;
  withheld: boolean;
  tailnetOnly: boolean;
  selected: boolean;
  active: boolean;
  editing: boolean;
  conflict: boolean;
  /** Last write, deletion or rotation here, when the audit log can say. */
  changedAt: string | undefined;
  now: number;
  canWrite: boolean;
  canReveal: boolean;
  onSelect: () => void;
  onEdit: () => void;
  onCommit: (value: string, how: CommitHow) => void;
  onCancel: () => void;
  onEye: () => void;
}) {
  // Plaintext disclosed before a Tailnet Requirement appeared is never shown.
  const disclosed = tailnetOnly ? undefined : revealed;
  const { name, server, contract, sensitive, state } = row;
  const kind = draftKind(draft, server);
  const flavour = editorKind(sensitive, contract);

  let value: React.ReactNode;
  if (editing) {
    value = (
      <ValueEditor
        kind={flavour.kind}
        options={flavour.kind === "options" ? flavour.options : undefined}
        initial={draft?.op === "set" ? draft.value : (storedText(server) ?? "")}
        placeholder={sensitive ? (server ? "New value (overwrites)" : "Secret value") : undefined}
        aria-label={`${name} value`}
        onCommit={onCommit}
        onCancel={onCancel}
        className="max-w-xl flex-1"
      />
    );
  } else if (draft?.op === "set") {
    value = sensitive ? (
      <SecretMask className="text-fg/80" />
    ) : (
      <span className="min-w-0 truncate font-mono text-[13px] max-sm:whitespace-normal max-sm:break-all" title={draft.value}>
        {draft.value || <em className="text-muted">(empty)</em>}
      </span>
    );
  } else if (draft?.op === "delete") {
    value = (
      <span className="min-w-0 truncate font-mono text-[13px] text-muted line-through decoration-deny/70">
        {sensitive ? "••••••••••" : (storedText(server) ?? "")}
      </span>
    );
  } else if (state === "missing_required") {
    value = (
      <span className="text-[13px] font-medium text-deny">Missing</span>
    );
  } else if (state === "covered_by_default") {
    value = (
      <span className="min-w-0 truncate font-mono text-[13px] text-muted" title="Not set here, so the contract's default applies">
        <span className="text-fg/90">{contract?.defaultValue === "" ? "(empty)" : contract?.defaultValue}</span>{" "}
        <span className="font-sans text-[12.5px]">default</span>
      </span>
    );
  } else if (!server) {
    value = <span className="text-[13px] text-muted">{contract?.required.selector ? "Not needed" : "Not set"}</span>;
  } else if (server.oauth) {
    value = <ConnectionValue label={connectionLabel(server.oauth) ?? ""} />;
  } else if (server.totp) {
    value = disclosed ? (
      <span className="min-w-0 truncate font-mono text-[13px] max-sm:whitespace-normal max-sm:break-all">{disclosed.value}</span>
    ) : (
      <CodeValue label={codeLabel(server) ?? ""} />
    );
  } else if (sensitive) {
    value = disclosed ? (
      <span className="min-w-0 truncate font-mono text-[13px] max-sm:whitespace-normal max-sm:break-all">{disclosed.value}</span>
    ) : (
      <SecretMask />
    );
  } else if (withheld) {
    value = tailnetOnly ? (
      <span className="text-[12.5px] text-muted" title={TAILNET_ONLY_GUIDANCE}>
        Set, shown on the tailnet only
      </span>
    ) : (
      <span className="text-[12.5px] text-muted">Set, hidden from you</span>
    );
  } else {
    value = (
      <span className="min-w-0 truncate font-mono text-[13px] max-sm:whitespace-normal max-sm:break-all" title={server.value ?? ""}>
        {server.value === "" ? <em className="text-muted">(empty)</em> : server.value}
      </span>
    );
  }

  const word = server?.oauth ? "Open" : !draft && (state === "missing_required" || state === "unset_optional") ? "Add" : "Change";
  const copy = !draft && server ? (sensitive ? disclosed?.value : withheld ? undefined : (server.value ?? undefined)) : undefined;

  return (
    <div
      role="option"
      aria-selected={selected}
      data-row={name}
      tabIndex={active ? 0 : -1}
      onClick={(e) => {
        if (!e.currentTarget.contains(e.target as Node)) return;
        if ((e.target as HTMLElement).closest("button, a, input, textarea")) return;
        onSelect();
      }}
      onDoubleClick={(e) => {
        if ((e.target as HTMLElement).closest("button, a, input, textarea")) return;
        if (canWrite && kind !== "deleted") onEdit();
      }}
      className={cn(
        "group relative flex min-h-14 cursor-pointer items-center gap-4 border-b border-bd px-5 py-2.5 outline-none transition-colors last:border-b-0",
        "max-sm:flex-wrap max-sm:gap-x-2 max-sm:gap-y-1 max-sm:px-4",
        "focus-visible:bg-hover/70",
        selected ? "bg-hover" : "hover:bg-hover/50",
        kind === "edited" && "bg-warn/[0.05]",
        kind === "new" && "bg-accent/[0.05]",
        kind === "deleted" && "bg-deny/[0.04]",
        conflict && "shadow-[inset_0_0_0_1.5px_var(--deny)]",
      )}
    >
      {selected && <span aria-hidden="true" className="absolute inset-y-0 left-0 w-[3px] bg-accent" />}
      <span className="flex w-[30%] min-w-0 shrink-0 items-center gap-2 max-sm:w-full" title={contract?.description}>
        <span className="truncate font-mono text-[13px] font-semibold max-sm:whitespace-normal max-sm:break-all">
          <Highlight text={name} needle={filter} />
        </span>
        {sensitive && <Lock size={13} className="shrink-0 text-muted" aria-label="Secret" />}
      </span>
      <span className="flex min-w-0 flex-1 items-center gap-2.5 overflow-hidden max-sm:flex-wrap max-sm:gap-y-0.5">
        {value}
        {!editing && server?.rawValue !== undefined && !draft && <RefHint item={name} expanded={server.value} />}
        {server?.rotating && <RotatingMarker item={name} />}
        {server?.source === "parent" && !draft && (
          <span className="shrink-0 text-[11.5px] text-muted" title="This environment uses the value of the one it is based on">
            inherited
          </span>
        )}
        <DraftMarker kind={kind} />
      </span>
      {changedAt && !editing && (
        <span
          className="hidden shrink-0 text-xs text-muted xl:inline"
          title={formatDateTime(changedAt)}
        >
          changed {timeAgo(changedAt, now)}
        </span>
      )}
      {!editing && (
        <span className="flex shrink-0 items-center gap-1.5">
          {copy !== undefined && copy !== null && <CopyButton value={copy} label={`Copy ${name}`} />}
          {canReveal && sensitive && server && !draft && !tailnetOnly && !server.oauth && (!server.totp || disclosed) && (
            <Button
              size="sm"
              data-testid={`eye-${name}`}
              aria-label={`${disclosed ? "Hide" : "Show"} ${name}`}
              title={disclosed || isDisclosed ? undefined : "Recorded in the audit log"}
              onClick={onEye}
            >
              {disclosed ? "Hide" : "Show"}
            </Button>
          )}
          {canWrite && kind !== "deleted" && (
            <Button size="sm" data-testid={`edit-${name}`} aria-label={`${word} ${name}`} onClick={onEdit}>
              {word}
            </Button>
          )}
        </span>
      )}
    </div>
  );
}
