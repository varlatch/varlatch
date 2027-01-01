// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { BookmarkCheck, BookmarkX, ChevronDown, CircleSlash, Fingerprint, Laptop, MoreVertical, Pencil, PowerOff, ShieldAlert, TimerOff } from "lucide-react";
import { VarlatchApiError, type MyMachine, type MyMachineRemembering, type MyMachineSession, type PendingRenewal } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { displayEmail } from "../../lib/identity";
import { useMeRealtime } from "../../lib/realtime";
import { countdown, formatDateTime, formatMoment, timeAgo, useNow } from "../../lib/time";
import { Badge, Button, Callout, Checkbox, EmptyState, Field, Input, Menu, SectionCard, Skeleton, StatusDot, cn } from "../../components/ui";
import { CopyButton } from "../../components/CodeBlock";
import { Dialog, useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { errorMessage, useCurrentOrg } from "../../shell/Shell";
import { addressChangedText, cappedText, closedText, duration, enableCommand, machinesKey, nameRefusal, passkeyRefusal, promptFailed, rememberText, renewalsKey, secureOrigin } from "../renewal/renewal";
import { PhoneNotificationsCard } from "../renewal/PhoneNotificationsCard";
import { useRenewalDecision } from "../renewal/useRenewalDecision";
import { useSeveralDecisions, type Outcome } from "../renewal/useSeveralDecisions";

/**
 * Your machines (ADR-0082 Decision 1): the machines that can ask their
 * person for more time (ADR-0074), each with its name, its state and what it
 * waits for. Made for a phone first: a waiting request is approved or denied
 * right here, at the exact time it shows. CLI sessions without remote
 * renewal are in the same list, with the command that turns it on.
 *
 * A machine's name, system, address and user agent are its own words: shown
 * as text, never trusted.
 */
export function YourMachinesPage() {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const org = useCurrentOrg();
  const now = useNow();
  useMeRealtime(["credential", "authentication"], [machinesKey, renewalsKey]);
  const list = useQuery({
    queryKey: machinesKey,
    queryFn: () => api.listMyMachines(),
    retry: false,
    refetchInterval: 30_000,
    refetchOnWindowFocus: true,
  });
  const [renaming, setRenaming] = useState<string | null>(null);
  const [remembering, setRemembering] = useState<string | null>(null);

  const changed = () => {
    for (const queryKey of [machinesKey, renewalsKey, ["me-credentials"]]) void qc.invalidateQueries({ queryKey });
  };
  const turnOff = useMutation({
    mutationFn: (m: MyMachine) => api.disableMyCredentialRemoteRenewal(m.credentialId),
    onSuccess: (_, m) => toast.success(`${m.name} can no longer ask`),
    onError: (err, m) => toast.error(`${m.name} can still ask`, { description: errorMessage(err) }),
    onSettled: changed,
  });
  const forget = useMutation({
    mutationFn: (m: MyMachine) => api.forgetMyMachine(m.id),
    onSuccess: (_, m) => toast.success(`${m.name} is no longer remembered`),
    onError: (err, m) => toast.error(`${m.name} is still remembered`, { description: errorMessage(err) }),
    onSettled: changed,
  });
  const revoke = useMutation({
    mutationFn: (m: MyMachine) => api.revokeMyCredential(m.credentialId),
    onSuccess: (_, m) => toast.success(`${m.name} is signed out`),
    onError: (err, m) => toast.error(`Could not sign out ${m.name}`, { description: errorMessage(err) }),
    onSettled: changed,
  });

  // A failed read shows no list: what it would show may no longer hold.
  const machines = list.isError ? undefined : list.data?.machines;
  const sessions = list.isError ? undefined : list.data?.sessions;
  const allowance = list.isError ? undefined : list.data?.remembering;

  // A question about a machine closes when the machine is no longer the one asked about.
  const asked = useRef<{ id: string; credentialId: string; abort: AbortController } | null>(null);
  useEffect(() => {
    const a = asked.current;
    if (a && !machines?.some((m) => m.id === a.id && m.credentialId === a.credentialId)) a.abort.abort();
  }, [machines]);
  useEffect(() => () => asked.current?.abort.abort(), []);
  const ask = async (m: MyMachine, options: Omit<Parameters<typeof confirm>[0], "signal" | "tone">) => {
    const abort = new AbortController();
    asked.current = { id: m.id, credentialId: m.credentialId, abort };
    const ok = await confirm({ ...options, tone: "danger", signal: abort.signal });
    asked.current = null;
    return ok;
  };

  const askTurnOff = async (m: MyMachine) => {
    const live = new Date(m.sessionExpiresAt).getTime() > Date.now();
    const ok = await ask(m, {
      title: `Stop ${m.name} asking?`,
      description: `It can no longer ask you for more time.${m.request ? " Its waiting request closes." : ""} ${live ? `It stays signed in until ${formatMoment(m.sessionExpiresAt)}.` : "It is no longer signed in."} To turn it on again, sign in there and run varlatch session remote-renewal enable.`,
      confirmLabel: "Stop it asking",
    });
    if (ok) turnOff.mutate(m);
  };
  const askRevoke = async (m: MyMachine) => {
    const live = new Date(m.sessionExpiresAt).getTime() > Date.now();
    const ok = await ask(m, {
      title: `Sign out ${m.name}?`,
      description: `${live ? "Commands there stop working at once, and it" : "It"} can no longer ask you for more time.${m.request ? " Its waiting request closes." : ""} You have to sign in there again. It leaves this list.`,
      confirmLabel: "Sign out",
    });
    if (ok) revoke.mutate(m);
  };

  const askForget = async (m: MyMachine) => {
    const ok = await ask(m, {
      title: `Stop remembering ${m.name}?`,
      description: "It stays signed in for now. After that, you may have to go there and sign in again.",
      confirmLabel: "Stop remembering",
    });
    if (ok) forget.mutate(m);
  };

  const waiting = machines?.filter((m) => m.request) ?? [];
  // A computer signed in again: its ended sign-in is the same computer, as the server holds two machines of one name to be.
  const signedIn = new Set(sessions?.map((s) => s.name.toLowerCase()));
  const rest = machines?.filter((m) => !m.request && !(m.state === "sign-in" && !m.remembered && signedIn.has(m.name.toLowerCase()))) ?? [];
  const several = useSeveralDecisions(waiting.map((m) => m.request!.id));
  const together = (several.approvable.size > 1 || several.busy) && secureOrigin();
  const renamed = machines?.find((m) => m.id === renaming);
  const toRemember = machines?.find((m) => m.id === remembering);
  const actions = (m: MyMachine) => (
    <MachineMenu machine={m} onRemember={() => setRemembering(m.id)} onForget={() => void askForget(m)} onRename={() => setRenaming(m.id)} onTurnOff={() => void askTurnOff(m)} onRevoke={() => void askRevoke(m)} />
  );

  const intro = (
    <p className="max-w-2xl text-[13.5px] leading-relaxed text-muted">
      The computers where you signed in with varlatch login. When the time is up, a computer asks here and you decide.{" "}
      {org && (
        <>
          For servers, CI and AI agents, see{" "}
          <Link to={`/o/${org}/access?tab=machines`} className="link" data-testid="access-machines-link">
            Access, Machines
          </Link>
          .
        </>
      )}
    </p>
  );

  return (
    <div className="space-y-6" data-testid="your-machines">
      {waiting.length === 0 && intro}
      {list.isError ? (
        <Callout
          tone="danger"
          icon={<ShieldAlert size={16} />}
          title="Your computers could not be loaded"
          role="alert"
          data-testid="machines-error"
          actions={
            <Button className="max-sm:h-11" loading={list.isFetching} onClick={() => void list.refetch()}>
              Try again
            </Button>
          }
        >
          {errorMessage(list.error)}
        </Callout>
      ) : !machines ? (
        <div className="space-y-3" aria-busy="true" data-testid="machines-loading">
          <Skeleton className="h-20 rounded-xl" />
          <Skeleton className="h-20 rounded-xl" />
        </div>
      ) : (
        <>
          {several.outcome && <SeveralOutcome outcome={several.outcome} />}
          {waiting.length > 0 && (
            <section aria-label="Waiting for you" className="space-y-3" data-testid="machines-waiting">
              <h2 className="flex items-center gap-2 text-[15px] font-semibold">
                <StatusDot tone="warn" className="animate-pulse" />
                Waiting for you
              </h2>
              {together && (
                <p className="text-[13px] text-muted" data-testid="several-hint">
                  Tick the ones you expect. One passkey check approves them all.
                </p>
              )}
              <div className={cn("grid gap-3", waiting.length > 1 && "xl:grid-cols-2")}>
                {waiting.map((m) => (
                  <WaitingMachine
                    key={m.request!.id}
                    machine={m}
                    request={m.request!}
                    actions={actions(m)}
                    ticked={several.chosen.has(m.request!.id)}
                    onTick={together && several.approvable.has(m.request!.id) ? (on) => several.tick(m.request!.id, on) : undefined}
                    locked={several.busy}
                  />
                ))}
              </div>
              {several.error && (
                <p className="text-[13px] text-deny" role="alert" data-testid="several-failed">
                  {several.error}
                </p>
              )}
              {together && (
                <div className="sticky bottom-3 z-10 rounded-2xl border border-bd bg-raised p-3 shadow-pop" data-testid="several-bar">
                  <Button variant="primary" size="lg" className="w-full max-sm:h-12" icon={<Fingerprint size={18} />} loading={several.busy} disabled={several.busy || several.chosen.size === 0} data-testid="several-approve" onClick={() => void several.approve()}>
                    {several.chosen.size === 0 ? "Tick a computer first" : `Approve ${several.chosen.size} ${several.chosen.size === 1 ? "computer" : "computers"} with passkey`}
                  </Button>
                </div>
              )}
            </section>
          )}
          {waiting.length > 0 && intro}

          {rest.length + (sessions?.length ?? 0) > 0 && (
            <SectionCard title={waiting.length > 0 ? "Your other computers" : "My computers"} data-testid="machines-list">
              <ul>
                {rest.map((m) => (
                  <MachineRow key={m.id} machine={m} now={now} actions={actions(m)} onRename={() => setRenaming(m.id)} onRemember={() => setRemembering(m.id)} remembering={allowance} />
                ))}
                {sessions?.map((s) => (
                  <SessionRow key={s.credentialId} session={s} now={now} />
                ))}
              </ul>
            </SectionCard>
          )}

          {machines.length === 0 && !sessions?.length && (
            <div className="rounded-xl border border-bd bg-raised" data-testid="machines-empty">
              <EmptyState className="max-sm:px-4 max-sm:py-10" icon={<Laptop size={22} />} title="No computers yet" description="Run this on a computer to sign in there. It then shows up here." />
              <div className="-mt-6 flex justify-center px-4 pb-8 sm:px-6 sm:pb-10">
                <Command value={`varlatch login --server ${location.origin}`} />
              </div>
            </div>
          )}
        </>
      )}

      <PhoneNotificationsCard />

      {renamed && <RenameDialog key={renamed.id} machine={renamed} onClose={() => setRenaming(null)} onRenamed={changed} />}
      {toRemember && allowance && <RememberDialog key={toRemember.id} machine={toRemember} allowance={allowance} onClose={() => setRemembering(null)} onRemembered={changed} />}
    </div>
  );
}

function MachineMenu({
  machine: m,
  onRemember,
  onForget,
  onRename,
  onTurnOff,
  onRevoke,
}: { machine: MyMachine; onRemember: () => void; onForget: () => void; onRename: () => void; onTurnOff: () => void; onRevoke: () => void }) {
  return (
    <Menu
      label={`Actions for ${m.name}`}
      data-testid={`machine-menu-${m.id}`}
      buttonClassName="size-11 justify-center sm:size-9"
      width="w-56 max-sm:[&_[role=menuitem]]:min-h-11"
      items={[
        { label: "Rename…", icon: <Pencil size={15} />, onSelect: onRename, "data-testid": `machine-rename-${m.id}` },
        ...(m.remembered
          ? [{ label: "Stop remembering…", icon: <BookmarkX size={15} />, onSelect: onForget, "data-testid": `machine-forget-${m.id}` }]
          : canRemember(m)
            ? [{ label: "Remember…", icon: <BookmarkCheck size={15} />, onSelect: onRemember, "data-testid": `machine-remember-${m.id}` }]
            : []),
        ...(m.rule === "disabled"
          ? []
          : [{ label: "Stop it asking…", icon: <PowerOff size={15} />, onSelect: onTurnOff, "data-testid": `machine-off-${m.id}` }]),
        { label: "Sign out…", icon: <CircleSlash size={15} />, danger: true, separatorBefore: true, onSelect: onRevoke, "data-testid": `machine-revoke-${m.id}` },
      ]}
    >
      <MoreVertical size={18} />
    </Menu>
  );
}

/** Remembering is offered when it works now, or after one more sign-in there, which the dialog then says. */
const canRemember = (m: MyMachine) => !m.remembered && (m.rememberRule === null || m.rememberRule === "one-key");

const STATES = {
  waiting: { label: "Waiting for you", dot: "warn", tile: "border-warn/40 bg-warn/10 text-warn" },
  "signed-in": { label: "Signed in", dot: "ok", tile: "border-accent/30 bg-accent/10 text-accent" },
  "can-ask": { label: "Can ask", dot: "muted", tile: "border-bd bg-inset text-fg" },
  "sign-in": { label: "Signed out", dot: "muted", tile: "border-bd bg-inset text-subtle" },
} as const;

function Tile({ state }: { state: MyMachine["state"] }) {
  return (
    <span className={cn("flex size-11 shrink-0 items-center justify-center rounded-xl border", STATES[state].tile)} aria-hidden="true">
      <Laptop size={20} />
    </span>
  );
}

/** What a machine that is not waiting may do next, in one line. */
function nextLine(m: MyMachine, now: number): string {
  const live = new Date(m.sessionExpiresAt).getTime() > now;
  if (live) {
    const until = `Until ${formatMoment(m.sessionExpiresAt, now)}`;
    if (!m.pickedUp) return `${until}. Approved; it gets the extra time when it next connects`;
    if (m.rule === "disabled") return `${until}, then it needs a sign-in: you turned asking off`;
    if (m.rule === "blocked") return `${until}, then it needs a sign-in: an admin turned this off for everyone`;
    // A chain's last session ends with the chain, after its last chance to ask.
    const last = m.askUntil !== null && m.askUntil < m.sessionExpiresAt;
    if (m.rule === "chain-cap" || last) return `${until}, then it needs a sign-in: it has had all the time allowed`;
    return m.rule ? `${until}, then it needs a sign-in` : `${until}, then it can ask you`;
  }
  const ended = `Signed out ${timeAgo(m.sessionExpiresAt, now)}`;
  if (m.askUntil && new Date(m.askUntil).getTime() > now) return `${ended}. It can ask until ${formatMoment(m.askUntil, now)}`;
  switch (m.rule) {
    case "disabled":
      return `${ended}. You turned asking off`;
    case "blocked":
      return `${ended}. An admin turned this off for everyone`;
    case "chain-cap":
      return `${ended}. It has had all the time allowed`;
    case "not-activated":
      return `${ended}. It never used the time you gave`;
    default:
      return ended;
  }
}

function MachineRow({
  machine: m,
  now,
  actions,
  onRename,
  onRemember,
  remembering,
}: {
  machine: MyMachine;
  now: number;
  actions: React.ReactNode;
  onRename: () => void;
  onRemember: () => void;
  remembering: MyMachineRemembering | undefined;
}) {
  const state = STATES[m.state];
  return (
    <li
      data-machine={m.id}
      data-state={m.state}
      className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-3 border-b border-bd py-3.5 pl-4 pr-2 last:border-b-0 sm:gap-x-4 sm:pl-5 sm:pr-4"
    >
      <div className="self-start sm:self-center">
        <Tile state={m.state} />
      </div>
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
          <span className={cn("min-w-0 text-[15px] font-semibold leading-snug [overflow-wrap:anywhere]", m.state === "sign-in" && "text-muted")} data-testid="machine-name">
            {m.name}
          </span>
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-muted" data-testid="machine-state">
            <StatusDot tone={state.dot} className="size-1.5" />
            {state.label}
          </span>
          {m.remembered && remembering?.allowed && (
            <Badge tone="accent" data-testid={`machine-remembered-${m.id}`}>
              Remembered
            </Badge>
          )}
        </div>
        <p className="mt-0.5 text-[13px] leading-snug text-muted" title={formatDateTime(m.sessionExpiresAt)} data-testid="machine-next">
          {nextLine(m, now)}.
        </p>
        <p className="mt-0.5 text-xs text-subtle">
          {m.system ? `${m.system} · ` : ""}
          {m.lastUsedAt ? `last used ${timeAgo(m.lastUsedAt, now)}` : "not used yet"}
          {!m.named && (
            <>
              {" · "}
              <button type="button" className="link cursor-pointer font-medium max-sm:-my-3 max-sm:py-3" onClick={onRename} data-testid={`machine-name-it-${m.id}`}>
                Give it a name
              </button>
            </>
          )}
          {!m.remembered && m.rememberRule === null && (
            <>
              {" · "}
              <button type="button" className="link cursor-pointer font-medium max-sm:-my-3 max-sm:py-3" onClick={onRemember} data-testid={`machine-remember-it-${m.id}`}>
                Remember it
              </button>
            </>
          )}
        </p>
      </div>
      <div className="self-start sm:self-center">{actions}</div>
    </li>
  );
}

/**
 * A machine that waits for its person. The time approving gives is the one
 * the server renders for this request, and approving signs exactly that.
 */
function WaitingMachine({
  machine: m,
  request,
  actions,
  ticked,
  onTick,
  locked,
}: {
  machine: MyMachine;
  request: PendingRenewal;
  actions: React.ReactNode;
  ticked: boolean;
  /** Given when several wait: this one is then ticked, and one button below approves them all. */
  onTick: ((on: boolean) => void) | undefined;
  /** Several are being approved. */
  locked: boolean;
}) {
  const now = useNow(1000);
  const { loaded, busy, error, notice, approve, deny } = useRenewalDecision(request.id);
  const page = loaded.isError ? undefined : loaded.data;
  const closed = page ? closedText(page, now) : null;
  const left = new Date(request.expiresAt).getTime() - now;
  return (
    <article
      data-machine={m.id}
      data-state="waiting"
      data-testid={`waiting-${request.id}`}
      aria-label={`${m.name} asks for more time`}
      className="flex flex-col overflow-hidden rounded-2xl border border-warn/40 bg-raised"
    >
      <div className="h-1 bg-warn/15" aria-hidden="true">
        <div className="h-full bg-warn transition-[width] duration-1000 ease-linear" style={{ width: `${Math.max(0, Math.min(100, left / 6_000))}%` }} />
      </div>
      <div className="flex flex-1 flex-col px-4 pb-4 pt-3.5 sm:px-5 sm:pb-5">
        <div className="flex items-start gap-3">
          <Tile state="waiting" />
          <div className="min-w-0 flex-1">
            <h3 className="text-[17px] font-semibold leading-snug [overflow-wrap:anywhere]" data-testid="machine-name">
              {m.name}
            </h3>
            <p className="mt-0.5 text-[13px] text-muted">
              asks for more time · <span className="whitespace-nowrap tabular-nums">{left > 0 ? `${countdown(request.expiresAt, now)} left` : "time is up"}</span>
            </p>
          </div>
          <div className="-mr-2 -mt-0.5">{actions}</div>
        </div>

        {loaded.isLoading ? (
          <Skeleton className="mt-4 h-24 rounded-xl" />
        ) : !page ? (
          <Callout tone="danger" className="mt-4" role="alert" title="This request could not be loaded" data-testid="waiting-error">
            {loaded.error instanceof VarlatchApiError && loaded.error.code === "RESOURCE_NOT_FOUND" ? "It is no longer there." : errorMessage(loaded.error)}
          </Callout>
        ) : closed ? (
          <Callout tone={page.request.status === "approved" ? "success" : "neutral"} className="mt-4" title={closed.title} role="status" data-testid="waiting-closed">
            {closed.body}
          </Callout>
        ) : (
          <>
            {page.capped ? (
              <Callout tone="warn" icon={<TimerOff size={16} />} className="mt-4" title="It has had all the time allowed" data-testid="waiting-capped">
                {cappedText(page, now)}
              </Callout>
            ) : (
              <div className="mt-4 rounded-xl bg-inset px-4 py-3" data-testid="waiting-quote">
                <p className="text-xs text-muted">Approving signs it in until</p>
                <p className="mt-0.5 text-xl font-semibold tracking-[-0.01em] tabular-nums" title={formatDateTime(page.quotedExpiresAt)}>
                  {formatMoment(page.quotedExpiresAt, now)}
                </p>
                <p className="mt-0.5 text-xs text-muted">
                  {duration(Math.max(60, Math.round((new Date(page.quotedExpiresAt).getTime() - now) / 1000)))} from now
                </p>
                {page.shortensSource && (
                  <p className="mt-1.5 text-xs text-muted" data-testid="waiting-shortens">
                    That is less time than it has now: it is signed in until {formatMoment(page.sourceExpiresAt, now)}.
                  </p>
                )}
              </div>
            )}
            {page.addressChanged && (
              <p className="mt-2 text-[13px] text-muted" data-testid="waiting-address-changed">
                {addressChangedText}
              </p>
            )}
            <details className="group mt-2">
              <summary className="flex min-h-9 cursor-pointer list-none items-center gap-1.5 text-[13px] text-muted hover:text-fg max-sm:min-h-11 [&::-webkit-details-marker]:hidden">
                <span className="min-w-0 truncate">Asked {timeAgo(request.requestedAt, now)} from {page.requesterIp ?? "an unknown address"}</span>
                <ChevronDown size={14} className="shrink-0 transition-transform group-open:rotate-180" aria-hidden="true" />
              </summary>
              <dl className="space-y-1.5 pb-2 text-[13px]">
                <Detail label="Account" value={displayEmail(page.email) ?? "your account"} />
                <Detail label="On" value={page.dashboardUrl ?? location.origin} />
                <Detail label="Client" value={page.client ?? "not given"} />
                <Detail label="User agent" value={page.requesterUserAgent ?? "not given"} />
              </dl>
              <p className="pb-2 text-xs text-muted">The address and user agent are what the request came with; they are no proof of which computer sent it.</p>
            </details>
            {notice && (
              <p className="mt-1 text-[13px] text-warn" role="status" data-testid="waiting-notice">
                {notice}
              </p>
            )}
            {error && (
              <p className="mt-1 text-[13px] text-deny" role="alert" data-testid="waiting-failed">
                {error}
              </p>
            )}
            <div className="mt-auto pt-3">
              {!secureOrigin() ? (
                <Callout tone="danger" icon={<ShieldAlert size={16} />} title="Approving needs HTTPS">
                  Open this address with https://.
                </Callout>
              ) : page.capped ? (
                <Button variant="primary" size="lg" className="w-full max-sm:h-12" loading={busy === "approve"} disabled={busy !== null} data-testid={`waiting-close-${request.id}`} onClick={() => void approve(page)}>
                  Close the request
                </Button>
              ) : (
                <>
                  <div className="flex gap-2">
                    {onTick ? (
                      <Checkbox
                        className="min-w-0 flex-1 !items-center rounded-lg max-sm:min-h-12 border border-bd px-3.5 font-medium has-[:checked]:border-accent has-[:checked]:bg-accent/10 [&>input]:!mt-0 [&>input]:!size-5"
                        checked={ticked}
                        disabled={locked || busy !== null}
                        onChange={onTick}
                        label="Approve this one"
                        data-testid={`waiting-tick-${request.id}`}
                      />
                    ) : (
                      <Button
                        variant="primary"
                        size="lg"
                        className="min-w-0 flex-1 max-sm:h-12 max-[359px]:px-2 max-[359px]:[&>svg]:hidden"
                        icon={<Fingerprint size={18} />}
                        loading={busy === "approve"}
                        disabled={busy !== null || locked}
                        data-testid={`waiting-approve-${request.id}`}
                        onClick={() => void approve(page)}
                      >
                        Approve with passkey
                      </Button>
                    )}
                    <Button variant="danger" size="lg" className="max-sm:h-12" loading={busy === "deny"} disabled={busy !== null || locked} data-testid={`waiting-deny-${request.id}`} onClick={() => void deny()}>
                      Deny
                    </Button>
                  </div>
                  {!onTick && <p className="mt-2.5 text-xs text-muted">Approve only if you expect this computer to ask.</p>}
                </>
              )}
            </div>
          </>
        )}
      </div>
    </article>
  );
}

/** What approving several did, for as long as the page is open: the cards it was about may be gone. */
function SeveralOutcome({ outcome: { approved, not } }: { outcome: Outcome }) {
  return (
    <Callout
      tone={not.length ? "warn" : "success"}
      role="status"
      title={approved.length ? `Approved: ${approved.join(", ")}` : "Nothing was approved"}
      data-testid="several-outcome"
    >
      {not.length ? (
        <ul className="space-y-1">
          {not.map((line) => (
            <li key={line} className="[overflow-wrap:anywhere]">
              Not approved: {line}
            </li>
          ))}
        </ul>
      ) : (
        "They are signed in again the next time they connect."
      )}
    </Callout>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex gap-3">
      <dt className="w-20 shrink-0 text-muted">{label}</dt>
      <dd className="min-w-0 font-mono text-[12.5px] [overflow-wrap:anywhere]" data-untrusted="">
        {value}
      </dd>
    </div>
  );
}

/** A command, whole: it wraps on a phone, where a cut one could not be read. */
function Command({ value }: { value: string }) {
  return (
    <span className="flex min-w-0 items-center gap-1 rounded-lg border border-bd bg-inset py-1 pl-3 pr-1 text-left font-mono text-[12.5px] leading-5">
      <span className="min-w-0 flex-1 py-1 [overflow-wrap:anywhere]">{value}</span>
      <CopyButton value={value} label="Copy the command" className="max-sm:size-11" />
    </span>
  );
}

/** What a session without a name of its own is called by the server: the client's label. Signed in with a CLI before 0.76.1. */
const unnamed = (s: MyMachineSession) => /^varlatch (CLI|MCP) /.test(s.name);

/** A computer that is signed in but cannot ask: the same row as the others, with what turns asking on. */
function SessionRow({ session: s, now }: { session: MyMachineSession; now: number }) {
  const [open, setOpen] = useState(false);
  return (
    <li data-credential={s.credentialId} data-state="cannot-ask" className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 border-b border-bd py-3.5 pl-4 pr-4 last:border-b-0 sm:gap-x-4 sm:px-5">
      <Tile state="signed-in" />
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
          <span className="min-w-0 text-[15px] font-semibold leading-snug [overflow-wrap:anywhere]" data-testid="session-name">
            {unnamed(s) ? `A ${s.system ?? "different"} computer` : s.name}
          </span>
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-muted">
            <StatusDot tone={STATES["signed-in"].dot} className="size-1.5" />
            {STATES["signed-in"].label}
          </span>
        </div>
        <p className="mt-0.5 text-[13px] leading-snug text-muted">{s.expiresAt ? `Until ${formatMoment(s.expiresAt, now)}, then it needs a sign-in.` : "It can't ask you for more time yet."}</p>
        <p className="mt-0.5 text-xs text-subtle">
          {s.system && !unnamed(s) && `${s.system} · `}
          {s.lastUsedAt ? `last used ${timeAgo(s.lastUsedAt, now)}` : `signed in ${timeAgo(s.createdAt, now)}`}
          {unnamed(s) && " · update Varlatch there and sign in again to see its name"}
        </p>
        {open ? (
          <div className="mt-3 space-y-1.5" data-testid={`session-command-${s.credentialId}`}>
            <p className="text-[13px] text-muted">
              Run this on {unnamed(s) ? "that computer" : <strong className="font-medium text-fg [overflow-wrap:anywhere]">{s.name}</strong>}, then confirm with your passkey:
            </p>
            <Command value={enableCommand()} />
            <p className="text-xs text-subtle">It lasts until the next varlatch login there.</p>
          </div>
        ) : (
          <Button className="mt-2.5 max-sm:h-11" onClick={() => setOpen(true)} data-testid={`session-allow-${s.credentialId}`}>
            Let it ask for more time
          </Button>
        )}
      </div>
    </li>
  );
}

/** Remembering a machine (ADR-0082 Decision 2): what it means, and one passkey. */
function RememberDialog({ machine: m, allowance, onClose, onRemembered }: { machine: MyMachine; allowance: MyMachineRemembering; onClose: () => void; onRemembered: () => void }) {
  const { api } = useSession();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const remember = async () => {
    setBusy(true);
    setError(null);
    try {
      const { publicKey } = await api.startRememberMyMachine(m.id);
      let assertion: unknown;
      try {
        assertion = await startAuthentication({ optionsJSON: publicKey as unknown as PublicKeyCredentialRequestOptionsJSON });
      } catch (err) {
        setError(`${promptFailed(err)} Nothing changed.`);
        return;
      }
      await api.rememberMyMachine(m.id, assertion);
      toast.success(`${m.name} is remembered`);
      onRemembered();
      onClose();
    } catch (err) {
      setError(`${passkeyRefusal(err) ?? `${errorMessage(err)}.`} Nothing changed.`);
      onRemembered();
    } finally {
      setBusy(false);
    }
  };
  const older = m.rememberRule === "one-key";
  return (
    <Dialog
      open
      onClose={onClose}
      size="sm"
      title={`Remember ${m.name}?`}
      data-testid="remember-machine"
      footer={
        <>
          <Button variant="secondary" className="max-sm:h-12" onClick={onClose}>
            {older ? "Close" : "Not now"}
          </Button>
          {!older && (
            <Button variant="primary" className="max-sm:h-12" icon={<Fingerprint size={16} />} loading={busy} disabled={busy || !secureOrigin()} onClick={() => void remember()} data-testid="remember-confirm">
              Remember with passkey
            </Button>
          )}
        </>
      }
    >
      {older ? (
        <div className="space-y-3 text-sm" data-testid="remember-older">
          <p>This computer needs a fresh start first. Do this there, once:</p>
          <ol className="list-decimal space-y-2 pl-5">
            <li>
              Sign in: <code className="[overflow-wrap:anywhere] font-mono text-[12.5px]">varlatch login --server {location.origin}</code>
            </li>
            <li>
              Turn asking on again: <code className="[overflow-wrap:anywhere] font-mono text-[12.5px]">{enableCommand()}</code>
            </li>
          </ol>
          <p>Then tick “Remember this computer” on the page that opens.</p>
        </div>
      ) : (
        <div className="space-y-3 text-sm">
          <p data-testid="remember-text">{rememberText(allowance.periodSeconds)}</p>
          <p className="text-muted">Only for a computer that is yours. If you lose it, sign it out here.</p>
          {error && (
            <p className="text-[13px] text-deny" role="alert" data-testid="remember-error">
              {error}
            </p>
          )}
        </div>
      )}
    </Dialog>
  );
}

function RenameDialog({ machine: m, onClose, onRenamed }: { machine: MyMachine; onClose: () => void; onRenamed: () => void }) {
  const { api } = useSession();
  const [name, setName] = useState(m.name);
  const rename = useMutation({
    mutationFn: () => api.renameMyMachine(m.id, name),
    onSuccess: () => {
      onRenamed();
      onClose();
    },
  });
  const ready = name.trim() !== "" && !rename.isPending;
  const submit = () => {
    if (!ready) return;
    if (m.named && name === m.name) onClose();
    else rename.mutate();
  };
  return (
    <Dialog
      open
      onClose={onClose}
      size="sm"
      title={`Rename ${m.name}`}
      data-testid="rename-machine"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={rename.isPending} disabled={!ready} onClick={submit} data-testid="rename-save">
            Save
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Field
          label="Name"
          htmlFor="rename-name"
          helpId="rename-help"
          error={rename.error ? (nameRefusal(rename.error) ?? errorMessage(rename.error)) : undefined}
          hint="You see this name when it asks for more time."
        >
          <Input
            id="rename-name"
            data-autofocus
            data-testid="rename-input"
            className="h-11 w-full text-base sm:h-9 sm:text-sm"
            value={name}
            maxLength={64}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            invalid={Boolean(rename.error)}
            aria-describedby="rename-help"
            onChange={(e) => {
              setName(e.target.value);
              rename.reset();
            }}
          />
        </Field>
      </form>
    </Dialog>
  );
}
