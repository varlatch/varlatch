// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, CircleSlash, Fingerprint, Laptop, MoreVertical, Pencil, PowerOff, ShieldAlert, Terminal, TimerOff } from "lucide-react";
import { VarlatchApiError, type MyMachine, type MyMachineSession, type PendingRenewal } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { displayEmail } from "../../lib/identity";
import { useMeRealtime } from "../../lib/realtime";
import { countdown, formatDateTime, formatMoment, timeAgo, useNow } from "../../lib/time";
import { Button, Callout, EmptyState, Field, Input, Menu, SectionCard, Skeleton, StatusDot, cn } from "../../components/ui";
import { CopyButton } from "../../components/CodeBlock";
import { Dialog, useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { errorMessage, useCurrentOrg } from "../../shell/Shell";
import { cappedText, closedText, duration, enableCommand, machinesKey, nameRefusal, renewalsKey, secureOrigin } from "../renewal/renewal";
import { useRenewalDecision } from "../renewal/useRenewalDecision";

/**
 * Your machines (ADR-0082 Decision 1): the machines that can ask their
 * person for more time (ADR-0074), each with its name, its state and what it
 * waits for. Made for a phone first: a waiting request is approved or denied
 * right here, at the exact time it shows. CLI sessions without remote
 * renewal follow, with the command that turns it on.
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

  const changed = () => {
    for (const queryKey of [machinesKey, renewalsKey, ["me-credentials"]]) void qc.invalidateQueries({ queryKey });
  };
  const turnOff = useMutation({
    mutationFn: (m: MyMachine) => api.disableMyCredentialRemoteRenewal(m.credentialId),
    onSuccess: (_, m) => toast.success(`${m.name} can no longer ask`),
    onError: (err, m) => toast.error(`Could not turn off ${m.name}`, { description: errorMessage(err) }),
    onSettled: changed,
  });
  const revoke = useMutation({
    mutationFn: (m: MyMachine) => api.revokeMyCredential(m.credentialId),
    onSuccess: (_, m) => toast.success(`${m.name} is signed out`),
    onError: (err, m) => toast.error(`Could not revoke ${m.name}`, { description: errorMessage(err) }),
    onSettled: changed,
  });

  // A failed read shows no list: what it would show may no longer hold.
  const machines = list.isError ? undefined : list.data?.machines;
  const sessions = list.isError ? undefined : list.data?.sessions;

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
      title: `Turn off ${m.name}?`,
      description: `It can no longer ask you for more time.${m.request ? " Its waiting request closes." : ""} ${live ? `Its session runs until ${formatMoment(m.sessionExpiresAt)}.` : "Its session has already ended."} To turn it on again, sign in at the machine and enable remote renewal there.`,
      confirmLabel: "Turn off",
    });
    if (ok) turnOff.mutate(m);
  };
  const askRevoke = async (m: MyMachine) => {
    const live = new Date(m.sessionExpiresAt).getTime() > Date.now();
    const ok = await ask(m, {
      title: `Revoke ${m.name}?`,
      description: `${live ? "Its session ends now, and it" : "It"} can no longer ask you for more time.${m.request ? " Its waiting request closes." : ""} Someone has to sign in at the machine again. It leaves this list.`,
      confirmLabel: "Revoke",
    });
    if (ok) revoke.mutate(m);
  };

  const waiting = machines?.filter((m) => m.request) ?? [];
  const rest = machines?.filter((m) => !m.request) ?? [];
  const renamed = machines?.find((m) => m.id === renaming);
  const actions = (m: MyMachine) => (
    <MachineMenu machine={m} onRename={() => setRenaming(m.id)} onTurnOff={() => void askTurnOff(m)} onRevoke={() => void askRevoke(m)} />
  );

  const intro = (
    <p className="max-w-2xl text-[13.5px] leading-relaxed text-muted">
      The machines you sign in at yourself. When a session runs out, the machine asks here and you decide.{" "}
      {org && (
        <>
          For CI, servers and agents that work unattended, see{" "}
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
          {waiting.length > 0 && (
            <section aria-label="Waiting for you" className="space-y-3" data-testid="machines-waiting">
              <h2 className="flex items-center gap-2 text-[15px] font-semibold">
                <StatusDot tone="warn" className="animate-pulse" />
                Waiting for you
              </h2>
              <div className={cn("grid gap-3", waiting.length > 1 && "xl:grid-cols-2")}>
                {waiting.map((m) => (
                  <WaitingMachine key={m.request!.id} machine={m} request={m.request!} actions={actions(m)} />
                ))}
              </div>
            </section>
          )}
          {waiting.length > 0 && intro}

          {rest.length > 0 && (
            <SectionCard title={waiting.length > 0 ? "Your other computers" : "My computers"} data-testid="machines-list">
              <ul>
                {rest.map((m) => (
                  <MachineRow key={m.id} machine={m} now={now} actions={actions(m)} onRename={() => setRenaming(m.id)} />
                ))}
              </ul>
            </SectionCard>
          )}

          {machines.length === 0 && (
            <div className="rounded-xl border border-bd bg-raised" data-testid="machines-empty">
              <EmptyState
                className="max-sm:px-4 max-sm:py-10"
                icon={<Laptop size={22} />}
                title="No computer can ask you yet"
                description="Turn on remote renewal at a machine you are signed in at, then confirm it with your passkey. From then on you can give it more time from your phone."
                />
              <div className="-mt-6 flex justify-center px-4 pb-8 sm:px-6 sm:pb-10">
                <EnableCommand />
              </div>
            </div>
          )}

          {sessions && sessions.length > 0 && <OtherSessions sessions={sessions} now={now} />}
        </>
      )}

      {renamed && <RenameDialog key={renamed.id} machine={renamed} onClose={() => setRenaming(null)} onRenamed={changed} />}
    </div>
  );
}

function MachineMenu({ machine: m, onRename, onTurnOff, onRevoke }: { machine: MyMachine; onRename: () => void; onTurnOff: () => void; onRevoke: () => void }) {
  return (
    <Menu
      label={`Actions for ${m.name}`}
      data-testid={`machine-menu-${m.id}`}
      buttonClassName="size-11 justify-center sm:size-9"
      width="w-56 max-sm:[&_[role=menuitem]]:min-h-11"
      items={[
        { label: "Rename…", icon: <Pencil size={15} />, onSelect: onRename, "data-testid": `machine-rename-${m.id}` },
        ...(m.rule === "disabled"
          ? []
          : [{ label: "Turn off…", icon: <PowerOff size={15} />, onSelect: onTurnOff, "data-testid": `machine-off-${m.id}` }]),
        { label: "Revoke…", icon: <CircleSlash size={15} />, danger: true, separatorBefore: true, onSelect: onRevoke, "data-testid": `machine-revoke-${m.id}` },
      ]}
    >
      <MoreVertical size={18} />
    </Menu>
  );
}

const STATES = {
  waiting: { label: "Waiting for you", dot: "warn", tile: "border-warn/40 bg-warn/10 text-warn" },
  "signed-in": { label: "Signed in", dot: "ok", tile: "border-accent/30 bg-accent/10 text-accent" },
  "can-ask": { label: "Can ask", dot: "muted", tile: "border-bd bg-inset text-fg" },
  "sign-in": { label: "Sign in at the machine", dot: "muted", tile: "border-bd bg-inset text-subtle" },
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
    if (!m.pickedUp) return `${until}. Approved; it switches to the new session when it next connects`;
    if (m.rule === "disabled") return `${until}, then it needs a sign-in: you turned asking off`;
    if (m.rule === "blocked") return `${until}, then it needs a sign-in: an admin has blocked remote renewal`;
    // A chain's last session ends with the chain, after its last chance to ask.
    const last = m.askUntil !== null && m.askUntil < m.sessionExpiresAt;
    if (m.rule === "chain-cap" || last) return `${until}, then it needs a sign-in: it has been renewed for as long as allowed`;
    return m.rule ? `${until}, then it needs a sign-in` : `${until}, then it can ask you`;
  }
  const ended = `Session ended ${timeAgo(m.sessionExpiresAt, now)}`;
  if (m.askUntil && new Date(m.askUntil).getTime() > now) return `${ended}. It can ask until ${formatMoment(m.askUntil, now)}`;
  switch (m.rule) {
    case "disabled":
      return `${ended}. You turned asking off`;
    case "blocked":
      return `${ended}. An admin has blocked remote renewal`;
    case "chain-cap":
      return `${ended}. It has been renewed for as long as allowed`;
    case "not-activated":
      return `${ended}. It never used the session you approved`;
    default:
      return ended;
  }
}

function MachineRow({ machine: m, now, actions, onRename }: { machine: MyMachine; now: number; actions: React.ReactNode; onRename: () => void }) {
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
function WaitingMachine({ machine: m, request, actions }: { machine: MyMachine; request: PendingRenewal; actions: React.ReactNode }) {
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
              <Callout tone="warn" icon={<TimerOff size={16} />} className="mt-4" title="No more renewals for this machine" data-testid="waiting-capped">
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
                  {page.shortensSource && `, sooner than its current session (${formatMoment(page.sourceExpiresAt, now)})`}
                </p>
              </div>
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
              <p className="pb-2 text-xs text-muted">The address and user agent are what the request came with; they are not proof of which machine sent it.</p>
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
                    <Button
                      variant="primary"
                      size="lg"
                      className="min-w-0 flex-1 max-sm:h-12 max-[359px]:px-2 max-[359px]:[&>svg]:hidden"
                      icon={<Fingerprint size={18} />}
                      loading={busy === "approve"}
                      disabled={busy !== null}
                      data-testid={`waiting-approve-${request.id}`}
                      onClick={() => void approve(page)}
                    >
                      Approve with passkey
                    </Button>
                    <Button variant="danger" size="lg" className="max-sm:h-12" loading={busy === "deny"} disabled={busy !== null} data-testid={`waiting-deny-${request.id}`} onClick={() => void deny()}>
                      Deny
                    </Button>
                  </div>
                  <p className="mt-2.5 text-xs text-muted">Approve only if you expect this machine to ask.</p>
                </>
              )}
            </div>
          </>
        )}
      </div>
    </article>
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

/** The command, whole: it wraps on a phone, where a cut one could not be read. */
function EnableCommand({ className }: { className?: string }) {
  const command = enableCommand();
  return (
    <span className={cn("flex min-w-0 items-center gap-1 rounded-lg border border-bd bg-inset py-1 pl-3 pr-1 text-left font-mono text-[12.5px] leading-5", className)}>
      <span className="min-w-0 flex-1 py-1 [overflow-wrap:anywhere]">{command}</span>
      <CopyButton value={command} label="Copy the command" className="max-sm:size-11" />
    </span>
  );
}

/** CLI sessions that cannot ask: each with what turns that on. */
function OtherSessions({ sessions, now }: { sessions: MyMachineSession[]; now: number }) {
  return (
    <SectionCard
      title="Cannot ask yet"
      description="CLI sessions without remote renewal. Run the command at the machine, then confirm with your passkey."
      data-testid="machines-other-sessions"
    >
      <ul>
        {sessions.map((s) => (
          <li
            key={s.credentialId}
            data-credential={s.credentialId}
            className="flex flex-col gap-2.5 border-b border-bd px-4 py-3.5 last:border-b-0 sm:px-5 lg:flex-row lg:items-center lg:justify-between lg:gap-6"
          >
            <span className="flex min-w-0 items-center gap-3">
              <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-bd bg-inset text-muted" aria-hidden="true">
                <Terminal size={16} />
              </span>
              <span className="min-w-0">
                <span className="block font-medium [overflow-wrap:anywhere]">{s.name}</span>
                <span className="block text-xs text-muted">
                  {s.lastUsedAt ? `last used ${timeAgo(s.lastUsedAt, now)}` : `signed in ${timeAgo(s.createdAt, now)}`}
                  {s.expiresAt && ` · until ${formatMoment(s.expiresAt, now)}`}
                </span>
              </span>
            </span>
            <EnableCommand className="lg:max-w-[58%]" />
          </li>
        ))}
      </ul>
    </SectionCard>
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
          hint="You see this name when the machine asks for more time."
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
