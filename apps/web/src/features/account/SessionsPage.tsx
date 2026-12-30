// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronRight, KeyRound, LogOut, Monitor, Terminal } from "lucide-react";
import { VarlatchApiError } from "@varlatch/sdk";
import type { OwnCredential } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { formatDateTime, timeAgo, timeUntil, useNow } from "../../lib/time";
import { Badge, Button, SectionCard, Spinner, cn } from "../../components/ui";
import { useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { machinesKey, remoteRenewalAvailable, renewalsKey } from "../renewal/renewal";
import { NotificationUrlCard } from "../renewal/NotificationUrlCard";

/**
 * How long after its expiry a chain member may still ask for renewal
 * (ADR-0074 Decision 2, the server's RenewalGrace); past it the server
 * refuses with sign-in-again.
 */
const RENEWAL_GRACE_MS = 24 * 60 * 60_000;

/**
 * Whether a CLI login's chain can still renew: a chain member neither
 * revoked nor replaced by its renewal, not expired longer than the grace
 * window. Turning remote renewal off is a separate check.
 */
function chainCanRenew(c: OwnCredential, now: number): boolean {
  const rr = c.remoteRenewal;
  if (!rr || c.revokedAt || rr.supersededAt) return false;
  return !c.expiresAt || new Date(c.expiresAt).getTime() + RENEWAL_GRACE_MS > now;
}

/**
 * Every credential issued to the signed-in identity: browser sessions, CLI
 * logins and anything else. Each dashboard page load exchanges a fresh
 * short-lived browser credential (the bearer lives in memory only), so the
 * other browser credentials are folded into one group with a bulk revoke.
 * They are credentials, not sessions: one browser holds several, this
 * browser's earlier ones among them; "Sign out everywhere else" ends the
 * other browsers' sessions.
 *
 * A CLI login with remote renewal turned on (ADR-0074) belongs to a chain:
 * the session the machine enrolled and each one renewed from it. Its row
 * says whether remote renewal is on and offers the off switch; revoking any
 * session of a chain revokes the whole chain, and the dialog says so. A
 * session its own renewal replaced is shown as ended.
 */
export function SessionsPage() {
  const { api, signOut } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const now = useNow();
  const creds = useQuery({ queryKey: ["me-credentials"], queryFn: () => api.listMyCredentials() });
  const [showBrowsers, setShowBrowsers] = useState(false);
  const [showEnded, setShowEnded] = useState(false);
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ["me-credentials"] });
    void qc.invalidateQueries({ queryKey: machinesKey });
  };
  const revoke = useMutation({
    mutationFn: async (ids: string[]) => {
      for (const id of ids) await api.revokeMyCredential(id);
    },
    onSuccess: invalidate,
    onError: (err) => toast.error("Could not revoke", { description: errorMessage(err) }),
  });
  const revokeChain = useMutation({
    mutationFn: (id: string) => api.revokeMyCredential(id),
    onSuccess: () => {
      invalidate();
      void qc.invalidateQueries({ queryKey: renewalsKey });
      toast.success("Revoked this session and its renewals");
    },
    onError: (err) => toast.error("Could not revoke", { description: errorMessage(err) }),
  });
  // Off for the whole chain (ADR-0074 Decision 1): pending requests close,
  // sessions already issued stay valid.
  const turnOff = useMutation({
    mutationFn: (id: string) => api.disableMyCredentialRemoteRenewal(id),
    onSuccess: () => {
      invalidate();
      void qc.invalidateQueries({ queryKey: renewalsKey });
      toast.success("Remote renewal turned off", { description: "The machine's current session stays valid until it expires." });
    },
    onError: (err) => {
      invalidate();
      toast.error("Could not turn remote renewal off", {
        description: err instanceof VarlatchApiError && err.code === "STATE_CHANGED" ? "This session is not enrolled for remote renewal." : errorMessage(err),
      });
    },
  });
  // Every other browser is signed out by its session, whether or not it
  // holds a bearer now (one idle or whose bearer went to the CLI handoff
  // has none); the other live CLI logins and tokens are revoked one by one.
  const signOutOthers = useMutation({
    mutationFn: async (ids: string[]) => {
      await api.signOutOtherSessions();
      for (const id of ids) await api.revokeMyCredential(id);
    },
    onSuccess: invalidate,
    onError: (err) => {
      invalidate();
      toast.error("Could not sign out everywhere else", { description: errorMessage(err) });
    },
  });

  const items = (creds.data?.items ?? []) as OwnCredential[];
  const current = items.find((c) => c.current);
  const others = items.filter((c) => !c.current);
  const live = (c: OwnCredential) => !c.revokedAt && !c.remoteRenewal?.supersededAt && (!c.expiresAt || new Date(c.expiresAt).getTime() > now);
  const browsers = others.filter((c) => c.kind === "browser" && live(c));
  const endedBrowsers = others.filter((c) => c.kind === "browser" && !live(c));
  const rest = others
    .filter((c) => c.kind !== "browser")
    .sort((a, b) => Number(!live(a)) - Number(!live(b)) || b.createdAt.localeCompare(a.createdAt));
  // An expired chain member can still ask for renewal inside the grace window.
  const revocableOthers = others.filter((c) => c.kind !== "browser" && (live(c) || chainCanRenew(c, now)));
  // Only a browser bearer may sign the other browsers out: it names the
  // session that stays.
  const inBrowser = current?.kind === "browser";

  const revokeOne = async (c: OwnCredential) => {
    if (c.current) {
      const ok = await confirm({
        title: "Sign out this browser?",
        description: "This ends this browser's session. You will need your passkey to sign in again.",
        confirmLabel: "Sign out",
        tone: "danger",
      });
      if (!ok) return;
      // This browser's session ends by its cookie, whichever bearer the
      // page holds by now; it stays signed in if the server refuses.
      try {
        await signOut({ throwOnFailure: true });
      } catch (err) {
        toast.error("Could not sign out", { description: errorMessage(err) });
      }
      return;
    }
    if (c.remoteRenewal) {
      const ok = await confirm({
        title: "Revoke this session and its renewals?",
        description: c.remoteRenewal.disabledAt
          ? "Remote renewal is already off for this machine. Revoking its session still revokes every session of its renewal chain and closes its pending requests. The machine has to sign in again."
          : "This machine has remote renewal on, so revoking its session revokes every session of its renewal chain and closes its pending requests. The machine has to sign in again.",
        confirmLabel: "Revoke session and renewals",
        tone: "danger",
      });
      if (ok) revokeChain.mutate(c.id);
      return;
    }
    revoke.mutate([c.id]);
  };
  const turnOffOne = async (c: OwnCredential) => {
    const ok = await confirm({
      title: "Turn off remote renewal for this machine?",
      description:
        "It can no longer ask for more time from your phone, and its pending requests close. Its current session stays valid until it expires. To turn it on again, run varlatch session remote-renewal enable on the machine after signing in there.",
      confirmLabel: "Turn off",
      tone: "danger",
    });
    if (ok) turnOff.mutate(c.id);
  };
  const renewal = remoteRenewalAvailable();

  return (
    <div className="space-y-6">
      <SectionCard
        title="Active sessions"
        description="Revocation is immediate and per credential. Your passkeys are separate and stay valid."
        data-testid="credentials-list"
        actions={
          inBrowser && (
            <Button
              variant="danger"
              icon={<LogOut size={14} />}
              data-testid="revoke-others"
              onClick={async () => {
                const ok = await confirm({
                  title: "Sign out everywhere else?",
                  description:
                    revocableOthers.length > 0
                      ? `Signs out your other browsers and revokes ${revocableOthers.length} other credential${revocableOthers.length === 1 ? "" : "s"}: CLI logins and tokens issued to you.${revocableOthers.some((c) => c.remoteRenewal) ? " For a machine with remote renewal, that revokes this session and its renewals: every session of its renewal chain, and its pending requests close." : ""} This browser stays signed in.`
                      : "Signs out your other browsers. This browser stays signed in.",
                  confirmLabel: "Sign out everywhere else",
                  tone: "danger",
                });
                if (ok) signOutOthers.mutate(revocableOthers.map((c) => c.id));
              }}
            >
              Sign out everywhere else
            </Button>
          )
        }
      >
        {creds.isLoading ? (
          <div className="px-5 py-4">
            <Spinner />
          </div>
        ) : items.length === 0 ? (
          <p className="px-5 py-4 text-[13px] text-muted">No credentials.</p>
        ) : (
          <ul>
            {current && <CredentialRow c={current} now={now} renewal={renewal} onRevoke={() => void revokeOne(current)} onTurnOff={() => void turnOffOne(current)} />}
            {browsers.length > 0 && (
              <li className="border-b border-bd">
                <div className="flex items-center gap-3 px-5 py-3">
                  <button
                    type="button"
                    aria-expanded={showBrowsers}
                    onClick={() => setShowBrowsers((v) => !v)}
                    className="flex min-w-0 flex-1 cursor-pointer items-center gap-3 text-left"
                  >
                    <ChevronRight size={15} className={cn("text-muted transition-transform", showBrowsers && "rotate-90")} />
                    <CredentialIcon kind="browser" />
                    <span>
                      <span className="block font-medium">Other browser credentials · {browsers.length}</span>
                      <span className="block text-xs text-muted">
                        Short-lived; each dashboard tab or reload gets its own, this browser's earlier ones included, and they expire by themselves
                      </span>
                    </span>
                  </button>
                  <Button size="sm" variant="secondary" onClick={() => revoke.mutate(browsers.map((c) => c.id))}>
                    Revoke all
                  </Button>
                </div>
                {showBrowsers && (
                  <ul className="border-t border-bd bg-hover/30">
                    {browsers.map((c) => (
                      <CredentialRow key={c.id} c={c} now={now} nested onRevoke={() => void revokeOne(c)} />
                    ))}
                  </ul>
                )}
              </li>
            )}
            {rest.map((c) => (
              <CredentialRow key={c.id} c={c} now={now} renewal={renewal} onRevoke={() => void revokeOne(c)} onTurnOff={() => void turnOffOne(c)} />
            ))}
            {endedBrowsers.length > 0 && (
              <li>
                <button
                  type="button"
                  aria-expanded={showEnded}
                  onClick={() => setShowEnded((v) => !v)}
                  className="flex w-full cursor-pointer items-center gap-3 px-5 py-3 text-left text-[13px] text-muted hover:text-fg"
                >
                  <ChevronRight size={15} className={cn("transition-transform", showEnded && "rotate-90")} />
                  Ended browser credentials · {endedBrowsers.length}
                  <span className="text-xs">expired or revoked; kept for your records</span>
                </button>
                {showEnded && (
                  <ul className="border-t border-bd bg-hover/30">
                    {endedBrowsers.map((c) => (
                      <CredentialRow key={c.id} c={c} now={now} nested onRevoke={() => undefined} />
                    ))}
                  </ul>
                )}
              </li>
            )}
          </ul>
        )}
      </SectionCard>
      <NotificationUrlCard />
    </div>
  );
}

function CredentialIcon({ kind }: { kind: string }) {
  const Icon = kind === "browser" ? Monitor : kind === "cli" ? Terminal : KeyRound;
  return (
    <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-bd bg-inset text-muted">
      <Icon size={16} />
    </span>
  );
}

function label(c: OwnCredential): string {
  const client = (c as OwnCredential & { client?: string | null }).client;
  if (c.kind === "browser") return client ? `Browser · ${client}` : "Browser session";
  if (c.kind === "cli") return client ? `CLI · ${client}` : (c.name ?? "CLI login");
  return c.name ?? c.kind;
}

function CredentialRow({
  c,
  now,
  nested,
  renewal,
  onRevoke,
  onTurnOff,
}: {
  c: OwnCredential;
  now: number;
  nested?: boolean;
  renewal?: boolean;
  onRevoke: () => void;
  onTurnOff?: () => void;
}) {
  const revoked = Boolean(c.revokedAt);
  const rr = c.remoteRenewal;
  // Replaced by its own renewal: the server refuses it from then on.
  const superseded = !revoked && Boolean(rr?.supersededAt);
  const expired = !revoked && !superseded && c.expiresAt && new Date(c.expiresAt).getTime() <= now;
  const ended = revoked || superseded || Boolean(expired);
  // An expired chain member can still ask for renewal inside the grace
  // window, so turning it off and revoking it stay on offer until then.
  const chainOpen = chainCanRenew(c, now);
  return (
    <li data-credential={c.id} className={cn("flex flex-wrap items-center gap-3 border-b border-bd px-5 py-3 last:border-b-0", nested && "pl-14", ended && "opacity-60")}>
      {!nested && <CredentialIcon kind={c.kind} />}
      <span className="min-w-[min(100%,14rem)] flex-1">
        <span className="flex flex-wrap items-center gap-2">
          <span className={cn("font-medium", revoked && "line-through")}>{c.current ? `This browser${(c as { client?: string | null }).client ? ` · ${(c as { client?: string | null }).client}` : ""}` : label(c)}</span>
          {c.current && <Badge tone="accent">this session</Badge>}
          {revoked && <Badge tone="danger">revoked</Badge>}
          {superseded && <Badge>renewed</Badge>}
          {expired && <Badge>expired</Badge>}
        </span>
        <span className="block text-xs text-muted">
          {c.kind} · issued {timeAgo(c.createdAt, now)}
          {c.useCount > 0 && ` · used ${c.useCount} time${c.useCount === 1 ? "" : "s"}`}
          {c.maxUses ? ` of ${c.maxUses}` : ""}
          {c.expiresAt && !ended && ` · expires ${timeUntil(c.expiresAt, now)}`}
          {c.current && " · renews automatically"}
        </span>
        {renewal && c.kind === "cli" && <RemoteRenewalLine c={c} now={now} ended={ended} />}
      </span>
      {rr && !rr.disabledAt && chainOpen && onTurnOff && (
        <Button size="sm" variant="ghost" data-testid={`remote-renewal-off-${c.id}`} onClick={onTurnOff}>
          Turn off remote renewal
        </Button>
      )}
      {(!ended || chainOpen) && (
        <Button size="sm" variant={c.current ? "danger" : "secondary"} data-testid={`revoke-credential-${c.id}`} onClick={onRevoke}>
          {c.current ? "Sign out" : "Revoke"}
        </Button>
      )}
    </li>
  );
}

/**
 * The remote renewal column of a CLI login (ADR-0074): on, off or never
 * turned on, and while its chain can still be renewed, when the chain
 * reaches its maximum age (no renewal goes past it).
 */
function RemoteRenewalLine({ c, now, ended }: { c: OwnCredential; now: number; ended: boolean }) {
  const rr = c.remoteRenewal;
  let text: string;
  let tone: "accent" | "neutral" = "neutral";
  if (!rr) text = "not turned on";
  else if (rr.disabledAt) text = `turned off ${timeAgo(rr.disabledAt, now)}`;
  else if (ended) text = rr.supersededAt ? `replaced by its renewal ${timeAgo(rr.supersededAt, now)}` : "on";
  else {
    tone = "accent";
    text = rr.renewedFrom ? (rr.activatedAt ? "on · renewed from your phone" : "on · renewed from your phone, not used by the machine yet") : "on";
  }
  const chainEndsAt = rr && !rr.disabledAt && chainCanRenew(c, now) ? rr.chainEndsAt : null;
  return (
    <span className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted" data-testid={`remote-renewal-${c.id}`} data-enrolled={String(Boolean(rr))}>
      Remote renewal
      <Badge tone={tone}>{text}</Badge>
      {chainEndsAt && (
        <span data-testid={`chain-ends-${c.id}`} title={formatDateTime(chainEndsAt)}>
          {new Date(chainEndsAt).getTime() > now ? `chain ends ${timeUntil(chainEndsAt, now)}` : `chain ended ${timeAgo(chainEndsAt, now)}`}
        </span>
      )}
    </span>
  );
}
