// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Fingerprint, QrCode, ShieldAlert, Timer } from "lucide-react";
import type { EntryLinkView } from "@varlatch/protocol";
import { Button, Callout, Field, Input, Spinner, StatusDot, Textarea, cn } from "../../components/ui";
import { BrandMark } from "../../shell/BrandMark";
import { CenteredCard } from "../../shell/CenteredCard";
import { showPreferredTheme } from "../../lib/theme";
import { qrReader } from "../values/qr";
import { AppForm, AppTitle } from "./AppWindow";
import { backTo, EntryRefusal, lookup, signIn, signedIn, strayEnds, submit, takeTokens, webAddress, type OpenLink } from "./client";
import { CORRECTABLE } from "./correctable";

/**
 * The entry page (ADR-0063): a person enters one Secret's value for an
 * application that asked for it, once, and the application never sees it.
 * Shown to people who may not know Varlatch, from a link somebody sent: so it
 * says whose words are whose, shows no link but none of its own, and holds
 * the value in this one field until it is sent. An address can hold several
 * links of one application, such as a login's: each is still one value of one
 * item, entered in a field of its own and sent by itself. For a connected app
 * that wants the person back it is a small window: AppWindow.tsx.
 */

type Step =
  | { kind: "loading" }
  | { kind: "stopped"; title: string; text: string; tone: "danger" | "neutral" }
  | { kind: "sign-in"; wrong?: string }
  | { kind: "form"; links: OpenLink[]; ended: number }
  | { kind: "saved"; links: OpenLink[] }
  | { kind: "done"; items: string[]; skipped: string[]; ended: number };

/** Who asks, and where the values go: the page says it once for all links. */
const place = (v: EntryLinkView) => JSON.stringify([v.requestedBy?.name, v.requestedBy?.kind, v.organization, v.project, v.environment, v.restrictedTo]);

const STOPPED: Record<string, string> = {
  RESOURCE_NOT_FOUND: "This link is not known",
  CONSUMED: "A value was entered already",
  EXPIRED: "This link has ended",
  STATE_CHANGED: "The value changed meanwhile",
  RATE_LIMITED: "Wait a few minutes",
};

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Whether this browser may sign in or hold a value here at all. */
export function secureEnough(loc: { protocol: string; hostname: string }): boolean {
  return loc.protocol === "https:" || ["127.0.0.1", "[::1]", "localhost"].includes(loc.hostname);
}

export function EntryApp() {
  const tokens = useRef<string[]>([]);
  // What was stored already, of several.
  const stored = useRef<string[]>([]);
  const bearer = useRef<string | null>(null);
  // Which link is open, so that what was asked about another one is dropped.
  const turn = useRef(0);
  // Whether the link shown is open to anyone, and how to look it up again.
  const anyone = useRef(false);
  const again = useRef<() => void>(() => undefined);
  // The app's mark on its request, and where it is, once the server said so.
  const state = useRef<string | null>(null);
  const app = useRef<string | null>(null);
  // Whether the person used their passkey on this page, for these links.
  const confirmed = useRef(false);
  const [step, setStep] = useState<Step>({ kind: "loading" });

  const refused = useCallback((err: unknown) => {
    const before =
      stored.current.length > 0 || tokens.current.length > 1
        ? `${stored.current.length > 0 ? ` Stored before that: ${stored.current.join(", ")}.` : ""}${state.current === null ? " Open the address again to see what is left to enter." : ""}`
        : "";
    if (err instanceof EntryRefusal) {
      if (state.current !== null) app.current ??= webAddress(err.connectedApp);
      if (err.reason === "not-for-you") return setStep({ kind: "sign-in", wrong: err.message });
      if (err.code === "AUTHENTICATION_REQUIRED" || err.code === "INVALID_CREDENTIAL") {
        bearer.current = null;
        // A link open to anyone needs no sign-in: a session that ended
        // meanwhile (one kept from a link opened before) is dropped, and the
        // link looked up again without it.
        if (anyone.current && err.code === "INVALID_CREDENTIAL") {
          anyone.current = false;
          setStep({ kind: "loading" });
          return again.current();
        }
        return setStep({ kind: "sign-in" });
      }
      if (err.code === "PASSKEY_VERIFICATION_REQUIRED") return setStep({ kind: "sign-in", wrong: err.message });
      return setStep({ kind: "stopped", tone: "danger", title: STOPPED[err.code] ?? "This link cannot be used", text: err.message + before });
    }
    setStep({ kind: "stopped", tone: "danger", title: "This link cannot be used", text: message(err) + before });
  }, []);

  const look = useCallback(async () => {
    const mine = turn.current;
    const links = tokens.current;
    // Of several, those that were used already or ended are left out: they
    // don't keep the others from being entered.
    let ended = 0;
    const lookupAll = async (as: string | null): Promise<OpenLink[]> => {
      const found = await Promise.all(
        links.map((token) =>
          lookup(token, as).then(
            (view) => ({ token, view }),
            (err: unknown) => {
              if (links.length > 1 && err instanceof EntryRefusal && ["CONSUMED", "EXPIRED"].includes(err.code)) return err;
              throw err;
            },
          ),
        ),
      );
      const open = found.filter((f): f is OpenLink => !(f instanceof EntryRefusal));
      ended = found.filter((f) => f instanceof EntryRefusal && f.code === "EXPIRED").length;
      if (open.length === 0) throw found.find((f) => f instanceof EntryRefusal && f.code === "EXPIRED") ?? found[0];
      return open;
    };
    try {
      let open = await lookupAll(bearer.current).catch((err: unknown) => {
        // A session that ended meanwhile is dropped, and the link looked up
        // once without it: a link open to anyone needs none, and one for a
        // member asks for the sign-in below.
        const ended = err instanceof EntryRefusal && (err.code === "INVALID_CREDENTIAL" || err.code === "AUTHENTICATION_REQUIRED");
        if (!ended || bearer.current === null || turn.current !== mine) throw err;
        bearer.current = null;
        return lookupAll(null);
      });
      if (turn.current !== mine) return;
      if (open.some((l) => l.view.signInRequired)) {
        // Somebody signed in in this browser already is asked nothing.
        const somebody = await signedIn().catch(() => null);
        if (turn.current !== mine) return;
        bearer.current = somebody;
        if (!somebody) return setStep({ kind: "sign-in" });
        open = await lookupAll(somebody);
        if (turn.current !== mine) return;
      }
      if (new Set(open.map((l) => place(l.view))).size > 1) {
        return setStep({
          kind: "stopped",
          tone: "danger",
          title: "These links don't belong together",
          text: "They are not from one application for one environment, so this page can't say once who asks and where the values go. Ask for them again.",
        });
      }
      anyone.current = open[0]!.view.restrictedTo === "anyone";
      app.current = state.current === null ? null : backTo(open);
      setStep({ kind: "form", links: open, ended });
    } catch (err) {
      if (turn.current === mine) refused(err);
    }
  }, [refused]);
  useEffect(() => {
    again.current = () => void look();
  }, [look]);

  useEffect(() => {
    showPreferredTheme();
    const open = () => {
      const taken = takeTokens();
      if (taken.tokens.length === 0 && tokens.current.length > 0) return;
      tokens.current = taken.tokens;
      state.current = taken.state;
      app.current = null;
      confirmed.current = false;
      stored.current = [];
      turn.current++;
      anyone.current = false;
      if (!secureEnough(window.location)) {
        return setStep({ kind: "stopped", tone: "danger", title: "This page needs HTTPS", text: "A value entered here would be sent unencrypted. Open the link with https://." });
      }
      if (taken.tokens.length === 0) {
        return setStep({
          kind: "stopped",
          tone: "neutral",
          title: "Open your link again",
          text: "This page has no link: it may not have been copied whole, or the page was reloaded. Open it again from where you got it.",
        });
      }
      setStep({ kind: "loading" });
      void look();
    };
    open();
    // Another link opened in this tab.
    window.addEventListener("hashchange", open);
    return () => window.removeEventListener("hashchange", open);
  }, [look]);

  const leave = (entry: "done" | "cancelled") => {
    if (app.current) window.location.replace(`${app.current}#${new URLSearchParams({ state: state.current!, entry })}`);
  };
  const forApp = step.kind === "form" && app.current !== null;
  useEffect(() => {
    if (step.kind !== "saved") return;
    // Long enough to be read.
    const timer = setTimeout(() => leave("done"), 1200);
    return () => clearTimeout(timer);
  }, [step]);

  let body: React.ReactNode;
  if (step.kind === "loading")
    body = (
      <div className="grid place-items-center py-10">
        <Spinner size={18} />
      </div>
    );
  else if (step.kind === "stopped")
    body = (
      <Callout tone={step.tone} icon={<ShieldAlert size={16} />} title={step.title} data-testid="entry-stopped">
        {step.text}
        {state.current !== null && (
          <span className="mt-2 block">
            {app.current ? (
              <button type="button" className="link" data-testid="entry-back" onClick={() => leave("cancelled")}>
                Back to {new URL(app.current).host}
              </button>
            ) : (
              "You can close this window."
            )}
          </span>
        )}
      </Callout>
    );
  else if (step.kind === "saved")
    body = (
      <Callout tone="success" icon={<Check size={16} />} title="Saved" data-testid="app-saved">
        This window closes by itself.
      </Callout>
    );
  else if (step.kind === "sign-in")
    body = (
      <SignIn
        wrong={step.wrong}
        forApp={state.current !== null}
        onSignIn={async () => {
          const mine = turn.current;
          const somebody = await signIn(step.wrong !== undefined);
          if (turn.current !== mine) return;
          bearer.current = somebody;
          confirmed.current = true;
          setStep({ kind: "loading" });
          await look();
        }}
      />
    );
  else if (step.kind === "done")
    body = (
      <Callout tone="success" icon={<Check size={16} />} title="Entered" data-testid="entry-done">
        {step.items.length === 1 ? "The value" : "The values"} of <span className="font-mono">{step.items.join(", ")}</span>{" "}
        {step.items.length === 1 ? "is" : "are"} stored in Varlatch and cannot be shown here again. You can close this page.
        {step.skipped.length > 0 && (
          <span className="mt-2 block" data-testid="entry-skipped">
            Nothing was entered for <span className="font-mono">{step.skipped.join(", ")}</span>.
          </span>
        )}
        {step.ended > 0 && <span className="mt-2 block">{endedWords(step.ended)}</span>}
      </Callout>
    );
  else if (forApp)
    body = (
      <AppForm
        key={step.links[0]!.token}
        links={step.links}
        asked={confirmed.current}
        onSubmit={async (link, value) => {
          const mine = turn.current;
          if (!confirmed.current) {
            // Somebody signed in long ago confirms that it is them.
            const somebody = await signIn(false).catch((err: unknown) => {
              if (turn.current === mine) throw err;
              return null;
            });
            if (turn.current !== mine || somebody === null) return false;
            bearer.current = somebody;
            confirmed.current = true;
          }
          try {
            await submit(link.token, bearer.current, value);
          } catch (err) {
            if (turn.current === mine) throw err;
            return false;
          }
          if (turn.current !== mine) return false;
          stored.current.push(link.view.item ?? "");
          return true;
        }}
        onDone={() => {
          tokens.current = [];
          bearer.current = null;
          setStep({ kind: "saved", links: step.links });
        }}
        onCancel={() => leave("cancelled")}
        onRefused={refused}
      />
    );
  else
    body = (
      <EntryForm
        links={step.links}
        ended={step.ended}
        onSubmit={async (link, value) => {
          const mine = turn.current;
          try {
            await submit(link.token, bearer.current, value);
          } catch (err) {
            if (turn.current === mine) throw err;
            return false;
          }
          if (turn.current !== mine) return false;
          stored.current.push(link.view.item ?? "");
          return true;
        }}
        onDone={(skipped) => {
          tokens.current = [];
          bearer.current = null;
          setStep({ kind: "done", items: stored.current, skipped, ended: step.ended });
        }}
        onRefused={refused}
      />
    );
  return (
    <CenteredCard testId="entry-page">
      <div className="rounded-2xl border border-bd bg-raised px-7 pb-7 pt-7 shadow-pop">
        {forApp || step.kind === "saved" ? (
          <AppTitle links={step.links} />
        ) : (
          <div className="mb-5 flex items-center gap-3">
            <BrandMark size={34} />
            <div className="min-w-0">
              <h1 className="text-[17px] font-semibold leading-tight">{step.kind === "sign-in" && state.current !== null ? "Sign in to Varlatch" : step.kind === "form" && step.links.length > 1 ? "Enter secrets" : "Enter a secret"}</h1>
              <p className="mt-0.5 flex items-center gap-2 font-mono text-[12.5px] text-muted">
                <StatusDot tone="ok" />
                <span className="truncate">{window.location.host}</span>
              </p>
            </div>
          </div>
        )}
        {body}
      </div>
    </CenteredCard>
  );
}

function SignIn({ wrong, forApp, onSignIn }: { wrong: string | undefined; /** Whether an app opened this page as its window. */ forApp: boolean; onSignIn: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  return (
    <div data-testid="entry-sign-in">
      {wrong ? (
        <Callout tone="warn" title="Sign in as the person it is for" data-testid="entry-wrong-person">
          {wrong}
        </Callout>
      ) : (
        <p className="text-[13px] leading-relaxed text-muted">
          {forApp
            ? "First show that it's you, with your passkey: your fingerprint, face or PIN. Then you can fill in the value."
            : "This link is for a person of the organization that asked. Sign in to see what it is for."}
        </p>
      )}
      <Button
        variant="primary"
        size="lg"
        className="mt-5 w-full"
        loading={busy}
        icon={<Fingerprint size={18} />}
        data-testid="entry-sign-in-button"
        onClick={() => {
          setBusy(true);
          setStatus("Waiting for your authenticator…");
          onSignIn()
            .catch((err: unknown) => setStatus(`Sign-in failed: ${message(err)}`))
            .finally(() => setBusy(false));
        }}
      >
        {wrong ? "Sign in as somebody else" : "Continue with passkey"}
      </Button>
      <p className="mt-3 min-h-5 text-center text-[13px] text-muted" aria-live="polite">
        {status}
      </p>
    </div>
  );
}

const endedWords = (n: number) => `${n === 1 ? "One more link" : `${n} more links`} in this address ended before a value was entered. If it is still needed, ask for a new one.`;

const WHO: Record<EntryLinkView["restrictedTo"], string> = {
  anyone: "Anyone who has this link can enter the value, once.",
  member: "Any member of the organization who has this link can enter the value, once.",
  identity: "This link is for you alone, once.",
};

function EntryForm({
  links,
  ended,
  onSubmit,
  onDone,
  onRefused,
}: {
  links: OpenLink[];
  /** How many of the address's links can't be used any more, with nothing entered. */
  ended: number;
  /** Sends one value; false when another link was opened meanwhile. */
  onSubmit: (link: OpenLink, value: { value: string } | { otpauth: string }) => Promise<boolean>;
  onDone: (skipped: string[]) => void;
  onRefused: (err: unknown) => void;
}) {
  const view = links[0]!.view;
  const several = links.length > 1;
  const seconds = Math.min(...links.map((l) => l.view.expiresInSeconds ?? 0));
  // By the link's own secret, in this page's memory only, as the tokens are.
  const [values, setValues] = useState<Record<string, string>>({});
  const [entered, setEntered] = useState<string[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  // Whether the person was told what is still empty.
  const [warned, setWarned] = useState(false);
  const [busy, setBusy] = useState(false);
  const [left, setLeft] = useState(seconds);

  useEffect(() => {
    const ends = Date.now() + seconds * 1000;
    const timer = setInterval(() => setLeft(Math.max(0, Math.ceil((ends - Date.now()) / 1000))), 1000);
    // The browser may keep the page (back and forward): not with a value in it.
    const clear = () => setValues({});
    window.addEventListener("pagehide", clear);
    return () => {
      clearInterval(timer);
      window.removeEventListener("pagehide", clear);
    };
  }, [seconds]);

  const valueOf = (l: OpenLink) => values[l.token] ?? "";
  const todo = links.filter((l) => !entered.includes(l.token));
  const empty = todo.filter((l) => valueOf(l) === "");
  const change = (l: OpenLink, value: string) => {
    setValues((v) => ({ ...v, [l.token]: value }));
    setWarned(false);
  };

  const send = async () => {
    if (empty.length === todo.length || busy) return;
    if (empty.length > 0 && !warned) return setWarned(true);
    setBusy(true);
    setErrors({});
    let at = todo[0]!;
    try {
      // One after the other: each link is used by itself, and what was stored
      // stays stored when a later one is refused.
      for (at of todo) {
        const sent = valueOf(at);
        if (sent === "") continue;
        if (!(await onSubmit(at, at.view.accepts === "otpauth" ? { otpauth: sent.trim() } : { value: sent }))) return;
        const done = at.token;
        setEntered((e) => [...e, done]);
        setValues((v) => ({ ...v, [done]: "" }));
      }
      onDone(empty.map((l) => l.view.item ?? ""));
    } catch (err) {
      const refused = at.token;
      if (err instanceof EntryRefusal && CORRECTABLE.includes(err.code)) {
        setErrors({ [refused]: err.message });
      } else {
        setValues({});
        onRefused(err);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      method="post"
      className="space-y-5"
      data-testid="entry-form"
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      <p className="text-[13px] text-muted">
        <span className="font-medium text-fg" data-testid="entry-requester">
          {view.requestedBy?.name}
        </span>{" "}
        {view.requestedBy?.kind === "human" ? "asks" : "(an application of this organization) asks"} for {several ? `these ${links.length} values` : "this value"}.{" "}
        {several ? "They go to Varlatch and not through whoever asked, and they cannot be read back here." : "It goes to Varlatch and not through whoever asked, and it cannot be read back here."}
      </p>
      <dl className="grid grid-cols-[104px_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[13px]" data-testid="entry-place">
        <dt className="text-muted">Organization</dt>
        <dd className="min-w-0 break-words">{view.organization}</dd>
        <dt className="text-muted">Project</dt>
        <dd className="min-w-0 break-words">
          {view.project} <span className="text-muted">/ {view.environment}</span>
        </dd>
        {!several && (
          <>
            <dt className="text-muted">Item</dt>
            <dd className="min-w-0 break-all font-mono text-[12.5px]" data-testid="entry-item">
              {view.item}
            </dd>
          </>
        )}
      </dl>
      {several && links.some((l) => l.view.description) && (
        <p className="text-xs text-muted" data-testid="entry-words">
          What is in quotes below is what {view.requestedBy?.name} wrote. These are not Varlatch's words, and nobody checked them.
        </p>
      )}
      {!several && view.description && (
        <figure className="rounded-lg border border-dashed border-bd-strong bg-inset px-4 py-3" data-testid="entry-description">
          <figcaption className="text-xs text-muted">
            What {view.requestedBy?.name} wrote. These are not Varlatch's words, and nobody checked them:
          </figcaption>
          <blockquote className="mt-1.5 break-words text-[13px]">{view.description}</blockquote>
        </figure>
      )}
      {links.map((l) => {
        const seed = l.view.accepts === "otpauth";
        const id = several ? `entry-value-${l.view.item}` : "entry-value";
        if (entered.includes(l.token)) {
          return (
            <p key={l.token} className="flex items-center gap-1.5 text-[13px]" data-testid={`entry-stored-${l.view.item}`}>
              <Check size={13} aria-hidden="true" /> <span className="font-mono text-[12.5px]">{l.view.item}</span> is stored.
            </p>
          );
        }
        return (
          <div key={l.token} className="space-y-3">
            {l.view.replace && (
              <Callout tone="warn" title="This replaces a value" data-testid="entry-replaces">
                Whatever uses {l.view.item} gets the new value from then on.
              </Callout>
            )}
            <EntryInput
              id={id}
              label={several ? `${l.view.item}${seed ? " (otpauth:// URI)" : ""}` : seed ? "otpauth:// URI" : "Value"}
              words={several ? l.view.description : null}
              seed={seed}
              value={valueOf(l)}
              busy={busy}
              autofocus={l === links[0]}
              error={errors[l.token] ?? ""}
              onError={(error) => setErrors((e) => ({ ...e, [l.token]: error }))}
              onChange={(value) => change(l, value)}
            />
          </div>
        );
      })}
      {ended > 0 && (
        <Callout tone="warn" title="Not every link still works" data-testid="entry-ended">
          {endedWords(ended)}
        </Callout>
      )}
      {warned && (
        <Callout tone="warn" title="Not everything is filled in" data-testid="entry-empty">
          Nothing is entered for <span className="font-mono">{empty.map((l) => l.view.item).join(", ")}</span>. Fill it in, or go on without it.
        </Callout>
      )}
      <Button type="submit" variant="primary" size="lg" className="w-full" data-testid="entry-submit" loading={busy} disabled={empty.length === todo.length || left === 0}>
        {warned ? "Store the rest in Varlatch" : several ? "Store them in Varlatch" : "Store it in Varlatch"}
      </Button>
      <div className="space-y-1.5 border-t border-bd pt-4 text-xs text-muted">
        <p className="flex items-center gap-1.5" data-testid="entry-left">
          <Timer size={13} aria-hidden="true" />
          {left > 0 ? `This link ends in ${left >= 120 ? `${Math.floor(left / 60)} minutes` : `${left} seconds`}.` : "This link has ended: ask for another one."}
        </p>
        <p>{several ? WHO[view.restrictedTo].replace("the value", "each value") : WHO[view.restrictedTo]}</p>
        <p>Enter only what is named above. This form never asks for your sign-in to Varlatch, a PIN or a payment.</p>
      </div>
    </form>
  );
}

/** The field one value is typed or pasted in, masked until the person says otherwise. */
function EntryInput({
  id,
  label,
  words,
  seed,
  value,
  busy,
  autofocus,
  error,
  onError,
  onChange,
}: {
  id: string;
  label: string;
  /** The caller's own words, shown as theirs. */
  words: string | null | undefined;
  seed: boolean;
  value: string;
  busy: boolean;
  autofocus: boolean;
  error: string;
  onError: (error: string) => void;
  onChange: (value: string) => void;
}) {
  const [lines, setLines] = useState(false);
  const [shown, setShown] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const readQr = seed ? qrReader() : null;

  const fromImage = async (image: Blob | undefined) => {
    if (!image || !readQr) return;
    onError("");
    try {
      const text = await readQr(image);
      if (text === null || !text.startsWith("otpauth://")) onError("No QR code of a two-factor setup was found in that image.");
      else onChange(text);
    } catch {
      onError("That image could not be read.");
    }
  };

  // A pasted line break is the value's: the one-line field would drop it.
  const paste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData("text");
    if (seed || !/[\r\n]/.test(text.replace(/[\r\n]+$/, ""))) return;
    e.preventDefault();
    setLines(true);
    onChange(text);
  };

  const field = {
    id,
    "data-testid": id,
    value,
    disabled: busy,
    // Not a password of this site: no password manager should keep it.
    autoComplete: "off",
    "data-1p-ignore": true,
    "data-lpignore": "true",
    "data-bwignore": true,
    autoCapitalize: "off",
    autoCorrect: "off",
    spellCheck: false,
  } as const;
  const hint = seed ? "What an authenticator app would scan, as text." : undefined;
  return (
    <div>
      <Field label={label} htmlFor={id} error={error || undefined} hint={hint}>
        {words && <q className="mb-1.5 block break-words text-[13px] text-muted">{words}</q>}
        {lines ? (
          <Textarea
            {...field}
            rows={5}
            className={cn("w-full font-mono", !shown && "[-webkit-text-security:disc]")}
            onChange={(e) => onChange(e.target.value)}
          />
        ) : (
          <Input {...field} type={shown ? "text" : "password"} mono className="w-full" data-autofocus={autofocus || undefined} onPaste={paste} onChange={(e) => onChange(e.target.value)} />
        )}
      </Field>
      <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-muted">
        {seed && readQr && (
          <>
            <input ref={file} type="file" accept="image/*" className="hidden" data-testid="entry-qr" onChange={(e) => void fromImage(e.target.files?.[0])} />
            <Button size="sm" icon={<QrCode size={13} />} onClick={() => file.current?.click()}>
              Read a QR image
            </Button>
          </>
        )}
        <button type="button" className="link" data-testid={`${id}-show`} aria-pressed={shown} onClick={() => setShown(!shown)}>
          {shown ? "Hide what I type" : "Show what I type"}
        </button>
        {!seed && !lines && (
          <button type="button" className="link" data-testid="entry-lines" onClick={() => setLines(true)}>
            The value has several lines
          </button>
        )}
        {!seed && strayEnds(value) && (
          <span className="text-warn" data-testid="entry-stray">
            It begins or ends with a space or a line break.{" "}
            <button type="button" className="link" onClick={() => onChange(value.trim())}>
              Remove it
            </button>
          </span>
        )}
      </div>
    </div>
  );
}
