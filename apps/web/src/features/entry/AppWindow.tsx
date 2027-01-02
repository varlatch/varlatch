// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import { Fingerprint } from "lucide-react";
import { Button, Callout, Field, Input, Textarea, cn } from "../../components/ui";
import { BrandMark } from "../../shell/BrandMark";
import { EntryRefusal, strayEnds, type OpenLink } from "./client";
import { CORRECTABLE } from "./correctable";

/**
 * The entry page as a small window of an app that was connected on /connect:
 * the person came from that app a moment ago and goes back to it. It says
 * less than the page for a link somebody sent, because the server vouches
 * for who asks: `requestedBy.connectedApp` is there only for a machine that
 * Varlatch itself made for an app its operator named, and its address is the
 * only one this window leads to.
 */

const NUMBERS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];

/** Whose app it is for, in Varlatch's own names. */
export function forWhat(v: OpenLink["view"]): string {
  return `For ${v.project}${v.environment === "production" ? "" : ` (${v.environment})`} of ${v.organization}`;
}

export function AppTitle({ links }: { links: OpenLink[] }) {
  const one = links.length === 1 ? links[0]!.view : null;
  return (
    <div className="mb-5 flex items-center gap-3">
      <BrandMark size={34} />
      <div className="min-w-0">
        <h1 className="break-words text-[17px] font-semibold leading-tight">
          {one ? (one.replace ? `New value for ${one.item}` : `Fill in ${one.item}`) : `Fill in ${NUMBERS[links.length] ?? links.length} values`}
        </h1>
        <p className="mt-0.5 break-words text-[13px] text-muted">{forWhat(links[0]!.view)}</p>
      </div>
    </div>
  );
}

export function AppForm({
  links,
  asked,
  onSubmit,
  onDone,
  onCancel,
  onRefused,
}: {
  links: OpenLink[];
  /** Whether the person signed in on this very page: then saving doesn't ask for the passkey again. */
  asked: boolean;
  /** Sends one value; false when another link was opened meanwhile. */
  onSubmit: (link: OpenLink, value: { value: string } | { otpauth: string }) => Promise<boolean>;
  onDone: () => void;
  onCancel: () => void;
  onRefused: (err: unknown) => void;
}) {
  const several = links.length > 1;
  const host = new URL(links[0]!.view.requestedBy!.connectedApp!).host;
  const seconds = Math.min(...links.map((l) => l.view.expiresInSeconds ?? 0));
  const [values, setValues] = useState<Record<string, string>>({});
  const [saved, setSaved] = useState<string[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(seconds <= 0);
  const sending = useRef(false);

  useEffect(() => {
    const timer = setTimeout(() => setOver(true), Math.min(seconds * 1000, 2 ** 31 - 1));
    // The browser may keep the page (back and forward): not with a value in it.
    const clear = () => setValues({});
    window.addEventListener("pagehide", clear);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("pagehide", clear);
    };
  }, [seconds]);

  const valueOf = (l: OpenLink) => values[l.token] ?? "";
  const replaced = links.filter((l) => l.view.replace);
  const todo = links.filter((l) => !saved.includes(l.token));

  const send = async () => {
    if (sending.current) return;
    const empty = todo.filter((l) => valueOf(l) === "");
    if (empty.length > 0) {
      setErrors(Object.fromEntries(empty.map((l) => [l.token, several ? `${l.view.item} is still empty.` : "Fill in the new value first."])));
      return document.getElementById(fieldId(empty[0]!))?.focus();
    }
    sending.current = true;
    setBusy(true);
    setErrors({});
    setProblem("");
    let at = todo[0]!;
    try {
      // One after the other: what was saved stays saved when a later one is refused.
      for (at of todo) {
        const value = valueOf(at);
        if (!(await onSubmit(at, at.view.accepts === "otpauth" ? { otpauth: value.trim() } : { value }))) return;
        const done = at.token;
        setSaved((s) => [...s, done]);
        setValues((v) => ({ ...v, [done]: "" }));
      }
      onDone();
    } catch (err) {
      if (err instanceof EntryRefusal && CORRECTABLE.includes(err.code)) {
        const refused = at.token;
        setErrors({ [refused]: err.message });
      } else if (err instanceof EntryRefusal) {
        setValues({});
        onRefused(err);
      } else {
        // The passkey was not given: nothing was sent, and what was typed stays.
        setProblem("Nothing is saved yet: your passkey wasn't confirmed. Try again when you're ready.");
      }
    } finally {
      sending.current = false;
      setBusy(false);
    }
  };

  if (over)
    return (
      <div className="space-y-5" data-testid="app-over">
        <Callout tone="warn" title="This window was open too long">
          Nothing more can be saved here. Go back and start again.
        </Callout>
        <Button long size="lg" className="w-full" onClick={onCancel}>
          Back to {host}
        </Button>
      </div>
    );
  return (
    <form
      method="post"
      noValidate
      className="space-y-5"
      data-testid="app-form"
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      {todo.map((l) => (
        <AppField
          key={l.token}
          link={l}
          several={several}
          value={valueOf(l)}
          busy={busy}
          autofocus={l === todo[0]}
          error={errors[l.token] ?? ""}
          onChange={(value) => {
            setValues((v) => ({ ...v, [l.token]: value }));
            setErrors((e) => ({ ...e, [l.token]: "" }));
          }}
        />
      ))}
      <p className="text-[13px] leading-relaxed text-muted">
        {replaced.length > 0 && (several ? `${replaced.map((l) => l.view.item).join(" and ")} had a value: the new one takes its place. ` : "It takes the place of the old one. ")}
        What you type goes straight to Varlatch. {host} never shows it.
      </p>
      {problem && (
        <p className="text-[13px] text-deny" role="alert" data-testid="app-problem">
          {problem}
        </p>
      )}
      <div className="space-y-2">
        <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy} icon={asked ? undefined : <Fingerprint size={18} />} data-testid="app-save">
          {asked ? "Save" : "Save with passkey"}
        </Button>
        {!asked && <p className="text-center text-xs text-muted">That's your fingerprint, face or PIN.</p>}
        <Button size="lg" className="mt-3 w-full" disabled={busy} data-testid="app-cancel" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

const fieldId = (l: OpenLink) => `entry-value-${l.view.item}`;

function AppField({
  link,
  several,
  value,
  busy,
  autofocus,
  error,
  onChange,
}: {
  link: OpenLink;
  several: boolean;
  value: string;
  busy: boolean;
  autofocus: boolean;
  error: string;
  onChange: (value: string) => void;
}) {
  const [shown, setShown] = useState(false);
  const [lines, setLines] = useState(false);
  const { item, description, accepts, replace } = link.view;
  const id = fieldId(link);
  const seed = accepts === "otpauth";
  const what = several ? item : seed ? "Set-up address (otpauth://)" : replace ? "New value" : "Value";
  const field = {
    id,
    "data-testid": id,
    value,
    disabled: busy,
    placeholder: "Paste or type it here",
    invalid: error !== "",
    "aria-describedby": error ? `${id}-help` : undefined,
    // Not a password of this site: no password manager should keep it.
    autoComplete: "off",
    "data-1p-ignore": true,
    "data-lpignore": "true",
    "data-bwignore": true,
    autoCapitalize: "off",
    autoCorrect: "off",
    spellCheck: false,
  } as const;
  // A pasted line break is the value's: the one-line field would drop it.
  const paste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData("text");
    if (seed || !/[\r\n]/.test(text.replace(/[\r\n]+$/, ""))) return;
    e.preventDefault();
    setLines(true);
    onChange(text);
  };
  return (
    <div>
      <Field label={description ? `${what}, ${description}` : what} htmlFor={id} helpId={`${id}-help`} error={error || undefined}>
        <div className="flex items-start gap-2">
          {lines ? (
            <Textarea {...field} rows={5} className={cn("min-w-0 flex-1 font-mono", !shown && "[-webkit-text-security:disc]")} onChange={(e) => onChange(e.target.value)} />
          ) : (
            <Input {...field} type={shown ? "text" : "password"} mono className="min-w-0 flex-1" data-autofocus={autofocus || undefined} autoFocus={autofocus} onPaste={paste} onChange={(e) => onChange(e.target.value)} />
          )}
          <Button aria-pressed={shown} aria-label={`${shown ? "Hide" : "Show"} what I type for ${item}`} data-testid={`${id}-show`} onClick={() => setShown(!shown)}>
            {shown ? "Hide" : "Show"}
          </Button>
        </div>
      </Field>
      {!seed && strayEnds(value) && (
        <p className="mt-1.5 text-xs text-warn" data-testid="entry-stray">
          It begins or ends with a space or a line break.{" "}
          <button type="button" className="link" onClick={() => onChange(value.trim())}>
            Remove it
          </button>
        </p>
      )}
    </div>
  );
}
