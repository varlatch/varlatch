// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { TriangleAlert } from "lucide-react";
import { VarlatchApiError, type RemoteRenewalSettings } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { Button, Callout, Field, Input, SectionCard, Segmented, Skeleton } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { duration } from "../renewal/renewal";

export const remoteRenewalSettingsKey = ["installation-remote-renewal"] as const;

const MIN_LENGTH_MINUTES = 30;
const MAX_LENGTH_MINUTES = 24 * 60;
const MIN_AGE_DAYS = 1;
const MAX_AGE_DAYS = 30;
const MIN_PERIOD_DAYS = 7;
const MAX_PERIOD_DAYS = 365;
const MIN_SESSION_HOURS = 0.5;
const MAX_SESSION_HOURS = 24;

/** Whole numbers stay whole; anything else keeps two decimals. */
const show = (n: number) => String(Number.isInteger(n) ? n : Math.round(n * 100) / 100);

/** The form's fields, checked: seconds for the server, or what is wrong. */
export function parseRemoteRenewalForm(lengthMinutes: string, maxAgeDays: string): { lengthSeconds: number; chainMaxAgeSeconds: number } | string {
  const minutes = Number(lengthMinutes);
  const days = Number(maxAgeDays);
  if (!lengthMinutes.trim() || !Number.isFinite(minutes) || minutes < MIN_LENGTH_MINUTES || minutes > MAX_LENGTH_MINUTES) {
    return "The renewal length is 30 to 1440 minutes (24 hours).";
  }
  if (!maxAgeDays.trim() || !Number.isFinite(days) || days < MIN_AGE_DAYS || days > MAX_AGE_DAYS) {
    return "The chain's maximum age is 1 to 30 days.";
  }
  return { lengthSeconds: Math.round(minutes * 60), chainMaxAgeSeconds: Math.round(days * 86_400) };
}

/** The remembered computers' fields (ADR-0082 Decision 3), checked the same way. */
export function parseRememberedForm(periodDays: string, sessionHours: string): { rememberedPeriodSeconds: number; rememberedSessionSeconds: number } | string {
  const days = Number(periodDays);
  const hours = Number(sessionHours);
  if (!periodDays.trim() || !Number.isFinite(days) || days < MIN_PERIOD_DAYS || days > MAX_PERIOD_DAYS) {
    return "A remembered computer can ask for 7 to 365 days.";
  }
  if (!sessionHours.trim() || !Number.isFinite(hours) || hours < MIN_SESSION_HOURS || hours > MAX_SESSION_HOURS) {
    return "One approval gives a remembered computer 0.5 to 24 hours.";
  }
  return { rememberedPeriodSeconds: Math.round(days * 86_400), rememberedSessionSeconds: Math.round(hours * 3600) };
}

/**
 * Remote renewal on this installation (ADR-0074 Decisions 4 and 7), for
 * Installation Admins: whether people may renew a machine's session from
 * their phone, how long each renewal lasts and how long a machine's chain
 * of renewals may run from its enrollment. Saving sends the settings
 * version it read, so a change someone else made meanwhile is never
 * overwritten unseen. The settings constrain future approvals only.
 */
export function RemoteRenewalTab({ admin, checking }: { admin: boolean; checking: boolean }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const settings = useQuery({ queryKey: remoteRenewalSettingsKey, queryFn: () => api.getRemoteRenewalSettings(), enabled: admin, retry: false });
  const [mode, setMode] = useState<RemoteRenewalSettings["mode"]>("allowed");
  const [length, setLength] = useState("");
  const [maxAge, setMaxAge] = useState("");
  const [remembered, setRemembered] = useState<RemoteRenewalSettings["remembered"]>("blocked");
  const [period, setPeriod] = useState("");
  const [session, setSession] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const data = settings.data;
  useEffect(() => {
    if (!data) return;
    setMode(data.mode);
    setLength(show(data.lengthSeconds / 60));
    setMaxAge(show(data.chainMaxAgeSeconds / 86_400));
    setRemembered(data.remembered);
    setPeriod(show(data.rememberedPeriodSeconds / 86_400));
    setSession(show(data.rememberedSessionSeconds / 3600));
  }, [data]);

  if (checking || settings.isLoading) return <Skeleton className="h-48" />;
  if (!admin || settings.isError || !data) {
    return (
      <Callout tone="danger" icon={<TriangleAlert size={17} />} title="Phone approvals are unavailable" data-testid="remote-renewal-error">
        {admin && settings.error ? errorMessage(settings.error) : "Only whoever administers this server can see this."}
      </Callout>
    );
  }

  const parsed = parseRemoteRenewalForm(length, maxAge);
  // Off hides the two numbers, so they stay as they are.
  const longer: string | Partial<RemoteRenewalSettings> = remembered === "allowed" ? parseRememberedForm(period, session) : {};
  const dirty =
    typeof parsed === "string" ||
    typeof longer === "string" ||
    remembered !== data.remembered ||
    (longer.rememberedPeriodSeconds ?? data.rememberedPeriodSeconds) !== data.rememberedPeriodSeconds ||
    (longer.rememberedSessionSeconds ?? data.rememberedSessionSeconds) !== data.rememberedSessionSeconds || mode !== data.mode || parsed.lengthSeconds !== data.lengthSeconds || parsed.chainMaxAgeSeconds !== data.chainMaxAgeSeconds;

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (typeof parsed === "string") {
      setError(parsed);
      return;
    }
    if (typeof longer === "string") {
      setError(longer);
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const after = await api.changeRemoteRenewalSettings({ mode, ...parsed, remembered, ...longer, expectedVersion: data.version });
      qc.setQueryData(remoteRenewalSettingsKey, after);
      toast.success("Saved", { description: "It counts for approvals from now on." });
    } catch (err) {
      if (err instanceof VarlatchApiError && err.code === "VERSION_CONFLICT") {
        await settings.refetch();
        setError("Someone changed these settings meanwhile. The form shows their change now; check it and save again.");
      } else {
        setError(errorMessage(err));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <SectionCard
      title="Give a computer more time from your phone"
      description="When a computer's sign-in runs out, it can ask its person, who approves with a passkey on their phone. Everyone turns this on for each of their own computers; nothing is on by default. In commands it is called remote renewal."
      data-testid="remote-renewal-settings"
    >
      <form onSubmit={(e) => void save(e)} className="space-y-5 px-5 py-4">
        <Field label="May people use this here?" hint={mode === "blocked" ? "No computer can ask, and what is waiting can no longer be approved. Computers that are signed in stay signed in." : "Everyone may turn it on for their own computers."}>
          <Segmented
            aria-label="May people use this here?"
            value={mode}
            onChange={setMode}
            options={[
              { value: "allowed", label: "Allowed", "data-testid": "remote-renewal-allowed" },
              { value: "blocked", label: "Blocked", "data-testid": "remote-renewal-blocked" },
            ]}
          />
        </Field>
        <Field label="One approval gives (minutes)" htmlFor="remote-renewal-length" hint={`30 to 1440 (24 hours). Now ${duration(data.lengthSeconds)}.`}>
          <Input
            id="remote-renewal-length"
            type="number"
            inputMode="numeric"
            min={MIN_LENGTH_MINUTES}
            max={MAX_LENGTH_MINUTES}
            value={length}
            onChange={(e) => setLength(e.target.value)}
            className="w-32"
            data-testid="remote-renewal-length"
          />
        </Field>
        <Field
          label="Then sign in again after (days)"
          htmlFor="remote-renewal-max-age"
          hint={`1 to 30, counted from when the computer was signed in and turned on. Now ${duration(data.chainMaxAgeSeconds)}. A lower number does not shorten what was already given.`}
        >
          <Input
            id="remote-renewal-max-age"
            type="number"
            inputMode="numeric"
            min={MIN_AGE_DAYS}
            max={MAX_AGE_DAYS}
            value={maxAge}
            onChange={(e) => setMaxAge(e.target.value)}
            className="w-32"
            data-testid="remote-renewal-max-age"
          />
        </Field>
        {mode === "allowed" && (
          <Field
            label="May people remember their computers?"
            hint={
              remembered === "allowed"
                ? "Someone can choose this for a computer of theirs. After a weekend or a holiday it can still ask, and they still approve every time."
                : "After a day signed out, or when the days above are over, someone signs in at the computer again."
            }
          >
            <Segmented
              aria-label="May people remember their computers?"
              value={remembered}
              onChange={setRemembered}
              options={[
                { value: "allowed", label: "Allowed", "data-testid": "remembered-allowed" },
                { value: "blocked", label: "Blocked", "data-testid": "remembered-blocked" },
              ]}
            />
          </Field>
        )}
        {mode === "allowed" && remembered === "allowed" && (
          <div className="space-y-5 border-l-2 border-bd pl-4">
            <Field label="A remembered computer can ask for (days)" htmlFor="remembered-period" hint="7 to 365, counted from when it was last signed in.">
              <Input
                id="remembered-period"
                type="number"
                inputMode="numeric"
                min={MIN_PERIOD_DAYS}
                max={MAX_PERIOD_DAYS}
                value={period}
                onChange={(e) => setPeriod(e.target.value)}
                className="w-32"
                data-testid="remembered-period"
              />
            </Field>
            <Field label="One approval gives it (hours)" htmlFor="remembered-session" hint="0.5 to 24.">
              <Input
                id="remembered-session"
                type="number"
                inputMode="decimal"
                step="any"
                min={MIN_SESSION_HOURS}
                max={MAX_SESSION_HOURS}
                value={session}
                onChange={(e) => setSession(e.target.value)}
                className="w-32"
                data-testid="remembered-session"
              />
            </Field>
          </div>
        )}
        {error && (
          <p className="text-[13px] text-deny" role="alert" data-testid="remote-renewal-save-error">
            {error}
          </p>
        )}
        <Button type="submit" variant="primary" loading={saving} disabled={!dirty || saving} data-testid="remote-renewal-save">
          Save
        </Button>
      </form>
    </SectionCard>
  );
}
