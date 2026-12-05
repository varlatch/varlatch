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
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const data = settings.data;
  useEffect(() => {
    if (!data) return;
    setMode(data.mode);
    setLength(show(data.lengthSeconds / 60));
    setMaxAge(show(data.chainMaxAgeSeconds / 86_400));
  }, [data]);

  if (checking || settings.isLoading) return <Skeleton className="h-48" />;
  if (!admin || settings.isError || !data) {
    return (
      <Callout tone="danger" icon={<TriangleAlert size={17} />} title="Remote renewal settings are unavailable" data-testid="remote-renewal-error">
        {admin && settings.error ? errorMessage(settings.error) : "Installation Admin authority is required to see this installation's remote renewal settings."}
      </Callout>
    );
  }

  const parsed = parseRemoteRenewalForm(length, maxAge);
  const dirty =
    typeof parsed === "string" || mode !== data.mode || parsed.lengthSeconds !== data.lengthSeconds || parsed.chainMaxAgeSeconds !== data.chainMaxAgeSeconds;

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (typeof parsed === "string") {
      setError(parsed);
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const after = await api.changeRemoteRenewalSettings({ mode, ...parsed, expectedVersion: data.version });
      qc.setQueryData(remoteRenewalSettingsKey, after);
      toast.success("Remote renewal settings saved", { description: "They apply to approvals from now on; sessions already issued keep their expiry." });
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
      title="Remote renewal"
      description="People can let a machine ask them for more time from their phone, and approve it with a trusted passkey. Each machine is turned on by its person; nothing is on by default."
      data-testid="remote-renewal-settings"
    >
      <form onSubmit={(e) => void save(e)} className="space-y-5 px-5 py-4">
        <Field label="On this installation" hint={mode === "blocked" ? "Blocked: no machine can enroll or ask, and pending requests can no longer be approved. Sessions already issued are not touched." : "Allowed: a person may turn remote renewal on for each of their machines."}>
          <Segmented
            aria-label="Remote renewal on this installation"
            value={mode}
            onChange={setMode}
            options={[
              { value: "allowed", label: "Allowed", "data-testid": "remote-renewal-allowed" },
              { value: "blocked", label: "Blocked", "data-testid": "remote-renewal-blocked" },
            ]}
          />
        </Field>
        <Field label="Renewal length" htmlFor="remote-renewal-length" hint={`How long each approved renewal lasts, in minutes: 30 to 1440 (24 hours). Now ${duration(data.lengthSeconds)}.`}>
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
          label="Chain's maximum age"
          htmlFor="remote-renewal-max-age"
          hint={`No renewed session lasts past this long after its machine was enrolled, in days: 1 to 30. Now ${duration(data.chainMaxAgeSeconds)}. Lowering it does not shorten sessions already issued.`}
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
