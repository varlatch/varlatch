// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import type { CredentialLifetimeConfig, SecurityControlList } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { useCapability } from "../projects/hooks";
import { Field, Input, Select } from "../../components/ui";
import { durationWords } from "../security-controls/approval";
import { securityControlsKey } from "../security-controls/SecurityControlsCard";

/**
 * credential-lifetime as the machine-credential forms show it (ADR-0054):
 * while the Organization enforces it, a credential issued without a
 * lifetime gets the default, and one above the maximum is refused
 * (CREDENTIAL_LIFETIME_EXCEEDED). The server decides; the forms only say
 * so before asking, and keep a longer lifetime from being sent.
 */

/** The lifetimes of an enforced credential-lifetime; null when it is not enforced. */
export function enforcedLifetime(list: Pick<SecurityControlList, "items"> | undefined): CredentialLifetimeConfig | null {
  const control = list?.items.find((c) => c.control === "credential-lifetime");
  return control?.mode === "enforce" && control.config ? control.config : null;
}

/**
 * The Organization's enforced lifetimes, read with the Security page's
 * query (every member may read the controls); null when the control is
 * not enforced or the server has no controls, and while they are not read.
 */
export function useLifetimeRule(org: string): { enforced: CredentialLifetimeConfig | null; state: "known" | "loading" | "failed" } {
  const { api } = useSession();
  const supported = useCapability("security.controls");
  const controls = useQuery({
    queryKey: securityControlsKey(org),
    queryFn: () => api.listSecurityControls(org),
    enabled: supported,
    retry: false,
  });
  return { enforced: enforcedLifetime(controls.data), state: !supported || controls.data ? "known" : controls.isError ? "failed" : "loading" };
}

const DAY = 86_400;
const DAYS = [30, 90, 365];

/** Why a typed number of days cannot be sent, or undefined when it can. */
export function daysError(value: string, enforced: CredentialLifetimeConfig | null): string | undefined {
  if (!/^[1-9][0-9]*$/.test(value)) return "A whole number of days, at least 1.";
  if (enforced && Number(value) * DAY > enforced.maxTtlSeconds) return `This organization allows at most ${durationWords(enforced.maxTtlSeconds)}.`;
  return undefined;
}

/** What is asked of the server: a number of seconds, null for its own answer without one, or "wrong" while it cannot be sent. */
export type Lifetime = number | null | "wrong";

/**
 * When a new token stops working, in days. Without credential-lifetime a
 * token may also never stop; with it, the organization's own default and
 * maximum say what can be chosen.
 */
export function LifetimeField({ org, onChange, "data-testid": testId }: { org: string; onChange: (lifetime: Lifetime) => void; "data-testid": string }) {
  const { enforced, state } = useLifetimeRule(org);
  const [picked, setPicked] = useState<string | null>(null);
  const [days, setDays] = useState("");
  const options = [
    ...(enforced ? [{ value: "none", label: `After ${durationWords(enforced.defaultTtlSeconds)}`, description: "What this organization uses" }] : []),
    ...DAYS.filter((d) => !enforced || (d * DAY <= enforced.maxTtlSeconds && d * DAY !== enforced.defaultTtlSeconds)).map((d) => ({
      value: String(d),
      label: d === 365 ? "After a year" : `After ${d} days`,
    })),
    { value: "other", label: "After another number of days…" },
    ...(enforced ? [] : [{ value: "none", label: "Never", description: "Until you end it yourself" }]),
  ];
  // The organization's rule can arrive, or change, while the form is open.
  const value = picked !== null && options.some((o) => o.value === picked) ? picked : enforced ? "none" : "90";
  const error = value === "other" && days !== "" ? daysError(days, enforced) : undefined;
  // Until the organization's rule is read, nothing is sent that could go around its default.
  const lifetime: Lifetime = state === "loading" ? "wrong" : value === "none" ? null : value !== "other" ? Number(value) * DAY : daysError(days, enforced) ? "wrong" : Number(days) * DAY;
  useEffect(() => onChange(lifetime), [onChange, lifetime]);
  return (
    <Field
      label="When should its token stop working?"
      hint={state === "failed" ? "Could not check whether this organization sets a limit. The server still applies it." : enforced ? `This organization allows at most ${durationWords(enforced.maxTtlSeconds)}.` : value === "none" ? undefined : "Varlatch shows a warning in its last 7 days."}
      error={error}
    >
      <span className="flex flex-wrap items-center gap-2">
        <Select data-testid={testId} aria-label="When should its token stop working?" className="min-w-56 flex-1" value={value} onChange={setPicked} options={options} />
        {value === "other" && (
          <span className="flex items-center gap-2 text-[13px] text-muted">
            <Input data-testid={`${testId}-days`} aria-label="Number of days" inputMode="numeric" className="w-24" value={days} invalid={error !== undefined} onChange={(e) => setDays(e.target.value.trim())} />
            days
          </span>
        )}
      </span>
    </Field>
  );
}
