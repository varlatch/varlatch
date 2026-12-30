// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, TriangleAlert } from "lucide-react";
import {
  VarlatchApiError,
  type CredentialLifetimeConfig,
  type SecurityControl,
  type SecurityControlChangeInput,
  type SecurityControlMode,
  type SecurityControlCounts,
  type SecurityControlName,
  type SecurityReportReason,
} from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { formatTime, timeAgo, useNow } from "../../lib/time";
import { Button, Callout, Field, Input, Select, Skeleton } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage, durationWords } from "./approval";
import { Group } from "./Group";

/**
 * The Organization's Security Controls (ADR-0054 Decisions 1, 2, 5 and 9),
 * the first part of the Security page: a sentence and a choice each. Every
 * control is off unless an admin changes it. Choosing another setting says
 * what it changes, with one button that does it. Tightening saves at once;
 * loosening (a mode towards off, a lifetime that grows) needs the admin's
 * approval with a trusted passkey, which the session's approval dialog asks
 * for. "On" (enforce) is offered per control, where this server can enforce
 * it (the control's availableModes).
 */

export const securityControlsKey = (org: string) => ["security-controls", org] as const;
export const controlReportKey = (org: string) => ["security-control-report", org] as const;

/** Each control in plain words, in the order the page lists them. */
export const CONTROL_TEXT: Record<SecurityControlName, { label: string; line: string }> = {
  "admin-step-up": {
    label: "Ask for a passkey before admin changes",
    line: "When on, adding machines or admins and giving access need one.",
  },
  "requirement-protection": {
    label: "Ask for a passkey before network rules change",
    line: "When on, changing or removing a network rule needs one.",
  },
  "passkey-verification": {
    label: "Only accept sign-ins with a PIN, fingerprint or face",
    line: "When on, everyone else has to sign in again.",
  },
  "credential-lifetime": {
    label: "Make machine tokens expire",
    line: "When on, new ones end after a number of days you choose.",
  },
};
const ORDER = Object.keys(CONTROL_TEXT) as SecurityControlName[];

/** What only counting counts, said before it is chosen. */
const COUNT_NOTE: Record<SecurityControlName, string> = {
  "admin-step-up":
    "Counts each admin change made without a passkey: machines and their tokens, access, roles, groups and teams, admins and members, integrations, deletion, and exporting a .env file.",
  "requirement-protection": "Counts each time a network rule is changed or removed without a passkey. Adding one isn't counted.",
  "passkey-verification":
    "Counts each person's request made from a sign-in without a trusted passkey that asked for a PIN, fingerprint or face. Machines are never counted, and a busy server can miss some.",
  "credential-lifetime": "Counts new machine tokens without an end date, and ones that last longer than the most you allow.",
};

/** Why a control counted an attempt, in words. */
export const REASON_TEXT: Record<SecurityReportReason, string> = {
  "no-approval": "no passkey asked",
  "machine-credential": "done by a machine",
  "no-evidence": "signed in before this was recorded",
  "not-user-verified": "no PIN, fingerprint or face",
  "untrusted-passkey": "passkey not confirmed yet",
  "would-default": "no end date",
  "would-refuse": "lasts too long",
};

const MODE_LABEL: Record<SecurityControlMode, string> = { off: "Off", report: "Only count", enforce: "On" };
const MODE_RANK: Record<SecurityControlMode, number> = { off: 0, report: 1, enforce: 2 };

/** Whether a change weakens the control, field by field, as the server decides it. */
export function loosens(current: SecurityControl, next: { mode: SecurityControlMode; config: CredentialLifetimeConfig | null }): boolean {
  if (MODE_RANK[next.mode] < MODE_RANK[current.mode]) return true;
  const before = current.config;
  if (before && !next.config) return true;
  if (before && next.config) {
    return next.config.defaultTtlSeconds > before.defaultTtlSeconds || next.config.maxTtlSeconds > before.maxTtlSeconds;
  }
  return false;
}

const DAY = 86_400;
/** A stored lifetime as the days field shows it; one that is no whole number of days keeps its decimals. */
export const asDays = (seconds: number) => String(Math.round((seconds / DAY) * 1000) / 1000);

/**
 * The days typed, or why they cannot be saved. A field left as it was keeps
 * the exact seconds stored, which the API and the CLI may have set to
 * something other than whole days.
 */
export function parseLifetimes(defaultDays: string, maxDays: string, stored: CredentialLifetimeConfig | null): { config: CredentialLifetimeConfig } | { error: string } {
  const seconds = (typed: string, before: number | undefined) => {
    const t = typed.trim();
    if (before !== undefined && t === asDays(before)) return before;
    return /^\d{1,5}$/.test(t) && Number(t) > 0 ? Number(t) * DAY : null;
  };
  const defaultTtlSeconds = seconds(defaultDays, stored?.defaultTtlSeconds);
  const maxTtlSeconds = seconds(maxDays, stored?.maxTtlSeconds);
  if (defaultTtlSeconds === null || maxTtlSeconds === null) return { error: "Give both as a whole number of days." };
  if (defaultTtlSeconds > maxTtlSeconds) return { error: "The usual number of days can't be more than the most you allow." };
  return { config: { defaultTtlSeconds, maxTtlSeconds } };
}

/** What the request sends: only what changed, and the version it was read at. */
export function changeInput(
  current: SecurityControl,
  next: { mode: SecurityControlMode; config: CredentialLifetimeConfig | null },
): SecurityControlChangeInput | null {
  const input: SecurityControlChangeInput = { expectedVersion: current.version };
  if (next.mode !== current.mode) input.mode = next.mode;
  const same =
    (current.config === null && next.config === null) ||
    (current.config !== null &&
      next.config !== null &&
      current.config.defaultTtlSeconds === next.config.defaultTtlSeconds &&
      current.config.maxTtlSeconds === next.config.maxTtlSeconds);
  if (!same) input.config = next.config;
  return input.mode === undefined && input.config === undefined ? null : input;
}

/**
 * The modes this server accepts for the control: its own list, or on an
 * older server the modes every control accepts.
 */
export function modesOf(control: SecurityControl, available: readonly SecurityControlMode[]): readonly SecurityControlMode[] {
  return control.availableModes ?? available;
}

const REMOVING_PASSKEYS = "Removing a trusted passkey asks for a passkey too, for everyone here.";

/** What turning a control on changes at once, said before saving. */
export const ENFORCE_NOTE: Record<SecurityControlName, string[]> = {
  "admin-step-up": [
    "Each of these asks the person for a trusted passkey: adding machines, bringing one back, issuing their tokens, and letting CI sign in as one, or no longer; inviting an admin; promoting, demoting or removing people; any change to access, roles, groups or teams; adding, repointing or removing integrations; deleting; and exporting a .env file.",
    "Inviting a member doesn't ask, but an invitation that names groups or teams is refused: add the person to them afterwards.",
    "A machine can't give a passkey, so automation that does any of these stops. Choose Only count first to see which.",
    "Someone who lost every trusted passkey needs whoever runs this server: varlatch admin reenroll, or varlatch admin security reset.",
    REMOVING_PASSKEYS,
  ],
  "requirement-protection": [
    "Changing or removing a network rule asks the person for a trusted passkey. A machine can't do either. Adding a rule stays free.",
    REMOVING_PASSKEYS,
  ],
  "passkey-verification": [
    "Everyone whose sign-in doesn't qualify, admins included, is refused until they sign in again with a trusted passkey that asks for a PIN, fingerprint or face. Machines aren't affected.",
    "Choose Only count first: everyone it counts would be refused.",
    "Your own sign-in has to qualify, or nothing changes.",
    "Someone whose passkeys can't do this gets back in only through whoever runs this server: varlatch admin security reset.",
    REMOVING_PASSKEYS,
  ],
  "credential-lifetime": [
    "A new token without an end date gets the usual number of days. One that lasts longer than you allow is refused, for people and machines alike.",
    "Tokens that exist keep their end date.",
    REMOVING_PASSKEYS,
  ],
};

/** The message for a failed save. */
export function saveError(err: unknown): string {
  const approval = approvalOutcomeMessage(err);
  if (approval) return approval;
  if (err instanceof VarlatchApiError) {
    if (err.code === "VERSION_CONFLICT") return "Someone changed this meanwhile. It was loaded again: check it and save again.";
    if (err.code === "CONTROL_MODE_UNAVAILABLE") return "This server can't turn this on yet. Only count shows what it would do.";
    // Enforcing passkey-verification from a sign-in it would refuse (ADR-0054 Decision 7).
    if (err.code === "PASSKEY_VERIFICATION_REQUIRED") {
      return "Your own sign-in would be refused, so nothing was changed. Sign in again with a trusted passkey that asks for your PIN, fingerprint or face, then turn it on.";
    }
  }
  return errorMessage(err);
}

/** The counts as the page loaded them: data, and whether loading or the last refresh failed. */
export interface ReportState {
  data: { days: number; controls: SecurityControlCounts[] } | null;
  error: unknown;
  loading: boolean;
  fetching: boolean;
  /** When the data was last loaded (ms since the epoch); 0 before. */
  updatedAt: number;
  retry: () => void;
}

/** The page's first sentence: how many protections are on. */
export function protectionsSentence(items: readonly SecurityControl[]): string {
  const on = items.filter((c) => c.mode === "enforce").length;
  const counting = items.filter((c) => c.mode === "report").length;
  if (on === 0 && counting === 0) return items.length === 4 ? "All four are off, which is how everyone starts." : "All are off, which is how everyone starts.";
  const parts = [on === 0 ? "None is on" : `${on} of ${items.length} ${on === 1 ? "is" : "are"} on`];
  if (counting > 0) parts.push(`${counting} only count${counting === 1 ? "s" : ""}`);
  return `${parts.join(", ")}.`;
}

/**
 * The protections. `admin` decides whether they can be changed; `report` is
 * the counts' state, null when the caller cannot read them (or the server
 * has none).
 */
export function SecurityControlsCard({
  org,
  admin,
  controls,
  report,
}: {
  org: string;
  admin: boolean;
  controls: { items: SecurityControl[]; availableModes: SecurityControlMode[] } | undefined;
  report: ReportState | null;
}) {
  const available = controls?.availableModes ?? ["off", "report"];
  const data = report?.data ?? null;
  const rank = (c: SecurityControl) => (ORDER.indexOf(c.control) + ORDER.length + 1) % (ORDER.length + 1);
  const items = [...(controls?.items ?? [])].sort((a, b) => rank(a) - rank(b));
  return (
    <Group id="security-controls" title="Protections" data-testid="security-controls-section">
      {report && <ReportStatus report={report} />}
      {items.map((c) => (
        <ControlRow
          key={`${c.control}-${c.version}`}
          org={org}
          control={c}
          admin={admin}
          available={modesOf(c, available)}
          counts={data ? (data.controls.find((r) => r.control === c.control) ?? null) : null}
          countsLoading={report !== null && data === null && report.loading}
          days={data?.days ?? 30}
        />
      ))}
    </Group>
  );
}

/** Said only when the counts could not be loaded, or are not current. */
export function ReportStatus({ report }: { report: ReportState }) {
  const now = useNow();
  const retry = (
    <Button size="sm" icon={<RefreshCw size={13} />} loading={report.fetching} onClick={report.retry} data-testid="security-report-retry">
      Retry
    </Button>
  );
  if (report.data === null && report.error) {
    return (
      <div className="border-b border-bd px-5 py-3" data-testid="security-report-status" data-state="failed">
        <Callout tone="danger" icon={<TriangleAlert size={16} />} role="alert" actions={retry} title="Could not load what was counted">
          {errorMessage(report.error)}
        </Callout>
      </div>
    );
  }
  if (report.data === null) return null;
  const asOf = report.updatedAt ? `${formatTime(new Date(report.updatedAt).toISOString())} (${timeAgo(new Date(report.updatedAt).toISOString(), now)})` : "";
  if (report.error) {
    return (
      <div className="border-b border-bd px-5 py-3" data-testid="security-report-status" data-state="stale">
        <Callout tone="warn" icon={<TriangleAlert size={16} />} role="alert" actions={retry} title={`Counts as of ${asOf}; refreshing them failed`}>
          The counts below are not current. {errorMessage(report.error)}
        </Callout>
      </div>
    );
  }
  return null;
}

/** Beside passkey-verification's counts: access counts can be dropped. */
const BEST_EFFORT = " A busy server can miss some, so there may be more.";

/** How many entries a control shows before "Show all". */
const ENTRIES_SHOWN = 5;

/** A control's counts: totals, then per operation, reason and who. */
export function ControlCounts({ control, counts, days }: { control: SecurityControl; counts: SecurityControlCounts; days: number }) {
  const now = useNow();
  const [all, setAll] = useState(false);
  const [open, setOpen] = useState(false);
  const entries = all ? counts.entries : counts.entries.slice(0, ENTRIES_SHOWN);
  const best = control.control === "passkey-verification" ? BEST_EFFORT : "";
  if (counts.total === 0) {
    return (
      <p className="mt-2 text-[13px] text-muted" data-testid={`security-control-counts-${control.control}`} data-total="0">
        Nothing counted in the last {days} days.{best}
      </p>
    );
  }
  return (
    <div className="mt-2" data-testid={`security-control-counts-${control.control}`} data-total={counts.total}>
      <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted">
        <span>
          Counted <span className="font-semibold tabular-nums text-fg">{counts.total === 1 ? "once" : `${counts.total} times`}</span> in the last {days} days.{best}
        </span>
        <Button size="sm" variant="secondary" aria-expanded={open} onClick={() => setOpen((v) => !v)} data-testid={`security-control-counted-${control.control}`}>
          {open ? "Hide" : "Show what"}
        </Button>
      </p>
      {open && (
      <div className="mt-2 overflow-x-auto rounded-lg border border-bd">
      <table className="w-full text-[13px]">
        <thead>
          <tr className="text-left text-xs text-muted">
            <th className="px-3 py-1.5 font-medium">What</th>
            <th className="px-3 py-1.5 font-medium">Why</th>
            <th className="px-3 py-1.5 font-medium">Who</th>
            <th className="px-3 py-1.5 text-right font-medium">Count</th>
            <th className="hidden px-3 py-1.5 text-right font-medium sm:table-cell">Last</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => (
            <tr key={`${e.configVersion}-${e.operation}-${e.reason}-${e.actor.id}`} className="border-t border-bd" data-testid="security-control-entry">
              <td className="px-3 py-1.5 font-mono text-[12px]">{e.operation}</td>
              <td className="px-3 py-1.5 text-muted">{REASON_TEXT[e.reason] ?? e.reason}</td>
              <td className="px-3 py-1.5">
                {e.actor.name ?? e.actor.id}
                {e.actor.kind && e.actor.kind !== "human" && <span className="text-muted"> ({e.actor.kind})</span>}
              </td>
              <td className="px-3 py-1.5 text-right tabular-nums">{e.count}</td>
              <td className="hidden px-3 py-1.5 text-right text-muted sm:table-cell">{timeAgo(e.lastSeen, now)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {counts.entries.length > ENTRIES_SHOWN && (
        <button
          type="button"
          className="w-full cursor-pointer border-t border-bd px-3 py-1.5 text-left text-xs text-muted hover:text-fg"
          data-testid={`security-control-entries-toggle-${control.control}`}
          onClick={() => setAll((v) => !v)}
        >
          {all ? "Show fewer" : `Show all ${counts.entries.length}`}
        </button>
      )}
      </div>
      )}
    </div>
  );
}

function ControlRow({
  org,
  control,
  admin,
  available,
  counts,
  countsLoading,
  days,
}: {
  org: string;
  control: SecurityControl;
  admin: boolean;
  available: readonly SecurityControlMode[];
  counts: SecurityControlCounts | null;
  countsLoading: boolean;
  days: number;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const now = useNow();
  const text = CONTROL_TEXT[control.control];
  const lifetime = control.control === "credential-lifetime";
  const [mode, setMode] = useState<SecurityControlMode>(control.mode);
  const stored = control.config;
  const [defaultDays, setDefaultDays] = useState(stored ? asDays(stored.defaultTtlSeconds) : "90");
  const [maxDays, setMaxDays] = useState(stored ? asDays(stored.maxTtlSeconds) : "365");
  const [error, setError] = useState<string | null>(null);
  const [changing, setChanging] = useState(false);
  // The days are asked for once it does something; turned off, it keeps the ones it had.
  const askDays = admin && lifetime && mode !== "off" && (changing || mode !== control.mode);
  const parsed = askDays ? parseLifetimes(defaultDays, maxDays, stored) : { config: stored };
  const next = "config" in parsed ? { mode, config: parsed.config } : null;
  const input = next ? changeInput(control, next) : null;
  const weaker = next ? loosens(control, next) : false;
  const save = useMutation({
    mutationFn: (body: SecurityControlChangeInput) => api.changeSecurityControl(org, control.control, body),
    onSuccess: async (result) => {
      setError(null);
      await Promise.all([
        qc.invalidateQueries({ queryKey: securityControlsKey(org) }),
        qc.invalidateQueries({ queryKey: controlReportKey(org) }),
      ]);
      toast.success("Protection saved", {
        description: result.changed ? `${text.label}: ${MODE_LABEL[result.control.mode].toLowerCase()}.` : "Nothing was different.",
      });
    },
    onError: async (err) => {
      const message = saveError(err);
      setError(message);
      toast.error("Not saved", { description: message });
      if (err instanceof VarlatchApiError && err.code === "VERSION_CONFLICT") await qc.invalidateQueries({ queryKey: securityControlsKey(org) });
    },
  });
  const reset = () => {
    setMode(control.mode);
    setDefaultDays(stored ? asDays(stored.defaultTtlSeconds) : "90");
    setMaxDays(stored ? asDays(stored.maxTtlSeconds) : "365");
    setChanging(false);
    setError(null);
  };
  const options = (["off", "report", "enforce"] as const).map((m) => ({
    value: m,
    label: MODE_LABEL[m],
    disabled: !available.includes(m),
    ...(!available.includes(m)
      ? { description: "This server can't do this yet" }
      : m === "report"
        ? { description: "Stops nothing, shows what it would stop" }
        : {}),
  }));
  const changed = mode !== control.mode;
  const editing = changed || changing;
  const action = mode === control.mode ? "Save" : mode === "enforce" ? "Turn on" : mode === "report" ? "Only count" : "Turn off";
  return (
    <div className="border-b border-bd px-5 py-4 last:border-b-0" data-testid={`security-control-${control.control}`} data-mode={control.mode}>
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="text-[14px] font-medium">{text.label}</p>
          <p className="mt-0.5 text-[13px] text-muted">{text.line}</p>
          {control.mode !== "off" && (
            <p className="mt-0.5 text-[13px] text-muted" data-testid={`security-control-since-${control.control}`}>
              {lifetime && stored ? `${durationWords(stored.defaultTtlSeconds)} unless someone picks another number, ${durationWords(stored.maxTtlSeconds)} at most. ` : ""}
              {control.changedAt ? `Changed ${timeAgo(control.changedAt, now)} by ${control.changedBy ? (control.changedBy.name ?? control.changedBy.id) : "whoever runs this server"}.` : ""}
            </p>
          )}
        </div>
        {admin ? (
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">
            {lifetime && control.mode !== "off" && !editing && (
              <Button size="sm" variant="secondary" onClick={() => setChanging(true)} data-testid="security-control-days">
                Change days
              </Button>
            )}
            <Select
              size="sm"
              value={mode}
              onChange={(v) => setMode(v as SecurityControlMode)}
              options={options}
              aria-label={text.label}
              data-testid={`security-control-select-${control.control}`}
            />
          </div>
        ) : (
          <span className="shrink-0 text-[13px] text-muted" data-testid={`security-control-mode-${control.control}`}>
            {MODE_LABEL[control.mode]}
          </span>
        )}
      </div>
      {counts && (control.mode !== "off" || counts.total > 0) && <ControlCounts control={control} counts={counts} days={days} />}
      {!counts && countsLoading && control.mode !== "off" && <Skeleton className="mt-3 h-5 w-2/3 rounded-lg" />}
      {editing && (
        <div className="mt-3 space-y-3 rounded-lg border border-bd bg-inset px-4 py-3.5 text-[13px]" data-testid={`security-control-change-${control.control}`}>
          {askDays && (
            <div className="flex flex-wrap gap-4">
              <Field label="A new token lasts" hint="days, unless someone picks another number">
                <Input className="w-24" inputMode="numeric" value={defaultDays} onChange={(e) => setDefaultDays(e.target.value)} data-testid="security-control-default-ttl" />
              </Field>
              <Field label="And never longer than" hint="days">
                <Input className="w-24" inputMode="numeric" value={maxDays} onChange={(e) => setMaxDays(e.target.value)} data-testid="security-control-max-ttl" />
              </Field>
            </div>
          )}
          {changed && mode === "report" && <p data-testid={`security-control-count-note-${control.control}`}>{COUNT_NOTE[control.control]} It stops nothing.</p>}
          {changed && mode === "enforce" && (
            <ul className="list-disc space-y-1.5 pl-4" data-testid={`security-control-enforce-note-${control.control}`}>
              {ENFORCE_NOTE[control.control].map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          )}
          {weaker && <p data-testid={`security-control-weaker-${control.control}`}>This protects less than it does now, so it asks for your passkey.</p>}
          {"error" in parsed && (
            <p className="text-deny" data-testid="security-control-input-error">
              {parsed.error}
            </p>
          )}
          {error && (
            <p className="text-deny" role="alert" data-testid={`security-control-error-${control.control}`}>
              {error}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              variant="primary"
              size="sm"
              loading={save.isPending}
              disabled={!input}
              onClick={() => input && save.mutate(input)}
              data-testid={`security-control-save-${control.control}`}
            >
              {action}
            </Button>
            <Button variant="secondary" size="sm" disabled={save.isPending} onClick={reset} data-testid={`security-control-cancel-${control.control}`}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
