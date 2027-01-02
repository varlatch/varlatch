// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { OctagonX, Snowflake } from "lucide-react";
import type { IncidentFreeze } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { formatDateTime } from "../../lib/time";
import { Button, Callout, Field, Fold, Input } from "../../components/ui";
import { Dialog, useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { useCapability } from "../projects/hooks";
import { Group } from "./Group";

/**
 * The incident freeze in the dashboard (ADR-0055 Decision 11). "Freeze…"
 * on the Security page says what stops and asks for a reason and the slug. While frozen, every Organization page shows a banner;
 * pages outside the exceptions show only the banner; the Security page
 * shows who froze it, when and why, with "Lift freeze", which asks for the
 * person's approval with a trusted passkey through the session's approval
 * dialog. Everything here is read from varlatchd: the Convex token leaves
 * a frozen Organization out.
 */

export const incidentFreezeKey = (org: string) => ["incident-freeze", org] as const;

/** The open freeze, the Sync Targets that resume on the lift, and the last freezes; every member may read it. */
export function useIncidentFreeze(org: string | undefined) {
  const { api } = useSession();
  const supported = useCapability("organizations.incident-freeze");
  return useQuery({
    queryKey: incidentFreezeKey(org ?? ""),
    queryFn: () => api.incidentFreeze(org as string),
    enabled: supported && Boolean(org),
    refetchInterval: 30_000,
    retry: false,
  });
}

/** What freezing does, in short. */
export const FREEZE_SUMMARY = [
  "Nearly everything here stops at once, reading values included: people, varlatch run, CI jobs and deploys are refused, and so are changes.",
  "Apps and runs that already have their values keep them, and no token is ended.",
  "Integrations stop sending. Webhooks and the audit log keep going.",
  "It stays that way until an admin lifts it with a passkey.",
];

/** The rest of it, for who wants to know exactly. */
export const FREEZE_DETAILS = [
  "Everything else is refused, such as new projects, invitations, tokens and access. Still possible: looking at people, machines, access and the audit log; ending tokens and access; removing people; pausing integrations; changing the protections.",
  "Every open approval of this organization is closed.",
  "Whoever runs this server can lift it too, with varlatchd admin unfreeze.",
  "If your deploys or rollbacks get their keys from this organization, keep those keys outside Varlatch first. Machine tokens from here are refused too.",
];

/**
 * The organization pages that work while frozen: their reads and actions
 * are inspection, audit or recovery. Connections shows its frozen view
 * (the lists and revocation, without the GitHub App and the changes the
 * freeze refuses); the GitHub App's registration callback below it does
 * not work. Every other page shows only the banner.
 */
const PAGES_WHILE_FROZEN = ["security", "access", "audit", "settings"];
const EXACT_PAGES_WHILE_FROZEN = ["connections"];
// A project's Integrations tab (its frozen view: import allowances, listed
// and revocable, and a pointer to Connections for the integrations) and a
// planned move's page: their reads are inspection.
const PROJECT_PAGES_WHILE_FROZEN = [/^p\/[^/]+\/integrations$/, /^p\/[^/]+\/moves\/[^/]+$/];

export function pageWorksWhileFrozen(pathname: string, org: string): boolean {
  const prefix = `/o/${org}`;
  if (!pathname.startsWith(prefix)) return false;
  const rest = pathname.slice(prefix.length).replace(/^\/+|\/+$/g, "");
  return (
    PAGES_WHILE_FROZEN.includes(rest.split("/")[0] ?? "") ||
    EXACT_PAGES_WHILE_FROZEN.includes(rest) ||
    PROJECT_PAGES_WHILE_FROZEN.some((page) => page.test(rest))
  );
}

/** Whether the organization is frozen for an incident now (false while unknown). */
export function useFrozen(org: string | undefined): boolean {
  return Boolean(useIncidentFreeze(org).data?.freeze);
}

function FreezeBanner({ org, freeze, onlyBanner }: { org: string; freeze: IncidentFreeze; onlyBanner: boolean }) {
  return (
    <Callout
      tone="danger"
      icon={<Snowflake size={16} />}
      title="This organization is frozen"
      className="mb-4"
      role="status"
      data-testid="incident-freeze-banner"
      actions={
        <Link to={`/o/${org}/security#security-freeze`} className="text-[13px] font-medium underline-offset-2 hover:underline" data-testid="incident-freeze-review">
          Open Security
        </Link>
      }
    >
      <p>
        Frozen since {formatDateTime(freeze.frozenAt)} by {freeze.frozenBy.name ?? freeze.frozenBy.id}: {freeze.reason}
      </p>
      <p className="text-muted">
        {onlyBanner
          ? "Nothing here can be read or changed until an admin lifts it. Access, Security and the audit log still work."
          : "Values can't be read or changed. You can look at who has access, end it, and read the audit log."}
      </p>
    </Callout>
  );
}

/**
 * The banner on every page of a frozen organization; the page itself only
 * where it can work. An address without a page (`notFound`) has nothing to
 * refuse: it says so under the banner.
 */
export function FreezeGate({ org, notFound = false, children }: { org: string | undefined; notFound?: boolean; children: React.ReactNode }) {
  const state = useIncidentFreeze(org);
  const { pathname } = useLocation();
  const freeze = state.data?.freeze ?? null;
  if (!org || !freeze) return <>{children}</>;
  const works = notFound || pageWorksWhileFrozen(pathname, org);
  return (
    <>
      <FreezeBanner org={org} freeze={freeze} onlyBanner={!works} />
      {works ? children : null}
    </>
  );
}

/** The Security page's section: freeze, or the open freeze with "Lift it". */
export function IncidentFreezeCard({ org, orgName, admin }: { org: string; orgName: string; admin: boolean }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const confirm = useConfirm();
  const supported = useCapability("organizations.incident-freeze");
  const state = useIncidentFreeze(org);
  const [asking, setAsking] = useState(false);
  const done = async (title: string, description?: string) => {
    // Everything the freeze refused or allowed changes: read it all again.
    await qc.invalidateQueries();
    toast.success(title, description ? { description } : undefined);
  };
  const freezeIt = useMutation({
    mutationFn: (why: string) => api.freezeOrganization(org, why),
    onSuccess: () => {
      setAsking(false);
      return done(`${orgName} is frozen`, "Lift it here when it is safe again.");
    },
    onError: (err) => toast.error(`Could not freeze ${orgName}`, { description: errorMessage(err) }),
  });
  const lift = useMutation({
    mutationFn: (freezeId: string) => api.liftIncidentFreeze(org, freezeId),
    onSuccess: (r) => done(`${orgName} is no longer frozen`, r.resumingTargets && r.resumingTargets.length > 0 ? `${integrations(r.resumingTargets.length)} sending again.` : undefined),
    onError: (err) => toast.error("Could not lift the freeze", { description: errorMessage(err) }),
  });
  if (!supported) return null;
  const freeze = state.data?.freeze ?? null;
  // null: the caller may not read the integrations (config.sync.manage).
  const targets = state.data?.resumingTargets ?? null;

  const askLift = async (f: IncidentFreeze) => {
    const ok = await confirm({
      title: `Lift the freeze of ${orgName}?`,
      description: "What was ended during the freeze stays ended. It asks for your passkey.",
      consequences:
        targets === null
          ? [{ text: "Integrations that were not paused or stopped send again." }]
          : targets.length === 0
            ? [{ text: "No integration starts sending." }]
            : targets.map((t) => ({ text: `${t.projectSlug}/${t.environmentName} sends to ${t.destination} (${t.platform}) again.` })),
      confirmLabel: "Lift the freeze",
    });
    if (ok) lift.mutate(f.id);
  };

  if (freeze) {
    return (
      <div id="security-freeze" className="scroll-mt-6" data-testid="incident-freeze">
        <Callout
          tone="danger"
          icon={<OctagonX size={16} />}
          title={`${orgName} was frozen by ${freeze.frozenBy.name ?? freeze.frozenBy.id} on ${formatDateTime(freeze.frozenAt)}`}
          data-testid="incident-freeze-open"
          actions={
            admin ? (
              <Button variant="secondary" loading={lift.isPending} onClick={() => void askLift(freeze)} data-testid="lift-freeze">
                Lift the freeze…
              </Button>
            ) : undefined
          }
        >
          <p>Reason: {freeze.reason}</p>
          <p className="text-muted">
            {targets === null
              ? "Integrations that were not paused or stopped send again when it is lifted."
              : targets.length === 0
                ? "No integration starts sending when it is lifted."
                : `${integrations(targets.length)} sending again when it is lifted.`}
          </p>
        </Callout>
      </div>
    );
  }
  // Only an admin can freeze: nothing to offer anyone else.
  if (!admin) return null;
  return (
    <Group id="security-freeze" title="In an emergency" danger data-testid="incident-freeze">
      <div className="flex items-center justify-between gap-4 px-5 py-4">
        <div className="min-w-0">
          <p className="text-[14px] font-medium">Freeze {orgName}</p>
          {state.error ? (
            <p className="mt-0.5 text-[13px] text-deny" role="alert">
              Could not check whether it is frozen. {errorMessage(state.error)}
            </p>
          ) : (
            <p className="mt-0.5 text-[13px] text-muted">Stops nearly everything here at once, for people and machines. You see the effects before you confirm.</p>
          )}
        </div>
        <Button variant="danger" className="shrink-0" disabled={state.data === undefined} onClick={() => setAsking(true)} data-testid="freeze-ask">
          Freeze…
        </Button>
      </div>
      {asking && <FreezeDialog org={org} orgName={orgName} pending={freezeIt.isPending} onClose={() => setAsking(false)} onFreeze={(why) => freezeIt.mutate(why)} />}
    </Group>
  );
}

const integrations = (n: number) => (n === 1 ? "One integration starts" : `${n} integrations start`);

function FreezeDialog({ org, orgName, pending, onClose, onFreeze }: { org: string; orgName: string; pending: boolean; onClose: () => void; onFreeze: (reason: string) => void }) {
  const [reason, setReason] = useState("");
  const [typed, setTyped] = useState("");
  const ready = reason.trim() !== "" && reason.trim().length <= 200 && typed === org && !pending;
  const submit = () => {
    if (ready) onFreeze(reason.trim());
  };
  return (
    <Dialog
      open
      onClose={onClose}
      dismissable={!pending}
      tone="danger"
      size="sm"
      title={`Freeze ${orgName}?`}
      data-testid="freeze-dialog"
      footer={
        <>
          <Button variant="secondary" disabled={pending} onClick={onClose}>
            Cancel
          </Button>
          <Button long variant="danger-solid" disabled={!ready} loading={pending} onClick={submit} data-testid="freeze-org">
            Freeze {orgName}
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <ul className="list-disc space-y-2 pl-4 text-[13px]" data-testid="freeze-summary">
          {FREEZE_SUMMARY.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        <Fold title="What else happens" data-testid="freeze-details">
          <ul className="list-disc space-y-2 pl-4 text-[13px]">
            {FREEZE_DETAILS.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </Fold>
        <Field label="Why?" hint="Everyone here sees this.">
          <Input className="w-full" value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} data-testid="freeze-reason" data-autofocus />
        </Field>
        <Field
          label={
            <>
              Type <span className="rounded bg-inset px-1.5 py-0.5 font-mono">{org}</span> to confirm
            </>
          }
        >
          <Input mono className="w-full" autoComplete="off" spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} data-testid="freeze-type" />
        </Field>
      </form>
    </Dialog>
  );
}
