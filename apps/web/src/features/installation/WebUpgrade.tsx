// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useId, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Check, CheckCircle2, Circle, Eye, EyeOff, Fingerprint, KeyRound, Loader2, TriangleAlert, XCircle } from "lucide-react";
import type { InstallationRelease, UpgradePreflightLine, UpgradeRequestState } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useCapability } from "../projects/hooks";
import { Button, Callout, Field, Input, Segmented, Textarea, cn } from "../../components/ui";
import { Dialog } from "../../components/Dialog";
import { CodeBlock } from "../../components/CodeBlock";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { DOCS_RESTORE_URL, isManagedContainer, offeredRelease, offsiteWarning } from "./releaseStatus";
import {
  DOCS_WEB_UPGRADE_URL,
  OFFSITE_CONFIRM_PHRASE,
  POLL_MS,
  STEPS,
  activePlan,
  canCancelRequest,
  failedStep,
  isOver,
  launcherFailedStep,
  launcherPhaseLabel,
  launcherStepOf,
  launcherStepsFor,
  newRequestId,
  offeredAfter,
  offsiteConfirmed,
  oneClickVersion,
  opened,
  outcomeText,
  planVersions,
  pollEvery,
  stepOf,
} from "./webUpgradeStatus";
import { unanswered } from "./releaseNotice";
import { PlanProgress, UpgradeChoice } from "./PlanUpgrade";

/** A request that ended this long ago is no longer shown. */
const SHOW_ENDED_MS = 60 * 60_000;

/**
 * The one-click upgrade (ADR-0065 phase 2), on a server that lists
 * installation.upgrade: the request's progress when there is one, else the
 * button when every pre-flight line passes. Null otherwise: the card shows
 * the commands.
 */
export function WebUpgrade({ release }: { release: InstallationRelease }) {
  const supported = useCapability("installation.upgrade");
  const planning = useCapability("installation.upgrade-plan");
  const { api } = useSession();
  const qc = useQueryClient();
  const managed = isManagedContainer(release);
  const offered = oneClickVersion(release);
  const state = useQuery({
    queryKey: ["installation-upgrade-request"],
    queryFn: () => api.getUpgradeRequest(),
    enabled: supported,
    retry: false,
    refetchInterval: (q) => pollEvery(q.state.data, offered),
  });
  // Nothing answers (Varlatch restarts): the tab's own read finds out now,
  // says so, and asks until it is back.
  const lost = unanswered(state.error);
  useEffect(() => {
    if (lost) void qc.invalidateQueries({ queryKey: ["installation-release"] });
  }, [lost, qc]);
  // The release this page loaded with: the reload below brings the one
  // that opened, whichever answer (the request's, or /v1/meta's) comes
  // first. After the reload it is the new one, so it does not reload again.
  const [loadedWith] = useState(release.running);
  const st = state.data;
  useReloadWhenOpen(loadedWith, !!st?.request && RESTARTED.includes(st.state) && st.request.version !== loadedWith);
  // A request that ended may change the pre-flight (an undone version is
  // not offered again): the tab's release is asked again.
  const ended = st ? isOver(st.state) && !activePlan(st) : true;
  const wasEnded = useRef(ended);
  useEffect(() => {
    if (ended && !wasEnded.current) void qc.invalidateQueries({ queryKey: ["installation-release"] });
    wasEnded.current = ended;
  }, [ended, qc]);
  if (!supported || !st) return null;
  const again = offeredAfter(offered, st, managed ? release.launcher?.undone : undefined);
  const irreversible = managed && offeredRelease(release)?.rollbackSafe === false;
  const offsite = offsiteWarning(release);
  const recent = st.request && Date.now() - Date.parse(st.updatedAt ?? st.request.requestedAt) < SHOW_ENDED_MS;
  // A read credential is a host upgrade's only: in a container the launcher
  // checks no hosted copy (the backup line warns instead).
  const credential = !managed && release.readCredential === true;
  // Whether a read credential is needed is not known: no one-click upgrade
  // (it would be refused), and why instead.
  const credentialError = managed ? null : (release.readCredentialError ?? null);
  const offerable = credentialError ? null : again;
  const unknown = again && credentialError ? <ReadCredentialUnknown message={credentialError} /> : null;
  const versions = planning ? planVersions(release) : null;
  const choice =
    offerable && versions ? <UpgradeChoice versions={versions} release={release} version={offerable} offsite={offsite} /> : null;
  if (st.plan && (!st.plan.ended || Date.now() - Date.parse(st.plan.endedAt!) < SHOW_ENDED_MS)) {
    return (
      <>
        <PlanProgress plan={st.plan} state={st} running={release.running} managed={managed} />
        {st.unreadable?.includes("last.json") && !isOver(st.state) && <UnreadableRequest state={st} />}
        {st.plan.ended &&
          isOver(st.state) &&
          (choice ??
            (offerable ? <UpgradeButton version={offerable} running={release.running} managed={managed} irreversible={irreversible} offsite={offsite} readCredential={credential} /> : unknown))}
      </>
    );
  }
  if (st.request && (!isOver(st.state) || recent)) {
    return (
      <>
        <UpgradeProgress state={st} running={release.running} offered={offerable} managed={managed} irreversible={irreversible} offsite={offsite} readCredential={credential} choice={choice} />
        {isOver(st.state) && unknown}
      </>
    );
  }
  if (st.unreadable?.includes("last.json") && !isOver(st.state)) {
    return <UnreadableRequest state={st} />;
  }
  if (unknown) return unknown;
  if (choice) return choice;
  return offerable ? <UpgradeButton version={offerable} running={release.running} managed={managed} irreversible={irreversible} offsite={offsite} readCredential={credential} /> : null;
}

/**
 * The server cannot tell whether the one-click upgrade needs a read
 * credential (its backup destinations cannot be read): the upgrade is not
 * offered, as it would be refused, and the reason is shown.
 */
function ReadCredentialUnknown({ message }: { message: string }) {
  return (
    <Callout tone="warn" icon={<TriangleAlert size={16} />} data-testid="web-upgrade-read-credential-unknown" title="The one-click upgrade is not available">
      {message}
    </Callout>
  );
}

/** The states of a request from the stop on: the page reloads once the new release answers. */
const RESTARTED: UpgradeRequestState["state"][] = ["restarting", "checking", "done"];

/**
 * A request whose record cannot be read, while the host has one waiting or
 * running: no button until it ends, and nothing to cancel by its id.
 */
function UnreadableRequest({ state }: { state: UpgradeRequestState }) {
  return (
    <Callout tone="warn" icon={<TriangleAlert size={16} />} data-testid="web-upgrade-unreadable" title="The upgrade request's record cannot be read">
      The host has a request {state.state === "waiting" ? "waiting" : "under way"}, but which one is not known. It ends by itself (a waiting request
      expires after 10 minutes); then a new request replaces the record.
    </Callout>
  );
}

type CredentialKind = "token" | "key";

/** The fixed warning of an upgrade without an off-site copy (server/upgradecheck OffsiteWarning). */
const OFFSITE_TEXT =
  "Varlatch keeps a backup on this server and goes back on its own if the new release does not come up. If this server's disk fails during the upgrade, there is no copy elsewhere.";

/** The first sentence of the backup line's detail: why there is no usable off-site destination. */
function offsiteReason(line: UpgradePreflightLine): string {
  const cut = line.detail.indexOf(". ");
  return cut >= 0 ? line.detail.slice(0, cut + 1) : line.detail;
}

/**
 * "Upgrade to 0.52.0", the confirmation, then the passkey prompt (the
 * session's step-up dialog). With `offsite` (the backup line's warning: no
 * usable off-site destination, managed only), the confirmation also says
 * what an upgrade without an off-site copy keeps and loses, and the passkey
 * step opens only once the admin types the confirmation phrase; the request
 * then carries withoutOffsiteBackup, which the approval is bound to.
 *
 * On a hosted-only host installation (readCredential, ADR-0040) the dialog
 * instead takes a read credential for this one upgrade: a Download Token
 * (recommended: it expires and can be revoked) or an Archive Read Key file's
 * content. It is sent once, with the approved request, and never kept: not in
 * storage, the URL or the query cache, nor in the mutation's variables (the
 * mutation takes none); the field is cleared once it is sent, when the
 * request fails and when the dialog closes.
 */
export function UpgradeButton({
  version,
  running,
  label,
  managed = false,
  irreversible = false,
  offsite = null,
  readCredential = false,
}: {
  version: string;
  running: string;
  label?: string | undefined;
  managed?: boolean;
  irreversible?: boolean;
  offsite?: UpgradePreflightLine | null;
  readCredential?: boolean | undefined;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const [kind, setKind] = useState<CredentialKind>("token");
  const [value, setValue] = useState("");
  // The Archive Read Key's content is hidden too, until asked for.
  const [shown, setShown] = useState(false);
  // The value the request reads, once, at the moment it is sent.
  const pasted = useRef("");
  const forget = () => {
    pasted.current = "";
    setValue("");
    setShown(false);
  };
  const [typed, setTyped] = useState("");
  const withoutOffsite = managed && !!offsite;
  const ready = !withoutOffsite || offsiteConfirmed(typed);
  const ask = useMutation({
    mutationFn: () => {
      const id = newRequestId();
      if (!readCredential) return api.requestUpgrade(version, id, withoutOffsite ? { withoutOffsiteBackup: true } : {});
      const sentKind = kind;
      return api.requestUpgradeWithReadCredential(version, id, () => {
        const sent = { kind: sentKind, value: pasted.current };
        forget();
        return sent;
      });
    },
    onSuccess: (st) => {
      qc.setQueryData(["installation-upgrade-request"], st);
      setConfirming(false);
    },
    onSettled: forget,
  });
  const close = () => {
    if (ask.isPending) return;
    forget();
    setConfirming(false);
  };
  const problem = ask.error ? (approvalOutcomeMessage(ask.error) ?? errorMessage(ask.error)) : null;
  const missing = readCredential && value.trim() === "";
  const credentialField = {
    id: "web-upgrade-read-credential-value",
    "data-testid": "web-upgrade-read-credential-value",
    // "new-password": browsers ignore "off" on a password field and would
    // offer a saved sign-in password here.
    autoComplete: "new-password",
    autoCorrect: "off",
    autoCapitalize: "off",
    spellCheck: false,
    "data-1p-ignore": true,
    "data-lpignore": "true",
    value,
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
      pasted.current = e.target.value;
      setValue(e.target.value);
    },
  };
  const revealButton = (
    <Button
      size="sm"
      variant="ghost"
      icon={shown ? <EyeOff size={14} /> : <Eye size={14} />}
      data-testid="web-upgrade-read-credential-reveal"
      aria-pressed={shown}
      onClick={() => setShown(!shown)}
    >
      {shown ? "Hide" : "Show"}
    </Button>
  );
  return (
    <div className="space-y-2" data-testid="web-upgrade">
      <Button variant="primary" size="lg" data-testid="web-upgrade-button" onClick={() => (ask.reset(), setTyped(""), setConfirming(true))}>
        {label ?? `Upgrade to ${version}`}
      </Button>
      <p className="text-muted">
        {managed
          ? irreversible
            ? withoutOffsite
              ? "This upgrade is irreversible. Approve with a trusted passkey now and again after the pre-flight checks pass, before Varlatch stops."
              : "This upgrade is irreversible: you approve once with a trusted passkey before the pre-flight backup, and a second time after the backup succeeds before Varlatch stops."
            : withoutOffsite
              ? "There is no usable off-site backup destination: the container launcher verifies the release signature, takes an offline snapshot on this server, and upgrades once you confirm going without an off-site copy. You approve with a trusted passkey."
              : "The container launcher verifies the release signature, backs up off-host, takes an offline snapshot, and upgrades. You approve with a trusted passkey."
          : "The host verifies the release again, backs up off the host, and upgrades. You approve with a trusted passkey."}
      </p>
      <Dialog
        open={confirming}
        onClose={close}
        title={`Upgrade Varlatch to ${version}?`}
        description={managed ? `From ${running}. The container launcher runs the upgrade; this page follows.` : `From ${running}. The host does it; this page follows.`}
        data-testid="web-upgrade-confirm"
        footer={
          <>
            <Button onClick={close} disabled={ask.isPending}>
              Cancel
            </Button>
            <Button
              long
              variant="primary"
              icon={<Fingerprint size={16} />}
              loading={ask.isPending}
              disabled={!ready || missing}
              data-testid="web-upgrade-confirm-button"
              onClick={() => ready && !missing && ask.mutate()}
            >
              {withoutOffsite ? "Approve with a passkey and upgrade without an off-site copy" : "Approve with a passkey and upgrade"}
            </Button>
          </>
        }
      >
        <ol className="list-decimal space-y-1.5 pl-5 text-[13px]" data-testid="web-upgrade-confirm-steps">
          {managed ? (
            <>
              <li>varlatchd stages {version} and the container launcher verifies its signature and SHA-256 hashes again.</li>
              {withoutOffsite ? (
                <li>The launcher checks that the upgrade can proceed before stopping Varlatch. No copy goes off-site.</li>
              ) : (
                <li>The launcher backs up to your off-host destination and takes a verified offline snapshot. If that fails, nothing stops.</li>
              )}
              {irreversible && (
                <li>
                  {withoutOffsite ? "After the pre-flight checks pass" : "After the pre-flight backup succeeds"}, the launcher pauses before stopping Varlatch and asks for a second passkey approval bound to
                  this operation and its verified binary digests.
                </li>
              )}
              {withoutOffsite && (
                <li>
                  The launcher stops Varlatch, takes an offline snapshot on this server, and checks that it restores. If the
                  snapshot or its check fails, {running} serves again.
                </li>
              )}
              {withoutOffsite
                ? <li>After the snapshot passes its restore check, the launcher swaps the release and starts {version}.</li>
                : <li>It admits {version} into the runtime volume, stops Varlatch, swaps the release, and starts {version}.</li>}
              <li>
                {irreversible
                  ? `When ${version}'s health checks pass it commits. Going back means restoring the backup taken during this upgrade; every change after it would be lost.`
                  : `When ${version}'s health checks pass it commits; when one fails, ${running} serves again automatically.`}
              </li>
            </>
          ) : (
            <>
              <li>The host finds {version} again and verifies its signature and files.</li>
              <li>It takes an encrypted snapshot, delivers it to your backup destination and checks the delivered copy. If that fails, nothing stops.</li>
              <li>It stops Varlatch, updates a copy of the database, and starts {version}.</li>
              <li>When {version}'s health checks pass it opens; when one fails, {running} serves again, with every change kept.</li>
            </>
          )}
        </ol>
        {readCredential && (
          <div className="mt-3 space-y-2" data-testid="web-upgrade-read-credential">
            <Callout tone="info" icon={<KeyRound size={16} />} data-testid="web-upgrade-read-credential-why">
              Your backups go to the hosted backup service, which this host can deliver to but never read from. To check the delivered copy before the
              upgrade, paste a read credential for this upgrade only. A Download Token is recommended: it expires after an hour and you can revoke it in the
              portal. The Archive Read Key does not expire, and belongs off this host. Varlatch keeps it in memory for this upgrade and never stores it.
            </Callout>
            <Segmented<CredentialKind>
              value={kind}
              onChange={setKind}
              aria-label="Read credential"
              options={[
                { value: "token", label: "Download Token", "data-testid": "web-upgrade-read-credential-token" },
                { value: "key", label: "Archive Read Key", "data-testid": "web-upgrade-read-credential-key" },
              ]}
            />
            <Field
              label={kind === "token" ? "Download Token" : "The Archive Read Key file's content"}
              htmlFor="web-upgrade-read-credential-value"
              hint={kind === "token" ? "From the portal: vlbt_…" : "The whole file, as the portal gave it."}
            >
              {kind === "key" && shown ? (
                <div className="space-y-1">
                  <Textarea {...credentialField} data-hidden={false} className="w-full" mono rows={6} />
                  {revealButton}
                </div>
              ) : (
                // Masked by the browser itself, as a password: the token
                // always, the key until "Show". A key pasted here loses
                // its line breaks, which its JSON does not need.
                <div className="space-y-1">
                  <Input {...credentialField} data-hidden={kind === "key" ? true : undefined} type="password" className="w-full" mono />
                  {kind === "key" && revealButton}
                </div>
              )}
            </Field>
          </div>
        )}
        {irreversible && (
          <Callout tone="warn" icon={<TriangleAlert size={16} />} className="mt-3" data-testid="web-upgrade-irreversible-warning">
            Going back means restoring the backup taken during this upgrade; every change after it would be lost.
          </Callout>
        )}
        {withoutOffsite && offsite && (
          <OffsiteConfirm offsite={offsite} typed={typed} onTyped={setTyped} disabled={ask.isPending} />
        )}
        <Callout tone="warn" icon={<TriangleAlert size={16} />} className="mt-3" data-testid="web-upgrade-downtime">
          Varlatch is unavailable for about a minute while it restarts. CLI commands, Brokers and syncs that run then fail or wait; webhooks and syncs catch
          up after.
        </Callout>
        {problem && (
          <Callout tone="danger" icon={<TriangleAlert size={16} />} className="mt-3" role="alert" data-testid="web-upgrade-error">
            {problem}
          </Callout>
        )}
      </Dialog>
    </div>
  );
}

/** The warning of an upgrade without an off-site copy, and the phrase that confirms it. */
export function OffsiteConfirm({ offsite, typed, onTyped, disabled }: { offsite: UpgradePreflightLine; typed: string; onTyped: (v: string) => void; disabled: boolean }) {
  const typedId = useId();
  const typedHelpId = useId();
  return (
    <div className="mt-3 space-y-3" data-testid="web-upgrade-offsite">
      <Callout tone="warn" icon={<TriangleAlert size={16} />} title="No off-site copy" data-testid="web-upgrade-offsite-warning">
        <p>{OFFSITE_TEXT}</p>
        <p className="mt-1 text-muted">{offsiteReason(offsite)}</p>
      </Callout>
      <div className="space-y-1.5">
        <label htmlFor={typedId} className="block text-[13px] text-muted">
          Type <span className="rounded bg-inset px-1.5 py-0.5 font-mono text-fg">{OFFSITE_CONFIRM_PHRASE}</span> to upgrade without an off-site copy
        </label>
        <div className="relative">
          <Input
            id={typedId}
            aria-describedby={typedHelpId}
            data-testid="web-upgrade-offsite-confirm"
            data-autofocus
            mono
            className="w-full pr-8"
            value={typed}
            autoComplete="off"
            spellCheck={false}
            disabled={disabled}
            onChange={(e) => onTyped(e.target.value)}
          />
          {offsiteConfirmed(typed) && <Check size={15} aria-hidden="true" className="absolute right-2.5 top-1/2 -translate-y-1/2 text-accent" />}
        </div>
        <p id={typedHelpId} className="text-[12px] text-muted">
          The passkey approval names this choice, and the launcher checks again that no off-site destination can be used.
        </p>
      </div>
    </div>
  );
}

/** The request's steps, its outcome, and the cancel while cancellable. */
export function UpgradeProgress({
  state,
  running,
  offered,
  managed = false,
  irreversible = false,
  offsite = null,
  readCredential = false,
  choice = null,
  step = false,
}: {
  state: UpgradeRequestState;
  running: string;
  offered: string | null;
  managed?: boolean;
  irreversible?: boolean;
  offsite?: UpgradePreflightLine | null;
  readCredential?: boolean | undefined;
  /** What to offer once it is over, in place of the button for one release. */
  choice?: React.ReactNode;
  /** A step of a plan, shown in the plan's own progress, which cancels it. */
  step?: boolean;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const [tooLate, setTooLate] = useState(false);
  const cancel = useMutation({
    mutationFn: () => api.cancelUpgradeRequest(state.request!.id),
    onSuccess: (st) => {
      setTooLate(st.cancelled === false);
      qc.setQueryData(["installation-upgrade-request"], st);
    },
  });
  const confirm = useMutation({
    mutationFn: () => api.confirmUpgradeRequest(state.request!.id),
    onSuccess: (st) => {
      qc.setQueryData(["installation-upgrade-request"], st);
    },
  });
  const confirmProblem = confirm.error ? (approvalOutcomeMessage(confirm.error) ?? errorMessage(confirm.error)) : null;
  const steps = managed ? launcherStepsFor(state) : STEPS;
  const at = managed ? launcherStepOf(state) : stepOf(state.state);
  const failAt = managed ? launcherFailedStep(state) : failedStep(state);
  const outcome = outcomeText(state, tooLate, managed);
  const over = isOver(state.state);
  const version = state.request?.version ?? "";
  const title = state.request?.kind === "rollback" ? `Rollback to ${version}` : `Upgrade to ${version}`;
  const isRollbackRefusal = managed && state.state === "refused" && (state.reason === "rollback-refused" || state.request?.kind === "rollback");
  return (
    <div className="space-y-3 rounded-lg border border-bd px-4 py-3" data-testid="web-upgrade-progress" data-state={state.state}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium">{title}</p>
        {managed && state.launcherPhase && !over && (
          <span className="font-mono text-xs text-muted" data-testid="web-upgrade-launcher-phase">
            Phase: {launcherPhaseLabel(state.launcherPhase, state.request?.withoutOffsiteBackup)} ({state.launcherPhase})
          </span>
        )}
      </div>
      <ol className="space-y-1.5" aria-live="polite" aria-label={managed ? "The launcher's steps" : "The host's steps"} data-testid="web-upgrade-steps">
        {steps.map((step, i) => {
          const done = state.state === "done" || (failAt >= 0 ? i < failAt : at > i);
          const current = at === i && !over;
          const failedHere = failAt === i;
          return (
            <li key={step.label} className={cn("flex items-center gap-2", !done && !current && "text-muted")} data-testid={`web-upgrade-step-${i}`} data-done={done}>
              {done ? (
                <CheckCircle2 size={15} className="text-ok" aria-hidden="true" />
              ) : current ? (
                <Loader2 size={15} className="animate-spin" aria-hidden="true" />
              ) : failedHere ? (
                <XCircle size={15} className="text-danger" aria-hidden="true" />
              ) : (
                <Circle size={15} aria-hidden="true" />
              )}
              {step.label}
            </li>
          );
        })}
      </ol>
      {managed && state.launcherPhase === "verified" && !over && state.request?.kind !== "rollback" && !state.request?.withoutOffsiteBackup && (
        <p className="text-[13px] text-muted" data-testid="web-upgrade-backup-time">
          Varlatch keeps working while it backs up, which can take several minutes, longer for a large database.
        </p>
      )}
      {managed && state.state === "awaiting-approval" && state.request && (
        <Callout tone="warn" icon={<TriangleAlert size={16} />} title="Second passkey approval required" data-testid="web-upgrade-second-approval">
          <div className="space-y-2">
            <p>
              {state.request.withoutOffsiteBackup
                ? "Pre-flight checks passed. No off-site copy. After stopping Varlatch, the launcher takes and checks a local snapshot."
                : `Pre-flight backup succeeded${state.snapshotArchiveId ? ` (archive ${state.snapshotArchiveId})` : ""}.`}{" "}
              Going back means restoring the
              backup taken during this upgrade; every change after it would be lost.
            </p>
            {(state.operationId || (state.fromDigest && state.toDigest)) && (
              <p className="font-mono text-xs text-muted">
                {state.operationId && <>Operation {state.operationId}</>}
                {state.operationId && state.fromDigest && state.toDigest && " · "}
                {state.fromDigest && state.toDigest && (
                  <>
                    Digests {state.fromDigest.slice(0, 12)}… → {state.toDigest.slice(0, 12)}…
                  </>
                )}
              </p>
            )}
            <div className="pt-1">
              <Button
                long
                variant="primary"
                icon={<Fingerprint size={16} />}
                loading={confirm.isPending}
                data-testid="web-upgrade-second-approval-button"
                onClick={() => confirm.mutate()}
              >
                Approve with a passkey and continue
              </Button>
            </div>
            {confirmProblem && (
              <p className="text-danger" role="alert" data-testid="web-upgrade-second-approval-error">
                {confirmProblem}
              </p>
            )}
          </div>
        </Callout>
      )}
      {state.noAnswer && !over && (
        <Callout tone="warn" icon={<TriangleAlert size={16} />} data-testid="web-upgrade-no-answer" title={managed ? "The launcher did not answer" : "The host helper did not answer"}>
          {managed ? (
            <>
              The launcher phase has exceeded its expected time. Inspect its status in the container:
              <CodeBlock lines={["docker exec <container> launcher status"]} />
            </>
          ) : (
            <>
              Nothing happened on the host for 2 minutes. See whether its units run, on the host:
              <CodeBlock lines={["sudo systemctl status varlatch-upgrade.path varlatch-upgrade.service", "sudo journalctl -u varlatch-upgrade.service"]} />
            </>
          )}
        </Callout>
      )}
      {outcome && (
        <Callout
          tone={outcome.tone === "ok" ? "success" : outcome.tone}
          role={outcome.tone === "danger" || outcome.tone === "warn" ? "alert" : "status"}
          data-testid="web-upgrade-outcome"
          data-reason={state.reason ?? ""}
        >
          {outcome.text}
          {isRollbackRefusal && (
            <>
              {" "}
              <a href={DOCS_RESTORE_URL} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">
                Restoring from a backup
                <ArrowUpRight size={13} />
              </a>
            </>
          )}
        </Callout>
      )}
      <div className="flex flex-wrap items-center gap-3">
        {!step && canCancelRequest(state, managed) && !tooLate && (
          <Button variant="danger" loading={cancel.isPending} data-testid="web-upgrade-cancel" onClick={() => cancel.mutate()}>
            Cancel the request
          </Button>
        )}
        {over && !choice && offered && (
          <UpgradeButton
            version={offered}
            running={running}
            managed={managed}
            irreversible={irreversible}
            offsite={offsite}
            readCredential={readCredential}
            label={offered === version ? `Upgrade to ${offered} again` : undefined}
          />
        )}
        {!step && (
          <a href={DOCS_WEB_UPGRADE_URL} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">
            Upgrading from the web app
            <ArrowUpRight size={13} />
          </a>
        )}
      </div>
      {over && choice}
      {cancel.error && (
        <Callout tone="danger" icon={<TriangleAlert size={16} />} role="alert">
          {errorMessage(cancel.error)}
        </Callout>
      )}
    </div>
  );
}

/**
 * Through the restart: polls /v1/meta (it answers without a session), at
 * once and then every POLL_MS, and reloads the page once, when another
 * release than `loadedWith` answers: the new one open (Decision 8). Armed
 * from the stop through done, so a request that says done before /v1/meta
 * is asked still reloads. A failed health check keeps `loadedWith`, and the
 * tab's state says undone.
 */
function useReloadWhenOpen(loadedWith: string, active: boolean) {
  const reloaded = useRef(false);
  useEffect(() => {
    if (!active) return;
    let stopped = false;
    const look = () =>
      void fetch("/v1/meta", { cache: "no-store" })
        .then((r) => (r.ok ? (r.json() as Promise<{ serverVersion?: string }>) : null))
        .then((m) => {
          if (stopped || reloaded.current || !m || !opened(loadedWith, m.serverVersion)) return;
          reloaded.current = true;
          window.location.reload();
        })
        .catch(() => undefined);
    look();
    const timer = window.setInterval(look, POLL_MS);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [loadedWith, active]);
}
