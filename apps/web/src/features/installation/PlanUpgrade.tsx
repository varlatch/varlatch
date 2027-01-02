// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Circle, Fingerprint, Loader2, TriangleAlert, XCircle } from "lucide-react";
import type { InstallationRelease, UpgradePlan, UpgradePreflightLine, UpgradeRequestState } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { Button, Callout, Segmented, cn } from "../../components/ui";
import { Dialog } from "../../components/Dialog";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { isOver, isPlanStep, newPlanId, offsiteConfirmed, planOutcome } from "./webUpgradeStatus";
import { afterTogether, isManagedContainer } from "./releaseStatus";
import { OffsiteConfirm, UpgradeButton, UpgradeProgress } from "./WebUpgrade";

type Mode = "together" | "one";

/**
 * An installation several releases behind: all together, with one approval,
 * or one by one. It opens on "All together" when one approval gets
 * to the newest release.
 */
export function UpgradeChoice({
  versions,
  release,
  version,
  offsite,
}: {
  versions: string[];
  release: InstallationRelease;
  /** The next release, for one by one. */
  version: string;
  offsite: UpgradePreflightLine | null;
}) {
  const [chosen, setChosen] = useState<Mode | null>(null);
  const { running } = release;
  const managed = isManagedContainer(release);
  const path = release.path ?? [];
  const mode = chosen ?? (versions.length === path.length ? "together" : "one");
  const after = path[versions.length];
  return (
    <div className="space-y-3" data-testid="web-upgrade-choice" data-mode={mode}>
      <Segmented<Mode>
        value={mode}
        onChange={setChosen}
        aria-label="How to upgrade"
        options={[
          { value: "together", label: "All together", "data-testid": "web-upgrade-together" },
          { value: "one", label: "One by one", "data-testid": "web-upgrade-one" },
        ]}
      />
      {mode === "together" ? (
        <>
          <PlanButton versions={versions} running={running} managed={managed} offsite={offsite} />
          {after && (
            <p className="text-muted" data-testid="web-upgrade-plan-after">
              This gets to {versions[versions.length - 1]}. {afterTogether(release, after)}
            </p>
          )}
        </>
      ) : (
        <UpgradeButton version={version} running={running} managed={managed} offsite={offsite} />
      )}
    </div>
  );
}

/** "Upgrade to 0.54.0 in 3 steps", what the one approval covers, then the passkey prompt. */
function PlanButton({ versions, running, managed, offsite }: { versions: string[]; running: string; managed: boolean; offsite: UpgradePreflightLine | null }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const [typed, setTyped] = useState("");
  const n = versions.length;
  const last = versions[n - 1]!;
  const ready = !offsite || offsiteConfirmed(typed);
  const ask = useMutation({
    mutationFn: () => api.requestUpgradePlan(newPlanId(), versions, offsite ? { withoutOffsiteBackup: true } : {}),
    onSuccess: (st) => {
      qc.setQueryData(["installation-upgrade-request"], st);
      setConfirming(false);
    },
  });
  const close = () => {
    if (!ask.isPending) setConfirming(false);
  };
  const problem = ask.error ? (approvalOutcomeMessage(ask.error) ?? errorMessage(ask.error)) : null;
  return (
    <div className="space-y-2" data-testid="web-upgrade-plan">
      <Button variant="primary" size="lg" data-testid="web-upgrade-plan-button" onClick={() => (ask.reset(), setTyped(""), setConfirming(true))}>
        Upgrade to {last} in {n} steps
      </Button>
      <p className="text-muted">You approve once with a trusted passkey. Varlatch then goes through the releases one after the other, and stops at the first that does not succeed. Afterwards you can go back to {versions[n - 2]} without a restore, not further.</p>
      <Dialog
        open={confirming}
        onClose={close}
        title={`Upgrade Varlatch to ${last} in ${n} steps?`}
        description={`From ${running}. The ${managed ? "container launcher" : "host"} runs each upgrade; this page follows.`}
        data-testid="web-upgrade-plan-confirm"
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
              disabled={!ready}
              data-testid="web-upgrade-plan-confirm-button"
              onClick={() => ready && ask.mutate()}
            >
              {offsite ? "Approve, and upgrade without an off-site copy" : "Approve with a passkey and upgrade"}
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-[13px]">
          <ol className="list-decimal space-y-1 pl-5" aria-label="Steps" data-testid="web-upgrade-plan-steps">
            {versions.map((v, i) => (
              <li key={v}>
                <span className="font-mono">{i === 0 ? running : versions[i - 1]}</span> to <span className="font-mono">{v}</span>
              </li>
            ))}
          </ol>
          <ul className="list-disc space-y-1.5 pl-5">
            <li>
              Each step is verified and backed up{offsite ? " on this server" : ""}. If its health checks fail, the release before it serves again, and no step follows.
            </li>
            <li>Afterwards you can go back to {versions[n - 2]} without a restore. Going back further means restoring a backup, which loses every change made after it.</li>
            <li>The approval is valid for 2 hours: a step that has not started by then does not run. {managed ? "You can cancel until the last step stops Varlatch." : "You can cancel on the way: a step that the host already took goes on, and no step follows."}</li>
          </ul>
        </div>
        {offsite && <OffsiteConfirm offsite={offsite} typed={typed} onTyped={setTyped} disabled={ask.isPending} />}
        <Callout tone="warn" icon={<TriangleAlert size={16} />} className="mt-3" data-testid="web-upgrade-plan-downtime">
          Varlatch stops {n} times, for about a minute each, and serves in between. CLI commands, Brokers and syncs that run then fail or wait; webhooks and
          syncs catch up after.
        </Callout>
        {problem && (
          <Callout tone="danger" icon={<TriangleAlert size={16} />} className="mt-3" role="alert" data-testid="web-upgrade-plan-error">
            {problem}
          </Callout>
        )}
      </Dialog>
    </div>
  );
}

/** The plan's releases, the step under way, how it ended, and the cancel while it is active. */
export function PlanProgress({ plan, state, running, managed }: { plan: UpgradePlan; state: UpgradeRequestState; running: string; managed: boolean }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const cancel = useMutation({
    mutationFn: () => api.cancelUpgradePlan(plan.id),
    onSuccess: (st) => qc.setQueryData(["installation-upgrade-request"], st),
  });
  const active = !plan.ended;
  const outcome = planOutcome(plan, state, running, managed);
  // The step under way, or the one the plan stopped at.
  const at = plan.steps.findIndex((s) => s.requestId === state.request?.id);
  const underway = isPlanStep(plan, state) && !isOver(state.state);
  const wentWrong = plan.ended === "stopped" || ["undone", "failed", "interrupted"].includes(state.state);
  const showStep = underway || (!active && wentWrong && at >= 0 && at === plan.reached);
  return (
    <div className="space-y-3 rounded-lg border border-bd px-4 py-3" data-testid="web-upgrade-plan-progress" data-ended={plan.ended ?? ""}>
      <p className="font-medium">
        Upgrade to {plan.steps[plan.steps.length - 1]!.version} in {plan.steps.length} steps
      </p>
      <ol className="space-y-1.5" aria-live="polite" aria-label="Releases" data-testid="web-upgrade-plan-releases">
        {plan.steps.map((step, i) => {
          const done = i < plan.reached;
          const current = i === plan.reached && (active || underway);
          const failed = i === plan.reached && plan.ended === "stopped";
          return (
            <li key={step.version} className={cn("flex items-center gap-2", !done && !current && "text-muted")} data-testid={`web-upgrade-plan-release-${i}`} data-done={done} data-current={current}>
              {done ? (
                <CheckCircle2 size={15} className="text-ok" aria-hidden="true" />
              ) : current ? (
                <Loader2 size={15} className="animate-spin" aria-hidden="true" />
              ) : failed ? (
                <XCircle size={15} className="text-danger" aria-hidden="true" />
              ) : (
                <Circle size={15} aria-hidden="true" />
              )}
              <span className="shrink-0 font-mono">{step.version}</span>
              {current && !underway && isOver(state.state) && <span className="text-muted">{managed ? "Checking and downloading" : "Checking"}</span>}
              <span className="sr-only">{done ? "(done)" : failed ? "(not done)" : ""}</span>
            </li>
          );
        })}
      </ol>
      {showStep && <UpgradeProgress key={state.request!.id} state={state} running={running} offered={null} managed={managed} step />}
      {outcome && (
        <Callout tone={outcome.tone === "ok" ? "success" : outcome.tone} role={outcome.tone === "danger" || outcome.tone === "warn" ? "alert" : "status"} data-testid="web-upgrade-plan-outcome" data-reason={plan.reason ?? ""}>
          {outcome.text}
        </Callout>
      )}
      {active && (
        <Button variant="danger" loading={cancel.isPending} data-testid="web-upgrade-plan-cancel" onClick={() => cancel.mutate()}>
          Cancel the upgrade
        </Button>
      )}
      {cancel.error && (
        <Callout tone="danger" icon={<TriangleAlert size={16} />} role="alert">
          {errorMessage(cancel.error)}
        </Callout>
      )}
    </div>
  );
}
