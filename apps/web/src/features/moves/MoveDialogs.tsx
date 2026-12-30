// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import type { ImportAllowance, PlatformConnection, Project, SyncMove, Tier } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { isPermissionDenied } from "../../lib/apiError";
import { useSession } from "../../lib/session";
import { useViewScope } from "../../lib/orgView";
import { Dialog } from "../../components/Dialog";
import { Button, Callout, Field, Select } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { MoveFields, useMoveDestination, type MoveDestination } from "./MoveFields";
import { MovePlanView } from "./MovePlanView";
import { adminPlanNeeds, moveKeys, planFailure } from "./model";

/**
 * "Move an app in", an admin's plan: the Connection, the application and
 * the new environment. Planning only reads the application; what it
 * staged opens on the move's own page. When nothing qualifies, the
 * projection of what was read shows here, since nothing was staged.
 */
export function MoveInDialog({
  org,
  project,
  environmentNames,
  connections,
  held = false,
  onClose,
  onPlanned,
}: {
  org: string;
  project: string;
  /** The permissions are being asked again: the draft stays, and is not sent. */
  held?: boolean;
  environmentNames: readonly string[];
  connections: PlatformConnection[];
  onClose: () => void;
  /** With the project the plan was sent for, which the caller checks is still on screen. */
  onPlanned: (move: SyncMove, applicationLabel: string | undefined, project: string) => void;
}) {
  const { api } = useSession();
  const scope = useViewScope();
  const qc = useQueryClient();
  const state = useMoveDestination(connections, { existingNames: environmentNames });
  const [appLabel, setAppLabel] = useState<string | undefined>();
  const mounted = useMounted();
  // The request carries what it was made with: the answer is read against
  // that, never against what the fields hold by the time it arrives.
  const plan = useMutation({
    mutationFn: (sent: { project: string; destination: MoveDestination; label: string | undefined }) => api.planMove(org, sent.project, sent.destination),
    onSuccess: (move, sent) => {
      if (move.id) qc.setQueryData(moveKeys.move(org, sent.project, move.id), move);
      // Closed, or the view ended, while it was out: the plan stays on the server; nothing opens.
      if (!scope.alive || !mounted.current) return;
      onPlanned(move, sent.label, sent.project);
    },
  });
  const submit = () => {
    if (state.valid && !held && !plan.isPending) plan.mutate({ project, destination: state.value, label: appLabel });
  };
  const failure = plan.error ? planFailure(plan.error, { tier: plan.variables?.destination.environmentTier }) : null;
  const failedLabel = plan.variables?.label;
  return (
    <Dialog
      open
      onClose={onClose}
      size="lg"
      title="Move an app in"
      description="Varlatch reads a Coolify application once, with GET requests only, and shows which of its variables it can take over as Secrets. Nothing is created and Coolify is not changed."
      data-testid="move-in-dialog"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            {failure?.move ? "Close" : "Cancel"}
          </Button>
          <Button variant="primary" data-testid="move-plan-submit" loading={plan.isPending} disabled={!state.valid || held} onClick={submit}>
            {failure ? "Plan again" : "Plan the move"}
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
        <MoveFields
          org={org}
          state={state}
          disabled={plan.isPending}
          onApplicationLabel={setAppLabel}
          tierHint="Decides who can read the values. You need config.value.write, secret.reveal and config.value.read on an environment of this tier in this project; the server checks it when you plan, since the environment does not exist yet."
        />
        {held && (
          <p className="text-[13px] text-muted" data-testid="move-form-held">
            Checking your permissions again. Your entries are kept; you can continue once the server confirms them.
          </p>
        )}
        {failure && (
          <Callout tone={failure.move ? "warn" : "danger"} title={failure.title} data-testid="move-plan-error">
            {failure.body}
          </Callout>
        )}
        {failure?.move && <MovePlanView move={failure.move} org={org} applicationLabel={failedLabel} canReplaceCredential staged={false} />}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}

/**
 * An admin's import allowance: lets a member who holds "Move apps in" on
 * the project move one application in, once, within 30 days. Creating it
 * always asks for the admin's passkey; the approval names who could reach
 * the moved values, and binds that audience.
 */
export function ImportAllowanceDialog({
  org,
  projects,
  fixedProject,
  connections,
  fixedConnectionId,
  environmentNamesOf,
  held = false,
  onClose,
  onCreated,
}: {
  org: string;
  /** The projects to choose from, when no project is fixed. */
  projects: Project[];
  fixedProject?: Project | undefined;
  connections: PlatformConnection[];
  fixedConnectionId?: string | undefined;
  /** A project's environment names (by slug), when known, to say early that a name is taken. */
  environmentNamesOf?: ((slug: string) => readonly string[]) | undefined;
  /** Whether the caller may create one is being asked again: the draft stays, and is not sent. */
  held?: boolean | undefined;
  onClose: () => void;
  onCreated?: ((allowance: ImportAllowance) => void) | undefined;
}) {
  const { api } = useSession();
  const scope = useViewScope();
  const qc = useQueryClient();
  const toast = useToast();
  const [projectSlug, setProjectSlug] = useState(fixedProject?.slug ?? "");
  const project = fixedProject ?? projects.find((p) => p.slug === projectSlug);
  const state = useMoveDestination(connections, {
    fixedConnectionId,
    existingNames: project ? (environmentNamesOf?.(project.slug) ?? []) : [],
  });
  const mounted = useMounted();
  const create = useMutation({
    mutationFn: (sent: { project: string; destination: MoveDestination }) => api.createImportAllowance(org, sent.project, sent.destination),
    onSuccess: async (allowance, sent) => {
      await qc.invalidateQueries({ queryKey: moveKeys.all(org) });
      if (!scope.alive) return;
      toast.success("Import allowance created", { description: `${sent.project} / ${allowance.environmentName}, open for 30 days` });
      if (!mounted.current) return;
      onCreated?.(allowance);
      onClose();
    },
  });
  const ready = Boolean(project) && state.valid && !held;
  const submit = () => {
    if (ready && !create.isPending) create.mutate({ project: project!.slug, destination: state.value });
  };
  const connectionName = connections.find((c) => c.id === state.value.connectionId)?.name;
  return (
    <Dialog
      open
      onClose={onClose}
      size="lg"
      title="Allow a member to move an app in"
      description="A member who holds Move apps in on the project can then plan this one move, and only this one: the application, the environment's name and its tier are fixed here."
      data-testid="import-allowance-dialog"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            icon={<ShieldCheck size={15} />}
            data-testid="import-allowance-submit"
            loading={create.isPending}
            disabled={!ready}
            onClick={submit}
          >
            Approve and create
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
        {!fixedProject && (
          <Field label="Project">
            <Select
              className="w-full"
              data-testid="import-allowance-project"
              aria-label="Project"
              value={projectSlug}
              onChange={setProjectSlug}
              disabled={create.isPending}
              placeholder="Choose a project…"
              options={projects.map((p) => (p.name !== p.slug ? { value: p.slug, label: p.slug, description: p.name } : { value: p.slug, label: p.slug }))}
            />
          </Field>
        )}
        {fixedConnectionId && connectionName && (
          <p className="text-[13px] text-muted">
            Through <span className="font-medium text-fg">{connectionName}</span>
          </p>
        )}
        <MoveFields
          org={org}
          state={state}
          showConnection={!fixedConnectionId}
          disabled={create.isPending}
          tierHint="Decides who can read the values. Creating the allowance needs what an admin's move needs on an environment of this tier; the server checks it."
        />
        <Callout tone="info" icon={<ShieldCheck size={15} />} title="You approve with your passkey" data-testid="import-allowance-approval-note">
          The approval lists who could see the moved Secrets, who could use them in runs or through a broker, and who could manage the
          integration the move leaves pushing to the application, as the project's grants stand now. If more people could reach them by the
          time the member plans, the move is refused and needs a new allowance. The allowance expires after 30 days.
        </Callout>
        {held && (
          <p className="text-[13px] text-muted" data-testid="move-form-held">
            Checking your permissions again. Your entries are kept; you can continue once the server confirms them.
          </p>
        )}
        {create.error && (
          <p className="text-sm text-deny" data-testid="import-allowance-error">
            {approvalOutcomeMessage(create.error) ?? allowanceFailure(create.error, create.variables?.destination.environmentTier)}
          </p>
        )}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}

/** Whether the component is still mounted, for an answer that arrives after it closed. */
function useMounted() {
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return mounted;
}

/** A refused allowance in words: who may create one, and what for. */
export function allowanceFailure(err: unknown, tier: Tier | undefined): string {
  if (isPermissionDenied(err)) {
    const reason = err.details?.reason;
    if (reason === "admin-only") return "Only an organization admin can create an import allowance, whatever their grants.";
    if (reason === "dashboard-only") return "An import allowance can only be created from a dashboard session, with your passkey.";
    return `An import allowance needs what the move itself needs. ${adminPlanNeeds(tier)}`;
  }
  if (err instanceof VarlatchApiError && err.code === "VALIDATION_FAILED") return planFailure(err).body;
  return errorMessage(err);
}
