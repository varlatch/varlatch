// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import type { ImportAllowance, PlatformConnection, Project, SyncMove } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useViewScope } from "../../lib/orgView";
import { Dialog } from "../../components/Dialog";
import { Button, Callout, Field, Select } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { MoveFields, useMoveDestination } from "./MoveFields";
import { MovePlanView } from "./MovePlanView";
import { moveKeys, planFailure } from "./model";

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
  onClose,
  onPlanned,
}: {
  org: string;
  project: string;
  environmentNames: readonly string[];
  connections: PlatformConnection[];
  onClose: () => void;
  onPlanned: (move: SyncMove, applicationLabel: string | undefined) => void;
}) {
  const { api } = useSession();
  const scope = useViewScope();
  const qc = useQueryClient();
  const state = useMoveDestination(connections, { existingNames: environmentNames });
  const [appLabel, setAppLabel] = useState<string | undefined>();
  const plan = useMutation({
    mutationFn: () => api.planMove(org, project, state.value),
    onSuccess: (move) => {
      if (!scope.alive) return;
      if (move.id) qc.setQueryData(moveKeys.move(org, project, move.id), move);
      onPlanned(move, appLabel);
    },
  });
  const failure = plan.error ? planFailure(plan.error) : null;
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
          <Button variant="primary" data-testid="move-plan-submit" loading={plan.isPending} disabled={!state.valid} onClick={() => plan.mutate()}>
            {failure ? "Plan again" : "Plan the move"}
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (state.valid && !plan.isPending) plan.mutate();
        }}
      >
        <MoveFields org={org} state={state} onApplicationLabel={setAppLabel} />
        {failure && (
          <Callout tone={failure.move ? "warn" : "danger"} title={failure.title} data-testid="move-plan-error">
            {failure.body}
          </Callout>
        )}
        {failure?.move && <MovePlanView move={failure.move} org={org} applicationLabel={appLabel} canReplaceCredential staged={false} />}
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
  const create = useMutation({
    mutationFn: () => api.createImportAllowance(org, project!.slug, state.value),
    onSuccess: async (allowance) => {
      await qc.invalidateQueries({ queryKey: moveKeys.all(org) });
      if (!scope.alive) return;
      toast.success("Import allowance created", {
        description: `${project!.slug} / ${allowance.environmentName}, open for 30 days`,
      });
      onCreated?.(allowance);
      onClose();
    },
  });
  const ready = Boolean(project) && state.valid;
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
            onClick={() => create.mutate()}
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
          if (ready && !create.isPending) create.mutate();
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
        <MoveFields org={org} state={state} showConnection={!fixedConnectionId} />
        <Callout tone="info" icon={<ShieldCheck size={15} />} title="You approve with your passkey" data-testid="import-allowance-approval-note">
          The approval lists who could reveal the moved Secrets, who could use them in runs or through a broker, and who could manage the
          integration the move leaves pushing to the application, as the project's grants stand now. If more people could reach them by the
          time the member plans, the move is refused and needs a new allowance. The allowance expires after 30 days.
        </Callout>
        {create.error && (
          <p className="text-sm text-deny" data-testid="import-allowance-error">
            {approvalOutcomeMessage(create.error) ?? errorMessage(create.error)}
          </p>
        )}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}
