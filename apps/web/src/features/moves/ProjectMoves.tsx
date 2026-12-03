// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownToLine, ShieldCheck } from "lucide-react";
import type { Environment, ImportAllowance, PlatformConnection, Project } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useViewScope } from "../../lib/orgView";
import { Button, Callout } from "../../components/ui";
import { useIdentities } from "../access/shared";
import { useProjectPermissions } from "../projects/permissions";
import { useFrozen } from "../security-controls/IncidentFreeze";
import { AllowanceList } from "./AllowanceList";
import { ImportAllowanceDialog, MoveInDialog } from "./MoveDialogs";
import { moveKeys, planFailure } from "./model";

/** Where a planned move opens. */
export function movePath(org: string, project: string, moveId: string): string {
  return `/o/${org}/p/${project}/moves/${encodeURIComponent(moveId)}`;
}

/**
 * Moving an existing Coolify application into this project, on its
 * Integrations tab. Two ways in:
 *
 * - an admin (config.sync.manage on the organization and project.manage)
 *   plans a move of any application its Coolify Connections reach, and an
 *   Organization admin creates import allowances for members;
 * - a member holding config.sync.import plans the move an open allowance
 *   names, with the allowance alone.
 *
 * Shown only once the server lists the project's allowances: that answer
 * says the server supports moves and the caller may see them.
 */
export function ProjectMoves({
  org,
  project,
  environments,
  connections,
}: {
  org: string;
  project: Project;
  environments: Environment[];
  /** The organization's connections, when the caller may list them. */
  connections: PlatformConnection[] | undefined;
}) {
  const { api } = useSession();
  const scope = useViewScope();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const perms = useProjectPermissions(org, project.slug);
  const frozen = useFrozen(org);
  const mayManage = perms.canProject("config.sync.manage");
  const mayImport = perms.canProject("config.sync.import");
  const allowances = useQuery({
    queryKey: moveKeys.projectAllowances(org, project.slug),
    queryFn: ({ signal }) => api.listProjectImportAllowances(org, project.slug, { signal }),
    enabled: !perms.isLoading && (mayManage || mayImport),
    retry: false,
  });
  const coolify = (connections ?? []).filter((c) => c.platform === "coolify");
  // An admin's path needs config.sync.manage on the organization (the
  // server checks that scope) and project.manage; the environment's value
  // permissions are checked by the server for the chosen tier.
  const adminPath = mayManage && perms.canProject("project.manage");
  const hasCoolify = coolify.length > 0;
  const isOrgAdmin = perms.data?.role === "admin";
  const canCreateAllowance = adminPath && hasCoolify && isOrgAdmin && !frozen;
  const memberPath = mayImport && !adminPath;
  const identities = useIdentities(isOrgAdmin ? org : undefined);
  const identityName = (id: string) => identities.data?.items.find((i) => i.id === id)?.name;
  const connectionName = (id: string) => connections?.find((c) => c.id === id)?.name;
  const [planning, setPlanning] = useState(false);
  const [allowing, setAllowing] = useState(false);
  const [planFor, setPlanFor] = useState<string | null>(null);

  const open = (moveId: string, applicationLabel?: string) =>
    navigate(movePath(org, project.slug, moveId), { state: applicationLabel ? { applicationLabel } : null });
  const planWith = useMutation({
    mutationFn: (allowance: ImportAllowance) => api.planMove(org, project.slug, { allowanceId: allowance.id }),
    onMutate: (allowance) => setPlanFor(allowance.id),
    onSuccess: (move) => {
      if (!scope.alive) return;
      if (move.id) {
        qc.setQueryData(moveKeys.move(org, project.slug, move.id), move);
        open(move.id);
      }
    },
    onError: () => void qc.invalidateQueries({ queryKey: moveKeys.projectAllowances(org, project.slug) }),
  });
  const memberFailure = planWith.error ? planFailure(planWith.error) : null;

  if (!allowances.isSuccess) return null;
  const items = allowances.data.items;
  const openItems = items.filter((a) => a.state === "open");

  return (
    <section className="rounded-xl border border-bd bg-raised p-5" aria-label="Move an app in" data-testid="project-moves">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <h2 className="flex items-center gap-2 text-[15px] font-semibold text-fg">
            <ArrowDownToLine size={16} className="text-muted" /> Move an app in
          </h2>
          <p className="mt-0.5 max-w-2xl text-[13px] text-muted">
            Take over the variables of an application already running on Coolify, as Secrets of a new environment of this project. Planning
            reads the application once and changes nothing.
          </p>
        </div>
        {!frozen && (
          <div className="flex shrink-0 items-center gap-2">
            {canCreateAllowance && (
              <Button variant="secondary" icon={<ShieldCheck size={15} />} data-testid="new-import-allowance" onClick={() => setAllowing(true)}>
                Allow a member…
              </Button>
            )}
            {adminPath && hasCoolify && (
              <Button variant="primary" icon={<ArrowDownToLine size={15} />} data-testid="move-app-in" onClick={() => setPlanning(true)}>
                Move an app in…
              </Button>
            )}
          </div>
        )}
      </div>

      {adminPath && !hasCoolify && connections !== undefined && (
        <p className="mt-3 text-[13px] text-muted" data-testid="moves-no-coolify">
          Moving an app in reads it through a Coolify connection.{" "}
          <Link to={`/o/${org}/connections`} className="font-medium text-fg underline-offset-2 hover:underline">
            Add one on the Connections page
          </Link>
          .
        </p>
      )}

      {frozen && (
        <Callout tone="warn" className="mt-4" data-testid="moves-frozen">
          Frozen for an incident: moves and new allowances wait until the freeze is lifted. Allowances can still be revoked.
        </Callout>
      )}

      {memberFailure && (
        <Callout tone="danger" className="mt-4" title={memberFailure.title} data-testid="member-plan-error">
          {memberFailure.body}
        </Callout>
      )}

      <div className="mt-4">
        <h3 className="mb-2 text-[13px] font-semibold text-fg">
          Import allowances{openItems.length > 0 ? ` (${openItems.length} open)` : ""}
        </h3>
        {items.length === 0 ? (
          <p className="text-[13px] text-muted" data-testid="allowances-empty">
            {memberPath
              ? "No allowance for this project. An admin creates one for the application you want to move in; you can then plan that move here."
              : "None yet. An allowance lets a member who holds Move apps in move one application into this project, once."}
          </p>
        ) : (
          <AllowanceList
            org={org}
            data-testid="project-allowances"
            items={items}
            projectOf={(id) => (id === project.id ? project : undefined)}
            connectionName={connectionName}
            showConnection
            identityName={identityName}
            canRevoke={mayManage}
            onPlan={memberPath && !frozen ? (a) => planWith.mutate(a) : undefined}
            planningId={planWith.isPending ? planFor : null}
          />
        )}
        {memberPath && openItems.length > 0 && (
          <p className="mt-2 text-xs text-muted">
            Planning reads the application with the allowance's Connection and shows what can be taken over. It does not use the allowance up.
          </p>
        )}
      </div>

      {planning && (
        <MoveInDialog
          org={org}
          project={project.slug}
          environmentNames={environments.map((e) => e.name)}
          connections={coolify}
          onClose={() => setPlanning(false)}
          onPlanned={(move, label) => {
            setPlanning(false);
            if (move.id) open(move.id, label);
          }}
        />
      )}
      {allowing && (
        <ImportAllowanceDialog
          org={org}
          projects={[project]}
          fixedProject={project}
          connections={coolify}
          environmentNamesOf={() => environments.map((e) => e.name)}
          onClose={() => setAllowing(false)}
        />
      )}
    </section>
  );
}
