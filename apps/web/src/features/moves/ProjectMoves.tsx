// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownToLine, ShieldCheck } from "lucide-react";
import type { Environment, ImportAllowance, PlatformConnection, Project } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useViewScope } from "../../lib/orgView";
import { useNow } from "../../lib/time";
import { Button, Callout } from "../../components/ui";
import { useDefinitiveAnswer, useIdentities } from "../access/shared";
import { useMeta } from "../projects/hooks";
import { useProjectPermissions } from "../projects/permissions";
import { useFrozen } from "../security-controls/IncidentFreeze";
import { AllowanceList } from "./AllowanceList";
import { ImportAllowanceDialog, MoveInDialog } from "./MoveDialogs";
import { MoveList } from "./MoveList";
import { MovePlanView } from "./MovePlanView";
import { moveKeys, openCount, planFailure } from "./model";

/** The published guide to moving an application in. */
export const MOVE_GUIDE_URL = "https://docs.varlatch.com/move-an-app-in/";

/** Where a planned move opens. */
export function movePath(org: string, project: string, moveId: string): string {
  return `/o/${org}/p/${project}/moves/${encodeURIComponent(moveId)}`;
}

/** Whether this installation lets a move or an allowance be made now: outbound sync on, with Coolify. */
export function useMovesWritable(): { known: boolean; writable: boolean } {
  const meta = useMeta();
  const capabilities = meta.data?.capabilities ?? [];
  const adapters = (meta.data?.syncAdapters ?? []) as string[];
  return { known: Boolean(meta.data), writable: capabilities.includes("sync.targets") && adapters.includes("coolify") };
}

/**
 * Moving an existing Coolify application into this project, on its
 * Integrations tab. Two ways in:
 *
 * - someone with config.sync.manage on the whole organization (the server
 *   lets them list its Connections; a grant on this project alone does not)
 *   and project.manage plans a move of any application its Coolify
 *   Connections reach, and an Organization admin creates import allowances
 *   for members;
 * - anyone else holding config.sync.import on the project plans the move
 *   an open allowance names, with the allowance alone.
 *
 * Shown only once the server lists the project's allowances: that answer
 * says the server supports moves and the caller may see them. Listing and
 * revoking work while frozen and with sync off; planning and creating do
 * not, so they are not offered then.
 */
export function ProjectMoves({
  org,
  project,
  environments,
  connections,
  orgAccess = connections !== undefined ? "granted" : undefined,
  authorityKnown = true,
}: {
  org: string;
  project: Project;
  environments: Environment[];
  /**
   * The organization's connections once the server listed them, which it
   * does only for config.sync.manage on the whole organization; undefined
   * otherwise (not allowed, not loaded, or failed).
   */
  connections: PlatformConnection[] | undefined;
  /**
   * Organization-wide config.sync.manage as the server last answered it
   * definitively. Who could reach the values (an allowance's audience by
   * identity) shows only while it is "granted"; on "denied" every cached
   * allowance list is dropped, so none read with the earlier access renders
   * again.
   */
  orgAccess?: "granted" | "denied" | undefined;
  /** False while the connections list is still out: no path is offered until it settles. */
  authorityKnown?: boolean;
}) {
  const { api } = useSession();
  const scope = useViewScope();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const now = useNow(15_000);
  const perms = useProjectPermissions(org, project.slug);
  const frozen = useFrozen(org);
  const installation = useMovesWritable();
  // Organization-wide authority over Connections, as the server showed it.
  const orgSync = connections !== undefined;
  const mayImport = perms.canProject("config.sync.import");
  const allowances = useQuery({
    queryKey: moveKeys.projectAllowances(org, project.slug),
    queryFn: ({ signal }) => api.listProjectImportAllowances(org, project.slug, { signal }),
    enabled: !perms.isLoading && (orgSync || mayImport),
    retry: false,
  });
  const allowancesAnswer = useDefinitiveAnswer(allowances, moveKeys.projectAllowances(org, project.slug));
  // A refresh that failed for another reason keeps the list on screen and
  // holds the forms; a refused one hides the section.
  const listHeld = allowances.isError;
  const showIdentities = orgAccess === "granted";
  useEffect(() => {
    if (orgAccess === "denied") void qc.resetQueries({ queryKey: moveKeys.all(org) });
  }, [orgAccess, qc, org]);
  const coolify = (connections ?? []).filter((c) => c.platform === "coolify");
  const adminPath = orgSync && perms.canProject("project.manage");
  const hasCoolify = coolify.length > 0;
  const isOrgAdmin = perms.data?.role === "admin";
  const writable = installation.writable && !frozen;
  const canCreateAllowance = adminPath && hasCoolify && isOrgAdmin && writable;
  // Revoking needs config.sync.manage on the organization: the same authority.
  const canRevoke = orgSync;
  // An import holder without the admin's authority plans through an allowance.
  const memberPath = mayImport && !adminPath;
  const identities = useIdentities(isOrgAdmin ? org : undefined);
  const identityName = (id: string) => identities.data?.items.find((i) => i.id === id)?.name;
  const connectionName = (id: string) => connections?.find((c) => c.id === id)?.name;
  const [planning, setPlanning] = useState(false);
  const [allowing, setAllowing] = useState(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  // The project on screen now: an answer for another one opens nothing.
  const current = useRef(project.slug);
  current.current = project.slug;
  const stillHere = (sentFor: string) => scope.alive && mounted.current && current.current === sentFor;
  // An open form whose permission is confirmed gone (a permissions answer
  // without it, a freeze, sync turned off) closes, and does not come back
  // when it returns. While the permissions are not known (a refresh that
  // failed for another reason), the form and its draft stay, held.
  const mayPlan = adminPath && hasCoolify && writable;
  // A refused allowance list hides the section: its forms close for good,
  // and a later answer does not reopen them.
  const blocked = frozen || (installation.known && !installation.writable) || allowancesAnswer === "denied";
  // Unknown: a permissions check, or the allowance list, failed for a
  // reason other than a refusal; a refusal (401, 403, 404) is a loss.
  // A refused permissions check wins over a failed list refresh.
  const unknown = !perms.denied && ((!perms.known && !perms.unsupported) || listHeld);
  const planForm = formState(blocked, unknown, mayPlan);
  const allowanceForm = formState(blocked, unknown, canCreateAllowance);
  useEffect(() => {
    if (planForm === "closed") setPlanning(false);
  }, [planForm]);
  useEffect(() => {
    if (allowanceForm === "closed") setAllowing(false);
  }, [allowanceForm]);

  const open = (sentFor: string, moveId: string, applicationLabel?: string) =>
    navigate(movePath(org, sentFor, moveId), { state: applicationLabel ? { applicationLabel } : null });
  const planWith = useMutation({
    mutationFn: (sent: { project: string; allowance: ImportAllowance }) => api.planMove(org, sent.project, { allowanceId: sent.allowance.id }),
    onSuccess: (move, sent) => {
      if (move.id) qc.setQueryData(moveKeys.move(org, sent.project, move.id), move);
      // Left the tab or the project, or the view ended, while it was out:
      // the plan stays on the server; nothing opens.
      if (!stillHere(sent.project) || !move.id) return;
      open(sent.project, move.id);
    },
    onError: (_err, sent) => void qc.invalidateQueries({ queryKey: moveKeys.projectAllowances(org, sent.project) }),
  });
  const memberFailure = planWith.error ? planFailure(planWith.error, { member: true }) : null;

  if (!allowances.data || allowancesAnswer === "denied" || !authorityKnown) return null;
  const items = allowances.data.items;
  const openItems = openCount(items, now);

  return (
    <section className="rounded-xl border border-bd bg-raised p-5" aria-label="Move an app in" data-testid="project-moves">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-[min(100%,16rem)] flex-1">
          <h2 className="flex items-center gap-2 text-[15px] font-semibold text-fg">
            <ArrowDownToLine size={16} className="text-muted" /> Move an app in
          </h2>
          <p className="mt-0.5 max-w-2xl text-[13px] text-muted">
            Take over the variables of an application already running on Coolify, as Secrets of a new environment of this project. Planning
            reads the application once and changes nothing; handing the planned move over, with your passkey, creates the environment and an
            integration that keeps the application in step with it.{" "}
            <a className="link" href={MOVE_GUIDE_URL} target="_blank" rel="noreferrer" data-testid="move-guide-link">
              Move an app in, step by step
            </a>
          </p>
        </div>
        {writable && (
          <div className="flex flex-wrap items-center gap-2">
            {canCreateAllowance && (
              <Button variant="secondary" icon={<ShieldCheck size={15} />} data-testid="new-import-allowance" onClick={() => setAllowing(true)}>
                Allow a member…
              </Button>
            )}
            {mayPlan && (
              <Button variant="primary" icon={<ArrowDownToLine size={15} />} data-testid="move-app-in" onClick={() => setPlanning(true)}>
                Move an app in…
              </Button>
            )}
          </div>
        )}
      </div>

      {adminPath && !hasCoolify && (
        <p className="mt-3 text-[13px] text-muted" data-testid="moves-no-coolify">
          Moving an app in reads it through a Coolify connection.{" "}
          <Link to={`/o/${org}/connections`} className="font-medium text-fg underline-offset-2 hover:underline">
            Add one on the Connections page
          </Link>
          .
        </p>
      )}

      {frozen ? (
        <Callout tone="warn" className="mt-4" data-testid="moves-frozen">
          Frozen for an incident: moves and new allowances wait until the freeze is lifted. Allowances can still be listed and revoked.
        </Callout>
      ) : (
        installation.known &&
        !installation.writable && (
          <Callout tone="warn" className="mt-4" data-testid="moves-sync-off">
            Outbound sync with Coolify is off on this installation: moves and new allowances wait until an operator turns it on. Allowances can
            still be listed and revoked.
          </Callout>
        )
      )}

      {memberFailure && (
        <div className="mt-4 space-y-4">
          <Callout tone={memberFailure.move ? "warn" : "danger"} title={memberFailure.title} data-testid="member-plan-error">
            {memberFailure.body}
          </Callout>
          {memberFailure.move && <MovePlanView move={memberFailure.move} org={org} staged={false} />}
        </div>
      )}

      <MoveList
        org={org}
        project={project.slug}
        enabled={!perms.isLoading && (orgSync || mayImport)}
        movePath={(id) => movePath(org, project.slug, id)}
      />

      <div className="mt-4">
        <h3 className="mb-2 text-[13px] font-semibold text-fg">
          Import allowances{openItems > 0 ? ` (${openItems} open)` : ""}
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
            canRevoke={canRevoke}
            showIdentities={showIdentities}
            onPlan={memberPath && writable ? (a) => planWith.mutate({ project: project.slug, allowance: a }) : undefined}
            planningId={planWith.isPending ? (planWith.variables?.allowance.id ?? null) : null}
          />
        )}
        {memberPath && openItems > 0 && (
          <p className="mt-2 text-xs text-muted">
            Planning reads the application with the allowance's Connection and shows what can be taken over. It does not use the allowance up.
          </p>
        )}
      </div>

      {planning && planForm !== "closed" && (
        <MoveInDialog
          held={planForm === "held"}
          org={org}
          project={project.slug}
          environmentNames={environments.map((e) => e.name)}
          connections={coolify}
          onClose={() => setPlanning(false)}
          onPlanned={(move, label, sentFor) => {
            if (!stillHere(sentFor)) return;
            setPlanning(false);
            if (move.id) open(sentFor, move.id, label);
          }}
        />
      )}
      {allowing && allowanceForm !== "closed" && (
        <ImportAllowanceDialog
          held={allowanceForm === "held"}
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

/** An open form: stays, closes for good, or stays held while the permissions are asked again. */
export function formState(blocked: boolean, unknown: boolean, allowed: boolean): "open" | "held" | "closed" {
  if (blocked) return "closed";
  if (unknown) return "held";
  return allowed ? "open" : "closed";
}
