// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import type { Environment, Project } from "@varlatch/protocol";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { timeAgo, formatDateTime, useNow } from "../../lib/time";
import { Button, Callout, Count, EmptyState, Menu, Skeleton, cn } from "../../components/ui";
import { usePrompt } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { PageHeader } from "../../components/PageHeader";
import { FilterInput, Highlight, isTypingTarget, matchesFilter, useListNavigation } from "../../components/FilterInput";
import { errorMessage } from "../../shell/Shell";
import { useOrganizationPermission } from "../access/shared";
import { orgProjectPermissionsKey } from "../security-controls/keys";
import { keys, useCapability, useOrgName, useProjects } from "./hooks";
import { environmentCreationAccess, useProjectPermissions } from "./permissions";
import type { EnvHealth } from "./health";
import { useProjectSummary, useSeen } from "./projectSummary";
import { firstGap, groupProjects, slugSaysMore, type ProjectKind } from "./projectStatus";
import { envPath, plural } from "../values/model";
import { useAuditFilters, useIdentityNames, useProjectLastChange } from "./lastChange";
import { NewProjectDialog } from "./NewProjectDialog";
import { NewEnvironmentDialog } from "./NewEnvironmentDialog";
import { useDeleteProject } from "./deleteProject";
import { Onboarding, useOnboarding } from "./Onboarding";

/**
 * Projects landing: which project needs me? One name, one sentence and, where
 * something is missing, one button; those come first. A long list has the
 * house filter as the way in ("/" focuses, ↑↓ select, ↵ opens) and stays
 * alphabetical, since its rows load as they scroll into view. A new
 * organization sees the getting-started steps instead.
 */
export function ProjectsPage() {
  const { org } = useParams() as { org: string };
  useOrgRealtime(org, ["project", "environment", "contract", "value", "grant", "role", "group", "team", "membership"], [
    keys.projects(org),
    ["environments", org],
    ["contract", org],
    ["effective-meta", org],
    ["project-last-change", org],
    orgProjectPermissionsKey(org),
  ]);
  const orgName = useOrgName(org);
  const projects = useProjects(org);
  const mayManageProjects = useOrganizationPermission(org, "project.manage") !== "denied";
  const all = useMemo(() => projects.data?.items ?? [], [projects.data]);
  const onboarding = useOnboarding(org, projects.data ? all : undefined);
  // Create from the header opens the new project; from the getting-started
  // steps it stays here so the next step is in view.
  const [creating, setCreating] = useState<null | "open" | "stay">(null);

  const breadcrumbs = [{ label: orgName ?? org, to: `/o/${org}/projects` }, { label: "Projects" }];
  const newButton = mayManageProjects ? (
    <Button
      variant="primary"
      icon={<Plus size={15} />}
      data-testid="new-project"
      aria-label="New project"
      title="New project"
      onClick={() => setCreating("open")}
    >
      <span className="max-lg:sr-only">New project</span>
    </Button>
  ) : undefined;
  const dialog = (
    <NewProjectDialog
      org={org}
      open={creating !== null}
      onClose={() => setCreating(null)}
      onCreated={creating === "stay" ? () => undefined : undefined}
    />
  );

  if (projects.isError) {
    return (
      <>
        <PageHeader breadcrumbs={breadcrumbs} title="Projects" />
        <Callout tone="danger" title="Projects could not be loaded">
          {errorMessage(projects.error)}
        </Callout>
      </>
    );
  }
  if (projects.isPending || (!onboarding.ready && all.length <= 1)) {
    return (
      <>
        <PageHeader breadcrumbs={breadcrumbs} title="Projects" />
        <ListSkeleton />
        {dialog}
      </>
    );
  }

  // A read-only caller in an empty organization sees an empty state, not setup steps they cannot run.
  if (all.length === 0 && !mayManageProjects) {
    return (
      <>
        <PageHeader breadcrumbs={breadcrumbs} title="Projects" badges={<Count>0</Count>} />
        <div className="rounded-xl border border-dashed border-bd">
          <EmptyState
            data-testid="projects-empty"
            title="No projects yet"
            description="Projects appear here once an admin creates one."
          />
        </div>
      </>
    );
  }

  // A new organization gets the steps as its page; an established one with
  // an unfinished loop keeps its list and shows the steps above it.
  if (onboarding.visible && all.length <= 1) {
    return (
      <>
        <PageHeader
          breadcrumbs={breadcrumbs}
          title={`Welcome to ${orgName ?? org}`}
          subtitle="Four steps to your first secret-free deploy."
          actions={all.length > 0 ? newButton : undefined}
        />
        <Onboarding org={org} state={onboarding} variant="page" onNewProject={() => setCreating("stay")} />
        {all.length > 0 && (
          <section className="mt-10">
            <h2 className="mb-3 flex items-center gap-2 text-[15px] font-semibold">
              Projects <Count>{all.length}</Count>
            </h2>
            <ProjectList org={org} projects={all} />
          </section>
        )}
        {dialog}
      </>
    );
  }

  return (
    <>
      <PageHeader
        breadcrumbs={breadcrumbs}
        title="Projects"
        badges={<Count>{all.length}</Count>}
        actions={newButton}
      />
      {onboarding.visible && (
        <Onboarding org={org} state={onboarding} variant="card" onNewProject={() => setCreating("stay")} />
      )}
      <ProjectList org={org} projects={all} />
      {dialog}
    </>
  );
}

/** Up to this many projects are all loaded at once and grouped, without a filter. */
const SHORT_LIST = 12;
/** How long a short list waits for every project's state before it shows as it is. */
const PLACE_WITHIN_MS = 1500;

/**
 * What each project's row found out, once every row has: the groups change
 * together, so a row does not move under the pointer as its neighbours load.
 * Null until then, or until it has taken too long: then what is known counts.
 */
function usePlacement(projects: Project[]) {
  const [kinds, setKinds] = useState<ReadonlyMap<string, ProjectKind>>(new Map());
  const [placed, setPlaced] = useState<ReadonlyMap<string, ProjectKind> | null>(null);
  const report = useCallback((id: string, kind: ProjectKind) => {
    setKinds((m) => (m.get(id) === kind ? m : new Map(m).set(id, kind)));
  }, []);
  const settled = projects.every((p) => (kinds.get(p.id) ?? "loading") !== "loading");
  const known = useRef(kinds);
  known.current = kinds;
  useLayoutEffect(() => {
    if (settled) setPlaced(kinds);
  }, [settled, kinds]);
  useEffect(() => {
    const t = window.setTimeout(() => setPlaced((p) => p ?? known.current), PLACE_WITHIN_MS);
    return () => window.clearTimeout(t);
  }, []);
  return { placed, report };
}

/** The projects: those with gaps first, or a filter over a long list. */
function ProjectList({ org, projects }: { org: string; projects: Project[] }) {
  const navigate = useNavigate();
  const now = useNow(60_000);
  const canRename = useCapability("projects.rename");
  const showUpdated = useAuditFilters();
  const names = useIdentityNames(org, showUpdated);
  const [filter, setFilter] = useState("");
  const [focused, setFocused] = useState(false);
  const [keyboard, setKeyboard] = useState(false);
  const { placed, report } = usePlacement(projects);
  const short = projects.length <= SHORT_LIST;

  const sorted = useMemo(() => [...projects].sort((a, b) => a.name.localeCompare(b.name) || a.slug.localeCompare(b.slug)), [projects]);
  const groups = useMemo(
    () =>
      short
        ? groupProjects(sorted, placed ?? new Map())
        : [{ title: null, projects: sorted.filter((p) => matchesFilter(filter, p.slug, p.name)) }],
    [short, sorted, placed, filter],
  );
  const matches = useMemo(() => groups.flatMap((g) => g.projects), [groups]);
  const open = useCallback(
    (p: Project, { newTab }: { newTab: boolean }) => {
      const to = `/o/${org}/p/${p.slug}`;
      if (newTab) window.open(to, "_blank", "noopener");
      else navigate(to);
    },
    [org, navigate],
  );
  const nav = useListNavigation(matches, open);
  const keyboardRef = useRef(false);
  // A new filter selects its best (first) match.
  const { setActive } = nav;
  useEffect(() => setActive(0), [filter, setActive]);

  // ↑↓↵ also work while nothing in particular has focus.
  const { onKeyDown } = nav;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!["ArrowDown", "ArrowUp", "Enter"].includes(e.key)) return;
      if (isTypingTarget(e.target) || (document.activeElement && document.activeElement !== document.body)) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      if (!keyboardRef.current) {
        // The first arrow shows the selection where it is; Enter needs a shown selection.
        if (e.key === "Enter") return;
        e.preventDefault();
        setKeyboard(true);
        keyboardRef.current = true;
        return;
      }
      onKeyDown(e as unknown as React.KeyboardEvent);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onKeyDown]);

  const selecting = focused || keyboard;
  const waiting = short && placed === null;

  return (
    <div>
      {!short && (
        <div
          className="mb-4"
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
          onMouseDown={() => {
            setKeyboard(false);
            keyboardRef.current = false;
          }}
        >
          <FilterInput
            size="lg"
            value={filter}
            onChange={setFilter}
            shown={matches.length}
            total={projects.length}
            noun="project"
            placeholder="Find a project…"
            aria-label="Find a project"
            data-testid="project-filter"
            countTestId="project-filter-count"
            onKeyDown={nav.onKeyDown}
          />
        </div>
      )}
      {waiting && <ListSkeleton />}
      {matches.length === 0 ? (
        <div className="rounded-xl border border-bd bg-raised px-5 py-10 text-center text-[13px] text-muted" data-testid="project-filter-empty">
          No project matches <span className="font-mono text-fg">{filter.trim()}</span>.{" "}
          <button type="button" className="link cursor-pointer" onClick={() => setFilter("")}>
            Clear the filter
          </button>
        </div>
      ) : (
        // One list whatever the groups: a row keeps its state when it moves.
        <ul
          ref={(el) => {
            nav.listRef.current = el;
          }}
          aria-label="Projects"
          hidden={waiting}
        >
          {groups.flatMap((g) => [
            ...(g.title
              ? [
                  <li key={`title:${g.title}`} data-testid="project-group" className="pb-2.5 pt-7 text-[13px] font-medium text-muted first:pt-0">
                    <h2>{g.title}</h2>
                  </li>,
                ]
              : []),
            ...g.projects.map((p, k) => {
              const i = matches.indexOf(p);
              return (
                <ProjectRow
                  key={p.id}
                  org={org}
                  project={p}
                  filter={filter}
                  first={k === 0}
                  last={k === g.projects.length - 1}
                  eager={short}
                  onKind={report}
                  active={selecting && i === nav.active}
                  navProps={nav.itemProps(i)}
                  canRename={canRename}
                  showUpdated={showUpdated}
                  names={names}
                  now={now}
                />
              );
            }),
          ])}
        </ul>
      )}
    </div>
  );
}

function ProjectRow({
  org,
  project,
  filter,
  first,
  last: lastRow,
  eager,
  onKind,
  active,
  navProps,
  canRename,
  showUpdated,
  names,
  now,
}: {
  org: string;
  project: Project;
  filter: string;
  /** The first or last row of its group: the group's rounded corners. */
  first: boolean;
  last: boolean;
  /** Load without waiting to scroll into view. */
  eager: boolean;
  onKind: (id: string, kind: ProjectKind) => void;
  active: boolean;
  navProps: { "data-nav-index": number; "data-active": true | undefined; onMouseMove: () => void };
  canRename: boolean;
  showUpdated: boolean;
  names: Map<string, string> | null;
  now: number;
}) {
  const [seenRef, inView] = useSeen<HTMLLIElement>();
  const seen = eager || inView;
  const summary = useProjectSummary(org, project, seen);
  const last = useProjectLastChange(org, project, seen);
  const { kind } = summary;
  useLayoutEffect(() => onKind(project.id, kind), [onKind, project.id, kind]);
  const perms = useProjectPermissions(org, project.slug, seen);
  const [addingEnv, setAddingEnv] = useState(false);
  const canDelete = useCapability("projects.delete");
  const { canCreateRoot: canManageProject, manageableParentIds, canCreateEnv } = environmentCreationAccess(perms, summary.roots);
  const deleteProject = useDeleteProject(org);
  const prompt = usePrompt();
  const toast = useToast();
  const { api } = useSession();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const to = `/o/${org}/p/${project.slug}`;

  const rename = useMutation({
    mutationFn: (name: string) => api.renameProject(org, project.slug, name),
    onSuccess: async (p) => {
      await qc.invalidateQueries({ queryKey: keys.projects(org) });
      toast.success(`Renamed to ${p.name}`, { description: `The slug stays ${project.slug}.` });
    },
    onError: (err) => toast.error("Could not rename the project", { description: errorMessage(err) }),
  });
  const promptRename = async () => {
    const next = await prompt({
      title: `Rename ${project.slug}`,
      description: `This changes the display name only. The slug stays ${project.slug} in URLs, the CLI and contracts.`,
      label: "Display name",
      initialValue: project.name,
      confirmLabel: "Rename",
    });
    if (next && next !== project.name) rename.mutate(next);
  };

  const actor = last.data?.actorIdentityId ? (names?.get(last.data.actorIdentityId) ?? null) : null;
  const gap = kind === "gap" ? firstGap(summary.health.filter((h) => perms.canEnv(h.env.id, "config.value.write"))) : undefined;
  const canFill = summary.roots.some((env) => perms.canEnv(env.id, "config.value.write"));
  const step = gap
    ? { label: "Fill in values", run: () => navigate(envPath(org, project.slug, gap.env.name)) }
    : kind === "empty" && summary.roots.length === 0 && canManageProject
      ? { label: "Add environments", run: () => setAddingEnv(true) }
      : kind === "empty" && canFill
        ? { label: "Add values", run: () => navigate(to) }
        : null;

  return (
    <li
      ref={seenRef}
      {...navProps}
      data-testid="project-row"
      data-slug={project.slug}
      data-kind={kind}
      className={cn(
        "group relative flex items-center gap-4 border-x border-t border-bd px-5 py-4 transition-colors max-sm:flex-wrap max-sm:gap-x-2 max-sm:px-4",
        first && "rounded-t-xl",
        lastRow && "rounded-b-xl border-b",
        active ? "bg-hover" : "bg-raised hover:bg-hover/50",
      )}
    >
      {active && <span aria-hidden="true" className="absolute inset-y-0 left-0 w-0.5 bg-accent" />}
      <Link to={to} data-testid="project-link" className="min-w-0 flex-1 rounded-md">
        <span className="flex min-w-0 flex-wrap items-baseline gap-x-2.5">
          <span className="min-w-0 break-words text-[15px] font-semibold text-fg">
            <Highlight text={project.name} needle={filter} />
          </span>
          {(slugSaysMore(project.name, project.slug) || (filter !== "" && !matchesFilter(filter, project.name))) && (
            <span className="min-w-0 truncate font-mono text-[12.5px] text-muted">
              <Highlight text={project.slug} needle={filter} />
            </span>
          )}
        </span>
        <span className="mt-1 block text-[13.5px] leading-relaxed text-muted">
          <ProjectSentence summary={summary} />
        </span>
      </Link>
      {showUpdated && last.data && (
        <span className="hidden shrink-0 text-[12.5px] text-muted lg:block" title={`${formatDateTime(last.data.at)}${actor ? ` by ${actor}` : ""}`}>
          Changed {timeAgo(last.data.at, now)}
        </span>
      )}
      {step && (
        <Button className="max-sm:order-last max-sm:mt-1 max-sm:w-full" data-testid="project-step" aria-label={`${step.label}: ${project.name}`} onClick={step.run}>
          {step.label}
        </Button>
      )}
      <Menu
          data-testid="project-menu"
          label={`Actions for ${project.slug}`}
          width="w-52"
          buttonClassName="size-8 justify-center border border-bd bg-raised hover:border-bd-strong"
          items={[
            {
              label: "Open",
              icon: <ArrowUpRight size={15} />,
              "data-testid": "menu-open-project",
              onSelect: () => navigate(to),
            },
            ...(canCreateEnv
              ? [
                  {
                    label: "New environment…",
                    icon: <Plus size={15} />,
                    "data-testid": "menu-new-environment",
                    disabled: summary.envsLoading,
                    onSelect: () => setAddingEnv(true),
                  },
                ]
              : []),
            ...(canRename && canManageProject
              ? [
                  {
                    label: "Rename…",
                    icon: <Pencil size={14} />,
                    "data-testid": "menu-rename-project",
                    onSelect: () => void promptRename(),
                  },
                ]
              : []),
            ...(canDelete && canManageProject
              ? [
                  {
                    label: "Delete project…",
                    icon: <Trash2 size={14} />,
                    danger: true,
                    "data-testid": "menu-delete-project",
                    onSelect: () => void deleteProject(project),
                  },
                ]
              : []),
          ]}
        >
          <MoreHorizontal size={16} />
      </Menu>
      {addingEnv && (
        <NewEnvironmentDialog
          org={org}
          project={project.slug}
          environments={summary.environments}
          open
          canCreateRoot={canManageProject}
          manageableParentIds={manageableParentIds}
          onClose={() => setAddingEnv(false)}
        />
      )}
    </li>
  );
}

const TODO = "Nothing says yet which settings this app needs.";

/** The state of a project in one or two sentences, each environment by name. */
function ProjectSentence({ summary }: { summary: ReturnType<typeof useProjectSummary> }) {
  if (summary.envsError) return <>Its environments could not be loaded.</>;
  if (summary.envsLoading || summary.kind === "loading") return <Skeleton className="inline-block h-3.5 w-56 max-w-full align-middle" />;
  if (summary.roots.length === 0) return <>No environments yet.</>;
  const of = (state: EnvHealth["state"]) => summary.health.filter((h) => h.health.state === state);
  // Production first: it is what the project needs most.
  const missing = of("missing").sort((a, b) => Number(b.env.tier === "production") - Number(a.env.tier === "production"));
  const others = of("ok");
  const failed = summary.health.filter((h) => h.health.state === "unknown" && h.health.failed);
  const refused = of("unknown").filter((h) => !failed.includes(h));
  const derived =
    summary.derived > 0 ? (
      <span title={`${summary.derived} personal or preview environment${summary.derived === 1 ? "" : "s"}`}> And {summary.derived} based on {summary.derived === 1 ? "one of them" : "them"}.</span>
    ) : null;
  // By name, beside environments that do have an answer.
  const unchecked = (
    <>
      {refused.length > 0 && (
        <span data-testid="project-health-unavailable">
          You can't see what is missing in <EnvNames of={refused} />.{" "}
        </span>
      )}
      {failed.length > 0 && (
        <span data-testid="project-health-unavailable">
          Could not check <EnvNames of={failed} />.
        </span>
      )}
    </>
  );
  if (summary.empty && missing.length === 0) {
    return (
      <>
        <EnvNames of={summary.health} />: nothing in {summary.roots.length === 1 ? "it" : "them"} yet.{derived}
      </>
    );
  }
  if (missing.length > 0) {
    return (
      <>
        {missing.map(({ env, health }) => (
          <span
            key={env.id}
            data-env={env.name}
            data-health="missing"
            title={health.state === "missing" ? health.items.join(", ") : undefined}
            className={cn("mr-1 inline-block first-letter:uppercase", env.tier === "production" && "text-deny")}
          >
            {env.name} is missing {health.state === "missing" ? plural(health.items.length, "value") : ""}.
          </span>
        ))}
        {others.map(({ env }) => (
          <span key={env.id} className="sr-only" data-env={env.name} data-health="ok">
            {env.name} is all set.
          </span>
        ))}
        {unchecked}
      </>
    );
  }
  if (summary.contract === "none") {
    return (
      <>
        <EnvNames of={summary.health} />. {TODO}
        {derived}
      </>
    );
  }
  if (refused.length === summary.health.length || failed.length === summary.health.length) {
    return (
      <>
        <EnvNames of={summary.health} />
        <span data-testid="project-health-unavailable">
          {summary.items ? `, ${plural(summary.items, "setting")}` : ""}.{" "}
          {failed.length > 0 ? "Could not check what is missing." : "You can't see whether something is missing."}
        </span>
        {derived}
      </>
    );
  }
  if (summary.kind === "unknown") {
    return (
      <>
        {others.length > 0 && (
          <>
            All set in <EnvNames of={others} />.{" "}
          </>
        )}
        {unchecked}
        {derived}
      </>
    );
  }
  return (
    <>
      All set in <EnvNames of={summary.health} />.{derived}
    </>
  );
}

function EnvNames({ of }: { of: { env: Environment; health: EnvHealth }[] }) {
  return (
    <>
      {of.map(({ env, health }, i) => (
        <React.Fragment key={env.id}>
          {i > 0 && (i === of.length - 1 ? " and " : ", ")}
          <span data-env={env.name} data-health={health.state}>
            {env.name}
          </span>
        </React.Fragment>
      ))}
    </>
  );
}

function ListSkeleton() {
  return (
    <div aria-busy="true" aria-label="Loading projects">
      <div className="overflow-hidden rounded-xl border border-bd bg-raised">
        {[0, 1, 2].map((i) => (
          <div key={i} className="space-y-2.5 border-b border-bd px-5 py-4 last:border-b-0">
            <Skeleton className="h-4 w-32" />
            <Skeleton className="h-3.5 w-64 max-w-full" />
          </div>
        ))}
      </div>
    </div>
  );
}
