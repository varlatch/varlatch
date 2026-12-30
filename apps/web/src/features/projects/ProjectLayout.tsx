// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { Outlet, useNavigate, useParams } from "react-router-dom";
import { Ellipsis, GitBranch, Layers, Pencil, Trash2, Type } from "lucide-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useOrgRealtime } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { Badge, EmptyState } from "../../components/ui";
import { Menu, type MenuItem } from "../../components/Select";
import { usePrompt } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { PageHeader, Tabs } from "../../components/PageHeader";
import { FullPageLoading } from "../../shell/AuthScreens";
import { errorMessage } from "../../shell/Shell";
import { useKnownList } from "../access/shared";
import { projectPermissionsKey } from "../security-controls/keys";
import { useFrozen } from "../security-controls/IncidentFreeze";
import { NewEnvironmentDialog } from "./NewEnvironmentDialog";
import { useDeleteProject } from "./deleteProject";
import { environmentCreationAccess, useProjectPermissions } from "./permissions";
import {
  keys,
  sortEnvironments,
  useCapability,
  useEnvironments,
  useOrgName,
  useProject,
  type ProjectContext,
} from "./hooks";

/**
 * Project workspace: one header (breadcrumbs, slug, contract authority) and
 * the tabs Values / Contract / Integrations / Activity. Child routes render
 * content only and read the project from `useProjectContext()`.
 */
export function ProjectLayout() {
  const { org, project: slug } = useParams() as { org: string; project: string };
  useOrgRealtime(org, ["project", "environment", "contract", "sync", "requirement", "grant", "role", "group", "team", "membership"], [
    keys.projects(org),
    keys.environments(org, slug),
    keys.contract(org, slug),
    projectPermissionsKey(org, slug),
    ["requirements", org],
  ]);
  const orgName = useOrgName(org);
  const { project, isLoading } = useProject(org, slug);
  const envs = useEnvironments(org, slug);
  const perms = useProjectPermissions(org, slug, Boolean(project));
  const { api } = useSession();
  const targetsQuery = useQuery({ queryKey: keys.orgSyncTargets(org), queryFn: () => api.listOrgSyncTargets(org), retry: false });
  // A count from a known list only: never one from a refused cache.
  const targets = useKnownList(targetsQuery, keys.orgSyncTargets(org));
  const canRename = useCapability("projects.rename");
  const canDelete = useCapability("projects.delete");
  const deleteProject = useDeleteProject(org);
  const prompt = usePrompt();
  const toast = useToast();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [newEnvOpen, setNewEnvOpen] = useState(false);
  // Frozen: only the Integrations tab and planned moves open (for import
  // allowances); the header's changes are refused, so none is offered.
  const frozen = useFrozen(org);

  if (isLoading || envs.isLoading) return <FullPageLoading />;
  if (!project) {
    return (
      <EmptyState
        title="Project not found"
        description={`There is no project “${slug}” in this organization, or you cannot see it.`}
      />
    );
  }
  const environments = sortEnvironments(envs.data?.items ?? []);
  const targetCount = targets.items.filter((t) => t.projectId === project.id).length;
  const base = `/o/${org}/p/${slug}`;
  const context: ProjectContext = { org, project, environments };

  const rename = async () => {
    const name = await prompt({
      title: "Rename project",
      description: `Changes the display name. The slug ${project.slug} stays, so CLI commands and links keep working.`,
      label: "Display name",
      initialValue: project.name,
      confirmLabel: "Rename",
      validate: (v) => (v.length > 100 ? "Use at most 100 characters." : null),
    });
    if (!name || name === project.name) return;
    try {
      await api.renameProject(org, project.slug, name);
      await qc.invalidateQueries({ queryKey: keys.projects(org) });
      toast.success(`Renamed to ${name}`, { description: project.slug });
    } catch (err) {
      toast.error("Could not rename the project", { description: errorMessage(err) });
    }
  };
  const { canCreateRoot: canManageProject, manageableParentIds, canCreateEnv } = environmentCreationAccess(perms, environments);
  const menu: MenuItem[] = frozen ? [] : [
    ...(canCreateEnv
      ? [
          {
            label: "New environment…",
            icon: <Layers size={14} />,
            onSelect: () => setNewEnvOpen(true),
            "data-testid": "header-new-environment",
          },
        ]
      : []),
    ...(canRename && canManageProject
      ? [{ label: "Rename…", icon: <Type size={14} />, onSelect: () => void rename(), "data-testid": "header-rename-project" }]
      : []),
    ...(canDelete && canManageProject
      ? [
          {
            label: "Delete project…",
            icon: <Trash2 size={14} />,
            danger: true,
            onSelect: () => void deleteProject(project, () => navigate(`/o/${org}/projects`)),
            "data-testid": "header-delete-project",
          },
        ]
      : []),
  ];

  return (
    <>
      <PageHeader
        breadcrumbs={[
          { label: orgName, to: `/o/${org}/projects` },
          { label: "Projects", to: `/o/${org}/projects` },
          { label: project.slug },
        ]}
        title={<span className="font-mono">{project.slug}</span>}
        badges={
          <>
            {project.name !== project.slug && <span className="text-lg text-muted">{project.name}</span>}
            <Badge className="h-6 gap-1.5 px-2 text-xs" data-testid="contract-authority-badge">
              {project.contractAuthority === "git" ? <GitBranch size={13} /> : <Pencil size={12} />}
              {project.contractAuthority === "git" ? "git contract" : "managed contract"}
            </Badge>
          </>
        }
        actions={
          menu.length > 0 ? (
            <Menu
              label={`${project.slug} actions`}
              data-testid="project-header-menu"
              items={menu}
              buttonClassName="size-8 justify-center border border-bd bg-raised hover:border-bd-strong"
            >
              <Ellipsis size={16} />
            </Menu>
          ) : undefined
        }
        tabs={
          <Tabs
            aria-label="Project sections"
            items={[
              { key: "values", label: "Values", to: base, end: true, "data-testid": "project-tab-values" },
              { key: "contract", label: "Contract", to: `${base}/contract`, "data-testid": "project-tab-contract" },
              {
                key: "integrations",
                label: "Integrations",
                to: `${base}/integrations`,
                ...(targetCount > 0 ? { count: targetCount } : {}),
                "data-testid": "project-tab-integrations",
              },
              { key: "activity", label: "Activity", to: `${base}/activity`, "data-testid": "project-tab-activity" },
            ]}
          />
        }
      />
      {/* A page per project: what one was given (drafts, a filter) never shows up in another. */}
      <Outlet key={project.id} context={context} />
      {newEnvOpen && (
        <NewEnvironmentDialog
          org={org}
          project={project.slug}
          environments={environments}
          open
          canCreateRoot={canManageProject}
          manageableParentIds={manageableParentIds}
          onClose={() => setNewEnvOpen(false)}
          onCreated={(env) => env.parentEnvironmentId && navigate(`/o/${org}/p/${project.slug}/e/${encodeURIComponent(env.name)}`)}
        />
      )}
    </>
  );
}
