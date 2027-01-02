// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useState, useSyncExternalStore } from "react";
import { useViewVisible } from "../lib/orgView";
import { useEnvironments } from "../features/projects/hooks";
import { environmentCreationAccess, useProjectPermissions } from "../features/projects/permissions";
import { NewProjectDialog } from "../features/projects/NewProjectDialog";
import { NewEnvironmentDialog } from "../features/projects/NewEnvironmentDialog";

/**
 * The command palette's writes: a new project, a new environment. The
 * palette (in the shell) asks for them; they are rendered by the
 * Organization's view (shell/Shell.tsx), so they use its client and end
 * with it, like any page's dialog (lib/orgView.ts).
 */

export type PaletteDialog = { kind: "project" } | { kind: "environment"; project: string };

const EVENT = "varlatch:palette-dialog";

// The Organizations whose view can show these dialogs now: mounted and
// shown (not while its role is read, nor on a frozen page). The palette
// offers the actions only then, so a request is never lost.
const hosts = new Map<string, number>();
const listeners = new Set<() => void>();
const changed = () => {
  for (const fn of [...listeners]) fn();
};
const subscribe = (fn: () => void) => {
  listeners.add(fn);
  return () => listeners.delete(fn);
};

/** Whether `org`'s view can show the palette's dialogs now. */
export function usePaletteHost(org: string | undefined): boolean {
  return useSyncExternalStore(subscribe, () => (org ? (hosts.get(org) ?? 0) > 0 : false));
}

export function openPaletteDialog(dialog: PaletteDialog): void {
  window.dispatchEvent(new CustomEvent<PaletteDialog>(EVENT, { detail: dialog }));
}

export function PaletteDialogs({ org }: { org: string }) {
  const [dialog, setDialog] = useState<PaletteDialog | null>(null);
  const visible = useViewVisible();
  useEffect(() => {
    if (!visible) return;
    hosts.set(org, (hosts.get(org) ?? 0) + 1);
    changed();
    return () => {
      const left = (hosts.get(org) ?? 1) - 1;
      if (left > 0) hosts.set(org, left);
      else hosts.delete(org);
      changed();
    };
  }, [org, visible]);
  useEffect(() => {
    const onOpen = (e: Event) => setDialog((e as CustomEvent<PaletteDialog>).detail);
    window.addEventListener(EVENT, onOpen);
    return () => window.removeEventListener(EVENT, onOpen);
  }, []);
  const close = () => setDialog(null);
  if (dialog?.kind === "project") return <NewProjectDialog org={org} open onClose={close} />;
  if (dialog?.kind === "environment") return <PaletteEnvironmentDialog org={org} project={dialog.project} onClose={close} />;
  return null;
}

/** Mounts the shared dialog once the project's environments and permissions are known. */
function PaletteEnvironmentDialog({ org, project, onClose }: { org: string; project: string; onClose: () => void }) {
  const envs = useEnvironments(org, project);
  const perms = useProjectPermissions(org, project);
  const ready = Boolean(envs.data) && !perms.isLoading;
  const access = environmentCreationAccess(perms, envs.data?.items ?? []);
  useEffect(() => {
    if (ready && !access.canCreateEnv) onClose();
  }, [ready, access.canCreateEnv, onClose]);
  if (!ready || !envs.data || !access.canCreateEnv) return null;
  return (
    <NewEnvironmentDialog
      org={org}
      project={project}
      environments={envs.data.items}
      open
      canCreateRoot={access.canCreateRoot}
      manageableParentIds={access.manageableParentIds}
      onClose={onClose}
    />
  );
}
