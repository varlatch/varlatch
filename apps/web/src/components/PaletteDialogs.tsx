// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useEffect, useState } from "react";
import { useEnvironments } from "../features/projects/hooks";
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

export function openPaletteDialog(dialog: PaletteDialog): void {
  window.dispatchEvent(new CustomEvent<PaletteDialog>(EVENT, { detail: dialog }));
}

export function PaletteDialogs({ org }: { org: string }) {
  const [dialog, setDialog] = useState<PaletteDialog | null>(null);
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

/** Mounts the shared dialog once the project's environments are known. */
function PaletteEnvironmentDialog({ org, project, onClose }: { org: string; project: string; onClose: () => void }) {
  const envs = useEnvironments(org, project);
  if (!envs.data) return null;
  return <NewEnvironmentDialog org={org} project={project} environments={envs.data.items} open onClose={onClose} />;
}
