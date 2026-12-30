// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import type { SyncTarget } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { Dialog } from "../../components/Dialog";
import { Button } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { ItemChooser, choiceOf, choiceValid, mappingOf, useChoosableItems } from "./ItemChooser";

/**
 * Which values an integration sends, changed in place. Sending more is a
 * new disclosure: the server runs the same check as on a new integration.
 */
export function EditItemsDialog({
  org,
  project,
  envName,
  target,
  label,
  onClose,
  onChanged,
}: {
  org: string;
  project: string;
  envName: string;
  target: SyncTarget;
  /** The destination as the card names it. */
  label: string;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { api } = useSession();
  const toast = useToast();
  const items = useChoosableItems(org, project, envName);
  // The Target as the dialog opened on it: what is shown and its version
  // together, so a change made meanwhile is a conflict, never overwritten.
  const [opened] = useState(target);
  const [choice, setChoice] = useState(() => choiceOf(target.mapping));
  const save = useMutation({
    mutationFn: () => api.updateSyncTarget(org, project, envName, target.id, { expectedVersion: opened.version, mapping: mappingOf(choice) }),
    onSuccess: () => {
      onChanged();
      onClose();
      toast.success("Saved", { description: `${label} gets the new choice in a moment.` });
    },
    onError: (err) => toast.error("Not saved", { description: err instanceof Error ? err.message : String(err) }),
  });
  return (
    <Dialog
      open
      onClose={onClose}
      title={`What ${label} gets`}
      description={`Varlatch keeps a copy of these values from ${envName} up to date there. ${
        opened.removeOrphans ? "A value you leave out is removed there." : "A value you leave out stays there as it is now."
      }`}
      size="lg"
      data-testid={`edit-items-dialog-${target.id}`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" data-testid={`save-items-${target.id}`} disabled={!choiceValid(choice)} loading={save.isPending} onClick={() => save.mutate()}>
            Save
          </Button>
        </>
      }
    >
      <ItemChooser {...items} choice={choice} onChange={setChoice} />
    </Dialog>
  );
}
