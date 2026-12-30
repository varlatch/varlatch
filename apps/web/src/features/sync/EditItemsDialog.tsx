// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import type { SyncTarget } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { Dialog } from "../../components/Dialog";
import { Button, Callout, Mono } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { ItemChooser, choiceOf, choiceValid, chosenItems, mappingOf, useChoosableItems } from "./ItemChooser";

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
  // Picked before it was a secret, and held back since: saving it again
  // would tell the server that it may be sent, so that is asked, by name.
  const unaffirmed = new Set(opened.mapping.kind === "explicit" ? opened.mapping.items.filter((i) => !i.secretAffirmed).map((i) => i.name) : []);
  const [agreed, setAgreed] = useState<Record<string, boolean>>({});
  const toAgree =
    choice.mode === "explicit" ? chosenItems(choice, items.items, items.withValue).filter((i) => i.sensitive && unaffirmed.has(i.name)) : [];
  const ready = items.state === "known" && choiceValid(choice) && toAgree.every((i) => agreed[i.name]);
  const save = useMutation({
    mutationFn: () => api.updateSyncTarget(org, project, envName, target.id, { expectedVersion: opened.version, mapping: mappingOf(choice) }),
    onSuccess: () => {
      onChanged();
      onClose();
      toast.success("Saved", {
        description: opened.state === "active" ? `${label} gets the new choice in a moment.` : `${label} gets the new choice once the integration runs again.`,
      });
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
          <Button variant="primary" data-testid={`save-items-${target.id}`} disabled={!ready} loading={save.isPending} onClick={() => save.mutate()}>
            Save
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <ItemChooser {...items} choice={choice} onChange={setChoice} />
        {items.state === "known" && toAgree.length > 0 && (
          <Callout tone="warn" title="Secret since you picked it" data-testid="agree-secrets">
            {label} does not get {toAgree.length === 1 ? "this one" : "these"} any more. Tick to send {toAgree.length === 1 ? "it" : "them"} again, or
            leave {toAgree.length === 1 ? "it" : "them"} out above.
            {toAgree.map((i) => (
              <label key={i.name} className="mt-2 flex cursor-pointer items-center gap-2.5 text-fg">
                <input
                  type="checkbox"
                  data-testid={`agree-secret-${i.name}`}
                  checked={Boolean(agreed[i.name])}
                  onChange={(e) => setAgreed({ ...agreed, [i.name]: e.target.checked })}
                  className="size-4 shrink-0 cursor-pointer accent-[var(--accent)]"
                />
                <span>
                  Send the secret <Mono>{i.name}</Mono>
                </span>
              </label>
            ))}
          </Callout>
        )}
      </div>
    </Dialog>
  );
}
