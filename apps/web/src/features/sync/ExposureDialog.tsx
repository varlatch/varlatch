// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import type { SyncTarget } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { Dialog } from "../../components/Dialog";
import { Button, Callout, Field, Input } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { BUILD_ONLY_HINT, EXPOSURE_NOTE, RUNTIME_ONLY_HINT, exposureErrors, nameList } from "./exposure";

/**
 * A Coolify application integration's runtime-only and build-only names,
 * edited in place. The whole destination is sent with the two lists (empty
 * clears one); the server keeps everything else as it is, and a push in
 * progress stops so the next one creates variables with the new setting.
 */
export function ExposureDialog({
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
  // The Target as the dialog opened on it: its destination and its version
  // together, so a refresh while it is open never pairs the lists shown here
  // with a newer version (the server then answers a conflict instead).
  const [opened] = useState(() => ({ version: target.version, destination: target.destination }));
  const [runtimeText, setRuntimeText] = useState(nameList(opened.destination.runtimeOnly).join(", "));
  const [buildText, setBuildText] = useState(nameList(opened.destination.buildOnly).join(", "));
  const runtimeOnly = nameList(runtimeText);
  const buildOnly = nameList(buildText);
  const errors = exposureErrors(runtimeOnly, buildOnly);

  const save = useMutation({
    mutationFn: () =>
      api.updateSyncTarget(org, project, envName, target.id, {
        expectedVersion: opened.version,
        destination: { ...opened.destination, runtimeOnly, buildOnly },
      }),
    onSuccess: () => {
      onChanged();
      onClose();
      toast.success("Saved", { description: `${label}: Varlatch creates new variables with this setting from the next push.` });
    },
    onError: (err) => {
      // Shown in the dialog, which keeps what was typed.
      if (pushRunning(err)) return;
      toast.error("That did not work", { description: err instanceof Error ? err.message : String(err) });
    },
  });
  const busy = save.isError && pushRunning(save.error);

  return (
    <Dialog
      open
      onClose={onClose}
      title="Runtime-only and build-only names"
      description={EXPOSURE_NOTE}
      size="md"
      data-testid={`exposure-dialog-${target.id}`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            data-testid={`save-exposure-${target.id}`}
            disabled={Boolean(errors.runtime || errors.build)}
            loading={save.isPending}
            onClick={() => save.mutate()}
          >
            Save
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {busy && (
          <Callout tone="warn" data-testid={`exposure-busy-${target.id}`}>
            A push to {label} is running. Nothing was changed: try again in a moment, once it has finished.
          </Callout>
        )}
        <Field label="Runtime-only names" error={errors.runtime} hint={RUNTIME_ONLY_HINT}>
          <Input
            data-testid="edit-runtime-only"
            mono
            className="w-full"
            placeholder="DATABASE_URL, API_KEY"
            value={runtimeText}
            invalid={Boolean(errors.runtime)}
            onChange={(e) => setRuntimeText(e.target.value)}
          />
        </Field>
        <Field label="Build-only names" error={errors.build} hint={BUILD_ONLY_HINT}>
          <Input
            data-testid="edit-build-only"
            mono
            className="w-full"
            placeholder="NPM_TOKEN"
            value={buildText}
            invalid={Boolean(errors.build)}
            onChange={(e) => setBuildText(e.target.value)}
          />
        </Field>
      </div>
    </Dialog>
  );
}

/** The server refused the change because a push of the Target is running. */
function pushRunning(err: unknown): boolean {
  return err instanceof VarlatchApiError && err.details?.["reason"] === "push-in-progress";
}
