// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Dialog } from "../../components/Dialog";
import { Button, Field, Input } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";

/** Rename a computer, or a device that gets messages. */
export function RenameDialog({
  name: before,
  given = true,
  hint,
  rename: save,
  refusal,
  onClose,
  onRenamed,
  "data-testid": testId,
}: {
  name: string;
  /** Whether its person chose the present name: saving one that was only suggested keeps it. */
  given?: boolean;
  hint: string;
  rename: (name: string) => Promise<void>;
  /** What a refusal means, when it has words of its own. */
  refusal?: (err: unknown) => string | null;
  onClose: () => void;
  onRenamed: () => void;
  "data-testid": string;
}) {
  const [name, setName] = useState(before);
  const rename = useMutation({
    mutationFn: () => save(name),
    onSuccess: () => {
      onRenamed();
      onClose();
    },
  });
  const ready = name.trim() !== "" && !rename.isPending;
  const submit = () => {
    if (!ready) return;
    if (given && name === before) onClose();
    else rename.mutate();
  };
  return (
    <Dialog
      open
      onClose={onClose}
      size="sm"
      title={before ? `Rename ${before}` : "Rename this device"}
      data-testid={testId}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={rename.isPending} disabled={!ready} onClick={submit} data-testid="rename-save">
            Save
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Field
          label="Name"
          htmlFor="rename-name"
          helpId="rename-help"
          error={rename.error ? (refusal?.(rename.error) ?? errorMessage(rename.error)) : undefined}
          hint={hint}
        >
          <Input
            id="rename-name"
            data-autofocus
            data-testid="rename-input"
            className="h-11 w-full text-base sm:h-9 sm:text-sm"
            value={name}
            maxLength={64}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            invalid={Boolean(rename.error)}
            aria-describedby="rename-help"
            onChange={(e) => {
              setName(e.target.value);
              rename.reset();
            }}
          />
        </Field>
      </form>
    </Dialog>
  );
}
