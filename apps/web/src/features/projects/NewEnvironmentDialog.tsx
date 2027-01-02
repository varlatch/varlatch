// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { Environment, Tier } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { useViewScope } from "../../lib/orgView";
import { Dialog } from "../../components/Dialog";
import { Button, Field, Input, Segmented, Select, TierDot } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { projectPermissionsKey } from "../security-controls/keys";
import { keys } from "./hooks";

const TIERS: Tier[] = ["development", "staging", "production"];

/**
 * Creates a shared root environment, or a personal/preview environment
 * derived from an existing root (one level only).
 */
export function NewEnvironmentDialog({
  org,
  project,
  environments,
  open,
  onClose,
  onCreated,
  canCreateRoot,
  manageableParentIds,
}: {
  org: string;
  project: string;
  environments: Environment[];
  open: boolean;
  onClose: () => void;
  onCreated?: ((env: Environment) => void) | undefined;
  /** Whether the caller holds project.manage and may create a root environment. */
  canCreateRoot: boolean;
  /** Root environment IDs where the caller holds environment.manage. */
  manageableParentIds: ReadonlySet<string>;
}) {
  const { api } = useSession();
  const scope = useViewScope();
  const qc = useQueryClient();
  const toast = useToast();
  const roots = environments.filter((e) => !e.parentEnvironmentId);
  const derivedParents = roots.filter((e) => manageableParentIds.has(e.id));
  const canCreateDerived = derivedParents.length > 0;
  const [name, setName] = useState("");
  const [tier, setTier] = useState<Tier>("development");
  const [kind, setKind] = useState<"shared" | "personal" | "preview">(() => (canCreateRoot ? "shared" : "personal"));
  const wasOpen = useRef(open);
  useEffect(() => {
    if (open && !wasOpen.current) setKind(canCreateRoot ? "shared" : "personal");
    wasOpen.current = open;
  }, [open, canCreateRoot]);
  const [parentId, setParentId] = useState(derivedParents[0]?.id ?? "");
  const effectiveKind: "shared" | "personal" | "preview" =
    kind === "shared" && !canCreateRoot ? "personal" : kind !== "shared" && !canCreateDerived && canCreateRoot ? "shared" : kind;
  const derived = effectiveKind !== "shared";
  const effectiveParentId = derivedParents.some((e) => e.id === parentId) ? parentId : (derivedParents[0]?.id ?? "");
  const parent = derivedParents.find((e) => e.id === effectiveParentId);
  // Derived environments are named parent/suffix (e.g. development/alex).
  const fullName = derived && parent ? `${parent.name}/${name}` : name;
  const validName = /^[a-z0-9][a-z0-9._-]{0,62}$/.test(name);
  const canSubmit = validName && (derived ? Boolean(effectiveParentId) : canCreateRoot);
  const create = useMutation({
    mutationFn: () =>
      api.createEnvironment(org, project, {
        name: fullName,
        ...(derived ? { kind: effectiveKind, parentEnvironmentId: effectiveParentId } : { tier }),
      }),
    onSuccess: async (env) => {
      // The view ended (the caller's role changed) while it was created: nothing more here.
      if (!scope.alive) return;
      await Promise.all([
        qc.invalidateQueries({ queryKey: keys.environments(org, project) }),
        qc.invalidateQueries({ queryKey: projectPermissionsKey(org, project) }),
      ]);
      if (!scope.alive) return;
      toast.success(`Created ${env.name}`, { description: `${project} / ${env.name}` });
      setName("");
      onCreated?.(env);
      onClose();
    },
  });
  const kindOptions: { value: "shared" | "personal" | "preview"; label: string }[] = [
    ...(canCreateRoot ? [{ value: "shared" as const, label: "Shared" }] : []),
    ...(canCreateDerived
      ? [
          { value: "personal" as const, label: "Personal" },
          { value: "preview" as const, label: "Preview" },
        ]
      : []),
  ];
  return (
    <Dialog
      open={open}
      onClose={onClose}
      size="sm"
      title="New environment"
      description={`Environments of ${project} share its contract and hold their own values.`}
      data-testid="new-environment-dialog"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            data-testid="create-environment"
            loading={create.isPending}
            disabled={!canSubmit}
            onClick={() => create.mutate()}
          >
            Create environment
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (canSubmit) create.mutate();
        }}
      >
        <Field
          label="Name"
          hint={
            derived
              ? `Created as ${parent?.name ?? "parent"}/${name || "name"}. Lowercase letters, digits, dots, dashes and underscores.`
              : "Lowercase letters, digits, dots, dashes and underscores."
          }
        >
          <div className="flex items-center">
            {derived && parent && (
              <span className="flex h-8 shrink-0 max-sm:max-w-[60%] items-center rounded-l-md border border-r-0 border-bd bg-hover px-2.5 font-mono text-[13px] text-muted" title={`${parent.name}/`}>
                <span className="truncate">{parent.name}</span>/
              </span>
            )}
            <Input
              data-autofocus
              data-testid="new-environment-name"
              mono
              className={derived && parent ? "w-full rounded-l-none" : "w-full"}
              value={name}
              placeholder={derived ? "alex" : "staging"}
              onChange={(e) => setName(e.target.value.toLowerCase())}
            />
          </div>
        </Field>
        {kindOptions.length > 1 && (
          <Field label="Kind">
            <Segmented
              value={effectiveKind}
              onChange={setKind}
              aria-label="Environment kind"
              options={kindOptions}
            />
          </Field>
        )}
        {derived ? (
          <Field label="Derived from" hint="Inherits the parent's values and tier; its own values override them.">
            <Select
              className="w-full"
              data-testid="new-environment-parent"
              value={effectiveParentId}
              onChange={setParentId}
              aria-label="Parent environment"
              options={derivedParents.map((e) => ({
                value: e.id,
                label: e.name,
                icon: <TierDot tier={e.tier as Tier} />,
              }))}
            />
          </Field>
        ) : (
          <Field label="Tier" hint="Production-tier saves always ask for an explicit acknowledgement.">
            <Select
              className="w-full"
              data-testid="new-environment-tier"
              value={tier}
              onChange={(v) => setTier(v as Tier)}
              aria-label="Environment tier"
              options={TIERS.map((t) => ({ value: t, label: t, icon: <TierDot tier={t} /> }))}
            />
          </Field>
        )}
        {create.error && <p className="text-sm text-deny">{errorMessage(create.error)}</p>}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}
