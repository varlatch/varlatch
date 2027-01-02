// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { VarlatchApiError } from "@varlatch/sdk";
import type { Webhook } from "@varlatch/protocol";
import { useMirrorInvalidation } from "../../lib/realtime";
import { useSession } from "../../lib/session";
import { timeAgo } from "../../lib/time";
import { Button, Checkbox, Field, Fold, Input, Mono, SectionCard, Segmented, Status } from "../../components/ui";
import { CopyButton } from "../../components/CodeBlock";
import { deliveryStatus } from "./webhookStatus";
import { Dialog, useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { errorMessage } from "../../shell/Shell";
import { WEBHOOK_GROUPS, groupsOf } from "./kinds";

const URL_PATTERN = /^https?:\/\/.+/;
/** The most event types one webhook can name. */
const MAX_TYPES = 100;
const failure = (err: unknown) => approvalOutcomeMessage(err) ?? errorMessage(err);

/** An event's whole name: a filter takes no wildcards. */
const TYPE_NAME = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;
const named = (other: string) => other.split(/[\s,]+/).filter(Boolean);

/** The types a form asks for: null is every event. */
export function chosenTypes(all: boolean, groups: readonly string[], other: string): string[] | null {
  if (all) return null;
  return [...new Set([...WEBHOOK_GROUPS.filter((g) => groups.includes(g.key)).flatMap((g) => g.types), ...named(other)])];
}

/** What a webhook is told, in words. */
function toldAbout(types: readonly string[] | null): string {
  if (types === null) return "Everything in the audit log";
  const { groups, rest } = groupsOf(types);
  const words = WEBHOOK_GROUPS.filter((g) => groups.includes(g.key)).map((g) => g.label);
  if (rest.length > 0) words.push(rest.length > 3 ? `${rest.length} other kinds of events` : rest.join(", "));
  return words.join(" · ");
}

/**
 * Webhooks: Varlatch tells an address of yours about events as they happen.
 * Deliveries are signed, ordered and at least once, starting from when it
 * was added (never history). The signing secret is shown exactly once.
 */
export function WebhooksSection({ org, orgId }: { org: string; orgId: string | undefined }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  useMirrorInvalidation(orgId, ["webhook"], [["webhooks", org]]);
  const webhooks = useQuery({ queryKey: ["webhooks", org], queryFn: () => api.listWebhooks(org) });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["webhooks", org] });
  const [open, setOpen] = useState<"new" | Webhook | null>(null);
  const remove = useMutation({
    mutationFn: (id: string) => api.revokeWebhook(org, id),
    onSuccess: () => {
      refresh();
      toast.success("Webhook removed");
    },
    onError: (err) => toast.error("Not removed", { description: failure(err) }),
  });
  // A refresh that failed shows no old list.
  const items = webhooks.error ? [] : (webhooks.data?.items ?? []);

  return (
    <SectionCard
      id="settings-webhooks"
      data-testid="webhooks-section"
      title="Webhooks"
      description="Varlatch tells an address of yours when something happens, never a value."
      actions={
        <Button size="sm" data-testid="add-webhook" onClick={() => setOpen("new")}>
          Add a webhook
        </Button>
      }
      bodyClassName="divide-y divide-bd"
    >
      {webhooks.error ? (
        <p className="px-5 py-4 text-[13px] text-deny" role="alert" data-testid="webhooks-error">
          Your webhooks did not load. {errorMessage(webhooks.error)}
        </p>
      ) : (
        webhooks.isSuccess &&
        items.length === 0 && (
          <p className="px-5 py-4 text-[13px] text-muted" data-testid="webhooks-empty">
            None yet. You could post refused requests to your chat, for example.
          </p>
        )
      )}
      {items.map((w) => (
        <div key={w.id} data-webhook={w.url} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-5 py-3.5">
          <div className="min-w-0 flex-[1_1_16rem]">
            <Mono className="break-all text-[13px]">{w.url}</Mono>
            <p className="mt-0.5 break-words text-[13px] text-muted">{toldAbout(w.eventTypes)}</p>
            <div className="mt-1 text-[13px]">{w.lastAttemptAt ? <DeliveryStatus webhook={w} /> : <span className="text-muted">Nothing sent yet</span>}</div>
          </div>
          <div className="flex shrink-0 gap-2">
            <Button size="sm" variant="secondary" data-testid={`edit-webhook-${w.id}`} onClick={() => setOpen(w)}>
              Change
            </Button>
            <Button
              size="sm"
              variant="secondary"
              data-testid={`revoke-webhook-${w.id}`}
              loading={remove.isPending && remove.variables === w.id}
              onClick={async () => {
                const ok = await confirm({
                  title: "Remove this webhook?",
                  tone: "danger",
                  confirmLabel: "Remove webhook",
                  body: <Mono className="block break-all rounded-md border border-bd bg-inset px-2.5 py-1.5">{w.url}</Mono>,
                  consequences: [
                    { text: "Nothing more is sent there, including what was still waiting." },
                    { text: "If you add it again, it gets a new signing secret." },
                  ],
                });
                if (ok) remove.mutate(w.id);
              }}
            >
              Remove
            </Button>
          </div>
        </div>
      ))}
      {open !== null && <WebhookDialog key={open === "new" ? "new" : open.id} org={org} webhook={open === "new" ? null : open} onClose={() => setOpen(null)} onSaved={refresh} />}
    </SectionCard>
  );
}

/** Adds a webhook, then shows its signing secret once; or changes one, which keeps its secret and place. */
function WebhookDialog({ org, webhook, onClose, onSaved }: { org: string; webhook: Webhook | null; onClose: () => void; onSaved: () => void }) {
  const { api } = useSession();
  const toast = useToast();
  // What the form started from: another one after someone else's change.
  const [base, setBase] = useState(webhook);
  const before = groupsOf(base?.eventTypes ?? []);
  const [url, setUrl] = useState(webhook?.url ?? "");
  const [all, setAll] = useState(webhook ? webhook.eventTypes === null : false);
  const [groups, setGroups] = useState<string[]>(webhook ? before.groups : ["refused"]);
  const [other, setOther] = useState(before.rest.join(", "));
  const [secret, setSecret] = useState<string | null>(null);
  const [overtaken, setOvertaken] = useState(false);
  const types = chosenTypes(all, groups, other);
  const tooMany = types !== null && types.length > MAX_TYPES;
  const unnamed = all ? undefined : named(other).find((t) => !TYPE_NAME.test(t));
  const ready = URL_PATTERN.test(url.trim()) && (types === null || types.length > 0) && !tooMany && unnamed === undefined;
  const save = useMutation({
    mutationFn: async () => {
      setOvertaken(false);
      if (base) {
        try {
          await api.updateWebhook(org, base.id, { expectedVersion: base.version, url: url.trim(), eventTypes: types });
        } catch (err) {
          if (!(err instanceof VarlatchApiError) || err.code !== "VERSION_CONFLICT") throw err;
          // Someone else changed it: their version is shown, never written over.
          const now = (await api.listWebhooks(org)).items.find((w) => w.id === base.id);
          if (!now) throw new Error("Someone removed this webhook meanwhile.");
          return { now };
        }
        return null;
      }
      return (await api.createWebhook(org, { url: url.trim(), ...(types ? { eventTypes: types } : {}) })).secret;
    },
    onSuccess: (result) => {
      onSaved();
      if (typeof result === "string") return setSecret(result);
      if (result !== null) {
        const kept = groupsOf(result.now.eventTypes ?? []);
        setBase(result.now);
        setUrl(result.now.url);
        setAll(result.now.eventTypes === null);
        setGroups(kept.groups);
        setOther(kept.rest.join(", "));
        setOvertaken(true);
        return;
      }
      toast.success("Webhook changed");
      onClose();
    },
    // It may have been removed: the list behind the dialog is read again.
    onError: onSaved,
  });

  if (secret !== null) {
    return (
      <Dialog
        key="secret"
        open
        onClose={onClose}
        dismissable={false}
        title="Copy the signing secret"
        description="Your endpoint needs it to check that a message came from Varlatch. It is shown only now."
        data-testid="webhook-secret"
        footer={
          <Button variant="primary" data-testid="dismiss-webhook-secret" onClick={onClose}>
            I stored it
          </Button>
        }
      >
        <div className="space-y-4">
          <span className="flex items-center gap-1 rounded-md border border-bd bg-inset py-1 pl-2.5 pr-1">
            <Mono className="min-w-0 flex-1 break-all" data-testid="webhook-secret-value">
              {secret}
            </Mono>
            <CopyButton value={secret} label="Copy signing secret" />
          </span>
          <Fold title="How to check a message">
            <p className="text-[13px] text-muted">
              Each one carries <Mono className="break-all text-fg">X-Varlatch-Signature: t=&lt;unix&gt;,v1=&lt;hex&gt;</Mono>, where v1 is HMAC-SHA256 of{" "}
              <Mono className="text-fg">&lt;t&gt;.&lt;raw body&gt;</Mono> with this secret. Refuse messages with an old time.
            </p>
          </Fold>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog
      open
      onClose={onClose}
      dismissable={!save.isPending}
      title={webhook ? "Change this webhook" : "Add a webhook"}
      data-testid="webhook-dialog"
      footer={
        <>
          <Button variant="secondary" disabled={save.isPending} onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" data-testid="save-webhook" disabled={!ready} loading={save.isPending} onClick={() => save.mutate()}>
            {webhook ? "Save" : "Add webhook"}
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready && !save.isPending) save.mutate();
        }}
      >
        <Field label="Address" hint={webhook ? "It keeps its signing secret. What is still waiting goes to the new address." : "Only what happens from now on is sent."}>
          <Input mono className="w-full" placeholder="https://ops.example.com/varlatch" value={url} onChange={(e) => setUrl(e.target.value)} data-testid="webhook-url" data-autofocus />
        </Field>
        <Field label="Tell it about">
          <Segmented<"some" | "all">
            value={all ? "all" : "some"}
            onChange={(v) => setAll(v === "all")}
            aria-label="Tell it about"
            options={[
              { value: "some", label: "What you tick", "data-testid": "webhook-some" },
              { value: "all", label: "Everything", "data-testid": "webhook-all" },
            ]}
          />
        </Field>
        {!all && (
          <>
            <div className="space-y-2">
              {WEBHOOK_GROUPS.map((g) => (
                <Checkbox
                  key={g.key}
                  checked={groups.includes(g.key)}
                  onChange={(on) => setGroups((now) => (on ? [...now, g.key] : now.filter((k) => k !== g.key)))}
                  label={g.label}
                  data-testid={`webhook-group-${g.key}`}
                />
              ))}
            </div>
            <Fold title="Other events" startOpen={before.rest.length > 0} open={unnamed !== undefined} data-testid="webhook-other">
              <Field
                label="Names of events"
                hint="Separated by commas. Open an event in the audit log to see its name."
                error={unnamed !== undefined ? `“${unnamed}” is not the name of an event. Write each one in full, such as secret.validated.` : undefined}
              >
                <Input mono className="w-full" placeholder="secret.validated" value={other} onChange={(e) => setOther(e.target.value)} data-testid="webhook-event-types" />
              </Field>
            </Fold>
            {tooMany && <p className="text-[13px] text-deny">That is more than {MAX_TYPES} kinds of events. Choose Everything, or leave some out.</p>}
          </>
        )}
        {overtaken && (
          <p className="text-[13px] text-warn" role="alert" data-testid="webhook-overtaken">
            Someone else changed this webhook meanwhile, so yours was not saved. This is how it is now.
          </p>
        )}
        {save.error && (
          <p className="text-[13px] text-deny" role="alert" data-testid="webhook-error">
            {failure(save.error)}
          </p>
        )}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}

function DeliveryStatus({ webhook }: { webhook: Webhook }) {
  const status = deliveryStatus(webhook);
  return (
    <>
      <Status tone={status.tone}>
        {status.label}
        <span className="text-muted">· {timeAgo(webhook.lastAttemptAt)}</span>
      </Status>
      {status.refusal && (
        <span className="mt-0.5 block text-xs text-muted" data-testid={`webhook-refused-${webhook.id}`}>
          {status.refusal}
        </span>
      )}
    </>
  );
}
