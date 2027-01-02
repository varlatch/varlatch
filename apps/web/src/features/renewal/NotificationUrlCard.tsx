// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { BellRing, Fingerprint, TriangleAlert } from "lucide-react";
import { VarlatchApiError } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { formatDate } from "../../lib/time";
import { Button, Callout, Field, Input, Mono, SectionCard, Spinner } from "../../components/ui";
import { useConfirm } from "../../components/Dialog";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { useCapability } from "../projects/hooks";
import { passkeyRefusal, promptFailed, reasonOf } from "./renewal";

export const notificationUrlKey = ["me-notification-url"] as const;

/** VALIDATION_FAILED's details.reason, in words. */
const URL_REFUSAL: Record<string, string> = {
  invalid: "This is not a URL.",
  "too-long": "The URL is longer than 2048 characters.",
  scheme: "The URL must start with https://.",
  credentials: "The URL must not contain a user name or password.",
  unresolved: "The URL's host name does not resolve.",
  private_address: "The URL's host resolves to a private address. Only public receivers are allowed.",
  host_only_address: "The URL's host resolves to an address of this host. Only public receivers are allowed.",
  never_address: "The URL's host resolves to an address that is never reachable. Only public receivers are allowed.",
  mixed_answers: "The URL's host resolves to both public and private addresses. Only public receivers are allowed.",
};

function setError(err: unknown): string {
  if (err instanceof VarlatchApiError && err.code === "VALIDATION_FAILED") return URL_REFUSAL[reasonOf(err) ?? ""] ?? err.message;
  if (reasonOf(err) === "url-mismatch") return "The passkey confirmation was for another URL. Nothing changed; try again.";
  return passkeyRefusal(err) ?? errorMessage(err);
}

/**
 * The person's notification URL (ADR-0074 Decision 8): where their
 * machines' renewal requests are announced, such as an ntfy topic. Setting
 * or changing it takes a trusted passkey, since whoever controls the URL
 * learns when the person's machines ask; clearing it does not. Only its
 * host is ever shown: the URL's path can itself be a publishing secret.
 */
export function NotificationUrlCard() {
  const { api } = useSession();
  const supported = useCapability("account.notification-url");
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const state = useQuery({ queryKey: notificationUrlKey, queryFn: () => api.getMyNotificationUrl(), enabled: supported, retry: false });
  const [editing, setEditing] = useState(false);
  const [url, setUrl] = useState("");
  const [error, setErrorText] = useState<string | null>(null);
  const [busy, setBusy] = useState<"save" | "clear" | null>(null);
  if (!supported) return null;

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = url.trim();
    setBusy("save");
    setErrorText(null);
    try {
      const { publicKey } = await api.startNotificationUrlChange(target);
      let assertion: unknown;
      try {
        assertion = await startAuthentication({ optionsJSON: publicKey as unknown as PublicKeyCredentialRequestOptionsJSON });
      } catch (err) {
        setErrorText(`${promptFailed(err)} Nothing changed.`);
        return;
      }
      const after = await api.setMyNotificationUrl(target, assertion);
      qc.setQueryData(notificationUrlKey, after);
      setEditing(false);
      setUrl("");
      toast.success("Notification URL saved", { description: after.host ? `Alerts go to ${after.host}.` : undefined });
    } catch (err) {
      setErrorText(setError(err));
    } finally {
      setBusy(null);
    }
  };

  const clear = async () => {
    const ok = await confirm({
      title: "Clear the notification URL?",
      description: "Nothing is sent there any more when a computer asks for more time. The banner in the dashboard still shows it.",
      confirmLabel: "Clear",
      tone: "danger",
    });
    if (!ok) return;
    setBusy("clear");
    try {
      await api.clearMyNotificationUrl();
      await qc.invalidateQueries({ queryKey: notificationUrlKey });
      toast.success("Notification URL cleared");
    } catch (err) {
      toast.error("Could not clear the notification URL", { description: errorMessage(err) });
    } finally {
      setBusy(null);
    }
  };

  const data = state.data;
  const form = (
    <form onSubmit={(e) => void save(e)} className="space-y-3" data-testid="notification-url-form">
      <Field
        label={data?.configured ? "New notification URL" : "Notification URL"}
        htmlFor="notification-url"
        hint="A public https URL that accepts a plain-text POST, such as an ntfy topic. Saving asks for a trusted passkey."
        error={error ?? undefined}
      >
        <Input
          id="notification-url"
          type="url"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://ntfy.sh/your-topic"
          value={url}
          invalid={Boolean(error)}
          onChange={(e) => setUrl(e.target.value)}
          className="w-full"
          data-testid="notification-url-input"
        />
      </Field>
      <div className="flex gap-2">
        <Button type="submit" variant="primary" icon={<Fingerprint size={15} />} loading={busy === "save"} disabled={!url.trim() || busy !== null} data-testid="notification-url-save">
          Save with passkey
        </Button>
        {data?.configured && (
          <Button
            variant="ghost"
            onClick={() => {
              setEditing(false);
              setUrl("");
              setErrorText(null);
            }}
          >
            Cancel
          </Button>
        )}
      </div>
    </form>
  );

  return (
    <SectionCard
      title="Tell your phone through ntfy"
      description="When a computer of yours asks for more time, Varlatch sends a message to this address."
      data-testid="notification-url"
    >
      <div className="px-5 py-4">
        {state.isLoading ? (
          <Spinner />
        ) : state.isError || !data ? (
          <p className="text-[13px] text-deny">{errorMessage(state.error)}</p>
        ) : !data.configured ? (
          form
        ) : (
          <div className="space-y-3">
            {data.readable ? (
              <p className="flex flex-wrap items-center gap-2 text-[13px]" data-testid="notification-url-host">
                <BellRing size={15} className="text-muted" aria-hidden="true" />
                Alerts go to <Mono>{data.host}</Mono>
                {data.updatedAt && <span className="text-xs text-muted">· set {formatDate(data.updatedAt)}</span>}
              </p>
            ) : (
              <Callout tone="warn" icon={<TriangleAlert size={16} />} title="This notification URL can no longer be read" data-testid="notification-url-unreadable">
                It was stored under a key this server no longer has, so no alerts are sent. Set it again, or clear it.
              </Callout>
            )}
            {editing || !data.readable ? (
              form
            ) : (
              <div className="flex gap-2">
                <Button variant="secondary" disabled={busy !== null} data-testid="notification-url-change" onClick={() => setEditing(true)}>
                  Change
                </Button>
                <Button variant="ghost" loading={busy === "clear"} disabled={busy !== null} data-testid="notification-url-clear" onClick={() => void clear()}>
                  Clear
                </Button>
              </div>
            )}
            {!data.readable && (
              <Button variant="ghost" loading={busy === "clear"} disabled={busy !== null} data-testid="notification-url-clear" onClick={() => void clear()}>
                Clear
              </Button>
            )}
          </div>
        )}
      </div>
    </SectionCard>
  );
}
