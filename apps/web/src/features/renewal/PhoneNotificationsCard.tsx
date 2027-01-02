// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { BellRing, CircleCheck, Laptop, MonitorSmartphone, MoreVertical, Pencil, PowerOff, Smartphone } from "lucide-react";
import { VarlatchApiError, type PushBrowser } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { deviceModel, deviceWord, dropLocalSubscription, localSubscription, NotificationsBlocked, pushKey, pushSupport, subscribeHere } from "../../lib/push";
import { formatMoment } from "../../lib/time";
import { Badge, Button, Menu, SectionCard, Spinner } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { RenameDialog } from "../account/RenameDialog";
import { useCapability } from "../projects/hooks";
import { nameRefusal, passkeyRefusal, promptFailed, secureOrigin } from "./renewal";

const big = "max-sm:h-11";

/**
 * Phone notifications (ADR-0082 Decision 5): one button turns them on for
 * the device in hand, with the browser's question and then the passkey.
 */
export function PhoneNotificationsCard() {
  const { api } = useSession();
  const supported = useCapability("account.push");
  const qc = useQueryClient();
  const toast = useToast();
  const state = useQuery({
    queryKey: pushKey,
    queryFn: async () => {
      const [push, here] = await Promise.all([api.getMyPush(), localSubscription().catch(() => null)]);
      return { ...push, here: here !== null };
    },
    enabled: supported,
    retry: false,
  });
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<string | null>(null);
  if (!supported) return null;

  const device = deviceWord();
  const support = secureOrigin() ? pushSupport() : "unsupported";
  const data = state.isError ? undefined : state.data;
  // Oldest first: a leftover of this session comes before the one in use.
  const mine = data?.here ? data.subscriptions.filter((b) => b.current).at(-1) : undefined;
  const others = data?.subscriptions.filter((b) => b !== mine) ?? [];
  const listed = mine ? [mine, ...others] : others;
  const renamed = listed.find((b) => b.id === renaming);
  // A new computer's browser needs nothing: one device is told about every computer.
  const elsewhere = device === "computer" && !mine && others.some((b) => !b.current);
  const reload = () => qc.invalidateQueries({ queryKey: pushKey });

  const turnOn = async (publicKey: string) => {
    setBusy("on");
    setError(null);
    try {
      const subscription = await subscribeHere(publicKey);
      const { publicKey: options } = await api.startMyPushSubscription(subscription);
      let assertion: unknown;
      try {
        assertion = await startAuthentication({ optionsJSON: options as unknown as PublicKeyCredentialRequestOptionsJSON });
      } catch (err) {
        throw new Error(`${promptFailed(err)} Notifications are still off. Tap the button again.`);
      }
      await api.addMyPushSubscription(subscription, assertion, await deviceModel());
      toast.success(`This ${device} gets a message when a computer asks`);
    } catch (err) {
      await dropLocalSubscription();
      setError(
        err instanceof NotificationsBlocked
          ? `Your browser does not allow notifications from Varlatch. Allow them in the browser's settings for this site, then tap the button again.`
          : err instanceof VarlatchApiError
            ? (passkeyRefusal(err) ?? errorMessage(err))
            : err instanceof Error && err.name === "AbortError"
              ? "Your browser could not turn notifications on. Try again, or use ntfy."
              : errorMessage(err),
      );
    } finally {
      await reload();
      setBusy(null);
    }
  };

  const test = async (b: PushBrowser) => {
    const here = b === mine;
    setBusy(`test-${b.id}`);
    setError(null);
    try {
      const { result } = await api.testMyPushSubscription(b.id).catch((err: unknown) => {
        // Turned off since this list was read.
        if (!here && err instanceof VarlatchApiError && err.code === "RESOURCE_NOT_FOUND") return { result: "gone" as const };
        throw err;
      });
      if (result === "delivered") toast.success("Test message sent", { description: here ? "It should show up in a few seconds." : "It shows up on that device in a few seconds, if it is on." });
      else if (result === "gone" && !here) toast.success("That one was no longer in use", { description: "It is off the list now." });
      else setError(result === "gone" ? `This ${device} no longer allows notifications. Turn them on again.` : "The test message could not be sent. Try again in a minute.");
      if (result === "gone" && here) await dropLocalSubscription();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      await reload();
      setBusy(null);
    }
  };

  const remove = async (b: PushBrowser) => {
    setBusy(b.id);
    setError(null);
    try {
      await api.removeMyPushSubscription(b.id);
      if (b === mine) await dropLocalSubscription();
      toast.success(b === mine ? `No more messages on this ${device}` : `No more messages on ${b.name ?? "that device"}`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      await reload();
      setBusy(null);
    }
  };

  let body: ReactNode;
  if (state.isLoading) body = <Spinner />;
  else if (!data) body = <p className="text-[13px] text-deny">{errorMessage(state.error)}</p>;
  else if (mine)
    body = (
      <p className="flex items-center gap-2 text-[13.5px]" data-testid="push-on">
        <CircleCheck size={16} className="shrink-0 text-allow" aria-hidden="true" />
        On for this {device}, for all your computers.
      </p>
    );
  else if (elsewhere)
    body = (
      <>
        <p className="flex items-center gap-2 text-[13.5px]" data-testid="push-elsewhere">
          <CircleCheck size={16} className="shrink-0 text-allow" aria-hidden="true" />
          Already on, for all your computers. Nothing to do here.
        </p>
        {support === "ready" && (
          <Button variant="ghost" className={big} icon={<BellRing size={15} />} loading={busy === "on"} disabled={busy !== null} data-testid="push-allow" onClick={() => void turnOn(data.publicKey)}>
            Get them on this computer too
          </Button>
        )}
      </>
    );
  else if (support === "home-screen")
    body = (
      <ol className="list-decimal space-y-1 pl-5 text-[13.5px]" data-testid="push-home-screen">
        <li>Tap Share, then Add to Home Screen.</li>
        <li>Open Varlatch from your Home Screen.</li>
        <li>Come back to this page and tap Allow notifications.</li>
      </ol>
    );
  else if (support === "unsupported")
    body = (
      <p className="text-[13.5px]" data-testid="push-unsupported">
        This browser can't show them. Open this page on your phone.
      </p>
    );
  else
    body = (
      <Button variant="primary" size="lg" className="w-full max-sm:h-12 sm:w-auto" icon={<BellRing size={17} />} loading={busy === "on"} disabled={busy !== null} data-testid="push-allow" onClick={() => void turnOn(data.publicKey)}>
        Allow notifications
      </Button>
    );

  return (
    <SectionCard
      title="Get a message when a computer asks"
      description={elsewhere ? "These devices get it. You turn it on once, not for each computer." : device === "computer" ? (mine ? "Open this page on your phone to get them there too." : "Open this page on your phone to get them there. Or get them on this computer.") : `It shows on this ${device}, even when it is locked. Tap it to answer.`}
      data-testid="phone-notifications"
    >
      <div className="space-y-3 px-5 py-4">
        {body}
        {error && (
          <p className="text-[13px] text-deny" role="alert" data-testid="push-error">
            {error}
          </p>
        )}
        {!mine && !elsewhere && data && (
          <p className="text-[13px] text-muted">
            Doesn't work on your phone?{" "}
            <Link to="/account/sessions" className="link">
              Use ntfy instead
            </Link>
            .
          </p>
        )}
      </div>
      {listed.length > 0 && (
        <div className="border-t border-bd" data-testid="push-list">
          <h3 className="px-5 pt-4 text-[13.5px] font-medium">Messages go to</h3>
          {others.length > 0 && <p className="px-5 pt-0.5 text-[13px] text-muted">Not sure which one it is? Send a test and see where it shows up.</p>}
          <ul className="pb-1 pt-1">
            {listed.map((b) => {
              const here = b === mine;
              const name = b.name ?? "Unnamed device";
              const Icon = !here ? MonitorSmartphone : device === "computer" ? Laptop : Smartphone;
              return (
                <li key={b.id} className="flex items-center gap-3 px-5 py-2 text-[13px]">
                  <Icon size={15} className="shrink-0 text-muted" aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span className="min-w-0 break-words font-medium">{name}</span>
                      {here && <Badge>This {device === "computer" ? "browser" : device}</Badge>}
                    </p>
                    <p className="text-xs text-muted">Turned on {formatMoment(b.createdAt)}</p>
                  </div>
                  <Button className={big} loading={busy === `test-${b.id}`} disabled={busy !== null} data-testid={here ? "push-test" : `push-test-${b.id}`} onClick={() => void test(b)}>
                    Send a test
                  </Button>
                  <Menu
                    label={`Actions for ${name}`}
                    data-testid={`push-menu-${b.id}`}
                    buttonClassName="size-11 justify-center sm:size-9"
                    width="w-44 max-sm:[&_[role=menuitem]]:min-h-11"
                    items={[
                      { label: "Rename…", icon: <Pencil size={15} />, onSelect: () => setRenaming(b.id), "data-testid": `push-rename-${b.id}` },
                      { label: "Turn off", icon: <PowerOff size={15} />, disabled: busy !== null, onSelect: () => void remove(b), "data-testid": here ? "push-off" : `push-remove-${b.id}` },
                    ]}
                  >
                    <MoreVertical size={18} />
                  </Menu>
                </li>
              );
            })}
          </ul>
        </div>
      )}
      {renamed && (
        <RenameDialog
          key={renamed.id}
          name={renamed.name ?? ""}
          hint="A name you will recognize, such as Work phone."
          rename={(name) => api.renameMyPushSubscription(renamed.id, name)}
          refusal={nameRefusal}
          onClose={() => setRenaming(null)}
          onRenamed={() => void reload()}
          data-testid="rename-device"
        />
      )}
    </SectionCard>
  );
}
