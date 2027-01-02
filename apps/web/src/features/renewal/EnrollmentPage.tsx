// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { Ban, Fingerprint, ShieldAlert, ShieldCheck, Smartphone, TimerOff } from "lucide-react";
import { VarlatchApiError, type RenewalEnrollmentPage } from "@varlatch/sdk";
import { displayEmail } from "../../lib/identity";
import { useSession } from "../../lib/session";
import { countdown, useNow } from "../../lib/time";
import { Button, Callout, Checkbox, Field, Input, Spinner } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { Frame, OtherAccount } from "./RenewalRequestPage";
import { duration, nameRefusal, passkeyRefusal, promptFailed, rememberText, secureOrigin } from "./renewal";

/**
 * Confirming a machine's enrollment for remote renewal (ADR-0074 Decision
 * 1): `varlatch session remote-renewal enable` printed this page. The person
 * confirms with a trusted passkey and user verification, which starts the
 * machine's chain. Test on this phone (Decision 11) runs a passkey prompt
 * with no effect, so the person learns before they need it whether the
 * phone they will approve from has a passkey that works here.
 */
export function EnrollmentPage() {
  const { id } = useParams() as { id: string };
  const { api } = useSession();
  const now = useNow(1000);
  const loaded = useQuery({
    queryKey: ["me-renewal-enrollment", id],
    queryFn: () => api.getMyRenewalEnrollment(id),
    retry: false,
    refetchOnWindowFocus: true,
  });
  const [busy, setBusy] = useState<"confirm" | "test" | null>(null);
  const [error, setError] = useState<string | null>(null);
  // What the person typed; null: the server's suggestion.
  const [typed, setTyped] = useState<string | null>(null);
  // Never preselected (ADR-0082 Decision 2).
  const [remember, setRemember] = useState(false);
  const [nameError, setNameError] = useState<string | null>(null);
  const [test, setTest] = useState<{ ok: boolean; text: string } | null>(null);

  if (!secureOrigin()) {
    return (
      <Frame>
        <Callout tone="danger" icon={<ShieldAlert size={16} />} title="This page needs HTTPS">
          Confirming here would send your passkey confirmation over an unencrypted connection. Open this address with https://.
        </Callout>
      </Frame>
    );
  }
  if (loaded.isLoading) {
    return (
      <Frame>
        <div className="flex justify-center py-6">
          <Spinner />
        </div>
      </Frame>
    );
  }
  if (loaded.error instanceof VarlatchApiError && loaded.error.code === "RESOURCE_NOT_FOUND") return <OtherAccount />;
  if (loaded.error || !loaded.data) {
    return (
      <Frame>
        <h1 className="text-[20px] font-semibold">Enrollment not available</h1>
        <p className="mt-3 text-[13px]" role="alert" data-testid="enrollment-load-error">
          {errorMessage(loaded.error)}
        </p>
      </Frame>
    );
  }
  const page = loaded.data;
  const { enrollment } = page;
  const name = typed ?? page.suggestedName;

  const remembers = remember && page.canRemember;
  const options = async (withRemember: boolean) => (await api.startRenewalEnrollmentConfirmation(id, withRemember)).publicKey as unknown as PublicKeyCredentialRequestOptionsJSON;

  const confirm = async () => {
    setBusy("confirm");
    setError(null);
    setNameError(null);
    try {
      const optionsJSON = await options(remembers);
      let assertion: unknown;
      try {
        assertion = await startAuthentication({ optionsJSON });
      } catch (err) {
        setError(`${promptFailed(err)} Nothing was confirmed.`);
        return;
      }
      await api.confirmRenewalEnrollment(id, assertion, name, remembers);
      await loaded.refetch();
    } catch (err) {
      if (err instanceof VarlatchApiError && err.code === "STATE_CHANGED") {
        await loaded.refetch();
        return;
      }
      const refusal = nameRefusal(err);
      if (refusal) {
        setNameError(`${refusal} Nothing was confirmed.`);
        return;
      }
      setError(`${passkeyRefusal(err) ?? `${errorMessage(err)}.`} Nothing was confirmed.`);
    } finally {
      setBusy(null);
    }
  };

  // The assertion is never sent: it only shows that a trusted passkey with
  // user verification works on this device.
  const tryPasskey = async () => {
    setBusy("test");
    setTest(null);
    try {
      const optionsJSON = await options(false);
      try {
        await startAuthentication({ optionsJSON });
        setTest({ ok: true, text: "This device has a trusted passkey that works here. Renewal requests can be approved from it." });
      } catch (err) {
        setTest({
          ok: false,
          text: `${promptFailed(err)} If this phone has no passkey for this account, add one under Account, Security and confirm it, or use a passkey synced to this phone.`,
        });
      }
    } catch (err) {
      setTest({ ok: false, text: passkeyRefusal(err) ?? errorMessage(err) });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Frame>
      <div data-testid="enrollment-page" data-status={enrollment.status}>
        <div className="mb-4 rounded-lg border border-bd bg-inset px-4 py-2.5 text-[13px]" data-testid="enrollment-account">
          <span className="block text-muted">For</span>
          <span className="block [overflow-wrap:anywhere] font-medium">{displayEmail(page.email) ?? "your account"}</span>
          <span className="block [overflow-wrap:anywhere] font-mono text-[12.5px] text-muted">on {location.origin}</span>
        </div>
        <Body page={page} now={now} remembers={remembers} />
        {enrollment.status === "pending" && !page.blocked && (
          <>
            <Field
              className="mt-4"
              label="Name this machine"
              htmlFor="machine-name"
              helpId="machine-name-help"
              error={nameError}
              hint={
                page.nameTaken && typed === null
                  ? `Another machine of yours is already called ${page.machine}.`
                  : "You see this name when it asks for more time. You can change it later."
              }
            >
              <Input
                id="machine-name"
                className="h-11 w-full text-base sm:h-10 sm:text-sm"
                value={name}
                maxLength={64}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                invalid={nameError !== null}
                aria-describedby="machine-name-help"
                data-testid="enrollment-name"
                disabled={busy !== null}
                onChange={(e) => {
                  setTyped(e.target.value);
                  setNameError(null);
                }}
              />
            </Field>
            {page.canRemember && (
              <Checkbox
                className="mt-4 rounded-lg border border-bd p-4"
                checked={remember}
                onChange={setRemember}
                disabled={busy !== null}
                label={<span className="font-medium">Remember this computer</span>}
                description={`${rememberText(page.rememberedPeriodSeconds)} Only for a computer that is yours.`}
                data-testid="enrollment-remember"
              />
            )}
            <p className="mt-4 text-[13px] text-muted">
              Make sure you can sign in on your phone: approving a renewal there takes a trusted passkey that asks for your PIN, fingerprint or
              face.
            </p>
            {error && (
              <p className="mt-3 text-[13px] text-deny" role="alert" data-testid="enrollment-error">
                {error}
              </p>
            )}
            <div className="mt-5 flex flex-col gap-2">
              <Button
                variant="primary"
                size="lg"
                icon={<Fingerprint size={18} />}
                loading={busy === "confirm"}
                disabled={busy !== null || name.trim() === ""}
                className="max-sm:h-12"
                data-testid="enrollment-confirm"
                onClick={() => void confirm()}
              >
                Confirm with passkey
              </Button>
              <Button
                variant="secondary"
                size="lg"
                icon={<Smartphone size={18} />}
                loading={busy === "test"}
                disabled={busy !== null}
                className="max-sm:h-12"
                data-testid="enrollment-test"
                onClick={() => void tryPasskey()}
              >
                Test on this phone
              </Button>
            </div>
            {test && (
              <p className={`mt-3 text-[13px] ${test.ok ? "text-accent" : "text-warn"}`} role="status" data-testid="enrollment-test-result" data-ok={String(test.ok)}>
                {test.text} Nothing was confirmed by this test.
              </p>
            )}
          </>
        )}
      </div>
    </Frame>
  );
}

function Body({ page, now, remembers }: { page: RenewalEnrollmentPage; now: number; remembers: boolean }) {
  const { enrollment, machine } = page;
  const maxAge = duration(page.chainMaxAgeSeconds);
  switch (enrollment.status) {
    case "confirmed":
      return (
        <div className="text-center" data-testid="enrollment-done">
          <ShieldCheck size={36} className="mx-auto text-accent" aria-hidden="true" />
          <h1 className="mt-4 text-[20px] font-semibold">Remote renewal is on</h1>
          <p className="mt-2 text-[13px] text-muted">
            {machine} can ask you for more time from your phone
            {page.remembered ? `. It is remembered: it can ask for up to ${duration(page.rememberedPeriodSeconds)} after it was last signed in` : `, for up to ${maxAge}`}. Turn it off under{" "}
            <Link to="/account/machines" className="link">
              My computers
            </Link>
            .
          </p>
        </div>
      );
    case "cancelled":
    case "expired":
      return (
        <div className="text-center" data-testid="enrollment-closed">
          <TimerOff size={36} className="mx-auto text-muted" aria-hidden="true" />
          <h1 className="mt-4 text-[20px] font-semibold">{enrollment.status === "expired" ? "This enrollment expired" : "This enrollment was cancelled"}</h1>
          <p className="mt-2 text-[13px] text-muted">
            Nothing was turned on. Run varlatch session remote-renewal enable on the machine to start again.
          </p>
        </div>
      );
    default:
      return (
        <>
          <h1 className="text-[20px] font-semibold">Turn on remote renewal for {machine}?</h1>
          <p className="mt-3 text-[14px] leading-relaxed" data-testid="enrollment-sentence">
            {machine} will be able to ask you for more time from your phone, for up to {remembers ? duration(page.rememberedPeriodSeconds) : maxAge}.
          </p>
          <p className="mt-2 text-xs text-muted">
            Key fingerprint <span className="[overflow-wrap:anywhere] font-mono">{enrollment.keyFingerprint.slice(0, 16)}</span> · confirm within{" "}
            {countdown(enrollment.expiresAt, now)}
          </p>
          {page.blocked && (
            <Callout tone="warn" icon={<Ban size={16} />} className="mt-4" title="Remote renewal is blocked" data-testid="enrollment-blocked">
              An Installation Admin has blocked remote renewal on this installation, so this machine cannot be enrolled.
            </Callout>
          )}
        </>
      );
  }
}
