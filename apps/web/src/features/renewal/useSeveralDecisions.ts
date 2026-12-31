// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { useQueries, useQueryClient } from "@tanstack/react-query";
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { VarlatchApiError, type RenewalPage } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { errorMessage } from "../../shell/Shell";
import { closedText, machinesKey, passkeyRefusal, promptFailed, reasonOf, renewalKey, renewalsKey } from "./renewal";
import { renewalQuery } from "./useRenewalDecision";

export interface Outcome {
  approved: string[];
  /** One sentence for each that was not approved. */
  not: string[];
}

/**
 * Approving several waiting requests with one passkey check (ADR-0082
 * Decision 4). Nothing is ticked for the person, and what is approved is
 * exactly what the ticked cards show: the server binds the check to those
 * requests at those times, and answers each by itself.
 */
export function useSeveralDecisions(ids: string[]) {
  const { api } = useSession();
  const qc = useQueryClient();
  const read = useQueries({ queries: ids.map((id) => renewalQuery(api, id)) });
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  // A failed read or a closed or capped request has nothing to approve.
  const approvable = new Map<string, RenewalPage>();
  ids.forEach((id, i) => {
    const page = read[i]!.isError ? undefined : read[i]!.data;
    if (page?.request.status === "pending" && !page.capped) approvable.set(id, page);
  });
  const chosen = [...approvable].filter(([id]) => ticked.has(id));

  const tick = (id: string, on: boolean) => {
    setError(null);
    setTicked((before) => {
      const next = new Set(before);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const approve = async () => {
    setBusy(true);
    setError(null);
    setOutcome(null);
    const names = new Map(chosen.map(([id, page]) => [id, page.machine]));
    const asked = chosen.map(([renewal, page]) => ({ renewal, quotedExpiresAt: page.quotedExpiresAt, settingsVersion: page.settingsVersion }));
    let sent = false;
    try {
      const options = await api.startSeveralRenewalApprovals(asked);
      let assertion: unknown;
      try {
        assertion = await startAuthentication({ optionsJSON: options.publicKey as unknown as PublicKeyCredentialRequestOptionsJSON });
      } catch (err) {
        setError(`${promptFailed(err)} Nothing was approved.`);
        return;
      }
      sent = true;
      const { results } = await api.approveSeveralRenewals(asked.filter((a) => options.renewals.includes(a.renewal)), assertion);
      const after: Outcome = { approved: [], not: [] };
      for (const { renewal } of asked) {
        const name = names.get(renewal)!;
        const result = results.find((r) => r.renewal === renewal);
        if (result) qc.setQueryData(renewalKey(renewal), result.page);
        if (result?.page.request.status === "approved") after.approved.push(name);
        else if (!result || result.quoteStale) after.not.push(`${name}: its request changed. If it is still waiting, check it and approve it again.`);
        else after.not.push(`${name}: ${closedText(result.page, Date.now())?.body ?? "it is still waiting."}`);
      }
      setOutcome(after);
      setTicked(new Set());
    } catch (err) {
      // Without an answer the server may still have approved them.
      if (sent && !(err instanceof VarlatchApiError)) {
        setError(`${errorMessage(err)}. They may have been approved. Check what is still waiting here.`);
        return;
      }
      setError(
        reasonOf(err) === "none-approvable"
          ? "These requests changed. Check them and approve again. Nothing was approved."
          : `${passkeyRefusal(err) ?? `${errorMessage(err)}.`} Nothing was approved.`,
      );
    } finally {
      setBusy(false);
      for (const queryKey of [renewalsKey, machinesKey, ...ids.map(renewalKey)]) void qc.invalidateQueries({ queryKey });
    }
  };

  return { approvable, chosen: new Set(chosen.map(([id]) => id)), tick, busy, error, outcome, approve };
}
