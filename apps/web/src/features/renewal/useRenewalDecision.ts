// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { queryOptions, useQuery, useQueryClient } from "@tanstack/react-query";
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { VarlatchApiError, type RenewalPage } from "@varlatch/sdk";
import { lacksPermission } from "../../lib/apiError";
import { useSession } from "../../lib/session";
import { errorMessage } from "../../shell/Shell";
import { machinesKey, passkeyRefusal, promptFailed, reasonOf, renewalKey, renewalsKey } from "./renewal";

/** Reading one request's page: a pending one's quote and state move with time, so it is read again. */
export const renewalQuery = (api: ReturnType<typeof useSession>["api"], id: string) =>
  queryOptions({
    queryKey: renewalKey(id),
    queryFn: () => api.getMyRenewal(id),
    retry: false,
    refetchOnWindowFocus: true,
    refetchInterval: (q) => (q.state.data?.request.status === "pending" ? 30_000 : false),
  });

/**
 * One renewal request as its person decides it, on its own page (ADR-0074
 * Decision 3) and under Your machines (ADR-0082 Decision 1): the page the
 * server renders, and approving it at exactly the time it shows, or denying
 * it. A refusal that says the page is out of date shows it again instead.
 */
export function useRenewalDecision(id: string) {
  const { api } = useSession();
  const qc = useQueryClient();
  const loaded = useQuery(renewalQuery(api, id));
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const listsChanged = () => {
    void qc.invalidateQueries({ queryKey: renewalsKey });
    void qc.invalidateQueries({ queryKey: machinesKey });
  };
  const settle = (after: RenewalPage) => {
    qc.setQueryData(renewalKey(id), after);
    listsChanged();
  };
  // A refusal that says the page is out of date shows the page again.
  const handle = async (err: unknown, nothing: string) => {
    if (err instanceof VarlatchApiError && err.code === "STATE_CHANGED") {
      await loaded.refetch();
      listsChanged();
      if (reasonOf(err) === "quote-stale") {
        setNotice("The renewal time on this page was out of date, so the page was reloaded. Check the new time and approve again.");
      }
      return;
    }
    setError(`${passkeyRefusal(err) ?? `${errorMessage(err)}.`} ${nothing}`);
  };

  const changed = "This request changed since the page loaded, so the page was reloaded. Check it again.";
  const approve = async (page: RenewalPage) => {
    setBusy("approve");
    setError(null);
    setNotice(null);
    try {
      // A capped request can only be closed: the server answers capped
      // before it looks at any passkey (Decision 3, step 3). Read it again
      // first: an admin may have raised the chain's maximum age since, and
      // closing a request that is no longer capped is a failed approval.
      if (page.capped) {
        const fresh = (await loaded.refetch()).data;
        if (!fresh?.capped || fresh.request.status !== "pending") {
          setNotice(changed);
          return;
        }
        try {
          settle(await api.approveRenewal(id, {}));
        } catch (err) {
          if (!lacksPermission(err)) throw err;
          await loaded.refetch();
          setNotice(changed);
        }
        return;
      }
      let options;
      try {
        options = await api.startRenewalApproval(id, { quotedExpiresAt: page.quotedExpiresAt, settingsVersion: page.settingsVersion });
      } catch (err) {
        await handle(err, "Nothing was approved.");
        return;
      }
      let assertion: unknown;
      try {
        assertion = await startAuthentication({ optionsJSON: options.publicKey as unknown as PublicKeyCredentialRequestOptionsJSON });
      } catch (err) {
        setError(`${promptFailed(err)} Nothing was approved.`);
        return;
      }
      settle(await api.approveRenewal(id, assertion));
    } catch (err) {
      await handle(err, "Nothing was approved.");
    } finally {
      setBusy(null);
    }
  };

  const deny = async () => {
    setBusy("deny");
    setError(null);
    setNotice(null);
    try {
      settle(await api.denyRenewal(id));
    } catch (err) {
      await handle(err, "Nothing changed.");
    } finally {
      setBusy(null);
    }
  };

  return { loaded, busy, error, notice, approve, deny };
}
