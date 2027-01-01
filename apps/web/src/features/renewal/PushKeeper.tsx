// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useSession } from "../../lib/session";
import { dropLocalSubscription, localSubscription, pushKey } from "../../lib/push";
import { useCapability } from "../projects/hooks";

/**
 * After signing in again, this browser's notifications go with the new
 * session, so that signing out ends them. One the server does not know for
 * this person is dropped here too. On every signed-in page: a message opens a
 * request outside the shell.
 */
export function PushKeeper() {
  const { api, identityId } = useSession();
  const qc = useQueryClient();
  const supported = useCapability("account.push");
  useEffect(() => {
    if (!supported || !identityId) return;
    void (async () => {
      try {
        const here = await localSubscription();
        if (!here) return;
        const { kept } = await api.keepMyPushSubscription(here.endpoint);
        if (!kept) await dropLocalSubscription();
        // The card may have asked before this moved, or still be asking.
        await qc.cancelQueries({ queryKey: pushKey });
        await qc.invalidateQueries({ queryKey: pushKey });
      } catch {
        // The next page load asks again.
      }
    })();
  }, [api, identityId, qc, supported]);
  return null;
}
