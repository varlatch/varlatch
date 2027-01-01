// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect } from "react";
import { useSession } from "../../lib/session";
import { dropLocalSubscription, localSubscription } from "../../lib/push";
import { useCapability } from "../projects/hooks";

/**
 * After signing in again, this browser's notifications go with the new
 * session, so that signing out ends them. One the server does not know for
 * this person is dropped here too.
 */
export function PushKeeper() {
  const { api, identityId } = useSession();
  const supported = useCapability("account.push");
  useEffect(() => {
    if (!supported || !identityId) return;
    void (async () => {
      try {
        const here = await localSubscription();
        if (!here) return;
        const { kept } = await api.keepMyPushSubscription(here.endpoint);
        if (!kept) await dropLocalSubscription();
      } catch {
        // The next page load asks again.
      }
    })();
  }, [api, identityId, supported]);
  return null;
}
