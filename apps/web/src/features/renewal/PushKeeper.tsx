// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useSession } from "../../lib/session";
import { deviceModel, dropLocalSubscription, localSubscription, pushKey } from "../../lib/push";
import { useCapability } from "../projects/hooks";

/**
 * After signing in again, this browser's notifications go with the new
 * session, so that signing out ends them. Each new credential may come from
 * one: varlatch login signs this browser in again while a page is open. One
 * the server does not know for this person is dropped as the page opens, not
 * later, when it may be one that is being turned on. On every signed-in page:
 * a message opens a request outside the shell.
 */
export function PushKeeper() {
  const { api, identityId, authEpoch } = useSession();
  const opened = useRef<string | null>(null);
  const qc = useQueryClient();
  const supported = useCapability("account.push");
  useEffect(() => {
    if (!supported || !identityId) return;
    const opening = opened.current !== identityId;
    opened.current = identityId;
    void (async () => {
      try {
        const here = await localSubscription();
        if (!here) return;
        const { kept } = await api.keepMyPushSubscription(here.endpoint, await deviceModel());
        if (!kept && opening) await dropLocalSubscription();
        // The card may have asked before this moved, or still be asking.
        await qc.cancelQueries({ queryKey: pushKey });
        await qc.invalidateQueries({ queryKey: pushKey });
      } catch {
        // The next page load asks again.
      }
    })();
  }, [api, authEpoch, identityId, qc, supported]);
  return null;
}
