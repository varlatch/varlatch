// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useRef } from "react";

/**
 * A signal for a confirmation built from lists that may stop being known.
 * `known` says, per list the confirmation reads, whether it is known now;
 * `scope` names what the confirmation is about (an environment, say). The
 * returned function gives a fresh signal for each confirmation opened and
 * notes how known each list was at that moment. The open one is aborted
 * (the dialog closes, answered as cancelled) as soon as any list becomes
 * less known than it was when it opened, whatever the others do, when the
 * scope changes, and when the component that asked goes away (a refusal
 * that removes the card it belongs to). A list unknown at opening that
 * becomes known keeps it open: it says it could not check, which held.
 */
export function useDismissSignal(known: readonly boolean[], scope = ""): () => AbortSignal {
  const latest = useRef({ known, scope });
  latest.current = { known, scope };
  const open = useRef<{ controller: AbortController; known: readonly boolean[]; scope: string } | null>(null);
  const knownKey = known.map((k) => (k ? "1" : "0")).join("");
  useEffect(() => {
    const current = open.current;
    if (!current) return;
    const lost = current.known.some((was, i) => was && !latest.current.known[i]);
    if (lost || current.scope !== latest.current.scope) current.controller.abort();
  }, [knownKey, scope]);
  useEffect(() => () => open.current?.controller.abort(), []);
  return useCallback(() => {
    open.current?.controller.abort();
    const controller = new AbortController();
    open.current = { controller, known: [...latest.current.known], scope: latest.current.scope };
    return controller.signal;
  }, []);
}
