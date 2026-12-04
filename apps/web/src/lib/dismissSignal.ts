// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useRef } from "react";

/**
 * A signal for a confirmation whose content stops holding once `stale`
 * turns true: the returned function gives a fresh signal for each
 * confirmation opened, and the open one is aborted (the dialog closes,
 * answered as cancelled) when `stale` becomes true, or when the component
 * that asked goes away (a refusal that removes the card it belongs to).
 */
export function useDismissSignal(stale: boolean): () => AbortSignal {
  const current = useRef<AbortController | null>(null);
  useEffect(() => {
    if (stale) current.current?.abort();
  }, [stale]);
  useEffect(() => () => current.current?.abort(), []);
  return useCallback(() => {
    current.current?.abort();
    current.current = new AbortController();
    return current.current.signal;
  }, []);
}
