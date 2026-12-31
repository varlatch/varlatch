// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from "react";

/** A phone: no room for the sidebar, nor for environments side by side. */
export const PHONE = "(max-width: 639px)";

/** Whether the media query matches, as it changes. */
export function useMedia(query: string): boolean {
  const [matches, setMatches] = useState(() => matchMedia(query).matches);
  useEffect(() => {
    const mq = matchMedia(query);
    const on = () => setMatches(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [query]);
  return matches;
}
