// SPDX-License-Identifier: AGPL-3.0-or-later
import { VarlatchApiError } from "@varlatch/sdk";

/** The server asked to wait. Its request limit answers 429 with the code PERMISSION_DENIED. */
export function isRateLimited(err: unknown): boolean {
  return err instanceof VarlatchApiError && (err.status === 429 || err.code === "RATE_LIMITED");
}

/** Refused with PERMISSION_DENIED itself; never a request limit, which says nothing about access. */
export function lacksPermission(err: unknown): err is VarlatchApiError {
  return err instanceof VarlatchApiError && err.code === "PERMISSION_DENIED" && !isRateLimited(err);
}

/** A read that was refused: any 403 (a network rule's too), not only PERMISSION_DENIED. */
export function isReadRefused(err: unknown): boolean {
  return (err instanceof VarlatchApiError && err.status === 403) || lacksPermission(err);
}
