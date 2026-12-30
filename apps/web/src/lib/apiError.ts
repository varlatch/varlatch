// SPDX-License-Identifier: AGPL-3.0-or-later
import { VarlatchApiError } from "@varlatch/sdk";

/** The server asked to wait. Its request limit answers 429 with the code PERMISSION_DENIED. */
export function isRateLimited(err: unknown): boolean {
  return err instanceof VarlatchApiError && (err.status === 429 || err.code === "RATE_LIMITED");
}

/** The server refused for lack of permission; never a request limit, which says nothing about access. */
export function isPermissionDenied(err: unknown): err is VarlatchApiError {
  return err instanceof VarlatchApiError && !isRateLimited(err) && (err.status === 403 || err.code === "PERMISSION_DENIED");
}
