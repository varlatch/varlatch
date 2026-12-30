// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { VarlatchApiError } from "@varlatch/sdk";
import { isRateLimited, isReadRefused, lacksPermission } from "../src/lib/apiError";
import { message } from "../src/features/connect/parts";
import { allowanceFailure } from "../src/features/moves/MoveDialogs";
import { handoverFailure, moveActionFailure, planFailure } from "../src/features/moves/model";

const err = (status: number, code: string, text = code) => new VarlatchApiError(status, { code, message: text, requestId: "req_1" } as never);
/** What the server's request limit answers: a 429 whose code is PERMISSION_DENIED. */
const limited = () => err(429, "PERMISSION_DENIED", "Request rate exceeded");

describe("a request limit is not a refusal", () => {
  it("is told apart by its status, whatever its code", () => {
    expect(isRateLimited(limited())).toBe(true);
    expect(lacksPermission(limited())).toBe(false);
    expect(isReadRefused(limited())).toBe(false);
    expect(isRateLimited(err(429, "RATE_LIMITED"))).toBe(true);
    expect(lacksPermission(err(403, "PERMISSION_DENIED"))).toBe(true);
    // Another refusal keeps its own words, and is still a refused read.
    expect(lacksPermission(err(403, "ORGANIZATION_FROZEN"))).toBe(false);
    expect(isReadRefused(err(403, "ORGANIZATION_FROZEN"))).toBe(true);
    expect(isRateLimited(err(403, "PERMISSION_DENIED"))).toBe(false);
    expect(isReadRefused(new Error("PERMISSION_DENIED"))).toBe(false);
  });

  it("never tells a person that they lack access", () => {
    const said = [
      message(limited()),
      allowanceFailure(limited(), "production"),
      planFailure(limited()).body,
      planFailure(limited(), { member: true }).title,
      handoverFailure(limited(), null).title,
      moveActionFailure(limited(), "undo"),
      moveActionFailure(limited(), "remove"),
    ];
    for (const words of said) expect(words).not.toMatch(/only an admin|cannot|needs/i);
    expect(handoverFailure(limited(), null).kind).toBe("refused");
    // The refusal itself still says who can.
    expect(message(err(403, "PERMISSION_DENIED"))).toMatch(/Only an admin/);
  });
});
