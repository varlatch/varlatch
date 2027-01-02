// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, it } from "vitest";
import { formatMoment } from "../src/lib/time";

it("names the year of a date far from now, also within the same year", () => {
  const now = new Date(2027, 0, 1, 19, 0).getTime();
  const at = (...d: [number, number, number]) => formatMoment(new Date(...d, 12, 0).toISOString(), now);
  expect(at(2027, 11, 31)).toContain("2027");
  expect(at(2026, 11, 31)).toContain("yesterday");
});
