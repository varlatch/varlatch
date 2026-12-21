// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { toMarkdown } from "../scripts/write-markdown.mjs";

const routes = new Map([
  ["docs/a.md", "a"],
  ["docs/operations/migrate-to-0.50.md", "operations/migrate-to-0.50"],
]);

describe("toMarkdown", () => {
  it("keeps the title and points page links at their Markdown, in full", () => {
    const text = "# A\n\nSee [one](operations/migrate-to-0.50.md) and [two](operations/migrate-to-0.50.md#first), [here](#x), [out](https://example.com/).\n";
    expect(toMarkdown({ source: "docs/a.md" }, text, routes)).toBe(
      "# A\n\nSee [one](https://docs.varlatch.com/operations/migrate-to-0.50.md) and [two](https://docs.varlatch.com/operations/migrate-to-0.50.md#first), [here](#x), [out](https://example.com/).\n",
    );
  });

  it("leaves code blocks alone and drops maintainers' comments", () => {
    const text = "# A\n\n<!-- note -->\n\n```sh\necho '[x](nope.md)'\n```\n";
    expect(toMarkdown({ source: "docs/a.md" }, text, routes)).toBe("# A\n\n```sh\necho '[x](nope.md)'\n```\n");
  });

  it("leaves a link inside inline code or a quoted code block alone", () => {
    const text = "# A\n\n`[x](nope.md)` and [`b`](operations/migrate-to-0.50.md)\n\n> ```md\n> [x](nope.md)\n> ```\n";
    expect(toMarkdown({ source: "docs/a.md" }, text, routes)).toBe(
      "# A\n\n`[x](nope.md)` and [`b`](https://docs.varlatch.com/operations/migrate-to-0.50.md)\n\n> ```md\n> [x](nope.md)\n> ```\n",
    );
  });

  it("fails on a link to a file that does not exist", () => {
    expect(() => toMarkdown({ source: "docs/a.md" }, "# A\n\n[x](nope.md)\n", routes)).toThrow(/does not exist/);
  });
});
