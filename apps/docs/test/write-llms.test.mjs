// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { summary, toLlms } from "../scripts/write-llms.mjs";

describe("summary", () => {
  it("is the first sentence of the first paragraph, as plain text", () => {
    expect(summary("# A\n\n> note\n\n```sh\nx\n```\n\nRun **one** of [these](b.md),\nin v1.2. Then stop.\n")).toBe("Run one of these, in v1.2.");
  });
  it("is empty for a page without a paragraph", () => {
    expect(summary("# A\n\n- one\n")).toBe("");
  });
});

describe("toLlms", () => {
  it("lists every page by its Markdown address, what can be skipped last", () => {
    const text = toLlms(
      [
        { label: "Old", collapsed: true, items: [{ label: "Z", link: "/z/" }] },
        { label: "New", items: [{ label: "A", slug: "a" }, { label: "Inner", items: [{ label: "B", slug: "b/c" }] }] },
      ],
      slug => `# ${slug}\n\nAbout ${slug}. More.\n`,
    );
    expect(text.slice(text.indexOf("## "))).toBe(
      "## New\n\n- [A](https://docs.varlatch.com/a.md): About a.\n- [B](https://docs.varlatch.com/b/c.md): About b/c.\n\n## Optional\n\n- [Z](https://docs.varlatch.com/z.md): About z.\n",
    );
  });
});
