#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Writes /llms.txt (https://llmstxt.org): one line for each page of the
 * navigation, with its Markdown address, so that a coding agent finds the
 * page it needs without reading the site.
 *
 *   write-llms.mjs [dist]    run after write-markdown.mjs
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sidebar } from "../src/sidebar.mjs";

const SITE = "https://docs.varlatch.com";

const INTRO = `# Varlatch

> Varlatch is a self-hosted secrets manager. It keeps a project's configuration and secrets, gives them to your commands, CI and coding agents, and keeps secret values out of an agent's context.

If you are a coding agent in a repository that has a varlatch.toml, run \`varlatch agents guide\`: it prints the instructions for you. \`varlatch --help\` lists every command, and \`varlatch <command> --help\` explains one.
`;

/** The first sentence of a page's first paragraph, as plain text; "" for none. */
export function summary(markdown) {
  const paragraph = markdown
    .replace(/^(`{3,}|~{3,})[\s\S]*?^\1.*$/gm, "")
    .split(/\n\s*\n/)
    .map(block => block.trim())
    .find(block => block !== "" && !/^(#|>|\||[-*+] |\d+\. |<|!\[|:::)/.test(block));
  if (paragraph === undefined) return "";
  const text = paragraph
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\*\*|__/g, "")
    .replace(/\s+/g, " ");
  const end = text.search(/[.:?!](?=\s+[A-Z`(]|$)/);
  return end === -1 ? text : `${text.slice(0, end)}.`;
}

/** Every page under a navigation group, those of its inner groups too; an entry names it by slug or by link. */
const leaves = items =>
  items.flatMap(({ label, slug, link, items: inner }) =>
    inner === undefined ? [{ label, slug: slug ?? link.replace(/^\/|\/$/g, "") }] : leaves(inner),
  );

/** @param read the Markdown of a page, by its slug */
export function toLlms(groups, read) {
  const sections = groups.map(group => {
    // "Optional" is the specification's name for what can be skipped.
    const lines = leaves(group.items).map(({ label, slug }) => {
      const text = summary(read(slug));
      return `- [${label}](${SITE}/${slug}.md)${text === "" ? "" : `: ${text}`}`;
    });
    return { optional: group.collapsed === true, text: `## ${group.collapsed === true ? "Optional" : group.label}\n\n${lines.join("\n")}\n` };
  });
  sections.sort((a, b) => Number(a.optional) - Number(b.optional));
  return [INTRO, ...sections.map(section => section.text)].join("\n");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dist = resolve(process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), "../dist"));
  writeFileSync(join(dist, "llms.txt"), toLlms(sidebar, slug => readFileSync(join(dist, `${slug}.md`), "utf8")));
  console.log(`Wrote llms.txt into ${dist}`);
}
