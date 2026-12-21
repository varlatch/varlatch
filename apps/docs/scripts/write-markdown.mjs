#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Writes the Markdown of each page from the repository next to its HTML: /set-up-with-an-agent/ is
 * also /set-up-with-an-agent.md. A coding agent reads that as it is, where
 * the HTML page is several times the size and mostly navigation. Links to
 * other pages become full addresses of their Markdown.
 *
 *   write-markdown.mjs [dist]    run after `astro build`
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { rewrite } from "../src/repo-links.mjs";
import { pages, repoRoot } from "../src/sources.mjs";
import { dropComments, splitTitle } from "./sync-content.mjs";

const SITE = "https://docs.varlatch.com";

/** The Markdown served for a page; `routes` maps source files to routes. */
export function toMarkdown({ source, title: override }, text, routes) {
  const { title, body } = splitTitle(source, text);
  let fence = null;
  const lines = dropComments(body).split("\n").map(line => {
    const marker = line.match(/^[\s>]*(`{3,}|~{3,})/)?.[1];
    if (fence === null && marker) fence = marker;
    else if (fence !== null && marker?.startsWith(fence)) fence = null;
    if (fence !== null || marker) return line;
    // Code spans match first, so a link shown inside one stays as it is.
    return line.replace(/(`+)(?!`).*?(?<!`)\1(?!`)|\]\(([^()\s]+)\)/g, (link, _span, url) => {
      if (url === undefined) return link;
      const target = rewrite(url, source, routes);
      if (target === undefined) return link;
      // A page's route is /a/b/, with an optional #anchor.
      return `](${target.startsWith("/") ? SITE + target.replace(/\/(#.*)?$/, ".md$1") : target})`;
    });
  });
  return `# ${override ?? title}\n\n${lines.join("\n").trimStart()}`;
}

function write(dist) {
  const list = pages();
  const routes = new Map(list.map(page => [page.source, page.route]));
  for (const page of list) {
    const target = join(dist, `${page.route}.md`);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, toMarkdown(page, readFileSync(join(repoRoot, page.source), "utf8"), routes));
  }
  console.log(`Wrote ${list.length} Markdown files into ${dist}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  write(resolve(process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), "../dist")));
}
