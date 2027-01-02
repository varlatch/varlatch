// SPDX-License-Identifier: Apache-2.0
// docs.varlatch.com: the repository's documentation as a static site
// (Starlight). The pages are copied in from docs/ and the files listed in
// src/sources.mjs before every build; edit them there, not here.
import { satteri } from "@astrojs/markdown-satteri";
import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";
import { movedAnchorsScript } from "./src/moved-anchors.mjs";
import { repoLinks } from "./src/repo-links.mjs";
import { sidebar } from "./src/sidebar.mjs";

export default defineConfig({
  site: "https://docs.varlatch.com",
  trailingSlash: "always",
  markdown: { processor: satteri({ mdastPlugins: [repoLinks] }) },
  integrations: [
    starlight({
      title: "Varlatch",
      description: "Run a Varlatch installation, and use it from your machines, CI, and coding agents.",
      logo: {
        light: "./src/assets/varlatch-mark-on-light.png",
        dark: "./src/assets/varlatch-mark-on-dark.png",
        alt: "",
      },
      favicon: "/favicon.ico",
      head: [
        { tag: "link", attrs: { rel: "icon", type: "image/png", sizes: "16x16", href: "/brand/favicon-16.png" } },
        { tag: "link", attrs: { rel: "icon", type: "image/png", sizes: "32x32", href: "/brand/favicon-32.png" } },
        { tag: "link", attrs: { rel: "apple-touch-icon", href: "/brand/apple-touch-icon.png" } },
        { tag: "script", content: movedAnchorsScript() },
      ],
      social: [{ icon: "github", label: "GitHub", href: "https://github.com/varlatch/varlatch" }],
      components: { SocialIcons: "./src/components/SocialIcons.astro" },
      customCss: ["@fontsource-variable/inter", "@fontsource-variable/jetbrains-mono", "./src/styles/theme.css"],
      sidebar,
    }),
  ],
});
