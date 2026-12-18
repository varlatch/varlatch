#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Writes the winget manifests of the varlatch CLI for one final release,
// in winget-pkgs' layout, from that release's SHA256SUMS (checked against
// its Sigstore signature before this runs: see README.md).
//
//   node packaging/winget/manifest.mjs --version 0.64.1 --sums SHA256SUMS \
//     --date 2026-12-16 --out <dir>
//
// writes <dir>/manifests/v/Varlatch/Varlatch/0.64.1/ with the version,
// installer and default locale manifests, and prints that directory.
// A prerelease, a version before the Go line (0.50.0) or a SHA256SUMS
// without exactly one line for each Windows binary is refused.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

export const IDENTIFIER = "Varlatch.Varlatch";
export const SCHEMA = "1.28.0";
const REPO_URL = "https://github.com/varlatch/varlatch";
const ARCHES = [
  ["x64", "amd64"],
  ["arm64", "arm64"],
];

const FINAL = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const PRERELEASE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-[0-9A-Za-z.-]+$/;

/** The version's parts, or an error for anything winget must not get. */
export function checkVersion(version) {
  if (PRERELEASE.test(version)) throw new Error(`${version} is a prerelease: only final releases go to winget`);
  const m = FINAL.exec(version);
  if (!m) throw new Error(`${version} is not a release version (X.Y.Z)`);
  const [major, minor] = [Number(m[1]), Number(m[2])];
  if (major === 0 && minor < 50) throw new Error(`${version} has no native Windows binary: the CLI is one from 0.50.0`);
  return version;
}

export function checkDate(date) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || Number.isNaN(Date.parse(`${date}T00:00:00Z`)) ||
      new Date(`${date}T00:00:00Z`).toISOString().slice(0, 10) !== date) {
    throw new Error(`${date} is not a date (YYYY-MM-DD)`);
  }
  return date;
}

/** The Windows binaries' sha256s in SHA256SUMS, in capitals, by winget architecture. */
export function windowsHashes(sums, version) {
  const hashes = {};
  for (const [arch, goarch] of ARCHES) {
    const name = `varlatch-${version}-windows-${goarch}.exe`;
    const lines = sums.split("\n").map((l) => l.replace(/\r$/, "")).filter((l) => {
      const m = /^([0-9a-fA-F]{64}) [ *](.+)$/.exec(l);
      return m && m[2] === name;
    });
    if (lines.length !== 1) throw new Error(`SHA256SUMS has ${lines.length} lines for ${name}, not one`);
    hashes[arch] = lines[0].slice(0, 64).toUpperCase();
  }
  return hashes;
}

function header(type) {
  return `# yaml-language-server: $schema=https://aka.ms/winget-manifest.${type}.${SCHEMA}.schema.json\n\n`;
}

/** The three manifests, by file name. */
export function manifests({ version, date, hashes }) {
  const tag = `v${version}`;
  const installers = ARCHES.map(([arch, goarch]) => [
    `- Architecture: ${arch}`,
    `  InstallerUrl: ${REPO_URL}/releases/download/${tag}/varlatch-${version}-windows-${goarch}.exe`,
    `  InstallerSha256: ${hashes[arch]}`,
  ].join("\n")).join("\n");
  return {
    [`${IDENTIFIER}.yaml`]: header("version") + [
      `PackageIdentifier: ${IDENTIFIER}`,
      `PackageVersion: ${version}`,
      "DefaultLocale: en-US",
      "ManifestType: version",
      `ManifestVersion: ${SCHEMA}`,
    ].join("\n") + "\n",
    [`${IDENTIFIER}.installer.yaml`]: header("installer") + [
      `PackageIdentifier: ${IDENTIFIER}`,
      `PackageVersion: ${version}`,
      "InstallerType: portable",
      "Commands:",
      "- varlatch",
      `ReleaseDate: ${date}`,
      "Installers:",
      installers,
      "ManifestType: installer",
      `ManifestVersion: ${SCHEMA}`,
    ].join("\n") + "\n",
    [`${IDENTIFIER}.locale.en-US.yaml`]: header("defaultLocale") + [
      `PackageIdentifier: ${IDENTIFIER}`,
      `PackageVersion: ${version}`,
      "PackageLocale: en-US",
      "Publisher: Varlatch",
      "PublisherUrl: https://varlatch.com",
      `PublisherSupportUrl: ${REPO_URL}/issues`,
      "PackageName: Varlatch",
      `PackageUrl: ${REPO_URL}`,
      "License: Apache-2.0",
      `LicenseUrl: ${REPO_URL}/blob/${tag}/LICENSES/Apache-2.0.txt`,
      "ShortDescription: The command-line client of Varlatch, self-hosted secrets and environment configuration.",
      "Description: |-",
      "  varlatch signs in to a Varlatch server, runs your programs with their environment's values,",
      "  and manages organizations, projects, configuration contracts and access from the terminal.",
      "  It is a single native binary. Varlatch is self-hosted: you sign in to a Varlatch server.",
      "Moniker: varlatch",
      "Tags:",
      "- cli",
      "- configuration",
      "- environment-variables",
      "- secrets",
      "- self-hosted",
      `ReleaseNotesUrl: ${REPO_URL}/releases/tag/${tag}`,
      "Documentations:",
      "- DocumentLabel: Install the CLI",
      "  DocumentUrl: https://docs.varlatch.com/reference/install-the-cli/",
      "ManifestType: defaultLocale",
      `ManifestVersion: ${SCHEMA}`,
    ].join("\n") + "\n",
  };
}

/** Writes the manifests under out in winget-pkgs' layout; returns their directory. */
export function write({ version, sums, date, out }) {
  checkVersion(version);
  checkDate(date);
  const files = manifests({ version, date, hashes: windowsHashes(sums, version) });
  const dir = join(out, "manifests", "v", "Varlatch", "Varlatch", version);
  mkdirSync(dir, { recursive: true });
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const { values } = parseArgs({
    options: {
      version: { type: "string" },
      sums: { type: "string" },
      date: { type: "string" },
      out: { type: "string" },
    },
  });
  for (const k of ["version", "sums", "date", "out"]) {
    if (!values[k]) {
      console.error(`usage: manifest.mjs --version X.Y.Z --sums SHA256SUMS --date YYYY-MM-DD --out DIR (missing --${k})`);
      process.exit(64);
    }
  }
  try {
    console.log(write({ ...values, sums: readFileSync(values.sums, "utf8") }));
  } catch (e) {
    console.error(`manifest.mjs: ${e.message}`);
    process.exit(1);
  }
}
