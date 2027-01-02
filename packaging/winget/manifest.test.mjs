// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { parse } from "yaml";

import { IDENTIFIER, SCHEMA, checkDate, checkVersion, windowsHashes, write } from "./manifest.mjs";

const hex = (c) => c.repeat(64);
const sums = (version) => [
  `${hex("a")}  varlatch-${version}-linux-amd64`,
  `${hex("b")}  varlatch-${version}-windows-amd64.exe`,
  `${hex("c")}  varlatch-${version}-windows-arm64.exe`,
  `${hex("d")}  varlatch-${version}-windows-amd64.exe.sig`,
  "",
].join("\n");

function generate(version = "0.64.1", text = sums(version)) {
  const out = mkdtempSync(join(tmpdir(), "winget-"));
  try {
    const dir = write({ version, sums: text, date: "2026-12-16", out });
    assert.equal(dir, join(out, "manifests", "v", "Varlatch", "Varlatch", version));
    return Object.fromEntries(readdirSync(dir).map((f) => [f, readFileSync(join(dir, f), "utf8")]));
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}

test("a final release: three manifests winget-pkgs can take as they are", () => {
  const files = generate();
  assert.deepEqual(Object.keys(files).sort(), [
    `${IDENTIFIER}.installer.yaml`, `${IDENTIFIER}.locale.en-US.yaml`, `${IDENTIFIER}.yaml`,
  ]);
  const types = { [`${IDENTIFIER}.yaml`]: "version", [`${IDENTIFIER}.installer.yaml`]: "installer", [`${IDENTIFIER}.locale.en-US.yaml`]: "defaultLocale" };
  for (const [name, text] of Object.entries(files)) {
    assert.match(text, new RegExp(`^# yaml-language-server: \\$schema=https://aka\\.ms/winget-manifest\\.${types[name]}\\.${SCHEMA.replaceAll(".", "\\.")}\\.schema\\.json\n`));
    const m = parse(text);
    assert.equal(m.PackageIdentifier, IDENTIFIER);
    assert.equal(m.PackageVersion, "0.64.1");
    assert.equal(m.ManifestType, types[name]);
    assert.equal(m.ManifestVersion, SCHEMA);
  }
  const installer = parse(files[`${IDENTIFIER}.installer.yaml`]);
  assert.equal(installer.InstallerType, "portable");
  assert.deepEqual(installer.Commands, ["varlatch"]);
  assert.equal(installer.ReleaseDate, "2026-12-16");
  assert.deepEqual(installer.Installers, [
    { Architecture: "x64", InstallerUrl: "https://github.com/varlatch/varlatch/releases/download/v0.64.1/varlatch-0.64.1-windows-amd64.exe", InstallerSha256: hex("B") },
    { Architecture: "arm64", InstallerUrl: "https://github.com/varlatch/varlatch/releases/download/v0.64.1/varlatch-0.64.1-windows-arm64.exe", InstallerSha256: hex("C") },
  ]);
  const locale = parse(files[`${IDENTIFIER}.locale.en-US.yaml`]);
  assert.equal(locale.Moniker, "varlatch");
  assert.equal(locale.License, "Apache-2.0");
  assert.equal(locale.ReleaseNotesUrl, "https://github.com/varlatch/varlatch/releases/tag/v0.64.1");
  assert.ok(locale.ShortDescription.length <= 256);
  assert.ok(locale.Description.length <= 10000);
  assert.equal(parse(files[`${IDENTIFIER}.yaml`]).DefaultLocale, "en-US");
});

test("only final releases of the Go line", () => {
  assert.equal(checkVersion("0.50.0"), "0.50.0");
  assert.equal(checkVersion("1.0.0"), "1.0.0");
  assert.throws(() => checkVersion("0.65.0-rc.1"), /prerelease/);
  assert.throws(() => checkVersion("0.23.0"), /no native Windows binary/);
  for (const bad of ["v0.64.1", "0.64", "0.64.1 ", "00.64.1", "0.64.1+build", "0.64.1\n0.64.2"]) {
    assert.throws(() => checkVersion(bad), /not a release version|prerelease/, bad);
  }
  assert.throws(() => generate("0.65.0-rc.1"), /prerelease/);
});

test("SHA256SUMS: exactly one line per Windows binary, binary or text mode, CRLF", () => {
  assert.deepEqual(windowsHashes(sums("0.64.1").replaceAll("\n", "\r\n").replace("  varlatch-0.64.1-windows-arm64", " *varlatch-0.64.1-windows-arm64"), "0.64.1"),
    { x64: hex("B"), arm64: hex("C") });
  assert.throws(() => windowsHashes(sums("0.64.0"), "0.64.1"), /0 lines for varlatch-0\.64\.1-windows-amd64\.exe/);
  assert.throws(() => windowsHashes(sums("0.64.1") + `${hex("e")}  varlatch-0.64.1-windows-arm64.exe\n`, "0.64.1"), /2 lines for varlatch-0\.64\.1-windows-arm64\.exe/);
  assert.throws(() => windowsHashes(sums("0.64.1").replace(hex("b"), "b".repeat(63)), "0.64.1"), /0 lines/);
});

test("the release date is a real date", () => {
  assert.equal(checkDate("2026-12-16"), "2026-12-16");
  for (const bad of ["2026-13-01", "2026-02-30", "16-12-2026", "2026-12-16T00:00:00Z"]) {
    assert.throws(() => checkDate(bad), /not a date/, bad);
  }
});
