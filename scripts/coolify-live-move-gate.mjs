#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Live release-gate check of moving an existing Coolify application into
// Varlatch, against a real Coolify 4.7 instance: never run in CI. It runs a
// local varlatchd (a conformance build, which can lead the Coolify host
// name to a local address) behind nothing, with a request-logging TLS
// proxy between varlatchd and Coolify, signs in with a software passkey
// for the step-up approvals, and drives the move API over HTTP.
//
// On the Coolify side it creates one throwaway project (named with the
// prefix vl-move-gate-) holding three applications that are never deployed
// or started (Docker Compose, Nixpacks and Dockerfile build packs), seeds
// their variables through the Coolify API (preview rows, empty and null
// values, a locked row, default-form, literal and literal-multiline rows,
// runtime-only and build-only rows, SERVICE_* names, plain rows), and then:
//
//   1. snapshots every row of both scopes (names, flags, uuids, value
//      fingerprints and updated_at; never a value);
//   2. plans each move: the adopted, default-form, runtime-only,
//      build-only and excluded lists match the seed, and nothing is written;
//   3. hands moves over (two on the Organization admin's path, one by a
//      member through an import allowance): published, nothing written, and
//      the Target's first run sends nothing;
//   4. changes one moved Secret in Varlatch: it reaches Coolify with its
//      flags kept and nothing else changes;
//   5. deletes one moved production row in Coolify and forces a repair:
//      the row comes back with the same flags, preview rows untouched;
//   6. changes an adopted row between plan and handover: MOVE_CHANGED
//      rows-changed, nothing written;
//   7. undoes moves: removed, kept (edited) and absent reported, the Target
//      revoked, Coolify unchanged by Undo; the environment of an undone move
//      that holds nothing else is removed, one that holds more is kept;
//   8. discards a planned move.
//
// Every request varlatchd sends to Coolify is counted by method, per step.
// Everything the script created on Coolify is deleted at the end, also on
// failure (applications with docker_cleanup, delete_volumes and
// delete_connected_networks off), and the instance's lists of projects,
// applications and services are compared before and after.
//
//   (cd go && go build -tags conformance -o /tmp/varlatchd-conformance ./cmd/varlatchd)
//   COOLIFY_LIVE_URL=https://coolify.example.com COOLIFY_LIVE_TOKEN=... \
//   VARLATCHD=/tmp/varlatchd-conformance node scripts/coolify-live-move-gate.mjs
//
// COOLIFY_LIVE_URL is the instance's https origin; COOLIFY_LIVE_TOKEN a
// token of a team admin with Read, Read sensitive, Write and Deploy (or
// root), in a team with a server; VARLATCHD a varlatchd built with the
// conformance tag. Optional: MOVE_GATE_EVIDENCE, a directory for the run
// log, varlatchd's log and the proxy's request log (none of them holds a
// value). Use a lab instance: the script creates and deletes resources.
// MOVE_GATE_LOCAL_ONLY=1 stops after the local setup (the Connection's own
// check reads Coolify; nothing is created there).
// Needs openssl on PATH. Last run: Coolify 4.7.10.
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign as signData } from "node:crypto";
import { appendFileSync, chmodSync, closeSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BASE = (process.env.COOLIFY_LIVE_URL ?? "").replace(/\/+$/, "");
const TOKEN = process.env.COOLIFY_LIVE_TOKEN ?? "";
const VARLATCHD = process.env.VARLATCHD ?? "";
if (!/^https:\/\/[a-z0-9.-]+$/i.test(BASE)) throw new Error("COOLIFY_LIVE_URL must be the https origin of a Coolify instance (no port, no path)");
if (!TOKEN) throw new Error("COOLIFY_LIVE_TOKEN is not set");
if (!VARLATCHD || !existsSync(VARLATCHD)) throw new Error("VARLATCHD must name a varlatchd built with -tags conformance");
const LAB_HOST = new URL(BASE).hostname;

const RUN = randomBytes(3).toString("hex");
const PREFIX = `vl-move-gate-${RUN}`;
const dir = mkdtempSync(join(tmpdir(), "vl-move-gate-"));
const evidence = process.env.MOVE_GATE_EVIDENCE || join(dir, "evidence");
mkdirSync(evidence, { recursive: true });
const runLog = join(evidence, "run.log");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- Output: names, counts, flags and fingerprints only. -----------------

/** Every value the run knows (seeded or read); output is checked against them. */
const secrets = new Set([TOKEN]);
/** Labels for uuids and ids in the output (the run's own resources). */
const labels = new Map();
function scrub(text) {
  let out = String(text);
  for (const s of secrets) if (s && s.length >= 6 && out.includes(s)) out = out.split(s).join("<redacted>");
  for (const [id, label] of labels) out = out.split(id).join(`{${label}}`);
  return out;
}
function log(...parts) {
  const line = scrub(parts.join(" "));
  console.log(line);
  appendFileSync(runLog, `${line}\n`);
}
const results = [];
let failedStep = null;
function check(step, name, ok, detail = "") {
  results.push({ step, name, ok });
  log(`${ok ? "PASS" : "FAIL"} [${step}] ${name}${detail ? `: ${detail}` : ""}`);
  if (!ok && !failedStep) failedStep = step;
  return ok;
}
const salt = randomBytes(16);
/** A value's fingerprint: keyed by a per-run salt, never reversible here. */
const fp = (v) => (v === null || v === undefined ? String(v) : createHash("sha256").update(salt).update(String(v)).digest("hex").slice(0, 12));
const canary = (tag) => {
  const v = `${tag}-${randomBytes(9).toString("hex")}`;
  secrets.add(v);
  return v;
};

// ---- Coolify, directly (the script's own setup, seed and checks). ---------

const scriptRequests = [];
let step = "setup";
async function capi(method, path, body) {
  const res = await fetch(`${BASE}/api/v1${path}`, {
    method,
    redirect: "error",
    headers: { Authorization: `Bearer ${TOKEN}`, Accept: "application/json", ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  scriptRequests.push({ step, method, status: res.status });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: res.status, json, text };
}
const uuidSet = (r) => new Set((Array.isArray(r.json) ? r.json : []).map((x) => x.uuid));
async function inventory() {
  const [p, a, s] = await Promise.all([capi("GET", "/projects"), capi("GET", "/applications"), capi("GET", "/services")]);
  if (p.status !== 200 || a.status !== 200 || s.status !== 200) throw new Error(`listing failed (${p.status} ${a.status} ${s.status})`);
  const names = (r) => new Map((r.json ?? []).map((x) => [x.uuid, x.name]));
  return { projects: names(p), applications: names(a), services: names(s), ids: { projects: uuidSet(p), applications: uuidSet(a), services: uuidSet(s) } };
}
const sameMap = (x, y) => x.size === y.size && [...x].every(([k, v]) => y.get(k) === v);

/** Every row of both scopes: flags, uuid, value state and fingerprint, updated_at. */
async function snapshot(app) {
  const r = await capi("GET", `/applications/${app.uuid}/envs`);
  if (r.status !== 200 || !Array.isArray(r.json)) throw new Error(`snapshot of ${app.label}: HTTP ${r.status}`);
  const rows = new Map();
  for (const row of r.json) {
    const state = !("value" in row) ? (row.is_shown_once ? "locked" : "withheld") : row.value === null ? "null" : row.value === "" ? "empty" : "value";
    if (typeof row.value === "string" && row.value.length >= 6) secrets.add(row.value);
    rows.set(row.uuid, {
      uuid: row.uuid, key: row.key, preview: Boolean(row.is_preview),
      literal: row.is_literal, multiline: row.is_multiline, buildtime: row.is_buildtime, runtime: row.is_runtime, shownOnce: row.is_shown_once,
      comment: fp(row.comment ?? null), state, value: state === "value" ? fp(row.value) : state, updatedAt: row.updated_at,
    });
  }
  return rows;
}
const FIELDS = ["key", "preview", "literal", "multiline", "buildtime", "runtime", "shownOnce", "comment", "state", "value", "updatedAt"];
const scope = (r) => (r.preview ? "preview" : "production");
/** The differences between two snapshots, by row: names and fields, never values. */
function diff(a, b) {
  const out = [];
  for (const [id, ra] of a) {
    const rb = b.get(id);
    if (!rb) {
      out.push(`removed ${ra.key} (${scope(ra)})`);
      continue;
    }
    const changed = FIELDS.filter((f) => ra[f] !== rb[f]);
    if (changed.length) out.push(`changed ${ra.key} (${scope(ra)}): ${changed.join(",")}`);
  }
  for (const [id, rb] of b) if (!a.has(id)) out.push(`added ${rb.key} (${scope(rb)})`);
  return out;
}
const production = (snap, key) => [...snap.values()].find((r) => !r.preview && r.key === key);
const previewRow = (snap, key) => [...snap.values()].find((r) => r.preview && r.key === key);

// ---- The request-logging TLS proxy between varlatchd and Coolify. --------

const proxied = [];
function openssl(args) {
  return new Promise((resolve, reject) => {
    const p = spawn("openssl", args, { stdio: ["ignore", "ignore", "pipe"] });
    let err = "";
    p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`openssl: ${err.slice(-300)}`))));
  });
}
async function startProxy() {
  const certDir = join(dir, "proxy");
  mkdirSync(certDir, { recursive: true });
  await openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
    "-subj", "/CN=vl-move-gate-proxy", "-addext", `subjectAltName=DNS:${LAB_HOST}`,
    "-keyout", join(certDir, "key.pem"), "-out", join(certDir, "cert.pem")]);
  const server = https.createServer({ key: readFileSync(join(certDir, "key.pem")), cert: readFileSync(join(certDir, "cert.pem")) }, (req, res) => {
    const entry = { step, method: req.method, path: req.url.replace(/\?.*$/, ""), status: 0 };
    proxied.push(entry);
    const headers = { ...req.headers, host: LAB_HOST };
    const up = https.request({ host: LAB_HOST, servername: LAB_HOST, port: 443, method: req.method, path: req.url, headers }, (ur) => {
      entry.status = ur.statusCode;
      res.writeHead(ur.statusCode, ur.headers);
      ur.pipe(res);
    });
    up.on("error", () => {
      entry.status = 502;
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { server, port: server.address().port, cert: join(certDir, "cert.pem") };
}
/** varlatchd's requests to Coolify in a step, by method. */
function counts(stepName) {
  const by = {};
  for (const e of proxied) if (e.step === stepName) by[e.method] = (by[e.method] ?? 0) + 1;
  return by;
}
const writes = (c) => Object.entries(c).filter(([m]) => m !== "GET").reduce((n, [, k]) => n + k, 0);
const fmt = (c) => (Object.keys(c).length ? Object.entries(c).map(([m, n]) => `${m} ${n}`).join(", ") : "none");
function paths(stepName) {
  return proxied.filter((e) => e.step === stepName).map((e) => `${e.method} ${e.path.replace(/^\/api\/v1/, "")} ${e.status}`);
}

// ---- varlatchd. -----------------------------------------------------------

const freePort = () => new Promise((r) => {
  const s = net.createServer();
  s.listen(0, "127.0.0.1", () => {
    const { port } = s.address();
    s.close(() => r(port));
  });
});
let daemon = null;
const state = {};
function run(cmd, args, { input } = {}) {
  return new Promise((resolve) => {
    const p = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"], env: { PATH: process.env.PATH, HOME: dir } });
    let stdout = "", stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    p.on("close", (code) => resolve({ code, stdout, stderr }));
    p.stdin.end(input ?? "");
  });
}
const admin = (...args) => run(VARLATCHD, ["admin", ...args, "--config", state.conf]);
async function probe(...args) {
  const r = await admin("conformance-probe", ...args);
  if (r.code !== 0) throw new Error(`probe ${args[0]}: exit ${r.code} ${scrub(r.stderr).slice(0, 300)}`);
  return JSON.parse(r.stdout);
}
async function startVarlatchd(proxy) {
  state.port = await freePort();
  state.origin = `http://localhost:${state.port}`;
  state.conf = join(dir, "varlatchd.conf");
  state.log = join(dir, "varlatchd.log");
  state.accessLog = join(dir, "access.log");
  mkdirSync(join(dir, "data"), { mode: 0o700 });
  writeFileSync(join(dir, "root-kek"), `${randomBytes(32).toString("hex")}\n`, { mode: 0o600 });
  chmodSync(join(dir, "root-kek"), 0o600);
  writeFileSync(state.conf, [
    `listen = 127.0.0.1:${state.port}`, `public_url = ${state.origin}`, `data_dir = ${join(dir, "data")}`,
    `root_kek_file = ${join(dir, "root-kek")}`, `access_log = ${state.accessLog}`, `outbound_allow = 127.0.0.1/32:${proxy.port}`, "",
  ].join("\n"));
  const system = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"].find((f) => existsSync(f));
  writeFileSync(join(dir, "roots.pem"), `${system ? readFileSync(system, "utf8") : ""}\n${readFileSync(proxy.cert, "utf8")}`);
  // Only what varlatchd needs: never the Coolify token (it reaches
  // varlatchd only as a Connection's credential, over the API).
  const env = { PATH: process.env.PATH, HOME: dir, SSL_CERT_FILE: join(dir, "roots.pem"), VARLATCH_CONFORMANCE_OUTBOUND_HOSTS: `${LAB_HOST}=127.0.0.1:${proxy.port}` };
  const out = openSync(state.log, "a");
  daemon = spawn(VARLATCHD, ["serve", "--config", state.conf], { stdio: ["ignore", out, out], env });
  closeSync(out);
  daemon.on("exit", (code) => {
    if (daemon) log(`varlatchd exited (${code})`);
    daemon = null;
  });
  for (let i = 0; i < 60; i++) {
    try {
      if ((await fetch(`${state.origin}/readyz`)).ok) return;
    } catch {
      // not yet
    }
    await sleep(500);
  }
  throw new Error("varlatchd did not become ready");
}
async function stopVarlatchd() {
  if (!daemon) return;
  const d = daemon;
  const exited = new Promise((r) => d.once("exit", r));
  d.kill("SIGTERM");
  await Promise.race([exited, sleep(25000)]);
  if (daemon) d.kill("SIGKILL");
  daemon = null;
}

// ---- A software passkey and a browser session. ----------------------------

const b64 = (b) => Buffer.from(b).toString("base64url");
function cbor(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    if (n < 65536) return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
    const b = Buffer.alloc(5);
    b[0] = (major << 5) | 26;
    b.writeUInt32BE(n, 1);
    return b;
  };
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const b = Buffer.from(v);
    return Buffer.concat([head(3, b.length), b]);
  }
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  throw new Error("cbor: unsupported");
}
/** An ES256 authenticator with one credential, "none" attestation, user verification. */
class Passkey {
  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.key = privateKey;
    this.jwk = publicKey.export({ format: "jwk" });
    this.id = randomBytes(16);
    this.counter = 0;
  }
  register(o, origin) {
    this.userHandle = Buffer.from(o.user.id, "base64url");
    const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(this.jwk.x, "base64url")], [-3, Buffer.from(this.jwk.y, "base64url")]]));
    const len = Buffer.alloc(2);
    len.writeUInt16BE(this.id.length);
    const auth = Buffer.concat([createHash("sha256").update(o.rp.id).digest(), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), len, this.id, cose]);
    const att = cbor(new Map([["fmt", "none"], ["attStmt", new Map()], ["authData", auth]]));
    const cd = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: o.challenge, origin, crossOrigin: false }));
    return { id: b64(this.id), rawId: b64(this.id), type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: b64(cd), attestationObject: b64(att), transports: ["internal"] } };
  }
  assert(o, origin) {
    this.counter++;
    const ctr = Buffer.alloc(4);
    ctr.writeUInt32BE(this.counter);
    const auth = Buffer.concat([createHash("sha256").update(o.rpId).digest(), Buffer.from([0x05]), ctr]);
    const cd = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: o.challenge, origin, crossOrigin: false }));
    const sig = signData("sha256", Buffer.concat([auth, createHash("sha256").update(cd).digest()]), { key: this.key, dsaEncoding: "der" });
    return { id: b64(this.id), rawId: b64(this.id), type: "public-key", clientExtensionResults: {},
      response: { clientDataJSON: b64(cd), authenticatorData: b64(auth), signature: b64(sig), userHandle: b64(this.userHandle) } };
  }
}
/** A person: a dashboard session signed in with a passkey, and its bearer for /v1. */
class Person {
  constructor(name) {
    this.name = name;
    this.passkey = new Passkey();
    this.cookies = new Map();
  }
  async browser(method, path, body) {
    const res = await fetch(`${state.origin}${path}`, {
      method,
      headers: {
        ...(method === "POST" ? { Origin: state.origin, "Varlatch-CSRF": this.csrf ?? "" } : {}),
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        Cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    for (const c of res.headers.getSetCookie?.() ?? []) {
      const [pair, ...attrs] = c.split(";");
      const [k, ...v] = pair.split("=");
      if (attrs.some((a) => /max-age=(0|-)/i.test(a.trim()))) this.cookies.delete(k.trim());
      else this.cookies.set(k.trim(), v.join("="));
    }
    const text = await res.text();
    if (res.status >= 300) throw new Error(`${this.name}: ${method} ${path}: ${res.status} ${scrub(text).slice(0, 300)}`);
    return text ? JSON.parse(text) : null;
  }
  /** Enrolls the passkey from a one-time token (setup or invitation): signed in. */
  async enroll(token) {
    this.csrf = (await this.browser("GET", "/auth/session")).csrfToken;
    const { publicKey } = await this.browser("POST", "/auth/passkey/registration/options", { token });
    const reg = await this.browser("POST", "/auth/passkey/registration", { response: this.passkey.register(publicKey, state.origin), name: `${this.name} gate passkey` });
    if (!reg.signedIn) throw new Error(`${this.name}: the registration did not sign in`);
    const s = await this.browser("GET", "/auth/session");
    this.identityId = s.identityId;
    labels.set(this.identityId, this.name);
    const minted = await this.browser("POST", "/auth/varlatch-token");
    this.bearer = minted.token;
    secrets.add(this.bearer);
  }
  async api(method, path, body, headers = {}) {
    const res = await fetch(`${state.origin}${path}`, {
      method,
      headers: { Authorization: `Bearer ${this.bearer}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { status: res.status, json, text };
  }
  /** A request behind a step-up approval: asked, approved with the passkey, repeated. */
  async approved(method, path, body) {
    const first = await this.api(method, path, body);
    const approval = first.json?.error?.details?.approval;
    if (first.status !== 403 || first.json?.error?.code !== "STEP_UP_REQUIRED" || !approval?.id) return { ...first, approvalAsked: false };
    const { publicKey } = await this.ok("POST", `/v1/me/approvals/${approval.id}/options`, {});
    await this.ok("POST", `/v1/me/approvals/${approval.id}/approve`, { assertion: this.passkey.assert(publicKey, state.origin) });
    const again = await this.api(method, path, body, { "Varlatch-Approval": approval.id });
    return { ...again, approvalAsked: true, operation: approval.operation };
  }
  async ok(method, path, body) {
    const r = await this.api(method, path, body);
    if (r.status >= 300) throw new Error(`${this.name}: ${method} ${path.replace(/^\/v1\/organizations\/[^/]+/, "")}: ${r.status} ${scrub(r.text).slice(0, 400)}`);
    return r.json;
  }
}

// ---- The seed. ------------------------------------------------------------

/**
 * The rows each application gets, and what the plan should say of each
 * production row: [key, create body (without key/value), value, expected].
 * Every value is a random canary. Expected: "adopt:<form>:<exposure>" or
 * "exclude:<reason>" ("exclude:empty|null": Coolify may store "" as null).
 */
function seedRows() {
  const lm = { is_literal: true, is_multiline: true };
  return [
    ["PLAIN_A", lm, canary("plain-a"), "adopt:literal:both"],
    ["PLAIN_B", lm, canary("plain-b"), "adopt:literal:both"],
    ["PLAIN_C", { ...lm, comment: "seeded by the move gate" }, canary("plain-c"), "adopt:literal:both"],
    ["LIT_MULTI", lm, `${canary("multi-1")}\n${canary("multi-2")}`, "adopt:literal:both"],
    ["DOLLAR_REF", lm, `pre\${PLAIN_A}${canary("dollar")}`, "adopt:literal:both"],
    ["DEFAULT_FORM", { is_literal: false, is_multiline: false }, canary("default"), "adopt:default:both"],
    ["RUNTIME_ONLY", { ...lm, is_buildtime: false, is_runtime: true }, canary("runtime"), "adopt:literal:runtime-only"],
    ["BUILD_ONLY", { ...lm, is_buildtime: true, is_runtime: false }, canary("build"), "adopt:literal:build-only"],
    ["LITERAL_ONLY", { is_literal: true, is_multiline: false }, canary("literal"), "exclude:other-form"],
    ["DEFAULT_QUOTED", { is_literal: false, is_multiline: false }, `say"${canary("quoted")}`, "exclude:value-rule"],
    ["NEITHER_EXPOSED", { ...lm, is_buildtime: false, is_runtime: false }, canary("neither"), "exclude:other-form"],
    ["EMPTY_VALUE", lm, "", "exclude:empty|null"],
    ["NULL_VALUE", lm, null, "exclude:null"],
    ["LOCKED_ROW", { ...lm, is_shown_once: true }, canary("locked"), "exclude:locked"],
    ["SERVICE_PASSWORD_GATE", lm, canary("svc-pass"), "exclude:coolify-owned"],
    ["SERVICE_URL_GATE", lm, `https://${RUN}.example.test`, "exclude:coolify-owned"],
  ];
}
const PREVIEW_ONLY = "PREVIEW_ONLY";

async function createApp(project, server, kind) {
  const name = `${PREFIX}-${kind}`;
  const common = { project_uuid: project, server_uuid: server, environment_name: "production", name, instant_deploy: false, autogenerate_domain: false };
  const repo = { git_repository: "https://github.com/coollabsio/coolify-examples", git_branch: "main" };
  let r;
  if (kind === "compose") r = await capi("POST", "/applications/public", { ...common, ...repo, build_pack: "dockercompose", base_directory: "/internal/compose", docker_compose_location: "/docker-compose.yaml" });
  else if (kind === "nixpacks") r = await capi("POST", "/applications/public", { ...common, ...repo, build_pack: "nixpacks", base_directory: "/javascript/runtimes/nodejs", ports_exposes: "3000" });
  else r = await capi("POST", "/applications/dockerfile", { ...common, ports_exposes: "80", dockerfile: Buffer.from('FROM busybox:1.37\nCMD ["sleep", "2147483647"]\n').toString("base64") });
  if (r.status !== 201 || !r.json?.uuid) throw new Error(`creating the ${kind} application: HTTP ${r.status} ${scrub(JSON.stringify(r.json?.errors ?? r.json?.message ?? null)).slice(0, 300)}`);
  labels.set(r.json.uuid, `app:${kind}`);
  return { uuid: r.json.uuid, name, label: kind, kind };
}
async function seed(app) {
  app.seed = new Map();
  for (const [key, flags, value, expected] of seedRows()) {
    const r = await capi("POST", `/applications/${app.uuid}/envs`, { key, value, ...flags });
    if (r.status !== 201) throw new Error(`seeding ${key} on ${app.label}: HTTP ${r.status} ${scrub(JSON.stringify(r.json?.errors ?? r.json?.message ?? null)).slice(0, 200)}`);
    app.seed.set(key, { value, expected });
  }
  // Preview rows: one only in the preview scope, and a preview copy whose
  // value differs from its production row.
  const p1 = await capi("POST", `/applications/${app.uuid}/envs`, { key: PREVIEW_ONLY, value: canary("preview-only"), is_preview: true, is_literal: true, is_multiline: true });
  const p2 = await capi("PATCH", `/applications/${app.uuid}/envs`, { key: "PLAIN_B", value: canary("preview-b"), is_preview: true, is_literal: true, is_multiline: true });
  if (p1.status !== 201 || ![200, 201].includes(p2.status)) throw new Error(`seeding preview rows on ${app.label}: HTTP ${p1.status} ${p2.status}`);
}
/** Waits until two reads a few seconds apart agree (Coolify's own jobs, such as a compose parse, done). */
async function settled(app) {
  let last = await snapshot(app);
  for (let i = 0; i < 12; i++) {
    await sleep(5000);
    const now = await snapshot(app);
    if (diff(last, now).length === 0) return now;
    last = now;
  }
  return last;
}

// ---- Varlatch's side. -----------------------------------------------------

const ORG = `gate-${RUN}`;
const PROJECT = "apps";
const orgPath = `/v1/organizations/${ORG}`;
const projectPath = `${orgPath}/projects/${PROJECT}`;
const envPath = (name) => `${projectPath}/environments/${name}`;

/** Waits until the converge engine has taken every change and the Target is settled. */
async function convergeSettled(person, app, after) {
  const deadline = Date.now() + 240_000;
  let target = null;
  for (;;) {
    const pos = await probe("sync-trigger-position");
    target = (await person.api("GET", `${envPath(app.envName)}/sync-targets/${app.targetId}`)).json;
    const runs = await probe("sync-runs", app.targetId);
    const attempted = target?.lastAttemptAt && (!after || target.lastAttemptAt !== after);
    if (pos.cursor >= pos.latest && target && !target.needsSync && !target.runStartedAt && runs.runs === 0 && attempted) return target;
    if (Date.now() > deadline) return { ...target, timedOut: true };
    await sleep(3000);
  }
}

function judgePlan(app, plan, snap) {
  const s = `plan ${app.label}`;
  const rows = new Map(plan.rows.map((r) => [r.name, r]));
  const bad = [];
  for (const [key, { expected }] of app.seed) {
    const row = rows.get(key);
    const [kind, a, b] = expected.split(":");
    if (!row) bad.push(`${key} missing`);
    else if (kind === "adopt" && !(row.outcome === "adoptable" && row.form === a && row.exposure === b)) bad.push(`${key} ${row.outcome}/${row.form ?? row.reason}/${row.exposure ?? ""}, expected ${expected}`);
    else if (kind === "exclude" && !(row.outcome === "excluded" && a.split("|").includes(row.reason))) bad.push(`${key} ${row.outcome}/${row.reason ?? row.form}, expected ${expected}`);
  }
  check(s, "every seeded production row adopted or excluded as its seed says", bad.length === 0, bad.join("; "));
  const empty = rows.get("EMPTY_VALUE");
  log(`  ${app.label}: EMPTY_VALUE observed as ${empty?.observed} (reason ${empty?.reason})`);
  const others = plan.rows.filter((r) => !app.seed.has(r.name));
  log(`  ${app.label}: rows Coolify made itself: ${others.map((r) => `${r.name}=${r.outcome}/${r.reason ?? `${r.form}/${r.exposure}`}`).join(", ") || "none"}`);
  check(s, "SERVICE_* rows Coolify made are excluded as coolify-owned", others.filter((r) => r.name.startsWith("SERVICE_")).every((r) => r.outcome === "excluded" && r.reason === "coolify-owned"));
  const adopted = plan.rows.filter((r) => r.outcome === "adoptable");
  const want = (pred) => adopted.filter(pred).map((r) => r.name).sort();
  const opts = plan.options;
  check(s, "options: platformExpands = the default-form rows", JSON.stringify(opts.platformExpands) === JSON.stringify(want((r) => r.form === "default")), JSON.stringify(opts.platformExpands));
  check(s, "options: runtimeOnly = the runtime-only rows", JSON.stringify(opts.runtimeOnly) === JSON.stringify(want((r) => r.exposure === "runtime-only")), JSON.stringify(opts.runtimeOnly));
  check(s, "options: buildOnly = the build-only rows", JSON.stringify(opts.buildOnly) === JSON.stringify(want((r) => r.exposure === "build-only")), JSON.stringify(opts.buildOnly));
  const previews = [...snap.values()].filter((r) => r.preview).length;
  check(s, "preview rows counted, never adopted", plan.previewRows === previews && !plan.rows.some((r) => r.name === PREVIEW_ONLY), `${plan.previewRows} of ${previews}`);
  check(s, "the locked row is observed locked", plan.observed.locked >= 1, JSON.stringify(plan.observed));
  log(`  ${app.label}: adopted ${adopted.length} [${adopted.map((r) => r.name).join(", ")}], excluded ${plan.excluded}, observed ${JSON.stringify(plan.observed)}, preview rows ${plan.previewRows}`);
  return adopted.map((r) => r.name);
}

async function planMove(person, app, body, stepName) {
  step = stepName;
  const before = await snapshot(app);
  const r = await person.api("POST", `${projectPath}/moves`, body);
  if (!check(stepName, `${app.label}: planned (201, staged)`, r.status === 201 && r.json?.state === "staged", `HTTP ${r.status} ${r.status >= 300 ? scrub(r.text).slice(0, 300) : ""}`)) return null;
  labels.set(r.json.id, `move:${app.label}`);
  const after = await snapshot(app);
  const c = counts(stepName);
  check(stepName, `${app.label}: the plan sent only GETs to Coolify`, writes(c) === 0, `${fmt(c)}: ${paths(stepName).join(" | ")}`);
  check(stepName, `${app.label}: Coolify unchanged by the plan`, diff(before, after).length === 0, diff(before, after).join("; "));
  return r.json;
}

async function handover(person, app, move, stepName) {
  step = stepName;
  const before = await snapshot(app);
  const r = await person.approved("POST", `${projectPath}/moves/${move.id}/handover`, {});
  const after = await snapshot(app);
  const c = counts(stepName);
  log(`  ${app.label}: handover asked for approval ${r.approvalAsked} (${r.operation}); Coolify requests: ${fmt(c)}: ${paths(stepName).join(" | ")}`);
  return { r, before, after, c };
}

// ---- The run. -------------------------------------------------------------

let proxy = null;
let projectUuid = null;
const apps = [];
let baseline = null;
const lifecycle = []; // the script's own lab writes, for the record

async function main() {
  log(`move gate run ${RUN} (${new Date().toISOString()})`);
  const version = await capi("GET", "/version");
  log(`Coolify version: ${version.text.replace(/"/g, "").trim()}`);
  baseline = await inventory();
  log(`lab before: ${baseline.projects.size} projects, ${baseline.applications.size} applications, ${baseline.services.size} services; gate-prefixed projects: ${[...baseline.projects.values()].filter((n) => String(n).startsWith("vl-move-gate-")).length}`);

  // varlatchd, its admin, the Organization, the Project, the Connection.
  step = "varlatch-setup";
  proxy = await startProxy();
  await startVarlatchd(proxy);
  const boot = await admin("bootstrap");
  const setupToken = /\/enroll#(\S+)/.exec(boot.stdout)?.[1];
  if (!setupToken) throw new Error(`bootstrap printed no enrollment link (exit ${boot.code})`);
  secrets.add(setupToken);
  const A = new Person("admin");
  await A.enroll(setupToken);
  await A.ok("POST", "/v1/organizations", { name: "Move gate", slug: ORG });
  await A.ok("POST", `${orgPath}/projects`, { slug: PROJECT, name: "Apps", contractAuthority: "managed" });
  const conn = await A.ok("POST", `${orgPath}/platform-connections`, { platform: "coolify", baseIdentity: BASE, name: "Lab", credential: TOKEN });
  labels.set(conn.id, "connection");
  log(`Connection created; its check sent: ${fmt(counts("varlatch-setup"))}`);
  // A member who may move apps in through an allowance.
  const inv = await A.ok("POST", `${orgPath}/invitations`, { name: "Gate member", role: "member" });
  secrets.add(inv.token);
  const M = new Person("member");
  await M.enroll(inv.token);
  await A.ok("POST", `${orgPath}/grants`, { subjectIdentityId: M.identityId, scope: { kind: "project", projectId: (await A.ok("GET", projectPath)).id },
    actions: ["project.read", "environment.read", "config.metadata.read", "config.sync.import"] });
  check("setup", "varlatchd, two people with passkeys, the Organization, the Project and the Connection", true);
  if (process.env.MOVE_GATE_LOCAL_ONLY) return; // a check of the local setup alone: nothing created on Coolify


  // The lab: one project, three applications, never deployed; seeded.
  step = "lab-setup";
  const servers = await capi("GET", "/servers");
  const server = (servers.json ?? []).find((s) => s?.settings?.is_reachable !== false && s?.settings?.is_usable !== false) ?? (servers.json ?? [])[0];
  if (!server) throw new Error(`no server (HTTP ${servers.status})`);
  const project = await capi("POST", "/projects", { name: PREFIX, description: "Throwaway Varlatch move gate, deleted at the end of the run" });
  projectUuid = project.json?.uuid;
  if (!projectUuid) throw new Error(`project not created (HTTP ${project.status})`);
  labels.set(projectUuid, "lab-project");
  lifecycle.push("project created");
  for (const kind of ["compose", "nixpacks", "dockerfile"]) {
    const app = await createApp(projectUuid, server.uuid, kind);
    apps.push(app);
    lifecycle.push(`${kind} application created (instant_deploy off)`);
  }
  const [C, N, D] = apps;
  C.envName = "coolify-compose";
  N.envName = "coolify-nixpacks";
  D.envName = "coolify-dockerfile";
  await sleep(10000); // the compose parse Coolify queues at creation
  for (const app of apps) {
    await seed(app);
    app.s0 = await settled(app);
    const prod = [...app.s0.values()].filter((r) => !r.preview).length;
    log(`seeded ${app.label}: ${prod} production rows, ${app.s0.size - prod} preview rows`);
  }

  // ---- 1 + 2. Snapshots and plans (C and D on the admin's path). ----------
  for (const app of apps) {
    const prod = [...app.s0.values()].filter((r) => !r.preview);
    check("snapshot", `${app.label}: both scopes read (${prod.length} production, ${app.s0.size - prod.length} preview rows)`, prod.length >= 16 && app.s0.size > prod.length);
  }
  const planC = await planMove(A, C, { connectionId: conn.id, applicationUuid: C.uuid, environmentName: C.envName, environmentTier: "production" }, "2-plan-compose");
  if (!planC) return;
  C.adopted = judgePlan(C, planC, C.s0);
  const planD1 = await planMove(A, D, { connectionId: conn.id, applicationUuid: D.uuid, environmentName: D.envName, environmentTier: "production" }, "2-plan-dockerfile");
  if (!planD1) return;
  D.adopted = judgePlan(D, planD1, D.s0);
  if (failedStep) return;

  // ---- 3. Handover on the admin's path (C), its first run. ----------------
  {
    const { r, before, after, c } = await handover(A, C, planC, "3-handover-compose");
    if (!check("3-handover-compose", "compose: published (200, adopted, environment and Target)", r.status === 200 && r.json?.state === "adopted" && r.json?.targetId && r.json?.environmentId, `HTTP ${r.status} ${r.status >= 300 ? scrub(r.text).slice(0, 300) : ""}`)) return;
    C.targetId = r.json.targetId;
    labels.set(C.targetId, "target:compose");
    check("3-handover-compose", "compose: approval asked (sync.move.handover)", r.approvalAsked && r.operation === "sync.move.handover", String(r.operation));
    check("3-handover-compose", "compose: the handover sent only GETs (version, envs)", writes(c) === 0 && (c.GET ?? 0) >= 2, fmt(c));
    check("3-handover-compose", "compose: Coolify unchanged right after the handover", diff(before, after).length === 0 && diff(C.s0, after).length === 0, diff(C.s0, after).join("; "));
    const t = await A.ok("GET", `${envPath(C.envName)}/sync-targets/${C.targetId}`);
    const d = t.destination ?? {};
    // Stored options are canonical: comma-separated, sorted.
    const sorted = (x) => JSON.stringify((Array.isArray(x) ? [...x] : String(x ?? "").split(",").filter(Boolean)).sort());
    check("3-handover-compose", "compose: the Target maps exactly the adopted names, redeploy and removeOrphans off",
      t.mapping?.kind === "explicit" && sorted((t.mapping.items ?? []).map((i) => i.name ?? i.item ?? i)) === sorted(C.adopted) && t.redeploy === false && t.removeOrphans === false,
      `mapping ${t.mapping?.kind}, redeploy ${t.redeploy}, removeOrphans ${t.removeOrphans}`);
    check("3-handover-compose", "compose: the Target's options are the plan's",
      sorted(d.runtimeOnly) === sorted(planC.options.runtimeOnly) && sorted(d.buildOnly) === sorted(planC.options.buildOnly) && sorted(d.platformExpands) === sorted(planC.options.platformExpands),
      `runtimeOnly ${JSON.stringify(d.runtimeOnly)}, buildOnly ${JSON.stringify(d.buildOnly)}, platformExpands ${JSON.stringify(d.platformExpands)}`);
    const disc = await A.api("POST", `${envPath(C.envName)}/disclosures`, { items: C.adopted });
    if (disc.status === 200) {
      const got = new Map((disc.json.items ?? []).map((i) => [i.name, i.value]));
      for (const v of got.values()) if (typeof v === "string" && v.length >= 6) secrets.add(v);
      const mismatched = C.adopted.filter((n) => got.get(n) !== C.seed.get(n)?.value && got.get(n) !== String(C.seed.get(n)?.value).replaceAll("${", "$${"));
      check("3-handover-compose", "compose: Varlatch holds each adopted value as Coolify did (escaped ${ allowed)", mismatched.length === 0, mismatched.join(", "));
    } else log(`  compose: disclosure not checked (HTTP ${disc.status})`);
    step = "3-first-run-compose";
    const settledTarget = await convergeSettled(A, C, null);
    const s1 = await snapshot(C);
    const fc = counts("3-first-run-compose");
    check("3-first-run-compose", "compose: the first run finished", !settledTarget.timedOut, `lastResult ${settledTarget.lastResult}, lastAttemptAt set ${Boolean(settledTarget.lastAttemptAt)}`);
    check("3-first-run-compose", "compose: the first run sent no write", writes(fc) === 0, `${fmt(fc)}: ${paths("3-first-run-compose").join(" | ")}`);
    check("3-first-run-compose", "compose: Coolify unchanged after the first run (updated_at included)", diff(C.s0, s1).length === 0, diff(C.s0, s1).join("; "));
    C.lastAttemptAt = settledTarget.lastAttemptAt;
    C.afterPush = s1;
  }
  if (failedStep) return;

  // ---- 3b. A member's move (N) through an import allowance. ---------------
  {
    step = "3-allowance-nixpacks";
    const al = await A.approved("POST", `${projectPath}/import-allowances`, { connectionId: conn.id, applicationUuid: N.uuid, environmentName: N.envName, environmentTier: "development" });
    if (!check("3-allowance-nixpacks", "nixpacks: the admin's import allowance created behind its approval", al.status === 201 && al.approvalAsked && al.operation === "sync.import_allowance.create", `HTTP ${al.status} ${al.status >= 300 ? scrub(al.text).slice(0, 300) : ""}`)) return;
    labels.set(al.json.id, "allowance:nixpacks");
    check("3-allowance-nixpacks", "nixpacks: creating the allowance sent nothing to Coolify", Object.keys(counts("3-allowance-nixpacks")).length === 0, fmt(counts("3-allowance-nixpacks")));
    const planN = await planMove(M, N, { allowanceId: al.json.id }, "2-plan-nixpacks-member");
    if (!planN) return;
    N.adopted = judgePlan(N, planN, N.s0);
    check("2-plan-nixpacks-member", "nixpacks: the member's plan took the allowance's destination", planN.environmentName === N.envName && planN.environmentTier === "development" && planN.allowanceId === al.json.id);
    const { r, before, after, c } = await handover(M, N, planN, "3-handover-nixpacks-member");
    if (!check("3-handover-nixpacks-member", "nixpacks: the member's move published", r.status === 200 && r.json?.state === "adopted" && r.json?.targetId, `HTTP ${r.status} ${r.status >= 300 ? scrub(r.text).slice(0, 300) : ""}`)) return;
    N.targetId = r.json.targetId;
    labels.set(N.targetId, "target:nixpacks");
    check("3-handover-nixpacks-member", "nixpacks: the handover sent only GETs", writes(c) === 0, fmt(c));
    check("3-handover-nixpacks-member", "nixpacks: Coolify unchanged right after the handover", diff(N.s0, after).length === 0 && diff(before, after).length === 0, diff(N.s0, after).join("; "));
    const allowances = await A.ok("GET", `${projectPath}/import-allowances`);
    const mine = (allowances.items ?? []).find((x) => x.id === al.json.id);
    check("3-handover-nixpacks-member", "nixpacks: the allowance is consumed", Boolean(mine?.consumedByMove ?? mine?.consumedAt ?? (mine?.state === "consumed")), JSON.stringify({ state: mine?.state }));
    step = "3-first-run-nixpacks";
    const t = await convergeSettled(A, N, null);
    const s1 = await snapshot(N);
    const fc = counts("3-first-run-nixpacks");
    check("3-first-run-nixpacks", "nixpacks: the first run finished", !t.timedOut, `lastResult ${t.lastResult}`);
    check("3-first-run-nixpacks", "nixpacks: the first run sent no write", writes(fc) === 0, fmt(fc));
    check("3-first-run-nixpacks", "nixpacks: Coolify unchanged after the first run", diff(N.s0, s1).length === 0, diff(N.s0, s1).join("; "));
    N.afterPush = s1;
  }
  if (failedStep) return;

  // ---- 4. An ordinary write (C): one moved Secret changed in Varlatch. ----
  {
    step = "4-ordinary-write";
    const fresh = `${canary("runtime-2")}\n${canary("runtime-2b")}`;
    await A.ok("PUT", `${envPath(C.envName)}/values/RUNTIME_ONLY`, { value: fresh });
    const t = await convergeSettled(A, C, C.lastAttemptAt);
    const s2 = await snapshot(C);
    const c = counts("4-ordinary-write");
    check("4-ordinary-write", "compose: the push ran", !t.timedOut, `lastResult ${t.lastResult}`);
    check("4-ordinary-write", "compose: one update sent (PATCH), no create or delete", (c.PATCH ?? 0) === 1 && !c.POST && !c.DELETE, `${fmt(c)}: ${paths("4-ordinary-write").join(" | ")}`);
    const d = diff(C.afterPush, s2);
    const row = production(s2, "RUNTIME_ONLY");
    const was = production(C.afterPush, "RUNTIME_ONLY");
    check("4-ordinary-write", "compose: only RUNTIME_ONLY (production) changed, in value", d.length === 1 && /^changed RUNTIME_ONLY \(production\): (value,updatedAt|updatedAt,value)$/.test(d[0].replace(/,?comment/, "")), d.join("; "));
    check("4-ordinary-write", "compose: the new value arrived, same row, flags kept (runtime-only, literal, multiline)",
      row?.value === fp(fresh) && row.uuid === was.uuid && row.literal === true && row.multiline === true && row.runtime === true && row.buildtime === false,
      `value matches ${row?.value === fp(fresh)}, literal ${row?.literal}, multiline ${row?.multiline}, runtime ${row?.runtime}, buildtime ${row?.buildtime}`);
    check("4-ordinary-write", "compose: its preview copy untouched", JSON.stringify(previewRow(s2, "RUNTIME_ONLY")) === JSON.stringify(previewRow(C.afterPush, "RUNTIME_ONLY")));
    C.lastAttemptAt = t.lastAttemptAt;
    C.afterPush = s2;
  }
  if (failedStep) return;

  // ---- 5. Repair (C): a deleted production row recreated. -----------------
  {
    step = "5-repair";
    const gone = production(C.afterPush, "BUILD_ONLY");
    const del = await capi("DELETE", `/applications/${C.uuid}/envs/${gone.uuid}`);
    lifecycle.push(`deleted the compose application's BUILD_ONLY production row (HTTP ${del.status})`);
    const s3 = await snapshot(C);
    log(`  after the delete in Coolify: ${diff(C.afterPush, s3).join("; ")}`);
    const forced = await probe("sync-repair-due", C.targetId);
    log(`  repair made due (needsSync ${forced.needsSync})`);
    const t = await convergeSettled(A, C, C.lastAttemptAt);
    const s4 = await snapshot(C);
    const c = counts("5-repair");
    check("5-repair", "compose: the forced repair ran", !t.timedOut, `lastResult ${t.lastResult}, lastDrift ${JSON.stringify(t.lastDrift ?? null)}`);
    check("5-repair", "compose: one create sent (POST), no update or delete", (c.POST ?? 0) === 1 && !c.PATCH && !c.DELETE, `${fmt(c)}: ${paths("5-repair").join(" | ")}`);
    const d = diff(s3, s4);
    const back = production(s4, "BUILD_ONLY");
    check("5-repair", "compose: exactly one row added, BUILD_ONLY (production)", d.length === 1 && d[0] === "added BUILD_ONLY (production)", d.join("; "));
    check("5-repair", "compose: recreated with the same value and flags (build-only, literal, multiline)",
      back?.value === gone.value && back.buildtime === true && back.runtime === false && back.literal === true && back.multiline === true && back.shownOnce === false,
      `value same ${back?.value === gone.value}, buildtime ${back?.buildtime}, runtime ${back?.runtime}, literal ${back?.literal}, multiline ${back?.multiline}`);
    const previewsBefore = [...C.afterPush.values()].filter((r) => r.preview);
    check("5-repair", "compose: preview rows untouched", previewsBefore.every((r) => JSON.stringify(s4.get(r.uuid)) === JSON.stringify(r)) && [...s4.values()].filter((r) => r.preview).length === previewsBefore.length);
    C.lastAttemptAt = t.lastAttemptAt;
    C.afterPush = s4;
  }
  if (failedStep) return;

  // ---- 6. Invalidation (D): an adopted row changed between plan and handover.
  {
    step = "6-invalidation";
    const edit = await capi("PATCH", `/applications/${D.uuid}/envs`, { key: "PLAIN_B", value: canary("plain-b-2"), is_literal: true, is_multiline: true });
    lifecycle.push(`changed the dockerfile application's PLAIN_B production value (HTTP ${edit.status})`);
    const { r, before, after, c } = await handover(A, D, planD1, "6-invalidation");
    check("6-invalidation", "dockerfile: MOVE_CHANGED rows-changed", r.json?.error?.code === "MOVE_CHANGED" && r.json?.error?.details?.reason === "rows-changed", `HTTP ${r.status} ${r.json?.error?.code} ${r.json?.error?.details?.reason}`);
    check("6-invalidation", "dockerfile: the handover sent only GETs", writes(c) === 0, fmt(c));
    check("6-invalidation", "dockerfile: Coolify unchanged by the handover", diff(before, after).length === 0, diff(before, after).join("; "));
    const m = await A.ok("GET", `${projectPath}/moves/${planD1.id}`);
    check("6-invalidation", "dockerfile: the move is invalidated, no environment or Target", m.state === "invalidated" && m.invalidReason === "rows-changed" && !m.environmentId && !m.targetId, `${m.state} ${m.invalidReason}`);
    const envs = await A.api("GET", envPath(D.envName));
    check("6-invalidation", "dockerfile: no environment created", envs.status === 404, `HTTP ${envs.status}`);
    D.s0 = after;
  }
  if (failedStep) return;

  // ---- 8. Discard (D): a planned move discarded. --------------------------
  {
    const p = await planMove(A, D, { connectionId: conn.id, applicationUuid: D.uuid, environmentName: D.envName, environmentTier: "production" }, "8-discard");
    if (!p) return;
    const before = proxied.length;
    const r = await A.api("POST", `${projectPath}/moves/${p.id}/discard`, {});
    check("8-discard", "dockerfile: discarded (200, discarded)", r.status === 200 && r.json?.state === "discarded", `HTTP ${r.status} ${r.json?.state ?? scrub(r.text).slice(0, 200)}`);
    check("8-discard", "dockerfile: discarding sent nothing to Coolify", proxied.length === before);
    const again = await A.api("POST", `${projectPath}/moves/${p.id}/handover`, {});
    check("8-discard", "dockerfile: a discarded move cannot be handed over", again.status >= 400, `HTTP ${again.status} ${again.json?.error?.code} ${again.json?.error?.details?.reason ?? ""}`);
  }
  if (failedStep) return;

  // ---- 3c. The dockerfile move after all (admin), its first run. ----------
  {
    const p = await planMove(A, D, { connectionId: conn.id, applicationUuid: D.uuid, environmentName: D.envName, environmentTier: "production" }, "3-plan-dockerfile-again");
    if (!p) return;
    const { r, after, c } = await handover(A, D, p, "3-handover-dockerfile");
    if (!check("3-handover-dockerfile", "dockerfile: published", r.status === 200 && r.json?.state === "adopted", `HTTP ${r.status} ${r.status >= 300 ? scrub(r.text).slice(0, 300) : ""}`)) return;
    D.targetId = r.json.targetId;
    labels.set(D.targetId, "target:dockerfile");
    check("3-handover-dockerfile", "dockerfile: only GETs, Coolify unchanged", writes(c) === 0 && diff(D.s0, after).length === 0, `${fmt(c)}; ${diff(D.s0, after).join("; ")}`);
    step = "3-first-run-dockerfile";
    const t = await convergeSettled(A, D, null);
    const s1 = await snapshot(D);
    check("3-first-run-dockerfile", "dockerfile: the first run sent no write and changed nothing", !t.timedOut && writes(counts("3-first-run-dockerfile")) === 0 && diff(D.s0, s1).length === 0, `${fmt(counts("3-first-run-dockerfile"))}; ${diff(D.s0, s1).join("; ")}`);
    D.afterPush = s1;
  }
  if (failedStep) return;

  // ---- 7. Undo. -------------------------------------------------------------
  // C: paused, one imported value deleted in Varlatch (absent), RUNTIME_ONLY
  // edited (kept), the rest removed; its environment then holds more than
  // the move wrote, so removing it is refused.
  {
    step = "7-undo-compose";
    const t0 = await A.ok("GET", `${envPath(C.envName)}/sync-targets/${C.targetId}`);
    await A.ok("POST", `${envPath(C.envName)}/sync-targets/${C.targetId}/pause`, { expectedVersion: t0.version });
    const del = await A.api("DELETE", `${envPath(C.envName)}/values/PLAIN_C`);
    check("7-undo-compose", "compose: PLAIN_C deleted in Varlatch while the Target is paused", del.status < 300, `HTTP ${del.status}`);
    await sleep(35000); // a converge pass: the paused Target must not push the delete
    const before = await snapshot(C);
    const pre = diff(C.afterPush, before);
    check("7-undo-compose", "compose: nothing reached Coolify while paused", pre.length === 0 && writes(counts("7-undo-compose")) === 0, pre.join("; "));
    const mark = proxied.length;
    const r = await A.api("POST", `${projectPath}/moves/${planC.id}/undo`, {});
    if (!check("7-undo-compose", "compose: undone (200)", r.status === 200 && r.json?.move?.state === "undone", `HTTP ${r.status} ${r.status >= 300 ? scrub(r.text).slice(0, 300) : ""}`)) return;
    const items = new Map((r.json.items ?? []).map((i) => [i.name, i]));
    const by = (v) => [...items.values()].filter((i) => i.value === v).map((i) => i.name).sort();
    log(`  compose undo: removed [${by("removed")}], kept [${by("kept").map((n) => `${n}:${items.get(n).reason}`)}], absent [${by("absent")}]; attempts ${[...items.values()].filter((i) => i.attempts).map((i) => `${i.name}=${i.attempts}/${i.lastOutcome}`).join(", ") || "none"}; environmentRemovable ${r.json.environmentRemovable}`);
    const expectRemoved = C.adopted.filter((n) => n !== "RUNTIME_ONLY" && n !== "PLAIN_C").sort();
    check("7-undo-compose", "compose: removed = the untouched imported items", JSON.stringify(by("removed")) === JSON.stringify(expectRemoved), `${by("removed")}`);
    check("7-undo-compose", "compose: RUNTIME_ONLY kept (edited)", items.get("RUNTIME_ONLY")?.value === "kept" && items.get("RUNTIME_ONLY")?.reason === "edited");
    check("7-undo-compose", "compose: PLAIN_C absent", items.get("PLAIN_C")?.value === "absent");
    check("7-undo-compose", "compose: the push attempts reported (RUNTIME_ONLY and BUILD_ONLY confirmed)",
      items.get("RUNTIME_ONLY")?.attempts >= 1 && items.get("RUNTIME_ONLY")?.lastOutcome === "confirmed" && items.get("BUILD_ONLY")?.attempts >= 1 && items.get("BUILD_ONLY")?.lastOutcome === "confirmed",
      `RUNTIME_ONLY ${items.get("RUNTIME_ONLY")?.attempts}/${items.get("RUNTIME_ONLY")?.lastOutcome}, BUILD_ONLY ${items.get("BUILD_ONLY")?.attempts}/${items.get("BUILD_ONLY")?.lastOutcome}`);
    check("7-undo-compose", "compose: not removable (it holds the kept item)", r.json.environmentRemovable === false);
    const t = await A.api("GET", `${envPath(C.envName)}/sync-targets/${C.targetId}`);
    check("7-undo-compose", "compose: the Target is revoked (no longer served)", t.status === 404, `HTTP ${t.status} ${t.json?.state ?? ""}`);
    await sleep(35000); // a converge pass after Undo
    const after = await snapshot(C);
    check("7-undo-compose", "compose: Undo sent nothing to Coolify", proxied.length === mark, `${proxied.length - mark} requests`);
    check("7-undo-compose", "compose: Coolify after Undo = after the last push", diff(C.afterPush, after).length === 0, diff(C.afterPush, after).join("; "));
    step = "7-remove-compose";
    const rm = await A.api("POST", `${projectPath}/moves/${planC.id}/remove-environment`, {});
    check("7-remove-compose", "compose: removing its environment refused (a hold: values)", rm.status === 409 || (rm.json?.error?.code === "STATE_CHANGED" && rm.json?.error?.details?.reason === "environment-not-move-owned"),
      `HTTP ${rm.status} ${rm.json?.error?.code} ${rm.json?.error?.details?.reason} holds ${rm.json?.error?.details?.holds}`);
    check("7-remove-compose", "compose: the environment is still there", (await A.api("GET", envPath(C.envName))).status === 200);
  }
  if (failedStep) return;
  // N: the member's own (delegated) Undo, then the environment removed.
  {
    step = "7-undo-nixpacks-member";
    const mark = proxied.length;
    const mine = (await M.ok("GET", `${projectPath}/moves`)).items.find((m) => m.applicationUuid === N.uuid && m.state === "adopted");
    check("7-undo-nixpacks-member", "nixpacks: the member lists their own move", Boolean(mine));
    const r = await M.api("POST", `${projectPath}/moves/${mine?.id}/undo`, {});
    if (!check("7-undo-nixpacks-member", "nixpacks: the member's delegated Undo (200, undone)", r.status === 200 && r.json?.move?.state === "undone", `HTTP ${r.status} ${r.status >= 300 ? scrub(r.text).slice(0, 300) : ""}`)) return;
    const items = r.json.items ?? [];
    check("7-undo-nixpacks-member", "nixpacks: every imported item removed, none kept or absent", items.length === N.adopted.length && items.every((i) => i.value === "removed"), items.map((i) => `${i.name}:${i.value}`).join(", "));
    check("7-undo-nixpacks-member", "nixpacks: removable", r.json.environmentRemovable === true);
    const rm = await M.api("POST", `${projectPath}/moves/${r.json.move.id}/remove-environment`, {});
    check("7-undo-nixpacks-member", "nixpacks: its environment removed (204)", rm.status === 204, `HTTP ${rm.status} ${rm.status >= 300 ? scrub(rm.text).slice(0, 200) : ""}`);
    check("7-undo-nixpacks-member", "nixpacks: the environment is gone", (await A.api("GET", envPath(N.envName))).status === 404);
    await sleep(35000);
    const after = await snapshot(N);
    check("7-undo-nixpacks-member", "nixpacks: Undo and removal sent nothing to Coolify", proxied.length === mark, `${proxied.length - mark} requests`);
    check("7-undo-nixpacks-member", "nixpacks: Coolify after Undo = after the last push", diff(N.afterPush, after).length === 0, diff(N.afterPush, after).join("; "));
  }
  if (failedStep) return;
  // D: the admin's Undo with nothing changed, then the environment removed.
  {
    step = "7-undo-dockerfile";
    const mark = proxied.length;
    const moves = await A.ok("GET", `${projectPath}/moves`);
    const m = moves.items.find((x) => x.applicationUuid === D.uuid && x.state === "adopted");
    const r = await A.api("POST", `${projectPath}/moves/${m.id}/undo`, {});
    check("7-undo-dockerfile", "dockerfile: undone, every item removed", r.status === 200 && (r.json.items ?? []).every((i) => i.value === "removed") && r.json.environmentRemovable === true, `HTTP ${r.status}`);
    const rm = await A.api("POST", `${projectPath}/moves/${m.id}/remove-environment`, {});
    check("7-undo-dockerfile", "dockerfile: its environment removed (204)", rm.status === 204, `HTTP ${rm.status}`);
    await sleep(35000);
    const after = await snapshot(D);
    check("7-undo-dockerfile", "dockerfile: nothing sent to Coolify, Coolify unchanged", proxied.length === mark && diff(D.afterPush, after).length === 0, diff(D.afterPush, after).join("; "));
  }
}

async function cleanup() {
  step = "cleanup";
  await stopVarlatchd();
  if (proxy) await new Promise((r) => proxy.server.close(r));
  for (const app of apps) {
    const a = await capi("GET", `/applications/${app.uuid}`);
    if (a.status === 404) continue;
    if (a.json?.name !== app.name) {
      log(`NOT deleting application ${app.uuid}: its name is not ${app.name}`);
      continue;
    }
    const d = await capi("DELETE", `/applications/${app.uuid}?delete_configurations=true&delete_volumes=false&docker_cleanup=false&delete_connected_networks=false`);
    log(`delete ${app.label} application: HTTP ${d.status}`);
    for (let i = 0; i < 36; i++) {
      if ((await capi("GET", `/applications/${app.uuid}`)).status === 404) break;
      await sleep(5000);
    }
  }
  if (projectUuid) {
    const p = await capi("GET", `/projects/${projectUuid}`);
    if (p.json?.name === PREFIX) {
      let d = await capi("DELETE", `/projects/${projectUuid}`);
      for (let i = 0; i < 12 && d.status >= 400 && d.status !== 404; i++) {
        await sleep(5000);
        d = await capi("DELETE", `/projects/${projectUuid}`);
      }
      log(`delete project: HTTP ${d.status}`);
    } else if (p.status !== 404) log(`NOT deleting project ${projectUuid}: its name is not ${PREFIX}`);
  }
  if (baseline) {
    const now = await inventory();
    const same = sameMap(now.projects, baseline.projects) && sameMap(now.applications, baseline.applications) && sameMap(now.services, baseline.services);
    log(`lab after: ${now.projects.size} projects, ${now.applications.size} applications, ${now.services.size} services; same uuids and names as before: ${same}`);
    check("cleanup", "the lab's projects, applications and services are as before", same);
    check("cleanup", "no gate-prefixed project left", ![...now.projects.values()].some((n) => String(n).startsWith(PREFIX)));
  }
  for (const f of [state.log, state.accessLog]) if (f && existsSync(f)) copyFileSync(f, join(evidence, f === state.log ? "varlatchd.log" : "access.log"));
  writeFileSync(join(evidence, "coolify-requests.log"), proxied.map((e) => scrub(`${e.step}\t${e.method}\t${e.path}\t${e.status}`)).join("\n") + "\n");
}

let crashed = null;
try {
  await main();
} catch (err) {
  crashed = err;
  check(step, "run", false, err instanceof Error ? err.message : String(err));
} finally {
  try {
    await cleanup();
  } catch (err) {
    check("cleanup", "cleanup", false, err instanceof Error ? err.message : String(err));
  }
  const byStep = {};
  for (const e of proxied) (byStep[e.step] ??= {})[e.method] = (byStep[e.step][e.method] ?? 0) + 1;
  log("\nvarlatchd's requests to Coolify, by step:");
  for (const [s, c] of Object.entries(byStep)) log(`  ${s}: ${fmt(c)}`);
  const own = {};
  for (const e of scriptRequests) (own[e.step] ??= {})[e.method] = (own[e.step][e.method] ?? 0) + 1;
  log("the script's own requests to Coolify, by step:");
  for (const [s, c] of Object.entries(own)) log(`  ${s}: ${fmt(c)}`);
  log(`the script's own lab changes: ${lifecycle.join("; ") || "none"}`);
  const failed = results.filter((r) => !r.ok);
  log(`\n${results.length - failed.length}/${results.length} checks passed${failedStep ? `; stopped at ${failedStep}` : ""}${crashed ? " (error)" : ""}`);
  log(`evidence: ${evidence}`);
  if (!process.env.MOVE_GATE_EVIDENCE) log("(MOVE_GATE_EVIDENCE unset: the evidence is removed with the run's directory)");
  // The installation (its database and Root KEK) never outlives the run;
  // the evidence does when MOVE_GATE_EVIDENCE names a place outside it.
  rmSync(dir, { recursive: true, force: true });
  process.exitCode = failed.length ? 1 : 0;
}
