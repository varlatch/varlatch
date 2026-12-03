// SPDX-License-Identifier: Apache-2.0
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { homedir, userInfo } from "node:os";
import { dirname, join, parse as parsePath, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";

/**
 * Deterministic context resolution (ADR-0017 §7):
 *
 *   explicit --environment flag
 *     > VARLATCH_ENV
 *       > per-repo local selection (.varlatch/local.json, gitignored)
 *         > committed default (varlatch.toml)
 *
 * Never inferred from Git branches, usernames, hostnames, or the existence of
 * personal environments. Repo context records choices; credentials live only
 * in the user-level store. Copying a working tree never copies a credential.
 */

export interface RepoConfig {
  server?: string;
  organization: string;
  project: string;
  defaultEnvironment?: string;
}

export interface LocalState {
  selectedEnvironment?: string;
  serverOverride?: string;
  /** Tier of the selected environment, cached at `env use` time (ADR-0032).
      A point-in-time snapshot for offline consumers, never authorization. */
  selectedTier?: string;
  tierCachedAt?: string;
}

export type EnvironmentSource = "flag" | "env-var" | "local-selection" | "committed-default";

/**
 * Where a command's server came from (ADR-0058 Decision 1). `default` and
 * `only-credential` happen only outside a repository: a repository always
 * names its own server.
 */
export type ServerSource = "flag" | "env-var" | "local-override" | "repository" | "default" | "only-credential";

export interface ResolvedContext {
  server: string;
  serverSource: ServerSource;
  organization: string;
  project: string;
  environment: string;
  environmentSource: EnvironmentSource;
  repoRoot: string;
}

export class ContextError extends Error {
  override name = "ContextError";
}

export const REPO_CONFIG_FILE = "varlatch.toml";
const LOCAL_DIR = ".varlatch";
const LOCAL_STATE_FILE = "local.json";

export function findRepoRoot(cwd: string): string | null {
  let dir = resolve(cwd);
  const { root } = parsePath(dir);
  while (true) {
    if (existsSync(join(dir, REPO_CONFIG_FILE))) return dir;
    if (dir === root) return null;
    dir = dirname(dir);
  }
}

export function loadRepoConfig(repoRoot: string): RepoConfig {
  const raw = readFileSync(join(repoRoot, REPO_CONFIG_FILE), "utf8");
  let parsed: Record<string, unknown>;
  try {
    parsed = parseToml(raw) as Record<string, unknown>;
  } catch (err) {
    throw new ContextError(
      `Invalid ${REPO_CONFIG_FILE}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const str = (key: string): string | undefined => {
    const v = parsed[key];
    return typeof v === "string" && v.length > 0 ? v : undefined;
  };
  const organization = str("organization");
  const project = str("project");
  if (!organization || !project) {
    throw new ContextError(
      `${REPO_CONFIG_FILE} must declare "organization" and "project"`,
    );
  }
  const config: RepoConfig = { organization, project };
  const server = str("server");
  if (server) config.server = server;
  const defaultEnvironment = str("default_environment");
  if (defaultEnvironment) config.defaultEnvironment = defaultEnvironment;
  return config;
}

export function loadLocalState(repoRoot: string): LocalState {
  const path = join(repoRoot, LOCAL_DIR, LOCAL_STATE_FILE);
  if (!existsSync(path)) return {};
  try {
    return JSON.parse(readFileSync(path, "utf8")) as LocalState;
  } catch {
    return {};
  }
}

export function saveLocalState(repoRoot: string, state: LocalState): void {
  const dir = join(repoRoot, LOCAL_DIR);
  mkdirSync(dir, { recursive: true });
  // Make accidental commits hard (ADR-0017 §5): the directory ignores itself.
  const ignore = join(dir, ".gitignore");
  if (!existsSync(ignore)) writeFileSync(ignore, "*\n");
  writeFileSync(join(dir, LOCAL_STATE_FILE), `${JSON.stringify(state, null, 2)}\n`);
}

export interface ResolveOptions {
  cwd: string;
  env?: NodeJS.ProcessEnv;
  /** Explicit --environment flag. */
  environment?: string;
  /** Explicit --server flag. */
  server?: string;
}

export function resolveContext(options: ResolveOptions): ResolvedContext {
  const env = options.env ?? process.env;
  const repoRoot = findRepoRoot(options.cwd);
  if (!repoRoot) {
    throw new ContextError(
      `No ${REPO_CONFIG_FILE} found from ${options.cwd} upward. ` +
        "Run inside a configured repository or create one with the CLI.",
    );
  }
  const repo = loadRepoConfig(repoRoot);
  const local = loadLocalState(repoRoot);

  let environment: string | undefined;
  let environmentSource: EnvironmentSource;
  if (options.environment) {
    environment = options.environment;
    environmentSource = "flag";
  } else if (env.VARLATCH_ENV) {
    environment = env.VARLATCH_ENV;
    environmentSource = "env-var";
  } else if (local.selectedEnvironment) {
    environment = local.selectedEnvironment;
    environmentSource = "local-selection";
  } else if (repo.defaultEnvironment) {
    environment = repo.defaultEnvironment;
    environmentSource = "committed-default";
  } else {
    throw new ContextError(
      "No environment selected. Pass --environment, set VARLATCH_ENV, run " +
        "`varlatch env use <name>`, or commit default_environment in varlatch.toml.",
    );
  }

  const named = repositoryServer(options, env, local, repo);
  if (!named) {
    // A repository never falls back to the remembered default: logging in
    // somewhere else must not move where its values go (ADR-0058 Decision 1).
    const fallback = defaultServer(env);
    throw new ContextError(
      "No server configured. Pass --server, set VARLATCH_SERVER, or commit " +
        `"server" in ${REPO_CONFIG_FILE}` +
        (fallback ? `, for example: server = "${fallback}"` : "") +
        ".",
    );
  }

  return {
    server: named.server,
    serverSource: named.source,
    organization: repo.organization,
    project: repo.project,
    environment,
    environmentSource,
    repoRoot,
  };
}

function repositoryServer(
  options: { server?: string },
  env: NodeJS.ProcessEnv,
  local: LocalState,
  repo: RepoConfig,
): { server: string; source: ServerSource } | null {
  if (options.server) return { server: options.server, source: "flag" };
  if (env.VARLATCH_SERVER) return { server: env.VARLATCH_SERVER, source: "env-var" };
  if (local.serverOverride) return { server: local.serverOverride, source: "local-override" };
  if (repo.server) return { server: repo.server, source: "repository" };
  return null;
}

export interface ResolvedServer {
  server: string;
  source: ServerSource;
}

/**
 * The server a command talks to, for commands that need no Project
 * (ADR-0058 Decision 1): --server, VARLATCH_SERVER, then inside a
 * repository its local override and varlatch.toml, and nothing else;
 * outside one, the remembered default, then the only stored credential.
 * Null when none of these names a server. The overrides are read before
 * any repository file; without one, an unreadable varlatch.toml throws, as
 * resolveContext does.
 */
export function resolveServer(options: {
  cwd: string;
  env?: NodeJS.ProcessEnv;
  server?: string;
  /** The servers with a stored credential, when the caller already read them. */
  stored?: readonly string[];
}): ResolvedServer | null {
  const env = options.env ?? process.env;
  // Explicit overrides first: a malformed varlatch.toml never blocks a command that names its server.
  if (options.server) return { server: options.server, source: "flag" };
  if (env.VARLATCH_SERVER) return { server: env.VARLATCH_SERVER, source: "env-var" };
  const repoRoot = findRepoRoot(options.cwd);
  if (repoRoot) return repositoryServer(options, env, loadLocalState(repoRoot), loadRepoConfig(repoRoot));
  const remembered = defaultServer(env);
  if (remembered) return { server: remembered, source: "default" };
  const stored = options.stored ?? listCredentials(env).map((c) => c.server);
  if (stored.length === 1) return { server: stored[0] as string, source: "only-credential" };
  return null;
}

// ---- User-level credential store (never in the repo) ----------------------

/**
 * The user's home directory: HOME (USERPROFILE on Windows) when it is set
 * and not empty, else the one the operating system records for the user.
 * An empty variable counts as unset, as everywhere else in the CLI.
 */
export function homeDirectory(): string {
  let home = "";
  try {
    home = homedir();
    if (home === "") home = userInfo().homedir;
  } catch {
    home = "";
  }
  if (home === "") throw new HomeDirectoryError();
  return home;
}

/** Neither HOME (USERPROFILE on Windows) nor the operating system names a home directory: the command line must give one (64). */
export class HomeDirectoryError extends Error {
  override name = "HomeDirectoryError";
  constructor() {
    super("varlatch: the home directory is unknown: HOME is empty or unset, and the system records none for this user. Set HOME, or VARLATCH_CONFIG_DIR");
  }
}

function defaultConfigDir(env: NodeJS.ProcessEnv): string {
  return env.XDG_CONFIG_HOME ? join(env.XDG_CONFIG_HOME, "varlatch") : join(homeDirectory(), ".config", "varlatch");
}

/** The configuration directory: VARLATCH_CONFIG_DIR when it is set and not empty, else the default one. */
function configDir(env: NodeJS.ProcessEnv): string {
  return env.VARLATCH_CONFIG_DIR || defaultConfigDir(env);
}

export function credentialsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(configDir(env), "credentials.json");
}

/** Set by `varlatch run --agent-safe` in the Agent's environment (ADR-0043 Decision 5). */
export const AGENT_RUN_ENV = "VARLATCH_AGENT_RUN";

/**
 * The agent-safe run this process is inside, or null. An agent-safe run
 * gives the Agent its own, empty configuration directory in
 * VARLATCH_CONFIG_DIR and names the run in VARLATCH_AGENT_RUN.
 */
export function agentRunOf(env: NodeJS.ProcessEnv = process.env): string | null {
  const run = env[AGENT_RUN_ENV];
  return run ? run : null;
}

/**
 * Inside an agent-safe run the default credential store (the operator's) is
 * never read or written (ADR-0043 Decision 5): only a VARLATCH_CONFIG_DIR
 * other than the default location counts. This keeps a command the Agent
 * starts from falling back to the operator's credential by accident. It is
 * not a boundary: a process running as the operator's OS user can still
 * read the file directly (ADR-0022 Decision 16).
 */
function operatorStoreBlocked(env: NodeJS.ProcessEnv): boolean {
  if (!agentRunOf(env)) return false;
  const dir = env.VARLATCH_CONFIG_DIR;
  return !dir || resolve(dir) === resolve(defaultConfigDir(env));
}

/** One stored entry. Pre-ADR-0032 files carry only `token`; every other
    field is best-effort metadata for offline session disclosure. */
export interface StoredCredential {
  token: string;
  issuedAt?: string;
  expiresAt?: string;
  credentialId?: string;
  name?: string;
}

interface CredentialsFile {
  servers: Record<string, StoredCredential>;
}

function readCredentialsFile(env: NodeJS.ProcessEnv): CredentialsFile | null {
  if (operatorStoreBlocked(env)) return null;
  const path = credentialsPath(env);
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, "utf8")) as CredentialsFile;
  } catch {
    return null;
  }
}

function writeCredentialsFile(file: CredentialsFile, env: NodeJS.ProcessEnv): void {
  if (operatorStoreBlocked(env)) {
    throw new ContextError(
      `This command runs inside agent-safe run ${agentRunOf(env)}, which never writes the operator's credential store.`,
    );
  }
  const path = credentialsPath(env);
  mkdirSync(dirname(path), { recursive: true });
  // Replaced atomically: a failed write (a full disk, a read-only
  // directory) leaves the stored credentials exactly as they were.
  writePrivateFile(path, `${JSON.stringify(file, null, 2)}\n`);
}

/**
 * Write `text` to `path` readable by the owner only: a temporary file in
 * the same directory, created 0600 and flushed, then renamed over `path`.
 * Readers see the old file or the new one, never a partial write, and the
 * new file is never readable by anyone else, not even briefly.
 */
function writePrivateFile(path: string, text: string): void {
  const temporary = join(dirname(path), `.${parsePath(path).base}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const data = Buffer.from(text, "utf8");
  const fd = openSync(temporary, "wx", 0o600);
  try {
    // writeSync may write fewer bytes than asked without an error: continue
    // until every byte is written, and treat no progress as a failure, so a
    // partial file is never renamed over the old one.
    for (let offset = 0; offset < data.length; ) {
      const written = writeSync(fd, data, offset, data.length - offset);
      if (written <= 0) throw new Error(`could not write ${path}: ${offset} of ${data.length} bytes written`);
      offset += written;
    }
    fsyncSync(fd);
  } catch (err) {
    closeSync(fd);
    try { unlinkSync(temporary); } catch { /* already gone */ }
    throw err;
  }
  closeSync(fd);
  try {
    chmodSync(temporary, 0o600);
    renameSync(temporary, path);
  } catch (err) {
    try { unlinkSync(temporary); } catch { /* already gone */ }
    throw err;
  }
}

export function loadToken(server: string, env: NodeJS.ProcessEnv = process.env): string | null {
  if (env.VARLATCH_TOKEN) return env.VARLATCH_TOKEN;
  return loadCredential(server, env)?.token ?? null;
}

/** Store entry only — deliberately blind to VARLATCH_TOKEN, which is a
    caller-provided credential with no stored metadata. */
export function loadCredential(
  server: string,
  env: NodeJS.ProcessEnv = process.env,
): StoredCredential | null {
  return readCredentialsFile(env)?.servers?.[storedServerKey(server)] ?? null;
}

export function listCredentials(
  env: NodeJS.ProcessEnv = process.env,
): Array<{ server: string; credential: StoredCredential }> {
  const servers = readCredentialsFile(env)?.servers ?? {};
  return Object.entries(servers).map(([server, credential]) => ({ server, credential }));
}

export function saveCredential(
  server: string,
  credential: StoredCredential,
  env: NodeJS.ProcessEnv = process.env,
): void {
  const parsed = readCredentialsFile(env) ?? { servers: {} };
  parsed.servers ??= {};
  parsed.servers[storedServerKey(server)] = credential;
  writeCredentialsFile(parsed, env);
}

export function saveToken(server: string, token: string, env: NodeJS.ProcessEnv = process.env): void {
  saveCredential(server, { token }, env);
}

/** Returns false when there was nothing stored for that server. */
export function deleteCredential(server: string, env: NodeJS.ProcessEnv = process.env): boolean {
  const parsed = readCredentialsFile(env);
  const key = storedServerKey(server);
  if (!parsed?.servers?.[key]) return false;
  delete parsed.servers[key];
  writeCredentialsFile(parsed, env);
  // Signing out of the default server forgets it as the default.
  if (defaultServer(env) === key) setDefaultServer(null, env);
  return true;
}

// ---- User-level settings (ADR-0058 Decision 1) ------------------------------
//
// settings.json, next to credentials.json: the remembered default server.
// Read and written only here, atomically and 0600, keeping keys this
// version does not know. Inside an agent-safe run the operator's file is
// never read or written, like the credential store.

export function settingsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(configDir(env), "settings.json");
}

/** The form servers are stored under, in credentials.json and here: the URL without trailing slashes. */
export function storedServerKey(server: string): string {
  return withoutTrailingSlashes(server);
}

/** s without the slashes at its end, in one pass (a regular expression for it backtracks on a long run of them). */
function withoutTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 0x2f) end--;
  return s.slice(0, end);
}

function readSettings(env: NodeJS.ProcessEnv): Record<string, unknown> {
  if (operatorStoreBlocked(env)) return {};
  const path = settingsPath(env);
  if (!existsSync(path)) return {};
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function writeSettings(settings: Record<string, unknown>, env: NodeJS.ProcessEnv): void {
  if (operatorStoreBlocked(env)) {
    throw new ContextError(
      `This command runs inside agent-safe run ${agentRunOf(env)}, which never writes the operator's settings.`,
    );
  }
  const path = settingsPath(env);
  mkdirSync(dirname(path), { recursive: true });
  writePrivateFile(path, `${JSON.stringify(settings, null, 2)}\n`);
}

/** The remembered default server, or null. */
export function defaultServer(env: NodeJS.ProcessEnv = process.env): string | null {
  const value = readSettings(env).defaultServer;
  return typeof value === "string" && value.length > 0 ? value : null;
}

/** Remember `server` as the default; null forgets it. Other settings are kept. */
export function setDefaultServer(server: string | null, env: NodeJS.ProcessEnv = process.env): void {
  const settings = readSettings(env);
  if (server === null) delete settings.defaultServer;
  else settings.defaultServer = storedServerKey(server);
  writeSettings(settings, env);
}

/**
 * After a sign-in stored a credential: make its server the default only
 * when none is set (ADR-0058 Decision 1). Never replaces one. Returns
 * whether it set it.
 */
export function rememberServerIfUnset(server: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (operatorStoreBlocked(env) || defaultServer(env)) return false;
  setDefaultServer(server, env);
  return true;
}

// ---- Pending device sign-ins (design notes "Device-authorization sign-in") -
//
// `varlatch login --start` keeps the device code here and nowhere else: it
// is the bearer that collects the credential, so it never appears in
// output, argv, or logs. A 0600 file in a 0700 directory, replaced
// atomically, one entry per server.

export function pendingSignInsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(configDir(env), "pending-sign-ins.json");
}

/** The key a server's entries are stored under: scheme, host, port (default ports dropped), path without trailing slashes. */
export function serverKey(server: string): string {
  const url = new URL(server);
  return `${url.protocol}//${url.host}${withoutTrailingSlashes(url.pathname)}`;
}

export interface PendingSignIn {
  /** The server URL as given to --start. */
  server: string;
  /** The collecting bearer: never shown. */
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  expiresAt: string;
  /** Seconds between polls; grows when the server answers SLOW_DOWN. */
  interval: number;
  startedAt: string;
  /** When the last `--wait` polled, so the next one keeps the interval. */
  lastPolledAt?: string;
  /**
   * The credential a `--wait` collected, recorded before it is verified and
   * stored: if that is interrupted or fails, the entry still names the live
   * credential to revoke.
   */
  collectedCredentialId?: string;
}

interface PendingSignInsFile {
  servers: Record<string, PendingSignIn>;
}

/**
 * Never inside an agent-safe run, whatever VARLATCH_CONFIG_DIR says: a run
 * has no human sign-in (ADR-0043 Decision 5). The CLI refuses before it
 * gets here; this keeps a mistake from reading or writing the state.
 */
function refuseInAgentRun(env: NodeJS.ProcessEnv): void {
  const run = agentRunOf(env);
  if (run) throw new ContextError(`This command runs inside agent-safe run ${run}, which has no human sign-in.`);
}

function readPendingFile(env: NodeJS.ProcessEnv): PendingSignInsFile {
  refuseInAgentRun(env);
  const path = pendingSignInsPath(env);
  if (!existsSync(path)) return { servers: {} };
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<PendingSignInsFile>;
    return { servers: parsed.servers && typeof parsed.servers === "object" ? parsed.servers : {} };
  } catch {
    // Unreadable state holds nothing to keep: a pending sign-in expires within minutes.
    return { servers: {} };
  }
}

function writePendingFile(file: PendingSignInsFile, env: NodeJS.ProcessEnv): void {
  refuseInAgentRun(env);
  const path = pendingSignInsPath(env);
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  if (Object.keys(file.servers).length === 0) {
    if (existsSync(path)) unlinkSync(path);
    return;
  }
  writePrivateFile(path, `${JSON.stringify(file, null, 2)}\n`);
}

export function loadPendingSignIn(server: string, env: NodeJS.ProcessEnv = process.env): PendingSignIn | null {
  return readPendingFile(env).servers[serverKey(server)] ?? null;
}

/** Stores the server's entry, replacing an earlier one; returns the replaced entry. */
export function savePendingSignIn(entry: PendingSignIn, env: NodeJS.ProcessEnv = process.env): PendingSignIn | null {
  const file = readPendingFile(env);
  const key = serverKey(entry.server);
  const replaced = file.servers[key] ?? null;
  file.servers[key] = entry;
  writePendingFile(file, env);
  return replaced;
}

export function deletePendingSignIn(server: string, env: NodeJS.ProcessEnv = process.env): void {
  const file = readPendingFile(env);
  const key = serverKey(server);
  if (!file.servers[key]) return;
  delete file.servers[key];
  writePendingFile(file, env);
}
