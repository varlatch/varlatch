// SPDX-License-Identifier: Apache-2.0
/**
 * What a conformance suite needs from the harness (scripts/conformance/README.md):
 * one result line per check, the CLI under test, and the target's operations.
 *
 * A suite runs as its own process, started by scripts/conformance/run.mjs.
 * It reports each check with a stable ID from scripts/conformance/inventory.json:
 *
 *   PASS  [dashboard.csp-strict] the dashboard is served with a strict ... - detail
 *   FAIL  [dashboard.csp-strict] ...
 *
 * and a problem that is not one check's verdict (a crash, a step that could
 * not run) as `ERROR  <message>`, which fails the run. The runner, not the
 * suite, decides what a missing or unexpected ID means.
 *
 * A check that exercises a CLI feature names it in the inventory. A suite
 * runs each version-gated feature's checks as one group, behind
 * `kit.supports("<feature>")`: with a CLI older than the feature, that call
 * reports every check of the group `PREDATES-CLI` and returns false, and the
 * suite skips the group. The runner confirms each such result against the
 * CLI's verified version; a suite cannot claim it on its own. It is false,
 * too, when every check of the group lacks something, the CLI a feature
 * (the Go CLI's client-go.json, CONFORMANCE_CLIENT_LACKING) or the target
 * an operation (CONFORMANCE_LACKING), which the runner reports itself, so a
 * check that would pass with nothing run (a Secret that never appears) is
 * never run without the feature.
 *
 * A suite split into operation groups (inventory `suites.<name>.groups`)
 * runs each group's setup and checks behind `kit.group("<group>")`: false
 * when the target lacks an operation every check of the group needs (the
 * runner says which checks lack, in CONFORMANCE_LACKING, and reports them
 * target-lacks itself), and the suite skips the group.
 *
 * A check that depends on a CLI step names that step's result (`check(...,
 * { after })`). When the CLI under test is the Go CLI and it refused the
 * step as not built yet (exit 64, NOT_BUILT's exact message), the check
 * reports `NOT-BUILT  [<id>] <the refusal>` instead of a verdict it could
 * not have observed, and the runner reports it client-lacks (never a pass,
 * so never a stale client-go.json entry). `notBuilt(ids, result)` does the
 * same for the checks that depend on that step and that the suite will not
 * judge, so it can skip their work: each check's NOT-BUILT comes from its
 * own step. A TypeScript CLI never takes this path, whatever it prints.
 *
 * A suite ends only through the reporter's `finish()`. It writes
 * `END <suite> <nonce> <exit code>` to fd 3, a pipe the runner opens for the
 * suite alone (never stdout or stderr, so no output of the suite or of a
 * process it starts can stand for it), with the nonce the runner made for
 * this suite, and exits with that code. A suite that never calls finish() (a
 * crash, a stalled await, a process.exit elsewhere) writes nothing there,
 * and the runner fails the run: what the suite did not report then never
 * counts as lacking. The nonce is never in the environment: the runner
 * writes it to fd 4, and a preload (lib/end-preload.mjs, `node --import`)
 * reads it and closes fd 4 before any module of the suite runs. A process
 * started with the default stdio receives neither fd.
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DEADLINE_ENV, GRACE_MS } from "./lib/deadline.mjs";
import { endNonce } from "./lib/end-channel.mjs";
import { predates } from "./lib/inventory.mjs";
import { countsInWindow, SUITE_BUDGET, suitePacer } from "./lib/request-log.mjs";

const TARGET_OP = fileURLToPath(new URL("./target-op.mjs", import.meta.url));

/** The fd of the runner's end-of-suite channel. */
export const END_FD = 3;
const ID = /^[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9.-]*$/;
let inventoryCache = null;
const inventory = () => (inventoryCache ??= JSON.parse(readFileSync(new URL("./inventory.json", import.meta.url), "utf8")));

/**
 * The version of the CLI under test, as the runner verified it
 * (VARLATCH_CLI_VERSION); null for a CLI built from source.
 */
export function cliVersion() {
  return process.env.VARLATCH_CLI_VERSION || null;
}

/**
 * A reporter for one suite. `check(id, name, ok, detail)` prints one result
 * line; `error(message)` reports a problem outside any check; `finish()`
 * ends the process with a status that says whether anything failed.
 *
 * `detail` is printed with every result, or with failures only when
 * `detailOnFailure` is set (for suites whose details are whole command
 * outputs). `separator` keeps each suite's existing look.
 */
/** The checks of this suite the runner reports target-lacks (CONFORMANCE_LACKING). */
const lacking = () => new Set(JSON.parse(process.env.CONFORMANCE_LACKING || "[]"));
/** The checks of this suite the runner reports client-lacks (CONFORMANCE_CLIENT_LACKING). */
const clientLacking = () => new Set(JSON.parse(process.env.CONFORMANCE_CLIENT_LACKING || "[]"));

/**
 * The Go CLI's refusal of a command or mode it does not build yet
 * (go/cmd/varlatch/internal/cli: UsageError, exit 64), one whole line:
 *
 *   varlatch <command>: not in this build of the Go CLI yet (slice 5.4b); use the TypeScript CLI for it until then
 *   varlatch login: <what> is not in this build of the Go CLI yet (slice 5.2); use ...
 *   varlatch init: guided init on a terminal is not in this build of the Go CLI yet (slice 5.8a); pass --org and --project, or use ...
 *   varlatch <command>: not in this build of the Go CLI yet (ADR-0059 step 6); use ...
 */
export const NOT_BUILT = /^varlatch [a-z][a-z -]*: (?:[^\n]* )?not in this build of the Go CLI yet \((?:slice 5\.[1-9][a-z]?|ADR-0059 step [0-9])\); (?:[^\n]*, or )?use the TypeScript CLI for it until then$/;

/** The exit status of the Go CLI's NOT_BUILT refusal (a usage error). */
export const NOT_BUILT_EXIT = 64;

/**
 * The Go CLI's not-built refusal in a CLI step's result, or null: the line
 * when the CLI under test is the Go CLI (VARLATCH_CLI_NATIVE=1), the step
 * exited 64 and one line of its output is exactly NOT_BUILT. Null for any
 * other step and for every TypeScript CLI. `result` is `{ code | status,
 * out | stdout + stderr }`, as the suites' run helpers return it.
 */
export function notBuiltRefusal(result) {
  if (process.env.VARLATCH_CLI_NATIVE !== "1" || !result) return null;
  const code = result.code ?? result.status;
  if (code !== NOT_BUILT_EXIT) return null;
  const out = result.out ?? `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
  return out.split("\n").map((l) => l.replace(/\r$/, "")).find((l) => NOT_BUILT.test(l)) ?? null;
}

export function reporter({ detailOnFailure = false, separator = " - " } = {}) {
  let failures = 0;
  const skipped = new Set();
  const skippedGroups = new Set();
  const reported = new Set();
  const refusedAsNotBuilt = (after) => {
    for (const r of [after ?? []].flat()) {
      const line = notBuiltRefusal(r);
      if (line) return line;
    }
    return null;
  };
  const check = (id, name, ok, detail = "", { after } = {}) => {
    if (!ID.test(id)) throw new Error(`not a check ID: ${id}`);
    reported.add(id);
    // A step the check depends on was refused as not built: the check
    // observed nothing, so it gives no verdict.
    const refusal = refusedAsNotBuilt(after);
    if (refusal) {
      console.log(`NOT-BUILT  [${id}] ${refusal}`);
      return false;
    }
    const feature = inventory().checks[id]?.feature;
    if (feature && skipped.has(feature)) {
      error(`${id} reported a result after its feature group ${feature} was reported as predating the CLI`);
      return false;
    }
    const group = inventory().checks[id]?.group;
    if (group && skippedGroups.has(group)) {
      error(`${id} reported a result after its operation group ${group} was skipped`);
      return false;
    }
    const shown = detail && (!detailOnFailure || !ok) ? `${separator}${detail}` : "";
    console.log(`${ok ? "PASS" : "FAIL"}  [${id}] ${name}${shown}`);
    if (!ok) failures += 1;
    return ok;
  };
  const error = (message) => {
    console.log(`ERROR  ${String(message).split("\n").join("\n       ")}`);
    failures += 1;
  };
  /**
   * Whether the CLI under test has `feature`. When it predates it, every
   * check of this suite in that feature reports PREDATES-CLI, and the suite
   * must skip the group. Always true for a compatibility-core feature and
   * for a CLI built from source.
   */
  const supports = (feature) => {
    const inv = inventory();
    const suite = process.env.CONFORMANCE_SUITE;
    if (!suite) throw new Error("CONFORMANCE_SUITE is not set: run the suite through scripts/conformance/run.mjs");
    const ids = Object.entries(inv.checks).filter(([, c]) => c.suite === suite && c.feature === feature).map(([id]) => id);
    if (!(feature in (inv.features ?? {})) || ids.length === 0) throw new Error(`${suite} has no checks of feature ${feature} in the inventory`);
    // The runner reports these itself (target-lacks or client-lacks).
    if (ids.every((id) => lacking().has(id) || clientLacking().has(id))) return false;
    const version = cliVersion();
    if (!predates(inv, feature, version)) return true;
    if (!skipped.has(feature)) {
      skipped.add(feature);
      const introduced = inv.features[feature].introducedIn;
      for (const id of ids) console.log(`PREDATES-CLI  [${id}] CLI ${version} predates ${feature} (introduced in ${introduced})`);
    }
    return false;
  };
  /**
   * Whether this suite's operation group `group` runs on the target: false
   * when every check of the group lacks an operation (CONFORMANCE_LACKING),
   * and the suite must then skip the group's setup and checks.
   */
  const group = (name) => {
    const inv = inventory();
    const suite = process.env.CONFORMANCE_SUITE;
    if (!suite) throw new Error("CONFORMANCE_SUITE is not set: run the suite through scripts/conformance/run.mjs");
    if (!inv.suites?.[suite]?.groups?.[name]) throw new Error(`${suite} has no operation group ${name} in the inventory`);
    const ids = Object.entries(inv.checks).filter(([, c]) => c.suite === suite && c.group === name).map(([id]) => id);
    if (ids.some((id) => !lacking().has(id))) return true;
    skippedGroups.add(name);
    return false;
  };
  /**
   * Whether check `id` of this suite runs on the target: false when it
   * lacks an operation (its own, beyond its group's), and the suite then
   * skips the work only that check needs.
   */
  const runs = (id) => {
    const suite = process.env.CONFORMANCE_SUITE;
    if (inventory().checks[id]?.suite !== suite) throw new Error(`${id} is not a check of ${suite} in the inventory`);
    return !lacking().has(id);
  };
  /**
   * When `result` is the Go CLI's not-built refusal: each of `ids`, the
   * checks of this suite that depend on that step, reports NOT-BUILT, and
   * true is returned, so the suite skips their work. False otherwise
   * (always, for a TypeScript CLI). A check reported already is an error:
   * it gave its verdict, or depends on another step.
   */
  const notBuilt = (ids, result) => {
    const refusal = notBuiltRefusal(result);
    if (!refusal) return false;
    const suite = process.env.CONFORMANCE_SUITE;
    if (!suite) throw new Error("CONFORMANCE_SUITE is not set: run the suite through scripts/conformance/run.mjs");
    for (const id of ids) {
      if (inventory().checks[id]?.suite !== suite) throw new Error(`${id} is not a check of ${suite} in the inventory`);
      if (reported.has(id)) {
        error(`${id} was reported already, so its step's not-built refusal cannot stand for it`);
        continue;
      }
      reported.add(id);
      console.log(`NOT-BUILT  [${id}] ${refusal}`);
    }
    return true;
  };
  return {
    check,
    error,
    notBuilt,
    supports,
    group,
    runs,
    get failures() {
      return failures;
    },
    /**
     * Ends the suite: the end-of-suite marker on the runner's channel (fd 3),
     * then exit with the code it names, 1 when a check failed, else 0. The
     * only way a suite ends as finished.
     */
    finish(summary) {
      const code = failures > 0 ? 1 : 0;
      if (failures > 0 && summary) console.error(`${failures} ${summary} failed`);
      const nonce = endNonce();
      if (nonce) {
        // The whole marker, or the suite did not end: a short write leaves
        // a line the runner refuses, and the exit is never 0.
        const marker = Buffer.from(`END ${process.env.CONFORMANCE_SUITE || ""} ${nonce} ${code}\n`);
        let written = -1;
        try {
          written = writeSync(END_FD, marker);
        } catch (err) {
          console.error(`the end-of-suite channel (fd ${END_FD}) is not open: ${err.message}`);
        }
        if (written !== marker.length) {
          if (written >= 0) console.error(`the end-of-suite marker was cut short: ${written} of ${marker.length} bytes written`);
          process.exit(code || 1);
        }
      } else {
        console.error("no end-of-suite nonce: not started by the conformance runner");
      }
      process.exit(code);
    },
  };
}

/**
 * The CLI under test, named by VARLATCH_CLI: a script run with Node, or,
 * with VARLATCH_CLI_NATIVE=1, a native binary run directly (the Go CLI,
 * `--cli go:<path>`). The runner sets both for every suite (`--cli source`
 * is apps/cli/dist/varlatch.cjs); a suite never picks a CLI of its own.
 */
export function cliPath() {
  const path = process.env.VARLATCH_CLI;
  if (!path) {
    throw new Error("VARLATCH_CLI is not set: run the suite through scripts/conformance/run.mjs, or set it to the CLI under test");
  }
  return path;
}

/**
 * The program and arguments that run the CLI under test with `args`:
 * `[node, cli, ...args]` for a TypeScript CLI, `[cli, args]` for a native
 * one, so a suite spawns either the same way with `spawn(...cliCommand(args))`.
 * No wrapper script: it would hide a native binary's signals, terminal
 * checks and exit statuses.
 */
export function cliCommand(args) {
  const path = cliPath();
  return process.env.VARLATCH_CLI_NATIVE === "1" ? [path, [...args]] : [process.execPath, [path, ...args]];
}

/**
 * The program and arguments that run the hand-over's TypeScript CLI with
 * `args` (VARLATCH_HANDOVER_CLI, set by the runner with --cli go only):
 * the CLI the Go CLI under test hands over to and from (internal
 * docs/design/go-cli.md, decision 11). It always runs with Node.
 */
export function handoverCliCommand(args) {
  const path = process.env.VARLATCH_HANDOVER_CLI;
  if (!path) {
    throw new Error("VARLATCH_HANDOVER_CLI is not set: the runner sets it with --cli go:<path> (and --handover-cli)");
  }
  return [process.execPath, [path, ...args]];
}

/**
 * Runs one operation of the target under test (scripts/conformance/target-op.mjs)
 * and returns its standard output; throws when the operation fails.
 * `input` is passed on standard input, `env` is added to the environment.
 * `timeoutMs` bounds the call: the operation gets that deadline
 * (lib/deadline.mjs), so its own child processes stop at it, with theirs;
 * the wrapper itself is killed a few seconds later as a backstop. Past the
 * deadline the call throws, saying it timed out.
 */
export function targetOp(operation, args = [], { input, env, timeoutMs } = {}) {
  const r = spawnSync(process.execPath, [TARGET_OP, operation, ...args], {
    encoding: "utf8",
    input: input ?? "",
    env: { ...process.env, ...env, ...(timeoutMs ? { [DEADLINE_ENV]: String(Date.now() + timeoutMs) } : {}) },
    maxBuffer: 256 * 1024 * 1024,
    ...(timeoutMs ? { timeout: timeoutMs + GRACE_MS + 3000, killSignal: "SIGKILL" } : {}),
  });
  if (timeoutMs && (r.error?.code === "ETIMEDOUT" || /timed out at the operation's deadline/.test(r.stderr ?? ""))) {
    throw new Error(`target operation ${[operation, ...args].join(" ")} timed out after ${timeoutMs} ms`);
  }
  if (r.status !== 0) {
    throw new Error(`target operation ${[operation, ...args].join(" ")} failed (exit ${r.status}): ${(r.stderr || r.stdout).trim().slice(-500)}`);
  }
  return r.stdout;
}

/** Like targetOp, for operations whose result the suite judges itself: never throws. */
export function tryTargetOp(operation, args = [], { input, env } = {}) {
  const r = spawnSync(process.execPath, [TARGET_OP, operation, ...args], {
    encoding: "utf8",
    input: input ?? "",
    env: { ...process.env, ...env },
    maxBuffer: 256 * 1024 * 1024,
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

/**
 * Paces a browser suite against the server's request window
 * (lib/request-log.mjs suitePacer): every request the browser context sends
 * to `origin` that the window counts is noted, and `note()` notes one the
 * suite sends itself. `goto(page, url)` and `reload(page)` first wait, when
 * needed, until the suite's trailing window has room for another step
 * (checking again after each wait, and failing the suite when background
 * requests keep it full);
 * `report()` prints what the suite sent (context, not a check).
 */
export function pageRequestPacer(context, origin, { sleep = (ms) => new Promise((r) => setTimeout(r, ms)), ...options } = {}) {
  const pacer = suitePacer(options);
  context.on("request", (req) => {
    if (countsInWindow(req.url(), origin)) pacer.note();
  });
  const pace = () =>
    pacer.pace(sleep, (ms) => console.log(`  [request budget] waiting ${Math.ceil(ms / 1000)} s for this suite's request window to have room`));
  return {
    note: () => pacer.note(),
    pace,
    goto: async (page, url, opts) => {
      await pace();
      return page.goto(url, opts);
    },
    reload: async (page, opts) => {
      await pace();
      return page.reload(opts);
    },
    report: () => {
      const { total, busiest } = pacer.summary();
      console.log(`  [request budget] this suite sent ${total} counted requests, at most ${busiest} in one window (its own budget ${options.budget ?? SUITE_BUDGET})`);
    },
  };
}
