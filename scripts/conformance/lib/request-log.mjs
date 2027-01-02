// SPDX-License-Identifier: Apache-2.0
/**
 * The run against the server's real request budget, from the target's
 * `request-log` operation (one record per request the server answered).
 *
 * The server allows each client 600 requests per 60-second window, and that
 * production limit stays as it is. Every suite reaches the server from the
 * same host address, so they share one budget. The runner therefore paces:
 * before each suite it waits until the host's requests in the trailing
 * window are few enough that whatever window the server has open has room
 * for the next suite (`waitMs`). At the end it checks the one thing that
 * proves the budget held: the server refused nothing (`assess`). A 429 is
 * how the window refuses, so any 429 fails the run, except the proxy
 * probe's expected pending-cap answers, and only from that suite, on that
 * path. A suite that needs more than one window is split; the limit is never
 * raised.
 *
 * A record: { client, method, path, status, completedAt, arrivedAt?,
 * resolutionMs?, forwardedFor? }. Times are milliseconds since the epoch.
 * `resolutionMs` is how coarse the target's clock is (nginx logs whole
 * seconds: 1000); `arrivedAt` may be missing when the target logs only
 * completion (nginx does). Counts per window from such a log are estimates,
 * so the busiest span is reported as context only.
 */

export const BUDGET = 600;
export const WINDOW_MS = 60_000;
/** Requests that may still count in the server's open window when a suite starts. */
export const START_ALLOWANCE = 100;

/**
 * The 429s a run may see. The proxy probe forges client addresses in
 * X-Forwarded-For and meets the per-client pending cap on purpose; its own
 * checks verify those answers are the cap. Where a target records the
 * forwarded header, it must be one of the probe's forged addresses.
 */
export const EXPECTED_429 = [
  { suite: "proxy-probe", method: "POST", path: "/v1/auth/device", forwardedFor: /^198\.18\.0\.\d+$/ },
];

/**
 * The requests a suite may declare it gets a 429 for on purpose, one
 * request at a time: the hand-over polls a device sign-in too early, once
 * each way, to be answered slow_down (a 429), and its checks verify the
 * longer interval that answer gave. Any other suite, or another request,
 * cannot be declared.
 */
export const DECLARABLE_429 = {
  "cli-handover": [{ method: "POST", path: "/v1/auth/device/token" }],
};

/**
 * A suite's declaration, one line on its standard output around the one
 * request: the check it is for, the request, and when it was made (epoch
 * milliseconds, just before and just after).
 *
 *   EXPECTED-429  [<check id>] <METHOD> <path> <start> <end>
 */
const DECLARATION = /^EXPECTED-429 {2}\[([a-z0-9][a-z0-9.-]*)\] ([A-Z]+) (\S+) (\d+) (\d+)$/;

/**
 * The 429 declarations in a suite's output, each allowing at most one
 * refusal of that request between its start and end; `errors` names any a
 * suite may not make (DECLARABLE_429), which fail the run.
 */
export function declared429(suite, output) {
  const declarations = [];
  const errors = [];
  for (const line of String(output).split("\n")) {
    if (!line.startsWith("EXPECTED-429")) continue;
    const m = DECLARATION.exec(line.replace(/\r$/, ""));
    if (!m) {
      errors.push(`${suite}: a malformed 429 declaration: ${line.slice(0, 200)}`);
      continue;
    }
    const [, check, method, path, start, end] = m;
    if (!(DECLARABLE_429[suite] ?? []).some((r) => r.method === method && r.path === path)) {
      errors.push(`${suite} may not declare a 429 for ${method} ${path}`);
      continue;
    }
    declarations.push({ suite, check, method, path, start: Number(start), end: Number(end) });
  }
  return { declarations, errors };
}

const resolutionOf = (r) => Math.max(r.resolutionMs ?? 0, 0);

/** Whether a record falls in a time window ({ start, end }), allowing for its clock's resolution. */
export function within(record, window) {
  const resolution = Math.max(resolutionOf(record), 1);
  return record.completedAt + resolution > window.start && record.completedAt <= window.end;
}

/**
 * Whether a 429 is one a rule expects: the rule's method and exact path,
 * logged while the rule's suite ran (`windows[suite]` lists when it ran),
 * and, when the rule names a forwarded header, a record that carries one
 * matching it. A record without the header never matches such a rule: missing
 * evidence fails closed.
 */
export function expectedRefusal(record, windows, rules = EXPECTED_429) {
  return rules.some(
    (rule) =>
      record.method === rule.method &&
      record.path === rule.path &&
      (windows[rule.suite] ?? []).some((w) => within(record, w)) &&
      (!rule.forwardedFor || (typeof record.forwardedFor === "string" && rule.forwardedFor.test(record.forwardedFor))),
  );
}

/**
 * What the request log establishes: `refusals`, every 429 no rule expects
 * (any one fails the run); and, as context only, the most requests from one
 * client whose completion times fall in one window plus the clock's
 * resolution.
 */
export function assess(records, { windows = {}, rules = EXPECTED_429, declared = [] } = {}) {
  // Each declaration takes at most one refusal: its request, in its window.
  const unused = [...declared];
  const refusals = records.filter((r) => {
    if (r.status !== 429 || expectedRefusal(r, windows, rules)) return false;
    const at = unused.findIndex((d) => d.method === r.method && d.path === r.path && within(r, d));
    if (at < 0) return true;
    unused.splice(at, 1);
    return false;
  });
  const resolution = records.reduce((m, r) => Math.max(m, resolutionOf(r)), 0);
  const span = WINDOW_MS + resolution;
  let busiest = { client: null, start: null, count: 0 };
  for (const [client, times] of timesByClient(records)) {
    for (let first = 0, last = 0; last < times.length; last++) {
      while (times[last] - times[first] >= span) first++;
      if (last - first + 1 > busiest.count) busiest = { client, start: times[first], count: last - first + 1 };
    }
  }
  return { refusals, busiest };
}

/**
 * How long to wait, from `now`, until every client has at most `allowance`
 * requests completed in the trailing window plus the clock's resolution.
 * Whatever window the server has open started less than a window ago, and a
 * request completes after it arrives, so every request counted in that
 * window is in the trailing span: after the wait the window has room for at
 * least BUDGET - allowance more. (Between suites no request is in flight.)
 */
export function waitMs(records, now, allowance = START_ALLOWANCE) {
  const resolution = records.reduce((m, r) => Math.max(m, resolutionOf(r)), 0);
  const span = WINDOW_MS + resolution;
  let wait = 0;
  for (const times of timesByClient(records.filter((r) => r.completedAt + span > now)).values()) {
    if (times.length <= allowance) continue;
    // The (n - allowance)th oldest request must age out of the span.
    wait = Math.max(wait, times[times.length - allowance - 1] + span - now);
  }
  return Math.max(0, wait);
}

function timesByClient(records) {
  const byClient = new Map();
  for (const r of records) {
    const times = byClient.get(r.client) ?? [];
    times.push(r.completedAt);
    byClient.set(r.client, times);
  }
  for (const times of byClient.values()) times.sort((a, b) => a - b);
  return byClient;
}

/**
 * What one suite may send in any trailing window of its own. The runner
 * starts a suite with at most START_ALLOWANCE requests still in the
 * server's open window, so a suite that keeps to SUITE_BUDGET leaves that
 * window at most START_ALLOWANCE + SUITE_BUDGET (500), a sixth of BUDGET
 * spare for a step larger than SUITE_STEP or a clock that disagrees.
 */
export const SUITE_BUDGET = 400;
/** The most a suite expects to send between two of its pacing points. */
export const SUITE_STEP = 100;
/**
 * The longest a suite waits at one pacing point: one wait is at most a
 * window and a second, so twice that is room for background requests sent
 * while it waited, and no more.
 */
export const SUITE_MAX_WAIT_MS = 2 * (WINDOW_MS + 1000);

/**
 * Whether a request to `url` on the server at `origin` counts in its
 * request window: what varlatchd's router takes (its API, sign-in,
 * enrollment and discovery paths, the CLI downloads and Convex's legacy
 * paths). It errs toward counting: an uncounted request could overrun the
 * window, a counted one only makes the suite wait longer.
 */
export function countsInWindow(url, origin) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.origin !== new URL(origin).origin) return false;
  return /^\/(auth|v1|enroll|\.well-known|convex|cli\/|install\.(sh|ps1)$)/.test(u.pathname);
}

/**
 * A suite's own pacing, for a suite that may send more than one window's
 * share (a browser suite, whose every page load fans out into many API
 * requests). `note()` records a request when it is sent; `waitMs()` is how
 * long to wait, before the next step, until at most budget - step of the
 * suite's requests remain in the trailing window (plus a second for the
 * server's and the suite's clocks); `pace()` waits that long, checks again
 * (requests sent while it waited count too) and waits again until there is
 * room, at most `maxWaitMs` in all. Waiting at every step boundary keeps
 * any window to at most `budget` of the suite's requests while no step
 * sends more than `step`. The limit is never raised: the suite only waits.
 * Times come from a monotonic clock (performance.now), so a wall clock
 * that steps cannot shorten a wait.
 */
export function suitePacer({ budget = SUITE_BUDGET, step = SUITE_STEP, now = () => performance.now(), maxWaitMs = SUITE_MAX_WAIT_MS } = {}) {
  const span = WINDOW_MS + 1000;
  const times = [];
  let total = 0;
  let busiest = 0;
  const trailing = (at) => {
    while (times.length > 0 && times[0] + span <= at) times.shift();
    return times.length;
  };
  const keep = Math.max(budget - step, 0);
  function waitMs() {
    const at = now();
    if (trailing(at) <= keep) return 0;
    // The (n - keep)th oldest must age out of the span.
    return times[times.length - keep - 1] + span - at;
  }
  return {
    note() {
      const at = now();
      total++;
      times.push(at);
      busiest = Math.max(busiest, trailing(at));
    },
    waitMs,
    /**
     * Waits (`sleep(ms)`) until the trailing window has room for a step,
     * checking again after every wait; `onWait(ms)` hears of each wait.
     * Throws when there is still no room after `maxWaitMs`: something keeps
     * sending, and the suite stops rather than overrun the server's window.
     */
    async pace(sleep, onWait = () => {}) {
      const start = now();
      for (;;) {
        const ms = waitMs();
        if (ms <= 0) return;
        const waited = now() - start;
        if (waited + ms > maxWaitMs) {
          throw new Error(
            `request budget: after waiting ${Math.round(waited / 1000)} s this suite still has ${trailing(now())} requests in its last ` +
              `${span / 1000} s, more than the ${keep} it waits for: something keeps sending, so the suite stops ` +
              `rather than overrun the server's window`,
          );
        }
        onWait(ms);
        await sleep(ms);
      }
    },
    /** Requests noted, and the most of them in one trailing window. */
    summary: () => ({ total, busiest }),
  };
}
