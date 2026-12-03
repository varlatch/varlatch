// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { VarlatchClient, maskServer, maskUserinfo, maskUserinfoInText, refusedHeader } from "../src/index.js";

/**
 * Diagnostics never print credential values: a header value fetch refuses
 * (the credential) is never quoted, and a URL's user name and password are
 * shown as [redacted].
 */

describe("maskUserinfo", () => {
  it("masks what could be a user name and password, and leaves every other text as it is", () => {
    const cases: Record<string, string> = {
      "not a url": "not a url",
      "https://a.example/team": "https://a.example/team",
      "http://127.0.0.1:3000": "http://127.0.0.1:3000",
      "http://u:p@h:1/x@y": "http://[redacted]@h:1/x@y",
      "u:p@h": "[redacted]@h",
      "http://a@b@c?d@e": "http://[redacted]@c?d@e",
      "http://h/path@x": "http://h/path@x",
      "@h": "@h",
      "https://:secret@[::1/v1/me": "https://[redacted]@[::1/v1/me",
      "http:/user:hunter2pass@[::1": "http:/[redacted]@[::1",
      "http:\\\\user:hunter2pass@h/x": "http:\\\\[redacted]@h/x",
      "https:\\user:hunter2pass@h": "https:\\[redacted]@h",
      "http:user:hunter2pass@h": "http:[redacted]@h",
      "http:///user:hunter2pass@h/p@q": "http:///[redacted]@h/p@q",
      "https:/\\/user:hunter2pass@h?x@y": "https:/\\/[redacted]@h?x@y",
      "HTTPS:user:hunter2pass@h": "HTTPS:[redacted]@h",
      "ws:/user:hunter2pass@h": "ws:/[redacted]@h",
      "file:user:hunter2pass@h": "file:[redacted]@h",
      "ht\ttp:/user:hunter2pass@h": "ht\ttp:/[redacted]@h",
      "http:/\n/user:hunter2pass@h": "http:/\n/[redacted]@h",
      "  http:user:hunter2pass@h": "  http:[redacted]@h",
      "http://h\\user:hunter2pass@x/y": "http://[redacted]@x/y",
      "mailto:user:hunter2pass@h": "[redacted]@h",
      "foo:/\n/user:hunter2pass@h": "foo:/\n/[redacted]@h",
      "https://h.example/a@b": "https://h.example/a@b",
    };
    for (const [input, want] of Object.entries(cases)) expect(maskUserinfo(input), JSON.stringify(input)).toBe(want);
  });

  it("leaves no user name or password wherever WHATWG URL parsing finds one", () => {
    const schemes = ["http", "HTTPS", "ws", "wss", "ftp", "file", "foo", " http", "h\ttp"];
    const separators = ["", "/", "//", "///", "\\", "\\\\", "/\\", "\\/", "/\n/", "\t//"];
    const authorities = ["usr:pw9secret@h", "usr:pw9secret@h:8080", ":pw9secret@[::1]", "usr9secret@h", "a@b:pw9secret@h", "usr:pw9secret@[::1"];
    const tails = ["", "/x", "/x@y", "?q@r", "#f@g", "\\p"];
    let checked = 0;
    for (const s of schemes) {
      for (const sep of separators) {
        for (const a of authorities) {
          for (const tail of tails) {
            const text = `${s}:${sep}${a}${tail}`;
            let u: URL;
            try {
              u = new URL(text);
            } catch {
              continue;
            }
            if (u.username === "" && u.password === "") continue;
            checked++;
            const masked = maskUserinfo(text);
            for (const part of [decodeURIComponent(u.username), decodeURIComponent(u.password)]) {
              if (part !== "") expect(masked, JSON.stringify(text)).not.toContain(part);
            }
          }
        }
      }
    }
    expect(checked).toBeGreaterThan(100);
  });

  it("maskUserinfoInText masks every URL in longer text, and nothing else", () => {
    const input = '3:  server = "https://u:p@a@h.example/x@y" # and http://k@h2 or http:/u:p@h3, http:\\\\u:p@h4, HTTP:u:p@h5\n';
    const want = '3:  server = "https://[redacted]@h.example/x@y" # and http://[redacted]@h2 or http:/[redacted]@h3, http:\\\\[redacted]@h4, HTTP:[redacted]@h5\n';
    expect(maskUserinfoInText(input)).toBe(want);
    const plain = 'server = "https://h.example" # mail@example.com';
    expect(maskUserinfoInText(plain)).toBe(plain);
  });

  it("maskUserinfoInText reads text as its former regular expression did, in one pass", () => {
    const former = /(\b(?:https?|wss?|ftp|file):[/\\\t]*|[A-Za-z][A-Za-z0-9+.-]*:\/\t*\/)[^/?#\s"']*@/gi;
    const pieces = [
      "http", "HTTPS", "ws", "wSs", "ftp", "File", "x", "a1", "+", ".", "-", "_", ":", "/", "\\", "\t", "@", "?", "#", " ", '"', "'", "\n",
      "\u00a0", "\u2028", "u:p", "é", "K", "http:", "Ws:\\", "file:\\\t", "x:/", "a+b://", ":/\t/", "//", "u@", "@h", "u:p@",
    ];
    const next = seeded(7);
    const seen = new Set<string>();
    const count = { changed: 0, special: 0, any: 0, tab: 0, backslash: 0 };
    for (let round = 0; round < 20000; round++) {
      let text = "";
      for (let k = next(20); k >= 0; k--) text += pieces[next(pieces.length)];
      seen.add(text);
      const want = text.replace(former, "$1[redacted]@");
      expect(maskUserinfoInText(text), JSON.stringify(text)).toBe(want);
      if (want === text) continue;
      count.changed++;
      for (const [, prefix = ""] of text.matchAll(former)) {
        if (/^(?:https?|wss?|ftp|file):/i.test(prefix)) count.special++;
        else count.any++;
        if (prefix.includes("\t")) count.tab++;
        if (prefix.includes("\\")) count.backslash++;
      }
    }
    // The corpus cannot quietly shrink to a few easy cases: both kinds of
    // scheme, tabs and backslashes among the replacements.
    expect(seen.size).toBeGreaterThan(15_000);
    expect(count.changed).toBeGreaterThan(1_500);
    expect(count.special).toBeGreaterThan(1_000);
    expect(count.any).toBeGreaterThan(500);
    expect(count.tab).toBeGreaterThan(500);
    expect(count.backslash).toBeGreaterThan(500);
    // Long runs, each with an "@" so the whole text is read: the same answer.
    // (Long enough to show it, short enough that code which backtracks
    // fails the scaling test below rather than hanging here.)
    const long: ((n: number) => string)[] = [
      (n) => "@" + "a".repeat(n) + ":",
      (n) => "@a:/" + "\t".repeat(n),
      (n) => "@http:" + "/".repeat(n) + "x",
      (n) => "@" + "x".repeat(n),
      (n) => "@a:/" + "/x".repeat(n / 2),
      (n) => "@" + "http:".repeat(n / 5),
      (n) => "@" + "a".repeat(n) + "://" + "x".repeat(n),
    ];
    for (const make of long) {
      const text = make(10_000);
      expect(maskUserinfoInText(text)).toBe(text);
    }
    const masked = "http://u:p@h ".repeat(50_000);
    expect(maskUserinfoInText(masked)).toBe("http://[redacted]@h ".repeat(50_000));
  });

  it("maskUserinfoInText reads in linear time the runs its former expression backtracked on", { timeout: 120_000 }, () => {
    const quadratic: ((n: number) => string)[] = [
      (n) => "@" + "a".repeat(n) + ":",
      (n) => "@" + "x".repeat(n),
      (n) => "@" + "http:".repeat(n / 5),
      (n) => "@" + "a".repeat(n) + "://" + "x".repeat(n),
    ];
    for (const make of quadratic) {
      expect(growsLinearly((n) => maskUserinfoInText(make(n)), 2_500), make(8)).toBe(true);
    }
  });

  it("maskUserinfoInText gives text without an @ back as it is", () => {
    const text = "https://h.example/" + "a".repeat(1_000_000);
    expect(maskUserinfoInText(text)).toBe(text);
  });

  it("maskServer masks every string in a JSON value", () => {
    expect(maskServer({ a: ["http://u:p@h", 1, null], b: "https://h" })).toEqual({ a: ["http://[redacted]@h", 1, null], b: "https://h" });
  });
});

describe("long runs at the SDK's entry points are read in one pass", () => {
  function recording(server: string, userAgent?: string): { urls: string[]; client: VarlatchClient } {
    const urls: string[] = [];
    const fetchImpl: typeof fetch = async (input) => {
      urls.push(String(input));
      return new Response(JSON.stringify({ name: "varlatch" }));
    };
    return { urls, client: new VarlatchClient({ server, fetch: fetchImpl, ...(userAgent === undefined ? {} : { userAgent }) }) };
  }

  it("the client drops every trailing slash of its server, however many", async () => {
    const { urls, client } = recording("https://v.example" + "/".repeat(200_000));
    await client.meta();
    expect(urls).toEqual(["https://v.example/v1/meta"]);
    const kept = recording("https://v.example/" + "/a".repeat(100_000) + "//");
    await kept.client.meta();
    expect(kept.urls).toEqual(["https://v.example/" + "/a".repeat(100_000) + "/v1/meta"]);
  });

  it("the client reads a long run of slashes inside its server in linear time", { timeout: 60_000 }, () => {
    expect(growsLinearly((n) => new VarlatchClient({ server: "https://v.example" + "/".repeat(n) + "x" }), 2_500)).toBe(true);
  });

  it("a header with long whitespace around it is taken, and one with a NUL inside is refused", async () => {
    const padded = " \t".repeat(100_000) + "agent" + "\t ".repeat(100_000);
    const { urls, client } = recording("https://v.example", padded);
    await client.meta();
    expect(urls).toEqual(["https://v.example/v1/meta"]);
    expect(refusedHeader("User-Agent", padded)).toBeNull();
    const refused = refusedHeader("User-Agent", " \t".repeat(100_000) + "a\0b" + "\t ".repeat(100_000));
    expect(refused?.message).toBe("the User-Agent header contains a character that is not allowed in an HTTP header");
    // Whitespace inside the value stays, and is taken.
    const inner = (n: number): string => "a" + " \t".repeat(n / 2) + "b";
    expect(refusedHeader("User-Agent", inner(10_000))).toBeNull();
    expect(refusedHeader("User-Agent", inner(10_000) + "\n" + inner(10))?.message).toBe(
      "the User-Agent header contains a character that is not allowed in an HTTP header",
    );
  });

  it("a header with a long run of whitespace inside is checked in linear time", { timeout: 60_000 }, () => {
    expect(growsLinearly((n) => refusedHeader("User-Agent", "a" + " \t".repeat(n / 2) + "b"), 2_500)).toBe(true);
  });
});

describe("refused requests never show the credential", () => {
  const secret = "vlt_cli_abcdefghijklmnop";

  async function refusal(client: VarlatchClient): Promise<TypeError> {
    try {
      await client.meta();
    } catch (err) {
      expect(err).toBeInstanceOf(TypeError);
      return err as TypeError;
    }
    throw new Error("the request was not refused");
  }

  it("a token with a line break or a NUL inside, or a character above U+00FF, is refused without quoting it", async () => {
    for (const token of [`${secret}\r\nmore`, `${secret}\nmore`, `${secret}\0more`, `${secret}Ā`]) {
      const err = await refusal(new VarlatchClient({ server: "http://127.0.0.1:9", token }));
      expect(err.message).toBe("the credential contains a character that is not allowed in an HTTP header");
      expect(`${err.message}\n${err.stack ?? ""}`).not.toContain(secret);
    }
  });

  it("another header names itself, without its value", async () => {
    const err = await refusal(new VarlatchClient({ server: "http://127.0.0.1:9", userAgent: `agent\n${secret}` }));
    expect(err.message).toBe("the User-Agent header contains a character that is not allowed in an HTTP header");
  });

  it("a server URL with a user name and password is refused with them masked", async () => {
    const err = await refusal(new VarlatchClient({ server: `http://user:${secret}@127.0.0.1:9`, token: "vlt_cli_x" }));
    expect(err.message).toBe("Request cannot be constructed from a URL that includes credentials: http://[redacted]@127.0.0.1:9/v1/meta");
    expect(`${err.message}\n${err.stack ?? ""}`).not.toContain(secret);
  });

  it("a server URL that does not parse is quoted with its user name and password masked", async () => {
    const err = await refusal(new VarlatchClient({ server: `http://user:${secret}@[::1`, token: "vlt_cli_x" }));
    expect(err.message).toBe("Failed to parse URL from http://[redacted]@[::1/v1/meta");
    expect(`${err.message}\n${err.stack ?? ""}`).not.toContain(secret);
  });

  it("a token with leading or trailing whitespace is still sent, trimmed by fetch as before", async () => {
    let sent: Record<string, string> | undefined;
    const client = new VarlatchClient({
      server: "https://v.example",
      token: " vlt_cli_x \n",
      fetch: async (_input, init) => {
        sent = init?.headers as Record<string, string>;
        return new Response(JSON.stringify({ serverVersion: "1" }));
      },
    });
    await client.meta();
    expect(sent?.Authorization).toBe("Bearer  vlt_cli_x \n");
  });
});

/**
 * Whether run's time grows about linearly with n: the best of five runs at
 * 8n takes at most 20 times the best at n (linear code takes about 8 times,
 * quadratic code about 64), times under a millisecond counted as one. A
 * pause on a busy machine can spoil one measurement, so it is taken up to
 * three times; quadratic code fails all three.
 */
function growsLinearly(run: (n: number) => void, n: number): boolean {
  const best = (size: number): number => {
    let min = Infinity;
    for (let k = 0; k < 5; k++) {
      const start = performance.now();
      run(size);
      min = Math.min(min, performance.now() - start);
    }
    return min;
  };
  run(n);
  for (let attempt = 0; attempt < 3; attempt++) {
    if (best(8 * n) <= 20 * Math.max(best(n), 1)) return true;
  }
  return false;
}

/** mulberry32: a seeded 32-bit generator (the same sequence on every run), giving a whole number below n. */
function seeded(seed: number): (n: number) => number {
  let a = seed >>> 0;
  return (n) => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) % n;
  };
}
