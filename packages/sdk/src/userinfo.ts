// SPDX-License-Identifier: Apache-2.0

/**
 * Diagnostics never print credential values: a URL's user name and password
 * are shown as [redacted], in human output, --json documents and messages
 * alike. A URL without them is shown exactly as it is.
 */

const SPECIAL_SCHEMES = new Set(["http", "https", "ws", "wss", "ftp", "file"]);

const isAlpha = (c: string): boolean => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");

/** Where maskUserinfo looks for a user name and password. */
function authorityStart(text: string): number {
  let i = 0;
  // WHATWG URL parsing trims leading C0 controls and spaces.
  while (i < text.length && text.charCodeAt(i) <= 0x20) i++;
  let j = i;
  if (j < text.length && isAlpha(text[j] as string)) {
    for (j++; j < text.length; j++) {
      const c = text[j] as string;
      if (!(isAlpha(c) || (c >= "0" && c <= "9") || "+.-\t\n\r".includes(c))) break;
    }
    if (text[j] === ":") {
      const scheme = text.slice(i, j).replace(/[\t\n\r]/g, "").toLowerCase();
      if (SPECIAL_SCHEMES.has(scheme)) {
        let k = j + 1;
        while (k < text.length && "/\\\t\n\r".includes(text[k] as string)) k++;
        return k;
      }
    }
  }
  // The first "//", tabs and newlines between the two slashes included.
  for (let k = 0; k < text.length; k++) {
    if (text[k] !== "/") continue;
    let m = k + 1;
    while (m < text.length && "\t\n\r".includes(text[m] as string)) m++;
    if (text[m] === "/") return m + 1;
  }
  return 0;
}

/**
 * Text that may be a URL, with what could be its user name and password
 * replaced by [redacted]. The text may not parse, so this errs towards
 * masking more, following WHATWG URL parsing:
 *
 * - for a special scheme (http, https, ws, wss, ftp, file, in any case),
 *   the authority starts after any run of "/" and "\" (and the tabs and
 *   newlines WHATWG parsing drops) that follows the scheme, none included:
 *   "http:/u:p@h", "http:\\u:p@h", "http:u:p@h" and "http:///u:p@h" all
 *   have u:p as user name and password;
 * - otherwise it starts after the first "//" (tabs and newlines between its
 *   slashes allowed), or at the start of the text.
 *
 * Everything from there to the last "@" before the first "/", "?" or "#" is
 * masked; a backslash does not end it, so a URL that does not parse is
 * masked through it rather than shown.
 */
export function maskUserinfo(text: string): string {
  const start = authorityStart(text);
  const rest = text.slice(start);
  const stop = rest.search(/[/?#]/);
  const authority = stop < 0 ? rest : rest.slice(0, stop);
  const at = authority.lastIndexOf("@");
  if (at <= 0) return text;
  return `${text.slice(0, start)}[redacted]${text.slice(start + at)}`;
}

/** A server value as the CLI shows it: a string through maskUserinfo, and any other JSON value with every string in it masked the same way. */
export function maskServer<T>(value: T): T {
  if (typeof value === "string") return maskUserinfo(value) as T;
  if (Array.isArray(value)) return value.map((v) => maskServer(v)) as T;
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, maskServer(v)])) as T;
  }
  return value;
}

/** Special schemes as maskUserinfoInText finds them, in any case: followed by ":" and any run of "/", "\" and tabs. */
const TEXT_SCHEMES = ["https", "http", "wss", "ws", "ftp", "file"];
/** What ends a user name and password in text (JavaScript's \s is the whitespace). */
const USERINFO_STOP = /[/?#\s"']/;
const SCHEME_CHAR = /[A-Za-z0-9+.-]/;
const WORD_CHAR = /\w/;

/**
 * The last "@" in the run of user name and password characters from a
 * position (up to the next character that ends them), or -1. It keeps the
 * last run it read: asked for positions in increasing order, as
 * maskUserinfoInText asks each of its two, it reads each character once.
 */
class LastAtFrom {
  private from = -1;
  private to = -1;
  private at = -1;

  constructor(private readonly text: string) {}

  get(e: number): number {
    if (e < this.from || e > this.to) {
      this.from = e;
      this.at = -1;
      let i = e;
      for (; i < this.text.length; i++) {
        const c = this.text[i] as string;
        if (USERINFO_STOP.test(c)) break;
        if (c === "@") this.at = i;
      }
      this.to = i;
    }
    return this.at >= e ? this.at : -1;
  }
}

/** Whether text holds keyword at i, ASCII letters in any case. */
function hasKeyword(text: string, i: number, keyword: string): boolean {
  if (i + keyword.length > text.length) return false;
  for (let k = 0; k < keyword.length; k++) {
    const c = text.charCodeAt(i + k);
    if ((c >= 0x41 && c <= 0x5a ? c + 0x20 : c) !== keyword.charCodeAt(k)) return false;
  }
  return true;
}

/**
 * Every URL's user name and password masked, in text that holds URLs among
 * other words (a quoted line of varlatch.toml): a URL's scheme and
 * authority up to its last "@", where the scheme is a special one (at a
 * word's start) followed by any run of "/", "\" and tabs, or any scheme
 * followed by "/", tabs and "/". The text is read left to right, as the
 * global regular expression
 * /(\b(?:https?|wss?|ftp|file):[/\\\t]*|[A-Za-z][A-Za-z0-9+.-]*:\/\t*\/)[^/?#\s"']*@/gi
 * would match it, without its backtracking on long runs, and with a few
 * positions of state rather than any per character.
 */
export function maskUserinfoInText(text: string): string {
  if (!text.includes("@")) return text;
  const n = text.length;
  // After a special scheme, and after any scheme: each asked in increasing order.
  const afterSpecial = new LastAtFrom(text);
  const afterAny = new LastAtFrom(text);
  // The last run of scheme characters read, [schemeFrom, schemeTo), and
  // the last "scheme:/\t*/" looked at: its colon, and where it ends (-1: it is not one).
  let schemeFrom = -1;
  let schemeTo = -1;
  let anyColon = -1;
  let anyEnd = -1;
  let out = "";
  let from = 0;
  let s = 0;
  while (s < n) {
    let prefixEnd = -1;
    let at = -1;
    // A special scheme at a word's start.
    if (s === 0 || !WORD_CHAR.test(text[s - 1] as string)) {
      for (const scheme of TEXT_SCHEMES) {
        if (hasKeyword(text, s, scheme) && text[s + scheme.length] === ":") {
          let e = s + scheme.length + 1;
          while (e < n && (text[e] === "/" || text[e] === "\\" || text[e] === "\t")) e++;
          at = afterSpecial.get(e);
          if (at >= 0) prefixEnd = e;
          break;
        }
      }
    }
    // Any scheme, then "/", tabs and "/".
    if (prefixEnd < 0 && isAlpha(text[s] as string)) {
      if (s + 1 < schemeFrom || s + 1 > schemeTo) {
        schemeFrom = schemeTo = s + 1;
        while (schemeTo < n && SCHEME_CHAR.test(text[schemeTo] as string)) schemeTo++;
      }
      if (schemeTo !== anyColon) {
        anyColon = schemeTo;
        anyEnd = -1;
        if (text[anyColon] === ":" && text[anyColon + 1] === "/") {
          let slash = anyColon + 2;
          while (slash < n && text[slash] === "\t") slash++;
          if (text[slash] === "/") anyEnd = slash + 1;
        }
      }
      if (anyEnd >= 0) {
        at = afterAny.get(anyEnd);
        if (at >= 0) prefixEnd = anyEnd;
      }
    }
    if (prefixEnd < 0) {
      s++;
      continue;
    }
    out += text.slice(from, prefixEnd) + "[redacted]@";
    from = s = at + 1;
  }
  return out + text.slice(from);
}

/** value without the HTTP whitespace (space, tab, CR, LF) at either end, in one pass. */
function trimHttpWhitespace(value: string): string {
  const http = (c: number): boolean => c === 0x20 || c === 0x09 || c === 0x0d || c === 0x0a;
  let start = 0;
  let end = value.length;
  while (start < end && http(value.charCodeAt(start))) start++;
  while (end > start && http(value.charCodeAt(end - 1))) end--;
  return value.slice(start, end);
}

/**
 * The refusal of a header value fetch would refuse (it must be a ByteString
 * with no NUL, CR or LF once its leading and trailing HTTP whitespace is
 * removed), naming the header but never showing its value; null when fetch
 * takes it.
 */
export function refusedHeader(name: string, value: string): TypeError | null {
  let ok = true;
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) > 0xff) {
      ok = false;
      break;
    }
  }
  if (ok && /[\0\r\n]/.test(trimHttpWhitespace(value))) ok = false;
  if (ok) return null;
  return new TypeError(
    name.toLowerCase() === "authorization"
      ? "the credential contains a character that is not allowed in an HTTP header"
      : `the ${name} header contains a character that is not allowed in an HTTP header`,
  );
}

/**
 * fetch's own refusals of a URL, before it connects, with the URL shown
 * without its user name and password; null when fetch takes it.
 */
export function refusedUrl(url: string): TypeError | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return new TypeError(`Failed to parse URL from ${maskUserinfo(url)}`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    parsed.username = "";
    parsed.password = "";
    const shown = parsed.href.replace(/^([^:]+:\/\/)/, "$1[redacted]@");
    return new TypeError(`Request cannot be constructed from a URL that includes credentials: ${shown}`);
  }
  return null;
}
