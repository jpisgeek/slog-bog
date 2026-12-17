/**
 * Screening for text that came from a host or out of the datastore.
 *
 * Shared by the `@jpisgeek/mise` model, which screens what it writes, and by
 * the `@jpisgeek/mise/toolchain` report, which screens what it reads. Moved
 * out of mise.ts unchanged so the report can use it without importing the
 * model.
 *
 * @module
 */

/**
 * The longest a single remote value may be.
 *
 * The output cap stops a host filling memory; it did not stop one putting a
 * four-megabyte tool name into a resource field and its tags, because only
 * the readable half of the resource NAME was capped. A value longer than this
 * is not a tool name, a version or a path -- filesystem paths top out around
 * 4096 bytes on Linux and the rest are far shorter -- so it is refused rather
 * than truncated. Truncating would store a different string under the same
 * identity and call it the measurement.
 */
export const MAX_VALUE_CHARS = 4096;

/** Control, format, surrogate and line/paragraph separator characters. */
export const UNSAFE_TEXT_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;

/** Escape unsafe characters (and the backslash) so remote text is printable and the mapping stays injective. */
export function printableRemoteText(value: string): string {
  let printable = "";
  // Iterate by code point, not code unit: charCodeAt(0) on an astral
  // character returns its high surrogate, which is not the character.
  for (const char of value) {
    if (UNSAFE_TEXT_RE.test(char)) {
      const cp = char.codePointAt(0) ?? 0;
      printable += `\\u${cp.toString(16).padStart(4, "0")}`;
    } else if (char === "\\") {
      // The escape has to escape its own introducer or it is not injective,
      // and this one is used to build resource NAMES. A tool whose name
      // contains a real newline and a tool literally named "\\u000a" both
      // rendered as the same string, so they shared a resource name and an
      // identity hash: one silently overwrote the other, and the datastore
      // reported one tool where there were two. Doubling the backslash makes
      // the mapping reversible, so distinct inputs stay distinct.
      printable += "\\\\";
    } else {
      printable += char;
    }
  }
  return printable;
}

const str = (v: unknown): string | null =>
  typeof v === "string" && v !== "" && v.length <= MAX_VALUE_CHARS
    ? printableRemoteText(v)
    : null;

/**
 * Values that must never be persisted, however they arrive.
 *
 * These strings come off a remote host and are written into resource data and
 * into resource NAMES, both of which are durable and readable. A tool source
 * path or install path can legitimately be a URL, and a URL can legitimately
 * carry userinfo or a token in its query -- at which point publishing it is
 * publishing a credential.
 */
/**
 * The names a credential is written down under, with an optional prefix.
 *
 * The prefix alternative is the point: `\b(token)` does not match inside
 * GITHUB_TOKEN, because underscore is a word character, so every
 * environment-variable-shaped name walked past the rule that was supposed to
 * catch it. Shared between the field filter and the free-text one so the two
 * cannot drift apart again, which they already did once.
 */
export const CREDENTIAL_KEYWORDS =
  "(?:[A-Za-z0-9]+[_-])*(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|secret|password|passwd|passphrase|pwd|credential|client[_-]?secret|session|session[_-]?id|sessionid|cookie|set[_-]?cookie|auth|pat|sig|signature)(?:[_-][A-Za-z0-9]+)*";

export const CREDENTIAL_SHAPES: RegExp[] = [
  // Auth material inline. This required twelve characters and knew only
  // about bearer, while the free-text filter had already been widened to
  // every scheme and no minimum -- so the stricter rule guarded error prose
  // and the looser one guarded the fields that are actually published. What
  // follows an auth scheme is a credential however short it is, and Basic
  // is the one most likely to appear in a source URL.
  // The negative lookahead is for the free-text path, which replaces the
  // credential with this placeholder before the whole-string check runs.
  // Without it the check matches its own output and throws away the
  // surrounding sentence, which is the part worth keeping.
  /\b(?:bearer|basic|digest|negotiate|authorization)\s+(?!\[withheld\])\S+/i,
  // A private key body. Matched on BEGIN and PRIVATE KEY separately rather
  // than as one run of text, because the previous single pattern missed a
  // header whose internal spacing had been changed or wrapped.
  /-----BEGIN[\s\S]{0,40}PRIVATE\s*KEY/i,
  // A secret-looking assignment anywhere, not only after a URL separator.
  // The previous form required ? & or # in front, so a bare `token=...` in
  // a path or an error sentence passed untouched.
  // The keyword may carry a prefix. `\b(token)` does not match inside
  // GITHUB_TOKEN, because underscore is a word character, so every
  // environment-variable-shaped name -- the commonest way a secret is
  // actually written down -- walked past this rule untouched.
  new RegExp(
    `\\b${CREDENTIAL_KEYWORDS}["']?\\s*[=:]\\s*(?!\\[withheld\\])\\S`,
    "i",
  ),
  // Established token prefixes do not require mixed case or digits.
  /(?:^|[^A-Za-z0-9])(?:gh[pousr]_|github_pat_|xox[baprs]-|sk-(?:proj-|ant-)?|glpat-)[A-Za-z0-9_-]{16,}/,
  /(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}/,
  /AIza[A-Za-z0-9_-]{35}/,
  /AGE-SECRET-KEY-1[0-9A-Z]{16,}/i,
];

/** Scan token runs once rather than rescanning every suffix with lookaheads. */
export function hasOpaqueCredential(value: string): boolean {
  for (const m of value.matchAll(/[A-Za-z0-9_-]{40,}/g)) {
    if (/[a-z]/.test(m[0]) && /[A-Z]/.test(m[0]) && /[0-9]/.test(m[0])) {
      return true;
    }
  }
  return false;
}

/**
 * Anything that looks like it could be a URL, anywhere in the value.
 *
 * This was anchored at the start, so a URL wrapped in punctuation or sitting
 * inside a longer string -- `(https://u@host/x)`, or a source field that
 * names a path and then a URL -- never reached the URL rule at all. It is
 * unanchored now and the match is extracted before parsing, so the rule
 * applies wherever the URL happens to be.
 *
 * Deliberately loose: the cost of testing something that is not a URL is one
 * failed parse, and the cost of missing one is publishing a credential.
 */
const URLISH_RE =
  /(?:[a-z][a-z0-9+.-]*:[/\\]{2}|(?:https?|ftp|file):|[/\\]{2})[^\s]+/gi;

/**
 * Locations that carry userinfo without a scheme in front of them.
 *
 * The URL rule only ever saw `scheme://`, and two extremely ordinary forms
 * are not written that way. scp-style git remotes -- `user@host:path`, which
 * is how most git sources are actually written and so how a mise tool source
 * is likely to arrive -- and scheme-relative URLs, `//user@host/path`. Both
 * put an account name, and sometimes a password, in front of a private
 * hostname, and both went into stored data untouched while the README said
 * credential-bearing URLs are withheld.
 *
 * Matched by shape rather than parsed, because neither form is something
 * `new URL()` will accept.
 */
const USERINFO_NO_SCHEME: RegExp[] = [
  // Do not guess the hostname grammar: SSH aliases, Unicode hostnames and
  // scoped bracketed addresses all carry userinfo. Require a colon-path so
  // an ordinary email address is not mistaken for an scp location.
  /[^\s@]+@[^\s@]+:[^\s]/,
  /\/\/[^\s@]*@[^\s/]+/,
];

/**
 * Does this URL carry anything beyond the location of a thing?
 *
 * The previous version matched two regexes: userinfo in its user-and-password
 * form, and a query parameter whose NAME was on a list. Both are the wrong
 * shape of test. A username with no password is still an account name; a
 * signing parameter nobody thought to list still signs; and a list of secret
 * parameter names is a list that is wrong the moment a registry invents a new
 * one. So the rule is inverted: a source or install URL legitimately needs a
 * scheme, a host and a path, and nothing else. Any username, any password,
 * any query, any fragment means this is not just a location, and a value that
 * is not just a location does not get persisted.
 */
function urlCarriesMoreThanLocation(value: string): boolean {
  let u: URL;
  try {
    // WHATWG special schemes accept backslashes and even absent slashes;
    // screen those forms too rather than only conventional scheme:// URLs.
    u = new URL(/^[\/\\]{2}/.test(value) ? `https:${value}` : value);
  } catch {
    // Fail closed. This returned false -- "carries nothing extra" -- which
    // meant anything URL-shaped that would not parse skipped the check
    // entirely. `https://user:pass@` has no host, so it does not parse, and
    // it went into stored data with its credentials intact while the README
    // said credential-bearing URLs are withheld. A value that announces
    // itself as a URL and then cannot be read as one is not a value this
    // model can vouch for, so it is treated as carrying more than a
    // location. Only strings matched by URLISH_RE reach here, so an
    // ordinary path or version is unaffected.
    return true;
  }
  return u.username !== "" || u.password !== "" ||
    u.search !== "" || u.hash !== "";
}

/**
 * A remote string that is safe to persist, or null.
 *
 * Omits rather than redacts. A redacted value invites the reader to believe
 * the rest of the field is intact, and a partially-scrubbed URL is still a
 * hostname and a path. Absence is honest and the resource schema already
 * allows null for every one of these fields.
 */
export function safeRemoteString(v: unknown): string | null {
  const s = str(v);
  if (s === null) return null;
  // Every URL-shaped run in the value, not just one anchored at the start.
  // Trailing punctuation is trimmed before parsing so `(https://u@h/x)`
  // is judged as the URL it contains rather than failing to parse and
  // passing.
  for (const m of s.matchAll(URLISH_RE)) {
    const candidate = m[0].replace(/[)\]}>.,;'"]+$/, "");
    if (urlCarriesMoreThanLocation(candidate)) return null;
  }
  // The schemeless forms, which new URL() will not parse and the rule above
  // therefore never saw.
  for (const re of USERINFO_NO_SCHEME) if (re.test(s)) return null;
  for (const re of CREDENTIAL_SHAPES) if (re.test(s)) return null;
  if (hasOpaqueCredential(s)) return null;
  return s;
}
