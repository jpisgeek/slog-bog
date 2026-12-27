/**
 * The published source must carry no control characters in its string
 * literals: not raw, and not as escapes that produce one. A line feed is the
 * one exception, because every PowerShell script here is line-based.
 *
 * String.raw templates hold their backslashes as text (Windows paths), and
 * regular expressions use escapes such as \b for word boundaries, so a plain
 * text search would misfire. This file tokenizes the source instead and
 * checks what each literal actually produces.
 */
import { assert, assertEquals } from "jsr:@std/assert@1";
import { hasControlChar, SshPublicKey } from "./hyperv.ts";
import { HYPERV_SOURCES } from "./test_source.ts";

type Finding = { line: number; what: string };

const isControl = (c: number) =>
  c !== 0x0a && (c <= 0x1f || (c >= 0x7f && c <= 0x9f));

/** Code point an escape after a backslash produces, or null if harmless. */
function escapeCodePoint(src: string, at: number): number | null {
  const e = src[at];
  const simple: Record<string, number> = {
    "0": 0x00,
    b: 0x08,
    t: 0x09,
    v: 0x0b,
    f: 0x0c,
    r: 0x0d,
  };
  if (e in simple) return simple[e];
  if (e === "x") return parseInt(src.slice(at + 1, at + 3), 16);
  if (e === "u") {
    if (src[at + 1] === "{") {
      return parseInt(src.slice(at + 2, src.indexOf("}", at)), 16);
    }
    return parseInt(src.slice(at + 1, at + 5), 16);
  }
  return null;
}

const REGEX_AFTER = new Set("(,=:[!&|?{};+-*%<>~^".split(""));
const REGEX_AFTER_WORD = new Set([
  "return",
  "typeof",
  "case",
  "do",
  "else",
  "in",
  "of",
  "new",
  "delete",
  "void",
  "throw",
]);

export function scanLiterals(
  src: string,
): { findings: Finding[]; literals: number; regexes: number } {
  const findings: Finding[] = [];
  let literals = 0;
  let regexes = 0;
  const lineAt = (k: number) => src.slice(0, k).split("\n").length;
  const stack: Array<{ tpl: boolean; raw: boolean }> = [];
  let prev = "";
  let i = 0;

  const flag = (k: number, what: string) =>
    findings.push({ line: lineAt(k), what });

  // Reads a template body from i (just past ` or }) to its end or to ${.
  const template = (raw: boolean) => {
    while (i < src.length) {
      const c = src[i];
      if (c === "\\") {
        if (!raw) {
          const cp = escapeCodePoint(src, i + 1);
          if (cp !== null && isControl(cp)) {
            flag(i, `template escape \\${src[i + 1]}`);
          }
        }
        i += 2;
      } else if (c === "`") {
        i++;
        prev = "`";
        return;
      } else if (c === "$" && src[i + 1] === "{") {
        stack.push({ tpl: true, raw });
        i += 2;
        prev = "{";
        return;
      } else i++;
    }
  };

  while (i < src.length) {
    const c = src[i];
    if (c === "/" && src[i + 1] === "/") {
      i = src.indexOf("\n", i);
      if (i < 0) break;
    } else if (c === "/" && src[i + 1] === "*") {
      i = src.indexOf("*/", i + 2) + 2;
    } else if (c === "'" || c === '"') {
      literals++;
      i++;
      while (i < src.length && src[i] !== c) {
        if (src[i] === "\\") {
          const cp = escapeCodePoint(src, i + 1);
          if (cp !== null && isControl(cp)) {
            flag(i, `string escape \\${src[i + 1]}`);
          }
          i += 2;
        } else i++;
      }
      i++;
      prev = c;
    } else if (c === "`") {
      literals++;
      const raw = /String\.raw\s*$/.test(src.slice(Math.max(0, i - 24), i));
      i++;
      template(raw);
    } else if (
      c === "/" && (prev === "" || REGEX_AFTER.has(prev) ||
        REGEX_AFTER_WORD.has(prev))
    ) {
      regexes++;
      let inClass = false;
      i++;
      while (i < src.length) {
        const r = src[i];
        if (r === "\\") {
          const e = src[i + 1];
          const cp = e === "c"
            ? 0
            : (e === "x" || e === "u" || e === "0")
            ? escapeCodePoint(src, i + 1)
            : null;
          if (cp !== null && isControl(cp)) flag(i, `regex escape \\${e}`);
          i += 2;
          continue;
        }
        if (r === "[") inClass = true;
        else if (r === "]") inClass = false;
        else if (r === "/" && !inClass) break;
        i++;
      }
      i++;
      while (/[a-z]/.test(src[i] ?? "")) i++;
      prev = "/re";
    } else if (c === "{") {
      stack.push({ tpl: false, raw: false });
      prev = "{";
      i++;
    } else if (c === "}") {
      const top = stack.pop();
      i++;
      if (top?.tpl) template(top.raw);
      else prev = "}";
    } else if (/[A-Za-z0-9_$]/.test(c)) {
      const m = /^[A-Za-z0-9_$.]+/.exec(src.slice(i))!;
      prev = m[0];
      i += m[0].length;
    } else if (/\s/.test(c)) {
      i++;
    } else {
      prev = c;
      i++;
    }
  }
  return { findings, literals, regexes };
}

const PUBLISHED_TS = [...HYPERV_SOURCES];

Deno.test("published source has no raw control characters except line feed", async () => {
  for (const f of PUBLISHED_TS) {
    const src = await Deno.readTextFile(new URL(`./${f}`, import.meta.url));
    const bad: number[] = [];
    for (let k = 0; k < src.length; k++) {
      if (isControl(src.charCodeAt(k))) bad.push(k);
    }
    assertEquals(bad, [], `${f} holds raw control characters`);
  }
});

Deno.test("published string literals produce no control characters", async () => {
  let literals = 0;
  let regexes = 0;
  for (const f of PUBLISHED_TS) {
    const src = await Deno.readTextFile(new URL(`./${f}`, import.meta.url));
    const scan = scanLiterals(src);
    assertEquals(scan.findings, [], `${f} literals produce control characters`);
    literals += scan.literals;
    regexes += scan.regexes;
  }
  // The tokenizer really walked the files rather than stopping early.
  assert(literals > 500, `only ${literals} literals seen`);
  assert(regexes > 20, `only ${regexes} regular expressions seen`);
});

Deno.test("the literal scanner catches every control-producing form", () => {
  const bad = [
    `"\\0"`,
    `"a\\0b"`,
    `'\\x00'`,
    `"\\x1f"`,
    `"\\x7f"`,
    `"\\u0000"`,
    `"\\u{0}"`,
    `"\\u009f"`,
    `"\\t"`,
    `"\\r"`,
    `"\\b"`,
    `"\\v"`,
    `"\\f"`,
    "`\\0`",
    "`a${x}\\x00`",
    "/[\\u0000]/",
    "/[\\x20-\\x7f]/",
    "/\\x00/",
    "/\\cA/",
    "/\\0/",
  ];
  for (const src of bad) {
    assertEquals(scanLiterals(`const v = ${src};`).findings.length, 1, src);
  }
  const ok = [
    `"a\\nb"`,
    `"C:\\\\bcdboot"`,
    "String.raw`System32\\bcdboot.exe root\\virtualization\\v2`",
    "`line one\nline two`",
    "/\\bword\\b/",
    "/[\\t ]+/",
    `"\\u2028"`,
    `"\\x20"`,
    '`${"\\n"}`',
  ];
  for (const src of ok) {
    assertEquals(scanLiterals(`const v = ${src};`).findings, [], src);
  }
});

Deno.test("hasControlChar matches the C0 and C1 ranges exactly", () => {
  for (const c of [0x00, 0x09, 0x0a, 0x1f, 0x7f, 0x80, 0x9f]) {
    assert(hasControlChar(`a${String.fromCharCode(c)}b`), c.toString(16));
  }
  for (const c of [0x20, 0x7e, 0xa0, 0x2028, 0xfeff]) {
    assert(!hasControlChar(`a${String.fromCharCode(c)}b`), c.toString(16));
  }
});

Deno.test("SSH key validation reads the length prefix without NUL literals", () => {
  const blob = (type: string, prefix: number[]) =>
    btoa(
      String.fromCharCode(...prefix) + type + String.fromCharCode(0, 0, 0, 32) +
        "x".repeat(32),
    );
  const key = (type: string, prefix: number[]) =>
    `${type} ${blob(type, prefix)}`;
  const ed = "ssh-ed25519";
  assert(SshPublicKey.safeParse(key(ed, [0, 0, 0, ed.length])).success);
  // Wrong length, any non-zero high byte, a mismatched embedded type, or a
  // blob that ends right after the type is refused.
  for (
    const prefix of [[0, 0, 0, ed.length + 1], [1, 0, 0, ed.length], [
      0,
      0,
      1,
      ed.length,
    ]]
  ) {
    assert(!SshPublicKey.safeParse(key(ed, prefix)).success, String(prefix));
  }
  const mismatched = `${ed} ${
    btoa(String.fromCharCode(0, 0, 0, 7) + "ssh-rsa" + "x")
  }`;
  assert(!SshPublicKey.safeParse(mismatched).success);
  const bare = `${ed} ${btoa(String.fromCharCode(0, 0, 0, ed.length) + ed)}`;
  assert(!SshPublicKey.safeParse(bare).success);
});

Deno.test("OpenSSH keys require complete fields and no trailing bytes", () => {
  const field = (v: string) =>
    String.fromCharCode(0, 0, v.length >> 8, v.length & 255) + v;
  for (
    const [type, ...parts] of [
      ["ssh-ed25519", "x".repeat(32)],
      ["sk-ssh-ed25519@openssh.com", "x".repeat(32), "ssh:test"],
      ["ssh-rsa", String.fromCharCode(1, 0, 1), "x".repeat(256)],
      ...[256, 384, 521].map(
        (n) => [
          "ecdsa-sha2-nistp" + n,
          "nistp" + n,
          String.fromCharCode(4) + "x".repeat(2 * Math.ceil(n / 8)),
        ],
      ),
    ]
  ) {
    const check = (v: string) =>
      SshPublicKey.safeParse(type + " " + btoa(v)).success;
    const body = [type, ...parts].map(field).join("");
    assert(check(body), type);
    for (
      const bad of [
        body.slice(0, -1),
        body + "x",
        field(type) + field("x"),
        field(type) + String.fromCharCode(255, 255, 255, 255),
      ]
    ) assert(!check(bad), type);
  }
});
