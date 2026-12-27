/**
 * Text rules shared by every Hyper-V type: names, bounded remote text,
 * Windows paths, PowerShell quoting and resource IDs.
 */
import { z } from "npm:zod@4";

/**
 * How to reach the host. `host` and `sshUser` are required and deliberately have
 * no defaults: a default address is a way to act on the wrong machine, and on
 * Windows the login account is frequently not the fleet's usual one. Source
 * both from a vault expression so no machine identity lands in a tracked file.
 */
/**
 * A hostname, IPv4 literal, or bracketed IPv6 literal -- and nothing else.
 *
 * This string becomes half of an ssh destination argument, so the shapes it
 * must refuse are not hypothetical. `user@evil` in the host smuggles a second
 * userinfo section and ssh honours the LAST one, silently redirecting the
 * connection. A leading `-` is read by ssh as an option rather than a
 * destination. Whitespace and control characters split or truncate the
 * argument. None of these need a shell to be dangerous; ssh's own parser is
 * enough.
 */
export const HOSTLIKE =
  /^(?:\[[0-9A-Fa-f:.]+\]|[0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?(?:\.[0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?)*)$/;

/**
 * A login name. Deliberately narrower than what Windows will accept: the
 * point is to refuse `-oProxyCommand=...` and anything carrying `@`, a space,
 * or a control character, not to model every legal account name. A host whose
 * account does not fit this can be reached by an ssh_config Host block.
 */
export const USERLIKE = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/;

/**
 * True if the text holds a C0 or C1 control character (U+0000-U+001F,
 * U+007F-U+009F). Checked by code point so the source carries no control
 * characters or control escapes of its own.
 */
export function hasControlChar(text: string): boolean {
  for (let k = 0; k < text.length; k++) {
    const c = text.charCodeAt(k);
    if (c <= 0x1f || (c >= 0x7f && c <= 0x9f)) return true;
  }
  return false;
}

/**
 * A name that identifies exactly ONE object on the host.
 *
 * PowerShell's `-Name` parameters accept WILDCARDS. `Remove-VM -Name *`
 * selects every machine, and quoting does not help: the string is a perfectly
 * well-formed argument, it just means "all of them". This is what made the
 * confirmation guards insufficient rather than merely thin -- `confirmName`
 * equalling `vmName` is satisfied by passing `*` twice, and the model would
 * have confirmed the caller's intent to destroy the entire host.
 *
 * The refused set is wider than ASCII controls, and each addition earns its
 * place. C1 controls (U+0080-U+009F) are controls that survive a naive ASCII
 * check. U+2028 and U+2029 are line and paragraph separators, so a name
 * carrying one can forge an extra line in a log and make a record appear to
 * say something it does not. The bidi and zero-width family
 * (U+200B-U+200F, U+202A-U+202E, U+2066-U+2069, U+FEFF) can reorder or hide
 * text on display, so what an operator reads before confirming a deletion is
 * not what the string actually is -- which matters most in exactly the place
 * this model asks a human to compare two names.
 *
 * Control characters are refused for one more reason.
 * Resource IDs are digested over parts joined by NUL, so a name allowed to
 * contain NUL could shift the boundary and make two different names produce
 * one ID -- the exact collision the digest exists to prevent.
 */
export const SafeName = z
  .string()
  .min(1)
  .max(128)
  // The backtick is refused too: it is the wildcard escape, so 'a`b' given to
  // a -Name parameter matches a VM named "ab". With all four wildcard
  // characters and the escape gone, Hyper-V's -Name match is a plain
  // case-insensitive comparison, the same as -eq.
  .refine((v) => !/[*?\[\]`]/.test(v), {
    message:
      "name must not contain PowerShell wildcards (* ? [ ]) or the backtick " +
      "escape: they select a different or more than one object, and a " +
      "confirmation that repeats a wildcard confirms nothing",
  })
  .refine((v) => !hasControlChar(v), {
    message: "name must not contain control characters",
  })
  .refine((v) => !/[\u2028\u2029]/.test(v), {
    message: "name must not contain line or paragraph separators",
  })
  .refine(
    (v) => !/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(v),
    {
      message:
        "name must not contain zero-width or direction-formatting characters",
    },
  )
  .refine((v) => v.trim() === v && v.trim() !== "", {
    message: "name must not be blank or padded with whitespace",
  })
  .refine(
    (v) => {
      // Iterating a string yields whole code points, so any surrogate still
      // visible here is UNPAIRED. TextEncoder maps every one of them to the
      // same replacement character before hashing, and slugPart drops them
      // all -- so two different malformed names would produce one identical
      // resource ID, which is exactly the collision the digest exists to
      // prevent.
      for (const ch of v) {
        const cp = ch.codePointAt(0)!;
        if (cp >= 0xd800 && cp <= 0xdfff) return false;
      }
      return true;
    },
    { message: "name must not contain unpaired surrogate code units" },
  );

/**
 * A remote string that will be STORED but is not an identifier: status text,
 * a checkpoint type, a filesystem path. It cannot be held to SafeName -- a
 * path contains separators and a status contains spaces -- but it can be
 * bounded. Unbounded and unscreened, a broken or hostile host could write
 * control text or arbitrary bulk into a resource, and in one case into a
 * datastore TAG, which is a queryable index rather than an opaque blob.
 */
export const RemoteText = (max: number) =>
  z
    .string()
    .max(max)
    .refine((v) => !hasControlChar(v) && !/[\u2028\u2029]/.test(v), {
      message: "value must not contain control or line-separator characters",
    })
    // The same families SafeName refuses. They were added there and not here,
    // which left the gap open on the class of strings that is actually
    // remote-controlled -- including the queryable state tag. Bidi and
    // zero-width characters reorder or hide displayed text; unpaired
    // surrogates survive as replacement characters and make distinct values
    // look identical.
    .refine(
      (v) => !/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(v),
      {
        message:
          "value must not contain zero-width or direction-formatting characters",
      },
    )
    .refine((v) => {
      for (const ch of v) {
        const cp = ch.codePointAt(0)!;
        if (cp >= 0xd800 && cp <= 0xdfff) return false;
      }
      return true;
    }, { message: "value must not contain unpaired surrogate code units" });

/**
 * A physical measurement from the host: finite, and inside the range the
 * hardware could actually produce.
 *
 * `z.number()` alone accepts -99999999 seconds of uptime and 1e308 bytes of
 * memory -- both schema-valid, both nonsense, both written straight into a
 * resource. zod does reject Infinity, so that vector was already closed, but
 * "large finite absurdity" was not. The bounds are deliberately generous
 * (roughly a petabyte of RAM, a century of uptime, 4096 processors): they are
 * there to catch a broken or hostile response, not to predict hardware.
 *
 * This file already had `num()` for exactly this purpose, with a comment
 * explaining the failure it prevents -- and it was never called from the
 * production path. A guard that exists and is not wired up is worse than one
 * that was never written, because reading the file suggests the problem is
 * handled.
 */
export const Measure = (min: number, max: number) =>
  z.number().finite().min(min).max(max);

/** Drive-absolute Windows filesystem path. */
export const WindowsPath = RemoteText(240).refine(
  (path) =>
    /^[A-Za-z]:\\/.test(path) &&
    path.slice(3).split("\\").every((part) =>
      !!part && !/[\/:"<>|*?]/.test(part) && part.trim() === part &&
      !part.endsWith(".") &&
      !/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part)
    ),
  "expected a drive-absolute Windows path without traversal or device names",
);

/** An OpenSSH public key with a matching wire-format type. */
export const SshPublicKey = z.string().max(16384).refine((key) => {
  const fields =
    /^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|ssh-rsa) ([A-Za-z0-9+/]+={0,2})(?: [A-Za-z0-9@._+:= -]+)?$/
      .exec(key);
  if (!fields || fields[0] !== key) return false;
  try {
    const bytes = atob(fields[2]);
    if (btoa(bytes) !== fields[2]) return false;
    let pos = 0;
    const field = () => {
      if (pos + 4 > bytes.length) throw new Error();
      let size = 0;
      for (let i = 0; i < 4; i++) size = size * 256 + bytes.charCodeAt(pos++);
      const start = pos;
      pos += size;
      if (pos > bytes.length) throw new Error();
      return bytes.slice(start, pos);
    };
    const type = field();
    if (type !== fields[1]) return false;
    if (type === "ssh-rsa") {
      // Canonical positive mpints, with a sign byte only when required.
      const positive = (x: string) =>
        x.charCodeAt(0) < 128 &&
        (x.charCodeAt(0) !== 0 || x.charCodeAt(1) >= 128);
      const e = field(), n = field();
      if (
        !positive(e) || !positive(n) || e.length > 9 ||
        n.length - Number(n.charCodeAt(0) === 0) < 128
      ) return false;
    } else if (type.startsWith("ecdsa-")) {
      const curve = field(), point = field();
      if (
        curve !== type.slice(11) || point.charCodeAt(0) !== 4 ||
        point.length !== 1 + 2 * Math.ceil(Number(curve.slice(5)) / 8)
      ) return false;
    } else {
      if (field().length !== 32) return false;
      if (type.startsWith("sk-")) {
        const application = field();
        if (
          !application.startsWith("ssh:") ||
          application.includes(String.fromCharCode(0))
        ) return false;
      }
    }
    return pos === bytes.length;
  } catch {
    return false;
  }
}, "expected an OpenSSH public key without options");

/** Windows setup password. */
export const AdminPassword = RemoteText(127).refine(
  (value) => value.length >= 14,
  "password must contain at least 14 characters",
).meta({ sensitive: true });
export const AuthorizedKeys = z.array(SshPublicKey).max(16).refine(
  (keys) => new Set(keys.map((key) => key.split(" ")[1])).size === keys.length,
  "authorized keys must be unique",
);

export const VhdxPath = WindowsPath.refine((path) => /\.vhdx$/i.test(path));
export const DeleteDiskPath = WindowsPath.refine((path) =>
  /\.a?vhdx$/i.test(path)
);

/**
 * Collapse an untrusted remote name into something safe to put in a resource
 * ID, and say how much was lost.
 *
 * VM, checkpoint, and switch names come from the host and are chosen by
 * whoever runs it. They can hold spaces, slashes, unicode, or nothing at all.
 * A raw name in an ID is two problems: characters a datastore may not accept,
 * and -- worse -- ambiguity, because `a-b` and `a` + `b` collapse to the same
 * string once you join with a dash.
 */
export function slugPart(raw: string): string {
  return raw
    // NFC first, for the READABLE part only: "café" with a combining accent
    // and with a precomposed one read the same, so they slug the same. The
    // digest (frameParts) keeps the raw forms apart, because Windows treats
    // them as two different names.
    .normalize("NFC")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || "unnamed";
}

/**
 * The separator between ID parts. Two dashes is unambiguous because
 * `slugPart` collapses every run of non-alphanumerics to a SINGLE dash, so a
 * doubled dash cannot occur inside a part and can only ever be the join.
 */
export const PART_SEP = "--";

/**
 * Build a resource ID that is scoped, collision-free, and readable.
 *
 * Three properties, each load-bearing. It is SCOPED by the CONFIGURED target
 * -- the address and port this model was pointed at -- so the same VM name on
 * two Hyper-V hosts does not overwrite one record with the other. Scoping by
 * the name the host REPORTS was the first attempt and is not sound: two
 * machines can answer to the same hostname (a rebuild, a clone, a naming
 * collision across sites), and then their VMs share IDs and silently
 * overwrite each other. The configured address is the thing the operator
 * actually distinguished when they wrote the model down. It is COLLISION-FREE because
 * the trailing digest is taken over the original parts with a delimiter that
 * cannot appear in them, so two different names cannot produce one ID even
 * after slugging flattens them. And it stays READABLE, because the slugs are
 * kept in front of the digest.
 */
export async function resourceId(
  target: string,
  kind: string,
  ...parts: string[]
): Promise<string> {
  const scoped = [target, ...parts];
  return [kind, ...scoped.map(slugPart)].join(PART_SEP) + "-" +
    await sha256Hex(frameParts(scoped));
}

/**
 * Frame parts so no input can forge a boundary, without using a byte that
 * inputs might contain.
 *
 * The first attempt joined with NUL, which is unambiguous only while every
 * part is guaranteed NUL-free. Caller-supplied names are, because `SafeName`
 * refuses control characters -- but names DISCOVERED on the host arrive from
 * PowerShell and were never held to that rule, so the guarantee did not
 * actually cover the inputs it needed to. Length-prefixing removes the
 * question: `["ab","c"]` frames as `2:ab1:c`, `["a","bc"]` as `1:a2:bc`, and
 * no choice of contents makes those collide, because the lengths are read
 * before the content rather than inferred from a delimiter inside it.
 *
 * It also takes a control character out of the published source, which the
 * identifier scan and any reader are entitled to be suspicious of.
 */
/**
 * Find the checkpoints a name would select ON THE HOST.
 *
 * PowerShell's `-Name` is CASE-INSENSITIVE. Comparing with `===` in
 * JavaScript therefore asked a different question from the one the host would
 * answer: a VM already holding "Nightly" passed a uniqueness precheck for
 * "nightly", and the subsequent Checkpoint-VM or Remove-VMSnapshot acted on
 * whichever one it matched. Ask the question the host will ask.
 */
/**
 * A name folded as the host's Test-SameName compares it: .NET's ordinal
 * ignore-case uppercases one UTF-16 code unit at a time. A unit whose
 * uppercase is more than one unit (U+00DF) is kept as it is, as .NET keeps
 * it. JavaScript's toLowerCase is not this rule: it maps U+0130 to two units,
 * so it called names equal that the host keeps apart.
 */
export function foldName(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const u = s[i].toUpperCase();
    out += u.length === 1 ? u : s[i];
  }
  return out;
}

/** Two names are one name by the host's rule (Test-SameName). */
export function sameName(a: string, b: string): boolean {
  return foldName(a) === foldName(b);
}

/**
 * Fold a Windows path's case for identity, one UTF-16 code unit at a time.
 * Windows compares names by uppercasing each code unit, so C:\X and c:\x are
 * one file. A whole-string toLowerCase is not the same rule: it turns U+0130
 * into two code units (i + U+0307), so two different files shared one ID. A
 * unit is folded only when its lowercase is one unit with the same uppercase;
 * otherwise it is kept. Two paths fold alike only if each unit has the same
 * uppercase, as Windows decides, and every ordinary path folds as before.
 */
export function foldWindowsPath(p: string): string {
  let out = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    const l = c.toLowerCase();
    out += l.length === 1 && l.toUpperCase() === c.toUpperCase() ? l : c;
  }
  return out;
}

export function frameParts(parts: string[]): string {
  // The raw code units, NOT normalised. Windows keeps "café" with a
  // precomposed é and "café" with e + U+0301 as two different files (and two
  // different VM names), so normalising here gave two real objects one ID
  // and one record overwrote the other. Only the readable slug is normalised;
  // the digest keeps them apart. Well-formed text is required: UTF-8 maps
  // every lone surrogate to one replacement character, which would merge
  // distinct parts again. (SafeName and RemoteText already refuse them.)
  return parts.map((p) => {
    if (!p.isWellFormed()) {
      throw new Error("a resource ID part is not well-formed text");
    }
    return `${p.length}:${p}`;
  }).join("");
}

/**
 * The stable identity of the connection this model was pointed at: user, host
 * and port.
 *
 * Host and port because two Hyper-V endpoints can live behind one address.
 * The USER because two accounts on one host do not see the same thing --
 * Hyper-V shows an unprivileged account a subset -- so two configurations
 * differing only by account expose different inventories and must not
 * overwrite each other's records.
 */
export function targetKey(
  g: { host: string; sshUser: string; port: number },
): string {
  return `${g.sshUser}@${g.host}:${g.port}`;
}

/** Hex SHA-256 via Web Crypto, so no dependency is added for one hash. */
export async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Every character PowerShell's tokenizer treats as a single quote: the ASCII
 * apostrophe and U+2018, U+2019, U+201A and U+201B. Any of them ends a
 * single-quoted string, so each must be escaped, not only the apostrophe.
 */
export const PS_SINGLE_QUOTES = /['\u2018\u2019\u201a\u201b]/g;

/**
 * Single-quote a value for PowerShell. Doubling a quote character is the
 * escape inside a single-quoted string, as PowerShell's own
 * EscapeSingleQuotedStringContent does for all five: the tokenizer keeps the
 * second of a pair, so doubling the same character keeps the value. Single-
 * quoted strings do not interpolate, so a VM name containing $( ) cannot
 * become code. SafeName allows these characters in names, so the escape is
 * what keeps a name from ending the string early.
 */
export function psQuote(v: string): string {
  return "'" + v.replace(PS_SINGLE_QUOTES, "$&$&") + "'";
}

/**
 * The one rule for comparing text in PowerShell. -eq, -ceq, -in, -like,
 * switch and the rest compare linguistically: they can call two different
 * strings equal (an ignorable character such as a soft hyphen, an
 * expansion such as ss and U+00DF). These helpers compare code units
 * ordinally. A null on either side is never equal. A unit test fails on any
 * other text comparison in the generated scripts (hyperv_ps_rules_test.ts).
 */
export const PsText = String.raw`
function Test-SameText($a, $b) {
  if ($null -eq $a -or $null -eq $b) { return $false }
  return [string]::Equals([string]$a, [string]$b, [StringComparison]::Ordinal)
}
function Test-SameName($a, $b) {
  # Ignoring case one code unit at a time, as Windows and Hyper-V compare names.
  if ($null -eq $a -or $null -eq $b) { return $false }
  return [string]::Equals([string]$a, [string]$b, [StringComparison]::OrdinalIgnoreCase)
}
function Test-TextIn($a, $list) {
  foreach ($x in @($list)) { if (Test-SameText $a $x) { return $true } }
  return $false
}
`;
