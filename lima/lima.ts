/**
 * Dedicated Linux VMs on macOS, driven through Lima.
 *
 * One model instance owns one Lima instance in one explicitly chosen Lima
 * home. The model renders the complete VM configuration itself, from pinned
 * inputs, rather than inheriting Lima's default template: no host home mount,
 * no SSH agent or X11 forwarding, no host public keys copied in, no proxy
 * environment propagated, and every guest port ignored unless it is listed.
 *
 * The rules the whole model is built around:
 *
 * - Ownership is a marker this model wrote, bound to its own identity, to a
 *   random create ID that it put into the instance's own lima.yaml, and to
 *   the instance directory's inode. A Lima instance that merely shares the
 *   name, or is a clone, is unmanaged, and nothing here will start, stop,
 *   reconfigure, or delete it.
 * - Drift is reported, never repaired. A plan whose hash differs from the one
 *   the instance was created with says `replacement-required` and stops.
 * - Nothing is deleted on a failure path. A create that dies half-way leaves
 *   what it made, with diagnostics, for a person to look at.
 * - `destroy` is its own door, with its own arguments, and it refuses a
 *   running instance, a wrong name, and a missing preservation decision.
 *
 * Process execution is argv only, with a scrubbed environment: LIMA_HOME, a
 * fixed PATH, and HOME. Output is capped, control characters are escaped
 * before anything reaches a resource or a log line, and no environment,
 * private key, or full argument vector is ever persisted.
 */
import os from "node:os";
import { z } from "npm:zod@4";

// ---------------------------------------------------------------------------
// Input rules
// ---------------------------------------------------------------------------

/** Absolute path made only of characters that cannot alter an argv element. */
const SAFE_ABS_PATH = /^\/[A-Za-z0-9._@/-]*$/;
/** A bare command name or a safe absolute path. */
const SAFE_BIN_PATH = /^[A-Za-z0-9._/-]+$/;
/** `limactl` exactly, wherever it lives. Nothing else runs under this model. */
const LIMACTL_BASENAME = /(?:^|\/)limactl$/;
/** Lima's own rule for instance names is looser; this one is deliberately tight. */
const INSTANCE_NAME = /^[a-z][a-z0-9-]{0,31}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const SIZE = /^[1-9][0-9]{0,3}GiB$/;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const LOOPBACK =
  /^127(?:\.(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])){3}$/;

/** Output cap per stream. Lima's largest legitimate answer is kilobytes. */
const MAX_OUTPUT_BYTES = 2 * 1024 * 1024;
/** `limactl list` prints the whole configuration of every VM in the home. */
const MAX_LIST_BYTES = 16 * 1024 * 1024;
/** So that the list of a VM that was created can always be read again. */
const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_DETAIL_CHARS = 200;

/**
 * Host roots a mount may never sit at or under. The list is about what the
 * guest must not be handed, not about what the operator is allowed to type:
 * the home directory (keychains, ssh keys, the controller vault), the
 * system tree, external and network volumes, and the temp trees where other
 * processes leave sockets.
 */
export function deniedMountRoots(home: string | undefined): string[] {
  const roots = [
    "/",
    "/Volumes",
    "/private",
    "/System",
    "/Library",
    "/etc",
    "/var",
    "/dev",
    "/tmp",
  ];
  // Whatever its characters are: a home that is left out would be mountable.
  const own = home?.replace(/\/+$/, "");
  if (own) roots.push(own);
  return roots;
}

/**
 * Is the path this root, or below it? Without regard to case, because the disk
 * of a Mac normally ignores it. Every comparison of two places goes here.
 */
function isWithin(path: string, root: string): boolean {
  return `${path}/`.toLowerCase().startsWith(`${root}/`.toLowerCase());
}

/** The user's home itself, or Lima's default home or a place in it. */
function isDefaultHome(path: string, home: string, limaDefault: string) {
  return (isWithin(path, home) && isWithin(home, path)) ||
    isWithin(path, limaDefault);
}

/** True when a mount location sits at or under a denied host root, or names a credential directory. */
export function mountIsDenied(
  location: string,
  home: string | undefined,
): boolean {
  for (const root of deniedMountRoots(home)) {
    if (root === "/") {
      if (location === "/") return true;
      continue;
    }
    if (isWithin(location, root) || isWithin(root, location)) return true;
  }
  return /\/\.(ssh|swamp|gnupg|aws|config)(\/|$)/i.test(location);
}

function canonicalPath(p: string): boolean {
  return SAFE_ABS_PATH.test(p) && p !== "/" &&
    p.split("/").slice(1).every((part) =>
      part !== "" && part !== "." && part !== ".."
    );
}

const ImageSchema = z.object({
  location: z.string().url().refine((u) => {
    const parsed = new URL(u);
    // Query/fragment tokens and userinfo must never reach persistent config.
    return parsed.protocol === "https:" && !parsed.username &&
      !parsed.password &&
      !parsed.search && !parsed.hash && !u.includes("?") && !u.includes("#");
  }, {
    message: "image must be credential-free HTTPS without query or fragment",
  }),
  arch: z.enum(["aarch64", "x86_64"]),
  digest: z.string().regex(DIGEST, "digest must be sha256:<64 hex>"),
}).strict();

const MountSchema = z.object({
  location: z.string().regex(
    SAFE_ABS_PATH,
    "mount location must be a safe absolute path",
  )
    .refine(
      (p) => canonicalPath(p),
      {
        message: "mount location must be normalized",
      },
    )
    .refine((p) => !mountIsDenied(p, Deno.env.get("HOME")), {
      message:
        "mount location is under a denied host root (home, system, volumes, temp)",
    }),
  writable: z.boolean().default(false),
}).strict();

const PortForwardSchema = z.object({
  guestPort: z.number().int().min(1).max(65535),
  hostPort: z.number().int().min(1024).max(65535),
  hostIP: z.string().regex(LOOPBACK, "hostIP must be a loopback address")
    .default("127.0.0.1"),
}).strict();

const ProvisionSchema = z.object({
  mode: z.enum(["system", "user", "boot"]),
  file: z.string().regex(
    SAFE_ABS_PATH,
    "provision file must be a safe absolute path",
  ),
  sha256: z.string().regex(HEX64, "sha256 must be 64 hex characters"),
}).strict();

/** Operator inputs for one instance: identity, home, approved limactl, pinned image, sizes, and explicit mounts, forwards, and provisioning. */
const GlobalArgsObjectSchema = z.object({
  name: z.string().regex(
    INSTANCE_NAME,
    "name: lowercase letter first, then [a-z0-9-], max 32",
  )
    .describe("Lima instance name; also the ownership key"),
  limaHome: z.string().regex(
    SAFE_ABS_PATH,
    "limaHome must be a safe absolute path",
  )
    .refine((p) => canonicalPath(p), {
      message: "limaHome must be a normalized directory",
    })
    .describe(
      "Dedicated LIMA_HOME for this instance; never the default ~/.lima",
    ),
  limactlPath: z.string().regex(SAFE_BIN_PATH).regex(
    LIMACTL_BASENAME,
    "limactlPath must name limactl",
  )
    .default("limactl"),
  limaVersion: z.string().regex(VERSION).describe(
    "Exact approved limactl version, e.g. 2.2.0",
  ),
  arch: z.enum(["aarch64", "x86_64"]).default("aarch64"),
  vmType: z.literal("vz").default("vz").describe(
    "v1 supports the Virtualization.framework backend only",
  ),
  image: ImageSchema.describe("Pinned guest image; the digest is mandatory"),
  cpus: z.number().int().min(1).max(64),
  memory: z.string().regex(SIZE, "memory like 8GiB"),
  disk: z.string().regex(SIZE, "disk like 40GiB"),
  mounts: z.array(MountSchema).max(8).default([]),
  portForwards: z.array(PortForwardSchema).max(16).default([]),
  provision: z.array(ProvisionSchema).max(8).default([])
    .describe(
      "Reviewed credential-free provisioning scripts; full bodies persist in config artifacts",
    ),
  sshLocalPort: z.number().int().refine(
    (n) => n === 0 || (n >= 1024 && n <= 65535),
    {
      message: "sshLocalPort is 0 (random) or 1024-65535",
    },
  ).default(0),
  startTimeoutSec: z.number().int().min(30).max(3600).default(600),
  commandTimeoutSec: z.number().int().min(5).max(600).default(120),
  lockStaleSec: z.number().int().min(60).max(86400).default(1800).describe(
    "Deprecated compatibility input; lock age never permits takeover. OS locks release on process exit.",
  ),
}).strict();

/** Full validation stays at every method/check boundary; Swamp needs a partial-able structural schema. */
export const GlobalArgsSchema = GlobalArgsObjectSchema
  .refine((g) => {
    const home = Deno.env.get("HOME");
    return !home || !isDefaultHome(g.limaHome, home, `${home}/.lima`);
  }, {
    message: "limaHome must be dedicated, not HOME or the default Lima home",
  })
  .refine((g) => g.image.arch === g.arch, {
    message: "image.arch must equal arch",
  })
  .refine(
    (g) =>
      new Set(g.portForwards.map((p) => p.hostPort)).size ===
        g.portForwards.length,
    {
      message: "hostPort values must be unique",
    },
  )
  .refine(
    (g) => new Set(g.mounts.map((m) => m.location)).size === g.mounts.length,
    {
      message: "mount locations must be unique",
    },
  );

/** Parsed and defaulted global arguments. */
export type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

// ---------------------------------------------------------------------------
// Text hygiene
// ---------------------------------------------------------------------------

/**
 * Escape control, format, and separator characters so process output can be
 * stored and logged without a terminal or a reader acting on it.
 */
export function safeText(value: string, max = MAX_DETAIL_CHARS): string {
  const escaped = value.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,
    (c) => "\\u" + c.codePointAt(0)!.toString(16).padStart(4, "0"),
  );
  return escaped.length > max ? escaped.slice(0, max) + "…" : escaped;
}

/** Does safeText cut this value? */
function isShortened(value: string, max = MAX_DETAIL_CHARS): boolean {
  return safeText(value, Infinity).length > max;
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/** A rendered Lima configuration document, as plain JSON. */
export type Rendered = Record<string, unknown>;

/**
 * Canonical JSON: keys sorted at every level, no whitespace. Two renders of
 * the same inputs hash the same; a change anywhere hashes differently.
 */
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") {
    const o = value as Record<string, unknown>;
    return "{" + Object.keys(o).sort().map((k) =>
      JSON.stringify(k) + ":" + canonical(o[k])
    ).join(",") + "}";
  }
  return JSON.stringify(value);
}

/** Hex SHA-256 of a UTF-8 string; the config hash is this over the canonical render. */
export async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return Array.from(new Uint8Array(digest)).map((b) =>
    b.toString(16).padStart(2, "0")
  ).join("");
}

/**
 * The complete Lima configuration. Everything Lima would otherwise inherit
 * from its default template is stated here, so the rendered document is the
 * whole truth of what the guest gets.
 */
export function renderTemplate(g: GlobalArgs, scripts: string[]): Rendered {
  if (scripts.length !== g.provision.length) {
    throw new Error("one script body per provision entry");
  }
  const explicit = g.portForwards.map((p) => ({
    guestIP: "127.0.0.1",
    guestPort: p.guestPort,
    hostIP: p.hostIP,
    hostPort: p.hostPort,
    proto: "tcp",
  }));
  const rendered: Rendered = {
    minimumLimaVersion: "2.0.0",
    vmType: g.vmType,
    os: "Linux",
    arch: g.arch,
    images: [{
      location: g.image.location,
      arch: g.image.arch,
      digest: g.image.digest,
    }],
    cpus: g.cpus,
    memory: g.memory,
    disk: g.disk,
    mounts: g.mounts.map((m) => ({
      location: m.location,
      writable: m.writable,
    })),
    mountInotify: false,
    containerd: { system: false, user: false },
    ssh: {
      localPort: g.sshLocalPort,
      loadDotSSHPubKeys: false,
      forwardAgent: false,
      forwardX11: false,
      forwardX11Trusted: false,
    },
    // Explicit forwards first; the final rule swallows every other guest port.
    // guestIP must be 0.0.0.0: with Lima's default, 127.0.0.1, the rule skips
    // guest services on 0.0.0.0 or [::] and Lima forwards them to the Mac.
    portForwards: [...explicit, {
      guestIP: "0.0.0.0",
      guestIPMustBeZero: false,
      guestPortRange: [1, 65535],
      proto: "any",
      ignore: true,
    }],
    hostResolver: { enabled: true, ipv6: false },
    propagateProxyEnv: false,
    upgradePackages: false,
    plain: false,
    nestedVirtualization: false,
    rosetta: { enabled: false, binfmt: false },
    provision: g.provision.map((p, i) => ({
      mode: p.mode,
      script: scripts[i],
    })),
  };
  if (g.mounts.length > 0) rendered.mountType = "virtiofs";
  return rendered;
}

/** Read each provisioning script and refuse any whose content hash moved. */
export async function loadProvisionScripts(g: GlobalArgs): Promise<string[]> {
  const out: string[] = [];
  for (const p of g.provision) {
    let text: string;
    try {
      text = await Deno.readTextFile(p.file);
    } catch {
      throw new Error(`provision script is unreadable: ${p.file}`);
    }
    const actual = await sha256Hex(text);
    if (actual !== p.sha256) {
      throw new Error(
        `provision script hash mismatch for ${p.file}: reviewed ${p.sha256}, found ${actual}`,
      );
    }
    if (text.includes("{{")) {
      throw new Error(
        `provision script contains "{{", which Lima reads as a template and can change: ${p.file}`,
      );
    }
    out.push(text);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Process execution
// ---------------------------------------------------------------------------

/** Outcome of one limactl invocation: stdout on success, a bounded classification otherwise. */
export type RunResult =
  | { ok: true; stdout: string; stderr: string }
  | {
    ok: false;
    kind: "notfound" | "timed-out" | "failed";
    code: number;
    detail: string;
  };

type CappedText = { text: string; cut: boolean };

async function readCapped(
  stream: ReadableStream<Uint8Array>,
  cap: number,
  onOverflow: () => void,
  signal: AbortSignal,
): Promise<CappedText> {
  const reader = stream.getReader();
  // A descendant can inherit a pipe even after limactl exits. Do not let that
  // pipe keep a cancelled call (and its mutation lock) alive indefinitely.
  const cancel = () => {
    void reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", cancel, { once: true });
  if (signal.aborted) cancel();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let cut = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > cap) {
        chunks.push(value.subarray(0, cap - total));
        cut = true;
        onOverflow();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    await reader.cancel().catch(() => {});
  }
  const buf = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let at = 0;
  for (const c of chunks) {
    buf.set(c, at);
    at += c.byteLength;
  }
  return { text: new TextDecoder().decode(buf), cut };
}

/** The only environment the child ever sees. */
export function childEnv(g: GlobalArgs): Record<string, string> {
  return {
    LIMA_HOME: g.limaHome,
    HOME: Deno.env.get("HOME") ?? "/",
    PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
    LANG: "C.UTF-8",
  };
}

/** The argv every invocation gets: TUI off, then the subcommand. */
export function limactlArgs(sub: string[]): string[] {
  return ["--tty=false", ...sub];
}

/** Known causes of a failure, by what limactl or ssh prints for them. */
const CAUSES: [RegExp, string][] = [
  [/unexpected HTTP status/, "the image server refused the download"],
  [/expected digest .* got/, "the image does not have the approved digest"],
  [/no such host|dial tcp/, "the image server cannot be reached"],
  [/no space left on device/, "no space left on the disk"],
  [/address already in use/, "a host port is already in use"],
  [/UNIX_PATH_MAX/, "the Lima home path is too long for sockets"],
  [/Permission denied/, "permission denied"],
  [/Connection (refused|reset|timed out)/, "no SSH connection to the guest"],
];

/**
 * Why a command failed, in this model's own words. limactl can quote any
 * configuration value in its messages, so its text is never passed on.
 */
export function failureCause(output: string): string {
  const last = output.trimEnd().split("\n").at(-1) ?? "";
  return CAUSES.find(([text]) => text.test(last))?.[1] ??
    "cause not recognized; its text is withheld because it can quote configuration values, so run limactl by hand to read it";
}

/** Run one limactl subcommand with argv only, a scrubbed environment, capped output, and a deadline. */
export async function runLimactl(
  g: GlobalArgs,
  sub: string[],
  signal: AbortSignal,
  timeoutSec = g.commandTimeoutSec,
): Promise<RunResult> {
  signal.throwIfAborted();
  const deadline = new AbortController();
  const termination = AbortSignal.any([signal, deadline.signal]);
  const timer = setTimeout(
    () => deadline.abort(new Error("deadline")),
    timeoutSec * 1000,
  );
  // swamp-quality-ignore deno-command: limactl is the only interface to Lima; the program must be named limactl, it gets an argument list without a host shell, and time and output are bounded
  const cmd = new Deno.Command(g.limactlPath, {
    args: limactlArgs(sub),
    env: childEnv(g),
    clearEnv: true,
    stdin: "null",
    stdout: "piped",
    stderr: "piped",
  });
  try {
    const child = cmd.spawn();
    let escalation: ReturnType<typeof setTimeout> | undefined;
    let killed = false;
    const kill = () => {
      if (killed) return;
      killed = true;
      try {
        child.kill("SIGKILL");
      } catch { /* already gone */ }
    };
    const terminate = () => {
      try {
        child.kill("SIGTERM");
      } catch { /* already gone; inherited pipes still need cancelling */ }
      // Give the owned process a short cleanup window, then enforce the stop.
      // Await its status below before letting a mutation release its lock.
      escalation = setTimeout(kill, 250);
    };
    termination.addEventListener("abort", terminate, { once: true });
    if (termination.aborted) terminate();
    try {
      // A stream that breaks ends the child too, and all three are awaited:
      // nothing may return, and release a lock, while limactl still runs.
      const read = async (stream: ReadableStream<Uint8Array>, cap: number) => {
        try {
          return await readCapped(stream, cap, kill, termination);
        } catch (e) {
          kill();
          throw e;
        }
      };
      const ends = await Promise.allSettled([
        read(
          child.stdout,
          sub[0] === "list" ? MAX_LIST_BYTES : MAX_OUTPUT_BYTES,
        ),
        read(child.stderr, MAX_OUTPUT_BYTES),
        child.status,
      ]);
      for (const end of ends) if (end.status === "rejected") throw end.reason;
      const [stdout, stderr, status] = ends.map((end) =>
        (end as PromiseFulfilledResult<unknown>).value
      ) as [CappedText, CappedText, Deno.CommandStatus];
      signal.throwIfAborted();
      if (deadline.signal.aborted) {
        return {
          ok: false,
          kind: "timed-out",
          code: -1,
          detail: `no answer within ${timeoutSec}s`,
        };
      }
      // Not by the exit code: a limactl that had already ended with 0 cannot be
      // killed any more, and its cut output must not count as an answer.
      if (stdout.cut || stderr.cut) {
        return {
          ok: false,
          kind: "failed",
          code: status.code,
          detail: "it printed more than this model reads",
        };
      }
      if (!status.success) {
        return {
          ok: false,
          kind: "failed",
          code: status.code,
          detail: failureCause(stderr.text.trim() || stdout.text.trim()),
        };
      }
      return { ok: true, stdout: stdout.text, stderr: stderr.text };
    } finally {
      clearTimeout(escalation);
      termination.removeEventListener("abort", terminate);
    }
  } catch (e) {
    signal.throwIfAborted();
    if (deadline.signal.aborted) {
      return {
        ok: false,
        kind: "timed-out",
        code: -1,
        detail: `no answer within ${timeoutSec}s`,
      };
    }
    if (e instanceof Deno.errors.NotFound) {
      return {
        ok: false,
        kind: "notfound",
        code: 127,
        detail: "limactl not found",
      };
    }
    return {
      ok: false,
      kind: "failed",
      code: -1,
      // The kind of error only: its text can hold a path of any length.
      detail: `limactl could not be run or read (${(e as Error).name})`,
    };
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Lima output parsing
// ---------------------------------------------------------------------------

/**
 * Consumed host facts; unrelated Lima metadata is discarded. The official
 * binaries print "v2.3.1", Homebrew's prints "2.3.1": one leading v is dropped.
 */
export const LimaInfoSchema = z.object({
  version: z.string().transform((v) => v.replace(/^v(?=[0-9])/, "")),
  limaHome: z.string(),
  vmTypes: z.array(z.string()),
});

/**
 * The facts this model uses from one `limactl list` entry. Other facts are
 * dropped, but `config` is kept whole: compareConfig looks at every key in it.
 */
export const LimaInstanceSchema = z.object({
  name: z.string(),
  status: z.string(),
  dir: z.string(),
  vmType: z.string().optional(),
  arch: z.string().optional(),
  cpus: z.number().nonnegative().optional(),
  memory: z.number().nonnegative().optional(),
  disk: z.number().nonnegative().optional(),
  sshLocalPort: z.number().int().optional(),
  limaVersion: z.string().optional(),
  /** Lima leaves the list out when it has no error. */
  errors: z.array(z.string()).optional(),
  config: z.unknown().optional(),
});

/** A parsed `limactl list` entry. */
export type LimaInstance = z.infer<typeof LimaInstanceSchema>;

/** Names the field that could not be read, never its value. */
function unreadable(error: z.ZodError): string {
  const issue = error.issues[0];
  const field = issue.path.map(String).join(".") || "(whole answer)";
  const want = "expected" in issue ? `expected ${issue.expected}` : issue.code;
  return safeText(`cannot read field ${field}: ${want}`);
}

/** Read `limactl info`, or say what could not be read. */
export function parseInfo(
  stdout: string,
): { info: z.infer<typeof LimaInfoSchema> } | { problem: string } {
  let raw: unknown;
  try {
    raw = JSON.parse(stdout);
  } catch {
    return { problem: "the answer is not a JSON document" };
  }
  const parsed = LimaInfoSchema.safeParse(raw);
  return parsed.success
    ? { info: parsed.data }
    : { problem: unreadable(parsed.error) };
}

/**
 * Read `limactl list --json`: one object per line or, in other versions, one
 * array. Only the entry with our name is read in full; of the others only the
 * name. An answer that cannot be read is never treated as an empty home. No
 * text at all is an empty home: limactl then prints only a warning, to stderr,
 * and ends with 0. A VM that it cannot read is in the list, as "Broken".
 */
export function parseList(
  stdout: string,
  name: string,
): { count: number; instance: LimaInstance | null } | { problem: string } {
  const text = stdout.trim();
  let raw: unknown[];
  try {
    const whole = text === "" ? [] : JSON.parse(text);
    raw = Array.isArray(whole) ? whole : [whole];
  } catch {
    try {
      raw = text.split("\n").filter((l) => l.trim() !== "").map((l) =>
        JSON.parse(l)
      );
    } catch {
      return { problem: "the answer is not JSON" };
    }
  }
  const ours: unknown[] = [];
  for (const entry of raw) {
    const named = z.object({ name: z.string() }).safeParse(entry);
    if (!named.success) return { problem: unreadable(named.error) };
    if (named.data.name === name) ours.push(entry);
  }
  if (ours.length > 1) return { problem: "two instances have our name" };
  if (ours.length === 0) return { count: raw.length, instance: null };
  const parsed = LimaInstanceSchema.safeParse(ours[0]);
  return parsed.success
    ? { count: raw.length, instance: parsed.data }
    : { problem: unreadable(parsed.error) };
}

// ---------------------------------------------------------------------------
// Configuration comparison
// ---------------------------------------------------------------------------

/** What one place of the printed configuration must be. */
type Expected =
  | string
  | number
  | boolean
  | Expected[]
  | ((value: unknown) => boolean)
  | Shape;

/** Keys that Lima must print, and keys that must fit only when printed. */
class Shape {
  constructor(
    readonly required: Record<string, Expected>,
    readonly whenPrinted: Record<string, Expected> = {},
  ) {}
}

/** Paths of configuration fields, by what they mean for this model. */
export type ConfigFindings = {
  /** Different from the approved render, missing, or unknown and not off. */
  blocking: string[];
  /** Unknown to this model and off. Not checked: off can also mean that a protection is off. */
  unknown: string[];
  /** A name in the lists was shortened. */
  shortened: boolean;
};

const MAX_FINDINGS = 50;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** false, null, "", [] and {}, and an object that holds only false, null, [] or {}. */
function isOff(value: unknown): boolean {
  const empty = (v: unknown) =>
    v === false || v === null || (Array.isArray(v) && v.length === 0) ||
    (isObject(v) && Object.keys(v).length === 0);
  return value === "" || empty(value) ||
    (isObject(value) && Object.values(value).every(empty));
}

function walk(
  value: unknown,
  want: Expected,
  path: string,
  out: ConfigFindings,
): void {
  if (want instanceof Shape) {
    if (!isObject(value)) {
      out.blocking.push(`${path || "config"} (not an object)`);
      return;
    }
    const at = (key: string) => {
      const shown = safeText(key, 64);
      if (isShortened(key, 64)) out.shortened = true;
      return path ? `${path}.${shown}` : shown;
    };
    for (const [key, w] of Object.entries(want.required)) {
      if (Object.hasOwn(value, key)) walk(value[key], w, at(key), out);
      // Lima leaves an empty list out.
      else if (!(Array.isArray(w) && w.length === 0)) {
        out.blocking.push(`${at(key)} (missing)`);
      }
    }
    for (const key of Object.keys(value)) {
      if (Object.hasOwn(want.required, key)) continue;
      if (Object.hasOwn(want.whenPrinted, key)) {
        walk(value[key], want.whenPrinted[key], at(key), out);
      } else if (isOff(value[key])) out.unknown.push(at(key));
      else out.blocking.push(`${at(key)} (unknown field)`);
    }
    return;
  }
  if (Array.isArray(want)) {
    const list = value ?? [];
    if (!Array.isArray(list) || list.length !== want.length) {
      out.blocking.push(`${path} (differs)`);
      return;
    }
    want.forEach((w, i) => walk(list[i], w, `${path}[${i}]`, out));
    return;
  }
  const fits = typeof want === "function" ? want(value) : value === want;
  if (!fits) out.blocking.push(`${path} (differs)`);
}

/** The guest account Lima derives from the host user (LimaUser in Lima's pkg/osutil). */
function guestAccount(): { name: string; uid: number } {
  const { username, uid } = os.userInfo();
  const usable = /^[a-z_][a-z0-9_-]*$/.test(username) && username !== "admin";
  return { name: usable ? username : "lima", uid };
}

/**
 * Lima puts the zone unquoted into the guest's cloud-init file, so it must be
 * a real zone name, not just text.
 */
function isTimeZone(value: unknown): boolean {
  if (value === "") return true;
  if (
    typeof value !== "string" || !/^[A-Za-z][A-Za-z0-9_+/-]{0,63}$/.test(value)
  ) return false;
  try {
    new Intl.DateTimeFormat("en", { timeZone: value });
    return true;
  } catch {
    return false;
  }
}

/** The approved render as Lima 2.2 and 2.3 print it: with Lima's own defaults filled in. */
function expectedConfig(g: GlobalArgs, scripts: string[]): Shape {
  // deno-lint-ignore no-explicit-any -- the render is this file's own plain JSON
  const r = renderTemplate(g, scripts) as Record<string, any>;
  const exact = (o: Record<string, Expected>) => new Shape(o);
  const optional = (o: Record<string, Expected>) => new Shape({}, o);
  const user = guestAccount();
  return new Shape({
    ...r,
    images: r.images.map(exact),
    // The archives are used only when system or user is on.
    containerd: new Shape(r.containerd, { archives: Array.isArray }),
    // sshfs and 9p belong to other backends; mountType must equal virtiofs.
    mounts: r.mounts.map((m: { location: string; writable: boolean }) =>
      new Shape({ ...m }, {
        mountPoint: m.location,
        sshfs: isObject,
        "9p": isObject,
      })
    ),
    ssh: exact(r.ssh),
    portForwards: r.portForwards.map((
      p: Record<string, Expected> & { guestPort?: number; hostPort?: number },
    ) =>
      p.guestPort === undefined || p.hostPort === undefined
        ? new Shape(p, { hostIP: "127.0.0.1", hostPortRange: [1, 65535] })
        : new Shape(p, {
          guestIPMustBeZero: false,
          guestPortRange: [p.guestPort, p.guestPort],
          hostPortRange: [p.hostPort, p.hostPort],
        })
    ),
    hostResolver: exact(r.hostResolver),
    rosetta: exact(r.rosetta),
    provision: r.provision.map(exact),
    user: new Shape({
      name: user.name,
      uid: user.uid,
      home: (v) =>
        v === `/home/${user.name}.guest` || v === `/home/${user.name}.linux`,
    }, {
      comment: (v) => typeof v === "string",
      shell: "/bin/bash",
      passwordlessSudo: true,
    }),
  }, {
    mountType: "virtiofs",
    firmware: optional({ legacyBIOS: false }),
    audio: optional({ device: "", interface: "", microphone: false }),
    video: optional({ display: "none" }),
    guestInstallPrefix: "/usr/local",
    networkOpts: optional({ hostLoopback: true }),
    caCerts: optional({ removeDefaults: false }),
    timezone: isTimeZone,
    tpm: false,
  });
}

/**
 * Compare the configuration that Lima prints with the approved render, field
 * by field. Only field paths leave this function, never values.
 */
export function compareConfig(
  g: GlobalArgs,
  scripts: string[],
  config: unknown,
): ConfigFindings {
  const out: ConfigFindings = { blocking: [], unknown: [], shortened: false };
  if (config === undefined) {
    out.blocking.push("(observed configuration unavailable)");
  } else walk(config, expectedConfig(g, scripts), "", out);
  return out;
}

/** A bounded list for records and messages. */
function listed(paths: string[]): string[] {
  return paths.length <= MAX_FINDINGS ? paths : [
    ...paths.slice(0, MAX_FINDINGS),
    `(${paths.length - MAX_FINDINGS} more)`,
  ];
}

/** Does a record of these findings leave something out? */
function isCut(found: ConfigFindings): boolean {
  return found.shortened || found.blocking.length > MAX_FINDINGS ||
    found.unknown.length > MAX_FINDINGS;
}

// ---------------------------------------------------------------------------
// Ownership and locking
// ---------------------------------------------------------------------------

/** Normalize current runtime identities and legacy markers; unknown shapes fail closed. */
const ModelTypeSchema = z.union([
  z.string().min(1),
  z.object({ raw: z.string().optional(), normalized: z.string().min(1) })
    .strict().transform((type) => type.normalized),
]);

/** The ownership record written at create and required to match before any mutation. */
export const MarkerSchema = z.object({
  modelType: ModelTypeSchema,
  modelId: z.string(),
  definitionId: z.string(),
  name: z.string(),
  limaHome: z.string(),
  instanceDir: z.string(),
  /** Written before create, and into the template as its last line. */
  createId: z.string().uuid(),
  /** Inode of the instance directory; null until create has settled. */
  instanceInode: z.number().int().nullable(),
  configHash: z.string().regex(HEX64),
  imageDigest: z.string(),
  createdAt: z.string(),
}).strict();
/** A parsed ownership marker. */
export type Marker = z.infer<typeof MarkerSchema>;

/** Directory inside the Lima home that holds markers and locks. */
export function ownedDir(g: GlobalArgs): string {
  return `${g.limaHome}/.swamp-owned`;
}
/** Path of this instance's ownership marker. */
export function markerPath(g: GlobalArgs): string {
  return `${ownedDir(g)}/${g.name}.json`;
}
/** Where Lima keeps this instance. */
export function instanceDir(g: GlobalArgs): string {
  return `${g.limaHome}/${g.name}`;
}
/** Path of this instance's lock file. */
export function lockPath(g: GlobalArgs): string {
  return `${ownedDir(g)}/${g.name}.lock`;
}

/** Read the marker: absent, valid, or malformed, each reported distinctly. */
export async function readMarker(
  g: GlobalArgs,
): Promise<Marker | null | "malformed"> {
  let text: string;
  try {
    text = await Deno.readTextFile(markerPath(g));
  } catch (e) {
    if (e instanceof Deno.errors.NotFound) return null;
    return "malformed";
  }
  try {
    const parsed = MarkerSchema.safeParse(JSON.parse(text));
    return parsed.success ? parsed.data : "malformed";
  } catch {
    return "malformed";
  }
}

type Identity = { modelType: string; modelId: string; definitionId: string };

const CREATE_ID_LINE = "# swamp-create-id: ";

/** What an instance directory says about its origin. */
export type DirIdentity = { createId: string; inode: number };

/**
 * The create ID at the end of the instance's own lima.yaml, and the inode of
 * its directory. A clone copies the first but never the second. Null when
 * either is not there or cannot be read.
 */
export async function readDirIdentity(
  g: GlobalArgs,
): Promise<DirIdentity | null> {
  try {
    const dir = await Deno.lstat(instanceDir(g));
    if (!dir.isDirectory || dir.ino === null) return null;
    const text = await Deno.readTextFile(`${instanceDir(g)}/lima.yaml`);
    const last = text.trimEnd().split("\n").at(-1) ?? "";
    return last.startsWith(CREATE_ID_LINE)
      ? { createId: last.slice(CREATE_ID_LINE.length), inode: dir.ino }
      : null;
  } catch {
    return null;
  }
}

/** Written by this model instance, for this home and name. */
function markerIsOurs(
  marker: Marker | null | "malformed",
  g: GlobalArgs,
  id: Identity,
): marker is Marker {
  return marker !== null && marker !== "malformed" &&
    marker.modelType === id.modelType && marker.modelId === id.modelId &&
    marker.definitionId === id.definitionId && marker.name === g.name &&
    marker.limaHome === g.limaHome && marker.instanceDir === instanceDir(g);
}

/**
 * Owned means: marker present, written by this model instance, for this
 * home and name, pointing at the directory Lima reports, and that directory
 * is the very one our create made. Any one of those failing makes the
 * instance unmanaged, not "probably ours".
 */
export function ownership(
  marker: Marker | null | "malformed",
  inst: LimaInstance | null,
  dir: DirIdentity | null,
  g: GlobalArgs,
  id: Identity,
): "missing" | "unmanaged" | "owned" | "orphan-marker" | "unknown" {
  if (!inst) {
    if (marker === "malformed") return "unknown";
    return marker ? "orphan-marker" : "missing";
  }
  return markerIsOurs(marker, g, id) && marker.instanceDir === inst.dir &&
      dir !== null && dir.createId === marker.createId &&
      dir.inode === marker.instanceInode
    ? "owned"
    : "unmanaged";
}

async function writeMarker(g: GlobalArgs, marker: Marker): Promise<void> {
  const tmp = `${markerPath(g)}.tmp`;
  try {
    await Deno.writeTextFile(tmp, JSON.stringify(marker, null, 2) + "\n", {
      mode: 0o600,
    });
    await Deno.rename(tmp, markerPath(g));
  } catch (e) {
    await Deno.remove(tmp).catch(() => {});
    throw e;
  }
}

/**
 * After limactl create, whatever its end: bind the marker to the directory it
 * made, or drop the marker when no directory is there. Reads files only, so it
 * also works after a cancel. "unproven": a directory without our create ID.
 */
async function settleMarker(
  g: GlobalArgs,
  marker: Marker,
): Promise<"ours" | "gone" | "unproven"> {
  const dir = await readDirIdentity(g);
  if (dir?.createId === marker.createId) {
    await writeMarker(g, { ...marker, instanceInode: dir.inode });
    return "ours";
  }
  try {
    await Deno.lstat(instanceDir(g));
    return "unproven";
  } catch (e) {
    if (!(e instanceof Deno.errors.NotFound)) return "unproven";
    await Deno.remove(markerPath(g));
    return "gone";
  }
}

/**
 * Persistent lock inode with a nonblocking OS advisory lock. Closing the handle
 * (including process exit) releases exclusion; elapsed time never steals it.
 * Legacy create-only lock files are refused, not automatically deleted.
 */
export async function acquireLock(
  g: GlobalArgs,
  method: string,
  _log: Logger,
): Promise<() => Promise<void>> {
  await Deno.mkdir(ownedDir(g), { recursive: true, mode: 0o700 });
  const path = lockPath(g);
  let file: Deno.FsFile;
  try {
    file = await Deno.open(path, {
      read: true,
      write: true,
      createNew: true,
      mode: 0o600,
    });
  } catch (e) {
    if (!(e instanceof Deno.errors.AlreadyExists)) throw e;
    let protocol: unknown;
    try {
      protocol = JSON.parse(await Deno.readTextFile(path)).protocol;
    } catch {
      /* Missing or partially written metadata is never proof of a free lock. */
    }
    if (protocol !== "os-lock-v1") {
      throw new Error("legacy or unreadable lock; inspect before retrying");
    }
    file = await Deno.open(path, { read: true, write: true });
  }
  try {
    if (!await file.tryLock(true)) {
      throw new Error(
        `another run holds the lock for ${g.name}; inspect before retrying`,
      );
    }
    const body = new TextEncoder().encode(
      JSON.stringify({
        protocol: "os-lock-v1",
        method,
        pid: Deno.pid,
        at: new Date().toISOString(),
      }),
    );
    await file.truncate(0);
    let written = 0;
    while (written < body.length) {
      written += await file.write(body.subarray(written));
    }
    return () => {
      file.close();
      return Promise.resolve();
    };
  } catch (e) {
    file.close();
    throw e;
  }
}

/** How long a create or destroy waits for another one of the same Mac user. */
const USER_LOCK_WAIT_MS = 60_000;

/**
 * One create or destroy at a time for each Mac user, whatever the Lima home:
 * one home can lie inside the future VM directory of another, and Lima deletes
 * that whole directory when a create fails. The lock is an OS advisory lock on
 * the user's own home folder, so it needs no file, and the end of the process,
 * a crash too, releases it.
 */
export async function acquireUserLock(
  signal: AbortSignal,
  waitMs = USER_LOCK_WAIT_MS,
): Promise<() => void> {
  // Not $HOME: two runs of the same user can have different values there.
  const folder = await Deno.open(os.userInfo().homedir, { read: true });
  const deadline = Date.now() + waitMs;
  try {
    for (let first = true;; first = false) {
      const locked = await folder.tryLock(true);
      signal.throwIfAborted();
      if (locked && first) break;
      // Also when the lock is free now: after a sleep of the Mac the time can
      // be long over, and a create that comes that late is a surprise.
      if (Date.now() >= deadline) {
        throw new Error(
          `another create or destroy of this Mac user did not end within ${
            waitMs / 1000
          }s; run this again when it is done. Nothing was changed`,
        );
      }
      if (locked) break;
      await new Promise((done) => setTimeout(done, Math.min(250, waitMs)));
    }
  } catch (e) {
    folder.close();
    throw e;
  }
  return () => folder.close();
}

/** The user lock first, then the lock of this VM. The paths are checked before the first directory is made. */
async function lockCreateOrDestroy(
  g: GlobalArgs,
  method: "create" | "destroy",
  ctx: Ctx,
): Promise<() => Promise<void>> {
  const releaseUser = await acquireUserLock(ctx.signal);
  try {
    await (method === "create" ? validatePaths(g) : validateHome(g));
    const release = await acquireLock(g, method, ctx.logger);
    return async () => {
      await release();
      releaseUser();
    };
  } catch (e) {
    releaseUser();
    throw e;
  }
}

// ---------------------------------------------------------------------------
// Observation
// ---------------------------------------------------------------------------

type Logger = {
  info: (msg: string, props?: Record<string, unknown>) => void;
  warning: (msg: string, props?: Record<string, unknown>) => void;
};

/** Host observation: limactl state, versions, backend support, and unmet prerequisites. */
export const HostSchema = z.object({
  observedAt: z.string(),
  limactl: z.enum([
    "ok",
    "missing",
    "unsupported-version",
    "malformed",
    "failed",
  ]),
  limaVersion: z.string().nullable(),
  expectedLimaVersion: z.string(),
  vmTypeSupported: z.boolean().nullable(),
  limaHome: z.string(),
  hostOs: z.string(),
  hostArch: z.string(),
  instancesInHome: z.number().nullable(),
  prerequisites: z.array(z.string()),
  /** True when the version that Lima reports was shortened. */
  truncated: z.boolean(),
});

/** Instance observation: ownership state, Lima status, sizes, and the hash it was created from. */
export const InstanceSchema = z.object({
  observedAt: z.string(),
  name: z.string(),
  limaHome: z.string(),
  state: z.enum(["missing", "unmanaged", "owned", "orphan-marker", "unknown"]),
  status: z.string().nullable(),
  dir: z.string().nullable(),
  vmType: z.string().nullable(),
  arch: z.string().nullable(),
  cpus: z.number().nullable(),
  memoryBytes: z.number().nullable(),
  diskBytes: z.number().nullable(),
  sshLocalPort: z.number().nullable(),
  limaVersion: z.string().nullable(),
  errors: z.array(z.string()),
  /** True when a text of Lima was shortened, or when problems are given only as a number. */
  truncated: z.boolean(),
  createdConfigHash: z.string().nullable(),
  lastAction: z.enum([
    "inspect",
    "plan",
    "create",
    "start",
    "verify",
    "stop",
    "destroy",
  ]),
  changed: z.boolean(),
});

/** Plan record: the config hash, the action it implies, drifted keys, and blockers. */
export const PlanSchema = z.object({
  renderedAt: z.string(),
  action: z.enum([
    "create",
    "noop",
    "replacement-required",
    "blocked-unmanaged",
    "blocked-prerequisites",
  ]),
  /** Null when a provisioning script is not the reviewed one: nothing was rendered. */
  configHash: z.string().regex(HEX64).nullable(),
  imageDigest: z.string(),
  limaVersion: z.string(),
  observedState: z.string(),
  observedStatus: z.string().nullable(),
  validated: z.boolean(),
  diff: z.array(z.string()),
  unknownFields: z.array(z.string()),
  /** True when diff or unknownFields had more entries than a record keeps, or a text was shortened. */
  truncated: z.boolean(),
  prerequisites: z.array(z.string()),
});

/** Verification record: one named pass/fail per check against the running guest. */
export const VerificationSchema = z.object({
  observedAt: z.string(),
  pass: z.boolean(),
  checks: z.array(
    z.object({ name: z.string(), pass: z.boolean(), detail: z.string() }),
  ),
  /** True when a check found more fields than its detail names, or a name was shortened. */
  truncated: z.boolean(),
});

/** A host observation. */
export type HostState = z.infer<typeof HostSchema>;
/** An instance observation. */
export type InstanceState = z.infer<typeof InstanceSchema>;

/** Everything one observation pass learned, including the raw list entry and marker. */
export type Observation = {
  host: HostState;
  instance: InstanceState;
  raw: LimaInstance | null;
  marker: Marker | null | "malformed";
};

function hostArch(): string {
  return Deno.build.arch === "aarch64" ? "aarch64" : Deno.build.arch;
}

/** Observe host and instance without changing anything; failures become facts on the host record. */
export async function observe(
  g: GlobalArgs,
  id: Identity,
  signal: AbortSignal,
  lastAction: InstanceState["lastAction"],
): Promise<Observation> {
  const observedAt = new Date().toISOString();
  const prerequisites: string[] = [];
  const host: HostState = {
    observedAt,
    limactl: "ok",
    limaVersion: null,
    expectedLimaVersion: g.limaVersion,
    vmTypeSupported: null,
    limaHome: g.limaHome,
    hostOs: Deno.build.os,
    hostArch: hostArch(),
    instancesInHome: null,
    prerequisites,
    truncated: false,
  };
  const marker = await readMarker(g);
  const blank = (state: InstanceState["state"]): InstanceState => ({
    observedAt,
    name: g.name,
    limaHome: g.limaHome,
    state,
    status: null,
    dir: null,
    vmType: null,
    arch: null,
    cpus: null,
    memoryBytes: null,
    diskBytes: null,
    sshLocalPort: null,
    limaVersion: null,
    errors: [],
    truncated: false,
    createdConfigHash: marker && marker !== "malformed"
      ? marker.configHash
      : null,
    lastAction,
    changed: false,
  });
  if (Deno.build.os !== "darwin") {
    prerequisites.push(`host os is ${Deno.build.os}; Lima vz needs macOS`);
  }
  if (host.hostArch !== g.arch) {
    prerequisites.push(
      `host arch ${host.hostArch} does not match requested ${g.arch}`,
    );
  }
  if (marker === "malformed") {
    prerequisites.push(
      "ownership marker is unreadable or from a version before 2026.12.28.1; see Caveats in the README",
    );
  }

  const info = await runLimactl(g, ["info"], signal);
  if (!info.ok) {
    host.limactl = info.kind === "notfound" ? "missing" : "failed";
    prerequisites.push(
      info.kind === "notfound"
        ? `limactl ${g.limaVersion} is not installed at ${g.limactlPath}`
        : `limactl info failed: ${info.detail}`,
    );
    return { host, instance: blank("unknown"), raw: null, marker };
  }
  const answer = parseInfo(info.stdout);
  if ("problem" in answer) {
    host.limactl = "malformed";
    prerequisites.push(`limactl info: ${answer.problem}`);
    return { host, instance: blank("unknown"), raw: null, marker };
  }
  const parsedInfo = answer.info;
  host.limaVersion = safeText(parsedInfo.version, 40);
  host.truncated = isShortened(parsedInfo.version, 40);
  host.vmTypeSupported = parsedInfo.vmTypes.includes(g.vmType);
  if (parsedInfo.version !== g.limaVersion) {
    host.limactl = "unsupported-version";
    prerequisites.push(
      `limactl is ${host.limaVersion}, approved version is ${g.limaVersion}`,
    );
  }
  if (!host.vmTypeSupported) {
    prerequisites.push(`vmType ${g.vmType} is not offered by this limactl`);
  }
  if (parsedInfo.limaHome !== g.limaHome) {
    prerequisites.push("limactl did not honour LIMA_HOME");
  }

  const list = await runLimactl(g, ["list", "--json"], signal);
  if (!list.ok) {
    host.limactl = host.limactl === "ok" ? "failed" : host.limactl;
    prerequisites.push(`limactl list failed: ${list.detail}`);
    return { host, instance: blank("unknown"), raw: null, marker };
  }
  const listing = parseList(list.stdout, g.name);
  if ("problem" in listing) {
    host.limactl = host.limactl === "ok" ? "malformed" : host.limactl;
    prerequisites.push(`limactl list: ${listing.problem}`);
    return { host, instance: blank("unknown"), raw: null, marker };
  }
  host.instancesInHome = listing.count;
  const raw = listing.instance;
  const state = ownership(marker, raw, await readDirIdentity(g), g, id);
  const instance = blank(state);
  if (raw) {
    instance.status = safeText(raw.status, 40);
    instance.dir = safeText(raw.dir);
    instance.vmType = raw.vmType === undefined ? null : safeText(raw.vmType);
    instance.arch = raw.arch === undefined ? null : safeText(raw.arch);
    instance.cpus = raw.cpus ?? null;
    instance.memoryBytes = raw.memory ?? null;
    instance.diskBytes = raw.disk ?? null;
    instance.sshLocalPort = raw.sshLocalPort ?? null;
    instance.limaVersion = raw.limaVersion === undefined
      ? null
      : safeText(raw.limaVersion);
    // Lima's own texts can quote configuration values: only their number is kept.
    const problems = raw.errors?.length ?? 0;
    instance.errors = problems === 0
      ? []
      : [`Lima reports ${problems} problem(s); limactl list shows them`];
    instance.truncated = problems > 0 || isShortened(raw.status, 40) ||
      [raw.dir, raw.vmType, raw.arch, raw.limaVersion].some((text) =>
        text !== undefined && isShortened(text)
      );
  }
  return { host, instance, raw, marker };
}

// ---------------------------------------------------------------------------
// The model
// ---------------------------------------------------------------------------

type Ctx = {
  globalArgs: unknown;
  signal: AbortSignal;
  modelType: string | { raw?: string; normalized: string };
  modelId: string;
  definition: { id: string; name: string };
  logger: Logger;
  writeResource: (
    spec: string,
    name: string,
    data: Record<string, unknown>,
    overrides?: { tags?: Record<string, string> },
  ) => Promise<{ name: string }>;
  createFileWriter: (
    spec: string,
    name: string,
  ) => { writeText: (t: string) => Promise<{ name: string }> };
};

function identity(ctx: Ctx): Identity {
  return {
    modelType: ModelTypeSchema.parse(ctx.modelType),
    modelId: ctx.modelId,
    definitionId: ctx.definition.id,
  };
}

/**
 * A record belongs to one VM name in one Lima home. The name ends with a hash
 * of the home, so a definition that moves to another home gets new records.
 */
async function recordName(
  spec: "host" | "instance" | "plan" | "verification",
  g: GlobalArgs,
): Promise<string> {
  return `${spec}-${g.name}-${(await sha256Hex(g.limaHome)).slice(0, 32)}`;
}

async function persist(ctx: Ctx, g: GlobalArgs, obs: Observation) {
  const host = await ctx.writeResource(
    "host",
    await recordName("host", g),
    obs.host,
    { tags: { limactl: obs.host.limactl, name: g.name } },
  );
  const instance = await ctx.writeResource(
    "instance",
    await recordName("instance", g),
    obs.instance,
    {
      tags: {
        state: obs.instance.state,
        status: obs.instance.status ?? "none",
        name: g.name,
        changed: String(obs.instance.changed),
      },
    },
  );
  return [host, instance];
}

function requireHost(obs: Observation) {
  if (obs.host.limactl !== "ok" || obs.host.prerequisites.length > 0) {
    throw new Error(`host is not ready: ${obs.host.prerequisites.join("; ")}`);
  }
}

/** The look at the VM after a start or stop that limactl called a success. */
function requireStatus(
  after: Observation,
  verb: "start" | "stop",
  want: "Running" | "Stopped",
) {
  const { state, status } = after.instance;
  const why = after.host.prerequisites.length > 0
    ? `the VM cannot be read: ${after.host.prerequisites.join("; ")}`
    : state !== "owned"
    ? `the instance is ${state}`
    : status !== want
    ? `the instance is ${status}`
    : null;
  if (why) {
    throw new Error(
      `limactl ${verb} returned success, but ${why}; run inspect`,
    );
  }
}

function requireOwned(obs: Observation, verb: string) {
  if (obs.instance.state !== "owned") {
    throw new Error(
      `refusing to ${verb}: instance is ${obs.instance.state}, not owned by this model`,
    );
  }
}

/** Nothing of that name in the home; a marker of our own without a VM is a leftover. */
function nothingThere(obs: Observation, g: GlobalArgs, id: Identity): boolean {
  return obs.instance.state === "missing" ||
    (obs.instance.state === "orphan-marker" && markerIsOurs(obs.marker, g, id));
}

async function resolvedPath(path: string): Promise<string> {
  try {
    return await Deno.realPath(path);
  } catch (e) {
    if (!(e instanceof Deno.errors.NotFound)) throw e;
    const cut = path.lastIndexOf("/");
    if (cut <= 0) throw new Error("path has no existing safe parent");
    return `${await resolvedPath(path.slice(0, cut))}/${path.slice(cut + 1)}`;
  }
}

/**
 * The dedicated-home boundary: mandatory on every method and again under
 * mutation locks. Returns the operator's homes, as set and resolved.
 */
export async function validateHome(g: GlobalArgs): Promise<string[]> {
  const home = Deno.env.get("HOME");
  if (!home) {
    throw new Error(
      "HOME is required to establish the dedicated-home boundary",
    );
  }
  const realHome = await Deno.realPath(home);
  const realDefault = await resolvedPath(`${home}/.lima`);
  const real = await resolvedPath(g.limaHome);
  if (
    real !== g.limaHome || isDefaultHome(real, realHome, realDefault)
  ) {
    throw new Error(
      "limaHome must be canonical and dedicated, not a default-home alias",
    );
  }
  return [home, realHome];
}

/**
 * The home and the mounts: mandatory where a VM can get the mounts. Inspect,
 * stop and destroy check the home only, so a share that is gone from the Mac
 * does not block the clean-up.
 */
export async function validatePaths(g: GlobalArgs): Promise<void> {
  const homes = await validateHome(g);
  const real = g.limaHome;
  // validateHome made sure that this path has no symlinks in it.
  for (let dir = real; dir !== ""; dir = dir.slice(0, dir.lastIndexOf("/"))) {
    try {
      await Deno.lstat(`${dir}/lima.yaml`);
    } catch (e) {
      if (e instanceof Deno.errors.NotFound) continue;
      throw new Error("cannot check that limaHome is outside every VM");
    }
    throw new Error(
      "limaHome is inside the directory of a Lima VM, and would be deleted with that VM",
    );
  }
  for (const mount of g.mounts) {
    const target = await Deno.realPath(mount.location).catch(() => {
      throw new Error("a mount location does not exist or cannot be read");
    });
    if (
      target !== mount.location || homes.some((h) => mountIsDenied(target, h))
    ) throw new Error("mount target is denied or aliased");
    // The home holds Lima's private SSH key, the VM's files and our markers.
    if (isWithin(target, real) || isWithin(real, target)) {
      throw new Error("mount target overlaps the Lima home");
    }
  }
}

/**
 * limactl delete removes the instance directory with everything in it. For a
 * Linux VM on vz Lima makes files there and no directory, so a directory is
 * somebody else's: another Lima home, for example. Throws when it cannot look.
 */
export async function requireNoForeignContent(g: GlobalArgs): Promise<void> {
  const dir = instanceDir(g);
  let found = false;
  try {
    if (await Deno.realPath(dir) !== dir) throw new Error("aliased");
    for await (const entry of Deno.readDir(dir)) {
      if (entry.isDirectory) found = true;
    }
  } catch {
    throw new Error(
      "refusing to destroy: cannot check what the VM's directory holds. Nothing was deleted",
    );
  }
  if (found) {
    throw new Error(
      "refusing to destroy: the VM's directory holds a directory that Lima did not make, and it would be deleted too. Move it away first. Nothing was deleted",
    );
  }
}

/** The comparison as named checks: field paths only, never values. */
export function configChecks(
  g: GlobalArgs,
  scripts: string[],
  config: unknown,
) {
  const { blocking, unknown } = compareConfig(g, scripts, config);
  const check = (name: string, keys: string[] | null) => {
    const bad = !isObject(config) || keys === null
      ? blocking
      : blocking.filter((p) => keys.includes(p.split(/[.[ ]/)[0]));
    return {
      name,
      pass: isObject(config) && bad.length === 0,
      detail: bad.length > 0
        ? listed(bad).join("; ")
        : "every known field equals the approved render and Lima's defaults",
    };
  };
  return [
    check("config-identity", null),
    check("ssh-settings", ["ssh", "propagateProxyEnv"]),
    check("port-forwarding-policy", ["portForwards"]),
    check("configured-mounts", ["mounts", "mountType", "mountInotify"]),
    {
      // Never blocks: a new Lima release may print options that are off.
      name: "unknown-config-fields",
      pass: true,
      detail: unknown.length > 0
        ? `unknown field, not checked: ${listed(unknown).join("; ")}`
        : "none",
    },
  ];
}

/** What `systemctl is-system-running` can answer. */
const SYSTEM_STATES = [
  "initializing",
  "starting",
  "running",
  "degraded",
  "maintenance",
  "stopping",
  "offline",
  "unknown",
];

/**
 * Compare the guest's own mount list with the approved mounts. A tab ends each
 * "target type" row: findmnt -r never prints one inside a row, but a target
 * can hold any other mark.
 */
export function guestMountsCheck(g: GlobalArgs, line: string) {
  const name = "guest-mounts";
  // All mounts are read, so an empty answer means the query failed.
  const all = line.split("\t").map((s) => s.trim().replace(/\s+/g, " "))
    .filter((s) => s !== "");
  if (all.length === 0) {
    return {
      name,
      pass: false,
      detail: "the guest's mounts could not be read",
    };
  }
  // Each row must be one that findmnt can print, and there is always a root.
  // Text that is not a mount list must not count as "no shares".
  if (
    !all.every((s) => /^\/\S* [A-Za-z0-9._-]+$/.test(s)) ||
    !all.some((s) => s.startsWith("/ "))
  ) {
    return {
      name,
      pass: false,
      detail: "the guest's answer is not a list of mounts",
    };
  }
  const shares = all.filter((s) => / (virtiofs|9p|fuse\.sshfs)$/.test(s));
  const approved = g.mounts.map((m) => `${m.location} virtiofs`);
  // Only numbers: a path in the guest is the guest's own text.
  const missing = [...approved];
  let extra = 0;
  for (const share of shares) {
    const at = missing.indexOf(share);
    if (at < 0) extra++;
    else missing.splice(at, 1);
  }
  return {
    name,
    pass: extra === 0 && missing.length === 0,
    detail:
      `${approved.length} approved, ${shares.length} in the guest: ${missing.length} missing, ${extra} not approved`,
  };
}

/** Null when the VM was created from this very definition, or what is wrong. */
async function definitionChange(
  g: GlobalArgs,
  scripts: string[],
  marker: Observation["marker"],
): Promise<string | null> {
  if (!marker || marker === "malformed") return "identity unavailable";
  const hash = await sha256Hex(canonical(renderTemplate(g, scripts)));
  return marker.configHash !== hash || marker.imageDigest !== g.image.digest
    ? "the definition changed after create"
    : null;
}

async function requireStartConfig(g: GlobalArgs, obs: Observation) {
  const scripts = await loadProvisionScripts(g);
  const change = await definitionChange(g, scripts, obs.marker);
  const reasons = change ? [change] : [];
  reasons.push(...compareConfig(g, scripts, obs.raw?.config).blocking);
  if (reasons.length > 0) {
    throw new Error(
      `replacement-required: ${
        listed(reasons).join("; ")
      }; run plan and inspect`,
    );
  }
}

/** What is wrong with the size of the rendered config, as Lima would print it; or null. */
export function configTooLarge(rendered: Rendered): string | null {
  // Lima prints these characters as six bytes each.
  const text = JSON.stringify(rendered).replace(
    /[<>&\u2028\u2029]/g,
    "\\u0000",
  );
  const bytes = new TextEncoder().encode(text).length;
  return bytes <= MAX_CONFIG_BYTES
    ? null
    : `the rendered config is ${bytes} bytes and the limit is ${MAX_CONFIG_BYTES}; shorten the provisioning scripts`;
}

async function writeTemplate(
  g: GlobalArgs,
  rendered: Rendered,
  createId?: string,
): Promise<{ path: string; cleanup: () => Promise<void> }> {
  const dir = await Deno.makeTempDir({ prefix: "swamp-lima-" });
  const path = `${dir}/${g.name}.yaml`;
  // JSON is YAML; Lima reads it as such, and it is what the hash was taken over.
  // Lima keeps this file byte for byte as <instance>/lima.yaml, so the create
  // ID, a YAML comment, stays with the VM. It is not part of the config hash.
  const cleanup = async () =>
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  try {
    await Deno.writeTextFile(
      path,
      JSON.stringify(rendered, null, 2) + "\n" +
        (createId ? `${CREATE_ID_LINE}${createId}\n` : ""),
      { mode: 0o600 },
    );
  } catch (e) {
    await cleanup();
    throw e;
  }
  return { path, cleanup };
}

/** What plan and create find out before a VM can be made. */
type Examined = {
  /** Why nothing can be created or compared; null when nothing blocks. */
  blocked: "blocked-prerequisites" | "blocked-unmanaged" | null;
  prerequisites: string[];
  /** The three are null when a provisioning script is not the reviewed one. */
  scripts: string[] | null;
  rendered: Rendered | null;
  configHash: string | null;
  tooLarge: boolean;
  /** limactl validate accepted the rendered config. */
  validated: boolean;
};

/**
 * Every check that can block a plan. create runs the same function, so it
 * refuses whatever plan calls blocked.
 */
async function examine(
  g: GlobalArgs,
  id: Identity,
  obs: Observation,
  signal: AbortSignal,
  createId?: string,
): Promise<Examined> {
  const prerequisites = [...obs.host.prerequisites];
  let scripts: string[] | null = null;
  try {
    scripts = await loadProvisionScripts(g);
  } catch (e) {
    // Without the reviewed scripts there is nothing to render or to hash.
    prerequisites.push((e as Error).message);
  }
  const rendered = scripts && renderTemplate(g, scripts);
  const configHash = rendered && await sha256Hex(canonical(rendered));
  const size = rendered && configTooLarge(rendered);
  if (size) prerequisites.push(size);
  let validated = false;
  if (rendered && obs.host.limactl === "ok") {
    const tmp = await writeTemplate(g, rendered, createId);
    try {
      const v = await runLimactl(g, ["validate", tmp.path], signal);
      validated = v.ok;
      if (!v.ok) {
        prerequisites.push(
          `limactl validate rejected the rendered config: ${v.detail}`,
        );
      }
    } finally {
      await tmp.cleanup();
    }
  }
  const blocked = prerequisites.length > 0
    ? "blocked-prerequisites"
    : nothingThere(obs, g, id) || obs.instance.state === "owned"
    ? null
    : "blocked-unmanaged";
  return {
    blocked,
    prerequisites,
    scripts,
    rendered,
    configHash,
    tooLarge: size !== null,
    validated,
  };
}

/** Throws unless a plan made now says "create" with the hash that was named. */
async function requireCreatable(
  g: GlobalArgs,
  id: Identity,
  obs: Observation,
  signal: AbortSignal,
  named: string,
  createId?: string,
): Promise<{ scripts: string[]; rendered: Rendered; configHash: string }> {
  requireHost(obs);
  const examined = await examine(g, id, obs, signal, createId);
  const { scripts, rendered, configHash } = examined;
  if (
    examined.blocked === "blocked-prerequisites" || !scripts || !rendered ||
    !configHash
  ) {
    throw new Error(
      `refusing to create: ${examined.prerequisites.join("; ")}`,
    );
  }
  if (examined.blocked || !nothingThere(obs, g, id)) {
    throw new Error(
      `refusing to create: an instance named ${g.name} already exists in this home (${obs.instance.state})`,
    );
  }
  if (configHash !== named) {
    throw new Error(
      `config hash ${configHash.slice(0, 12)}… does not match the reviewed ${
        named.slice(0, 12)
      }…; run plan again`,
    );
  }
  return { scripts, rendered, configHash };
}

async function guestShell(
  g: GlobalArgs,
  script: string,
  signal: AbortSignal,
): Promise<RunResult> {
  return await runLimactl(g, ["shell", g.name, "sh", "-c", script], signal);
}

/** The @jpisgeek/lima model: inspect, plan, create, start, verify, stop, destroy. */
export const model = {
  type: "@jpisgeek/lima",
  version: "2026.12.28.1",
  globalArguments: GlobalArgsObjectSchema,
  upgrades: [{
    toVersion: "2026.11.19.2",
    description:
      "Bound CLI cancellation cleanup; global arguments are unchanged",
    upgradeAttributes: (old: Record<string, unknown>) => old,
  }, {
    toVersion: "2026.12.28.1",
    description:
      "Read real Lima output and correct the port rule; global arguments are unchanged. A VM made by an older version is unmanaged: its marker does not prove which VM it belongs to. Read Caveats in the README before you do anything with it: only if it is the right VM and you need nothing from its disk, stop and delete it with limactl. Record names changed: host, instance, plan and verification end with a hash of limaHome, config files with the full config hash",
    upgradeAttributes: (old: Record<string, unknown>) => old,
  }],
  // Swamp keeps the records of each definition apart. Inside one definition a
  // record name holds the VM name and a hash of limaHome; a config file name
  // holds the VM name and the full config hash.
  resources: {
    host: {
      description:
        "What the Mac and its limactl offer: version, backend support, the dedicated home, and every unmet prerequisite.",
      schema: HostSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    instance: {
      description:
        "Observed state of the one instance this model may own: missing, unmanaged, owned, an orphan marker, or unknown, with Lima's own status and sizes.",
      schema: InstanceSchema,
      lifetime: "infinite" as const,
      garbageCollection: 50,
    },
    plan: {
      description:
        "The rendered configuration's hash, the action it implies, the keys that drifted, and what still blocks it.",
      schema: PlanSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    verification: {
      description:
        "Isolation and identity checks against the running guest, each named with its own pass/fail.",
      schema: VerificationSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
  },
  files: {
    config: {
      description:
        "Complete rendered config including provisioning scripts. Only reviewed credential-free scripts are allowed; retained indefinitely (GC keeps 10 versions).",
      contentType: "application/json",
      lifetime: "infinite" as const,
      garbageCollection: 10,
    },
  },
  checks: {
    "dedicated-lima-home": {
      description:
        "limaHome must be a dedicated directory, never Lima's default home or the user's home.",
      labels: ["policy"],
      execute: async (ctx: { globalArgs: unknown }) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validateHome(g);
        const home = Deno.env.get("HOME");
        const errors: string[] = [];
        if (home && isDefaultHome(g.limaHome, home, `${home}/.lima`)) {
          errors.push(
            "limaHome is the default Lima home or the user home; choose a dedicated directory",
          );
        }
        return Promise.resolve(
          errors.length ? { pass: false, errors } : { pass: true },
        );
      },
    },
    "no-denied-mounts": {
      description:
        "No mount may expose the home directory, system tree, volumes, or temp trees to the guest.",
      labels: ["policy"],
      appliesTo: ["create", "start"],
      execute: async (ctx: { globalArgs: unknown }) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validatePaths(g);
        const bad = g.mounts.filter((m) =>
          mountIsDenied(m.location, Deno.env.get("HOME"))
        ).map((m) => m.location);
        return Promise.resolve(
          bad.length
            ? { pass: false, errors: bad.map((b) => `denied mount: ${b}`) }
            : { pass: true },
        );
      },
    },
    "approved-limactl": {
      description:
        "The limactl on this host is the approved version and offers the requested backend.",
      labels: ["live"],
      execute: async (ctx: { globalArgs: unknown; signal?: AbortSignal }) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validateHome(g);
        const r = await runLimactl(
          g,
          ["info"],
          ctx.signal ?? new AbortController().signal,
        );
        if (!r.ok) {
          return {
            pass: false,
            errors: [
              r.kind === "notfound" ? "limactl is not installed" : r.detail,
            ],
          };
        }
        const answer = parseInfo(r.stdout);
        if ("problem" in answer) {
          return { pass: false, errors: [`limactl info: ${answer.problem}`] };
        }
        const errors: string[] = [];
        if (answer.info.version !== g.limaVersion) {
          errors.push(
            `limactl ${
              safeText(answer.info.version, 40)
            } is not the approved ${g.limaVersion}`,
          );
        }
        if (!answer.info.vmTypes.includes(g.vmType)) {
          errors.push(`backend ${g.vmType} unavailable`);
        }
        return errors.length ? { pass: false, errors } : { pass: true };
      },
    },
  },
  methods: {
    inspect: {
      description:
        "Read the host's Lima capabilities and this instance's observed state. Missing, unmanaged, and unreadable are recorded as different facts. Nothing is changed.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Ctx) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validateHome(g);
        const obs = await observe(g, identity(ctx), ctx.signal, "inspect");
        return { dataHandles: await persist(ctx, g, obs) };
      },
    },
    plan: {
      description:
        "Render and validate the complete configuration, hash it, and say what applying it would mean: create, noop, replacement-required, or blocked. No VM is created.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Ctx) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validatePaths(g);
        const id = identity(ctx);
        const obs = await observe(g, id, ctx.signal, "plan");
        const examined = await examine(g, id, obs, ctx.signal);
        const { prerequisites, scripts, rendered, configHash } = examined;
        let action: z.infer<typeof PlanSchema>["action"];
        let diff: string[] = [];
        let unknownFields: string[] = [];
        // A prerequisite can name the version, so its cut counts here too.
        let truncated = obs.host.truncated ||
          isShortened(obs.raw?.status ?? "", 40);
        if (examined.blocked || !scripts) {
          action = examined.blocked ?? "blocked-prerequisites";
        } else if (nothingThere(obs, g, id)) action = "create";
        else {
          const found = compareConfig(g, scripts, obs.raw?.config);
          unknownFields = listed(
            found.unknown.map((p) => `${p} (unknown field, not checked)`),
          );
          diff = listed(found.blocking);
          truncated ||= isCut(found);
          const change = await definitionChange(g, scripts, obs.marker);
          if (change) diff.push(`(${change})`);
          action = diff.length === 0 ? "noop" : "replacement-required";
        }
        const plan = {
          renderedAt: new Date().toISOString(),
          action,
          configHash,
          imageDigest: g.image.digest,
          limaVersion: g.limaVersion,
          observedState: obs.instance.state,
          observedStatus: obs.instance.status,
          validated: examined.validated,
          diff,
          unknownFields,
          truncated,
          prerequisites,
        };
        const handles = await persist(ctx, g, obs);
        handles.push(
          await ctx.writeResource("plan", await recordName("plan", g), plan, {
            tags: {
              action,
              configHash: configHash?.slice(0, 12) ?? "none",
              name: g.name,
            },
          }),
        );
        if (rendered && configHash && !examined.tooLarge) {
          handles.push(
            await ctx.createFileWriter(
              "config",
              `config-${g.name}-${configHash}`,
            ).writeText(JSON.stringify(rendered, null, 2) + "\n"),
          );
        }
        ctx.logger.info("plan for {name}: {action} ({hash})", {
          name: g.name,
          action,
          hash: configHash?.slice(0, 12) ?? "not rendered",
        });
        return { dataHandles: handles };
      },
    },
    create: {
      description:
        "Create the instance without booting it. Requires the hash of exactly this configuration and repeats every check of plan; refuses an existing instance whether owned or not, and does not roll back a failed create.",
      arguments: z.object({
        configHash: z.string().regex(HEX64).describe(
          "The plan's configHash, as reviewed",
        ),
      }),
      execute: async (args: { configHash: string }, ctx: Ctx) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validatePaths(g);
        const id = identity(ctx);
        const check = async (createId?: string) =>
          await requireCreatable(
            g,
            id,
            await observe(g, id, ctx.signal, "create"),
            ctx.signal,
            args.configHash,
            createId,
          );
        await check();
        const release = await lockCreateOrDestroy(g, "create", ctx);
        try {
          await validatePaths(g);
          // Once more under the lock, and with the exact file that create gets.
          const createId = crypto.randomUUID();
          const { scripts, rendered, configHash } = await check(createId);
          // The marker comes first, so a VM that a failed or cancelled create
          // leaves behind is provably ours and destroy can remove it.
          const marker: Marker = {
            modelType: id.modelType,
            modelId: id.modelId,
            definitionId: id.definitionId,
            name: g.name,
            limaHome: g.limaHome,
            instanceDir: instanceDir(g),
            createId,
            instanceInode: null,
            configHash,
            imageDigest: g.image.digest,
            createdAt: new Date().toISOString(),
          };
          // The template is written before it: a full disk leaves no marker.
          const tmp = await writeTemplate(g, rendered, marker.createId);
          let r: RunResult;
          let left: "ours" | "gone" | "unproven" = "unproven";
          try {
            await writeMarker(g, marker);
            try {
              r = await runLimactl(
                g,
                ["create", "--name", g.name, tmp.path],
                ctx.signal,
                g.startTimeoutSec,
              );
            } finally {
              left = await settleMarker(g, marker).catch(() => "unproven");
            }
          } finally {
            await tmp.cleanup();
          }
          const next = {
            ours:
              "The VM that is left is recorded as ours: inspect it, then stop and destroy can remove it.",
            gone: "No VM is left; fix the cause and run create again.",
            unproven: `${
              instanceDir(g)
            } is not proven to be ours, so this model will not touch it; see "Clean up by hand" in the README.`,
          }[left];
          if (!r.ok) {
            throw new Error(
              `limactl create failed (${r.kind}): ${r.detail}. Nothing was deleted by this model. ${next}`,
            );
          }
          const final = await observe(g, id, ctx.signal, "create");
          if (final.instance.state !== "owned") {
            const why = final.host.prerequisites.join("; ") ||
              `the instance is ${final.instance.state}`;
            throw new Error(
              `limactl create returned success, but the VM cannot be confirmed: ${why}. ${next}`,
            );
          }
          const { blocking } = compareConfig(g, scripts, final.raw?.config);
          if (blocking.length > 0) {
            ctx.logger.warning(
              "created {name}, but start will refuse it: {fields}",
              { name: g.name, fields: listed(blocking).join("; ") },
            );
          }
          final.instance.changed = true;
          const handles = await persist(ctx, g, final);
          handles.push(
            await ctx.createFileWriter(
              "config",
              `config-${g.name}-${configHash}`,
            ).writeText(JSON.stringify(rendered, null, 2) + "\n"),
          );
          ctx.logger.info("created {name} ({hash})", {
            name: g.name,
            hash: configHash.slice(0, 12),
          });
          return { dataHandles: handles };
        } finally {
          await release();
        }
      },
    },
    start: {
      description:
        "Start the owned instance and wait for Lima to report it running. Already running is a no-op.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Ctx) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validatePaths(g);
        const id = identity(ctx);
        const release = await acquireLock(g, "start", ctx.logger);
        try {
          await validatePaths(g);
          const obs = await observe(g, id, ctx.signal, "start");
          requireHost(obs);
          requireOwned(obs, "start");
          await requireStartConfig(g, obs);
          if (obs.instance.status === "Running") {
            return { dataHandles: await persist(ctx, g, obs) };
          }
          const r = await runLimactl(
            g,
            ["start", "--timeout", `${g.startTimeoutSec}s`, g.name],
            ctx.signal,
            g.startTimeoutSec + 30,
          );
          if (!r.ok) {
            throw new Error(`limactl start failed (${r.kind}): ${r.detail}`);
          }
          const after = await observe(g, id, ctx.signal, "start");
          requireStatus(after, "start", "Running");
          after.instance.changed = true;
          return { dataHandles: await persist(ctx, g, after) };
        } finally {
          await release();
        }
      },
    },
    verify: {
      description:
        "Check the running guest against the plan: config identity, guest OS and arch, actual mounts, port forwarding policy, SSH settings, and readiness. Each check is recorded separately.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Ctx) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validatePaths(g);
        const obs = await observe(g, identity(ctx), ctx.signal, "verify");
        requireHost(obs);
        requireOwned(obs, "verify");
        if (obs.instance.status !== "Running") {
          throw new Error(
            `verify needs a running instance; it is ${obs.instance.status}`,
          );
        }
        const checks: { name: string; pass: boolean; detail: string }[] = [];
        const scripts = await loadProvisionScripts(g);
        const change = await definitionChange(g, scripts, obs.marker);
        checks.push({
          name: "definition-identity",
          pass: change === null,
          detail: change ?? "created from this definition",
        });
        checks.push(...configChecks(g, scripts, obs.raw?.config));
        const guest = await guestShell(
          g,
          "uname -m; . /etc/os-release; echo \"$ID $VERSION_ID\"; m=$(findmnt -rn -o TARGET,FSTYPE) || m=; echo \"$m\" | tr '\\n' '\\t'; echo; systemctl is-system-running || true",
          ctx.signal,
        );
        if (!guest.ok) {
          checks.push({
            name: "guest-reachable",
            pass: false,
            detail: guest.detail,
          });
        } else {
          const lines = guest.stdout.trimEnd().split("\n");
          if (lines.length !== 4) {
            checks.push({
              name: "guest-answer",
              pass: false,
              detail: "the guest did not answer with exactly four lines",
            });
          }
          const [arch = "", os = "", mountsLine = "", ready = ""] = lines;
          // Only values that this model knows: the rest is the guest's own text.
          const system = os.trim();
          const identified = arch.trim() === g.arch &&
            /^ubuntu [0-9]{2}\.[0-9]{2}$/.test(system);
          checks.push({
            name: "guest-identity",
            pass: identified,
            detail: identified
              ? `${g.arch} ${system}`
              : `the guest does not report ${g.arch} and an Ubuntu release`,
          });
          checks.push(guestMountsCheck(g, mountsLine));
          checks.push({
            name: "guest-readiness",
            pass: ready.trim() === "running",
            detail: SYSTEM_STATES.includes(ready.trim())
              ? ready.trim()
              : "no known systemd state",
          });
        }
        const verification = {
          observedAt: new Date().toISOString(),
          pass: checks.every((c) => c.pass),
          checks,
          truncated: isCut(compareConfig(g, scripts, obs.raw?.config)),
        };
        const handles = await persist(ctx, g, obs);
        handles.push(
          await ctx.writeResource(
            "verification",
            await recordName("verification", g),
            verification,
            { tags: { pass: String(verification.pass), name: g.name } },
          ),
        );
        return { dataHandles: handles };
      },
    },
    stop: {
      description:
        "Gracefully stop the owned instance. No force escalation; a stop that fails is reported, not retried harder.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Ctx) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validateHome(g);
        const id = identity(ctx);
        const release = await acquireLock(g, "stop", ctx.logger);
        try {
          await validateHome(g);
          const obs = await observe(g, id, ctx.signal, "stop");
          requireHost(obs);
          requireOwned(obs, "stop");
          if (obs.instance.status === "Stopped") {
            return { dataHandles: await persist(ctx, g, obs) };
          }
          const r = await runLimactl(
            g,
            ["stop", g.name],
            ctx.signal,
            g.startTimeoutSec,
          );
          if (!r.ok) {
            throw new Error(`limactl stop failed (${r.kind}): ${r.detail}`);
          }
          const after = await observe(g, id, ctx.signal, "stop");
          requireStatus(after, "stop", "Stopped");
          after.instance.changed = true;
          return { dataHandles: await persist(ctx, g, after) };
        } finally {
          await release();
        }
      },
    },
    destroy: {
      description:
        "Delete the owned, stopped instance and its disk. A separate door: the exact name must be typed, a preservation decision given, and the instance freshly inspected. Never a rollback step.",
      arguments: z.object({
        confirmName: z.string().describe("Must equal the instance name"),
        preservation: z.enum(["no-unique-data", "backup-verified"]).describe(
          "Why deleting the disk is acceptable",
        ),
        // Sensitive: Swamp prints the arguments of a run, and this is free text.
        backupRef: z.string().max(200).optional().describe(
          "Where the verified backup lives, in your own words; required with backup-verified, but this model does not store or check it",
        ).meta({ sensitive: true }),
      }),
      execute: async (
        args: { confirmName: string; preservation: string; backupRef?: string },
        ctx: Ctx,
      ) => {
        const g = GlobalArgsSchema.parse(ctx.globalArgs);
        await validateHome(g);
        if (args.confirmName !== g.name) {
          throw new Error("confirmName does not match the instance name");
        }
        if (
          args.preservation === "backup-verified" && !args.backupRef?.trim()
        ) throw new Error("backup-verified needs backupRef");
        const id = identity(ctx);
        const release = await lockCreateOrDestroy(g, "destroy", ctx);
        try {
          await validateHome(g);
          const obs = await observe(g, id, ctx.signal, "destroy");
          requireHost(obs);
          requireOwned(obs, "destroy");
          if (obs.instance.status !== "Stopped") {
            throw new Error(
              `destroy needs a stopped instance; it is ${obs.instance.status}`,
            );
          }
          await requireNoForeignContent(g);
          const r = await runLimactl(
            g,
            ["delete", g.name],
            ctx.signal,
            g.startTimeoutSec,
          );
          if (!r.ok) {
            throw new Error(`limactl delete failed (${r.kind}): ${r.detail}`);
          }
          try {
            await Deno.remove(markerPath(g));
          } catch (e) {
            if (!(e instanceof Deno.errors.NotFound)) {
              throw new Error(
                `limactl delete returned success, but the marker is still there; run inspect, and when no VM of this name is left, remove ${
                  markerPath(g)
                } by hand`,
              );
            }
          }
          const after = await observe(g, id, ctx.signal, "destroy");
          if (after.instance.state !== "missing") {
            throw new Error(
              `instance still ${after.instance.state} after delete; inspect`,
            );
          }
          after.instance.changed = true;
          ctx.logger.info("destroyed {name} ({preservation})", {
            name: g.name,
            preservation: args.preservation,
          });
          return { dataHandles: await persist(ctx, g, after) };
        } finally {
          await release();
        }
      },
    },
  },
};
