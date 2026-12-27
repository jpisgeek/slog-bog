/**
 * How every Hyper-V type reaches the host: SSH to the Windows OpenSSH
 * server, PowerShell sent encoded or on stdin, bounded output, classified errors.
 */
import { z } from "npm:zod@4";
import { HOSTLIKE, USERLIKE, VhdxPath } from "./text.ts";

export const GlobalArgsSchema = z.object({
  host: z
    .string()
    .min(1)
    .max(253)
    .regex(
      HOSTLIKE,
      "host must be a bare hostname, IPv4 literal, or bracketed IPv6 " +
        "literal: no userinfo, scheme, port, whitespace, or leading dash",
    )
    .describe(
      "Address of the Hyper-V host's SSH server. Source it from a vault " +
        "expression so no machine identity lands in a tracked file.",
    )
    .meta({ sensitive: true }),
  sshUser: z
    .string()
    .min(1)
    .max(64)
    .regex(
      USERLIKE,
      "sshUser must be a plain login name: no @, whitespace, or leading dash",
    )
    .describe(
      "Login user for SSH. Also vault-sourced; on Windows this is frequently " +
        "an account whose name differs from the fleet default.",
    )
    .meta({ sensitive: true }),
  port: z.number().int().positive().max(65535).default(22),
  // Bounded so AbortSignal.timeout always gets a finite, supported delay.
  // No method needs more: those that wait longer pass their own timeoutSec,
  // and the longest (provisionWindows, 1800 + 300) stays under it.
  sshTimeoutSec: z.number().int().min(1).max(3600).default(30).describe(
    "Default SSH timeout in seconds, 1 to 3600. Individual calls can " +
      "override it. The local wait allows 10 extra seconds.",
  ),
});

export const SSH_ARGUMENTS_UPGRADE = {
  toVersion: "2026.12.26.3",
  description: "Rename user and timeoutSec to sshUser and sshTimeoutSec",
  upgradeAttributes(old: Record<string, unknown>): Record<string, unknown> {
    const { user, timeoutSec, ...next } = old;
    if ("user" in old && !("sshUser" in next)) next.sshUser = user;
    if ("timeoutSec" in old && !("sshTimeoutSec" in next)) {
      next.sshTimeoutSec = typeof timeoutSec === "number" && timeoutSec > 3600
        ? 3600
        : timeoutSec;
    }
    return next;
  },
};

export type Ctx = {
  signal: AbortSignal;
  globalArgs: Record<string, unknown>;
  modelType: string;
  modelId: string;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  // Typed rather than `any`. This is the boundary that is supposed to
  // guarantee only validated values reach a resource, and a signature of
  // `(...a: any[]) => Promise<any>` guarantees nothing at all -- it would
  // accept the raw remote object just as happily as the parsed one.
  readResource?: (id: string) => Promise<unknown>;
  writeResource: (
    spec: string,
    id: string,
    attributes: Record<string, unknown>,
    options?: { tags?: Record<string, string> },
  ) => Promise<unknown>;
};

/**
 * The ssh argument vector, built in one place so it can be asserted by
 * property rather than by reading the call site.
 *
 * Everything ssh would otherwise take from ambient configuration is pinned
 * here, because this model's guarantees have to be its own rather than the
 * environment's -- and it carries a `delete` verb, so "connected somewhere
 * slightly different than you thought" is not a survivable failure mode.
 */
export function sshArgs(
  g: z.infer<typeof GlobalArgsSchema>,
  remote: string,
): string[] {
  return [
    ...connectionOptions(g),
    "-p",
    String(g.port),
    // `--` so a destination can never be read as an option, belt to the
    // regex's braces.
    "--",
    `${g.sshUser}@${g.host}`,
    `powershell -NoProfile -NonInteractive -EncodedCommand ${remote}`,
  ];
}

function connectionOptions(g: z.infer<typeof GlobalArgsSchema>) {
  return [
    // Everything ssh will otherwise take from ambient config is pinned
    // here, because this model's guarantees have to be its own rather than
    // the environment's. StrictHostKeyChecking=yes refuses an unknown or
    // changed host key instead of trusting it -- a Hyper-V host that has
    // been replaced underneath you is exactly the case worth failing on.
    // ControlMaster/ControlPath matter more than they look: an already-open
    // multiplexed socket makes ssh reuse that connection and skip the host
    // key policy entirely, so a strict setting here would be decorative
    // without them. ProxyCommand and PermitLocalCommand both run local
    // programs, and forwarding hands this process's agent to the remote
    // host, where a socket signs for every key it holds.
    // An ssh_config `Host` block can rewrite HostName, and canonicalisation
    // can rewrite it again -- so a host string this model validated can
    // still resolve to a different machine, which for a model with `delete`
    // in it is the whole ballgame. HostName is pinned to the validated
    // value and canonicalisation is off, so config may still supply
    // per-host settings but cannot change WHERE this connects.
    "-o",
    `HostName=${g.host}`,
    "-o",
    "CanonicalizeHostname=no",
    "-o",
    "BatchMode=yes",
    // BatchMode only suppresses PROMPTS. On its own ssh will still try
    // password and keyboard-interactive against a host that offers them,
    // and will still read default identity files. Public key only, so the
    // set of things that can authenticate is the set the caller configured.
    "-o",
    "PreferredAuthentications=publickey",
    "-o",
    "PasswordAuthentication=no",
    "-o",
    "KbdInteractiveAuthentication=no",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ProxyCommand=none",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "ForwardX11Trusted=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    `ConnectTimeout=${Math.min(g.sshTimeoutSec, 10)}`,
  ];
}

/** OpenSSH scp uses -P for the port and SFTP paths on Windows. */
export function scpArgs(
  global: z.infer<typeof GlobalArgsSchema>,
  localPath: string,
  destPath: string,
) {
  const g = GlobalArgsSchema.parse(global);
  if (!localPath.startsWith("/")) throw new Error("absolute source required");
  const path = VhdxPath.parse(destPath).replaceAll("\\", "/");
  return [
    ...connectionOptions(g),
    "-s", // Force SFTP even when scp defaults to the remote shell.
    "-P",
    String(g.port),
    "--",
    localPath,
    `${g.sshUser}@${g.host}:${path}.partial`,
  ];
}

/** base64 of the UTF-16LE bytes, which is what -EncodedCommand expects. */
export function encodeCommand(ps: string): string {
  const u16 = new Uint8Array(ps.length * 2);
  for (let i = 0; i < ps.length; i++) {
    const c = ps.charCodeAt(i);
    u16[i * 2] = c & 0xff;
    u16[i * 2 + 1] = c >> 8;
  }
  return btoa(String.fromCharCode(...u16));
}

/**
 * The request data fields that carry a password, directly or (unattend) inside
 * the answer file. The launcher lifts these out before any cmdlet sees the
 * request, so module logging (event 4103), which records cmdlet parameter
 * bindings, cannot capture them. A test ties this list to every field any
 * request builder fills with a secret.
 */
export const SECRET_DATA_KEYS = [
  "password",
  "adminPassword",
  "otp",
  "unattend",
] as const;

/**
 * Fixed launcher for requests whose values must travel over SSH stdin.
 *
 * The request is parsed once with .NET (JavaScriptSerializer), which is not a
 * cmdlet and so is not module-logged. The secret fields are removed from that
 * parse -- removed, not blanked, so the later Properties.Add cannot collide --
 * and only the redacted request is re-serialized and handed to
 * ConvertFrom-Json, which builds $Data exactly as before. The secrets are then
 * re-attached with PSObject.Properties.Add, a .NET call, never Add-Member,
 * whose -Value binding would be logged. Script-block logging (4104) records
 * this launcher's text, which holds no values.
 */
export const STDIN_LAUNCHER = `$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$raw = [Console]::In.ReadLine()
Add-Type -AssemblyName System.Web.Extensions
$json = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
$json.MaxJsonLength = [int]::MaxValue
$parsed = $json.DeserializeObject($raw)
$lifted = [System.Collections.Generic.Dictionary[string,object]]::new()
if ($parsed.ContainsKey('data') -and $parsed['data'] -is [System.Collections.Generic.IDictionary[string,object]]) {
  foreach ($key in @(${SECRET_DATA_KEYS.map((k) => `'${k}'`).join(", ")})) {
    if ($parsed['data'].ContainsKey($key)) {
      $lifted[$key] = $parsed['data'][$key]
      [void]$parsed['data'].Remove($key)
    }
  }
}
$request = ConvertFrom-Json -InputObject ($json.Serialize($parsed))
$Data = $request.data
foreach ($key in $lifted.Keys) {
  $Data.PSObject.Properties.Add([psnoteproperty]::new($key, $lifted[$key]))
}
& ([scriptblock]::Create($request.script))`;

export type StdinRequest = { script: string; data: unknown };

/**
 * Serialize one request as a single line, without a byte order mark.
 *
 * The launcher reads one line, not to the end of input: Windows OpenSSH does
 * not always pass stdin's end to the remote PowerShell for requests of about
 * 6 KB and up, so a read to the end can wait forever. JSON.stringify escapes
 * every newline inside the request, so the only newline is the final one.
 */
export function stdinRequest(script: string, data: unknown): string {
  return JSON.stringify({ script, data }) + "\n";
}

/** Use the fixed command line for every stdin request. */
export function invocation(
  g: z.infer<typeof GlobalArgsSchema>,
  request: StdinRequest,
): { argv: string[]; stdin: string } {
  return {
    argv: sshArgs(g, encodeCommand(STDIN_LAUNCHER)),
    stdin: stdinRequest(request.script, request.data),
  };
}

/**
 * The longest remote command sent as an argument. cmd.exe's limit is 8191
 * characters for the whole line; the margin covers its own wrapping.
 */
export const MAX_ARGV_COMMAND = 8000;

/** Run a PowerShell command with optional JSON request data over SSH stdin. */
export async function runPowerShell(
  options: z.infer<typeof GlobalArgsSchema> & { timeoutSec?: number },
  ps: string,
  signal: AbortSignal,
  input?: StdinRequest,
): Promise<string> {
  const g = {
    ...options,
    sshTimeoutSec: options.timeoutSec ?? options.sshTimeoutSec,
  };
  const request = input === undefined ? undefined : invocation(g, input);
  if (request === undefined) {
    // The Windows sshd hands the command to cmd.exe, which refuses anything
    // over 8191 characters with "The command line is too long." and never
    // starts PowerShell. delete with deleteDisks hit this (about 26,000
    // characters) and failed as "unclassified" without running a line. Refuse
    // here, before connecting, so a long script is moved to stdin rather than
    // discovered on a host.
    const length = sshArgs(g, encodeCommand(ps)).at(-1)!.length;
    if (length > MAX_ARGV_COMMAND) {
      throw new Error(
        `powershell command is ${length} characters, over the ` +
          `${MAX_ARGV_COMMAND} the Windows command line accepts; it must be ` +
          `sent over stdin`,
      );
    }
  }
  const timedOut = AbortSignal.timeout((g.sshTimeoutSec + 10) * 1000);
  // swamp-quality-ignore deno-command: ssh is the only transport to the Hyper-V host; the argv comes from sshArgs (fixed options, no shell), and the program name is a literal
  const cmd = new Deno.Command("ssh", {
    args: request?.argv ?? sshArgs(g, encodeCommand(ps)),
    stdin: request ? "piped" : "null",
    stdout: "piped",
    stderr: "piped",
    signal: AbortSignal.any([signal, timedOut]),
  });

  // Read both streams with a hard byte cap instead of buffering to
  // completion. `.output()` accumulates whatever the far end sends, so a host
  // that is broken or hostile can exhaust this process's memory long before
  // the timeout has anything to say about it -- the timeout bounds how long
  // it runs, not how much it can hand over in that time.
  //
  // The child is killed at the point of overflow rather than after both
  // streams settle. Waiting for stderr to end cannot work when the process is
  // still producing: stderr does not reach EOF until the child exits, and the
  // child is exactly what is not exiting.
  if (signal.aborted) {
    throw new Error("cancelled before starting ssh");
  }
  const child = cmd.spawn();
  let killed = false;
  const kill = () => {
    if (killed) return;
    killed = true;
    try {
      child.kill("SIGKILL");
    } catch { /* already gone */ }
  };
  const writeInput = request
    ? new Blob([request.stdin]).stream().pipeTo(child.stdin).then(
      () => true,
      () => false,
    )
    : Promise.resolve(true);
  // Settle all four before judging any. With Promise.all, a stream read that
  // our own abort broke could reject first and be reported as a transport
  // failure, skipping the cancellation and timeout classification below.
  const [stdoutRes, stderrRes, statusRes, inputRes] = await Promise.allSettled([
    readCapped(child.stdout, kill, () => killed),
    readCapped(child.stderr, kill, () => killed),
    child.status,
    writeInput,
  ]);

  if (killed) {
    throw new Error(
      `powershell over ssh produced more than ${MAX_OUTPUT_BYTES} bytes and ` +
        `was terminated`,
    );
  }
  // Distinguish OUR abort from THEIR failure. Both arrive as a non-zero child
  // status, and reporting a caller cancellation or a local timeout as
  // "powershell over ssh failed" sends whoever is debugging to the wrong
  // machine entirely.
  //
  // But only when the command did NOT finish. Promise.all above resolves only
  // once child.status has, so by the time control reaches here the process has
  // already exited -- possibly cleanly, with a complete and valid response
  // sitting in stdoutRaw. A cancellation that fires in that same window says
  // nothing about the remote work, which demonstrably completed. Claiming
  // "cancelled before the remote command completed" would then be specifically
  // false, and for a mutation it would throw away the proof that it succeeded.
  //
  // A failed stream read or a failed wait also means the response is not
  // whole, and a failed stdin write means the host never got the whole
  // request, so our abort is checked for those too before any is reported.
  const status = statusRes.status === "fulfilled" ? statusRes.value : null;
  const readFailed = stdoutRes.status === "rejected" ||
    stderrRes.status === "rejected";
  const inputWritten = inputRes.status === "fulfilled" && inputRes.value;
  if (
    readFailed || !inputWritten || status === null || status.code !== 0
  ) {
    if (signal.aborted) {
      throw new Error("cancelled before the remote command completed");
    }
    if (timedOut.aborted) {
      throw new Error(
        `timed out locally after ${g.sshTimeoutSec + 10}s waiting for the host`,
      );
    }
  }
  // Neither abort caused it: report the genuine failure. readCapped's errors
  // name only the error type; a failed wait is reported without its reason.
  if (stdoutRes.status === "rejected") throw stdoutRes.reason;
  if (stderrRes.status === "rejected") throw stderrRes.reason;
  if (status === null) throw new Error("waiting for ssh to exit failed");
  const stdoutRaw = stdoutRes.value;
  const stderrRaw = stderrRes.value;
  const stdout = new TextDecoder().decode(stdoutRaw).trim();
  if (status.code !== 0) {
    throw new Error(
      `powershell over ssh failed (exit ${status.code}): ${
        classifyRemote(new TextDecoder().decode(stderrRaw))
      }`,
    );
  }
  if (!inputWritten) {
    throw new Error("could not write the complete PowerShell request");
  }
  return stdout;
}

/** Nothing this model asks for is remotely this large. */
export const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;

/**
 * Drain a stream up to the cap, calling `onOverflow` the moment it is passed.
 * Returns what was read so far so a caller can still classify a failure.
 */
async function readCapped(
  stream: ReadableStream<Uint8Array>,
  onOverflow: () => void,
  overflowed: () => boolean,
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  const reader = stream.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_OUTPUT_BYTES) {
        onOverflow();
        break;
      }
      chunks.push(value);
    }
  } catch (e) {
    // Swallow ONLY the error our own kill caused. Catching everything meant a
    // genuine pipe failure -- a broken transport, a truncated read -- ended
    // the loop quietly and handed back whatever had arrived so far, which the
    // caller then treated as a complete response. For a method that proves a
    // deletion by reading a response, a partial read accepted as whole is the
    // worst available outcome.
    if (!overflowed()) {
      throw new Error(
        `reading the remote response failed: ${
          e instanceof Error ? e.name : "unknown error"
        }`,
      );
    }
  } finally {
    try {
      reader.releaseLock();
    } catch { /* already released */ }
  }
  const out = new Uint8Array(total > MAX_OUTPUT_BYTES ? 0 : total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

/** The fixed verdicts the delete script can refuse with. */
export const DELETE_REFUSALS = [
  "vm-not-unique",
  "vm-running-unconfirmed",
  "power-off-failed",
  "disk-chain-too-deep",
  "disk-chain-unreadable",
  "disk-chain-cyclic",
  "base-disk-in-chain",
  "shared-disk",
  "disk-attached-twice",
  "disk-identity-unreadable",
  "disk-path-case-sensitive",
  "case-sensitivity-unreadable",
  "pre-check-failed",
  "remove-vm-failed",
] as const;

/**
 * The fixed refusal texts the scripts throw (`throw '<text>'`). A remote
 * failure that holds one of them is reported by its code (the text in lower
 * case, words joined by "-"), never as "unclassified" and never with other
 * remote text. A test keeps this list equal to the scripts' throws.
 */
export const FIXED_REFUSALS = [
  "ISO rollback failed drive or boot order may have changed",
  "DVD read-back differs",
  "ISO file missing",
  "ISO is not a file",
  "disk is not a file",
  "image check failed",
  "win-image-stage:restore-image",
  "upload path is not a folder",
  "ISO hash mismatch",
  "ISO outside VirtualMachinePath",
  "ISO path has a reparse point",
  "ISO requires Generation 2",
  "VM already has a DVD drive",
  "expected exactly one DVD drive",
  "no hard disk for boot",
  "expected exactly one adapter with that MAC",
  "MAC spoofing read-back differs",
  "VM name differs",
  "CPU count read-back differs",
  "Cannot inspect Hyper-V commands",
  "EFI partition has no drive letter",
  "ISO has no drive letter",
  "Secure Boot read-back differs",
  "Secure Boot template read-back differs",
  "VM already exists",
  "VM folder already exists",
  "VM must be Off",
  "VM must be running",
  "VM must have no checkpoints",
  "VM name is not a safe directory component",
  "VM volume free space unreadable",
  "access list not as set",
  "automatic checkpoints read-back differs",
  "automatic stop action read-back differs",
  "base disk refused",
  "base image is missing",
  "bcdboot failed",
  "boot order read-back differs",
  "boot-order-empty",
  "gpu-read-failed",
  "case sensitivity unreadable",
  "copied system disk has a parent disk",
  "copy mode needs a base image without a parent disk",
  "disk attachment unreadable",
  "disk number unreadable",
  "OS partition has no drive letter",
  "disk chain is cyclic",
  "disk chain too deep",
  "disk chain unreadable",
  "disk growth exceeds free space",
  "disk must be fixed or dynamic without a parent",
  "disk must match one current drive",
  "disk shared with another VM",
  "disk size exceeds volume size",
  "disk size must increase",
  "disk size read-back differs",
  "disk size unreadable",
  "expected exactly one volume for the disk",
  "disk is attached",
  "disk is missing",
  "disk remains present",
  "dynamic memory must be off",
  "dynamic memory read-back differs",
  "existing image does not match the request",
  "expected exactly one Windows partition",
  "expected exactly one volume for the VM path",
  "expected one service and one VM configuration",
  "file identity unreadable",
  "image is attached",
  "nested virtualization unreadable",
  "nested virtualization read-back differs",
  "new VM has checkpoints",
  "path is under a case-sensitive folder",
  "seed volume got no drive letter",
  "sshd configuration test failed",
  "sshd effective settings unreadable",
  "sshd service has arguments or another binary",
  "sshd service missing",
  "sshd still allows password sign-in",
  "static memory read-back differs",
  "switch does not exist",
  "system disk drive not found",
  "thumbnail failed",
  "thumbnail too large",
] as const;

/** The code of a fixed refusal text. */
export function refusalCode(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

/**
 * Turn remote stderr into one of a fixed set of verdicts, and let nothing
 * else out.
 *
 * The matching reads the full text; only the verdict escapes. That split is
 * the whole point: stderr from a Windows host routinely carries the hostname,
 * an account name, a filesystem path, a VM name, or whatever a failing cmdlet
 * decided to print, and this text was previously copied verbatim into thrown
 * errors -- which are written into resources AND logs, so one unlucky failure
 * publishes infrastructure detail into the datastore permanently.
 *
 * An unrecognised failure returns "unclassified" rather than a sample of the
 * text. Losing detail on rare failures is the price; the alternative leaks by
 * default and is only safe by luck.
 */
/**
 * The first error line. Windows PowerShell writes errors to a redirected
 * stderr as CLIXML ("#< CLIXML", then <S S="Error"> records, line breaks
 * escaped as _x000D__x000A_), as seen live over SSH; otherwise plain text.
 */
function firstErrorLine(stderr: string): string {
  if (stderr.startsWith("#< CLIXML")) {
    const at = stderr.indexOf('<S S="Error">');
    if (at < 0) return "";
    const rest = stderr.slice(at + '<S S="Error">'.length);
    const end = rest.search(/_x000D__x000A_|_x000A_|<\/S>/);
    return end < 0 ? rest : rest.slice(0, end);
  }
  return stderr.split(/\r?\n/, 1)[0];
}

export function classifyRemote(stderr: string): string {
  const running = firstErrorLine(stderr).match(
    /^hyperv-upload:running:([a-f0-9]{32})$/,
  );
  const marker = "hyperv-host:vm-cleanup-failed";
  const at = stderr.indexOf(marker);
  if (at > 0 && stderr.slice(0, at).trim()) {
    // Keep a partial line from becoming a complete upload marker.
    return classifyRemote(stderr.slice(0, at) + " ") +
      "; host-vm-cleanup-failed";
  }
  const stage = stderr.match(
    /win-image-stage:(mount-iso|resolve-media|select-edition|prepare-output|create-vhd|mount-vhd|partition-vhd|apply-image|install-boot-files|record-image|verify-image|publish-image|restore-image)\b/,
  );
  if (stage) return "win-image-" + stage[1];
  // Every refusal in the delete script names its guard with this marker, so
  // the operator learns which check fired. The alternation is the fixed list
  // DELETE_REFUSALS; nothing else from the text is returned.
  const refusal = stderr.match(
    new RegExp(`hyperv-delete:(${DELETE_REFUSALS.join("|")})\\b`),
  );
  if (refusal) return refusal[1];
  // The update and restart scripts name their guards the same way.
  const update = stderr.match(
    new RegExp(`hyperv-updates:(${UPDATE_REFUSALS.join("|")})\\b`),
  );
  if (update) return update[1];
  // Long VM and image work names its refusals the same way.
  const work = stderr.match(
    new RegExp(`hyperv-host:(${HOST_REFUSALS.join("|")})\\b`),
  );
  if (work) return "host-" + work[1];
  if (running) {
    return "upload-running:" + running[1] +
      "; other uploads may also be running";
  }
  if (stderr.includes("hyperv-upload:marker-unreadable")) {
    return "upload-marker-unreadable";
  }
  const upload = stderr.match(
    new RegExp(String.raw`hyperv-upload:(${UPLOAD_REFUSALS.join("|")})\b`),
  );
  if (upload) return "upload-" + upload[1];
  const patterns: [RegExp, string][] = [
    [/base disk refused/i, "base-disk-refused"],
    [/command line is too long/i, "command-line-too-long"],
    [/disk is missing/i, "disk-missing"],
    [/disk remains present/i, "disk-remains-present"],
    [/disk chain too deep/i, "disk-chain-too-deep"],
    [/disk chain is cyclic/i, "disk-chain-cyclic"],
    [/disk chain unreadable/i, "disk-chain-unreadable"],
    [/VM already exists/i, "vm-already-exists"],
    [/disk is attached|image is attached/i, "disk-attached"],
    [/file identity unreadable/i, "disk-identity-unreadable"],
    [/path is under a case-sensitive folder/i, "path-case-sensitive"],
    [/case sensitivity unreadable/i, "case-sensitivity-unreadable"],
    [
      /host key verification failed|remote host identification/i,
      "host-key-refused",
    ],
    [
      /permission denied|access denied|authentication failed/i,
      "permission-denied",
    ],
    [
      /connection (refused|closed|timed out)|no route to host|network is unreachable/i,
      "connection-failed",
    ],
    [
      /could not resolve|name or service not known|nodename nor servname/i,
      "host-unresolved",
    ],
    [
      /is not recognized as|commandnotfound|term '.*' is not recognized/i,
      "powershell-or-cmdlet-missing",
    ],
    [
      /not authorized|requires elevation|access is denied/i,
      "insufficient-privilege",
    ],
  ];
  for (const [re, code] of patterns) if (re.test(stderr)) return code;
  // Any other fixed refusal of the scripts, by its code.
  for (const text of FIXED_REFUSALS) {
    if (stderr.includes(text)) return refusalCode(text);
  }
  return stderr.trim() ? "unclassified" : "no-stderr";
}

/** The fixed refusals the update and restart scripts can throw. */
export const UPDATE_REFUSALS = [
  "bad-request",
  "search-failed",
  "install-running",
  "leftover-untrusted",
  "work-folder-exists",
  "work-folder-acl",
  "task-no-result",
  "boot-order-unreadable",
  "boot-order-changed",
  "vm-not-unique",
  "vm-not-off",
  "vm-stop-failed",
  "restart-refused",
  "restart-requested",
  "restart-signal-unknown",
  "update-field-missing",
  "restart-running",
  "vm-work-running",
] as const;

/** The fixed refusals of long VM and image work (see HOST_WORK). */
export const HOST_REFUSALS = [
  "work-full",
  "work-release-failed",
  "restart-running",
  "vm-cleanup-failed",
] as const;

export const UPLOAD_REFUSALS = [
  "destination-exists",
  "root-unsafe",
  "root-check-failed",
  "staging-exists",
  "staging-acl",
  "staging-check-failed",
  "staging-contents",
  "partial-exists",
  "partial-create-failed",
  "partial-can-remain-remove-by-hand",
  "reparse-path",
  "folder-missing",
  "outside-root",
  "attached",
  "space",
  "hash-mismatch",
  "partial-changed",
  "rename-failed",
] as const;
