/**
 * Reads one GL.iNet Comet X (GL-RM4PE) over its own local HTTPS API: served
 * certificate, status, the four ports and the virtual media. It can make
 * another port the active one, if the owner turns that on. It changes no
 * setting, media or power of the unit.
 *
 * @module
 */
import { z } from "npm:zod@4.6.7";
import {
  type Answer,
  type Ask,
  CancelledError,
  Clock,
  LIMITS,
  type Limits,
  type Lookup,
  normalFingerprint,
  readCertificate,
  resolveTarget,
  send,
  systemLookup,
  type Target,
  type Trust,
  UnitError,
} from "./transport.ts";

/** The only model that this extension reads. */
const MODEL = "RM4PE";
/** The one step that lifts the block after a sign-in that was not good. */
const CLEAR_STEP = "run signInClear with approved=clear";
/** The one step that lifts the block after a switch without a clear end. */
const SWITCH_STEP = "run switchClear with approved=clear";
/** How often the active port is read after a switch. */
const LOOKS = 5;
const CANDIDATE =
  "A candidate, not a proof. Compare it over a direct cable or on the unit's own console before you store a password.";

/**
 * Each request that this extension can send. Nothing else builds a path.
 * Some firmware versions change things on a GET, so a new line here needs a
 * look at what the route does.
 */
export const ROUTES = {
  twoFactor: ["GET", "/api/2fa/is_enabled"],
  login: ["POST", "/api/auth/login"],
  logout: ["POST", "/api/auth/logout"],
  version: ["GET", "/api/upgrade/version"],
  info: ["GET", "/api/info"],
  hostname: ["GET", "/api/system/get_hostname"],
  time: ["GET", "/api/system/time"],
  network: ["GET", "/api/system/get_network_config"],
  otg: ["GET", "/api/system/otg_functions?wait_ready=false"],
  switch: ["GET", "/api/switch"],
  hid: ["GET", "/api/hid"],
  streamer: ["GET", "/api/streamer"],
  atx: ["GET", "/api/atx"],
  msd: ["GET", "/api/msd"],
  fingerbot: ["GET", "/api/fingerbot/battery"],
  cloud: ["GET", "/api/astrowarp/status"],
  tailscale: ["GET", "/api/tailscale/status"],
  zerotier: ["GET", "/api/zerotier/status"],
  netbird: ["GET", "/api/netbird/get_info"],
  // Only switchPort uses these four. The unit counts from 0.
  switchTo1: ["POST", "/api/switch/set_active?port=0"],
  switchTo2: ["POST", "/api/switch/set_active?port=1"],
  switchTo3: ["POST", "/api/switch/set_active?port=2"],
  switchTo4: ["POST", "/api/switch/set_active?port=3"],
} as const satisfies Record<string, readonly ["GET" | "POST", string]>;
type Route = keyof typeof ROUTES;

const PortName = z.string().regex(/^[A-Za-z0-9 ._-]{1,40}$/);

/** Settings of one unit. */
export const GlobalArgsSchema = z.object({
  host: z.string().regex(/^[A-Za-z0-9.:-]{1,253}$/).describe(
    "Name or private IP address of the unit. Each address of the name must be private",
  ),
  port: z.number().int().min(1).max(65535).default(443).describe("HTTPS port"),
  trust: z.enum(["pin", "verify"]).default("pin").describe(
    "pin: the served certificate has the SHA-256 in fingerprint. verify: it is valid for the name, the date and the CA",
  ),
  fingerprint: z.string().max(100).optional().describe(
    "SHA-256 of the unit's certificate, for trust pin. Compare it on a second path first",
  ),
  caCert: z.string().max(20000).optional().describe(
    "Your own CA certificate in PEM form, for trust verify. Without it the public CAs count",
  ),
  user: z.string().regex(/^[a-z_][a-z0-9_-]{0,31}$/).default("admin")
    .describe("User of the unit"),
  password: z.string().min(1).max(200).meta({ sensitive: true }).optional()
    .describe(
      "Password of the user, from a vault. The method tls works without it",
    ),
  totpSecret: z.string().min(1).max(200).meta({ sensitive: true }).optional()
    .describe(
      "Base32 secret for the six-digit code, from a vault, if 2FA is on",
    ),
  portNames: z.object({
    "1": PortName.optional(),
    "2": PortName.optional(),
    "3": PortName.optional(),
    "4": PortName.optional(),
  }).strict().default({}).describe("Your own names for ports 1 to 4"),
  fingerbotExpected: z.boolean().default(false).describe(
    "true: ask for the Fingerbot, and an error makes the verdict incomplete. false: it is not checked",
  ),
  switchFirmware: z.string().regex(/^[A-Za-z0-9 ._-]{1,40}$/).optional()
    .describe(
      "Turns switchPort on, for this exact firmware text only, as status shows it. Empty: switchPort is off",
    ),
});
type Settings = z.infer<typeof GlobalArgsSchema>;

const Verdict = z.enum(["ok", "incomplete", "other-model", "model-unknown"])
  .describe(
    "ok: each part was read. incomplete: a part is unavailable. other-model and model-unknown: nothing more was read. The run ends with an error unless it is ok",
  );

/** For a "no" of the unit that can also mean "could not look". It never stores false. */
const Confirmed = z.literal(true).nullable();
const confirmed = (v: boolean): true | null => v ? true : null;

/** One part of a read: a value, or the reason why there is none. */
function part<T extends z.ZodRawShape>(shape: T) {
  return z.object({
    state: z.enum(["read", "unavailable", "not-checked"]),
    reason: z.string().nullable(),
    value: z.object(shape).nullable(),
  });
}

const base = {
  checkedAt: z.string(),
  verdict: Verdict,
  model: z.string().nullable(),
  signOut: z.enum(["done", "failed"]).describe(
    "failed: the session ends by itself after five minutes, if the firmware obeys the time that we asked for",
  ),
};

const PARTS = {
  load: part({
    kvmdVersion: z.string(),
    cpuPercent: z.number(),
    memoryPercent: z.number(),
    cpuCelsius: z.number(),
    webTerminalServiceEnabled: Confirmed,
    webTerminalServiceStarted: Confirmed,
  }).describe(
    "Load, and the reported state of the web terminal service. null: not confirmed: off, or the unit could not find out. Some firmware reports true there without a look",
  ),
  hostname: part({ hostname: z.string() }),
  time: part({ offsetSeconds: z.number(), timezone: z.string() }).describe(
    "Clock of the unit minus clock of the Swamp host. Etc/GMT can also mean that the unit does not know its zone",
  ),
  network: part({
    dhcp: Confirmed,
    address: z.string(),
    state: z.string(),
  }).describe(
    "dhcp null: not confirmed: a fixed address, or the unit could not find out",
  ),
  otg: part({
    cdrom: z.boolean(),
    flash: z.boolean(),
    microphone: z.boolean(),
    camera: z.boolean(),
    mtp: z.boolean(),
    applying: z.boolean(),
  }).describe("Reported OTG function flags, not a proof that they work"),
  activePortInput: part({
    keyboardOnline: z.boolean(),
    mouseOnline: z.boolean(),
  }).describe("Keyboard and mouse of the active port only"),
  video: part({
    stream: z.enum(["none", "running"]),
    streamerSaysOnline: z.boolean().nullable(),
  }).describe(
    "none: the stream sleeps, or the unit could not ask it. streamerSaysOnline is null then. It is the word of the unit's stream program about itself, and no proof of a picture: it was true on a unit without any HDMI cable",
  ),
  atx: part({
    enabled: Confirmed,
    busy: z.boolean().nullable(),
    power: z.enum(["on", "off", "unknown"]),
  }).describe(
    "The one ATX board. enabled null: not confirmed: there is none, or the unit could not find out. busy is null and power is unknown then",
  ),
  fingerbot: part({ batteryPercent: z.number() }),
  cloud: part({ enabled: z.boolean(), deviceReportsBound: Confirmed })
    .describe(
      "Vendor cloud, as files on the unit say it. deviceReportsBound null: not confirmed: not bound, or the unit could not find out",
    ),
  tailscale: part({ running: Confirmed }).describe(
    "null: not confirmed: off, or the unit could not find out",
  ),
  zerotier: part({ enabled: Confirmed, running: Confirmed }).describe(
    "null, for each: not confirmed: off, or the unit could not find out",
  ),
  netbird: part({ running: Confirmed, connected: z.boolean().nullable() })
    .describe(
      "running null: not confirmed: off, or the unit could not find out. connected is null then",
    ),
} as const;

const TlsSchema = z.object({
  checkedAt: z.string(),
  host: z.string(),
  port: z.number(),
  candidateFingerprint: z.string(),
  statement: z.string(),
  matchesSetting: z.boolean().nullable().describe(
    "null: no fingerprint is set",
  ),
  subject: z.string().nullable().describe(
    "null: none, or not shown because of its length or its characters",
  ),
  names: z.array(z.string()),
  namesTruncated: z.boolean().describe(
    "true: the certificate has more than 20 names, and names has the first 20",
  ),
  validFrom: z.string().nullable(),
  validTo: z.string().nullable(),
  expired: z.boolean().nullable(),
});

const StatusSchema = z.object({
  ...base,
  firmware: z.string().nullable(),
  twoFactorEnabled: z.boolean().nullable(),
  parts: z.object(PARTS).nullable(),
});

const PortsSchema = z.object({
  ...base,
  reason: z.string().nullable(),
  activePort: z.number().int().min(1).max(4).nullable().describe(
    "null: none, or not read",
  ),
  ports: z.array(z.object({
    port: z.number().int().min(1).max(4),
    name: z.string().nullable(),
    active: z.boolean(),
    hdmiLink: z.boolean(),
    usbLink: z.boolean(),
  })).nullable().describe(
    "null: not read. hdmiLink and usbLink false: no link, or the unit did not find out",
  ),
});

const PortNumber = z.number().int().min(1).max(4);
type PortNumber = 1 | 2 | 3 | 4;
const SwitchArgs = z.object({
  from: PortNumber.describe("The port that must be active now, 1 to 4"),
  to: PortNumber.describe("The port to make active, 1 to 4"),
  approved: z.literal("switch").describe("Write switch to confirm"),
});
const SwitchSchema = z.object({
  at: z.string(),
  result: z.enum([
    "already-active",
    "switched",
    "not-switched",
    "unclear",
    "sent",
    "cleared",
  ]).describe(
    "switched: the unit answered ok and reports the port to. not-switched: it gave a complete answer and reports another port. unclear: it gave no complete answer, or an error while it reports to, or the unit reports no active port; it can still switch later. sent: the run stopped in between, or the ports could not be read. unclear and sent stop each later switch until switchClear",
  ),
  from: PortNumber.nullable(),
  to: PortNumber.nullable(),
  before: PortNumber.nullable().describe("The active port before the request"),
  after: PortNumber.nullable().describe(
    "The active port at the last look. null: none, or not read",
  ),
  answer: z.enum(["ok", "error", "none"]).nullable().describe(
    "none: no complete answer of the unit's own program. null: nothing was asked, or the run stopped",
  ),
  step: z.string().nullable().describe("The one step that lifts the block"),
});
type SwitchRecord = z.infer<typeof SwitchSchema>;

const Drive = z.object({
  image: z.string().nullable(),
  mounted: z.boolean(),
  cdrom: z.boolean(),
  writable: z.boolean(),
});
const MediaSchema = z.object({
  ...base,
  reason: z.string().nullable(),
  enabled: z.boolean().nullable(),
  online: z.boolean().nullable(),
  busy: z.boolean().nullable(),
  transferring: z.boolean().nullable(),
  drive: Drive.nullable().describe(
    "The virtual drive with one image. null: unknown, also while virtual media is off",
  ),
  storageDrive: z.object({ connected: z.boolean(), writable: z.boolean() })
    .nullable().describe(
      "The whole storage of the unit as a second drive on the active computer. null: unknown, also while virtual media is off",
    ),
  images: z.array(z.object({
    name: z.string(),
    bytes: z.number(),
    complete: z.boolean(),
  })).nullable().describe(
    "null: unknown, also while virtual media is off. An empty list: no images",
  ),
  freeBytes: z.number().nullable(),
  totalBytes: z.number().nullable(),
});

const SignInSchema = z.object({
  state: z.enum(["started", "ok", "blocked", "cleared"]).describe(
    "started and blocked stop each later sign-in",
  ),
  reason: z.string().nullable(),
  at: z.string(),
  retryFrom: z.string().nullable().describe(
    "After an answer 429: from when a new try makes sense. null: the unit gave no clear time",
  ),
  step: z.string().nullable().describe("The one step that lifts the block"),
});
type SignIn = z.infer<typeof SignInSchema>;

/** The part of Swamp's method context that is used here. */
export interface Context {
  globalArgs: unknown;
  signal?: AbortSignal;
  logger?: {
    info(text: string, values?: Record<string, unknown>): void;
    warning(text: string, values?: Record<string, unknown>): void;
  };
  readResource?(name: string): Promise<Record<string, unknown> | null>;
  writeResource(spec: string, name: string, data: unknown): Promise<unknown>;
}

/** What the tests replace. */
export interface Tools {
  lookup: Lookup;
  limits: Limits;
}
const TOOLS: Tools = { lookup: systemLookup, limits: LIMITS };

function settingsOf(ctx: Context): Settings {
  const parsed = GlobalArgsSchema.safeParse(ctx.globalArgs);
  if (parsed.success) return parsed.data;
  // Names only: a value can be a secret.
  const names = parsed.error.issues.map((i) => String(i.path[0] ?? "settings"));
  throw new Error(`Settings are not valid: ${[...new Set(names)].join(", ")}`);
}

function trustOf(s: Settings): Trust {
  if (s.trust === "verify") {
    if (/^[0-9.]+$|:/.test(s.host)) {
      throw new Error("trust verify needs a name in host, not an address");
    }
    return { mode: "verify", ca: s.caCert };
  }
  const fingerprint = normalFingerprint(s.fingerprint);
  if (fingerprint === null) {
    throw new Error(
      "trust pin needs fingerprint, a SHA-256 of 64 hexadecimal digits. The method tls shows a candidate",
    );
  }
  return { mode: "pin", fingerprint };
}

/** The six-digit code of RFC 6238 (SHA-1, 30 seconds) for a base32 secret. */
export async function totp(secret: string, ms: number): Promise<string> {
  const plain = secret.replace(/[\s=-]/g, "").toUpperCase();
  if (!/^[A-Z2-7]{16,}$/.test(plain)) {
    throw new Error("totpSecret is not a base32 secret");
  }
  const bytes: number[] = [];
  let bits = 0, value = 0;
  for (const c of plain) {
    value = (value << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 255);
      value &= (1 << bits) - 1;
    }
  }
  const key = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(bytes),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(ms / 30000)));
  const mac = new DataView(
    await crypto.subtle.sign("HMAC", key, counter.buffer),
  );
  const at = mac.getUint8(mac.byteLength - 1) & 15;
  return String((mac.getUint32(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** The JSON of an answer, or an error that does not quote it. */
function jsonOf(answer: Answer, where: string): unknown {
  try {
    return JSON.parse(answer.text ?? "");
  } catch {
    throw new UnitError("not-json", where);
  }
}

const Envelope = z.object({ ok: z.boolean(), result: z.unknown() });

/** The checked result: status 200, ok true, and each field that we use. */
function resultOf<T>(answer: Answer, where: string, shape: z.ZodType<T>): T {
  if (answer.status !== 200) {
    throw new UnitError(`http-${answer.status}`, where);
  }
  const envelope = Envelope.safeParse(jsonOf(answer, where));
  if (!envelope.success) throw new UnitError("shape", where);
  if (!envelope.data.ok) throw new UnitError("not-ok", where);
  const result = shape.safeParse(envelope.data.result);
  if (!result.success) throw new UnitError("shape", where);
  return result.data;
}

/** A sign-in is blocked until a person clears it. */
export class BlockedError extends Error {
  /** Names the reason and the one step. */
  constructor(
    s: { reason: string | null; at?: string; retryFrom?: string | null },
  ) {
    super(
      `Sign-in is blocked: ${s.reason ?? "unknown"}${
        s.at ? `, ${s.at}` : ""
      }. ` +
        (s.retryFrom ? `A new try makes sense from ${s.retryFrom}. ` : "") +
        `Check the settings and the unit, then ${CLEAR_STEP}`,
    );
    this.name = "BlockedError";
  }
}

const Text = z.string().max(253).regex(/^[\x20-\x7e]*$/);
const Percent = z.number().min(0).max(100);
const Bytes = z.number().nonnegative().finite();
/** A file name for a record: no control or direction characters. */
const FileName = z.string().min(1).max(255).regex(/^[^\p{C}\p{Zl}\p{Zp}]+$/u);

/** A connection to one unit, for one run. */
class Unit {
  readonly #buffer: Uint8Array;
  #token: string | undefined;

  constructor(
    readonly target: Target,
    readonly trust: Trust,
    readonly clock: Clock,
    readonly limits: Limits,
  ) {
    this.#buffer = new Uint8Array(limits.bytes);
  }

  async ask(
    route: Route,
    form?: URLSearchParams,
    ms = this.limits.requestMs,
  ): Promise<Answer> {
    const [method, path] = ROUTES[route];
    const clock = new Clock(ms, this.clock);
    const ask: Ask = { method, path, where: route, token: this.#token, form };
    try {
      return await send(this.target, this.trust, ask, this.#buffer, clock);
    } finally {
      clock.stop();
    }
  }

  async read<T>(route: Route, shape: z.ZodType<T>): Promise<T> {
    return resultOf(await this.ask(route), route, shape);
  }

  /**
   * One sign-in. "started" is stored before the request, so that a crash
   * leaves a block. Each end that is not good leaves one too.
   */
  async signIn(ctx: Context, user: string, password: string): Promise<void> {
    const store = (s: Pick<SignIn, "state" | "reason" | "retryFrom">) =>
      ctx.writeResource("signin", "signin", {
        ...s,
        at: new Date().toISOString(),
        step: s.state === "ok" ? null : CLEAR_STEP,
      });
    const block = async (reason: string, retryFrom: string | null = null) => {
      await store({ state: "blocked", reason, retryFrom });
      return new BlockedError({ reason, retryFrom });
    };
    await store({
      state: "started",
      reason: "a sign-in started and its answer was not stored",
      retryFrom: null,
    });
    const form = new URLSearchParams({ user, passwd: password, expire: "300" });
    let answer: Answer;
    try {
      answer = await this.ask("login", form);
    } catch (e) {
      if (e instanceof CancelledError) throw e; // "started" stays: a block
      throw await block(e instanceof UnitError ? e.problem : "no answer");
    }
    if (answer.status === 429) {
      const seconds = waitSeconds(answer);
      if (seconds === null) {
        throw await block(
          "too many tries, the unit answered 429 and gave no clear time",
        );
      }
      throw await block(
        "too many tries, the unit answered 429",
        new Date(Date.now() + seconds * 1000).toISOString(),
      );
    }
    if (answer.status === 401 || answer.status === 403) {
      throw await block("the unit refused the user, the password or the code");
    }
    let result: Record<string, unknown>;
    try {
      result = resultOf(answer, "login", z.record(z.string(), z.unknown()));
    } catch (e) {
      throw await block(e instanceof UnitError ? e.problem : "shape");
    }
    if (result.two_step_required !== undefined) {
      throw await block("the unit wants a person to approve on its screen");
    }
    if (
      typeof result.token !== "string" || !/^[0-9a-f]{64}$/.test(result.token)
    ) throw await block("shape");
    this.#token = result.token;
    await store({ state: "ok", reason: null, retryFrom: null });
  }

  /** One try, with its own time limit, also after a cancel. */
  async signOut(): Promise<"done" | "failed"> {
    if (this.#token === undefined) return "done";
    const clock = new Clock(this.limits.signOutMs);
    const [method, path] = ROUTES.logout;
    const ask: Ask = { method, path, where: "logout", token: this.#token };
    try {
      const a = await send(this.target, this.trust, ask, this.#buffer, clock);
      resultOf(a, "logout", z.unknown());
      return "done";
    } catch {
      return "failed";
    } finally {
      this.#token = undefined;
      clock.stop();
    }
  }
}

/** The wait of an answer 429, 1 second to one day. null: the unit gave no clear time. */
function waitSeconds(answer: Answer): number | null {
  try {
    const body = jsonOf(answer, "login") as {
      result?: { remaining_time?: unknown };
    } | null;
    const n = body?.result?.remaining_time;
    if (typeof n === "number" && n >= 1 && n <= 86400) return Math.ceil(n);
  } catch { /* no clear time */ }
  return null;
}

/** The identity and the shared fields of each signed-in record. */
interface Opened {
  model: string | null;
  firmware: string | null;
  twoFactorEnabled: boolean;
  verdict: "ok" | "other-model" | "model-unknown";
}

/** Signs in, proves the model, does the work, and tries to sign out. */
async function session<T>(
  ctx: Context,
  tools: Tools,
  runMs: number,
  work: (unit: Unit, s: Settings, o: Opened) => Promise<T>,
): Promise<{ opened: Opened; out: T; signOut: "done" | "failed" }> {
  const s = settingsOf(ctx);
  const trust = trustOf(s);
  if (s.password === undefined) {
    throw new Error("The setting password is empty");
  }
  if (!ctx.readResource) throw new Error("This Swamp cannot read stored data");
  const stored = await ctx.readResource("signin");
  if (stored !== null) {
    const last = SignInSchema.safeParse(stored);
    if (!last.success) {
      throw new BlockedError({
        reason: "the stored sign-in state is not clear",
      });
    }
    if (last.data.state === "started" || last.data.state === "blocked") {
      throw new BlockedError(last.data);
    }
  }
  const clock = new Clock(runMs, ctx.signal);
  let unit: Unit | undefined;
  let signOut: "done" | "failed" = "done";
  let opened: Opened;
  let out: T;
  try {
    const target = await resolveTarget(s.host, s.port, tools.lookup, clock);
    unit = new Unit(target, trust, clock, tools.limits);
    const { enabled } = await unit.read(
      "twoFactor",
      z.object({ enabled: z.boolean() }),
    );
    let password = s.password;
    if (enabled) {
      if (s.totpSecret === undefined) {
        throw new Error(
          "2FA is on, and the setting totpSecret is empty. No sign-in was sent",
        );
      }
      password += await totp(s.totpSecret, Date.now());
    }
    // The unit refuses other forms before it looks at them.
    if (!/^[\x20-\x7e]{5,63}$/.test(password)) {
      throw new Error(
        "The password does not have the form that the unit takes. No sign-in was sent",
      );
    }
    await unit.signIn(ctx, s.user, password);
    opened = await identify(unit, enabled);
    out = await work(unit, s, opened);
  } finally {
    clock.stop();
    if (unit) signOut = await unit.signOut();
    if (signOut === "failed") {
      ctx.logger?.warning("The sign-out failed; the session ends by itself");
    }
  }
  return { opened, out, signOut };
}

/** Runs the reads in one session and then stores one record. On another model nothing more is read. */
async function withUnit(
  ctx: Context,
  tools: Tools,
  spec: "status" | "ports" | "media",
  read: (
    unit: Unit,
    s: Settings,
    o: Opened,
  ) => Promise<Record<string, unknown> & { verdict: string }>,
  empty: Record<string, unknown>,
): Promise<{ dataHandles: unknown[] }> {
  const { opened, out: body, signOut } = await session(
    ctx,
    tools,
    tools.limits.runMs,
    async (unit, s, o) =>
      o.verdict === "ok"
        ? await read(unit, s, o)
        : { ...empty, verdict: o.verdict },
  );
  // A cancel that lands during the last read stores nothing.
  if (ctx.signal?.aborted) throw new CancelledError();
  const handle = await ctx.writeResource(spec, spec, {
    checkedAt: new Date().toISOString(),
    model: opened.model,
    signOut,
    ...body,
  });
  if (body.verdict === "other-model") {
    throw new Error("The unit is not an RM4PE. Nothing more was read");
  }
  if (body.verdict === "model-unknown") {
    throw new Error("The unit gave no clear model. Nothing more was read");
  }
  if (body.verdict !== "ok") {
    throw new Error(
      `Read incomplete: ${missing(body)}. The record is stored`,
    );
  }
  ctx.logger?.info("Read complete");
  return { dataHandles: [handle] };
}

/** Names what is unavailable. The names and reasons are our own words. */
function missing(body: Record<string, unknown>): string {
  if (typeof body.reason === "string") return body.reason;
  return Object.entries(body.parts as Record<string, Part>)
    .filter(([, p]) => p.state === "unavailable")
    .map(([name, p]) => `${name} (${p.reason})`).join(", ");
}

async function identify(
  unit: Unit,
  twoFactorEnabled: boolean,
): Promise<Opened> {
  const short = z.string().regex(/^[A-Za-z0-9 ._-]{1,40}$/);
  try {
    const v = await unit.read(
      "version",
      z.object({ model: short, version: short }),
    );
    const same = v.model.toUpperCase() === MODEL;
    return {
      model: v.model,
      firmware: same ? v.version : null,
      twoFactorEnabled,
      verdict: same ? "ok" : "other-model",
    };
  } catch (e) {
    if (!(e instanceof UnitError)) throw e;
    return {
      model: null,
      firmware: null,
      twoFactorEnabled,
      verdict: "model-unknown",
    };
  }
}

type Part = { state: string; reason: string | null; value: unknown };

/** One part. A failure of the unit is stored as the reason, not thrown. */
async function readPart<T>(
  unit: Unit,
  route: Route,
  shape: z.ZodType<T>,
  pick: (raw: T) => Record<string, unknown>,
): Promise<Part> {
  try {
    const value = pick(await unit.read(route, shape));
    return { state: "read", reason: null, value };
  } catch (e) {
    if (!(e instanceof UnitError)) throw e;
    return { state: "unavailable", reason: e.problem, value: null };
  }
}

const flag = z.boolean();
const online = z.object({ online: flag });

async function readStatus(unit: Unit, s: Settings, o: Opened) {
  const parts: Record<keyof typeof PARTS, Part> = {
    load: await readPart(
      unit,
      "info",
      z.object({
        system: z.object({ kvmd: z.object({ version: Text }) }),
        health: z.object({
          cpu: z.object({ percent: Percent }),
          mem: z.object({ percent: Percent }),
          temp: z.object({ cpu: z.number().min(-60).max(200) }),
        }),
        extras: z.object({
          webterm: z.object({ enabled: flag, started: flag }),
        }),
      }),
      (r) => ({
        kvmdVersion: r.system.kvmd.version,
        cpuPercent: r.health.cpu.percent,
        memoryPercent: r.health.mem.percent,
        cpuCelsius: r.health.temp.cpu,
        webTerminalServiceEnabled: confirmed(r.extras.webterm.enabled),
        webTerminalServiceStarted: confirmed(r.extras.webterm.started),
      }),
    ),
    hostname: await readPart(
      unit,
      "hostname",
      z.object({ hostname: Text.min(1) }),
      (r) => ({ hostname: r.hostname }),
    ),
    time: await readPart(
      unit,
      "time",
      z.object({ time: z.number().int().positive(), timezone_name: Text }),
      (r) => ({
        offsetSeconds: r.time - Math.floor(Date.now() / 1000),
        timezone: r.timezone_name,
      }),
    ),
    network: await readPart(
      unit,
      "network",
      z.object({
        config: z.object({
          is_dhcp: flag,
          ip_address: Text.min(1),
          state: Text.min(1),
        }),
      }),
      ({ config: c }) => ({
        dhcp: confirmed(c.is_dhcp),
        address: c.ip_address,
        state: c.state,
      }),
    ),
    otg: await readPart(
      unit,
      "otg",
      z.object({
        start_cdrom: flag,
        start_flash: flag,
        enable_mic: flag,
        enable_camera: flag,
        enable_mtp: flag,
        applying: flag,
      }),
      (r) => ({
        cdrom: r.start_cdrom,
        flash: r.start_flash,
        microphone: r.enable_mic,
        camera: r.enable_camera,
        mtp: r.enable_mtp,
        applying: r.applying,
      }),
    ),
    activePortInput: await readPart(
      unit,
      "hid",
      z.object({ keyboard: online, mouse: online }),
      (r) => ({
        keyboardOnline: r.keyboard.online,
        mouseOnline: r.mouse.online,
      }),
    ),
    video: await readPart(
      unit,
      "streamer",
      z.object({ streamer: z.object({ source: online }).nullable() }),
      (r) => ({
        stream: r.streamer === null ? "none" : "running",
        streamerSaysOnline: r.streamer?.source.online ?? null,
      }),
    ),
    atx: await readPart(
      unit,
      "atx",
      z.object({ enabled: flag, busy: flag, power: z.enum(["on", "off"]) }),
      (r) => ({
        enabled: confirmed(r.enabled),
        busy: r.enabled ? r.busy : null,
        power: r.enabled ? r.power : "unknown",
      }),
    ),
    fingerbot: s.fingerbotExpected
      ? await readPart(
        unit,
        "fingerbot",
        z.object({ battery: Percent }),
        (r) => ({ batteryPercent: r.battery }),
      )
      : { state: "not-checked", reason: null, value: null },
    cloud: await readPart(
      unit,
      "cloud",
      z.object({ enabled: flag, result: z.enum(["success", "failed"]) }),
      (r) => ({
        enabled: r.enabled,
        deviceReportsBound: confirmed(r.result === "success"),
      }),
    ),
    tailscale: await readPart(
      unit,
      "tailscale",
      z.object({ running: flag }),
      (r) => ({ running: confirmed(r.running) }),
    ),
    zerotier: await readPart(
      unit,
      "zerotier",
      z.object({ enabled: flag, process_running: flag }),
      (r) => ({
        enabled: confirmed(r.enabled),
        running: confirmed(r.process_running),
      }),
    ),
    netbird: await readPart(
      unit,
      "netbird",
      z.object({
        // false means that the unit could not ask its own service.
        success: z.literal(true),
        running: flag,
        connected: flag,
      }),
      (r) => ({
        running: confirmed(r.running),
        connected: r.running ? r.connected : null,
      }),
    ),
  };
  const whole = Object.values(parts).every((p) => p.state !== "unavailable");
  return {
    verdict: whole ? "ok" : "incomplete",
    firmware: o.firmware,
    twoFactorEnabled: o.twoFactorEnabled,
    parts,
  };
}

const four = z.array(flag).length(4);
const NO_PORTS = { reason: null, activePort: null, ports: null };
const SwitchState = z.object({
  model: z.object({ ports: z.array(z.unknown()).length(4) }),
  summary: z.object({
    active_port: z.number().int().min(-1).max(3),
  }),
  video: z.object({ links: four }),
  usb_otg: z.object({ links: four }),
});

async function readPorts(unit: Unit, s: Settings) {
  try {
    const r = await unit.read("switch", SwitchState);
    const active = r.summary.active_port;
    return {
      verdict: "ok",
      reason: null,
      activePort: active < 0 ? null : active + 1,
      ports: ([1, 2, 3, 4] as const).map((port) => ({
        port,
        name: s.portNames[`${port}`] ?? null,
        active: active === port - 1,
        hdmiLink: r.video.links[port - 1],
        usbLink: r.usb_otg.links[port - 1],
      })),
    };
  } catch (e) {
    if (!(e instanceof UnitError)) throw e;
    return { ...NO_PORTS, verdict: "incomplete", reason: e.problem };
  }
}

const NO_MEDIA = {
  reason: null,
  enabled: null,
  online: null,
  busy: null,
  transferring: null,
  drive: null,
  storageDrive: null,
  images: null,
  freeBytes: null,
  totalBytes: null,
};

const drive = z.object({
  image: z.object({ name: FileName }).nullable(),
  connected: flag,
  cdrom: flag,
  rw: flag,
});
/** A transfer: an object while one runs, else null. A missing field is refused. */
const transfer = z.record(z.string(), z.unknown()).nullable();
const Msd = z.discriminatedUnion("enabled", [
  // Switched off: the unit only hides its drives. One can still be connected.
  z.object({
    enabled: z.literal(false),
    online: z.literal(false),
    busy: flag,
    drive: z.null(),
    storage: z.null(),
    drive_partition: z.null().optional(),
  }),
  z.object({
    enabled: z.literal(true),
    online: flag,
    busy: flag,
    drive,
    drive_partition: z.object({ connected: flag, rw: flag }).nullable(),
    storage: z.object({
      images: z.record(FileName, z.object({ complete: flag, size: Bytes }))
        .refine((v) => Object.keys(v).length <= 1000),
      parts: z.object({ "": z.object({ free: Bytes, size: Bytes }) }),
      downloading: transfer,
      uploading: transfer,
    }),
  }),
]);

async function readMedia(unit: Unit) {
  try {
    const r = await unit.read("msd", Msd);
    const { enabled, online, busy } = r;
    if (!r.enabled) {
      const reason =
        "virtual media is off, so the unit does not say if a drive is still connected";
      return {
        ...NO_MEDIA,
        verdict: "incomplete",
        reason,
        enabled,
        online,
        busy,
      };
    }
    const { drive, drive_partition: whole, storage } = r;
    return {
      verdict: whole === null ? "incomplete" : "ok",
      reason: whole === null
        ? "the state of the storage drive is unknown"
        : null,
      enabled,
      online,
      busy,
      transferring: storage.downloading !== null || storage.uploading !== null,
      drive: {
        image: drive.image?.name ?? null,
        mounted: drive.connected,
        cdrom: drive.cdrom,
        writable: drive.rw,
      },
      storageDrive: whole && { connected: whole.connected, writable: whole.rw },
      images: Object.entries(storage.images).map(([name, i]) => ({
        name,
        bytes: i.size,
        complete: i.complete,
      })),
      freeBytes: storage.parts[""].free,
      totalBytes: storage.parts[""].size,
    };
  } catch (e) {
    if (!(e instanceof UnitError)) throw e;
    return { ...NO_MEDIA, verdict: "incomplete", reason: e.problem };
  }
}

/** Runs one signed-in read. The tests give their own tools. */
export function readUnit(
  kind: "status" | "ports" | "media",
  ctx: Context,
  tools: Tools = TOOLS,
): Promise<{ dataHandles: unknown[] }> {
  switch (kind) {
    case "status":
      return withUnit(ctx, tools, "status", readStatus, {
        firmware: null,
        twoFactorEnabled: null,
        parts: null,
      });
    case "ports":
      return withUnit(ctx, tools, "ports", readPorts, NO_PORTS);
    case "media":
      return withUnit(ctx, tools, "media", readMedia, NO_MEDIA);
  }
}

/** The active port, 1 to 4. null: the unit says that there is none. */
async function activePort(unit: Unit): Promise<number | null> {
  const { active_port } = (await unit.read("switch", SwitchState)).summary;
  return active_port < 0 ? null : active_port + 1;
}

/** Refuses while the last switch has no clear end, or its record is not clear. */
async function checkLastSwitch(ctx: Context): Promise<void> {
  if (!ctx.readResource) throw new Error("This Swamp cannot read stored data");
  let why = "its record cannot be read";
  try {
    const stored = await ctx.readResource("switch");
    if (stored === null) return;
    const last = SwitchSchema.safeParse(stored);
    if (last.success) {
      if (last.data.result !== "sent" && last.data.result !== "unclear") return;
      why = `${last.data.result}, ${last.data.at}`;
    }
  } catch { /* a record that cannot be read blocks too */ }
  throw new Error(
    `Port switching is blocked: the last switch has no clear end (${why}). ` +
      "Look at the unit's own page: see which port is active and that no switch is still running. " +
      `Then ${SWITCH_STEP}`,
  );
}

/** Why the virtual media forbids a switch, or null. The media would move to the other computer. */
async function mediaForbids(unit: Unit): Promise<string | null> {
  const m = await readMedia(unit);
  if (m.verdict !== "ok" || !m.online) {
    return `the state of the virtual media is not known${
      m.reason ? ` (${m.reason})` : ""
    }`;
  }
  if (m.drive?.mounted || m.storageDrive?.connected) {
    return "virtual media is connected. Disconnect it on the unit's page first";
  }
  if (m.busy || m.transferring) return "the virtual media is busy";
  return null;
}

/**
 * The one request that switches. "none": no complete answer of the unit's own
 * program, so the switch can still come later.
 */
async function askSwitch(
  unit: Unit,
  to: PortNumber,
): Promise<"ok" | "error" | "none"> {
  try {
    const answer = await unit.ask(
      `switchTo${to}`,
      undefined,
      unit.limits.switchMs,
    );
    // These two come from the web server in front of the program.
    if (answer.status === 502 || answer.status === 504) return "none";
    const said = Envelope.safeParse(jsonOf(answer, "switch"));
    if (!said.success) return "none";
    return answer.status === 200 && said.data.ok ? "ok" : "error";
  } catch (e) {
    if (e instanceof UnitError) return "none";
    throw e;
  }
}

/** Looks until the port is active, at most five times. undefined: the last look failed. */
async function lookFor(
  unit: Unit,
  to: PortNumber,
): Promise<number | null | undefined> {
  let seen: number | null | undefined;
  for (let i = 0; i < LOOKS && seen !== to; i++) {
    try {
      if (i > 0) await unit.clock.pause(unit.limits.lookMs, "switch");
      seen = await activePort(unit);
    } catch (e) {
      if (!(e instanceof UnitError)) throw e;
      seen = undefined;
    }
  }
  return seen;
}

/**
 * Makes another port the active one. One request, never repeated. The record
 * "sent" is stored before it, so that a run that stops leaves a block.
 */
export async function switchPort(
  args: unknown,
  ctx: Context,
  tools: Tools = TOOLS,
): Promise<{ dataHandles: unknown[] }> {
  const parsed = SwitchArgs.safeParse(args);
  if (!parsed.success) {
    throw new Error(
      "switchPort needs from and to, whole numbers from 1 to 4, and approved=switch",
    );
  }
  const from = parsed.data.from as PortNumber;
  const to = parsed.data.to as PortNumber;
  if (from === to) throw new Error("from and to are the same port");
  if (settingsOf(ctx).switchFirmware === undefined) {
    throw new Error(
      "Port switching is off: the setting switchFirmware is empty. Nothing was sent",
    );
  }
  await checkLastSwitch(ctx);

  const store = (r: Partial<SwitchRecord> & Pick<SwitchRecord, "result">) =>
    ctx.writeResource("switch", "switch", {
      at: new Date().toISOString(),
      from,
      to,
      before: from,
      after: null,
      answer: null,
      step: r.result === "sent" || r.result === "unclear" ? SWITCH_STEP : null,
      ...r,
    });
  const refuse = (why: string) =>
    new Error(`Refused: ${why}. No switch was sent`);

  const { out } = await session(
    ctx,
    tools,
    tools.limits.switchRunMs,
    async (unit, s, o) => {
      if (o.verdict !== "ok") throw refuse("the unit is not a clear RM4PE");
      if (o.firmware !== s.switchFirmware) {
        throw refuse(
          `the unit has firmware ${o.firmware}, and switchFirmware names another one`,
        );
      }
      let before: number | null;
      try {
        before = await activePort(unit);
      } catch (e) {
        if (!(e instanceof UnitError)) throw e;
        throw refuse(`the ports could not be read (${e.problem})`);
      }
      if (before === to) {
        return await store({
          result: "already-active",
          before: to,
          after: to,
        });
      }
      if (before !== from) {
        throw refuse(`the active port is ${before ?? "none"}, not ${from}`);
      }
      const media = await mediaForbids(unit);
      if (media !== null) throw refuse(media);

      await store({ result: "sent" });
      const answer = await askSwitch(unit, to);
      const after = await lookFor(unit, to);
      if (after === undefined) {
        await store({ result: "sent", answer });
        throw new Error(
          `The switch was sent, and the ports could not be read after it. Look at the unit's own page, then ${SWITCH_STEP}`,
        );
      }
      if (
        answer === "none" || after === null ||
        (answer === "error" && after === to)
      ) {
        await store({ result: "unclear", after, answer });
        throw new Error(
          `The end of the switch is unclear: the unit reports port ${
            after ?? "none"
          }, and it can still switch. Look at the unit's own page, then ${SWITCH_STEP}`,
        );
      }
      if (after !== to) {
        await store({ result: "not-switched", after, answer });
        throw new Error(
          `Not switched: the unit answered ${answer} and reports port ${after}`,
        );
      }
      return await store({ result: "switched", after, answer });
    },
  );
  ctx.logger?.info("The port is active");
  return { dataHandles: [out] };
}

/** Reads the served certificate. No password and no HTTP request is sent. */
export async function readTls(
  ctx: Context,
  tools: Tools = TOOLS,
): Promise<{ dataHandles: unknown[] }> {
  const s = settingsOf(ctx);
  const clock = new Clock(tools.limits.requestMs, ctx.signal);
  try {
    const target = await resolveTarget(s.host, s.port, tools.lookup, clock);
    const c = await readCertificate(target, clock);
    const pinned = normalFingerprint(s.fingerprint);
    if (s.fingerprint !== undefined && pinned === null) {
      throw new Error("Settings are not valid: fingerprint");
    }
    const handle = await ctx.writeResource("tls", "tls", {
      checkedAt: new Date().toISOString(),
      host: s.host,
      port: s.port,
      candidateFingerprint: c.fingerprint,
      statement: CANDIDATE,
      matchesSetting: pinned === null ? null : pinned === c.fingerprint,
      subject: c.subject,
      names: c.names,
      namesTruncated: c.namesTruncated,
      validFrom: c.validFrom,
      validTo: c.validTo,
      expired: c.validTo === null ? null : Date.parse(c.validTo) < Date.now(),
    });
    ctx.logger?.info(CANDIDATE);
    return { dataHandles: [handle] };
  } finally {
    clock.stop();
  }
}

const none = z.object({});
const record = <S extends z.ZodType>(description: string, schema: S) => ({
  description,
  schema,
  lifetime: "30d" as const,
  garbageCollection: 48,
});

/** The Swamp behavior type. */
export const model = {
  type: "@jpisgeek/comet-x",
  version: "2026.12.30.2",
  description:
    "Reads one GL.iNet Comet X (GL-RM4PE) on the local network: served certificate, status, the four ports and virtual media. It can switch the active port, if the owner turns that on. It changes no setting, media or power of the unit.",
  globalArguments: GlobalArgsSchema,
  resources: {
    tls: record("The certificate that the unit serves.", TlsSchema),
    status: record("Health and security facts of the unit.", StatusSchema),
    ports: record("Ports 1 to 4: active, HDMI link, USB link.", PortsSchema),
    media: record("Images, the mounted image and free space.", MediaSchema),
    signin: {
      description:
        "State of the last sign-in. After one that was not good it stops the next one.",
      schema: SignInSchema,
      lifetime: "infinite" as const,
      garbageCollection: 10,
    },
    switch: {
      description:
        "The last port switch. After one without a clear end it stops the next one.",
      schema: SwitchSchema,
      lifetime: "infinite" as const,
      garbageCollection: 10,
    },
  },
  methods: {
    tls: {
      description:
        "Read the served certificate. No sign-in. The fingerprint is a candidate, not a proof.",
      arguments: none,
      execute: (_: unknown, ctx: Context) => readTls(ctx),
    },
    status: {
      description:
        "Read firmware, load, network, 2FA, cloud, VPN, input, video and ATX. Signs in and tries to sign out.",
      arguments: none,
      execute: (_: unknown, ctx: Context) => readUnit("status", ctx),
    },
    ports: {
      description:
        "Read which port is active, and the HDMI and USB link of each port. Signs in and tries to sign out.",
      arguments: none,
      execute: (_: unknown, ctx: Context) => readUnit("ports", ctx),
    },
    media: {
      description:
        "Read the images, the mounted image and the free space. Signs in and tries to sign out.",
      arguments: none,
      execute: (_: unknown, ctx: Context) => readUnit("media", ctx),
    },
    switchPort: {
      description:
        "Make another port the active one: picture, keyboard, mouse and virtual media go to that computer. Off until switchFirmware is set. Refused if from is not the active port, or if virtual media is connected or not known. Sends one request and reads the port back.",
      arguments: SwitchArgs,
      execute: (args: z.infer<typeof SwitchArgs>, ctx: Context) =>
        switchPort(args, ctx),
    },
    switchClear: {
      description:
        "Lift the block after a switch without a clear end. First look at the unit's own page: which port is active, and is no switch still running. Contacts nothing.",
      arguments: z.object({
        approved: z.literal("clear").describe("Write clear to confirm"),
      }),
      execute: async (args: { approved: "clear" }, ctx: Context) => {
        if (args.approved !== "clear") {
          throw new Error("approved must be clear");
        }
        const handle = await ctx.writeResource("switch", "switch", {
          at: new Date().toISOString(),
          result: "cleared",
          from: null,
          to: null,
          before: null,
          after: null,
          answer: null,
          step: null,
        });
        return { dataHandles: [handle] };
      },
    },
    signInClear: {
      description:
        "Lift the block after a sign-in that was not good. Check the password and the unit first. Contacts nothing.",
      arguments: z.object({
        approved: z.literal("clear").describe("Write clear to confirm"),
      }),
      execute: async (args: { approved: "clear" }, ctx: Context) => {
        if (args.approved !== "clear") {
          throw new Error("approved must be clear");
        }
        const handle = await ctx.writeResource("signin", "signin", {
          state: "cleared",
          reason: null,
          at: new Date().toISOString(),
          retryFrom: null,
          step: null,
        });
        return { dataHandles: [handle] };
      },
    },
  },
};
