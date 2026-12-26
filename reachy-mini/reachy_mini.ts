import { z } from "npm:zod@4";
import {
  checkWav,
  inQuietHours,
  type Ledger,
  Ledger as LedgerSchema,
  nextBudget,
  OwnedName,
  PhraseKey,
  Phrases,
  QuietHours,
  randomHex,
  sha256Hex,
  SpeakBudget,
  SpeakLimits,
  SpeechCancelled,
  speechDeps,
  synthesizeSay,
  upgradeLedger,
  voiceListed,
  VoiceName,
} from "./speech.ts";
import {
  expressionGotoBody,
  ExpressionName,
  expressionPlayPath,
  Expressions,
  expressKey,
  StartGotoSeconds,
} from "./expressions.ts";
import {
  AntennaPreset,
  antennasGotoBody,
  lookGotoBody,
  LookPreset,
} from "./poses.ts";
import {
  assessHealth,
  Health,
  HealthReplies,
  type HealthRouteKey,
  HealthRoutes,
  HealthTimeoutMs,
} from "./health.ts";

// Status reads and gated writes for a Reachy Mini daemon HTTP API (port 8000).
// Writes are off by default (see writesEnabled, allowedWrites and approved).
// The status method sends GET requests to a fixed route list only. No route comes
// from arguments. The method stores named scalar fields only; it drops
// camera-derived data, the identity fields the daemon returns and free text
// before it writes data. It does store the configured baseUrl.

/** Per-request timeout in milliseconds. */
export const TimeoutMs = 5_000;
/** Largest response body read, in bytes. A larger body fails the route. */
export const MaxBytes = 64 * 1024;

/** The only routes this model calls. Every one is a GET. */
export const StatusRoutes = Object.freeze(
  {
    daemon: "/api/daemon/status",
    appLock: "/api/daemon/robot-app-lock-status",
    motors: "/api/motors/status",
    app: "/api/apps/current-app-status",
  } as const,
);
type RouteKey = keyof typeof StatusRoutes;

function ipv4(host: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  return octets.every((o) => o <= 255) ? octets : null;
}

/** True for a numeric loopback address (127.0.0.0/8 or ::1). Names are not loopback here. */
export function isLoopback(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return host === "::1" || ipv4(host)?.[0] === 127;
}

/**
 * True when the host may be a robot: a numeric IP address in loopback,
 * RFC 1918 private, CGNAT (shared address space) or IPv6 unique-local space.
 * Every host name is refused, `localhost` included, so no name lookup is ever
 * made and none can change the destination (no DNS rebinding). Public,
 * link-local (including the cloud metadata address), unspecified and
 * multicast addresses are refused. The daemon itself accepts an IP address in
 * the Host header.
 */
export function isAllowedHost(hostname: string): boolean {
  if (isLoopback(hostname)) return true;
  const o = ipv4(hostname);
  if (o) {
    return o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
      (o[0] === 192 && o[1] === 168) ||
      (o[0] === 100 && o[1] >= 64 && o[1] <= 127);
  }
  const v6 = /^\[([0-9a-f:.]+)\]$/i.exec(hostname)?.[1].toLowerCase();
  // Unique-local: the first group has exactly four hex digits and starts fc or fd.
  return v6 !== undefined && /^f[cd][0-9a-f]{2}:/.test(v6);
}

/**
 * Base URL of the daemon: scheme, an allowed host (see isAllowedHost) and an
 * optional port. No path, credentials, query or fragment.
 */
export const BaseUrl = z.string().max(256)
  // Printable ASCII only: no spaces, tabs, line breaks or other controls,
  // which URL parsing would silently drop.
  .regex(/^[\x21-\x7e]+$/, "Expected printable ASCII with no whitespace")
  .refine(
    (value) => {
      if (!URL.canParse(value)) return false;
      const url = new URL(value);
      // The value must already be canonical: exactly scheme://host[:port],
      // with an optional trailing slash. What is checked is what is stored.
      return (url.protocol === "http:" || url.protocol === "https:") &&
        (value === url.origin || value === `${url.origin}/`);
    },
    "Expected canonical http(s)://host[:port] with no path, credentials, query or fragment",
  ).refine(
    // Zod runs every check, so guard the parse here too.
    (value) => URL.canParse(value) && isAllowedHost(new URL(value).hostname),
    "Host must be a loopback, private (RFC 1918), CGNAT or IPv6 unique-local IP address",
  );

/** A daemon hardware_id: the robot's audio-device USB serial. */
const HardwareId = z.string().regex(/^[A-Za-z0-9._-]{4,128}$/);

/** Pattern for a dataset or recorded-move name used in a path segment. */
const Segment = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/);
const MotorModeValue = z.enum(["enabled", "disabled", "gravity_compensation"]);

/**
 * One allowed write. Each entry names a method and its exact target:
 * `move:wake_up`, `move:goto_sleep`, `move:recorded:<dataset>/<move>`,
 * `moveStop`, or `setMotorMode:<mode>`.
 */
export const WriteKey = z.string().regex(
  /^(move:(wake_up|goto_sleep|recorded:[A-Za-z0-9][A-Za-z0-9._-]{0,63}\/[A-Za-z0-9][A-Za-z0-9._-]{0,63})|moveStop|setMotorMode:(enabled|disabled|gravity_compensation)|speak:[a-z0-9_]{1,32}(:quiet-hours)?|express:[a-z0-9_]{1,32}(:quiet-hours)?|look:(neutral|left|right|up|down|tilt_left|tilt_right)|antennas:(neutral|half|folded))$/,
);

const Config = z.strictObject({
  baseUrl: BaseUrl.describe(
    "Daemon address: http(s)://<robot-ip>:8000, with a private or loopback IP address",
  ),
  // The daemon serves plain HTTP only. Plain HTTP to a host that is not
  // loopback is refused unless the definition opts in here.
  allowInsecureHttp: z.boolean().default(false).describe(
    "Allow plain http:// to a host that is not loopback (the daemon serves HTTP only)",
  ),
  writesEnabled: z.boolean().default(false).describe(
    "Master switch for move, express, look, antennas, moveStop, setMotorMode and speak. Off by default",
  ),
  // 128: a full setup (each phrase and sound move with its quiet-hours entry,
  // every pose preset) needs more than 32 entries.
  allowedWrites: z.array(WriteKey).max(128).default([]).describe(
    "Exact writes allowed, e.g. move:wake_up, moveStop, setMotorMode:disabled",
  ),
  // Identity pin against address drift (not cryptographic proof: the daemon
  // has no authentication and can be spoofed on the LAN). Required when
  // writes are enabled; status works without it.
  // Sensitive: Swamp refuses a literal value and masks it in output, so it
  // comes from a vault expression.
  expectedHardwareId: HardwareId.meta({ sensitive: true }).optional().describe(
    "The robot's hardware_id (GET /api/daemon/hardware-id), from a vault expression. Required when writesEnabled is true",
  ),
  // Speech (speak method). Fixed phrases only; the voice must be allowlisted
  // because macOS say silently falls back to its default for unknown names.
  phrases: Phrases.default({}).describe(
    "Phrases speak may say: key ([a-z0-9_], up to 32) to text (up to 200 printable characters)",
  ),
  // Voice names must match a `say -v ?` line exactly (for example
  // "Ava (Premium)" or "Daniel"). Samantha is listed only as
  // "Samantha (English (US))", a form say does not select reliably, and it is
  // also say's silent fallback, so it is not the default.
  speechVoices: z.array(VoiceName).min(1).max(16).default(["Daniel"]).describe(
    "Allowed macOS voices for speak, named exactly as say -v ? lists them",
  ),
  speechVoice: VoiceName.default("Daniel").describe(
    "The macOS voice speak uses; must be in speechVoices and listed by say -v ?",
  ),
  quietHours: QuietHours.optional().describe(
    "Quiet hours for speak, e.g. { start: 22:00, end: 08:00, timeZone: America/New_York }",
  ),
}).refine(
  ({ speechVoice, speechVoices }) => speechVoices.includes(speechVoice),
  "speechVoice must be one of speechVoices",
).refine(
  ({ writesEnabled, expectedHardwareId }) =>
    !writesEnabled || expectedHardwareId !== undefined,
  "writesEnabled: true needs expectedHardwareId (the robot's hardware_id)",
).refine(
  ({ baseUrl, allowInsecureHttp }) => {
    // An invalid baseUrl already has its own error; do not parse it here.
    if (!URL.canParse(baseUrl)) return true;
    const url = new URL(baseUrl);
    return url.protocol === "https:" || allowInsecureHttp ||
      isLoopback(url.hostname);
  },
  "Plain http:// to a host that is not loopback needs allowInsecureHttp: true",
);

// Swamp passes the definition's global arguments to the method arguments check
// too, so this method takes no arguments of its own and must not reject
// unknown keys.
const StatusArgs = z.object({});

const DaemonState = z.enum([
  "not_initialized",
  "starting",
  "running",
  "stopping",
  "stopped",
  "error",
  "unknown",
]);
const LockState = z.enum(["free", "local_app", "remote_session", "unknown"]);
const MotorMode = z.enum([
  "enabled",
  "disabled",
  "gravity_compensation",
  "unknown",
]);
const AppState = z.enum([
  "starting",
  "running",
  "done",
  "stopping",
  "error",
  "unknown",
]);
const Version = z.string().regex(/^[0-9A-Za-z.+-]{1,32}$/);
const AppName = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/);
const Text = z.string().max(MaxBytes);

// Route reply shapes. Each names the fields this model reads, with their types;
// other fields are allowed because the daemon adds fields between releases. A
// reply that does not match its shape is a failed route ("malformed"), not a
// successful read. Enum values the daemon adds later still match (they are
// strings) and are stored as "unknown".
const Replies = {
  // Required fields follow the daemon 1.16.0 OpenAPI `DaemonStatus`, so a
  // reply meant for another route cannot pass as a daemon status.
  daemon: z.object({
    robot_name: z.string().max(256),
    state: z.string().max(64),
    wireless_version: z.boolean(),
    desktop_app_daemon: z.boolean(),
    simulation_enabled: z.boolean().nullable(),
    mockup_sim_enabled: z.boolean().nullable(),
    // Checked as an object or null only. Its contents are not read, not
    // stored and not treated as checked data; the field is required only so
    // that a reply meant for another route cannot pass as a daemon status.
    // Operator decision, 2026-12-12 US Eastern (2026-12-13 UTC): reply checks require the documented
    // fields and allow extra or unchecked content.
    backend_status: z.record(z.string(), z.unknown()).nullable(),
    version: Text.nullable().optional(),
    error: Text.nullable().optional(),
  }),
  // Lock states are open-ended (future states are stored as "unknown"), so
  // the lock shape also refuses the keys that mark a daemon, motors or app
  // reply, to keep a reply meant for another route from passing.
  // looseObject keeps the other keys so the check can see them; the transform
  // then keeps only the fields this model reads.
  appLock: z.looseObject({
    state: z.string().max(64),
    holder_name: Text.nullable().optional(),
  }).refine(
    (reply) =>
      !["robot_name", "backend_status", "wireless_version", "mode", "info"]
        .some((key) => key in reply),
    "Reply belongs to another route",
  ).transform(({ state }) => ({ state })),
  motors: z.object({ mode: z.string().max(64) }),
  // The daemon answers JSON null when no app runs.
  app: z.union([
    z.null(),
    z.object({
      state: z.string().max(64),
      info: z.object({ name: Text, source_kind: z.string().max(64) }),
      error: Text.nullable().optional(),
    }),
  ]),
} as const;
type Replies = { [K in RouteKey]: z.infer<(typeof Replies)[K]> };

const Problem = z.enum(["none", "http", "network", "timeout", "malformed"]);
const RouteResult = z.strictObject({
  ok: z.boolean(),
  httpStatus: z.number().int().min(100).max(599).nullable(),
  problem: Problem,
});

/** The stored observation. Every field is a named scalar. */
export const Status = z.strictObject({
  baseUrl: BaseUrl,
  reachable: z.boolean(),
  daemonState: DaemonState,
  daemonVersion: Version.nullable(),
  daemonErrorPresent: z.boolean().nullable(),
  motorMode: MotorMode,
  appLockState: LockState,
  appRunning: z.boolean().nullable(),
  appName: AppName.nullable(),
  appState: AppState.nullable(),
  appErrorPresent: z.boolean().nullable(),
  routes: z.strictObject({
    daemon: RouteResult,
    appLock: RouteResult,
    motors: RouteResult,
    app: RouteResult,
  }),
  observedAt: z.iso.datetime(),
});
/** One stored status observation. */
export type Status = z.infer<typeof Status>;

function pick<T extends z.ZodType>(
  schema: T,
  value: unknown,
): z.infer<T> | null {
  const result = schema.safeParse(value);
  return result.success ? result.data : null;
}

function enumOr<T extends string>(
  schema: z.ZodType<T>,
  value: unknown,
  fallback: T,
): T {
  return pick(schema, value) ?? fallback;
}

class RouteError extends Error {
  constructor(
    readonly httpStatus: number | null,
    readonly problem: z.infer<typeof Problem>,
  ) {
    super("Reachy Mini route unavailable");
  }
}

/** Thrown when the caller cancels the run. Never stored as a route failure. */
export class CancelledError extends Error {
  constructor() {
    super("Reachy Mini status cancelled");
  }
}

/**
 * GET one fixed route. Rejects redirects, non-JSON and bodies over MaxBytes.
 * `signal` is the caller's cancellation signal; it is combined with the
 * per-request timeout.
 */
export async function readRoute(
  baseUrl: string,
  path: string,
  signal?: AbortSignal,
  timeoutMs: number = TimeoutMs,
): Promise<{ httpStatus: number; body: unknown }> {
  const timeout = AbortSignal.timeout(timeoutMs);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response: Response;
  try {
    response = await fetch(new URL(path, baseUrl), {
      method: "GET",
      headers: { accept: "application/json" },
      credentials: "omit",
      redirect: "error",
      signal: combined,
    });
  } catch {
    if (signal?.aborted) throw new CancelledError();
    throw new RouteError(null, timeout.aborted ? "timeout" : "network");
  }
  const mediaType = response.headers.get("content-type")?.split(";")[0]
    .trim().toLowerCase();
  if (!response.ok) {
    await response.body?.cancel();
    throw new RouteError(response.status, "http");
  }
  if (!response.body || mediaType !== "application/json") {
    await response.body?.cancel();
    throw new RouteError(response.status, "malformed");
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let body = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MaxBytes) throw new RouteError(response.status, "malformed");
      body += decoder.decode(value, { stream: true });
    }
    body += decoder.decode();
  } catch (error) {
    if (signal?.aborted) throw new CancelledError();
    if (error instanceof RouteError) throw error;
    throw new RouteError(
      response.status,
      timeout.aborted ? "timeout" : "malformed",
    );
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  try {
    return { httpStatus: response.status, body: JSON.parse(body) };
  } catch {
    throw new RouteError(response.status, "malformed");
  }
}

/** The result of one route: a validated reply, or why there is none. */
export type Outcome<K extends RouteKey = RouteKey> =
  | { ok: true; httpStatus: number; body: Replies[K] }
  | {
    ok: false;
    httpStatus: number | null;
    problem: Exclude<z.infer<typeof Problem>, "none">;
  };
type Outcomes = { [K in RouteKey]: Outcome<K> };

/** Validate one route reply against its shape. A mismatch is "malformed". */
export function validate<K extends RouteKey>(
  key: K,
  httpStatus: number,
  body: unknown,
): Outcome<K> {
  const parsed = Replies[key].safeParse(body);
  return parsed.success
    ? { ok: true, httpStatus, body: parsed.data as Replies[K] }
    : { ok: false, httpStatus, problem: "malformed" };
}

/** Project the four validated route replies onto the stored field allowlist. */
export function project(
  baseUrl: string,
  outcomes: Outcomes,
  observedAt: string,
): Status {
  const daemon = outcomes.daemon.ok ? outcomes.daemon.body : null;
  const lock = outcomes.appLock.ok ? outcomes.appLock.body : null;
  const motors = outcomes.motors.ok ? outcomes.motors.body : null;
  const appKnown = outcomes.app.ok;
  const app = outcomes.app.ok ? outcomes.app.body : null;
  const appState = app ? enumOr(AppState, app.state, "unknown") : null;
  // An app runs while it is starting, running or stopping. "done" and
  // "error" are terminal. No app (null reply) is false. Unknown is null.
  const appRunning = !appKnown || appState === "unknown"
    ? null
    : appState !== null &&
      ["starting", "running", "stopping"].includes(appState);
  const routes = Object.fromEntries(
    (Object.keys(StatusRoutes) as RouteKey[]).map((key) => {
      const outcome = outcomes[key];
      return [key, {
        ok: outcome.ok,
        httpStatus: outcome.httpStatus,
        problem: outcome.ok ? "none" : outcome.problem,
      }];
    }),
  ) as Status["routes"];

  return Status.parse({
    baseUrl,
    reachable: Object.values(outcomes).some((outcome) => outcome.ok),
    daemonState: daemon
      ? enumOr(DaemonState, daemon.state, "unknown")
      : "unknown",
    daemonVersion: pick(Version, daemon?.version),
    daemonErrorPresent: daemon
      ? daemon.error !== null && daemon.error !== undefined
      : null,
    motorMode: motors ? enumOr(MotorMode, motors.mode, "unknown") : "unknown",
    appLockState: lock ? enumOr(LockState, lock.state, "unknown") : "unknown",
    appRunning,
    appName: pick(AppName, app?.info.name),
    appState,
    appErrorPresent: appKnown
      ? app !== null && app.error !== null && app.error !== undefined
      : null,
    routes,
    observedAt,
  });
}

// ---------------------------------------------------------------------------
// Writes. Every write method checks its gate inside execute, before any
// request. Swamp pre-flight checks are not used for the gate, because a
// caller can skip them.

/** The only routes the write methods call. */
export const WriteRoutes = Object.freeze(
  {
    running: "/api/move/running",
    wakeUp: "/api/move/play/wake_up",
    gotoSleep: "/api/move/play/goto_sleep",
    recorded: "/api/move/play/recorded-move-dataset",
    stop: "/api/move/stop",
    goto: "/api/move/goto",
    setMode: "/api/motors/set_mode",
  } as const,
);

/** Minimum seconds between two `move` runs, and between two `setMotorMode` runs. */
export const MinWriteIntervalSeconds = 60;

const Uuid = z.string().regex(
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
);
const MoveUuid = z.object({ uuid: Uuid });
const RunningMoves = z.array(MoveUuid).max(64);

/** One write attempt. Written as `pending` before the request, then final. */
export const Action = z.strictObject({
  method: z.enum(["move", "moveStop", "setMotorMode", "look", "antennas"]),
  target: z.string().max(160),
  outcome: z.enum([
    "pending",
    "sent",
    "failed",
    "cancelled",
    "nothing-to-stop",
    "lock-held",
  ]),
  // false: proven that no request was sent (cancelled before the POST, or
  // nothing to stop). true: the daemon answered, so it received the request.
  // null: unknown. A pending record is null: if the run dies after the POST,
  // or the final record cannot be stored, the latest record must not say
  // "not sent". A record with requestSent true or null may mean the robot
  // acted.
  requestSent: z.boolean().nullable(),
  daemonState: DaemonState.nullable(),
  // The write passed the identity pin. Nothing derived from the hardware_id
  // (no value, no hash) is stored.
  identityPinned: z.literal(true),
  runningMovesBefore: z.number().int().min(0).nullable(),
  httpStatuses: z.array(z.number().int().min(100).max(599)).max(64),
  moveUuids: z.array(Uuid).max(64),
  confirmedMotorMode: MotorMode.nullable(),
  startedAt: z.iso.datetime(),
  finishedAt: z.iso.datetime().nullable(),
});
/** One stored write attempt. */
export type Action = z.infer<typeof Action>;

/** A write refused by its gate or a precondition. No request was sent. */
export class GateError extends Error {}

/** Refuse unless writes are on, the key is allowed, and the approval equals the key. */
export function checkGate(
  config: { writesEnabled: boolean; allowedWrites: string[] },
  key: string,
  approved: string,
): void {
  if (!config.writesEnabled) {
    throw new GateError("Writes are disabled (writesEnabled is false)");
  }
  if (!config.allowedWrites.includes(key)) {
    throw new GateError(`Write not in allowedWrites: ${key}`);
  }
  if (approved !== key) {
    throw new GateError(`Approval does not match: pass approved=${key}`);
  }
}

/**
 * POST one fixed write route. No redirects, no credentials, bounded reply.
 * The caller's signal is not passed: a write already sent is not abandoned
 * half-way; the 5-second timeout still applies.
 */
export async function postRoute(
  baseUrl: string,
  path: string,
  body?: unknown,
): Promise<{ httpStatus: number; body: unknown }> {
  let response: Response;
  const timeout = AbortSignal.timeout(TimeoutMs);
  try {
    response = await fetch(new URL(path, baseUrl), {
      method: "POST",
      headers: body === undefined
        ? { accept: "application/json" }
        : { accept: "application/json", "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      redirect: "error",
      signal: timeout,
    });
  } catch {
    throw new RouteError(null, timeout.aborted ? "timeout" : "network");
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new RouteError(response.status, "http");
  }
  const mediaType = response.headers.get("content-type")?.split(";")[0]
    .trim().toLowerCase();
  if (!response.body || mediaType !== "application/json") {
    await response.body?.cancel();
    throw new RouteError(response.status, "malformed");
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MaxBytes) throw new RouteError(response.status, "malformed");
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
  } catch (error) {
    if (error instanceof RouteError) throw error;
    // A timeout while reading the body stays a timeout.
    throw new RouteError(
      response.status,
      timeout.aborted ? "timeout" : "malformed",
    );
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  try {
    return { httpStatus: response.status, body: JSON.parse(text) };
  } catch {
    throw new RouteError(response.status, "malformed");
  }
}

/** Reply shapes of the write routes (daemon 1.16.0 OpenAPI). */
const WriteReplies = {
  move: MoveUuid,
  // set_mode and stop answer an object of strings.
  strings: z.record(z.string(), z.string().max(MaxBytes)),
} as const;

type WriteContext = {
  globalArgs: z.infer<typeof Config>;
  signal?: AbortSignal;
  logger: {
    warning(message: string, properties: Record<string, string>): void;
  };
  writeResource(spec: string, instance: string, data: Action): Promise<unknown>;
  readResource(instance: string): Promise<Record<string, unknown> | null>;
};

const DaemonIdentity = z.object({
  type: z.literal("daemon_status"),
  hardware_id: z.string().max(256).nullable().optional(),
});

/**
 * Read the daemon status, check the identity pin, and return the daemon
 * state. The pin refuses unless the reply
 * is a daemon status whose hardware_id equals expectedHardwareId. It guards
 * against address drift; it is not proof (the daemon can be spoofed).
 */
async function readDaemon(
  ctx: WriteContext,
): Promise<{ state: z.infer<typeof DaemonState> }> {
  const expected = ctx.globalArgs.expectedHardwareId;
  if (expected === undefined) {
    throw new GateError(
      "expectedHardwareId is not set; writes need the identity pin",
    );
  }
  const { httpStatus, body } = await readRoute(
    ctx.globalArgs.baseUrl,
    StatusRoutes.daemon,
    ctx.signal,
  );
  const outcome = validate("daemon", httpStatus, body);
  const identity = DaemonIdentity.safeParse(body);
  if (!outcome.ok || !identity.success) {
    throw new GateError("Daemon status reply is malformed");
  }
  const actual = identity.data.hardware_id;
  if (typeof actual !== "string" || actual !== expected) {
    // Never echo the value or anything derived from it.
    throw new GateError(
      typeof actual === "string"
        ? "Device identity check failed: hardware_id does not match expectedHardwareId"
        : "Device identity check failed: the robot reports no hardware_id",
    );
  }
  return { state: enumOr(DaemonState, outcome.body.state, "unknown") };
}

/** Read the motor mode for a precondition. Unreadable or malformed refuses. */
async function readMotorMode(ctx: WriteContext): Promise<string> {
  let reply: { httpStatus: number; body: unknown };
  try {
    reply = await readRoute(
      ctx.globalArgs.baseUrl,
      StatusRoutes.motors,
      ctx.signal,
    );
  } catch (error) {
    if (error instanceof CancelledError) throw error;
    throw new GateError("Motor status is unavailable");
  }
  const outcome = validate("motors", reply.httpStatus, reply.body);
  if (!outcome.ok) throw new GateError("Motor status reply is malformed");
  return enumOr(MotorMode, outcome.body.mode, "unknown");
}

/**
 * Refuse unless no app and no remote session holds the robot. An unreadable,
 * malformed or unknown lock state refuses (fail closed). The off switches
 * (moveStop, setMotorMode disabled) do not call this.
 */
async function requireFreeLock(ctx: WriteContext): Promise<void> {
  const state = await readLockState(ctx);
  if (state !== "free") {
    throw new GateError(
      `The robot is in use (lock ${state}); stop the app or session first`,
    );
  }
}

/** The app-lock state; unreadable or malformed throws a GateError. */
async function readLockState(ctx: WriteContext): Promise<string> {
  let reply: { httpStatus: number; body: unknown };
  try {
    reply = await readRoute(
      ctx.globalArgs.baseUrl,
      StatusRoutes.appLock,
      ctx.signal,
    );
  } catch (error) {
    if (error instanceof CancelledError) throw error;
    throw new GateError("App lock status is unavailable");
  }
  const outcome = validate("appLock", reply.httpStatus, reply.body);
  if (!outcome.ok) throw new GateError("App lock status reply is malformed");
  return enumOr(LockState, outcome.body.state, "unknown");
}

/** Why guardedWrite did not send: the caller records it and stops. */
type Refusal = "cancelled" | "lock-held" | "quiet-hours-started";

/** The result of the request itself; a refusal never gets here. */
type Settled<T> = { ok: true; value: T } | { ok: false; error: unknown };

/**
 * The only path to a robot write. The caller does every other await first.
 * Then, with no other await between them: a cancellation check, the lock read,
 * a cancellation check again (and the optional quiet-hours check), and the
 * request at once. The only gap left is from the lock GET to the request: the
 * daemon has no compare-and-set. The off switches skip only the lock read.
 * A held, unreadable or unknown lock refuses with `lock-held`. `refuse` must
 * record the refusal and throw. Errors of the request come back as a value,
 * so a caller never records a refusal twice.
 */
async function guardedWrite<T>(
  ctx: WriteContext,
  request: () => Promise<T>,
  refuse: (outcome: Refusal, message: string) => Promise<never>,
  opts: { offSwitch?: boolean; quietHoursBegan?: () => boolean } = {},
): Promise<Settled<T>> {
  if (ctx.signal?.aborted) return await refuse("cancelled", "Cancelled");
  if (!opts.offSwitch) {
    let state: string;
    try {
      state = await readLockState(ctx);
    } catch (error) {
      if (error instanceof CancelledError) {
        return await refuse("cancelled", "Cancelled");
      }
      return await refuse("lock-held", (error as Error).message);
    }
    if (state !== "free") {
      return await refuse(
        "lock-held",
        `The robot was taken during this run (lock ${state})`,
      );
    }
    if (ctx.signal?.aborted) return await refuse("cancelled", "Cancelled");
  }
  if (opts.quietHoursBegan?.()) {
    return await refuse(
      "quiet-hours-started",
      "Quiet hours began during this run",
    );
  }
  return await request().then(
    (value): Settled<T> => ({ ok: true, value }),
    (error): Settled<T> => ({ ok: false, error }),
  );
}

async function readRunning(ctx: WriteContext) {
  const { body } = await readRoute(
    ctx.globalArgs.baseUrl,
    WriteRoutes.running,
    ctx.signal,
  );
  const parsed = RunningMoves.safeParse(body);
  if (!parsed.success) throw new GateError("Running-moves reply is malformed");
  return parsed.data.map(({ uuid }) => uuid);
}

/**
 * Rate limit, failing closed: no stored record means no earlier run; a stored
 * record without a valid start time, or a store that cannot be read, refuses.
 */
async function checkInterval(ctx: WriteContext, instance: string, now: Date) {
  if (typeof ctx.readResource !== "function") {
    throw new GateError("Cannot read the last action record");
  }
  let last: Record<string, unknown> | null;
  try {
    last = await ctx.readResource(instance);
  } catch {
    throw new GateError("Cannot read the last action record");
  }
  if (last === null) return;
  // The same timestamp format the action schema writes; nothing looser.
  const stamp = z.iso.datetime().safeParse(last.startedAt);
  const startedAt = stamp.success ? Date.parse(stamp.data) : NaN;
  if (!Number.isFinite(startedAt)) {
    throw new GateError("The last action record has no valid start time");
  }
  if (now.getTime() - startedAt < MinWriteIntervalSeconds * 1000) {
    throw new GateError(
      `Too soon: wait ${MinWriteIntervalSeconds} s between ${instance} runs`,
    );
  }
}

/** Short, fixed wording for a failed write request. No response text. */
function describeFailure(problem: string, httpStatus: number | null): string {
  if (problem === "timeout") {
    return httpStatus === null
      ? "timed out"
      : `timed out after HTTP ${httpStatus}`;
  }
  if (problem === "malformed") {
    return `malformed reply, HTTP ${httpStatus ?? "unknown"}`;
  }
  return httpStatus === null ? "connection failed" : `HTTP ${httpStatus}`;
}

function httpStatusOf(error: unknown): number | null {
  return error instanceof RouteError ? error.httpStatus : null;
}

/** Finalize a pending record as cancelled and stop. No request was sent. */
async function cancelPending(
  ctx: WriteContext,
  instance: string,
  base: Action,
): Promise<never> {
  await ctx.writeResource(
    "action",
    instance,
    Action.parse({
      ...base,
      outcome: "cancelled",
      requestSent: false,
      finishedAt: new Date().toISOString(),
    }),
  );
  throw new CancelledError();
}

/** Shared write: rate limit, preconditions, pending record, one POST, final record. */
async function gatedWrite(
  ctx: WriteContext,
  opts: {
    method: "move" | "setMotorMode" | "look" | "antennas";
    /** JSON body for the POST (look and antennas send a goto). */
    body?: unknown;
    target: string;
    path: string;
    reply: z.ZodType;
    confirmMode?: boolean;
    /** The off switch: no rate limit and no running-move check. */
    offSwitch?: boolean;
    /** Refuse unless the motor status reads `enabled`. */
    requireMotorsEnabled?: boolean;
  },
) {
  const { baseUrl } = ctx.globalArgs;
  // One record stream for each method, on purpose: the rate limit (all but the
  // off switch) is for the method, whatever its target, so it reads the newest
  // version of this one name. The target is a field of the record; earlier runs are its older
  // versions.
  const instance = `action-${opts.method}`;
  const now = new Date();
  if (!opts.offSwitch) await checkInterval(ctx, instance, now);
  const { state: daemonState } = await readDaemon(ctx);
  if (daemonState !== "running") {
    throw new GateError(`Daemon is not running (state ${daemonState})`);
  }
  if (!opts.offSwitch) await requireFreeLock(ctx);
  // A move sent while the motors are off is accepted by the daemon and does
  // nothing (wake_up does not enable them). Refuse it, also when the motor
  // status cannot be read or is malformed.
  if (opts.requireMotorsEnabled) {
    const mode = await readMotorMode(ctx);
    if (mode !== "enabled") {
      throw new GateError(
        `Motors are ${mode}; run setMotorMode mode=enabled first`,
      );
    }
  }
  // The off switch must not be held back by a running move or the interval.
  const running = opts.offSwitch ? null : await readRunning(ctx);
  if (running !== null && running.length > 0) {
    throw new GateError(
      `A move is running (${running.length}); run moveStop first`,
    );
  }
  if (ctx.signal?.aborted) throw new CancelledError();
  const base: Action = {
    method: opts.method,
    target: opts.target,
    outcome: "pending",
    requestSent: null,
    daemonState,
    identityPinned: true,
    runningMovesBefore: running === null ? null : running.length,
    httpStatuses: [],
    moveUuids: [],
    confirmedMotorMode: null,
    startedAt: now.toISOString(),
    finishedAt: null,
  };
  await ctx.writeResource("action", instance, Action.parse(base));
  // The lock and a cancellation are checked again in guardedWrite, after the
  // pending record, right before the request. A refusal sends nothing.
  const sent = await guardedWrite(
    ctx,
    () => postRoute(baseUrl, opts.path, opts.body),
    async (outcome, message) => {
      if (outcome === "cancelled") {
        return await cancelPending(ctx, instance, base);
      }
      await ctx.writeResource(
        "action",
        instance,
        Action.parse({
          ...base,
          outcome: "lock-held",
          requestSent: false,
          finishedAt: new Date().toISOString(),
        }),
      );
      throw new GateError(`${message}; not sent`);
    },
    { offSwitch: opts.offSwitch },
  );
  if (!sent.ok) {
    const error = sent.error;
    const httpStatus = httpStatusOf(error);
    const problem = error instanceof RouteError ? error.problem : "network";
    await ctx.writeResource(
      "action",
      instance,
      Action.parse({
        ...base,
        outcome: "failed",
        // An HTTP status proves the daemon got the request. A failed or
        // timed-out connection leaves it unknown.
        requestSent: httpStatus === null ? null : true,
        httpStatuses: httpStatus === null ? [] : [httpStatus],
        finishedAt: new Date().toISOString(),
      }),
    );
    throw new Error(
      `${opts.method} request failed (${
        describeFailure(problem, httpStatus)
      })` +
        "; the robot may have acted, read status",
    );
  }
  const reply = sent.value;
  const parsed = opts.reply.safeParse(reply.body);
  if (!parsed.success) {
    await ctx.writeResource(
      "action",
      instance,
      Action.parse({
        ...base,
        outcome: "failed",
        requestSent: true,
        httpStatuses: [reply.httpStatus],
        finishedAt: new Date().toISOString(),
      }),
    );
    throw new Error(
      `${opts.method} reply is malformed (HTTP ${reply.httpStatus}); the robot may have acted, read status`,
    );
  }
  // Only a move reply carries a move UUID. Other replies never set one.
  const uuid = opts.method !== "setMotorMode"
    ? pick(MoveUuid, reply.body)?.uuid
    : undefined;
  let confirmedMotorMode: Action["confirmedMotorMode"] = null;
  if (opts.confirmMode) {
    const motors = await readRoute(baseUrl, StatusRoutes.motors).catch(
      () => null,
    );
    const checked = motors
      ? validate("motors", motors.httpStatus, motors.body)
      : null;
    confirmedMotorMode = checked?.ok
      ? enumOr(MotorMode, checked.body.mode, "unknown")
      : null;
  }
  const final: Action = {
    ...base,
    outcome: "sent",
    requestSent: true,
    httpStatuses: [reply.httpStatus],
    moveUuids: uuid ? [uuid] : [],
    confirmedMotorMode,
    finishedAt: new Date().toISOString(),
  };
  return {
    dataHandles: [
      await ctx.writeResource("action", instance, Action.parse(final)),
    ],
  };
}

/**
 * Stop every running move. No rate limit and no daemon-state precondition,
 * but it still needs a successful read of the running moves.
 */
async function stopAll(ctx: WriteContext) {
  const { baseUrl } = ctx.globalArgs;
  const instance = "action-moveStop";
  const startedAt = new Date().toISOString();
  // Identity pin first, like every write. The daemon state is not a
  // precondition for a stop, so it is not checked.
  await readDaemon(ctx);
  const running = await readRunning(ctx);
  const base: Action = {
    method: "moveStop",
    target: "all",
    outcome: running.length ? "pending" : "nothing-to-stop",
    requestSent: running.length ? null : false,
    daemonState: null,
    identityPinned: true,
    runningMovesBefore: running.length,
    httpStatuses: [],
    moveUuids: running,
    confirmedMotorMode: null,
    startedAt,
    finishedAt: running.length ? null : new Date().toISOString(),
  };
  if (running.length === 0) {
    return {
      dataHandles: [
        await ctx.writeResource("action", instance, Action.parse(base)),
      ],
    };
  }
  if (ctx.signal?.aborted) throw new CancelledError();
  await ctx.writeResource("action", instance, Action.parse(base));
  // The off switch: guardedWrite checks a cancellation but reads no lock.
  const stops = await guardedWrite(
    ctx,
    () =>
      Promise.allSettled(
        running.map(async (uuid) => {
          const reply = await postRoute(baseUrl, WriteRoutes.stop, { uuid });
          if (!WriteReplies.strings.safeParse(reply.body).success) {
            throw new RouteError(reply.httpStatus, "malformed");
          }
          return reply;
        }),
      ),
    () => cancelPending(ctx, instance, base),
    { offSwitch: true },
  );
  // allSettled never rejects; this is only for the type.
  if (!stops.ok) throw stops.error;
  const results = stops.value;
  const httpStatuses = results.flatMap((r) => {
    if (r.status === "fulfilled") return [r.value.httpStatus];
    const code = httpStatusOf(r.reason);
    return code === null ? [] : [code];
  });
  const allSent = results.every((r) => r.status === "fulfilled");
  const failures = results.flatMap((r) =>
    r.status === "rejected"
      ? [describeFailure(
        r.reason instanceof RouteError ? r.reason.problem : "network",
        httpStatusOf(r.reason),
      )]
      : []
  );
  const handle = await ctx.writeResource(
    "action",
    instance,
    Action.parse({
      ...base,
      outcome: allSent ? "sent" : "failed",
      // true if the daemon answered any stop request; unknown if every
      // connection failed (a request may still have reached it).
      requestSent: httpStatuses.length > 0 ? true : null,
      httpStatuses,
      finishedAt: new Date().toISOString(),
    }),
  );
  if (!allSent) {
    throw new Error(
      `moveStop: ${failures.length} of ${results.length} stop requests failed (${
        [...new Set(failures)].join("; ")
      }); read status and run moveStop again`,
    );
  }
  return { dataHandles: [handle] };
}

const Approval = z.string().max(200);
// Like status, these methods must not reject the global arguments that Swamp
// passes to the method arguments check, so they use z.object (not strict).
const MoveArgs = z.object({
  action: z.enum(["wake_up", "goto_sleep", "recorded"]),
  dataset: Segment.optional(),
  move: Segment.optional(),
  approved: Approval,
});
const MoveStopArgs = z.object({ approved: Approval });
const LookArgs = z.object({
  direction: LookPreset.describe(
    "Head pose preset: neutral, left, right, up, down, tilt_left, tilt_right",
  ),
  approved: Approval,
});
const AntennasArgs = z.object({
  pose: AntennaPreset.describe("Antenna preset: neutral, half, folded"),
  approved: Approval,
});
const SetMotorModeArgs = z.object({
  mode: MotorModeValue,
  approved: Approval,
});

/** The allowlist key, stored target and route for one move request. */
export function moveTarget(args: z.infer<typeof MoveArgs>): {
  key: string;
  target: string;
  path: string;
} {
  if (args.action === "recorded") {
    if (!args.dataset || !args.move) {
      throw new GateError("A recorded move needs dataset and move");
    }
    return {
      key: `move:recorded:${args.dataset}/${args.move}`,
      target: `recorded:${args.dataset}/${args.move}`,
      path: `${WriteRoutes.recorded}/${encodeURIComponent(args.dataset)}/${
        encodeURIComponent(args.move)
      }`,
    };
  }
  if (args.dataset !== undefined || args.move !== undefined) {
    throw new GateError("dataset and move apply only to action=recorded");
  }
  return {
    key: `move:${args.action}`,
    target: args.action,
    path: args.action === "wake_up"
      ? WriteRoutes.wakeUp
      : WriteRoutes.gotoSleep,
  };
}

// ---------------------------------------------------------------------------
// Speak (fixed phrases, macOS say). Design: speech-packet.md revision 5.

/** The media routes speak calls. */
export const MediaRoutes = Object.freeze(
  {
    status: "/api/media/status",
    sounds: "/api/media/sounds",
    upload: "/api/media/sounds/upload",
    play: "/api/media/play_sound",
    wobbleOff: "/api/media/wobbling/disable",
  } as const,
);

const MediaStatus = z.object({
  available: z.boolean(),
  released: z.boolean(),
  no_media: z.boolean(),
});
const SoundList = z.object({ files: z.array(z.string().max(256)).max(1024) });

/**
 * Send one write request (POST with JSON or multipart, or DELETE). No
 * redirects, no credentials, 5 s timeout, bounded reply. Like postRoute, the
 * caller's signal is not passed once the request is sent.
 */
export async function writeRequest(
  baseUrl: string,
  method: "POST" | "DELETE",
  path: string,
  payload: { json?: unknown; form?: FormData } = {},
): Promise<{ httpStatus: number }> {
  const timeout = AbortSignal.timeout(TimeoutMs);
  const headers: Record<string, string> = { accept: "application/json" };
  let body: BodyInit | undefined;
  if (payload.form) body = payload.form;
  else if (payload.json !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(payload.json);
  }
  let response: Response;
  try {
    response = await fetch(new URL(path, baseUrl), {
      method,
      headers,
      body,
      credentials: "omit",
      redirect: "error",
      signal: timeout,
    });
  } catch {
    throw new RouteError(null, timeout.aborted ? "timeout" : "network");
  }
  await response.body?.cancel().catch(() => {});
  if (!response.ok) throw new RouteError(response.status, "http");
  return { httpStatus: response.status };
}

const SpeakOutcome = z.enum([
  "pending",
  "played",
  "synthesis-failed",
  "upload-failed",
  "uploaded-not-played",
  "play-failed",
  "wobble-disable-failed",
  "uncertain",
  "cancelled",
  "ledger-write-failed",
  "cleanup-failed",
  "lock-held",
  "quiet-hours-started",
]);

/** One speak attempt. Holds the phrase key, never the text or audio. */
export const SpeakAction = z.strictObject({
  phraseKey: PhraseKey,
  engine: z.literal("say"),
  voice: VoiceName,
  outcome: SpeakOutcome,
  // false: proven not sent; true: the daemon answered; null: unknown.
  requestSent: z.boolean().nullable(),
  httpStatuses: z.array(z.number().int().min(100).max(599)).max(64),
  uploadedName: OwnedName.nullable(),
  deletedOwnedFiles: z.number().int().min(0),
  audioSeconds: z.number().min(0).max(60).nullable(),
  identityPinned: z.literal(true),
  quietHoursOverride: z.boolean(),
  startedAt: z.iso.datetime(),
  finishedAt: z.iso.datetime().nullable(),
});
export type SpeakAction = z.infer<typeof SpeakAction>;

type SpeakContext = {
  globalArgs: z.infer<typeof Config>;
  signal?: AbortSignal;
  logger: {
    warning(message: string, properties: Record<string, string>): void;
  };
  writeResource(
    spec: string,
    instance: string,
    data: unknown,
  ): Promise<unknown>;
  readResource(instance: string): Promise<Record<string, unknown> | null>;
};

const SpeakArgs = z.object({
  phrase: PhraseKey,
  approved: Approval,
  quietHoursOverride: z.boolean().default(false),
});

/** The allowlist key and approval a speak call needs. */
export function speakKey(phrase: string, quietOverride: boolean): string {
  return quietOverride ? `speak:${phrase}:quiet-hours` : `speak:${phrase}`;
}

/** Side effects for speak that tests replace (time, randomness). */
export const speakDeps = {
  now: () => new Date(),
  randomHex,
};

async function readStored(ctx: SpeakContext, instance: string) {
  try {
    return await ctx.readResource(instance);
  } catch {
    throw new GateError(`Cannot read ${instance}`);
  }
}

const ExpressOutcome = z.enum([
  "pending",
  "sent",
  "goto-failed",
  "goto-not-finished",
  "wobble-disable-failed",
  "play-failed",
  "quiet-hours-started",
  "lock-held",
  "uncertain",
  "cancelled",
]);

/** One express attempt: the allowlisted move name and what was sent. */
export const ExpressAction = z.strictObject({
  expression: ExpressionName,
  outcome: ExpressOutcome,
  // false: proven not sent; true: the daemon answered; null: unknown.
  requestSent: z.boolean().nullable(),
  sound: z.boolean(),
  quietHoursOverride: z.boolean(),
  daemonState: DaemonState.nullable(),
  identityPinned: z.literal(true),
  runningMovesBefore: z.number().int().min(0).nullable(),
  httpStatuses: z.array(z.number().int().min(100).max(599)).max(16),
  moveUuids: z.array(Uuid).max(4),
  expectedDurationS: z.number().min(0).max(60),
  startedAt: z.iso.datetime(),
  finishedAt: z.iso.datetime().nullable(),
});
export type ExpressAction = z.infer<typeof ExpressAction>;

const ExpressArgs = z.object({
  expression: ExpressionName.describe(
    `One allowlisted Pollen move: ${Object.keys(Expressions).join(", ")}`,
  ),
  approved: Approval,
  quietHoursOverride: z.boolean().default(false),
});

/** Test seams for express: the clock and the wait between goto checks. */
export const expressDeps = {
  now: () => new Date(),
  sleep: (ms: number, signal?: AbortSignal) =>
    new Promise<void>((resolve, reject) => {
      if (signal?.aborted) return reject(new CancelledError());
      const id = setTimeout(resolve, ms);
      signal?.addEventListener("abort", () => {
        clearTimeout(id);
        reject(new CancelledError());
      }, { once: true });
    }),
};

/** How long express waits for the start goto to finish, and how often it checks. */
export const ExpressLimits = Object.freeze({
  gotoWaitMs: 3000,
  gotoPollMs: 250,
});

type ExpressContext = {
  globalArgs: z.infer<typeof Config>;
  signal?: AbortSignal;
  logger: {
    warning(message: string, properties: Record<string, string>): void;
  };
  writeResource(
    spec: string,
    instance: string,
    data: unknown,
  ): Promise<unknown>;
  readResource(instance: string): Promise<Record<string, unknown> | null>;
};

/**
 * Play one allowlisted Pollen move: a 1-second goto to its recorded start
 * pose, a wait until no move runs, wobble off (moves with sound), then play.
 */
async function express(
  args: z.infer<typeof ExpressArgs>,
  ctx: ExpressContext,
) {
  const config = ctx.globalArgs;
  const { baseUrl } = config;
  const entry = Expressions[args.expression];
  if (!entry) throw new GateError(`Unknown expression: ${args.expression}`);
  const now = expressDeps.now();
  // Quiet hours apply only to moves with sound; a silent move never needs
  // (and refuses) the override.
  const quiet = entry.sound && inQuietHours(config.quietHours, now);
  if (quiet && !args.quietHoursOverride) {
    throw new GateError(
      "Quiet hours: this move plays a sound; pass quietHoursOverride=true with its own allowlist entry and approval",
    );
  }
  if (!quiet && args.quietHoursOverride) {
    throw new GateError(
      "No quiet-hours override is needed for this move now: do not pass quietHoursOverride",
    );
  }
  checkGate(config, expressKey(args.expression, quiet), args.approved);

  const wctx = ctx as unknown as WriteContext;
  const instance = "action-express";
  await checkInterval(wctx, instance, now);
  const { state: daemonState } = await readDaemon(wctx);
  if (daemonState !== "running") {
    throw new GateError(`Daemon is not running (state ${daemonState})`);
  }
  await requireFreeLock(wctx);
  const mode = await readMotorMode(wctx);
  if (mode !== "enabled") {
    throw new GateError(
      `Motors are ${mode}; run setMotorMode mode=enabled first`,
    );
  }
  const running = await readRunning(wctx);
  if (running.length > 0) {
    throw new GateError(
      `A move is running (${running.length}); run moveStop first`,
    );
  }
  if (ctx.signal?.aborted) throw new CancelledError();

  const httpStatuses: number[] = [];
  const moveUuids: string[] = [];
  const base: ExpressAction = {
    expression: args.expression,
    outcome: "pending",
    requestSent: null,
    sound: entry.sound,
    quietHoursOverride: quiet,
    daemonState,
    identityPinned: true,
    runningMovesBefore: running.length,
    httpStatuses,
    moveUuids,
    expectedDurationS: entry.durationS,
    startedAt: now.toISOString(),
    finishedAt: null,
  };
  // requestSent once a request got no answer: null if nothing was answered
  // yet in this attempt, true if an earlier request was.
  const answered = (): true | null => httpStatuses.length > 0 ? true : null;
  const record = (data: ExpressAction) =>
    ctx.writeResource("expression", instance, ExpressAction.parse(data));
  await record(base);
  const finish = async (
    outcome: z.infer<typeof ExpressOutcome>,
    requestSent: boolean | null,
  ) =>
    await record({
      ...base,
      outcome,
      requestSent,
      httpStatuses: [...httpStatuses],
      moveUuids: [...moveUuids],
      finishedAt: new Date().toISOString(),
    });
  const fail = async (
    outcome: z.infer<typeof ExpressOutcome>,
    requestSent: boolean | null,
    message: string,
  ): Promise<never> => {
    await finish(outcome, requestSent);
    throw new Error(message);
  };
  // A refusal from guardedWrite: requestSent is true once an earlier request
  // of this run was answered.
  const refuse = async (outcome: Refusal, message: string): Promise<never> => {
    const sent = httpStatuses.length > 0;
    if (outcome === "cancelled") {
      await finish("cancelled", sent);
      throw new CancelledError();
    }
    return await fail(
      outcome,
      sent,
      outcome === "quiet-hours-started"
        ? `${message}; not playing (run again with the quiet-hours override)`
        : `${message}; not playing`,
    );
  };

  // One write request through guardedWrite. A refusal is recorded once by
  // refuse(); a request error comes back as a value and is recorded here.
  const send = async (
    path: string,
    body: unknown,
    failed: z.infer<typeof ExpressOutcome>,
    what: string,
    after: string,
    quietHoursBegan?: () => boolean,
  ): Promise<string | null> => {
    const result = await guardedWrite(
      wctx,
      () => postRoute(baseUrl, path, body),
      refuse,
      { quietHoursBegan },
    );
    if (!result.ok) {
      const error = result.error;
      const code = httpStatusOf(error);
      if (code !== null) httpStatuses.push(code);
      // No answer: unknown if nothing was answered before, else true (an
      // earlier request of this attempt reached the daemon).
      return await fail(
        code === null ? "uncertain" : failed,
        code === null ? answered() : true,
        `${what} failed (${
          describeFailure(
            error instanceof RouteError ? error.problem : "network",
            code,
          )
        }); ${after}`,
      );
    }
    const reply = result.value;
    httpStatuses.push(reply.httpStatus);
    return reply.httpStatus === 200
      ? pick(MoveUuid, reply.body)?.uuid ?? null
      : null;
  };

  // 1. Goto to the move's first frame, so the play route does not jump.
  const gotoUuid = await send(
    WriteRoutes.goto,
    expressionGotoBody(args.expression),
    "goto-failed",
    "Start goto",
    "not playing",
  );
  if (!gotoUuid) {
    return await fail(
      "goto-failed",
      true,
      "Start goto reply is not a move; not playing",
    );
  }
  moveUuids.push(gotoUuid);

  // 2. Wait until no move runs (the goto takes StartGotoSeconds). Every
  //    poll is bounded by the time left, and an answer that arrives after
  //    the deadline does not count.
  const deadline = Date.now() + ExpressLimits.gotoWaitMs;
  let idle = false;
  try {
    await expressDeps.sleep(StartGotoSeconds * 1000, ctx.signal);
    while (!idle) {
      const left = deadline - Date.now();
      if (left <= 0) break;
      const bound = AbortSignal.timeout(left);
      const signal = ctx.signal ? AbortSignal.any([ctx.signal, bound]) : bound;
      const reply = await readRoute(baseUrl, WriteRoutes.running, signal);
      const parsed = RunningMoves.safeParse(reply.body);
      if (!parsed.success) throw new GateError("malformed");
      if (Date.now() > deadline) break;
      if (parsed.data.length === 0) idle = true;
      else {
        await expressDeps.sleep(
          Math.min(
            ExpressLimits.gotoPollMs,
            Math.max(0, deadline - Date.now()),
          ),
          ctx.signal,
        );
      }
    }
  } catch (error) {
    if (ctx.signal?.aborted) {
      await finish("cancelled", true);
      throw new CancelledError();
    }
    if (!(error instanceof CancelledError)) {
      return await fail(
        "goto-not-finished",
        true,
        "Cannot read running moves after the start goto; not playing",
      );
    }
    // The per-poll bound fired: the deadline passed.
  }
  if (!idle) {
    return await fail(
      "goto-not-finished",
      true,
      "The start goto did not finish in time; not playing",
    );
  }
  if (ctx.signal?.aborted) {
    await finish("cancelled", true);
    throw new CancelledError();
  }

  // 3. Moves with sound: audio-driven head wobble off, so only the
  //    recorded motion moves the head. Only HTTP 200 counts.
  if (entry.sound) {
    const result = await guardedWrite(
      wctx,
      () => writeRequest(baseUrl, "POST", MediaRoutes.wobbleOff),
      refuse,
    );
    const code = result.ok
      ? result.value.httpStatus
      : httpStatusOf(result.error);
    if (code !== null) httpStatuses.push(code);
    if (code !== 200) {
      return await fail(
        code === null ? "uncertain" : "wobble-disable-failed",
        true,
        `Wobble disable ${
          code === null ? "got no answer" : `answered HTTP ${code}`
        }; not playing`,
      );
    }
  }

  // 4. guardedWrite makes the last checks right before play: a cancellation,
  //    the lock, and quiet hours that began during this run without the
  //    override. No other await comes between them and the request.
  const quietHoursBegan = () =>
    entry.sound && !quiet && inQuietHours(config.quietHours, expressDeps.now());

  // 5. Play. The dataset and move come from the fixed table.
  const playUuid = await send(
    expressionPlayPath(args.expression),
    undefined,
    "play-failed",
    "Play",
    "the robot may have acted, read status",
    quietHoursBegan,
  );
  if (!playUuid) {
    return await fail(
      "play-failed",
      true,
      "Play reply is not a move; the robot may have acted, read status",
    );
  }
  moveUuids.push(playUuid);
  return { dataHandles: [await finish("sent", true)] };
}

/** Speak one phrase. Every step after the gate is recorded. */
async function speak(
  args: z.infer<typeof SpeakArgs>,
  ctx: SpeakContext,
) {
  const config = ctx.globalArgs;
  const { baseUrl } = config;
  const now = speakDeps.now();
  // Own keys only: an inherited name such as "constructor" is unknown.
  const text = Object.hasOwn(config.phrases, args.phrase)
    ? config.phrases[args.phrase]
    : undefined;
  if (text === undefined) {
    throw new GateError(`Unknown phrase: ${args.phrase}`);
  }
  const quiet = inQuietHours(config.quietHours, now);
  if (quiet && !args.quietHoursOverride) {
    throw new GateError(
      "Quiet hours: pass quietHoursOverride=true with its own allowlist entry and approval",
    );
  }
  // Outside quiet hours an override is not needed and is refused, so the
  // stronger approval is never spent by accident.
  if (!quiet && args.quietHoursOverride) {
    throw new GateError("Not in quiet hours: do not pass quietHoursOverride");
  }
  checkGate(config, speakKey(args.phrase, quiet), args.approved);

  // Read-only preconditions.
  const { state } = await readDaemon(
    ctx as unknown as WriteContext,
  );
  if (state !== "running") {
    throw new GateError(`Daemon is not running (state ${state})`);
  }
  await requireFreeLock(ctx as unknown as WriteContext);
  const media = await readRoute(baseUrl, MediaRoutes.status, ctx.signal);
  const mediaState = MediaStatus.safeParse(media.body);
  if (
    !mediaState.success || !mediaState.data.available ||
    mediaState.data.released || mediaState.data.no_media
  ) {
    throw new GateError("Robot media is not available for playback");
  }
  // The ledger. Read before any write: a missing ledger starts a new one; an
  // unreadable or invalid ledger refuses (fail closed), so ownership and
  // retirement history are never discarded. It is not bound to a robot: the
  // reconcile step below retires every owned name the robot does not list.
  const storedLedger = await readStored(ctx, "sound-ledger");
  let ledger: Ledger;
  if (storedLedger === null) {
    ledger = {
      salt: speakDeps.randomHex(16),
      entries: [],
      retired: [],
      retiredTruncated: false,
      nextSeq: 0,
    };
  } else {
    const parsedLedger = LedgerSchema.safeParse(upgradeLedger(storedLedger));
    if (!parsedLedger.success) {
      throw new GateError("The sound ledger record is invalid");
    }
    ledger = parsedLedger.data;
  }
  const budget = nextBudget(
    await readStored(ctx, "speak-budget"),
    now,
    (message) => {
      throw new GateError(message);
    },
  );
  if (ctx.signal?.aborted) throw new CancelledError();

  // From here on every step is recorded.
  const base: SpeakAction = {
    phraseKey: args.phrase,
    engine: "say",
    voice: config.speechVoice,
    outcome: "pending",
    requestSent: null,
    httpStatuses: [],
    uploadedName: null,
    deletedOwnedFiles: 0,
    audioSeconds: null,
    identityPinned: true,
    quietHoursOverride: quiet,
    startedAt: now.toISOString(),
    finishedAt: null,
  };
  // The read above and this write cannot interleave with another run of this
  // behavior: Swamp holds the behavior's lock for the whole method run.
  await ctx.writeResource("speakBudget", "speak-budget", budget);
  await ctx.writeResource("speech", "action-speak", SpeakAction.parse(base));
  const record = { ...base };
  const finish = async (
    outcome: z.infer<typeof SpeakOutcome>,
    extra: Partial<SpeakAction> = {},
  ) => {
    Object.assign(record, extra, {
      outcome,
      finishedAt: speakDeps.now().toISOString(),
    });
    return await ctx.writeResource(
      "speech",
      "action-speak",
      SpeakAction.parse(record),
    );
  };
  const fail = async (
    outcome: z.infer<typeof SpeakOutcome>,
    message: string,
    extra: Partial<SpeakAction> = {},
  ): Promise<never> => {
    await finish(outcome, extra);
    throw new Error(message);
  };

  /** Durably drop names from the ledger and remember them as retired. */
  const retire = (names: string[]): Ledger => {
    const all = [...ledger.retired, ...names];
    return {
      ...ledger,
      entries: ledger.entries.filter((e) => !names.includes(e.name)),
      retired: all.slice(-SpeakLimits.maxRetired),
      retiredTruncated: ledger.retiredTruncated ||
        all.length > SpeakLimits.maxRetired,
    };
  };
  const saveLedger = async (next: Ledger) => {
    await ctx.writeResource(
      "soundLedger",
      "sound-ledger",
      LedgerSchema.parse(next),
    );
    ledger = next;
  };
  const httpStatuses: number[] = [];
  let deleted = 0;
  // A refusal from guardedWrite before one robot write. Cancellation and a
  // held lock both stop the run with their own outcome.
  const refuse =
    (requestSent: boolean | null) =>
    async (outcome: Refusal, message: string): Promise<never> =>
      await fail(
        outcome,
        outcome === "cancelled"
          ? "Speak cancelled"
          : outcome === "quiet-hours-started"
          ? `${message}; not playing (run again with the quiet-hours override)`
          : `${message}; not playing`,
        { requestSent, httpStatuses, deletedOwnedFiles: deleted },
      );
  const swctx = ctx as unknown as WriteContext;
  // True once the daemon answered any write request in this run (a DELETE
  // answered 404 included), so requestSent is never false after that.
  let answered = false;
  // requestSent after a request got no answer: true once any earlier request
  // of this run was answered, else unknown.
  const sentOrUnknown = (): true | null =>
    httpStatuses.length > 0 ? true : null;

  // The robot's sound list. A cancellation here is a cancellation.
  let listing: { httpStatus: number; body: unknown };
  try {
    listing = await readRoute(baseUrl, MediaRoutes.sounds, ctx.signal);
  } catch (error) {
    if (error instanceof CancelledError || ctx.signal?.aborted) {
      return await fail("cancelled", "Speak cancelled", { requestSent: false });
    }
    return await fail("play-failed", "Cannot read the robot's sound list", {
      requestSent: false,
    });
  }
  const files = SoundList.safeParse(listing.body);
  if (!files.success) {
    return await fail("play-failed", "The robot's sound list is malformed", {
      requestSent: false,
    });
  }
  const listed = new Set(files.data.files);

  // Reconcile: owned entries the robot no longer lists are retired durably
  // before anything else, so their names are never reused.
  const missing = ledger.entries.filter((e) => !listed.has(e.name)).map((e) =>
    e.name
  );
  if (missing.length > 0) {
    try {
      await saveLedger(retire(missing));
    } catch {
      return await fail(
        "ledger-write-failed",
        "Cannot update the sound ledger",
        {
          requestSent: false,
        },
      );
    }
  }
  // No audio cache: every speak synthesizes and uploads a new file, so a
  // changed phrase text never plays old audio.
  let name: string;
  {
    if (ctx.signal?.aborted) {
      return await fail("cancelled", "Speak cancelled", {
        requestSent: false,
      });
    }
    // Synthesize (checked voice; text through a private file).
    let wav: Uint8Array;
    try {
      const voices = await speechDeps.listVoices(ctx.signal);
      if (!voiceListed(voices, config.speechVoice)) {
        throw new Error("voice not installed");
      }
      wav = await synthesizeSay(
        config.speechVoice,
        text,
        ctx.signal,
        () => ctx.logger.warning("Could not remove the speech temp folder", {}),
      );
    } catch (error) {
      if (error instanceof SpeechCancelled || ctx.signal?.aborted) {
        return await fail("cancelled", "Speak cancelled", {
          requestSent: answered,
          httpStatuses,
          deletedOwnedFiles: deleted,
        });
      }
      return await fail("synthesis-failed", "Speech synthesis failed", {
        requestSent: false,
      });
    }
    let seconds: number;
    try {
      seconds = checkWav(wav).seconds;
    } catch (error) {
      return await fail("synthesis-failed", (error as Error).message, {
        requestSent: false,
      });
    }

    // Capacity before upload: delete the oldest owned files (owned and listed
    // only). A 404 means already gone: retire it and go on.
    const owned = [...ledger.entries].sort((a, b) =>
      a.uploadedAt.localeCompare(b.uploadedAt)
    );
    while (owned.length >= SpeakLimits.maxOwnedFiles) {
      const old = owned.shift()!;
      const path = `${MediaRoutes.sounds}/${
        encodeURIComponent(OwnedName.parse(old.name))
      }`;
      // Only HTTP 200 counts as a completed delete (daemon 1.16.0 OpenAPI).
      const del = await guardedWrite(
        swctx,
        async () => {
          const res = await writeRequest(baseUrl, "DELETE", path);
          if (res.httpStatus !== 200) {
            throw new RouteError(res.httpStatus, "http");
          }
          return res;
        },
        refuse(answered),
      );
      if (del.ok) {
        httpStatuses.push(del.value.httpStatus);
        deleted++;
        answered = true;
      } else {
        const error = del.error;
        const code = httpStatusOf(error);
        if (code !== 404) {
          return await fail(
            code === null ? "uncertain" : "cleanup-failed",
            `Could not delete an old owned sound (${
              describeFailure(
                error instanceof RouteError ? error.problem : "network",
                code,
              )
            }); not uploading`,
            {
              requestSent: code === null ? sentOrUnknown() : true,
              httpStatuses: code === null
                ? httpStatuses
                : [...httpStatuses, code],
              deletedOwnedFiles: deleted,
            },
          );
        }
        httpStatuses.push(code);
        answered = true;
      }
      try {
        await saveLedger(retire([old.name]));
      } catch {
        return await fail(
          "ledger-write-failed",
          "Cannot update the sound ledger",
          {
            requestSent: true,
            httpStatuses,
            deletedOwnedFiles: deleted,
          },
        );
      }
    }

    // Name = ledger id + a sequence number that only goes up and is stored
    // before the upload, so a name is never reused. It is also checked
    // against the robot's list, the ledger and retired names.
    const taken = (candidate: string) =>
      listed.has(candidate) || ledger.retired.includes(candidate) ||
      ledger.entries.some((e) => e.name === candidate);
    const ledgerId = (await sha256Hex(`ledger-id\n${ledger.salt}`)).slice(
      0,
      16,
    );
    let seq = ledger.nextSeq;
    let candidate: string | null = null;
    for (let i = 0; i < 64 && seq <= 0xffffffff; i++, seq++) {
      // <16 hex ledger id>-<8 hex sequence>: the ledger id keeps two
      // definitions from ever generating the same name.
      const next = `swamp-${ledgerId}-${seq.toString(16).padStart(8, "0")}.wav`;
      if (!taken(next)) {
        candidate = next;
        break;
      }
    }
    if (candidate !== null) {
      try {
        await saveLedger({ ...ledger, nextSeq: seq + 1 });
      } catch {
        return await fail(
          "ledger-write-failed",
          "Cannot reserve an upload name",
          {
            requestSent: answered,
            httpStatuses,
            deletedOwnedFiles: deleted,
          },
        );
      }
    }
    if (candidate === null || !OwnedName.safeParse(candidate).success) {
      return await fail("upload-failed", "No free upload name", {
        requestSent: answered,
        httpStatuses,
        deletedOwnedFiles: deleted,
      });
    }
    name = candidate;
    const form = new FormData();
    form.append(
      "file",
      new Blob([wav as BlobPart], { type: "audio/wav" }),
      name,
    );
    const up = await guardedWrite(
      swctx,
      async () => {
        const res = await writeRequest(baseUrl, "POST", MediaRoutes.upload, {
          form,
        });
        if (res.httpStatus !== 200) {
          throw new RouteError(res.httpStatus, "http");
        }
        return res;
      },
      refuse(answered),
    );
    if (up.ok) httpStatuses.push(up.value.httpStatus);
    else {
      const code = httpStatusOf(up.error);
      if (code === null) {
        return await fail(
          "uncertain",
          "Upload: no answer; the file may be stored",
          {
            requestSent: sentOrUnknown(),
            audioSeconds: seconds,
            httpStatuses,
            deletedOwnedFiles: deleted,
          },
        );
      }
      return await fail("upload-failed", `Upload failed (HTTP ${code})`, {
        requestSent: true,
        httpStatuses: [...httpStatuses, code],
        audioSeconds: seconds,
        deletedOwnedFiles: deleted,
      });
    }
    try {
      await saveLedger({
        ...ledger,
        entries: [...ledger.entries, {
          name,
          phraseKey: args.phrase,
          uploadedAt: speakDeps.now().toISOString(),
        }],
      });
    } catch {
      return await fail(
        "ledger-write-failed",
        "Uploaded, but the sound ledger could not be written; the file is unowned",
        {
          requestSent: true,
          uploadedName: OwnedName.parse(name),
          httpStatuses,
          audioSeconds: seconds,
          deletedOwnedFiles: deleted,
        },
      );
    }
    record.audioSeconds = seconds;
    record.uploadedName = OwnedName.parse(name);
  }

  // No motion from speech: always disable audio-driven head wobble first.
  const wobble = await guardedWrite(
    swctx,
    async () => {
      const res = await writeRequest(baseUrl, "POST", MediaRoutes.wobbleOff);
      if (res.httpStatus !== 200) throw new RouteError(res.httpStatus, "http");
      return res;
    },
    refuse(true),
  );
  if (wobble.ok) httpStatuses.push(wobble.value.httpStatus);
  else {
    const error = wobble.error;
    const code = httpStatusOf(error);
    return await fail(
      "wobble-disable-failed",
      `Could not disable head wobble (${
        describeFailure(
          error instanceof RouteError ? error.problem : "network",
          code,
        )
      }); not playing`,
      {
        requestSent: code === null ? sentOrUnknown() : true,
        httpStatuses: code === null ? httpStatuses : [...httpStatuses, code],
        deletedOwnedFiles: deleted,
      },
    );
  }

  // Play by our own owned name only; only HTTP 200 counts as accepted.
  OwnedName.parse(name);
  const play = await guardedWrite(
    swctx,
    async () => {
      const res = await writeRequest(baseUrl, "POST", MediaRoutes.play, {
        json: { file: name },
      });
      if (res.httpStatus !== 200) throw new RouteError(res.httpStatus, "http");
      return res;
    },
    refuse(true),
    // Quiet hours that began during synthesis or upload stop play, unless
    // this run already has the quiet-hours override.
    {
      quietHoursBegan: () =>
        !quiet && inQuietHours(config.quietHours, speakDeps.now()),
    },
  );
  if (play.ok) httpStatuses.push(play.value.httpStatus);
  else {
    const code = httpStatusOf(play.error);
    if (code === null) {
      return await fail(
        "uncertain",
        "Play: no answer; the sound may be playing",
        {
          requestSent: sentOrUnknown(),
          httpStatuses,
          deletedOwnedFiles: deleted,
        },
      );
    }
    if (code === 404) {
      // The file is gone: retire the name durably (fail closed).
      try {
        await saveLedger(retire([name]));
      } catch {
        return await fail(
          "ledger-write-failed",
          `Play failed (HTTP 404) and the sound ledger could not be updated`,
          {
            requestSent: true,
            httpStatuses: [...httpStatuses, code],
            deletedOwnedFiles: deleted,
          },
        );
      }
    }
    return await fail(
      "uploaded-not-played",
      `Play failed (HTTP ${code})`,
      {
        requestSent: true,
        httpStatuses: [...httpStatuses, code],
        deletedOwnedFiles: deleted,
      },
    );
  }
  return {
    dataHandles: [
      await finish("played", {
        requestSent: true,
        httpStatuses,
        deletedOwnedFiles: deleted,
      }),
    ],
  };
}

type HealthContext = {
  globalArgs: z.infer<typeof Config>;
  signal?: AbortSignal;
  writeResource(spec: string, instance: string, data: Health): Promise<unknown>;
};

/** Read-only health and update-drift check: six GETs, one record. */
async function health(ctx: HealthContext) {
  const { baseUrl } = ctx.globalArgs;
  const keys = Object.keys(HealthRoutes) as HealthRouteKey[];
  const settled = await Promise.allSettled(
    keys.map((key) =>
      readRoute(
        baseUrl,
        HealthRoutes[key],
        ctx.signal,
        HealthTimeoutMs[key],
      )
    ),
  );
  // A cancelled run writes nothing.
  if (ctx.signal?.aborted) throw new CancelledError();
  const replies: Parameters<typeof assessHealth>[0] = {};
  keys.forEach((key, i) => {
    const result = settled[i];
    if (result.status !== "fulfilled") return;
    const parsed = HealthReplies[key].safeParse(result.value.body);
    // deno-lint-ignore no-explicit-any
    if (parsed.success) (replies as any)[key] = parsed.data;
  });
  const record = assessHealth(replies, new Date());
  return {
    dataHandles: [await ctx.writeResource("health", "health", record)],
  };
}

type StatusContext = {
  globalArgs: z.infer<typeof Config>;
  signal?: AbortSignal;
  logger: { warning(message: string, properties: { route: string }): void };
  writeResource(spec: string, instance: string, data: Status): Promise<unknown>;
};

/** The part of the method context that logged() uses. */
type InfoLog = {
  logger?: {
    info?: (message: string, properties: Record<string, string>) => void;
  };
};

/** Log a method's start and end at info level; the result is unchanged. */
function logged(
  method: string,
  run: (args: unknown, ctx: InfoLog) => unknown,
): (args: unknown, ctx: InfoLog) => Promise<unknown> {
  return async (args, ctx) => {
    ctx.logger?.info?.("Reachy Mini {method} started", { method });
    try {
      const result = await run(args, ctx);
      ctx.logger?.info?.("Reachy Mini {method} finished", { method });
      return result;
    } catch (error) {
      ctx.logger?.info?.("Reachy Mini {method} failed", { method });
      throw error;
    }
  };
}

/** Swamp model for a Pollen Robotics / Hugging Face Reachy Mini daemon: status reads, and gated writes that are off by default. */
export const model = {
  type: "@jpisgeek/reachy-mini",
  version: "2026.12.26.1",
  upgrades: [
    {
      toVersion: "2026.12.12.2",
      description:
        "Add the gated write methods. No change to existing arguments: the new writesEnabled defaults to false, allowedWrites to [], and expectedHardwareId is only required when writes are enabled",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.12.3",
      description:
        "Add the speak method. No change to existing arguments: phrases defaults to {}, speechVoices to [Daniel], speechVoice to Daniel, quietHours is optional",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.12.4",
      description:
        "Add the express method (a fixed allowlist of Pollen moves). No new arguments",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.12.5",
      description:
        "Add the look and antennas methods (fixed pose presets). No new arguments",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.12.6",
      description:
        "Add the read-only health method. No new arguments; allowedWrites may hold up to 128 entries",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.26.1",
      description: "Five small fixes to speak and logging. No argument changes",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  description:
    "Read Reachy Mini status over its local HTTP API, plus gated moves, expressions, head and antenna poses, move stop, motor mode and spoken phrases that are off by default",
  globalArguments: Config,
  resources: {
    status: {
      description: "Allowlisted scalar status fields from one status read",
      schema: Status,
      lifetime: "30d",
      garbageCollection: 200,
    },
    health: {
      description:
        "Health and update drift: daemon state and version against the tested version, update and app-update availability, media and motor state, with fixed reason codes",
      schema: Health,
      lifetime: "90d",
      garbageCollection: 500,
    },
    expression: {
      description:
        "One express attempt: pending, then its outcome. Move name only",
      schema: ExpressAction,
      lifetime: "90d",
      garbageCollection: 500,
    },
    speech: {
      description:
        "One speak attempt: pending, then its outcome. Phrase key only, never text or audio",
      schema: SpeakAction,
      lifetime: "90d",
      garbageCollection: 500,
    },
    speakBudget: {
      description: "Durable speak rate limit and hourly budget",
      schema: SpeakBudget,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    soundLedger: {
      description:
        "Sound files this definition uploaded to the pinned robot (no hardware_id, phrase text or audio digest)",
      schema: LedgerSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    action: {
      description:
        "One write attempt that passed its gate and preconditions: pending, then sent, failed or cancelled; or nothing-to-stop",
      schema: Action,
      lifetime: "90d",
      garbageCollection: 500,
    },
  },
  methods: {
    health: {
      kind: "read",
      description:
        "Read-only health and update-drift check: GET six fixed routes once (the robot asks PyPI for the latest release) and record scalar fields and reason codes",
      arguments: StatusArgs,
      execute: (_args: Record<string, unknown>, ctx: HealthContext) =>
        health(ctx),
    },
    status: {
      kind: "read",
      description:
        "GET four fixed status routes once and record allowlisted scalar fields",
      arguments: StatusArgs,
      execute: async (
        _args: Record<string, unknown>,
        ctx: StatusContext,
      ) => {
        const { baseUrl } = ctx.globalArgs;
        const keys = Object.keys(StatusRoutes) as RouteKey[];
        const settled = await Promise.allSettled(
          keys.map((key) => readRoute(baseUrl, StatusRoutes[key], ctx.signal)),
        );
        // A cancelled run stops here: it is not a route failure and writes nothing.
        if (
          ctx.signal?.aborted ||
          settled.some((r) =>
            r.status === "rejected" && r.reason instanceof CancelledError
          )
        ) {
          throw new CancelledError();
        }
        const outcomes = Object.fromEntries(keys.map((key, index) => {
          const result = settled[index];
          const outcome: Outcome = result.status === "fulfilled"
            ? validate(key, result.value.httpStatus, result.value.body)
            : result.reason instanceof RouteError
            ? {
              ok: false,
              httpStatus: result.reason.httpStatus,
              problem: result.reason.problem === "none"
                ? "network"
                : result.reason.problem,
            }
            : { ok: false, httpStatus: null, problem: "network" };
          if (!outcome.ok) {
            ctx.logger.warning("Reachy Mini status route failed: {route}", {
              route: StatusRoutes[key],
            });
          }
          return [key, outcome];
        })) as Outcomes;
        if (!keys.some((key) => outcomes[key].ok)) {
          // Name only the HTTP status codes. A 400 often means the daemon's
          // trusted-host list rejects the host name in baseUrl.
          const codes = [
            ...new Set(
              keys.map((key) => outcomes[key].httpStatus).filter((code) =>
                code !== null
              ),
            ),
          ].sort();
          throw new Error(
            "All Reachy Mini status routes failed" +
              (codes.length ? ` (HTTP ${codes.join(", ")})` : ""),
          );
        }
        const data = project(baseUrl, outcomes, new Date().toISOString());
        // Check again just before the write: a run cancelled after the
        // requests finished must still write nothing.
        if (ctx.signal?.aborted) throw new CancelledError();
        return {
          dataHandles: [await ctx.writeResource("status", "status", data)],
        };
      },
    },
    move: {
      description:
        "Gated: play wake_up, goto_sleep or one allowlisted recorded move. Needs writesEnabled, the allowedWrites entry and approved=<that entry>",
      arguments: MoveArgs,
      execute: (args: z.infer<typeof MoveArgs>, ctx: WriteContext) => {
        const { key, target, path } = moveTarget(args);
        checkGate(ctx.globalArgs, key, args.approved);
        return gatedWrite(ctx, {
          method: "move",
          target,
          path,
          reply: WriteReplies.move,
          requireMotorsEnabled: true,
        });
      },
    },
    moveStop: {
      description:
        "Gated stop: stop every running move. Needs writesEnabled, moveStop in allowedWrites and approved=moveStop. No rate limit",
      arguments: MoveStopArgs,
      execute: (args: z.infer<typeof MoveStopArgs>, ctx: WriteContext) => {
        checkGate(ctx.globalArgs, "moveStop", args.approved);
        return stopAll(ctx);
      },
    },
    setMotorMode: {
      description:
        "Gated: set the motor mode. Needs writesEnabled, setMotorMode:<mode> in allowedWrites and approved=setMotorMode:<mode>",
      arguments: SetMotorModeArgs,
      execute: (args: z.infer<typeof SetMotorModeArgs>, ctx: WriteContext) => {
        const key = `setMotorMode:${args.mode}`;
        checkGate(ctx.globalArgs, key, args.approved);
        return gatedWrite(ctx, {
          method: "setMotorMode",
          target: args.mode,
          path: `${WriteRoutes.setMode}/${args.mode}`,
          reply: WriteReplies.strings,
          confirmMode: true,
          offSwitch: args.mode === "disabled",
        });
      },
    },
    look: {
      description:
        "Gated: move the head to one fixed pose preset over 1 s (body yaw 0, antennas unchanged). Needs writesEnabled, look:<preset> in allowedWrites and approved=look:<preset>",
      arguments: LookArgs,
      execute: (args: z.infer<typeof LookArgs>, ctx: WriteContext) => {
        const key = `look:${args.direction}`;
        checkGate(ctx.globalArgs, key, args.approved);
        return gatedWrite(ctx, {
          method: "look",
          target: args.direction,
          path: WriteRoutes.goto,
          body: lookGotoBody(args.direction),
          reply: WriteReplies.move,
          requireMotorsEnabled: true,
        });
      },
    },
    antennas: {
      description:
        "Gated: move both antennas to one fixed preset over 1 s (head unchanged). Needs writesEnabled, antennas:<preset> in allowedWrites and approved=antennas:<preset>",
      arguments: AntennasArgs,
      execute: (args: z.infer<typeof AntennasArgs>, ctx: WriteContext) => {
        const key = `antennas:${args.pose}`;
        checkGate(ctx.globalArgs, key, args.approved);
        return gatedWrite(ctx, {
          method: "antennas",
          target: args.pose,
          path: WriteRoutes.goto,
          body: antennasGotoBody(args.pose),
          reply: WriteReplies.move,
          requireMotorsEnabled: true,
        });
      },
    },
    express: {
      description:
        "Gated: play one allowlisted Pollen move after a 1-second goto to its start pose. Needs writesEnabled, express:<move> in allowedWrites and approved=express:<move> (a move with sound in quiet hours: quietHoursOverride=true and express:<move>:quiet-hours)",
      arguments: ExpressArgs,
      execute: (args: z.infer<typeof ExpressArgs>, ctx: ExpressContext) =>
        express(args, ctx),
    },
    speak: {
      description:
        "Gated: say one phrase from the definition's phrases with macOS say. Needs writesEnabled, speak:<key> in allowedWrites and approved=speak:<key> (in quiet hours: quietHoursOverride=true and speak:<key>:quiet-hours)",
      arguments: SpeakArgs,
      execute: (args: z.infer<typeof SpeakArgs>, ctx: SpeakContext) =>
        speak(args, ctx),
    },
  },
};

// Every method logs its start and end (no arguments or data in the log).
for (const [name, method] of Object.entries(model.methods)) {
  const m = method as unknown as {
    execute: (args: unknown, ctx: InfoLog) => unknown;
  };
  m.execute = logged(name, m.execute);
}
