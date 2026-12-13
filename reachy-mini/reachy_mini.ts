import { z } from "npm:zod@4";

// Read-only status for a Reachy Mini daemon HTTP API (port 8000).
// The method sends GET requests to a fixed route list only. No route comes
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

const Config = z.strictObject({
  baseUrl: BaseUrl.describe(
    "Daemon address: http(s)://<robot-ip>:8000, with a private or loopback IP address",
  ),
  // The daemon serves plain HTTP only. Plain HTTP to a host that is not
  // loopback is refused unless the definition opts in here.
  allowInsecureHttp: z.boolean().default(false).describe(
    "Allow plain http:// to a host that is not loopback (the daemon serves HTTP only)",
  ),
}).refine(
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
): Promise<{ httpStatus: number; body: unknown }> {
  const timeout = AbortSignal.timeout(TimeoutMs);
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

type StatusContext = {
  globalArgs: z.infer<typeof Config>;
  signal?: AbortSignal;
  logger: { warning(message: string, properties: { route: string }): void };
  writeResource(spec: string, instance: string, data: Status): Promise<unknown>;
};

/** Read-only Swamp model for a Pollen Robotics / Hugging Face Reachy Mini daemon. */
export const model = {
  type: "@jpisgeek/reachy-mini",
  version: "2026.12.12.1",
  description:
    "Read Reachy Mini daemon, motor, app-lock and current-app status over its local HTTP API (GET only)",
  globalArguments: Config,
  resources: {
    status: {
      description: "Allowlisted scalar status fields from one status read",
      schema: Status,
      lifetime: "30d",
      garbageCollection: 200,
    },
  },
  methods: {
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
  },
};
