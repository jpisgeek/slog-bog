import { z } from "npm:zod@4.6.7";

// Read-only status for a Reachy Mini daemon HTTP API (port 8000).
// The method sends GET requests to a fixed route list only. No route comes
// from arguments. The method stores named scalar fields only; it drops
// camera-derived, network-identity and free-text fields before it writes data.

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

/** Base URL of the daemon: scheme, host and optional port. No path, credentials, query or fragment. */
export const BaseUrl = z.url({ protocol: /^https?$/ }).max(256).refine(
  (value) => {
    const url = new URL(value);
    return !url.username && !url.password && !url.search && !url.hash &&
      url.pathname === "/";
  },
  "Expected http(s)://host[:port] with no path, credentials, query or fragment",
);
const Config = z.strictObject({ baseUrl: BaseUrl });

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

const RouteResult = z.strictObject({
  ok: z.boolean(),
  httpStatus: z.number().int().min(100).max(599).nullable(),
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

function asObject(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function enumOr<T extends string>(
  schema: z.ZodType<T>,
  value: unknown,
  fallback: T,
): T {
  return pick(schema, value) ?? fallback;
}

class RouteError extends Error {
  constructor(readonly httpStatus: number | null) {
    super("Reachy Mini route unavailable");
  }
}

/** GET one fixed route. Rejects redirects, non-JSON and bodies over MaxBytes. */
export async function readRoute(
  baseUrl: string,
  path: string,
): Promise<{ httpStatus: number; body: unknown }> {
  const response = await fetch(new URL(path, baseUrl), {
    method: "GET",
    headers: { accept: "application/json" },
    credentials: "omit",
    redirect: "error",
    signal: AbortSignal.timeout(TimeoutMs),
  });
  const mediaType = response.headers.get("content-type")?.split(";")[0]
    .trim().toLowerCase();
  if (!response.ok || !response.body || mediaType !== "application/json") {
    await response.body?.cancel();
    throw new RouteError(response.status);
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
      if (size > MaxBytes) throw new RouteError(response.status);
      body += decoder.decode(value, { stream: true });
    }
    body += decoder.decode();
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  try {
    return { httpStatus: response.status, body: JSON.parse(body) };
  } catch {
    throw new RouteError(response.status);
  }
}

type Outcome = { ok: true; httpStatus: number; body: unknown } | {
  ok: false;
  httpStatus: number | null;
};

/** Project the four route bodies onto the stored field allowlist. */
export function project(
  baseUrl: string,
  outcomes: Record<RouteKey, Outcome>,
  observedAt: string,
): Status {
  const body = (key: RouteKey) => {
    const outcome = outcomes[key];
    return outcome.ok ? outcome.body : undefined;
  };
  const daemonOk = outcomes.daemon.ok;
  const daemon = asObject(body("daemon"));
  const lock = asObject(body("appLock"));
  const motors = asObject(body("motors"));
  // A null app status means no app runs. A non-object is unknown.
  const appOk = outcomes.app.ok;
  const appBody = body("app");
  const app = asObject(appBody);
  const appKnown = appOk && (appBody === null || app !== null);
  const appState = app ? enumOr(AppState, app.state, "unknown") : null;
  // An app runs while it is starting, running or stopping. "done" and
  // "error" are terminal. No app (null body) is false. Unknown is null.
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
    daemonErrorPresent: daemonOk && daemon
      ? daemon.error !== null && daemon.error !== undefined
      : null,
    motorMode: motors ? enumOr(MotorMode, motors.mode, "unknown") : "unknown",
    appLockState: lock ? enumOr(LockState, lock.state, "unknown") : "unknown",
    appRunning,
    appName: pick(AppName, asObject(app?.info)?.name),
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
          keys.map((key) => readRoute(baseUrl, StatusRoutes[key])),
        );
        const outcomes = Object.fromEntries(keys.map((key, index) => {
          const result = settled[index];
          if (result.status === "fulfilled") {
            return [key, { ok: true, ...result.value }];
          }
          ctx.logger.warning("Reachy Mini status route failed: {route}", {
            route: StatusRoutes[key],
          });
          const httpStatus = result.reason instanceof RouteError
            ? result.reason.httpStatus
            : null;
          return [key, { ok: false, httpStatus }];
        })) as Record<RouteKey, Outcome>;
        if (!keys.some((key) => outcomes[key].ok)) {
          // Name only the HTTP status codes. A 400 often means the daemon's
          // trusted-host list rejects the host name in baseUrl.
          const codes = [
            ...new Set(
              keys.map((key) => {
                const outcome = outcomes[key];
                return outcome.ok ? null : outcome.httpStatus;
              }).filter((code) => code !== null),
            ),
          ].sort();
          throw new Error(
            "All Reachy Mini status routes failed" +
              (codes.length ? ` (HTTP ${codes.join(", ")})` : ""),
          );
        }
        const data = project(baseUrl, outcomes, new Date().toISOString());
        return {
          dataHandles: [await ctx.writeResource("status", "status", data)],
        };
      },
    },
  },
};
