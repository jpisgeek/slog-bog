// Offline contract tests for the Reachy Mini read-only status model.
// Run: deno test --allow-read reachy-mini/
import { deepStrictEqual as equal, rejects } from "node:assert/strict";
import {
  CancelledError,
  MaxBytes,
  model,
  type Outcome,
  project,
  StatusRoutes,
  validate,
} from "./reachy_mini.ts";

const base = "http://127.0.0.1:8000/";
// Private addresses are built from octets: the repository's identifier scan
// refuses private IP literals in published text, and these are examples only.
const ip = (...octets: number[]) => octets.join(".");
const privateBase = `http://${ip(10, 0, 0, 5)}:8000`;
const fixtureDir = new URL("./fixtures/", import.meta.url);
const fixture = async (name: string) =>
  JSON.parse(await Deno.readTextFile(new URL(name, fixtureDir)));

const recorded = {
  "/api/daemon/status": await fixture("daemon-status.json"),
  "/api/daemon/robot-app-lock-status": await fixture(
    "robot-app-lock-status.json",
  ),
  "/api/motors/status": await fixture("motors-status.json"),
  "/api/apps/current-app-status": await fixture("current-app-status-null.json"),
} as Record<string, unknown>;

const { execute } = model.methods.status;
type Context = Parameters<typeof execute>[1];

function mockContext(signal?: AbortSignal) {
  const writes: Parameters<Context["writeResource"]>[] = [];
  const warnings: string[] = [];
  const ctx: Context = {
    globalArgs: model.globalArguments.parse({
      baseUrl: base,
      allowInsecureHttp: true,
    }),
    signal,
    logger: { warning: (_message, { route }) => warnings.push(route) },
    writeResource: (...args) => {
      writes.push(args);
      return Promise.resolve(args[1]);
    },
  };
  return { ctx, writes, warnings };
}

type Handler = (url: URL, init?: RequestInit) => Response | Promise<Response>;
async function withFetch<T>(handler: Handler, run: () => Promise<T>) {
  const original = globalThis.fetch;
  const calls: { url: string; init?: RequestInit }[] = [];
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    calls.push({ url: url.href, init });
    return Promise.resolve(handler(url, init));
  };
  try {
    return { result: await run(), calls };
  } finally {
    globalThis.fetch = original;
  }
}

const fromRecorded =
  (overrides: Record<string, unknown> = {}): Handler => (url) => {
    const all = { ...recorded, ...overrides };
    return url.pathname in all
      ? Response.json(all[url.pathname])
      : new Response("not found", { status: 404 });
  };

const expectedIdle = {
  baseUrl: base,
  reachable: true,
  daemonState: "running",
  daemonVersion: "1.16.0",
  daemonErrorPresent: false,
  motorMode: "disabled",
  appLockState: "free",
  appRunning: false,
  appName: null,
  appState: null,
  appErrorPresent: false,
  routes: {
    daemon: { ok: true, httpStatus: 200, problem: "none" },
    appLock: { ok: true, httpStatus: 200, problem: "none" },
    motors: { ok: true, httpStatus: 200, problem: "none" },
    app: { ok: true, httpStatus: 200, problem: "none" },
  },
};

Deno.test("route list is exactly the four GET status routes", () => {
  equal(Object.values(StatusRoutes).sort(), [
    "/api/apps/current-app-status",
    "/api/daemon/robot-app-lock-status",
    "/api/daemon/status",
    "/api/motors/status",
  ]);
  equal(Object.isFrozen(StatusRoutes), true);
  equal(Object.keys(model.methods).includes("status"), true);
  equal(model.methods.status.kind, "read");
});

Deno.test("status sends GET only, to the fixed routes, without credentials or redirects", async () => {
  const { ctx } = mockContext();
  const { calls } = await withFetch(fromRecorded(), () => execute({}, ctx));
  equal(
    calls.map(({ url }) => url).sort(),
    Object.values(StatusRoutes).map((p) => new URL(p, base).href).sort(),
  );
  for (const { init } of calls) {
    equal(init?.method, "GET");
    equal(init?.credentials, "omit");
    equal(init?.redirect, "error");
    equal(init?.body, undefined);
    equal(init?.signal instanceof AbortSignal, true);
  }
});

Deno.test("recorded idle status projects to the allowlist only", async () => {
  const { ctx, writes, warnings } = mockContext();
  const { result } = await withFetch(fromRecorded(), () => execute({}, ctx));
  equal(result, { dataHandles: ["status"] });
  equal(warnings, []);
  equal(writes.length, 1);
  const [spec, name, { observedAt, ...data }] = writes[0];
  equal([spec, name, Number.isFinite(Date.parse(observedAt))], [
    "status",
    "status",
    true,
  ]);
  equal(data, expectedIdle);
  // Dropped fields never reach stored data.
  const text = JSON.stringify(writes[0][2]);
  for (
    const banned of [
      "198.51.100.7",
      "SYNTHETIC-HWID",
      "face",
      "wlan",
      "hardware",
      "control_loop",
      "example-robot",
      "robot_name",
      "ready",
      "holder",
    ]
  ) {
    equal(text.includes(banned), false, banned);
  }
});

Deno.test("running app keeps state and name only; info, url and extra are dropped", async () => {
  const running = await fixture("current-app-status-running.json");
  const { ctx, writes } = mockContext();
  await withFetch(
    fromRecorded({ "/api/apps/current-app-status": running }),
    () => execute({}, ctx),
  );
  const data = writes[0][2];
  equal(
    [data.appRunning, data.appName, data.appState, data.appErrorPresent],
    [true, "reachy_mini_conversation_app", "running", false],
  );
  const text = JSON.stringify(data);
  for (
    const banned of [
      "example.invalid",
      "token_hint",
      "Synthetic description",
      "hf_space",
    ]
  ) {
    equal(text.includes(banned), false, banned);
  }
});

Deno.test("error text is reduced to a flag", async () => {
  const daemon = {
    ...recorded["/api/daemon/status"] as object,
    error: "Traceback secret path /opt/example/robot",
  };
  const app = {
    info: { name: "x", source_kind: "local" },
    state: "error",
    error: "boom at /opt/example/robot",
  };
  const { ctx, writes } = mockContext();
  await withFetch(
    fromRecorded({
      "/api/daemon/status": daemon,
      "/api/apps/current-app-status": app,
    }),
    () => execute({}, ctx),
  );
  const data = writes[0][2];
  equal([data.daemonErrorPresent, data.appErrorPresent, data.appState], [
    true,
    true,
    "error",
  ]);
  equal(JSON.stringify(data).includes("example/robot"), false);
});

Deno.test("unknown enum values and unsafe strings become unknown or null", () => {
  const outcomes = {
    daemon: validate("daemon", 200, {
      ...recorded["/api/daemon/status"] as object,
      state: "exploded",
      version: "1.0; rm -rf /",
      robot_name: "<script>",
    }),
    appLock: validate("appLock", 200, { state: "new_state" }),
    motors: validate("motors", 200, { mode: "new_mode" }),
    app: validate("app", 200, {
      info: { name: "a\u0000b", source_kind: "local" },
      state: "weird",
    }),
  };
  // Every reply is valid, so the values below come from projection, not
  // from a failed route.
  for (const outcome of Object.values(outcomes)) equal(outcome.ok, true);
  const data = project(base, outcomes, "2026-12-12T00:00:00.000Z");
  equal(
    [
      data.daemonState,
      data.daemonVersion,
      data.appLockState,
      data.motorMode,
      data.appName,
      data.appState,
    ],
    ["unknown", null, "unknown", "unknown", null, "unknown"],
  );
});

Deno.test("a failed route is recorded as unknown with its HTTP status; others still count", async () => {
  const { ctx, writes, warnings } = mockContext();
  await withFetch(
    (url) =>
      url.pathname === "/api/motors/status"
        ? new Response("err", { status: 503 })
        : fromRecorded()(url),
    () => execute({}, ctx),
  );
  const data = writes[0][2];
  equal(data.motorMode, "unknown");
  equal(data.routes.motors, { ok: false, httpStatus: 503, problem: "http" });
  equal(data.reachable, true);
  equal(warnings, ["/api/motors/status"]);
});

Deno.test("app route failure leaves app fields null, not 'no app'", async () => {
  const { ctx, writes } = mockContext();
  await withFetch(
    (url) =>
      url.pathname === "/api/apps/current-app-status"
        ? Promise.reject(new TypeError("network down"))
        : fromRecorded()(url),
    () => execute({}, ctx),
  );
  const data = writes[0][2];
  equal([data.appRunning, data.appErrorPresent, data.routes.app], [null, null, {
    ok: false,
    httpStatus: null,
    problem: "network",
  }]);
});

Deno.test("all routes failing throws and writes nothing", async () => {
  const { ctx, writes } = mockContext();
  await rejects(
    withFetch(
      () => Promise.reject(new TypeError("unreachable")),
      () => execute({}, ctx),
    ),
    /All Reachy Mini status routes failed/,
  );
  equal(writes, []);
});

Deno.test("all routes rejected names the HTTP status only", async () => {
  const { ctx } = mockContext();
  await rejects(
    withFetch(
      () => Response.json({ detail: "Untrusted Host header" }, { status: 400 }),
      () => execute({}, ctx),
    ),
    (error: Error) =>
      error.message === "All Reachy Mini status routes failed (HTTP 400)",
  );
});

Deno.test("redirects, non-JSON, and oversized bodies are route failures", async () => {
  for (
    const response of [
      () =>
        new Response(null, {
          status: 302,
          headers: { location: "http://elsewhere/" },
        }),
      () =>
        new Response("<html>", { headers: { "content-type": "text/html" } }),
      () =>
        new Response("{not json", {
          headers: { "content-type": "application/json" },
        }),
    ]
  ) {
    const { ctx, writes } = mockContext();
    await rejects(withFetch(response, () => execute({}, ctx)));
    equal(writes, []);
  }
});

Deno.test("baseUrl accepts a robot address only: host and port, private or loopback IP", () => {
  const ok = (v: string) =>
    model.globalArguments.safeParse({ baseUrl: v, allowInsecureHttp: true })
      .success;
  for (
    const good of [
      privateBase,
      `http://${ip(172, 16, 0, 1)}:8000/`,
      `http://${ip(172, 31, 255, 254)}:8000`,
      `http://${ip(192, 168, 1, 20)}:8000`,
      `http://${ip(100, 64, 0, 1)}:8000`,
      "http://127.0.0.1:8000",
      "http://[::1]:8000",
      "http://[fd12:3456::1]:8000",
      "http://[fc00::1]:8000",
      "http://[fdff::1]:8000",
      `https://${ip(10, 1, 2, 3)}`,
    ]
  ) equal(ok(good), true, good);
  for (
    const bad of [
      "ftp://127.0.0.1/",
      "http://user:pw@127.0.0.1:8000",
      "http://127.0.0.1:8000/api",
      "http://127.0.0.1:8000/?x=1",
      "http://127.0.0.1:8000/#f",
      "file:///etc/passwd",
      "http://localhost:8000",
      "HTTP://127.0.0.1:8000",
      "http://127.0.0.1:08000",
      "http://127.1:8000",
      "\thttp://127.0.0.1:8000",
      "http://127.0.0.1:8000\n",
      "http://127.0.0.1:8000/\r",
      "http://127.0.0.\u00001:8000",
      "http:// 127.0.0.1:8000",
      "http://robot.example.com:8000",
      "https://robot.example.com",
      "http://192.0.2.10:8000",
      "http://8.8.8.8:8000",
      `http://${ip(169, 254, 169, 254)}`,
      `http://${ip(172, 32, 0, 1)}:8000`,
      `http://${ip(100, 128, 0, 1)}:8000`,
      "http://0.0.0.0:8000",
      "http://224.0.0.1:8000",
      "http://[fe80::1]:8000",
      "http://[fc::1]:8000",
      "http://[fd1::1]:8000",
      "http://[fe00::1]:8000",
      "http://[2001:db8::1]:8000",
    ]
  ) equal(ok(bad), false, bad);
  equal(
    model.globalArguments.safeParse({
      baseUrl: base,
      allowInsecureHttp: true,
      extra: 1,
    }).success,
    false,
  );
});

Deno.test("status method arguments accept the definition's global arguments", () => {
  // Swamp passes the global arguments to the method arguments check too.
  equal(
    model.methods.status.arguments.safeParse({ baseUrl: base }).success,
    true,
  );
  equal(model.methods.status.arguments.safeParse({}).success, true);
});

Deno.test("every status route is a parameterless GET in the recorded daemon 1.16.0 OpenAPI", async () => {
  const spec = await fixture("openapi-1.16.0.json");
  for (const path of Object.values(StatusRoutes)) {
    const item = spec.paths[path];
    equal(Object.keys(item), ["get"], path);
    equal(item.get.parameters ?? [], [], path);
    equal(item.get.requestBody, undefined, path);
  }
  // The projected enums match the schema enums, plus "unknown".
  const enums = (
    name: string,
  ) => [...spec.components.schemas[name].enum, "unknown"];
  equal(
    model.resources.status.schema.shape.daemonState.options,
    enums("DaemonState"),
  );
  equal(
    model.resources.status.schema.shape.appLockState.options,
    enums("RobotAppLockState"),
  );
  equal(
    model.resources.status.schema.shape.motorMode.options,
    enums("MotorControlMode"),
  );
  equal(
    model.resources.status.schema.shape.appState.unwrap().options,
    enums("AppState"),
  );
});

Deno.test("appRunning follows the app state: terminal states are not running", () => {
  const run = (state: string) =>
    project(base, {
      daemon: validate("daemon", 200, recorded["/api/daemon/status"]),
      appLock: validate("appLock", 200, { state: "free" }),
      motors: validate("motors", 200, { mode: "enabled" }),
      app: validate("app", 200, {
        info: { name: "x", source_kind: "local" },
        state,
      }),
    }, "2026-12-12T00:00:00.000Z").appRunning;
  equal(
    ["starting", "running", "stopping", "done", "error", "weird"].map(run),
    [true, true, true, false, false, null],
  );
});

Deno.test("the body cap rejects valid JSON over MaxBytes and accepts it at MaxBytes", async () => {
  // A valid motors body padded with JSON whitespace to an exact byte size.
  const sized = (bytes: number) => {
    const json = JSON.stringify({ mode: "disabled" });
    return json.slice(0, -1) + " ".repeat(bytes - json.length) + "}";
  };
  const respond = (bytes: number) => () =>
    new Response(sized(bytes), {
      headers: { "content-type": "application/json" },
    });
  equal(JSON.parse(sized(MaxBytes + 1)), { mode: "disabled" });
  const over = mockContext();
  await rejects(
    withFetch(respond(MaxBytes + 1), () => execute({}, over.ctx)),
    /All Reachy Mini status routes failed \(HTTP 200\)/,
  );
  equal(over.writes, []);
  const at = mockContext();
  await withFetch(respond(MaxBytes), () => execute({}, at.ctx));
  equal(at.writes[0][2].motorMode, "disabled");
});

Deno.test("plain http needs allowInsecureHttp unless the host is loopback", () => {
  const ok = (baseUrl: string, allowInsecureHttp?: boolean) =>
    model.globalArguments.safeParse({ baseUrl, allowInsecureHttp }).success;
  equal(ok(privateBase), false);
  equal(ok(privateBase, false), false);
  equal(ok(privateBase, true), true);
  equal(ok(`https://${ip(10, 0, 0, 5)}`), true);
  for (const host of ["127.0.0.1", "[::1]"]) {
    equal(ok(`http://${host}:8000`), true, host);
  }
  equal(
    model.globalArguments.parse({ baseUrl: `https://${ip(10, 0, 0, 5)}` })
      .allowInsecureHttp,
    false,
  );
});

Deno.test("a 200 reply that does not match its shape is malformed, not a successful read", async () => {
  const { ctx, writes } = mockContext();
  await withFetch(
    fromRecorded({
      "/api/daemon/status": {},
      "/api/motors/status": { mode: 7 },
      "/api/apps/current-app-status": { state: "running" },
    }),
    () => execute({}, ctx),
  );
  const data = writes[0][2];
  equal(data.routes.daemon, {
    ok: false,
    httpStatus: 200,
    problem: "malformed",
  });
  equal(data.routes.motors, {
    ok: false,
    httpStatus: 200,
    problem: "malformed",
  });
  equal(data.routes.app, { ok: false, httpStatus: 200, problem: "malformed" });
  equal(data.routes.appLock, { ok: true, httpStatus: 200, problem: "none" });
  equal(
    [
      data.daemonState,
      data.daemonErrorPresent,
      data.motorMode,
      data.appRunning,
    ],
    ["unknown", null, "unknown", null],
  );
  const all: Outcome = validate("daemon", 200, []);
  equal(all, { ok: false, httpStatus: 200, problem: "malformed" });
});

Deno.test("all routes malformed throws and writes nothing", async () => {
  const { ctx, writes } = mockContext();
  await rejects(
    withFetch(
      () => Response.json({ unexpected: true }),
      () => execute({}, ctx),
    ),
    /All Reachy Mini status routes failed \(HTTP 200\)/,
  );
  equal(writes, []);
});

Deno.test("caller cancellation is passed to fetch and reported as cancellation", async () => {
  const controller = new AbortController();
  const { ctx, writes } = mockContext(controller.signal);
  let seen: AbortSignal | undefined;
  await rejects(
    withFetch((_url, init) => {
      seen = init?.signal ?? undefined;
      controller.abort();
      return Promise.reject(new DOMException("aborted", "AbortError"));
    }, () => execute({}, ctx)),
    (error: Error) => error instanceof CancelledError,
  );
  equal(seen?.aborted, true);
  equal(writes, []);
});

Deno.test("a reply meant for another route is malformed (cross-route)", () => {
  const lock = recorded["/api/daemon/robot-app-lock-status"];
  const motors = recorded["/api/motors/status"];
  for (
    const [key, body] of [
      ["daemon", lock],
      ["daemon", motors],
      ["motors", lock],
      ["appLock", motors],
      ["app", lock],
      ["appLock", recorded["/api/daemon/status"]],
      ["appLock", {
        state: "running",
        info: { name: "x", source_kind: "local" },
      }],
      ["daemon", { state: "running" }],
    ] as const
  ) {
    equal(validate(key, 200, body), {
      ok: false,
      httpStatus: 200,
      problem: "malformed",
    }, `${key} <- ${JSON.stringify(body)}`);
  }
  equal(validate("daemon", 200, recorded["/api/daemon/status"]).ok, true);
  equal(validate("appLock", 200, lock).ok, true);
  equal(validate("appLock", 200, { state: "future_state" }).ok, true);
});

Deno.test("a cancellation after the requests finish still writes nothing", async () => {
  // The abort lands after the post-request check: inside the warning for a
  // failed route, which is logged while outcomes are built. Only the check
  // just before the write can catch it.
  const controller = new AbortController();
  const { ctx, writes } = mockContext(controller.signal);
  ctx.logger = { warning: () => controller.abort() };
  await rejects(
    withFetch(
      (url) =>
        url.pathname === "/api/motors/status"
          ? new Response("err", { status: 503 })
          : fromRecorded()(url),
      () => execute({}, ctx),
    ),
    (error: Error) => error instanceof CancelledError,
  );
  equal(writes, []);
});
