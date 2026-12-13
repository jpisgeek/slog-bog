// Offline contract tests for the Reachy Mini read-only status model.
// Run: deno test --allow-read reachy-mini/
import { deepStrictEqual as equal, rejects } from "node:assert/strict";
import { MaxBytes, model, project, StatusRoutes } from "./reachy_mini.ts";

const base = "http://192.0.2.10:8000/";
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

function mockContext() {
  const writes: Parameters<Context["writeResource"]>[] = [];
  const warnings: string[] = [];
  const ctx: Context = {
    globalArgs: model.globalArguments.parse({ baseUrl: base }),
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
    daemon: { ok: true, httpStatus: 200 },
    appLock: { ok: true, httpStatus: 200 },
    motors: { ok: true, httpStatus: 200 },
    app: { ok: true, httpStatus: 200 },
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
  equal(Object.keys(model.methods), ["status"]);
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
    error: "Traceback secret path /home/pollen",
  };
  const app = {
    info: { name: "x" },
    state: "error",
    error: "boom at /home/pollen",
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
  equal(JSON.stringify(data).includes("pollen"), false);
});

Deno.test("unknown enum values and unsafe strings become unknown or null", () => {
  const ok = (body: unknown) => ({ ok: true as const, httpStatus: 200, body });
  const data = project(base, {
    daemon: ok({
      state: "exploded",
      version: "1.0; rm -rf /",
      robot_name: "<script>",
      backend_status: "x",
    }),
    appLock: ok({ state: "new_state" }),
    motors: ok({ mode: 7 }),
    app: ok({ info: { name: "a\u0000b" }, state: "weird" }),
  }, "2026-12-12T00:00:00.000Z");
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
  equal(data.routes.motors, { ok: false, httpStatus: 503 });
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

Deno.test("baseUrl accepts host and port only", () => {
  const ok = (v: string) =>
    model.globalArguments.safeParse({ baseUrl: v }).success;
  equal(ok("http://robot.example.com:8000"), true);
  equal(ok("https://robot.example.com/"), true);
  for (
    const bad of [
      "ftp://robot.example.com/",
      "http://user:pw@robot.example.com:8000",
      "http://robot.example.com:8000/api",
      "http://robot.example.com:8000/?x=1",
      "http://robot.example.com:8000/#f",
      "file:///etc/passwd",
    ]
  ) equal(ok(bad), false, bad);
  equal(
    model.globalArguments.safeParse({ baseUrl: base, extra: 1 }).success,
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
  const ok = (body: unknown) => ({ ok: true as const, httpStatus: 200, body });
  const run = (state: unknown) =>
    project(base, {
      daemon: ok({}),
      appLock: ok({}),
      motors: ok({}),
      app: ok({ info: { name: "x" }, state }),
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
