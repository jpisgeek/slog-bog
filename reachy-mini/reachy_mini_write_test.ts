// Offline contract tests for the gated write methods.
// Run: deno test --allow-read reachy-mini/
import { deepStrictEqual as equal, rejects } from "node:assert/strict";
import { z } from "npm:zod@4";
import {
  CancelledError,
  checkGate,
  GateError,
  MinWriteIntervalSeconds,
  model,
  moveTarget,
  WriteKey,
  WriteRoutes,
} from "./reachy_mini.ts";

const base = "http://127.0.0.1:8000/";
const fixtureDir = new URL("./fixtures/", import.meta.url);
// The app-lock reply when nothing holds the robot.
const freeLock = { state: "free", holder_name: null };
const daemon = JSON.parse(
  await Deno.readTextFile(new URL("daemon-status.json", fixtureDir)),
);
// The synthetic hardware_id in fixtures/daemon-status.json.
const hardwareId = "SYNTHETIC-HWID-0000";
const uuidA = "0b6f4f62-1d0b-4a59-9a39-3f6a5e1f2a01";
const uuidB = "6c1e2b77-5d4a-4c1f-8a2e-9b7d3c4e5f02";

type Ctx = Parameters<typeof model.methods.move.execute>[1];
type Written = { spec: string; name: string; data: Record<string, unknown> };

function context(
  config: Record<string, unknown>,
  stored: Record<string, Record<string, unknown>> = {},
  signal?: AbortSignal,
) {
  const writes: Written[] = [];
  const ctx: Ctx = {
    globalArgs: model.globalArguments.parse({
      baseUrl: base,
      expectedHardwareId: hardwareId,
      ...config,
    }),
    signal,
    logger: { warning: () => {} },
    writeResource: (spec, name, data) => {
      writes.push({ spec, name, data: data as Record<string, unknown> });
      return Promise.resolve(name);
    },
    readResource: (name) => Promise.resolve(stored[name] ?? null),
  };
  return { ctx, writes };
}

type Call = {
  method: string;
  path: string;
  body?: string;
  signal?: AbortSignal;
};
type Reply = (call: Call) => Response;

/** A fake daemon. Replies per "METHOD path"; records every call. */
async function withDaemon<T>(
  replies: Record<string, Reply | unknown>,
  run: () => Promise<T>,
) {
  const original = globalThis.fetch;
  const calls: Call[] = [];
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const call: Call = {
      method: init?.method ?? "GET",
      path: url.pathname,
      body: typeof init?.body === "string" ? init.body : undefined,
      signal: init?.signal ?? undefined,
    };
    calls.push(call);
    // Every write reads the daemon status for the identity pin; answer it
    // with the recorded fixture unless a test overrides it.
    const all: Record<string, Reply | unknown> = {
      "GET /api/daemon/status": daemon,
      "GET /api/daemon/robot-app-lock-status": freeLock,
      ...replies,
    };
    const reply = all[`${call.method} ${call.path}`];
    if (reply === undefined) {
      return Promise.resolve(new Response("not found", { status: 404 }));
    }
    return Promise.resolve(
      typeof reply === "function"
        ? (reply as Reply)(call)
        : Response.json(reply),
    );
  };
  try {
    return { result: await run(), calls };
  } catch (error) {
    throw Object.assign(error as Error, { calls });
  } finally {
    globalThis.fetch = original;
  }
}

const idle = {
  "GET /api/daemon/status": daemon,
  "GET /api/daemon/robot-app-lock-status": freeLock,
  "GET /api/move/running": [],
  "GET /api/motors/status": { mode: "enabled" },
};
const onlyGets = (calls: Call[]) => calls.every((c) => c.method === "GET");

Deno.test("writes are off by default and every config key defaults safely", () => {
  const config = model.globalArguments.parse({ baseUrl: base });
  equal([config.writesEnabled, config.allowedWrites], [false, []]);
  equal(Object.keys(model.methods), [
    "health",
    "status",
    "move",
    "moveStop",
    "setMotorMode",
    "look",
    "antennas",
    "express",
    "speak",
  ]);
});

Deno.test("allowedWrites accepts exact keys only", () => {
  for (
    const good of [
      "move:wake_up",
      "move:goto_sleep",
      "move:recorded:emotions/happy_1",
      "moveStop",
      "setMotorMode:enabled",
      "setMotorMode:disabled",
      "setMotorMode:gravity_compensation",
    ]
  ) equal(WriteKey.safeParse(good).success, true, good);
  for (
    const bad of [
      "move:*",
      "move",
      "move:recorded:../x/y",
      "move:recorded:a/b/c",
      "setMotorMode:turbo",
      "moveStop ",
      "daemonRestart",
    ]
  ) equal(WriteKey.safeParse(bad).success, false, bad);
});

Deno.test("checkGate refuses unless enabled, allowlisted and approved exactly", () => {
  const on = { writesEnabled: true, allowedWrites: ["move:wake_up"] };
  checkGate(on, "move:wake_up", "move:wake_up");
  for (
    const [config, key, approved] of [
      [{ ...on, writesEnabled: false }, "move:wake_up", "move:wake_up"],
      [on, "move:goto_sleep", "move:goto_sleep"],
      [on, "move:wake_up", ""],
      [on, "move:wake_up", "yes"],
      [on, "move:wake_up", "move:wake_up "],
    ] as const
  ) {
    let refused = false;
    try {
      checkGate(config as typeof on, key, approved);
    } catch (error) {
      refused = error instanceof GateError;
    }
    equal(refused, true, `${key} / ${approved}`);
  }
});

Deno.test("a refused gate sends no request and writes nothing", async () => {
  const cases: [
    Record<string, unknown>,
    () => (ctx: Ctx) => Promise<unknown>,
  ][] = [
    [
      {},
      () => (ctx) =>
        model.methods.move.execute({
          action: "wake_up",
          approved: "move:wake_up",
        }, ctx),
    ],
    [
      { writesEnabled: true },
      () => (ctx) =>
        model.methods.moveStop.execute({ approved: "moveStop" }, ctx),
    ],
    [
      { writesEnabled: true, allowedWrites: ["setMotorMode:enabled"] },
      () => (ctx) =>
        model.methods.setMotorMode.execute(
          { mode: "enabled", approved: "setMotorMode:disabled" },
          ctx,
        ),
    ],
  ];
  for (const [config, make] of cases) {
    const { ctx, writes } = context(config);
    let calls: Call[] = [];
    await rejects(
      withDaemon(idle, () => make()(ctx)).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
      (error: Error) => error instanceof GateError,
    );
    equal([calls, writes], [[], []]);
  }
});

Deno.test("move wake_up: preconditions read, pending then sent record, one POST", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["move:wake_up"],
  });
  const { calls } = await withDaemon({
    ...idle,
    "POST /api/move/play/wake_up": { uuid: uuidA },
  }, () =>
    model.methods.move.execute(
      { action: "wake_up", approved: "move:wake_up" },
      ctx,
    ));
  equal(calls.map((c) => `${c.method} ${c.path}`), [
    "GET /api/daemon/status",
    "GET /api/daemon/robot-app-lock-status",
    "GET /api/motors/status",
    "GET /api/move/running",
    "GET /api/daemon/robot-app-lock-status",
    "POST /api/move/play/wake_up",
  ]);
  equal(calls[5].body, undefined);
  equal(writes.map((w) => [w.spec, w.name, w.data.outcome]), [
    ["action", "action-move", "pending"],
    ["action", "action-move", "sent"],
  ]);
  equal(writes[1].data.moveUuids, [uuidA]);
  equal(writes[1].data.httpStatuses, [200]);
  equal(writes[1].data.target, "wake_up");
});

Deno.test("recorded move uses the allowlisted dataset and move in the path", async () => {
  const { ctx } = context({
    writesEnabled: true,
    allowedWrites: ["move:recorded:emotions/happy_1"],
  });
  const { calls } = await withDaemon({
    ...idle,
    "POST /api/move/play/recorded-move-dataset/emotions/happy_1": {
      uuid: uuidA,
    },
  }, () =>
    model.methods.move.execute({
      action: "recorded",
      dataset: "emotions",
      move: "happy_1",
      approved: "move:recorded:emotions/happy_1",
    }, ctx));
  equal(
    calls.at(-1)?.path,
    `${WriteRoutes.recorded}/emotions/happy_1`,
  );
});

Deno.test("moveTarget refuses unsafe or mismatched move arguments", () => {
  for (
    const args of [
      { action: "recorded" as const, approved: "x" },
      { action: "recorded" as const, dataset: "a", approved: "x" },
      { action: "wake_up" as const, dataset: "a", approved: "x" },
    ]
  ) {
    let refused = false;
    try {
      moveTarget(args);
    } catch (error) {
      refused = error instanceof GateError;
    }
    equal(refused, true, JSON.stringify(args));
  }
  // The argument schema itself refuses path tricks in segments.
  for (const segment of ["..", "a/b", "%2e%2e", "", "a b"]) {
    equal(
      model.methods.move.arguments.safeParse({
        action: "recorded",
        dataset: segment,
        move: "m",
        approved: "x",
      }).success,
      false,
      segment,
    );
  }
});

Deno.test("move refuses while the daemon is not running, or a move is running", async () => {
  const config = { writesEnabled: true, allowedWrites: ["move:goto_sleep"] };
  const args = { action: "goto_sleep" as const, approved: "move:goto_sleep" };
  for (
    const replies of [
      { ...idle, "GET /api/daemon/status": { ...daemon, state: "stopped" } },
      { ...idle, "GET /api/move/running": [{ uuid: uuidA }] },
      { ...idle, "GET /api/daemon/status": { state: "running" } },
    ]
  ) {
    const { ctx, writes } = context(config);
    let calls: Call[] = [];
    await rejects(
      withDaemon(replies, () => model.methods.move.execute(args, ctx)).catch(
        (e) => {
          calls = (e as { calls?: Call[] }).calls ?? [];
          throw e;
        },
      ),
      (error: Error) => error instanceof GateError,
    );
    equal([onlyGets(calls), writes], [true, []]);
  }
});

Deno.test("move and setMotorMode are rate limited; moveStop is not", async () => {
  const recent = { startedAt: new Date().toISOString() };
  const old = {
    startedAt: new Date(Date.now() - (MinWriteIntervalSeconds + 1) * 1000)
      .toISOString(),
  };
  const config = {
    writesEnabled: true,
    allowedWrites: ["move:wake_up", "moveStop"],
  };
  const args = { action: "wake_up" as const, approved: "move:wake_up" };
  const tooSoon = context(config, { "action-move": recent });
  await rejects(
    withDaemon(idle, () => model.methods.move.execute(args, tooSoon.ctx)),
    /Too soon/,
  );
  equal(tooSoon.writes, []);
  const later = context(config, { "action-move": old });
  await withDaemon({
    ...idle,
    "POST /api/move/play/wake_up": { uuid: uuidA },
  }, () => model.methods.move.execute(args, later.ctx));
  equal(later.writes.at(-1)?.data.outcome, "sent");
  const stop = context(config, { "action-moveStop": recent });
  await withDaemon(
    idle,
    () => model.methods.moveStop.execute({ approved: "moveStop" }, stop.ctx),
  );
  equal(stop.writes.at(-1)?.data.outcome, "nothing-to-stop");
});

Deno.test("a failed POST writes a failed record and names the HTTP status", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["move:wake_up"],
  });
  await rejects(
    withDaemon({
      ...idle,
      "POST /api/move/play/wake_up": () =>
        new Response("busy", { status: 409 }),
    }, () =>
      model.methods.move.execute(
        { action: "wake_up", approved: "move:wake_up" },
        ctx,
      )),
    /move request failed \(HTTP 409\)/,
  );
  equal(writes.map((w) => w.data.outcome), ["pending", "failed"]);
  equal(writes[1].data.httpStatuses, [409]);
});

Deno.test("moveStop stops each running move by UUID from the daemon, never from arguments", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["moveStop"],
  });
  const { calls } = await withDaemon({
    // A stopped daemon: the state is not a precondition for a stop.
    "GET /api/daemon/status": { ...daemon, state: "stopped" },
    "GET /api/move/running": [{ uuid: uuidA }, { uuid: uuidB }],
    "POST /api/move/stop": { status: "stopped" },
  }, () => model.methods.moveStop.execute({ approved: "moveStop" }, ctx));
  const posts = calls.filter((c) => c.method === "POST");
  equal(posts.map((c) => [c.path, JSON.parse(c.body ?? "null")]), [
    ["/api/move/stop", { uuid: uuidA }],
    ["/api/move/stop", { uuid: uuidB }],
  ]);
  // The daemon status is read once, for the identity pin only.
  equal(calls.filter((c) => c.path === "/api/daemon/status").length, 1);
  equal(writes.map((w) => w.data.outcome), ["pending", "sent"]);
  equal(writes[1].data.moveUuids, [uuidA, uuidB]);
  equal(
    model.methods.moveStop.arguments.safeParse({
      approved: "moveStop",
      uuid: uuidA,
    }).data,
    { approved: "moveStop" },
  );
});

Deno.test("moveStop with nothing running sends no POST", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["moveStop"],
  });
  const { calls } = await withDaemon(
    { "GET /api/move/running": [] },
    () => model.methods.moveStop.execute({ approved: "moveStop" }, ctx),
  );
  equal(onlyGets(calls), true);
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["nothing-to-stop", false],
  ]);
});

Deno.test("setMotorMode posts the enum mode and records the confirmed mode", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:enabled"],
  });
  const { calls } = await withDaemon({
    ...idle,
    "POST /api/motors/set_mode/enabled": { status: "ok" },
    "GET /api/motors/status": { mode: "enabled" },
  }, () =>
    model.methods.setMotorMode.execute(
      { mode: "enabled", approved: "setMotorMode:enabled" },
      ctx,
    ));
  equal(
    calls.filter((c) => c.method === "POST").map((c) => c.path),
    ["/api/motors/set_mode/enabled"],
  );
  equal(writes.at(-1)?.data.confirmedMotorMode, "enabled");
  equal(
    model.methods.setMotorMode.arguments.safeParse({
      mode: "turbo",
      approved: "x",
    }).success,
    false,
  );
});

Deno.test("a cancelled run before the POST sends no write", async () => {
  const controller = new AbortController();
  const { ctx, writes } = context(
    { writesEnabled: true, allowedWrites: ["move:wake_up"] },
    {},
    controller.signal,
  );
  let calls: Call[] = [];
  await rejects(
    withDaemon({
      ...idle,
      "GET /api/move/running": () => {
        controller.abort();
        return Response.json([]);
      },
    }, () =>
      model.methods.move.execute(
        { action: "wake_up", approved: "move:wake_up" },
        ctx,
      )).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
  );
  equal([onlyGets(calls), writes], [true, []]);
});

Deno.test("every write route is a POST in the recorded daemon 1.16.0 OpenAPI", async () => {
  const spec = JSON.parse(
    await Deno.readTextFile(new URL("openapi-1.16.0.json", fixtureDir)),
  );
  for (
    const path of [
      WriteRoutes.wakeUp,
      WriteRoutes.gotoSleep,
      WriteRoutes.stop,
      `${WriteRoutes.recorded}/{dataset_name}/{move_name}`,
      `${WriteRoutes.setMode}/{mode}`,
    ]
  ) equal(Object.keys(spec.paths[path] ?? {}), ["post"], path);
  equal(Object.keys(spec.paths[WriteRoutes.running]), ["get"]);
  equal(
    spec.components.schemas.MotorControlMode.enum,
    ["enabled", "disabled", "gravity_compensation"],
  );
});

Deno.test("setMotorMode enabled is rate limited too", async () => {
  const { ctx, writes } = context(
    { writesEnabled: true, allowedWrites: ["setMotorMode:enabled"] },
    { "action-setMotorMode": { startedAt: new Date().toISOString() } },
  );
  await rejects(
    withDaemon(idle, () =>
      model.methods.setMotorMode.execute(
        { mode: "enabled", approved: "setMotorMode:enabled" },
        ctx,
      )),
    /Too soon/,
  );
  equal(writes, []);
});

Deno.test("the rate limit fails closed: unreadable store or invalid record refuses", async () => {
  const config = { writesEnabled: true, allowedWrites: ["move:wake_up"] };
  const args = { action: "wake_up" as const, approved: "move:wake_up" };
  const broken = context(config);
  broken.ctx.readResource = () => Promise.reject(new Error("store down"));
  const invalid = context(config, { "action-move": { startedAt: "soon" } });
  const missing = context(config, { "action-move": {} });
  const noReader = context(config);
  // deno-lint-ignore no-explicit-any
  (noReader.ctx as any).readResource = undefined;
  for (const { ctx, writes } of [broken, invalid, missing, noReader]) {
    let calls: Call[] = [];
    await rejects(
      withDaemon(idle, () => model.methods.move.execute(args, ctx)).catch(
        (e) => {
          calls = (e as { calls?: Call[] }).calls ?? [];
          throw e;
        },
      ),
      (error: Error) => error instanceof GateError,
    );
    equal([calls, writes], [[], []]);
  }
});

Deno.test("a cancellation while the pending record is written sends no POST", async () => {
  for (
    const [allowed, run, replies] of [
      [
        "move:wake_up",
        (ctx: Ctx) =>
          model.methods.move.execute(
            { action: "wake_up", approved: "move:wake_up" },
            ctx,
          ),
        idle,
      ],
      [
        "moveStop",
        (ctx: Ctx) =>
          model.methods.moveStop.execute({ approved: "moveStop" }, ctx),
        { "GET /api/move/running": [{ uuid: uuidA }] },
      ],
    ] as const
  ) {
    const controller = new AbortController();
    const { ctx, writes } = context(
      { writesEnabled: true, allowedWrites: [allowed] },
      {},
      controller.signal,
    );
    const write = ctx.writeResource;
    ctx.writeResource = (spec, name, data) => {
      if ((data as { outcome: string }).outcome === "pending") {
        controller.abort();
      }
      return write(spec, name, data);
    };
    let calls: Call[] = [];
    await rejects(
      withDaemon(replies, () => run(ctx)).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
    );
    equal(onlyGets(calls), true, allowed);
    equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
      ["pending", null],
      ["cancelled", false],
    ]);
  }
});

Deno.test("a malformed POST reply is a failed write that may have acted", async () => {
  for (
    const reply of [
      () => Response.json({ status: "ok" }),
      () => new Response("ok", { headers: { "content-type": "text/plain" } }),
      () =>
        new Response("{".padEnd(70 * 1024, " "), {
          headers: { "content-type": "application/json" },
        }),
      () =>
        new Response("{not json", {
          headers: { "content-type": "application/json" },
        }),
    ]
  ) {
    const { ctx, writes } = context({
      writesEnabled: true,
      allowedWrites: ["move:wake_up"],
    });
    await rejects(
      withDaemon(
        { ...idle, "POST /api/move/play/wake_up": reply },
        () =>
          model.methods.move.execute(
            { action: "wake_up", approved: "move:wake_up" },
            ctx,
          ),
      ),
      /may have acted/,
    );
    equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
      ["pending", null],
      ["failed", true],
    ]);
    equal(writes[1].data.httpStatuses, [200]);
  }
});

Deno.test("a refused connection is a failed write with requestSent unknown", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["move:wake_up"],
  });
  const original = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (init?.method === "POST") {
      return Promise.reject(new TypeError("connection refused"));
    }
    return Promise.resolve(
      Response.json(
        (idle as Record<string, unknown>)[`GET ${url.pathname}`] ?? null,
      ),
    );
  };
  try {
    await rejects(
      model.methods.move.execute(
        { action: "wake_up", approved: "move:wake_up" },
        ctx,
      ),
    );
  } finally {
    globalThis.fetch = original;
  }
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["failed", null],
  ]);
});

Deno.test("a partial stop failure records failed with each status and throws", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["moveStop"],
  });
  await rejects(
    withDaemon({
      "GET /api/move/running": [{ uuid: uuidA }, { uuid: uuidB }],
      "POST /api/move/stop": (call: Call) =>
        JSON.parse(call.body ?? "{}").uuid === uuidA
          ? Response.json({ status: "stopped" })
          : new Response("gone", { status: 404 }),
    }, () => model.methods.moveStop.execute({ approved: "moveStop" }, ctx)),
    /stop requests failed/,
  );
  equal(writes.map((w) => w.data.outcome), ["pending", "failed"]);
  equal([...(writes[1].data.httpStatuses as number[])].sort(), [200, 404]);
  equal(writes[1].data.requestSent, true);
});

Deno.test("requestSent is unknown when a POST connection fails or times out", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["move:wake_up"],
  });
  const original = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (init?.method === "POST") {
      return Promise.reject(new DOMException("timed out", "TimeoutError"));
    }
    return Promise.resolve(
      Response.json(
        (idle as Record<string, unknown>)[`GET ${url.pathname}`] ?? null,
      ),
    );
  };
  try {
    await rejects(
      model.methods.move.execute(
        { action: "wake_up", approved: "move:wake_up" },
        ctx,
      ),
      /may have acted/,
    );
  } finally {
    globalThis.fetch = original;
  }
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["failed", null],
  ]);
});

Deno.test("a POST that times out says timed out, not connection failed", async () => {
  const { ctx } = context({
    writesEnabled: true,
    allowedWrites: ["move:wake_up"],
  });
  const original = globalThis.fetch;
  const originalTimeout = AbortSignal.timeout;
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (init?.method === "POST") {
      // Simulate the per-request timeout firing.
      return new Promise((_resolve, reject) => {
        init.signal?.addEventListener(
          "abort",
          () => reject(new DOMException("timed out", "TimeoutError")),
        );
      });
    }
    return Promise.resolve(
      Response.json(
        (idle as Record<string, unknown>)[`GET ${url.pathname}`] ?? null,
      ),
    );
  };
  AbortSignal.timeout = (_ms: number) => originalTimeout(1);
  try {
    await rejects(
      model.methods.move.execute(
        { action: "wake_up", approved: "move:wake_up" },
        ctx,
      ),
      /move request failed \(timed out\)/,
    );
  } finally {
    globalThis.fetch = original;
    AbortSignal.timeout = originalTimeout;
  }
});

Deno.test("moveStop: requestSent is unknown when every stop connection fails", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["moveStop"],
  });
  const original = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (init?.method === "POST") {
      return Promise.reject(new TypeError("connection refused"));
    }
    return Promise.resolve(
      Response.json(
        url.pathname === "/api/daemon/status"
          ? daemon
          : [{ uuid: uuidA }, { uuid: uuidB }],
      ),
    );
  };
  try {
    await rejects(
      model.methods.moveStop.execute({ approved: "moveStop" }, ctx),
      /2 of 2 stop requests failed \(connection failed\)/,
    );
  } finally {
    globalThis.fetch = original;
  }
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["failed", null],
  ]);
});

Deno.test("the rate limit refuses parseable but invalid timestamps", async () => {
  const args = { action: "wake_up" as const, approved: "move:wake_up" };
  for (const startedAt of ["2020", "2026-12-13", "Dec 13 2026", 1797000000]) {
    const { ctx, writes } = context(
      { writesEnabled: true, allowedWrites: ["move:wake_up"] },
      { "action-move": { startedAt } },
    );
    await rejects(
      withDaemon(idle, () => model.methods.move.execute(args, ctx)),
      /no valid start time/,
      String(startedAt),
    );
    equal(writes, []);
  }
});

Deno.test("setMotorMode never records a move UUID, even from a UUID-shaped reply", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:disabled"],
  });
  await rejects(
    withDaemon({
      ...idle,
      "POST /api/motors/set_mode/disabled": { uuid: uuidA, extra: 1 },
      "GET /api/motors/status": { mode: "disabled" },
    }, () =>
      model.methods.setMotorMode.execute(
        { mode: "disabled", approved: "setMotorMode:disabled" },
        ctx,
      )),
    /reply is malformed/,
  );
  equal(writes.at(-1)?.data.moveUuids, []);
  const ok = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:disabled"],
  });
  await withDaemon({
    ...idle,
    "POST /api/motors/set_mode/disabled": { uuid: uuidA },
    "GET /api/motors/status": { mode: "disabled" },
  }, () =>
    model.methods.setMotorMode.execute(
      { mode: "disabled", approved: "setMotorMode:disabled" },
      ok.ctx,
    ));
  equal(ok.writes.at(-1)?.data.moveUuids, []);
});

Deno.test("if the final record cannot be stored, the latest record says unknown, not 'not sent'", async () => {
  for (
    const [allowed, run, replies] of [
      [
        "move:wake_up",
        (ctx: Ctx) =>
          model.methods.move.execute(
            { action: "wake_up", approved: "move:wake_up" },
            ctx,
          ),
        { ...idle, "POST /api/move/play/wake_up": { uuid: uuidA } },
      ],
      [
        "moveStop",
        (ctx: Ctx) =>
          model.methods.moveStop.execute({ approved: "moveStop" }, ctx),
        {
          "GET /api/move/running": [{ uuid: uuidA }],
          "POST /api/move/stop": { status: "stopped" },
        },
      ],
    ] as const
  ) {
    const { ctx, writes } = context({
      writesEnabled: true,
      allowedWrites: [allowed],
    });
    const write = ctx.writeResource;
    ctx.writeResource = (spec, name, data) =>
      (data as { outcome: string }).outcome === "pending"
        ? write(spec, name, data)
        : Promise.reject(new Error("store full"));
    const { calls } = await withDaemon(replies, () =>
      run(ctx).then(
        () => {
          throw new Error("expected the final write to fail");
        },
        (error) => error,
      ));
    // The request went out, the final record failed, so the stored latest
    // record is the pending one: requestSent must be unknown (null).
    equal(calls.some((c) => c.method === "POST"), true, allowed);
    equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
      ["pending", null],
    ]);
  }
});

Deno.test("move refuses unless the motors are enabled (unreadable or malformed also refuses)", async () => {
  const args = { action: "wake_up" as const, approved: "move:wake_up" };
  for (
    const [motors, pattern] of [
      [{ mode: "disabled" }, /Motors are disabled/],
      [{ mode: "gravity_compensation" }, /Motors are gravity_compensation/],
      [{ mode: "future_mode" }, /Motors are unknown/],
      [{ state: "free" }, /malformed/],
      [() => new Response("down", { status: 503 }), /unavailable/],
    ] as const
  ) {
    const { ctx, writes } = context({
      writesEnabled: true,
      allowedWrites: ["move:wake_up"],
    });
    let calls: Call[] = [];
    await rejects(
      withDaemon(
        { ...idle, "GET /api/motors/status": motors },
        () => model.methods.move.execute(args, ctx),
      ).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
      pattern,
    );
    equal([onlyGets(calls), writes], [true, []], JSON.stringify(motors));
  }
});

Deno.test("setMotorMode enabled does not need the motors enabled", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:enabled"],
  });
  let motorReads = 0;
  await withDaemon({
    ...idle,
    "GET /api/motors/status":
      () => (motorReads++, Response.json({ mode: "enabled" })),
    "POST /api/motors/set_mode/enabled": { status: "ok" },
  }, () =>
    model.methods.setMotorMode.execute(
      { mode: "enabled", approved: "setMotorMode:enabled" },
      ctx,
    ));
  equal(writes.at(-1)?.data.outcome, "sent");
  // Only the confirmation read: no motor precondition for setMotorMode.
  equal(motorReads, 1);
});

Deno.test("setMotorMode disabled is the off switch: no rate limit, no running-move check", async () => {
  const recent = { startedAt: new Date().toISOString() };
  const { ctx, writes } = context(
    { writesEnabled: true, allowedWrites: ["setMotorMode:disabled"] },
    { "action-setMotorMode": recent },
  );
  const { calls } = await withDaemon({
    ...idle,
    "GET /api/move/running": [{ uuid: uuidA }],
    "GET /api/motors/status": { mode: "disabled" },
    "POST /api/motors/set_mode/disabled": { status: "ok" },
  }, () =>
    model.methods.setMotorMode.execute(
      { mode: "disabled", approved: "setMotorMode:disabled" },
      ctx,
    ));
  equal(calls.some((c) => c.path === "/api/move/running"), false);
  equal(
    writes.map((w) => [w.data.outcome, w.data.runningMovesBefore]),
    [["pending", null], ["sent", null]],
  );
  equal(writes.at(-1)?.data.confirmedMotorMode, "disabled");
});

Deno.test("the off switch still needs the gate and approval", async () => {
  for (
    const [config, approved] of [
      [
        { writesEnabled: false, allowedWrites: ["setMotorMode:disabled"] },
        "setMotorMode:disabled",
      ],
      [{ writesEnabled: true, allowedWrites: [] }, "setMotorMode:disabled"],
      [
        { writesEnabled: true, allowedWrites: ["setMotorMode:disabled"] },
        "yes",
      ],
    ] as const
  ) {
    const { ctx, writes } = context(config);
    let calls: Call[] = [];
    await rejects(
      withDaemon(
        idle,
        () =>
          model.methods.setMotorMode.execute(
            { mode: "disabled", approved },
            ctx,
          ),
      ).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
      (error: Error) => error instanceof GateError,
    );
    equal([calls, writes], [[], []]);
  }
});

Deno.test("setMotorMode enabled still refuses while a move is running", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:enabled"],
  });
  let calls: Call[] = [];
  await rejects(
    withDaemon(
      { ...idle, "GET /api/move/running": [{ uuid: uuidA }] },
      () =>
        model.methods.setMotorMode.execute(
          { mode: "enabled", approved: "setMotorMode:enabled" },
          ctx,
        ),
    ).catch((e) => {
      calls = (e as { calls?: Call[] }).calls ?? [];
      throw e;
    }),
    /A move is running/,
  );
  equal([onlyGets(calls), writes], [true, []]);
});

Deno.test("the off switch keeps the daemon-state check: a stopped daemon refuses", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:disabled"],
  });
  let calls: Call[] = [];
  await rejects(
    withDaemon(
      { ...idle, "GET /api/daemon/status": { ...daemon, state: "stopped" } },
      () =>
        model.methods.setMotorMode.execute(
          { mode: "disabled", approved: "setMotorMode:disabled" },
          ctx,
        ),
    ).catch((e) => {
      calls = (e as { calls?: Call[] }).calls ?? [];
      throw e;
    }),
    /Daemon is not running/,
  );
  equal([onlyGets(calls), writes], [true, []]);
});

Deno.test("writesEnabled needs expectedHardwareId; status works without it", () => {
  equal(
    model.globalArguments.safeParse({ baseUrl: base, writesEnabled: true })
      .success,
    false,
  );
  equal(model.globalArguments.safeParse({ baseUrl: base }).success, true);
  equal(
    model.globalArguments.safeParse({
      baseUrl: base,
      writesEnabled: true,
      expectedHardwareId: hardwareId,
    }).success,
    true,
  );
  for (const bad of ["", "abc", "has space", "a/b", "x".repeat(129)]) {
    equal(
      model.globalArguments.safeParse({
        baseUrl: base,
        expectedHardwareId: bad,
      }).success,
      false,
      bad,
    );
  }
});

Deno.test("every write refuses on an identity mismatch, sends nothing, and never shows the value", async () => {
  const other = { ...daemon, hardware_id: "OTHER-ROBOT-1234" };
  const runs: [string, (ctx: Ctx) => Promise<unknown>][] = [
    [
      "move:wake_up",
      (ctx) =>
        model.methods.move.execute({
          action: "wake_up",
          approved: "move:wake_up",
        }, ctx),
    ],
    [
      "moveStop",
      (ctx) => model.methods.moveStop.execute({ approved: "moveStop" }, ctx),
    ],
    ["setMotorMode:enabled", (ctx) =>
      model.methods.setMotorMode.execute(
        { mode: "enabled", approved: "setMotorMode:enabled" },
        ctx,
      )],
    ["setMotorMode:disabled", (ctx) =>
      model.methods.setMotorMode.execute(
        { mode: "disabled", approved: "setMotorMode:disabled" },
        ctx,
      )],
  ];
  for (
    const daemonReply of [other, { ...daemon, hardware_id: null }, {
      ...daemon,
      type: "other",
    }]
  ) {
    for (const [allowed, run] of runs) {
      const { ctx, writes } = context({
        writesEnabled: true,
        allowedWrites: [allowed],
      });
      let calls: Call[] = [];
      let message = "";
      await rejects(
        withDaemon(
          {
            ...idle,
            "GET /api/daemon/status": daemonReply,
            "GET /api/move/running": [{ uuid: uuidA }],
          },
          () => run(ctx),
        ).catch((e) => {
          calls = (e as { calls?: Call[] }).calls ?? [];
          message = (e as Error).message;
          throw e;
        }),
        (error: Error) => error instanceof GateError,
      );
      equal([onlyGets(calls), writes], [true, []], allowed);
      equal(message.includes("OTHER-ROBOT-1234"), false, message);
      equal(message.includes(hardwareId), false, message);
    }
  }
});

Deno.test("a write record holds nothing derived from the hardware_id", async () => {
  const { ctx, writes } = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:enabled"],
  });
  await withDaemon({
    ...idle,
    "POST /api/motors/set_mode/enabled": { status: "ok" },
  }, () =>
    model.methods.setMotorMode.execute(
      { mode: "enabled", approved: "setMotorMode:enabled" },
      ctx,
    ));
  for (const w of writes) {
    equal(w.data.identityPinned, true);
    equal(JSON.stringify(w.data).includes(hardwareId), false);
    equal(
      /[0-9a-f]{12}/.test(
        JSON.stringify({ ...w.data, startedAt: "", finishedAt: "" }),
      ),
      false,
    );
  }
});

/**
 * A JSON response whose body never finishes. Like real fetch, the body errors
 * when the request's signal aborts, so the per-request timeout fires mid-body.
 */
function stallingBody(signal?: AbortSignal): Response {
  return new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("{"));
        signal?.addEventListener(
          "abort",
          () => controller.error(new DOMException("timed out", "TimeoutError")),
        );
      },
    }),
    { headers: { "content-type": "application/json" } },
  );
}

Deno.test("a timeout while reading a POST reply body is a timeout, not a malformed reply", async () => {
  const originalTimeout = AbortSignal.timeout;
  AbortSignal.timeout = (_ms: number) => originalTimeout(5);
  try {
    const { ctx, writes } = context({
      writesEnabled: true,
      allowedWrites: ["move:wake_up"],
    });
    await rejects(
      withDaemon({
        ...idle,
        "POST /api/move/play/wake_up": (call: Call) =>
          stallingBody(call.signal),
      }, () =>
        model.methods.move.execute(
          { action: "wake_up", approved: "move:wake_up" },
          ctx,
        )),
      /move request failed \(timed out after HTTP 200\)/,
    );
    equal(writes.at(-1)?.data.outcome, "failed");
    equal(writes.at(-1)?.data.requestSent, true);
  } finally {
    AbortSignal.timeout = originalTimeout;
  }
});

Deno.test("moveStop names each failure type in its error", async () => {
  const originalTimeout = AbortSignal.timeout;
  AbortSignal.timeout = (_ms: number) => originalTimeout(5);
  try {
    const { ctx } = context({
      writesEnabled: true,
      allowedWrites: ["moveStop"],
    });
    await rejects(
      withDaemon({
        "GET /api/move/running": [{ uuid: uuidA }, { uuid: uuidB }],
        "POST /api/move/stop": (call: Call) =>
          JSON.parse(call.body ?? "{}").uuid === uuidA
            ? stallingBody(call.signal)
            : new Response("gone", { status: 404 }),
      }, () => model.methods.moveStop.execute({ approved: "moveStop" }, ctx)),
      (error: Error) =>
        /2 of 2 stop requests failed/.test(error.message) &&
        error.message.includes("timed out after HTTP 200") &&
        error.message.includes("HTTP 404"),
    );
  } finally {
    AbortSignal.timeout = originalTimeout;
  }
});

Deno.test("the 2026.12.12.1 to 2026.12.12.2 upgrade is a no-op and old arguments still parse", () => {
  equal(model.upgrades.map((u) => u.toVersion), [
    "2026.12.12.2",
    "2026.12.12.3",
    "2026.12.12.4",
    "2026.12.12.5",
    "2026.12.12.6",
    "2026.12.26.1",
  ]);
  equal(model.upgrades.at(-1)?.toVersion, model.version);
  // A 2026.12.12.1 definition: baseUrl and allowInsecureHttp only.
  const old = { baseUrl: "http://127.0.0.1:8000", allowInsecureHttp: true };
  const upgraded = model.upgrades.reduce(
    (args, u) => u.upgradeAttributes(args),
    old as Record<string, unknown>,
  );
  equal(upgraded, old);
  const parsed = model.globalArguments.parse(upgraded);
  equal([parsed.writesEnabled, parsed.allowedWrites], [false, []]);
});

Deno.test("expectedHardwareId is marked sensitive", () => {
  const schema = z.toJSONSchema(model.globalArguments, { io: "input" }) as {
    properties: Record<string, Record<string, unknown>>;
  };
  equal(schema.properties.expectedHardwareId.sensitive, true);
  equal(schema.properties.baseUrl.sensitive, undefined);
});

// App-lock cases that must refuse: a held lock, a future state, a reply meant
// for another route, and an unavailable route.
const LockPath = "GET /api/daemon/robot-app-lock-status";
const heldLocks: [string, Reply | unknown][] = [
  ["local_app", { state: "local_app", holder_name: "some_app" }],
  ["remote_session", { state: "remote_session", holder_name: null }],
  ["future state", { state: "paused", holder_name: null }],
  ["malformed", { mode: "enabled" }],
  ["unavailable", () => new Response("boom", { status: 500 })],
];
type AnyExecute = { execute: (a: unknown, c: unknown) => Promise<unknown> };

Deno.test("move, look, antennas and setMotorMode enabled refuse unless the app lock is free: no POST, no record", async () => {
  const methods = model.methods as unknown as Record<string, AnyExecute>;
  for (const [label, lock] of heldLocks) {
    for (
      const [method, args, key] of [
        ["move", { action: "wake_up" }, "move:wake_up"],
        ["look", { direction: "left" }, "look:left"],
        ["antennas", { pose: "half" }, "antennas:half"],
        ["setMotorMode", { mode: "enabled" }, "setMotorMode:enabled"],
      ] as const
    ) {
      const { ctx, writes } = context({
        writesEnabled: true,
        allowedWrites: [key],
      });
      let calls: Call[] = [];
      await rejects(
        withDaemon(
          { ...idle, [LockPath]: lock },
          () => methods[method].execute({ ...args, approved: key }, ctx),
        ).catch((error) => {
          calls = (error as { calls: Call[] }).calls;
          throw error;
        }),
        (e: Error) =>
          e instanceof GateError &&
          /in use|App lock status/.test(e.message),
        `${method} ${label}`,
      );
      equal(onlyGets(calls), true, `${method} ${label}`);
      equal(calls.some((c) => `GET ${c.path}` === LockPath), true);
      equal(writes, [], `${method} ${label}`);
    }
  }
});

Deno.test("the off switches (moveStop, setMotorMode disabled) work while an app holds the lock", async () => {
  const held = { state: "local_app", holder_name: "some_app" };
  const stop = context({ writesEnabled: true, allowedWrites: ["moveStop"] });
  const { calls: stopCalls } = await withDaemon({
    ...idle,
    [LockPath]: held,
    "GET /api/move/running": [{ uuid: uuidA }],
    "POST /api/move/stop": { status: "stopped" },
  }, () => model.methods.moveStop.execute({ approved: "moveStop" }, stop.ctx));
  equal(stop.writes.at(-1)?.data.outcome, "sent");
  equal(
    stopCalls.filter((c) => c.method === "POST").map((c) =>
      JSON.parse(c.body ?? "null")
    ),
    [{ uuid: uuidA }],
  );
  equal(stopCalls.some((c) => `GET ${c.path}` === LockPath), false);
  const off = context({
    writesEnabled: true,
    allowedWrites: ["setMotorMode:disabled"],
  });
  const { calls: offCalls } = await withDaemon({
    ...idle,
    [LockPath]: held,
    "POST /api/motors/set_mode/disabled": { uuid: uuidA },
    "GET /api/motors/status": { mode: "disabled" },
  }, () =>
    model.methods.setMotorMode.execute(
      { mode: "disabled", approved: "setMotorMode:disabled" },
      off.ctx,
    ));
  equal(off.writes.at(-1)?.data.outcome, "sent");
  equal(offCalls.some((c) => `GET ${c.path}` === LockPath), false);
});

Deno.test("a cancellation during the app-lock read is a cancellation: no POST, no record", async () => {
  const controller = new AbortController();
  const { ctx, writes } = context(
    { writesEnabled: true, allowedWrites: ["move:wake_up"] },
    {},
    controller.signal,
  );
  let calls: Call[] = [];
  await rejects(
    withDaemon({
      ...idle,
      [LockPath]: () => {
        controller.abort();
        throw new DOMException("aborted", "AbortError");
      },
    }, () =>
      model.methods.move.execute(
        { action: "wake_up", approved: "move:wake_up" },
        ctx,
      )).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
    CancelledError,
  );
  equal([onlyGets(calls), writes], [true, []]);
});

/** move wake_up with a hook that runs when the pending record is written. */
async function wakeWithPendingHook(
  onPending: () => void,
  lock: Reply,
  signal?: AbortSignal,
) {
  const { ctx, writes } = context(
    {
      writesEnabled: true,
      allowedWrites: ["move:wake_up"],
    },
    {},
    signal,
  );
  const write = ctx.writeResource;
  ctx.writeResource = (spec, name, data) => {
    if ((data as { outcome?: string }).outcome === "pending") onPending();
    return write(spec, name, data);
  };
  let calls: Call[] = [];
  const error = await withDaemon({
    ...idle,
    "GET /api/daemon/robot-app-lock-status": lock,
    "POST /api/move/play/wake_up": { uuid: uuidA },
  }, () =>
    model.methods.move.execute(
      { action: "wake_up", approved: "move:wake_up" },
      ctx,
    )).catch((e) => {
      calls = (e as { calls?: Call[] }).calls ?? [];
      return e;
    });
  return { error, calls, writes };
}

Deno.test("gatedWrite: a lock taken during the pending-record write sends nothing", async () => {
  let held = false;
  const { error, calls, writes } = await wakeWithPendingHook(
    () => (held = true),
    () =>
      Response.json(
        held
          ? { state: "local_app", holder_name: "some_app" }
          : { state: "free", holder_name: null },
      ),
  );
  equal(error instanceof GateError, true);
  equal(
    /taken during this run \(lock local_app\); not sent/.test(error.message),
    true,
  );
  equal(calls.filter((c) => c.method !== "GET"), []);
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["lock-held", false],
  ]);
});

Deno.test("gatedWrite: a cancellation during a lock read that answers free sends nothing", async () => {
  const controller = new AbortController();
  let pending = false;
  const { error, calls, writes } = await wakeWithPendingHook(
    () => (pending = true),
    () => {
      if (pending) controller.abort();
      return Response.json({ state: "free", holder_name: null });
    },
    controller.signal,
  );
  equal(error instanceof CancelledError, true);
  equal(calls.filter((c) => c.method !== "GET"), []);
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["cancelled", false],
  ]);
});

Deno.test("gatedWrite: an unreadable lock after the pending record sends nothing", async () => {
  let pending = false;
  const { error, calls, writes } = await wakeWithPendingHook(
    () => (pending = true),
    () =>
      pending
        ? new Response("boom", { status: 500 })
        : Response.json({ state: "free", holder_name: null }),
  );
  equal(error instanceof GateError, true);
  equal(/App lock status is unavailable; not sent/.test(error.message), true);
  equal(calls.filter((c) => c.method !== "GET"), []);
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["lock-held", false],
  ]);
});
