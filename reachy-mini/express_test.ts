// Offline tests for the express method and its fixed move table.
// Run: deno test --allow-read --allow-write reachy-mini/
import { deepStrictEqual as equal, rejects } from "node:assert/strict";
import {
  CancelledError,
  ExpressAction,
  expressDeps,
  ExpressLimits,
  GateError,
  model,
  WriteKey,
} from "./reachy_mini.ts";
import {
  ExpressionDatasets,
  expressionGotoBody,
  expressionPlayPath,
  Expressions,
  expressKey,
} from "./expressions.ts";

const base = "http://127.0.0.1:8000/";
const hardwareId = "SYNTHETIC-HWID-0000";
// The app-lock reply when nothing holds the robot.
const freeLock = { state: "free", holder_name: null };
const daemon = JSON.parse(
  await Deno.readTextFile(
    new URL("./fixtures/daemon-status.json", import.meta.url),
  ),
);
const openapi = JSON.parse(
  await Deno.readTextFile(
    new URL("./fixtures/openapi-1.16.0.json", import.meta.url),
  ),
);
const U1 = "11111111-1111-4111-8111-111111111111";
const U2 = "22222222-2222-4222-8222-222222222222";
const PLAY_SOUND = "/api/move/play/recorded-move-dataset/" +
  "pollen-robotics/reachy-mini-emotions-library/success1";
const PLAY_SILENT = "/api/move/play/recorded-move-dataset/" +
  "pollen-robotics/reachy-mini-dances-library/simple_nod";

type Call = {
  method: string;
  path: string;
  body?: string;
  signal?: AbortSignal;
};
type Reply = Response | ((call: Call) => Response | Promise<Response>);

function context(
  config: Record<string, unknown> = {},
  stored: Record<string, Record<string, unknown>> = {},
  signal?: AbortSignal,
) {
  const writes: { spec: string; name: string; data: ExpressAction }[] = [];
  const store: Record<string, Record<string, unknown>> = { ...stored };
  const ctx = {
    globalArgs: model.globalArguments.parse({
      baseUrl: base,
      writesEnabled: true,
      expectedHardwareId: hardwareId,
      allowedWrites: [
        "express:success1",
        "express:success1:quiet-hours",
        "express:simple_nod",
      ],
      quietHours: {
        start: "22:00",
        end: "08:00",
        timeZone: "America/New_York",
      },
      ...config,
    }),
    signal,
    logger: { warning: () => {} },
    writeResource: (spec: string, name: string, data: unknown) => {
      writes.push({ spec, name, data: data as ExpressAction });
      store[name] = data as Record<string, unknown>;
      return Promise.resolve(name);
    },
    readResource: (name: string): Promise<Record<string, unknown> | null> =>
      Promise.resolve(store[name] ?? null),
  };
  return { ctx, writes, store };
}

/** Fake daemon. `running` is the reply sequence for GET /api/move/running. */
async function withDaemon<T>(
  replies: Record<string, Reply>,
  run: () => Promise<T>,
  running: unknown[][] = [[], []],
) {
  const original = globalThis.fetch;
  const calls: Call[] = [];
  let runningIndex = 0;
  globalThis.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const call: Call = {
      method: init?.method ?? "GET",
      path: url.pathname,
      body: typeof init?.body === "string" ? init.body : undefined,
      signal: init?.signal ?? undefined,
    };
    calls.push(call);
    const key = `${call.method} ${call.path}`;
    if (key === "GET /api/move/running" && !(key in replies)) {
      const r = running[Math.min(runningIndex++, running.length - 1)];
      return Response.json(r);
    }
    const all: Record<string, Reply> = {
      "GET /api/daemon/status": Response.json(daemon),
      "GET /api/daemon/robot-app-lock-status": Response.json(freeLock),
      "GET /api/motors/status": Response.json({ mode: "enabled" }),
      "POST /api/move/goto": Response.json({ uuid: U1 }),
      "POST /api/media/wobbling/disable": Response.json({ status: "ok" }),
      [`POST ${PLAY_SOUND}`]: Response.json({ uuid: U2 }),
      [`POST ${PLAY_SILENT}`]: Response.json({ uuid: U2 }),
      ...replies,
    };
    const found = all[key];
    if (found === undefined) return new Response("not found", { status: 404 });
    return typeof found === "function" ? await found(call) : found.clone();
  };
  try {
    return { result: await run(), calls };
  } catch (error) {
    throw Object.assign(error as Error, { calls });
  } finally {
    globalThis.fetch = original;
  }
}

const express = (ctx: unknown, args: Record<string, unknown>) =>
  model.methods.express.execute(
    model.methods.express.arguments.parse(args),
    ctx as Parameters<typeof model.methods.express.execute>[1],
  );
const approve = { expression: "success1", approved: "express:success1" };
const silent = { expression: "simple_nod", approved: "express:simple_nod" };
const writesOf = (calls: Call[]) => calls.filter((c) => c.method !== "GET");
const DAY = new Date("2026-12-13T17:00:00Z"); // 12:00 in New York
const NIGHT = new Date("2026-12-14T04:00:00Z"); // 23:00 in New York
const sleeps: number[] = [];

/** Angle of R = Rz(yaw) Ry(pitch) Rx(roll) from the identity, in radians. */
function totalRotation(h: { roll: number; pitch: number; yaw: number }) {
  const [cr, sr] = [Math.cos(h.roll), Math.sin(h.roll)];
  const [cp, sp] = [Math.cos(h.pitch), Math.sin(h.pitch)];
  const [cy, sy] = [Math.cos(h.yaw), Math.sin(h.yaw)];
  const trace = cy * cp + (sy * sp * sr + cy * cr) + cp * cr;
  return Math.acos(Math.max(-1, Math.min(1, (trace - 1) / 2)));
}

function reset(now = DAY) {
  expressDeps.now = () => now;
  sleeps.length = 0;
  expressDeps.sleep = (ms: number, signal?: AbortSignal) => {
    sleeps.push(ms);
    return signal?.aborted
      ? Promise.reject(new (class extends Error {})())
      : Promise.resolve();
  };
}

Deno.test("table: every entry passes the selection rules and the routes exist in the daemon API", () => {
  const names = Object.keys(Expressions);
  equal(names.length, 13);
  for (const name of names) {
    const e = Expressions[name];
    equal(/^[a-z0-9_]{1,32}$/.test(name), true, name);
    equal(e.durationS <= 7, true, name);
    const h = e.start.head;
    // Total rotation from neutral (extrinsic xyz, as the daemon uses).
    equal(
      totalRotation(h) <= (10 * Math.PI) / 180,
      true,
      `${name} start rotation`,
    );
    equal(e.maxBodyYaw <= (10 * Math.PI) / 180, true, `${name} max body yaw`);
    equal(Math.abs(e.start.bodyYaw) <= e.maxBodyYaw + 1e-4, true, name);
    equal(Math.hypot(h.x, h.y, h.z) <= 0.025, true, `${name} start offset`);
    equal(Math.abs(e.start.bodyYaw) <= (10 * Math.PI) / 180, true, name);
    equal(/^[0-9a-f]{64}$/.test(e.sha256), true, name);
    equal(e.library in ExpressionDatasets, true, name);
    equal(e.sound, e.library === "emotions", name);
    equal(WriteKey.safeParse(expressKey(name, false)).success, true, name);
    equal(WriteKey.safeParse(expressKey(name, true)).success, true, name);
  }
  // Route shapes from the pinned daemon 1.16.0 OpenAPI document.
  equal(
    "/api/move/play/recorded-move-dataset/{dataset_name}/{move_name}" in
      openapi.paths,
    true,
  );
  equal("/api/move/goto" in openapi.paths, true);
  const goto = openapi.components.schemas.GotoModelRequest.properties;
  for (const key of Object.keys(expressionGotoBody("success1"))) {
    equal(key in goto, true, key);
  }
  equal(expressionPlayPath("success1"), PLAY_SOUND);
});

Deno.test("express (sound): goto to the start pose, wait, wobble off, then play", async () => {
  reset();
  const { ctx, writes } = context();
  const { calls } = await withDaemon({}, () => express(ctx, approve));
  equal(writesOf(calls).map((c) => c.path), [
    "/api/move/goto",
    "/api/media/wobbling/disable",
    PLAY_SOUND,
  ]);
  equal(JSON.parse(writesOf(calls)[0].body!), {
    head_pose: Expressions.success1.start.head,
    antennas: Expressions.success1.start.antennas,
    body_yaw: Expressions.success1.start.bodyYaw,
    duration: 1,
  });
  // Waited the goto duration, then saw no running move.
  equal(sleeps[0], 1000);
  const last = writes.at(-1)!.data;
  equal(
    [last.outcome, last.requestSent, last.moveUuids, last.httpStatuses],
    ["sent", true, [U1, U2], [200, 200, 200]],
  );
  equal(writes[0].data.outcome, "pending");
  equal(writes[0].spec, "expression");
});

Deno.test("express (silent): no wobble call, allowed in quiet hours without an override", async () => {
  reset(NIGHT);
  const { ctx, writes } = context();
  const { calls } = await withDaemon({}, () => express(ctx, silent));
  equal(writesOf(calls).map((c) => c.path), ["/api/move/goto", PLAY_SILENT]);
  equal(writes.at(-1)!.data.outcome, "sent");
  // An override on a silent move is refused.
  reset(NIGHT);
  await rejects(
    withDaemon(
      {},
      () => express(context().ctx, { ...silent, quietHoursOverride: true }),
    ),
    (e: Error) => e instanceof GateError && /not pass/.test(e.message),
  );
});

Deno.test("express (sound) in quiet hours needs the override and its own approval", async () => {
  reset(NIGHT);
  const c1 = context();
  await rejects(
    withDaemon({}, () => express(c1.ctx, approve)),
    (e: Error) => e instanceof GateError && /Quiet hours/.test(e.message),
  );
  equal(c1.writes, []);
  const c2 = context();
  await rejects(
    withDaemon(
      {},
      () => express(c2.ctx, { ...approve, quietHoursOverride: true }),
    ),
    (e: Error) => e instanceof GateError && /quiet-hours/.test(e.message),
  );
  const c3 = context();
  const { calls } = await withDaemon({}, () =>
    express(c3.ctx, {
      expression: "success1",
      approved: "express:success1:quiet-hours",
      quietHoursOverride: true,
    }));
  equal(writesOf(calls).length, 3);
  equal(c3.writes.at(-1)!.data.quietHoursOverride, true);
  // Outside quiet hours the override is refused.
  reset(DAY);
  await rejects(
    withDaemon({}, () =>
      express(context().ctx, {
        expression: "success1",
        approved: "express:success1:quiet-hours",
        quietHoursOverride: true,
      })),
    GateError,
  );
});

Deno.test("express refuses before any write: gate, unknown move, motors, running move, interval", async () => {
  reset();
  // Not allowlisted.
  await rejects(
    withDaemon({}, () =>
      express(context().ctx, {
        expression: "yes1",
        approved: "express:yes1",
      })),
    GateError,
  );
  // Not in the fixed table: refused by the argument schema.
  await rejects(
    withDaemon(
      {},
      () =>
        express(context().ctx, {
          expression: "rage1",
          approved: "express:rage1",
        }),
    ),
  );
  for (
    const [replies, pattern] of [
      [
        { "GET /api/motors/status": Response.json({ mode: "disabled" }) },
        /Motors/,
      ],
      [{ "GET /api/move/running": Response.json([{ uuid: U1 }]) }, /running/],
    ] as const
  ) {
    const c = context();
    const { calls } = await withDaemon(
      replies as Record<string, Reply>,
      () => express(c.ctx, approve),
    ).catch((e) => ({ calls: (e as { calls: Call[] }).calls, e }));
    equal(writesOf(calls), [], String(pattern));
    equal(c.writes, []);
  }
  // A recent express run blocks the next one (60 s).
  const c = context({}, {
    "action-express": { startedAt: "2026-12-13T16:59:30.000Z" },
  });
  await rejects(
    withDaemon({}, () => express(c.ctx, approve)),
    (e: Error) => e instanceof GateError && /Too soon/.test(e.message),
  );
});

Deno.test("express does not play when the start goto fails or does not finish", async () => {
  reset();
  // Goto answers 500.
  let c = context();
  let r = await withDaemon({
    "POST /api/move/goto": new Response("x", { status: 500 }),
  }, () => express(c.ctx, approve)).catch((e) => e);
  equal(writesOf(r.calls).map((x: Call) => x.path), ["/api/move/goto"]);
  equal(c.writes.at(-1)!.data.outcome, "goto-failed");
  // Goto reply has no move UUID.
  c = context();
  r = await withDaemon({
    "POST /api/move/goto": Response.json({ status: "ok" }),
  }, () => express(c.ctx, approve)).catch((e) => e);
  equal(writesOf(r.calls).length, 1);
  equal(c.writes.at(-1)!.data.outcome, "goto-failed");
  // The goto is still running at the deadline.
  reset();
  const realNow = Date.now;
  let t = 0;
  Date.now = () => (t += 1000);
  try {
    c = context();
    r = await withDaemon({}, () => express(c.ctx, approve), [[], [{
      uuid: U1,
    }]]).catch((e) => e);
  } finally {
    Date.now = realNow;
  }
  equal(writesOf(r.calls).map((x: Call) => x.path), ["/api/move/goto"]);
  equal(c.writes.at(-1)!.data.outcome, "goto-not-finished");
});

Deno.test("express: an idle answer that arrives after the deadline does not count", async () => {
  reset();
  const realNow = Date.now;
  let clock = 1_000_000;
  Date.now = () => clock;
  try {
    const c = context();
    let reads = 0;
    const r = await withDaemon({
      "GET /api/move/running": () => {
        // The first read is the precondition; the next answers late.
        if (reads++ > 0) clock += ExpressLimits.gotoWaitMs + 1;
        return Response.json([]);
      },
    }, () => express(c.ctx, approve)).catch((e) => e);
    equal(writesOf(r.calls).map((x: Call) => x.path), ["/api/move/goto"]);
    equal(c.writes.at(-1)!.data.outcome, "goto-not-finished");
  } finally {
    Date.now = realNow;
  }
});

Deno.test("express: a cancellation during the wobble request stops before play", async () => {
  reset();
  const controller = new AbortController();
  const c = context({}, {}, controller.signal);
  const r = await withDaemon({
    "POST /api/media/wobbling/disable": () => {
      controller.abort();
      return Response.json({ status: "ok" });
    },
  }, () => express(c.ctx, approve)).catch((e) => e);
  equal(writesOf(r.calls).map((x: Call) => x.path), [
    "/api/move/goto",
    "/api/media/wobbling/disable",
  ]);
  const last = c.writes.at(-1)!.data;
  equal([last.outcome, last.requestSent], ["cancelled", true]);
});

Deno.test("express: quiet hours that begin during the run stop a sound move before play", async () => {
  reset();
  const times = [
    new Date("2026-12-14T02:59:59Z"), // 21:59:59 in New York
    new Date("2026-12-14T03:00:01Z"), // 22:00:01
  ];
  expressDeps.now = () => times.shift() ?? new Date("2026-12-14T03:00:02Z");
  const c = context();
  const r = await withDaemon({}, () => express(c.ctx, approve)).catch((e) => e);
  equal(writesOf(r.calls).map((x: Call) => x.path), [
    "/api/move/goto",
    "/api/media/wobbling/disable",
  ]);
  equal(c.writes.at(-1)!.data.outcome, "quiet-hours-started");
  // A silent move is not affected.
  reset();
  const t2 = [
    new Date("2026-12-14T02:59:59Z"),
    new Date("2026-12-14T03:00:01Z"),
  ];
  expressDeps.now = () => t2.shift() ?? new Date("2026-12-14T03:00:02Z");
  const c2 = context();
  const r2 = await withDaemon({}, () => express(c2.ctx, silent));
  equal(writesOf(r2.calls).map((x: Call) => x.path), [
    "/api/move/goto",
    PLAY_SILENT,
  ]);
});

Deno.test("express: requestSent after a request with no answer: null before any answer, true after", async () => {
  reset();
  const dead = () => Promise.reject(new TypeError("connection reset"));
  let c = context();
  await withDaemon(
    { "POST /api/move/goto": dead as unknown as Reply },
    () => express(c.ctx, approve),
  ).catch(() => {});
  equal(
    [c.writes.at(-1)!.data.outcome, c.writes.at(-1)!.data.requestSent],
    ["uncertain", null],
  );
  for (const path of ["/api/media/wobbling/disable", PLAY_SOUND]) {
    reset();
    c = context();
    await withDaemon(
      { [`POST ${path}`]: dead as unknown as Reply },
      () => express(c.ctx, approve),
    ).catch(() => {});
    equal(
      [c.writes.at(-1)!.data.outcome, c.writes.at(-1)!.data.requestSent],
      ["uncertain", true],
      path,
    );
  }
});

Deno.test("express: wobble disable failure stops before play; play failure is recorded", async () => {
  reset();
  let c = context();
  let r = await withDaemon({
    "POST /api/media/wobbling/disable": new Response("x", { status: 503 }),
  }, () => express(c.ctx, approve)).catch((e) => e);
  equal(writesOf(r.calls).map((x: Call) => x.path), [
    "/api/move/goto",
    "/api/media/wobbling/disable",
  ]);
  equal(c.writes.at(-1)!.data.outcome, "wobble-disable-failed");
  c = context();
  r = await withDaemon({
    [`POST ${PLAY_SOUND}`]: new Response("x", { status: 404 }),
  }, () => express(c.ctx, approve)).catch((e) => e);
  equal(c.writes.at(-1)!.data.outcome, "play-failed");
  equal(c.writes.at(-1)!.data.httpStatuses, [200, 200, 404]);
});

Deno.test("express: a cancellation during the goto wait records cancelled and does not play", async () => {
  reset();
  const controller = new AbortController();
  const c = context({}, {}, controller.signal);
  expressDeps.sleep = (ms: number) => {
    sleeps.push(ms);
    controller.abort();
    return Promise.reject(new CancelledError());
  };
  const r = await withDaemon({}, () => express(c.ctx, approve)).catch((e) => e);
  equal(writesOf(r.calls).map((x: Call) => x.path), ["/api/move/goto"]);
  const last = c.writes.at(-1)!.data;
  equal([last.outcome, last.requestSent], ["cancelled", true]);
});

Deno.test("express: only HTTP 200 counts; a 202 goto reply stops before play", async () => {
  reset();
  const c = context();
  const r = await withDaemon({
    "POST /api/move/goto": Response.json({ uuid: U1 }, { status: 202 }),
  }, () => express(c.ctx, approve)).catch((e) => e);
  equal(writesOf(r.calls).map((x: Call) => x.path), ["/api/move/goto"]);
  equal(c.writes.at(-1)!.data.outcome, "goto-failed");
  equal(c.writes.at(-1)!.data.httpStatuses, [202]);
});

Deno.test("express: a running-moves read that hangs is cut off at the deadline", async () => {
  reset();
  const c = context();
  let reads = 0;
  const started = Date.now();
  const r = await withDaemon({
    "GET /api/move/running": (call) => {
      if (reads++ === 0) return Response.json([]);
      // Never answers; only the request's abort signal ends it.
      return new Promise<Response>((_, reject) =>
        call.signal?.addEventListener(
          "abort",
          () => reject(new DOMException("aborted", "AbortError")),
        )
      );
    },
  }, () => express(c.ctx, approve)).catch((e) => e);
  const took = Date.now() - started;
  equal(took < ExpressLimits.gotoWaitMs + 1000, true, `took ${took} ms`);
  equal(writesOf(r.calls).map((x: Call) => x.path), ["/api/move/goto"]);
  equal(c.writes.at(-1)!.data.outcome, "goto-not-finished");
});

Deno.test("express refuses unless the app lock is free: no write request, no record", async () => {
  for (
    const lock of [
      Response.json({ state: "local_app", holder_name: "some_app" }),
      Response.json({ state: "remote_session", holder_name: null }),
      Response.json({ state: "paused", holder_name: null }),
      Response.json({ mode: "enabled" }),
      new Response("boom", { status: 500 }),
    ]
  ) {
    reset();
    const { ctx, writes } = context();
    let calls: Call[] = [];
    await rejects(
      withDaemon(
        { "GET /api/daemon/robot-app-lock-status": lock },
        () => express(ctx, approve),
      ).catch((error) => {
        calls = (error as { calls: Call[] }).calls;
        throw error;
      }),
      (e: Error) =>
        e instanceof GateError && /in use|App lock status/.test(e.message),
    );
    equal(writesOf(calls), []);
    equal(writes, []);
  }
});

/** Lock replies in order: free for the first `freeReads` reads, then held. */
const lockAfter = (freeReads: number) => {
  let reads = 0;
  return () =>
    Response.json(
      reads++ < freeReads
        ? { state: "free", holder_name: null }
        : { state: "local_app", holder_name: "some_app" },
    );
};

Deno.test("express stops with lock-held when an app takes the robot during the run", async () => {
  for (
    const [args, freeReads, sent] of [
      // guardedWrite reads the lock right before each write. Sound: held
      // before the goto, before wobble, then before play.
      [approve, 1, []],
      [approve, 2, ["/api/move/goto"]],
      [approve, 3, ["/api/move/goto", "/api/media/wobbling/disable"]],
      // Silent: held before the goto, then before play.
      [silent, 1, []],
      [silent, 2, ["/api/move/goto"]],
    ] as const
  ) {
    reset();
    const { ctx, writes } = context();
    let calls: Call[] = [];
    await rejects(
      withDaemon(
        { "GET /api/daemon/robot-app-lock-status": lockAfter(freeReads) },
        () => express(ctx, args),
      ).catch((error) => {
        calls = (error as { calls: Call[] }).calls;
        throw error;
      }),
      /taken during this run \(lock local_app\); not playing/,
    );
    equal(writesOf(calls).map((c) => c.path), [...sent]);
    const last = writes.at(-1)!.data;
    equal([last.outcome, last.requestSent], ["lock-held", sent.length > 0]);
  }
});

Deno.test("a cancellation during the lock re-check records cancelled and does not play", async () => {
  reset();
  const controller = new AbortController();
  const { ctx, writes } = context({}, {}, controller.signal);
  let reads = 0;
  let calls: Call[] = [];
  await rejects(
    withDaemon({
      "GET /api/daemon/robot-app-lock-status": () => {
        // Reads: entry, before goto, then before wobble (cancelled).
        if (reads++ < 2) return Response.json(freeLock);
        controller.abort();
        throw new DOMException("aborted", "AbortError");
      },
    }, () => express(ctx, approve)).catch((error) => {
      calls = (error as { calls: Call[] }).calls;
      throw error;
    }),
    CancelledError,
  );
  equal(writesOf(calls).map((c) => c.path), ["/api/move/goto"]);
  equal(writes.at(-1)!.data.outcome, "cancelled");
});

Deno.test("express: quiet hours that begin during the last lock read still stop play", async () => {
  reset();
  let quiet = false;
  expressDeps.now = () =>
    quiet ? new Date("2026-12-14T03:00:01Z") : new Date("2026-12-14T02:59:59Z");
  let reads = 0;
  const c = context();
  const r = await withDaemon({
    "GET /api/daemon/robot-app-lock-status": () => {
      // Reads: entry, before goto, before wobble, before play. Quiet hours
      // begin during the read before play.
      if (++reads === 4) quiet = true;
      return Response.json(freeLock);
    },
  }, () => express(c.ctx, approve)).catch((e) => e);
  equal(reads, 4);
  equal(writesOf(r.calls).map((x: Call) => x.path), [
    "/api/move/goto",
    "/api/media/wobbling/disable",
  ]);
  equal(c.writes.at(-1)!.data.outcome, "quiet-hours-started");
});

/** express with a hook that runs when the pending record is written. */
async function expressWithPendingHook(
  onPending: () => void,
  lock: () => Response,
  signal?: AbortSignal,
) {
  reset();
  const c = context({}, {}, signal);
  const write = c.ctx.writeResource;
  c.ctx.writeResource = (spec: string, name: string, data: unknown) => {
    if ((data as { outcome?: string }).outcome === "pending") onPending();
    return write(spec, name, data);
  };
  const r = await withDaemon(
    { "GET /api/daemon/robot-app-lock-status": lock },
    () => express(c.ctx, approve),
  ).catch((e) => e);
  return { r, writes: c.writes };
}

Deno.test("express: a lock taken during the pending-record write sends no goto", async () => {
  let held = false;
  const { r, writes } = await expressWithPendingHook(
    () => (held = true),
    () =>
      Response.json(
        held ? { state: "remote_session", holder_name: null } : freeLock,
      ),
  );
  equal(
    /taken during this run \(lock remote_session\); not playing/.test(
      r.message,
    ),
    true,
  );
  equal(writesOf(r.calls), []);
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["lock-held", false],
  ]);
});

Deno.test("express: a cancellation during a lock read that answers free sends no goto", async () => {
  const controller = new AbortController();
  let pending = false;
  const { r, writes } = await expressWithPendingHook(
    () => (pending = true),
    () => {
      if (pending) controller.abort();
      return Response.json(freeLock);
    },
    controller.signal,
  );
  equal(r instanceof CancelledError, true);
  equal(writesOf(r.calls), []);
  equal(writes.map((w) => [w.data.outcome, w.data.requestSent]), [
    ["pending", null],
    ["cancelled", false],
  ]);
});
