// Offline tests for the look and antennas methods and their presets.
// Run: deno test --allow-read --allow-write reachy-mini/
import { deepStrictEqual as equal, rejects } from "node:assert/strict";
import { GateError, model, WriteKey } from "./reachy_mini.ts";
import {
  AntennaPresets,
  antennasGotoBody,
  lookGotoBody,
  LookPresets,
} from "./poses.ts";

const base = "http://127.0.0.1:8000/";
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

type Call = { method: string; path: string; body?: string };

function context(stored: Record<string, Record<string, unknown>> = {}) {
  const writes: {
    spec: string;
    name: string;
    data: Record<string, unknown>;
  }[] = [];
  const store: Record<string, Record<string, unknown>> = { ...stored };
  const ctx = {
    globalArgs: model.globalArguments.parse({
      baseUrl: base,
      writesEnabled: true,
      expectedHardwareId: "SYNTHETIC-HWID-0000",
      allowedWrites: ["look:left", "antennas:half"],
    }),
    logger: { warning: () => {} },
    writeResource: (spec: string, name: string, data: unknown) => {
      writes.push({ spec, name, data: data as Record<string, unknown> });
      store[name] = data as Record<string, unknown>;
      return Promise.resolve(name);
    },
    readResource: (name: string) => Promise.resolve(store[name] ?? null),
  };
  return { ctx, writes };
}

async function withDaemon<T>(
  replies: Record<string, Response>,
  run: () => Promise<T>,
) {
  const original = globalThis.fetch;
  const calls: Call[] = [];
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const call = {
      method: init?.method ?? "GET",
      path: url.pathname,
      body: typeof init?.body === "string" ? init.body : undefined,
    };
    calls.push(call);
    const all: Record<string, Response> = {
      "GET /api/daemon/status": Response.json(daemon),
      "GET /api/daemon/robot-app-lock-status": Response.json(freeLock),
      "GET /api/motors/status": Response.json({ mode: "enabled" }),
      "GET /api/move/running": Response.json([]),
      "POST /api/move/goto": Response.json({ uuid: U1 }),
      ...replies,
    };
    const found = all[`${call.method} ${call.path}`];
    return Promise.resolve(
      found ? found.clone() : new Response("not found", { status: 404 }),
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

const run = (name: "look" | "antennas", ctx: unknown, args: object) =>
  // deno-lint-ignore no-explicit-any
  (model.methods[name] as any).execute(
    model.methods[name].arguments.parse(args),
    ctx,
  );
const posts = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

Deno.test("presets stay inside the documented limits and every key is an exact allowlist entry", () => {
  for (const [name, p] of Object.entries(LookPresets)) {
    equal(Math.abs(p.roll) <= 15 && Math.abs(p.pitch) <= 15, true, name);
    equal(Math.abs(p.yaw) <= 25, true, name);
    equal(WriteKey.safeParse(`look:${name}`).success, true, name);
  }
  for (const [name, [r, l]] of Object.entries(AntennaPresets)) {
    equal(Math.abs(r) <= 3.05 && Math.abs(l) <= 3.05, true, name);
    // Symmetric, as the daemon's own wake-up and sleep positions.
    equal(r, -l, name);
    equal(WriteKey.safeParse(`antennas:${name}`).success, true, name);
  }
  for (
    const bad of ["look:Left", "look:*", "look:spin", "antennas:up", "look"]
  ) {
    equal(WriteKey.safeParse(bad).success, false, bad);
  }
  // Every body key exists in the daemon's goto request schema.
  const goto = openapi.components.schemas.GotoModelRequest.properties;
  for (const key of [...Object.keys(lookGotoBody("left")), "antennas"]) {
    equal(key in goto, true, key);
  }
});

Deno.test("look sends one goto with the preset head pose, body yaw 0, antennas unchanged", async () => {
  const { ctx, writes } = context();
  const { calls } = await withDaemon(
    {},
    () => run("look", ctx, { direction: "left", approved: "look:left" }),
  );
  equal(posts(calls).map((c) => c.path), ["/api/move/goto"]);
  equal(JSON.parse(posts(calls)[0].body!), {
    head_pose: { x: 0, y: 0, z: 0, roll: 0, pitch: 0, yaw: 0.4363 },
    body_yaw: 0,
    duration: 1,
  });
  const last = writes.at(-1)!.data;
  equal(
    [
      writes.at(-1)!.name,
      last.method,
      last.target,
      last.outcome,
      last.moveUuids,
    ],
    ["action-look", "look", "left", "sent", [U1]],
  );
});

Deno.test("antennas sends one goto with the preset antennas only", async () => {
  const { ctx, writes } = context();
  const { calls } = await withDaemon(
    {},
    () => run("antennas", ctx, { pose: "half", approved: "antennas:half" }),
  );
  equal(JSON.parse(posts(calls)[0].body!), antennasGotoBody("half"));
  equal(JSON.parse(posts(calls)[0].body!), {
    antennas: [-1.6, 1.6],
    duration: 1,
  });
  equal(writes.at(-1)!.data.outcome, "sent");
});

Deno.test("look and antennas refuse before any POST: gate, motors, running move, interval", async () => {
  const cases: [string, object, Record<string, Response>, object?][] = [
    ["look", { direction: "right", approved: "look:right" }, {}],
    ["look", { direction: "left", approved: "look:right" }, {}],
    // An approval for an allowed preset does not cover another preset.
    ["look", { direction: "right", approved: "look:left" }, {}],
    ["antennas", { pose: "folded", approved: "antennas:half" }, {}],
    ["look", { direction: "left", approved: "look:left" }, {
      "GET /api/motors/status": Response.json({ mode: "disabled" }),
    }],
    ["antennas", { pose: "half", approved: "antennas:half" }, {
      "GET /api/move/running": Response.json([{ uuid: U1 }]),
    }],
    ["look", { direction: "left", approved: "look:left" }, {}, {
      "action-look": { startedAt: new Date().toISOString() },
    }],
  ];
  for (const [name, args, replies, stored] of cases) {
    const { ctx, writes } = context(
      stored as Record<string, Record<string, unknown>>,
    );
    const r = await withDaemon(replies, () => run(name as "look", ctx, args))
      .catch((e) => e);
    equal(r instanceof GateError, true, JSON.stringify(args));
    equal(posts(r.calls ?? []), [], JSON.stringify(args));
    equal(writes, []);
  }
  await rejects(
    withDaemon(
      {},
      () =>
        run("look", context().ctx, {
          direction: "spin",
          approved: "look:spin",
        }),
    ),
  );
});

Deno.test("a goto without a move UUID is recorded as failed", async () => {
  const { ctx, writes } = context();
  await rejects(
    withDaemon(
      { "POST /api/move/goto": Response.json({ status: "ok" }) },
      () => run("look", ctx, { direction: "left", approved: "look:left" }),
    ),
  );
  equal(writes.at(-1)!.data.outcome, "failed");
});

Deno.test("allowedWrites holds a full setup of more than 32 entries, and at most 128", () => {
  const parse = (n: number) =>
    model.globalArguments.safeParse({
      baseUrl: base,
      allowedWrites: Array.from({ length: n }, (_, i) => `speak:p${i}`),
    }).success;
  equal([parse(43), parse(128), parse(129)], [true, true, false]);
});
