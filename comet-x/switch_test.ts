import {
  assert,
  assertEquals,
  assertFalse,
  assertMatch,
  assertRejects,
} from "jsr:@std/assert@1.0.19";
import type * as tls from "node:tls";
import { Bench } from "./bench_test.ts";
import { model, switchPort } from "./comet_x.ts";
import { LIMITS } from "./transport.ts";
import { goodRoutes, ok, type Reply } from "./mock_unit_test.ts";

const FIRMWARE = "V1.10.5";
const STATE = "GET /api/switch", MSD = "GET /api/msd";
const LOGOUT = "POST /api/auth/logout";
const post = (to: number) => `POST /api/switch/set_active?port=${to - 1}`;
// deno-lint-ignore no-explicit-any
type Any = any;
const json = (r: Reply) => structuredClone((r as Any).json.result);

const state = (active: number): Reply => {
  const r = json(goodRoutes()[STATE]);
  r.summary.active_port = active - 1;
  return ok(r);
};
const media = (change: (r: Any) => void = () => {}): Reply => {
  const r = json(goodRoutes()[MSD]);
  r.drive = { ...r.drive, connected: false, image: null };
  change(r);
  return ok(r);
};
const write = (s: tls.TLSSocket, status: number, body: string) =>
  void s.end(
    `HTTP/1.1 ${status} X\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n${body}`,
  );

/** Port 1 is active, no media is connected, and switching is on. */
function ready(b: Bench) {
  b.args.switchFirmware = FIRMWARE;
  b.limits = { ...LIMITS, switchMs: 150, lookMs: 5 };
  b.unit.routes = {
    ...goodRoutes(),
    [STATE]: state(1),
    [MSD]: media(),
    [post(3)]: (s) => {
      b.unit.routes[STATE] = state(3);
      write(s, 200, '{"ok":true,"result":{}}');
    },
  };
  b.unit.requests = [];
  delete b.store.switch;
}
const go = (b: Bench, args: unknown = { from: 1, to: 3, approved: "switch" }) =>
  switchPort(args, b.ctx, { ...b.tools });
async function refused(b: Bench, args?: unknown): Promise<string> {
  b.lookups = 0;
  const e = await assertRejects(() => go(b, args), Error);
  b.errors.push(e.message);
  return e.message;
}
const done = (b: Bench) => {
  b.lookups = 0;
  return go(b);
};
const posts = (b: Bench) =>
  b.unit.asked.filter((r) => r.includes("set_active")).length;
const clear = (b: Bench) =>
  model.methods.switchClear.execute({ approved: "clear" }, b.ctx);

Deno.test("switch: one request, sent before it is stored as switched, then the sign-out", () =>
  Bench.with(async (b) => {
    ready(b);
    const seen: string[] = [];
    b.onWrite = (n, d) => {
      if (n === "switch") seen.push(`${d.result} after ${posts(b)} requests`);
    };
    await done(b);
    assertEquals(seen, ["sent after 0 requests", "switched after 1 requests"]);
    const { at, ...r } = b.store.switch;
    assert(Date.parse(at) > 0);
    assertEquals(r, {
      result: "switched",
      from: 1,
      to: 3,
      before: 1,
      after: 3,
      answer: "ok",
      step: null,
    });
    assertEquals([posts(b), b.unit.asked.at(-1)], [1, LOGOUT]);
    const sent = b.unit.requests.find((q) => q.path.includes("set_active"))!;
    assertEquals([sent.path, sent.body], [
      "/api/switch/set_active?port=2",
      "",
    ]);
    // The way back is the same method, and a good end does not block it.
    b.unit.routes[post(1)] = (s) => {
      b.unit.routes[STATE] = state(1);
      write(s, 200, '{"ok":true,"result":{}}');
    };
    b.lookups = 0;
    await go(b, { from: 3, to: 1, approved: "switch" });
    assertEquals([b.store.switch.result, b.store.switch.after], [
      "switched",
      1,
    ]);
  }));

Deno.test("switch: off by default, and wrong arguments send nothing", () =>
  Bench.with(async (b) => {
    ready(b);
    const good = { from: 1, to: 3, approved: "switch" };
    for (
      const bad of [
        {},
        { from: 1, to: 3 },
        { to: 3, approved: "switch" },
        { from: 1, approved: "switch" },
        { ...good, approved: "yes" },
        { ...good, to: 0 },
        { ...good, to: 5 },
        { ...good, to: 1.5 },
        { ...good, to: "3" },
        { ...good, from: 0 },
        { ...good, from: 5 },
        { ...good, from: 1.5 },
        { ...good, from: "1" },
      ]
    ) assertMatch(await refused(b, bad), /switchPort needs/);
    assertMatch(await refused(b, { ...good, to: 1 }), /same port/);
    b.args.switchFirmware = undefined;
    assertMatch(await refused(b), /Port switching is off/);
    b.args.switchFirmware = "";
    assertMatch(await refused(b), /not valid: switchFirmware/);
    assertEquals([b.unit.bytes, b.writes.length], [0, 0]);
  }));

Deno.test("switch: another firmware or model, another active port, unreadable ports", () =>
  Bench.with(async (b) => {
    ready(b);
    b.args.switchFirmware = "V1.10.6";
    assertMatch(await refused(b), /firmware V1\.10\.5, and switchFirmware/);
    assertFalse(b.unit.asked.includes(STATE));
    b.args.switchFirmware = FIRMWARE;
    const version = "GET /api/upgrade/version";
    for (const r of [ok({ model: "RM1", version: FIRMWARE }), ok({})]) {
      b.unit.routes[version] = r;
      assertMatch(await refused(b), /not a clear RM4PE/);
    }
    b.unit.routes[version] = goodRoutes()[version];
    for (
      const [now, said] of [[2, /port is 2, not 1/], [0, /is none, not 1/]]
    ) {
      b.unit.routes[STATE] = state(now as number);
      assertMatch(await refused(b), said as RegExp);
    }
    b.unit.routes[STATE] = { status: 500, json: {} };
    assertMatch(await refused(b), /ports could not be read \(http-500\)/);
    assertEquals([posts(b), b.store.switch], [0, undefined]);
    assertEquals(b.unit.asked.at(-1), LOGOUT);
  }));

Deno.test("switch: the port is active already, so nothing is sent", () =>
  Bench.with(async (b) => {
    ready(b);
    b.unit.routes[STATE] = state(3);
    await done(b);
    const { result, before, after, answer } = b.store.switch;
    assertEquals([result, before, after, answer], [
      "already-active",
      3,
      3,
      null,
    ]);
    assertEquals(posts(b), 0);
  }));

Deno.test("switch: connected, busy or unknown media forbids it", () =>
  Bench.with(async (b) => {
    const off = {
      enabled: false,
      online: false,
      busy: false,
      drive: null,
      storage: null,
      drive_partition: null,
    };
    const cases: [Reply, RegExp][] = [
      [media((r) => r.drive.connected = true), /media is connected/],
      [media((r) => r.drive_partition.connected = true), /media is connected/],
      [media((r) => r.storage.uploading = { name: "x" }), /media is busy/],
      [media((r) => r.storage.downloading = { name: "x" }), /media is busy/],
      [media((r) => r.busy = true), /media is busy/],
      [media((r) => r.online = false), /media is not known/],
      [media((r) => r.drive_partition = null), /not known.*storage drive/],
      [ok(off), /not known.*virtual media is off/],
      [ok({}), /not known \(shape\)/],
      [{ status: 500, json: {} }, /not known \(http-500\)/],
    ];
    for (const [reply, said] of cases) {
      ready(b);
      b.unit.routes[MSD] = reply;
      assertMatch(await refused(b), said);
      assertEquals([posts(b), b.store.switch], [0, undefined]);
    }
  }));

Deno.test("switch: each answer, with and without a real change", () =>
  Bench.with(async (b) => {
    const program = '{"ok":false,"result":{"error":"X"}}';
    // [answer, result with the change, result without it, kind]
    const cases: Record<string, [Reply, string, string, string]> = {
      ok: [
        (s) => write(s, 200, '{"ok":true,"result":{}}'),
        "switched",
        "not-switched",
        "ok",
      ],
      "ok false": [
        (s) => write(s, 200, program),
        "unclear",
        "not-switched",
        "error",
      ],
      "500 of the program": [
        (s) => write(s, 500, program),
        "unclear",
        "not-switched",
        "error",
      ],
      "500 that says ok": [
        (s) => write(s, 500, '{"ok":true,"result":{}}'),
        "unclear",
        "not-switched",
        "error",
      ],
      "502 page": [
        (s) => write(s, 502, "<html>"),
        "unclear",
        "unclear",
        "none",
      ],
      "502 in the form of the program": [
        (s) => write(s, 502, program),
        "unclear",
        "unclear",
        "none",
      ],
      "504": [(s) => write(s, 504, program), "unclear", "unclear", "none"],
      "500 page": [
        (s) => write(s, 500, "<html>"),
        "unclear",
        "unclear",
        "none",
      ],
      "another form": [
        (s) => write(s, 200, "[]"),
        "unclear",
        "unclear",
        "none",
      ],
      timeout: [() => {}, "unclear", "unclear", "none"],
      cut: [(s) => void s.destroy(), "unclear", "unclear", "none"],
      "half an answer": [
        (s) =>
          void s.end('HTTP/1.1 200 X\r\ncontent-length: 99\r\n\r\n{"ok":true'),
        "unclear",
        "unclear",
        "none",
      ],
    };
    for (const [name, [answer, changed, same, kind]] of Object.entries(cases)) {
      for (const change of [true, false]) {
        ready(b);
        b.unit.routes[post(3)] = (s) => {
          if (change) b.unit.routes[STATE] = state(3);
          (answer as (s: tls.TLSSocket) => void)(s);
        };
        const want = change ? changed : same;
        if (want === "switched") await done(b);
        else {
          assertMatch(
            await refused(b),
            want === "unclear" ? /unclear.*switchClear/ : /^Not switched/,
            name,
          );
        }
        const r = b.store.switch;
        assertEquals(
          [r.result, r.answer, r.after, r.step !== null, posts(b)],
          [want, kind, change ? 3 : 1, want === "unclear", 1],
          `${name}, change ${change}`,
        );
        assertEquals(b.unit.asked.at(-1), LOGOUT, name);
      }
    }
  }));

Deno.test("switch: no active port after it is unclear, and blocks", () =>
  Bench.with(async (b) => {
    for (const [body, kind] of [["true", "ok"], ["false", "error"]]) {
      ready(b);
      b.unit.routes[post(3)] = (s) => {
        b.unit.routes[STATE] = state(0);
        write(s, 200, `{"ok":${body},"result":{}}`);
      };
      assertMatch(await refused(b), /unclear.*reports port none/);
      const { answer, after } = b.store.switch;
      assertEquals([answer, after, posts(b)], [kind, null, 1]);
      await blocksUntilClear(b, "unclear");
    }
  }));

Deno.test("switch: at most five looks, and the unit may need some of them", {
  sanitizeOps: true,
  sanitizeResources: true,
}, () =>
  Bench.with(async (b) => {
    ready(b);
    let looks = 0;
    const answered = b.unit.routes[post(3)] = (s: tls.TLSSocket) => {
      looks = b.unit.asked.filter((r) => r === STATE).length;
      write(s, 200, '{"ok":true,"result":{}}');
    };
    const count = () => b.unit.asked.filter((r) => r === STATE).length - looks;
    assertMatch(await refused(b), /^Not switched/);
    assertEquals(count(), 5);
    // The change is seen at the third look; a look that fails is not the end.
    ready(b);
    b.unit.routes[post(3)] = (s) => {
      answered(s);
      let n = 0;
      b.unit.routes[STATE] = (t) => {
        n++;
        if (n === 2) return write(t, 500, "{}");
        write(t, 200, JSON.stringify((state(n < 3 ? 1 : 3) as Any).json));
      };
    };
    await done(b);
    assertEquals([b.store.switch.result, count()], ["switched", 3]);
    // The last look decides: when it fails, an older look does not count.
    ready(b);
    b.unit.routes[post(3)] = (s) => {
      let n = 0;
      b.unit.routes[STATE] = (t) =>
        ++n === 5
          ? write(t, 500, "{}")
          : write(t, 200, JSON.stringify((state(1) as Any).json));
      write(s, 200, '{"ok":true,"result":{}}');
    };
    await refused(b);
    assertEquals([b.store.switch.result, b.store.switch.after], ["sent", null]);
    // The request has its own limit, longer than the one of a read.
    ready(b);
    b.limits = { ...b.limits, requestMs: 150, switchMs: 2000 };
    let late: ReturnType<typeof setTimeout> | undefined;
    b.unit.routes[post(3)] = (s) => {
      late = setTimeout(() => {
        b.unit.routes[STATE] = state(3);
        write(s, 200, '{"ok":true,"result":{}}');
      }, 400);
    };
    await done(b);
    clearTimeout(late);
    assertEquals(b.store.switch.result, "switched");
    assertEquals(
      [LIMITS.switchMs, LIMITS.switchRunMs, LIMITS.lookMs],
      [45_000, 90_000, 1_000],
    );
  }));

/** A second run sends nothing, however old the record is; after the clear it works. */
async function blocksUntilClear(b: Bench, result: string) {
  assertEquals(b.store.switch.result, result);
  for (const at of [b.store.switch.at, "2020-01-01T00:00:00.000Z"]) {
    b.store.switch = { ...b.store.switch, at };
    const bytes = b.unit.bytes, logins = b.logins;
    const said = await refused(b);
    assertMatch(
      said,
      /blocked.*unit's own page.*switchClear with approved=clear/,
    );
    assert(said.includes(`${result}, ${at}`));
    assertEquals([b.unit.bytes, b.logins], [bytes, logins]);
  }
  const bytes = b.unit.bytes;
  await clear(b);
  assertEquals([b.store.switch.result, b.unit.bytes], ["cleared", bytes]);
}

Deno.test("switch: the unit switches after our last look", () =>
  Bench.with(async (b) => {
    ready(b);
    b.unit.routes[post(3)] = () => {};
    assertMatch(await refused(b), /unclear.*reports port 1.*can still switch/);
    b.unit.routes[STATE] = state(3); // now it comes
    await blocksUntilClear(b, "unclear");
    // The old from is refused, and the right one works.
    b.unit.routes[STATE] = state(3);
    assertMatch(
      await refused(b, { from: 1, to: 2, approved: "switch" }),
      /port is 3, not 1/,
    );
    assertEquals(posts(b), 1);
    b.unit.routes[STATE] = state(1);
    b.unit.routes[post(3)] = (s) => {
      b.unit.routes[STATE] = state(3);
      write(s, 200, '{"ok":true,"result":{}}');
    };
    await done(b);
    assertEquals([b.store.switch.result, posts(b)], ["switched", 2]);
  }));

Deno.test("switch: our request waits in the unit behind others", () =>
  Bench.with(async (b) => {
    ready(b);
    const held = Promise.withResolvers<void>();
    b.unit.routes[post(3)] = async () => {
      await held.promise; // longer than our limit
      b.unit.routes[STATE] = state(3);
    };
    assertMatch(await refused(b), /unclear/);
    assertMatch(await refused(b), /blocked/);
    held.resolve();
    await new Promise((r) => setTimeout(r, 5));
    assertMatch(await refused(b), /blocked/);
    assertEquals(posts(b), 1);
  }));

Deno.test("switch: the ports cannot be read after it", () =>
  Bench.with(async (b) => {
    ready(b);
    b.unit.routes[post(3)] = (s) => {
      b.unit.routes[STATE] = { status: 500, json: {} };
      write(s, 200, '{"ok":true,"result":{}}');
    };
    assertMatch(await refused(b), /could not be read after it/);
    const { answer, after } = b.store.switch;
    assertEquals([answer, after, posts(b)], ["ok", null, 1]);
    await blocksUntilClear(b, "sent");
  }));

Deno.test("switch: a failed sign-out is a warning in the log", () =>
  Bench.with(async (b) => {
    ready(b);
    b.unit.routes[LOGOUT] = { status: 500, json: {} };
    await done(b);
    assertEquals(b.store.switch.result, "switched");
    assertMatch(b.logs.join(), /sign-out failed/);
  }));

Deno.test("switch: a cancel or a crash during the request leaves a block", () =>
  Bench.with(async (b) => {
    ready(b);
    const stop = new AbortController();
    b.signal = stop.signal;
    b.unit.routes[post(3)] = () => stop.abort();
    assertMatch(await refused(b), /cancelled/);
    assertEquals([posts(b), b.unit.asked.at(-1)], [1, LOGOUT]);
    b.signal = undefined;
    await blocksUntilClear(b, "sent");
    // The last record cannot be stored: the one before it stays.
    ready(b);
    b.onWrite = (_, d) => {
      if (d.result === "switched") throw new Error("crash");
    };
    assertEquals(await refused(b), "crash");
    b.onWrite = undefined;
    await blocksUntilClear(b, "sent");
    // "sent" itself cannot be stored: nothing is sent.
    ready(b);
    b.onWrite = (n) => {
      if (n === "switch") throw new Error("crash");
    };
    assertEquals(await refused(b), "crash");
    assertEquals(posts(b), 0);
  }));

Deno.test("switch: a last record that cannot be read blocks until switchClear", () =>
  Bench.with(async (b) => {
    ready(b);
    for (const bad of [{}, { result: "fine" }, { result: "switched" }, 7]) {
      b.store.switch = bad;
      assertMatch(await refused(b), /cannot be read.*switchClear/);
    }
    const { ctx } = b;
    const failing = {
      ...ctx,
      readResource: (n: string) =>
        n === "switch"
          ? Promise.reject(new Error("disk"))
          : ctx.readResource!(n),
    };
    const args = { from: 1, to: 3, approved: "switch" };
    const e = await assertRejects(
      () => switchPort(args, failing, b.tools),
      Error,
    );
    assertMatch(e.message, /cannot be read.*switchClear/);
    assertEquals([b.unit.bytes, b.logins], [0, 0]);
    const wrong = { approved: "yes" } as unknown as { approved: "clear" };
    await assertRejects(() => model.methods.switchClear.execute(wrong, b.ctx));
    await clear(b);
    await done(b);
    assertEquals([b.store.switch.result, posts(b)], ["switched", 1]);
  }));

Deno.test("switch: the two blocks are apart, and the run limit holds", () =>
  Bench.with(async (b) => {
    ready(b);
    b.unit.routes[post(3)] = () => {};
    await refused(b);
    assertEquals((await b.run("ports")).verdict, "ok"); // reads still work
    await b.clear(); // signInClear does not lift it
    assertMatch(await refused(b), /blocked/);
    // The time is over before the request: nothing is sent.
    ready(b);
    b.limits = { ...b.limits, switchRunMs: 150 };
    b.unit.routes[MSD] = () => {};
    const t = performance.now();
    await refused(b);
    assert(performance.now() - t < 2000);
    assertEquals([posts(b), b.store.switch], [0, undefined]);
    // The time is over during the request: a block, and an end in time.
    ready(b);
    b.limits = { ...b.limits, switchRunMs: 300, switchMs: 5000 };
    b.unit.routes[post(3)] = () => {};
    await refused(b);
    assertEquals([posts(b), b.store.switch.result], [1, "sent"]);
  }));
