import {
  assert,
  assertEquals,
  assertFalse,
  assertMatch,
  assertRejects,
} from "jsr:@std/assert@1.0.19";
import { model, readUnit, ROUTES, totp } from "./comet_x.ts";
import { Bench, certs, type Kind } from "./bench_test.ts";
import { LIMITS } from "./transport.ts";
import {
  goodRoutes,
  MockUnit,
  ok,
  PASSWORD,
  type Reply,
  TOKEN,
} from "./mock_unit_test.ts";

// deno-lint-ignore no-explicit-any
type Any = any;
// The public test value of RFC 6238, "12345678901234567890" in base32.
const RFC_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const LOGIN = "POST /api/auth/login";
const refused: Reply = { status: 403, json: { ok: false, result: {} } };

Deno.test("status: each part is read, and private fields are dropped", () =>
  Bench.with(async (b) => {
    const r = await b.run("status");
    assertEquals(r.verdict, "ok");
    assertEquals([r.model, r.firmware, r.signOut], [
      "RM4PE",
      "V1.10.5",
      "done",
    ]);
    assertEquals(r.twoFactorEnabled, false);
    assert(Math.abs(r.parts.time.value.offsetSeconds + 5) <= 2);
    assertEquals(r.parts.atx.value.power, "unknown");
    assertEquals(r.parts.video.value, {
      stream: "none",
      streamerSaysOnline: null,
    });
    assertEquals(r.parts.cloud.value, {
      enabled: false,
      deviceReportsBound: true,
    });
    assertEquals(r.parts.load.value.webTerminalServiceStarted, true);
    assertEquals(r.parts.activePortInput.value.mouseOnline, false);
    assertEquals(r.parts.fingerbot.state, "not-checked");
    assertFalse(b.unit.asked.some((x) => x.includes("fingerbot")));
    assertEquals(b.lookups, 1);
  }));

Deno.test("ports: numbers 1 to 4, own names, links", () =>
  Bench.with(async (b) => {
    b.args.portNames = { "2": "storage appliance" };
    const r = await b.run("ports");
    assertEquals([r.verdict, r.activePort], ["ok", 2]);
    assertEquals(r.ports[1], {
      port: 2,
      name: "storage appliance",
      active: true,
      hdmiLink: true,
      usbLink: true,
    });
    assertEquals(r.ports[3], {
      port: 4,
      name: null,
      active: false,
      hdmiLink: false,
      usbLink: true,
    });
  }));

Deno.test("media: images, mounted image, space", () =>
  Bench.with(async (b) => {
    const r = await b.run("media");
    assertEquals(r.drive, {
      image: "rescue.iso",
      mounted: true,
      cdrom: true,
      writable: false,
    });
    assertEquals(r.images[1], { name: "half.iso", bytes: 9, complete: false });
    assertEquals(r.storageDrive, { connected: false, writable: true });
    assertEquals([r.freeBytes, r.totalBytes, r.transferring], [
      1000,
      2000,
      false,
    ]);
  }));

Deno.test("only the routes of the table are asked, and none that gives a key or changes the unit", () =>
  Bench.with(async (b) => {
    b.args.fingerbotExpected = true;
    for (const k of ["status", "ports", "media"] as const) await b.run(k);
    const all = Object.values(ROUTES).map(([m, p]) => `${m} ${p}`);
    const table = all.filter((r) => !r.includes("set_active"));
    assertEquals([...new Set(b.unit.asked)].sort(), [...table].sort());
    // The reads never ask for these four, and there is no other one.
    assertEquals(
      all.filter((r) => !table.includes(r)),
      [0, 1, 2, 3].map((n) => `POST /api/switch/set_active?port=${n}`),
    );
    assertEquals(table.filter((r) => r.startsWith("POST")), [
      "POST /api/auth/login",
      "POST /api/auth/logout",
    ]);
    for (const r of table) {
      assertFalse(
        /ssl_cert|get_config$|compare|reboot|reset|set_|show|snapshot/.test(r),
        r,
      );
    }
  }));

Deno.test("sign-in: the exact form, the token in a header, one sign-out, no cookie", () =>
  Bench.with(async (b) => {
    await b.run("ports");
    const [first, login, version, , logout] = b.unit.requests;
    assertEquals(first.headers.token, undefined);
    assertEquals(
      login.body,
      `user=admin&passwd=${PASSWORD}&expire=300`,
    );
    assertEquals(version.headers.token, TOKEN);
    assertEquals(logout.path, "/api/auth/logout");
    assertEquals(logout.headers.token, TOKEN);
    assert(b.unit.requests.every((r) => r.headers.cookie === undefined));
    assertEquals(b.unit.requests.length, 5);
    assertEquals(
      b.writes.map((w) => w.data.state ?? w.name),
      ["started", "ok", "ports"],
    );
  }));

Deno.test("wrong certificate: 0 bytes, no sign-in, no block", () =>
  Bench.with(async (b) => {
    assertMatch(await b.fails("status"), /certificate/);
    assertEquals([b.unit.bytes, b.writes.length], [0, 0]);
  }, certs.other));

Deno.test("trust verify: works with a CA, and an address is refused", () =>
  Bench.with(async (b) => {
    Object.assign(b.args, { trust: "verify", fingerprint: undefined });
    assertMatch(await b.fails("ports"), /certificate/);
    assertEquals(b.unit.bytes, 0);
    b.args.caCert = certs.ca;
    assertEquals((await b.run("ports")).verdict, "ok");
    for (const host of ["192.0.2.5", "::1"]) {
      b.args.host = host;
      assertMatch(await b.fails("ports"), /needs a name/);
    }
  }, certs.good));

Deno.test("missing settings stop before any connection", () =>
  Bench.with(async (b) => {
    b.args.fingerprint = undefined;
    assertMatch(await b.fails("status"), /trust pin needs fingerprint/);
    b.args.fingerprint = certs.factory.fingerprint;
    b.args.password = undefined;
    assertMatch(await b.fails("status"), /password is empty/);
    b.args.password = PASSWORD;
    b.args.portNames = { "5": PASSWORD };
    assertMatch(await b.fails("status"), /not valid: portNames$/);
    assertEquals(b.unit.bytes, 0);
  }));

Deno.test("each sign-in that is not good blocks until signInClear", () =>
  Bench.with(async (b) => {
    b.limits = { ...LIMITS, requestMs: 400 };
    const bad: Record<string, [Reply, RegExp]> = {
      "403": [refused, /refused the user/],
      "401": [{ status: 401, json: {} }, /refused the user/],
      "500": [{ status: 500, raw: PASSWORD }, /http-500/],
      html: [{ raw: `<b>${TOKEN}</b>` }, /not-json/],
      empty: [{ raw: "" }, /not-json/],
      "not ok": [{ json: { ok: false, result: { token: TOKEN } } }, /not-ok/],
      "bad token": [ok({ token: "planteduser" }), /shape/],
      "no token": [ok({}), /shape/],
      "two-step": [
        ok({ two_step_required: true, two_step_token: TOKEN, expires_in: 60 }),
        /person to approve/,
      ],
      timeout: [() => {}, /timeout/],
      cut: [(s) => void s.destroy(), /network/],
    };
    for (const [name, [reply, reason]] of Object.entries(bad)) {
      b.unit.requests = [];
      b.unit.routes[LOGIN] = reply;
      const first = await b.fails("status");
      assertMatch(first, reason, name);
      assertMatch(first, /signInClear with approved=clear/, name);
      assertEquals(b.store.signin.state, "blocked", name);
      assertMatch(b.store.signin.step, /signInClear with approved=clear/);
      // Nothing after the sign-in, not even a sign-out without a token.
      assertEquals(b.unit.asked.at(-1), LOGIN, name);
      const bytes = b.unit.bytes;
      b.unit.routes[LOGIN] = goodRoutes()[LOGIN];
      assertMatch(await b.fails("ports"), /Sign-in is blocked/, name);
      assertEquals([b.logins, b.unit.bytes], [1, bytes], name);
      await b.clear();
      assertEquals((await b.run("ports")).verdict, "ok", name);
    }
  }));

Deno.test("429: before and after the password check, the time in the record, a person each time", () =>
  Bench.with(async (b) => {
    const cases: [unknown, number | null][] = [
      [120, 120],
      [1, 1],
      [600, 600],
      [59.2, 60],
      [601, 601],
      [86400, 86400],
      [86401, null],
      [undefined, null],
      ["120", null],
      [null, null],
      [0, null],
      [-5, null],
      [1e99, null],
    ];
    for (const [given, seconds] of cases) {
      b.unit.routes[LOGIN] = {
        status: 429,
        json: {
          ok: false,
          result: { error: "RateLimitError", remaining_time: given },
        },
      };
      const before = Date.now();
      const text = await b.fails("status");
      const { state, retryFrom, step } = b.store.signin;
      assertEquals(state, "blocked");
      if (seconds === null) {
        assertEquals(retryFrom, null, `${given}`);
        assertMatch(text, /gave no usable time/);
        assertMatch(b.store.signin.reason, /gave no usable time/);
      } else {
        const wait = (Date.parse(retryFrom) - before) / 1000;
        assert(wait >= seconds && wait < seconds + 5, `${given}: ${wait}`);
        assert(text.includes(retryFrom));
      }
      assertMatch(text, /signInClear with approved=clear/);
      assertMatch(step, /signInClear with approved=clear/);
      await b.clear();
    }
    // The time is over, and the block is still there.
    b.unit.routes[LOGIN] = { status: 429, raw: "<html>" };
    await b.fails("status");
    b.store.signin.retryFrom = "2020-01-01T00:00:00.000Z";
    const n = b.logins;
    assertMatch(await b.fails("status"), /too many tries/);
    assertEquals(b.logins, n);
    // A wrong password first (403), then one that causes the lock (429).
    await b.clear();
    b.unit.routes[LOGIN] = refused;
    await b.fails("status");
    await b.clear();
    b.unit.routes[LOGIN] = { status: 429, json: {} };
    await b.fails("status");
    await b.fails("status");
    assertEquals(b.logins, n + 2);
  }));

Deno.test("crash: after started it blocks, after ok it does not", () =>
  Bench.with(async (b) => {
    b.onWrite = (_, d) => {
      if (d.state === "ok") throw new Error("crash");
    };
    assertEquals(await b.fails("ports"), "crash");
    assertEquals(b.unit.asked.at(-1), "POST /api/auth/logout");
    b.onWrite = undefined;
    assertEquals(b.store.signin.state, "started");
    assertMatch(await b.fails("ports"), /Sign-in is blocked/);
    assertEquals(b.logins, 1);
    await b.clear();
    b.onWrite = (n) => {
      if (n === "ports") throw new Error("crash");
    };
    assertEquals(await b.fails("ports"), "crash");
    b.onWrite = undefined;
    assertEquals(b.store.signin.state, "ok");
    assertEquals((await b.run("ports")).verdict, "ok");
  }));

Deno.test("a stored state that is not clear blocks", () =>
  Bench.with(async (b) => {
    for (const bad of [{}, { state: "fine" }, { state: "ok" }]) {
      b.store.signin = bad;
      assertMatch(await b.fails("ports"), /not clear.*signInClear/);
    }
    assertEquals(b.unit.bytes, 0);
    const wrong = { approved: "yes" } as unknown as { approved: "clear" };
    await assertRejects(() => model.methods.signInClear.execute(wrong, b.ctx));
  }));

Deno.test("2FA: the code is behind the password, and no secret means no sign-in", () =>
  Bench.with(async (b) => {
    b.unit.routes["GET /api/2fa/is_enabled"] = ok({ enabled: true });
    assertMatch(await b.fails("ports"), /No sign-in was sent/);
    assertEquals([b.logins, b.writes.length], [0, 0]);
    b.args.totpSecret = RFC_SEED;
    const codes = [await totp(RFC_SEED, Date.now())];
    await b.run("ports");
    codes.push(await totp(RFC_SEED, Date.now()));
    const sent = new URLSearchParams(
      b.unit.requests.find((r) => r.path.endsWith("login"))!.body,
    ).get("passwd");
    assert(codes.map((c) => PASSWORD + c).includes(sent!));
    b.args.password = "x".repeat(58); // 64 with the code: too long
    assertMatch(await b.fails("ports"), /does not have the form/);
    b.args.password = PASSWORD;
    b.args.totpSecret = "not base32!";
    assertMatch(await b.fails("ports"), /not a base32 secret/);
    b.unit.routes["GET /api/2fa/is_enabled"] = ok({ enabled: "no" });
    assertMatch(await b.fails("ports"), /twoFactor: shape/);
    assertEquals(b.logins, 1);
  }));

Deno.test("TOTP: the values of RFC 6238, last six digits", async () => {
  // deno-fmt-ignore
  for (const [s, code] of [[59, "287082"], [1111111109, "081804"], [1111111111, "050471"], [1234567890, "005924"], [2000000000, "279037"], [20000000000, "353130"]] as const) {
    assertEquals(await totp(RFC_SEED, s * 1000), code);
  }
});

Deno.test("another model: only the model is stored, and nothing more is read", () =>
  Bench.with(async (b) => {
    const version = "GET /api/upgrade/version";
    b.unit.routes[version] = ok({ version: "V9.9.9", model: "RM1" });
    for (const kind of ["status", "ports", "media"] as const) {
      b.unit.requests = [];
      assertMatch(await b.fails(kind), /not an RM4PE/);
      assertEquals(b.unit.asked.slice(1), [
        LOGIN,
        version,
        "POST /api/auth/logout",
      ]);
      const r = b.store[kind];
      assertEquals([r.model, r.verdict], ["RM1", "other-model"]);
      assertFalse(JSON.stringify(r).includes("V9.9.9"));
    }
    b.unit.routes[version] = { status: 500, raw: "" };
    assertMatch(await b.fails("status"), /no clear model/);
    assertEquals(b.store.status.verdict, "model-unknown");
  }));

const PART_OF: Record<string, string> = {
  info: "load",
  hostname: "hostname",
  time: "time",
  network: "network",
  otg: "otg",
  hid: "activePortInput",
  streamer: "video",
  atx: "atx",
  fingerbot: "fingerbot",
  cloud: "cloud",
  tailscale: "tailscale",
  zerotier: "zerotier",
  netbird: "netbird",
};
const badReplies: [Reply, string][] = [
  [ok({}), "shape"],
  [ok(null), "shape"],
  [ok([]), "shape"],
  [{ json: [] }, "shape"],
  [{ json: { ok: false, result: {} } }, "not-ok"],
  [{ raw: "<html>owner-planted@example.com" }, "not-json"],
  [{ raw: "" }, "not-json"],
  ...[401, 403, 404, 500, 502].map((status): [Reply, string] => [
    { status, json: { ok: true, result: {} } },
    `http-${status}`,
  ]),
];

Deno.test("a bad answer makes its part unavailable and the verdict incomplete", () =>
  Bench.with(async (b) => {
    b.args.fingerbotExpected = true;
    for (const [reply, reason] of badReplies) {
      for (const route of Object.keys(PART_OF)) {
        const [m, p] = ROUTES[route as keyof typeof ROUTES];
        b.unit.routes[`${m} ${p}`] = reply;
      }
      const r = await b.run("status");
      assertEquals(r.verdict, "incomplete");
      for (const part of Object.values(PART_OF)) {
        assertEquals(r.parts[part], {
          state: "unavailable",
          reason,
          value: null,
        }, part);
      }
    }
    // One bad part alone is enough.
    for (const [route, part] of Object.entries(PART_OF)) {
      b.unit.routes = goodRoutes();
      const [m, p] = ROUTES[route as keyof typeof ROUTES];
      b.unit.routes[`${m} ${p}`] = refused;
      const r = await b.run("status");
      assertEquals(r.verdict, "incomplete", part);
      const down = Object.entries(r.parts).filter(([, v]) =>
        (v as Any).state !== "read"
      );
      assertEquals(down.map(([k]) => k), [part]);
    }
  }));

Deno.test("each used field: a missing one and one of another type are refused", () =>
  Bench.with(async (b) => {
    b.args.fingerbotExpected = true;
    // Each path that is used, per route.
    const used: Record<string, string[]> = {
      // deno-fmt-ignore
      info: ["system.kvmd.version", "health.cpu.percent", "health.mem.percent", "health.temp.cpu", "extras.webterm.enabled", "extras.webterm.started"],
      hostname: ["hostname"],
      network: ["config.is_dhcp", "config.ip_address", "config.state"],
      // deno-fmt-ignore
      otg: ["start_cdrom", "start_flash", "enable_mic", "enable_camera", "enable_mtp", "applying"],
      hid: ["keyboard.online", "mouse.online"],
      streamer: ["streamer"],
      atx: ["enabled", "busy", "power"],
      fingerbot: ["battery"],
      cloud: ["enabled", "result"],
      tailscale: ["running"],
      zerotier: ["enabled", "process_running"],
      netbird: ["running", "connected", "success"],
      // deno-fmt-ignore
      switch: ["model.ports", "summary.active_port", "video.links", "usb_otg.links"],
      // deno-fmt-ignore
      msd: ["enabled", "online", "busy", "drive.image", "drive.connected", "drive.cdrom", "drive.rw", "drive", "drive_partition", "drive_partition.connected", "drive_partition.rw", "storage", "storage.images", "storage.parts", "storage.downloading", "storage.uploading"],
    };
    // One run tests one path of each status route at the same time.
    const change = (route: string, path: string, wrong: boolean) => {
      const [m, p] = ROUTES[route as keyof typeof ROUTES];
      const copy = structuredClone((goodRoutes()[`${m} ${p}`] as Any).json);
      const keys = path.split(".");
      const last = keys.pop()!;
      let at = copy.result;
      for (const k of keys) at = at[k];
      // A transfer that runs is an object, so another type is wrong there.
      if (wrong) at[last] = /loading$/.test(last) ? 5 : { planted: PASSWORD };
      else delete at[last];
      b.unit.routes[`${m} ${p}`] = { json: copy };
    };
    for (const wrong of [false, true]) {
      for (let i = 0; i < 6; i++) {
        b.unit.routes = goodRoutes();
        const changed = Object.entries(used).filter(([r, paths]) =>
          PART_OF[r] && paths[i]
        );
        for (const [route, paths] of changed) change(route, paths[i], wrong);
        const { parts } = await b.run("status");
        for (const [route, paths] of changed) {
          assertEquals(
            parts[PART_OF[route]].reason,
            "shape",
            `${route} ${paths[i]} ${wrong}`,
          );
        }
      }
      for (const [route, kind] of [["switch", "ports"], ["msd", "media"]]) {
        for (const path of used[route]) {
          change(route, path, wrong);
          const r = await b.run(kind as Kind);
          assertEquals([r.verdict, r.reason], ["incomplete", "shape"], path);
        }
      }
    }
  }));

Deno.test("status: a no that can mean could not look is null, never false", () =>
  Bench.with(async (b) => {
    const change = (route: string, f: (r: Any) => void) => {
      const r = structuredClone((goodRoutes()[route] as Any).json.result);
      f(r);
      b.unit.routes[route] = ok(r);
    };
    const all = async (on: boolean) => {
      change("GET /api/info", (r) => {
        r.extras.webterm.enabled = r.extras.webterm.started = on;
      });
      change("GET /api/system/get_network_config", (r) => {
        r.config.is_dhcp = on;
      });
      b.unit.routes["GET /api/atx"] = ok({
        enabled: on,
        busy: false,
        power: "off",
      });
      const [m, p] = ROUTES.cloud;
      change(`${m} ${p}`, (r) => r.result = on ? "success" : "failed");
      b.unit.routes["GET /api/tailscale/status"] = ok({ running: on });
      b.unit.routes["GET /api/zerotier/status"] = ok({
        enabled: on,
        process_running: on,
      });
      change("GET /api/netbird/get_info", (r) => {
        r.running = on;
        r.connected = on;
      });
      const { verdict, parts: p2 } = await b.run("status");
      const v = (k: string) => p2[k].value;
      return [
        verdict,
        v("load").webTerminalServiceEnabled,
        v("load").webTerminalServiceStarted,
        v("network").dhcp,
        v("cloud").deviceReportsBound,
        v("tailscale").running,
        v("zerotier").enabled,
        v("zerotier").running,
        v("atx").enabled,
        v("atx").busy,
        v("atx").power,
        v("netbird").running,
        v("netbird").connected,
      ];
    };
    const t = true, n = null;
    assertEquals(await all(true), [
      ...["ok", t, t, t, t, t, t, t, t, false, "off", t, t],
    ]);
    assertEquals(await all(false), [
      ...["ok", n, n, n, n, n, n, n, n, n, "unknown", n, n],
    ]);
    // NetBird runs, and a missing field became connected false in the unit.
    change("GET /api/netbird/get_info", (r) => {
      r.running = true;
      r.connected = false;
    });
    assertEquals((await b.run("status")).parts.netbird.value, {
      running: true,
      connected: null,
    });
  }));

Deno.test("values out of range are refused", () =>
  Bench.with(async (b) => {
    const sw = (goodRoutes()["GET /api/switch"] as Any).json.result;
    for (
      const change of [
        { summary: { active_port: 4 } },
        { summary: { active_port: 0.5 } },
        { video: { links: [true, true, true] } },
        { model: { ports: [{}] } },
      ]
    ) {
      b.unit.routes["GET /api/switch"] = ok({ ...sw, ...change });
      const r = await b.run("ports");
      assertEquals([r.verdict, r.activePort, r.ports], [
        "incomplete",
        null,
        null,
      ]);
    }
    b.unit.routes["GET /api/switch"] = ok({
      ...sw,
      summary: { active_port: -1 },
    });
    assertEquals((await b.run("ports")).activePort, null);
    const msd = (goodRoutes()["GET /api/msd"] as Any).json.result;
    for (const name of ["a\nb.iso", "\u202egnp.iso", "x".repeat(256)]) {
      b.unit.routes["GET /api/msd"] = ok({
        ...msd,
        storage: {
          ...msd.storage,
          images: { [name]: { complete: true, size: 1 } },
        },
      });
      const r = await b.run("media");
      assertEquals([r.verdict, r.images], ["incomplete", null]);
    }
  }));

Deno.test("an incomplete read stores its record and fails the run", () =>
  Bench.with(async (b) => {
    b.unit.routes["GET /api/hid"] = { status: 500, raw: PASSWORD };
    b.unit.routes["GET /api/system/time"] = ok({});
    assertEquals(
      await b.fails("status"),
      "Read incomplete: time (shape), activePortInput (http-500). The record is stored",
    );
    assertEquals(b.store.status.parts.load.state, "read");
    b.unit.routes["GET /api/switch"] = refused;
    assertMatch(await b.fails("ports"), /^Read incomplete: http-403\. /);
    b.unit.routes["GET /api/msd"] = refused;
    assertMatch(await b.fails("media"), /^Read incomplete: http-403\. /);
    assertEquals(b.store.signin.state, "ok");
  }));

Deno.test("answers with status 200 that mean: could not read", () =>
  Bench.with(async (b) => {
    // The published source sends these when its own look failed.
    const cases: [string, string, unknown][] = [
      ["GET /api/netbird/get_info", "netbird", {
        running: true,
        netbird_ip: "",
        connected: false,
        success: false,
        err_msg: "planted-net",
      }],
      ["GET /api/system/get_network_config", "network", {
        success: true,
        config: { is_dhcp: false, ip_address: "", state: "online" },
      }],
      ["GET /api/system/get_network_config", "network", {
        success: true,
        config: { is_dhcp: false, ip_address: "192.0.2.20", state: "" },
      }],
      ["GET /api/system/get_hostname", "hostname", { hostname: "" }],
    ];
    const info = (goodRoutes()["GET /api/info"] as Any).json.result;
    const health = info.health;
    for (
      const bad of [
        { ...health, cpu: { percent: null } },
        { ...health, mem: { percent: null, total: null, available: null } },
        { ...health, temp: { cpu: null } },
      ]
    ) cases.push(["GET /api/info", "load", { ...info, health: bad }]);
    for (const [route, part, result] of cases) {
      b.unit.routes = goodRoutes();
      b.unit.routes[route] = ok(result);
      const r = await b.run("status");
      assertEquals([r.verdict, r.parts[part].reason], ["incomplete", "shape"]);
    }
  }));

Deno.test("media: off is incomplete, the storage drive is apart, transfers", () =>
  Bench.with(async (b) => {
    const route = "GET /api/msd";
    const good = (goodRoutes()[route] as Any).json.result;
    const off = {
      enabled: false,
      online: false,
      busy: false,
      drive: null,
      storage: null,
    };
    // A writable drive is connected, and then virtual media is switched off:
    // the unit hides the drive and does not take it away.
    b.unit.routes[route] = ok({
      ...good,
      drive_partition: { image: null, connected: true, cdrom: false, rw: true },
    });
    assertEquals((await b.run("media")).storageDrive.connected, true);
    for (const more of [{}, { drive_partition: null, available_devices: {} }]) {
      b.unit.routes[route] = ok({ ...off, ...more });
      const r = await b.run("media");
      assertEquals([r.verdict, r.enabled, r.drive, r.storageDrive, r.images], [
        "incomplete",
        false,
        null,
        null,
        null,
      ]);
      assertMatch(r.reason, /does not say if a drive is still connected/);
    }
    b.unit.routes[route] = ok({ ...off, enabled: true });
    assertEquals((await b.run("media")).verdict, "incomplete");
    b.unit.routes[route] = ok({ ...good, enabled: false });
    assertEquals((await b.run("media")).verdict, "incomplete");
    b.unit.routes[route] = ok({
      ...good,
      drive: { ...good.drive, image: null, connected: false },
      drive_partition: { image: null, connected: true, cdrom: false, rw: true },
    });
    let r = await b.run("media");
    assertEquals(r.drive.mounted, false);
    assertEquals(r.storageDrive, { connected: true, writable: true });
    b.unit.routes[route] = ok({ ...good, drive_partition: null });
    r = await b.run("media");
    assertEquals([r.verdict, r.storageDrive, r.drive.mounted], [
      "incomplete",
      null,
      true,
    ]);
    assertMatch(r.reason, /storage drive is unknown/);
    for (const key of ["downloading", "uploading"]) {
      b.unit.routes[route] = ok({
        ...good,
        storage: { ...good.storage, [key]: { size: 5, written: 1 } },
      });
      assertEquals((await b.run("media")).transferring, true);
    }
  }));

Deno.test("after each kind of end, no connection and no timer is left", {
  sanitizeOps: true,
  sanitizeResources: true,
}, () =>
  Bench.with(async (b) => {
    b.limits = { ...LIMITS, requestMs: 200, signOutMs: 200 };
    await b.run("status");
    b.unit.routes["GET /api/hid"] = () => {};
    b.unit.routes["GET /api/atx"] = (s) => void s.destroy();
    b.unit.routes["POST /api/auth/logout"] = () => {};
    await b.run("status");
    b.unit.routes[LOGIN] = () => {};
    await b.fails("status");
    // Last with the real limits: a timer that is left would still run here.
    await b.clear();
    b.limits = LIMITS;
    b.unit.routes = goodRoutes();
    await b.run("status");
    for (let i = 0; b.unit.open > 0 && i < 50; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assertEquals(b.unit.open, 0);
  }));

Deno.test("the connection goes to the checked address after the DNS answer changed", async () => {
  const first = await MockUnit.start(certs.factory);
  const second = await MockUnit.start(certs.factory, first.port, "::1");
  try {
    const b = new Bench(first);
    const answers = [["127.0.0.1"], ["::1"]];
    let n = 0;
    const lookup = () => Promise.resolve(answers[Math.min(n++, 1)]);
    await readUnit("ports", b.ctx, { limits: LIMITS, lookup });
    // Both servers have the right certificate, so only the address decides.
    assertEquals([first.requests.length, second.bytes, n], [5, 0, 1]);
    await readUnit("ports", b.ctx, { limits: LIMITS, lookup });
    assertEquals([first.requests.length, second.requests.length], [5, 5]);
  } finally {
    await first.stop();
    await second.stop();
  }
});

Deno.test("Fingerbot: expected and read, expected and failed", () =>
  Bench.with(async (b) => {
    b.args.fingerbotExpected = true;
    const r = await b.run("status");
    assertEquals([r.verdict, r.parts.fingerbot.value], [
      "ok",
      { batteryPercent: 88 },
    ]);
    b.unit.routes["GET /api/fingerbot/battery"] = { status: 502, json: {} };
    assertEquals((await b.run("status")).verdict, "incomplete");
  }));

Deno.test("ATX and video with other states", () =>
  Bench.with(async (b) => {
    b.unit.routes["GET /api/atx"] = ok({
      enabled: true,
      busy: false,
      power: "on",
    });
    b.unit.routes["GET /api/streamer"] = ok({
      streamer: { source: { online: true } },
    });
    const { parts } = await b.run("status");
    assertEquals(parts.atx.value.power, "on");
    assertEquals(parts.video.value, {
      stream: "running",
      streamerSaysOnline: true,
    });
  }));

Deno.test("sign-out: a refused or silent one gives a warning and ends in time", () =>
  Bench.with(async (b) => {
    b.limits = { ...LIMITS, signOutMs: 300 };
    const no: Reply = { json: { ok: false, result: {} } };
    for (const reply of [refused, no, { raw: "" }, (() => {}) as Reply]) {
      b.unit.routes["POST /api/auth/logout"] = reply;
      b.logs = [];
      const t = performance.now();
      const r = await b.run("ports");
      assertEquals([r.signOut, r.verdict], ["failed", "ok"]);
      assert(performance.now() - t < 2000);
      assertMatch(b.logs.join(), /sign-out failed/);
    }
    assertEquals(LIMITS.signOutMs, 5000);
    assertEquals([LIMITS.requestMs, LIMITS.runMs, LIMITS.bytes], [
      10_000,
      60_000,
      1_048_576,
    ]);
  }));

Deno.test("the run limit ends a slow run, and the sign-out is still tried", () =>
  Bench.with(async (b) => {
    b.limits = { ...LIMITS, runMs: 600 };
    b.unit.routes["GET /api/hid"] = () => {};
    const t = performance.now();
    const r = await b.run("status");
    assert(performance.now() - t < 2500);
    assertEquals(r.parts.activePortInput.reason, "timeout");
    assertEquals(r.parts.netbird.reason, "timeout");
    assertEquals([r.verdict, r.signOut], ["incomplete", "done"]);
    assertFalse(b.unit.asked.includes("GET /api/atx"));
  }));

Deno.test("cancel: no record, a sign-out, and a block only during the sign-in", () =>
  Bench.with(async (b) => {
    let stop = new AbortController();
    b.signal = stop.signal;
    b.unit.routes["GET /api/switch"] = () => stop.abort();
    assertMatch(await b.fails("ports"), /cancelled/);
    assertEquals(b.store.ports, undefined);
    assertEquals(b.store.signin.state, "ok");
    assertEquals(b.unit.asked.at(-1), "POST /api/auth/logout");
    stop = new AbortController();
    b.signal = stop.signal;
    b.unit.routes[LOGIN] = () => stop.abort();
    assertMatch(await b.fails("ports"), /cancelled/);
    assertEquals(b.store.signin.state, "started");
    b.signal = undefined;
    assertMatch(await b.fails("ports"), /Sign-in is blocked/);
  }));

Deno.test("tls: a candidate, without a password and without a request", () =>
  Bench.with(async (b) => {
    b.args = { host: "kvm.example.com", port: b.unit.port };
    const r = await b.tls();
    assertMatch(r.statement, /candidate, not a proof/);
    assertMatch(r.statement, /direct cable or on the unit's own console/);
    assertEquals([r.matchesSetting, r.expired, r.subject], [
      null,
      true,
      "localhost",
    ]);
    b.args.fingerprint = certs.factory.fingerprint;
    assertEquals((await b.tls()).matchesSetting, true);
    b.args.fingerprint = certs.other.fingerprint;
    assertEquals((await b.tls()).matchesSetting, false);
    assertEquals([b.unit.bytes, b.store.signin], [0, undefined]);
    assertEquals([r.names, r.namesTruncated], [[], false]);
  }, certs.factory));

Deno.test("tls: the record says that the names were cut", () =>
  Bench.with(async (b) => {
    b.args = { host: "kvm.example.com", port: b.unit.port };
    const r = await b.tls();
    assertEquals([r.names.length, r.namesTruncated], [20, true]);
  }, certs.many));

Deno.test("the README says how to prove the first fingerprint, and the limits", async () => {
  const url = new URL("./README.md", import.meta.url);
  const text = (await Deno.readTextFile(url)).replace(/[\s*]+/g, " ");
  for (
    const words of [
      "It is a candidate, not a proof",
      "Before you store a password , compare it over a direct cable",
      "over the same network or web page is no second path",
      "Use one definition for each unit",
      "signInClear --input approved=clear",
      "Password and secret in one vault are one factor",
      "The unit has no read-only user",
      "`streamerSaysOnline` is no proof of a picture",
      "also has a public address, IPv6 too",
      "tried on one real unit with firmware V1.10.5 only",
      "switchClear --input approved=clear",
      "it cannot see a switch that waits inside the unit",
      "also with virtual media switched off",
    ]
  ) assert(text.includes(words), words);
});

Deno.test("password and TOTP secret are marked sensitive", () => {
  const shape = model.globalArguments.shape;
  for (const s of [shape.password, shape.totpSecret]) {
    assertEquals((s.unwrap().meta() as Any).sensitive, true);
  }
  assertFalse("kind" in model.methods.status);
});
