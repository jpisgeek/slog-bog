import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1.0.19";
import {
  CancelledError,
  Clock,
  isPrivateAddress,
  LIMITS,
  namesOf,
  readCertificate,
  resolveTarget,
  send,
  type Trust,
  UnitError,
} from "./transport.ts";
import {
  makeCerts,
  MockUnit,
  type Pair,
  type Reply,
} from "./mock_unit_test.ts";

const certs = await makeCerts();
const ask = { method: "GET", path: "/api/2fa/is_enabled", where: "t" } as const;

async function once(
  pair: Pair,
  host: string,
  trust: Trust,
  opts: { reply?: Reply; ms?: number; bytes?: number; parent?: AbortSignal } =
    {},
) {
  const unit = await MockUnit.start(pair);
  if (opts.reply) unit.routes["GET /api/2fa/is_enabled"] = opts.reply;
  const clock = new Clock(opts.ms ?? 5000, opts.parent);
  try {
    const target = { host, address: "127.0.0.1", port: unit.port };
    const buffer = new Uint8Array(opts.bytes ?? LIMITS.bytes);
    try {
      const answer = await send(target, trust, ask, buffer, clock);
      return { status: answer.status, text: answer.text, bytes: unit.bytes };
    } catch (e) {
      if (e instanceof CancelledError) {
        return { problem: "cancelled", bytes: unit.bytes };
      }
      assert(e instanceof UnitError, String(e));
      return { problem: e.problem, bytes: unit.bytes };
    }
  } finally {
    clock.stop();
    await unit.stop();
  }
}
const pin = (p: Pair): Trust => ({ mode: "pin", fingerprint: p.fingerprint });
const verify: Trust = { mode: "verify", ca: certs.ca };
const NAME = "kvm.example.com";

Deno.test("pin: the right fingerprint is served, also for a certificate like the factory one", async () => {
  for (const p of [certs.good, certs.factory, certs.expired]) {
    assertEquals((await once(p, NAME, pin(p))).status, 200);
  }
  assertEquals(
    (await once(certs.factory, "127.0.0.1", pin(certs.factory))).status,
    200,
  );
});

Deno.test("pin: another certificate gets 0 bytes", async () => {
  assertEquals(await once(certs.other, NAME, pin(certs.factory)), {
    problem: "certificate",
    bytes: 0,
  });
  assertEquals(
    await once(certs.other, NAME, { mode: "pin", fingerprint: "" }),
    { problem: "certificate", bytes: 0 },
  );
});

Deno.test("verify: a valid certificate is served; each bad one gets 0 bytes", async () => {
  assertEquals((await once(certs.good, NAME, verify)).status, 200);
  const refused = { problem: "certificate", bytes: 0 };
  assertEquals(await once(certs.good, "x.example.com", verify), refused);
  assertEquals(await once(certs.good, NAME, { mode: "verify" }), refused);
  assertEquals(await once(certs.expired, NAME, verify), refused);
  assertEquals(await once(certs.factory, NAME, verify), refused);
});

Deno.test("each request checks the certificate again", async () => {
  const first = await MockUnit.start(certs.factory);
  const port = first.port;
  const target = { host: NAME, address: "127.0.0.1", port };
  const clock = new Clock(5000);
  const buffer = new Uint8Array(1000);
  await send(target, pin(certs.factory), ask, buffer, clock);
  await first.stop();
  const second = await MockUnit.start(certs.other, port);
  await assertRejects(
    () => send(target, pin(certs.factory), ask, buffer, clock),
    UnitError,
  );
  assertEquals(second.bytes, 0);
  clock.stop();
  await second.stop();
});

Deno.test("limits: slow, endless, large, cut and redirected answers", async () => {
  const head = "HTTP/1.1 200 X\r\nconnection: close\r\n";
  const drip: Reply = (s) => {
    s.write(`${head}\r\n`);
    const t = setInterval(() => s.write(" "), 20);
    s.on("close", () => clearInterval(t));
  };
  const flood: Reply = (s) => {
    s.write(`${head}\r\n`);
    const more = () => {
      while (!s.destroyed && s.write("x".repeat(65536)));
      if (!s.destroyed) s.once("drain", more);
    };
    more();
  };
  const trust = pin(certs.good);
  const run = (reply: Reply, more = {}) =>
    once(certs.good, NAME, trust, { reply, ...more });
  const started = performance.now();
  assertEquals((await run(() => {}, { ms: 300 })).problem, "timeout");
  assertEquals((await run(drip, { ms: 300 })).problem, "timeout");
  assert(performance.now() - started < 3000);
  assertEquals((await run(flood)).problem, "too-large");
  assertEquals(
    (await run({ raw: "x".repeat(101) }, { bytes: 100 })).problem,
    "too-large",
  );
  assertEquals(
    (await run({ raw: "x".repeat(100) }, { bytes: 100 })).status,
    200,
  );
  assertEquals(
    (await run((s) => {
      s.end(`${head}content-length: 50\r\n\r\nshort`);
    })).problem,
    "network",
  );
  assertEquals((await run((s) => void s.destroy())).problem, "network");
  const moved = await run((s) => {
    s.end("HTTP/1.1 302 X\r\nlocation: /api/x\r\ncontent-length: 0\r\n\r\n");
  });
  assertEquals(moved.status, 302);
});

Deno.test("headers: endless, dripped, informational first, two answers", async () => {
  const trust = pin(certs.good);
  const run = (reply: Reply, more = {}) =>
    once(certs.good, NAME, trust, { reply, ...more });
  let sent = 0;
  const endless: Reply = (s) => {
    s.write("HTTP/1.1 200 X\r\n");
    const more = () => {
      let go = true;
      while (go && !s.destroyed && sent < 64 * 1048576) {
        const line = `x-a${sent}: ${"y".repeat(60000)}\r\n`;
        sent += line.length;
        go = s.write(line);
      }
      if (!s.destroyed) s.once("drain", more);
    };
    more();
  };
  const r = await run(endless, { ms: 2000 });
  assert(["network", "too-large"].includes(r.problem ?? ""), r.problem);
  assert(sent < 16 * 1048576, `the server could send ${sent} bytes`);
  const drip: Reply = (s) => {
    s.write("HTTP/1.1 200 X\r\n");
    let i = 0;
    const t = setInterval(() => s.write(`x-${i++}: 1\r\n`), 10);
    s.on("close", () => clearInterval(t));
  };
  const started = performance.now();
  assertEquals((await run(drip, { ms: 300 })).problem, "timeout");
  assert(performance.now() - started < 1500);
  const one = (body: string) =>
    `HTTP/1.1 200 X\r\ncontent-length: ${body.length}\r\n\r\n${body}`;
  const early = await run((s) => {
    s.end(`HTTP/1.1 103 Early\r\nlink: x\r\n\r\n${one("real")}`);
  });
  assertEquals([early.status, early.text], [200, "real"]);
  const only = await run((s) => {
    s.write("HTTP/1.1 103 Early\r\n\r\n");
  }, { ms: 300 });
  assertEquals(only.problem, "timeout");
  const two = await run((s) => {
    s.end(one("first") + one("second"));
  });
  // Refused, or the first one if it was whole before the second came.
  assert(two.problem === "network" || two.text === "first", two.problem);
});

Deno.test("a cancel ends the request and is not called a timeout", async () => {
  const stop = new AbortController();
  setTimeout(() => stop.abort(), 100);
  const r = await once(certs.good, NAME, pin(certs.good), {
    reply: () => {},
    parent: stop.signal,
  });
  assertEquals(r.problem, "cancelled");
});

Deno.test("addresses: only private and loopback", () => {
  // deno-fmt-ignore
  for (const a of ["10.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.1", "127.0.0.1", "::1", "fd00::1"]) {
    assert(isPrivateAddress(a), a);
  }
  // deno-fmt-ignore
  for (const a of ["192.0.2.1", "172.15.0.1", "172.32.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "8.8.8.8", "::", "fe80::1", "2001:db8::1", "::ffff:10.0.0.1", "kvm", ""]) {
    assert(!isPrivateAddress(a), a);
  }
});

Deno.test("names: public, mixed, empty and failed lookups are refused", async () => {
  const clock = new Clock(5000);
  for (const list of [["192.0.2.1"], ["10.0.0.1", "192.0.2.1"], []]) {
    await assertRejects(
      () => resolveTarget(NAME, 443, () => Promise.resolve(list), clock),
      UnitError,
      "address",
    );
  }
  await assertRejects(
    () => resolveTarget(NAME, 443, () => Promise.reject(new Error("x")), clock),
    UnitError,
    "address",
  );
  clock.stop();
  const short = new Clock(50);
  await assertRejects(
    () => resolveTarget(NAME, 443, () => new Promise(() => {}), short),
    UnitError,
    "timeout",
  );
  short.stop();
});

Deno.test("certificate names: none without a list, and a refused one is not shown", () => {
  for (const none of ["", undefined, null, 7]) {
    assertEquals(namesOf(none), { names: [], namesTruncated: false });
  }
  assertEquals(namesOf("DNS:a.example.com, DNS:b\u202e.example.com").names, [
    "DNS:a.example.com",
    "(not shown)",
  ]);
});

Deno.test("certificate names: more than 20 are cut, and the record says so", () => {
  const all = Array.from({ length: 21 }, (_, i) => `DNS:n${i}.example.com`);
  assertEquals(namesOf(all.slice(0, 20).join(", ")), {
    names: all.slice(0, 20),
    namesTruncated: false,
  });
  assertEquals(namesOf(all.join(", ")), {
    names: all.slice(0, 20),
    namesTruncated: true,
  });
});

Deno.test("a certificate without a name list has no names", async () => {
  const unit = await MockUnit.start(certs.factory);
  const clock = new Clock(5000);
  const target = { host: NAME, address: "127.0.0.1", port: unit.port };
  assertEquals((await readCertificate(target, clock)).names, []);
  clock.stop();
  await unit.stop();
});

Deno.test("the certificate is read without a request", async () => {
  const unit = await MockUnit.start(certs.good);
  const clock = new Clock(5000);
  const target = { host: NAME, address: "127.0.0.1", port: unit.port };
  const c = await readCertificate(target, clock);
  assertEquals(
    c.fingerprint,
    certs.good.fingerprint.replaceAll(":", "").toLowerCase(),
  );
  assertEquals(c.names, ["DNS:kvm.example.com"]);
  assertEquals(unit.bytes, 0);
  clock.stop();
  await unit.stop();
});
