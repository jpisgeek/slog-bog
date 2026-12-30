// A stand-in for the unit on the loopback address, for the tests and for the
// trial in real Swamp. It counts each byte that arrives after the TLS
// handshake. Certificates are made for each run; no key is in the repository.
import * as tls from "node:tls";

export interface Pair {
  cert: string;
  key: string;
  fingerprint: string;
}
export interface Certs {
  ca: string;
  good: Pair;
  other: Pair;
  expired: Pair;
  factory: Pair;
  /** Has 21 names. */
  many: Pair;
}

export async function makeCerts(): Promise<Certs> {
  const dir = await Deno.makeTempDir();
  const ssl = async (...args: string[]) => {
    const r = await new Deno.Command("openssl", { args, cwd: dir }).output();
    if (!r.success) throw new Error(new TextDecoder().decode(r.stderr));
    return new TextDecoder().decode(r.stdout);
  };
  const read = (n: string) => Deno.readTextFile(`${dir}/${n}`);
  const curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"];
  const self = async (name: string, cn: string, extra: string[]) => {
    // deno-fmt-ignore
    await ssl("req", "-x509", ...curve, "-nodes", "-keyout", `${name}.key`,
      "-out", `${name}.pem`, "-subj", `/CN=${cn}`, ...extra);
  };
  const pair = async (name: string): Promise<Pair> => ({
    cert: await read(`${name}.pem`),
    key: await read(`${name}.key`),
    fingerprint: (await ssl(
      "x509",
      "-in",
      `${name}.pem`,
      "-noout",
      "-fingerprint",
      "-sha256",
    )).split("=")[1].trim(),
  });
  try {
    await self("ca", "Test CA", ["-days", "30"]);
    for (const [name, days] of [["good", "30"], ["expired", "-1"]]) {
      await Deno.writeTextFile(
        `${dir}/ext`,
        "subjectAltName=DNS:kvm.example.com",
      );
      // deno-fmt-ignore
      await ssl("req", "-new", ...curve, "-nodes", "-keyout", `${name}.key`,
        "-out", `${name}.csr`, "-subj", `/CN=${name}`);
      const dates = days === "30" ? ["-days", "30"] : [
        "-not_before",
        "20200101000000Z",
        "-not_after",
        "20210101000000Z",
      ];
      // deno-fmt-ignore
      await ssl("x509", "-req", "-in", `${name}.csr`, "-CA", "ca.pem", "-CAkey",
        "ca.key", "-CAcreateserial", "-extfile", "ext", "-out", `${name}.pem`,
        ...dates);
    }
    await self("other", "localhost", ["-days", "30"]);
    const names = Array.from({ length: 21 }, (_, i) => `DNS:n${i}.example.com`);
    await self("many", "localhost", [
      "-addext",
      `subjectAltName=${names.join(",")}`,
    ]);
    await self("factory", "localhost", [
      "-not_before",
      "19700101000000Z",
      "-not_after",
      "19791230000000Z",
    ]);
    return {
      ca: await read("ca.pem"),
      good: await pair("good"),
      other: await pair("other"),
      expired: await pair("expired"),
      factory: await pair("factory"),
      many: await pair("many"),
    };
  } finally {
    await Deno.remove(dir, { recursive: true });
  }
}

export interface Request {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
}
/** An answer, or a function that writes to the socket itself. */
export type Reply =
  | { status?: number; json?: unknown; raw?: string }
  | ((socket: tls.TLSSocket) => void);

export const TOKEN = "ab".repeat(32);
export const PASSWORD = "Planted-Pass-7731";
/** Planted values that must never reach a record, a log or an error. */
export const PRIVATE = [
  PASSWORD,
  TOKEN,
  "SERIAL-PLANTED",
  "02:00:5e:00:53:01",
  "owner-planted@example.com",
  "planteduser",
  "198.51.100.77",
  "planted-net",
];

export const ok = (result: unknown): Reply => ({ json: { ok: true, result } });

/** Answers with the shapes of the captures and of the published source. */
export function goodRoutes(): Record<string, Reply> {
  const drive = { cdrom: true, connected: true, rw: false };
  return {
    "GET /api/2fa/is_enabled": ok({ enabled: false }),
    "POST /api/auth/login": ok({ token: TOKEN, failed_since_last_success: 0 }),
    "POST /api/auth/logout": ok({}),
    "GET /api/upgrade/version": ok({ version: "V1.10.5", model: "RM4PE" }),
    "GET /api/info": ok({
      extras: { webterm: { enabled: true, started: true } },
      health: {
        cpu: { percent: 11 },
        mem: { available: 838062080, percent: 18.9, total: 1034002432 },
        temp: { cpu: 37.23 },
      },
      system: {
        kvmd: { version: "4.82" },
        platform: { serial: "SERIAL-PLANTED" },
      },
    }),
    "GET /api/system/get_hostname": ok({ success: true, hostname: "kvm" }),
    "GET /api/system/time": () => {},
    "GET /api/system/get_network_config": ok({
      success: true,
      config: {
        is_dhcp: true,
        ip_address: "192.0.2.20",
        state: "online",
        mac_address: "02:00:5e:00:53:01",
      },
    }),
    "GET /api/system/otg_functions?wait_ready=false": ok({
      start_cdrom: true,
      start_flash: false,
      enable_mic: false,
      enable_camera: false,
      enable_mtp: false,
      applying: false,
      ready: true,
      apply_error: null,
    }),
    "GET /api/switch": ok({
      model: { ports: [{}, {}, {}, {}] },
      summary: { active_port: 1, active_id: "1.2", synced: true },
      video: { links: [true, true, false, false] },
      usb_otg: { links: [true, true, false, true] },
      usb_host: false,
    }),
    "GET /api/hid": ok({
      busy: false,
      online: true,
      keyboard: { online: true },
      mouse: { online: false },
    }),
    "GET /api/streamer": ok({ streamer: null }),
    "GET /api/atx": ok({
      enabled: false,
      busy: false,
      power: "off",
      leds: { hdd: false, power: false },
    }),
    "GET /api/msd": ok({
      enabled: true,
      online: true,
      busy: false,
      drive: { ...drive, image: { name: "rescue.iso", size: 700 } },
      drive_partition: {
        image: null,
        connected: false,
        cdrom: false,
        rw: true,
      },
      storage: {
        images: {
          "rescue.iso": { complete: true, size: 700 },
          "half.iso": { complete: false, size: 9 },
        },
        parts: { "": { free: 1000, size: 2000, writable: true } },
        downloading: null,
        uploading: null,
      },
    }),
    "GET /api/fingerbot/battery": ok({ battery: 88 }),
    "GET /api/astrowarp/status": ok({
      result: "success",
      enabled: false,
      status: {
        bindtime: "1",
        email: "owner-planted@example.com",
        username: "planteduser",
      },
    }),
    "GET /api/tailscale/status": ok({ running: false }),
    "GET /api/zerotier/status": ok({
      enabled: true,
      process_running: true,
      name: "planted-net",
      ips: "198.51.100.77",
    }),
    "GET /api/netbird/get_info": ok({
      running: true,
      connected: false,
      netbird_ip: "198.51.100.77",
      success: true,
      err_msg: "",
    }),
  };
}

export class MockUnit {
  bytes = 0;
  requests: Request[] = [];
  routes = goodRoutes();
  port = 0;
  readonly #server: tls.Server;
  readonly #sockets = new Set<tls.TLSSocket>();

  constructor(pair: Pair) {
    this.#server = tls.createServer({ cert: pair.cert, key: pair.key });
    this.#server.on("tlsClientError", () => {});
    this.#server.on("secureConnection", (socket: tls.TLSSocket) => {
      this.#sockets.add(socket);
      socket.on("close", () => this.#sockets.delete(socket));
      socket.on("error", () => {});
      let text = "", served = false;
      socket.on("data", (d: Uint8Array) => {
        this.bytes += d.length;
        text += new TextDecoder().decode(d);
        const split = text.indexOf("\r\n\r\n");
        if (served || split < 0) return;
        const [line, ...rest] = text.slice(0, split).split("\r\n");
        const headers = Object.fromEntries(rest.map((h) => {
          const at = h.indexOf(":");
          return [h.slice(0, at).toLowerCase(), h.slice(at + 1).trim()];
        }));
        const body = text.slice(split + 4);
        if (body.length < Number(headers["content-length"] ?? 0)) return;
        served = true;
        const [method, path] = line.split(" ");
        this.requests.push({ method, path, headers, body });
        this.#answer(`${method} ${path}`, socket);
      });
    });
  }

  /** The connections that are still open. */
  get open(): number {
    return this.#sockets.size;
  }

  static async start(
    pair: Pair,
    port = 0,
    host = "127.0.0.1",
  ): Promise<MockUnit> {
    const unit = new MockUnit(pair);
    await new Promise<void>((resolve) =>
      unit.#server.listen(port, host, () => resolve())
    );
    unit.port = (unit.#server.address() as { port: number }).port;
    return unit;
  }

  async stop(): Promise<void> {
    for (const s of this.#sockets) s.destroy();
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }

  /** The routes that were asked for, in order. */
  get asked(): string[] {
    return this.requests.map((r) => `${r.method} ${r.path}`);
  }

  #answer(route: string, socket: tls.TLSSocket): void {
    let reply = this.routes[route] ??
      { status: 404, json: { ok: false, result: {} } };
    if (route === "GET /api/system/time" && typeof reply === "function") {
      const time = Math.floor(Date.now() / 1000) - 5;
      reply = ok({ time, time_zone: 0, timezone_name: "Etc/UTC" });
    }
    if (typeof reply === "function") return reply(socket);
    const body = reply.raw ?? JSON.stringify(reply.json);
    socket.end(
      `HTTP/1.1 ${
        reply.status ?? 200
      } X\r\ncontent-type: application/json\r\n` +
        `content-length: ${new TextEncoder().encode(body).length}\r\n` +
        `connection: close\r\n\r\n${body}`,
    );
  }
}
