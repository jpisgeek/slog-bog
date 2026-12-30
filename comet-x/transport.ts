/**
 * The only network code of this extension: one TLS connection for each request.
 * The certificate is checked first; the first byte goes out after that, on the
 * same socket.
 *
 * @module
 */
import { Buffer } from "node:buffer";
import { lookup as dnsLookup } from "node:dns/promises";
import * as http from "node:http";
import { isIP } from "node:net";
import * as tls from "node:tls";

/** Why a request gave no usable answer. The text never quotes the answer. */
export type Problem =
  | "address" // the name gave no address, or one that is not private
  | "certificate" // the served certificate is not the expected one
  | "network"
  | "timeout"
  | "too-large"
  | "not-json"
  | "shape" // JSON, but not the fields that we know
  | "not-ok" // the unit said ok: false
  | `http-${number}`;

/** A failure with a fixed text: a problem class and a route, nothing else. */
export class UnitError extends Error {
  /** Keeps the class of the problem beside the text. */
  constructor(readonly problem: Problem, where: string, hint = "") {
    super(`${where}: ${problem}${hint && `. ${hint}`}`);
    this.name = "UnitError";
  }
}

/** The caller stopped the run. */
export class CancelledError extends Error {
  /** A fixed text, because an abort reason can hold anything. */
  constructor() {
    super("The run was cancelled");
    this.name = "CancelledError";
  }
}

/** Time and size limits. Only the tests use other values. */
export interface Limits {
  /** One request, with its connection, in milliseconds. */
  requestMs: number;
  /** All requests of a run, without the sign-out. */
  runMs: number;
  /** The one request that switches a port. The unit answers when it is done. */
  switchMs: number;
  /** All requests of a run that switches a port, without the sign-out. */
  switchRunMs: number;
  /** The time between two looks at the active port. */
  lookMs: number;
  /** The one try to sign out. */
  signOutMs: number;
  /** The largest answer in bytes. */
  bytes: number;
}

/** The limits of a real run. */
export const LIMITS: Limits = {
  requestMs: 10_000,
  runMs: 60_000,
  switchMs: 45_000,
  switchRunMs: 90_000,
  lookMs: 1_000,
  signOutMs: 5_000,
  bytes: 1_048_576,
};

/** Looks up all addresses of a name. */
export type Lookup = (name: string) => Promise<string[]>;

/** The system's own resolver, so that a local name works too. */
export const systemLookup: Lookup = async (name) =>
  (await dnsLookup(name, { all: true })).map((a) => a.address);

/** How the unit proves its identity. There is no third way. */
export type Trust =
  | { mode: "pin"; fingerprint: string }
  | { mode: "verify"; ca?: string };

/** A unit whose address was checked. */
export interface Target {
  host: string;
  address: string;
  port: number;
}

/**
 * True for a private or a loopback address. Shared (carrier) and link-local
 * addresses are not private here. An IPv4 address in IPv6 form is refused.
 */
export function isPrivateAddress(address: string): boolean {
  const kind = isIP(address);
  if (kind === 4) {
    const [a, b] = address.split(".").map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168);
  }
  if (kind === 6) {
    return address === "::1" || /^f[cd][0-9a-f]{2}:/i.test(address);
  }
  return false;
}

/** Resolves the host one time. Each address must be private. */
export async function resolveTarget(
  host: string,
  port: number,
  lookup: Lookup,
  clock: Clock,
): Promise<Target> {
  let addresses: string[];
  if (isIP(host)) addresses = [host];
  else {
    addresses = await clock.race(
      lookup(host).catch(() => {
        throw new UnitError("address", "name lookup");
      }),
      "name lookup",
    );
  }
  if (addresses.length === 0 || !addresses.every(isPrivateAddress)) {
    throw new UnitError(
      "address",
      "name lookup",
      "Each address of the host must be private",
    );
  }
  return { host, address: addresses[0], port };
}

/** A time limit joined with the caller's cancel. Call `stop` at the end. */
export class Clock {
  readonly signal: AbortSignal;
  readonly #control = new AbortController();
  readonly #timer: ReturnType<typeof setTimeout>;
  readonly #onParent = () => this.#control.abort();
  readonly #end: number;

  /** Starts the time now. */
  constructor(ms: number, readonly parent?: AbortSignal | Clock) {
    this.signal = this.#control.signal;
    this.#end = performance.now() + ms;
    this.#timer = setTimeout(() => this.#control.abort(), ms);
    const signal = parent instanceof Clock ? parent.signal : parent;
    if (signal?.aborted) this.#control.abort();
    else signal?.addEventListener("abort", this.#onParent, { once: true });
  }

  /** Also true when a busy event loop kept the timer from firing. */
  get over(): boolean {
    return this.signal.aborted || performance.now() >= this.#end ||
      (this.parent instanceof Clock && this.parent.over);
  }

  /** The caller's cancel, not a time limit. */
  get cancelled(): boolean {
    return this.parent instanceof Clock
      ? this.parent.cancelled
      : this.parent?.aborted ?? false;
  }

  /** The error for a clock that is over. */
  error(where: string): Error {
    return this.cancelled
      ? new CancelledError()
      : new UnitError("timeout", where);
  }

  /** Waits some time. Leaves no timer behind. */
  async pause(ms: number, where: string): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await this.race(
        new Promise<void>((done) => timer = setTimeout(done, ms)),
        where,
      );
    } finally {
      clearTimeout(timer);
    }
  }

  /** Waits for the work or for the end of the time. */
  race<T>(work: Promise<T>, where: string): Promise<T> {
    return new Promise((resolve, reject) => {
      const onAbort = () => reject(this.error(where));
      if (this.over) onAbort();
      this.signal.addEventListener("abort", onAbort, { once: true });
      const clean = () => this.signal.removeEventListener("abort", onAbort);
      work.then((value) => {
        clean();
        resolve(value);
      }, (error) => {
        clean();
        reject(error);
      });
    });
  }

  /** Ends the timer and lets go of the parent. */
  stop(): void {
    clearTimeout(this.#timer);
    const signal = this.parent instanceof Clock
      ? this.parent.signal
      : this.parent;
    signal?.removeEventListener("abort", this.#onParent);
  }
}

/** The SHA-256 of a certificate as 64 lower-case digits, or null. */
export function normalFingerprint(text: unknown): string | null {
  if (typeof text !== "string") return null;
  const plain = text.replaceAll(":", "").toLowerCase();
  return /^[0-9a-f]{64}$/.test(plain) ? plain : null;
}

/** Opens a TLS connection. `check` runs before anything is sent. */
function open(
  target: Target,
  trust: Trust | null,
  clock: Clock,
  where: string,
): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    if (clock.over) return reject(clock.error(where));
    const verify = trust?.mode === "verify";
    const socket = tls.connect({
      host: target.address,
      port: target.port,
      servername: isIP(target.host) ? undefined : target.host,
      ca: verify ? trust.ca : undefined,
      // Without verify, the fingerprint below decides, before the first byte.
      rejectUnauthorized: verify,
      ALPNProtocols: ["http/1.1"],
    });
    let settled = false;
    const settle = (error?: Error) => {
      if (settled) return;
      settled = true;
      clock.signal.removeEventListener("abort", onAbort);
      if (error) {
        socket.destroy();
        reject(error);
      } else resolve(socket);
    };
    const onAbort = () => settle(clock.error(where));
    clock.signal.addEventListener("abort", onAbort, { once: true });
    // These two listeners stay, so that a late error is never unhandled.
    socket.on("error", (e: Error & { code?: string }) => {
      const plain = /^(ECONN|EHOST|ENET|ETIMEDOUT|EPIPE|EADDR)/;
      const network = plain.test(e.code ?? "") || !verify;
      settle(
        network ? new UnitError("network", where) : new UnitError(
          "certificate",
          where,
          "It is not valid for this name, this date and this CA",
        ),
      );
    });
    socket.on("close", () => settle(new UnitError("network", where)));
    socket.once("secureConnect", () => {
      if (trust?.mode === "pin") {
        const served = normalFingerprint(
          socket.getPeerCertificate()?.fingerprint256,
        );
        if (
          served === null || served !== normalFingerprint(trust.fingerprint)
        ) {
          return settle(
            new UnitError(
              "certificate",
              where,
              "The fingerprint is not the one in the settings",
            ),
          );
        }
      } else if (verify && !socket.authorized) {
        return settle(new UnitError("certificate", where));
      }
      settle();
    });
  });
}

/** What the served certificate says about itself. Nothing here is proven. */
export interface ServedCertificate {
  fingerprint: string;
  subject: string | null;
  names: string[];
  namesTruncated: boolean;
  validFrom: string | null;
  validTo: string | null;
}

const shown = (v: unknown): string | null =>
  typeof v === "string" && /^[A-Za-z0-9 .:*_-]{1,253}$/.test(v) ? v : null;

/** The names of a certificate. Without a name list, "" or missing, there are none. */
export function namesOf(
  alt: unknown,
): { names: string[]; namesTruncated: boolean } {
  const all = typeof alt !== "string" || alt === "" ? [] : alt.split(", ");
  return {
    names: all.slice(0, 20).map((n) => shown(n) ?? "(not shown)"),
    namesTruncated: all.length > 20,
  };
}

/** Reads the served certificate. No HTTP request is sent. */
export async function readCertificate(
  target: Target,
  clock: Clock,
): Promise<ServedCertificate> {
  const socket = await open(target, null, clock, "certificate");
  try {
    const cert = socket.getPeerCertificate();
    const fingerprint = normalFingerprint(cert?.fingerprint256);
    if (fingerprint === null) throw new UnitError("shape", "certificate");
    const date = (v: unknown) => {
      const ms = typeof v === "string" ? Date.parse(v) : NaN;
      return Number.isNaN(ms) ? null : new Date(ms).toISOString();
    };
    return {
      fingerprint,
      subject: shown(cert.subject?.CN),
      ...namesOf(cert.subjectaltname),
      validFrom: date(cert.valid_from),
      validTo: date(cert.valid_to),
    };
  } finally {
    socket.destroy();
  }
}

/** One request. The path comes from the fixed table of the model. */
export interface Ask {
  method: "GET" | "POST";
  path: string;
  /** The name for errors. */
  where: string;
  token?: string;
  form?: URLSearchParams;
}

/** The status and the bytes of an answer. */
export interface Answer {
  status: number;
  text: string | null;
}

/**
 * Sends one request on a new, checked connection. The answer goes into one
 * buffer of fixed size. No redirect is followed.
 */
export async function send(
  target: Target,
  trust: Trust,
  ask: Ask,
  buffer: Uint8Array,
  clock: Clock,
): Promise<Answer> {
  const { where } = ask;
  const socket = await open(target, trust, clock, where);
  try {
    return await new Promise<Answer>((resolve, reject) => {
      const onAbort = () => reject(clock.error(where));
      if (clock.over) return onAbort();
      clock.signal.addEventListener("abort", onAbort, { once: true });
      const network = () => reject(new UnitError("network", where));
      const body = ask.form?.toString();
      const name = isIP(target.host) === 6 ? `[${target.host}]` : target.host;
      const headers: Record<string, string> = {
        host: target.port === 443 ? name : `${name}:${target.port}`,
        accept: "application/json",
        "accept-encoding": "identity",
        "user-agent": "swamp-comet-x",
        connection: "close",
      };
      if (ask.token !== undefined) headers.token = ask.token;
      if (ask.method === "POST") {
        headers["content-type"] = "application/x-www-form-urlencoded";
        headers["content-length"] = String(Buffer.byteLength(body ?? ""));
      }
      const req = http.request({
        method: ask.method,
        path: ask.path,
        headers,
        createConnection: () => socket,
      }, (res) => {
        let used = 0;
        res.on("error", network);
        res.on("aborted", network);
        res.on("data", (piece: Uint8Array) => {
          if (clock.over) {
            socket.destroy();
            return reject(clock.error(where));
          }
          if (used + piece.length > buffer.length) {
            socket.destroy();
            return reject(new UnitError("too-large", where));
          }
          buffer.set(piece, used);
          used += piece.length;
        });
        res.on("end", () => {
          const said = res.headers["content-length"];
          if (said !== undefined && Number(said) !== used) return network();
          let text: string | null = null;
          try {
            text = new TextDecoder("utf-8", { fatal: true }).decode(
              buffer.subarray(0, used),
            );
          } catch { /* not text: stays null */ }
          resolve({ status: res.statusCode ?? 0, text });
        });
      });
      req.on("error", network);
      req.on("close", network); // no effect after an answer
      req.end(body);
    });
  } finally {
    socket.destroy();
  }
}
