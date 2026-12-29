/**
 * Fetching one feed from a public web server, with hard limits.
 *
 * The address check runs inside the connection's own DNS lookup, so the
 * address that was checked is the address that is used. A host that answers
 * the check with a public address and the connection with a private one gains
 * nothing.
 *
 * @module
 */
import { createHash } from "node:crypto";
import type { ClientRequest } from "node:http";
import https from "node:https";
import { lookup as dnsLookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import type { Buffer } from "node:buffer";

/** Every way in which a feed can fail. No text from the server is kept. */
export type FetchErrorCode =
  | "bad_url"
  | "private_address"
  | "dns_failed"
  | "timeout"
  | "cancelled"
  | "too_large"
  | "too_many_redirects"
  | "bad_redirect"
  | "unsupported_encoding"
  | "connection_failed"
  | `http_${number}`;

/** A feed that could not be fetched, with a fixed code as the reason. */
export class FetchError extends Error {
  /** Creates the error for one code. */
  constructor(
    /** The fixed reason. */
    readonly code: FetchErrorCode,
  ) {
    super(code);
    this.name = "FetchError";
  }
}

/** The parts of the network that the offline tests replace. */
export interface NetDeps {
  /** Gives the addresses of a host name. */
  resolve: (host: string) => Promise<string[]>;
  /** Decides if a connection to an address is allowed. */
  allow: (address: string) => boolean;
  /** Starts the request. The tests have a server without a certificate. */
  request: (
    url: URL,
    options: https.RequestOptions,
  ) => ClientRequest;
}

/** What one request may use, and what the server said last time. */
export interface FetchOptions {
  /** Time limit for the whole fetch, redirects included. */
  timeoutMs: number;
  /** Size limit for the body. */
  maxBytes: number;
  /** Hash of the address that gave the ETag and the date. Only it gets them back. */
  validatorsFrom?: string | null;
  /** ETag of the last good answer. */
  etag?: string | null;
  /** Last-Modified of the last good answer. */
  lastModified?: string | null;
  /** Cancels the fetch. */
  signal?: AbortSignal;
}

/** A good answer: either a body, or "not modified". */
export type FetchResult =
  | { notModified: true }
  | {
    notModified: false;
    body: Uint8Array;
    contentType: string;
    etag: string | null;
    lastModified: string | null;
    finalUrl: string;
  };

const MAX_REDIRECTS = 5;

// Networks that are not public, as their first numbers and their size in bits.
const refused4 = new BlockList();
for (
  const [start, bits] of [
    [[0], 8],
    [[10], 8],
    [[100, 64], 10],
    [[127], 8],
    [[169, 254], 16],
    [[172, 16], 12],
    [[192, 0, 0], 24],
    [[192, 0, 2], 24],
    [[192, 88, 99], 24],
    [[192, 168], 16],
    [[198, 18], 15],
    [[198, 51, 100], 24],
    [[203, 0, 113], 24],
    [[224], 4],
    [[240], 4],
  ] as [number[], number][]
) {
  const net = [...start, 0, 0, 0].slice(0, 4).join(".");
  refused4.addSubnet(net, bits, "ipv4");
}

// Only 2000::/3 is public unicast. These parts of it are not, or they carry
// an IPv4 address inside.
const public6 = new BlockList();
public6.addSubnet("2000::", 3, "ipv6");
const refused6 = new BlockList();
for (
  const [net, bits] of [
    ["2001::", 23],
    ["2001:db8::", 32],
    ["2002::", 16],
    ["3fff::", 20],
  ] as const
) refused6.addSubnet(net, bits, "ipv6");

/** True for an address on the public internet, false for everything else. */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !refused4.check(address, "ipv4");
  if (family === 6 && !address.includes("%")) {
    return public6.check(address, "ipv6") && !refused6.check(address, "ipv6");
  }
  return false;
}

/** The real network: system DNS, public addresses and https only. */
export const publicNet: NetDeps = {
  resolve: async (host) =>
    (await dnsLookup(host, { all: true })).map((a) => a.address),
  allow: isPublicAddress,
  request: https.request,
};

/**
 * Reads an http or https address without a user name, or returns null. A URL
 * may have braces in its host, and there they are never encoded. So such a host
 * could carry a Swamp expression, and it is refused.
 */
export function parseWebUrl(value: string, base?: string): URL | null {
  if (value.length > 2000) return null;
  let url: URL;
  try {
    url = new URL(value.trim(), base);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.username || url.password) return null;
  // Encoding can make an address nine times longer.
  if (url.href.length > 2000) return null;
  return /^(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])$/.test(url.hostname) ? url : null;
}

const CREDENTIAL_NAME =
  /(?:token|key|auth|authorization|secret|password|passwd|pass|pwd|credential|signature|sig|jwt)s?$/i;

/** True for a user name, a password or a query name such as "token" or "api_key". */
export function hasCredential(address: string): boolean {
  if (!URL.canParse(address)) return false;
  const { username, password, searchParams } = new URL(address);
  return Boolean(username || password) ||
    [...searchParams.keys()].some((name) => CREDENTIAL_NAME.test(name));
}

/**
 * What is stored of an address that is only compared. The address itself could
 * hold a key, also one that a server put in a redirect.
 */
export function addressHash(address: string): string {
  return createHash("sha256").update(address).digest("hex");
}

/** The address of a feed or of a redirect, or null: https only. */
export function feedAddress(value: string, base?: string): URL | null {
  const url = parseWebUrl(value, base);
  return url?.protocol === "https:" ? url : null;
}

/**
 * Keeps an ETag only in its standard form. The value is stored and sent back
 * to the server, so braces are refused: Swamp evaluates stored vault
 * references, and a server must not be able to plant one.
 */
export function safeEtag(value: string | undefined): string | null {
  return value && value.length <= 200 &&
      /^(?:W\/)?"[\x21\x23-\x7a\x7c\x7e]*"$/.test(value)
    ? value
    : null;
}

function safeHttpDate(value: string | undefined): string | null {
  const ms = value && value.length <= 64 ? Date.parse(value) : NaN;
  return Number.isFinite(ms) ? new Date(ms).toUTCString() : null;
}

function header(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/** Resolves and checks a host. Every address must pass, not only the first. */
async function checkedAddresses(url: URL, net: NetDeps): Promise<string[]> {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  let addresses: string[];
  if (isIP(host)) addresses = [host];
  else {
    try {
      addresses = await net.resolve(host);
    } catch {
      throw new FetchError("dns_failed");
    }
  }
  if (addresses.length === 0) throw new FetchError("dns_failed");
  if (!addresses.every(net.allow)) throw new FetchError("private_address");
  return addresses;
}

/** Why a fetch was stopped: by the caller, or by its time limit. */
function stopped(options: FetchOptions): FetchError {
  return new FetchError(options.signal?.aborted ? "cancelled" : "timeout");
}

type Hop = { redirect: string } | FetchResult;

function requestOnce(
  url: URL,
  addresses: string[],
  options: FetchOptions,
  signal: AbortSignal,
  net: NetDeps,
): Promise<Hop> {
  return new Promise<Hop>((resolve, reject) => {
    const headers: Record<string, string> = {
      "user-agent": "swamp-signal-brief (feed reader)",
      "accept":
        "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.9, */*;q=0.1",
      "accept-encoding": "identity",
    };
    if (options.etag) headers["if-none-match"] = options.etag;
    if (options.lastModified) {
      headers["if-modified-since"] = options.lastModified;
    }
    const found = addresses.map((address) => ({
      address,
      family: isIP(address),
    }));
    const request = net.request(url, {
      method: "GET",
      headers,
      agent: false,
      // The connection gets the checked addresses and never asks DNS again.
      lookup: ((
        _host: string,
        opts: { all?: boolean },
        done: (
          error: Error | null,
          address: string | typeof found,
          family?: number,
        ) => void,
      ) =>
        opts?.all
          ? done(null, found)
          : done(null, found[0].address, found[0].family)) as never,
    });
    // First of all, so that no error of the request is without a listener.
    request.on("error", () => fail(new FetchError("connection_failed")));
    const stop = () => fail(stopped(options));
    const fail = (error: FetchError) => {
      signal.removeEventListener("abort", stop);
      reject(error);
      request.destroy();
    };
    const finish = (hop: Hop) => {
      signal.removeEventListener("abort", stop);
      resolve(hop);
      request.destroy();
    };
    signal.addEventListener("abort", stop, { once: true });
    request.on("response", (response) => {
      const status = response.statusCode ?? 0;
      response.on("error", () => fail(new FetchError("connection_failed")));
      if (status === 304 && (options.etag || options.lastModified)) {
        return finish({ notModified: true });
      }
      if ([301, 302, 303, 307, 308].includes(status)) {
        const target = header(response.headers.location);
        return target
          ? finish({ redirect: target })
          : fail(new FetchError("bad_redirect"));
      }
      if (status !== 200) return fail(new FetchError(`http_${status}`));
      const encoding = header(response.headers["content-encoding"]);
      if (encoding && encoding.toLowerCase() !== "identity") {
        return fail(new FetchError("unsupported_encoding"));
      }
      if (Number(response.headers["content-length"]) > options.maxBytes) {
        return fail(new FetchError("too_large"));
      }
      // One buffer that grows. A list of tiny chunks would need far more memory
      // than their bytes.
      let buffer = new Uint8Array(65_536);
      let size = 0;
      response.on("data", (chunk: Buffer) => {
        const end = size + chunk.length;
        if (end > options.maxBytes) return fail(new FetchError("too_large"));
        if (end > buffer.length) {
          const larger = new Uint8Array(Math.max(end, buffer.length * 2));
          larger.set(buffer.subarray(0, size));
          buffer = larger;
        }
        buffer.set(chunk, size);
        size = end;
      });
      response.on("aborted", () => fail(new FetchError("connection_failed")));
      response.on("end", () => {
        const body = buffer.subarray(0, size);
        finish({
          notModified: false,
          body,
          contentType: header(response.headers["content-type"]) ?? "",
          etag: safeEtag(header(response.headers.etag)),
          lastModified: safeHttpDate(header(response.headers["last-modified"])),
          finalUrl: url.href,
        });
      });
    });
    request.end();
  });
}

/** Fetches one feed. Each redirect target gets the same checks. */
export async function fetchFeed(
  address: string,
  options: FetchOptions,
  net: NetDeps = publicNet,
): Promise<FetchResult> {
  const timer = new AbortController();
  const timeout = setTimeout(() => timer.abort(), options.timeoutMs);
  const signal = options.signal
    ? AbortSignal.any([timer.signal, options.signal])
    : timer.signal;
  // DNS has no cancel, so the time limit also races the whole chain.
  const expired = new Promise<never>((_, reject) => {
    const stop = () => reject(stopped(options));
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });
  });
  const follow = async (): Promise<FetchResult> => {
    let url = feedAddress(address);
    if (!url) throw new FetchError("bad_url");
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const addresses = await checkedAddresses(url, net);
      // DNS can answer after the time limit. Then no request starts.
      if (signal.aborted) throw stopped(options);
      // An ETag means something only to the address that gave it. Another
      // server in the chain could know the same one for other content.
      const own = options.validatorsFrom === addressHash(url.href);
      const answer: Hop = await requestOnce(
        url,
        addresses,
        {
          ...options,
          etag: own ? options.etag : null,
          lastModified: own ? options.lastModified : null,
        },
        signal,
        net,
      );
      if (!("redirect" in answer)) return answer;
      const next: URL | null = feedAddress(
        answer.redirect,
        url.href,
      );
      if (!next) throw new FetchError("bad_redirect");
      url = next;
    }
    throw new FetchError("too_many_redirects");
  };
  try {
    return await Promise.race([follow(), expired]);
  } finally {
    clearTimeout(timeout);
  }
}
