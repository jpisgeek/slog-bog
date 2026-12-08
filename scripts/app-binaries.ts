#!/usr/bin/env -S deno run --allow-read --allow-run --allow-net=registry.npmjs.org
// app-binaries.ts — the provenance of every binary file an extension ships.
//
// Gate 5 does not text-scan binary files and gate 6 does not send their bytes
// to the reviewer. This script covers them instead. Each binary in the
// published set must be in an app's dist/ and byte-identical to a file in the
// package tarball of one of that app's runtime `dependencies`, where:
//   - the package and version come from that dependency's own entry in the
//     app's bun.lock (not from node_modules, which anyone can edit), and
//   - the tarball's sha512 equals the integrity that bun.lock entry records.
// Only font and image files qualify. Anything else fails.
//
// Usage:
//   scripts/app-binaries.ts <name>/manifest.yaml [--tarballs DIR]
//
// Tarballs come from registry.npmjs.org. --tarballs DIR reads
// DIR/<name>-<version>.tgz instead ("/" in a scoped name becomes "__"); the
// integrity check is the same, so this only changes where the bytes come
// from (tests use it to run offline).
//
// Prints one inventory line per binary:
//   <path>\t<bytes>\tsha256:<hex>\t<package>@<version>/<file in package>
// and exits 1 if any binary has no provenance.

import { crypto } from "jsr:@std/crypto@1.0.3";
import { encodeBase64 } from "jsr:@std/encoding@1.0.5/base64";
import { encodeHex } from "jsr:@std/encoding@1.0.5/hex";
import { join } from "jsr:@std/path@1.0.8";

const args = [...Deno.args];
const manifestPath = args.find((a, i) =>
  !a.startsWith("--") && args[i - 1] !== "--tarballs"
);
const ti = args.indexOf("--tarballs");
const tarballDir = ti >= 0 ? args[ti + 1] : undefined;
if (!manifestPath || (ti >= 0 && !tarballDir)) {
  console.error("usage: app-binaries.ts <manifest.yaml> [--tarballs DIR]");
  Deno.exit(2);
}
const here = new URL(".", import.meta.url).pathname;
const fail = (msg: string): never => {
  console.error(`app-binaries: ${msg}`);
  Deno.exit(1);
};

async function lines(extra: string[]): Promise<string[]> {
  const out = await new Deno.Command(Deno.execPath(), {
    args: [
      "run",
      "-q",
      "--allow-read",
      "--allow-run",
      join(here, "content-hash.ts"),
      manifestPath!,
      ...extra,
    ],
    stdout: "piped",
    stderr: "inherit",
  }).output();
  if (!out.success) fail(`content-hash.ts ${extra.join(" ")} failed`);
  return new TextDecoder().decode(out.stdout).split("\n").filter(Boolean);
}

const sha256 = async (b: Uint8Array<ArrayBuffer>) =>
  encodeHex(await crypto.subtle.digest("SHA-256", b));

/** bun.lock is JSON with trailing commas. */
function parseLock(text: string): Record<string, unknown> {
  return JSON.parse(text.replace(/,(\s*[}\]])/g, "$1"));
}

/** The files of a .tgz (ustar), as path -> bytes. */
async function untgz(
  tgz: Uint8Array<ArrayBuffer>,
): Promise<Map<string, Uint8Array<ArrayBuffer>>> {
  const tar = new Uint8Array(
    await new Response(
      new Blob([tgz]).stream().pipeThrough(new DecompressionStream("gzip")),
    ).arrayBuffer(),
  );
  const dec = new TextDecoder();
  const str = (o: number, n: number) =>
    dec.decode(tar.subarray(o, o + n)).replace(/\0.*$/s, "");
  const files = new Map<string, Uint8Array<ArrayBuffer>>();
  let off = 0;
  while (off + 512 <= tar.length) {
    const name = str(off, 100);
    if (!name) break;
    const size = parseInt(str(off + 124, 12).trim() || "0", 8);
    const type = String.fromCharCode(tar[off + 156]);
    const prefix = str(off + 345, 155);
    const body = tar.slice(off + 512, off + 512 + size);
    if (type === "0" || type === "\0") {
      files.set(prefix ? `${prefix}/${name}` : name, body);
    }
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

async function tarball(
  dep: string,
  version: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const base = dep.includes("/") ? dep.split("/")[1] : dep;
  if (tarballDir) {
    return await Deno.readFile(
      join(tarballDir, `${dep.replace("/", "__")}-${version}.tgz`),
    ).catch(() => fail(`no tarball for ${dep}@${version} in ${tarballDir}`));
  }
  const url = `https://registry.npmjs.org/${dep}/-/${base}-${version}.tgz`;
  const res = await fetch(url).catch(() => fail(`cannot fetch ${url}`));
  if (!res.ok) fail(`cannot fetch ${url}: ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

const binaries = await lines(["--list-binary"]);
const apps = await lines(["--apps"]);
if (binaries.length === 0) {
  console.log("app-binaries: no binary files");
  Deno.exit(0);
}

const known = new Map<string, Map<string, string>>(); // app -> (sha -> source)
for (const app of apps) {
  const pkg = JSON.parse(await Deno.readTextFile(join(app, "package.json")));
  const lock = parseLock(await Deno.readTextFile(join(app, "bun.lock")));
  const packages = (lock.packages ?? {}) as Record<string, unknown>;
  const map = new Map<string, string>();
  for (const dep of Object.keys(pkg.dependencies ?? {})) {
    const entry = packages[dep];
    if (!Array.isArray(entry) || typeof entry[0] !== "string") {
      fail(`${app}: bun.lock has no entry for ${dep}`);
    }
    const [ident, registry, , integrity] = entry as unknown[];
    const at = String(ident).lastIndexOf("@");
    const name = String(ident).slice(0, at),
      version = String(ident).slice(at + 1);
    if (name !== dep || !version) {
      fail(`${app}: bun.lock entry for ${dep} is ${ident}`);
    }
    if (registry !== "") fail(`${app}: ${dep} is not from the npm registry`);
    if (typeof integrity !== "string" || !integrity.startsWith("sha512-")) {
      fail(`${app}: bun.lock has no sha512 integrity for ${dep}`);
    }
    const tgz = await tarball(dep, version);
    const got = "sha512-" +
      encodeBase64(await crypto.subtle.digest("SHA-512", tgz));
    if (got !== integrity) {
      fail(`${dep}@${version}: tarball integrity does not match bun.lock`);
    }
    for (const [path, bytes] of await untgz(tgz)) {
      map.set(
        await sha256(bytes),
        `${dep}@${version}/${path.replace(/^package\//, "")}`,
      );
    }
  }
  known.set(app, map);
}

// Scope: only fonts and images can be shipped as binaries. Code-like binary
// (wasm, archives, anything unknown) never passes, even from a dependency.
// The shipped name, the matching tarball entry's name, and the bytes' own
// signature must all agree on one allowed kind.
const KIND: [RegExp, string][] = [
  [/\.woff2$/i, "woff2"],
  [/\.woff$/i, "woff"],
  [/\.(ttf|otf)$/i, "sfnt"],
  [/\.png$/i, "png"],
  [/\.jpe?g$/i, "jpeg"],
  [/\.gif$/i, "gif"],
  [/\.webp$/i, "webp"],
  [/\.avif$/i, "avif"],
  [/\.ico$/i, "ico"],
];
const ASSET = new RegExp(KIND.map(([r]) => r.source).join("|"), "i");
const kindOfName = (p: string) => KIND.find(([r]) => r.test(p))?.[1];
function kindOfBytes(b: Uint8Array): string | undefined {
  const at = (o: number, s: string) =>
    [...s].every((c, i) => b[o + i] === c.charCodeAt(0));
  const hex = (o: number, ...v: number[]) => v.every((x, i) => b[o + i] === x);
  if (at(0, "wOF2")) return "woff2";
  if (at(0, "wOFF")) return "woff";
  if (hex(0, 0, 1, 0, 0) || at(0, "OTTO") || at(0, "true")) return "sfnt";
  if (hex(0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return "png";
  if (hex(0, 0xff, 0xd8, 0xff)) return "jpeg";
  if (at(0, "GIF87a") || at(0, "GIF89a")) return "gif";
  if (at(0, "RIFF") && at(8, "WEBP")) return "webp";
  if (at(4, "ftypavif")) return "avif";
  if (hex(0, 0, 0, 1, 0)) return "ico";
  return undefined;
}

let bad = 0;
for (const f of binaries) {
  if (!ASSET.test(f)) {
    console.error(
      `NOT-AN-ASSET\t${f}\t(only font and image binaries may ship)`,
    );
    bad++;
    continue;
  }
  const app = apps.find((a) => f.startsWith(join(a, "dist") + "/"));
  const bytes = await Deno.readFile(f);
  const digest = await sha256(bytes);
  const source = app ? known.get(app)?.get(digest) : undefined;
  if (!source) {
    console.error(
      `NO-PROVENANCE\t${f}\t${bytes.length}\tsha256:${digest}` +
        (app ? "" : "\t(not in an app's dist/)"),
    );
    bad++;
    continue;
  }
  const kind = kindOfName(f);
  if (kindOfName(source) !== kind || kindOfBytes(bytes) !== kind) {
    console.error(
      `KIND-MISMATCH\t${f}\t(the shipped name, the package file ${source} and the bytes must all be ${kind})`,
    );
    bad++;
    continue;
  }
  console.log(`${f}\t${bytes.length}\tsha256:${digest}\t${source}`);
}
if (bad) Deno.exit(1);
