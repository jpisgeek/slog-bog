#!/usr/bin/env -S deno run --allow-read --allow-run
// app-binaries.ts — the provenance of every binary file an extension ships.
//
// Gate 5 does not text-scan binary files and gate 6 does not send their bytes
// to the reviewer. This script is what covers them instead: each binary in
// the published set must be byte-identical to a file inside one of the app's
// runtime `dependencies`, installed at the version bun.lock locks. Anything
// else (a binary with no source, a binary outside an app's dist/) fails.
//
// Usage:
//   scripts/app-binaries.ts <name>/manifest.yaml
//
// Prints one inventory line per binary:
//   <path>\t<bytes>\tsha256:<hex>\t<package>@<version>/<file in package>
// and exits 1 if any binary has no provenance. Run `bun install
// --frozen-lockfile` in each app folder first (gate 2 does).

import { crypto } from "jsr:@std/crypto@1.0.3";
import { encodeHex } from "jsr:@std/encoding@1.0.5/hex";
import { join, relative } from "jsr:@std/path@1.0.8";

const manifestPath = Deno.args.find((a) => !a.startsWith("--"));
if (!manifestPath) {
  console.error("usage: app-binaries.ts <manifest.yaml>");
  Deno.exit(2);
}
const here = new URL(".", import.meta.url).pathname;

async function lines(args: string[]): Promise<string[]> {
  const out = await new Deno.Command(Deno.execPath(), {
    args: ["run", "-q", "--allow-read", join(here, "content-hash.ts"), ...args],
    stdout: "piped",
    stderr: "inherit",
  }).output();
  if (!out.success) Deno.exit(1);
  return new TextDecoder().decode(out.stdout).split("\n").filter(Boolean);
}

const sha = async (f: string) =>
  encodeHex(await crypto.subtle.digest("SHA-256", await Deno.readFile(f)));

async function walk(dir: string): Promise<string[]> {
  const out: string[] = [];
  for await (const e of Deno.readDir(dir)) {
    const p = join(dir, e.name);
    if (e.isDirectory) out.push(...await walk(p));
    else if (e.isFile) out.push(p);
  }
  return out;
}

const binaries = await lines([manifestPath, "--list-binary"]);
const apps = await lines([manifestPath, "--apps"]);
if (binaries.length === 0) {
  console.log("app-binaries: no binary files");
  Deno.exit(0);
}

// sha256 -> "<pkg>@<version>/<file>" for every file in each app's runtime
// dependencies whose installed version is the one bun.lock locks.
const known = new Map<string, Map<string, string>>(); // app -> (sha -> source)
for (const app of apps) {
  const pkg = JSON.parse(await Deno.readTextFile(join(app, "package.json")));
  const lock = await Deno.readTextFile(join(app, "bun.lock"));
  const map = new Map<string, string>();
  for (const dep of Object.keys(pkg.dependencies ?? {})) {
    const dir = join(app, "node_modules", dep);
    let version: string;
    try {
      version = JSON.parse(await Deno.readTextFile(join(dir, "package.json")))
        .version;
    } catch {
      console.error(
        `app-binaries: ${dep} is not installed in ${app} (run bun install --frozen-lockfile)`,
      );
      Deno.exit(1);
    }
    if (!lock.includes(`"${dep}@${version}"`)) {
      console.error(
        `app-binaries: installed ${dep}@${version} is not the version bun.lock locks`,
      );
      Deno.exit(1);
    }
    for (const f of await walk(dir)) {
      map.set(await sha(f), `${dep}@${version}/${relative(dir, f)}`);
    }
  }
  known.set(app, map);
}

let bad = 0;
for (const f of binaries) {
  const app = apps.find((a) => f.startsWith(join(a, "dist") + "/"));
  const digest = await sha(f);
  const size = (await Deno.stat(f)).size;
  const source = app ? known.get(app)?.get(digest) : undefined;
  if (!source) {
    console.error(
      `NO-PROVENANCE\t${f}\t${size}\tsha256:${digest}` +
        (app ? "" : "\t(not in an app's dist/)"),
    );
    bad++;
    continue;
  }
  console.log(`${f}\t${size}\tsha256:${digest}\t${source}`);
}
if (bad) Deno.exit(1);
