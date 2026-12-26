#!/usr/bin/env -S deno run --allow-read --allow-run
// content-hash.ts — the identity of an extension's published surface.
//
// Prints a sha256 over every file the manifest publishes (plus the manifest
// itself), each prefixed by its repo-relative path, in sorted order. Any change
// to any published byte — source, README, LICENSE, manifest, version — changes
// the hash. Review verdicts are filed under this hash, so a verdict can never
// silently cover a different build.
//
// Usage:
//   scripts/content-hash.ts <name>/manifest.yaml [--list]
//
// --list prints the resolved file set instead of the hash (for debugging and
// for feeding the review prompt the exact same files).
// --list-text / --list-binary print only the text / binary part of that set.
//   The rule is classify.ts (binary extension, NUL byte, or not valid
//   UTF-8). Gate 5 scans the text part; gate 6 sends the text part and
//   an inventory of the binary part, never binary bytes.
// --review-groups prints model roots, imports and expected review text files.
// --apps prints the app folders the manifest lists (one per line).
// --no-dist leaves each app's dist/ out (publish.sh hashes an app's inputs
//   with it before gate 2 tests, when dist/ may not be built yet).
//
// Every mode fails (exit 1) when a published file is missing, so a list that
// cannot be made stops the release.
//
// Path resolution (matches swamp's defaults as used in this repo):
//   models/vaults/workflows/reports: relative to the manifest's directory
//                    when paths.base is "manifest" (this repo), else extensions/<kind>/
//   include: relative to the model directory (or manifest in manifest mode)
//   additionalFiles/binaries: relative to the manifest's own directory
//   local TypeScript imports: recursively resolved by Deno's module graph
//   deno.json/deno.jsonc and quality.yaml: included when present
//   README.md, LICENSE beside the manifest are always included if present.
//   apps:           an app folder, relative to the manifest's directory when
//                    paths.base is "manifest", else extensions/apps/<name>.
//                    Swamp ships app.yaml, package.json, bun.lock and the built
//                    dist/ (not the sources), so exactly those are hashed. All
//                    are required: build the app before hashing.

import { parse } from "jsr:@std/yaml@1.0.5";
import { crypto } from "jsr:@std/crypto@1.0.3";
import { encodeHex } from "jsr:@std/encoding@1.0.5/hex";
import {
  dirname,
  fromFileUrl,
  join,
  normalize,
  relative,
} from "jsr:@std/path@1.0.8";
import { isBinary } from "./classify.ts";

const args = [...Deno.args];
const list = args.includes("--list");
const listText = args.includes("--list-text");
const listBinary = args.includes("--list-binary");
const listApps = args.includes("--apps");
const noDist = args.includes("--no-dist");
const manifestPath = args.find((a) => !a.startsWith("--"));
if (!manifestPath) {
  console.error("usage: content-hash.ts <manifest.yaml> [--list]");
  Deno.exit(2);
}

const repoRoot = Deno.cwd();
const manifestDir = dirname(manifestPath);
const manifest = parse(await Deno.readTextFile(manifestPath)) as Record<
  string,
  unknown
>;

function strings(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((e) => {
    if (typeof e === "string") return [e];
    if (e && typeof e === "object") {
      const o = e as Record<string, unknown>;
      for (const k of ["path", "file", "src"]) {
        if (typeof o[k] === "string") return [o[k] as string];
      }
    }
    return [];
  });
}

// paths.base: "manifest" resolves typed keys against the manifest's own
// directory (the per-extension layout this repo uses); the default
// "typedDir" resolves them against extensions/<kind>/.
const base = ((manifest.paths as Record<string, unknown> | undefined)?.base ??
  "typedDir") as string;
const typed = (kind: string, rel: string) =>
  normalize(
    base === "manifest"
      ? join(manifestDir, rel)
      : join("extensions", kind, rel),
  );
const files = new Set<string>([normalize(manifestPath)]);
const modelKey = manifest.models !== undefined ? "models" : "behaviors";
const models = strings(manifest[modelKey]).map((m) => typed(modelKey, m));
for (const m of models) files.add(m);
const imports: Record<string, string[]> = {};
for (const v of strings(manifest.vaults)) files.add(typed("vaults", v));
for (const w of strings(manifest.workflows)) files.add(typed("workflows", w));
for (const r of strings(manifest.reports)) files.add(typed("reports", r));
for (const d of strings(manifest.datastores)) files.add(typed("datastores", d));
for (const w of strings(manifest.webhooks)) files.add(typed("webhooks", w));
for (const i of strings(manifest.include)) files.add(typed(modelKey, i));
for (
  const a of [
    ...strings(manifest.additionalFiles),
    ...strings(manifest.binaries),
  ]
) {
  files.add(normalize(join(manifestDir, a)));
}
for (const a of strings(manifest.apps)) {
  // An app entry becomes a shell argument and a folder publish.sh empties:
  // refuse anything that is not a plain relative folder name.
  if (
    a.startsWith("/") || a.split("/").some((s) => s === ".." || s === "") ||
    !/^[A-Za-z0-9._/-]+$/.test(a)
  ) {
    console.error(
      `apps: entry is not a plain relative folder: ${JSON.stringify(a)}`,
    );
    Deno.exit(1);
  }
}
const appDirs = strings(manifest.apps).map((a) =>
  normalize(
    base === "manifest" ? join(manifestDir, a) : join("extensions", "apps", a),
  )
);
if (listApps) {
  for (const d of appDirs) console.log(d);
  Deno.exit(0);
}
async function walk(dir: string): Promise<string[]> {
  const out: string[] = [];
  for await (const e of Deno.readDir(dir)) {
    const p = join(dir, e.name);
    if (e.isSymlink) {
      console.error(`symlink in app payload is not allowed: ${p}`);
      Deno.exit(1);
    }
    if (e.isDirectory) out.push(...await walk(p));
    else if (e.isFile) out.push(p);
  }
  return out;
}
for (const d of appDirs) {
  for (const f of ["app.yaml", "package.json", "bun.lock"]) {
    files.add(normalize(join(d, f)));
  }
  if (noDist) continue;
  let dist: string[] = [];
  try {
    dist = await walk(join(d, "dist"));
  } catch {
    console.error(`app ${d}: no dist/ (run swamp app build first)`);
    Deno.exit(1);
  }
  if (dist.length === 0) {
    console.error(`app ${d}: dist/ is empty (run swamp app build first)`);
    Deno.exit(1);
  }
  for (const f of dist) files.add(normalize(f));
}
for (const side of ["README.md", "LICENSE", "quality.yaml"]) {
  const p = normalize(join(manifestDir, side));
  try {
    await Deno.stat(p);
    files.add(p);
  } catch { /* absent is fine */ }
}

let config: string | undefined;
for (let dir = normalize(manifestDir);;) {
  for (const name of ["deno.json", "deno.jsonc"]) {
    const p = join(dir, name);
    try {
      await Deno.stat(p);
      config = p;
      files.add(p);
      break;
    } catch { /* absent is fine */ }
  }
  if (config || dir === "." || dir === repoRoot) break;
  const parent = dirname(dir);
  if (parent === dir) break;
  dir = parent;
}

// Ask Deno to parse imports, rather than matching strings in comments or
// missing multiline/re-export syntax. info builds a graph; it executes no
// extension code. Remote dependencies are audited separately by Swamp.
for (const file of [...files].filter((p) => p.endsWith(".ts"))) {
  const result = await new Deno.Command(Deno.execPath(), {
    args: [
      "info",
      "--json",
      "--no-lock",
      "--no-remote",
      ...(config ? ["--config", config] : ["--no-config"]),
      file,
    ],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!result.success) {
    console.error(`cannot resolve published imports: ${file}`);
    Deno.exit(1);
  }
  const graph = JSON.parse(new TextDecoder().decode(result.stdout)) as {
    modules: {
      specifier: string;
      error?: string;
      dependencies?: {
        code?: { specifier: string };
        type?: { specifier: string };
      }[];
    }[];
  };
  for (const module of graph.modules) {
    if (!module.specifier.startsWith("file:")) continue;
    const path = relative(repoRoot, fromFileUrl(module.specifier));
    if (module.error || path === ".." || path.startsWith("../")) {
      console.error(`invalid published local import: ${path}`);
      Deno.exit(1);
    }
    if (args.includes("--review-groups")) {
      imports[path] = (module.dependencies ?? []).flatMap((dep) =>
        [dep.code, dep.type].flatMap((edge) =>
          edge?.specifier?.startsWith("file:")
            ? [relative(repoRoot, fromFileUrl(edge.specifier))]
            : []
        )
      );
    }
    files.add(path);
  }
}

const sorted = [...files].map((p) => relative(repoRoot, join(repoRoot, p)))
  .sort();

for (const f of sorted) {
  if (/[\n\t]/.test(f)) {
    console.error(
      `published file name has a newline or tab: ${JSON.stringify(f)}`,
    );
    Deno.exit(1);
  }
  try {
    const st = await Deno.lstat(f);
    if (!st.isFile) throw new Error("not a regular file");
  } catch {
    console.error(`published file missing: ${f}`);
    Deno.exit(1);
  }
}

if (args.includes("--review-groups")) {
  const reports = strings(manifest.reports).map((r) => typed("reports", r));
  const text = [];
  for (const f of sorted) {
    if (!appDirs.length || !await isBinary(f)) text.push(f);
  }
  console.log(JSON.stringify({ models, reports, imports, text, appDirs }));
  Deno.exit(0);
}
if (list) {
  for (const f of sorted) console.log(f);
  Deno.exit(0);
}
if (listText || listBinary) {
  for (const f of sorted) {
    if ((await isBinary(f)) === listBinary) console.log(f);
  }
  Deno.exit(0);
}

const enc = new TextEncoder();
const chunks: Uint8Array[] = [];
for (const f of sorted) {
  let data: Uint8Array;
  try {
    data = await Deno.readFile(f);
  } catch {
    console.error(`published file missing: ${f}`);
    Deno.exit(1);
  }
  chunks.push(
    enc.encode(`=== ${f} (${data.byteLength}) ===\n`),
    data,
    enc.encode("\n"),
  );
}
const total = chunks.reduce((n, c) => n + c.byteLength, 0);
const buf = new Uint8Array(total);
let off = 0;
for (const c of chunks) {
  buf.set(c, off);
  off += c.byteLength;
}
console.log(encodeHex(await crypto.subtle.digest("SHA-256", buf)));
