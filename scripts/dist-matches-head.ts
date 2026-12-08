#!/usr/bin/env -S deno run --allow-read --allow-run=git
// dist-matches-head.ts — does a rebuilt app dist/ equal the dist/ committed
// at HEAD, byte for byte?
//
// publish.sh rebuilds an app from an empty dist/ and then runs this. It
// compares raw bytes: each blob comes from `git cat-file blob` (no checkout,
// eol or filter conversion), and each file is read as it is on disk, which is
// what the content hash reads. Any changed, missing or extra file, any symlink
// or non-regular entry, and any git failure exits 1.
//
// Usage: scripts/dist-matches-head.ts <app folder>

import { join } from "jsr:@std/path@1.0.8";

const app = Deno.args[0];
if (!app) {
  console.error("usage: dist-matches-head.ts <app folder>");
  Deno.exit(2);
}
const dist = join(app, "dist");
let bad = 0;
const fail = (msg: string) => {
  console.error(msg);
  bad++;
};

async function git(args: string[]): Promise<Uint8Array> {
  const out = await new Deno.Command("git", {
    args,
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!out.success) {
    console.error(
      `git ${args.join(" ")} failed: ${new TextDecoder().decode(out.stderr)}`,
    );
    Deno.exit(1);
  }
  return out.stdout;
}

// HEAD's dist/: "<mode> blob <sha>\t<path>\0" records.
const committed = new Map<string, string>(); // path -> blob sha
for (
  const rec of new TextDecoder().decode(
    await git(["ls-tree", "-r", "-z", "HEAD", "--", dist + "/"]),
  ).split("\0").filter(Boolean)
) {
  const tab = rec.indexOf("\t");
  const [mode, type, sha] = rec.slice(0, tab).split(" ");
  const path = rec.slice(tab + 1);
  if (type !== "blob" || !mode.startsWith("100")) {
    fail(`not a regular file at HEAD: ${path}`);
    continue;
  }
  committed.set(path, sha);
}
if (committed.size === 0) {
  console.error(`no committed ${dist}/ at HEAD`);
  Deno.exit(1);
}

// The rebuilt dist/ on disk.
const built = new Set<string>();
async function walk(dir: string) {
  for await (const e of Deno.readDir(dir)) {
    const p = join(dir, e.name);
    if (e.isSymlink) fail(`symlink in rebuilt dist: ${p}`);
    else if (e.isDirectory) await walk(p);
    else if (e.isFile) built.add(p);
    else fail(`not a regular file: ${p}`);
  }
}
try {
  if (!(await Deno.lstat(dist)).isDirectory) {
    console.error(`${dist} is not a real directory (symlink?)`);
    Deno.exit(1);
  }
  await walk(dist);
} catch {
  console.error(`no rebuilt ${dist}/`);
  Deno.exit(1);
}

const same = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((v, i) => v === b[i]);
for (const [path, sha] of committed) {
  if (!built.has(path)) {
    fail(`missing after rebuild: ${path}`);
    continue;
  }
  const want = await git(["cat-file", "blob", sha]);
  if (!same(await Deno.readFile(path), want)) fail(`differs: ${path}`);
}
for (const path of built) {
  if (!committed.has(path)) fail(`new after rebuild: ${path}`);
}
if (bad) {
  console.error(`REFUSING: rebuilt ${dist} differs from HEAD (${bad})`);
  Deno.exit(1);
}
console.log(`${dist}: ${committed.size} file(s) equal HEAD`);
