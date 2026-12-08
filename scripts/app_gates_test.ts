// Tests for the app gates: content-hash.ts (apps:), app-binaries.ts,
// app-inventory.sh and gen-readme.ts (app section). Each test builds a small
// app-only extension in a temp git repo, so no app fixture lives in this repo.
import { assert, assertEquals, assertNotEquals } from "jsr:@std/assert@1.0.13";
import { dirname, fromFileUrl, join } from "jsr:@std/path@1.0.8";
import { encodeBase64 } from "jsr:@std/encoding@1.0.5/base64";

const scripts = dirname(fromFileUrl(import.meta.url));
const repo = dirname(scripts);
const FONT = new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0, 1, 2, 3, 4]); // "wOF2" + NUL

async function run(cmd: string, args: string[], cwd: string) {
  const out = await new Deno.Command(cmd, {
    args,
    cwd,
    stdout: "piped",
    stderr: "piped",
    env: { SLOG_BOG_DENYLIST: "" },
  }).output();
  const dec = new TextDecoder();
  return {
    code: out.code,
    out: dec.decode(out.stdout),
    err: dec.decode(out.stderr),
  };
}
const deno = (args: string[], cwd: string) => run(Deno.execPath(), args, cwd);
const lines = (s: string) => s.split("\n").filter(Boolean);

/** A minimal ustar .tgz holding the given files. */
async function tgz(
  files: Record<string, Uint8Array<ArrayBuffer>>,
): Promise<Uint8Array<ArrayBuffer>> {
  const enc = new TextEncoder();
  const blocks: Uint8Array<ArrayBuffer>[] = [];
  for (const [name, body] of Object.entries(files)) {
    const h = new Uint8Array(512);
    const put = (o: number, s: string) => h.set(enc.encode(s), o);
    put(0, name);
    put(100, "0000644\0");
    put(108, "0000000\0");
    put(116, "0000000\0");
    put(124, body.length.toString(8).padStart(11, "0") + "\0");
    put(136, "00000000000\0");
    put(148, "        ");
    put(156, "0");
    put(257, "ustar\0");
    put(263, "00");
    const sum = h.reduce((a, b) => a + b, 0);
    put(148, sum.toString(8).padStart(6, "0") + "\0 ");
    blocks.push(h, body, new Uint8Array((512 - (body.length % 512)) % 512));
  }
  blocks.push(new Uint8Array(1024));
  const tar = new Uint8Array(await new Blob(blocks).arrayBuffer());
  return new Uint8Array(
    await new Response(
      new Blob([tar]).stream().pipeThrough(new CompressionStream("gzip")),
    ).arrayBuffer(),
  );
}
const sri = async (b: Uint8Array<ArrayBuffer>) =>
  "sha512-" + encodeBase64(await crypto.subtle.digest("SHA-512", b));

async function write(root: string, rel: string, data: string | Uint8Array) {
  await Deno.mkdir(dirname(join(root, rel)), { recursive: true });
  if (typeof data === "string") await Deno.writeTextFile(join(root, rel), data);
  else await Deno.writeFile(join(root, rel), data);
}

/** A temp repo with scripts/, templates/, a root README and demo/ (one app, web/). */
async function fixture(): Promise<string> {
  // realPath: macOS temp dirs sit behind a symlink.
  const root = await Deno.realPath(await Deno.makeTempDir());
  for (
    const f of [
      "content-hash.ts",
      "classify.ts",
      "dist-matches-head.ts",
      "app-binaries.ts",
      "app-inventory.sh",
      "gen-readme.ts",
    ]
  ) {
    await Deno.copyFile(join(scripts, f), join(root, "scripts", f)).catch(
      async () => {
        await Deno.mkdir(join(root, "scripts"), { recursive: true });
        await Deno.copyFile(join(scripts, f), join(root, "scripts", f));
      },
    );
  }
  await Deno.chmod(join(root, "scripts", "app-inventory.sh"), 0o755);
  await write(
    root,
    "templates/README.md.tmpl",
    await Deno.readTextFile(join(repo, "templates", "README.md.tmpl")),
  );
  await write(
    root,
    "README.md",
    "# Repo\n\n<!-- extensions:start -->\n<!-- extensions:end -->\n",
  );
  await write(root, ".gitignore", "node_modules/\n.swamp-platform/\n");
  await write(
    root,
    "demo/manifest.yaml",
    [
      "manifestVersion: 1",
      'name: "@example/demo"',
      "version: 2026.12.08.1",
      "description: A demo app.",
      "repository: https://example.com/demo",
      "license: MIT",
      "paths:",
      "  base: manifest",
      "apps:",
      "  - web",
      "",
    ].join("\n"),
  );
  await write(
    root,
    "demo/readme.vars.yaml",
    [
      'package: "@example/demo"',
      "purpose: A demo app.",
      "example: |",
      "  # nothing to configure",
      "security: Read-only.",
      "",
    ].join("\n"),
  );
  await write(
    root,
    "demo/web/app.yaml",
    [
      'name: "@example/demo"',
      'title: "Demo"',
      "entry: dist/index.html",
      "bridge: 1",
      'platform: "1.7"',
      "capabilities: [data:read]",
      "run: []",
      "methods: []",
      "",
    ].join("\n"),
  );
  await write(
    root,
    "demo/web/package.json",
    JSON.stringify({ dependencies: { "@example/font": "1.2.3" } }),
  );
  const pkgTgz = await tgz({
    "package/package.json": new TextEncoder().encode(
      '{"name":"@example/font","version":"1.2.3"}',
    ),
    "package/files/f.woff2": FONT,
  });
  await write(root, "tgz/@example__font-1.2.3.tgz", pkgTgz);
  await write(
    root,
    "demo/web/bun.lock",
    `{\n  "packages": {\n    "@example/font": ["@example/font@1.2.3", "", {}, "${await sri(
      pkgTgz,
    )}"],\n  },\n}\n`,
  );
  await write(root, "demo/web/src/main.tsx", "export const x = 1;\n");
  await write(root, "demo/web/src/main_test.ts", "export const t = 1;\n");
  await write(root, "demo/web/dist/index.html", "<!doctype html><p>demo</p>\n");
  await write(root, "demo/web/dist/assets/f-abc123.woff2", FONT);
  await write(
    root,
    "demo/web/node_modules/@example/font/package.json",
    JSON.stringify({ name: "@example/font", version: "1.2.3" }),
  );
  await write(root, "demo/web/node_modules/@example/font/files/f.woff2", FONT);
  await run("git", ["init", "-q"], root);
  await run("git", ["add", "-A"], root);
  return root;
}

const hash = (root: string, ...args: string[]) =>
  deno([
    "run",
    "-q",
    "--allow-read",
    "--allow-run",
    "scripts/content-hash.ts",
    "demo/manifest.yaml",
    ...args,
  ], root);

Deno.test("content-hash: apps: adds app.yaml, package.json, bun.lock and dist/, not sources", async () => {
  const root = await fixture();
  const r = await hash(root, "--list");
  assertEquals(r.code, 0, r.err);
  assertEquals(lines(r.out), [
    "demo/manifest.yaml",
    "demo/web/app.yaml",
    "demo/web/bun.lock",
    "demo/web/dist/assets/f-abc123.woff2",
    "demo/web/dist/index.html",
    "demo/web/package.json",
  ]);
  assertEquals(lines((await hash(root, "--apps")).out), ["demo/web"]);
});

Deno.test("content-hash: text and binary split", async () => {
  const root = await fixture();
  assertEquals(lines((await hash(root, "--list-binary")).out), [
    "demo/web/dist/assets/f-abc123.woff2",
  ]);
  const text = lines((await hash(root, "--list-text")).out);
  assert(!text.some((f) => f.endsWith(".woff2")));
  assert(text.includes("demo/web/dist/index.html"));
});

Deno.test("content-hash: one changed dist byte changes the hash", async () => {
  const root = await fixture();
  const a = (await hash(root)).out;
  await write(root, "demo/web/dist/index.html", "<!doctype html><p>demO</p>\n");
  assertNotEquals((await hash(root)).out, a);
});

Deno.test("content-hash: stops when the app payload cannot be made", async (t) => {
  await t.step("no dist/", async () => {
    const root = await fixture();
    await Deno.remove(join(root, "demo/web/dist"), { recursive: true });
    assertEquals((await hash(root, "--list")).code, 1);
  });
  await t.step("empty dist/", async () => {
    const root = await fixture();
    await Deno.remove(join(root, "demo/web/dist"), { recursive: true });
    await Deno.mkdir(join(root, "demo/web/dist"));
    assertEquals((await hash(root)).code, 1);
  });
  await t.step("no bun.lock", async () => {
    const root = await fixture();
    await Deno.remove(join(root, "demo/web/bun.lock"));
    assertEquals((await hash(root, "--list")).code, 1);
  });
  await t.step("a symlink in dist/", async () => {
    const root = await fixture();
    await Deno.symlink("/etc/hosts", join(root, "demo/web/dist/link"));
    assertEquals((await hash(root, "--list")).code, 1);
  });
});

Deno.test("content-hash: extensions without apps list only text and no app folders", async () => {
  for await (const e of Deno.readDir(repo)) {
    const m = join(e.name, "manifest.yaml");
    try {
      await Deno.stat(join(repo, m));
    } catch {
      continue;
    }
    const args = [
      "run",
      "-q",
      "--allow-read",
      "--allow-run",
      "scripts/content-hash.ts",
      m,
    ];
    const apps = await deno([...args, "--apps"], repo);
    assertEquals(apps.code, 0, apps.err);
    if (apps.out) continue; // an app extension: covered by the fixture tests
    const all = await deno([...args, "--list"], repo);
    assertEquals(all.code, 0, all.err);
    assertEquals(
      (await deno([...args, "--list-text"], repo)).out,
      all.out,
      `${m}: text list differs from the full list`,
    );
  }
});

Deno.test("classify: invalid UTF-8 with no NUL and a text extension is binary", async () => {
  const root = await fixture();
  await write(
    root,
    "demo/web/dist/odd.js",
    new Uint8Array([0x61, 0xff, 0xfe, 0x62]),
  );
  const bin = lines((await hash(root, "--list-binary")).out);
  assert(bin.includes("demo/web/dist/odd.js"), bin.join(","));
  assert(
    !lines((await hash(root, "--list-text")).out).includes(
      "demo/web/dist/odd.js",
    ),
  );
});

Deno.test("app-inventory: a non-ASCII file name is listed, not dropped", async () => {
  const root = await fixture();
  await write(root, "demo/web/src/café.ts", "export const c = 1;\n");
  await run("git", ["add", "-A"], root);
  const r = await inventory(root);
  assertEquals(r.code, 0, r.err);
  assert(lines(r.out).includes("demo/web/src/café.ts"), r.out);
});

Deno.test("app-inventory and content-hash: paths.base typedDir puts the app in extensions/apps/", async () => {
  const root = await fixture();
  const m = await Deno.readTextFile(join(root, "demo/manifest.yaml"));
  await write(
    root,
    "demo/manifest.yaml",
    m.replace("  base: manifest", "  base: typedDir"),
  );
  await Deno.mkdir(join(root, "extensions/apps"), { recursive: true });
  await Deno.rename(join(root, "demo/web"), join(root, "extensions/apps/web"));
  await run("git", ["add", "-A"], root);
  assertEquals(lines((await hash(root, "--apps")).out), [
    "extensions/apps/web",
  ]);
  const r = await inventory(root);
  assertEquals(r.code, 0, r.err);
  assert(lines(r.out).includes("extensions/apps/web/src/main_test.ts"), r.out);
});

const binaries = (root: string) =>
  deno([
    "run",
    "-q",
    "--allow-read",
    "--allow-run",
    "scripts/app-binaries.ts",
    "demo/manifest.yaml",
    "--tarballs",
    "tgz",
  ], root);

Deno.test("app-binaries: a font from a locked dependency passes, with its source", async () => {
  const root = await fixture();
  const r = await binaries(root);
  assertEquals(r.code, 0, r.err);
  assert(
    r.out.includes("demo/web/dist/assets/f-abc123.woff2") &&
      r.out.includes("@example/font@1.2.3/files/f.woff2"),
    r.out,
  );
});

Deno.test("app-binaries: refuses a binary with no source", async () => {
  const root = await fixture();
  await write(
    root,
    "demo/web/dist/assets/f-abc123.woff2",
    new Uint8Array([...FONT, 9]),
  );
  const r = await binaries(root);
  assertEquals(r.code, 1);
  assert(r.err.includes("NO-PROVENANCE"), r.err);
});

Deno.test("app-binaries: refuses a tarball whose sha512 is not bun.lock's integrity", async () => {
  const root = await fixture();
  const t = await Deno.readFile(join(root, "tgz/@example__font-1.2.3.tgz"));
  t[t.length - 1] ^= 1;
  await write(root, "tgz/@example__font-1.2.3.tgz", t);
  const r = await binaries(root);
  assertEquals(r.code, 1);
  assert(r.err.includes("integrity"), r.err);
});

Deno.test("app-binaries: refuses a dependency with no bun.lock entry", async () => {
  const root = await fixture();
  await write(root, "demo/web/bun.lock", '{ "packages": {} }\n');
  assertEquals((await binaries(root)).code, 1);
});

Deno.test("app-binaries: an edited node_modules file does not count as provenance", async () => {
  const root = await fixture();
  const edited = new Uint8Array([...FONT, 7]);
  await write(
    root,
    "demo/web/node_modules/@example/font/files/f.woff2",
    edited,
  );
  await write(root, "demo/web/dist/assets/f-abc123.woff2", edited);
  const r = await binaries(root);
  assertEquals(r.code, 1);
  assert(r.err.includes("NO-PROVENANCE"), r.err);
});

const inventory = (root: string) =>
  run(join(root, "scripts/app-inventory.sh"), ["demo"], root);

Deno.test("app-inventory: all public text incl. tests; no node_modules, no binaries", async () => {
  const root = await fixture();
  const r = await inventory(root);
  assertEquals(r.code, 0, r.err);
  const files = lines(r.out);
  assert(files.includes("demo/web/src/main_test.ts"), "tests are scanned");
  assert(files.includes("demo/web/src/main.tsx"));
  assert(files.includes("demo/web/dist/index.html"));
  assert(files.includes("demo/manifest.yaml"));
  assert(!files.some((f) => f.includes("node_modules")));
  assert(!files.some((f) => f.endsWith(".woff2")));
});

Deno.test("app-inventory: refuses a binary outside dist/", async () => {
  const root = await fixture();
  await write(root, "demo/web/src/logo.png", FONT);
  const r = await inventory(root);
  assertEquals(r.code, 1);
  assert(r.err.includes("demo/web/src/logo.png"), r.err);
});

Deno.test("gen-readme: an app-only extension gets an app section from app.yaml", async () => {
  const root = await fixture();
  const args = [
    "run",
    "--allow-read",
    "--allow-write",
    "--allow-run",
    "--allow-env",
    "scripts/gen-readme.ts",
  ];
  const w = await deno([...args, "demo"], root);
  assertEquals(w.code, 0, w.err);
  const readme = await Deno.readTextFile(join(root, "demo/README.md"));
  assert(readme.includes("## App `@example/demo`"), readme);
  assert(/Platform\s*\|\s*`1\.7`/.test(readme), readme);
  assert(/Capabilities\s*\|\s*`data:read`/.test(readme), readme);
  assert(/Workflows it runs\s*\|\s*none/.test(readme), readme);
  const c = await deno([...args, "--check"], root);
  assertEquals(c.code, 0, c.err);
});

const commit = (root: string) =>
  run("git", [
    "-c",
    "user.name=t",
    "-c",
    "user.email=t@example.com",
    "commit",
    "-q",
    "-m",
    "fixture",
  ], root);
const distCheck = (root: string) =>
  deno([
    "run",
    "-q",
    "--allow-read",
    "--allow-run=git",
    "scripts/dist-matches-head.ts",
    "demo/web",
  ], root);

Deno.test("dist-matches-head: a rebuilt dist/ must equal HEAD byte for byte", async (t) => {
  await t.step("equal passes", async () => {
    const root = await fixture();
    await commit(root);
    const r = await distCheck(root);
    assertEquals(r.code, 0, r.err);
  });
  await t.step("a changed byte fails, even when staged", async () => {
    const root = await fixture();
    await commit(root);
    await write(
      root,
      "demo/web/dist/index.html",
      "<!doctype html><p>demO</p>\n",
    );
    await run("git", ["add", "-A"], root);
    assertEquals((await distCheck(root)).code, 1);
  });
  await t.step("a CRLF rebuild of an LF file fails", async () => {
    const root = await fixture();
    await commit(root);
    await write(
      root,
      "demo/web/dist/index.html",
      "<!doctype html><p>demo</p>\r\n",
    );
    assertEquals((await distCheck(root)).code, 1);
  });
  await t.step("a new file fails, even when git ignores it", async () => {
    const root = await fixture();
    await write(root, ".gitignore", "node_modules/\n.swamp-platform/\n*.map\n");
    await commit(root);
    await write(root, "demo/web/dist/index.js.map", "{}\n");
    assertEquals((await distCheck(root)).code, 1);
  });
  await t.step("a missing file fails", async () => {
    const root = await fixture();
    await commit(root);
    await Deno.remove(join(root, "demo/web/dist/index.html"));
    assertEquals((await distCheck(root)).code, 1);
  });
});

Deno.test("app-inventory: refuses a file name with a newline", async () => {
  const root = await fixture();
  await write(root, "demo/web/src/main.tsx\n", "export const hidden = 1;\n");
  const r = await inventory(root);
  assertEquals(r.code, 1, r.out);
  assert(r.err.includes("newline"), r.err);
});

Deno.test("app-inventory: fails when its payload list fails (no bun.lock)", async () => {
  const root = await fixture();
  await Deno.remove(join(root, "demo/web/bun.lock"));
  assertEquals((await inventory(root)).code, 1);
});

Deno.test("app-binaries: only font and image binaries may ship", async () => {
  const root = await fixture();
  await write(root, "demo/web/dist/assets/x.wasm", FONT);
  const r = await binaries(root);
  assertEquals(r.code, 1);
  assert(r.err.includes("NOT-AN-ASSET"), r.err);
});

Deno.test("app-binaries: a dependency file renamed to another asset kind fails", async () => {
  const root = await fixture();
  await write(root, "demo/web/dist/assets/logo.png", FONT); // woff2 bytes as .png
  const r = await binaries(root);
  assertEquals(r.code, 1);
  assert(r.err.includes("KIND-MISMATCH"), r.err);
});

Deno.test("content-hash: refuses an app entry that is not a plain relative folder", async () => {
  for (const bad of ["../web", "/web", "web\nother", "a//b"]) {
    const root = await fixture();
    const m = await Deno.readTextFile(join(root, "demo/manifest.yaml"));
    await write(
      root,
      "demo/manifest.yaml",
      m.replace("  - web", `  - ${JSON.stringify(bad)}`),
    );
    assertEquals((await hash(root, "--apps")).code, 1, bad);
  }
});

Deno.test("dist-matches-head: a symlinked dist/ root fails", async () => {
  const root = await fixture();
  await commit(root);
  await Deno.rename(join(root, "demo/web/dist"), join(root, "realdist"));
  await Deno.symlink(join(root, "realdist"), join(root, "demo/web/dist"));
  assertEquals((await distCheck(root)).code, 1);
});
