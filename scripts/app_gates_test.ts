// Tests for the app gates: content-hash.ts (apps:), app-binaries.ts,
// app-inventory.sh and gen-readme.ts (app section). Each test builds a small
// app-only extension in a temp git repo, so no app fixture lives in this repo.
import { assert, assertEquals, assertNotEquals } from "jsr:@std/assert@1.0.13";
import { dirname, fromFileUrl, join } from "jsr:@std/path@1.0.8";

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
  await write(
    root,
    "demo/web/bun.lock",
    '{ "packages": { "@example/font": ["@example/font@1.2.3", "", {}, "sha512-x"] } }\n',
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

Deno.test("content-hash: extensions in this repo have no apps and no binaries", async () => {
  for await (const e of Deno.readDir(repo)) {
    const m = join(e.name, "manifest.yaml");
    try {
      await Deno.stat(join(repo, m));
    } catch {
      continue;
    }
    const args = ["run", "-q", "--allow-read", "scripts/content-hash.ts", m];
    const all = await deno([...args, "--list"], repo);
    assertEquals(all.code, 0, all.err);
    assertEquals(
      (await deno([...args, "--list-text"], repo)).out,
      all.out,
      `${m}: text list differs from the full list`,
    );
    assertEquals((await deno([...args, "--apps"], repo)).out, "");
  }
});

const binaries = (root: string) =>
  deno([
    "run",
    "-q",
    "--allow-read",
    "--allow-run",
    "scripts/app-binaries.ts",
    "demo/manifest.yaml",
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

Deno.test("app-binaries: refuses an installed version that bun.lock does not lock", async () => {
  const root = await fixture();
  await write(
    root,
    "demo/web/node_modules/@example/font/package.json",
    JSON.stringify({ name: "@example/font", version: "9.9.9" }),
  );
  assertEquals((await binaries(root)).code, 1);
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
