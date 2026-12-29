/**
 * gen-readme.ts with `pages: true` (one page per type), and the proof that
 * the key is off by default: every committed README still matches.
 */
import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { join } from "jsr:@std/path@1.0.8";

const ROOT = new URL("..", import.meta.url).pathname;
const SCRIPT = join(ROOT, "scripts/gen-readme.ts");

async function gen(cwd: string, args: string[]) {
  const out = await new Deno.Command(Deno.execPath(), {
    args: ["run", "-A", SCRIPT, ...args],
    cwd,
    stdout: "piped",
    stderr: "piped",
  }).output();
  return {
    code: out.code,
    text: new TextDecoder().decode(out.stdout) +
      new TextDecoder().decode(out.stderr),
  };
}

Deno.test("without pages, every committed README in the repo is unchanged", async () => {
  const { code, text } = await gen(ROOT, ["--check"]);
  assertEquals(code, 0, text);
  assert(!text.includes("DRIFT"), text);
});

const MODEL = (type: string, method: string) => `
import { z } from "npm:zod@4";
export const model = {
  type: "${type}",
  version: "2026.12.26.1",
  globalArguments: z.object({ host: z.string().describe("Host.") }),
  resources: {},
  methods: {
    ${method}: {
      description: "Does ${method}.",
      arguments: z.object({}),
      execute: () => Promise.resolve([]),
    },
  },
};
`;

async function fixture(additional: string[]): Promise<string> {
  const dir = await Deno.makeTempDir();
  await Deno.mkdir(join(dir, "templates"));
  for (
    const t of ["README.md.tmpl", "README.index.md.tmpl", "README.type.md.tmpl"]
  ) {
    await Deno.copyFile(join(ROOT, "templates", t), join(dir, "templates", t));
  }
  await Deno.writeTextFile(
    join(dir, "README.md"),
    "# root\n\n<!-- extensions:start -->\n<!-- extensions:end -->\n",
  );
  const fx = join(dir, "fx");
  await Deno.mkdir(fx);
  await Deno.writeTextFile(join(fx, "a.ts"), MODEL("@me/fx", "oldThing"));
  await Deno.writeTextFile(join(fx, "b.ts"), MODEL("@me/fx/part", "newThing"));
  await Deno.writeTextFile(
    join(fx, "manifest.yaml"),
    [
      "manifestVersion: 1",
      'name: "@me/fx"',
      "version: 2026.12.26.1",
      "description: A fixture.",
      "repository: https://example.invalid/r/tree/main/fx",
      "paths:",
      "  base: manifest",
      "models:",
      "  - a.ts",
      "  - b.ts",
      "additionalFiles:",
      ...additional.map((f) => `  - ${f}`),
      "",
    ].join("\n"),
  );
  await Deno.writeTextFile(
    join(fx, "readme.vars.yaml"),
    [
      'package: "@me/fx"',
      "purpose: A fixture package.",
      "example: |",
      "  globalArguments:",
      "    host: <your-host>",
      "security: Nothing.",
      "pages: true",
      "typeSummaries:",
      '  "@me/fx": Still works; use the new types for new setups.',
      '  "@me/fx/part": The part.',
      "typeCaveats:",
      '  "@me/fx/part": A note for the part.',
      "",
    ].join("\n"),
  );
  return dir;
}

Deno.test("pages: an index with full links, and one page per type", async () => {
  const dir = await fixture(["README.md", "README-fx.md", "README-part.md"]);
  const w = await gen(dir, ["fx"]);
  assertEquals(w.code, 0, w.text);
  const index = await Deno.readTextFile(join(dir, "fx/README.md"));
  assertStringIncludes(
    index,
    "[`@me/fx/part`](https://example.invalid/r/blob/main/fx/README-part.md) | The part.",
  );
  assertStringIncludes(index, "Still works; use the new types for new setups.");
  assert(!index.includes("#### `newThing`"), "methods belong on the pages");
  assertStringIncludes(index, "## Example");
  assertStringIncludes(index, "## Security");
  const part = await Deno.readTextFile(join(dir, "fx/README-part.md"));
  assertStringIncludes(part, "# `@me/fx/part`");
  assertStringIncludes(part, "#### `newThing`");
  assert(!part.includes("oldThing"));
  assertStringIncludes(part, "A note for the part.");
  assertStringIncludes(
    part,
    "(https://example.invalid/r/blob/main/fx/README.md)",
  );
  const old = await Deno.readTextFile(join(dir, "fx/README-fx.md"));
  assertStringIncludes(old, "#### `oldThing`");
  // --check covers the pages: a page edited by hand is drift.
  assertEquals((await gen(dir, ["--check", "fx"])).code, 0);
  await Deno.writeTextFile(join(dir, "fx/README-part.md"), part + "edit\n");
  const c = await gen(dir, ["--check", "fx"]);
  assertEquals(c.code, 1);
  assertStringIncludes(c.text, "DRIFT  fx/README-part.md");
});

Deno.test("pages: a page missing from additionalFiles is an error", async () => {
  const dir = await fixture(["README.md", "README-fx.md"]);
  const w = await gen(dir, ["fx"]);
  assert(w.code !== 0);
  assertStringIncludes(w.text, "additionalFiles must list README-part.md");
});

Deno.test("firstUse: a section with the exact version, only when it is set", async () => {
  const dir = await fixture(["README.md", "README-fx.md", "README-part.md"]);
  const vars = join(dir, "fx/readme.vars.yaml");
  const readme = join(dir, "fx/README.md");
  const base = await Deno.readTextFile(vars);
  for (const text of [base, base.replace("pages: true\n", "")]) {
    await Deno.writeTextFile(vars, text);
    assertEquals((await gen(dir, ["fx"])).code, 0);
    assert(!(await Deno.readTextFile(readme)).includes("## First use"));
    await Deno.writeTextFile(vars, text + "firstUse: Do this first.\n");
    assertEquals((await gen(dir, ["fx"])).code, 0);
    const out = await Deno.readTextFile(readme);
    assertStringIncludes(out, "`swamp extension pull @me/fx@2026.12.26.1`");
    assertStringIncludes(out, "Do this first.");
    assertStringIncludes(out, "`swamp auth login`");
    assert(out.indexOf("## Install") < out.indexOf("## First use"));
    assert(out.indexOf("## First use") < out.indexOf("## Example"));
  }
});
