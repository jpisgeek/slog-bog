import { assert, assertEquals, assertThrows } from "jsr:@std/assert@1.0.13";
import {
  diskHealthy,
  GlobalArgsSchema,
  memoryHealthy,
  model,
  SummarySchema,
} from "./host_health.ts";

type Written = { spec: string; name: string; data: unknown };
function ctx(globalArgs: Record<string, unknown>, repoDir: string) {
  const written: Written[] = [];
  const logs: string[] = [];
  const log = (m: string, p?: Record<string, unknown>) =>
    logs.push(`${m} ${JSON.stringify(p)}`);
  return {
    written,
    logs,
    c: {
      repoDir,
      globalArgs,
      logger: { info: log, warning: log },
      writeResource: (spec: string, name: string, data: unknown) => {
        written.push({ spec, name, data });
        return Promise.resolve({ spec, name });
      },
    },
  };
}

Deno.test("thresholds are the adopter's, with generic defaults", () => {
  const d = GlobalArgsSchema.parse({});
  assertEquals(d.memoryMinAvailableBytes, 256 * 1024 ** 2);
  assertEquals(d.diskMinAvailableBytes, 10 * 1024 ** 3);
  assertEquals(d.diskMinAvailableFraction, 0.05);
  assertEquals(d.workspaceEntries, [{ name: ".swamp.yaml", kind: "file" }]);
  assertEquals(d.hostLabel, undefined);
  assert(memoryHealthy(300, 1000, 300));
  assert(!memoryHealthy(299, 1000, 300));
  assert(!memoryHealthy(10, 0, 1));
  assert(diskHealthy(100, 1000, 100, 0.1));
  assert(!diskHealthy(99, 1000, 50, 0.1));
  assert(!diskHealthy(2000, 1000, 1, 0));
});

Deno.test("workspace entries must be one safe path segment", () => {
  for (const name of ["..", ".", "a/b", "../x", "", "a b"]) {
    assertThrows(() =>
      GlobalArgsSchema.parse({ workspaceEntries: [{ name, kind: "file" }] })
    );
  }
  assertThrows(() => GlobalArgsSchema.parse({ hostLabel: "bad host" }));
});

Deno.test("each check writes its own record, named after the check", async () => {
  const dir = await Deno.realPath(await Deno.makeTempDir());
  await Deno.writeTextFile(`${dir}/.swamp.yaml`, "x: 1\n");
  const { written, c } = ctx({ hostLabel: "example-host" }, dir);
  // memory and disk need --allow-sys, which CI does not grant; their rules are
  // tested above. The record naming is shared by all three (save()).
  for (const m of ["workspace"] as const) {
    await model.methods[m].execute({} as Record<string, never>, c);
  }
  assertEquals(written.map((w) => [w.spec, w.name]), [
    ["summary", "workspace"],
  ]);
  for (const w of written) {
    const s = SummarySchema.parse(w.data);
    assertEquals(s.host, "example-host");
  }
  assertEquals(SummarySchema.parse(written[0].data).healthy, true);
});

Deno.test("workspace: a missing entry and a symlink are unhealthy", async () => {
  const dir = await Deno.realPath(await Deno.makeTempDir());
  await Deno.symlink("/", `${dir}/link`);
  const { written, c } = ctx({
    hostLabel: "example-host",
    workspaceEntries: [
      { name: "absent", kind: "file" },
      { name: "link", kind: "directory" },
    ],
  }, dir);
  await model.methods.workspace.execute({} as Record<string, never>, c);
  const s = SummarySchema.parse(written[0].data);
  assertEquals(s.healthy, false);
  assertEquals(s.facts, { expected: 2, present: 0, missing: 1, invalid: 1 });
});

Deno.test("logs name the check and result, never the host or path", async () => {
  const dir = await Deno.makeTempDir();
  const { c, logs } = ctx({ hostLabel: "example-host" }, dir);
  await model.methods.workspace.execute({} as Record<string, never>, c);
  const text = logs.join("\n");
  assertEquals(text.includes("workspace"), true);
  assertEquals(text.includes("example-host"), false);
  assertEquals(text.includes(dir), false);
});
