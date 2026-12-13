import { assert, assertEquals, assertThrows } from "jsr:@std/assert@1.0.13";
import {
  diskHealthy,
  GlobalArgsSchema,
  memoryHealthy,
  model,
  probes,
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
  const tmp = await Deno.makeTempDir();
  try {
    const dir = await Deno.realPath(tmp);
    await Deno.writeTextFile(`${dir}/.swamp.yaml`, "x: 1\n");
    const { written, c } = ctx({ hostLabel: "example-host" }, dir);
    // memory and disk need --allow-sys, which CI does not grant; their rules
    // are tested above. The record naming is shared by all three (save()).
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
  } finally {
    await Deno.remove(tmp, { recursive: true });
  }
});

Deno.test("workspace: a missing entry and a symlink are unhealthy", async () => {
  const tmp = await Deno.makeTempDir();
  try {
    const dir = await Deno.realPath(tmp);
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
  } finally {
    // Removes the symlink itself, never its target.
    await Deno.remove(tmp, { recursive: true });
  }
});

Deno.test("logs name the check and result, never the host or path", async () => {
  const dir = await Deno.makeTempDir();
  try {
    const { c, logs } = ctx({ hostLabel: "example-host" }, dir);
    await model.methods.workspace.execute({} as Record<string, never>, c);
    const text = logs.join("\n");
    assertEquals(text.includes("workspace"), true);
    assertEquals(text.includes("example-host"), false);
    assertEquals(text.includes(dir), false);
  } finally {
    await Deno.remove(dir, { recursive: true });
  }
});

Deno.test("memory: a reading below the floor is unhealthy; a failed read names no detail", async () => {
  const saved = { ...probes };
  try {
    probes.uptime = () => 100;
    probes.memory = () => ({ total: 8e9, available: 1e8 });
    const low = ctx({ hostLabel: "example-host" }, "/repo");
    await model.methods.memory.execute({} as Record<string, never>, low.c);
    const rec = low.written[0];
    assertEquals([rec.spec, rec.name], ["summary", "memory"]);
    assertEquals((rec.data as { healthy: boolean }).healthy, false);
    probes.memory = () => ({ total: 8e9, available: 4e9 });
    const ok = ctx({ hostLabel: "example-host" }, "/repo");
    await model.methods.memory.execute({} as Record<string, never>, ok.c);
    assertEquals((ok.written[0].data as { healthy: boolean }).healthy, true);
    probes.memory = () => {
      throw new Error("raw detail /private/path");
    };
    const bad = ctx({ hostLabel: "example-host" }, "/repo");
    const err = await model.methods.memory.execute(
      {} as Record<string, never>,
      bad.c,
    ).then(() => null, (e: Error) => e);
    assertEquals(err?.message, "Memory check failed: memory could not be read");
    assertEquals(bad.written.length, 0);
    probes.memory = () => ({ total: 8e9, available: 4e9 });
    probes.uptime = () => {
      throw new Error("raw detail /private/path");
    };
    const noUptime = ctx({ hostLabel: "example-host" }, "/repo");
    const err2 = await model.methods.memory.execute(
      {} as Record<string, never>,
      noUptime.c,
    ).then(() => null, (e: Error) => e);
    assertEquals(
      err2?.message,
      "Memory check failed: uptime could not be read",
    );
    assertEquals(noUptime.written.length, 0);
  } finally {
    Object.assign(probes, saved);
  }
});

Deno.test("disk: both floors apply; a failed statfs never leaks the path", async () => {
  const saved = { ...probes };
  try {
    probes.statfs = () =>
      Promise.resolve({ blocks: 1000, bsize: 1e8, bavail: 30 });
    const low = ctx({ hostLabel: "example-host" }, "/repo");
    await model.methods.disk.execute({} as Record<string, never>, low.c);
    assertEquals(low.written[0].name, "disk");
    // 3 GB available: under the 10 GiB default floor.
    assertEquals((low.written[0].data as { healthy: boolean }).healthy, false);
    probes.statfs = () =>
      Promise.resolve({ blocks: 1000, bsize: 1e9, bavail: 500 });
    const ok = ctx({ hostLabel: "example-host" }, "/repo");
    await model.methods.disk.execute({} as Record<string, never>, ok.c);
    assertEquals((ok.written[0].data as { healthy: boolean }).healthy, true);
    probes.statfs = () => Promise.reject(new Error("ENOENT /repo/secret"));
    const bad = ctx({ hostLabel: "example-host" }, "/repo");
    const err = await model.methods.disk.execute(
      {} as Record<string, never>,
      bad.c,
    ).then(() => null, (e: Error) => e);
    assertEquals(
      err?.message,
      "Disk check failed: the volume could not be read",
    );
    assertEquals(bad.written.length, 0);
  } finally {
    Object.assign(probes, saved);
  }
});

Deno.test("method arguments accept the global arguments swamp passes with them", () => {
  // swamp validates method arguments together with the definition's global
  // arguments, so a strict empty schema rejects every run.
  const globals = GlobalArgsSchema.parse({ hostLabel: "example-host" });
  for (const name of ["memory", "disk", "workspace"] as const) {
    assert(model.methods[name].arguments.safeParse(globals).success, name);
  }
});

Deno.test("the last upgrade targets the model version and changes nothing", () => {
  const last = model.upgrades.at(-1)!;
  assertEquals(last.toVersion, model.version);
  const old = { hostLabel: "example-host", memoryMinAvailableBytes: 1024 };
  assertEquals(last.upgradeAttributes({ ...old }), old);
});
