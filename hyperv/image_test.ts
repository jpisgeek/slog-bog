import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { model } from "./image.ts";
import type { Ctx } from "./_lib/transport.ts";

Deno.test("image: published model and live check scope", () => {
  assertEquals(model.type, "@jpisgeek/hyperv/image");
  assertEquals(model.version, "2026.12.26.3");
  assertEquals(Object.keys(model.methods), [
    "buildWindowsImage",
    "uploadImage",
    "deleteDisk",
  ]);
  assertEquals(model.checks["host-answers"].appliesTo, [
    "buildWindowsImage",
    "uploadImage",
    "deleteDisk",
  ]);
  assertEquals(Object.keys(model.resources), ["image", "upload", "diskDelete"]);
});

Deno.test("image: deleteDisk accepts a valid reply and refuses an extra field", async () => {
  const path = "C:\\VMs\\vm1\\child.avhdx";
  const reply = {
    path,
    vhdType: "Differencing",
    parentPath: "C:\\images\\base.vhdx",
  };
  const replies = [reply, { ...reply, unexpected: true }];
  const writes: string[] = [];
  const ctx: Ctx = {
    modelType: model.type,
    modelId: "fixture",
    globalArgs: { host: "hv.example", sshUser: "admin" },
    signal: new AbortController().signal,
    logger: { info() {}, warning() {} },
    writeResource(spec) {
      writes.push(spec);
      return Promise.resolve(spec);
    },
  };
  const method = model.methods.deleteDisk;
  const run = () =>
    method.execute(method.arguments.parse({ path, confirmPath: path }), ctx);
  const real = Deno.Command;
  class FakeSsh {
    constructor(cmd: string) {
      assertEquals(cmd, "ssh");
    }
    spawn() {
      return {
        stdout: new Blob([JSON.stringify(replies.shift())]).stream(),
        stderr: new Blob([]).stream(),
        stdin: new WritableStream(),
        status: Promise.resolve({ success: true, code: 0, signal: null }),
        kill() {},
      };
    }
  }
  try {
    Deno.Command = FakeSsh as unknown as typeof Deno.Command;
    assertEquals(await run(), ["diskDelete"]);
    await assertRejects(run, Error, "did not match the expected shape");
    assertEquals(writes, ["diskDelete"]);
    assertEquals(replies, []);
  } finally {
    Deno.Command = real;
  }
});

Deno.test("rebuild needs the exact output path before host work", async () => {
  const def = model.methods.buildWindowsImage;
  const outputPath = "C:\\images\\base.vhdx";
  for (const confirmReplace of [undefined, outputPath.toUpperCase()]) {
    const args = def.arguments.parse({
      isoPath: "C:\\iso\\win.iso",
      edition: "Pro",
      outputPath,
      rebuild: true,
      confirmReplace,
    });
    await assertRejects(
      () =>
        def.execute(
          args,
          { logger: { info() {}, warning() {} } } as unknown as Ctx,
        ),
      Error,
      "image-replace-confirmation-required",
    );
  }
});
