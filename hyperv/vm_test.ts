import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { model } from "./vm.ts";
import type { Ctx } from "./_lib/transport.ts";

Deno.test("vm: published model and live check scope", () => {
  assertEquals(model.type, "@jpisgeek/hyperv/vm");
  assertEquals(model.version, "2026.12.26.3");
  assertEquals(Object.keys(model.methods), [
    "createVm",
    "provisionWindows",
    "provisionLinux",
    "waitReady",
    "consoleThumbnail",
    "guestExec",
    "setProcessor",
    "setMemory",
    "setNetworkAdapter",
    "resizeDisk",
    "attachIso",
    "detachIso",
    "start",
    "stop",
    "checkpoint",
    "restoreCheckpoint",
    "removeCheckpoint",
    "delete",
  ]);
  assertEquals(model.checks["host-answers"].appliesTo, [
    "createVm",
    "provisionWindows",
    "provisionLinux",
    "guestExec",
    "setProcessor",
    "setMemory",
    "setNetworkAdapter",
    "resizeDisk",
    "attachIso",
    "detachIso",
    "start",
    "stop",
    "checkpoint",
    "restoreCheckpoint",
    "removeCheckpoint",
    "delete",
  ]);
  assertEquals(Object.keys(model.resources), [
    "dvdDrive",
    "networkAdapter",
    "diskResize",
    "exec",
    "consoleThumbnail",
    "checkpoint",
    "vmReady",
    "vmSettings",
    "vm",
  ]);
});

Deno.test("vm: start accepts a valid reply and refuses an extra field", async () => {
  const reply = { state: "Running" };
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
  const method = model.methods.start;
  const run = () =>
    method.execute(method.arguments.parse({ vmName: "vm1" }), ctx);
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
    assertEquals(await run(), []);
    await assertRejects(run, Error, "did not match the expected shape");
    assertEquals(writes, []);
    assertEquals(replies, []);
  } finally {
    Deno.Command = real;
  }
});

Deno.test("package README lists start among operations that take a host slot", async () => {
  const readme = await Deno.readTextFile(
    new URL("./README.md", import.meta.url),
  );
  assertEquals(
    /VM and image work\s*\(`start`,[^)]*\)\s+holds a slot/.test(readme),
    true,
  );
});

Deno.test("package README keeps waitReady and its address option in separate code spans", async () => {
  const readme = await Deno.readTextFile(
    new URL("./README.md", import.meta.url),
  );
  assertEquals(
    /`waitReady`\s+with\s+`addressFrom: kvp-or-neighbor`/.test(readme),
    true,
  );
});
