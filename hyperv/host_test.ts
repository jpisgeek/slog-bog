import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { model } from "./host.ts";
import type { Ctx } from "./_lib/transport.ts";

Deno.test("host: published model and live check scope", () => {
  assertEquals(model.type, "@jpisgeek/hyperv/host");
  assertEquals(model.version, "2026.12.26.3");
  assertEquals(Object.keys(model.methods), [
    "restartHost",
    "waitHost",
    "gpuState",
    "discover",
  ]);
  assertEquals(model.checks["host-answers"].appliesTo, ["restartHost"]);
  assertEquals(Object.keys(model.resources), [
    "gpu",
    "hostRestart",
    "hostBoot",
    "vmHost",
    "vmSwitch",
    "vm",
  ]);
});

Deno.test("host: gpuState accepts a valid reply and refuses an extra field", async () => {
  const reply = {
    partitionable: [],
    hostDevices: [],
    adapters: [],
    vmDevices: [],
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
  const method = model.methods.gpuState;
  const run = () => method.execute(method.arguments.parse({}), ctx);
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
    assertEquals(await run(), ["gpu"]);
    await assertRejects(run, Error, "did not match the expected shape");
    assertEquals(writes, ["gpu"]);
    assertEquals(replies, []);
  } finally {
    Deno.Command = real;
  }
});
