import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { model } from "./updates.ts";
import type { Ctx } from "./_lib/transport.ts";

Deno.test("updates: published model and live check scope", () => {
  assertEquals(model.type, "@jpisgeek/hyperv/updates");
  assertEquals(model.version, "2026.12.26.3");
  assertEquals(Object.keys(model.methods), ["updatesScan", "updatesInstall"]);
  assertEquals(model.checks["host-answers"].appliesTo, ["updatesInstall"]);
  assertEquals(Object.keys(model.resources), ["updateScan", "updateInstall"]);
});

Deno.test("updates: updatesScan accepts a valid reply and refuses an extra field", async () => {
  const reply = {
    host: {
      osBuild: "26100.1000",
      lastBootTime: "2026-12-23T10:00:00.0000000Z",
      restartPending: {
        componentServicing: false,
        windowsUpdate: false,
        updateAgent: false,
        restartRequested: false,
      },
    },
    updates: [],
    leftovers: [],
    bootOrder: {
      firmwareType: 2,
      displayOrder: ["{9dea862c-5cdd-4e70-acc1-f32b344d4795}"],
      bootSequence: [],
      error: null,
    },
    vms: [],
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
  const method = model.methods.updatesScan;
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
    assertEquals(await run(), ["updateScan"]);
    await assertRejects(run, Error, "did not match the expected shape");
    assertEquals(writes, ["updateScan"]);
    assertEquals(replies, []);
  } finally {
    Deno.Command = real;
  }
});
