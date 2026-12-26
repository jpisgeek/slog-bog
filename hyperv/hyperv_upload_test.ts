import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import { model, UploadImageArgsSchema, UploadSchema } from "./image.ts";
import { model as old } from "./hyperv.ts";
import { scpArgs, sshArgs } from "./_lib/transport.ts";

const globalArgs = {
  host: "hv.example",
  user: "admin",
  port: 2222,
  timeoutSec: 60,
};
const args = {
  localPath: "/tmp/cloud image.vhdx",
  destPath: "C:\\VMs\\cloud image.vhdx",
  sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
};

Deno.test("uploadImage validates paths, digest and timeout and changes both types", () => {
  assertEquals(
    UploadImageArgsSchema.parse({
      ...globalArgs,
      ...args,
      timeoutSec: undefined,
    }),
    { ...args, timeoutSec: 1800 },
  );
  for (
    const bad of [
      { localPath: "relative.vhdx" },
      { localPath: "/a.iso" },
      { destPath: "C:\\..\\b.vhdx" },
      { destPath: "C:\\a.iso" },
      { sha256: args.sha256.toUpperCase() },
      { sha256: "0".repeat(63) },
      { timeoutSec: 59 },
      { timeoutSec: 3601 },
    ]
  ) {
    assert(!UploadImageArgsSchema.safeParse({ ...args, ...bad }).success);
  }
  for (const type of [model, old]) {
    assert(type.methods.uploadImage === model.methods.uploadImage);
    assert(type.checks["host-answers"].appliesTo.includes("uploadImage"));
    assert(type.resources.upload.schema === UploadSchema);
  }
});

Deno.test("scp pins SSH options, host, port and a single Windows path", () => {
  const argv = scpArgs(globalArgs, args.localPath, args.destPath);
  assertEquals(argv, [
    ...sshArgs(globalArgs, "").slice(0, -5),
    "-P",
    "2222",
    "--",
    args.localPath,
    "admin@hv.example:C:/VMs/cloud image.vhdx.partial",
  ]);
  for (
    const host of ["-oProxyCommand=x", "name@other", "host:2222", "host x"]
  ) {
    assertThrows(() =>
      scpArgs({ ...globalArgs, host }, args.localPath, args.destPath)
    );
  }
});

const reserved = { fileId: "F".repeat(48) };
async function exercise(
  replies: unknown[],
  failure?: string,
  source = "abc",
  gone = true,
) {
  const path = await Deno.makeTempFile({ suffix: ".vhdx" });
  const real = Deno.Command;
  const calls: string[] = [];
  const scripts: string[] = [];
  const records: unknown[] = [];
  const controller = new AbortController();
  const silent = () => {};
  class FakeCommand {
    constructor(public cmd: string, public options: Deno.CommandOptions) {}
    spawn() {
      calls.push(this.cmd);
      const reply = replies.shift();
      if (this.cmd === "scp" && reply === "cancel") controller.abort();
      const success = typeof reply === "object";
      return {
        status: Promise.resolve({ success, code: success ? 0 : 1 }),
        stdout: new Blob([JSON.stringify(reply)]).stream(),
        stderr: new Blob(["PRIVATE hyperv-upload:" + String(reply)]).stream(),
        stdin: new WritableStream({
          write(chunk) {
            scripts.push(new TextDecoder().decode(chunk));
          },
        }),
        kill() {},
      };
    }
  }
  try {
    await Deno.writeTextFile(path, source);
    if (source === "link") await Deno.symlink(path, path + ".vhdx");
    Deno.Command = FakeCommand as unknown as typeof Deno.Command;
    const run = () =>
      model.methods.uploadImage.execute(
        UploadImageArgsSchema.parse({
          ...args,
          localPath: source === "link" ? path + ".vhdx" : path,
        }),
        {
          globalArgs,
          signal: controller.signal,
          modelId: "test",
          modelType: model.type,
          logger: { info: silent, warning: silent },
          writeResource(spec, _id, row) {
            assertEquals(spec, "upload");
            records.push(row);
            return Promise.resolve({});
          },
        },
      );
    if (failure) {
      const error = await assertRejects(run, Error, failure);
      assert(!error.message.includes("PRIVATE"));
      assertEquals(records, []);
      if (calls.includes("scp")) {
        assertStringIncludes(
          error.message,
          gone ? "partial gone" : "partial not confirmed gone",
        );
        assertStringIncludes(scripts.at(-1)!, "Remove-Item -LiteralPath");
      }
    } else {
      await run();
      assertEquals(records.length, 1);
      const row = UploadSchema.parse(records[0]);
      assertEquals({ ...row, elapsedMs: 0, uploadedAt: "" }, {
        destPath: args.destPath,
        sizeBytes: 3,
        sha256: args.sha256,
        elapsedMs: 0,
        uploadedAt: "",
      });
    }
    assertEquals(replies, []);
    return { calls, scripts };
  } finally {
    Deno.Command = real;
    if (source === "link") await Deno.remove(path + ".vhdx");
    await Deno.remove(path);
  }
}

Deno.test("a bad hash or symlink stops before the first spawn", async () => {
  assertEquals(
    (await exercise([], "local image hash mismatch", "bad")).calls,
    [],
  );
  assertEquals((await exercise([], "regular file", "link")).calls, []);
});
for (
  const reason of [
    "destination-exists",
    "partial-exists",
    "folder-missing",
    "outside-root",
    "attached",
    "space",
  ]
) {
  Deno.test("upload preflight refuses " + reason, async () => {
    const result = await exercise([reason], "upload-" + reason);
    assertEquals(result.calls, ["ssh"]);
    assertStringIncludes(result.scripts[0], "hyperv-upload:" + reason);
  });
}
Deno.test("upload checks both hashes and moves without overwrite", async () => {
  const { calls, scripts } = await exercise([reserved, {}, { done: true }]);
  assertEquals(calls, ["ssh", "scp", "ssh"]);
  assertStringIncludes(
    scripts[1],
    "Get-FileHash -LiteralPath $partial -Algorithm SHA256",
  );
  assertStringIncludes(scripts[1], "[IO.File]::Move($partial, $dest)");
});
for (
  const reason of [
    "hash-mismatch",
    "rename-failed",
    "destination-exists",
    "partial-changed",
  ]
) {
  Deno.test("upload cleans up after " + reason, async () => {
    const { calls } = await exercise(
      [reserved, {}, reason, { gone: true }],
      "upload-" + reason,
    );
    assertEquals(calls, ["ssh", "scp", "ssh", "ssh"]);
  });
}
Deno.test("scp failure and cancellation report the cleanup result", async () => {
  await exercise(
    [reserved, "failed", { gone: false }],
    "scp failed",
    "abc",
    false,
  );
  await exercise([reserved, "cancel", { gone: true }], "cancelled");
});
