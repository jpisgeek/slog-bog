import { fakeHolder } from "./test_source.ts";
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
  sshUser: "admin",
  port: 2222,
  sshTimeoutSec: 60,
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
      ...Array.from(
        "&;'$`%",
        (char) => ({ destPath: args.destPath.replace(" ", () => char) }),
      ),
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
    assert(
      type.methods.uploadImage.description ===
        model.methods.uploadImage.description,
    );
    assert(
      type.methods.uploadImage.arguments ===
        model.methods.uploadImage.arguments,
    );
    assert(type.checks["host-answers"].appliesTo.includes("uploadImage"));
    assert(type.resources.upload.schema === UploadSchema);
  }
});

Deno.test("scp pins SSH options, host, port and a single Windows path", () => {
  const argv = scpArgs(globalArgs, args.localPath, args.destPath);
  assertEquals(argv, [
    ...sshArgs(globalArgs, "").slice(0, -5),
    "-s",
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
  const timeout = AbortSignal.timeout;
  const deadline = new AbortController();
  const calls: string[] = [];
  const scripts: string[] = [];
  const records: unknown[] = [];
  const controller = new AbortController();
  const silent = () => {};
  let held = false, closed = false;
  const disconnect = Promise.withResolvers<
    { success: boolean; code: number }
  >();
  class FakeCommand {
    constructor(public cmd: string, public options: Deno.CommandOptions) {}
    spawn() {
      if (this.cmd === "ssh" && !closed && !held) {
        assertEquals(calls, []);
        held = true;
        const code = typeof replies[0] === "number"
          ? Number(replies.shift())
          : 1;
        const holder = fakeHolder(code, () => {
          held = false;
          closed = true;
        });
        return {
          ...holder,
          stderr: new Blob([code === 0 ? String(replies.shift()) : ""])
            .stream(),
          status: Promise.race([holder.status, disconnect.promise]),
        };
      }
      assert(held);
      calls.push(this.cmd);
      const reply = replies.shift();
      if (reply === reserved && replies[0] === "after reservation") {
        replies.shift();
        controller.abort();
      }
      if (
        this.cmd === "scp" &&
        (reply === "cancel" || reply === "cancel during transfer")
      ) controller.abort();
      if (reply === "holder lost") {
        const signal = this.options.signal!;
        disconnect.resolve({ success: false, code: 1 });
        return {
          status: new Promise((resolve) =>
            signal.addEventListener(
              "abort",
              () => resolve({ success: false }),
              { once: true },
            )
          ),
        };
      }
      if (reply === "timeout") {
        deadline.abort(new DOMException("timeout", "TimeoutError"));
      }
      if (this.cmd === "scp" && (reply === "cancel" || reply === "timeout")) {
        throw new Error("PRIVATE");
      }
      if (calls.length === 4) assert(!this.options.signal?.aborted);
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
    AbortSignal.timeout = (ms) =>
      ms === 1800000 ? deadline.signal : timeout.call(AbortSignal, ms);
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
        if (failure !== "upload holder lost") {
          assertStringIncludes(scripts.at(-1)!, "Remove-Item -LiteralPath");
        }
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
    if (calls.length || failure?.startsWith("host-")) assert(closed);
    return { calls, scripts };
  } finally {
    AbortSignal.timeout = timeout;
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
    "partial-create-failed",
    "reparse-path",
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
      [reserved, {}, reason, { gone: true, inPlace: false }],
      "upload-" + reason,
    );
    assertEquals(calls, ["ssh", "scp", "ssh", "ssh"]);
  });
}
Deno.test("scp failure and cancellation report the cleanup result", async () => {
  const cancelled = await exercise([reserved, "after reservation", {
    gone: true,
    inPlace: false,
  }], "upload cancelled; partial gone");
  assertEquals(cancelled.calls, ["ssh", "ssh"]);
  await exercise(
    [reserved, "failed", { gone: false, inPlace: false }],
    "scp failed",
    "abc",
    false,
  );
  await exercise(
    [reserved, "timeout", { gone: true, inPlace: false }],
    "upload timed out",
  );
  await exercise(
    [reserved, "cancel during transfer", { gone: true, inPlace: false }],
    "upload cancelled",
  );
  await exercise(
    [reserved, "cancel", { gone: true, inPlace: false }],
    "cancelled",
  );
});

for (const failure of ["lost reply", "timeout"]) {
  Deno.test("upload records a confirmed rename after " + failure, async () => {
    const { calls, scripts } = await exercise([reserved, {}, failure, {
      gone: true,
      inPlace: true,
    }]);
    assertEquals(calls, ["ssh", "scp", "ssh", "ssh"]);
    assertStringIncludes(
      scripts[2],
      "Test-SameText (Get-FileIdentity $dest) $Data.fileId",
    );
    assertStringIncludes(scripts[2], reserved.fileId);
  });
}
Deno.test("a missing partial alone does not confirm a rename", async () => {
  await exercise(
    [reserved, {}, "lost reply", { gone: true, inPlace: false }],
    "destination not confirmed",
  );
});

Deno.test("upload guidance covers Linux images and manual cleanup", async () => {
  for (const page of ["README.md", "README-vm.md"]) {
    const text = await Deno.readTextFile(new URL(page, import.meta.url));
    assertStringIncludes(
      text.replace(/\s+/g, " "),
      "`uploadImage` in `@jpisgeek/hyperv/image`",
    );
  }
  const image =
    (await Deno.readTextFile(new URL("README-image.md", import.meta.url)))
      .replace(/\s+/g, " ");
  assertStringIncludes(image, "upload-reparse-path");
  assertStringIncludes(image, "blocks retries and `deleteDisk` cannot remove");
  assertStringIncludes(image, "Delete the leftover file by hand on the host");
});

Deno.test("the scp command has a documented quality exception", async () => {
  const source = await Deno.readTextFile(new URL("image.ts", import.meta.url));
  assert(
    /\/\/ swamp-quality-ignore deno-command: .+\n\s*const child = new Deno\.Command\("scp"/
      .test(source),
  );
});
Deno.test("holder refuses before reservation or scp", async () => {
  for (
    const [message, code] of [
      ["Permission denied", "permission-denied"],
      ["Host key verification failed", "host-key-refused"],
      ["Connection refused", "connection-failed"],
      ["unknown", "upload holder failed"],
    ]
  ) {
    assertEquals((await exercise([0, message], code)).calls, []);
  }
  assertEquals((await exercise([2], "host-work-full")).calls, []);
  assertEquals((await exercise([3], "host-restart-running")).calls, []);
});

Deno.test("loss of the holder aborts scp and prevents unguarded remote work", async () => {
  const result = await exercise(
    [reserved, "holder lost"],
    "upload holder lost",
    "abc",
    false,
  );
  assertEquals(result.calls, ["ssh", "scp"]);
});
