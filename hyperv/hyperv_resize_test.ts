import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
} from "jsr:@std/assert@1";
import { model as old, MUTATING_METHODS } from "./hyperv.ts";
import { model, VM_MUTATING_METHODS } from "./vm.ts";
import { refusalCode } from "./_lib/transport.ts";

const method = model.methods.resizeDisk;
const args = {
  vmName: "vm1",
  confirmName: "vm1",
  diskPath: "C:\\vm1.vhdx",
  sizeGb: 8,
  confirmGrow: true,
} as const;
const record = {
  vmName: args.vmName,
  diskPath: args.diskPath,
  oldSizeBytes: 2 ** 32,
  newSizeBytes: 2 ** 33,
  vhdType: "Dynamic",
};

Deno.test("resizeDisk requires exact confirmation, a VHDX and whole GiB", () => {
  assert(method === old.methods.resizeDisk);
  assert(VM_MUTATING_METHODS.includes("resizeDisk"));
  assert(MUTATING_METHODS.includes("resizeDisk"));
  for (const sizeGb of [1, 4096]) {
    assert(method.arguments.safeParse({ ...args, sizeGb }).success);
  }
  for (
    const bad of [
      { confirmName: "VM1" },
      { confirmGrow: false },
      { confirmGrow: undefined },
      { diskPath: "C:\\vm1.avhdx" },
      ...[0, 1.5, 4097].map((sizeGb) => ({ sizeGb })),
    ]
  ) {
    assertFalse(method.arguments.safeParse({ ...args, ...bad }).success);
  }
});

async function run(reply: unknown, writes: unknown[]) {
  const real = Deno.Command;
  let input = "";
  let calls = 0;
  const failed = typeof reply === "string";
  class FakeCommand {
    spawn() {
      calls++;
      return {
        stdin: new WritableStream<Uint8Array>({
          write(chunk) {
            input += new TextDecoder().decode(chunk);
          },
        }),
        stdout: new Blob([failed ? "" : JSON.stringify(reply)]).stream(),
        stderr: new Blob([failed ? "PRIVATE " + reply : ""]).stream(),
        status: Promise.resolve({ code: failed ? 1 : 0, success: !failed }),
        kill() {},
      };
    }
  }
  Deno.Command = FakeCommand as unknown as typeof Deno.Command;
  try {
    await method.execute(args, {
      signal: new AbortController().signal,
      modelType: model.type,
      modelId: "test",
      globalArgs: {
        host: "hv.example",
        user: "admin",
        port: 22,
        timeoutSec: 30,
      },
      logger: { info() {}, warning() {} },
      writeResource(spec, _id, data) {
        writes.push({ spec, data });
        return Promise.resolve({});
      },
    });
    assertEquals(calls, 1);
    return String(JSON.parse(input).script);
  } finally {
    Deno.Command = real;
  }
}

const refusals = [
  "VM must be Off",
  "VM must have no checkpoints",
  "disk must match one current drive",
  "disk shared with another VM",
  "disk size unreadable",
  "disk must be fixed or dynamic without a parent",
  "disk size must increase",
  "expected exactly one volume for the disk",
  "disk growth exceeds free space",
  "disk size exceeds volume size",
];
Deno.test("resizeDisk guards the change and verifies it inside one host work slot", async () => {
  const writes: unknown[] = [];
  const script = await run(record, writes);
  assertEquals(writes, [{ spec: "diskResize", data: record }]);
  const parts = script.split("Resize-VHD -Path $path -SizeBytes $bytes");
  assertEquals(parts.length, 2);
  const [before, after] = parts;
  for (
    const guard of [
      "$hostWork = Enter-HostWork",
      "$hits.Count -ne 1",
      "Assert-CaseInsensitivePath $path",
      "Get-VMHardDiskDrive -VM $vm | Where-Object",
      "Get-VmDrivePaths $other",
      "Get-DiskChain $drive",
      "Get-VHD -Path $path",
      "Get-Volume -FilePath $path",
      "$bytes -le $old",
      "SizeRemaining -lt ($bytes - $old)",
      "Size -lt $bytes",
      ...refusals,
    ]
  ) assert(before.includes(guard), guard);
  assert(after.includes("Get-VHD -Path $path"));
  assert(after.includes("disk size read-back differs"));
  assert(after.includes("finally { Exit-HostWork $hostWork }"));
});

Deno.test("resizeDisk classifies host refusals and never writes on failure", async () => {
  const writes: unknown[] = [];
  for (const refusal of [...refusals, "disk size read-back differs"]) {
    const error = await assertRejects(
      () => run(refusal, writes),
      Error,
      refusalCode(refusal),
    );
    assertFalse(error.message.includes("PRIVATE"));
  }
  for (
    const bad of [{ newSizeBytes: 1 }, { oldSizeBytes: record.newSizeBytes }, {
      vmName: "vm2",
    }, { diskPath: "C:\\other.vhdx" }]
  ) {
    await assertRejects(
      () => run({ ...record, ...bad }, writes),
      Error,
      "read-back differs",
    );
  }
  assertEquals(writes, []);
});
