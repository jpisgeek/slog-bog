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
  assert(method.description === old.methods.resizeDisk.description);
  assert(method.arguments === old.methods.resizeDisk.arguments);
  assert(VM_MUTATING_METHODS.includes("resizeDisk"));
  assert(MUTATING_METHODS.includes("resizeDisk"));
  for (const sizeGb of [1, 4096]) {
    assert(method.arguments.safeParse({ ...args, sizeGb }).success);
  }
  for (
    const bad of [
      { confirmName: "VM1" },
      ...[59, 60.5, 3601].map((timeoutSec) => ({ timeoutSec })),
      { confirmGrow: false },
      { confirmGrow: undefined },
      { diskPath: "C:\\vm1.avhdx" },
      ...[0, 1.5, 4097].map((sizeGb) => ({ sizeGb })),
    ]
  ) {
    assertFalse(method.arguments.safeParse({ ...args, ...bad }).success);
  }
});

const baseline = {
  vmName: record.vmName,
  diskPath: String(record.diskPath),
  fileId: "A".repeat(48),
  vhdType: record.vhdType,
  sizeBytes: record.oldSizeBytes,
};
const grown = { ...baseline, sizeBytes: record.newSizeBytes };

async function run(reply: unknown, writes: unknown[], options: {
  before?: typeof baseline;
  recovery?: unknown;
  input?: Record<string, unknown>;
  ids?: string[];
  timers?: number[];
  scripts?: string[];
} = {}) {
  const real = Deno.Command;
  const timeout = AbortSignal.timeout;
  const inputs: string[] = [];
  const queue = [
    options.before ?? baseline,
    reply,
    options.recovery ?? baseline,
  ];
  AbortSignal.timeout = (ms) => {
    options.timers?.push(ms);
    return inputs.length === 1 && reply === "timeout"
      ? AbortSignal.abort()
      : timeout(ms);
  };
  class FakeCommand {
    spawn() {
      const index = inputs.length;
      inputs.push("");
      const result = queue[index];
      const failed = typeof result === "string";
      return {
        stdin: new WritableStream<Uint8Array>({
          write(chunk) {
            inputs[index] += new TextDecoder().decode(chunk);
          },
        }),
        stdout: new Blob([failed ? "" : JSON.stringify(result)]).stream(),
        stderr: new Blob([failed ? "PRIVATE " + result : ""]).stream(),
        status: Promise.resolve({ code: failed ? 1 : 0, success: !failed }),
        kill() {},
      };
    }
  }
  Deno.Command = FakeCommand as unknown as typeof Deno.Command;
  try {
    await method.execute(
      method.arguments.parse({ ...args, ...options.input }),
      {
        signal: new AbortController().signal,
        modelType: model.type,
        modelId: "test",
        globalArgs: {
          host: "hv.example",
          sshUser: "admin",
          port: 22,
          sshTimeoutSec: 30,
        },
        logger: { info() {}, warning() {} },
        writeResource(spec, _id, data) {
          options.ids?.push(_id);
          writes.push({ spec, data });
          return Promise.resolve({});
        },
      },
    );
    return String(JSON.parse(inputs[1]).script);
  } finally {
    Deno.Command = real;
    AbortSignal.timeout = timeout;
    for (const input of inputs) options.scripts?.push(JSON.parse(input).script);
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
      "if ($hits.Count -ne 1)",
      "if (-not (Test-SameText $vm.State.ToString() 'Off'))",
      "if (@(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -ne 0)",
      "if ($drives.Count -ne 1 -or -not (Test-SameText (Get-FileIdentity $drives[0].Path) $id))",
      "if (-not (Test-SameText $id $Data.fileId))",
      "if ($before.Count -ne 1 -or $before[0].Size -le 0)",
      "if ($before[0].ParentPath -or -not (Test-TextIn $type @('Fixed', 'Dynamic')))",
      "if ($volume.Count -ne 1)",
      "if (Test-SameText $type 'Fixed')",
      "Assert-CaseInsensitivePath $path",
      "Get-VMHardDiskDrive -VM $vm | Where-Object",
      "Get-VmDrivePaths $other",
      "Get-DiskChain $drive",
      "Get-VHD -Path $path",
      "Get-Volume -FilePath $path",
      "if ($bytes -lt $old) { throw 'disk size must increase' }",
      "if ($bytes -gt $old) {",
      "if ($volume[0].SizeRemaining -lt ($bytes - $old))",
      "elseif ($volume[0].Size -lt $bytes)",
      ...refusals,
    ]
  ) assert(before.includes(guard), guard);
  assert(after.includes("Get-VHD -Path $path"));
  assert(
    after.includes(
      "if ($after.Count -ne 1 -or -not $bytes.Equals([long]$after[0].Size))",
    ),
  );
  assertFalse(
    before.includes("if (Test-SameText $other.Id $vm.Id) { continue }"),
  );
  assert(
    before.includes(
      `if (-not $selected -and (Test-SameText $other.Id $vm.Id) -and (Test-SameName $drive $path)) {
      $selected = $true
      continue
    }
    foreach ($link in (Get-DiskChain $drive)) {
      if (Test-SameText $link.id $id) {
        if (Test-SameText $other.Id $vm.Id) { throw 'disk must match one current drive' }`,
    ),
  );
  assert(before.includes("Get-VMHardDiskDrive -VMSnapshot $snapshot"));
  assert(after.includes("finally { Exit-HostWork $hostWork $hostWorkDone }"));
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
    const bad of [{ newSizeBytes: 1 }, {
      oldSizeBytes: record.newSizeBytes + 1,
    }, {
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

Deno.test("resizeDisk records verified growth but reports a failed slot release", async () => {
  const writes: unknown[] = [];
  await assertRejects(
    () => run("hyperv-host:work-release-failed", writes, { recovery: grown }),
    Error,
    "host-work-release-failed",
  );
  assertEquals(writes, [{ spec: "diskResize", data: record }]);
});

Deno.test("resizeDisk verifies a lost reply or timeout with a read-only call", async () => {
  for (const reply of [null, "timeout", "connection lost"]) {
    const writes: unknown[] = [];
    const timers: number[] = [];
    const scripts: string[] = [];
    await run(reply, writes, {
      recovery: grown,
      timers,
      scripts,
      input: { timeoutSec: 3600 },
    });
    assertEquals(timers, [40000, 3610000, 40000]);
    assertEquals(scripts.length, 3);
    assertEquals(scripts[0], scripts[2]);
    assertFalse(scripts[2].includes("Resize-VHD"));
    assertEquals(writes, [{ spec: "diskResize", data: record }]);
  }
});

Deno.test("resizeDisk distinguishes unchanged and unknown after a failed reply", async () => {
  const writes: unknown[] = [];
  await assertRejects(
    () => run("timeout", writes),
    Error,
    "timed out locally after 1810s waiting for the host; disk size unchanged at read-back",
  );
  for (
    const recovery of ["failed", { ...grown, fileId: "B".repeat(48) }, {
      ...grown,
      sizeBytes: 1,
    }, { ...grown, extra: true }]
  ) {
    await assertRejects(
      () => run("connection lost", writes, { recovery }),
      Error,
      "disk size unknown",
    );
  }
  assertEquals(writes, []);
});

Deno.test("resizeDisk records a retry at target under the same ID across case variants", async () => {
  const writes: unknown[] = [];
  const ids: string[] = [];
  await run(record, writes, { ids });
  const diskPath = args.diskPath.toLowerCase();
  const retry = { ...record, diskPath, oldSizeBytes: record.newSizeBytes };
  await run(retry, writes, {
    ids,
    before: { ...grown, diskPath },
    input: { vmName: "VM1", confirmName: "VM1", diskPath, timeoutSec: 60 },
  });
  assertEquals(ids.length, 2);
  assertEquals(ids[0], ids[1]);
  assertEquals(writes[1], { spec: "diskResize", data: retry });
});

Deno.test("resizeDisk documents the drive path, confirmation and package changes", async () => {
  assert(
    method.arguments.shape.diskPath.description?.includes(
      "diskPaths from discover",
    ),
  );
  assert(
    method.arguments.shape.confirmGrow.description?.includes("Must be true"),
  );
  const readme = await Deno.readTextFile(
    new URL("./README.md", import.meta.url),
  );
  assertFalse(readme.includes("All 21 methods"));
  const changes = readme.split("What is new")[1].split("Linux images")[0];
  for (const name of ["resizeDisk", "uploadImage", "consoleThumbnail"]) {
    assert(changes.includes(name));
  }
});
