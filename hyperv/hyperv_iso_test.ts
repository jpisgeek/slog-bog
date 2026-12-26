import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1";
import { model as old, MUTATING_METHODS } from "./hyperv.ts";
import { model, VM_MUTATING_METHODS } from "./vm.ts";
import { refusalCode } from "./_lib/transport.ts";

const target = { vmName: "vm1", confirmName: "vm1" };
const media = { isoPath: "C:\\VMs\\setup.ISO", isoSha256: "a".repeat(64) };
const args = { ...target, ...media };
const { attachIso, detachIso } = model.methods;

Deno.test("ISO methods require exact confirmation and change both types", () => {
  for (const name of ["attachIso", "detachIso"] as const) {
    assert(model.methods[name] === old.methods[name]);
    assert(VM_MUTATING_METHODS.includes(name));
    assert(MUTATING_METHODS.includes(name));
    const schema = model.methods[name].arguments;
    assertFalse(schema.safeParse({ ...args, confirmName: "VM1" }).success);
    assertFalse(schema.safeParse({ ...args, confirmName: undefined }).success);
  }
  assertEquals(
    detachIso.arguments.parse({ ...target, host: "hv.example" }),
    target,
  );
  assertEquals(attachIso.arguments.parse({ ...args, host: "hv.example" }), {
    ...args,
    bootFirst: false,
  });
  for (
    const bad of [
      { isoPath: "setup.iso" },
      { isoPath: "C:\\VMs\\..\\bad.iso" },
      { isoPath: "C:\\setup.img" },
      { isoSha256: "a".repeat(63) },
      { isoSha256: "A".repeat(64) },
      { isoSha256: "g".repeat(64) },
      { bootFirst: "true" },
    ]
  ) {
    assertFalse(attachIso.arguments.safeParse({ ...args, ...bad }).success);
  }
});

async function run(
  method: typeof attachIso | typeof detachIso,
  reply: unknown,
  writes: unknown[],
  bootFirst = true,
) {
  const real = Deno.Command;
  let input = "";
  const failed = typeof reply === "string";
  class FakeCommand {
    spawn() {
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
    await method.execute(
      method === attachIso ? { ...args, bootFirst } : target,
      {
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
      },
    );
    return String(JSON.parse(input).script);
  } finally {
    Deno.Command = real;
  }
}

function ordered(script: string, parts: string[]) {
  let start = 0;
  for (const part of parts) {
    const pos = script.indexOf(part, start);
    assert(pos >= 0, part);
    start = pos + part.length;
  }
}

Deno.test("attachIso checks the host and hash before adding a drive and rolls back failed firmware or DVD reads", async () => {
  const writes: unknown[] = [];
  const script = await run(attachIso, { firstBoot: true }, writes);
  assertEquals(writes, [{
    spec: "dvdDrive",
    data: { vmName: "vm1", ...media, firstBoot: true },
  }]);
  assertFalse(script.includes("Enter-HostWork"));
  const before = script.split("Add-VMDvdDrive")[0];
  assertFalse(before.includes("Set-VMFirmware"));
  ordered(before, [
    "$hits.Count -ne 1",
    "VM must be Off",
    "ISO requires Generation 2",
    "VM already has a DVD drive",
    "ISO file missing",
    "ReparsePoint",
    "ISO outside VirtualMachinePath",
    "Assert-CaseInsensitivePath $path",
    "Get-FileHash -LiteralPath $path -Algorithm SHA256",
    "Test-SameName $hash $Data.isoSha256",
    "ISO hash mismatch",
    "VM must be Off",
    "VM already has a DVD drive",
    "$order = @((Get-VMFirmware",
  ]);
  ordered(script, [
    "Add-VMDvdDrive -VM $vm -Path $path -PassThru",
    "try {",
    "if ($Data.bootFirst)",
    "Set-VMFirmware -VM $vm -FirstBootDevice $dvd",
    "Get-VMDvdDrive -VM $vm",
    "Test-SameName $after[0].Path $Data.isoPath",
    "Test-FirstDevice $after[0]",
    "boot order read-back differs",
    "catch {",
    "Remove-VMDvdDrive -VMDvdDrive $dvd",
    "finally { Set-VMFirmware -VM $vm -BootOrder $order",
    "throw",
  ]);
  const second: unknown[] = [];
  await run(attachIso, { firstBoot: false }, second, false);
  assertEquals(second, [{
    spec: "dvdDrive",
    data: { vmName: "vm1", ...media, firstBoot: false },
  }]);
});

Deno.test("detachIso repairs the boot order before removal and checks for no remaining DVDs", async () => {
  const writes: unknown[] = [];
  const script = await run(detachIso, { firstBoot: false }, writes);
  ordered(script, [
    "$hits.Count -ne 1",
    "VM must be Off",
    "$dvds.Count -ne 1",
    "Get-VMBios",
    "Test-FirstDevice $dvds[0]",
    "if ($firstBoot)",
    "Get-VMHardDiskDrive",
    "no hard disk for boot",
    "Set-VMBios",
    "Set-VMFirmware -VM $vm -FirstBootDevice $disks[0]",
    "Test-FirstDevice $disks[0]",
    "Remove-VMDvdDrive -VMDvdDrive $dvds[0]",
    "Get-VMDvdDrive -VM $vm).Count -ne 0",
  ]);
  assertEquals(writes, [{
    spec: "dvdDrive",
    data: { vmName: "vm1", isoPath: null, isoSha256: null, firstBoot: false },
  }]);
});

Deno.test("ISO refusals and inconsistent read-back never write a resource or echo host text", async () => {
  const writes: unknown[] = [];
  for (const method of [attachIso, detachIso]) {
    for (
      const reason of [
        "VM must be Off",
        "DVD read-back differs",
        "boot order read-back differs",
        ...(method === attachIso
          ? [
            "ISO requires Generation 2",
            "VM already has a DVD drive",
            "ISO hash mismatch",
            "ISO file missing",
            "ISO outside VirtualMachinePath",
            "ISO path has a reparse point",
          ]
          : ["expected exactly one DVD drive", "no hard disk for boot"]),
      ]
    ) {
      const e = await assertRejects(() => run(method, reason, writes));
      assertStringIncludes(String(e), refusalCode(reason));
      assertFalse(String(e).includes("PRIVATE"));
    }
    await assertRejects(
      () => run(method, { firstBoot: method === detachIso }, writes),
      Error,
      "boot order read-back differs",
    );
  }
  assertEquals(writes, []);
});
