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
    assert(model.methods[name].description === old.methods[name].description);
    assert(model.methods[name].arguments === old.methods[name].arguments);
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
    timeoutSec: 1800,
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
      ...[59, 60.5, 3601].map((timeoutSec) => ({ timeoutSec })),
    ]
  ) {
    assertFalse(attachIso.arguments.safeParse({ ...args, ...bad }).success);
  }
});

const empty = {
  vmName: "vm1",
  vmId: "vm-id",
  driveId: "",
  path: "",
  firstBoot: false,
};
const mounted = {
  ...empty,
  driveId: "dvd-id",
  path: media.isoPath,
  firstBoot: true,
};
async function run(
  method: typeof attachIso | typeof detachIso,
  reply: unknown,
  writes: unknown[],
  bootFirst = true,
  scripts: string[] = [],
  timers: number[] = [],
  timeoutSec?: number,
) {
  const real = Deno.Command;
  const timeout = AbortSignal.timeout;
  AbortSignal.timeout = (ms) => {
    timers.push(ms);
    return timeout(ms);
  };
  const before = method === attachIso ? empty : mounted;
  const replies = Array.isArray(reply) ? [...reply] : [before, reply, before];
  class FakeCommand {
    spawn() {
      const reply = replies.shift();
      const failed = typeof reply === "string";
      let input = "";
      return {
        stdin: new WritableStream<Uint8Array>({
          write(chunk) {
            input += new TextDecoder().decode(chunk);
          },
          close() {
            scripts.push(JSON.parse(input).script);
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
      method === attachIso ? { ...args, bootFirst, timeoutSec } : target,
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
          writes.push({ spec, data });
          return Promise.resolve({});
        },
      },
    );
    return scripts[1];
  } finally {
    Deno.Command = real;
    AbortSignal.timeout = timeout;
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
  assertStringIncludes(script, "$hostWork = Enter-HostWork");
  const before = script.split("Add-VMDvdDrive")[0];
  assertFalse(before.includes("Set-VMFirmware"));
  ordered(before, [
    "if ($hits.Count -ne 1)",
    "if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }",
    "if ($null -eq $first) { throw 'boot-order-empty' }",
    "if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }",
    "if (-not (Test-SameText $vm.Generation.ToString() '2')) { throw 'ISO requires Generation 2' }",
    "if ($dvds.Count -gt 1) { throw 'VM already has a DVD drive' }",
    "$path = [IO.Path]::GetFullPath($Data.isoPath)",
    "if (-not (Test-Present $path)) { throw 'ISO file missing' }",
    "$root = [IO.Path]::GetFullPath((Get-VMHost).VirtualMachinePath).TrimEnd('\\')",
    "$inside = $false",
    "for ($cur = $path; $cur; $cur = [IO.Path]::GetDirectoryName($cur)) {",
    "if ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ISO path has a reparse point' }",
    "if (Test-SameName ($cur.TrimEnd('\\')) $root) { $inside = $true }",
    "if (-not $inside) { throw 'ISO outside VirtualMachinePath' }",
    "Assert-CaseInsensitivePath $path",
    "$hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash",
    "if (-not (Test-SameName $hash $Data.isoSha256)) { throw 'ISO hash mismatch' }",
    "$vm = Get-VM -Id $vm.Id",
    "if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }",
    "if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }",
    "if ($Data.bootFirst -and @(Get-VMHardDiskDrive -VM $vm).Count -eq 0) { throw 'no hard disk for boot' }",
    "$dvds = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)",
    "if ($dvds.Count -gt 0) {",
    "if ($dvds.Count -ne 1 -or -not (Test-SameName $dvds[0].Path $path)) { throw 'VM already has a DVD drive' }",
    "$firstBoot = Test-FirstDevice $dvds[0]",
    "if ($Data.bootFirst -and -not $firstBoot) { throw 'boot order read-back differs' }",
    "[pscustomobject]@{ firstBoot = $firstBoot } | ConvertTo-Json -Compress",
    "} else {",
    "$order = @((Get-VMFirmware -VM $vm).BootOrder)",
    "if ($null -eq $order[0]) { throw 'boot-order-empty' }",
    "$dvd = $null",
    "try {",
  ]);
  ordered(script, [
    "$dvd = Add-VMDvdDrive -VM $vm -Path $path -PassThru",
    "if ($Data.bootFirst) { Set-VMFirmware -VM $vm -FirstBootDevice $dvd }",
    "$after = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)",
    "if ($after.Count -ne 1 -or -not (Test-SameName $after[0].Path $path)) { throw 'DVD read-back differs' }",
    "$firstBoot = Test-FirstDevice $after[0]",
    "if ($Data.bootFirst -and -not $firstBoot) { throw 'boot order read-back differs' }",
    "[pscustomobject]@{ firstBoot = $firstBoot } | ConvertTo-Json -Compress",
    "} catch {",
    "try {",
    "if ($null -eq $dvd) {",
    "# Add can fail after creating a drive. Do not remove an unidentified drive.",
    "if (@(Get-VMDvdDrive -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'DVD read-back differs' }",
    "} else {",
    "try { Remove-VMDvdDrive -VMDvdDrive $dvd -Confirm:$false }",
    "finally { Set-VMFirmware -VM $vm -BootOrder $order }",
    "} catch { throw 'ISO rollback failed drive or boot order may have changed' }",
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
    "if ($hits.Count -ne 1)",
    "if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }",
    "if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }",
    "if (-not (Test-SameName ([string]$vm.Id) $Data.vmId)) { throw 'VM name differs' }",
    "if ($dvds.Count -eq 0) {",
    "[pscustomobject]@{ firstBoot = $false } | ConvertTo-Json -Compress",
    "return",
    "if ($dvds.Count -ne 1) { throw 'expected exactly one DVD drive' }",
    "if (-not (Test-SameName ([string]$dvds[0].Id) $Data.driveId)) { throw 'DVD read-back differs' }",
    "$legacy = Test-SameText $vm.Generation.ToString() '1'",
    "if ($legacy) {",
    "$order = @((Get-VMBios -VM $vm).StartupOrder)",
    "$firstBoot = Test-SameName ([string]$order[0]) 'CD'",
    "} else {",
    "$firstBoot = Test-FirstDevice $dvds[0]",
    "if ($firstBoot) {",
    "$disks = @(Get-VMHardDiskDrive -VM $vm)",
    "if ($disks.Count -eq 0) { throw 'no hard disk for boot' }",
    "if ($legacy) {",
    "$rest = @($order | Where-Object { -not (Test-SameName ([string]$_) 'IDE') })",
    "Set-VMBios -VM $vm -StartupOrder (@('IDE') + $rest)",
    "if (-not (Test-SameName ([string](Get-VMBios -VM $vm).StartupOrder[0]) 'IDE')) { throw 'boot order read-back differs' }",
    "} else {",
    "$bootDisk = $disks[0]",
    ":chooseDisk foreach ($entry in (Get-VMFirmware -VM $vm).BootOrder) {",
    "foreach ($disk in $disks) {",
    "if ($entry.Device -and $disk.Id -and (Test-SameName ([string]$entry.Device.Id) ([string]$disk.Id))) {",
    "$bootDisk = $disk",
    "break chooseDisk",
    "Set-VMFirmware -VM $vm -FirstBootDevice $bootDisk",
    "if (-not (Test-FirstDevice $bootDisk)) { throw 'boot order read-back differs' }",
    "Remove-VMDvdDrive -VMDvdDrive $dvds[0] -Confirm:$false",
    "if (@(Get-VMDvdDrive -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'DVD read-back differs' }",
    "[pscustomobject]@{ firstBoot = $false } | ConvertTo-Json -Compress",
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
        "VM name differs",
        "DVD read-back differs",
        "boot order read-back differs",
        ...(method === attachIso
          ? [
            "ISO requires Generation 2",
            "ISO rollback failed drive or boot order may have changed",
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

Deno.test("attachIso uses its hash timeout and verifies a lost reply without changing the VM again", async () => {
  for (const seconds of [undefined, 60, 3600]) {
    const writes: unknown[] = [], scripts: string[] = [], timers: number[] = [];
    await run(
      attachIso,
      [empty, "connection lost", mounted, { firstBoot: true }],
      writes,
      true,
      scripts,
      timers,
      seconds,
    );
    const limit = ((seconds ?? 1800) + 10) * 1000;
    assertEquals(timers, [40000, limit, 40000, limit]);
    assertEquals(writes, [{
      spec: "dvdDrive",
      data: { vmName: "vm1", ...media, firstBoot: true },
    }]);
    assertEquals(scripts[0], scripts[2]);
    assertFalse(scripts[2].includes("Enter-HostWork"));
    ordered(scripts[3], [
      "$hostWork = Enter-HostWork",
      "Get-FileHash",
      // Even an already-first ISO cannot confirm a diskless bootFirst retry.
      "throw 'no hard disk for boot'",
      "if ($dvds.Count -gt 0)",
      "Test-SameName $dvds[0].Path $path",
      "if ($Data.bootFirst -and -not $firstBoot)",
      "} else {",
      "throw 'DVD read-back differs'",
    ]);
    for (const script of scripts.slice(2)) {
      assertFalse(
        /Add-VMDvdDrive|Remove-VMDvdDrive|Set-VMFirmware/.test(script),
      );
    }
  }
});

Deno.test("detachIso records an absent drive after a lost reply and both retries accept verified state", async () => {
  const scripts: string[] = [], writes: unknown[] = [];
  await run(
    detachIso,
    [mounted, "connection lost", empty],
    writes,
    true,
    scripts,
  );
  assertEquals(scripts[0], scripts[2]);
  assertFalse(/Set-VMBios|Set-VMFirmware|Remove-VMDvdDrive/.test(scripts[2]));
  assertEquals(writes, [{
    spec: "dvdDrive",
    data: { vmName: "vm1", isoPath: null, isoSha256: null, firstBoot: false },
  }]);
  await run(detachIso, [empty, { firstBoot: false }], writes);
  await run(attachIso, [mounted, { firstBoot: true }], writes);
  assertEquals(writes.length, 3);
});

Deno.test("ISO recovery distinguishes unchanged from unknown and fails closed on rollback or unverified media", async () => {
  const writes: unknown[] = [];
  for (const method of [attachIso, detachIso]) {
    const before = method === attachIso ? empty : mounted;
    await assertRejects(
      () => run(method, [before, "lost", before], writes),
      Error,
      "unchanged at read-back",
    );
    for (
      const after of ["lost", { ...empty, vmId: "other" }, {
        ...mounted,
        firstBoot: false,
      }]
    ) {
      await assertRejects(
        () => run(method, [before, "lost", after, "ISO hash mismatch"], writes),
        Error,
        "DVD state unknown",
      );
    }
  }
  await assertRejects(
    () =>
      run(attachIso, [mounted, "hyperv-host:work-release-failed", mounted, {
        firstBoot: true,
      }], writes),
    Error,
    "host-work-release-failed",
  );
  const rollback = "ISO rollback failed drive or boot order may have changed";
  const error = await assertRejects(
    () =>
      run(attachIso, [empty, rollback, mounted, { firstBoot: true }], writes),
    Error,
    refusalCode(rollback),
  );
  assertStringIncludes(String(error), "DVD state unknown");
  assertFalse(String(error).includes("PRIVATE"));
  assertEquals(writes, []);
});

Deno.test("ISO documentation covers both types and delayed completion", async () => {
  for (const file of ["README.md", "README-hyperv.md", "README-vm.md"]) {
    const doc = await Deno.readTextFile(new URL(file, import.meta.url));
    const section = file === "README.md"
      ? doc.split("What is new")[1].split("Linux images")[0]
      : file === "README-hyperv.md"
      ? doc.split("Change notes")[1]
      : doc;
    for (const method of ["attachIso", "detachIso"]) {
      assertStringIncludes(section, method);
    }
    assertFalse(doc.includes("This model does not attach a DVD"));
    if (file === "README-vm.md") {
      assertStringIncludes(
        doc.replace(/\s+/g, " "),
        "still finish after a timeout",
      );
    }
  }
});
