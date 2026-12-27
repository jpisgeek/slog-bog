/**
 * Tests for provisionLinux (a Linux guest from a disk image with a cloud-init
 * NoCloud seed disk) and waitReady's neighbour-table fallback.
 *
 * Everything here runs without a host. That a cloud image boots with each
 * Secure Boot choice, that cloud-init reads the FAT32 CIDATA disk on Hyper-V,
 * and that the guest's address is found, are behaviour on a real host and
 * are checked there.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  createVmRequest,
  FindNeighborAddress,
  LinuxGuest,
  LinuxVmCreatedRecord,
  model,
  MUTATING_METHODS,
  ProvisionLinuxArgsSchema,
  provisionLinuxRequest,
  provisionWindowsRequest,
  PsVmHostRow,
  PsVmRow,
  renderLinuxSeed,
  WaitReadyArgsSchema,
  WaitReadyResponse,
} from "./hyperv.ts";
import { VM_METHODS } from "./vm.ts";
import { readHypervSource } from "./test_source.ts";
import { unwrapHostWork } from "./_lib/host_state.ts";

Deno.test("Linux creation help distinguishes cleanup from unconfirmed results", () => {
  for (const methods of [model.methods, VM_METHODS]) {
    const help = methods.provisionLinux.description;
    assertStringIncludes(
      help,
      "the host tries to remove the VM and both disks",
    );
    assertStringIncludes(
      help,
      "reply is lost, the result is rejected or the record write fails, check the VM with discover",
    );
  }
});

const KEY_A =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV1K2ZLpIKGtS1ULVwlvdP1Q2kFqYn9+jfNIHVSzFJd fixture@example.invalid";
const NONCE = "0123456789abcdef0123456789abcdef";

const GUEST = { hostname: "proof-1", user: "ops", authorizedKeys: [KEY_A] };
const ARGS = {
  vmName: "proof-1",
  baseImage: "C:\\images\\linux.vhdx",
  switchName: "lan",
  diskMode: "copy" as const,
  cpuCount: 6,
  memoryGb: 12,
  secureBoot: "off" as const,
  nestedVirtualization: true,
  guest: GUEST,
};

function between(src: string, from: string, to: string): string {
  const a = src.indexOf(from);
  const b = src.indexOf(to, a + from.length);
  assert(a >= 0 && b > a, `markers not found in order: ${from} .. ${to}`);
  return src.slice(a, b);
}

// --- arguments --------------------------------------------------------------

Deno.test("provisionLinux needs an explicit Secure Boot choice", () => {
  const { secureBoot: _s, ...noChoice } = ARGS;
  assertFalse(ProvisionLinuxArgsSchema.safeParse(noChoice).success);
  assertFalse(
    ProvisionLinuxArgsSchema.safeParse({ ...ARGS, secureBoot: "Off" }).success,
  );
  assert(
    ProvisionLinuxArgsSchema.safeParse({ ...ARGS, secureBoot: "on" })
      .success,
  );
  assert(ProvisionLinuxArgsSchema.safeParse(ARGS).success);
});

Deno.test("provisionLinux defaults: nested off, a copied disk, no packages", () => {
  const a = ProvisionLinuxArgsSchema.parse({
    vmName: "proof-1",
    baseImage: "C:\\images\\linux.vhdx",
    switchName: "lan",
    secureBoot: "on",
    guest: GUEST,
  });
  assertEquals(a.nestedVirtualization, false);
  assertEquals(a.diskMode, "copy");
  assertEquals(a.guest.sudo, true);
  assertEquals(a.guest.packages, []);
});

Deno.test("provisionLinux drops unknown top-level keys, as Swamp adds the globals", () => {
  // Swamp puts the model's global arguments into the method arguments before
  // validation, so the top level strips unknown keys like every other method.
  // None of them reaches the host request.
  for (
    const extra of [
      { secureBootTemplate: "MicrosoftWindows" },
      { newDiskGb: 80 },
      { isoPath: "C:\\iso\\x.iso" },
      { host: "hv.example", sshUser: "admin", port: 22, sshTimeoutSec: 30 },
    ]
  ) {
    const parsed = ProvisionLinuxArgsSchema.parse({ ...ARGS, ...extra });
    const data = JSON.stringify(provisionLinuxRequest(parsed, NONCE).data);
    for (const key of Object.keys(extra)) {
      assertFalse(key in parsed, key);
      assertFalse(data.includes(`"${key}"`), key);
    }
  }
  // The guest stays closed.
  assertFalse(
    ProvisionLinuxArgsSchema.safeParse({
      ...ARGS,
      guest: { ...GUEST, host: "hv.example" },
    }).success,
  );
});

Deno.test("the Linux guest refuses a Windows guest, a password and bad names", () => {
  const bad = [
    { ...GUEST, os: "windows" },
    { ...GUEST, password: "x" },
    { ...GUEST, authorizedKeys: [] },
    { ...GUEST, authorizedKeys: [KEY_A, KEY_A] },
    { ...GUEST, authorizedKeys: ["not a key"] },
    { ...GUEST, user: "root" },
    { ...GUEST, user: "Ops" },
    { ...GUEST, user: "ops\nroot" },
    { ...GUEST, user: "-ops" },
    { ...GUEST, hostname: "Proof-1" },
    { ...GUEST, hostname: "proof.example" },
    { ...GUEST, hostname: "-proof" },
    { ...GUEST, hostname: "a".repeat(64) },
    { ...GUEST, packages: ["curl; rm"] },
    { ...GUEST, packages: ["-y"] },
    { ...GUEST, packages: ['a"b'] },
    { ...GUEST, packages: Array(17).fill("curl") },
  ];
  for (const g of bad) {
    assertFalse(LinuxGuest.safeParse(g).success, JSON.stringify(g));
  }
  assert(
    LinuxGuest.safeParse({
      ...GUEST,
      packages: ["linux-cloud-tools-virtual", "hyperv-daemons", "g++"],
    }).success,
  );
});

// --- the seed -----------------------------------------------------------------

Deno.test("the seed is rendered exactly, from checked fields only", () => {
  const seed = renderLinuxSeed(
    { ...GUEST, packages: ["linux-cloud-tools-virtual"] },
    NONCE,
  );
  assertEquals(
    seed.metaData,
    `instance-id: "iid-${NONCE}"\nlocal-hostname: "proof-1"\n`,
  );
  assertEquals(
    seed.userData,
    [
      "#cloud-config",
      'hostname: "proof-1"',
      "preserve_hostname: false",
      "manage_etc_hosts: true",
      "ssh_pwauth: false",
      "disable_root: true",
      "users:",
      '  - name: "ops"',
      '    shell: "/bin/bash"',
      "    lock_passwd: true",
      '    sudo: "ALL=(ALL) NOPASSWD:ALL"',
      "    ssh_authorized_keys:",
      `      - "${KEY_A}"`,
      "packages:",
      '  - "linux-cloud-tools-virtual"',
      "",
    ].join("\n"),
  );
});

Deno.test("the seed without sudo or packages leaves both out", () => {
  const { userData } = renderLinuxSeed({ ...GUEST, sudo: false }, NONCE);
  assertFalse(userData.includes("sudo"));
  assertFalse(userData.includes("packages"));
  assertFalse(userData.includes("\r"));
});

Deno.test("the seed needs a fresh instance ID of the nonce shape", () => {
  assertThrows(() => renderLinuxSeed(GUEST, "proof-1"));
  assertThrows(() => renderLinuxSeed(GUEST, NONCE.toUpperCase()));
  assertThrows(() => renderLinuxSeed({ ...GUEST, user: "root" }, NONCE));
});

// --- the host request -----------------------------------------------------------

Deno.test("provisionLinux sends the seed in data and never the guest object", () => {
  const { data, script } = provisionLinuxRequest(ARGS, NONCE);
  const d = data as Record<string, unknown>;
  assertEquals("guest" in d, false);
  assertEquals(d.metaData, renderLinuxSeed(GUEST, NONCE).metaData);
  assertEquals(d.userData, renderLinuxSeed(GUEST, NONCE).userData);
  assertEquals(d.secureBoot, "off");
  assertEquals(d.nestedVirtualization, true);
  assertFalse(script.includes(KEY_A));
  assertFalse(script.includes("proof-1"));
});

Deno.test("provisionLinux's script writes a FAT32 CIDATA seed disk beside the system disk", () => {
  const { script } = provisionLinuxRequest(ARGS, NONCE);
  assertStringIncludes(script, "$seedPath = Join-Path $folder 'seed.vhdx'");
  assertStringIncludes(
    script,
    "New-VHD -Path $seedPath -SizeBytes 256MB -Dynamic",
  );
  assertStringIncludes(
    script,
    "-FileSystem FAT32 -NewFileSystemLabel 'CIDATA'",
  );
  assertStringIncludes(script, "':\\meta-data'), $Data.metaData, $utf8)");
  assertStringIncludes(script, "':\\user-data'), $Data.userData, $utf8)");
  assertStringIncludes(script, "[System.Text.UTF8Encoding]::new($false)");
  assertStringIncludes(script, "Add-VMHardDiskDrive -VM $vm -Path $seedPath");
  // The seed is dismounted before the VM exists, and the system disk boots first.
  assert(
    script.indexOf("Dismount-VHD -Path $seedPath\n  $seedMounted = $false") <
      script.indexOf("$vm = New-VM"),
  );
  assertStringIncludes(script, "-FirstBootDevice $systemDrive[0]");
});

Deno.test("Secure Boot goes off only in the off branch, and on uses the Linux template", () => {
  const { script } = provisionLinuxRequest(ARGS, NONCE);
  const offs = script.split("-EnableSecureBoot Off").length - 1;
  assertEquals(offs, 1);
  const branch = between(
    script,
    "if (Test-SameText $Data.secureBoot 'off') {",
    "Set-VMMemory",
  );
  assertStringIncludes(
    branch,
    "-EnableSecureBoot Off -FirstBootDevice",
  );
  assertStringIncludes(
    branch,
    "} else {\n    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority'",
  );
  assertFalse(script.includes("MicrosoftWindows"));
});

Deno.test("old methods never turn Secure Boot off", () => {
  const bare = {
    vmName: "vm1",
    baseImage: "C:\\images\\ws.vhdx",
    switchName: "lan",
  };
  assertFalse(createVmRequest(bare).script.includes("EnableSecureBoot Off"));
  const win = provisionWindowsRequest(
    {
      ...bare,
      guest: {
        os: "windows",
        computerName: "VM1",
        adminPassword: "aaaaaaaaaaaaaaaa",
        authorizedKeys: [],
      },
    },
    "Kq7-Vt2_Mx9.Rb4!Hn6#Pz3%Wc8+Ld5=",
    NONCE,
  );
  assertFalse(win.script.includes("EnableSecureBoot Off"));
  assertFalse(win.script.includes("ExposeVirtualizationExtensions"));
});

Deno.test("nested virtualization, static memory and no checkpoints are set and read back", () => {
  const { script } = provisionLinuxRequest(ARGS, NONCE);
  assertStringIncludes(
    script,
    "Set-VMProcessor -VM $vm -Count $Data.cpuCount -ExposeVirtualizationExtensions ([bool]$Data.nestedVirtualization)",
  );
  assertStringIncludes(
    script,
    "Set-VMMemory -VM $vm -DynamicMemoryEnabled $false",
  );
  assertStringIncludes(
    script,
    "Set-VM -VM $vm -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown",
  );
  for (
    const check of [
      "throw 'Secure Boot read-back differs'",
      "throw 'nested virtualization read-back differs'",
      "$dynamic -isnot [bool]",
      "$vm.AutomaticCheckpointsEnabled -isnot [bool]",
      "throw 'dynamic memory read-back differs'",
      "throw 'automatic checkpoints read-back differs'",
      "throw 'new VM has checkpoints'",
      "throw 'Secure Boot template read-back differs'",
      "throw 'boot order read-back differs'",
      "throw 'automatic stop action read-back differs'",
    ]
  ) assertStringIncludes(script, check);
  // SecureBoot is an enum where 0 is On: it is read by name, never as a number.
  assertStringIncludes(script, "$firmware.SecureBoot.ToString()");
});

Deno.test("a failure removes the VM, both disks and an empty folder, never the base image", () => {
  const script = unwrapHostWork(provisionLinuxRequest(ARGS, NONCE).script);
  const cleanup = between(script, "} catch {", "  throw\n}");
  assertStringIncludes(cleanup, "Dismount-VHD -Path $seedPath");
  assertStringIncludes(cleanup, "Remove-VM -Force -VM $vm");
  assertStringIncludes(cleanup, "Remove-Item -LiteralPath $seedPath");
  assertStringIncludes(cleanup, "Remove-Item -LiteralPath $diskPath");
  assertStringIncludes(cleanup, "if ($folderCreated) { Remove-NewFolder }");
  assertFalse(cleanup.includes("baseImage"));
  assertStringIncludes(
    cleanup,
    "$firstError$([char]10)hyperv-host:vm-cleanup-failed",
  );
  assertStringIncludes(
    script,
    "(Test-Present $diskPath) -or (Test-Present $folder)",
  );
  assert(
    script.indexOf("$seedMounted = $true") > 0 &&
      script.indexOf("$seedMounted = $true") <
        script.indexOf("Mount-VHD -Path $seedPath"),
  );
  // Each disk flag is set before its disk is made, so a disk whose creation
  // or first read failed is still removed.
  assert(
    script.indexOf("$created = $true") <
      script.indexOf("New-VHD -Path $diskPath"),
  );
  assert(
    script.indexOf("$seedCreated = $true") <
      script.indexOf("New-VHD -Path $seedPath"),
  );
  assertStringIncludes(
    cleanup,
    "if ($created -and (Test-Present $diskPath)) { Remove-Item -LiteralPath $diskPath }",
  );
});

Deno.test("copy mode refuses a differencing base image before anything is made", () => {
  const { script } = provisionLinuxRequest(ARGS, NONCE);
  const guard =
    "if ((Test-SameText $Data.diskMode 'copy') -and ($baseParent -isnot [string] -or $baseParent)) {";
  assertStringIncludes(script, guard);
  assert(script.indexOf(guard) < script.indexOf("New-Item -Path $folder"));
  assertStringIncludes(
    script,
    "if ($copyParent -isnot [string] -or $copyParent) { throw 'copied system disk has a parent disk' }",
  );
});

Deno.test("the template is reported in one spelling after a case-insensitive match", () => {
  const { script } = provisionLinuxRequest(
    { ...ARGS, secureBoot: "on" },
    NONCE,
  );
  const check = between(
    script,
    "Test-SameName $template 'MicrosoftUEFICertificateAuthority'",
    "$first = ",
  );
  assertStringIncludes(
    check,
    "$template = 'MicrosoftUEFICertificateAuthority'",
  );
});

Deno.test("provisionLinux's reply record is closed and names the seed", () => {
  const ok = {
    name: "proof-1",
    state: "Off",
    status: "Operating normally",
    generation: 2,
    cpuCount: 6,
    memoryAssignedBytes: 0,
    uptimeSeconds: 0,
    diskPath: "C:\\VMs\\proof-1\\system.vhdx",
    parentPath: null,
    secureBoot: "Off",
    secureBootTemplate: null,
    nestedVirtualization: true,
    automaticCheckpoints: false,
    seedPath: "C:\\VMs\\proof-1\\seed.vhdx",
  };
  assert(LinuxVmCreatedRecord.safeParse(ok).success);
  assertFalse(LinuxVmCreatedRecord.safeParse({ ...ok, secureBoot: 1 }).success);
  assertFalse(
    LinuxVmCreatedRecord.safeParse({ ...ok, automaticCheckpoints: true })
      .success,
  );
  const { seedPath: _s, ...noSeed } = ok;
  assertFalse(LinuxVmCreatedRecord.safeParse(noSeed).success);
});

Deno.test("provisionLinux is registered and guarded like every mutating method", () => {
  assertEquals(
    model.methods.provisionLinux.arguments,
    ProvisionLinuxArgsSchema,
  );
  assert((MUTATING_METHODS as readonly string[]).includes("provisionLinux"));
});

// --- waitReady's neighbour fallback ----------------------------------------------

Deno.test("waitReady reads the KVP address only, unless asked", () => {
  assertEquals(WaitReadyArgsSchema.parse({ vmName: "vm1" }).addressFrom, "kvp");
  assertFalse(
    WaitReadyArgsSchema.safeParse({ vmName: "vm1", addressFrom: "arp" })
      .success,
  );
});

Deno.test("the neighbour lookup matches the MAC, drops unusable entries and fails loud", () => {
  assertStringIncludes(
    FindNeighborAddress,
    "Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop",
  );
  assertStringIncludes(
    FindNeighborAddress,
    "@('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent')",
  );
  assertStringIncludes(FindNeighborAddress, "'^(169\\.254|127\\.|0\\.)'");
  assertStringIncludes(FindNeighborAddress, "'00-00-00-00-00-00'");
  // Each address once, so one guest seen twice is not "two addresses".
  assertStringIncludes(FindNeighborAddress, "HashSet[string]");
});

Deno.test("an ambiguous neighbour reply is its own closed shape", () => {
  assert(
    WaitReadyResponse.safeParse({ ambiguous: true, heartbeat: null }).success,
  );
  assertFalse(
    WaitReadyResponse.safeParse({ ambiguous: false, heartbeat: null }).success,
  );
  assertFalse(
    WaitReadyResponse.safeParse({
      ambiguous: true,
      heartbeat: null,
      ipv4: "10.0.0.9",
    }).success,
  );
});

// --- discover: VM ID, disk paths, free memory and free VM volume space -------

const HOST_ROW = {
  Name: "HV1",
  LogicalProcessorCount: 16,
  MemoryCapacity: 68719476736,
  VirtualMachinePath: "D:\\VMs",
  FreeMemoryBytes: 8589934592,
  VmVolumeFreeBytes: 107374182400,
};
const VM_ROW = {
  Name: "vm1",
  Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
  Adapters: [],
  DiskPaths: ["D:\\VMs\\vm1\\system.vhdx", "D:\\VMs\\vm1\\seed.vhdx"],
  State: "Off",
  Status: "Operating normally",
  Generation: 2,
  NestedVirtualization: true,
  SecureBoot: "Off",
  ProcessorCount: 6,
  MemoryAssigned: 0,
  Uptime: null,
};

Deno.test("discover's host row carries free memory and free VM volume space", () => {
  assert(PsVmHostRow.safeParse(HOST_ROW).success);
  // A UNC VirtualMachinePath has no local volume: null, not a guess.
  assert(
    PsVmHostRow.safeParse({ ...HOST_ROW, VmVolumeFreeBytes: null }).success,
  );
  const { FreeMemoryBytes: _f, ...noFree } = HOST_ROW;
  assertFalse(PsVmHostRow.safeParse(noFree).success);
  const { VmVolumeFreeBytes: _v, ...noVolume } = HOST_ROW;
  assertFalse(PsVmHostRow.safeParse(noVolume).success);
  assertFalse(
    PsVmHostRow.safeParse({ ...HOST_ROW, FreeMemoryBytes: -1 }).success,
  );
  assertFalse(
    PsVmHostRow.safeParse({ ...HOST_ROW, FreeMemoryBytes: "8" }).success,
  );
});

Deno.test("discover's VM row carries the VM ID and every attached disk path", () => {
  assert(PsVmRow.safeParse(VM_ROW).success);
  assert(PsVmRow.safeParse({ ...VM_ROW, DiskPaths: [] }).success);
  for (
    const bad of [
      { ...VM_ROW, Id: "6F1C2A3B-4D5E-4F60-8A7B-9C0D1E2F3A4B" },
      { ...VM_ROW, Id: "{6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b}" },
      { ...VM_ROW, Id: "vm1" },
      { ...VM_ROW, DiskPaths: "D:\\VMs\\vm1\\system.vhdx" },
      { ...VM_ROW, DiskPaths: [""] },
      { ...VM_ROW, DiskPaths: ["D:\\VMs\\a\u0000b.vhdx"] },
    ]
  ) assertFalse(PsVmRow.safeParse(bad).success, JSON.stringify(bad));
  const { Id: _i, ...noId } = VM_ROW;
  assertFalse(PsVmRow.safeParse(noId).success);
  const { DiskPaths: _d, ...noDisks } = VM_ROW;
  assertFalse(PsVmRow.safeParse(noDisks).success);
});

Deno.test("discover reads the new fields read-only, in the same round trip", async () => {
  const src = await readHypervSource();
  const script = between(src, "async function discover(", "`.trim();");
  for (
    const part of [
      "(Get-CimInstance -ClassName Win32_OperatingSystem).FreePhysicalMemory",
      "if ($freeKiB -is [uint64]) { $freeBytes = $freeKiB * 1024 }",
      "FreeMemoryBytes=$freeBytes",
      "@(Get-Volume -FilePath ([string]$vmHost.VirtualMachinePath))",
      "if ($vmVolume.Count -ne 1) { throw 'expected exactly one volume for the VM path' }",
      "if ($vmVolume[0].SizeRemaining -isnot [uint64]) { throw 'VM volume free space unreadable' }\n  $vmFree = [uint64]$vmVolume[0].SizeRemaining",
      "[regex]::IsMatch([string]$vmHost.VirtualMachinePath, '^[A-Za-z]:\\\\\\\\')",
      "Id=$vm.Id.ToString(); DiskPaths=$disks",
      "${DrivePath}",
      "$disks = @(Get-VMHardDiskDrive -VM $vm | ForEach-Object { Get-DrivePath $_ })",
    ]
  ) assertStringIncludes(script, part);
  // The drive root misses a volume mounted in a folder below it.
  assertFalse(script.includes("GetPathRoot"));
  assertFalse(script.includes("DriveInfo"));
  assertFalse(/\b(Set|New|Remove|Add|Mount|Dismount|Stop|Start)-/.test(script));
});
