import { z } from "npm:zod@4";
import { withHostWork } from "../_lib/host_state.ts";
import { oneEnvelope, parseRow } from "../_lib/parse.ts";
import {
  CasePath,
  DiskChain,
  FileIdentity,
  FolderCase,
  PathPresence,
  RESOLVE_ONE_VM_FROM_DATA,
  VmDrivePaths,
} from "../_lib/ps.ts";
import {
  SettingsRecord,
  VmNameArgs,
  writeProvisionVm,
} from "../_lib/records.ts";
import {
  foldWindowsPath,
  resourceId,
  SafeName,
  sameName,
  targetKey,
  VhdxPath,
  WindowsPath,
} from "../_lib/text.ts";
import type { Ctx } from "../_lib/transport.ts";
import { GlobalArgsSchema, runPowerShell } from "../_lib/transport.ts";

// Not strict: Swamp merges the model's global arguments into the method
// arguments before it validates them (see provisionLinux).
const ConfirmVmArgs = VmNameArgs.extend({
  confirmName: SafeName.describe("Repeat vmName exactly, including case."),
});

export const SetProcessorArgs = ConfirmVmArgs.extend({
  cpuCount: z.number().int().min(1).max(64).optional(),
  nestedVirtualization: z.boolean().optional(),
}).refine(
  (v) => v.cpuCount !== undefined || v.nestedVirtualization !== undefined,
  {
    message: "Supply cpuCount or nestedVirtualization or both.",
  },
);

export const SetMemoryArgs = ConfirmVmArgs.extend({
  memoryGb: z.number().int().min(1).max(256).describe(
    "Static startup memory in GiB.",
  ),
});

export const SetNetworkAdapterArgs = ConfirmVmArgs.extend({
  macAddress: z.string().regex(/^[0-9A-Fa-f]{12}$/).refine((v) =>
    v !== "000000000000"
  ).describe(
    "The adapter, by its MAC address as discover shows it: 12 hex digits, " +
      "no separators, not all zero.",
  ),
  macAddressSpoofing: z.boolean().describe(
    "true lets the guest send frames with other source MAC addresses " +
      "(removes a network protection); false turns it off again.",
  ),
}).refine((v) => v.vmName === v.confirmName, {
  message: "confirmName must match vmName exactly",
  path: ["confirmName"],
});

export const NetworkAdapterRecord = z.object({
  vmName: SafeName,
  macAddress: z.string().regex(/^[0-9A-F]{12}$/),
  switchName: SafeName.nullable(),
  macAddressSpoofing: z.boolean(),
}).strict();

const SetNetworkAdapterScript = RESOLVE_ONE_VM_FROM_DATA + String.raw`
function Get-OneAdapter {
  $matchesByMac = @(Get-VMNetworkAdapter -VM $vm | Where-Object {
    Test-SameText ([string]$_.MacAddress).ToUpperInvariant() $Data.macAddress
  })
  if ($matchesByMac.Count -ne 1) { throw 'expected exactly one adapter with that MAC' }
  $matchesByMac[0]
}
$nic = Get-OneAdapter
$wanted = if ($Data.macAddressSpoofing) { 'On' } else { 'Off' }
Set-VMNetworkAdapter -VMNetworkAdapter $nic -MacAddressSpoofing $wanted
# Read back through a fresh VM object, not a cached adapter.
$vm = Get-VM -Id $vm.Id
$nic = Get-OneAdapter
$current = $nic.MacAddressSpoofing.ToString()
if (-not (Test-SameText $current $wanted)) { throw 'MAC spoofing read-back differs' }
@{
  vmName=$vm.Name; macAddress=$nic.MacAddress.ToUpperInvariant()
  switchName=if ($nic.SwitchName) { $nic.SwitchName } else { $null }
  macAddressSpoofing=(Test-SameText $current 'On')
} | ConvertTo-Json -Compress
`;

export async function setNetworkAdapter(
  input: z.input<typeof SetNetworkAdapterArgs>,
  ctx: Ctx,
) {
  const args = SetNetworkAdapterArgs.parse(input);
  args.macAddress = args.macAddress.toUpperCase();
  const { g, reply } = await changeSettings(
    "setNetworkAdapter",
    args,
    SetNetworkAdapterScript,
    ctx,
  );
  const record = parseRow(
    NetworkAdapterRecord,
    reply,
    "setNetworkAdapter reply",
  );
  if (
    !sameName(record.vmName, args.vmName) ||
    record.macAddress !== args.macAddress ||
    record.macAddressSpoofing !== args.macAddressSpoofing
  ) {
    throw new Error("network adapter read-back differs");
  }
  return [
    await ctx.writeResource(
      "networkAdapter",
      await resourceId(
        targetKey(g),
        "vm-adapter",
        record.vmName,
        args.macAddress,
      ),
      record,
    ),
  ];
}

const OffVmScript = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }
`;

export const ResizeDiskArgs = ConfirmVmArgs.extend({
  diskPath: VhdxPath.describe(
    "Use the path shown by the VM drive. See diskPaths from discover.",
  ),
  sizeGb: z.number().int().min(1).max(4096).describe("New total size in GiB."),
  confirmGrow: z.literal(true).describe("Must be true to confirm growth."),
  timeoutSec: z.number().int().min(60).max(3600).default(1800).describe(
    "SSH timeout in seconds for disk growth.",
  ),
}).refine((v) => v.confirmName === v.vmName, {
  message: "confirmName must match vmName exactly",
  path: ["confirmName"],
});

export const DiskResizeRecord = z.object({
  vmName: SafeName,
  diskPath: VhdxPath,
  oldSizeBytes: z.number().int().positive(),
  newSizeBytes: z.number().int().positive(),
  vhdType: z.enum(["Fixed", "Dynamic"]),
}).strict();

const DiskCheck = OffVmScript + PathPresence + FileIdentity + FolderCase +
  CasePath +
  VmDrivePaths + DiskChain + String.raw`
if (@(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'VM must have no checkpoints' }
$path = $Data.diskPath
Assert-CaseInsensitivePath $path
$id = Get-FileIdentity $path
$drives = @(Get-VMHardDiskDrive -VM $vm | Where-Object { Test-SameName $_.Path $path })
if ($drives.Count -ne 1 -or -not (Test-SameText (Get-FileIdentity $drives[0].Path) $id)) {
  throw 'disk must match one current drive'
}
# Include checkpoint drives and parents, even under another file name.
$selected = $false
foreach ($other in @(Get-VM -ErrorAction Stop)) {
  foreach ($drive in @(Get-VmDrivePaths $other)) {
    if (-not $drive) { continue }
    if (-not $selected -and (Test-SameText $other.Id $vm.Id) -and (Test-SameName $drive $path)) {
      $selected = $true
      continue
    }
    foreach ($link in (Get-DiskChain $drive)) {
      if (Test-SameText $link.id $id) {
        if (Test-SameText $other.Id $vm.Id) { throw 'disk must match one current drive' }
        throw 'disk shared with another VM'
      }
    }
  }
}
if (-not $selected) { throw 'disk must match one current drive' }
$before = @(Get-VHD -Path $path)
if ($before.Count -ne 1 -or $before[0].Size -le 0) { throw 'disk size unreadable' }
$type = $before[0].VhdType.ToString()
if ($before[0].ParentPath -or -not (Test-TextIn $type @('Fixed', 'Dynamic'))) {
  throw 'disk must be fixed or dynamic without a parent'
}
$old = $before[0].Size
`;

const DiskRead = DiskCheck + String.raw`
@{ vmName = $vm.Name; diskPath = $path; fileId = $id; sizeBytes = $old; vhdType = $type } | ConvertTo-Json -Compress
`;

const DiskObservation = DiskResizeRecord.pick({
  vmName: true,
  diskPath: true,
  vhdType: true,
}).extend({
  fileId: z.string().regex(/^[A-F0-9]{48}$/),
  sizeBytes: z.number().int().positive(),
}).strict();

const ResizeDiskScript = withHostWork(
  DiskCheck + String.raw`
if (-not (Test-SameText $id $Data.fileId)) { throw 'disk must match one current drive' }
$bytes = [long]$Data.sizeGb * 1GB
if ($bytes -lt $old) { throw 'disk size must increase' }
if ($bytes -gt $old) {
  $volume = @(Get-Volume -FilePath $path)
  if ($volume.Count -ne 1) { throw 'expected exactly one volume for the disk' }
  if (Test-SameText $type 'Fixed') {
    if ($volume[0].SizeRemaining -lt ($bytes - $old)) { throw 'disk growth exceeds free space' }
  } elseif ($volume[0].Size -lt $bytes) { throw 'disk size exceeds volume size' }
  Resize-VHD -Path $path -SizeBytes $bytes
}
$after = @(Get-VHD -Path $path)
if ($after.Count -ne 1 -or -not $bytes.Equals([long]$after[0].Size)) { throw 'disk size read-back differs' }
@{
  vmName = $vm.Name; diskPath = $path; oldSizeBytes = $old
  newSizeBytes = $after[0].Size; vhdType = $type
} | ConvertTo-Json -Compress
`,
);

export async function resizeDisk(
  input: z.infer<typeof ResizeDiskArgs>,
  ctx: Ctx,
) {
  const args = ResizeDiskArgs.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const target = args.sizeGb * 2 ** 30;
  async function observe() {
    const raw = await runPowerShell(g, "", ctx.signal, {
      script: DiskRead,
      data: args,
    });
    const disk = parseRow(
      DiskObservation,
      oneEnvelope(raw, "resizeDisk"),
      "disk observation",
    );
    if (
      !sameName(disk.vmName, args.vmName) || disk.diskPath !== args.diskPath
    ) {
      throw new Error("disk resize read-back differs");
    }
    return disk;
  }

  // Keep a baseline across a lost SSH session. Only the changing call holds a slot.
  const before = await observe();
  let releaseFailure: Error | undefined;
  let record: z.infer<typeof DiskResizeRecord>;
  try {
    const raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec },
      "",
      ctx.signal,
      {
        script: ResizeDiskScript,
        data: { ...args, fileId: before.fileId },
      },
    );
    record = parseRow(
      DiskResizeRecord,
      oneEnvelope(raw, "resizeDisk"),
      "resizeDisk reply",
    );
    if (
      record.vmName !== before.vmName || record.diskPath !== args.diskPath ||
      record.vhdType !== before.vhdType || record.oldSizeBytes > target ||
      record.newSizeBytes !== target
    ) {
      throw new Error("disk resize read-back differs");
    }
  } catch (error) {
    const after = ctx.signal.aborted
      ? undefined
      : await observe().catch(() => undefined);
    const same = after && after.fileId === before.fileId &&
      after.vmName === before.vmName &&
      after.vhdType === before.vhdType;
    if (!same || after.sizeBytes !== target || before.sizeBytes > target) {
      const state = same && after.sizeBytes === before.sizeBytes
        ? "unchanged at read-back"
        : "unknown";
      const reason = error instanceof Error ? error.message : "resize failed";
      throw new Error(reason + "; disk size " + state);
    }
    if (
      error instanceof Error &&
      error.message.includes("host-work-release-failed")
    ) releaseFailure = error;
    record = {
      vmName: after.vmName,
      diskPath: after.diskPath,
      vhdType: after.vhdType,
      oldSizeBytes: before.sizeBytes,
      newSizeBytes: after.sizeBytes,
    };
  }
  const handle = await ctx.writeResource(
    "diskResize",
    await resourceId(
      targetKey(g),
      "disk-resize",
      record.vmName,
      foldWindowsPath(args.diskPath),
    ),
    record,
  );
  if (releaseFailure) throw releaseFailure;
  return [handle];
}

const StaticMemoryGuard = String.raw`
$memory = Get-VMMemory -VM $vm
if ($memory.DynamicMemoryEnabled -isnot [bool] -or $memory.DynamicMemoryEnabled) {
  throw 'dynamic memory must be off'
}
`;

// A settings change does not depend on access to the VM's disks.
const SettingsResult = String.raw`
@{
  name = $vm.Name; state = $vm.State.ToString()
  cpuCount = $cpu.Count; startupBytes = $startupBytes
  nestedVirtualization = $cpu.ExposeVirtualizationExtensions
  automaticStopAction = $vm.AutomaticStopAction.ToString()
} | ConvertTo-Json -Compress
`;

const SetProcessorScript = OffVmScript + String.raw`
if ($Data.nestedVirtualization) {
` + StaticMemoryGuard + String.raw`
  if (@(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -gt 0) { throw 'VM must have no checkpoints' }
}
if ($Data.nestedVirtualization) { Set-VM -VM $vm -AutomaticStopAction ShutDown }
if ($null -eq $Data.nestedVirtualization) {
  Set-VMProcessor -VM $vm -Count $Data.cpuCount
} elseif ($null -eq $Data.cpuCount) {
  Set-VMProcessor -VM $vm -ExposeVirtualizationExtensions $Data.nestedVirtualization
} else {
  Set-VMProcessor -VM $vm -Count $Data.cpuCount -ExposeVirtualizationExtensions $Data.nestedVirtualization
}
$vm = Get-VM -Id $vm.Id
$cpu = Get-VMProcessor -VM $vm
if ($null -ne $Data.cpuCount -and $cpu.Count -ne $Data.cpuCount) { throw 'CPU count read-back differs' }
if ($null -ne $Data.nestedVirtualization -and ($cpu.ExposeVirtualizationExtensions -xor $Data.nestedVirtualization)) {
  throw 'nested virtualization read-back differs'
}
if ($Data.nestedVirtualization -and -not (Test-SameText $vm.AutomaticStopAction.ToString() 'ShutDown')) {
  throw 'automatic stop action read-back differs'
}
$startupBytes = $vm.MemoryStartup
` + SettingsResult;

const SetMemoryScript = OffVmScript + StaticMemoryGuard + String.raw`
$bytes = [long]$Data.memoryGb * 1GB
Set-VMMemory -VM $vm -StartupBytes $bytes -DynamicMemoryEnabled $false
$vm = Get-VM -Id $vm.Id
$memory = Get-VMMemory -VM $vm
if ($memory.DynamicMemoryEnabled -isnot [bool] -or $memory.DynamicMemoryEnabled -or $memory.Startup -ne $bytes) {
  throw 'static memory read-back differs'
}
$cpu = Get-VMProcessor -VM $vm
$startupBytes = $memory.Startup
` + SettingsResult;

async function changeSettings(
  method: string,
  args: z.infer<typeof ConfirmVmArgs>,
  script: string,
  ctx: Ctx,
) {
  if (args.vmName !== args.confirmName) {
    throw new Error("confirmName must match vmName exactly");
  }
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, "", ctx.signal, { script, data: args });
  return { g, reply: oneEnvelope(raw, method) };
}

export async function setProcessor(
  input: z.infer<typeof SetProcessorArgs>,
  ctx: Ctx,
) {
  const args = SetProcessorArgs.parse(input);
  const { g, reply } = await changeSettings(
    "setProcessor",
    args,
    SetProcessorScript,
    ctx,
  );
  const record = parseRow(SettingsRecord, reply, "setProcessor reply");
  if (args.cpuCount !== undefined && record.cpuCount !== args.cpuCount) {
    throw new Error("CPU count read-back differs");
  }
  if (
    args.nestedVirtualization !== undefined &&
    record.nestedVirtualization !== args.nestedVirtualization
  ) {
    throw new Error("nested virtualization read-back differs");
  }
  if (args.nestedVirtualization && record.automaticStopAction !== "ShutDown") {
    throw new Error("automatic stop action read-back differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx, "vmSettings");
}

export async function setMemory(
  input: z.infer<typeof SetMemoryArgs>,
  ctx: Ctx,
) {
  const args = SetMemoryArgs.parse(input);
  const { g, reply } = await changeSettings(
    "setMemory",
    args,
    SetMemoryScript,
    ctx,
  );
  const record = parseRow(SettingsRecord, reply, "setMemory reply");
  if (record.startupBytes !== args.memoryGb * 2 ** 30) {
    throw new Error("static memory read-back differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx, "vmSettings");
}

export const IsoPath = WindowsPath.refine((path) => /\.iso$/i.test(path));
export const IsoHash = z.string().regex(/^[0-9a-f]{64}$/);
const IsoTarget = z.object({
  vmName: SafeName,
  confirmName: SafeName.describe("Repeat vmName exactly, including case."),
});
export const DetachIsoArgs = IsoTarget.refine(
  (v) => v.vmName === v.confirmName,
  {
    message: "confirmName must match vmName exactly",
    path: ["confirmName"],
  },
);
export const AttachIsoArgs = IsoTarget.extend({
  timeoutSec: z.number().int().min(60).max(3600).default(1800),
  isoPath: IsoPath.describe("Existing ISO under the host VirtualMachinePath."),
  isoSha256: IsoHash.describe("Expected SHA-256 in lower-case hexadecimal."),
  bootFirst: z.boolean().default(false),
}).refine((v) => v.vmName === v.confirmName, {
  message: "confirmName must match vmName exactly",
  path: ["confirmName"],
});

const IsoVm = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }
$dvds = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
function Test-FirstDevice($drive) {
  $first = @((Get-VMFirmware -VM $vm).BootOrder)[0]
  if ($null -eq $first) { throw 'boot-order-empty' }
  if (-not $drive.Id -or ($first.Device -and -not $first.Device.Id)) { throw 'boot order read-back differs' }
  return ($null -ne $first.Device -and $drive.Id -and (Test-SameName ([string]$first.Device.Id) ([string]$drive.Id)))
}
`;

const IsoRead = IsoVm + String.raw`
if ($dvds.Count -gt 1) { throw 'expected exactly one DVD drive' }
$firstBoot = $false
$driveId = ''
$mediaPath = ''
if ($dvds.Count -eq 1) {
  $driveId = [string]$dvds[0].Id
  if (-not $driveId) { throw 'DVD read-back differs' }
  $mediaPath = [string]$dvds[0].Path
  if (Test-SameText $vm.Generation.ToString() '1') {
    $first = (Get-VMBios -VM $vm).StartupOrder[0]
    if ($null -eq $first) { throw 'boot order read-back differs' }
    $firstBoot = Test-SameName ([string]$first) 'CD'
  } else { $firstBoot = Test-FirstDevice $dvds[0] }
}
[pscustomobject]@{
  vmName = $vm.Name
  vmId = [string]$vm.Id
  driveId = $driveId
  path = $mediaPath
  firstBoot = $firstBoot
} | ConvertTo-Json -Compress
`;

const IsoPinned = IsoVm + String.raw`
if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }
if (-not (Test-SameName ([string]$vm.Id) $Data.vmId)) { throw 'VM name differs' }
`;

const VerifyIso = IsoPinned + PathPresence + FileIdentity + FolderCase +
  CasePath + String.raw`
if (-not (Test-SameText $vm.Generation.ToString() '2')) { throw 'ISO requires Generation 2' }
if ($dvds.Count -gt 1) { throw 'VM already has a DVD drive' }
$path = [IO.Path]::GetFullPath($Data.isoPath)
if (-not (Test-Present $path)) { throw 'ISO file missing' }
if ((Get-Item -LiteralPath $path -Force) -isnot [IO.FileInfo]) { throw 'ISO is not a file' }
$root = [IO.Path]::GetFullPath((Get-VMHost).VirtualMachinePath).TrimEnd('\')
$inside = $false
for ($cur = $path; $cur; $cur = [IO.Path]::GetDirectoryName($cur)) {
  if ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ISO path has a reparse point' }
  if (Test-SameName ($cur.TrimEnd('\')) $root) { $inside = $true }
}
if (-not $inside) { throw 'ISO outside VirtualMachinePath' }
Assert-CaseInsensitivePath $path
$hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
if (-not (Test-SameName $hash $Data.isoSha256)) { throw 'ISO hash mismatch' }
# Hashing can take time. Check the same VM again before adding the drive.
$vm = Get-VM -Id $vm.Id
if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }
if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }
if ($Data.bootFirst -and @(Get-VMHardDiskDrive -VM $vm).Count -eq 0) { throw 'no hard disk for boot' }
$dvds = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
if ($dvds.Count -gt 0) {
  if ($dvds.Count -ne 1 -or -not (Test-SameName $dvds[0].Path $path)) { throw 'VM already has a DVD drive' }
  $firstBoot = Test-FirstDevice $dvds[0]
  if ($Data.bootFirst -and -not $firstBoot) { throw 'boot order read-back differs' }
  [pscustomobject]@{ firstBoot = $firstBoot } | ConvertTo-Json -Compress
} else {
`;

const AttachIsoScript = withHostWork(
  VerifyIso + String.raw`
$order = @((Get-VMFirmware -VM $vm).BootOrder)
if ($null -eq $order[0]) { throw 'boot-order-empty' }
$dvd = $null
try {
  $dvd = Add-VMDvdDrive -VM $vm -Path $path -PassThru
  if ($Data.bootFirst) { Set-VMFirmware -VM $vm -FirstBootDevice $dvd }
  $after = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
  if ($after.Count -ne 1 -or -not (Test-SameName $after[0].Path $path)) { throw 'DVD read-back differs' }
  $firstBoot = Test-FirstDevice $after[0]
  if ($Data.bootFirst -and -not $firstBoot) { throw 'boot order read-back differs' }
  [pscustomobject]@{ firstBoot = $firstBoot } | ConvertTo-Json -Compress
} catch {
  try {
    if ($null -eq $dvd) {
      # Add can fail after creating a drive. Do not remove an unidentified drive.
      if (@(Get-VMDvdDrive -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'DVD read-back differs' }
    } else {
      try { Remove-VMDvdDrive -VMDvdDrive $dvd -Confirm:$false }
      finally { Set-VMFirmware -VM $vm -BootOrder $order }
    }
  } catch { throw 'ISO rollback failed drive or boot order may have changed' }
  throw
}
}
`,
);

const DetachIsoScript = IsoPinned + String.raw`
if ($dvds.Count -eq 0) {
  [pscustomobject]@{ firstBoot = $false } | ConvertTo-Json -Compress
  return
}
if ($dvds.Count -ne 1) { throw 'expected exactly one DVD drive' }
if (-not (Test-SameName ([string]$dvds[0].Id) $Data.driveId)) { throw 'DVD read-back differs' }
$legacy = Test-SameText $vm.Generation.ToString() '1'
if ($legacy) {
  $order = @((Get-VMBios -VM $vm).StartupOrder)
  if ($null -eq $order[0]) { throw 'boot order read-back differs' }
  $firstBoot = Test-SameName ([string]$order[0]) 'CD'
} else {
  $firstBoot = Test-FirstDevice $dvds[0]
}
if ($firstBoot) {
  $disks = @(Get-VMHardDiskDrive -VM $vm)
  if ($disks.Count -eq 0) { throw 'no hard disk for boot' }
  if ($legacy) {
    $rest = @($order | Where-Object { -not (Test-SameName ([string]$_) 'IDE') })
    Set-VMBios -VM $vm -StartupOrder (@('IDE') + $rest)
    if (-not (Test-SameName ([string](Get-VMBios -VM $vm).StartupOrder[0]) 'IDE')) { throw 'boot order read-back differs' }
  } else {
    $bootDisk = $disks[0]
    :chooseDisk foreach ($entry in (Get-VMFirmware -VM $vm).BootOrder) {
      foreach ($disk in $disks) {
        if ($entry.Device -and $disk.Id -and (Test-SameName ([string]$entry.Device.Id) ([string]$disk.Id))) {
          $bootDisk = $disk
          break chooseDisk
        }
      }
    }
    Set-VMFirmware -VM $vm -FirstBootDevice $bootDisk
    if (-not (Test-FirstDevice $bootDisk)) { throw 'boot order read-back differs' }
  }
}
Remove-VMDvdDrive -VMDvdDrive $dvds[0] -Confirm:$false
if (@(Get-VMDvdDrive -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'DVD read-back differs' }
[pscustomobject]@{ firstBoot = $false } | ConvertTo-Json -Compress
`;

export async function changeIso(input: unknown, ctx: Ctx, attach: boolean) {
  const iso = attach ? AttachIsoArgs.parse(input) : null;
  const args = iso ?? DetachIsoArgs.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const what = attach ? "attachIso" : "detachIso";
  const host = iso ? { ...g, timeoutSec: iso.timeoutSec } : g;
  async function observe() {
    const raw = await runPowerShell(g, "", ctx.signal, {
      script: IsoRead,
      data: { vmName: args.vmName },
    });
    const observed = parseRow(
      z.object({
        vmName: SafeName,
        vmId: z.string().min(1),
        driveId: z.string(),
        path: z.string(),
        firstBoot: z.boolean(),
      }).strict(),
      oneEnvelope(raw, what),
      what,
    );
    if (!sameName(observed.vmName, args.vmName)) {
      throw new Error("VM result target mismatch");
    }
    return observed;
  }
  const before = await observe();
  async function execute(script: string) {
    const raw = await runPowerShell(host, "", ctx.signal, {
      script,
      data: {
        ...args,
        vmName: before.vmName,
        vmId: before.vmId,
        driveId: before.driveId,
      },
    });
    const { firstBoot } = parseRow(
      z.object({ firstBoot: z.boolean() }).strict(),
      oneEnvelope(raw, what),
      what,
    );
    if (iso ? iso.bootFirst && !firstBoot : firstBoot) {
      throw new Error("boot order read-back differs");
    }
    return firstBoot;
  }
  let firstBoot: boolean;
  try {
    firstBoot = await execute(attach ? AttachIsoScript : DetachIsoScript);
  } catch (error) {
    const reason = error instanceof Error ? error.message : "ISO change failed";
    const after = ctx.signal.aborted
      ? undefined
      : await observe().catch(() => undefined);
    const sameVm = after && after.vmId === before.vmId &&
      after.vmName === before.vmName;
    const rollback = reason.includes("iso-rollback-failed");
    let recovered: boolean | undefined;
    if (sameVm && !rollback && !reason.includes("host-work-release-failed")) {
      if (iso && after.driveId) {
        recovered = await execute(
          withHostWork(VerifyIso + "throw 'DVD read-back differs'\n}"),
        ).catch(() => undefined);
      } else if (!iso && !after.driveId && !after.path && !after.firstBoot) {
        recovered = false;
      }
    }
    if (recovered === undefined) {
      const state = !rollback && sameVm && after.driveId === before.driveId &&
          after.path === before.path && after.firstBoot === before.firstBoot
        ? "unchanged at read-back"
        : "unknown";
      throw new Error(reason + "; DVD state " + state);
    }
    firstBoot = recovered;
  }
  return [
    await ctx.writeResource(
      "dvdDrive",
      await resourceId(targetKey(g), "dvd-drive", before.vmName),
      {
        vmName: before.vmName,
        isoPath: iso?.isoPath ?? null,
        isoSha256: iso?.isoSha256 ?? null,
        firstBoot,
      },
    ),
  ];
}
