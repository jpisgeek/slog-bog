/**
 * The Hyper-V host: discover, GPU state, restart and the wait for a
 * stable boot.
 */
import { z } from "npm:zod@4";
import {
  anyRestartPending,
  blockingVms,
  BootOrderVerdict,
  HistoricalRestartFields,
  HostStateScript,
  judgeBootOrder,
  MAX_UPLOAD_SECONDS,
  PsBootOrder,
  PsHostState,
  registryUnread,
  RESTART_GATE,
  restartFacts,
  RestartFields,
  TargetDigest,
  targetDigest,
  UPDATE_FUNCTIONS,
} from "./_lib/host_state.ts";
import {
  assertUniqueIdentities,
  oneEnvelope,
  parseRow,
  RealInstant,
  safeState,
} from "./_lib/parse.ts";
import {
  hostAnswersChecks,
  logged,
  PsVmStateRow,
  VM_RESOURCE,
  VmHostSchema,
  VmSwitchSchema,
} from "./_lib/records.ts";
import {
  foldName,
  Measure,
  PsText,
  RemoteText,
  resourceId,
  SafeName,
  targetKey,
} from "./_lib/text.ts";
import { DrivePath } from "./_lib/ps.ts";
import type { Ctx } from "./_lib/transport.ts";
import {
  GlobalArgsSchema,
  runPowerShell,
  SSH_ARGUMENTS_UPGRADE,
  UPDATE_REFUSALS,
} from "./_lib/transport.ts";

export const DiscoverArgsSchema = z.object({});

/**
 * The shapes PowerShell is expected to return, declared rather than assumed.
 *
 * These were previously read by casting -- `String(row.Name ?? "")`,
 * `num(row.MemoryCapacity) ?? 0` -- which cannot fail. A cmdlet that returned
 * nothing for a field produced an empty string or a zero, and a partially
 * collected host was then written down as a complete one. A host with 0 GB of
 * memory and a VM with an empty name are not plausible readings of reality;
 * they are the shape of a silent collection failure, and the schemas make
 * that failure loud.
 *
 * Unknown keys are refused too: every row is closed. The scripts select
 * exactly the columns these schemas declare (and project a TimeSpan to its
 * one used field), so a platform update that adds properties to the
 * underlying objects does not reach the reply; a reply that carries an
 * unexpected key is a broken or tampered response, and fails loudly.
 */
export const PsVmHostRow = z.object({
  Name: SafeName,
  // Positive, not merely non-negative. The comment above claimed a host with
  // zero memory is not a plausible reading of reality; the schema accepted it
  // anyway, which is the gap between saying a thing and enforcing it. A
  // hypervisor with no processors or no memory is a failed query.
  LogicalProcessorCount: z.number().int().positive().max(4096),
  MemoryCapacity: Measure(1, 1.2e15),
  VirtualMachinePath: RemoteText(4096).min(1),
  FreeMemoryBytes: Measure(0, 1.2e15).nullable(),
  // Null when VirtualMachinePath is not on a drive letter (a UNC path).
  VmVolumeFreeBytes: Measure(0, 1.2e17).nullable(),
}).strict();

export const PsVmRow = z.object({
  // Remote names feed resource IDs, so they are held to the same rule as
  // caller-supplied ones. A host that reports a VM named with a control
  // character is either broken or hostile, and either way its name should not
  // reach an identifier.
  Name: SafeName,
  // The VM's GUID, as Guid.ToString() writes it.
  Id: z.string().regex(
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  ),
  Adapters: z.array(
    z.object({
      MacAddress: z.string().regex(/^(?:[a-fA-F0-9]{12})?$/).nullable(),
      MacAddressSpoofing: z.enum(["On", "Off"]),
      VlanMode: z.string().min(1).max(64),
      AccessVlanId: z.number().int().min(0).max(4094).nullable(),
      SwitchName: z.union([SafeName, z.literal("")]).nullable(),
      IPAddresses: z.array(z.union([z.ipv4(), z.ipv6()])).nullable(),
    }).strict(),
  ).max(128),
  DiskPaths: z.array(RemoteText(4096).min(1)).max(256),
  State: RemoteText(64).min(1),
  Status: RemoteText(256),
  // Hyper-V has exactly two generations. Anything else is not a VM record.
  Generation: z.union([z.literal(1), z.literal(2)]),
  NestedVirtualization: z.boolean(),
  SecureBoot: z.enum(["On", "Off"]).nullable(),
  ProcessorCount: z.number().int().positive().max(4096),
  MemoryAssigned: Measure(0, 1.2e15),
  // A .NET TimeSpan, serialised as an OBJECT carrying TotalSeconds -- not a
  // number and not a string. Typed, rather than left unknown and narrowed by
  // hand at the read, which is where a wrong assumption used to survive.
  // Required. `optional()` let a response that omitted uptime entirely read
  // as "uptime unknown" rather than "this response is incomplete", which is
  // the same class of lie as a zeroed memory capacity.
  Uptime: z.object({ TotalSeconds: Measure(0, 3.2e9) }).strict().nullable(),
}).strict().refine((v) => (v.Generation === 1) === (v.SecureBoot === null), {
  message: "Secure Boot must be null only for Generation 1",
});

export const PsSwitchRow = z.object({
  Name: SafeName,
  // The raw enum number. Kept numeric on purpose: SWITCH_TYPES maps it, and a
  // test asserts that map covers the enum rather than spot-checking it.
  // Only the enum Hyper-V defines. Accepting any integer and inventing
  // `Type${n}` for the rest stored malformed data under a plausible-looking
  // label instead of rejecting it.
  SwitchType: z.number().int().refine((v) => v in SWITCH_TYPES, {
    message: "SwitchType must be a known Hyper-V switch type",
  }),
}).strict();

/**
 * The discover response as a whole.
 *
 * `vms` and `switches` are REQUIRED. They were previously read as
 * `top.vms ?? []`, which turned a response that omitted the field entirely --
 * a truncated pipeline, a cmdlet that errored past $ErrorActionPreference --
 * into the confident claim that the host runs no virtual machines. An empty
 * array still means empty; a missing one now means broken.
 */
export const DiscoverEnvelope = z.object({
  host: PsVmHostRow,
  // Bounded. The only previous limit was the 4 MiB transcript cap, and a
  // minimal valid VM object is about 100 bytes -- so one response could carry
  // tens of thousands of individually-clean records, each one an awaited
  // write with its own resource ID. Every record valid, the aggregate a
  // datastore flood. A host with more than 2048 VMs or 512 switches is not
  // one this model should be quietly writing down.
  vms: z.array(PsVmRow).max(2048),
  switches: z.array(PsSwitchRow).max(512),
}).strict();

/**
 * Virtual switch types, keyed by the number `Get-VMSwitch` actually returns.
 * Exported so the tests can assert the map covers the enum rather than
 * checking a couple of values by hand and missing one when Microsoft adds it.
 */
export const SWITCH_TYPES: Record<number, string> = {
  0: "Private",
  1: "Internal",
  2: "External",
};

const GpuIdentity = RemoteText(2048).refine((v) => v.trim().length > 0);
// Hyper-V can report UInt64 values above Number.MAX_SAFE_INTEGER.
const GpuTotal = z.string().regex(/^(0|[1-9][0-9]{0,19})$/)
  .refine((v) => v.length < 20 || v <= "18446744073709551615").nullable();
const GpuDevice = z.object({
  InstanceId: GpuIdentity,
  LocationPath: GpuIdentity,
}).strict();

const GpuAvailability =
  "Null means this Windows version lacks the command. An empty list means no entries.";
export const GpuEnvelope = z.object({
  partitionable: z.array(
    z.object({
      Name: GpuIdentity,
      PartitionCount: z.number().int().nonnegative(),
      ValidPartitionCounts: z.array(z.number().int().positive()).max(512),
      TotalVRAM: GpuTotal,
      TotalEncode: GpuTotal,
      TotalDecode: GpuTotal,
      TotalCompute: GpuTotal,
    }).strict(),
  ).max(512).nullable().describe(GpuAvailability),
  hostDevices: z.array(GpuDevice).max(512).nullable().describe(GpuAvailability),
  adapters: z.array(
    z.object({
      VMName: SafeName,
      Id: GpuIdentity,
      InstancePath: GpuIdentity.nullable(),
    }).strict(),
  ).max(2048).nullable().describe(GpuAvailability),
  vmDevices: z.array(GpuDevice.extend({ VMName: SafeName })).max(2048)
    .nullable().describe(GpuAvailability),
}).strict();

export async function gpuState(_args: unknown, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, GPU_STATE_PS, ctx.signal);
  const snapshot = parseRow(
    GpuEnvelope,
    oneEnvelope(raw, "gpuState"),
    "gpuState envelope",
  );
  const { partitionable, hostDevices, adapters, vmDevices } = snapshot;
  assertUniqueIdentities("GPU", (partitionable ?? []).map((v) => [v.Name]));
  assertUniqueIdentities(
    "partition adapter",
    (adapters ?? []).map((v) => [v.VMName, v.Id]),
  );
  assertUniqueIdentities(
    "DDA device",
    [...(hostDevices ?? []), ...(vmDevices ?? [])].map((v) => [v.LocationPath]),
  );
  const handle = await ctx.writeResource(
    "gpu",
    await resourceId(targetKey(g), "gpu"),
    snapshot,
  );
  ctx.logger.info(
    `hyper-v: ${partitionable?.length ?? "unknown"} partitionable GPU(s), ${
      hostDevices?.length ?? "unknown"
    } host device(s), ` +
      `${adapters?.length ?? "unknown"} partition adapter(s), ${
        vmDevices?.length ?? "unknown"
      } VM device(s)`,
  );
  return [handle];
}

export async function discover(_args: unknown, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const handles = [];

  // One round trip for all three collections. Each is wrapped in @() so a
  // single result still arrives as an array.
  const ps = `
$ErrorActionPreference='Stop'
# Progress records are written to stderr as CLIXML. Harmless on success, but
# it buries any real error message, so silence it rather than parse around it.
$ProgressPreference='SilentlyContinue'
$vmHost = Get-VMHost
# Free memory in bytes (the OS reports KiB). Free space of the volume that
# holds VirtualMachinePath: Get-Volume -FilePath follows a volume mounted in
# a folder, which the drive root does not. Local drive-letter paths only: a
# UNC path has no local volume to read, so it reports null, not a guess.
$freeBytes = $null
try {
  $freeKiB = (Get-CimInstance -ClassName Win32_OperatingSystem).FreePhysicalMemory
  if ($freeKiB -is [uint64]) { $freeBytes = $freeKiB * 1024 }
} catch { $freeBytes = $null }
$vmFree = $null
if ([regex]::IsMatch([string]$vmHost.VirtualMachinePath, '^[A-Za-z]:\\\\')) {
  $vmVolume = @(Get-Volume -FilePath ([string]$vmHost.VirtualMachinePath))
  if ($vmVolume.Count -ne 1) { throw 'expected exactly one volume for the VM path' }
  # [uint64]$null is 0: a missing reading must fail, not read as a full volume.
  if ($vmVolume[0].SizeRemaining -isnot [uint64]) { throw 'VM volume free space unreadable' }
  $vmFree = [uint64]$vmVolume[0].SizeRemaining
}
$h = [pscustomobject]@{
  Name=$vmHost.Name; LogicalProcessorCount=$vmHost.LogicalProcessorCount
  MemoryCapacity=$vmHost.MemoryCapacity; VirtualMachinePath=$vmHost.VirtualMachinePath
  FreeMemoryBytes=$freeBytes; VmVolumeFreeBytes=$vmFree
}
# State is an enum and serialises as its NUMBER, not its name -- a VM that is
# off arrives as 3. Resolve it PowerShell-side with ToString() rather than
# keeping an enum table here that drifts the moment Microsoft adds a state.
# Uptime is a TimeSpan, which serialises with a dozen fields; send only the
# one the strict schema takes.
${DrivePath}
$vms = @(foreach ($vm in @(Get-VM)) {
  $cpu = Get-VMProcessor -VM $vm
  $boot = if ($vm.Generation -eq 2) { (Get-VMFirmware -VM $vm).SecureBoot.ToString() } else { $null }
  # The files the drives are attached to now. A pass-through disk has no
  # path and is left out; on a checkpointed VM these are the .avhdx files.
  $disks = @(Get-VMHardDiskDrive -VM $vm | ForEach-Object { Get-DrivePath $_ })
  [pscustomobject]@{
    Name=$vm.Name; Id=$vm.Id.ToString(); DiskPaths=$disks
    Adapters=@(foreach ($nic in @(Get-VMNetworkAdapter -VM $vm)) {
      $vlan = Get-VMNetworkAdapterVlan -VMNetworkAdapter $nic
      [pscustomobject]@{
        MacAddressSpoofing=$nic.MacAddressSpoofing.ToString()
        VlanMode=$vlan.OperationMode.ToString(); AccessVlanId=$vlan.AccessVlanId
        MacAddress=$nic.MacAddress; SwitchName=$nic.SwitchName
        IPAddresses=if ($null -eq $nic.IPAddresses) { $null } else { ,@(foreach ($ip in $nic.IPAddresses) { [string]$ip }) }
      }
    })
    Status=$vm.Status; Generation=$vm.Generation
    ProcessorCount=$vm.ProcessorCount; MemoryAssigned=$vm.MemoryAssigned
    NestedVirtualization=$cpu.ExposeVirtualizationExtensions; SecureBoot=$boot
    State=$vm.State.ToString()
    Uptime=if ($null -ne $vm.Uptime) { [pscustomobject]@{ TotalSeconds=$vm.Uptime.TotalSeconds } } else { $null }
  }
})
$sw = @(Get-VMSwitch | Select-Object Name,SwitchType)
[pscustomobject]@{ host=$h; vms=$vms; switches=$sw } | ConvertTo-Json -Depth 5 -Compress
`.replace(/^ *#.*$/gm, "").trim();

  const raw = await runPowerShell(g, ps, ctx.signal);
  const top = parseRow(
    DiscoverEnvelope,
    oneEnvelope(raw, "discover"),
    "discover envelope",
  );

  // Parsed, not cast. A field the host failed to return is an error here
  // rather than an empty string or a zero written down as fact -- and the
  // envelope above requires `vms` and `switches` to be PRESENT, so a response
  // that omits them fails instead of reading as "zero found".
  const hostRec = top.host;
  if (hostRec.FreeMemoryBytes === null) {
    ctx.logger.warning(
      "discover: FreePhysicalMemory missing, unreadable or invalid",
    );
  }
  const vms = top.vms;
  const switches = top.switches;
  // Before the first write: a sweep never keeps one of two same-named
  // objects and drops the other.
  assertUniqueIdentities("VM", vms.map((v) => [v.Name]));
  assertUniqueIdentities("virtual switch", switches.map((sw) => [sw.Name]));

  handles.push(
    await ctx.writeResource(
      "vmHost",
      await resourceId(targetKey(g), "vmhost", hostRec.Name),
      {
        name: hostRec.Name,
        logicalProcessorCount: hostRec.LogicalProcessorCount,
        memoryCapacityBytes: hostRec.MemoryCapacity,
        freeMemoryBytes: hostRec.FreeMemoryBytes,
        virtualMachinePath: hostRec.VirtualMachinePath,
        vmVolumeFreeBytes: hostRec.VmVolumeFreeBytes,
        vmCount: vms.length,
        switchCount: switches.length,
      },
      { tags: { vmCount: String(vms.length) } },
    ),
  );

  const ipv4 = z.ipv4();
  for (const v of vms) {
    // Uptime arrives as a .NET TimeSpan, serialised as an object with
    // TotalSeconds -- not a number, and not a string.
    const up = v.Uptime;
    handles.push(
      await ctx.writeResource(
        "vm",
        await resourceId(targetKey(g), "vm", v.Name),
        {
          name: v.Name,
          id: v.Id,
          diskPaths: v.DiskPaths,
          adapters: v.Adapters.map((nic) => ({
            macAddress: nic.MacAddress && nic.MacAddress !== "000000000000"
              ? nic.MacAddress.toUpperCase()
              : null,
            switchName: nic.SwitchName || null,
            macAddressSpoofing: nic.MacAddressSpoofing === "On",
            vlanMode:
              ["Untagged", "Access", "Trunk", "Private"].includes(nic.VlanMode)
                ? nic.VlanMode
                : "unrecognised",
            vlanId: nic.VlanMode === "Access" && nic.AccessVlanId
              ? nic.AccessVlanId
              : null,
            ipv4: nic.IPAddresses?.filter((ip) =>
              ipv4.safeParse(ip).success && !ip.startsWith("169.254.")
            ) ?? null,
          })),
          // One odd VM must not hide the rest of the inventory, so a state
          // Hyper-V does not define is stored as "unrecognised-state".
          state: safeState(v.State),
          status: v.Status,
          generation: v.Generation,
          cpuCount: v.ProcessorCount,
          nestedVirtualization: v.NestedVirtualization,
          secureBoot: v.SecureBoot,
          memoryAssignedBytes: v.MemoryAssigned,
          uptimeSeconds: up ? up.TotalSeconds : null,
        },
        // The tag gets the same screened form. A tag is a queryable index, and
        // RemoteText does not carry SafeName's wildcard refusal, so a state of
        // "*" or one full of glob metacharacters would otherwise land in it.
        { tags: { state: safeState(v.State) } },
      ),
    );
  }

  for (const sw of switches) {
    handles.push(
      await ctx.writeResource(
        "vmSwitch",
        await resourceId(targetKey(g), "vmswitch", sw.Name),
        {
          name: sw.Name,
          switchType: SWITCH_TYPES[sw.SwitchType],
        },
      ),
    );
  }

  // Counts only. The host name is remote-discovered rather than
  // caller-supplied, and it is already stored as a resource field and inside
  // the resource ID -- there is nothing a log line adds except one more place
  // it has to be scrubbed from later.
  ctx.logger.info(
    `hyper-v: ${vms.length} VM(s), ${switches.length} switch(es)`,
  );
  return handles;
}

// Load Hyper-V with a required read. A missing export cannot prove an empty inventory.
// Pass VM objects so names never become wildcard selectors.
export const GPU_STATE_PS = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
${PsText}
$vms = @(Get-VM)
$commands = @(Get-Command -Module Hyper-V -Name 'Get-*' | Select-Object -ExpandProperty Name)
function Test-Command($name) {
  foreach ($command in $commands) {
    if (Test-SameName $command $name) { return $true }
  }
  return $false
}
if (-not (Test-Command 'Get-VM')) { throw 'Cannot inspect Hyper-V commands' }
function Read-List($name, [scriptblock]$read) {
  if (-not (Test-Command $name)) { return $null }
  # Preserve empty and single-item arrays across the function boundary.
  try { return ,@(& $read) } catch { throw 'gpu-read-failed' }
}
function Total($value) {
  if ($null -ne $value) { [string]$value }
}
[pscustomobject]@{
  partitionable = Read-List 'Get-VMHostPartitionableGpu' {
    foreach ($gpu in @(Get-VMHostPartitionableGpu)) {
      [pscustomobject]@{
        Name=$gpu.Name
        PartitionCount=$gpu.PartitionCount
        ValidPartitionCounts=@($gpu.ValidPartitionCounts)
        TotalVRAM=(Total $gpu.TotalVRAM)
        TotalEncode=(Total $gpu.TotalEncode)
        TotalDecode=(Total $gpu.TotalDecode)
        TotalCompute=(Total $gpu.TotalCompute)
      }
    }
  }
  hostDevices = Read-List 'Get-VMHostAssignableDevice' {
    Get-VMHostAssignableDevice | Select-Object InstanceId,LocationPath
  }
  adapters = Read-List 'Get-VMGpuPartitionAdapter' {
    foreach ($vm in $vms) {
      Get-VMGpuPartitionAdapter -VM $vm | Select-Object VMName,Id,InstancePath
    }
  }
  vmDevices = Read-List 'Get-VMAssignableDevice' {
    foreach ($vm in $vms) {
      Get-VMAssignableDevice -VM $vm | Select-Object VMName,InstanceId,LocationPath
    }
  }
} | ConvertTo-Json -Depth 5 -Compress
`.trim();

/** Arguments of restartHost: the VMs to shut down and the time limit. */
export const RestartHostArgsSchema = z.object({
  shutdownVms: z.array(SafeName).max(32).default([]).refine(
    (list) => new Set(list.map(foldName)).size === list.length,
    { message: "each VM name must appear once" },
  ).describe(
    "VMs to shut down gracefully before the restart. Any other VM that is " +
      "not Off or Saved makes the method refuse.",
  ),
  timeoutSec: z.number().int().min(60).max(3600).default(900).describe(
    "Seconds the restart call may take, including VM shutdown.",
  ),
});

/** Arguments of waitHost: the old boot time and how long the new one must hold. */
export const WaitHostArgsSchema = z.object({
  sinceBootTime: RealInstant.describe(
    "The boot time before the restart, from restartHost's record.",
  ),
  timeoutSec: z.number().int().min(120).max(3600).default(1800),
  stableSec: z.number().int().min(30).max(1800).default(180).describe(
    "For this long, the boot time stays the same and no readable restart signal is set.",
  ),
  pollSec: z.number().int().min(5).max(120).default(15),
});

// --- restartHost -----------------------------------------------------------

/** The read-only facts restartHost judges before it changes anything. */
export const RestartPreflight = z.object({
  host: PsHostState,
  bootOrder: PsBootOrder,
  vms: z.array(PsVmStateRow).max(1024),
  installRunning: z.boolean(),
}).strict();

const UploadMarkers = String.raw`
function Get-ExpiredUploads {
  $running = $null
  try {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\swamp-hyperv-uploads')
    if (-not $key) {
      if (Test-Present 'HKLM:\SOFTWARE\swamp-hyperv-uploads') { throw 'hyperv-upload:marker-unreadable' }
      return
    }
    try {
      foreach ($id in $key.GetValueNames()) {
        if (-not [regex]::IsMatch($id, '\A[0-9a-f]{32}\z')) { throw 'hyperv-upload:marker-unreadable' }
        $value = $key.GetValue($id, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $value -and -not (Test-TextIn $id ($key.GetValueNames()))) { continue }
        if ($value -isnot [string] -or -not $key.GetValueKind($id).Equals([Microsoft.Win32.RegistryValueKind]::String)) { throw 'hyperv-upload:marker-unreadable' }
        $prefix = '1:' + $id + ':'
        if (-not $value.StartsWith($prefix, [StringComparison]::Ordinal)) { throw 'hyperv-upload:marker-unreadable' }
        $end = [DateTime]::ParseExact($value.Substring($prefix.Length), 'o', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        if (-not $end.Kind.Equals([DateTimeKind]::Utc)) { throw 'hyperv-upload:marker-unreadable' }
        if ($end -gt [DateTime]::UtcNow.AddSeconds(${MAX_UPLOAD_SECONDS} + 120 + 5)) { throw 'hyperv-upload:marker-unreadable' }
        if ($end -gt [DateTime]::UtcNow) { $running = $id } else { $id }
      }
    } finally { $key.Dispose() }
  } catch { throw 'hyperv-upload:marker-unreadable' }
  if ($running) { throw ('hyperv-upload:running:' + $running) }
}
`;
const ExpiredUploads = z.array(z.string().length(32).regex(/^[a-f0-9]+$/));

/** Read-only script for the restartHost preflight. */
export const RestartPreflightScript = UPDATE_FUNCTIONS + UploadMarkers +
  String.raw`
$null = @(Get-ExpiredUploads)
[ordered]@{
  host = Get-HostState
  bootOrder = Get-BootOrder
  vms = Get-VmStates
  installRunning = ((Test-InstallLocked) -or @(Get-UpdateTasks | Where-Object { Test-TaskActive $_ }).Count -gt 0)
} | ConvertTo-Json -Depth 5 -Compress
`;

/**
 * The restart itself. It checks again what the preflight judged, in the same
 * order (boot order, install task, VM states), before it stops any VM. Only
 * then it stops the named VMs, proves every VM is Off or Saved, and asks
 * Windows to restart in 20 seconds, so this reply gets back first. A failure
 * after it has started to stop VMs does not throw: it replies with the
 * failure and the VMs that are now off, so the record can name them.
 */
export const RestartScript = UPDATE_FUNCTIONS + UploadMarkers + RESTART_GATE +
  String.raw`
# Hold the install lock until the restart is requested: no install starts.
$installLock = Enter-InstallLock
# Hold the restart gate too, so no VM or image work starts, and refuse while
# one runs (a disk copy or a delete must not meet a restart).
$restartGate = Enter-RestartGate
if (Test-HostWorkRunning) { throw "hyperv-updates:vm-work-running" }
$expiredUploads = @(Get-ExpiredUploads)
# A restart already requested in this boot: refuse, and leave its marker.
$initial = Get-HostState
Assert-RestartSignal $initial
if ($initial.restartPending.restartRequested) { throw "hyperv-updates:restart-requested" }
$order = Get-BootOrder
if ($order.error) { throw "hyperv-updates:boot-order-unreadable" }
if (-not (Test-SameText ([string]$order.firmwareType) $Data.firmwareType) -or
    -not (Test-SameText (@($order.displayOrder) -join ',') $Data.displayOrder) -or
    -not (Test-SameText (@($order.bootSequence) -join ',') $Data.bootSequence)) {
  throw "hyperv-updates:boot-order-changed"
}
if (@(Get-UpdateTasks | Where-Object { Test-TaskActive $_ }).Count -gt 0) { throw "hyperv-updates:install-running" }
$named = @($Data.shutdownVms)
$all = @(Get-VM -ErrorAction Stop)
foreach ($n in $named) {
  if (@($all | Where-Object { Test-SameName $_.Name $n }).Count -ne 1) { throw "hyperv-updates:vm-not-unique" }
}
$toStop = @()
foreach ($vm in $all) {
  $state = $vm.State.ToString()
  if ((Test-SameText $state 'Off') -or (Test-SameText $state 'Saved')) { continue }
  $isNamed = @($named | Where-Object { Test-SameName $_ $vm.Name }).Count -gt 0
  if (-not $isNamed -or -not (Test-SameText $state 'Running')) { throw "hyperv-updates:vm-not-off" }
  $toStop += $vm
}
$stopped = @()
$reply = $null
$markerCreated = $false
try {
  foreach ($vm in $toStop) {
    Stop-VM -VM $vm
    $stopped += [string]$vm.Name
  }
  foreach ($vm in @(Get-VM -ErrorAction Stop)) {
    $state = $vm.State.ToString()
    if (-not (Test-SameText $state 'Off') -and -not (Test-SameText $state 'Saved')) { throw "hyperv-updates:vm-stop-failed" }
  }
  if (@(Get-UpdateTasks | Where-Object { Test-TaskActive $_ }).Count -gt 0) { throw "hyperv-updates:install-running" }
  $current = Get-HostState
  Assert-RestartSignal $current
  $before = $current.lastBootTime
  # The lock ends with this session, before Windows shuts down; the volatile
  # marker keeps installs out until the next boot removes it.
  $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
  $markerCreated = $true
  $marker = $hklm.CreateSubKey($restartMarker, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile)
  $marker.Close()
  & shutdown.exe /r /t 20 /d p:2:17 /c 'Restart requested by swamp restartHost' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "hyperv-updates:restart-refused" }
} catch {
  # No restart was requested: remove the marker this run made (a marker
  # from an earlier run was refused above), so installs are not blocked.
  # Removal is attempted; if it fails, the reply says so (the key is
  # volatile, so installs are blocked only until the next boot).
  $markerRemains = $false
  if ($markerCreated) { try { $hklm.DeleteSubKey($restartMarker, $false); $markerRemains = Test-Present ('HKLM:\' + $restartMarker) } catch { $markerRemains = $true } }
  # Nothing was to be stopped and no marker is left: nothing changed, so
  # fail as before.
  if ($toStop.Count -eq 0 -and -not $markerRemains) { throw }
  $failure = 'unclassified'
  if ([string]$_ -match 'hyperv-updates:([a-z-]+)') { $failure = $Matches[1] }
  # Name the VMs that are off now; a Stop-VM that threw may still have
  # stopped its VM. If the states cannot be read, name those Stop-VM
  # stopped, and say the states are not known: others may be off too.
  $off = $stopped
  $stateKnown = $true
  try {
    $off = @(foreach ($vm in $toStop) {
      $s = (Get-VM -Id $vm.Id -ErrorAction Stop).State.ToString()
      if ((Test-SameText $s 'Off') -or (Test-SameText $s 'Saved')) { [string]$vm.Name }
    })
  } catch { $off = $stopped; $stateKnown = $false }
  $reply = [ordered]@{ restartIssued = $false; failure = $failure; vmsStopped = @($off); vmStateKnown = $stateKnown; markerRemains = $markerRemains }
}
if ($null -eq $reply) { $reply = [ordered]@{ restartIssued = $true; lastBootTime = $before; vmsStopped = $stopped } }
$reply.expiredUploadMarkers = $expiredUploads
$reply | ConvertTo-Json -Compress
`;

/** The restartHost reply: the restart requested, or a failure after VMs were stopped. */
export const RestartReply = z.discriminatedUnion("restartIssued", [
  z.object({
    restartIssued: z.literal(true),
    expiredUploadMarkers: ExpiredUploads,
    lastBootTime: RealInstant,
    vmsStopped: z.array(SafeName).max(32),
  }).strict(),
  z.object({
    restartIssued: z.literal(false),
    expiredUploadMarkers: ExpiredUploads,
    // Must be present and a string. A known refusal is kept; any other
    // present string (a new marker) becomes "unclassified", so the record
    // is still written. A missing or non-string failure is refused.
    failure: z.string().max(64).transform((v) =>
      (UPDATE_REFUSALS as readonly string[]).includes(v)
        ? v as typeof UPDATE_REFUSALS[number]
        : "unclassified" as const
    ),
    vmsStopped: z.array(SafeName).max(32),
    vmStateKnown: z.boolean(),
    markerRemains: z.boolean(),
  }).strict(),
]);

/**
 * The stored hostRestart record. With restartIssued false the host did not
 * restart, and vmsStopped names the VMs that were stopped and stay off. With
 * vmStateKnown false the VM states could not be read after the failure, so
 * other VMs named in shutdownVms may be off too.
 */
export const HistoricalHostRestart = z.object({
  targetDigest: TargetDigest,
  ...HistoricalRestartFields,
  requestedAt: z.string(),
  restartIssued: z.boolean(),
  expiredUploadMarkers: ExpiredUploads.optional(),
  vmStateKnown: z.boolean(),
  // True only after a failure whose restart marker could not be removed:
  // installs then refuse (restart-requested) until the next boot.
  markerRemains: z.boolean(),
  failure: z.enum([...UPDATE_REFUSALS, "unclassified"]).nullable(),
  lastBootTimeBefore: z.string().nullable(),
  bootOrder: BootOrderVerdict,
  vmsStopped: z.array(SafeName),
}).strict().refine(
  // failure and lastBootTimeBefore are null exactly by restartIssued: a
  // requested restart has a boot time and no failure, a failed one the
  // reverse, and only a failed one can have unknown VM states.
  (r) =>
    r.restartIssued
      ? r.failure === null && r.lastBootTimeBefore !== null &&
        r.vmStateKnown && !r.markerRemains
      : r.failure !== null && r.lastBootTimeBefore === null,
  { message: "hostRestart fields disagree with restartIssued" },
);
export const HostRestartSchema = HistoricalHostRestart.safeExtend(
  RestartFields,
);

/**
 * Refuse a reply that names a stopped VM the caller did not name: restartHost
 * stops only VMs in shutdownVms.
 */
export function checkStoppedVms(
  stopped: string[],
  shutdownVms: string[],
): void {
  const named = new Set(shutdownVms.map(foldName));
  if (stopped.some((n) => !named.has(foldName(n)))) {
    throw new Error(
      "restartHost: the reply names a stopped VM that shutdownVms does not name",
    );
  }
}

/** Turn a preflight into a refusal, or null when the restart may go on. */
export function restartRefusal(
  pre: z.infer<typeof RestartPreflight>,
  shutdownVms: string[],
): string | null {
  const verdict = judgeBootOrder(pre.bootOrder);
  if (verdict !== "windowsFirst" && verdict !== "notChecked") {
    return `boot order is ${verdict}: Windows Boot Manager must be first in ` +
      "the UEFI boot order, with no one-time boot sequence";
  }
  if (pre.installRunning) return "an install task still runs";
  if (pre.host.restartPending.restartRequested) {
    return "a restart was already requested in this boot";
  }
  if (registryUnread(pre.host.restartPending)) {
    return "restart-signal-unknown";
  }
  const known = new Set(pre.vms.map((v) => foldName(v.name)));
  const missing = shutdownVms.filter((n) => !known.has(foldName(n)));
  if (missing.length) {
    return `shutdownVms names ${missing.length} VM(s) the host does not have`;
  }
  // Counts only: VM names are host data and stay out of errors and logs.
  // updatesScan's restartCheck.vmsNotOff lists the blocking VMs.
  const blocking = blockingVms(pre.vms, shutdownVms);
  if (blocking.length) {
    return `${blocking.length} VM(s) are not Off or Saved and shutdownVms ` +
      "does not name them as running; updatesScan lists them in " +
      "restartCheck.vmsNotOff";
  }
  return null;
}

/**
 * The error for a restart whose reply is lost, unusable or not recorded:
 * the original reason, then what may have changed on the host.
 */
export function restartLostMessage(e: unknown, shutdownVms: string[]): string {
  return `${e instanceof Error ? e.message : "restartHost failed"}. ` +
    (shutdownVms.length
      ? "VMs named in shutdownVms may have been stopped; check their state. "
      : "") +
    "Run updatesScan to see whether a restart is pending.";
}

export async function restartHost(
  input: z.infer<typeof RestartHostArgsSchema>,
  ctx: Ctx,
) {
  const args = RestartHostArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const pre = parseRow(
    RestartPreflight,
    oneEnvelope(
      await runPowerShell(
        { ...g, timeoutSec: Math.min(args.timeoutSec, 120) },
        "",
        ctx.signal,
        { script: RestartPreflightScript, data: {} },
      ),
      "restartHost preflight",
    ),
    "restartHost preflight",
  );
  const refusal = restartRefusal(pre, args.shutdownVms);
  if (refusal) {
    throw new Error(`restartHost refused, nothing changed: ${refusal}`);
  }
  let raw: string;
  try {
    raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec },
      "",
      ctx.signal,
      {
        script: RestartScript,
        data: {
          shutdownVms: args.shutdownVms,
          // Null only on BIOS here (restartRefusal let it through): the
          // script compares the same empty text it reads again.
          firmwareType: String(pre.bootOrder.firmwareType ?? ""),
          displayOrder: (pre.bootOrder.displayOrder ?? []).join(","),
          bootSequence: (pre.bootOrder.bootSequence ?? []).join(","),
        },
      },
    );
  } catch (e) {
    throw new Error(restartLostMessage(e, args.shutdownVms));
  }
  // A reply that cannot be used, or a record that cannot be written, is a
  // lost reply too: the script may have stopped VMs. Same warning.
  let reply: z.infer<typeof RestartReply>;
  let record: z.infer<typeof HostRestartSchema>;
  try {
    reply = parseRow(
      RestartReply,
      oneEnvelope(raw, "restartHost"),
      "restartHost reply",
    );
    checkStoppedVms(reply.vmsStopped, args.shutdownVms);
    record = HostRestartSchema.parse({
      targetDigest: await targetDigest(g),
      ...restartFacts(pre.host.restartPending),
      requestedAt: new Date().toISOString(),
      restartIssued: reply.restartIssued,
      expiredUploadMarkers: reply.expiredUploadMarkers,
      vmStateKnown: reply.restartIssued ? true : reply.vmStateKnown,
      markerRemains: reply.restartIssued ? false : reply.markerRemains,
      failure: reply.restartIssued ? null : reply.failure,
      lastBootTimeBefore: reply.restartIssued ? reply.lastBootTime : null,
      bootOrder: judgeBootOrder(pre.bootOrder),
      vmsStopped: reply.vmsStopped,
    });
    if (!reply.restartIssued) {
      // Counts only in the error and log; the record names the VMs.
      await ctx.writeResource("hostRestart", "host-restart", record);
    }
  } catch (e) {
    throw new Error(restartLostMessage(e, args.shutdownVms));
  }
  if (!reply.restartIssued) {
    throw new Error(
      `restartHost failed (${reply.failure}) after it began to stop VMs, ` +
        "and the host did not restart. " +
        (reply.vmStateKnown
          ? `${reply.vmsStopped.length} VM(s) are off and stay off; the ` +
            "host-restart record names them."
          : `The VM states could not be read: ${reply.vmsStopped.length} ` +
            "VM(s) are known to be off (the host-restart record names " +
            "them), and others named in shutdownVms may be off too. Check " +
            "every VM named in shutdownVms.") +
        (reply.markerRemains
          ? " The restart marker could not be removed, so updatesInstall " +
            "refuses (restart-requested) until the next boot."
          : ""),
    );
  }
  ctx.logger.info("restartHost: restart requested, {vms} VM(s) stopped", {
    vms: reply.vmsStopped.length,
  });
  try {
    return [await ctx.writeResource("hostRestart", "host-restart", record)];
  } catch (e) {
    throw new Error(
      `${e instanceof Error ? e.message : "restartHost failed"}. The ` +
        "restart was requested, but its record was not written. " +
        (args.shutdownVms.length
          ? `${reply.vmsStopped.length} VM(s) named in shutdownVms were ` +
            "stopped and stay off; check them. "
          : "") +
        // No host value in the message (remote output is never echoed):
        // the boot time is in the scan the operator ran before.
        "Run waitHost with sinceBootTime set to lastBootTime from the " +
        "updatesScan before the restart, then updatesScan.",
    );
  }
}

// --- waitHost --------------------------------------------------------------

/** A boot time this much later than the old one is a new boot. */
export const NEW_BOOT_MARGIN_MS = 30_000;
/** Boot times this close are the same boot (WMI's value can move a little). */
export const SAME_BOOT_MS = 5_000;

/** One waitHost poll: the host's boot time, or no answer. */
export type BootObservation =
  | { at: number; ok: true; bootTime: string; restartPending: boolean }
  | { at: number; ok: false };

/** What waitHost knows so far. */
export type BootWait = {
  since: number;
  current: number | null;
  boots: number;
  stableFrom: number | null;
};

/** Start a wait from the boot time before the restart. */
export function startBootWait(sinceBootTime: string): BootWait {
  const since = Date.parse(sinceBootTime);
  if (!Number.isFinite(since)) throw new Error("sinceBootTime is not a time");
  return { since, current: null, boots: 0, stableFrom: null };
}

/**
 * Fold one observation into the wait. The host is done only when it has
 * booted after `since`, has kept the same boot time for stableSec, and
 * no readable restart signal is set throughout that time. A failed poll, a new boot or
 * a pending restart starts the stable window again.
 */
export function observeBoot(
  w: BootWait,
  o: BootObservation,
  stableSec: number,
): { wait: BootWait; done: boolean } {
  if (!o.ok) return { wait: { ...w, stableFrom: null }, done: false };
  const boot = Date.parse(o.bootTime);
  if (!Number.isFinite(boot) || boot <= w.since + NEW_BOOT_MARGIN_MS) {
    return { wait: { ...w, stableFrom: null }, done: false };
  }
  let next = w;
  if (w.current === null || Math.abs(boot - w.current) > SAME_BOOT_MS) {
    next = { ...w, current: boot, boots: w.boots + 1, stableFrom: null };
  }
  if (o.restartPending) {
    return { wait: { ...next, stableFrom: null }, done: false };
  }
  const stableFrom = next.stableFrom ?? o.at;
  return {
    wait: { ...next, stableFrom },
    done: o.at - stableFrom >= stableSec * 1000,
  };
}

/**
 * A poll that did not get an answer from the host. Only this counts as "the
 * host is down"; a reply of the wrong shape is a failure, not a restart.
 */
export class PollTransportError extends Error {}

/** The clock and sleep waitHost uses; tests replace them. */
export const waitClock = {
  now: () => Date.now(),
  sleep: (ms: number, signal: AbortSignal) => abortableSleep(ms, signal),
};

/** Failures that end the wait at once: retrying cannot fix them. */
export const FATAL_POLL_FAILURES = ["host-key-refused", "permission-denied"];

/**
 * Poll until the host is stable after a new boot, or the time runs out. The
 * poll, clock and sleep are passed in so the logic is testable without a host.
 */
export async function waitForStableBoot(
  args: z.infer<typeof WaitHostArgsSchema>,
  poll: () => Promise<z.infer<typeof PsHostState>>,
  now: () => number,
  sleep: (ms: number) => Promise<void>,
): Promise<{ wait: BootWait; last: z.infer<typeof PsHostState> }> {
  let wait = startBootWait(args.sinceBootTime);
  const deadline = now() + args.timeoutSec * 1000;
  let last: z.infer<typeof PsHostState> | null = null;
  while (now() < deadline) {
    let o: BootObservation;
    try {
      const s = await poll();
      if (registryUnread(s.restartPending)) {
        throw new Error("waitHost: restart-signal-unknown");
      }
      const pending = anyRestartPending(s.restartPending);
      last = s;
      o = {
        at: now(),
        ok: true,
        bootTime: s.lastBootTime,
        restartPending: pending,
      };
    } catch (e) {
      if (!(e instanceof PollTransportError)) throw e;
      const msg = e.message;
      const fatal = FATAL_POLL_FAILURES.find((f) => msg.includes(f));
      if (fatal) {
        throw new Error(
          `waitHost stopped: ${fatal}. If the SSH key expired, run waitHost ` +
            "again with a new key; it changes nothing.",
        );
      }
      o = { at: now(), ok: false };
    }
    const step = observeBoot(wait, o, args.stableSec);
    wait = step.wait;
    // A poll that ends after the deadline does not count.
    if (step.done && last && now() <= deadline) return { wait, last };
    // Never sleep past the deadline.
    const left = deadline - now();
    if (left <= 0) break;
    await sleep(Math.min(args.pollSec * 1000, left));
  }
  throw new Error(
    `waitHost: the host was not stable within ${args.timeoutSec}s ` +
      `(new boots seen: ${wait.boots})`,
  );
}

/** The stored hostBoot record. */
export const HistoricalHostBoot = z.object({
  targetDigest: TargetDigest,
  ...HistoricalRestartFields,
  checkedAt: z.string(),
  sinceBootTime: z.string(),
  lastBootTime: z.string(),
  bootsSeen: z.number().int().min(1),
  osBuild: z.string(),
  stableSec: z.number().int(),
}).strict();
export const HostBootSchema = HistoricalHostBoot.safeExtend(RestartFields);

function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(new Error("cancelled"));
    const t = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(new Error("cancelled"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export async function waitHost(
  input: z.infer<typeof WaitHostArgsSchema>,
  ctx: Ctx,
) {
  const args = WaitHostArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const poll = async () => {
    let raw: string;
    try {
      raw = await runPowerShell({ ...g, timeoutSec: 60 }, "", ctx.signal, {
        script: HostStateScript,
        data: {},
      });
    } catch (e) {
      // No reply, or a host-side failure while Windows starts its services:
      // both mean "not stable yet" and are retried; FATAL_POLL_FAILURES end
      // the wait. A reply of the wrong shape is not caught here: it fails.
      if (ctx.signal.aborted) throw e;
      throw new PollTransportError(
        e instanceof Error ? e.message : "unknown failure",
      );
    }
    return parseRow(
      PsHostState,
      oneEnvelope(raw, "waitHost"),
      "waitHost reply",
    );
  };
  const { wait, last } = await waitForStableBoot(
    args,
    poll,
    waitClock.now,
    (ms) => waitClock.sleep(ms, ctx.signal),
  );
  const record = HostBootSchema.parse({
    targetDigest: await targetDigest(g),
    ...restartFacts(last.restartPending),
    checkedAt: new Date().toISOString(),
    sinceBootTime: args.sinceBootTime,
    lastBootTime: last.lastBootTime,
    bootsSeen: wait.boots,
    osBuild: last.osBuild,
    stableSec: args.stableSec,
  });
  ctx.logger.info("waitHost: stable after {boots} boot(s)", {
    boots: wait.boots,
  });
  return [await ctx.writeResource("hostBoot", "host-boot", record)];
}

/** The methods of this area. @jpisgeek/hyperv/host and @jpisgeek/hyperv share them. */
export const HOST_METHODS = {
  restartHost: {
    description: "Restart the host. Refuses, with nothing changed, unless " +
      "Windows Boot Manager is first in the UEFI boot order (not checked " +
      "on BIOS), no install task runs, and every VM is Off or Saved or " +
      "named in shutdownVms. Named VMs are shut down gracefully first; " +
      "if a later step fails, they stay off, and the record names them " +
      "when the host's reply arrives and can be used (otherwise the error " +
      "says to check them). " +
      "Returns once the restart is requested; follow with waitHost.",
    arguments: RestartHostArgsSchema,
    execute: logged("restartHost", restartHost),
  },
  waitHost: {
    description: "Read-only: wait until the host has booted after " +
      "sinceBootTime, kept the same boot time for stableSec, and " +
      "no readable restart signal is set. Safe to run again.",
    arguments: WaitHostArgsSchema,
    execute: logged("waitHost", waitHost),
  },
  gpuState: {
    description:
      "Read GPU-P and DDA state in one host snapshot. DDA lists include non-GPU devices. " +
      "A missing GPU or DDA command leaves its list null. A failed GPU or DDA read stops with gpu-read-failed. Capacity totals are decimal strings or null when unavailable.",
    arguments: DiscoverArgsSchema,
    execute: logged("gpuState", gpuState),
  },
  discover: {
    description: "Read-only sweep of the Hyper-V host, its VMs, and its " +
      "virtual switches. Writes one resource each and never mutates.",
    arguments: DiscoverArgsSchema,
    execute: logged("discover", discover),
  },
};

/** The records the methods of this area write. */
export const HOST_RESOURCES = {
  gpu: {
    description: "Host GPU partitions, VM adapters and assignable devices.",
    schema: GpuEnvelope,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  hostRestart: {
    description: "A requested host restart: boot time before, boot order " +
      "verdict, VMs stopped.",
    schema: HostRestartSchema,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  hostBoot: {
    description: "Proof of a stable boot after a restart, from waitHost.",
    schema: HostBootSchema,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  vmHost: {
    description: "The Hyper-V host itself: capacity and where it keeps VMs.",
    schema: VmHostSchema,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  vmSwitch: {
    description: "One record per virtual switch, with its type resolved " +
      "from the numeric form PowerShell returns.",
    schema: VmSwitchSchema,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  vm: VM_RESOURCE,
};

/** Methods of this area that change the host or a guest. */
export const HOST_MUTATING_METHODS = ["restartHost"] as const;

/**
 * @jpisgeek/hyperv/host: The Hyper-V host: discover, GPU state, restart and the wait for a stable boot.
 * The same methods, arguments and guards as in @jpisgeek/hyperv.
 */
export const model = {
  type: "@jpisgeek/hyperv/host",
  version: "2026.12.26.3",
  globalArguments: GlobalArgsSchema,
  checks: hostAnswersChecks(HOST_MUTATING_METHODS),
  // Written out so the registry's static upgrade-chain check sees the
  // version; the function is the shared one.
  upgrades: [
    {
      toVersion: "2026.12.26.3",
      description: "Rename user and timeoutSec to sshUser and sshTimeoutSec",
      upgradeAttributes: SSH_ARGUMENTS_UPGRADE.upgradeAttributes,
    },
  ],
  resources: HOST_RESOURCES,
  methods: HOST_METHODS,
};
