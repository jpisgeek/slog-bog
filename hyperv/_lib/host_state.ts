/**
 * Host state shared by the host and updates types: restart flags,
 * UEFI boot order, VM states and the host-wide install lock.
 */
import { z } from "npm:zod@4";
import { RealInstant } from "./parse.ts";
import { PathPresence } from "./ps.ts";
import { PsVmStateRow } from "./records.ts";
import { foldName, PsText, RemoteText, sha256Hex } from "./text.ts";

/** Task and work folder names start with this, so leftovers can be found. */
export const UPDATE_TASK_PREFIX = "swamp-hyperv-updates-";

/** Windows Boot Manager's fixed BCD object ID. */
export const WINDOWS_BOOT_MANAGER = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";

/** The UEFI firmware boot manager's fixed BCD object ID. */
export const FIRMWARE_BOOT_MANAGER = "{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}";

/** The two SIDs the install work folder may grant: SYSTEM, Administrators. */
export const WORK_FOLDER_SIDS = ["S-1-5-18", "S-1-5-32-544"] as const;

/** The longest task action argument this model sends (Windows allows 32767). */
export const MAX_TASK_COMMAND = 30000;

/** Host facts every update method reads. */
export const PsHostState = z.object({
  osBuild: z.string().regex(/^\d{1,6}\.\d{1,8}$/),
  lastBootTime: RealInstant,
  restartPending: z.object({
    componentServicing: z.boolean().nullable(),
    windowsUpdate: z.boolean().nullable(),
    // Null only because Windows refuses the Microsoft.Update.SystemInfo COM
    // object to a remote session (seen live over SSH). Absent, not false:
    // the report shows it as unknown, and true still means pending.
    updateAgent: z.boolean().nullable(),
    restartRequested: z.boolean().nullable(),
  }).strict(),
}).strict();

// Stable across login names. A digest permits comparison without copying
// connection arguments into records. Old records lack this field.
export const TargetDigest = z.string().regex(/^[a-f0-9]{64}$/).optional();
export function targetDigest(g: { host: string; port: number }) {
  return sha256Hex(JSON.stringify([g.host, g.port]));
}

const detail = PsHostState.shape.restartPending;
type Signals = z.infer<typeof detail>;
const names = detail.keyof().options;
export const RestartFields = {
  restartPending: z.boolean().describe(
    "True means at least one restart signal that the host let us read is set. False leaves unread signals unknown.",
  ),
  restartPendingDetail: detail,
  restartSignalsUnread: z.array(
    z.object({
      signal: z.enum([...names, "installResult"]),
      reason: z.enum([
        "not readable over SSH",
        "registry key unreadable",
        "install result unreadable",
      ]),
    }).strict(),
  ).max(names.length + 1).describe(
    "Unread host signals and installer result with fixed reasons. Each has a null value, never false. Empty when all were read.",
  ),
};
// Only the report reads records written before these fields were required.
export const HistoricalRestartFields = {
  restartPending: RestartFields.restartPending.nullable().optional(),
  restartPendingDetail: detail.optional(),
  restartSignalsUnread: RestartFields.restartSignalsUnread.optional(),
};
export function anyRestartPending(s: Signals): boolean {
  if (noneReadable(s)) throw new Error("restart-signal-unknown");
  return names.some((name) => s[name] === true);
}
export function registryUnread(s: Signals) {
  return names.some((name) => name !== "updateAgent" && s[name] === null);
}
export function noneReadable(s: Signals) {
  return names.every((name) => s[name] === null);
}
export function restartFacts(s: Signals) {
  return { restartPending: anyRestartPending(s), ...restartDetails(s) };
}
export function restartDetails(s: Signals) {
  return {
    restartPendingDetail: s,
    restartSignalsUnread: names.filter((name) => s[name] === null).map(
      (signal) => ({
        signal,
        reason: signal === "updateAgent"
          ? "not readable over SSH" as const
          : "registry key unreadable" as const,
      }),
    ),
  };
}

/**
 * The firmware boot order as the host reports it: 1 is BIOS, 2 is UEFI. The
 * nullable fields are null only in these shapes, as Get-BootOrder writes
 * them; any other combination is refused, so a missing field never reads as
 * an empty list or as BIOS:
 * - firmware type unreadable: firmwareType null, both lists null, error set;
 * - BIOS: firmwareType 1, both lists null, no error (nothing to read);
 * - UEFI, store unreadable: firmwareType 2, error set (lists as far as read);
 * - UEFI, read: firmwareType 2, both lists present, no error.
 */
export const PsBootOrder = z.object({
  firmwareType: z.union([z.literal(1), z.literal(2)]).nullable(),
  displayOrder: z.array(RemoteText(40)).max(64).nullable(),
  bootSequence: z.array(RemoteText(40)).max(64).nullable(),
  error: z.literal("unreadable").nullable(),
}).strict().refine(
  (b) =>
    b.firmwareType === null
      ? b.error !== null && b.displayOrder === null && b.bootSequence === null
      : b.firmwareType === 1
      ? b.error === null && b.displayOrder === null && b.bootSequence === null
      : b.error !== null ||
        (b.displayOrder !== null && b.bootSequence !== null),
  { message: "boot order fields disagree with the firmware type" },
);

/** What judgeBootOrder decided. */
export const BootOrderVerdict = z.enum([
  "windowsFirst",
  "notChecked",
  "otherFirst",
  "bootSequenceSet",
  "unreadable",
]);

/**
 * Judge the firmware boot order. Only a UEFI host (firmware type 2) has a
 * firmware boot manager; on a host that reports another type the order is
 * not checked and the restart goes on. A firmware type that cannot be read
 * is unreadable, because that host may be UEFI. A UEFI host passes only when
 * Windows Boot Manager is first and no one-time boot sequence is set.
 */
export function judgeBootOrder(
  b: z.infer<typeof PsBootOrder>,
): z.infer<typeof BootOrderVerdict> {
  // An unreadable firmware type may be a UEFI host: refuse, do not guess.
  // The type comes from the firmware_type environment value Windows sets;
  // some builds have no PEFirmwareType registry value (seen live).
  if (b.error !== null && b.firmwareType === null) return "unreadable";
  if (b.firmwareType !== 2) return "notChecked";
  if (b.error !== null || b.displayOrder === null || b.bootSequence === null) {
    return "unreadable";
  }
  if (b.bootSequence.length > 0) return "bootSequenceSet";
  if (b.displayOrder[0]?.toLowerCase() !== WINDOWS_BOOT_MANAGER) {
    return "otherFirst";
  }
  return "windowsFirst";
}

/** The VMs that would block a restart: not Off or Saved, and not named. */
export function blockingVms(
  vms: z.infer<typeof PsVmStateRow>[],
  shutdownVms: string[],
): string[] {
  const named = new Set(shutdownVms.map(foldName));
  return vms.filter((v) =>
    v.state !== "Off" && v.state !== "Saved" &&
    !(named.has(foldName(v.name)) && v.state === "Running")
  ).map((v) => v.name);
}

/** PowerShell functions shared by the update and restart scripts. */
export const UPDATE_FUNCTIONS = PathPresence + PsText + String.raw`
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$prefix = '${UPDATE_TASK_PREFIX}'
$ownName = '^swamp-hyperv-updates-[0-9a-f]{32}$'
# A volatile key: Windows removes it at the next boot. restartHost sets it
# before it requests the restart, and updatesInstall refuses while it exists.
$restartMarker = 'SOFTWARE\swamp-hyperv-restart-requested'
function Read-RestartKey($path) {
  try { return (Test-Present $path) } catch { return $null }
}
function Assert-RestartSignal($state) {
  foreach ($name in @('componentServicing', 'windowsUpdate', 'restartRequested')) {
    if ($state.restartPending[$name] -isnot [bool]) { throw "hyperv-updates:restart-signal-unknown" }
  }
}
function Get-HostState {
  $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
  $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
  # Windows refuses this COM object to a remote session (seen live over SSH):
  # null means unknown, never "no restart". The report shows it as unknown.
  # A missing or non-boolean value is unknown too: never cast to false.
  $agent = $null
  try {
    $value = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
    if ($value -is [bool]) { $agent = $value }
  } catch { $agent = $null }
  [ordered]@{
    osBuild = '{0}.{1}' -f $cv.CurrentBuild, $cv.UBR
    lastBootTime = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    restartPending = [ordered]@{
      componentServicing = (Read-RestartKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
      windowsUpdate = (Read-RestartKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
      updateAgent = $agent
      restartRequested = (Read-RestartKey ('HKLM:\' + $restartMarker))
    }
  }
}
function Get-UpdateTasks {
  @(Get-ScheduledTask -ErrorAction Stop | Where-Object { (Test-SameText $_.TaskPath '\') -and $_.TaskName -cmatch $ownName })
}
function Get-UpdateFolders {
  @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction Stop | Where-Object { $_.Name -cmatch $ownName })
}
function Get-Leftovers {
  $found = @()
  foreach ($t in Get-UpdateTasks) {
    $found += [ordered]@{ kind = 'task'; name = [string]$t.TaskName; state = [string]$t.State }
  }
  foreach ($d in Get-UpdateFolders) {
    # Reported from the listing only: nothing inside a folder is read, so a
    # folder swapped for a link is never followed.
    $state = 'folder'
    if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { $state = 'link' }
    $found += [ordered]@{ kind = 'folder'; name = [string]$d.Name; state = $state }
  }
  ,$found
}
function Test-TaskActive($task) {
  # Only a known idle state is idle. Running, Queued, Unknown and anything
  # new count as active, so nothing is removed or restarted under them.
  $state = [string]$task.State
  return -not ((Test-SameText $state 'Ready') -or (Test-SameText $state 'Disabled'))
}
$lockName = 'Global\swamp-hyperv-updates'
function Enter-InstallLock {
  # One host-wide lock serialises install, its cleanup and restart. Windows
  # releases it when the holding session ends, also after a crash.
  $lock = New-Object System.Threading.Mutex($false, $lockName)
  $held = $false
  try { $held = $lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $held = $true }
  if (-not $held) { $lock.Dispose(); throw "hyperv-updates:install-running" }
  $lock
}
function Exit-InstallLock($lock) {
  # Cleanup only: a release that fails changes no answer, and Windows frees
  # the lock when this session ends.
  try { $lock.ReleaseMutex() } catch { <# Windows frees the lock when the session ends #> }
  $lock.Dispose()
}
function Test-InstallLocked {
  # Any failure to take the lock reads as locked: the safe answer.
  try { $lock = Enter-InstallLock } catch { return $true }
  Exit-InstallLock $lock
  return $false
}
function Get-BootOrder {
  $order = [ordered]@{ firmwareType = $null; displayOrder = $null; bootSequence = $null; error = $null }
  # Not a switch: switch compares like -eq.
  if (Test-SameText $env:firmware_type 'UEFI') { $order.firmwareType = 2 }
  elseif (Test-SameText $env:firmware_type 'Legacy') { $order.firmwareType = 1 }
  else { $order.error = 'unreadable'; return $order }
  if ($order.firmwareType -ne 2) { return $order }
  try {
    $store = Invoke-CimMethod -Namespace root\wmi -ClassName BcdStore -MethodName OpenStore -Arguments @{ File = '' }
    if (-not $store.ReturnValue) { throw 'store' }
    $fw = Invoke-CimMethod -InputObject $store.Store -MethodName OpenObject -Arguments @{ Id = '${FIRMWARE_BOOT_MANAGER}' }
    if (-not $fw.ReturnValue) { throw 'fwbootmgr' }
    $types = Invoke-CimMethod -InputObject $fw.Object -MethodName EnumerateElementTypes
    if (-not $types.ReturnValue) { throw 'types' }
    # A missing list must not read as an empty one (no boot sequence, or an
    # empty display order): each is checked before it is used.
    if ($null -eq $types.Types) { throw 'types' }
    $display = Invoke-CimMethod -InputObject $fw.Object -MethodName GetElement -Arguments @{ Type = [uint32]0x24000001 }
    if (-not $display.ReturnValue -or $null -eq $display.Element -or $null -eq $display.Element.Ids) { throw 'displayorder' }
    $order.displayOrder = @($display.Element.Ids | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $order.bootSequence = @()
    if (@($types.Types) -contains [uint32]0x24000002) {
      $sequence = Invoke-CimMethod -InputObject $fw.Object -MethodName GetElement -Arguments @{ Type = [uint32]0x24000002 }
      if (-not $sequence.ReturnValue -or $null -eq $sequence.Element -or $null -eq $sequence.Element.Ids) { throw 'bootsequence' }
      $order.bootSequence = @($sequence.Element.Ids | ForEach-Object { ([string]$_).ToLowerInvariant() })
    }
  } catch { $order.error = 'unreadable' }
  $order
}
function Get-VmStates {
  ,@(Get-VM -ErrorAction Stop | ForEach-Object { [ordered]@{ name = [string]$_.Name; state = $_.State.ToString() } })
}
`;

/** Read-only script that returns the host state only. */
export const HostStateScript = UPDATE_FUNCTIONS + String.raw`
Get-HostState | ConvertTo-Json -Depth 4 -Compress
`;

/** The host-wide names of the work count and the restart gate. */
export const HOST_WORK_NAME = "Global\\swamp-hyperv-work";
export const RESTART_GATE_NAME = "Global\\swamp-hyperv-restart";
/** The volatile key restartHost sets before it asks Windows to restart. */
export const RESTART_MARKER_KEY = "SOFTWARE\\swamp-hyperv-restart-requested";
/** Slots in the work count: more parallel VM and image work than any run needs. */
export const HOST_WORK_SLOTS = 64;

/**
 * Long VM and image work (create, provision, delete, checkpoints, image
 * build, disk delete) and restartHost can run from different behavior
 * instances at once, because Swamp locks per instance. A host restart in the
 * middle of a disk copy or a delete would leave half-done work.
 *
 * Each such work takes one slot in a host-wide count (a named semaphore) for
 * its whole run, then checks that no restart holds the gate. restartHost
 * takes the gate (a named mutex), then refuses while any slot is taken. The
 * order (work: slot, then gate; restart: gate, then slots) means one of the
 * two always sees the other. Work does not block other work.
 *
 * Windows frees the gate when the session that holds it ends. A slot is
 * released in a finally block; if a session dies without it, the slot stays
 * taken only while another work still has the count open, so restartHost
 * refuses (the safe answer) until that work ends.
 */
export const HOST_WORK = PathPresence + String.raw`
$hostWorkName = '` + HOST_WORK_NAME + String.raw`'
$restartGateName = '` + RESTART_GATE_NAME + String.raw`'
$restartMarkerKey = '` + RESTART_MARKER_KEY + String.raw`'
function Enter-HostWork {
  $count = New-Object System.Threading.Semaphore(` + HOST_WORK_SLOTS + ", " +
  HOST_WORK_SLOTS + String.raw`, $hostWorkName)
  if (-not $count.WaitOne(0)) { $count.Dispose(); throw "hyperv-host:work-full" }
  # From here every way out but success gives the slot back.
  $gate = $null
  $gateHeld = $false
  try {
    $gate = New-Object System.Threading.Mutex($false, $restartGateName)
    try { $gateHeld = $gate.WaitOne(5000) } catch [System.Threading.AbandonedMutexException] { $gateHeld = $true }
    if (-not $gateHeld) { throw "hyperv-host:restart-running" }
    # The gate ends with restartHost's session, but Windows shuts down about
    # 20 seconds later: the volatile marker that restartHost sets before it
    # asks for the restart lasts until the reboot, so work refuses on it too.
    if (Test-Present ('HKLM:\' + $restartMarkerKey)) { throw "hyperv-host:restart-running" }
  } catch {
    if ($gateHeld) { try { $gate.ReleaseMutex() } catch { <# Windows frees the gate when this session ends #> } }
    if ($gate) { $gate.Dispose() }
    try { [void]$count.Release() } catch { <# restartHost refuses while the slot stays taken #> }
    $count.Dispose()
    throw
  }
  $gate.ReleaseMutex()
  $gate.Dispose()
  $count
}
function Exit-HostWork($count, $done) {
  # The session's end does not release a slot, so this release matters; a
  # failed one leaves the slot taken, which only makes restartHost refuse.
  # Only a script that finished reports it: a script error is kept.
  try { [void]$count.Release() }
  catch { if ($done) { throw "hyperv-host:work-release-failed" } }
  finally { $count.Dispose() }
}
`;

/** Run a script as long VM or image work: one slot for its whole run. */
export function withHostWork(script: string): string {
  return HOST_WORK +
    "$hostWork = Enter-HostWork\n$hostWorkDone = $false\ntry {\n" +
    script +
    "\n$hostWorkDone = $true\n} finally { Exit-HostWork $hostWork $hostWorkDone }\n";
}

/**
 * restartHost's side: take the gate so no new work starts, then refuse while
 * any work holds a slot. Holding the gate ends with the session.
 */
export const RESTART_GATE = String.raw`
$hostWorkName = '` + HOST_WORK_NAME + String.raw`'
$restartGateName = '` + RESTART_GATE_NAME + String.raw`'
function Enter-RestartGate {
  $gate = New-Object System.Threading.Mutex($false, $restartGateName)
  $held = $false
  try { $held = $gate.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $held = $true }
  if (-not $held) { $gate.Dispose(); throw "hyperv-updates:restart-running" }
  $gate
}
function Test-HostWorkRunning {
  $count = $null
  if (-not [System.Threading.Semaphore]::TryOpenExisting($hostWorkName, [ref]$count)) { return $false }
  try {
    if (-not $count.WaitOne(0)) { return $true }
    $before = $count.Release()
    return (($before + 1) -lt ` + HOST_WORK_SLOTS + String.raw`)
  } finally { $count.Dispose() }
}
`;

/** The script inside withHostWork, or an error if it is not wrapped. */
export function unwrapHostWork(script: string): string {
  const head = HOST_WORK +
    "$hostWork = Enter-HostWork\n$hostWorkDone = $false\ntry {\n";
  const tail =
    "\n$hostWorkDone = $true\n} finally { Exit-HostWork $hostWork $hostWorkDone }\n";
  if (!script.startsWith(head) || !script.endsWith(tail)) {
    throw new Error("script is not wrapped as host work");
  }
  return script.slice(head.length, script.length - tail.length);
}

/** Used by both upload reservations and the restart marker check. */
export const MAX_UPLOAD_SECONDS = 3600;
