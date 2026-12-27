/**
 * Windows updates on the Hyper-V host: scan and install.
 */
import { z } from "npm:zod@4";
import {
  anyRestartPending,
  blockingVms,
  BootOrderVerdict,
  HistoricalRestartFields,
  judgeBootOrder,
  MAX_TASK_COMMAND,
  noneReadable,
  PsBootOrder,
  PsHostState,
  registryUnread,
  restartDetails,
  restartFacts,
  RestartFields,
  TargetDigest,
  targetDigest,
  UPDATE_FUNCTIONS,
  UPDATE_TASK_PREFIX,
  WORK_FOLDER_SIDS,
} from "./_lib/host_state.ts";
import { oneEnvelope, parseRow } from "./_lib/parse.ts";
import { hostAnswersChecks, logged, PsVmStateRow } from "./_lib/records.ts";
import { Measure, PsText, RemoteText, SafeName } from "./_lib/text.ts";
import type { Ctx, StdinRequest } from "./_lib/transport.ts";
import {
  encodeCommand,
  GlobalArgsSchema,
  runPowerShell,
  SSH_ARGUMENTS_UPGRADE,
} from "./_lib/transport.ts";

// ---------------------------------------------------------------------------
// Windows updates and host restart
//
// Learned by hand on a real host (2026-12-23), and the reason for each shape:
//   - The Windows Update COM search works over the SSH session; the install
//     runs as SYSTEM in a one-time scheduled task. It takes about ten minutes.
//   - updatesInstall holds ONE SSH connection for the whole install. SSH uses
//     the key only to connect, so a short-lived agent key is enough however
//     long the install takes.
//   - After a restart, TrustedInstaller can restart the host a second time.
//     "It answers again" is not proof: waitHost waits until the boot time
//     stays the same and no readable restart signal is set.
//   - The host can dual boot, so restartHost refuses unless Windows Boot
//     Manager is first in the UEFI boot order.
//   - SYSTEM runs no file: the task's script is in its own action arguments.
// ---------------------------------------------------------------------------

const UpdateId = z.string().regex(
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  "updateId must be a lower-case GUID, as updatesScan reports it",
);

/** One update, named by its Windows Update ID and revision. */
export const UpdateRef = z.object({
  updateId: UpdateId,
  revision: z.number().int().min(0).max(100_000_000),
}).strict();

/** Arguments of updatesScan. */
export const UpdatesScanArgsSchema = z.object({
  timeoutSec: z.number().int().min(30).max(3600).default(300).describe(
    "Seconds the scan may take. A search just after boot can take minutes.",
  ),
});

/** Arguments of updatesInstall: the approved updates and the time limit. */
export const UpdatesInstallArgsSchema = z.object({
  updates: z.array(UpdateRef).min(1).max(40).refine(
    (list) => new Set(list.map((u) => u.updateId)).size === list.length,
    { message: "each updateId must appear once" },
  ).describe(
    "The approved updates, exactly as updatesScan lists them in approvable.",
  ),
  timeoutSec: z.number().int().min(300).max(3600).default(3600).describe(
    "Seconds the one SSH call may take. The install waits on the host for " +
      "up to this time less 60 seconds.",
  ),
});

// --- updatesScan -----------------------------------------------------------

/** Windows Update's reboot behaviour values, by number. */
export const REBOOT_BEHAVIOURS = ["never", "always", "canRequest"] as const;

/** One pending update, as the host reports it. */
export const PsUpdateRow = z.object({
  updateId: UpdateId,
  revision: z.number().int().min(0).max(100_000_000),
  title: RemoteText(512),
  kbs: z.array(z.string().regex(/^KB\d{1,10}$/)).max(16),
  severity: RemoteText(32).nullable(),
  rebootBehavior: z.number().int().min(0).max(2),
  eulaAccepted: z.boolean(),
  maxDownloadBytes: Measure(0, 1e12),
}).strict();

/**
 * An install task or work folder left by an earlier run. `state` is for the
 * reader only: nothing decides on it (Test-TaskActive reads the task again,
 * and treats an empty or unknown state as active).
 */
export const LeftoverRow = z.object({
  kind: z.enum(["task", "folder"]),
  name: RemoteText(120),
  state: RemoteText(32),
}).strict();

/** The whole updatesScan reply. */
export const ScanEnvelope = z.object({
  host: PsHostState,
  updates: z.array(PsUpdateRow).max(500),
  leftovers: z.array(LeftoverRow).max(64),
  bootOrder: PsBootOrder,
  vms: z.array(PsVmStateRow).max(1024),
}).strict();

/** Read-only: the COM search and host facts. It changes nothing. */
export const ScanScript = UPDATE_FUNCTIONS + String.raw`
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'swamp-hyperv'
$search = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
if ([int]$search.ResultCode -ne 2) { throw "hyperv-updates:search-failed" }
# A missing collection is not an empty one: a loop over it runs zero times.
if ($null -eq $search.Updates) { throw "hyperv-updates:search-failed" }
# A cast turns a missing value into 0, '' or false (a missing reboot
# behaviour would read as 'never'), so each field is checked before its cast.
function Get-Required($value) {
  if ($null -eq $value) { throw "hyperv-updates:update-field-missing" }
  $value
}
$updates = @(foreach ($u in $search.Updates) {
  # Only security updates carry a severity: null is a real answer here.
  $severity = $null
  if ($u.MsrcSeverity) { $severity = [string]$u.MsrcSeverity }
  [ordered]@{
    updateId = ([string](Get-Required $u.Identity.UpdateID)).ToLowerInvariant()
    revision = [int](Get-Required $u.Identity.RevisionNumber)
    title = [string](Get-Required $u.Title)
    # The collection must exist; it can be empty (an update with no KB).
    kbs = @(foreach ($k in (Get-Required $u.KBArticleIDs)) { 'KB' + [string](Get-Required $k) })
    severity = $severity
    rebootBehavior = [int](Get-Required (Get-Required $u.InstallationBehavior).RebootBehavior)
    eulaAccepted = [bool](Get-Required $u.EulaAccepted)
    maxDownloadBytes = [double](Get-Required $u.MaxDownloadSize)
  }
})
[ordered]@{
  host = Get-HostState
  updates = $updates
  leftovers = Get-Leftovers
  bootOrder = Get-BootOrder
  vms = Get-VmStates
} | ConvertTo-Json -Depth 6 -Compress
`;

/** Shape one scan reply into the stored record. */
export function shapeScanRecord(
  scan: z.infer<typeof ScanEnvelope>,
  scannedAt: string,
) {
  const updates = scan.updates.map((u) => ({
    updateId: u.updateId,
    revision: u.revision,
    title: u.title,
    kbs: u.kbs,
    severity: u.severity,
    rebootBehavior: REBOOT_BEHAVIOURS[u.rebootBehavior],
    eulaAccepted: u.eulaAccepted,
    maxDownloadBytes: u.maxDownloadBytes,
  }));
  return {
    scannedAt,
    osBuild: scan.host.osBuild,
    lastBootTime: scan.host.lastBootTime,
    ...restartDetails(scan.host.restartPending),
    // An unread registry signal could change the answer: unknown, not false.
    restartPending: anyRestartPending(scan.host.restartPending)
      ? true
      : registryUnread(scan.host.restartPending)
      ? null
      : false,
    pendingCount: updates.length,
    updates,
    approvable: updates.map((u) => ({
      updateId: u.updateId,
      revision: u.revision,
    })),
    leftovers: scan.leftovers,
    restartCheck: {
      bootOrder: judgeBootOrder(scan.bootOrder),
      vmsNotOff: blockingVms(scan.vms, []),
    },
  };
}

/** The stored updateScan record. */
export const HistoricalUpdateScan = z.object({
  targetDigest: TargetDigest,
  scannedAt: z.string(),
  osBuild: z.string(),
  lastBootTime: z.string(),
  ...HistoricalRestartFields,
  restartPending: RestartFields.restartPending.nullable(),
  restartPendingDetail: RestartFields.restartPendingDetail,
  pendingCount: z.number().int(),
  updates: z.array(
    z.object({
      updateId: UpdateId,
      revision: z.number().int(),
      title: RemoteText(512),
      kbs: z.array(z.string()),
      severity: RemoteText(32).nullable(),
      rebootBehavior: z.enum(REBOOT_BEHAVIOURS),
      eulaAccepted: z.boolean(),
      maxDownloadBytes: z.number(),
    }).strict(),
  ),
  approvable: z.array(UpdateRef),
  leftovers: z.array(LeftoverRow),
  restartCheck: z.object({
    bootOrder: BootOrderVerdict,
    vmsNotOff: z.array(SafeName),
  }).strict(),
}).strict();
export const UpdateScanSchema = HistoricalUpdateScan.safeExtend({
  ...RestartFields,
  restartPending: RestartFields.restartPending.nullable(),
});

export async function updatesScan(
  input: z.infer<typeof UpdatesScanArgsSchema>,
  ctx: Ctx,
) {
  const args = UpdatesScanArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(
    { ...g, timeoutSec: args.timeoutSec },
    "",
    ctx.signal,
    { script: ScanScript, data: {} },
  );
  const scan = parseRow(
    ScanEnvelope,
    oneEnvelope(raw, "updatesScan"),
    "updatesScan reply",
  );
  if (noneReadable(scan.host.restartPending)) {
    throw new Error("updatesScan: restart-signal-unknown");
  }
  const record = UpdateScanSchema.parse(
    {
      ...shapeScanRecord(scan, new Date().toISOString()),
      targetDigest: await targetDigest(g),
    },
  );
  ctx.logger.info("updatesScan: {count} pending update(s)", {
    count: record.pendingCount,
  });
  return [
    await ctx.writeResource("updateScan", "updates-scan", record, {
      tags: { pending: String(record.pendingCount) },
    }),
  ];
}

// --- updatesInstall --------------------------------------------------------

/** Every outcome one approved update can have. */
export const INSTALL_OUTCOMES = [
  // Not looked for: the search failed before it listed every update.
  "unchecked",
  // Install() began, but this update's result was not read: it may be
  // installed. Never counted as failed.
  "unknown",
  "notOffered",
  "revisionChanged",
  "selected",
  "installed",
  "installedWithErrors",
  "failed",
  "aborted",
] as const;

/** One approved update's outcome from the install task. */
export const InstallItem = z.object({
  updateId: UpdateId,
  revision: z.number().int().min(0),
  outcome: z.enum(INSTALL_OUTCOMES),
  offeredRevision: z.number().int().min(0).nullable(),
  resultCode: z.number().int().nullable(),
  hresult: z.number().int().nullable(),
  // Null only for an unknown item: its result, restart need included, was
  // never read. Every other item has a read value or the false it starts
  // with before the install.
  rebootRequired: z.boolean().nullable(),
}).strict();

/**
 * The result file the install task writes. The nullable fields are null only
 * where the outcome says nothing ran (installResultContradiction enforces
 * each combination), and hresult only when error is null.
 */
export const TaskResult = z.object({
  overallCode: z.number().int().nullable().optional(),
  overallHresult: z.number().int().nullable().optional(),
  error: z.literal("install-failed").nullable(),
  hresult: z.number().int().nullable(),
  // Null: the install began and its result (with the restart need) was not
  // read.
  rebootRequired: z.boolean().nullable(),
  items: z.array(InstallItem).max(40),
}).strict();

/** The updatesInstall reply: still running, or finished with a result. */
export const InstallEnvelope = z.union([
  z.object({
    stillRunning: z.literal(true),
    taskName: RemoteText(120),
  }).strict(),
  z.object({
    stillRunning: z.literal(false),
    resultJson: z.string().max(1_000_000),
    host: PsHostState,
    cleaned: z.array(RemoteText(120)).max(64),
    cleanupComplete: z.boolean(),
    workFolderAcl: z.array(RemoteText(64)).max(16),
  }).strict(),
]);

/** A fresh task and folder name: the prefix and 128 random bits. */
export function installTaskName(): string {
  return UPDATE_TASK_PREFIX + crypto.randomUUID().replaceAll("-", "");
}

/**
 * The script SYSTEM runs, carried whole in the task's own action arguments,
 * so there is no file another user could change. Its only inputs are the
 * folder name and the approved list, both validated here and written as
 * literals. It installs only those updates, never restarts, and writes one
 * result file atomically.
 */
export function renderInstallTaskScript(
  taskName: string,
  updates: z.infer<typeof UpdateRef>[],
): string {
  if (!/^swamp-hyperv-updates-[0-9a-f]{32}$/.test(taskName)) {
    throw new Error("install task name is not a generated name");
  }
  const list = z.array(UpdateRef).min(1).max(40).parse(updates);
  const approved = list.map((u) =>
    `@{ id = '${u.updateId}'; rev = ${u.revision} }`
  ).join(", ");
  return String.raw`$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
` + PsText + String.raw`
$folder = Join-Path $env:ProgramData '${taskName}'
$approved = @(${approved})
# Keyed by update ID with an ordinal comparer: a PowerShell hashtable compares
# keys linguistically, so another ID could find an approved entry.
$items = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
foreach ($a in $approved) {
  $items[$a.id] = [ordered]@{ updateId = $a.id; revision = $a.rev; outcome = 'unchecked'; offeredRevision = $null; resultCode = $null; hresult = $null; rebootRequired = $false }
}
$reply = [ordered]@{ overallCode = $null; overallHresult = $null; error = $null; hresult = $null; rebootRequired = $false; items = @() }
$installStarted = $false
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'swamp-hyperv'
  $search = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  if ([int]$search.ResultCode -ne 2) { throw 'search' }
  # A missing collection would leave every approved update notOffered.
  if ($null -eq $search.Updates) { throw 'search' }
  $selected = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $search.Updates) {
    # A missing ID would read as '' and skip a possibly approved update.
    if ($null -eq $u.Identity -or $null -eq $u.Identity.UpdateID) { throw 'identity' }
    $id = ([string]$u.Identity.UpdateID).ToLowerInvariant()
    if (-not $items.Contains($id)) { continue }
    $item = $items[$id]
    if (-not (Test-SameText $item.outcome 'unchecked')) { continue }
    # A cast turns a missing value into 0 or false: check before each cast.
    if ($null -eq $u.Identity.RevisionNumber) { throw 'revision' }
    $item.offeredRevision = [int]$u.Identity.RevisionNumber
    if ($item.offeredRevision -ne $item.revision) { $item.outcome = 'revisionChanged'; continue }
    # Selected (not installed) BEFORE the calls that can throw: a failure in
    # AcceptEula or Add leaves a consistent record, never a half-read item.
    $item.outcome = 'selected'
    if ($u.EulaAccepted -isnot [bool]) { throw 'eula' }
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    [void]$selected.Add($u)
  }
  # Only now, after the whole list was read, is an approved update that was
  # not seen known to be not offered. A failure above leaves it unchecked.
  foreach ($entry in @($items.Values)) {
    if (Test-SameText $entry.outcome 'unchecked') { $entry.outcome = 'notOffered' }
  }
  if ($selected.Count -gt 0) {
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $selected
    [void]$downloader.Download()
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $selected
    # From here Windows may install some of them: an approved update whose
    # result is not read is unknown, never failed.
    $installStarted = $true
    # Unknown until the installer's result is read.
    $reply.rebootRequired = $null
    $result = $installer.Install()
    # WUA returns 32-bit integers. Casting first would turn an empty HRESULT into zero.
    if ($result.ResultCode -is [int]) { $reply.overallCode = [int]$result.ResultCode }
    if ($result.HResult -is [int]) { $reply.overallHresult = [int]$result.HResult }
    if ($null -eq $result.RebootRequired) { throw 'result' }
    $reply.rebootRequired = [bool]$result.RebootRequired
    for ($i = 0; $i -lt $selected.Count; $i++) {
      $r = $result.GetUpdateResult($i)
      if ($r.ResultCode -isnot [int] -or $r.HResult -isnot [int] -or $null -eq $r.RebootRequired) { throw 'result' }
      $item = $items[([string]$selected.Item($i).Identity.UpdateID).ToLowerInvariant()]
      $item.resultCode = [int]$r.ResultCode
      $item.hresult = [int]$r.HResult
      $item.rebootRequired = [bool]$r.RebootRequired
      # Any code but 2, 3 and 5 (0 not started, 1 in progress, 4 failed, or
      # a new one) is a failure: never a success.
      $item.outcome = switch ($item.resultCode) { 2 { 'installed' } 3 { 'installedWithErrors' } 5 { 'aborted' } default { 'failed' } }
    }
  }
} catch {
  $reply.error = 'install-failed'
  if ($null -ne $_.Exception.HResult) { $reply.hresult = [int]$_.Exception.HResult }
  if ($installStarted) {
    foreach ($entry in @($items.Values)) {
      if (Test-SameText $entry.outcome 'selected') { $entry.outcome = 'unknown'; $entry.rebootRequired = $null }
    }
  }
}
$reply.items = @($items.Values)
$tmp = Join-Path $folder 'result.tmp'
[IO.File]::WriteAllText($tmp, ($reply | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
Move-Item -LiteralPath $tmp -Destination (Join-Path $folder 'result.json') -Force
`;
}

/**
 * The SSH side of an install, run in one session: clean leftovers that do
 * not run, make a new folder that only SYSTEM and Administrators can use,
 * register and start the task, wait for its result, then remove the task and
 * the folder, also after a failure. A task that still runs at the limit is
 * left alone and reported, never stopped.
 */
export const InstallScript = UPDATE_FUNCTIONS + String.raw`
if ($Data.taskName -cnotmatch '^swamp-hyperv-updates-[0-9a-f]{32}$') { throw "hyperv-updates:bad-request" }
if ($Data.taskCommand -cnotmatch '^[A-Za-z0-9+/=]+$') { throw "hyperv-updates:bad-request" }
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
function Get-GrantedSids([string]$path) {
  @((Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
}
function Test-WorkFolderAcl([string]$path) {
  # Trusted only when no other user can change it: not a link, owned by
  # Administrators or SYSTEM, inheritance off, no deny rule, and allow rules
  # for exactly SYSTEM and Administrators.
  $item = Get-Item -LiteralPath $path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
  $acl = Get-Acl -LiteralPath $path
  $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
  if (-not ($owner -eq $admins -or $owner -eq $system)) { return $false }
  if (-not $acl.AreAccessRulesProtected) { return $false }
  $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
  if (@($rules | Where-Object { [string]$_.AccessControlType -ne 'Allow' }).Count -ne 0) { return $false }
  return (Test-SameText ((Get-GrantedSids $path) -join ',') 'S-1-5-18,S-1-5-32-544')
}
function Remove-WorkFolder([string]$path) {
  if (-not (Test-WorkFolderAcl $path)) { throw "hyperv-updates:leftover-untrusted" }
  foreach ($f in @(Get-ChildItem -LiteralPath $path -Force)) {
    if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (-not (Test-TextIn $f.Name @('result.json', 'result.tmp')))) {
      throw "hyperv-updates:leftover-untrusted"
    }
    Remove-Item -LiteralPath $f.FullName -Force
  }
  Remove-Item -LiteralPath $path -Force
  if (Test-Present $path) { throw "hyperv-updates:leftover-untrusted" }
}
# 0. Hold the host-wide lock for the whole install, so no other install,
#    cleanup or restart can act at the same time.
$installLock = Enter-InstallLock
try {
$initial = Get-HostState
Assert-RestartSignal $initial
if ($initial.restartPending.restartRequested) { throw "hyperv-updates:restart-requested" }
# 1. Leftovers from an earlier run: refuse while one runs, else remove them.
$cleaned = @()
$leftTasks = Get-UpdateTasks
foreach ($t in $leftTasks) {
  if (Test-TaskActive $t) { throw "hyperv-updates:install-running" }
}
foreach ($t in $leftTasks) {
  # Read again just before removal: removed only while still not active.
  if (Test-TaskActive (Get-ScheduledTask -TaskName $t.TaskName -TaskPath '\' -ErrorAction Stop)) { throw "hyperv-updates:install-running" }
  Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath '\' -Confirm:$false
  $cleaned += [string]$t.TaskName
}
foreach ($d in Get-UpdateFolders) {
  Remove-WorkFolder $d.FullName
  $cleaned += [string]$d.Name
}
# 2. A new folder, created with its access list: SYSTEM and Administrators only.
$folder = Join-Path $env:ProgramData $Data.taskName
if (Test-Present $folder) { throw "hyperv-updates:work-folder-exists" }
$security = New-Object System.Security.AccessControl.DirectorySecurity
$security.SetOwner($admins)
$security.SetAccessRuleProtection($true, $false)
foreach ($sid in @($system, $admins)) {
  $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
}
$resultPath = Join-Path $folder 'result.json'
$stillRunning = $false
$registered = $false
$cleanupComplete = $true
$resultJson = $null
$granted = @()
[void][IO.Directory]::CreateDirectory($folder, $security)
# From here on the folder exists: the finally below removes it on any failure.
try {
  $granted = Get-GrantedSids $folder
  if (-not (Test-WorkFolderAcl $folder) -or @(Get-ChildItem -LiteralPath $folder -Force).Count -ne 0) {
    Remove-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue
    throw "hyperv-updates:work-folder-acl"
  }
  # 3. Register, start and wait.
  $timer = [Diagnostics.Stopwatch]::StartNew()
  $action = New-ScheduledTaskAction -Execute (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ('-NoProfile -NonInteractive -EncodedCommand ' + $Data.taskCommand)
  $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  [void](Register-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -Action $action -Principal $principal -Settings $settings)
  $registered = $true
  Start-ScheduledTask -TaskName $Data.taskName -TaskPath '\'
  while ($true) {
    if (Test-Present $resultPath) { $resultJson = [IO.File]::ReadAllText($resultPath); break }
    $active = Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -ErrorAction Stop)
    if (-not $active -and $timer.Elapsed.TotalSeconds -gt 30) {
      Start-Sleep -Seconds 2
      if (Test-Present $resultPath) { continue }
      throw "hyperv-updates:task-no-result"
    }
    if ($timer.Elapsed.TotalSeconds -ge $Data.waitSec) {
      if ($active) { $stillRunning = $true; break }
    }
    Start-Sleep -Seconds $Data.pollSec
  }
  # The result can appear before the task process ends: let it end first.
  $settle = [Diagnostics.Stopwatch]::StartNew()
  while (-not $stillRunning -and $settle.Elapsed.TotalSeconds -lt 60 -and
         (Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -ErrorAction Stop))) {
    Start-Sleep -Seconds 2
  }
} finally {
  # Clean up only a task known not to be active. An active task, or one
  # whose state cannot be read, keeps its task and folder for a later run.
  $removable = -not $registered
  if ($registered -and -not $stillRunning) {
    try { $removable = -not (Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -ErrorAction Stop)) } catch { $removable = $false }
  }
  if ($removable) {
    if ($registered) {
      try { Unregister-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -Confirm:$false -ErrorAction Stop } catch { $cleanupComplete = $false }
    }
    try { Remove-WorkFolder $folder } catch { $cleanupComplete = $false }
  } else {
    $cleanupComplete = $false
  }
}
if ($stillRunning) {
  [ordered]@{ stillRunning = $true; taskName = $Data.taskName } | ConvertTo-Json -Compress
} else {
  [ordered]@{
    stillRunning = $false
    resultJson = $resultJson
    host = Get-HostState
    cleaned = $cleaned
    cleanupComplete = $cleanupComplete
    workFolderAcl = $granted
  } | ConvertTo-Json -Depth 6 -Compress
}
} finally {
  Exit-InstallLock $installLock
}
`;

/** Build the install request; exported so tests can read what is sent. */
export function installRequest(
  input: unknown,
  taskName: string = installTaskName(),
): StdinRequest {
  const args = UpdatesInstallArgsSchema.parse(input);
  const taskCommand = encodeCommand(
    renderInstallTaskScript(taskName, args.updates),
  );
  if (taskCommand.length > MAX_TASK_COMMAND) {
    throw new Error(
      `install task command is ${taskCommand.length} characters, over the ` +
        `${MAX_TASK_COMMAND} this model sends`,
    );
  }
  return {
    script: InstallScript,
    data: {
      taskName,
      taskCommand,
      waitSec: args.timeoutSec - 60,
      pollSec: 15,
    },
  };
}

/** Sort the per-update outcomes into what the report and the assert read. */
export function summariseInstall(items: z.infer<typeof InstallItem>[]) {
  const pick = (...o: string[]) =>
    items.filter((i) => o.includes(i.outcome)).map((i) => ({
      updateId: i.updateId,
      revision: i.revision,
    }));
  return {
    installed: pick("installed"),
    // Windows says these installed, with errors. They are kept apart and
    // block a clean result, so the error is never hidden.
    installedWithErrors: pick("installedWithErrors"),
    failed: pick("failed", "aborted", "selected"),
    notOffered: pick("notOffered", "revisionChanged"),
    // The search failed before these were looked for: not a result.
    unchecked: pick("unchecked"),
    // The install began but their results were not read: maybe installed.
    unknown: pick("unknown"),
  };
}

/**
 * Check the task's result against what was approved: one item per approved
 * update, with the same ID and revision, and nothing else.
 */
export function checkInstallResult(
  approved: z.infer<typeof UpdateRef>[],
  resultJson: string,
): z.infer<typeof TaskResult> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(resultJson);
  } catch {
    throw new Error("updatesInstall: the task's result is not JSON");
  }
  const result = parseRow(TaskResult, parsed, "updatesInstall task result");
  const want = approved.map((u) => `${u.updateId}#${u.revision}`).sort();
  const got = result.items.map((u) => `${u.updateId}#${u.revision}`).sort();
  if (want.join(",") !== got.join(",")) {
    throw new Error(
      "updatesInstall: the task's result does not list exactly the approved updates",
    );
  }
  const bad = installResultContradiction(result);
  if (bad !== null) {
    throw new Error(
      `updatesInstall: the task's result contradicts itself: ${bad}`,
    );
  }
  return result;
}

/**
 * Check that each outcome agrees with its own fields, as the task script
 * sets them, and that the top-level fields agree with the items. Returns the
 * first contradiction found, or null. A result that fails this is not stored.
 */
export function installResultContradiction(
  r: z.infer<typeof TaskResult>,
): string | null {
  if ((r.error === null) !== (r.hresult === null)) {
    return "error and hresult disagree";
  }
  for (const [n, i] of r.items.entries()) {
    const at = `item ${n + 1}`;
    const offeredSame = i.offeredRevision === i.revision;
    // Nothing ran: no result, and the restart need still the false it
    // starts with. An unknown item's need is unread (null) instead.
    const notRun = i.resultCode === null && i.hresult === null &&
      i.rebootRequired === false;
    const unreadItem = i.resultCode === null && i.hresult === null &&
      i.rebootRequired === null;
    const ran = i.resultCode !== null && i.hresult !== null &&
      i.rebootRequired !== null;
    switch (i.outcome) {
      case "unchecked":
        // Not looked for: only when the search failed.
        if (i.offeredRevision !== null || !notRun || r.error === null) {
          return `${at} is unchecked`;
        }
        break;
      case "unknown":
        // Selected, install began, result not read: only with an error.
        if (!offeredSame || !unreadItem || r.error === null) {
          return `${at} is unknown`;
        }
        break;
      case "notOffered":
        if (i.offeredRevision !== null || !notRun) return `${at} is notOffered`;
        break;
      case "revisionChanged":
        if (i.offeredRevision === null || offeredSame || !notRun) {
          return `${at} is revisionChanged`;
        }
        break;
      case "selected":
        // Selected and never installed: only when the install step failed.
        if (!offeredSame || !notRun || r.error === null) {
          return `${at} is selected`;
        }
        break;
      case "installed":
        if (
          !offeredSame || !ran || i.resultCode !== 2 || i.hresult == null ||
          i.hresult < 0
        ) {
          return `${at} is installed`;
        }
        break;
      case "installedWithErrors":
        if (!offeredSame || !ran || i.resultCode !== 3) {
          return `${at} is installedWithErrors`;
        }
        break;
      case "aborted":
        if (!offeredSame || !ran || i.resultCode !== 5) {
          return `${at} is aborted`;
        }
        break;
      case "failed":
        if (!offeredSame || !ran || [2, 3, 5].includes(i.resultCode ?? -1)) {
          return `${at} is failed`;
        }
        break;
    }
  }
  // Install() began and some result was not read: those items are unknown.
  const unread = r.error !== null &&
    r.items.some((i) => i.outcome === "unknown");
  // Once Install() began, every selected item became unknown: the two never
  // appear together.
  if (
    r.items.some((i) => i.outcome === "unknown") &&
    r.items.some((i) => i.outcome === "selected")
  ) {
    return "selected and unknown items together";
  }
  // The restart need is unread (null) only with such an unread install, and
  // never once a per-update result was read: the script reads the overall
  // need before any per-update result.
  if (r.rebootRequired === null && !unread) {
    return "the restart need is unread without an unread install";
  }
  if (r.rebootRequired === null && r.items.some((i) => i.resultCode !== null)) {
    return "the restart need is unread although a result was read";
  }
  if (
    r.items.some((i) => i.rebootRequired === true) &&
    r.rebootRequired === false
  ) {
    return "an item needs a restart and the result does not";
  }
  // The installer can report the restart need and then fail to give any
  // per-update result: then every selected item is unknown.
  if (
    r.rebootRequired && !unread && !r.items.some((i) => i.resultCode !== null)
  ) {
    return "the result needs a restart and no update ran";
  }
  return null;
}

/**
 * Refusals the install script throws before it starts the task: no update
 * can have changed.
 */
export const INSTALL_REFUSED_BEFORE_TASK = [
  "bad-request",
  "install-running",
  "leftover-untrusted",
  "work-folder-exists",
  "work-folder-acl",
  "restart-requested",
  "restart-signal-unknown",
] as const;

/**
 * The error for an install with no reply. Unless the script refused before
 * it started the task, the task may have run, so it says to scan again.
 */
export function installFailureMessage(e: unknown): string {
  const msg = e instanceof Error ? e.message : "updatesInstall failed";
  const before = INSTALL_REFUSED_BEFORE_TASK.some((r) =>
    msg.endsWith(`: ${r}`)
  );
  return before ? msg : `${msg}. ${SCAN_AGAIN}`;
}

/** What every install failure after the task could have run tells the operator. */
export const SCAN_AGAIN = "The install task may have run and installed " +
  "some of the approved updates; run updatesScan before you try again.";

/** Run a check on the install's reply; a failure gets SCAN_AGAIN added. */
function afterTask<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    throw new Error(
      `${
        e instanceof Error ? e.message : "updatesInstall failed"
      }. ${SCAN_AGAIN}`,
    );
  }
}

/** The stored updateInstall record. */
export const HistoricalUpdateInstall = z.object({
  targetDigest: TargetDigest,
  installedAt: z.string(),
  approved: z.array(UpdateRef),
  items: z.array(InstallItem),
  installed: z.array(UpdateRef),
  installedWithErrors: z.array(UpdateRef),
  failed: z.array(UpdateRef),
  notOffered: z.array(UpdateRef),
  unchecked: z.array(UpdateRef),
  unknown: z.array(UpdateRef),
  overallCode: z.number().int().nullable().optional(),
  overallHresult: z.number().int().nullable().optional(),
  error: z.literal("install-failed").nullable(),
  hresult: z.number().int().nullable(),
  rebootRequired: z.boolean().nullable(),
  ...HistoricalRestartFields,
  restartPending: RestartFields.restartPending.nullable(),
  osBuild: z.string(),
  lastBootTime: z.string(),
  cleaned: z.array(RemoteText(120)),
  cleanupComplete: z.boolean(),
}).strict().refine(
  // The lists are made from the items (summariseInstall) and the items
  // cover exactly the approved pairs: a record where they disagree is not
  // trusted, so the report treats it as unreadable, never clean.
  (r) => {
    const keys = (l: { updateId: string; revision: number }[]) =>
      l.map((u) => `${u.updateId}#${u.revision}`).sort().join(",");
    const sum = summariseInstall(r.items);
    return keys(r.items) === keys(r.approved) &&
      keys(sum.installed) === keys(r.installed) &&
      keys(sum.installedWithErrors) === keys(r.installedWithErrors) &&
      keys(sum.failed) === keys(r.failed) &&
      keys(sum.notOffered) === keys(r.notOffered) &&
      keys(sum.unchecked) === keys(r.unchecked) &&
      keys(sum.unknown) === keys(r.unknown);
  },
  { message: "install record lists disagree with its items" },
);
export const UpdateInstallSchema = HistoricalUpdateInstall.safeExtend({
  ...RestartFields,
  restartPending: RestartFields.restartPending.nullable(),
});

export async function updatesInstall(
  input: z.infer<typeof UpdatesInstallArgsSchema>,
  ctx: Ctx,
) {
  const args = UpdatesInstallArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  let raw: string;
  try {
    raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec },
      "",
      ctx.signal,
      installRequest(args),
    );
  } catch (e) {
    throw new Error(installFailureMessage(e));
  }
  // Past this point the task may have run: every failure says to scan.
  const reply = afterTask(() =>
    parseRow(
      InstallEnvelope,
      oneEnvelope(raw, "updatesInstall"),
      "updatesInstall reply",
    )
  );
  if (reply.stillRunning) {
    throw new Error(
      "install-still-running: the install task still runs on the host. It " +
        "was left alone. Run updatesScan later; the next updatesInstall " +
        "removes it once it has stopped.",
    );
  }
  if (reply.workFolderAcl.join(",") !== WORK_FOLDER_SIDS.join(",")) {
    throw new Error(
      "updatesInstall: the work folder access list was wrong. " + SCAN_AGAIN,
    );
  }
  const result = afterTask(() =>
    checkInstallResult(args.updates, reply.resultJson)
  );
  const overallFailed =
    (result.items.some((i) =>
      i.resultCode !== null || i.outcome === "unknown"
    ) ||
      result.overallCode != null || result.overallHresult != null) &&
    (result.overallCode !== 2 || result.overallHresult == null ||
      result.overallHresult < 0);
  const summary = summariseInstall(result.items);
  const signals = reply.host.restartPending;
  const facts = registryUnread(signals)
    ? {
      ...restartDetails(signals),
      restartPending: Object.values(signals).includes(true) ? true : null,
    }
    : restartFacts(signals);
  const record = UpdateInstallSchema.parse({
    targetDigest: await targetDigest(g),
    installedAt: new Date().toISOString(),
    approved: args.updates,
    items: result.items,
    ...summary,
    overallCode: result.overallCode ?? null,
    overallHresult: result.overallHresult ?? null,
    error: overallFailed ? "install-failed" : result.error,
    hresult: result.hresult,
    rebootRequired: result.rebootRequired,
    ...facts,
    restartSignalsUnread: result.rebootRequired === null
      ? [...facts.restartSignalsUnread, {
        signal: "installResult",
        reason: "install result unreadable",
      }]
      : facts.restartSignalsUnread,
    restartPending: result.rebootRequired === true ||
      facts.restartPending,
    osBuild: reply.host.osBuild,
    lastBootTime: reply.host.lastBootTime,
    cleaned: reply.cleaned,
    cleanupComplete: reply.cleanupComplete,
  });
  let handle: Awaited<ReturnType<Ctx["writeResource"]>>;
  try {
    handle = await ctx.writeResource(
      "updateInstall",
      "updates-install",
      record,
      {
        tags: {
          installed: String(summary.installed.length),
          failed: String(summary.failed.length),
        },
      },
    );
  } catch {
    throw new Error(`updatesInstall: record-write-failed. ${SCAN_AGAIN}`);
  }
  if (!reply.cleanupComplete) {
    ctx.logger.warning(
      "updatesInstall: the task or work folder could not be removed",
    );
  }
  if (overallFailed || result.error !== null) {
    throw new Error(
      "updatesInstall: the install failed on the host; the record lists " +
        "each update's outcome. " + SCAN_AGAIN,
    );
  }
  if (summary.failed.length || summary.installedWithErrors.length) {
    throw new Error("updatesInstall: update-item-failed. " + SCAN_AGAIN);
  }
  if (registryUnread(signals)) {
    throw new Error("updatesInstall: restart-signal-unknown. " + SCAN_AGAIN);
  }
  ctx.logger.info(
    "updatesInstall: {installed} installed, {withErrors} with errors, {failed} failed, {notOffered} not offered",
    {
      installed: summary.installed.length,
      withErrors: summary.installedWithErrors.length,
      failed: summary.failed.length,
      notOffered: summary.notOffered.length,
    },
  );
  return [handle];
}

/** The methods of this area. @jpisgeek/hyperv/updates and @jpisgeek/hyperv share them. */
export const UPDATES_METHODS = {
  updatesScan: {
    description: "Read-only: list pending software updates (ID, revision, " +
      "KB, title, severity, reboot behaviour), the OS build, last boot " +
      "time, whether a restart is pending, leftover install tasks, and " +
      "whether restartHost would refuse on boot order or VM states (it " +
      "takes no lock, so it cannot see an install starting at the same " +
      "moment). Changes nothing.",
    arguments: UpdatesScanArgsSchema,
    execute: logged("updatesScan", updatesScan),
  },
  updatesInstall: {
    description: "Install exactly the named updates, by updateId and " +
      "revision, as SYSTEM in a one-time task, in one SSH connection. " +
      "Approving an update accepts its license terms: the task accepts " +
      "the EULA of each approved update that has one, and of no other. " +
      "Never restarts. An update no longer offered, or offered at a new " +
      "revision, is recorded and skipped. Tries to remove the task and its " +
      "folder afterwards, also after a failure, unless the task still " +
      "runs; cleanupComplete false reports a removal that failed.",
    arguments: UpdatesInstallArgsSchema,
    execute: logged("updatesInstall", updatesInstall),
  },
};

/** The records the methods of this area write. */
export const UPDATES_RESOURCES = {
  updateScan: {
    description: "Pending software updates and host restart facts, from " +
      "updatesScan.",
    schema: UpdateScanSchema,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  updateInstall: {
    description:
      "Outcomes. Null `restartPending` means a registry signal was unread and no restart need was confirmed.",
    schema: UpdateInstallSchema,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
};

/** Methods of this area that change the host or a guest. */
export const UPDATES_MUTATING_METHODS = ["updatesInstall"] as const;

/**
 * @jpisgeek/hyperv/updates: Windows updates on the Hyper-V host: scan and install. The windows-updates report reads its records.
 * The same methods, arguments and guards as in @jpisgeek/hyperv.
 */
export const model = {
  type: "@jpisgeek/hyperv/updates",
  version: "2026.12.26.3",
  globalArguments: GlobalArgsSchema,
  checks: hostAnswersChecks(UPDATES_MUTATING_METHODS),
  // Written out so the registry's static upgrade-chain check sees the
  // version; the function is the shared one.
  upgrades: [
    {
      toVersion: "2026.12.26.3",
      description: "Rename user and timeoutSec to sshUser and sshTimeoutSec",
      upgradeAttributes: SSH_ARGUMENTS_UPGRADE.upgradeAttributes,
    },
  ],
  resources: UPDATES_RESOURCES,
  methods: UPDATES_METHODS,
};
