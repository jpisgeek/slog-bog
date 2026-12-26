import { z } from "npm:zod@4";
import { withHostWork } from "../_lib/host_state.ts";
import { oneEnvelope, parseRow, safeState } from "../_lib/parse.ts";
import {
  CasePath,
  DiskChain,
  FileIdentity,
  FolderCase,
  PathPresence,
  resolveOneVm,
  VmDrivePaths,
} from "../_lib/ps.ts";
import { vmState } from "../_lib/records.ts";
import { SafeName } from "../_lib/text.ts";
import type { Ctx } from "../_lib/transport.ts";
import { GlobalArgsSchema, runPowerShell } from "../_lib/transport.ts";

/**
 * `delete`, guarded by making the caller say the name twice. `confirmName`
 * must equal `vmName` exactly, because a `vmName` arriving from a workflow
 * input is not something to take on trust and this verb removes the machine
 * and its checkpoints. `deleteDisks` is off by default so the VHDX files
 * survive: Hyper-V's own Remove-VM leaves them, and destroying them silently
 * would be a harsher default than the platform's.
 */
export const DeleteArgsSchema = z.object({
  vmName: SafeName,
  confirmName: SafeName.describe(
    "Must exactly equal vmName. Deleting removes the machine and its " +
      "checkpoints; a vmName arriving from a workflow input is not something " +
      "to take on trust.",
  ),
  confirmForcePowerOff: z.boolean().default(false).describe(
    "Required in any state other than Off, including Saved. Deleting a running machine cuts its " +
      "power -- there is no graceful shutdown in this path and the guest " +
      "filesystem takes the same risk as pulling the plug. Deletion of a " +
      "running VM is refused unless this is set, so the power-off is a " +
      "decision rather than a side effect of the delete.",
  ),
  deleteDisks: z.boolean().default(false).describe(
    "Also delete the VHDX files. Off by default: Hyper-V's own Remove-VM " +
      "leaves disks behind, and silently destroying them would be a harsher " +
      "default than the platform's own.",
  ),
  allowBaseDisk: z.boolean().default(false).describe(
    "With deleteDisks, also delete a base disk the VM's chain leads to. Off " +
      "by default: a parent is treated as this VM's own only when the child " +
      "is a checkpoint disk (.avhdx) in the same folder. Any other parent, " +
      "such as a golden image behind a differencing disk, makes the delete " +
      "refuse (base-disk-in-chain) before anything is touched. Unattached " +
      "children of that base are not visible to this check.",
  ),
});

/**
 * The disk-deletion envelope, and it is REQUIRED rather than defaulted.
 *
 * The proof used to be read as `top?.results ?? []`, which meant a truncated
 * or malformed response produced an empty result list, counted zero failures,
 * and logged that every disk had been removed. A deletion whose evidence went
 * missing is not a deletion that succeeded. `diskCount` is carried alongside
 * so the count can be reconciled: a host that reported four disks and
 * returned three results has not accounted for the fourth.
 */
/** What delete did with the VM's own folder (see the delete script). */
export const FOLDER_OUTCOMES = [
  "removed",
  "absent",
  "kept-files",
  "kept-not-own",
  "remove-failed",
] as const;

export const DiskDeleteEnvelope = z.object({
  diskCount: z.number().int().nonnegative(),
  folder: z.enum(FOLDER_OUTCOMES),
  results: z.array(
    z.object({
      index: z.number().int().nonnegative(),
      removed: z.boolean(),
    }).strict(),
  ),
}).strict();

/**
 * Refuse a delete whose confirmation does not equal the VM name. Same
 * reasoning as assertRestoreConfirmed: a vmName arriving from a workflow
 * input is not something to take on trust, and the refusal has to be testable
 * without destroying a machine to observe it.
 */
export function assertDeleteConfirmed(
  vmName: string,
  confirmName: string,
): void {
  if (confirmName !== vmName) {
    throw new Error(
      `refusing to delete: confirmName ${JSON.stringify(confirmName)} ` +
        `does not equal vmName ${JSON.stringify(vmName)}`,
    );
  }
}

/** Render the VM deletion command after validating the requested target. */
export function renderDeleteScript(input: unknown): string {
  const args = DeleteArgsSchema.parse(input);
  assertDeleteConfirmed(args.vmName, args.confirmName);
  // Disk removal reports per file. It used to run with -ErrorAction
  // SilentlyContinue while the method logged "disks removed" and threw the
  // result object away, so a disk that could not be deleted -- locked, in use,
  // on a disconnected volume -- was indistinguishable from one that was.
  return withHostWork(
    `# Everything before Remove-VM runs in one try. Each guard throws a fixed
# verdict, hyperv-delete:<code>, and the catch below passes only that code on
# (any other failure becomes pre-check-failed), so classifyRemote can tell the
# operator which guard fired. Before this, every refusal here reached the
# caller as "unclassified".
try {
${resolveOneVm(args.vmName)}
$allowForce = ${args.confirmForcePowerOff ? "$true" : "$false"}
$allowBase = ${args.allowBaseDisk ? "$true" : "$false"}
# The VM's own folder, read now: after Remove-VM only an empty
# "Virtual Machines" folder is left in it, and a new VM of the same name
# would be refused. It is removed at the end, only if it holds no file.
$vmFolder = [string]$vm.Path
$vmNameNow = [string]$vm.Name
$hostRoot = [string](Get-VMHost).VirtualMachinePath
${
      args.deleteDisks
        ? `${PathPresence}${VmDrivePaths}${FileIdentity}${FolderCase}${CasePath}${DiskChain}
# Disks are compared by file identity in every check below. A failure to read
# one is a refusal, never "not shared".
function Get-DiskIdentity([string]$p) {
  try { return Get-FileIdentity $p } catch { throw "hyperv-delete:disk-identity-unreadable" }
}
# Get-DiskChain with its fixed errors turned into this script's verdicts.
function Get-DeleteChain([string]$p) {
  try { return ,(Get-DiskChain $p) } catch {
    $why = [string]$_.Exception.Message
    if (Test-SameText $why 'disk chain too deep') { throw "hyperv-delete:disk-chain-too-deep" }
    if (Test-SameText $why 'disk chain is cyclic') { throw "hyperv-delete:disk-chain-cyclic" }
    if (Test-SameText $why 'file identity unreadable') { throw "hyperv-delete:disk-identity-unreadable" }
    throw "hyperv-delete:disk-chain-unreadable"
  }
}
# Get-VMHardDiskDrive reports the file the drive is CURRENTLY attached to.
# The moment a VM has a checkpoint, Hyper-V repoints that drive at an
# automatic differencing disk (.avhdx) and the base .vhdx -- the file holding
# the data anyone cares about -- becomes a read-only parent further up the
# chain. So on any checkpointed VM this list named the wrong files: the
# .avhdx, which Remove-VM was about to clean up anyway (reporting a false
# deletion failure for a file already gone), while the real disk was never in
# the set at all and would have survived, orphaned and unaccounted for, with
# the method still reporting success.
#
# Collect each attached disk AND every parent behind it, so the set is the
# storage this VM actually owns. Shared and self-duplicate checks below then
# apply to the whole chain, which is what stops a base disk another VM
# depends on from going with it.
#
# But a chain does not only lead to storage this VM owns. A differencing disk
# made from a golden image names that image as its parent, and when no other
# VM had the image attached, nothing here protected it: it joined the
# deletion set (seen live, 2026-12-06). So a parent counts as this VM's own
# only when Hyper-V made the child as a checkpoint disk (.avhdx) and it sits
# in the same folder. Any other parent is a base disk: the delete refuses,
# before anything is touched, unless allowBaseDisk was given.
function Normalise-Path([string]$p) {
  try { return [System.IO.Path]::GetFullPath($p) } catch { return $p }
}
function Test-OwnParent([string]$child, [string]$parent) {
  # Ordinal: a linguistic compare ignores characters such as a soft hyphen,
  # so another extension could pass as Hyper-V's own .avhdx.
  if (-not (Test-SameName ([System.IO.Path]::GetExtension($child)) '.avhdx')) { return $false }
  # The same folder by file identity, not by path text.
  $childDir = [System.IO.Path]::GetDirectoryName((Normalise-Path $child))
  $parentDir = [System.IO.Path]::GetDirectoryName((Normalise-Path $parent))
  return (Test-SameText (Get-DiskIdentity $childDir) (Get-DiskIdentity $parentDir))
}
$disks = @()
foreach ($attached in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop | ForEach-Object { Get-DrivePath $_ })) {
  if (-not $attached) { continue }
  $chain = Get-DeleteChain $attached
  # Every own disk: not under a case-sensitive folder (one rule for paths).
  foreach ($link in $chain) {
    try { Assert-CaseInsensitivePath $link.path } catch {
      if (Test-SameText ([string]$_.Exception.Message) 'path is under a case-sensitive folder') { throw "hyperv-delete:disk-path-case-sensitive" }
      throw "hyperv-delete:case-sensitivity-unreadable"
    }
  }
  for ($i = 0; $i -lt $chain.Count; $i++) {
    # Judge each parent before it joins the set: a base disk never does.
    if ($i -gt 0 -and -not $allowBase -and -not (Test-OwnParent $chain[$i - 1].path $chain[$i].path)) {
      throw "hyperv-delete:base-disk-in-chain"
    }
    $disks += $chain[$i].path
  }
}
# NOT deduplicated here. The self-duplicate guard below exists to notice the
# same file attached twice, and collapsing the list first made that guard
# structurally incapable of ever firing -- it would have been reading a list
# with the duplicates already removed.
# A VHDX can be attached to more than one VM -- shared disks, differencing
# chains, or simply the same file added twice. Deleting this VM's disks would
# then destroy storage another machine is still using, and Remove-Item has no
# idea it is doing that. Collect every path attached to any OTHER VM and treat
# those as untouchable.
function Get-OtherDiskSet {
  # Normalise before comparing. Two spellings of one file -- a relative
  # segment, a trailing slash, different case on a case-insensitive volume --
  # are the same storage, and a plain string compare calls them different and
  # deletes one of them.
  $set = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
  # Attached paths are not the whole story. A differencing disk names a
  # PARENT, and that parent is storage another VM depends on just as directly
  # -- deleting it destroys the child. Walk each chain to its root, with a
  # depth bound so a corrupt or circular chain cannot spin here forever.
  # Each other VM's disks follow Get-VmDrivePaths, the rule Find-AttachedDisk
  # uses: current drives AND every checkpoint's drives, since a disk only a
  # checkpoint keeps is what that VM needs to restore it. Other VMs are
  # selected by ID, not name: Hyper-V allows two VMs with one name, and a
  # name compare would skip the second one's disks. Any enumeration error
  # throws (fail closed); nothing is skipped silently.
  $paths = @(foreach ($other in @(Get-VM -ErrorAction Stop | Where-Object { $_.Id -ne $vm.Id })) {
    Get-VmDrivePaths $other
  })
  foreach ($p in $paths) {
    # A pass-through (physical) disk has no Path -- it is addressed by disk
    # number -- so there is no file to protect and nothing to walk. Skipping
    # it is correct; feeding $null to Get-VHD is a parameter-binding failure
    # that the fail-closed catch below would turn into a host-wide refusal to
    # delete ANY VM's disks, for a disk that was never a file.
    if (-not $p) { continue }
    # Get-DeleteChain fails CLOSED: a chain too long, cyclic or unreadable
    # refuses, because deleting from a set known to be incomplete is how a
    # base disk another VM depends on gets deleted.
    foreach ($link in (Get-DeleteChain $p)) { [void]$set.Add($link.id) }
  }
  # The unary comma is load-bearing. A bare return lets PowerShell ENUMERATE
  # the HashSet on the way out, so the caller receives null, a bare string, or
  # an array depending on how many items it held -- and Contains() on an
  # array is case-SENSITIVE, which silently undoes the normalisation this
  # function exists for. Wrapping in a single-element array suppresses that.
  return ,$set
}
$othersDisks = Get-OtherDiskSet
$shared = @($disks | Where-Object { $othersDisks.Contains((Get-DiskIdentity $_)) })
# The same file attached twice to THIS VM is the other half of the promise the
# README makes, and it was never implemented. Left undetected, the first pass
# deletes the file and the second reports a failure for a disk that is already
# gone -- after Remove-VM has run, so there is nothing left to abort into.
$selfSeen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
$selfDup = @()
foreach ($d in $disks) {
  $n = Get-DiskIdentity $d
  if (-not $selfSeen.Add($n)) { $selfDup += $n }
}
# No collapse is needed: the guard above refuses any file seen twice (by
# identity, so two spellings of one file too), so each disk is in the list
# once.
# Each disk's identity, read now: after Remove-VM a file Hyper-V cleaned up
# is gone and has no identity to read.
$diskIds = @($disks | ForEach-Object { Get-DiskIdentity $_ })
# Order matters: once Remove-VM has run, the attachment information this
# check depends on no longer exists, so a shared disk would be undetectable
# at exactly the moment it is about to be deleted. It also runs before the
# power-off, so a refused delete no longer cuts a running VM's power first.
if ($shared.Count -gt 0) {
  throw "hyperv-delete:shared-disk"
}
if ($selfDup.Count -gt 0) {
  throw "hyperv-delete:disk-attached-twice"
}`
        : "# Disks are staying: no chain is walked and no ownership judged. An\n# unreadable VHD chain must not block an operation that never asked to\n# touch a disk."
    }
$state = $vm.State.ToString()
# The acknowledgement is enforced HERE, not only before the call. Checking
# state in one SSH round trip and powering off in a later one leaves a window
# where a VM starts in between -- and the old script then cut its power
# regardless of what the caller had agreed to. The host makes this decision
# with the state it has at that instant.
if (-not (Test-SameText $state 'Off')) {
  if (-not $allowForce) {
    throw "hyperv-delete:vm-running-unconfirmed"
  }
  try { Stop-VM -VM $vm -TurnOff -Force } catch { throw "hyperv-delete:power-off-failed" }
}
} catch {
  $why = [string]$_.Exception.Message
  if ($why -match '^hyperv-delete:([a-z-]+)$') { throw $why }
  if ($why.StartsWith('expected exactly one VM', [StringComparison]::Ordinal)) { throw "hyperv-delete:vm-not-unique" }
  throw "hyperv-delete:pre-check-failed"
}
try { Remove-VM -VM $vm -Force } catch { throw "hyperv-delete:remove-vm-failed" }
$results = @()
${
      args.deleteDisks
        ? `# Re-check ownership immediately before each delete, not once up front. The
# earlier snapshot cannot be atomic -- another VM can attach a disk in the
# window -- so the window is made as small as this transport allows rather
# than pretended away. A disk that became shared since the snapshot is
# refused here and reported, not removed.
for ($i = 0; $i -lt $disks.Count; $i++) {
  $d = $disks[$i]
  $ok = $false
  # Per iteration, not once before the loop. A single snapshot ahead of the
  # loop is the same non-atomic check this was supposed to replace, just
  # slightly later -- and the window grows with every disk deleted.
  # Past the point of no return, this loop must never THROW. Get-OtherDiskSet
  # fails closed by design -- an unreadable differencing chain refuses rather
  # than guesses -- which is right BEFORE Remove-VM and catastrophic after it:
  # a transient Get-VHD failure on some unrelated VM's storage would abort the
  # whole script with the VM already gone and disks already deleted, returning
  # nothing but a generic transport error. The caller would not learn the VM
  # was destroyed, nor which disks went with it. So here a failed re-check
  # means "do not delete this one", recorded and reported, not "abandon
  # everything mid-way".
  # One read decides: absent (already gone, as Hyper-V's own cleanup leaves
  # automatic differencing disks), or present and then checked. Only a
  # present file that passes both checks reaches Remove-Item; there is no
  # second presence read that could let an unchecked file through.
  $blocked = $false
  $gone = $false
  try {
    if (-not (Test-Present $d)) {
      $gone = $true
    } else {
      # The file at this path NOW, not the one read before Remove-VM: if the
      # path leads to another file, or another VM uses it, it is not removed.
      $now = Get-DiskIdentity $d
      if (-not (Test-SameText $now $diskIds[$i])) { $blocked = $true }
      $current = Get-OtherDiskSet
      if ($current.Contains($now)) { $blocked = $true }
    }
  } catch {
    # Any failure in the checks: this disk is not removed (and this loop,
    # past the point of no return, does not throw).
    $blocked = $true
  }
  if ($blocked) {
    $ok = $false
  } elseif ($gone) {
    $ok = $true
  } else {
    try { Remove-Item -LiteralPath $d -Force -ErrorAction Stop; $ok = $true } catch { $ok = $false }
    # Verify absence rather than trusting the call: this can only turn a
    # claimed success into a failure, never the reverse.
    try { if (Test-Present $d) { $ok = $false } } catch { $ok = $false }
  }
  $results += [pscustomobject]@{ index = $i; removed = $ok }
}`
        : ""
    }
# The VM's folder, only when it is the VM's own (named like the VM, not the
# host's VM path), holds no file at any depth and no reparse point. Empty
# directories go one by one, deepest first, each with a non-recursive delete,
# so a file that appears meanwhile stops it. Past the point of no return:
# nothing here throws; the outcome is reported.
$folder = 'absent'
try {
  $folderThere = Test-Present $vmFolder
  if ($folderThere -and -not (Get-Item -LiteralPath $vmFolder -Force -ErrorAction Stop).PSIsContainer) {
    $folderThere = $false
    $folder = 'remove-failed'
  }
} catch { $folderThere = $false; $folder = 'remove-failed' }
if ($folderThere) {
  try {
    $full = [System.IO.Path]::GetFullPath($vmFolder).TrimEnd('\\')
    $rootFull = [System.IO.Path]::GetFullPath($hostRoot).TrimEnd('\\')
    # Not the VM's own when the host's VM path is this folder or lies below it.
    $rootInside = (Test-SameName $full $rootFull) -or
      $rootFull.StartsWith($full + '\\', [StringComparison]::OrdinalIgnoreCase)
    # Not when the folder or any folder above it is a reparse point: the
    # enumeration below would follow it to another place.
    $linked = $false
    for ($cur = $full; $cur; $cur = [System.IO.Path]::GetDirectoryName($cur)) {
      if ((Get-Item -LiteralPath $cur -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { $linked = $true }
    }
    if (-not (Test-SameName ([System.IO.Path]::GetFileName($full)) $vmNameNow) -or $rootInside -or $linked) {
      $folder = 'kept-not-own'
    } else {
      $entries = @(Get-ChildItem -LiteralPath $full -Recurse -Force -ErrorAction Stop)
      if (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
        $folder = 'kept-not-own'
      } elseif (@($entries | Where-Object { -not $_.PSIsContainer }).Count -gt 0) {
        $folder = 'kept-files'
      } else {
        $dirs = @($entries | ForEach-Object { $_.FullName } | Sort-Object -Property Length -Descending)
        foreach ($d in $dirs) { [IO.Directory]::Delete($d, $false) }
        [IO.Directory]::Delete($full, $false)
        $folder = 'removed'
      }
    }
  } catch { $folder = 'remove-failed' }
}
[pscustomobject]@{ diskCount = ${
      args.deleteDisks ? "$disks.Count" : "0"
    }; results = @($results); folder = $folder } | ConvertTo-Json -Depth 4 -Compress`
      .trim(),
  );
}

export async function deleteVm(
  args: z.infer<typeof DeleteArgsSchema>,
  ctx: Ctx,
) {
  assertDeleteConfirmed(args.vmName, args.confirmName);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);

  // A courtesy pre-check: it fails fast with a clear message before anything
  // is touched. It is NOT the guard -- a VM can start between this call and
  // the delete script, so the binding refusal lives inside that script, on
  // the host, using the state it sees at the moment it acts.
  if (before !== "Off" && !args.confirmForcePowerOff) {
    throw new Error(
      `${args.vmName} is ${
        safeState(before)
      }. Deleting it cuts power with no graceful ` +
        `shutdown, risking the guest filesystem. Stop it first, or pass ` +
        `confirmForcePowerOff to accept that.`,
    );
  }

  // Over stdin, through the fixed launcher: with deleteDisks the script is
  // far longer than the Windows command line accepts. It carries no secrets,
  // so the request has no data.
  const ps = renderDeleteScript(args);
  const envelope = parseRow(
    DiskDeleteEnvelope,
    oneEnvelope(
      await runPowerShell(g, "", ctx.signal, { script: ps, data: {} }),
      "disk deletion",
    ),
    "disk deletion envelope",
  );

  // The disk results are reconciled FIRST, so no message below can claim an
  // accounting the reply does not support. diskProblem is the first thing
  // wrong with them, or null.
  let diskProblem: string | null = null;
  const results = envelope.results;
  if (
    !args.deleteDisks &&
    (envelope.diskCount !== 0 || envelope.results.length !== 0)
  ) {
    // Disks were not to be touched: a reply that reports disks contradicts
    // the request and is not trusted.
    diskProblem = "the host reported disk results for a delete that keeps " +
      "disks; check the VM's disks";
  } else if (args.deleteDisks) {
    // Reconcile before judging. Fewer results than disks means the loop did
    // not finish, and an all-`removed` list of the wrong length is not proof.
    // Count alone is not coverage: three results for three disks can still be
    // indices 0, 0, 1, leaving disk 2 unaccounted for while the totals agree.
    // Require exactly one result per index over 0..diskCount-1.
    const seen = new Set(results.map((r) => r.index));
    const covered = seen.size === envelope.diskCount &&
      results.length === envelope.diskCount &&
      [...Array(envelope.diskCount).keys()].every((i) => seen.has(i));
    if (!covered) {
      diskProblem = "disk removal is unaccounted for: the host reported " +
        `${envelope.diskCount} disk(s) and returned ${results.length} ` +
        `result(s) covering ${seen.size} distinct position(s)`;
    }
  }

  // Read back rather than trust the cmdlet -- but do not let the READ-BACK's
  // own failure erase what the envelope above already proved. It is a
  // separate SSH round trip and can fail on its own (a transport blip, a
  // timeout); both failures are kept in the message.
  let after: string | null;
  try {
    after = await vmState(g, args.vmName, ctx.signal);
  } catch (e) {
    const why = e instanceof Error ? e.message : "unknown error";
    throw new Error(
      diskProblem !== null
        ? `${args.vmName}: the host reported the delete, but ${diskProblem}; ` +
          `and the confirming read failed: ${why}.`
        : `${args.vmName} WAS deleted and its disks were accounted for ` +
          `(${results.filter((r) => r.removed).length}/` +
          `${envelope.diskCount} removed), but the confirming read failed: ` +
          `${why}. No further action is needed for the VM itself.`,
    );
  }
  if (after !== null) {
    throw new Error(
      `delete did not take: ${args.vmName} still present (${safeState(after)})`,
    );
  }
  if (diskProblem !== null) {
    throw new Error(`${args.vmName} was deleted, but ${diskProblem}`);
  }
  if (args.deleteDisks) {
    const failed = results.filter((r) => !r.removed).length;
    if (failed > 0) {
      // Positions, never paths: a disk path names a volume layout and often
      // the VM, and this message reaches logs and resources.
      throw new Error(
        `${args.vmName} was deleted, but ${failed} of ${results.length} ` +
          `disk(s) could not be removed and are still on disk ` +
          `(positions: ${
            results.filter((r) => !r.removed).map((r) => r.index).join(", ")
          })`,
      );
    }
    ctx.logger.info(
      `${args.vmName}: deleted, ${results.length} disk(s) removed and verified absent`,
    );
  } else {
    ctx.logger.info(`${args.vmName}: deleted (disks left in place)`);
  }
  // The folder is tidy-up after a delete that succeeded: its outcome is a
  // log line, never an error.
  if (envelope.folder === "removed") {
    ctx.logger.info(`${args.vmName}: its empty VM folder was removed`);
  } else if (envelope.folder === "remove-failed") {
    ctx.logger.warning(
      `${args.vmName}: its VM folder could not be removed; createVm and ` +
        "provisionLinux refuse this name until the folder is gone",
    );
  } else if (envelope.folder === "kept-files") {
    ctx.logger.info(
      `${args.vmName}: its VM folder still holds files (disks left in ` +
        "place, or other files) and was kept",
    );
  }
  return [];
}
