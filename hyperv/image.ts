/**
 * Hyper-V disk images: build a Windows image and delete one disk.
 */
import { createHash } from "node:crypto";
import { z } from "npm:zod@4";
import { oneEnvelope, parseRow } from "./_lib/parse.ts";
import { FindAttachedDisk } from "./_lib/ps.ts";
import {
  DeleteDiskPath,
  foldWindowsPath,
  psQuote,
  RemoteText,
  resourceId,
  SafeName,
  targetKey,
  VhdxPath,
  WindowsPath,
} from "./_lib/text.ts";
import type { Ctx } from "./_lib/transport.ts";
import {
  GlobalArgsSchema,
  runPowerShell,
  scpArgs,
  SSH_ARGUMENTS_UPGRADE,
} from "./_lib/transport.ts";
import { hostAnswersChecks, logged } from "./_lib/records.ts";
import { MAX_UPLOAD_SECONDS, withHostWork } from "./_lib/host_state.ts";

/** Arguments for building a generic Windows disk. */
export const BuildImageArgsSchema = z.object({
  isoPath: WindowsPath.refine((path) => /\.iso$/i.test(path)),
  edition: RemoteText(128).refine((edition) => edition.length > 0),
  outputPath: VhdxPath,
  sizeGb: z.number().int().min(32).max(2048).default(64),
  rebuild: z.boolean().default(false).describe(
    "Build a new image. Requires confirmReplace equal to outputPath.",
  ),
  confirmReplace: z.string().optional().describe(
    "For rebuild, repeat outputPath exactly to authorize replacement.",
  ),
});

/** Arguments for deleting an unattached virtual disk. */
export const DeleteDiskArgsSchema = z.object({
  path: DeleteDiskPath,
  confirmPath: DeleteDiskPath,
  allowBaseDisk: z.boolean().default(false),
});

/** Require the caller to repeat the disk path exactly. */
export function assertDiskDeleteConfirmed(path: string, confirmPath: string) {
  if (path !== confirmPath) {
    throw new Error("confirmPath must exactly match path");
  }
}

/**
 * deleteDisk's reply. Get-VHD reports a disk with no parent as ParentPath "",
 * not null (seen on a dynamic base disk, Windows PowerShell 5.1). The script
 * already sends null for that, and the parser also reads "" as null, so an
 * older or hand-run script cannot turn a completed delete into a failure.
 */
export const DiskDeleteSchema = z.object({
  path: DeleteDiskPath,
  vhdType: RemoteText(64),
  parentPath: z.preprocess(
    (v) => v === "" ? null : v,
    WindowsPath.nullable(),
  ),
}).strict();

const ImageFields = {
  path: VhdxPath,
  sizeGb: z.number().int().min(32).max(2048),
  isoPath: WindowsPath,
  isoLength: z.number().int().positive(),
  isoLastWriteTime: z.iso.datetime(),
  edition: RemoteText(128),
  editionIndex: z.number().int().positive(),
  buildNumber: RemoteText(64),
  buildDurationMs: z.number().nonnegative(),
};
export const ImageSchema = z.object({
  ...ImageFields,
  reuse: z.literal("reused, contents not verified").optional(),
}).strict();

/** The three replies buildWindowsImage can send; parsed whole, then branched. */
export const BuildImageResponse = z.union([
  z.object({ owner: SafeName }).strict(),
  z.object({ editions: z.array(RemoteText(128)).max(256) }).strict(),
  ImageSchema,
]);

export async function deleteDisk(
  input: z.infer<typeof DeleteDiskArgsSchema>,
  ctx: Ctx,
) {
  const args = DeleteDiskArgsSchema.parse(input);
  assertDiskDeleteConfirmed(args.path, args.confirmPath);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const request = {
    data: { path: args.path, allowBaseDisk: args.allowBaseDisk },
    script: withHostWork(
      `${FindAttachedDisk}
$path = $Data.path
if (-not (Test-Present $path)) { throw 'disk is missing' }
if ((Get-Item -LiteralPath $path -Force) -isnot [IO.FileInfo]) { throw 'disk is not a file' }
Assert-CaseInsensitivePath $path
$disk = Get-VHD -Path $path
if ($disk.Attached -isnot [bool] -or $disk.ParentPath -isnot [string] -or $null -eq $disk.VhdType) { throw 'disk chain unreadable' }
if ($disk.Attached -or (Find-AttachedDisk $path)) { throw 'disk is attached' }
if ($disk.VhdType -ne 'Differencing' -and -not $Data.allowBaseDisk) { throw 'base disk refused' }
$attached = (Get-VHD -Path $path).Attached
if ($attached -isnot [bool]) { throw 'disk attachment unreadable' }
if ($attached -or (Find-AttachedDisk $path)) { throw 'disk is attached' }
Remove-Item -LiteralPath $path
if (Test-Present $path) { throw 'disk remains present' }
@{ path = $path; vhdType = $disk.VhdType.ToString(); parentPath = $(if ($disk.ParentPath) { [string]$disk.ParentPath } else { $null }) } |
  ConvertTo-Json -Compress
`,
    ),
  };
  const raw = await runPowerShell(g, "", ctx.signal, request);
  const record = parseRow(
    DiskDeleteSchema,
    oneEnvelope(raw, "deleteDisk"),
    "disk deletion",
  );
  if (record.path !== args.path) throw new Error("deleteDisk target mismatch");
  return [
    await ctx.writeResource(
      "diskDelete",
      await resourceId(targetKey(g), "diskdelete", args.path),
      record,
    ),
  ];
}

export async function buildWindowsImage(
  input: z.infer<typeof BuildImageArgsSchema>,
  ctx: Ctx,
) {
  const { confirmReplace, ...args } = BuildImageArgsSchema.parse(input);
  if (args.rebuild && confirmReplace !== args.outputPath) {
    throw new Error("image-replace-confirmation-required");
  }
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const id = await resourceId(
    targetKey(g),
    "image",
    foldWindowsPath(args.outputPath),
  );
  // Our own stored record, possibly from an earlier version: read leniently and
  // pass on only the declared fields. The host's reply is parsed strictly.
  const prior = z.object(ImageFields).safeParse(await ctx.readResource?.(id));
  const request = {
    data: { ...args, prior: prior.success ? prior.data : null },
    script: withHostWork(
      FindAttachedDisk + String.raw`
$ProgressPreference = 'SilentlyContinue'
$timer = [Diagnostics.Stopwatch]::StartNew()
$iso = Get-Item -LiteralPath $Data.isoPath
$output = $Data.outputPath
# Image IDs fold case, as Windows compares names. A case-sensitive folder can
# hold Base.vhdx and base.vhdx, which would share one ID, so it is refused
# before anything is read or written. A folder not yet made inherits the
# setting of the nearest folder above it, so that one is checked.
Assert-CaseInsensitivePath $output
Assert-CaseInsensitivePath $Data.isoPath
$stamp = $iso.LastWriteTimeUtc.ToString('o')
$exists = Test-Present $output
$prior = $Data.prior
if ($exists -and -not $Data.rebuild) {
  # Ignoring case, as the image ID does (the paths are not under a
  # case-sensitive folder: checked above).
  if ($prior -and (Test-SameName $prior.path $output) -and
      (Test-SameName $prior.isoPath $Data.isoPath) -and
      $prior.isoLength -eq $iso.Length -and (Test-SameText $prior.isoLastWriteTime $stamp) -and
      (Test-SameText $prior.edition $Data.edition) -and $prior.sizeGb -eq $Data.sizeGb -and
      (Get-VHD -Path $output).Size -eq ($Data.sizeGb * 1GB)) {
    $prior | Add-Member -NotePropertyName reuse -NotePropertyValue 'reused, contents not verified'
    $prior | ConvertTo-Json -Compress
    return
  }
  throw 'existing image does not match the request'
}
if ($exists) {
  $owner = Find-AttachedDisk $output
  if ($owner) { @{ owner = $owner } | ConvertTo-Json -Compress; return }
  $attached = (Get-VHD -Path $output).Attached
  if ($attached -isnot [bool]) { throw 'disk attachment unreadable' }
  if ($attached) { throw 'image is attached' }
}
$mountedIso = $false
$mountedVhd = $false
$created = $false
$complete = $false
$backup = $null
$stage = 'mount-iso'
try {
  try {
    $image = Get-DiskImage -ImagePath $iso.FullName
    if ($image.Attached -isnot [bool]) { throw 'disk attachment unreadable' }
    if (-not $image.Attached) {
      $image = Mount-DiskImage -ImagePath $iso.FullName -PassThru
      $mountedIso = $true
    }
    $stage = 'resolve-media'
    $volume = $image | Get-Volume
    if (-not $volume.DriveLetter) { throw 'ISO has no drive letter' }
    $source = Join-Path ($volume.DriveLetter + ':\') 'sources\install.wim'
    if (-not (Test-Present $source)) {
      $source = Join-Path ($volume.DriveLetter + ':\') 'sources\install.esd'
    }
    $stage = 'select-edition'
    $editions = @(Get-WindowsImage -ImagePath $source)
    $matching = @($editions | Where-Object { Test-SameText $_.ImageName $Data.edition })
    if ($matching.Count -ne 1) {
      @{ editions = @($editions | ForEach-Object { $_.ImageName }) } | ConvertTo-Json -Compress
      return
    }
    $entry = Get-WindowsImage -ImagePath $source -Index $matching[0].ImageIndex
    $stage = 'prepare-output'
    $folder = Split-Path -Parent $output
    [void][IO.Directory]::CreateDirectory($folder)
    $temp = Join-Path $folder ([Guid]::NewGuid().ToString('N') + '.vhdx')
    $stage = 'create-vhd'
    if (Test-Present $temp) { throw 'temporary path exists' }
    $created = $true
    New-VHD -Path $temp -Dynamic -SizeBytes ($Data.sizeGb * 1GB) | Out-Null
    $stage = 'mount-vhd'
    $mountedVhd = $true
    $vhd = Mount-VHD -Path $temp -PassThru
    $number = $vhd.DiskNumber
    if ($null -eq $number) { throw 'disk number unreadable' }
    $stage = 'partition-vhd'
    Initialize-Disk -Number $number -PartitionStyle GPT
    $efi = New-Partition -DiskNumber $number -Size 260MB -AssignDriveLetter -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
    $efi | Format-Volume -FileSystem FAT32 -Confirm:$false | Out-Null
    $efi = Get-Partition -DiskNumber $number -PartitionNumber $efi.PartitionNumber
    if ($efi.DriveLetter -notmatch '^[A-Z]$') {
      $efi | Add-PartitionAccessPath -AssignDriveLetter
      $efi = Get-Partition -DiskNumber $number -PartitionNumber $efi.PartitionNumber
    }
    if ($efi.DriveLetter -notmatch '^[A-Z]$') { throw 'EFI partition has no drive letter' }
    New-Partition -DiskNumber $number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
    $os = New-Partition -DiskNumber $number -UseMaximumSize -AssignDriveLetter -GptType '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
    $os | Format-Volume -FileSystem NTFS -Confirm:$false | Out-Null
    if (-not [regex]::IsMatch([string]$os.DriveLetter, '^[A-Z]$')) { throw 'OS partition has no drive letter' }
    $root = $os.DriveLetter + ':\'
    $stage = 'apply-image'
    Expand-WindowsImage -ImagePath $source -Index $entry.ImageIndex -ApplyPath $root | Out-Null
    $stage = 'install-boot-files'
    $efiTarget = [string]$efi.DriveLetter + ':'
    $windowsPath = Join-Path $root 'Windows'
    $bootTool = Join-Path $env:WINDIR 'System32\bcdboot.exe'
    & $bootTool $windowsPath /s $efiTarget /f UEFI | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'bcdboot failed' }
    $stage = 'record-image'
    $record = @{
      path = $output; sizeGb = $Data.sizeGb; isoPath = $Data.isoPath
      isoLength = $iso.Length; isoLastWriteTime = $stamp
      edition = $entry.ImageName; editionIndex = $entry.ImageIndex
      buildNumber = [string]$entry.Build; buildDurationMs = $timer.ElapsedMilliseconds
    }
  } finally {
    try {
      if ($mountedVhd) { Dismount-VHD -Path $temp }
    } finally {
      if ($mountedIso) { Dismount-DiskImage -ImagePath $iso.FullName | Out-Null }
    }
  }
  $stage = 'verify-image'
  $built = Get-VHD -Path $temp
  if ($built.Attached -isnot [bool] -or $built.Attached -or -not ([uint64]$built.Size).Equals([uint64]($Data.sizeGb * 1GB)) -or
      -not (Test-VHD -Path $temp)) { throw 'image check failed' }
  $stage = 'publish-image'
  if ($exists) {
    $attached = (Get-VHD -Path $output).Attached
    if ($attached -isnot [bool] -or $attached -or (Find-AttachedDisk $output)) { throw 'image is attached' }
    $backup = Join-Path $folder ([Guid]::NewGuid().ToString('N') + '.bak')
    [IO.File]::Replace($temp, $output, $backup)
  } else {
    [IO.File]::Move($temp, $output)
  }
  $complete = $true
  if ($backup -and [IO.File]::Exists($output)) { try { [IO.File]::Delete($backup) } catch { <# keep the backup #> } }
} catch {
  if ($backup -and -not [IO.File]::Exists($output) -and [IO.File]::Exists($backup)) {
    try { [IO.File]::Move($backup, $output) } catch { throw 'win-image-stage:restore-image' }
  }
  throw ('win-image-stage:' + $stage)
} finally {
  try {
    if ($created -and -not $complete -and ($null -eq $backup -or [IO.File]::Exists($output))) { [IO.File]::Delete($temp) }
  } catch { <# Preserve the stage error. The temporary file may remain. #> }
}
$record | ConvertTo-Json -Compress
`,
    ),
  };
  const raw = await runPowerShell(g, "", ctx.signal, request).catch((error) => {
    if (
      error instanceof Error &&
      /win-image-(create-vhd|mount-vhd|partition-vhd|apply-image|install-boot-files|record-image|verify-image|publish-image|restore-image)\b/
        .test(error.message)
    ) {
      throw new Error(error.message + "; a temporary file may remain");
    }
    throw error;
  });
  // Parsed whole before any field is read. The owner and edition names are
  // validated but stay out of the messages: they are host-supplied.
  const result = parseRow(
    BuildImageResponse,
    oneEnvelope(raw, "buildWindowsImage"),
    "buildWindowsImage reply",
  );
  if ("owner" in result) throw new Error("image is in use by a VM");
  if ("editions" in result) {
    throw new Error(
      "edition must match exactly one edition in the ISO; list them on the " +
        "host with Get-WindowsImage",
    );
  }
  // Held to the request before it is written under the request's ID, as
  // deleteDisk does: a reply about another image is refused. Paths compare as
  // the ID does (case folded per code unit); the rest exactly.
  if (
    foldWindowsPath(result.path) !== foldWindowsPath(args.outputPath) ||
    foldWindowsPath(result.isoPath) !== foldWindowsPath(args.isoPath) ||
    result.edition !== args.edition || result.sizeGb !== args.sizeGb
  ) {
    throw new Error("buildWindowsImage target mismatch");
  }
  return [await ctx.writeResource("image", id, result)];
}

const Digest = z.string().length(64).regex(/^[a-f0-9]+$/);
export const UploadImageArgsSchema = z.object({
  localPath: z.string().startsWith("/").regex(/\.vhdx$/i).refine((p) =>
    !p.includes(String.fromCharCode(0))
  ),
  destPath: VhdxPath.refine(
    (path) => !/[&;'$`%]/.test(path),
    "unsupported upload path character",
  ),
  sha256: Digest,
  timeoutSec: z.number().int().min(60).max(MAX_UPLOAD_SECONDS).default(1800),
});

export const UploadSchema = z.object({
  destPath: VhdxPath,
  sizeBytes: z.number().int().nonnegative(),
  sha256: Digest,
  elapsedMs: z.number().int().nonnegative(),
  uploadedAt: z.iso.datetime(),
}).strict();

const UploadWalk = String
  .raw`# Compare whole ancestors and refuse junctions and symbolic links.
for ($cur = $folder; $cur; $cur = [IO.Path]::GetDirectoryName($cur)) {
  if ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'hyperv-upload:reparse-path' }
  if (Test-SameName ($cur.TrimEnd('\')) $root) { $inside = $true }
}
`;

const UploadFolder = String.raw`
$dest = [IO.Path]::GetFullPath($Data.destPath)
$dir = [IO.Path]::GetDirectoryName($dest)
if (-not (Test-Present $dir)) { throw 'hyperv-upload:folder-missing' }
if ((Get-Item -LiteralPath $dir -Force) -isnot [IO.DirectoryInfo]) { throw 'upload path is not a folder' }
Assert-CaseInsensitivePath $dir
$root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath (Get-VMHost).VirtualMachinePath).ProviderPath).TrimEnd('\')
$folder = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $dir).ProviderPath)
$inside = $false
` + UploadWalk + String.raw`
if (-not $inside) { throw 'hyperv-upload:outside-root' }
`;

const UploadChecks = String.raw`
if (Test-Present $dest) { throw 'hyperv-upload:destination-exists' }
foreach ($vm in @(Get-VM -ErrorAction Stop)) {
  foreach ($drive in @(Get-VmDrivePaths $vm)) {
    if ($drive -and (Test-SameName ([IO.Path]::GetFullPath($drive)) $dest)) { throw 'hyperv-upload:attached' }
  }
}
`;

const RemoveUploadMarker = String.raw`
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\swamp-hyperv-uploads', $true)
if ($key) {
  try { $key.DeleteValue($Data.markerId, $false) } finally { $key.Dispose() }
}
`;

const StagePaths = FindAttachedDisk + String.raw`
$driveRoot = [IO.Path]::GetPathRoot($Data.destPath)
$stage = $driveRoot + 'swamp-hyperv-upload-' + $Data.markerId
$partial = $stage + '\image.vhdx.partial'
`;
const StageChecks = String
  .raw`$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$owners = @($admins.Value, $systemSid.Value)
function Assert-UploadRoot($acl) {
  $trusted = $owners + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
  $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
  if (-not (Test-TextIn $raw.Owner.Value $trusted) -or $null -eq $raw.DiscretionaryAcl -or
      -not ([int]$raw.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclPresent)) {
    throw 'hyperv-upload:root-unsafe'
  }
  foreach ($ace in $raw.DiscretionaryAcl) {
    if ([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) { continue }
    # FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER (also in FullControl), GENERIC_ALL.
    if ($ace.AceQualifier.Equals([Security.AccessControl.AceQualifier]::AccessAllowed) -and -not (Test-TextIn $ace.SecurityIdentifier.Value $trusted) -and
        ($ace.AccessMask -band 0x100C0040)) { throw 'hyperv-upload:root-unsafe' }
  }
}
function New-UploadSecurity([bool]$folderAcl) {
  if ($folderAcl) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
  } else {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $inherit = [Security.AccessControl.InheritanceFlags]::None
  }
  $acl.SetOwner($admins)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @($systemSid, $admins)) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $inherit, 'None', 'Allow'))
  }
  return $acl
}
function Assert-StageAcl($acl) {
  $sidType = [Security.Principal.SecurityIdentifier]
  if (-not $acl.AreAccessRulesProtected -or -not (Test-TextIn ($acl.GetOwner($sidType).Value) $owners)) {
    throw 'hyperv-upload:staging-acl'
  }
  $rules = @($acl.GetAccessRules($true, $true, $sidType))
  if ($rules.Count -ne 2) { throw 'hyperv-upload:staging-acl' }
  foreach ($sid in $owners) {
    $rule = @($rules | Where-Object { Test-SameText $_.IdentityReference.Value $sid })
    if ($rule.Count -ne 1 -or $rule[0].IsInherited -or -not $rule[0].AccessControlType.Equals([Security.AccessControl.AccessControlType]::Allow) -or
        -not ([int]$rule[0].PropagationFlags).Equals(0) -or -not ([int]$rule[0].InheritanceFlags).Equals(3) -or
        -not $rule[0].FileSystemRights.Equals([Security.AccessControl.FileSystemRights]::FullControl)) {
      throw 'hyperv-upload:staging-acl'
    }
  }
}
`;
const StageFiles = String.raw`
function Get-StageFile($phase, $expectedId) {
  try {
    $directory = Get-Item -LiteralPath $stage -Force -ErrorAction Stop
    if ($directory -isnot [IO.DirectoryInfo] -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'hyperv-upload:staging-acl' }
    Assert-StageAcl ($directory.GetAccessControl())
  } catch {
    if (Test-SameText $_.Exception.Message 'hyperv-upload:staging-acl') { throw }
    throw 'hyperv-upload:staging-check-failed'
  }
  $entries = $directory.GetFileSystemInfos()
  if ($entries.Length.Equals(0) -and -not (Test-SameText $phase 'finish')) { return }
  if ((Test-SameText $phase 'reserve') -or -not $entries.Length.Equals(1) -or $entries[0] -isnot [IO.FileInfo] -or
      -not (Test-SameText $entries[0].Name 'image.vhdx.partial') -or
      ($entries[0].Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'hyperv-upload:staging-contents' }
  if (-not $expectedId -or -not (Test-SameText (Get-FileIdentity $partial) $expectedId)) { throw 'hyperv-upload:partial-changed' }
  return $entries[0]
}
function Remove-Stage($expectedId) {
  if (Test-Present $stage) {
    $entry = Get-StageFile 'cleanup' $expectedId
    if ($entry) { [IO.File]::Delete($partial) }
    [IO.Directory]::Delete($stage, $false)
  }
  if (Test-Present $stage) { throw 'hyperv-upload:staging-contents' }
}
`;

const Staging = StagePaths + StageChecks + StageFiles;
const ReserveUpload = Staging + UploadFolder + UploadChecks + String.raw`
$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($folder))
if ($volume.AvailableFreeSpace -lt ([long]$Data.sizeBytes + 1GB)) { throw 'hyperv-upload:space' }
try { Assert-UploadRoot ([IO.Directory]::GetAccessControl($driveRoot)) }
catch {
  if (Test-SameText $_.Exception.Message 'hyperv-upload:root-unsafe') { throw }
  throw 'hyperv-upload:root-check-failed'
}
if (Test-Present $stage) { throw 'hyperv-upload:staging-exists' }
$verified = $false
$markerStarted = $false
$fileId = $null
try {
[void][IO.Directory]::CreateDirectory($stage, (New-UploadSecurity $true))
Get-StageFile 'reserve' $null
$verified = $true
$fileAcl = New-UploadSecurity $false
# Windows PowerShell: disposition needs DELETE access, independent of sharing.
$rights = [Security.AccessControl.FileSystemRights]'Read, Write, Delete'
try {
  $file = [IO.FileStream]::new($partial, [IO.FileMode]::CreateNew, $rights, [IO.FileShare]'Read, Delete', 4096, [IO.FileOptions]::None, $fileAcl)
}
catch {
  # Win32 ERROR_FILE_EXISTS or ERROR_ALREADY_EXISTS.
  $code = $_.Exception.GetBaseException().HResult
  if ($code.Equals(0x80070050) -or $code.Equals(0x800700B7)) { throw 'hyperv-upload:partial-exists' }
  throw 'hyperv-upload:partial-create-failed'
}
$handle = [IntPtr]::Zero
try {
  $handle = $file.SafeFileHandle.DangerousGetHandle()
  $fileId = Get-HandleIdentity $handle
} catch {
  # FileDispositionInfo (4), DeleteFile = TRUE. Never reopen by name here.
  $removed = $false
  try {
    if (-not $handle.Equals([IntPtr]::Zero)) {
      $removed = (Get-NativeFile)::SetFileInformationByHandle($handle, 4, [byte[]]@(1), 1)
    }
  } catch { $removed = $false }
  if (-not $removed) { throw 'hyperv-upload:partial-can-remain-remove-by-hand' }
  throw 'file identity unreadable'
} finally {
  try { $file.Dispose() }
  catch { throw 'hyperv-upload:partial-can-remain-remove-by-hand' }
}
  $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\swamp-hyperv-uploads')
  try {
    $end = [DateTime]::UtcNow.AddSeconds([int]$Data.timeoutSec + 120).ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $markerStarted = $true
    $key.SetValue($Data.markerId, ('1:' + $Data.markerId + ':' + $end), [Microsoft.Win32.RegistryValueKind]::String)
  } finally { $key.Dispose() }
@{ fileId = $fileId } | ConvertTo-Json -Compress
} catch {
  if ($verified) {
    Remove-Stage $fileId
    if ($markerStarted) {
` + RemoveUploadMarker + String.raw`
    }
  }
  throw
}
`;

const ConfirmDestination = String.raw`
$target = Get-Item -LiteralPath $dest -Force -ErrorAction Stop
if (($target.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    -not (Test-SameText (Get-FileIdentity $dest) $Data.fileId)) { throw 'hyperv-upload:partial-changed' }
`;

const FinishUpload = Staging + String.raw`
$item = Get-StageFile 'finish' $Data.fileId
if (-not $item.Length.Equals([long]$Data.sizeBytes)) { throw 'hyperv-upload:hash-mismatch' }
$hash = Get-FileHash -LiteralPath $partial -Algorithm SHA256
if (-not (Test-SameName $hash.Hash $Data.sha256)) { throw 'hyperv-upload:hash-mismatch' }
` + UploadFolder + UploadChecks + String.raw`
if (-not (Get-NativeFile)::MoveFileExW($partial, $dest, 0)) {
  $win32Error = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  throw "hyperv-upload:rename-failed ($win32Error)"
}
` + UploadFolder + ConfirmDestination + String.raw`
Remove-Stage $null
` + RemoveUploadMarker + String.raw`
@{ done = $true } | ConvertTo-Json -Compress
`;

const CleanUpload = Staging + String.raw`
$markerGone = $false
$gone = $false
$inPlace = $false
try {
  Remove-Stage $Data.fileId
  $gone = $true
` + RemoveUploadMarker + String.raw`
  $markerGone = $true
} catch { <# Report only confirmed results. #> }
if ($Data.finishing -and $gone) {
  try {
` + UploadFolder + ConfirmDestination + String.raw`
    $inPlace = $true
  } catch { <# The destination may have moved during transfer. #> }
}
@{ markerGone = $markerGone; gone = $gone; inPlace = $inPlace } | ConvertTo-Json -Compress
`;

/** Step 0b. Parse the host requests as text. Only run read-only checks. */
export function stagingProbe(): string {
  const data = {
    destPath: "C:\\source\\probe.vhdx",
    markerId: "1".repeat(32),
    sizeBytes: 3,
    timeoutSec: 1800,
    sha256: "a".repeat(64),
  };
  const finish = { ...data, fileId: "2".repeat(48) };
  function parse(name: string, body: string, fields: object) {
    const request = JSON.stringify({
      script: withHostWork(body),
      data: fields,
    });
    return `Test-Parse '${name}' ${psQuote(request)}`;
  }
  return String.raw`param([Parameter(Mandatory=$true)][string]$ExistingFile)
$ErrorActionPreference = 'Stop'
function Test-Parse($name, $json) {
  $request = ConvertFrom-Json -InputObject $json
  $errors = $null
  [void][System.Management.Automation.Language.Parser]::ParseInput($request.script, [ref]$null, [ref]$errors)
  if ($errors.Count) { "$name " + (($errors | ForEach-Object { $_.ErrorId + '@' + $_.Extent.StartLineNumber }) -join ',') }
  else { "$name ok" }
}
${parse("reserve", ReserveUpload, data)}
${parse("finish", FinishUpload, finish)}
${parse("cleanup", CleanUpload, { ...finish, finishing: true })}
function Test-Read($name, $body) {
  try { $null = & $body; "$name ok" }
  catch {
    $reason = $_.Exception.Message
    if (-not (Test-TextIn $reason @('hyperv-upload:root-unsafe','hyperv-upload:staging-acl','hyperv-upload:reparse-path','file identity unreadable'))) {
      $reason = $_.Exception.GetBaseException().GetType().Name
    }
    "$name $reason"
  }
}
$driveRoot = 'C:\'
${FindAttachedDisk}
${StageChecks}
Test-Read root { Assert-UploadRoot ([IO.Directory]::GetAccessControl($driveRoot)) }
$folder = 'C:\source'
Test-Read folder { Assert-StageAcl ([IO.Directory]::GetAccessControl($folder)) }
Test-Read reparse {
  $root = $driveRoot.TrimEnd('\')
  ${UploadWalk}
}
Test-Read identity { Get-FileIdentity $ExistingFile }
`;
}

function checkUpload(signal: AbortSignal) {
  if (signal.aborted) {
    throw new Error(
      signal.reason instanceof DOMException &&
        signal.reason.name === "TimeoutError"
        ? "upload timed out"
        : "upload cancelled",
    );
  }
}
async function localImage(path: string, signal: AbortSignal) {
  try {
    const info = await Deno.lstat(path);
    if (!info.isFile) throw new Error();
    using file = await Deno.open(path);
    const opened = await file.stat();
    if (!opened.isFile || opened.ino !== info.ino || opened.dev !== info.dev) {
      throw new Error();
    }
    const hash = createHash("sha256");
    const buf = new Uint8Array(1024 * 1024);
    let sizeBytes = 0;
    while (true) {
      signal.throwIfAborted();
      const n = await file.read(buf);
      if (n === null) break;
      sizeBytes += n;
      hash.update(buf.subarray(0, n));
    }
    return { sizeBytes, sha256: hash.digest("hex") };
  } catch {
    checkUpload(signal);
    throw new Error("local image unreadable or not a regular file");
  }
}

export async function uploadImage(
  input: z.infer<typeof UploadImageArgsSchema>,
  ctx: Ctx,
) {
  const { localPath, destPath, sha256, timeoutSec } = UploadImageArgsSchema
    .parse(input);
  const g = {
    ...GlobalArgsSchema.parse(ctx.globalArgs),
    sshTimeoutSec: timeoutSec,
  };
  const start = performance.now();
  const signal = AbortSignal.any([
    ctx.signal,
    AbortSignal.timeout(timeoutSec * 1000),
  ]);
  const local = await localImage(localPath, signal);
  if (local.sha256 !== sha256) throw new Error("local image hash mismatch");
  checkUpload(signal);
  const markerId = crypto.randomUUID().replaceAll("-", "");
  const stage = destPath.slice(0, 2) + "\\swamp-hyperv-upload-" + markerId;
  const data = { destPath, ...local, markerId, timeoutSec };
  const call = async (
    script: string,
    fields: Record<string, unknown>,
    cancel = signal,
  ) => {
    try {
      return oneEnvelope(
        await runPowerShell(g, "", cancel, {
          script: withHostWork(script),
          data: fields,
        }),
        "uploadImage",
      );
    } catch (error) {
      if (
        script === ReserveUpload && error instanceof Error &&
        error.message.includes("host-work-release-failed")
      ) {
        throw new Error(
          "host-work-release-failed; .partial and marker can remain",
        );
      }
      checkUpload(cancel);
      throw error;
    }
  };
  let fileId: string;
  try {
    ({ fileId } = parseRow(
      z.object({ fileId: z.string().regex(/^[A-F0-9]{48}$/) }).strict(),
      await call(ReserveUpload, data),
      "upload reservation",
    ));
  } catch (error) {
    const reason = error instanceof Error
      ? error.message
      : "upload reservation failed";
    throw new Error(reason + "; check staging " + stage);
  }
  let finishing = false;
  try {
    let success = false;
    try {
      signal.throwIfAborted();
      // swamp-quality-ignore deno-command: scp transfers the image over SFTP with fixed options from scpArgs and no shell
      const child = new Deno.Command("scp", {
        args: scpArgs(g, localPath, stage + "\\image.vhdx"),
        signal,
        stdin: "null",
        stdout: "null",
        stderr: "null",
      }).spawn();
      success = (await child.status).success;
    } catch {
      success = false;
    }
    checkUpload(signal);
    if (!success) throw new Error("upload scp failed");
    finishing = true;
    parseRow(
      z.object({ done: z.literal(true) }).strict(),
      await call(FinishUpload, { ...data, fileId }),
      "upload result",
    );
  } catch (error) {
    let cleanup;
    try {
      cleanup = parseRow(
        z.object({
          markerGone: z.boolean(),
          gone: z.boolean(),
          inPlace: z.boolean(),
        }).strict(),
        await call(
          CleanUpload,
          { destPath, fileId, finishing, markerId },
          AbortSignal.timeout(30000),
        ),
        "upload cleanup",
      );
    } catch { /* A failed cleanup check cannot confirm removal. */ }
    if (
      !finishing || !cleanup?.markerGone || !cleanup.gone || !cleanup.inPlace
    ) {
      const reason = error instanceof Error ? error.message : "upload failed";
      const partial = cleanup?.gone ? "gone" : "not confirmed gone";
      const marker = cleanup?.markerGone ? "" : "; marker not confirmed gone";
      const destination = finishing && !cleanup?.inPlace
        ? "; destination not confirmed"
        : "";
      throw new Error(
        `${reason}; partial ${partial}${destination}${marker}; staging ${stage}`,
      );
    }
  }
  const record = UploadSchema.parse({
    destPath,
    ...local,
    elapsedMs: Math.round(performance.now() - start),
    uploadedAt: new Date().toISOString(),
  });
  return [
    await ctx.writeResource(
      "upload",
      await resourceId(targetKey(g), "upload", foldWindowsPath(destPath)),
      record,
    ),
  ];
}

/** The methods of this area. @jpisgeek/hyperv/image and @jpisgeek/hyperv share them. */
export const IMAGE_METHODS = {
  buildWindowsImage: {
    description:
      "Build a generic Windows image from an exact ISO edition. Reuse status: reused, contents not verified. For rebuild, set confirmReplace to outputPath exactly.",
    arguments: BuildImageArgsSchema,
    execute: logged("buildWindowsImage", buildWindowsImage),
  },
  uploadImage: {
    description: "Upload a local VHDX and verify its SHA-256 before rename.",
    arguments: UploadImageArgsSchema,
    execute: logged("uploadImage", uploadImage),
  },
  deleteDisk: {
    description: "Remove one unattached disk after exact confirmation.",
    arguments: DeleteDiskArgsSchema,
    execute: logged("deleteDisk", deleteDisk),
  },
};

/** The records the methods of this area write. */
export const IMAGE_RESOURCES = {
  image: {
    description: "Windows golden image metadata.",
    schema: ImageSchema,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  upload: {
    description: "Verified VHDX upload.",
    schema: UploadSchema,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  diskDelete: {
    description: "Verified removal of one virtual disk.",
    schema: DiskDeleteSchema,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
};

/** Methods of this area that change the host or a guest. */
export const IMAGE_MUTATING_METHODS = [
  "buildWindowsImage",
  "uploadImage",
  "deleteDisk",
] as const;

/**
 * @jpisgeek/hyperv/image: Hyper-V disk images: build a Windows image and delete one disk.
 * The same methods, arguments and guards as in @jpisgeek/hyperv.
 */
export const model = {
  type: "@jpisgeek/hyperv/image",
  version: "2026.12.26.3",
  globalArguments: GlobalArgsSchema,
  checks: hostAnswersChecks(IMAGE_MUTATING_METHODS),
  // Written out so the registry's static upgrade-chain check sees the
  // version; the function is the shared one.
  upgrades: [
    {
      toVersion: "2026.12.26.3",
      description: "Rename user and timeoutSec to sshUser and sshTimeoutSec",
      upgradeAttributes: SSH_ARGUMENTS_UPGRADE.upgradeAttributes,
    },
  ],
  resources: IMAGE_RESOURCES,
  methods: IMAGE_METHODS,
};
