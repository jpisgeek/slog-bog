/**
 * Hyper-V disk images: build a Windows image and delete one disk.
 */
import { z } from "npm:zod@4";
import { oneEnvelope, parseRow } from "./_lib/parse.ts";
import { FindAttachedDisk } from "./_lib/ps.ts";
import {
  DeleteDiskPath,
  foldWindowsPath,
  RemoteText,
  resourceId,
  SafeName,
  targetKey,
  VhdxPath,
  WindowsPath,
} from "./_lib/text.ts";
import type { Ctx } from "./_lib/transport.ts";
import { GlobalArgsSchema, runPowerShell } from "./_lib/transport.ts";
import { hostAnswersChecks, logged } from "./_lib/records.ts";
import { withHostWork } from "./_lib/host_state.ts";

/** Arguments for building a generic Windows disk. */
export const BuildImageArgsSchema = z.object({
  isoPath: WindowsPath.refine((path) => /\.iso$/i.test(path)),
  edition: RemoteText(128).refine((edition) => edition.length > 0),
  outputPath: VhdxPath,
  sizeGb: z.number().int().min(32).max(2048).default(64),
  rebuild: z.boolean().default(false),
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
export const ImageSchema = z.object(ImageFields).strict();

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
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'disk is missing' }
Assert-CaseInsensitivePath $path
$disk = Get-VHD -Path $path
if ($disk.Attached -or (Find-AttachedDisk $path)) { throw 'disk is attached' }
if ($disk.VhdType -ne 'Differencing' -and -not $Data.allowBaseDisk) { throw 'base disk refused' }
if ((Get-VHD -Path $path).Attached -or (Find-AttachedDisk $path)) { throw 'disk is attached' }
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
  const args = BuildImageArgsSchema.parse(input);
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
    $prior | ConvertTo-Json -Compress
    return
  }
  throw 'existing image does not match the request'
}
if ($exists) {
  $owner = Find-AttachedDisk $output
  if ($owner) { @{ owner = $owner } | ConvertTo-Json -Compress; return }
  if ((Get-VHD -Path $output).Attached) { throw 'image is attached' }
}
$mountedIso = $false
$mountedVhd = $false
$created = $false
$complete = $false
$stage = 'mount-iso'
try {
  try {
    $image = Get-DiskImage -ImagePath $iso.FullName
    if (-not $image.Attached) {
      $image = Mount-DiskImage -ImagePath $iso.FullName -PassThru
      $mountedIso = $true
    }
    $stage = 'resolve-media'
    $volume = $image | Get-Volume
    if (-not $volume.DriveLetter) { throw 'ISO has no drive letter' }
    $source = Join-Path ($volume.DriveLetter + ':\') 'sources\install.wim'
    if (-not (Test-Path -LiteralPath $source)) {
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
    if ($exists) {
      if ((Find-AttachedDisk $output) -or (Get-VHD -Path $output).Attached) { throw 'image is attached' }
      Remove-Item -LiteralPath $output
    }
    $stage = 'create-vhd'
    New-VHD -Path $output -Dynamic -SizeBytes ($Data.sizeGb * 1GB) | Out-Null
    $created = $true
    $stage = 'mount-vhd'
    $vhd = Mount-VHD -Path $output -PassThru
    $mountedVhd = $true
    $number = $vhd.DiskNumber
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
      if ($mountedVhd) { Dismount-VHD -Path $output }
    } finally {
      if ($mountedIso) { Dismount-DiskImage -ImagePath $iso.FullName | Out-Null }
    }
  }
  $complete = $true
} catch {
  throw ('win-image-stage:' + $stage)
} finally {
  if ($created -and -not $complete) { Remove-Item -LiteralPath $output }
}
$record | ConvertTo-Json -Compress
`,
    ),
  };
  const raw = await runPowerShell(g, "", ctx.signal, request);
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

/** The methods of this area. @jpisgeek/hyperv/image and @jpisgeek/hyperv share them. */
export const IMAGE_METHODS = {
  buildWindowsImage: {
    description: "Build a generic Windows image from an exact ISO edition.",
    arguments: BuildImageArgsSchema,
    execute: logged("buildWindowsImage", buildWindowsImage),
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
  "deleteDisk",
] as const;

/**
 * @jpisgeek/hyperv/image: Hyper-V disk images: build a Windows image and delete one disk.
 * The same methods, arguments and guards as in @jpisgeek/hyperv.
 */
export const model = {
  type: "@jpisgeek/hyperv/image",
  version: "2026.12.26.2",
  globalArguments: GlobalArgsSchema,
  checks: hostAnswersChecks(IMAGE_MUTATING_METHODS),
  upgrades: [],
  resources: IMAGE_RESOURCES,
  methods: IMAGE_METHODS,
};
