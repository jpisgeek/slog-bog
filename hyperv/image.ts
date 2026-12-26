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
  RemoteText,
  resourceId,
  SafeName,
  targetKey,
  VhdxPath,
  WindowsPath,
} from "./_lib/text.ts";
import type { Ctx } from "./_lib/transport.ts";
import {
  classifyRemote,
  encodeCommand,
  GlobalArgsSchema,
  runPowerShell,
  scpArgs,
  SSH_ARGUMENTS_UPGRADE,
  sshArgs,
} from "./_lib/transport.ts";
import { hostAnswersChecks, logged } from "./_lib/records.ts";
import { withHostWork } from "./_lib/host_state.ts";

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
    New-VHD -Path $temp -Dynamic -SizeBytes ($Data.sizeGb * 1GB) | Out-Null
    $created = $true
    $stage = 'mount-vhd'
    $vhd = Mount-VHD -Path $temp -PassThru
    $mountedVhd = $true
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
  if ($backup -and [IO.File]::Exists($output)) { [IO.File]::Delete($backup) }
} catch {
  if ($backup -and -not [IO.File]::Exists($output) -and [IO.File]::Exists($backup)) {
    [IO.File]::Move($backup, $output)
  }
  throw ('win-image-stage:' + $stage)
} finally {
  if ($created -and -not $complete -and [IO.File]::Exists($output)) { [IO.File]::Delete($temp) }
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
  timeoutSec: z.number().int().min(60).max(3600).default(1800),
});

export const UploadSchema = z.object({
  destPath: VhdxPath,
  sizeBytes: z.number().int().nonnegative(),
  sha256: Digest,
  elapsedMs: z.number().int().nonnegative(),
  uploadedAt: z.iso.datetime(),
}).strict();

const UploadFolder = FindAttachedDisk + String.raw`
$dest = [IO.Path]::GetFullPath($Data.destPath)
$partial = $dest + '.partial'
$dir = [IO.Path]::GetDirectoryName($dest)
if (-not (Test-Present $dir)) { throw 'hyperv-upload:folder-missing' }
if ((Get-Item -LiteralPath $dir -Force) -isnot [IO.DirectoryInfo]) { throw 'upload path is not a folder' }
Assert-CaseInsensitivePath $dir
$root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath (Get-VMHost).VirtualMachinePath).ProviderPath).TrimEnd('\')
$folder = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $dir).ProviderPath)
$inside = $false
# Compare whole ancestors and refuse junctions and symbolic links.
for ($cur = $folder; $cur; $cur = [IO.Path]::GetDirectoryName($cur)) {
  if ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'hyperv-upload:reparse-path' }
  if (Test-SameName ($cur.TrimEnd('\')) $root) { $inside = $true }
}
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

const ReserveUpload = UploadFolder + UploadChecks + String.raw`
if (Test-Present $partial) { throw 'hyperv-upload:partial-exists' }
$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($folder))
if ($volume.AvailableFreeSpace -lt ([long]$Data.sizeBytes + 1GB)) { throw 'hyperv-upload:space' }
try { $file = [IO.File]::Open($partial, [IO.FileMode]::CreateNew) }
catch {
  # Win32 ERROR_FILE_EXISTS or ERROR_ALREADY_EXISTS.
  $code = $_.Exception.GetBaseException().HResult -band 65535
  if ($code.Equals(80) -or $code.Equals(183)) { throw 'hyperv-upload:partial-exists' }
  throw 'hyperv-upload:partial-create-failed'
}
$file.Dispose()
@{ fileId = Get-FileIdentity $partial } | ConvertTo-Json -Compress
`;

const CheckPartial = String.raw`
$item = Get-Item -LiteralPath $partial -Force
if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    -not (Test-SameText (Get-FileIdentity $partial) $Data.fileId)) { throw 'hyperv-upload:partial-changed' }
`;

const FinishUpload = UploadFolder + UploadChecks + CheckPartial + String.raw`
$hash = Get-FileHash -LiteralPath $partial -Algorithm SHA256
if (-not $item.Length.Equals([long]$Data.sizeBytes) -or -not (Test-SameName $hash.Hash $Data.sha256)) { throw 'hyperv-upload:hash-mismatch' }
try { [IO.File]::Move($partial, $dest) }
catch { throw 'hyperv-upload:rename-failed' }
@{ done = $true } | ConvertTo-Json -Compress
`;

const CleanUpload = UploadFolder + String.raw`
try {
  if (Test-Present $partial) {
` + CheckPartial + String.raw`
    Remove-Item -LiteralPath $partial -Force
  }
} catch {
  # Finish can rename the partial between the existence check and removal.
  if (-not $Data.finishing -or (Test-Present $partial)) { throw }
}
$gone = -not (Test-Present $partial)
$inPlace = $false
# A successful rename keeps the reserved file identity.
if ($Data.finishing -and $gone -and (Test-Present $dest)) {
  $target = Get-Item -LiteralPath $dest -Force
  $inPlace = -not ($target.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
    (Test-SameText (Get-FileIdentity $dest) $Data.fileId)
}
@{ gone = $gone; inPlace = $inPlace } | ConvertTo-Json -Compress
`;

function checkUpload(signal: AbortSignal) {
  if (signal.aborted) {
    if (signal.reason === "holder") throw new Error("upload holder lost");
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

// A normal disconnect gives ReadToEnd EOF and runs Exit-HostWork. If
// Windows kills PowerShell first, the slot stays taken until the last
// handle closes. Other work then ends before restartHost can proceed.
export const HoldUpload = `$ErrorActionPreference = 'Stop'
$out = [Console]::OpenStandardOutput()
try {
` + withHostWork(`$out.WriteByte(1)
$out.Flush()
$null = [Console]::In.ReadToEnd()`) + `
} catch {
  if ($_.Exception.Message.Equals('hyperv-host:work-full')) { $out.WriteByte(2) }
  elseif ($_.Exception.Message.Equals('hyperv-host:restart-running')) { $out.WriteByte(3) }
  exit 1
}`;

async function withUploadSlot(
  g: z.infer<typeof GlobalArgsSchema>,
  cancel: AbortSignal,
  transfer: (signal: AbortSignal, lost: AbortSignal) => Promise<void>,
) {
  checkUpload(cancel);
  const lost = new AbortController();
  const signal = AbortSignal.any([cancel, lost.signal]);
  // swamp-quality-ignore deno-command: fixed encoded holder over the same pinned SSH connection options
  const child = new Deno.Command("ssh", {
    args: sshArgs(g, encodeCommand(HoldUpload)),
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  // Drain stderr throughout the transfer. Keep only a bounded prefix for classification.
  let diagnostic = "";
  const drained = child.stderr.pipeThrough(new TextDecoderStream()).pipeTo(
    new WritableStream<string>({
      write(chunk) {
        diagnostic += chunk.slice(0, 8192 - diagnostic.length);
      },
    }),
  ).catch(() => {});
  const ended = child.status.then(() => lost.abort("holder"));
  const reader = child.stdout.getReader();
  const stopWaiting = () => {
    void reader.cancel().catch(() => {});
  };
  cancel.addEventListener("abort", stopWaiting, { once: true });
  try {
    const { value } = await reader.read().catch(() => ({ value: undefined }));
    cancel.removeEventListener("abort", stopWaiting);
    checkUpload(cancel);
    if (value?.length === 1 && value[0] === 2) {
      throw new Error("host-work-full");
    }
    if (value?.length === 1 && value[0] === 3) {
      throw new Error("host-restart-running");
    }
    if (value?.length === 1 && value[0] === 1 && !lost.signal.aborted) {
      await transfer(signal, lost.signal);
      checkUpload(lost.signal);
      return;
    }
  } finally {
    cancel.removeEventListener("abort", stopWaiting);
    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch { /* already ended */ }
    }, 5000);
    try {
      await child.stdin.close().catch(() => {});
      await ended;
      await reader.cancel().catch(() => {});
    } finally {
      clearTimeout(timer);
    }
  }
  await drained;
  const code = classifyRemote(diagnostic);
  throw new Error(
    code === "unclassified" || code === "no-stderr"
      ? "upload holder failed"
      : code,
  );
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
  const data = { destPath, ...local };
  await withUploadSlot(g, signal, async (active, lost) => {
    const call = async (
      script: string,
      fields: Record<string, unknown>,
      cancel = active,
    ) => {
      try {
        return oneEnvelope(
          await runPowerShell(g, "", cancel, { script, data: fields }),
          "uploadImage",
        );
      } catch (error) {
        checkUpload(cancel);
        throw error;
      }
    };
    const { fileId } = parseRow(
      z.object({ fileId: z.string().regex(/^[A-F0-9]{48}$/) }).strict(),
      await call(ReserveUpload, data),
      "upload reservation",
    );
    let finishing = false;
    try {
      let success = false;
      try {
        active.throwIfAborted();
        // swamp-quality-ignore deno-command: scp transfers the image over SFTP with fixed options from scpArgs and no shell
        const child = new Deno.Command("scp", {
          args: scpArgs(g, localPath, destPath),
          signal: active,
          stdin: "null",
          stdout: "null",
          stderr: "null",
        }).spawn();
        success = (await child.status).success;
      } catch {
        success = false;
      }
      checkUpload(active);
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
        checkUpload(lost);
        cleanup = parseRow(
          z.object({ gone: z.boolean(), inPlace: z.boolean() }).strict(),
          await call(
            CleanUpload,
            { destPath, fileId, finishing },
            AbortSignal.any([lost, AbortSignal.timeout(30000)]),
          ),
          "upload cleanup",
        );
      } catch { /* A failed cleanup check cannot confirm removal. */ }
      if (!finishing || !cleanup?.gone || !cleanup.inPlace) {
        const reason = error instanceof Error ? error.message : "upload failed";
        const partial = cleanup?.gone ? "gone" : "not confirmed gone";
        const destination = finishing ? "; destination not confirmed" : "";
        throw new Error(`${reason}; partial ${partial}${destination}`);
      }
    }
  });
  const record = UploadSchema.parse({
    ...data,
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
      "Build a generic Windows image from an exact ISO edition. For rebuild, set confirmReplace to outputPath exactly.",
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
