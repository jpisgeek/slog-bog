/**
 * PowerShell parts shared by the Hyper-V types: file identity, case
 * rules, disk chains, drive paths and the resolve-exactly-one-VM guard.
 */
import { z } from "npm:zod@4";
import { oneEnvelope, parseRow } from "./parse.ts";
import { psQuote, PsText } from "./text.ts";
import { GlobalArgsSchema, runPowerShell } from "./transport.ts";

/**
 * PowerShell that resolves a VM name to exactly one machine, or refuses.
 *
 * Hyper-V matches names case-insensitively, so a host can legitimately hold
 * two VMs whose names differ only in case and a confirmed NAME is not a
 * confirmed TARGET. `delete` learned this first and the other verbs did not,
 * which left start, stop and the checkpoint methods acting on whichever match
 * the host picked. Every mutating verb now begins with this, and every one of
 * them then acts on `$vm` -- the resolved object -- rather than passing the
 * name a second time and inviting the host to resolve it again, differently.
 */
export function resolveOneVm(vmName: string): string {
  // Every VM is listed (an error stops the script) and matched with the one
  // ordinal rule; Get-VM -Name with suppressed errors could miss VMs.
  return `$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
${PsText}
$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name ${
    psQuote(vmName)
  } })
if ($hits.Count -ne 1) {
  throw "expected exactly one VM matching the given name, found $($hits.Count)"
}
$vm = $hits[0]`;
}

/**
 * The same exactly-one-VM guard for scripts that read the name from `$Data`
 * (stdin requests). `-eq` compares case-insensitively, so two VMs whose names
 * differ only in case both match and the script refuses. The caller then acts
 * only on `$vm` or its immutable `$vm.Id`, never on the name again.
 */
export const RESOLVE_ONE_VM_FROM_DATA = PsText + String
  .raw`$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name $Data.vmName })
if ($hits.Count -ne 1) {
  throw "expected exactly one VM matching the given name, found $($hits.Count)"
}
$vm = $hits[0]
`;

/**
 * Run a mutation whose effect a separate strict read-back proves, and parse
 * its own reply too: the script must end by emitting the done marker and
 * nothing else. Warnings are silenced because console warnings are written to
 * stdout, where they would corrupt the one-envelope reply; the read-back, not
 * the cmdlet's chatter, decides success.
 */
export async function runMutation(
  g: z.infer<typeof GlobalArgsSchema>,
  ps: string,
  signal: AbortSignal,
  what: string,
  // Over stdin, for a script too long for the Windows command line.
  viaStdin = false,
): Promise<void> {
  const script = `$WarningPreference = 'SilentlyContinue'
${ps}
[pscustomobject]@{ done = $true } | ConvertTo-Json -Compress`;
  const raw = viaStdin
    ? await runPowerShell(g, "", signal, { script, data: {} })
    : await runPowerShell(g, script, signal);
  parseRow(DoneEnvelope, oneEnvelope(raw, what), `${what} reply`);
}

/**
 * Methods whose effect is proven by a separate strict read-back end with this
 * marker, so even their own reply is parsed rather than discarded unread.
 */
export const DoneEnvelope = z.object({ done: z.literal(true) }).strict();

/**
 * The one rule for whether two paths are the same disk: the volume serial and
 * file ID of the file each reaches. Path text is not enough: a junction, a
 * symbolic link, a hard link or a short name reaches one file by another
 * path. The Win32 call is defined in memory (no file written) and opens the
 * file for read-attributes only, with every share mode. Any failure throws,
 * and the caller refuses.
 */
export const FileIdentity = String.raw`
function Get-NativeFile {
  # kernel32 calls for file identity and folder case sensitivity, defined in
  # memory with Reflection.Emit: no file is compiled or written. SetLastError
  # is on, so a failed call's Win32 error can be read.
  $type = 'SwampNativeFile.Native' -as [type]
  if ($type) { return $type }
  $asm = [AppDomain]::CurrentDomain.DefineDynamicAssembly((New-Object Reflection.AssemblyName 'SwampNativeFile'), [Reflection.Emit.AssemblyBuilderAccess]::Run)
  $tb = $asm.DefineDynamicModule('SwampNativeFile').DefineType('SwampNativeFile.Native', 'Public, Class, Sealed')
  $import = [Runtime.InteropServices.DllImportAttribute]
  $fields = [Reflection.FieldInfo[]]@($import.GetField('SetLastError'), $import.GetField('CharSet'), $import.GetField('EntryPoint'))
  foreach ($s in @(
      @('CreateFileW', [IntPtr], @([string], [uint32], [uint32], [IntPtr], [uint32], [uint32], [IntPtr])),
      @('GetFileInformationByHandleEx', [bool], @([IntPtr], [int], [byte[]], [uint32])),
      @('SetFileInformationByHandle', [bool], @([IntPtr], [int], [byte[]], [uint32])),
      @('MoveFileExW', [bool], @([string], [string], [uint32])),
      @('CloseHandle', [bool], @([IntPtr])))) {
    $m = $tb.DefineMethod($s[0], [Reflection.MethodAttributes]'Public, Static, PinvokeImpl', $s[1], [Type[]]$s[2])
    $m.SetCustomAttribute((New-Object Reflection.Emit.CustomAttributeBuilder($import.GetConstructor([Type[]]@([string])), [object[]]@('kernel32.dll'), $fields, [object[]]@($true, [Runtime.InteropServices.CharSet]::Unicode, $s[0]))))
  }
  return $tb.CreateType()
}
function Open-ForAttributes([string]$path) {
  # 0x80 FILE_READ_ATTRIBUTES; 7 share read, write and delete; 3 OPEN_EXISTING;
  # 0x02000000 FILE_FLAG_BACKUP_SEMANTICS (opens folders too). Links and
  # junctions are followed to the file or folder they reach.
  $handle = (Get-NativeFile)::CreateFileW([IO.Path]::GetFullPath($path), 0x80, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($handle.ToInt64() -eq -1 -or $handle -eq [IntPtr]::Zero) { return $null }
  return $handle
}
function Get-FileIdentity([string]$path) {
  # Volume serial and 128-bit file ID of the file a path reaches. Opened for
  # read attributes only, with every share mode, so a disk in use can be
  # read. Any failure throws: no identity, no answer.
  $native = Get-NativeFile
  $handle = Open-ForAttributes $path
  if ($null -eq $handle) { throw 'file identity unreadable' }
  try { return Get-HandleIdentity $handle }
  finally { [void]$native::CloseHandle($handle) }
}
function Get-HandleIdentity([IntPtr]$handle) {
  $native = Get-NativeFile
  # 18 FileIdInfo: 8-byte volume serial, then a 16-byte file ID.
  $buffer = New-Object byte[] 24
  if (-not $native::GetFileInformationByHandleEx($handle, 18, $buffer, 24)) { throw 'file identity unreadable' }
  return ([BitConverter]::ToString($buffer) -replace '-', '')
}
`;

/**
 * Whether a folder is case-sensitive (a per-folder Windows feature), read
 * with the same in-memory call. Errors that mean the feature does not exist
 * there read as not case-sensitive; any other failure refuses. Needs
 * FileIdentity's Get-NativeFile and Open-ForAttributes.
 */
export const FolderCase = String.raw`
function Get-CaseVerdict([bool]$ok, [uint32]$flags, [int]$err) {
  # A read: bit 1 (FILE_CS_FLAG_CASE_SENSITIVE_DIR) says case-sensitive. A
  # file system or Windows version without FileCaseSensitiveInfo answers 1
  # (invalid function), 50 (not supported), 87 (invalid parameter) or 124
  # (invalid level): there are no case-sensitive folders there. Any other
  # error is unknown, and unknown refuses.
  if ($ok) { return (($flags -band 1) -ne 0) }
  if (@(1, 50, 87, 124) -contains $err) { return $false }
  throw 'case sensitivity unreadable'
}
function Get-FolderCaseSensitive([string]$folder) {
  $native = Get-NativeFile
  $handle = Open-ForAttributes $folder
  if ($null -eq $handle) { throw 'case sensitivity unreadable' }
  try {
    # 23 FileCaseSensitiveInfo: one 4-byte Flags field.
    $buffer = New-Object byte[] 4
    $ok = $native::GetFileInformationByHandleEx($handle, 23, $buffer, 4)
    $err = if ($ok) { 0 } else { [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
    return (Get-CaseVerdict $ok ([BitConverter]::ToUInt32($buffer, 0)) $err)
  } finally { [void]$native::CloseHandle($handle) }
}
`;

/**
 * The one rule for paths this model takes, stores or compares: refuse a path
 * under a case-sensitive folder at any existing level up to the drive root.
 * Windows compares names without case everywhere else, and so do this
 * model's IDs and path checks; in a case-sensitive folder, A and a are two
 * different names, so every later compare would be wrong. A level not yet
 * made inherits from the folder above it, which is checked. A failed read
 * refuses. Needs PathPresence, PsText, FileIdentity and FolderCase.
 */
export const CasePath = String.raw`
function Assert-CaseInsensitivePath([string]$path) {
  $cur = [IO.Path]::GetFullPath($path)
  while ($cur) {
    if ((Test-Present $cur) -and (Get-Item -LiteralPath $cur -Force).PSIsContainer) {
      if (Get-FolderCaseSensitive $cur) { throw 'path is under a case-sensitive folder' }
    }
    $cur = [IO.Path]::GetDirectoryName($cur)
  }
}
`;

/**
 * The one rule for walking a disk chain: the disk, then each parent behind
 * it, as { path, id } with id the file identity. The walk ends only when a
 * disk has no parent: parent and child are never compared as text (a
 * linguistic compare can call two different files equal). A file identity
 * seen twice is a cycle and refuses, as does a chain longer than 32 disks or
 * any read that fails. Errors are fixed texts the callers map.
 */
export const DiskChain = String.raw`
function Get-DiskChain([string]$path) {
  $chain = @()
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  $cur = $path
  while ($true) {
    $id = Get-FileIdentity $cur
    if (-not $seen.Add($id)) { throw 'disk chain is cyclic' }
    $chain += [pscustomobject]@{ path = $cur; id = $id }
    if ($chain.Count -gt 32) { throw 'disk chain too deep' }
    $found = $null
    try { $found = @(Get-VHD -Path $cur -ErrorAction Stop) } catch { throw 'disk chain unreadable' }
    # Exactly one disk with a ParentPath property: an empty answer is not
    # "no parent".
    if ($found.Count -ne 1 -or $null -eq $found[0].PSObject.Properties['ParentPath']) { throw 'disk chain unreadable' }
    $vhd = $found[0]
    if ($vhd.ParentPath -isnot [string]) { throw 'disk chain unreadable' }
    if ([string]::IsNullOrEmpty([string]$vhd.ParentPath)) {
      if (-not (Test-TextIn $vhd.VhdType.ToString() @('Fixed', 'Dynamic'))) { throw 'disk chain unreadable' }
      break
    }
    $cur = [string]$vhd.ParentPath
  }
  ,$chain
}
`;

/**
 * Whether an item exists, without turning a failed read into "absent".
 * Test-Path answers false when it cannot read a path (no access, a broken
 * volume), so a check like "is the disk gone?" or "is a restart pending?"
 * read a failure as the good answer. Test-Present is false only for a real
 * not-found error, and throws on any other.
 */
export const PathPresence = String.raw`
function Test-Present([string]$path) {
  try { $null = Get-Item -LiteralPath $path -Force -ErrorAction Stop; return $true }
  catch [System.Management.Automation.ItemNotFoundException] { return $false }
}
`;

/**
 * The one rule for which disks a VM uses: its current drives and the drives
 * of every checkpoint it has. A disk that only a checkpoint keeps is storage
 * that VM needs to restore the checkpoint. Any enumeration error stops the
 * caller. Empty slots and pass-through disks have no file.
 */
export const DrivePath = String.raw`
function Get-DrivePath($drive) {
  if ($null -eq $drive -or $null -eq $drive.PSObject.Properties['Path']) { throw 'disk chain unreadable' }
  if ($null -eq $drive.Path) { return }
  if ($drive.Path -isnot [string]) { throw 'disk chain unreadable' }
  if ($drive.Path.Length -gt 0) { return $drive.Path }
}
`;
export const VmDrivePaths = DrivePath + String.raw`
function Get-VmDrivePaths($vm) {
  @(
    Get-VMHardDiskDrive -VM $vm -ErrorAction Stop
    foreach ($snapshot in @(Get-VMSnapshot -VM $vm -ErrorAction Stop)) {
      Get-VMHardDiskDrive -VMSnapshot $snapshot -ErrorAction Stop
    }
  ) | ForEach-Object { Get-DrivePath $_ }
}
`;

// This walk uses the same drive rule, depth bound and fail-closed semantics
// as delete.
export const FindAttachedDisk = PathPresence + PsText + VmDrivePaths +
  FileIdentity +
  FolderCase + CasePath + DiskChain + String.raw`
function Find-AttachedDisk([string]$path) {
  # Compared by file identity, not path text (see Get-FileIdentity).
  $target = Get-FileIdentity $path
  foreach ($vm in @(Get-VM -ErrorAction Stop)) {
    foreach ($drivePath in @(Get-VmDrivePaths $vm)) {
      # A pass-through disk has no file: nothing to compare.
      if (-not $drivePath) { continue }
      foreach ($link in (Get-DiskChain $drivePath)) {
        # Identities are fixed hex text: an ordinal compare.
        if (Test-SameText $link.id $target) {
          if (-not $vm.Name) { throw 'disk chain unreadable' }
          return $vm.Name
        }
      }
    }
  }
}
`;
