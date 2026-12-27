/**
 * Live findings from a host cleanup on 2026-12-06:
 *
 * 1. `delete` with deleteDisks put a golden base image in the deletion set:
 *    the VM's disk was a differencing child of an image no other VM had
 *    attached, so the shared-disk guard had nothing to protect it with.
 * 2. Every refusal in the delete script reached the operator as
 *    "unclassified", so nobody could tell which guard fired.
 * 3. deleteDisk reported a completed delete of a dynamic base disk as a shape
 *    failure, because Get-VHD reports "no parent" as ParentPath "".
 */
import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import {
  CasePath,
  classifyRemote,
  DELETE_REFUSALS,
  DeleteArgsSchema,
  DiskChain,
  DiskDeleteSchema,
  encodeCommand,
  FileIdentity,
  FolderCase,
  MAX_ARGV_COMMAND,
  renderDeleteScript,
  runPowerShell,
  sshArgs,
  VmDrivePaths,
} from "./hyperv.ts";
import { DrivePath, FindAttachedDisk } from "./_lib/ps.ts";
import { readHypervSource } from "./test_source.ts";
import { unwrapHostWork } from "./_lib/host_state.ts";

const base = {
  vmName: "fixture-win01",
  confirmName: "fixture-win01",
  confirmForcePowerOff: true,
};
const withDisks = renderDeleteScript({ ...base, deleteDisks: true });
const withoutDisks = renderDeleteScript({ ...base, deleteDisks: false });

/** Every literal `throw "..."` in a rendered script, in order. */
function thrown(script: string): string[] {
  return [...script.matchAll(/\bthrow "([^"]*)"/g)].map((m) => m[1]);
}

// --- 1. base images are not this VM's to delete ----------------------------

Deno.test("allowBaseDisk is off by default and reaches the script only when set", () => {
  assertEquals(
    DeleteArgsSchema.parse({ vmName: "a", confirmName: "a" }).allowBaseDisk,
    false,
  );
  assertStringIncludes(withDisks, "$allowBase = $false");
  assertStringIncludes(
    renderDeleteScript({ ...base, deleteDisks: true, allowBaseDisk: true }),
    "$allowBase = $true",
  );
});

Deno.test("a differencing child on an unshared base refuses before anything is touched", () => {
  // The walk refuses at the first parent that is not this VM's own. The
  // refusal must come before the power-off and before Remove-VM, and the
  // base must never be added to $disks first and judged later.
  const refuse = withDisks.indexOf('throw "hyperv-delete:base-disk-in-chain"');
  const stop = withDisks.indexOf("Stop-VM -VM $vm");
  const remove = withDisks.indexOf("Remove-VM -VM $vm");
  assert(refuse > 0, "base-disk refusal missing");
  assert(refuse < stop, "refusal must precede the power-off");
  assert(refuse < remove, "refusal must precede Remove-VM");
  // Each parent is judged before it joins $disks.
  const walk = withDisks.slice(
    withDisks.indexOf("$disks = @()"),
    withDisks.indexOf("function Get-OtherDiskSet"),
  );
  const chain = walk.indexOf("$chain = Get-DeleteChain $attached");
  const check = walk.indexOf(
    "Test-OwnParent $chain[$i - 1].path $chain[$i].path",
  );
  const add = walk.indexOf("$disks += $chain[$i].path");
  assert(
    chain > 0 && chain < check && check < add,
    "parent must be judged before it joins the set",
  );
  assertStringIncludes(
    walk,
    "if ($i -gt 0 -and -not $allowBase -and -not (Test-OwnParent $chain[$i - 1].path $chain[$i].path))",
  );
});

Deno.test("a parent is the VM's own only behind a checkpoint disk in the same folder", () => {
  const fn = withDisks.slice(
    withDisks.indexOf("function Test-OwnParent"),
    withDisks.indexOf("$disks = @()"),
  );
  // A user-made differencing .vhdx points at an image someone chose to share;
  // only Hyper-V's own .avhdx checkpoint disks point at the VM's own disk.
  assertStringIncludes(
    fn,
    "if (-not (Test-SameName ([System.IO.Path]::GetExtension($child)) '.avhdx')) { return $false }",
  );
  assertStringIncludes(fn, "GetDirectoryName((Normalise-Path $child))");
  assertStringIncludes(fn, "GetDirectoryName((Normalise-Path $parent))");
  assertStringIncludes(
    fn,
    "return (Test-SameText (Get-DiskIdentity $childDir) (Get-DiskIdentity $parentDir))",
  );
  // Normalise-Path is defined before the walk that needs it, exactly once.
  assertEquals(withDisks.split("function Normalise-Path").length, 2);
  assert(
    withDisks.indexOf("function Normalise-Path") <
      withDisks.indexOf("function Test-OwnParent"),
  );
});

Deno.test("a refused delete never cuts a running VM's power first", () => {
  for (const code of ["shared-disk", "disk-attached-twice"]) {
    const at = withDisks.indexOf(`throw "hyperv-delete:${code}"`);
    assert(at > 0, code);
    assert(at < withDisks.indexOf("Stop-VM -VM $vm"), code);
  }
});

// --- 2. every refusal names its guard --------------------------------------

Deno.test("every throw in the delete script is a known verdict", () => {
  const allowed = new Set<string>(DELETE_REFUSALS);
  // Get-FileIdentity's own throws are reached only through Get-DiskIdentity,
  // which turns any of them into disk-identity-unreadable.
  assertStringIncludes(withDisks, FileIdentity.trim());
  // Outside the helpers, only Get-DiskIdentity calls Get-FileIdentity, and
  // Get-DiskChain is reached only through Get-DeleteChain, which maps its
  // fixed errors (Get-FileIdentity's included) to verdicts.
  const helpers = [VmDrivePaths, FileIdentity, DiskChain, FolderCase, CasePath];
  const strip = (t: string) =>
    helpers.reduce((acc, h) => acc.replace(h.trim(), ""), t);
  const outside = strip(withDisks);
  // Assert-CaseInsensitivePath is called only inside a try that maps it.
  assertEquals(
    [...outside.matchAll(/Assert-CaseInsensitivePath \$/g)].length,
    1,
  );
  assertStringIncludes(
    outside,
    'throw "hyperv-delete:disk-path-case-sensitive"',
  );
  assertEquals([...outside.matchAll(/Get-FileIdentity \$/g)].length, 1);
  assertEquals([...outside.matchAll(/Get-DiskChain \$/g)].length, 1);
  assertStringIncludes(outside, "try { return ,(Get-DiskChain $p) } catch {");
  assertStringIncludes(
    withDisks,
    'try { return Get-FileIdentity $p } catch { throw "hyperv-delete:disk-identity-unreadable" }',
  );
  for (const full of [withDisks, withoutDisks]) {
    // The host-work wrapper's own refusals are tested with the wrapper.
    const script = strip(unwrapHostWork(full));
    for (const message of thrown(script)) {
      if (message.startsWith("expected exactly one VM")) continue; // mapped below
      const code = message.replace(/^hyperv-delete:/, "");
      assert(
        message.startsWith("hyperv-delete:") && allowed.has(code),
        `unclassified throw: ${message}`,
      );
    }
    // The only other throw is the rethrow of a verdict that is already one.
    assertEquals(
      [...script.matchAll(/\bthrow (?!")/g)].length,
      1,
      "only the verdict rethrow may throw a non-literal",
    );
    assertStringIncludes(
      script,
      "if ($why -match '^hyperv-delete:([a-z-]+)$') { throw $why }",
    );
    assertStringIncludes(
      script,
      "if ($why.StartsWith('expected exactly one VM', [StringComparison]::Ordinal)) { throw \"hyperv-delete:vm-not-unique\" }",
    );
    assertStringIncludes(script, 'throw "hyperv-delete:pre-check-failed"');
  }
});

Deno.test("everything before Remove-VM is inside the classifying try", () => {
  for (const script of [withDisks, withoutDisks]) {
    const open = script.indexOf("try {\n");
    const close = script.indexOf("} catch {\n  $why");
    const remove = script.indexOf("try { Remove-VM -VM $vm -Force }");
    assert(open >= 0 && open < script.indexOf("$hits = @(Get-VM"));
    assert(close > script.indexOf("Stop-VM -VM $vm"));
    assert(close < remove);
    assertStringIncludes(
      script,
      'try { Remove-VM -VM $vm -Force } catch { throw "hyperv-delete:remove-vm-failed" }',
    );
  }
});

Deno.test("every verdict the script can raise is one classifyRemote reports by name", () => {
  const raised = new Set(
    [...thrown(withDisks), ...thrown(withoutDisks)]
      .filter((m) => m.startsWith("hyperv-delete:"))
      .map((m) => m.slice("hyperv-delete:".length)),
  );
  assertEquals([...raised].sort(), [...DELETE_REFUSALS].sort());
  for (const code of DELETE_REFUSALS) {
    // As PowerShell prints it, with host detail around it that must not leak.
    const stderr =
      `hyperv-delete:${code}\r\nAt line:42 char:3\r\n+ throw "hyperv-delete:${code}"\r\n` +
      `    + CategoryInfo : OperationStopped: (C:\\vm\\secret.vhdx:String) []`;
    assertEquals(classifyRemote(stderr), code);
  }
  // A marker with a code outside the list is not trusted as a verdict.
  assertEquals(classifyRemote("hyperv-delete:something-else"), "unclassified");
});

Deno.test("deleteDisk's own refusals are classified", () => {
  assertEquals(classifyRemote("disk is missing"), "disk-missing");
  assertEquals(classifyRemote("disk remains present"), "disk-remains-present");
  assertEquals(classifyRemote("disk chain too deep"), "disk-chain-too-deep");
  assertEquals(classifyRemote("disk chain is cyclic"), "disk-chain-cyclic");
  assertEquals(classifyRemote("base disk refused"), "base-disk-refused");
  assertEquals(classifyRemote("disk is attached"), "disk-attached");
});

// --- 3. a dynamic base disk has ParentPath "" --------------------------------

// Get-VHD on a dynamic base disk, Windows PowerShell 5.1.26100, 2026-12-06,
// `Select-Object VhdFormat,VhdType,ParentPath,Attached | ConvertTo-Json`.
// The path is a stand-in.
const REAL_GET_VHD = JSON.parse(
  '{"VhdFormat":3,"VhdType":3,"ParentPath":"","Attached":false}',
);

Deno.test("a completed delete of a dynamic base disk parses, whichever form the parent takes", () => {
  const path = "C:\\images\\base.vhdx";
  // What the released script sent: ParentPath straight from Get-VHD.
  const raw = {
    path,
    vhdType: "Dynamic",
    parentPath: REAL_GET_VHD.ParentPath,
  };
  assertEquals(raw.parentPath, "");
  assertEquals(DiskDeleteSchema.parse(raw).parentPath, null);
  // What this script sends: null.
  assertEquals(
    DiskDeleteSchema.parse({ ...raw, parentPath: null }).parentPath,
    null,
  );
  // A differencing disk still reports its parent, and a malformed one fails.
  assertEquals(
    DiskDeleteSchema.parse({ ...raw, parentPath: "C:\\images\\gold.vhdx" })
      .parentPath,
    "C:\\images\\gold.vhdx",
  );
  assertEquals(
    DiskDeleteSchema.safeParse({ ...raw, parentPath: " " }).success,
    false,
  );
  assertEquals(
    DiskDeleteSchema.safeParse({ ...raw, parentPath: "..\\x.vhdx" }).success,
    false,
  );
});

Deno.test("deleteDisk's script sends null for an empty ParentPath", async () => {
  const src = await readHypervSource();
  const fn = src.slice(
    src.indexOf("async function deleteDisk("),
    src.indexOf("async function buildWindowsImage("),
  );
  assertStringIncludes(
    fn,
    "parentPath = $(if ($disk.ParentPath) { [string]$disk.ParentPath } else { $null })",
  );
});

// --- 4. the delete script must reach PowerShell at all ----------------------

// Found on the host run: cmd.exe refused the deleteDisks script with "The
// command line is too long." before PowerShell started, in every version. So
// delete now goes over stdin, and runPowerShell refuses a long argument
// command locally instead of letting a host reject it.

const G = { host: "hv.example", sshUser: "admin", port: 22, sshTimeoutSec: 30 };

Deno.test("the deleteDisks script is too long for the Windows command line", () => {
  const remote = sshArgs(G, encodeCommand(withDisks)).at(-1)!;
  assert(remote.length > 8191, "this test documents why delete uses stdin");
});

Deno.test("delete is sent over stdin, with no data", async () => {
  const src = await readHypervSource();
  const fn = src.slice(
    src.indexOf("async function deleteVm("),
    src.indexOf("return [];", src.indexOf("async function deleteVm(")),
  );
  assertStringIncludes(
    fn,
    'await runPowerShell(g, "", ctx.signal, { script: ps, data: {} })',
  );
  assertEquals(fn.includes("runPowerShell(g, ps,"), false);
});

Deno.test("a long argument command is refused before ssh starts", async () => {
  const ps = "#".repeat(MAX_ARGV_COMMAND);
  let message = "";
  try {
    await runPowerShell(G, ps, new AbortController().signal);
  } catch (e) {
    message = e instanceof Error ? e.message : String(e);
  }
  assertStringIncludes(message, "it must be sent over stdin");
  assertEquals(message.includes("hv.example"), false);
});

Deno.test("cmd.exe's refusal is classified", () => {
  assertEquals(
    classifyRemote("The command line is too long.\r\n"),
    "command-line-too-long",
  );
});

Deno.test("disk ownership is compared by file identity, never by path text", () => {
  const other = withDisks.split("function Get-OtherDiskSet {")[1].split(
    "return ,$set",
  )[0];
  assertStringIncludes(
    other,
    "foreach ($link in (Get-DeleteChain $p)) { [void]$set.Add($link.id) }",
  );
  assert(!other.includes("GetFullPath"));
  assertStringIncludes(
    withDisks,
    "$shared = @($disks | Where-Object { $othersDisks.Contains((Get-DiskIdentity $_)) })",
  );
  assertStringIncludes(withDisks, "$n = Get-DiskIdentity $d");
  // Read before Remove-VM, and used by the per-disk check after it.
  const ids = withDisks.indexOf(
    "$diskIds = @($disks | ForEach-Object { Get-DiskIdentity $_ })",
  );
  assert(ids > 0 && ids < withDisks.indexOf("Remove-VM -VM $vm -Force"));
  assertStringIncludes(
    withDisks,
    "if ($current.Contains($now)) { $blocked = $true }",
  );
  // The helper opens for read attributes only and writes nothing.
  assertStringIncludes(FileIdentity, "0x80, 7, [IntPtr]::Zero, 3, 0x02000000");
  assertStringIncludes(
    FileIdentity,
    "[Reflection.Emit.AssemblyBuilderAccess]::Run",
  );
  assert(!FileIdentity.includes("Add-Type"));
});

Deno.test("empty slots emit no file for delete and deleteDisk, unreadable chains refuse", () => {
  for (const script of [withDisks, FindAttachedDisk]) {
    assertStringIncludes(script, DrivePath);
    assertStringIncludes(script, "ForEach-Object { Get-DrivePath $_ }");
    assertStringIncludes(script, "Get-VmDrivePaths $");
    assertStringIncludes(
      script,
      "Get-VHD -Path $cur -ErrorAction Stop) } catch { throw 'disk chain unreadable' }",
    );
  }
  assertStringIncludes(DrivePath, "if ($null -eq $drive.Path) { return }");
  assertStringIncludes(
    DrivePath,
    "if ($drive.Path.Length -gt 0) { return $drive.Path }",
  );
  assertStringIncludes(DrivePath, "$drive.PSObject.Properties['Path']");
  assert(!DrivePath.includes("DiskNumber"));
  assertStringIncludes(
    FindAttachedDisk,
    "foreach ($link in (Get-DiskChain $drivePath))",
  );
  assertStringIncludes(withDisks, "Get-DeleteChain $p");
});

Deno.test("one chain walk: ends only on no parent, refuses cycles, keeps the depth limit", () => {
  // Never a text compare of parent and child.
  assert(!DiskChain.includes("$next -eq $cur"));
  assertStringIncludes(
    DiskChain,
    "if ($vhd.ParentPath -isnot [string]) { throw 'disk chain unreadable' }",
  );
  assertStringIncludes(
    VmDrivePaths,
    "if ($drive.Path -isnot [string]) { throw 'disk chain unreadable' }",
  );
  assertStringIncludes(
    DiskChain,
    "Test-TextIn $vhd.VhdType.ToString() @('Fixed', 'Dynamic')",
  );
  assertStringIncludes(
    DiskChain,
    "if (-not $seen.Add($id)) { throw 'disk chain is cyclic' }",
  );
  assertStringIncludes(DiskChain, "[StringComparer]::Ordinal)");
  assertStringIncludes(
    DiskChain,
    "if ($chain.Count -gt 32) { throw 'disk chain too deep' }",
  );
  assertStringIncludes(DiskChain, "catch { throw 'disk chain unreadable' }");
  // All three walks use it.
  const other = withDisks.split("function Get-OtherDiskSet {")[1];
  assertStringIncludes(other, "Get-DeleteChain $p");
  assertStringIncludes(withDisks, "$chain = Get-DeleteChain $attached");
  for (
    const [text, code] of [
      ["disk chain too deep", "disk-chain-too-deep"],
      ["disk chain is cyclic", "disk-chain-cyclic"],
      ["file identity unreadable", "disk-identity-unreadable"],
    ]
  ) {
    assertStringIncludes(
      withDisks,
      `if (Test-SameText $why '${text}') { throw "hyperv-delete:${code}" }`,
    );
  }
});

Deno.test("each disk is re-read just before removal and refused if it changed", () => {
  const loop = withDisks.split("for ($i = 0; $i -lt $disks.Count; $i++) {")[1];
  const reread = loop.indexOf("$now = Get-DiskIdentity $d");
  const changed = loop.indexOf(
    "if (-not (Test-SameText $now $diskIds[$i])) { $blocked = $true }",
  );
  const other = loop.indexOf(
    "if ($current.Contains($now)) { $blocked = $true }",
  );
  const remove = loop.indexOf(
    "Remove-Item -LiteralPath $d -Force -ErrorAction Stop",
  );
  assert(reread > 0 && reread < changed && changed < other && other < remove);
});

Deno.test("only a present file that passed both checks reaches removal", () => {
  const loop = withDisks.split("for ($i = 0; $i -lt $disks.Count; $i++) {")[1]
    .split("$results += [pscustomobject]")[0];
  // One presence read, inside the try; absence is final.
  assertEquals(loop.split("Test-Present $d").length - 1, 2); // the read, and the verify after removal
  const read = loop.indexOf("if (-not (Test-Present $d)) {");
  const remove = loop.indexOf(
    "Remove-Item -LiteralPath $d -Force -ErrorAction Stop",
  );
  assert(read > 0 && read < remove);
  // Removal only in the branch that is neither blocked nor gone.
  const branch = loop.slice(loop.indexOf("if ($blocked) {"));
  assert(branch.indexOf("} elseif ($gone) {") < branch.indexOf("Remove-Item"));
  assert(branch.indexOf("} else {") < branch.indexOf("Remove-Item"));
});

// --- wave 3: the VM's own folder after delete -------------------------------

Deno.test("delete removes the VM's own folder only when it holds no file", () => {
  for (const full of [withDisks, withoutDisks]) {
    const script = unwrapHostWork(full);
    // Read before Remove-VM, inside the pre-check try.
    const removal = script.indexOf("try { Remove-VM -VM $vm -Force }");
    assert(script.indexOf("$vmFolder = [string]$vm.Path") < removal);
    assert(
      script.indexOf("$hostRoot = [string](Get-VMHost).VirtualMachinePath") <
        removal,
    );
    const tidy = script.slice(script.indexOf("$folder = 'absent'"));
    assert(script.indexOf("$folder = 'absent'") > removal, "after Remove-VM");
    // Only the VM's own folder: named like the VM, the host's VM path not at
    // or below it, no reparse point at or above it. The backslashes reach
    // PowerShell as one each (the script is a template literal).
    assertStringIncludes(
      tidy,
      "$full = [System.IO.Path]::GetFullPath($vmFolder).TrimEnd('\\')",
    );
    assertStringIncludes(
      tidy,
      "$rootFull = [System.IO.Path]::GetFullPath($hostRoot).TrimEnd('\\')",
    );
    assertStringIncludes(
      tidy,
      "if (-not (Test-SameName ([System.IO.Path]::GetFileName($full)) $vmNameNow) -or $rootInside -or $linked) {",
    );
    // Not when the host's VM path is the folder or below it.
    assertStringIncludes(
      tidy,
      "$rootFull.StartsWith($full + '\\', [StringComparison]::OrdinalIgnoreCase)",
    );
    // The folder itself and every folder above it: no reparse point.
    assertStringIncludes(
      tidy,
      "for ($cur = $full; $cur; $cur = [System.IO.Path]::GetDirectoryName($cur)) {",
    );
    assertStringIncludes(tidy, "$folderThere = Test-Present $vmFolder");
    const linkedAt = tidy.indexOf("$linked = $true");
    const enumAt = tidy.indexOf("Get-ChildItem -LiteralPath $full -Recurse");
    assert(linkedAt > 0 && enumAt > 0, "both lines exist");
    assert(
      linkedAt < enumAt,
      "ancestors are checked before the folder is enumerated",
    );
    // No reparse point and no file at any depth.
    assertStringIncludes(tidy, "[IO.FileAttributes]::ReparsePoint");
    assertStringIncludes(tidy, "Where-Object { -not $_.PSIsContainer }");
    // Non-recursive deletes only, deepest first.
    assertStringIncludes(tidy, "Sort-Object -Property Length -Descending");
    assertStringIncludes(tidy, "[IO.Directory]::Delete($d, $false)");
    assertStringIncludes(tidy, "[IO.Directory]::Delete($full, $false)");
    assertEquals(/Remove-Item[^\n]*-Recurse/.test(tidy), false);
    // Past the point of no return nothing throws: one try covers the work.
    assertStringIncludes(tidy, "} catch { $folder = 'remove-failed' }");
    assertEquals(
      /\bthrow\b/.test(tidy.split("[pscustomobject]@{ diskCount")[0]),
      false,
    );
    assertStringIncludes(tidy, "folder = $folder }");
  }
});

// Run only the drive helpers with local stand-ins. No Hyper-V module is needed.
Deno.test({
  name:
    "PowerShell: an empty slot on another VM leaves discovery and disk deletion usable",
  ignore: Deno.build.os !== "windows" && Deno.env.get("TEST_PWSH") !== "1",
  fn: async () => {
    const helper = (source: string, name: string) => {
      const start = source.indexOf("function " + name);
      assert(start >= 0);
      return source.slice(start, source.indexOf("\n}", start) + 2);
    };
    const script = `
$ErrorActionPreference = 'Stop'
${VmDrivePaths}
${DiskChain}
${helper(FindAttachedDisk, "Find-AttachedDisk")}
${helper(withDisks, "Get-OtherDiskSet")}
${helper(withDisks, "Get-DeleteChain")}
function Test-SameText($a,$b) { return $a -ceq $b }
function Get-FileIdentity($path) { return $path }
function Get-VHD { throw 'cannot read disk' }
function Get-VM { [pscustomobject]@{ Id=2; Name='other' } }
function Get-VMSnapshot {}
function Get-VMHardDiskDrive { [pscustomobject]@{ Path=$slot; DiskNumber=$null } }
$vm = [pscustomobject]@{ Id=1 }
try { Get-DrivePath ([pscustomobject]@{}); throw 'accepted absent Path' }
catch { if ($_.Exception.Message -ne 'disk chain unreadable') { throw } }
foreach ($slot in @($null, '')) {
  $disks = @(Get-VMHardDiskDrive -VM (Get-VM) | ForEach-Object { Get-DrivePath $_ })
  if ($disks.Count -or (Get-OtherDiskSet).Count -or (Find-AttachedDisk 'target.vhdx')) { throw 'unexpected file' }
}
foreach ($slot in @('unreadable.vhdx', 0)) {
  foreach ($check in @({ Get-OtherDiskSet }, { Find-AttachedDisk 'target.vhdx' })) {
    try { & $check; throw 'expected refusal' } catch {
      if ($_.Exception.Message -notin @('disk chain unreadable','hyperv-delete:disk-chain-unreadable')) { throw }
    }
  }
}
`;
    const result = await new Deno.Command(
      Deno.build.os === "windows" ? "powershell.exe" : "pwsh",
      {
        args: ["-NoProfile", "-NonInteractive", "-Command", script],
      },
    ).output();
    assert(result.success, new TextDecoder().decode(result.stderr));
  },
});

Deno.test("only a full first error line identifies a running upload", () => {
  const id = "a".repeat(32);
  const marker = "hyperv-upload:running:" + id;
  for (
    const text of [
      "prefix " + marker,
      "error\n" + marker,
      marker + " extra",
      marker + "0",
    ]
  ) {
    assertEquals(classifyRemote(text), "unclassified");
  }
});
