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
  classifyRemote,
  DELETE_REFUSALS,
  DeleteArgsSchema,
  DiskDeleteSchema,
  encodeCommand,
  FileIdentity,
  MAX_ARGV_COMMAND,
  renderDeleteScript,
  runPowerShell,
  sshArgs,
} from "./hyperv.ts";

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
  // The check sits between reading the parent and stepping onto it.
  const walk = withDisks.slice(
    withDisks.indexOf("$disks = @()"),
    withDisks.indexOf("function Get-OtherDiskSet"),
  );
  const read = walk.indexOf(".ParentPath");
  const check = walk.indexOf("Test-OwnParent $cur $next");
  const step = walk.indexOf("$cur = $next");
  assert(
    read < check && check < step,
    "parent must be judged before it is walked",
  );
  assertStringIncludes(
    walk,
    "if (-not $allowBase -and -not (Test-OwnParent $cur $next))",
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
    "if ([System.IO.Path]::GetExtension($child) -ne '.avhdx') { return $false }",
  );
  assertStringIncludes(fn, "GetDirectoryName((Normalise-Path $child))");
  assertStringIncludes(fn, "GetDirectoryName((Normalise-Path $parent))");
  assertStringIncludes(fn, "[StringComparison]::OrdinalIgnoreCase");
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
  const callers = [...withDisks.matchAll(/Get-FileIdentity \$/g)].length;
  assertEquals(callers, 1, "only Get-DiskIdentity calls Get-FileIdentity");
  assertStringIncludes(
    withDisks,
    'try { return Get-FileIdentity $p } catch { throw "hyperv-delete:disk-identity-unreadable" }',
  );
  for (const full of [withDisks, withoutDisks]) {
    const script = full.replace(FileIdentity.trim(), "");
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
      "if ($why -like 'expected exactly one VM*') { throw \"hyperv-delete:vm-not-unique\" }",
    );
    assertStringIncludes(script, 'throw "hyperv-delete:pre-check-failed"');
  }
});

Deno.test("everything before Remove-VM is inside the classifying try", () => {
  for (const script of [withDisks, withoutDisks]) {
    const open = script.indexOf("try {\n");
    const close = script.indexOf("} catch {\n  $why");
    const remove = script.indexOf("try { Remove-VM -VM $vm -Force }");
    assert(open >= 0 && open < script.indexOf("Get-VM -Name"));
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
  const src = await Deno.readTextFile(new URL("./hyperv.ts", import.meta.url));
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

const G = { host: "hv.example", user: "admin", port: 22, timeoutSec: 30 };

Deno.test("the deleteDisks script is too long for the Windows command line", () => {
  const remote = sshArgs(G, encodeCommand(withDisks)).at(-1)!;
  assert(remote.length > 8191, "this test documents why delete uses stdin");
});

Deno.test("delete is sent over stdin, with no data", async () => {
  const src = await Deno.readTextFile(new URL("./hyperv.ts", import.meta.url));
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
  assertStringIncludes(other, "[void]$set.Add((Get-DiskIdentity $cur))");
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
    "if ($current.Contains($diskIds[$i])) { $blocked = $true }",
  );
  // The helper opens for read attributes only and writes nothing.
  assertStringIncludes(FileIdentity, "0x80, 7, [IntPtr]::Zero, 3, 0x02000000");
  assertStringIncludes(
    FileIdentity,
    "[Reflection.Emit.AssemblyBuilderAccess]::Run",
  );
  assert(!FileIdentity.includes("Add-Type"));
});
