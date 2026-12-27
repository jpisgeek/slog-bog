import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  model,
  stagingProbe,
  UploadImageArgsSchema,
  UploadSchema,
} from "./image.ts";
import { model as old } from "./hyperv.ts";
import { scpArgs, sshArgs } from "./_lib/transport.ts";

const globalArgs = {
  host: "hv.example",
  sshUser: "admin",
  port: 2222,
  sshTimeoutSec: 60,
};
const args = {
  localPath: "/tmp/cloud image.vhdx",
  destPath: "C:\\VMs\\cloud image.vhdx",
  sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
};

Deno.test("uploadImage validates paths, digest and timeout and changes both types", () => {
  assertEquals(
    UploadImageArgsSchema.parse({
      ...globalArgs,
      ...args,
      timeoutSec: undefined,
    }),
    { ...args, timeoutSec: 1800 },
  );
  for (
    const bad of [
      ...Array.from(
        "&;'$`%",
        (char) => ({ destPath: args.destPath.replace(" ", () => char) }),
      ),
      { localPath: "relative.vhdx" },
      { localPath: "/a.iso" },
      { destPath: "C:\\..\\b.vhdx" },
      { destPath: "C:\\a.iso" },
      { sha256: args.sha256.toUpperCase() },
      { sha256: "0".repeat(63) },
      { timeoutSec: 59 },
      { timeoutSec: 3601 },
    ]
  ) {
    assert(!UploadImageArgsSchema.safeParse({ ...args, ...bad }).success);
  }
  for (const type of [model, old]) {
    assert(
      type.methods.uploadImage.description ===
        model.methods.uploadImage.description,
    );
    assert(
      type.methods.uploadImage.arguments ===
        model.methods.uploadImage.arguments,
    );
    assert(type.checks["host-answers"].appliesTo.includes("uploadImage"));
    assert(type.resources.upload.schema === UploadSchema);
  }
});

Deno.test("scp pins SSH options, host, port and a single Windows path", () => {
  const argv = scpArgs(globalArgs, args.localPath, args.destPath);
  assertEquals(argv, [
    ...sshArgs(globalArgs, "").slice(0, -5),
    "-s",
    "-P",
    "2222",
    "--",
    args.localPath,
    "admin@hv.example:C:/VMs/cloud image.vhdx.partial",
  ]);
  for (
    const host of ["-oProxyCommand=x", "name@other", "host:2222", "host x"]
  ) {
    assertThrows(() =>
      scpArgs({ ...globalArgs, host }, args.localPath, args.destPath)
    );
  }
});

const reserved = { fileId: "F".repeat(48) };
async function exercise(
  replies: unknown[],
  failure?: string,
  source = "abc",
  gone = true,
) {
  const tmp = await Deno.makeTempFile({
    suffix: ".vhdx",
    ...(Deno.build.os === "windows" ? { dir: Deno.cwd() + "/hyperv" } : {}),
  });
  const path = Deno.build.os === "windows"
    ? tmp.slice(2).replaceAll("\\", "/")
    : tmp;
  const real = Deno.Command;
  const timeout = AbortSignal.timeout;
  const deadline = new AbortController();
  const calls: string[] = [];
  const scripts: string[] = [];
  const records: unknown[] = [];
  const controller = new AbortController();
  const silent = () => {};
  class FakeCommand {
    constructor(public cmd: string, public options: Deno.CommandOptions) {}
    spawn() {
      calls.push(this.cmd);
      if (this.cmd === "scp") {
        const id = JSON.parse(scripts[0]).data.markerId;
        assertEquals(
          this.options.args?.at(-1),
          "admin@hv.example:C:/swamp-hyperv-upload-" + id +
            "/image.vhdx.partial",
        );
      }
      const reply = replies.shift();
      if (reply === reserved && replies[0] === "after reservation") {
        replies.shift();
        controller.abort();
      }
      if (
        this.cmd === "scp" &&
        (reply === "cancel" || reply === "cancel during transfer")
      ) controller.abort();
      if (reply === "timeout") {
        deadline.abort(new DOMException("timeout", "TimeoutError"));
      }
      if (this.cmd === "scp" && (reply === "cancel" || reply === "timeout")) {
        throw new Error("PRIVATE");
      }
      if (calls.length === 4) assert(!this.options.signal?.aborted);
      const success = typeof reply === "object";
      return {
        status: Promise.resolve({ success, code: success ? 0 : 1 }),
        stdout: new Blob([JSON.stringify(reply)]).stream(),
        stderr: new Blob([
          "PRIVATE " +
          (String(reply).startsWith("hyperv-host:")
            ? reply
            : "hyperv-upload:" + String(reply)),
        ]).stream(),
        stdin: new WritableStream({
          write(chunk) {
            scripts.push(new TextDecoder().decode(chunk));
          },
        }),
        kill() {},
      };
    }
  }
  try {
    await Deno.writeTextFile(path, source);
    if (source === "link") await Deno.symlink(path, path + ".vhdx");
    AbortSignal.timeout = (ms) =>
      ms === 1800000 ? deadline.signal : timeout.call(AbortSignal, ms);
    Deno.Command = FakeCommand as unknown as typeof Deno.Command;
    const run = () =>
      model.methods.uploadImage.execute(
        UploadImageArgsSchema.parse({
          ...args,
          localPath: source === "link" ? path + ".vhdx" : path,
        }),
        {
          globalArgs,
          signal: controller.signal,
          modelId: "test",
          modelType: model.type,
          logger: { info: silent, warning: silent },
          writeResource(spec, _id, row) {
            assertEquals(spec, "upload");
            records.push(row);
            return Promise.resolve({});
          },
        },
      );
    if (failure) {
      const error = await assertRejects(run, Error, failure);
      assert(!error.message.includes("PRIVATE"));
      if (scripts.length) {
        assertStringIncludes(
          error.message,
          "C:\\swamp-hyperv-upload-" + JSON.parse(scripts[0]).data.markerId,
        );
      }
      assertEquals(records, []);
      if (calls.includes("scp")) {
        assertStringIncludes(
          error.message,
          gone ? "partial gone" : "partial not confirmed gone",
        );
        assertStringIncludes(scripts.at(-1)!, "[IO.File]::Delete($partial)");
      }
    } else {
      await run();
      assertEquals(records.length, 1);
      const row = UploadSchema.parse(records[0]);
      assertEquals({ ...row, elapsedMs: 0, uploadedAt: "" }, {
        destPath: args.destPath,
        sizeBytes: 3,
        sha256: args.sha256,
        elapsedMs: 0,
        uploadedAt: "",
      });
    }
    assertEquals(replies, []);

    return { calls, scripts };
  } finally {
    AbortSignal.timeout = timeout;
    Deno.Command = real;
    if (source === "link") await Deno.remove(path + ".vhdx");
    await Deno.remove(path);
  }
}

Deno.test("a bad hash or symlink stops before the first spawn", async () => {
  assertEquals(
    (await exercise([], "local image hash mismatch", "bad")).calls,
    [],
  );
  assertEquals((await exercise([], "regular file", "link")).calls, []);
});
for (
  const reason of [
    "destination-exists",
    "root-unsafe",
    "root-check-failed",
    "staging-exists",
    "staging-acl",
    "staging-check-failed",
    "staging-contents",
    "partial-exists",
    "partial-create-failed",
    "reparse-path",
    "folder-missing",
    "outside-root",
    "attached",
    "space",
  ]
) {
  Deno.test("upload preflight refuses " + reason, async () => {
    const result = await exercise([reason], "upload-" + reason);
    assertEquals(result.calls, ["ssh"]);
    assertStringIncludes(result.scripts[0], "hyperv-upload:" + reason);
  });
}
Deno.test("upload checks both hashes and moves without overwrite", async () => {
  const { calls, scripts } = await exercise([reserved, {}, { done: true }]);
  assertEquals(calls, ["ssh", "scp", "ssh"]);
  assertStringIncludes(
    scripts[1],
    "Get-FileHash -LiteralPath $partial -Algorithm SHA256",
  );
  const finish = JSON.parse(scripts[1]).script as string;
  const checks = [
    "$item = Get-StageFile 'finish' $Data.fileId",
    "$item.Length.Equals([long]$Data.sizeBytes)",
    "Get-FileHash -LiteralPath $partial",
    "Assert-CaseInsensitivePath $dir",
    "if (Test-Present $dest)",
    "if (-not (Get-NativeFile)::MoveFileExW($partial, $dest, 0))",
    "[Runtime.InteropServices.Marshal]::GetLastWin32Error()",
    'throw "hyperv-upload:rename-failed',
    "Assert-CaseInsensitivePath $dir",
    "Get-FileIdentity $dest",
    "Remove-Stage $null",
    "$key.DeleteValue",
  ];
  let offset = 0;
  for (const check of checks) {
    const at = finish.indexOf(check, offset);
    assert(at >= offset, check);
    offset = at + check.length;
  }
});
for (
  const reason of [
    "folder-missing",
    "staging-contents",
    "staging-acl",
    "staging-check-failed",
    "hash-mismatch",
    "rename-failed",
    "destination-exists",
    "partial-changed",
  ]
) {
  Deno.test("upload cleans up after " + reason, async () => {
    const { calls } = await exercise(
      [reserved, {}, reason, { markerGone: true, gone: true, inPlace: false }],
      "upload-" + reason,
    );
    assertEquals(calls, ["ssh", "scp", "ssh", "ssh"]);
  });
}
Deno.test("scp failure and cancellation report the cleanup result", async () => {
  await exercise([reserved, "failed", {
    markerGone: false,
    gone: true,
    inPlace: false,
  }], "partial gone; marker not confirmed gone");
  const cancelled = await exercise([reserved, "after reservation", {
    markerGone: true,
    gone: true,
    inPlace: false,
  }], "upload cancelled; partial gone");
  assertEquals(cancelled.calls, ["ssh", "ssh"]);
  await exercise(
    [reserved, "failed", { markerGone: false, gone: false, inPlace: false }],
    "partial not confirmed gone; marker not confirmed gone",
    "abc",
    false,
  );
  await exercise(
    [reserved, "timeout", { markerGone: true, gone: true, inPlace: false }],
    "upload timed out",
  );
  await exercise(
    [reserved, "cancel during transfer", {
      markerGone: true,
      gone: true,
      inPlace: false,
    }],
    "upload cancelled",
  );
  await exercise(
    [reserved, "cancel", { markerGone: true, gone: true, inPlace: false }],
    "cancelled",
  );
});

for (const failure of ["lost reply", "timeout"]) {
  Deno.test("upload records a confirmed rename after " + failure, async () => {
    const { calls, scripts } = await exercise([reserved, {}, failure, {
      markerGone: true,
      gone: true,
      inPlace: true,
    }]);
    assertEquals(calls, ["ssh", "scp", "ssh", "ssh"]);
    assertStringIncludes(
      scripts[2],
      "Test-SameText (Get-FileIdentity $dest) $Data.fileId",
    );
    assertStringIncludes(scripts[2], reserved.fileId);
  });
}
Deno.test("a missing partial alone does not confirm a rename", async () => {
  await exercise(
    [reserved, {}, "lost reply", {
      markerGone: true,
      gone: true,
      inPlace: false,
    }],
    "destination not confirmed",
  );
});

Deno.test("upload guidance covers Linux images and manual cleanup", async () => {
  for (const page of ["README.md", "README-vm.md"]) {
    const text = await Deno.readTextFile(new URL(page, import.meta.url));
    assertStringIncludes(
      text.replace(/\s+/g, " "),
      "`uploadImage` in `@jpisgeek/hyperv/image`",
    );
  }
  const image =
    (await Deno.readTextFile(new URL("README-image.md", import.meta.url)))
      .replace(/\s+/g, " ");
  assertStringIncludes(image, "upload-reparse-path");
  assertStringIncludes(image, "A retry uses a new staging folder");
  assertStringIncludes(image, "Delete the empty folder");
});

Deno.test("the scp command has a documented quality exception", async () => {
  const source = await Deno.readTextFile(new URL("image.ts", import.meta.url));
  assert(
    /\/\/ swamp-quality-ignore deno-command: .+\n\s*const child = new Deno\.Command\("scp"/
      .test(source),
  );
});

Deno.test("two reservations use distinct markers and finish or clean only their own", async () => {
  const ids = new Set<string>();
  for (
    const result of [
      await exercise([reserved, {}, { done: true }]),
      await exercise(
        [reserved, "failed", { markerGone: true, gone: true, inPlace: false }],
        "scp failed",
      ),
    ]
  ) {
    assertEquals(result.calls, ["ssh", "scp", "ssh"]);
    const [reserve, end] = result.scripts.map((s) => JSON.parse(s));
    assertStringIncludes(
      reserve.script,
      String.raw`$stage = $driveRoot + 'swamp-hyperv-upload-' + $Data.markerId`,
    );
    assertStringIncludes(
      reserve.script,
      String.raw`$partial = $stage + '\image.vhdx.partial'`,
    );
    assert(!("stage" in reserve.data));
    const order = [
      "AvailableFreeSpace",
      "Assert-UploadRoot ([IO.Directory]",
      "if (Test-Present $stage) { throw",
      "[IO.Directory]::CreateDirectory",
      "Get-StageFile 'reserve'",
      "$verified = $true",
      "$fileAcl = New-UploadSecurity $false",
      "[IO.FileOptions]::None, $fileAcl",
      "$key.SetValue($Data.markerId",
      "@{ fileId = $fileId } | ConvertTo-Json",
      "if ($verified)",
      "Remove-Stage $fileId",
      "if ($markerStarted)",
      "$key.DeleteValue",
    ];
    let index = -1;
    for (const line of order) {
      const next = reserve.script.indexOf(line, index + 1);
      assert(next > index, line);
      index = next;
    }
    assert(
      reserve.script.includes(
        "[DateTime]::UtcNow.AddSeconds([int]$Data.timeoutSec + 120)",
      ),
    );
    assertEquals(reserve.data.timeoutSec, 1800);
    assertEquals(end.data.markerId, reserve.data.markerId);
    ids.add(end.data.markerId);
    const remove = end.script.indexOf(
      "$key.DeleteValue($Data.markerId, $false)",
    );
    if (end.script.includes("$markerGone = $false")) {
      const gone = end.script.indexOf("Remove-Stage $Data.fileId");
      const guard = end.script.indexOf("$gone = $true");
      assert(gone > 0 && guard > gone && remove > guard);
    }
    assert(
      remove > 0 &&
        remove > end.script.indexOf("MoveFileExW($partial, $dest, 0)"),
    );
  }
  assertEquals(ids.size, 2);
});

Deno.test("reservation reads and discards only the creating handle before retry", async () => {
  const failed = await exercise(
    ["file identity unreadable"],
    "disk-identity-unreadable",
  );
  assertEquals(failed.calls, ["ssh"]);
  const script = JSON.parse(failed.scripts[0]).script as string;
  const start = script.indexOf("$rights =");
  const marker = script.indexOf("$key = ", start);
  assert(start > 0 && marker > start);
  const reserve = script.slice(start, marker);
  for (
    const line of [
      "[Security.AccessControl.FileSystemRights]'Read, Write, Delete'",
      "[IO.FileMode]::CreateNew, $rights",
      "$handle = $file.SafeFileHandle.DangerousGetHandle()",
      "$fileId = Get-HandleIdentity $handle",
      "SetFileInformationByHandle($handle, 4, [byte[]]@(1), 1)",
      "if (-not $removed) { throw 'hyperv-upload:partial-can-remain-remove-by-hand' }",
      "$file.Dispose()",
    ]
  ) assertStringIncludes(reserve, line);
  assert(!/Remove-Item|::Delete|Get-FileIdentity /.test(reserve));
  assertStringIncludes(
    script.slice(marker),
    "Remove-Stage $fileId",
  );
  assertEquals((await exercise([reserved, {}, { done: true }])).calls, [
    "ssh",
    "scp",
    "ssh",
  ]);
});

Deno.test("reservation reports unconfirmed removal and release without starting scp", async () => {
  assertEquals((await exercise([{}], "upload reservation")).calls, ["ssh"]);
  for (
    const [reply, message] of [
      [
        "partial-can-remain-remove-by-hand",
        "upload-partial-can-remain-remove-by-hand",
      ],
      [
        "hyperv-host:work-release-failed",
        "host-work-release-failed; .partial and marker can remain",
      ],
    ]
  ) assertEquals((await exercise([reply], message)).calls, ["ssh"]);
});

Deno.test({
  name:
    "PowerShell: failed identity schedules deletion only on the creating handle and permits retry",
  ignore: Deno.build.os !== "windows" && Deno.env.get("TEST_PWSH") !== "1",
  fn: async () => {
    const { scripts } = await exercise([reserved, {}, { done: true }]);
    const script = JSON.parse(scripts[0]).script as string;
    const body = script.slice(
      script.indexOf("$handle = [IntPtr]::Zero\ntry {\n  $handle = $file"),
      script.indexOf("  $key = ", script.indexOf("$rights =")),
    );
    assertStringIncludes(body, "SetFileInformationByHandle");
    const test = `
$ErrorActionPreference = 'Stop'
class FakeNative {
  static [bool] $allow
  static [bool] $pending
  static [bool] SetFileInformationByHandle([IntPtr]$h,[int]$kind,[byte[]]$b,[int]$len) {
    if ($h.ToInt64() -ne 42 -or $kind -ne 4 -or $b[0] -ne 1 -or $len -ne 1) { throw 'wrong handle or disposition' }
    [FakeNative]::pending = [FakeNative]::allow
    return [FakeNative]::pending
  }
}
function Get-NativeFile { return [FakeNative] }
function Get-HandleIdentity($h) {
  if ($fail) { throw 'read failed' }
  return 'F' * 48
}
function Reserve {
  if ($script:exists) { throw 'already exists' }
  $script:exists = $true
  $safe = [pscustomobject]@{}
  $safe | Add-Member ScriptMethod DangerousGetHandle { [IntPtr]42 }
  $file = [pscustomobject]@{SafeFileHandle=$safe}
  $file | Add-Member ScriptMethod Dispose {
    if ([FakeNative]::pending) { $script:exists = $false }
    [FakeNative]::pending = $false
  }
  ${body}
  return $fileId
}
$fail = $true
[FakeNative]::allow = $true
try { Reserve; throw 'unexpected success' } catch { if ($_.Exception.Message -ne 'file identity unreadable') { throw } }
$fail = $false
if ((Reserve) -ne ('F' * 48)) { throw 'retry failed' }
$script:exists = $false
$fail = $true
[FakeNative]::allow = $false
try { Reserve; throw 'unexpected success' } catch { if ($_.Exception.Message -ne 'hyperv-upload:partial-can-remain-remove-by-hand') { throw } }
if (-not $script:exists) { throw 'unexpected removal' }
`;
    const result = await new Deno.Command(
      Deno.build.os === "windows" ? "powershell.exe" : "pwsh",
      { args: ["-NoProfile", "-NonInteractive", "-Command", test] },
    ).output();
    assert(result.success, new TextDecoder().decode(result.stderr));
  },
});

Deno.test("cleanup removes the marker before inspecting a renamed destination", async () => {
  const { scripts } = await exercise([reserved, {}, "folder-missing", {
    markerGone: true,
    gone: true,
    inPlace: false,
  }], "upload-folder-missing; partial gone; destination not confirmed");
  const cleanup = JSON.parse(scripts[2]).script as string;
  const remove = cleanup.indexOf("Remove-Stage $Data.fileId");
  const marker = cleanup.indexOf("$key.DeleteValue");
  assert(remove > 0 && marker > remove && cleanup.indexOf("$dir =") > marker);
  assertStringIncludes(cleanup, "[IO.Directory]::Delete($stage, $false)");
  assert(!cleanup.includes("-Recurse"));
});

Deno.test({
  name:
    "Windows PowerShell: root and staging ACLs, reserve, finish and independent cleanup",
  ignore: Deno.build.os !== "windows",
  fn: async () => {
    const result = await exercise([reserved, {}, "folder-missing", {
      markerGone: true,
      gone: true,
      inPlace: false,
    }], "upload-folder-missing");
    const [reserve, finish, cleanup] = result.scripts.map((value) =>
      String(JSON.parse(value).script)
    );
    function part(script: string, start: string, end: string) {
      const i = script.indexOf(start);
      const j = script.indexOf(end, i);
      assert(i >= 0 && j > i);
      return script.slice(i, j);
    }
    // Use actual temp files. Substitute the ACL read-back after testing the
    // descriptors, so this test needs no elevation, registry or Hyper-V.
    const test = String.raw`
$ErrorActionPreference = 'Stop'
${
      part(
        reserve.slice(reserve.lastIndexOf("function Test-Present")),
        "function Test-Present",
        "function Get-DrivePath",
      )
    }
${part(reserve, "$admins =", "$dest =")}
function Refuses($code, $body) {
  try { & $body; throw "expected $code" }
  catch { if ($_.Exception.Message -ne "hyperv-upload:$code") { throw } }
}
function Root($sddl) {
  $raw = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
  $raw | Add-Member ScriptMethod GetSecurityDescriptorBinaryForm {
    $bytes = [byte[]]::new($this.BinaryLength)
    $this.GetBinaryForm($bytes,0)
    return ,$bytes
  }
  Assert-UploadRoot $raw
}
Root 'O:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200ad;;;BU)(A;OICIIO;GA;;;BU)'
Refuses 'root-unsafe' { Root 'O:BUD:(A;;FR;;;BU)' }
Refuses 'root-unsafe' { Root 'O:BA' }
foreach ($mask in @('0x40','WD','WO','FA','GA')) {
  Refuses 'root-unsafe' { Root "O:SYD:(A;;$mask;;;BU)" }
}
$acl = New-UploadSecurity $true
Assert-StageAcl $acl
$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
Refuses 'staging-acl' { Assert-StageAcl $acl }
$acl.SetOwner($admins)
$acl.SetAccessRuleProtection($false,$false)
Refuses 'staging-acl' { Assert-StageAcl $acl }
$fileAcl = New-UploadSecurity $false
if (-not $fileAcl.AreAccessRulesProtected -or $fileAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $admins.Value) { throw 'file security' }
$rules = @($fileAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
if ($rules.Count -ne 2) { throw 'file rule count' }
foreach ($rule in $rules) {
  if ($rule.IdentityReference.Value -notin $owners -or $rule.InheritanceFlags -ne 0 -or $rule.FileSystemRights -ne 'FullControl') { throw 'file rule' }
}
function Assert-StageAcl($acl) {}
function Get-FileIdentity($path) { if ($path -eq $dest) { return 'different' }; return 'reserved' }
class FakeMove {
  static [bool] $ok
  static [bool] MoveFileExW([string]$src,[string]$dst,[uint32]$flags) {
    if ($flags) { throw 'unexpected flags' }
    if ([FakeMove]::ok) { [IO.File]::Move($src,$dst) }
    return [FakeMove]::ok
  }
}
function Get-NativeFile { return [FakeMove] }
function Get-VMHost { return @{VirtualMachinePath=$base} }
function Get-VM {}
function Assert-CaseInsensitivePath {}
function Finish {
${part(finish, "$item = Get-StageFile", "Remove-Stage $null")}
}
function Cleanup {
${part(cleanup, "$markerGone = $false", "$key = [Microsoft.Win32.Registry]")}
  $script:marker = $false
${part(cleanup, "  $markerGone = $true", "$hostWorkDone = $true")}
}
$base = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$stage = Join-Path $base 'stage'
$partial = Join-Path $stage 'image.vhdx.partial'
$dest = Join-Path $base 'image.vhdx'
$Data = @{destPath=$dest;fileId='reserved';sizeBytes=3;sha256='${args.sha256}';finishing=$true}
[void][IO.Directory]::CreateDirectory($base)
try {
  Remove-Stage 'reserved'
  [void][IO.Directory]::CreateDirectory($stage)
  Refuses 'staging-exists' {
${part(reserve, "if (Test-Present $stage) { throw", "$verified = $false")}
  }
  Get-StageFile 'reserve' $null
  Refuses 'staging-contents' { Finish }
  Remove-Stage 'reserved'
  [void][IO.Directory]::CreateDirectory($stage)
  # Use the real constructor with the caller's owner in this unelevated fixture.
  $fileAcl = [Security.AccessControl.FileSecurity]::new()
  $fileAcl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
  $fileAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','Allow'))
${part(reserve, "$rights =", "$handle = [IntPtr]::Zero")}
  $file.Dispose()
  Refuses 'hash-mismatch' { Finish }
  [IO.File]::WriteAllText($partial,'bad')
  Refuses 'hash-mismatch' { Finish }
  [IO.File]::WriteAllText($partial,'abc')
  Refuses 'staging-contents' { Get-StageFile 'reserve' $null }
  Refuses 'partial-changed' { Remove-Stage 'wrong' }
  $extra = Join-Path $stage 'unexpected'
  [void][IO.Directory]::CreateDirectory($extra)
  Refuses 'staging-contents' { Finish }
  Refuses 'staging-contents' { Remove-Stage 'reserved' }
  [IO.Directory]::Delete($extra)
  $Data.fileId = 'wrong'
  Refuses 'partial-changed' { Finish }
  $Data.fileId = 'reserved'
  Refuses 'rename-failed' { Finish }
  [FakeMove]::ok = $true
  Refuses 'partial-changed' { Finish }
  [IO.File]::Move($dest,$partial)
  $old = Join-Path $base 'old'
  [void][IO.Directory]::CreateDirectory($old)
  $Data.destPath = Join-Path $old 'image.vhdx'
  [IO.Directory]::Move($old,(Join-Path $base 'new'))
  foreach ($attempt in 1,2) {
    $script:marker = $true
    $reply = Cleanup | ConvertFrom-Json
    if ($script:marker -or -not $reply.markerGone -or -not $reply.gone -or $reply.inPlace -or (Test-Present $stage)) { throw 'cleanup failed' }
  }
} finally {
  [IO.File]::Delete($partial)
  [IO.File]::Delete($dest)
  foreach ($name in @('stage\unexpected','stage','old','new')) {
    $path = Join-Path $base $name
    if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path) }
  }
  [IO.Directory]::Delete($base)
}
`;
    const run = await new Deno.Command("powershell.exe", {
      args: ["-NoProfile", "-NonInteractive", "-Command", test],
    }).output();
    assert(run.success, new TextDecoder().decode(run.stderr));
  },
});

Deno.test("PS 5.1 probe parses all host scripts without running them", async () => {
  const probe = stagingProbe();
  const result = await exercise([reserved, {}, "folder-missing", {
    markerGone: true,
    gone: true,
    inPlace: false,
  }], "upload-folder-missing");
  const rows = probe.split("\n").filter((line) =>
    line.startsWith("Test-Parse ")
  );
  assertEquals(rows.length, 3);
  for (const [index, row] of rows.entries()) {
    const request = JSON.parse(
      row.slice(row.indexOf("'{") + 1, -1).replaceAll("''", "'"),
    );
    assertEquals(request.script, JSON.parse(result.scripts[index]).script);
  }
  const reserve = JSON.parse(result.scripts[0]).script;
  assertStringIncludes(
    reserve,
    "$code.Equals(0x80070050) -or $code.Equals(0x800700B7)",
  );
  assert(!reserve.includes("HResult -band 65535"));
  for (const reason of ["root-unsafe", "staging-acl"]) {
    assertStringIncludes(
      reserve,
      `if (Test-SameText $_.Exception.Message 'hyperv-upload:${reason}') { throw }`,
    );
  }
  const checks = probe.slice(probe.indexOf("function Test-Read"));
  assertStringIncludes(
    checks,
    "[int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly",
  );
  assertStringIncludes(
    checks,
    "[int]$raw.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclPresent",
  );
  for (const name of ["root", "folder", "reparse", "identity"]) {
    assertStringIncludes(checks, "Test-Read " + name + " {");
  }
  assert(
    !/Remove-Stage|CreateDirectory|::MoveFileExW|Enter-HostWork|::Delete\(/
      .test(checks),
  );
});
