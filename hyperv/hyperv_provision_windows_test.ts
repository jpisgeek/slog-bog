/**
 * Tests for provisionWindows and the 2026.12.04.1 security fixes: the
 * administrator password is never written to the guest disk, host-supplied
 * names stay out of errors, and guest output is not stored by default.
 *
 * Everything here runs without a host. Whether the guest's KVP signal is
 * visible during first boot, and that the fail path leaves no disk behind,
 * are behaviour on a real host and are checked there.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertMatch,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  AdminPassword,
  AUTH_FAILURE_CAP,
  CreateBareVmArgsSchema,
  createVmRequest,
  DONE_MARKER,
  encodeCommand,
  encodeUnattendPassword,
  ExecSchema,
  GlobalArgsSchema,
  GuestExecArgsSchema,
  guestExecRequest,
  invocation,
  KVP_NONCE_NAME,
  LOGON_ATTEMPT_CAP,
  model,
  oneTimePassword,
  passwordForms,
  ProvisionCleanup,
  provisionFailureMessage,
  provisionNonce,
  ProvisionStage,
  ProvisionWindowsArgsSchema,
  provisionWindowsRequest,
  renderSetupComplete,
  RESOLVE_ONE_VM_FROM_DATA,
  SafeName,
  shapeExecRecord,
  VmResultRecord,
} from "./hyperv.ts";
import { readHypervSource } from "./test_source.ts";

const KEY_A =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV1K2ZLpIKGtS1ULVwlvdP1Q2kFqYn9+jfNIHVSzFJd fixture@example.invalid";
const ADMIN_FIXTURE = "Zebra-Plum-42-correct";
const OTP = "Kq7-Vt2_Mx9.Rb4!Hn6#Pz3%Wc8+Ld5=";
const NONCE = "0123456789abcdef0123456789abcdef";
const G = GlobalArgsSchema.parse({
  host: "10.0.0.5",
  sshUser: "Administrator",
});

const ARGS = {
  vmName: "e2e-win01",
  baseImage: "C:\\vm-images\\ws2025-std.vhdx",
  switchName: "lan",
  guest: {
    os: "windows" as const,
    computerName: "E2E-WIN01",
    adminPassword: ADMIN_FIXTURE,
    authorizedKeys: [KEY_A],
  },
};

function b64Utf8(s: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(s)));
}

function secretForms(pw: string): string[] {
  return [
    pw,
    b64Utf8(pw),
    encodeCommand(pw),
    encodeUnattendPassword(pw, "AdministratorPassword"),
    encodeUnattendPassword(pw, "Password"),
  ];
}

function decodeUtf16leB64(b64: string): string {
  const bin = atob(b64);
  let out = "";
  for (let i = 0; i + 1 < bin.length; i += 2) {
    out += String.fromCharCode(
      bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8),
    );
  }
  return out;
}

function argvSurface(argv: string[]): string {
  const remote = argv.at(-1) ?? "";
  const m = remote.match(/-EncodedCommand\s+([A-Za-z0-9+/=]+)\s*$/);
  assert(m, "remote command is not an -EncodedCommand launcher");
  return argv.join("\u0000") + "\u0000" + decodeUtf16leB64(m[1]);
}

function between(src: string, from: string, to: string): string {
  const a = src.indexOf(from);
  const b = src.indexOf(to, a + from.length);
  assert(a >= 0 && b > a, `markers not found in order: ${from} .. ${to}`);
  return src.slice(a, b);
}

// --- createVm no longer takes guest setup ---------------------------------

Deno.test("createVm refuses guest setup instead of silently dropping it", () => {
  const { guest: _g, ...bare } = ARGS;
  assert(CreateBareVmArgsSchema.safeParse(bare).success);
  assertFalse(CreateBareVmArgsSchema.safeParse(ARGS).success);
  assertEquals(model.methods.createVm.arguments, CreateBareVmArgsSchema);
});

Deno.test("provisionWindows requires a guest and bounds its run time", () => {
  const { guest: _g, ...bare } = ARGS;
  assertFalse(ProvisionWindowsArgsSchema.safeParse(bare).success);
  const a = ProvisionWindowsArgsSchema.parse(ARGS);
  assertEquals(a.timeoutSec, 1200);
  assertFalse(
    ProvisionWindowsArgsSchema.safeParse({ ...ARGS, timeoutSec: 299 }).success,
  );
  assertFalse(
    ProvisionWindowsArgsSchema.safeParse({ ...ARGS, timeoutSec: 1801 })
      .success,
  );
});

// --- the caller's password never reaches the disk -------------------------

Deno.test("the answer file carries only the one-time password", () => {
  const req = provisionWindowsRequest(ARGS, OTP, NONCE);
  const data = req.data as Record<string, string>;
  for (const form of secretForms(ADMIN_FIXTURE)) {
    assertFalse(data.unattend.includes(form), "adminPassword in unattend");
    assertFalse(
      data.setupComplete.includes(form),
      "adminPassword in SetupComplete",
    );
  }
  assertStringIncludes(
    data.unattend,
    encodeUnattendPassword(OTP, "AdministratorPassword"),
  );
});

Deno.test("both passwords travel only as data, never in script or argv", () => {
  const req = provisionWindowsRequest(ARGS, OTP, NONCE);
  const data = JSON.stringify(req.data);
  assertStringIncludes(data, ADMIN_FIXTURE);
  assertStringIncludes(data, OTP);
  const surface = argvSurface(invocation(G, req).argv);
  for (const pw of [ADMIN_FIXTURE, OTP]) {
    for (const form of secretForms(pw)) {
      assertFalse(req.script.includes(form), "a secret form in script text");
      assertFalse(surface.includes(form), "a secret form reached argv");
    }
  }
});

Deno.test("secrets reach the guest only through -ArgumentList", () => {
  const { script } = provisionWindowsRequest(ARGS, OTP, NONCE);
  const rotate = between(script, "$stage = 'rotate'", "$stage = 'prove'");
  // Only the SecureString of the new credential crosses to the guest.
  assertStringIncludes(rotate, "@($current.Password)");
  assertStringIncludes(rotate, "param([securestring]$pw)");
  assertStringIncludes(
    rotate,
    "Set-LocalUser -SID $admin[0].SID -Password $pw",
  );
  assertStringIncludes(script, "-ArgumentList $argList");
  // Nothing interpolates a $Data secret into a script block's text.
  assertFalse(/\{[^}]*\$Data\.(otp|adminPassword)[^}]*\}/.test(script));
});

Deno.test("argv does not depend on either password or the nonce", () => {
  const a = invocation(G, provisionWindowsRequest(ARGS, OTP, NONCE)).argv;
  const b = invocation(
    G,
    provisionWindowsRequest(
      { ...ARGS, guest: { ...ARGS.guest, adminPassword: "Quartz-Fennel-77" } },
      "Other-One-Time-Pass-9!",
      "fedcba9876543210fedcba9876543210",
    ),
  ).argv;
  assertEquals(a, b);
});

Deno.test("the one-time password must differ from adminPassword", () => {
  assertThrows(() => provisionWindowsRequest(ARGS, ADMIN_FIXTURE, NONCE));
  assertThrows(() => provisionWindowsRequest(ARGS, "short", NONCE));
  assertThrows(() => provisionWindowsRequest(ARGS, OTP, "not-a-nonce"));
});

Deno.test("oneTimePassword is long, complex, valid and fresh", () => {
  const seen = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const pw = oneTimePassword();
    assertEquals(pw.length, 32);
    assertMatch(pw, /[A-Z]/);
    assertMatch(pw, /[a-z]/);
    assertMatch(pw, /[0-9]/);
    assertMatch(pw, /[-_.!#%+=]/);
    assert(AdminPassword.safeParse(pw).success);
    seen.add(pw);
  }
  assertEquals(seen.size, 200);
});

Deno.test("provisionNonce is 32 hex characters and fresh", () => {
  const a = provisionNonce();
  assertMatch(a, /^[0-9a-f]{32}$/);
  assert(a !== provisionNonce());
});

// --- first-boot signals ---------------------------------------------------

Deno.test("SetupComplete publishes the nonce first and the marker last", () => {
  const ps = renderSetupComplete({ enableSsh: true, authorizedKeys: [KEY_A] }, {
    nonce: NONCE,
  });
  const kvp = ps.indexOf(`-Name '${KVP_NONCE_NAME}' -Value '${NONCE}'`);
  const ssh = ps.indexOf("administrators_authorized_keys");
  const unattend = ps.indexOf("Panther\\unattend.xml");
  const marker = ps.indexOf(DONE_MARKER);
  const self = ps.indexOf("Remove-Item -LiteralPath $PSCommandPath");
  assert(kvp > 0 && kvp < ssh, "KVP signal must come before SSH setup");
  assert(ssh < unattend && unattend < marker && marker < self);
  assertStringIncludes(ps, "Microsoft\\Virtual Machine\\Guest");
  // New-Item -Force on an existing registry key would wipe its values.
  const kvpLines = ps.split("\n").filter((l) => l.includes("$kvp"));
  assertEquals(kvpLines.length, 3);
  assertFalse(kvpLines.some((l) => /New-Item[^\n]*-Force/.test(l)));
  // deno-lint-ignore no-control-regex
  assertMatch(ps, /^[\x09\x0a\x0d\x20-\x7e]*$/);
});

Deno.test("SetupComplete without a run is unchanged and has no signals", () => {
  const ps = renderSetupComplete({ enableSsh: false, authorizedKeys: [] });
  assertFalse(ps.includes(KVP_NONCE_NAME));
  assertFalse(ps.includes(DONE_MARKER));
  assertThrows(() =>
    renderSetupComplete({ enableSsh: false, authorizedKeys: [] }, {
      nonce: "x'; Remove-Item C:\\ #",
    })
  );
});

// --- the host-side sequence -----------------------------------------------

Deno.test("no logon is attempted before the guest's setup signal", () => {
  const { script } = provisionWindowsRequest(ARGS, OTP, NONCE);
  const signal = script.indexOf("GuestExchangeItems");
  const firstLogon = script.indexOf("Invoke-Guest $otp");
  assert(signal > 0 && signal < firstLogon);
  assertStringIncludes(script, "(Test-SameText $itemData $Data.nonce)");
  assertStringIncludes(script, "-ResultClassName Msvm_KvpExchangeComponent");
});

Deno.test("failed one-time logons are capped well below lockout", () => {
  const req = provisionWindowsRequest(ARGS, OTP, NONCE);
  assertEquals((req.data as Record<string, number>).authFailureCap, 3);
  assertEquals(AUTH_FAILURE_CAP, 3);
  const login = between(
    req.script,
    "$stage = 'otp-login'",
    "$stage = 'checkpoint-present'",
  );
  assertStringIncludes(login, "$authFailures -ge $Data.authFailureCap");
  assertStringIncludes(login, "$stage = 'auth-cap'");
});

Deno.test("every failed attempt counts, so the cap holds in any language", () => {
  const req = provisionWindowsRequest(ARGS, OTP, NONCE);
  assertEquals((req.data as Record<string, number>).logonAttemptCap, 5);
  assert(LOGON_ATTEMPT_CAP < 10, "must stay below the usual lockout of 10");
  const login = between(
    req.script,
    "$stage = 'otp-login'",
    "$stage = 'checkpoint-present'",
  );
  // The total counter rises on every non-ok attempt, before any branching
  // on how the error was classified.
  const ok = login.indexOf("if (Test-SameText $attempt.kind 'ok')");
  const count = login.indexOf("$failures++");
  const classify = login.indexOf("if (Test-SameText $attempt.kind 'auth')");
  assert(ok < count && count < classify);
  assertStringIncludes(login, "$failures -ge $Data.logonAttemptCap");
});

Deno.test("passwords are never handed to a cmdlet or function as plain text", async () => {
  const src = await readHypervSource();
  // No method builds a SecureString with a cmdlet: guestExec and
  // provisionWindows both use .NET, which module logging does not record.
  assertFalse(src.includes("ConvertTo-SecureString"));
  // No command or function is invoked with a secret $Data field as an
  // argument; secrets are read only inside .NET constructor calls.
  for (const field of ["otp", "adminPassword", "password"]) {
    const uses = src.match(new RegExp(`.*\\$Data\\.${field}\\b.*`, "g")) ?? [];
    for (const line of uses) {
      assertMatch(
        line,
        new RegExp(
          `\\[Net\\.NetworkCredential\\]::new\\('', \\[string\\]\\$Data\\.${field}\\)`,
        ),
        `secret used outside a .NET constructor: ${line.trim()}`,
      );
    }
  }
});

Deno.test("checkpoints are off and refused before rotation", () => {
  const { script } = provisionWindowsRequest(ARGS, OTP, NONCE);
  assert(
    script.indexOf("-AutomaticCheckpointsEnabled $false") <
      script.indexOf("Start-VM -VM $vm"),
  );
  assert(
    script.indexOf("Get-VMSnapshot -VM $vm") <
      script.indexOf("$stage = 'rotate'"),
  );
});

Deno.test("the rejection proof is exactly one attempt and gates rotated", () => {
  const { script } = provisionWindowsRequest(ARGS, OTP, NONCE);
  const prove = between(script, "$stage = 'prove'", "$rotated = $true");
  assertEquals(prove.split("Invoke-Guest $otp").length - 1, 1);
  assertFalse(/\bwhile\b|\bfor(each)?\b/.test(prove), "no loop in the proof");
  assertStringIncludes(prove, "-not (Test-SameText $probe.kind 'auth')");
  // Rotation is recorded only after the proof, and before setup-complete.
  assert(
    script.indexOf("$rotated = $true") <
      script.indexOf("$stage = 'setup-complete'"),
  );
});

Deno.test("a failure before rotation removes the VM and its disk", () => {
  const { script } = provisionWindowsRequest(ARGS, OTP, NONCE);
  const cleanup = between(script, "} catch {\n  $cleanup = 'none'", "return");
  assertStringIncludes(cleanup, "if (-not $rotated)");
  assertStringIncludes(cleanup, "Stop-VM -VM $vm -TurnOff -Force");
  assertStringIncludes(cleanup, "Remove-VM -Force -VM $vm");
  // Remove-VM leaves disks; the disk is removed explicitly, and "removed" is
  // claimed only when no virtual disk is left in the VM's folder.
  assertStringIncludes(cleanup, "Remove-Item -LiteralPath $diskPath");
  assertStringIncludes(
    cleanup,
    "Remove-NewFolder\n        $cleanup = 'removed'",
  );
});

Deno.test("failure messages are fixed text and name the remedy", () => {
  for (const stage of ProvisionStage.options) {
    for (const cleanup of ProvisionCleanup.options) {
      const pre = provisionFailureMessage(stage, cleanup, false);
      assertFalse(pre.includes(ADMIN_FIXTURE));
      if (cleanup === "turned-off" || cleanup === "left-running") {
        assertStringIncludes(pre, "Delete that VM and its system.vhdx");
      }
      if (cleanup === "removed") {
        assertStringIncludes(pre, "The VM and its disk were removed.");
      }
      if (cleanup === "disk-left") {
        assertStringIncludes(pre, "The VM was removed");
        assertStringIncludes(pre, "system.vhdx");
      }
      const post = provisionFailureMessage(stage, cleanup, true);
      assertStringIncludes(post, "password was rotated");
    }
  }
});

// --- finding 2: host-supplied names stay out of errors ---------------------

Deno.test("every name-taking script resolves exactly one VM, case-insensitively", async () => {
  const src = await readHypervSource();
  // No script hands Hyper-V a name to resolve on its own: -VMName and
  // Get-VM -Name both match case-insensitively and may pick several VMs.
  assertFalse(src.includes("-VMName"), "a script targets a VM by name");
  // No script asks Get-VM -Name: every lookup lists all VMs (an error stops
  // it) and matches with the one ordinal rule, then counts the matches.
  const code = src.split("\n").filter((l) => !/^\s*(#|\/\/|\*)/.test(l));
  assertEquals(
    code.filter((l) => l.includes("Get-VM -Name")).length,
    0,
    "Get-VM -Name in a script",
  );
  assertStringIncludes(
    src,
    "$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name ${\n    psQuote(vmName)\n  } })\nif ($hits.Count -ne 1)",
  );
  // Scripts reading the name from $Data use the shared guard, then the Id.
  assertStringIncludes(
    RESOLVE_ONE_VM_FROM_DATA,
    "Where-Object { Test-SameName $_.Name $Data.vmName }",
  );
  assertStringIncludes(RESOLVE_ONE_VM_FROM_DATA, "if ($hits.Count -ne 1)");
  const exec = guestExecRequest({
    vmName: "e2e-win01",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  }).script;
  assert(exec.startsWith(RESOLVE_ONE_VM_FROM_DATA), "guestExec unguarded");
  assertStringIncludes(exec, "Invoke-Command -VMId $vm.Id -Credential $cred");
  assertMatch(
    src,
    /RESOLVE_ONE_VM_FROM_DATA \+ String\.raw`\$vmId = \$vm\.Id[\s\S]{0,200}\$vm = Get-VM -Id \$vmId/,
    "waitReady unguarded",
  );
  // provisionWindows creates the VM and then acts only on the new object.
  const { script } = provisionWindowsRequest(ARGS, OTP, NONCE);
  assertStringIncludes(
    script,
    "if (@(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name $name }).Count -ne 0)",
  );
  assertFalse(/Invoke-Command -VMName/.test(script));
  // The state probe counts matches too, and refuses more than one.
  assertStringIncludes(
    src,
    "$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name ${name} })\nif ($hits.Count -gt 1)",
  );
});

Deno.test("names refuse the wildcard escape as well as the wildcards", () => {
  for (const bad of ["a`b", "`*", "e2e`-win01", "*", "a?", "[ab]"]) {
    assertFalse(SafeName.safeParse(bad).success, bad);
  }
  assert(SafeName.safeParse("e2e-win01").success);
  assert(SafeName.safeParse("Lab VM (2)").success);
});

Deno.test("guest execution results are closed and bounded", () => {
  const ok = { vmName: "e2e-win01", exitStatus: 0, truncated: false };
  assert(ExecSchema.safeParse({ ...ok, exitStatus: -2147483648 }).success);
  assert(ExecSchema.safeParse({ ...ok, exitStatus: 4294967295 }).success);
  assertFalse(ExecSchema.safeParse({ ...ok, exitStatus: -2147483649 }).success);
  assertFalse(ExecSchema.safeParse({ ...ok, exitStatus: 4294967296 }).success);
  assert(ExecSchema.safeParse(ok).success);
  assert(ExecSchema.safeParse({ ...ok, exitStatus: 3221225477 }).success);
  assertFalse(ExecSchema.safeParse({ ...ok, exitStatus: 2 ** 40 }).success);
  assertFalse(ExecSchema.safeParse({ ...ok, extra: 1 }).success);
});

Deno.test("the VM result script reports a missing parent as null, not empty", async () => {
  const src = await readHypervSource();
  assertStringIncludes(
    src,
    "parentPath = if ($parentPath) { [string]$parentPath } else { $null }",
  );
  assertStringIncludes(
    src,
    "diskPath = if ($diskPath) { [string]$diskPath } else { $null }",
  );
});

Deno.test("VM results are held to discovery's rules", () => {
  const good = {
    name: "e2e-win01",
    state: "Running",
    status: "Operating normally",
    generation: 2,
    cpuCount: 2,
    memoryAssignedBytes: 4294967296,
    uptimeSeconds: 12.5,
    diskPath: "C:\\vms\\e2e-win01\\system.vhdx",
    parentPath: null,
  };
  assert(VmResultRecord.safeParse(good).success);
  // A just-created VM: off, nothing assigned, a differencing child.
  assert(
    VmResultRecord.safeParse({
      ...good,
      state: "Off",
      memoryAssignedBytes: 0,
      uptimeSeconds: 0,
      parentPath: "C:\\vm-images\\ws2025-std.vhdx",
    }).success,
  );
  const { status: _s, ...missing } = good;
  assertFalse(VmResultRecord.safeParse(missing).success, "missing key");
  assertFalse(
    VmResultRecord.safeParse({ ...good, elapsedMs: 1e7 + 1 }).success,
  );
  assert(
    VmResultRecord.safeParse({
      ...good,
      ipv4: "10.0.0.9",
      heartbeat: "OkApplicationsHealthy",
      elapsedMs: 1200,
    }).success,
  );
  for (
    const bad of [
      { name: "bad\u0007name" },
      { name: "*" },
      { state: "Exploded" },
      { state: "3" },
      { status: "x".repeat(257) },
      { status: "a\u202eb" },
      { generation: 3 },
      { cpuCount: 0 },
      { memoryAssignedBytes: -1 },
      { memoryAssignedBytes: 1e300 },
      { uptimeSeconds: -5 },
      { diskPath: "relative\\disk.vhdx" },
      { heartbeat: "Error" },
      { extra: "field" },
    ]
  ) {
    assertFalse(
      VmResultRecord.safeParse({ ...good, ...bad }).success,
      JSON.stringify(bad),
    );
  }
});

Deno.test("an unmatched edition names no host editions", async () => {
  const src = await readHypervSource();
  assertFalse(src.includes("Available editions"));
  assertStringIncludes(
    src,
    "edition must match exactly one edition in the ISO; list them on the ",
  );
  assertFalse(/editions\.join\(/.test(src));
});

Deno.test("an image in use names no VM", async () => {
  const src = await readHypervSource();
  assertStringIncludes(src, 'throw new Error("image is in use by a VM")');
  assertFalse(src.includes("in use by VM ${"));
});

// --- finding 4: guest output is not stored by default ----------------------

Deno.test("guestExec stores output only when asked, and exec records expire", () => {
  const base = {
    vmName: "e2e-win01",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  };
  assertEquals(GuestExecArgsSchema.parse(base).storeOutput, false);
  assertEquals(
    GuestExecArgsSchema.parse({ ...base, storeOutput: true }).storeOutput,
    true,
  );
  assertEquals(model.resources.exec.lifetime, "7d");
});

Deno.test("every argument that can carry a secret is marked sensitive", () => {
  assertEquals(GuestExecArgsSchema.shape.script.meta()?.sensitive, true);
  assertEquals(GuestExecArgsSchema.shape.password.meta()?.sensitive, true);
  // The whole guest object, not only its nested adminPassword.
  assertEquals(
    ProvisionWindowsArgsSchema.shape.guest.meta()?.sensitive,
    true,
  );
  assertEquals(model.globalArguments.shape.host.meta()?.sensitive, true);
  assertEquals(model.globalArguments.shape.sshUser.meta()?.sensitive, true);
});

Deno.test("exec output is dropped unless stored, and scrubbed when it is", () => {
  const dropped: { output?: string } = { output: "secret data" };
  shapeExecRecord(dropped, { password: ADMIN_FIXTURE, storeOutput: false });
  assertFalse("output" in dropped);

  const kept: { output?: string } = {
    output: `x ${ADMIN_FIXTURE} y ${encodeCommand(ADMIN_FIXTURE)} z`,
  };
  shapeExecRecord(kept, { password: ADMIN_FIXTURE, storeOutput: true });
  assertEquals(kept.output, "x [redacted] y [redacted] z");
});

Deno.test("the model version matches the manifest", async () => {
  const manifest = await Deno.readTextFile(
    new URL("./manifest.yaml", import.meta.url),
  );
  assertStringIncludes(manifest, `version: ${model.version}`);
});

Deno.test("a failed search for leftover disks never reports the cleanup as removed", () => {
  const script = provisionWindowsRequest(ARGS, OTP, NONCE).script;
  const cleanup = script.split("$cleanup = 'disk-left'")[1].split(
    "$cleanup = 'removed'",
  )[0];
  // The search must stop on an error, inside the try that keeps disk-left.
  assertStringIncludes(
    script,
    "Get-ChildItem -LiteralPath $folder -Recurse -Force -ErrorAction Stop",
  );
  assertStringIncludes(
    cleanup,
    "if ($folderCreated) {\n        Remove-NewFolder",
  );
  assert(!cleanup.includes("SilentlyContinue"));
});

Deno.test("a cut never keeps the start of a password form, at any boundary", () => {
  const forms = passwordForms(ADMIN_FIXTURE);
  assertEquals(forms.length, 5);
  for (const form of forms) {
    for (let k = 1; k < form.length; k++) {
      const record = {
        output: "x".repeat(40) + form.slice(0, k),
        truncated: true,
      };
      shapeExecRecord(record, { password: ADMIN_FIXTURE, storeOutput: true });
      for (const f of forms) {
        for (let j = 1; j < f.length; j++) {
          assertFalse(
            record.output.endsWith(f.slice(0, j)),
            `form start of ${j} kept after a cut at ${k}`,
          );
        }
      }
      assert(record.output.startsWith("x".repeat(30)));
    }
  }
  // Without a cut, only whole forms are removed.
  const whole = { output: `a ${ADMIN_FIXTURE} b`, truncated: false };
  shapeExecRecord(whole, { password: ADMIN_FIXTURE, storeOutput: true });
  assertEquals(whole.output, "a [redacted] b");
});

Deno.test("the guest scrubs every form before its cap and trims a cut", () => {
  const script = guestExecRequest({
    vmName: "e2e-win01",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  }).script;
  // The password reaches the guest only as a SecureString argument.
  assertStringIncludes(
    script,
    "-ArgumentList $Data.script, $secure -ScriptBlock {",
  );
  assertStringIncludes(
    script,
    "param([string]$text, [Security.SecureString]$secret)",
  );
  // The same five forms as passwordForms.
  for (
    const form of [
      "$plain,",
      "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plain))",
      "[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain))",
      "[Text.Encoding]::Unicode.GetBytes($plain + 'AdministratorPassword')",
      "[Text.Encoding]::Unicode.GetBytes($plain + 'Password')",
    ]
  ) assertStringIncludes(script, form);
  // Scrubbed before the cap, and trimmed after a cut.
  const scrub = script.indexOf(
    "foreach ($f in $forms) { $line = $line.Replace($f, '[redacted]') }",
  );
  const cap = script.indexOf("$remaining = $limit - $buffer.Length");
  assert(scrub > 0 && scrub < cap);
  assertStringIncludes(
    script,
    "if ($output.EndsWith($f.Substring(0, $k), [StringComparison]::Ordinal)) {",
  );
  // TypeScript's forms match the guest's encodings.
  const forms = passwordForms(ADMIN_FIXTURE);
  assertEquals(forms[2], encodeCommand(ADMIN_FIXTURE));
  assertEquals(
    forms[3],
    encodeUnattendPassword(ADMIN_FIXTURE, "AdministratorPassword"),
  );
});

Deno.test("claims: the guest builds the password forms without any cmdlet", () => {
  const script = guestExecRequest({
    vmName: "e2e-win01",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  }).script;
  const block = script.split("$plain = [Net.NetworkCredential]")[1].split(
    "$status = 0",
  )[0];
  // No pipeline: a cmdlet would show the forms to module logging.
  assertFalse(block.includes("|"), "a pipeline in the forms block");
  assertFalse(block.includes("Where-Object"));
  assertStringIncludes(
    block,
    "$forms = [Collections.Generic.List[string]]::new()",
  );
});

Deno.test("no cmdlet or function gets the raw output before the scrub", () => {
  const script = guestExecRequest({
    vmName: "e2e-win01",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  }).script;
  const call = script.indexOf("$items = & ([scriptblock]::Create($text)) 2>&1");
  const scrub = script.indexOf(
    "foreach ($f in $forms) { $line = $line.Replace($f, '[redacted]') }",
  );
  assert(call > 0 && call < scrub);
  // Between the call and the scrub: no pipeline, no cmdlet, no function call.
  const between = script.slice(call, scrub).split("\n").filter((l) =>
    !/^\s*#/.test(l)
  ).join("\n");
  assertFalse(/\|/.test(between), "a pipeline before the scrub");
  for (
    const cmd of [
      "ForEach-Object",
      "Out-String",
      "ConvertTo-Json",
      "Write-",
      "Where-Object",
      "Select-Object",
    ]
  ) assertFalse(between.includes(cmd), cmd);
  const rest = (script.split("$status = 0")[1] ?? "").split("\n").filter((l) =>
    !/^\s*#/.test(l)
  ).join("\n");
  assertFalse(/\bfunction\b/.test(rest), "a function in the capture path");
  // The only cmdlet after it gets the scrubbed, capped output.
  const result = script.indexOf(
    "[pscustomobject]@{ output = $output; exitStatus = $status; truncated = $truncated }",
  );
  const json = script.indexOf(
    "@{ vmName = $vm.Name; output = $guestResult.output; exitStatus = $guestResult.exitStatus; truncated = $guestResult.truncated } | ConvertTo-Json -Compress",
  );
  assert(result > scrub && json > result);
});

Deno.test("a replacement that makes the password again drops the whole output", () => {
  // A password that holds the replacement text: replacing it can rebuild it.
  const password = "Ab[redacted]1234xyz";
  const output = "Ab" + password + "1234xyz";
  const record = { output, truncated: false };
  shapeExecRecord(record, { password, storeOutput: true });
  for (const f of passwordForms(password)) {
    assertFalse(record.output.includes(f));
  }
  assertEquals(record.output, "");
  // The guest checks the same before it replies.
  const script = guestExecRequest({
    vmName: "e2e-win01",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  }).script;
  const guard = script.indexOf(
    "if ($output.Contains($f)) { $output = ''; break }",
  );
  assert(guard > script.indexOf("$output = $buffer.ToString()"));
  assert(guard < script.indexOf("ConvertTo-Json -Compress", guard));
});

Deno.test("createVm sets the Secure Boot template it is given; provisionWindows takes none", () => {
  const { guest: _g, ...bare } = ARGS;
  const template = (extra: Record<string, unknown>) =>
    // deno-lint-ignore no-explicit-any
    (createVmRequest({ ...bare, ...extra }).data as any).secureBootTemplate;
  assertEquals(template({}), "MicrosoftWindows");
  const linux = "MicrosoftUEFICertificateAuthority";
  assertEquals(template({ secureBootTemplate: linux }), linux);
  assertFalse(
    CreateBareVmArgsSchema.safeParse({ ...bare, secureBootTemplate: "Off" })
      .success,
  );
  const line =
    "Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate $Data.secureBootTemplate";
  assertStringIncludes(createVmRequest(bare).script, line);
  const request = provisionWindowsRequest(
    ARGS,
    oneTimePassword(),
    "0".repeat(32),
  );
  assertStringIncludes(request.script, line);
  assertEquals(
    // deno-lint-ignore no-explicit-any
    (request.data as any).secureBootTemplate,
    "MicrosoftWindows",
  );
  assertFalse(
    ProvisionWindowsArgsSchema.safeParse({ ...ARGS, secureBootTemplate: linux })
      .success,
  );
});
