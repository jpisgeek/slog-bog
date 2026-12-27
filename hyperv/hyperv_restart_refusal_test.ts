/**
 * Exercise both sides of the restart guard through the real handlers.
 * hyperv_host_work_test.ts checks the guard bodies as text.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
} from "jsr:@std/assert@1.0.13";
import { model, RestartPreflightScript } from "./hyperv.ts";
import { PsText } from "./_lib/text.ts";
import { HOST_WORK } from "./_lib/host_state.ts";

type Json = Record<string, unknown>;
type Case = {
  method: keyof typeof model.methods;
  args: Json;
  before?: Json[];
  uploadStep?: "FinishUpload" | "CleanUpload";
  readBack?: boolean;
};

const WORK_START = HOST_WORK +
  "$hostWork = Enter-HostWork\n$hostWorkDone = $false\ntry {\n";

const LINUX_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV1K2ZLpIKGtS1ULVwlvdP1Q2kFqYn9+jfNIHVSzFJd fixture@example.invalid";

const HOST_STATE = (lastBootTime: string): Json => ({
  osBuild: "26100.1000",
  lastBootTime,
  restartPending: {
    componentServicing: false,
    windowsUpdate: false,
    updateAgent: false,
    restartRequested: false,
  },
});
const BOOTMGR = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
const BOOT_ORDER: Json = {
  firmwareType: 2,
  displayOrder: [BOOTMGR],
  bootSequence: [],
  error: null,
};

const UPLOAD = {
  destPath: "C:\\VMs\\cloud.vhdx",
  sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
};
const OFF = { state: "Off" };
const CHECKPOINTS = {
  checkpoints: [{
    VMName: "vm1",
    Name: "cp1",
    CheckpointType: "Standard",
    CreationTime: "2026-12-01T10:00:00Z",
    ParentSnapshotName: null,
  }],
};

const work: Case[] = [
  { method: "start", args: { vmName: "vm1" }, before: [OFF] },
  {
    method: "createVm",
    args: {
      vmName: "vm1",
      baseImage: "C:\\images\\ws.vhdx",
      switchName: "lan",
    },
  },
  {
    method: "provisionWindows",
    args: {
      vmName: "vm1",
      baseImage: "C:\\images\\ws.vhdx",
      switchName: "lan",
      guest: {
        os: "windows",
        computerName: "VM1",
        adminPassword: "Fixture-Admin-Value-42!",
        authorizedKeys: [],
      },
    },
  },
  {
    method: "checkpoint",
    args: { vmName: "vm1", name: "cp1" },
    before: [OFF, { checkpoints: [] }],
  },
  {
    method: "restoreCheckpoint",
    args: { vmName: "vm1", name: "cp1", confirmDiscardSince: "cp1" },
    before: [OFF, CHECKPOINTS],
  },
  {
    method: "removeCheckpoint",
    args: { vmName: "vm1", name: "cp1" },
    before: [CHECKPOINTS],
  },
  {
    method: "provisionLinux",
    args: {
      vmName: "vm1",
      baseImage: "C:\\images\\linux.vhdx",
      switchName: "lan",
      diskMode: "copy",
      secureBoot: "off",
      nestedVirtualization: true,
      guest: { hostname: "vm1", user: "ops", authorizedKeys: [LINUX_KEY] },
    },
  },
  {
    method: "delete",
    args: { vmName: "vm1", confirmName: "vm1" },
    before: [OFF],
  },
  {
    method: "resizeDisk",
    args: {
      vmName: "vm1",
      confirmName: "vm1",
      diskPath: "C:\\vm1.vhdx",
      sizeGb: 8,
      confirmGrow: true,
    },
    before: [{
      vmName: "vm1",
      diskPath: "C:\\vm1.vhdx",
      fileId: "A".repeat(48),
      sizeBytes: 2 ** 32,
      vhdType: "Dynamic",
    }],
    readBack: true,
  },
  {
    method: "attachIso",
    args: {
      vmName: "vm1",
      confirmName: "vm1",
      isoPath: "C:\\VMs\\setup.iso",
      isoSha256: "a".repeat(64),
      bootFirst: true,
    },
    before: [{
      vmName: "vm1",
      vmId: "vm-id",
      driveId: "",
      path: "",
      firstBoot: false,
    }],
    readBack: true,
  },
  {
    method: "buildWindowsImage",
    args: {
      isoPath: "C:\\iso\\ws.iso",
      edition: "Windows Server 2025 Standard",
      outputPath: "C:\\images\\ws.vhdx",
    },
  },
  {
    method: "deleteDisk",
    args: {
      path: "C:\\VMs\\vm1\\child.avhdx",
      confirmPath: "C:\\VMs\\vm1\\child.avhdx",
    },
  },
];

// Count every spawn, including unexpected calls whose errors a handler catches.
async function refuse(c: Case, marker: string, reason: string) {
  const calls: string[] = [];
  const scripts: string[] = [];
  const before = c.before ?? [];
  const failure = before.length + (c.uploadStep ? 1 : 0);
  const finish = c.uploadStep === "FinishUpload";

  class FakeCommand {
    constructor(private cmd: string) {}
    spawn() {
      const index = calls.push(this.cmd) - 1;
      const failed = this.cmd === "scp"
        ? !finish
        : index === failure || (finish && index === failure + 1);
      const chunks: Uint8Array[] = [];
      return {
        stdout: new Blob([
          failed ? "" : JSON.stringify(before[index] ?? before[0] ?? {}),
        ])
          .stream(),
        stderr: new Blob([
          failed
            ? marker.startsWith("hyperv-upload:running:")
              ? marker + "\r\nREMOTE-END"
              : `REMOTE-BEGIN ${marker} REMOTE-END`
            : "",
        ])
          .stream(),
        status: Promise.resolve({
          code: failed ? 1 : 0,
          success: !failed,
          signal: null,
        }),
        stdin: new WritableStream<Uint8Array>({
          write(chunk) {
            chunks.push(chunk);
          },
          close() {
            const text = new TextDecoder().decode(
              Uint8Array.from(chunks.flatMap((chunk) => [...chunk])),
            );
            scripts[index] = JSON.parse(text).script;
          },
        }),
        kill() {},
      };
    }
  }
  const silent = () => {};
  let writes = 0;
  const ctx = {
    globalArgs: {
      host: "hv.example",
      sshUser: "admin",
      port: 22,
      sshTimeoutSec: 30,
    },
    signal: new AbortController().signal,
    logger: { info: silent, warning: silent, debug: silent, error: silent },
    writeResource: (spec: string, id: string) => {
      writes++;
      return Promise.resolve({ spec, id });
    },
    readResource: () => Promise.resolve(undefined),
  };
  const fixture = c.method === "uploadImage"
    ? await Deno.makeTempFile({ suffix: ".vhdx" })
    : undefined;
  const real = Deno.Command;
  try {
    if (fixture) await Deno.writeTextFile(fixture, "abc");
    Deno.Command = FakeCommand as unknown as typeof Deno.Command;
    const def = model.methods[c.method];
    const args = def.arguments.parse(
      fixture ? { ...c.args, localPath: fixture } : c.args,
    );
    const error = await assertRejects(
      () => def.execute(args as never, ctx as never),
      Error,
      reason,
    );
    if (c.method === "provisionWindows") {
      assert(
        error.message.includes("the one-time password may still be valid"),
      );
    }
    assertFalse(error.message.includes("REMOTE-"));
    assertEquals(writes, 0);
    if (c.uploadStep) {
      assertEquals(
        calls,
        finish ? ["ssh", "scp", "ssh", "ssh"] : ["ssh", "scp", "ssh"],
      );
      const cleanup = scripts[calls.length - 1];
      assert(cleanup.includes("[IO.File]::Delete($partial)"));
      assert(
        cleanup.startsWith(WORK_START),
      );
      if (finish) {
        assert(scripts[failure].startsWith(WORK_START));
        assert(scripts[failure].includes("MoveFileExW($partial, $dest, 0)"));
      }
    } else {
      assertEquals(
        calls,
        Array(failure + 1 + (c.readBack ? 1 : 0)).fill("ssh"),
      );
    }
    if (c.readBack) assertEquals(scripts[failure + 1], scripts[0]);
    return { script: scripts[failure], message: error.message };
  } finally {
    Deno.Command = real;
    if (fixture) await Deno.remove(fixture);
  }
}

for (const reason of ["vm-work-running", "restart-running"]) {
  Deno.test(`restartHost refuses ${reason} after a clean preflight`, async () => {
    const { script, message } = await refuse(
      {
        method: "restartHost",
        args: { shutdownVms: [] },
        before: [{
          host: HOST_STATE("2026-12-23T10:00:00.0000000Z"),
          bootOrder: BOOT_ORDER,
          vms: [],
          installRunning: false,
        }],
      },
      `hyperv-updates:${reason}`,
      reason,
    );
    assertEquals(
      message,
      `powershell over ssh failed (exit 1): ${reason}. Run updatesScan to see whether a restart is pending.`,
    );
    const commands = script.replace(/^\s*#.*$/gm, "");
    const lock = commands.indexOf("$installLock = Enter-InstallLock");
    const gate = commands.indexOf("$restartGate = Enter-RestartGate");
    const check = commands.indexOf(
      'if (Test-HostWorkRunning) { throw "hyperv-updates:vm-work-running" }',
    );
    assert(lock >= 0 && gate > lock && check > gate);
    assert(commands.search(/\bCreateSubKey\b/i) > check);
    assert(commands.search(/\bStop-VM\b/i) > check);
    assert(commands.search(/\bshutdown\.exe\b/i) > check);
  });
}

Deno.test("host work takes a slot and refuses a held restart gate", () => {
  const enter = HOST_WORK.slice(
    HOST_WORK.indexOf("function Enter-HostWork"),
    HOST_WORK.indexOf("function Exit-HostWork"),
  );
  const slot = enter.indexOf("$count.WaitOne(0)");
  const gate = enter.indexOf("$gateHeld = $gate.WaitOne(5000)");
  const refusal = enter.indexOf(
    'if (-not $gateHeld) { throw "hyperv-host:restart-running" }',
  );
  assert(slot > 0 && gate > slot && refusal > gate);
});

for (const uploadStep of ["FinishUpload", "CleanUpload"] as const) {
  Deno.test(`uploadImage reports an unconfirmed partial when the gate blocks ${uploadStep}`, async () => {
    await refuse(
      {
        method: "uploadImage",
        args: UPLOAD,
        before: [{ fileId: "A".repeat(48) }],
        uploadStep,
      },
      "hyperv-host:restart-running",
      uploadStep === "FinishUpload"
        ? "host-restart-running; partial not confirmed gone; destination not confirmed; marker not confirmed gone"
        : "upload scp failed; partial not confirmed gone; marker not confirmed gone",
    );
  });
}

Deno.test("only image stages that can leave a temporary VHD warn about it", async () => {
  const c = work.find((c) => c.method === "buildWindowsImage")!;
  for (
    const stage of [
      "mount-iso",
      "resolve-media",
      "select-edition",
      "prepare-output",
      "create-vhd",
      "mount-vhd",
      "restore-image",
    ]
  ) {
    const { message } = await refuse(
      c,
      "win-image-stage:" + stage,
      "win-image-" + stage,
    );
    assertEquals(
      message.includes("a temporary file may remain"),
      ["create-vhd", "mount-vhd", "restore-image"].includes(stage),
      stage,
    );
  }
});

Deno.test("start reports a completed start when the slot release fails", async () => {
  const { message } = await refuse(
    { method: "start", args: { vmName: "vm1" }, before: [OFF] },
    "hyperv-host:work-release-failed",
    "host-work-release-failed",
  );
  assert(message.includes("The VM was started"));
});

for (const c of work) {
  Deno.test(`${c.method} refuses while a restart holds the gate`, async () => {
    const { script } = await refuse(
      c,
      "hyperv-host:restart-running",
      "host-restart-running",
    );
    // runMutation sets the warning preference before start and checkpoint scripts.
    const prefix =
      ["start", "checkpoint", "restoreCheckpoint", "removeCheckpoint"].includes(
          c.method,
        )
        ? "$WarningPreference = 'SilentlyContinue'\n"
        : "";
    assert(script.startsWith(prefix + WORK_START));
  });
}

for (const preflight of [true, false]) {
  for (const code of ["running:" + "a".repeat(32), "marker-unreadable"]) {
    Deno.test(
      "restartHost refuses upload-" + code +
        (preflight ? " in preflight" : " under gate"),
      async () => {
        const { script } = await refuse(
          {
            method: "restartHost",
            args: { shutdownVms: [] },
            before: preflight ? [] : [{
              host: HOST_STATE("2026-12-23T10:00:00.0000000Z"),
              bootOrder: BOOT_ORDER,
              vms: [],
              installRunning: false,
            }],
          },
          "hyperv-upload:" + code,
          "upload-" + code +
            (code.startsWith("running:")
              ? "; other uploads may also be running"
              : ""),
        );
        const max =
          model.methods.uploadImage.arguments.shape.timeoutSec.unwrap()
            .maxValue;
        assert(script.includes("AddSeconds(" + max + " + 120 + 5)"));
        assert(script.includes("foreach ($id in $key.GetValueNames())"));
        assert(script.includes("if ($end -gt [DateTime]::UtcNow)"));
        const read = script.indexOf("@(Get-ExpiredUploads)");
        assert(read > 0);
        if (!preflight) {
          assert(read > script.indexOf("if (Test-HostWorkRunning)"));
          assert(read < script.indexOf("Stop-VM"));
        }
      },
    );
  }
}

Deno.test({
  name:
    "PowerShell: restart checks live, expired, invalid, future and vanished upload markers",
  ignore: Deno.build.os !== "windows" && Deno.env.get("TEST_PWSH") !== "1",
  fn: async () => {
    // Substitute only the registry handle. Never open a real key.
    const parser = RestartPreflightScript.match(
      /function Get-ExpiredUploads [\s\S]*?\n\}/,
    )?.[0];
    assert(parser);
    const stub = parser.replace(
      /^ {4}\$key = .*OpenSubKey.*$/m,
      "    $key = $fake",
    );
    assert(!stub.includes("OpenSubKey"));
    const script = `
$ErrorActionPreference = 'Stop'
${PsText}
${stub}
$name = 'a' * 32
$fake = [pscustomobject]@{ Listed = $true; Value = $null }
$fake | Add-Member ScriptMethod GetValueNames { if ($this.Listed) { $script:name } }
$fake | Add-Member ScriptMethod GetValue {
  if ($script:case -eq 'vanished') { $this.Listed = $false }
  $this.Value
}
$fake | Add-Member ScriptMethod GetValueKind { [Microsoft.Win32.RegistryValueKind]::String }
$fake | Add-Member ScriptMethod Dispose {}
foreach ($case in 'live','expired','invalid','future','vanished','listed-null') {
  $fake.Listed = $true
  $seconds = switch ($case) { live { 3720 } expired { -60 } future { 4000 } }
  $fake.Value = if ($seconds) {
    '1:' + $name + ':' + [DateTime]::UtcNow.AddSeconds($seconds).ToString('o', [Globalization.CultureInfo]::InvariantCulture)
  } elseif ($case -eq 'invalid') { 'invalid' } else { $null }
  $expected = switch ($case) {
    live { 'hyperv-upload:running:' + $name }
    expired { $name }
    vanished { '' }
    default { 'hyperv-upload:marker-unreadable' }
  }
  try { $actual = @(Get-ExpiredUploads) -join ',' } catch { $actual = $_.Exception.Message }
  if ($actual -cne $expected) { throw "$case expected '$expected', got '$actual'" }
}
`;
    const result = await new Deno.Command(
      Deno.build.os === "windows" ? "powershell.exe" : "pwsh",
      { args: ["-NoProfile", "-NonInteractive", "-Command", script] },
    ).output();
    assert(result.success, new TextDecoder().decode(result.stderr));
  },
});
