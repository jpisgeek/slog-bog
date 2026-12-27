/**
 * Host work and the restart gate (hyperv-split wave 2).
 *
 * Swamp locks per behavior instance, so with one instance per type a host
 * restart (host) could meet a disk copy, a delete or a checkpoint merge (vm,
 * image). Long VM and image work now holds a slot in a host-wide count for
 * its whole run; restartHost takes a gate and refuses while a slot is taken.
 *
 * These tests read the scripts each method sends (the golden capture of the
 * fake host) and the shared PowerShell. Whether Windows' named semaphore and
 * mutex behave as described is checked on a real host.
 */
import {
  assert,
  assertEquals,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  anyRestartPending,
  HOST_WORK,
  HOST_WORK_SLOTS,
  RESTART_GATE,
  RESTART_MARKER_KEY,
  restartFacts,
  unwrapHostWork,
  UPDATE_FUNCTIONS,
  withHostWork,
} from "./_lib/host_state.ts";
import { classifyRemote } from "./_lib/transport.ts";
import { RestartScript } from "./host.ts";

const GOLDEN = JSON.parse(
  await Deno.readTextFile(
    new URL("./testdata/requests.golden.json", import.meta.url),
  ),
);

/** The scripts one golden case sent, in order. */
function scripts(name: string): string[] {
  const dec = (b64: string) =>
    new TextDecoder("utf-16le").decode(
      Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)),
    );
  return GOLDEN[name].spawns.map(
    (s: { argv: string[]; stdin: string | null }) => {
      if (s.stdin) return String(JSON.parse(s.stdin).script);
      const m = /-EncodedCommand (\S+)/.exec(s.argv.at(-1) ?? "");
      return m ? dec(m[1]) : "";
    },
  );
}

const WORK = [
  "start",
  "createVm",
  "provisionWindows",
  "provisionLinux",
  "resizeDisk",
  "attachIso",
  "delete",
  "checkpoint",
  "restoreCheckpoint",
  "removeCheckpoint",
  "buildWindowsImage",
  "deleteDisk",
  "delete with disks and power-off",
  "createVm Linux template, copy",
  "provisionLinux Secure Boot on, differencing, packages, no sudo",
];

Deno.test("long VM and image work runs as host work; nothing else does", () => {
  for (const name of Object.keys(GOLDEN)) {
    const sent = scripts(name);
    const holding = sent.filter((s) =>
      s.includes("$hostWork = Enter-HostWork")
    );
    if (name === "uploadImage") {
      assertEquals(holding, [sent[0], sent[2]]);
      assertEquals(GOLDEN[name].spawns[1].argv[0], "scp");
      assertStringIncludes(sent[0], "AvailableFreeSpace");
      assertStringIncludes(sent[0], "$key.SetValue($Data.markerId");
      assertStringIncludes(sent[2], "Get-FileHash");
      assertStringIncludes(sent[2], "$key.DeleteValue($Data.markerId");
    } else if (WORK.includes(name)) {
      // Exactly the changing call holds a slot; reads before and after do not.
      assertEquals(holding.length, 1, `${name} holds no slot or several`);
    } else {
      assertEquals(holding.length, 0, `${name} holds a slot`);
    }
  }
});

Deno.test("withHostWork releases the slot in finally, around the whole script", () => {
  const wrapped = withHostWork("Write-Output 1");
  assert(wrapped.startsWith(HOST_WORK));
  assertStringIncludes(HOST_WORK, "function Test-Present");
  assert(
    wrapped.endsWith(
      "$hostWork = Enter-HostWork\n$hostWorkDone = $false\ntry {\nWrite-Output 1\n$hostWorkDone = $true\n} finally { Exit-HostWork $hostWork $hostWorkDone }\n",
    ),
  );
  assertEquals(unwrapHostWork(wrapped), "Write-Output 1");
  assertThrows(() => unwrapHostWork("Write-Output 1"));
});

Deno.test("work takes its slot first, then checks the gate, and gives the slot back on a refusal", () => {
  const enter = HOST_WORK.slice(
    HOST_WORK.indexOf("function Enter-HostWork"),
    HOST_WORK.indexOf("function Exit-HostWork"),
  );
  const slot = enter.indexOf("$count.WaitOne(0)");
  const gate = enter.indexOf("$gateHeld = $gate.WaitOne(5000)");
  assertStringIncludes(
    enter,
    "$gate.WaitOne(5000) } catch [System.Threading.AbandonedMutexException] { $gateHeld = $true }",
  );
  assertStringIncludes(RESTART_GATE, "$held = $gate.WaitOne(0)");
  assert(slot > 0 && gate > slot, "the slot must be taken before the gate");
  assertStringIncludes(
    enter,
    `New-Object System.Threading.Semaphore(${HOST_WORK_SLOTS}, ${HOST_WORK_SLOTS}, $hostWorkName)`,
  );
  // A refusal throws inside the try; its catch gives the slot back.
  assertStringIncludes(
    enter,
    'if (-not $gateHeld) { throw "hyperv-host:restart-running" }',
  );
  const handler = enter.slice(enter.indexOf("  } catch {\n    if ($gateHeld)"));
  assertStringIncludes(handler, "[void]$count.Release()");
  assertStringIncludes(enter, 'throw "hyperv-host:work-full"');
});

Deno.test("a failed host work release reports a fixed code only after the script finished", () => {
  const exit = HOST_WORK.slice(HOST_WORK.indexOf("function Exit-HostWork"));
  assertStringIncludes(exit, "function Exit-HostWork($count, $done) {");
  assertStringIncludes(
    exit,
    `try { [void]$count.Release() }
  catch { if ($done) { throw "hyperv-host:work-release-failed" } }
  finally { $count.Dispose() }`,
  );
  // A script error leaves $hostWorkDone false, so a failed release cannot
  // replace it: the flag is set only after the last line of the script.
  const wrapped = withHostWork("throw 'first'");
  const body = wrapped.slice(wrapped.indexOf("$hostWork = Enter-HostWork"));
  assert(
    body.indexOf("$hostWorkDone = $false") < body.indexOf("throw 'first'") &&
      body.indexOf("throw 'first'") < body.indexOf("$hostWorkDone = $true") &&
      body.indexOf("$hostWorkDone = $true") <
        body.indexOf("finally { Exit-HostWork $hostWork $hostWorkDone }"),
  );
  assertEquals(
    classifyRemote("hyperv-host:work-release-failed private detail"),
    "host-work-release-failed",
  );
});

Deno.test("restartHost takes the gate, then refuses while work runs, before it changes anything", () => {
  const body = RestartScript.slice(
    RestartScript.indexOf("$installLock = Enter-InstallLock"),
  );
  const gate = body.indexOf("$restartGate = Enter-RestartGate");
  const check = body.indexOf(
    'if (Test-HostWorkRunning) { throw "hyperv-updates:vm-work-running" }',
  );
  assert(gate > 0 && check > gate, "gate, then the work check");
  for (
    const change of [
      "CreateSubKey",
      "Stop-VM",
      "shutdown.exe",
      "New-ItemProperty",
      "Set-ItemProperty",
    ]
  ) {
    const at = body.indexOf(change);
    if (at >= 0) {
      assert(check < at, `the work check must come before ${change}`);
    }
  }
  assert(RestartScript.includes(RESTART_GATE));
});

Deno.test("the gate check counts every slot and reads a missing count as no work", () => {
  assertStringIncludes(
    RESTART_GATE,
    "if (-not [System.Threading.Semaphore]::TryOpenExisting($hostWorkName, [ref]$count)) { return $false }",
  );
  assertStringIncludes(
    RESTART_GATE,
    "if (-not $count.WaitOne(0)) { return $true }",
  );
  assertStringIncludes(
    RESTART_GATE,
    `return (($before + 1) -lt ${HOST_WORK_SLOTS})`,
  );
  assertStringIncludes(RESTART_GATE, 'throw "hyperv-updates:restart-running"');
});

Deno.test("the new refusals are classified, never echoed", () => {
  assertEquals(classifyRemote("x hyperv-host:work-full y"), "host-work-full");
  assertEquals(
    classifyRemote("x hyperv-host:restart-running y"),
    "host-restart-running",
  );
  assertEquals(
    classifyRemote("x hyperv-updates:vm-work-running y"),
    "vm-work-running",
  );
  assertEquals(
    classifyRemote("x hyperv-updates:restart-running y"),
    "restart-running",
  );
  assertEquals(classifyRemote("hyperv-host:other"), "unclassified");
});

// --- wave 2 r1 findings ------------------------------------------------------

Deno.test("work refuses during the shutdown delay: the restart marker outlives the gate", () => {
  const enter = HOST_WORK.slice(
    HOST_WORK.indexOf("function Enter-HostWork"),
    HOST_WORK.indexOf("function Exit-HostWork"),
  );
  const gate = enter.indexOf("$gateHeld = $gate.WaitOne(5000)");
  const marker = enter.indexOf(
    "if (Test-Present ('HKLM:\\' + $restartMarkerKey)) { throw \"hyperv-host:restart-running\" }",
  );
  assert(
    gate > 0 && marker > gate,
    "the marker is checked while the gate is held",
  );
  // The same key restartHost writes before it asks for the restart.
  assertStringIncludes(
    UPDATE_FUNCTIONS,
    `$restartMarker = '${RESTART_MARKER_KEY}'`,
  );
  assertStringIncludes(
    HOST_WORK,
    `$restartMarkerKey = '${RESTART_MARKER_KEY}'`,
  );
});

Deno.test("every failed entry gives the slot back, also when the gate throws", () => {
  const enter = HOST_WORK.slice(
    HOST_WORK.indexOf("function Enter-HostWork"),
    HOST_WORK.indexOf("function Exit-HostWork"),
  );
  const slot = enter.indexOf("$count.WaitOne(0)");
  const tryAt = enter.indexOf(
    "  try {\n    $gate = New-Object System.Threading.Mutex",
  );
  assert(slot > 0 && tryAt > slot, "gate construction is inside the try");
  const handler = enter.slice(enter.indexOf("  } catch {\n    if ($gateHeld)"));
  assertStringIncludes(handler, "[void]$count.Release()");
  assertStringIncludes(handler, "$gate.ReleaseMutex()");
  assertStringIncludes(handler, "    throw\n  }");
});

Deno.test("image work requires attachment and mount facts before mutation", () => {
  const disk = scripts("deleteDisk")[0];
  const image = scripts("buildWindowsImage")[0];
  for (
    const [body, guard, action] of [
      [disk, "$disk.Attached -isnot [bool]", "Remove-Item -LiteralPath $path"],
      [disk, "$attached -isnot [bool]", "Remove-Item -LiteralPath $path"],
      [image, "$image.Attached -isnot [bool]", "$image = Mount-DiskImage"],
      [image, "$attached -isnot [bool]", "[IO.File]::Replace($temp, $output"],
      [image, "$null -eq $number", "Initialize-Disk -Number"],
      [
        scripts("provisionLinux")[0],
        "$null -eq $mounted.DiskNumber",
        "Initialize-Disk -Number",
      ],
      [
        scripts("attachIso").join(" "),
        "if ($null -eq $order[0])",
        "$dvd = Add-VMDvdDrive",
      ],
    ]
  ) {
    assert(
      body.indexOf(guard) >= 0 && body.indexOf(guard) < body.indexOf(action),
      guard,
    );
  }
  assertEquals(image.split("$attached -isnot [bool]").length, 3);
});

Deno.test("a restart check requires one readable signal", () => {
  const signals = {
    componentServicing: null,
    windowsUpdate: null,
    updateAgent: null,
    restartRequested: null,
  };
  assertThrows(
    () => anyRestartPending(signals),
    Error,
    "restart-signal-unknown",
  );
  assertThrows(() => restartFacts(signals), Error, "restart-signal-unknown");
  assertEquals(anyRestartPending({ ...signals, windowsUpdate: false }), false);
  assertEquals(anyRestartPending({ ...signals, windowsUpdate: true }), true);
});

Deno.test("image build checks the dismounted temporary disk before replacement", () => {
  const script = scripts("buildWindowsImage")[0];
  let pos = -1;
  for (
    const token of [
      "Mount-DiskImage -ImagePath",
      "$mountedIso = $true",
      "Join-Path $folder ([Guid]::NewGuid()",
      "if (Test-Present $temp)",
      "$created = $true",
      "New-VHD -Path $temp",
      "$mountedVhd = $true",
      "Mount-VHD -Path $temp",
      "Dismount-VHD -Path $temp",
      "Test-VHD -Path $temp",
      "Find-AttachedDisk $output",
      "$backup = Join-Path $folder ([Guid]::NewGuid().ToString('N') + '.bak')",
      "[IO.File]::Replace($temp, $output, $backup)",
      "$complete = $true",
      "if ($backup -and [IO.File]::Exists($output)) { try { [IO.File]::Delete($backup) }",
      "} catch {",
      "if ($backup -and -not [IO.File]::Exists($output) -and [IO.File]::Exists($backup)) {",
      "[IO.File]::Move($backup, $output)",
      "win-image-stage:restore-image",
      "} finally {",
      "if ($created -and -not $complete -and ($null -eq $backup -or [IO.File]::Exists($output))) { [IO.File]::Delete($temp) }",
    ]
  ) {
    pos = script.indexOf(token, pos + 1);
    assert(pos >= 0, token);
  }
  assert(!script.includes("Remove-Item -LiteralPath $output"));
  assertStringIncludes(script, "[IO.File]::Move($temp, $output)");
});

Deno.test("the upload-running verdict reads only the first error record, plain or CLIXML", () => {
  const id = "a".repeat(32);
  const clixml = (text: string) =>
    '#< CLIXML\r\n<Objs Version="1.1.0.1"><Obj S="progress" RefId="0"></Obj>' +
    `<S S="Error">${text}_x000D__x000A_</S><S S="Error">At line:1 char:1_x000D__x000A_</S></Objs>`;
  const verdict = `upload-running:${id}; other uploads may also be running`;
  assertEquals(
    classifyRemote(`hyperv-upload:running:${id}\r\nAt line:1`),
    verdict,
  );
  assertEquals(classifyRemote(clixml(`hyperv-upload:running:${id}`)), verdict);
  for (
    const text of [
      `x hyperv-upload:running:${id}`,
      `hyperv-upload:running:${id}x`,
      `hyperv-upload:running:${"A".repeat(32)}`,
    ]
  ) {
    assert(!classifyRemote(clixml(text)).startsWith("upload-running"));
    assert(!classifyRemote(text).startsWith("upload-running"));
  }
  // A later error record is not the first one.
  assert(
    !classifyRemote(
      clixml("other").replace(
        "</Objs>",
        `<S S="Error">hyperv-upload:running:${id}_x000D__x000A_</S></Objs>`,
      ),
    )
      .startsWith("upload-running"),
  );
});
