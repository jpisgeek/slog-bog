/**
 * Windows updates and host restart: the guards that must hold without a host.
 *
 * - updatesScan changes nothing.
 * - updatesInstall installs only the approved {updateId, revision} pairs, as
 *   SYSTEM, from a script in the task's own arguments, with results in a new
 *   folder that only SYSTEM and Administrators can use. It never restarts,
 *   and it cleans up after a failure.
 * - restartHost refuses before any change unless the boot order, the install
 *   task and every VM allow it.
 * - waitHost is done only after a new boot that stays the same and
 *   no readable restart signal is set, also when Windows restarts a second time.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  blockingVms,
  checkInstallResult,
  checkStoppedVms,
  classifyRemote,
  HostRestartSchema,
  INSTALL_OUTCOMES,
  installFailureMessage,
  installRequest,
  installResultContradiction,
  InstallScript,
  installTaskName,
  isRealInstant,
  judgeBootOrder,
  model,
  observeBoot,
  PollTransportError,
  PsBootOrder,
  PsHostState,
  renderInstallTaskScript,
  RestartPreflightScript,
  restartRefusal,
  RestartReply,
  RestartScript,
  ScanScript,
  shapeScanRecord,
  startBootWait,
  summariseInstall,
  UPDATE_FUNCTIONS,
  UPDATE_REFUSALS,
  UpdatesInstallArgsSchema,
  waitForStableBoot,
  WINDOWS_BOOT_MANAGER,
} from "./hyperv.ts";

const ID_A = "0b8b1e4c-1d2e-4f3a-9b8c-7d6e5f4a3b2c";
const ID_B = "1c9c2f5d-2e3f-4a4b-8c9d-8e7f6a5b4c3d";
const OTHER = "{11111111-2222-3333-4444-555555555555}";
const TASK = "swamp-hyperv-updates-0123456789abcdef0123456789abcdef";

const order = (o: Partial<Parameters<typeof judgeBootOrder>[0]>) =>
  ({
    firmwareType: 2,
    displayOrder: [WINDOWS_BOOT_MANAGER, OTHER],
    bootSequence: [],
    error: null,
    ...o,
  }) as Parameters<typeof judgeBootOrder>[0];

/** Strip PowerShell comment lines, so a test reads only what executes. */
function code(script: string): string {
  return script.split("\n").filter((l) => !l.trim().startsWith("#")).join(
    "\n",
  );
}

// --- boot order --------------------------------------------------------------

Deno.test("boot order: Windows Boot Manager first passes on UEFI", () => {
  assertEquals(judgeBootOrder(order({})), "windowsFirst");
  assertEquals(
    judgeBootOrder(
      order({ displayOrder: [WINDOWS_BOOT_MANAGER.toUpperCase()] }),
    ),
    "windowsFirst",
  );
});

Deno.test("boot order: another entry first, as for Proxmox, refuses", () => {
  assertEquals(
    judgeBootOrder(order({ displayOrder: [OTHER, WINDOWS_BOOT_MANAGER] })),
    "otherFirst",
  );
  assertEquals(judgeBootOrder(order({ displayOrder: [] })), "otherFirst");
});

Deno.test("boot order: a one-time boot sequence elsewhere refuses", () => {
  assertEquals(
    judgeBootOrder(order({ bootSequence: [OTHER] })),
    "bootSequenceSet",
  );
  // Any one-time sequence refuses, even one that names Windows first.
  assertEquals(
    judgeBootOrder(order({ bootSequence: [WINDOWS_BOOT_MANAGER] })),
    "bootSequenceSet",
  );
});

Deno.test("boot order: a BIOS host is not checked; an unreadable one refuses", () => {
  assertEquals(
    judgeBootOrder(order({ firmwareType: 1, displayOrder: null })),
    "notChecked",
  );
  assertEquals(
    judgeBootOrder(order({ error: "unreadable", displayOrder: null })),
    "unreadable",
  );
  // The firmware type itself unreadable: the host may be UEFI.
  assertEquals(
    judgeBootOrder(
      order({ firmwareType: null, error: "unreadable", displayOrder: null }),
    ),
    "unreadable",
  );
});

Deno.test("boot order is read through the BCD WMI provider, not localised bcdedit text", () => {
  assertStringIncludes(UPDATE_FUNCTIONS, "-ClassName BcdStore");
  assertStringIncludes(UPDATE_FUNCTIONS, "Type = [uint32]0x24000001");
  assertStringIncludes(UPDATE_FUNCTIONS, "Type = [uint32]0x24000002");
  assertFalse(UPDATE_FUNCTIONS.includes("bcdedit"));
  // A missing boot sequence is read from the element list, not from an
  // error, because GetElement throws the same error for both (seen live).
  const f = UPDATE_FUNCTIONS;
  assert(
    f.indexOf("EnumerateElementTypes") <
      f.indexOf("-contains [uint32]0x24000002"),
  );
  // Only UEFI and Legacy are known; anything else is unreadable.
  assertStringIncludes(
    f,
    "else { $order.error = 'unreadable'; return $order }",
  );
});

// --- VM states ---------------------------------------------------------------

Deno.test("each VM state other than Off and Saved blocks, unless named and Running", () => {
  const vms = [
    { name: "off", state: "Off" },
    { name: "saved", state: "Saved" },
    { name: "run", state: "Running" },
    { name: "paused", state: "Paused" },
    { name: "starting", state: "Starting" },
    { name: "other", state: "Other" },
  ];
  assertEquals(blockingVms(vms, []), ["run", "paused", "starting", "other"]);
  assertEquals(
    blockingVms(vms, ["RUN", "paused", "starting"]),
    ["paused", "starting", "other"],
  );
});

const PRE = {
  host: {
    osBuild: "26100.1",
    lastBootTime: "2026-12-23T10:00:00Z",
    restartPending: {
      componentServicing: false,
      windowsUpdate: false,
      updateAgent: false,
      restartRequested: false,
    },
  },
  bootOrder: order({}),
  vms: [{ name: "vm1", state: "Running" }],
  installRunning: false,
};

Deno.test("restartHost refusals: boot order, install task, missing and running VMs", () => {
  assertEquals(restartRefusal(PRE, ["vm1"]), null);
  // Counts, never names: VM names are host data.
  const blocked = restartRefusal(PRE, [])!;
  assertStringIncludes(blocked, "1 VM(s) are not Off or Saved");
  assertFalse(blocked.includes("vm1"));
  const missing = restartRefusal(PRE, ["vm1", "ghost"])!;
  assertStringIncludes(missing, "names 1 VM(s) the host does not have");
  assertFalse(missing.includes("ghost"));
  assertStringIncludes(
    restartRefusal({ ...PRE, installRunning: true }, ["vm1"])!,
    "install task",
  );
  assertStringIncludes(
    restartRefusal(
      { ...PRE, bootOrder: order({ displayOrder: [OTHER] }) },
      ["vm1"],
    )!,
    "otherFirst",
  );
  assertEquals(
    restartRefusal(
      { ...PRE, bootOrder: order({ firmwareType: 1, displayOrder: null }) },
      ["vm1"],
    ),
    null,
  );
});

Deno.test("the restart script checks everything again before it stops a VM", () => {
  // The restart part only, after the shared functions.
  const s = code(RestartScript.slice(UPDATE_FUNCTIONS.length));
  const at = (t: string) => {
    const i = s.indexOf(t);
    assert(i > 0, t);
    return i;
  };
  const boot = at('throw "hyperv-updates:boot-order-changed"');
  const install = at('throw "hyperv-updates:install-running"');
  const notOff = at('throw "hyperv-updates:vm-not-off"');
  const stop = at("Stop-VM -VM $vm");
  const verify = at('throw "hyperv-updates:vm-stop-failed"');
  const restart = at("shutdown.exe /r /t 20");
  assert(boot < install && install < notOff && notOff < stop);
  assert(stop < verify && verify < restart);
  // Graceful only: no power cut, and no restart command but the one.
  assertFalse(/Stop-VM[^\n]*-(TurnOff|Force)/.test(s));
  assertFalse(s.includes("Restart-Computer"));
});

// --- updatesScan -------------------------------------------------------------

const MUTATING_CMDLETS = [
  "Unregister-ScheduledTask",
  "Register-ScheduledTask",
  "Start-ScheduledTask",
  "Remove-Item",
  "New-Item",
  "Set-Acl",
  "CreateDirectory",
  "AcceptEula",
  "CreateUpdateInstaller",
  "CreateUpdateDownloader",
  "shutdown.exe",
  "Stop-VM",
  "Set-ItemProperty",
];

Deno.test("updatesScan changes nothing: no mutating call in its script", () => {
  for (const verb of MUTATING_CMDLETS) {
    assertFalse(ScanScript.includes(verb), verb);
  }
});

Deno.test("scan record: approvable is the ID and revision list, with restart facts", () => {
  const rec = shapeScanRecord({
    host: {
      ...PRE.host,
      restartPending: {
        componentServicing: false,
        windowsUpdate: true,
        updateAgent: null,
        restartRequested: false,
      },
    },
    updates: [{
      updateId: ID_A,
      revision: 200,
      title: "Security Intelligence Update",
      kbs: ["KB2267602"],
      severity: null,
      rebootBehavior: 0,
      eulaAccepted: true,
      maxDownloadBytes: 10,
    }],
    leftovers: [{ kind: "task", name: TASK, state: "Ready" }],
    bootOrder: order({ displayOrder: [OTHER] }),
    vms: [{ name: "vm1", state: "Running" }],
  }, "2026-12-23T11:00:00Z");
  assertEquals(rec.approvable, [{ updateId: ID_A, revision: 200 }]);
  assertEquals(rec.updates[0].rebootBehavior, "never");
  assertEquals(rec.restartPending, true);
  assertEquals(rec.restartCheck, {
    bootOrder: "otherFirst",
    vmsNotOff: ["vm1"],
  });
  assertEquals(rec.leftovers.length, 1);
});

// --- updatesInstall: arguments and the SYSTEM task ---------------------------

Deno.test("install arguments name updates by GUID and revision, each once", () => {
  const ok = UpdatesInstallArgsSchema.parse({
    updates: [{ updateId: ID_A, revision: 1 }],
  });
  assertEquals(ok.timeoutSec, 3600);
  for (
    const bad of [
      { updates: [] },
      { updates: [{ updateId: "KB5000001", revision: 1 }] },
      { updates: [{ updateId: ID_A.toUpperCase(), revision: 1 }] },
      { updates: [{ updateId: ID_A }] },
      { updates: [{ updateId: ID_A, revision: 1, kb: "KB1" }] },
      {
        updates: [{ updateId: ID_A, revision: 1 }, {
          updateId: ID_A,
          revision: 2,
        }],
      },
      { updates: [{ updateId: `${ID_A}'; Remove-Item C:\\`, revision: 1 }] },
    ]
  ) {
    assertThrows(() => UpdatesInstallArgsSchema.parse(bad));
  }
});

Deno.test("task names are the prefix and 128 random bits", () => {
  const a = installTaskName();
  assert(/^swamp-hyperv-updates-[0-9a-f]{32}$/.test(a));
  assert(a !== installTaskName());
});

Deno.test("the SYSTEM script holds only the approved pairs and never restarts", () => {
  const s = renderInstallTaskScript(TASK, [
    { updateId: ID_A, revision: 3 },
    { updateId: ID_B, revision: 0 },
  ]);
  assertStringIncludes(
    s,
    `$approved = @(@{ id = '${ID_A}'; rev = 3 }, @{ id = '${ID_B}'; rev = 0 })`,
  );
  assertStringIncludes(s, `Join-Path $env:ProgramData '${TASK}'`);
  for (const bad of ["shutdown", "Restart-Computer", "Stop-Computer"]) {
    assertFalse(s.includes(bad), bad);
  }
  // A new revision is skipped, never installed in place of the approved one.
  const revCheck = s.indexOf("$item.outcome = 'revisionChanged'; continue");
  const eula = s.indexOf("$u.AcceptEula()");
  const add = s.indexOf("[void]$selected.Add($u)");
  assert(revCheck > 0 && revCheck < eula && eula < add);
  // The result appears whole or not at all.
  assert(
    s.indexOf("WriteAllText($tmp") < s.indexOf("Move-Item -LiteralPath $tmp"),
  );
  assertThrows(() => renderInstallTaskScript("swamp-hyperv-updates-x", []));
  assertThrows(() =>
    renderInstallTaskScript("../../evil", [{ updateId: ID_A, revision: 1 }])
  );
});

Deno.test("the task runs the script from its arguments, not from a file", () => {
  const req = installRequest(
    { updates: [{ updateId: ID_A, revision: 3 }], timeoutSec: 1800 },
    TASK,
  );
  const data = req.data as Record<string, unknown>;
  assertEquals(data.taskName, TASK);
  assertEquals(data.waitSec, 1740);
  const bytes = Uint8Array.from(
    atob(data.taskCommand as string),
    (c) => c.charCodeAt(0),
  );
  const decoded = new TextDecoder("utf-16le").decode(bytes);
  assertEquals(
    decoded,
    renderInstallTaskScript(TASK, [{ updateId: ID_A, revision: 3 }]),
  );
  assertStringIncludes(
    InstallScript,
    "-Argument ('-NoProfile -NonInteractive -EncodedCommand ' + $Data.taskCommand)",
  );
  assertStringIncludes(InstallScript, "-UserId 'S-1-5-18'");
  assertFalse(/-File\b/.test(InstallScript));
  assertFalse(/\.ps1\b/.test(InstallScript));
});

Deno.test("the work folder is new and only SYSTEM and Administrators can use it", () => {
  const s = code(InstallScript);
  const exists = s.indexOf('throw "hyperv-updates:work-folder-exists"');
  const create = s.indexOf(
    "[IO.Directory]::CreateDirectory($folder, $security)",
  );
  const register = s.indexOf("Register-ScheduledTask");
  assert(exists > 0 && exists < create && create < register);
  // Inheritance off, nothing kept from ProgramData, two allow rules only.
  assertStringIncludes(s, "$security.SetAccessRuleProtection($true, $false)");
  assertStringIncludes(s, "foreach ($sid in @($system, $admins))");
  assertStringIncludes(s, "'S-1-5-18'");
  assertStringIncludes(s, "'S-1-5-32-544'");
  // Read back after creation and refused unless exactly those two.
  const check = s.indexOf("if (-not (Test-WorkFolderAcl $folder)");
  assert(check > create && check < register);
  assertStringIncludes(
    s,
    "if (-not $acl.AreAccessRulesProtected) { return $false }",
  );
  assertStringIncludes(
    s,
    "if (@($rules | Where-Object { [string]$_.AccessControlType -ne 'Allow' }).Count -ne 0) { return $false }",
  );
  assertStringIncludes(
    s,
    "return (Test-SameText ((Get-GrantedSids $path) -join ',') 'S-1-5-18,S-1-5-32-544')",
  );
});

Deno.test("cleanup runs after a failure, never removes a running task, never recurses", () => {
  const s = code(InstallScript);
  // A running leftover refuses before any leftover is removed.
  const running = s.indexOf('throw "hyperv-updates:install-running"');
  assert(running > 0 && running < s.indexOf("Unregister-ScheduledTask"));
  const fin = s.slice(s.indexOf("} finally {"));
  assertStringIncludes(fin, "if ($registered -and -not $stillRunning)");
  assertStringIncludes(
    fin,
    "Unregister-ScheduledTask -TaskName $Data.taskName",
  );
  assertStringIncludes(fin, "Remove-WorkFolder $folder");
  assertFalse(/-Recurse/.test(s));
  // Only the two known file names, and no link, are removed from a folder.
  assertStringIncludes(
    s,
    "(-not (Test-TextIn $f.Name @('result.json', 'result.tmp')))",
  );
  assertStringIncludes(s, "[IO.FileAttributes]::ReparsePoint");
});

Deno.test("every refusal the update scripts throw is a known class", () => {
  for (const script of [ScanScript, InstallScript, RestartScript]) {
    for (const m of script.matchAll(/throw "hyperv-updates:([a-z-]+)"/g)) {
      assert((UPDATE_REFUSALS as readonly string[]).includes(m[1]), m[1]);
      assertEquals(classifyRemote(`... hyperv-updates:${m[1]} ...`), m[1]);
    }
    // No other literal throw leaves these scripts.
    for (const m of script.matchAll(/\bthrow "([^"]*)"/g)) {
      assert(m[1].startsWith("hyperv-updates:"), m[1]);
    }
  }
});

// --- updatesInstall: results -------------------------------------------------

/** An item as the task script writes it for each outcome. */
const RESULT_CODES: Partial<Record<typeof INSTALL_OUTCOMES[number], number>> = {
  installed: 2,
  installedWithErrors: 3,
  failed: 4,
  aborted: 5,
};
const item = (
  updateId: string,
  outcome: typeof INSTALL_OUTCOMES[number],
  revision = 1,
  rebootRequired = false,
) => ({
  updateId,
  revision,
  outcome,
  offeredRevision: outcome === "notOffered" || outcome === "unchecked"
    ? null
    : outcome === "revisionChanged"
    ? revision + 1
    : revision,
  resultCode: RESULT_CODES[outcome] ?? null,
  hresult: outcome in RESULT_CODES
    ? (outcome === "installed" ? 0 : -2145124318)
    : null,
  rebootRequired: outcome === "unknown" ? null : rebootRequired,
});

Deno.test("results must list exactly the approved pairs", () => {
  const approved = [{ updateId: ID_A, revision: 1 }];
  const ok = JSON.stringify({
    error: null,
    hresult: null,
    rebootRequired: false,
    items: [item(ID_A, "notOffered")],
  });
  assertEquals(checkInstallResult(approved, ok).items.length, 1);
  for (
    const items of [
      [],
      [item(ID_B, "installed")],
      [item(ID_A, "installed", 2)],
      [item(ID_A, "installed"), item(ID_B, "installed")],
    ]
  ) {
    assertThrows(
      () =>
        checkInstallResult(
          approved,
          JSON.stringify({
            error: null,
            hresult: null,
            rebootRequired: false,
            items,
          }),
        ),
      Error,
      "exactly the approved updates",
    );
  }
  assertThrows(() => checkInstallResult(approved, "not json"));
});

Deno.test("not offered is not a failure; an update left selected is", () => {
  const s = summariseInstall([
    item(ID_A, "installed"),
    item(ID_B, "notOffered"),
    item("2d0d3a6e-3f4a-4b5c-9d0e-9f8a7b6c5d4e", "revisionChanged"),
    item("3e1e4b7f-4a5b-4c6d-8e1f-0a9b8c7d6e5f", "selected"),
    item("4f2f5c8a-5b6c-4d7e-9f2a-1b0c9d8e7f6a", "aborted"),
  ]);
  assertEquals(s.installed.length, 1);
  assertEquals(s.notOffered.length, 2);
  assertEquals(s.failed.length, 2);
  // Result code 3 is kept apart, never counted as a plain install.
  const e = summariseInstall([item(ID_A, "installedWithErrors")]);
  assertEquals(e.installed.length, 0);
  assertEquals(e.installedWithErrors.length, 1);
});

// --- updatesInstall: the method ----------------------------------------------

const GLOBAL = {
  host: "hv.example",
  sshUser: "admin",
  port: 22,
  sshTimeoutSec: 30,
};
const HOST = PRE.host;

async function runInstall(reply: unknown, written: unknown[]) {
  const real = Deno.Command;
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = class {
    spawn() {
      return {
        stdout: new Blob([JSON.stringify(reply)]).stream(),
        stderr: new Blob([]).stream(),
        status: Promise.resolve({ code: 0, success: true, signal: null }),
        stdin: new WritableStream<Uint8Array>(),
        kill() {},
      };
    }
  };
  try {
    // deno-lint-ignore no-explicit-any
    await (model.methods.updatesInstall.execute as any)(
      { updates: [{ updateId: ID_A, revision: 1 }], timeoutSec: 3600 },
      {
        globalArgs: GLOBAL,
        signal: new AbortController().signal,
        logger: { info() {}, warning() {} },
        writeResource: (_s: string, _i: string, d: unknown) => {
          written.push(d);
          return Promise.resolve({});
        },
      },
    );
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
}

const DONE_REPLY = (result: unknown, acl = ["S-1-5-18", "S-1-5-32-544"]) => ({
  stillRunning: false,
  resultJson: JSON.stringify({
    overallCode: 2,
    overallHresult: 0,
    ...result as object,
  }),
  host: HOST,
  cleaned: [],
  cleanupComplete: true,
  workFolderAcl: acl,
});

Deno.test("an install that still runs is reported and nothing is recorded", async () => {
  const written: unknown[] = [];
  await assertRejects(
    () => runInstall({ stillRunning: true, taskName: TASK }, written),
    Error,
    "install-still-running",
  );
  assertEquals(written.length, 0);
});

Deno.test("a failed install is recorded first, then reported", async () => {
  const written: unknown[] = [];
  await assertRejects(
    () =>
      runInstall(
        DONE_REPLY({
          error: "install-failed",
          hresult: -2145124329,
          rebootRequired: false,
          items: [item(ID_A, "selected")],
        }),
        written,
      ),
    Error,
    "the install failed on the host",
  );
  assertEquals(written.length, 1);
  // deno-lint-ignore no-explicit-any
  assertEquals((written[0] as any).failed, [{ updateId: ID_A, revision: 1 }]);
});

Deno.test("a wrong work folder access list fails without a record", async () => {
  const written: unknown[] = [];
  await assertRejects(
    () =>
      runInstall(
        DONE_REPLY(
          {
            error: null,
            hresult: null,
            rebootRequired: false,
            items: [item(ID_A, "installed")],
          },
          ["S-1-5-18", "S-1-5-32-544", "S-1-5-32-545"],
        ),
        written,
      ),
    Error,
    "access list",
  );
  assertEquals(written.length, 0);
});

Deno.test("a reboot need from the installer marks a restart pending", async () => {
  const written: unknown[] = [];
  await runInstall(
    DONE_REPLY({
      error: null,
      hresult: null,
      rebootRequired: true,
      items: [item(ID_A, "installed", 1, true)],
    }),
    written,
  );
  // deno-lint-ignore no-explicit-any
  const rec = written[0] as any;
  assertEquals(rec.restartPending, true);
  assertEquals(rec.installed, [{ updateId: ID_A, revision: 1 }]);
});

// --- waitHost ----------------------------------------------------------------

const SINCE = "2026-12-23T10:00:00Z";
const state = (lastBootTime: string, pending = false) => ({
  osBuild: "26100.2",
  lastBootTime,
  restartPending: {
    componentServicing: pending,
    windowsUpdate: false,
    updateAgent: false as boolean | null,
    restartRequested: false,
  },
});

/** Run the wait against a script of poll results, on a fake clock. */
async function waitWith(
  polls: (ReturnType<typeof state> | Error)[],
  args: Partial<Parameters<typeof waitForStableBoot>[0]> = {},
) {
  let t = 0;
  let i = 0;
  return await waitForStableBoot(
    {
      sinceBootTime: SINCE,
      timeoutSec: 1800,
      stableSec: 180,
      pollSec: 15,
      ...args,
    },
    () => {
      const p = polls[Math.min(i++, polls.length - 1)];
      return p instanceof Error ? Promise.reject(p) : Promise.resolve(p);
    },
    () => t,
    (ms) => {
      t += ms;
      return Promise.resolve();
    },
  );
}

Deno.test("the old boot time is never taken as the new boot", async () => {
  await assertRejects(
    () => waitWith([state(SINCE), state("2026-12-23T10:00:20Z")]),
    Error,
    "new boots seen: 0",
  );
});

Deno.test("a second restart by Windows is waited out", async () => {
  const down = new PollTransportError("connection-failed");
  const first = state("2026-12-23T10:03:00Z");
  const second = state("2026-12-23T10:05:30Z");
  const polls = [
    state(SINCE),
    down,
    first,
    first,
    first,
    first,
    first,
    first,
    down,
    down,
    ...Array(20).fill(second),
  ];
  const { wait, last } = await waitWith(polls);
  assertEquals(wait.boots, 2);
  assertEquals(last.lastBootTime, second.lastBootTime);
});

Deno.test("a pending restart or a failed poll starts the stable window again", () => {
  let w = startBootWait(SINCE);
  const boot = "2026-12-23T10:05:00Z";
  const step = (o: Parameters<typeof observeBoot>[1]) => {
    const r = observeBoot(w, o, 60);
    w = r.wait;
    return r.done;
  };
  assertFalse(step({ at: 0, ok: true, bootTime: boot, restartPending: false }));
  assertFalse(
    step({ at: 50_000, ok: true, bootTime: boot, restartPending: true }),
  );
  assertFalse(
    step({ at: 60_000, ok: true, bootTime: boot, restartPending: false }),
  );
  assertFalse(step({ at: 100_000, ok: false }));
  assertFalse(
    step({ at: 110_000, ok: true, bootTime: boot, restartPending: false }),
  );
  assert(
    step({ at: 170_000, ok: true, bootTime: boot, restartPending: false }),
  );
  assertEquals(w.boots, 1);
});

Deno.test("a boot time that moves by a second is the same boot", () => {
  let w = startBootWait(SINCE);
  w = observeBoot(w, {
    at: 0,
    ok: true,
    bootTime: "2026-12-23T10:05:00Z",
    restartPending: false,
  }, 30).wait;
  const r = observeBoot(w, {
    at: 30_000,
    ok: true,
    bootTime: "2026-12-23T10:05:01Z",
    restartPending: false,
  }, 30);
  assert(r.done);
  assertEquals(r.wait.boots, 1);
});

Deno.test("an expired key or changed host key stops the wait at once", async () => {
  await assertRejects(
    () =>
      waitWith([
        new PollTransportError(
          "powershell over ssh failed (exit 255): permission-denied",
        ),
      ]),
    Error,
    "waitHost stopped: permission-denied",
  );
  await assertRejects(
    () => waitWith([new PollTransportError("x host-key-refused")]),
    Error,
    "host-key-refused",
  );
});

Deno.test("a reply of the wrong shape fails; it is not taken as the host being down", async () => {
  await assertRejects(
    () =>
      waitWith([
        new Error(
          "waitHost reply from the host did not match the expected shape",
        ),
      ]),
    Error,
    "did not match the expected shape",
  );
});

Deno.test("the new methods are wired, and only install and restart mutate", () => {
  for (
    const m of ["updatesScan", "updatesInstall", "restartHost", "waitHost"]
  ) {
    assert(m in model.methods, m);
  }
  const live = model.checks["host-answers"].appliesTo as readonly string[];
  assert(live.includes("updatesInstall"));
  assert(live.includes("restartHost"));
  assertFalse(live.includes("updatesScan"));
  assertFalse(live.includes("waitHost"));
});

// --- review r1 ---------------------------------------------------------------

Deno.test("only exact generated names are treated as this model's tasks and folders", () => {
  const f = UPDATE_FUNCTIONS;
  assertStringIncludes(f, "$ownName = '^swamp-hyperv-updates-[0-9a-f]{32}$'");
  assertStringIncludes(f, "$_.TaskName -cmatch $ownName");
  assertStringIncludes(f, "$_.Name -cmatch $ownName");
  // No prefix wildcard is left anywhere in the update scripts.
  for (const script of [ScanScript, InstallScript, RestartScript]) {
    assertFalse(script.includes("($prefix + '*')"));
  }
  const re = /^swamp-hyperv-updates-[0-9a-f]{32}$/;
  assert(re.test(TASK));
  assertFalse(re.test("swamp-hyperv-updates-maintenance"));
});

Deno.test("the scan reads nothing inside a leftover folder", () => {
  const f = UPDATE_FUNCTIONS;
  const body = f.slice(
    f.indexOf("function Get-Leftovers"),
    f.indexOf("function Test-TaskActive"),
  );
  assertFalse(body.includes("Test-Path"));
  assertFalse(body.includes("Join-Path"));
  assertFalse(ScanScript.includes("result.json"));
  assertStringIncludes(
    body,
    "if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { $state = 'link' }",
  );
});

Deno.test("only Ready or Disabled is idle; every other state counts as active", () => {
  assertStringIncludes(
    UPDATE_FUNCTIONS,
    "return -not ((Test-SameText $state 'Ready') -or (Test-SameText $state 'Disabled'))",
  );
  for (const script of [InstallScript, RestartScript]) {
    assertFalse(/\.State -eq 'Running'/.test(code(script)));
  }
  // The restart checks the install task again just before it restarts.
  const s = code(RestartScript.slice(UPDATE_FUNCTIONS.length));
  assert(
    s.lastIndexOf('throw "hyperv-updates:install-running"') >
      s.indexOf('throw "hyperv-updates:vm-stop-failed"'),
  );
});

Deno.test("leftover tasks are judged and removed from one list, each read again first", () => {
  // The install part only, after the shared functions.
  const s = code(InstallScript.slice(UPDATE_FUNCTIONS.length));
  assertStringIncludes(s, "$leftTasks = Get-UpdateTasks");
  assertStringIncludes(
    s,
    'if (Test-Present $path) { throw "hyperv-updates:leftover-untrusted" }',
  );
  assertEquals(s.match(/Get-UpdateTasks/g)!.length, 1);
  const reread = s.indexOf(
    "if (Test-TaskActive (Get-ScheduledTask -TaskName $t.TaskName",
  );
  const remove = s.indexOf(
    "Unregister-ScheduledTask -TaskName $t.TaskName",
  );
  assert(reread > 0 && reread < remove);
});

Deno.test("an active or unreadable task keeps its task and folder", () => {
  const s = code(InstallScript);
  const fin = s.slice(s.indexOf("} finally {"));
  // Removable only when not registered, or read back as not active.
  assertStringIncludes(fin, "$removable = -not $registered");
  assertStringIncludes(
    fin,
    "try { $removable = -not (Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName",
  );
  assertStringIncludes(fin, "} catch { $removable = $false }");
  const guarded = fin.indexOf("if ($removable) {");
  assert(guarded > 0 && guarded < fin.indexOf("Unregister-ScheduledTask"));
  assert(guarded < fin.indexOf("Remove-WorkFolder $folder"));
  // A result can appear before the process ends: wait for the end first.
  assert(
    s.indexOf("$settle = [Diagnostics.Stopwatch]::StartNew()") <
      s.indexOf("} finally {"),
  );
  // A state read that fails in the wait loop stops it (to finally), not
  // a silent "not running".
  assertStringIncludes(
    s,
    "$active = Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName -TaskPath '\\' -ErrorAction Stop)",
  );
});

// --- review r2 ---------------------------------------------------------------

Deno.test("one host-wide lock serialises install, cleanup and restart", () => {
  const f = UPDATE_FUNCTIONS;
  assertStringIncludes(f, "$lockName = 'Global\\swamp-hyperv-updates'");
  assertStringIncludes(f, "$held = $lock.WaitOne(0)");
  assertStringIncludes(
    f,
    'if (-not $held) { $lock.Dispose(); throw "hyperv-updates:install-running" }',
  );
  // The install takes the lock before it touches any leftover, and lets it
  // go only at the very end.
  const install = code(InstallScript.slice(UPDATE_FUNCTIONS.length));
  const enter = install.indexOf("$installLock = Enter-InstallLock");
  assert(enter >= 0);
  assert(enter < install.indexOf("$leftTasks = Get-UpdateTasks"));
  assert(enter < install.indexOf("Get-UpdateFolders"));
  const exit = install.lastIndexOf("Exit-InstallLock $installLock");
  assert(exit > install.indexOf("ConvertTo-Json -Depth 6 -Compress"));
  // The restart takes it before it checks anything and keeps it.
  const restart = code(RestartScript.slice(UPDATE_FUNCTIONS.length));
  const take = restart.indexOf("$installLock = Enter-InstallLock");
  assert(take >= 0 && take < restart.indexOf("Stop-VM -VM $vm"));
  assertFalse(restart.includes("Exit-InstallLock"));
  // The preflight sees a held lock as an install in progress.
  assertStringIncludes(
    code(RestartPreflightScript),
    "installRunning = ((Test-InstallLocked) -or",
  );
  // The scan never takes the lock.
  assertFalse(code(ScanScript.slice(UPDATE_FUNCTIONS.length)).includes("Lock"));
});

// --- review r3 ---------------------------------------------------------------

Deno.test("a leftover folder is removed only when its access list is trusted", () => {
  const s = code(InstallScript);
  const body = s.slice(s.indexOf("function Remove-WorkFolder"));
  const check = body.indexOf(
    'if (-not (Test-WorkFolderAcl $path)) { throw "hyperv-updates:leftover-untrusted" }',
  );
  assert(check >= 0 && check < body.indexOf("Remove-Item"));
  assertFalse(s.includes("Test-OwnedFolder"));
});

Deno.test("a requested restart keeps installs out until the next boot", () => {
  const f = UPDATE_FUNCTIONS;
  assertStringIncludes(
    f,
    "$restartMarker = 'SOFTWARE\\swamp-hyperv-restart-requested'",
  );
  // The restart sets a volatile key before it asks Windows to restart, and
  // removes it if Windows refuses.
  const r = code(RestartScript.slice(f.length));
  const marker = r.indexOf("[Microsoft.Win32.RegistryOptions]::Volatile");
  const restart = r.indexOf("& shutdown.exe /r /t 20");
  assert(marker > 0 && marker < restart);
  assert(
    r.indexOf("$markerCreated = $true") > 0 &&
      r.indexOf("$markerCreated = $true") > marker,
  );
  assertStringIncludes(r, "$hklm.DeleteSubKey($restartMarker, $false)");
  // The install refuses while the key exists, under the lock, before cleanup.
  const i = code(InstallScript.slice(f.length));
  const refuse = i.indexOf(
    `if ($initial.restartPending.restartRequested) { throw "hyperv-updates:restart-requested" }`,
  );
  assert(refuse > i.indexOf("$installLock = Enter-InstallLock"));
  assert(refuse < i.indexOf("$leftTasks = Get-UpdateTasks"));
  // The host state reports it, and it counts as a pending restart.
  assertStringIncludes(
    f,
    "restartRequested = (Read-RestartKey ('HKLM:\\' + $restartMarker))",
  );
});

Deno.test("a task counts as registered only after registration succeeds", () => {
  const s = code(InstallScript);
  assert(
    s.indexOf("[void](Register-ScheduledTask") <
      s.indexOf("$registered = $true"),
  );
});

// --- review r4 ---------------------------------------------------------------

Deno.test("a second restart request is refused and never removes the first one's marker", () => {
  assertStringIncludes(
    restartRefusal({
      ...PRE,
      host: {
        ...PRE.host,
        restartPending: { ...PRE.host.restartPending, restartRequested: true },
      },
    }, ["vm1"])!,
    "already requested",
  );
  const r = code(RestartScript.slice(UPDATE_FUNCTIONS.length));
  const lock = r.indexOf("$installLock = Enter-InstallLock");
  const refuse = r.indexOf(
    `if ($initial.restartPending.restartRequested) { throw "hyperv-updates:restart-requested" }`,
  );
  assert(lock >= 0 && lock < refuse);
  assert(refuse < r.indexOf("Stop-VM -VM $vm"));
  // So the marker deleted on a refused shutdown is always this request's own.
  assert(refuse < r.indexOf("$hklm.DeleteSubKey($restartMarker, $false)"));
});

// --- review r5 ---------------------------------------------------------------

Deno.test("the new folder is inside the cleanup guard from the moment it exists", () => {
  const s = code(InstallScript.slice(UPDATE_FUNCTIONS.length));
  const create = s.indexOf(
    "[void][IO.Directory]::CreateDirectory($folder, $security)",
  );
  const guard = s.indexOf("try {", create);
  const acl = s.indexOf("$granted = Get-GrantedSids $folder");
  // Nothing but the guard's opening sits between creation and the ACL read.
  assert(create >= 0 && guard > create && guard < acl);
  assertEquals(
    s.slice(create, guard).split("\n").filter((l) => l.trim()).length,
    1,
  );
});

Deno.test("a poll that ends after the deadline does not count as stable", async () => {
  // Stable from t=0; stableSec 30; the second poll takes the clock past the
  // 120 s deadline before it returns.
  let t = 0;
  let n = 0;
  const boot = state("2026-12-23T10:05:00Z");
  await assertRejects(
    () =>
      waitForStableBoot(
        { sinceBootTime: SINCE, timeoutSec: 120, stableSec: 30, pollSec: 100 },
        () => {
          n++;
          if (n === 2) t += 50_000;
          return Promise.resolve(boot);
        },
        () => t,
        (ms) => {
          t += ms;
          return Promise.resolve();
        },
      ),
    Error,
    "not stable within 120s",
  );
  // It gives up at the deadline, without one more full poll interval.
  assertEquals(t, 150_000);
});

// --- gate 6 fixes ------------------------------------------------------------

/** Run a method against a fake ssh that answers each call in turn. */
async function runWith(
  method: "restartHost",
  args: unknown,
  replies: { stdout: string; code?: number; stderr?: string }[],
  written: unknown[],
) {
  const real = Deno.Command;
  let n = 0;
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = class {
    spawn() {
      const r = replies[n++];
      return {
        stdout: new Blob([r.stdout]).stream(),
        stderr: new Blob([r.stderr ?? ""]).stream(),
        status: Promise.resolve({
          code: r.code ?? 0,
          success: (r.code ?? 0) === 0,
          signal: null,
        }),
        stdin: new WritableStream<Uint8Array>(),
        kill() {},
      };
    }
  };
  try {
    // deno-lint-ignore no-explicit-any
    await (model.methods[method].execute as any)(args, {
      globalArgs: GLOBAL,
      signal: new AbortController().signal,
      logger: { info() {}, warning() {} },
      writeResource: (_s: string, _i: string, d: unknown) => {
        written.push(d);
        return Promise.resolve({});
      },
    });
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
}

Deno.test("restartHost that fails after stopping VMs records them, then fails", async () => {
  const written: unknown[] = [];
  const err = await assertRejects(
    () =>
      runWith(
        "restartHost",
        { shutdownVms: ["vm1"], timeoutSec: 900 },
        [
          { stdout: JSON.stringify(PRE) },
          {
            stdout: JSON.stringify({
              expiredUploadMarkers: [],
              restartIssued: false,
              failure: "restart-refused",
              vmsStopped: ["vm1"],
              vmStateKnown: true,
              markerRemains: false,
            }),
          },
        ],
        written,
      ),
    Error,
    "1 VM(s) are off and stay off",
  );
  // Counts in the error, names only in the record.
  assertFalse(err.message.includes("vm1"));
  assertEquals(written.length, 1);
  // deno-lint-ignore no-explicit-any
  const rec = written[0] as any;
  assertEquals(rec.restartIssued, false);
  assertEquals(rec.failure, "restart-refused");
  assertEquals(rec.vmsStopped, ["vm1"]);
  assertEquals(rec.lastBootTimeBefore, null);
  assertEquals(rec.vmStateKnown, true);
});

Deno.test("restartHost that cannot read VM states after a failure says so", async () => {
  const written: unknown[] = [];
  const err = await assertRejects(
    () =>
      runWith(
        "restartHost",
        { shutdownVms: ["vm1"], timeoutSec: 900 },
        [
          { stdout: JSON.stringify(PRE) },
          {
            stdout: JSON.stringify({
              expiredUploadMarkers: [],
              restartIssued: false,
              failure: "something-new",
              vmsStopped: [],
              vmStateKnown: false,
              markerRemains: false,
            }),
          },
        ],
        written,
      ),
    Error,
    "Check every VM named in shutdownVms",
  );
  assertStringIncludes(err.message, "could not be read");
  // deno-lint-ignore no-explicit-any
  const rec = written[0] as any;
  assertEquals(rec.vmStateKnown, false);
  // An unknown failure text is still recorded, as unclassified.
  assertEquals(rec.failure, "unclassified");
});

Deno.test("restartHost with no reply says named VMs may be stopped", async () => {
  await assertRejects(
    () =>
      runWith(
        "restartHost",
        { shutdownVms: ["vm1"], timeoutSec: 900 },
        [
          { stdout: JSON.stringify(PRE) },
          { stdout: "", code: 255, stderr: "Connection closed by remote host" },
        ],
        [],
      ),
    Error,
    "may have been stopped",
  );
});

Deno.test("the restart script reports stopped VMs on failure and removes its own marker", () => {
  // The stop loop and every later step are inside one try; the catch
  // removes only a marker this run created and replies with the VMs off.
  const stop = RestartScript.indexOf("Stop-VM -VM $vm");
  const tryAt = RestartScript.lastIndexOf("try {", stop);
  assert(tryAt > RestartScript.indexOf("$toStop = @()"));
  assert(RestartScript.indexOf("shutdown.exe") > stop);
  const katch = RestartScript.indexOf("} catch {", stop);
  assert(katch > RestartScript.indexOf("shutdown.exe"));
  const tail = RestartScript.slice(katch);
  assertStringIncludes(tail, "if ($markerCreated)");
  assertStringIncludes(
    tail,
    "if ($toStop.Count -eq 0 -and -not $markerRemains) { throw }",
  );
  // Even if creation or cleanup fails, only the read can report a key.
  assertStringIncludes(
    tail,
    String
      .raw`if ($markerCreated) { try { $hklm.DeleteSubKey($restartMarker, $false) } catch {} }
  $markerRemains = Read-RestartMarker`,
  );
  assertStringIncludes(
    RestartScript,
    String.raw`function Read-RestartMarker {
  try { return (Test-Present ('HKLM:\' + $restartMarker)) }
  catch { return 'unreadable' }
}`,
  );
  assertStringIncludes(tail, "markerRemains = (Read-RestartMarker)");
  assertFalse(tail.includes("$markerRemains = $true"));
  assertStringIncludes(tail, "markerRemains = $markerRemains");
  assertStringIncludes(tail, "restartIssued = $false");
  assertFalse(RestartScript.includes("\n  return\n"));
});

Deno.test("a reply that names a VM shutdownVms does not name is refused", () => {
  checkStoppedVms(["VM1"], ["vm1"]);
  assertThrows(() => checkStoppedVms(["vm2"], ["vm1"]), Error, "does not name");
});

Deno.test("an install result whose outcome contradicts its fields is refused", () => {
  const base = { error: null, hresult: null, rebootRequired: false };
  const ok = (items: unknown[], extra = {}) =>
    installResultContradiction({ ...base, ...extra, items } as never);
  assertEquals(ok([item(ID_A, "installed")]), null);
  assertEquals(ok([item(ID_A, "notOffered")]), null);
  assertEquals(ok([item(ID_A, "revisionChanged")]), null);
  assertEquals(ok([item(ID_A, "failed")]), null);
  assertEquals(
    ok([item(ID_A, "selected")], { error: "install-failed", hresult: -1 }),
    null,
  );
  assertEquals(
    ok([item(ID_A, "installed", 1, true)], { rebootRequired: true }),
    null,
  );
  for (
    const [items, extra] of [
      [[{ ...item(ID_A, "installed"), resultCode: 4 }], {}],
      [[{ ...item(ID_A, "installed"), hresult: null }], {}],
      [[{ ...item(ID_A, "installed"), hresult: -5 }], {}],
      [[{ ...item(ID_A, "installed"), resultCode: null, hresult: null }], {}],
      [[{ ...item(ID_A, "installed"), offeredRevision: 2 }], {}],
      [[{ ...item(ID_A, "failed"), resultCode: 2 }], {}],
      [[{ ...item(ID_A, "installedWithErrors"), resultCode: 2 }], {}],
      [[{ ...item(ID_A, "aborted"), resultCode: 4 }], {}],
      [[{ ...item(ID_A, "notOffered"), resultCode: 2, hresult: 0 }], {}],
      [[{ ...item(ID_A, "notOffered"), offeredRevision: 1 }], {}],
      [[{ ...item(ID_A, "revisionChanged"), offeredRevision: 1 }], {}],
      [[item(ID_A, "selected")], {}],
      [[item(ID_A, "installed", 1, true)], {}],
      [[item(ID_A, "notOffered")], { rebootRequired: true }],
      [[item(ID_A, "installed")], { error: "install-failed" }],
    ] as const
  ) {
    assert(ok([...items], extra) !== null, JSON.stringify(items));
  }
  // checkInstallResult refuses it before anything is stored.
  assertThrows(
    () =>
      checkInstallResult(
        [{ updateId: ID_A, revision: 1 }],
        JSON.stringify({
          ...base,
          items: [{ ...item(ID_A, "installed"), resultCode: 4 }],
        }),
      ),
    Error,
    "contradicts itself",
  );
});

Deno.test("an impossible host date is refused", () => {
  for (
    const v of [
      "2026-12-23T22:19:54.5000000Z",
      "2026-12-23 22:19:54Z",
      "2024-02-29T00:00:00+05:30",
      "2026-01-01T00:00:00+14:00",
    ]
  ) assert(isRealInstant(v), v);
  for (
    const v of [
      "2026-13-45T99:99:99Z",
      "2026-02-29T00:00:00Z",
      "2026-04-31T00:00:00Z",
      "2026-01-01T24:00:00Z",
      "2026-01-01T00:60:00Z",
      "2026-01-01T00:00:00+15:00",
      "2026-01-01T00:00:00+14:59",
      "2026-00-10T00:00:00Z",
    ]
  ) assertFalse(isRealInstant(v), v);
  assertFalse(
    PsHostState.safeParse({ ...PRE.host, lastBootTime: "2026-13-45T99:99:99Z" })
      .success,
  );
  assertFalse(
    UpdatesInstallArgsSchema.safeParse({ updates: [] }).success,
  );
});

Deno.test("an install with no reply says to scan again, unless it was refused first", () => {
  const after = installFailureMessage(
    new Error("powershell over ssh failed (exit 1): task-no-result"),
  );
  assertStringIncludes(after, "run updatesScan before you try again");
  const lost = installFailureMessage(
    new Error("timed out locally after 3610s waiting for the host"),
  );
  assertStringIncludes(lost, "run updatesScan before you try again");
  const refused = installFailureMessage(
    new Error("powershell over ssh failed (exit 1): install-running"),
  );
  assertFalse(refused.includes("updatesScan"));
});

Deno.test("an install reply that fails its checks says to scan again", async () => {
  for (
    const reply of [
      { nope: true },
      DONE_REPLY({
        error: null,
        hresult: null,
        rebootRequired: false,
        items: [{ ...item(ID_A, "installed"), resultCode: 4 }],
      }),
      DONE_REPLY({
        error: "install-failed",
        hresult: -1,
        rebootRequired: false,
        items: [item(ID_A, "selected")],
      }),
      DONE_REPLY(
        { error: null, hresult: null, rebootRequired: false, items: [] },
        ["S-1-1-0"],
      ),
    ]
  ) {
    await assertRejects(
      () => runInstall(reply, []),
      Error,
      "run updatesScan before you try again",
    );
  }
});

// --- reply schemas: a missing or wrong field is refused -----------------------

Deno.test("restartHost's failure must be present and a string", () => {
  const base = {
    expiredUploadMarkers: [],
    restartIssued: false as const,
    vmsStopped: [] as string[],
    vmStateKnown: true,
    markerRemains: false,
  };
  assertEquals(
    RestartReply.parse({ ...base, failure: "vm-stop-failed" }),
    { ...base, failure: "vm-stop-failed" },
  );
  // A present string that is not known is kept as unclassified.
  assertEquals(
    // deno-lint-ignore no-explicit-any
    (RestartReply.parse({ ...base, failure: "new-marker" }) as any).failure,
    "unclassified",
  );
  for (const failure of [undefined, null, 7, true, ["vm-stop-failed"]]) {
    assertFalse(
      RestartReply.safeParse({ ...base, failure }).success,
      String(failure),
    );
  }
  assertFalse(
    RestartReply.safeParse({ ...base, failure: "x".repeat(65) }).success,
  );
  const { vmStateKnown: _v, ...noState } = base;
  assertFalse(
    RestartReply.safeParse({ ...noState, failure: "vm-stop-failed" }).success,
  );
});

Deno.test("a hostRestart record whose fields disagree with restartIssued is refused", () => {
  const ok = {
    restartPending: false,
    restartPendingDetail: PRE.host.restartPending,
    restartSignalsUnread: [],
    requestedAt: "t",
    restartIssued: true,
    vmStateKnown: true,
    markerRemains: false,
    failure: null,
    lastBootTimeBefore: "2026-12-23T10:00:00Z",
    bootOrder: "windowsFirst",
    vmsStopped: [],
  };
  assert(HostRestartSchema.safeParse(ok).success);
  const failed = {
    ...ok,
    restartIssued: false,
    failure: "vm-stop-failed",
    lastBootTimeBefore: null,
  };
  assert(HostRestartSchema.safeParse(failed).success);
  assert(
    HostRestartSchema.safeParse({ ...failed, vmStateKnown: false }).success,
  );
  for (
    const bad of [
      { ...ok, failure: "vm-stop-failed" },
      { ...ok, lastBootTimeBefore: null },
      { ...ok, vmStateKnown: false },
      { ...failed, failure: null },
      { ...failed, lastBootTimeBefore: "2026-12-23T10:00:00Z" },
    ]
  ) assertFalse(HostRestartSchema.safeParse(bad).success, JSON.stringify(bad));
});

Deno.test("a boot order whose fields disagree with the firmware type is refused", () => {
  const uefi = order({});
  assert(PsBootOrder.safeParse(uefi).success);
  assert(
    PsBootOrder.safeParse({
      firmwareType: 1,
      displayOrder: null,
      bootSequence: null,
      error: null,
    }).success,
  );
  assert(
    PsBootOrder.safeParse({
      firmwareType: null,
      displayOrder: null,
      bootSequence: null,
      error: "unreadable",
    }).success,
  );
  assert(PsBootOrder.safeParse({ ...uefi, error: "unreadable" }).success);
  for (
    const bad of [
      // An unknown firmware type must not read as "BIOS, not checked".
      { ...uefi, firmwareType: 7 },
      { ...uefi, firmwareType: 0 },
      // A missing list on UEFI must not read as an empty list.
      { ...uefi, bootSequence: null },
      { ...uefi, displayOrder: null },
      {
        firmwareType: null,
        displayOrder: null,
        bootSequence: null,
        error: null,
      },
      { firmwareType: 1, displayOrder: [], bootSequence: null, error: null },
      {
        firmwareType: 1,
        displayOrder: null,
        bootSequence: null,
        error: "unreadable",
      },
    ]
  ) assertFalse(PsBootOrder.safeParse(bad).success, JSON.stringify(bad));
  // And the judge never turns a missing UEFI list into a pass.
  assertEquals(judgeBootOrder({ ...uefi, bootSequence: null }), "unreadable");
});

Deno.test("scan rows and install results check each COM field before its cast", () => {
  // A cast of a missing value gives 0, '' or false; 0 is reboot "never".
  for (
    const field of [
      "Get-Required $u.Identity.UpdateID",
      "Get-Required $u.Identity.RevisionNumber",
      "Get-Required $u.Title",
      "(Get-Required $u.InstallationBehavior).RebootBehavior",
      "Get-Required $u.EulaAccepted",
      "Get-Required $u.MaxDownloadSize",
    ]
  ) assertStringIncludes(ScanScript, field);
  assertStringIncludes(
    ScanScript,
    'throw "hyperv-updates:update-field-missing"',
  );
  assertFalse(/\[int\]\$u\.InstallationBehavior/.test(ScanScript));
  const task = renderInstallTaskScript(TASK, [{ updateId: ID_A, revision: 1 }]);
  assertStringIncludes(
    task,
    "if ($result.ResultCode -is [int]) { $reply.overallCode = [int]$result.ResultCode }",
  );
  assertStringIncludes(
    task,
    "if ($result.HResult -is [int]) { $reply.overallHresult = [int]$result.HResult }",
  );
  assertStringIncludes(
    task,
    "if ($null -eq $result.RebootRequired) { throw 'result' }",
  );
  assertStringIncludes(
    task,
    "if ($r.ResultCode -isnot [int] -or $r.HResult -isnot [int] -or $null -eq $r.RebootRequired) { throw 'result' }",
  );
  assertStringIncludes(
    task,
    "if ($null -eq $u.Identity.RevisionNumber) { throw 'revision' }",
  );
});

Deno.test("an install whose record cannot be written says to scan again", async () => {
  const real = Deno.Command;
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = class {
    spawn() {
      return {
        stdout: new Blob([JSON.stringify(DONE_REPLY({
          error: null,
          hresult: null,
          rebootRequired: false,
          items: [item(ID_A, "installed")],
        }))]).stream(),
        stderr: new Blob([]).stream(),
        status: Promise.resolve({ code: 0, success: true, signal: null }),
        stdin: new WritableStream<Uint8Array>(),
        kill() {},
      };
    }
  };
  try {
    const error = await assertRejects(
      () =>
        // deno-lint-ignore no-explicit-any
        (model.methods.updatesInstall.execute as any)(
          { updates: [{ updateId: ID_A, revision: 1 }], timeoutSec: 3600 },
          {
            globalArgs: GLOBAL,
            signal: new AbortController().signal,
            logger: { info() {}, warning() {} },
            writeResource: () => Promise.reject(new Error("disk full")),
          },
        ),
      Error,
      "run updatesScan before you try again",
    );
    assertStringIncludes(error.message, "record-write-failed");
    assertEquals(error.message.includes("disk full"), false);
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
});

Deno.test("a missing COM collection or value is never read as empty or false", () => {
  // Updates: a loop over a missing collection runs zero times.
  assertStringIncludes(
    ScanScript,
    'if ($null -eq $search.Updates) { throw "hyperv-updates:search-failed" }',
  );
  assertStringIncludes(ScanScript, "(Get-Required $u.KBArticleIDs)");
  const task = renderInstallTaskScript(TASK, [{ updateId: ID_A, revision: 1 }]);
  assertStringIncludes(
    task,
    "if ($null -eq $search.Updates) { throw 'search' }",
  );
  assertStringIncludes(
    task,
    "if ($null -eq $u.Identity -or $null -eq $u.Identity.UpdateID) { throw 'identity' }",
  );
  // Boot order: a missing type list or element list is unreadable.
  assertStringIncludes(
    UPDATE_FUNCTIONS,
    "if ($null -eq $types.Types) { throw 'types' }",
  );
  assertStringIncludes(
    UPDATE_FUNCTIONS,
    "$null -eq $display.Element.Ids) { throw 'displayorder' }",
  );
  assertStringIncludes(
    UPDATE_FUNCTIONS,
    "$null -eq $sequence.Element.Ids) { throw 'bootsequence' }",
  );
  // The update agent signal: only a real boolean is kept; else unknown.
  assertStringIncludes(
    UPDATE_FUNCTIONS,
    "if ($value -is [bool]) { $agent = $value }",
  );
  assertFalse(
    UPDATE_FUNCTIONS.includes(
      "[bool](New-Object -ComObject Microsoft.Update.SystemInfo)",
    ),
  );
});

Deno.test("restartHost warns to check stopped VMs when the reply is unusable", async () => {
  const err = await assertRejects(
    () =>
      runWith(
        "restartHost",
        { shutdownVms: ["vm1"], timeoutSec: 900 },
        [{ stdout: JSON.stringify(PRE) }, {
          stdout: JSON.stringify({ nope: 1 }),
        }],
        [],
      ),
    Error,
    "may have been stopped",
  );
  // The original reason stays in the message.
  assertStringIncludes(err.message, "restartHost reply");
});

for (const state of [true, false, "unreadable"] as const) {
  Deno.test("restart failure records marker read " + state, async () => {
    const written: unknown[] = [];
    const err = await assertRejects(
      () =>
        runWith(
          "restartHost",
          { shutdownVms: ["vm1"], timeoutSec: 900 },
          [
            { stdout: JSON.stringify(PRE) },
            {
              stdout: JSON.stringify({
                expiredUploadMarkers: [],
                restartIssued: false,
                failure: "restart-refused",
                vmsStopped: ["vm1"],
                vmStateKnown: true,
                markerRemains: state,
              }),
            },
          ],
          written,
        ),
      Error,
      "restartHost failed",
    );
    assertEquals(err.message.includes("until the next boot"), state === true);
    assertEquals(
      err.message.includes("marker could not be read"),
      state === "unreadable",
    );
    // deno-lint-ignore no-explicit-any
    assertEquals((written[0] as any).markerRemains, state);
  });
}
Deno.test("a search that fails before listing updates stores unchecked, never notOffered", async () => {
  // In the task: unchecked first; notOffered only after the whole list.
  const task = renderInstallTaskScript(TASK, [{ updateId: ID_A, revision: 1 }]);
  assertStringIncludes(task, "outcome = 'unchecked';");
  const loopEnd = task.indexOf(
    "if (Test-SameText $entry.outcome 'unchecked') { $entry.outcome = 'notOffered' }",
  );
  assert(loopEnd > task.indexOf("foreach ($u in $search.Updates) {"));
  assert(loopEnd < task.indexOf("if ($selected.Count -gt 0) {"));
  // Unchecked only with an install error.
  const base = { rebootRequired: false };
  assertEquals(
    installResultContradiction({
      ...base,
      error: "install-failed",
      hresult: -1,
      items: [item(ID_A, "unchecked")],
    } as never),
    null,
  );
  assert(
    installResultContradiction({
      ...base,
      error: null,
      hresult: null,
      items: [item(ID_A, "unchecked")],
    } as never) !== null,
  );
  // Through the method: the record lists it as unchecked, not notOffered.
  const written: unknown[] = [];
  await assertRejects(() =>
    runInstall(
      DONE_REPLY({
        error: "install-failed",
        hresult: -2145124329,
        rebootRequired: false,
        items: [item(ID_A, "unchecked")],
      }),
      written,
    )
  );
  // deno-lint-ignore no-explicit-any
  const rec = written[0] as any;
  assertEquals(rec.unchecked, [{ updateId: ID_A, revision: 1 }]);
  assertEquals(rec.notOffered, []);
});

Deno.test("an update whose result was not read after Install() began is unknown, not failed", async () => {
  const task = renderInstallTaskScript(TASK, [{ updateId: ID_A, revision: 1 }]);
  const started = task.indexOf("$installStarted = $true");
  assert(
    started > 0 && started < task.indexOf("$result = $installer.Install()"),
  );
  assertStringIncludes(
    task,
    "if (Test-SameText $entry.outcome 'selected') { $entry.outcome = 'unknown'; $entry.rebootRequired = $null }",
  );
  // Unknown only with an install error.
  const base = { rebootRequired: false };
  const unknown = { ...item(ID_A, "unknown") };
  assertEquals(
    installResultContradiction({
      ...base,
      error: "install-failed",
      hresult: -1,
      items: [unknown],
    } as never),
    null,
  );
  assert(
    installResultContradiction({
      ...base,
      error: null,
      hresult: null,
      items: [unknown],
    } as never) !== null,
  );
  const written: unknown[] = [];
  await assertRejects(() =>
    runInstall(
      DONE_REPLY({
        error: "install-failed",
        hresult: -1,
        rebootRequired: false,
        items: [unknown],
      }),
      written,
    )
  );
  // deno-lint-ignore no-explicit-any
  const rec = written[0] as any;
  assertEquals(rec.unknown, [{ updateId: ID_A, revision: 1 }]);
  assertEquals(rec.failed, []);
});

Deno.test("an install that needs a restart with every result unread still writes its record", async () => {
  const written: unknown[] = [];
  await assertRejects(() =>
    runInstall(
      DONE_REPLY({
        error: "install-failed",
        hresult: -1,
        rebootRequired: true,
        items: [item(ID_A, "unknown")],
      }),
      written,
    )
  );
  // deno-lint-ignore no-explicit-any
  const rec = written[0] as any;
  assertEquals(rec.unknown, [{ updateId: ID_A, revision: 1 }]);
  assertEquals(rec.rebootRequired, true);
  // Without an unread item, a restart need with no result still disagrees.
  assert(
    installResultContradiction({
      error: null,
      hresult: null,
      rebootRequired: true,
      items: [item(ID_A, "notOffered")],
    } as never) !== null,
  );
});

Deno.test("an item is selected before the calls that can throw", () => {
  const task = renderInstallTaskScript(TASK, [{ updateId: ID_A, revision: 1 }]);
  const selected = task.indexOf("$item.outcome = 'selected'");
  assert(selected > 0);
  assert(
    selected < task.indexOf("if (-not $u.EulaAccepted) { $u.AcceptEula() }"),
  );
  assert(selected < task.indexOf("[void]$selected.Add($u)"));
  // The restart need is unknown from the moment Install() begins.
  const unknown = task.indexOf("$reply.rebootRequired = $null");
  assert(unknown > task.indexOf("$installStarted = $true"));
  assert(unknown < task.indexOf("$result = $installer.Install()"));
});

Deno.test("an unknown item's restart need is unread, and a read result forbids an unread overall need", () => {
  const base = { error: "install-failed", hresult: -1 };
  // Unknown with an unread need: valid.
  assertEquals(
    installResultContradiction({
      ...base,
      rebootRequired: null,
      items: [item(ID_A, "unknown")],
    } as never),
    null,
  );
  // Unknown with a placeholder false: refused.
  assert(
    installResultContradiction({
      ...base,
      rebootRequired: null,
      items: [{ ...item(ID_A, "unknown"), rebootRequired: false }],
    } as never) !== null,
  );
  // A per-update result was read, so the overall need was read first: an
  // unread overall need is refused.
  assert(
    installResultContradiction({
      ...base,
      rebootRequired: null,
      items: [item(ID_A, "installed"), item(ID_B, "unknown")],
    } as never) !== null,
  );
  // An installed item needs a read restart flag.
  assert(
    installResultContradiction({
      error: null,
      hresult: null,
      rebootRequired: false,
      items: [{ ...item(ID_A, "installed"), rebootRequired: null }],
    } as never) !== null,
  );
});

Deno.test("selected and unknown never appear together in an install result", () => {
  assert(
    installResultContradiction({
      error: "install-failed",
      hresult: -1,
      rebootRequired: null,
      items: [item(ID_A, "selected"), item(ID_B, "unknown")],
    } as never) !== null,
  );
});

Deno.test("install and restart require all registry signals before changes", () => {
  for (const script of [InstallScript, RestartScript]) {
    assertStringIncludes(
      script,
      "$initial = Get-HostState\nAssert-RestartSignal $initial\nif ($initial.restartPending.restartRequested)",
    );
    assertStringIncludes(
      script,
      "foreach ($name in @('componentServicing', 'windowsUpdate', 'restartRequested'))",
    );
    assertStringIncludes(
      script,
      "if ($state.restartPending[$name] -isnot [bool])",
    );
    assertStringIncludes(
      script,
      'throw "hyperv-updates:restart-signal-unknown"',
    );
  }
});

Deno.test("overall install failure or unread status is stored before refusal", async () => {
  for (
    const [overallCode, overallHresult] of [[3, 0], [2, -1], [null, 0], [
      2,
      null,
    ], [undefined, undefined]]
  ) {
    const written: unknown[] = [];
    const reply = DONE_REPLY({
      overallCode,
      overallHresult,
      error: null,
      hresult: null,
      rebootRequired: false,
      items: [item(ID_A, "installed")],
    });
    await assertRejects(
      () => runInstall(reply, written),
      Error,
      "install failed on the host",
    );
    const record = written[0] as Record<string, unknown>;
    assertEquals(record.error, "install-failed");
    assertEquals(record.overallCode, overallCode ?? null);
    assertEquals(record.overallHresult, overallHresult ?? null);
  }
});

Deno.test("empty or fractional HRESULTs cannot confirm successful items", async () => {
  for (const hresult of ["", 0.25]) {
    const installed = item(ID_A, "installed");
    for (
      const fields of [
        { overallHresult: hresult, items: [installed] },
        { items: [{ ...installed, hresult }] },
      ]
    ) {
      const written: unknown[] = [];
      const reply = DONE_REPLY({
        error: null,
        hresult: null,
        rebootRequired: false,
        ...fields,
      });
      await assertRejects(
        () => runInstall(reply, written),
        Error,
        "run updatesScan",
      );
      assertEquals(written, []);
    }
  }
});

Deno.test("nonnegative overall and item HRESULTs confirm installation", async () => {
  for (const hresult of [0, 0x00240005]) {
    const written: unknown[] = [];
    await runInstall(
      DONE_REPLY({
        overallHresult: hresult,
        error: null,
        hresult: null,
        rebootRequired: false,
        items: [{ ...item(ID_A, "installed"), hresult }],
      }),
      written,
    );
    assertEquals(written.length, 1);
  }
});

Deno.test("overall success cannot hide a failed update", async () => {
  for (const outcome of ["failed", "aborted", "installedWithErrors"] as const) {
    const written: unknown[] = [];
    const reply = DONE_REPLY({
      overallCode: 2,
      error: null,
      hresult: null,
      rebootRequired: false,
      items: [item(ID_A, outcome)],
    });
    await assertRejects(
      () => runInstall(reply, written),
      Error,
      "update-item-failed",
    );
    assertEquals((written[0] as { items: unknown[] }).items, [
      item(ID_A, outcome),
    ]);
  }
});
