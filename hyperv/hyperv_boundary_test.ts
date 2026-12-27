/**
 * Every reply that crosses the PowerShell boundary, in all 27 methods, is
 * parsed whole against a closed schema before any field is read.
 *
 * These tests run each method's real handler with `Deno.Command` replaced by
 * a fake ssh process that returns queued replies. For every boundary call a
 * method makes, the valid reply is then given an unknown key, a missing key or
 * a wrongly typed value, and the method must refuse with the fixed shape
 * error, never echoing the injected text and never writing a resource.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import { model, waitClock } from "./hyperv.ts";

import { model as host } from "./host.ts";
import { model as vm } from "./vm.ts";
import { model as image } from "./image.ts";
import { model as updates, UpdateInstallSchema } from "./updates.ts";

type Json = Record<string, unknown>;
type Step = Json;
type Case = {
  method: keyof typeof model.methods;
  args: Json;
  replies: Step[];
};

const MARK = "INJECTED-7f3a";

const GLOBAL = {
  host: "hv.example.com",
  sshUser: "admin",
  port: 22,
  sshTimeoutSec: 30,
};
const ADMIN_FIXTURE = "Fixture-Admin-Value-42!";

const STATE = (state: string | null): Json => ({ state });
const DONE: Json = { done: true };
const CP = {
  VMName: "vm1",
  Name: "cp1",
  CheckpointType: "Standard",
  CreationTime: "2026-12-01T10:00:00Z",
  ParentSnapshotName: null,
};
const CPS = (...rows: Json[]): Json => ({ checkpoints: rows });
const VM_SETTINGS: Json = {
  name: "vm1",
  state: "Off",
  cpuCount: 2,
  startupBytes: 4294967296,
  nestedVirtualization: false,
  automaticStopAction: "Save",
};
const VM_CREATED: Json = {
  name: "vm1",
  state: "Off",
  status: "Operating normally",
  generation: 2,
  cpuCount: 2,
  memoryAssignedBytes: 0,
  uptimeSeconds: 0,
  diskPath: "C:\\VMs\\vm1\\system.vhdx",
  parentPath: "C:\\images\\ws.vhdx",
};
const VM_READY: Json = {
  ...VM_CREATED,
  state: "Running",
  memoryAssignedBytes: 4294967296,
  uptimeSeconds: 40,
  ipv4: "192.0.2.9",
  heartbeat: "OkApplicationsHealthy",
  elapsedMs: 1200,
};
const IMAGE: Json = {
  path: "C:\\images\\ws.vhdx",
  sizeGb: 64,
  isoPath: "C:\\iso\\ws.iso",
  isoLength: 5000000000,
  isoLastWriteTime: "2026-11-01T00:00:00Z",
  edition: "Windows Server 2025 Standard",
  editionIndex: 2,
  buildNumber: "26100",
  buildDurationMs: 120000,
};
const GUEST = {
  os: "windows",
  computerName: "VM1",
  adminPassword: ADMIN_FIXTURE,
  authorizedKeys: [],
};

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
const UPDATE_ID = "0b8b1e4c-1d2e-4f3a-9b8c-7d6e5f4a3b2c";
const TASK_RESULT = {
  overallCode: 2,
  overallHresult: 0,
  error: null,
  hresult: null,
  rebootRequired: true,
  items: [{
    updateId: UPDATE_ID,
    revision: 1,
    outcome: "installed",
    offeredRevision: 1,
    resultCode: 2,
    hresult: 0,
    rebootRequired: true,
  }],
};

/** One successful run per method, listing every boundary reply in order. */
const CASES: Case[] = [
  {
    method: "gpuState",
    args: {},
    replies: [{
      partitionable: [],
      hostDevices: [],
      adapters: [],
      vmDevices: [],
    }],
  },
  {
    method: "discover",
    args: {},
    replies: [{
      host: {
        Name: "hv1",
        LogicalProcessorCount: 8,
        MemoryCapacity: 68719476736,
        VirtualMachinePath: "C:\\VMs",
        FreeMemoryBytes: 8589934592,
        VmVolumeFreeBytes: 107374182400,
      },
      vms: [{
        Name: "vm1",
        State: "Off",
        Status: "Operating normally",
        Generation: 2,
        ProcessorCount: 2,
        NestedVirtualization: false,
        Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
        Adapters: [],
        DiskPaths: [],
        SecureBoot: "On",
        MemoryAssigned: 0,
        Uptime: { TotalSeconds: 0 },
      }],
      switches: [{ Name: "lan", SwitchType: 2 }],
    }],
  },
  {
    method: "setProcessor",
    args: {
      vmName: "vm1",
      confirmName: "vm1",
      cpuCount: 2,
      nestedVirtualization: true,
    },
    replies: [{
      ...VM_SETTINGS,
      nestedVirtualization: true,
      automaticStopAction: "ShutDown",
    }],
  },
  {
    method: "setMemory",
    args: { vmName: "vm1", confirmName: "vm1", memoryGb: 4 },
    replies: [VM_SETTINGS],
  },
  {
    method: "setNetworkAdapter",
    args: {
      vmName: "vm1",
      confirmName: "vm1",
      macAddress: "00155daabbcc",
      macAddressSpoofing: true,
    },
    replies: [{
      vmName: "vm1",
      macAddress: "00155DAABBCC",
      switchName: "lan",
      macAddressSpoofing: true,
    }],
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
    replies: [{
      vmName: "vm1",
      diskPath: "C:\\vm1.vhdx",
      fileId: "A".repeat(48),
      sizeBytes: 2 ** 32,
      vhdType: "Dynamic",
    }, {
      vmName: "vm1",
      diskPath: "C:\\vm1.vhdx",
      oldSizeBytes: 2 ** 32,
      newSizeBytes: 2 ** 33,
      vhdType: "Dynamic",
    }],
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
    replies: [{
      vmName: "vm1",
      vmId: "vm-id",
      driveId: "",
      path: "",
      firstBoot: false,
    }, {
      firstBoot: true,
    }],
  },
  {
    method: "detachIso",
    args: { vmName: "vm1", confirmName: "vm1" },
    replies: [{
      vmName: "vm1",
      vmId: "vm-id",
      driveId: "dvd-id",
      path: "C:\\VMs\\setup.iso",
      firstBoot: true,
    }, { firstBoot: false }],
  },
  {
    method: "start",
    args: { vmName: "vm1" },
    replies: [STATE("Off"), DONE, STATE("Running")],
  },
  {
    method: "stop",
    args: { vmName: "vm1" },
    replies: [STATE("Running"), DONE, STATE("Off")],
  },
  {
    method: "checkpoint",
    args: { vmName: "vm1", name: "cp1" },
    replies: [STATE("Off"), CPS(), DONE, CPS(CP), CPS(CP)],
  },
  {
    method: "restoreCheckpoint",
    args: { vmName: "vm1", name: "cp1", confirmDiscardSince: "cp1" },
    replies: [STATE("Off"), CPS(CP), DONE, CPS(CP)],
  },
  {
    method: "removeCheckpoint",
    args: { vmName: "vm1", name: "cp1" },
    replies: [CPS(CP), DONE, CPS(), CPS()],
  },
  {
    method: "delete",
    args: { vmName: "vm1", confirmName: "vm1" },
    replies: [
      STATE("Off"),
      { folder: "absent", diskCount: 0, results: [] },
      STATE(null),
    ],
  },
  {
    method: "deleteDisk",
    args: {
      path: "C:\\VMs\\vm1\\child.avhdx",
      confirmPath: "C:\\VMs\\vm1\\child.avhdx",
    },
    replies: [{
      path: "C:\\VMs\\vm1\\child.avhdx",
      vhdType: "Differencing",
      parentPath: "C:\\images\\ws.vhdx",
    }],
  },
  {
    method: "uploadImage",
    args: {
      localPath: "/fixture.vhdx",
      destPath: "C:\\VMs\\cloud.vhdx",
      sha256:
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    },
    replies: [{ fileId: "A".repeat(48) }, DONE],
  },
  {
    method: "buildWindowsImage",
    args: {
      isoPath: "C:\\iso\\ws.iso",
      edition: "Windows Server 2025 Standard",
      outputPath: "C:\\images\\ws.vhdx",
    },
    replies: [IMAGE],
  },
  {
    method: "createVm",
    args: {
      vmName: "vm1",
      baseImage: "C:\\images\\ws.vhdx",
      switchName: "lan",
    },
    replies: [VM_CREATED],
  },
  {
    method: "provisionWindows",
    args: {
      vmName: "vm1",
      baseImage: "C:\\images\\ws.vhdx",
      switchName: "lan",
      guest: GUEST,
    },
    replies: [{ ...VM_CREATED, state: "Running" }],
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
    replies: [{
      ...VM_CREATED,
      parentPath: null,
      secureBoot: "Off",
      secureBootTemplate: null,
      nestedVirtualization: true,
      automaticCheckpoints: false,
      seedPath: "C:\\VMs\\vm1\\seed.vhdx",
    }],
  },
  {
    method: "waitReady",
    args: { vmName: "vm1" },
    replies: [VM_READY],
  },
  {
    method: "updatesScan",
    args: {},
    replies: [{
      host: HOST_STATE("2026-12-23T10:00:00.0000000Z"),
      updates: [{
        updateId: UPDATE_ID,
        revision: 1,
        title: "Cumulative Update",
        kbs: ["KB5000001"],
        severity: "Critical",
        rebootBehavior: 1,
        eulaAccepted: true,
        maxDownloadBytes: 1000,
      }],
      leftovers: [],
      bootOrder: BOOT_ORDER,
      vms: [{ name: "vm1", state: "Off" }],
    }],
  },
  {
    method: "updatesInstall",
    args: { updates: [{ updateId: UPDATE_ID, revision: 1 }] },
    replies: [{
      stillRunning: false,
      resultJson: JSON.stringify(TASK_RESULT),
      host: HOST_STATE("2026-12-23T10:00:00.0000000Z"),
      cleaned: [],
      cleanupComplete: true,
      workFolderAcl: ["S-1-5-18", "S-1-5-32-544"],
    }],
  },
  {
    method: "restartHost",
    args: { shutdownVms: ["vm1"] },
    replies: [
      {
        host: HOST_STATE("2026-12-23T10:00:00.0000000Z"),
        bootOrder: BOOT_ORDER,
        vms: [{ name: "vm1", state: "Running" }],
        installRunning: false,
      },
      {
        expiredUploadMarkers: [],
        restartIssued: true,
        markerRemains: true,
        lastBootTime: "2026-12-23T10:00:00.0000000Z",
        vmsStopped: ["vm1"],
      },
    ],
  },
  {
    method: "waitHost",
    args: {
      sinceBootTime: "2026-12-23T10:00:00.0000000Z",
      stableSec: 30,
      pollSec: 30,
    },
    replies: [
      HOST_STATE("2026-12-23T10:05:00.0000000Z"),
      HOST_STATE("2026-12-23T10:05:00.0000000Z"),
    ],
  },
  {
    method: "consoleThumbnail",
    args: { vmName: "vm1" },
    replies: [{
      vmName: "vm1",
      width: 640,
      height: 480,
      imageBytes: 614400,
      pngBase64:
        "iVBORw0KGgoAAAANSUhEUgAAAoAAAAHgAQAAAAAdquFJAAAAPUlEQVR4nO3BAQ0AAADCoPdPbQ43oAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADgzwCX4AAB9Dl2RwAAAABJRU5ErkJggg==",
    }],
  },
  {
    method: "guestExec",
    args: {
      vmName: "vm1",
      user: "Administrator",
      password: ADMIN_FIXTURE,
      script: "hostname",
    },
    replies: [{
      vmName: "vm1",
      output: "VM1\n",
      exitStatus: 0,
      truncated: false,
    }],
  },
];

let queue: string[] = [];
let spawned = 0;
/** Every PowerShell script the methods sent, argv or stdin, in order. */
let sent: string[] = [];
/** Every spawn's full argv and stdin text, in order, for the golden test. */
let raw: { argv: string[]; stdin: string | null }[] = [];

class FakeCommand {
  args: string[];
  cmd: string;
  constructor(cmd: string, opts: unknown) {
    this.cmd = cmd;
    this.args = (opts as { args?: string[] }).args ?? [];
  }
  spawn() {
    if (this.cmd === "scp") {
      raw.push({
        argv: [
          this.cmd,
          ...this.args.slice(0, -2),
          "/fixture.vhdx",
          this.args.at(-1)!,
        ],
        stdin: null,
      });
      return { status: Promise.resolve({ success: true }) };
    }
    const reply = queue.shift();
    if (reply === undefined) throw new Error("fake ssh: no reply queued");
    spawned++;
    const remote = this.args.at(-1) ?? "";
    const encoded = /-EncodedCommand (\S+)/.exec(remote);
    const isLauncher = encoded !== null &&
      new TextDecoder("utf-16le").decode(
        Uint8Array.from(atob(encoded[1]), (c) => c.charCodeAt(0)),
      ).includes("[Console]::In");
    if (encoded && !isLauncher) {
      sent.push(
        new TextDecoder("utf-16le").decode(
          Uint8Array.from(atob(encoded[1]), (c) => c.charCodeAt(0)),
        ),
      );
    }
    const chunks: Uint8Array[] = [];
    const record: { argv: string[]; stdin: string | null } = {
      argv: [this.cmd, ...this.args],
      stdin: null,
    };
    raw.push(record);
    return {
      stdout: new Blob([new TextEncoder().encode(reply)]).stream(),
      stderr: new Blob([]).stream(),
      status: Promise.resolve({ code: 0, success: true, signal: null }),
      stdin: new WritableStream<Uint8Array>({
        write(c) {
          chunks.push(c);
        },
        close() {
          const text = new TextDecoder().decode(
            Uint8Array.from(chunks.flatMap((c) => [...c])),
          );
          record.stdin = text;
          try {
            sent.push(String(JSON.parse(text).script));
          } catch {
            sent.push(text);
          }
        },
      }),
      kill() {},
    };
  }
}

/**
 * Runs one method against queued replies. Writes go to `written`, which the
 * caller may own, so a test can see writes made before a rejection.
 */
async function run(c: Case, replies: unknown[], written: unknown[] = []) {
  const ids: string[] = [];
  const specs: string[] = [];
  const real = Deno.Command;
  const clock = { ...waitClock };
  let fakeNow = 0;
  waitClock.now = () => fakeNow;
  waitClock.sleep = (ms: number) => {
    fakeNow += ms;
    return Promise.resolve();
  };
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = FakeCommand;
  queue = replies.map((r) => JSON.stringify(r));
  spawned = 0;
  const silent = () => {};
  const ctx = {
    globalArgs: GLOBAL,
    signal: new AbortController().signal,
    logger: { info: silent, warning: silent, debug: silent, error: silent },
    writeResource: (spec: string, id: string, data: unknown) => {
      ids.push(id);
      specs.push(spec);
      written.push(data);
      return Promise.resolve({ spec, id });
    },
    readResource: () => Promise.resolve(undefined),
  };
  const fixture = c.method === "uploadImage"
    ? await Deno.makeTempFile({ suffix: ".vhdx" })
    : undefined;
  try {
    if (fixture) await Deno.writeTextFile(fixture, "abc");
    const def = model.methods[c.method];
    // deno-lint-ignore no-explicit-any
    const args = (def.arguments as any).parse(
      fixture ? { ...c.args, localPath: fixture } : c.args,
    );
    // deno-lint-ignore no-explicit-any
    await (def.execute as any)(args, ctx);
    return { ids, specs, written, left: queue.length };
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
    Object.assign(waitClock, clock);
    if (fixture) await Deno.remove(fixture);
  }
}

/** A value of the wrong type for whatever `v` is. */
function wrongType(v: unknown): unknown {
  if (typeof v === "string" || v === null) return 12345;
  return MARK;
}

/** Each defect applied to a reply's first field, or to the whole object. */
function defects(reply: Json): [string, Json][] {
  const [k] = Object.keys(reply);
  const { [k]: _gone, ...missing } = reply;
  return [
    ["unknown key", { ...reply, [MARK]: MARK }],
    ["missing key", missing],
    ["wrong type", { ...reply, [k]: wrongType(reply[k]) }],
  ];
}

Deno.test("every method is covered by a boundary case", () => {
  assertEquals(
    new Set(CASES.map((c) => c.method)),
    new Set(Object.keys(model.methods)),
  );
  assertEquals(CASES.length, 27);
});

Deno.test("every method accepts its arguments with the model's globals added", () => {
  // Swamp merges globals before validation. A shared name can supply a
  // missing argument or replace a method default, even on a non-strict schema.
  for (const m of [model, host, vm, image, updates]) {
    const globals = m.globalArguments.parse(GLOBAL);
    for (const [name, method] of Object.entries(m.methods)) {
      const c = CASES.find((c) => c.method === name)!;
      const schema = method.arguments;
      const label = m.type + "." + name;
      const shape = (schema as unknown as {
        shape: Record<string, { parse(value: unknown): unknown }>;
      }).shape;
      for (const key of Object.keys(m.globalArguments.shape)) {
        assertFalse(key in shape, label + " shares " + key);
      }
      const args = { ...c.args };
      delete args.timeoutSec;
      const parsed = schema.safeParse({ ...globals, ...args });
      assert(parsed.success, label + " refuses the globals");
      const data = parsed.data as Json;
      for (const key of Object.keys(globals)) {
        assertFalse(key in data, label + " keeps " + key);
      }
      if ("timeoutSec" in shape) {
        assertEquals(data.timeoutSec, shape.timeoutSec.parse(undefined), label);
      }
    }
  }
});

for (const c of CASES) {
  Deno.test(`${c.method}: the globals in the arguments do not reach the host`, async () => {
    sent = [];
    await run({ ...c, args: { ...GLOBAL, ...c.args } }, c.replies);
    for (const text of sent) assertFalse(text.includes(GLOBAL.host));
  });
}

for (const c of CASES) {
  Deno.test(`${c.method}: the valid replies are accepted end to end`, async () => {
    const { left } = await run(c, c.replies);
    assertEquals(left, 0, "every queued reply was consumed");
  });

  c.replies.forEach((reply, i) => {
    for (const [label, bad] of defects(reply)) {
      Deno.test(`${c.method}: reply ${i + 1} with ${label} is refused`, async () => {
        const replies = [
          ...c.replies.slice(0, i),
          bad,
          ...c.replies.slice(i + 1),
        ];
        // A failed resize reply triggers one read-only check.
        const recover =
          ["resizeDisk", "attachIso", "detachIso"].includes(c.method) &&
          i === 1;
        if (recover) replies.push(c.replies[0]);
        const written: unknown[] = [];
        const err = await assertRejects(() => run(c, replies, written));
        const message = (err as Error).message;
        assertStringIncludes(message, "did not match the expected shape");
        assertFalse(message.includes(MARK), "injected text echoed");
        assertFalse(message.includes("12345"), "injected value echoed");
        assertEquals(written.length, 0, "a resource was written");
        assertEquals(
          spawned,
          i + 1 + Number(recover),
          "the method went on past the bad reply",
        );
      });
    }
  });
}

const ALT = (method: Case["method"]) => CASES.find((c) => c.method === method)!;

Deno.test("buildWindowsImage's owner and editions replies are closed too", async () => {
  const c = ALT("buildWindowsImage");
  await assertRejects(
    () => run(c, [{ owner: "vm1" }]),
    Error,
    "image is in use by a VM",
  );
  await assertRejects(
    () => run(c, [{ editions: ["A", "B"] }]),
    Error,
    "edition must match exactly one edition",
  );
  for (
    const bad of [
      { owner: "vm1", [MARK]: 1 },
      { owner: 7 },
      { editions: ["A"], [MARK]: 1 },
      { editions: "A" },
      { owner: "vm1", editions: ["A"] },
    ]
  ) {
    await assertRejects(
      () => run(c, [bad]),
      Error,
      "did not match the expected shape",
    );
  }
});

Deno.test("provisionWindows's failure reply is parsed whole, never defaulted", async () => {
  const c = ALT("provisionWindows");
  const failure = { failed: "start", rotated: false, cleanup: "removed" };
  const ok = await assertRejects(() => run(c, [failure]));
  assertStringIncludes((ok as Error).message, "start");
  for (
    const bad of [
      { failed: "start", cleanup: "removed" },
      { failed: "start", rotated: "false", cleanup: "removed" },
      { failed: "start", rotated: 0, cleanup: "removed" },
      { failed: "start", rotated: false },
      { failed: "elsewhere", rotated: false, cleanup: "removed" },
      { failed: "start", rotated: false, cleanup: "gone" },
      { ...failure, [MARK]: 1 },
      { ...failure, ...VM_CREATED },
    ]
  ) {
    const err = await assertRejects(() => run(c, [bad]));
    assertStringIncludes(
      (err as Error).message,
      "did not match the expected shape",
      JSON.stringify(bad),
    );
  }
});

Deno.test("waitReady's three replies are closed and mutually exclusive", async () => {
  const c = ALT("waitReady");
  await assertRejects(
    () => run(c, [{ failed: true, heartbeat: "Error" }]),
    Error,
    "waitReady failed on heartbeat Error",
  );
  await assertRejects(
    () => run(c, [{ timeout: "ipv4", heartbeat: null }]),
    Error,
    "waitReady timed out waiting for ipv4",
  );
  for (
    const bad of [
      { failed: true, heartbeat: "OkApplicationsHealthy" },
      { failed: "yes", heartbeat: "Error" },
      { failed: true },
      { timeout: "forever", heartbeat: null },
      { timeout: "tcp" },
      { timeout: "tcp", heartbeat: null, failed: true },
      { ...VM_READY, heartbeat: "Error" },
      { ...VM_READY, failed: true },
      { ...VM_READY, ipv4: undefined },
      VM_CREATED,
    ]
  ) {
    const err = await assertRejects(() => run(c, [bad]));
    assertStringIncludes(
      (err as Error).message,
      "did not match the expected shape",
      JSON.stringify(bad),
    );
  }
});

Deno.test("a reply that is not a single JSON object is refused", async () => {
  const real = Deno.Command;
  for (const raw of ["[]", "not json", '[{"state":"Off"},{"state":"Off"}]']) {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = FakeCommand;
    queue = [raw];
    try {
      const err = await assertRejects(() =>
        // deno-lint-ignore no-explicit-any
        (model.methods.start.execute as any)(
          { vmName: "vm1" },
          {
            globalArgs: GLOBAL,
            signal: new AbortController().signal,
            logger: { info() {}, warning() {} },
            writeResource: () => Promise.resolve({}),
          },
        )
      );
      assert(!(err as Error).message.includes("Off"), raw);
    } finally {
      // deno-lint-ignore no-explicit-any
      (Deno as any).Command = real;
    }
  }
});

Deno.test("nested rows are closed: an unknown key at any depth is refused", async () => {
  const discover = ALT("discover");
  // deno-lint-ignore no-explicit-any
  const d = discover.replies[0] as any;
  const nested: [Case, Json[]][] = [
    [discover, [{ ...d, host: { ...d.host, [MARK]: 1 } }]],
    [discover, [{ ...d, vms: [{ ...d.vms[0], [MARK]: 1 }] }]],
    // A raw TimeSpan, as Windows PowerShell would serialise it unprojected.
    [discover, [{
      ...d,
      vms: [{ ...d.vms[0], Uptime: { TotalSeconds: 0, Ticks: 0, Days: 0 } }],
    }]],
    [discover, [{ ...d, switches: [{ ...d.switches[0], [MARK]: 1 }] }]],
    [ALT("removeCheckpoint"), [CPS({ ...CP, [MARK]: 1 })]],
    [ALT("delete"), [STATE("Off"), {
      folder: "absent",
      diskCount: 1,
      results: [{ index: 0, removed: true, [MARK]: 1 }],
    }]],
  ];
  for (const [c, replies] of nested) {
    const err = await assertRejects(() => run(c, replies));
    const message = (err as Error).message;
    assertStringIncludes(message, "did not match the expected shape", c.method);
    assertFalse(message.includes(MARK));
  }
});

Deno.test("buildWindowsImage records unverified reuse", async () => {
  sent = [];
  const reuse = "reused, contents not verified";
  const { written } = await run(ALT("buildWindowsImage"), [{
    ...IMAGE,
    reuse,
  }]);
  assertStringIncludes(
    sent[0],
    `$prior | Add-Member -NotePropertyName reuse -NotePropertyValue '${reuse}'`,
  );
  assertEquals(written[0], { ...IMAGE, reuse });
});

Deno.test("buildWindowsImage refuses a reply about another image", async () => {
  const c = ALT("buildWindowsImage");
  // The good reply is written.
  const ok: unknown[] = [];
  await run(c, [IMAGE], ok);
  assertEquals(ok.length, 1);
  // Same image in another case: one file on Windows, still accepted.
  const upper: unknown[] = [];
  await run(c, [{ ...IMAGE, path: "C:\\IMAGES\\WS.VHDX" }], upper);
  assertEquals(upper.length, 1);
  for (
    const reply of [
      { ...IMAGE, path: "C:\\images\\other.vhdx" },
      { ...IMAGE, isoPath: "C:\\iso\\other.iso" },
      { ...IMAGE, edition: "Windows Server 2025 Datacenter" },
      { ...IMAGE, sizeGb: 65 },
    ]
  ) {
    const written: unknown[] = [];
    await assertRejects(
      () => run(c, [reply], written),
      Error,
      "target mismatch",
    );
    assertEquals(written.length, 0);
  }
});

Deno.test("every script a method sends defines each helper it calls", async () => {
  const helpers = [
    "Test-SameText",
    "Test-SameName",
    "Test-TextIn",
    "Test-Present",
    "Assert-CaseInsensitivePath",
    "Get-FolderCaseSensitive",
    "Get-FileIdentity",
    "Get-NativeFile",
    "Open-ForAttributes",
    "Get-DiskChain",
    "Get-DeleteChain",
    "Get-DiskIdentity",
    "Get-VmDrivePaths",
    "Find-AttachedDisk",
    "Get-HostState",
    "Get-BootOrder",
    "Enter-InstallLock",
  ];
  let checked = 0;
  for (const c of CASES) {
    sent = [];
    try {
      await run(c, c.replies);
    } catch {
      // A method may stop after its scripts were sent; what was sent counts.
    }
    assert(sent.length > 0, `${c.method} sent no script`);
    for (const script of sent) {
      checked++;
      for (const h of helpers) {
        const calls = script.split("\n").some((l) =>
          !/^\s*#/.test(l) && new RegExp(`(^|[^-\\w])${h}(?![-\\w])`).test(l) &&
          !l.includes(`function ${h}`)
        );
        if (calls) {
          assertStringIncludes(
            script,
            `function ${h}`,
            `${c.method} calls ${h}`,
          );
        }
      }
    }
  }
  assert(checked >= CASES.length);
});

Deno.test("a delete that keeps disks refuses a reply that reports disks", async () => {
  const c = ALT("delete");
  await assertRejects(
    () =>
      run(c, [
        STATE("Off"),
        {
          folder: "absent",
          diskCount: 2,
          results: [{ index: 0, removed: true }],
        },
        STATE(null),
      ]),
    Error,
    "reported disk results for a delete that keeps disks",
  );
});

Deno.test("provisionWindows: a reply that proves nothing warns and writes nothing", async () => {
  const c = ALT("provisionWindows");
  const warning =
    "the one-time password set during setup may still be valid on that disk";
  for (
    const reply of [
      { ...VM_CREATED, name: "other", state: "Running" }, // another VM
      { failed: "configure", rotated: true, cleanup: "none" }, // disagrees
      { nope: 1 }, // unusable
    ]
  ) {
    const written: unknown[] = [];
    const err = await assertRejects(() => run(c, [reply], written));
    assertStringIncludes((err as Error).message, warning);
    assertEquals(written.length, 0);
  }
  // A proven removal does not warn about the password.
  const removed = await assertRejects(() =>
    run(c, [{ failed: "start", rotated: false, cleanup: "removed" }])
  );
  assertFalse((removed as Error).message.includes(warning));
});

Deno.test("a failed confirming read never claims disks a bad reply did not account for", async () => {
  const c = ALT("delete");
  // The confirming read has no reply queued, so it fails.
  const err = await assertRejects(() =>
    run(c, [STATE("Off"), { folder: "absent", diskCount: 1, results: [] }])
  );
  const msg = (err as Error).message;
  assertFalse(msg.includes("accounted for ("), msg);
  assertStringIncludes(msg, "keeps disks");
  assertStringIncludes(msg, "confirming read failed");
});

// --- provisionLinux and waitReady's neighbour fallback ----------------------

Deno.test("provisionLinux refuses a reply whose settings differ from the request", async () => {
  const c = ALT("provisionLinux");
  const ok = c.replies[0];
  for (
    const bad of [
      { ...ok, secureBoot: "On", secureBootTemplate: "x" },
      { ...ok, secureBootTemplate: "MicrosoftUEFICertificateAuthority" },
      { ...ok, nestedVirtualization: false },
      { ...ok, name: "vm2" },
    ]
  ) {
    const written: unknown[] = [];
    await assertRejects(() => run(c, [bad], written));
    assertEquals(written.length, 0, "a resource was written");
  }
});

Deno.test("provisionLinux sends the seed in data, never as script text", async () => {
  const c = ALT("provisionLinux");
  sent = [];
  await run(c, c.replies);
  assertEquals(sent.length, 1);
  assertFalse(sent[0].includes("AAAAC3NzaC1lZDI1NTE5"), "key in script text");
  assertStringIncludes(sent[0], "$Data.userData");
});

Deno.test("waitReady stores where a neighbour-table address came from", async () => {
  const c = ALT("waitReady");
  const written: unknown[] = [];
  const { specs } = await run(
    { ...c, args: { vmName: "vm1", addressFrom: "kvp-or-neighbor" } },
    [{ ...VM_READY, addressSource: "neighbor" }],
    written,
  );
  assertEquals(written.length, 1);
  assertEquals(specs, ["vmReady"]);
  assertEquals(model.resources.vmReady.schema.parse(written[0]), written[0]);
  model.resources.vm.schema.parse(written[0]);
  assertStringIncludes(JSON.stringify(written), '"addressSource":"neighbor"');
});

Deno.test("waitReady refuses two neighbour addresses for one MAC", async () => {
  const c = ALT("waitReady");
  const written: unknown[] = [];
  await assertRejects(
    () =>
      run(
        { ...c, args: { vmName: "vm1", addressFrom: "kvp-or-neighbor" } },
        [{ ambiguous: true, heartbeat: "OkApplicationsHealthy" }],
        written,
      ),
    Error,
    "more than one IPv4 address",
  );
  assertEquals(written.length, 0);
  await assertRejects(
    () => run(c, [{ ambiguous: true, heartbeat: "x", [MARK]: 1 }], written),
    Error,
    "did not match the expected shape",
  );
});

for (const method of ["setProcessor", "setMemory"] as const) {
  const c = ALT(method);
  Deno.test(method + ": exact confirmation before SSH", async () => {
    await assertRejects(
      () => run({ ...c, args: { ...c.args, confirmName: "VM1" } }, c.replies),
      Error,
      "confirmName",
    );
    assertEquals(spawned, 0);
    assert(model.checks["host-answers"].appliesTo.includes(method));
  });

  Deno.test(
    method + ": host guards precede all changes and read-back follows",
    async () => {
      sent = [];
      const { written, specs } = await run(c, c.replies);
      assertEquals(specs, ["vmSettings"]);
      assertEquals(
        model.resources.vmSettings.schema.parse(written[0]),
        c.replies[0],
      );
      assertEquals(sent.length, 1);
      const script = sent[0];
      const first = script.indexOf("Set-");
      assert(first > 0);
      const guards = script.slice(0, first);
      assertStringIncludes(guards, "expected exactly one VM");
      assertStringIncludes(guards, "Test-SameText $vm.State.ToString() 'Off'");
      assertStringIncludes(guards, "throw 'VM must be Off'");
      assertStringIncludes(guards, "Get-VMMemory -VM $vm");
      assertStringIncludes(guards, "throw 'dynamic memory must be off'");
      const changes = script.slice(first);
      for (
        const line of changes.split("\n").filter((v) => v.includes("Set-"))
      ) {
        assert(/Set-VM(?:Processor|Memory)? -VM \$vm /.test(line));
      }
      if (method === "setProcessor") {
        assertStringIncludes(guards, "Get-VMSnapshot -VM $vm");
        assertStringIncludes(guards, "throw 'VM must have no checkpoints'");
        assertStringIncludes(changes, "-AutomaticStopAction ShutDown");
        assertStringIncludes(
          changes,
          "Test-SameText $vm.AutomaticStopAction.ToString() 'ShutDown'",
        );
        assert(
          changes.indexOf("Get-VMProcessor") >
            changes.lastIndexOf("Set-VMProcessor"),
        );
        assertStringIncludes(changes, "throw 'CPU count read-back differs'");
        assertStringIncludes(
          changes,
          "throw 'nested virtualization read-back differs'",
        );
      } else {
        assertStringIncludes(
          changes,
          "-StartupBytes $bytes -DynamicMemoryEnabled $false",
        );
        assert(
          changes.indexOf("Get-VMMemory") > changes.indexOf("Set-VMMemory"),
        );
        assertStringIncludes(
          changes,
          "throw 'static memory read-back differs'",
        );
      }
      assertFalse(
        /Get-VMHardDiskDrive|Get-VHD|diskPath|parentPath/i.test(script),
      );
      assertStringIncludes(
        script,
        "automaticStopAction = $vm.AutomaticStopAction.ToString()",
      );
      assertStringIncludes(
        script,
        method === "setProcessor"
          ? "$startupBytes = $vm.MemoryStartup"
          : "$startupBytes = $memory.Startup",
      );
      assertEquals(written, c.replies);
      assertEquals(model.resources.vm.schema.parse(written[0]), c.replies[0]);
    },
  );

  Deno.test(
    method +
      ": the settings reply excludes disk fields and requires the stop action",
    async () => {
      for (
        const extra of [{ diskPath: null }, { parentPath: null }, {
          automaticStopAction: undefined,
        }, { automaticStopAction: "unknown" }]
      ) {
        const written: unknown[] = [];
        await assertRejects(
          () => run(c, [{ ...c.replies[0], ...extra }], written),
          Error,
          "did not match the expected shape",
        );
        assertEquals(written, []);
      }
    },
  );

  Deno.test(method + ": a mismatched read-back writes nothing", async () => {
    for (
      const wrong of method === "setProcessor"
        ? [{ cpuCount: 4 }, { nestedVirtualization: false }, {
          automaticStopAction: "Save",
        }]
        : [{ startupBytes: 1024 }]
    ) {
      const written: unknown[] = [];
      await assertRejects(
        () => run(c, [{ ...c.replies[0], ...wrong }], written),
        Error,
        "read-back differs",
      );
      assertEquals(written, []);
    }
  });
}

Deno.test("processor and memory argument limits, including false without a count", () => {
  const args = { vmName: "vm1", confirmName: "vm1" };
  const processor = model.methods.setProcessor.arguments;
  const memory = model.methods.setMemory.arguments;
  assertFalse(processor.safeParse(args).success);
  assert(processor.safeParse({ ...args, nestedVirtualization: false }).success);
  for (const cpuCount of [0, 1, 1.5, 64, 65]) {
    assertEquals(
      processor.safeParse({ ...args, cpuCount }).success,
      [1, 64].includes(cpuCount),
    );
  }
  for (const memoryGb of [undefined, 0, 1, 1.5, 256, 257]) {
    assertEquals(
      memory.safeParse({ ...args, memoryGb }).success,
      memoryGb === 1 || memoryGb === 256,
    );
  }
});

Deno.test("discover reads nesting and generation-specific Secure Boot in one call", async () => {
  const c = ALT("discover");
  const reply = c.replies[0];
  const vm = (reply.vms as Json[])[0];
  sent = [];
  const { written } = await run(c, [{
    ...reply,
    vms: [vm, {
      ...vm,
      Name: "vm2",
      SecureBoot: "Off",
      NestedVirtualization: true,
    }, { ...vm, Name: "vm3", Generation: 1, SecureBoot: null }],
  }]);
  assertEquals(sent.length, 1);
  assertStringIncludes(sent[0], "Get-VMProcessor -VM $vm");
  assertStringIncludes(
    sent[0],
    "(Get-VMFirmware -VM $vm).SecureBoot.ToString()",
  );
  assertEquals(
    (written.slice(1, 4) as Json[]).map((
      v,
    ) => [v.nestedVirtualization, v.secureBoot]),
    [[false, "On"], [true, "Off"], [false, null]],
  );
  for (
    const bad of [
      { Generation: 1 },
      { SecureBoot: null },
      { SecureBoot: undefined },
      { NestedVirtualization: undefined },
      { NestedVirtualization: 0 },
    ]
  ) {
    await assertRejects(() => run(c, [{ ...reply, vms: [{ ...vm, ...bad }] }]));
  }
});

Deno.test("consoleThumbnail bounds the dimensions and defaults to 640 by 480", () => {
  const schema = model.methods.consoleThumbnail.arguments;
  const args = { vmName: "vm1" };
  assertEquals(schema.parse(args), { ...args, width: 640, height: 480 });
  for (const [width, height] of [[80, 60], [1024, 768]]) {
    assert(schema.safeParse({ ...args, width, height }).success);
  }
  for (
    const bad of [
      { vmName: "" },
      { width: 79 },
      { width: 1025 },
      { width: 80.5 },
      { height: 59 },
      { height: 769 },
      { height: 60.5 },
    ]
  ) {
    assertFalse(schema.safeParse({ ...args, ...bad }).success);
  }
});

Deno.test("consoleThumbnail checks the running VM, CIM result and PNG before writing", async () => {
  const c = ALT("consoleThumbnail");
  sent = [];
  const { written } = await run(c, c.replies);
  assertEquals(sent.length, 1);
  const script = sent[0];
  const call = script.indexOf("GetVirtualSystemThumbnailImage");
  assert(call > 0);
  const before = script.slice(0, call);
  assertStringIncludes(before, "Test-SameName $_.Name $Data.vmName");
  assertStringIncludes(before, "$hits.Count -ne 1");
  assertStringIncludes(
    before,
    "if (-not (Test-SameText $vm.State.ToString() 'Running')) { throw",
  );
  assertStringIncludes(
    before,
    `Msvm_ComputerSystem -Filter "Name='$($vm.Id)'"`,
  );
  assertStringIncludes(before, "if ($system.Count -ne 1) { throw");
  assertStringIncludes(
    before,
    "Get-CimAssociatedInstance -InputObject $system[0] -ResultClassName Msvm_VirtualSystemSettingData",
  );
  assertStringIncludes(
    before,
    "Test-SameText $_.VirtualSystemType 'Microsoft:Hyper-V:System:Realized'",
  );
  assertStringIncludes(
    before,
    "$service.Count -ne 1 -or $settings.Count -ne 1",
  );
  assertStringIncludes(script, "TargetSystem=$settings[0]");
  assertStringIncludes(script, "$expected = 2 * $w * $h");
  assertStringIncludes(
    script,
    "$imageBytes = $rgb.Length",
  );
  assertStringIncludes(script, "if ($imageBytes.Equals($expected + 4)) {");
  assertStringIncludes(script, "[Array]::Copy($rgb, 4, $frame, 0, $expected)");
  assertStringIncludes(script, "$rgb = $frame");
  assertStringIncludes(script, "$rgb.Length -ne (2 * $w * $h)");
  assertStringIncludes(script, "for ($y = 0; $y -lt $h; $y++)");
  assertStringIncludes(
    script,
    "Marshal]::Copy($rgb, $y * $w * 2, $row, $w * 2)",
  );
  assertStringIncludes(script, "imageBytes=$imageBytes");
  assertStringIncludes(script, "actualBytes=[int]$rgb.Length");
  assertStringIncludes(script, "$result.ReturnValue -ne 0");
  assertStringIncludes(script, "Format16bppRgb565");
  assertStringIncludes(script, "$png.Length -gt 2097152");
  const spec = model.resources.consoleThumbnail;
  assertEquals(spec.lifetime, "7d");
  const record = spec.schema.parse(written[0]);
  assertEquals(written, [{
    ...c.replies[0],
    vmName: "vm1",
    takenAt: record.takenAt,
  }]);
  // One byte over the limit has the same base64 length as the limit.
  const prefix = atob(String(c.replies[0].pngBase64));
  for (
    const bytes of [
      prefix.slice(1),
      prefix.replace("IHDR", "IDAT"),
      prefix.slice(0, -1),
      prefix + "x",
      prefix.slice(0, -12),
    ]
  ) {
    const writes: unknown[] = [];
    await assertRejects(
      () => run(c, [{ ...c.replies[0], pngBase64: btoa(bytes) }], writes),
      Error,
      "invalid-png",
    );
    assertEquals(writes, []);
  }
  const oversized = btoa(
    prefix.slice(0, -12).padEnd(2097153 - 12, "a") + prefix.slice(-12),
  );
  for (
    const bad of [{ width: 641 }, { height: 481 }, { pngBase64: "invalid" }, {
      imageBytes: 614400,
      pngBase64: "YWJj",
    }, { pngBase64: oversized }]
  ) {
    const writes: unknown[] = [];
    await assertRejects(() => run(c, [{ ...c.replies[0], ...bad }], writes));
    assertEquals(writes, []);
  }
});

Deno.test("consoleThumbnail skips the header and keeps the first and last pixels", async () => {
  const c = ALT("consoleThumbnail");
  sent = [];
  await run(c, c.replies);
  // Read the source offset from the PowerShell sent to the fake host.
  const copy = sent[0].match(
    /\[Array\]::Copy\(\$rgb, (\d+), \$frame, 0, \$expected\)/,
  );
  assert(copy);
  const offset = Number(copy[1]);
  const frame = new Uint8Array([0, 0, 0x34, 0x12]);
  const rgb = new Uint8Array([1, 2, 3, 4, ...frame]);
  assertEquals(rgb.slice(offset, offset + frame.length), frame);
});

Deno.test("consoleThumbnail records both RGB565 lengths and rejects a partial extra word", async () => {
  const c = ALT("consoleThumbnail");
  const schema = model.resources.consoleThumbnail.schema;
  for (const imageBytes of [614400, 614404]) {
    const { written } = await run(c, [{ ...c.replies[0], imageBytes }]);
    assertEquals(schema.parse(written[0]).imageBytes, imageBytes);
  }
  const writes: unknown[] = [];
  await assertRejects(
    () => run(c, [{ ...c.replies[0], imageBytes: 614402 }], writes),
    Error,
    "unexpected-thumbnail-length (expected 614400 bytes, actual 614402 bytes)",
  );
  assertEquals(writes, []);
});

Deno.test("consoleThumbnail reports only byte counts on a length mismatch", async () => {
  const c = ALT("consoleThumbnail");
  const writes: unknown[] = [];
  for (const actualBytes of [0, 123456, 614402]) {
    const err = await assertRejects(
      () => run(c, [{ actualBytes }], writes),
      Error,
    );
    assertEquals(
      err.message,
      `consoleThumbnail: unexpected-thumbnail-length (expected 614400 bytes, actual ${actualBytes} bytes)`,
    );
  }
  for (
    const bad of [{ actualBytes: "private" }, { actualBytes: -1 }, {
      actualBytes: 1,
      detail: "private",
    }]
  ) {
    const err = await assertRejects(() => run(c, [bad], writes), Error);
    assert(!err.message.includes("private"));
    assert(!err.message.includes("unexpected-thumbnail-length"));
  }
  assertEquals(writes, []);
});

Deno.test("setNetworkAdapter selects one MAC and verifies the read-back", async () => {
  const c = ALT("setNetworkAdapter");
  const schema = model.methods.setNetworkAdapter.arguments;
  for (
    const bad of [
      { confirmName: "VM1" },
      { macAddress: "00155daabbc" },
      { macAddress: "00155daabbcg" },
      { macAddress: "000000000000" },
      { macAddressSpoofing: undefined },
      { macAddressSpoofing: "On" },
    ]
  ) {
    assertFalse(schema.safeParse({ ...c.args, ...bad }).success);
  }
  sent = [];
  assertEquals((await run(c, c.replies)).written, c.replies);
  assertEquals(sent.length, 1);
  const ps = sent[0];
  assertStringIncludes(
    ps,
    "if ($matchesByMac.Count -ne 1) { throw 'expected exactly one adapter with that MAC' }",
  );
  assertEquals(ps.split("$nic = Get-OneAdapter").length, 3);
  assertStringIncludes(
    ps,
    "Set-VMNetworkAdapter -VMNetworkAdapter $nic -MacAddressSpoofing $wanted",
  );
  assertFalse(ps.includes("VM must be Off"));
  for (
    const bad of [{ vmName: "vm2" }, { macAddress: "00155DAABBCD" }, {
      macAddressSpoofing: false,
    }]
  ) {
    const writes: unknown[] = [];
    await assertRejects(
      () => run(c, [{ ...c.replies[0], ...bad }], writes),
      Error,
      "network adapter read-back differs",
    );
    assertEquals(writes, []);
  }
});

Deno.test("discover normalises adapters and keeps only dotted non-link-local IPv4", async () => {
  const c = ALT("discover");
  const reply = c.replies[0];
  const vm = (reply.vms as Json[])[0];
  const nic = {
    MacAddress: "00155daAbBcC",
    MacAddressSpoofing: "On",
    VlanMode: "Access",
    AccessVlanId: 42,
    SwitchName: "lan",
    IPAddresses: [
      "192.0.2.1",
      "169.254.1.2",
      "::1",
    ],
  };
  const blank = {
    MacAddressSpoofing: "Off",
    VlanMode: "Untagged",
    AccessVlanId: 0,
    MacAddress: "",
    SwitchName: "",
    IPAddresses: [],
  };
  const withAdapters = (
    Adapters: unknown,
  ) => [{ ...reply, vms: [{ ...vm, Adapters }] }];
  sent = [];
  const { written } = await run(
    c,
    withAdapters([nic, blank, { ...blank, IPAddresses: ["2001:db8::1"] }, {
      ...blank,
      IPAddresses: null,
    }, {
      ...blank,
      VlanMode: "Trunk",
      MacAddress: "000000000000",
      SwitchName: null,
    }]),
  );
  assertEquals(sent.length, 1);
  assertStringIncludes(sent[0], "Get-VMNetworkAdapter -VM $vm");
  assertStringIncludes(
    sent[0],
    "Get-VMNetworkAdapterVlan -VMNetworkAdapter $nic",
  );
  assert(raw.at(-1)!.argv.at(-1)!.length < 8000);
  const empty = {
    macAddressSpoofing: false,
    vlanMode: "Untagged",
    vlanId: null,
    macAddress: null,
    switchName: null,
    ipv4: [],
  };
  assertEquals((written[1] as Json).adapters, [
    {
      macAddressSpoofing: true,
      vlanMode: "Access",
      vlanId: 42,
      macAddress: "00155DAABBCC",
      switchName: "lan",
      ipv4: ["192.0.2.1"],
    },
    empty,
    empty,
    { ...empty, ipv4: null },
    { ...empty, vlanMode: "Trunk" },
  ]);
  for (const ip of ["not-ip", "999.1.2.3", "127.1", "010.1.1.1"]) {
    const writes: unknown[] = [];
    const error = await assertRejects(
      () => run(c, withAdapters([{ ...nic, IPAddresses: [ip] }]), writes),
      Error,
      "invalid_union",
    );
    assert(!error.message.includes(ip));
    assertEquals(writes, []);
  }
  for (const count of [12, 68, 128]) {
    const result = await run(c, withAdapters(Array(count).fill(nic)));
    assertEquals(
      ((result.written[1] as Json).adapters as unknown[]).length,
      count,
    );
  }
  for (
    const bad of [
      undefined,
      Array(129).fill(nic),
      [{ ...nic, MacAddress: "bad" }],
      [{ ...nic, MacAddressSpoofing: "Unknown" }],
      [{ ...nic, AccessVlanId: 4095 }],
      [{ ...nic, SwitchName: undefined }],
      [{ ...nic, IPAddresses: undefined }],
      [{ ...nic, extra: true }],
    ]
  ) {
    const writes: unknown[] = [];
    await assertRejects(() => run(c, withAdapters(bad), writes));
    assertEquals(writes, []);
  }
});

// --- golden requests: the bytes each method sends, fixed before a refactor ---
//
// Every case runs against the fake host with fixed randomness. The full argv
// and the stdin text of every spawn, and every record written (timestamps
// masked), must equal hyperv/testdata/requests.golden.json. A move of code
// that changes one byte of a script, a launcher or a record fails here.
// Regenerate only on purpose: UPDATE_GOLDEN=1 deno test -A hyperv/.

const GOLDEN_URL = new URL("./testdata/requests.golden.json", import.meta.url);

/** Cases beyond the boundary set: the other argument paths of each method. */
const VARIANTS: (Case & { name: string })[] = [
  {
    name: "stop force",
    method: "stop",
    args: { vmName: "vm1", force: true },
    replies: ALT("stop").replies,
  },
  {
    name: "delete with disks and power-off",
    method: "delete",
    args: {
      vmName: "vm1",
      confirmName: "vm1",
      deleteDisks: true,
      confirmForcePowerOff: true,
    },
    replies: [
      STATE("Running"),
      {
        folder: "absent",
        diskCount: 1,
        results: [{ index: 0, removed: true }],
      },
      STATE(null),
    ],
  },
  {
    name: "createVm Linux template, copy",
    method: "createVm",
    args: {
      ...ALT("createVm").args,
      diskMode: "copy",
      secureBootTemplate: "MicrosoftUEFICertificateAuthority",
    },
    replies: [{ ...VM_CREATED, parentPath: null }],
  },
  {
    name: "provisionLinux Secure Boot on, differencing, packages, no sudo",
    method: "provisionLinux",
    args: {
      ...ALT("provisionLinux").args,
      secureBoot: "on",
      diskMode: "differencing",
      nestedVirtualization: false,
      guest: {
        hostname: "vm1",
        user: "ops",
        authorizedKeys: [LINUX_KEY],
        sudo: false,
        packages: ["linux-cloud-tools-virtual"],
      },
    },
    replies: [{
      ...ALT("provisionLinux").replies[0],
      parentPath: "C:\\images\\linux.vhdx",
      secureBoot: "On",
      secureBootTemplate: "MicrosoftUEFICertificateAuthority",
      nestedVirtualization: false,
    }],
  },
  {
    name: "waitReady with a port and the neighbour table",
    method: "waitReady",
    args: {
      vmName: "vm1",
      tcpPort: 22,
      timeoutSec: 120,
      addressFrom: "kvp-or-neighbor",
    },
    replies: [VM_READY],
  },
  {
    name: "guestExec storing output",
    method: "guestExec",
    args: { ...ALT("guestExec").args, storeOutput: true, timeoutSec: 30 },
    replies: ALT("guestExec").replies,
  },
];

Deno.test("a host reply for a different VM cannot supply a record name", async () => {
  for (
    const method of [
      "attachIso",
      "detachIso",
      "consoleThumbnail",
      "guestExec",
      "setNetworkAdapter",
      "checkpoint",
    ] as const
  ) {
    const c = structuredClone(ALT(method));
    if (method === "checkpoint") {
      c.replies[c.replies.length - 1] = CPS({ ...CP, VMName: "other" });
    } else {
      c.replies[0].vmName = "other";
    }
    const writes: unknown[] = [];
    await assertRejects(
      () => run(c, c.replies, writes),
      Error,
      method === "setNetworkAdapter"
        ? "network adapter read-back differs"
        : "VM result target mismatch",
    );
    assertEquals(writes, [], method);
  }
});

Deno.test("VM records use the host spelling even when caller case differs", async () => {
  const hostName = "vM1";
  function hostReplies(c: Case): Step[] {
    return JSON.parse(
      JSON.stringify(c.replies),
      (key, value) =>
        ["Name", "name", "vmName", "VMName"].includes(key) && value === "vm1"
          ? hostName
          : value,
    );
  }
  const discover = ALT("discover");
  const inventory = await run(discover, hostReplies(discover));
  const vmId = inventory
    .ids[inventory.written.findIndex((row) => (row as Json).name === hostName)];
  assert(vmId);
  for (
    const method of [
      "createVm",
      "provisionWindows",
      "provisionLinux",
      "setProcessor",
      "setMemory",
      "waitReady",
      "attachIso",
      "detachIso",
      "consoleThumbnail",
      "guestExec",
      "checkpoint",
      "restoreCheckpoint",
      "removeCheckpoint",
      "setNetworkAdapter",
      "resizeDisk",
    ] as const
  ) {
    const c = structuredClone(ALT(method));
    if (method === "removeCheckpoint") {
      const remaining = { ...CP, Name: "cp2" };
      c.replies = [CPS(CP, remaining), DONE, CPS(remaining), CPS(remaining)];
    }
    c.replies = hostReplies(c);
    c.args.vmName = hostName;
    if ("confirmName" in c.args) c.args.confirmName = hostName;
    const expected = await withFixedRandom(() => run(c, c.replies));
    const args = {
      ...c.args,
      vmName: "Vm1",
      ...("confirmName" in c.args ? { confirmName: "Vm1" } : {}),
    };
    const actual = await withFixedRandom(() => run({ ...c, args }, c.replies));
    assertEquals(actual.ids, expected.ids, method);
    assertEquals(actual.written.length, 1, method);
    const row = actual.written[0] as Json;
    assertEquals(row.vmName ?? row.name, hostName, method);
    if (
      method === "setProcessor" || method === "setMemory" ||
      method === "waitReady"
    ) {
      assert(actual.ids[0] !== vmId);
    } else if (!("vmName" in row)) assertEquals(actual.ids, [vmId], method);
  }
});

/** Replace crypto randomness with a counter for the duration of fn. */
async function withFixedRandom<T>(fn: () => Promise<T>): Promise<T> {
  const realValues = crypto.getRandomValues.bind(crypto);
  const realUuid = crypto.randomUUID.bind(crypto);
  let n = 0;
  // deno-lint-ignore no-explicit-any
  (crypto as any).getRandomValues = <A extends ArrayBufferView | null>(
    a: A,
  ) => {
    if (a) {
      const bytes = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
      for (let i = 0; i < bytes.length; i++) bytes[i] = (n++ * 37 + 11) & 0xff;
    }
    return a;
  };
  let u = 0;
  // deno-lint-ignore no-explicit-any
  (crypto as any).randomUUID = () =>
    `00000000-0000-4000-8000-${(u++).toString(16).padStart(12, "0")}`;
  try {
    return await fn();
  } finally {
    // deno-lint-ignore no-explicit-any
    (crypto as any).getRandomValues = realValues;
    // deno-lint-ignore no-explicit-any
    (crypto as any).randomUUID = realUuid;
  }
}

// Keep host timestamps from the fixtures exact. Only the local clock varies.
const clockFields: Partial<Record<Case["method"], string>> = {
  uploadImage: "uploadedAt",
  updatesScan: "scannedAt",
  updatesInstall: "installedAt",
  restartHost: "requestedAt",
  waitHost: "checkedAt",
  consoleThumbnail: "takenAt",
};

async function captureGolden(): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  const all = [
    ...CASES.map((c) => ({ ...c, name: c.method })),
    ...VARIANTS,
  ];
  for (const c of all) {
    raw = [];
    const written: unknown[] = [];
    await withFixedRandom(() => run(c, c.replies, written));
    if (c.method === "uploadImage") (written[0] as Json).elapsedMs = 0;
    const field = clockFields[c.method];
    if (field) {
      const row = written[0] as Json;
      assert(
        typeof row[field] === "string" &&
          new Date(row[field]).toISOString() === row[field],
      );
      row[field] = "<now>";
    }
    out[c.name] = {
      spawns: raw,
      written: JSON.parse(JSON.stringify(written)),
    };
  }
  return out;
}

Deno.test("golden: every method sends and writes exactly the recorded bytes", async () => {
  const actual = await captureGolden();
  if (Deno.env.get("UPDATE_GOLDEN") === "1") {
    await Deno.writeTextFile(
      GOLDEN_URL,
      JSON.stringify(actual, null, 2) + "\n",
    );
  }
  const expected = JSON.parse(await Deno.readTextFile(GOLDEN_URL));
  assertEquals(Object.keys(actual).sort(), Object.keys(expected).sort());
  for (const name of Object.keys(expected)) {
    assertEquals(actual[name], expected[name], `golden differs: ${name}`);
  }
});

Deno.test("golden: the capture is deterministic", async () => {
  assertEquals(
    JSON.stringify(await captureGolden()),
    JSON.stringify(await captureGolden()),
  );
});

Deno.test("delete reports a folder it could not remove without failing", async () => {
  const c = ALT("delete");
  for (
    const folder of [
      "removed",
      "absent",
      "kept-files",
      "kept-not-own",
      "remove-failed",
    ]
  ) {
    await run(c, [
      STATE("Off"),
      { folder, diskCount: 0, results: [] },
      STATE(null),
    ]);
  }
  await assertRejects(
    () => run(c, [STATE("Off"), { folder: "gone", diskCount: 0, results: [] }]),
    Error,
    "did not match the expected shape",
  );
});

Deno.test("discover keeps the inventory when free memory is unavailable", async () => {
  const c = ALT("discover");
  const reply = structuredClone(c.replies[0]) as {
    host: { FreeMemoryBytes: number | null };
  };
  reply.host.FreeMemoryBytes = null;
  const { written } = await run(c, [reply]);
  assertEquals((written[0] as Json).freeMemoryBytes, null);
  assert(written.length > 1);
});

Deno.test("gpuState stores unknown lists separately from empty lists", async () => {
  const c = CASES.find((c) => c.method === "gpuState")!;
  for (const key of ["partitionable", "hostDevices", "adapters", "vmDevices"]) {
    const reply = { ...c.replies[0], [key]: null };
    assertEquals((await run(c, [reply])).written, [reply]);
  }
});

Deno.test("SSH restart signals retain null and require a readable signal", async () => {
  for (
    const method of ["updatesScan", "updatesInstall", "restartHost", "waitHost"]
  ) {
    const c = CASES.find((c) => c.method === method)!;
    const replies = structuredClone(c.replies);
    const signals = replies.filter((_, i) => i === 0 || method === "waitHost")
      .map((r) => ((r.host ?? r) as Json).restartPending as Json);
    if (method === "updatesInstall") {
      replies[0].resultJson = JSON.stringify({
        ...TASK_RESULT,
        rebootRequired: false,
        items: TASK_RESULT.items.map((item) => ({
          ...item,
          rebootRequired: false,
        })),
      });
    }
    for (const s of signals) s.updateAgent = null;
    const { written } = await run(c, replies);
    const record = written[0] as Json;
    assertEquals(record.restartSignalsUnread, [{
      signal: "updateAgent",
      reason: "not readable over SSH",
    }]);
    assertEquals((record.restartPendingDetail as Json).updateAgent, null);
    assertEquals(record.restartPending, false);
    for (const s of signals) s.windowsUpdate = true;
    if (method === "waitHost") {
      const writes: unknown[] = [];
      await assertRejects(
        () =>
          run({ ...c, args: { ...c.args, timeoutSec: 120 } }, [
            ...replies,
            ...replies,
          ], writes),
        Error,
        "host was not stable",
      );
      assertEquals(writes, []);
    } else {
      const pending = (await run(c, replies)).written[0] as Json;
      assertEquals(pending.restartPending, true);
      assertEquals((pending.restartPendingDetail as Json).updateAgent, null);
    }
    for (const s of signals) {
      Object.assign(s, { updateAgent: false, windowsUpdate: null });
    }
    const partial: unknown[] = [];
    if (method === "updatesScan") {
      await run(c, replies, partial);
    } else {
      await assertRejects(
        () => run(c, replies, partial),
        Error,
        "restart-signal-unknown",
      );
    }
    if (method === "updatesScan" || method === "updatesInstall") {
      assertEquals(partial.length, 1);
      const saved = partial[0] as Json;
      assertEquals((saved.restartPendingDetail as Json).windowsUpdate, null);
      assertEquals(saved.restartSignalsUnread, [{
        signal: "windowsUpdate",
        reason: "registry key unreadable",
      }]);
      // Both records keep an unread registry signal unknown, never false.
      assertEquals(saved.restartPending, null);
      if (method === "updatesInstall") {
        signals[0].componentServicing = true;
        const pending: unknown[] = [];
        await assertRejects(
          () => run(c, replies, pending),
          Error,
          "restart-signal-unknown",
        );
        assertEquals((pending[0] as Json).restartPending, true);
      }
    } else assertEquals(partial, []);
    for (const s of signals) for (const key of Object.keys(s)) s[key] = null;
    const writes: unknown[] = [];
    await assertRejects(
      () => run(c, replies, writes),
      Error,
      method === "waitHost"
        ? "waitHost: restart-signal-unknown"
        : "restart-signal-unknown",
    );
    if (method === "updatesScan") assertEquals(writes, []);
    if (method === "updatesInstall") {
      assertEquals(writes.length, 1);
      const saved = writes[0] as Json;
      assertEquals(saved.restartPending, null);
      UpdateInstallSchema.parse({ ...saved, restartPending: false });
      assertEquals(
        (saved.restartSignalsUnread as Json[]).map((x) => x.signal).sort(),
        Object.keys(signals[0]).sort(),
      );
    }
  }
});

Deno.test("updatesInstall records unread signals before reporting a host failure", async () => {
  const c = CASES.find((c) => c.method === "updatesInstall")!;
  const replies = structuredClone(c.replies);
  const signals = (replies[0].host as Json).restartPending as Json;
  for (const key of Object.keys(signals)) signals[key] = null;
  replies[0].resultJson = JSON.stringify({
    error: "install-failed",
    hresult: -1,
    rebootRequired: false,
    items: [{
      ...TASK_RESULT.items[0],
      outcome: "selected",
      resultCode: null,
      hresult: null,
      rebootRequired: false,
    }],
  });
  const writes: unknown[] = [];
  await assertRejects(
    () => run(c, replies, writes),
    Error,
    "the install failed on the host",
  );
  assertEquals(writes.length, 1);
  assertEquals((writes[0] as Json).error, "install-failed");
  replies[0].resultJson = JSON.stringify(TASK_RESULT);
  const installed: unknown[] = [];
  await assertRejects(
    () => run(c, replies, installed),
    Error,
    "updatesInstall: restart-signal-unknown",
  );
  assertEquals((installed[0] as Json).restartPending, true);
});

Deno.test("restartHost records both expired upload IDs", async () => {
  const c = ALT("restartHost");
  const expiredUploadMarkers = ["a".repeat(32), "b".repeat(32)];
  const { written } = await run(c, [c.replies[0], {
    ...c.replies[1] as Json,
    expiredUploadMarkers,
  }]);
  assertEquals((written[0] as Json).expiredUploadMarkers, expiredUploadMarkers);
});

Deno.test("DVD and snapshot queries stop on error", () => {
  for (const dir of ["vm", "_lib"]) {
    const root = new URL("./" + dir + "/", import.meta.url);
    for (const file of Deno.readDirSync(root)) {
      if (!file.isFile || !file.name.endsWith(".ts")) continue;
      const src = Deno.readTextFileSync(new URL(file.name, root));
      for (const line of src.split("\n")) {
        if (/^\s*(#|\/\/)/.test(line)) continue;
        for (
          const [query] of line.matchAll(
            /Get-VM(?:DvdDrive|Snapshot)\b[^)|;]*/gi,
          )
        ) {
          assertStringIncludes(query, "-ErrorAction Stop", file.name);
        }
      }
    }
  }
});
