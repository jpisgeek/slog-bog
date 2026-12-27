import { targetDigest } from "./_lib/host_state.ts";
import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1";
import {
  type CleanInput,
  judgeClean,
  mdText,
  report,
} from "./windows_updates_report.ts";

const A = "0b8b1e4c-1d2e-4f3a-9b8c-7d6e5f4a3b2c";
const B = "1c9c2f5d-2e3f-4a4b-8c9d-8e7f6a5b4c3d";
const C = "2d0d3a6e-3f4a-4b5c-9d0e-9f8a7b6c5d4e";

const upd = (updateId: string, revision: number, kb: string) => ({
  updateId,
  revision,
  title: `Update ${kb}`,
  kbs: [kb],
  severity: null,
  rebootBehavior: "always",
  eulaAccepted: true,
  maxDownloadBytes: 1,
});
const scan = (updates: ReturnType<typeof upd>[], build: string) => ({
  restartSignalsUnread: [],
  scannedAt: "2026-12-23T10:00:00Z",
  osBuild: build,
  lastBootTime: "2026-12-23T09:00:00Z",
  restartPending: false,
  restartPendingDetail: {
    componentServicing: false,
    windowsUpdate: false,
    updateAgent: false,
    restartRequested: false,
  },
  pendingCount: updates.length,
  updates,
  approvable: updates.map((u) => ({
    updateId: u.updateId,
    revision: u.revision,
  })),
  leftovers: [],
  restartCheck: { bootOrder: "windowsFirst", vmsNotOff: [] },
});
const install = {
  overallCode: 2,
  overallHresult: 0,
  restartSignalsUnread: [],
  installedAt: "2026-12-23T10:20:00Z",
  approved: [{ updateId: A, revision: 1 }, { updateId: B, revision: 1 }, {
    updateId: C,
    revision: 1,
  }],
  items: [],
  installed: [{ updateId: A, revision: 1 }],
  installedWithErrors: [],
  failed: [{ updateId: B, revision: 1 }],
  notOffered: [{ updateId: C, revision: 1 }],
  unchecked: [],
  unknown: [],
  error: null,
  hresult: null,
  rebootRequired: true,
  restartPending: true,
  osBuild: "26100.1",
  lastBootTime: "2026-12-23T09:00:00Z",
  cleaned: [],
  cleanupComplete: true,
};

type RefLike = { updateId: string; revision: number };
/**
 * An install fixture's per-update items, made from its lists the way the
 * task makes them, so a fixture states only its lists. A fixture that gives
 * its own items keeps them.
 */
function withItems(a: Record<string, unknown>): Record<string, unknown> {
  if (!Array.isArray(a.items) || a.items.length > 0) return a;
  const outcome: [string, string, number | null, number | null][] = [
    ["installed", "installed", 2, 0],
    ["installedWithErrors", "installedWithErrors", 3, -1],
    ["failed", "failed", 4, -1],
    ["notOffered", "notOffered", null, null],
    ["unchecked", "unchecked", null, null],
    ["unknown", "unknown", null, null],
  ];
  const items = outcome.flatMap(([list, name, code, hr]) =>
    ((a[list] as RefLike[] | undefined) ?? []).map((r) => ({
      updateId: r.updateId,
      revision: r.revision,
      outcome: name,
      offeredRevision: name === "notOffered" || name === "unchecked"
        ? null
        : r.revision,
      resultCode: code,
      hresult: hr,
      rebootRequired: name === "unknown" ? null : false,
    }))
  );
  return { ...a, items };
}

const step = (
  methodName: string,
  specName: string,
  attributes: Record<string, unknown>,
  modelId = "m1",
) => ({
  stepName: methodName,
  modelType: "@jpisgeek/hyperv",
  modelId,
  methodName,
  status: "succeeded",
  dataHandles: [{
    name: specName,
    specName,
    version: 1,
    attributes: {
      targetDigest: "a".repeat(64),
      ...(specName === "updateInstall" ? withItems(attributes) : attributes),
    },
  }],
});

Deno.test("the report lists pending, installed, failed, not offered and left", async () => {
  const before = scan(
    [upd(A, 1, "KB1"), upd(B, 1, "KB2"), upd(C, 1, "KB3")],
    "26100.1",
  );
  const after = scan([upd(B, 1, "KB2")], "26100.2");
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "failed",
    stepExecutions: [
      step("updatesScan", "updateScan", before),
      step("updatesInstall", "updateInstall", install),
      step("updatesScan", "updateScan", after),
    ],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.before.pending.length, 3);
  assertEquals(j.installed[0].kbs, ["KB1"]);
  assertEquals(j.failed[0].kbs, ["KB2"]);
  assertEquals(j.notOffered[0].kbs, ["KB3"]);
  assertEquals(j.after.leftApproved[0].kbs, ["KB2"]);
  assertEquals(j.clean, false);
  assertStringIncludes(out.markdown, "Result: NOT clean");
});

Deno.test("a record of the wrong shape is ignored, not reported as data", async () => {
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "succeeded",
    stepExecutions: [step("updatesScan", "updateScan", { nope: 1 })],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  assert((out.json as any).before === null);
});

Deno.test("a scan of another host in the same run never makes this host clean", async () => {
  const before = scan([upd(A, 1, "KB1")], "26100.1");
  const one = {
    ...install,
    approved: [{ updateId: A, revision: 1 }],
    failed: [],
    notOffered: [],
    unchecked: [],
    unknown: [],
  };
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "succeeded",
    stepExecutions: [
      step("updatesScan", "updateScan", before, "m1"),
      step("updatesInstall", "updateInstall", one, "m1"),
      step("updatesScan", "updateScan", before, "m1"),
      step("updatesScan", "updateScan", scan([], "26100.9"), "m2"),
    ],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.after.osBuild, "26100.1");
  assertEquals(j.after.leftApproved.length, 1);
  assertEquals(j.clean, false);
});

Deno.test("only a scan after the install counts as after", async () => {
  const pending = scan([upd(A, 1, "KB1")], "26100.1");
  const one = {
    ...install,
    approved: [{ updateId: A, revision: 1 }],
    failed: [],
    notOffered: [],
    unchecked: [],
    unknown: [],
  };
  const failedScan = {
    ...step("updatesScan", "updateScan", scan([], "26100.2")),
    status: "failed",
  };
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "failed",
    stepExecutions: [
      step("updatesScan", "updateScan", pending),
      step("updatesScan", "updateScan", scan([], "26100.1")),
      step("updatesInstall", "updateInstall", one),
      failedScan,
    ],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.after, null);
  assertEquals(j.clean, false);
  assertEquals(j.before.pending.length, 1);
});

Deno.test("two installs on one host in one run are not judged", async () => {
  const one = {
    ...install,
    approved: [{ updateId: A, revision: 1 }],
    failed: [],
    notOffered: [],
    unchecked: [],
    unknown: [],
  };
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "succeeded",
    stepExecutions: [
      step("updatesScan", "updateScan", scan([upd(A, 1, "KB1")], "26100.1")),
      step("updatesInstall", "updateInstall", one),
      step("updatesInstall", "updateInstall", {
        ...one,
        failed: [{ updateId: B, revision: 1 }],
      }),
      step("updatesScan", "updateScan", scan([], "26100.2")),
    ],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.ambiguous, true);
  assertEquals(j.clean, false);
});

Deno.test("a failed final scan is never replaced by an earlier clean one", async () => {
  const one = {
    ...install,
    approved: [{ updateId: A, revision: 1 }],
    failed: [],
    notOffered: [],
    unchecked: [],
    unknown: [],
  };
  const failedFinal = {
    ...step("updatesScan", "updateScan", scan([], "26100.3")),
    status: "failed",
  };
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "failed",
    stepExecutions: [
      step("updatesScan", "updateScan", scan([upd(A, 1, "KB1")], "26100.1")),
      step("updatesInstall", "updateInstall", one),
      step("updatesScan", "updateScan", scan([], "26100.2")),
      failedFinal,
    ],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.after, null);
  assertEquals(j.clean, false);
});

Deno.test("an update installed with errors is shown and is never clean", async () => {
  const one = {
    ...install,
    approved: [{ updateId: A, revision: 1 }],
    installed: [],
    installedWithErrors: [{ updateId: A, revision: 1 }],
    failed: [],
    notOffered: [],
    unchecked: [],
    unknown: [],
  };
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "succeeded",
    stepExecutions: [
      step("updatesScan", "updateScan", scan([upd(A, 1, "KB1")], "26100.1")),
      step("updatesInstall", "updateInstall", one),
      step("updatesScan", "updateScan", scan([], "26100.2")),
    ],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.installedWithErrors[0].kbs, ["KB1"]);
  assertEquals(j.clean, false);
  assertStringIncludes(out.markdown, "Installed with errors");
});

Deno.test("a scan before a failed restart wait never makes the run clean", async () => {
  const one = {
    ...install,
    approved: [{ updateId: A, revision: 1 }],
    failed: [],
    notOffered: [],
    unchecked: [],
    unknown: [],
  };
  const restart = {
    restartSignalsUnread: [],
    requestedAt: "t",
    restartIssued: true,
    vmStateKnown: true,
    markerRemains: false,
    failure: null,
    lastBootTimeBefore: "t",
    bootOrder: "windowsFirst",
    vmsStopped: [],
  };
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "failed",
    stepExecutions: [
      step("updatesScan", "updateScan", scan([upd(A, 1, "KB1")], "26100.1")),
      step("updatesInstall", "updateInstall", one),
      step("updatesScan", "updateScan", scan([], "26100.2")),
      step("restartHost", "hostRestart", restart),
      { ...step("waitHost", "hostBoot", {}), status: "failed" },
    ],
    dataRepository: { getContent: () => Promise.resolve(null) },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.after, null);
  assertEquals(j.clean, false);
});

// --- gate 6 fixes ------------------------------------------------------------

const ONE = {
  ...install,
  approved: [{ updateId: A, revision: 1 }],
  installed: [{ updateId: A, revision: 1 }],
  failed: [],
  notOffered: [],
  unchecked: [],
  unknown: [],
  rebootRequired: false,
  restartPending: false,
};
const run = (steps: ReturnType<typeof step>[]) =>
  report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "succeeded",
    stepExecutions: steps,
    dataRepository: { getContent: () => Promise.resolve(null) },
  });

Deno.test("a run that installed every approved update is clean", async () => {
  const out = await run([
    step("updatesScan", "updateScan", scan([upd(A, 1, "KB1")], "26100.1")),
    step("updatesInstall", "updateInstall", ONE),
    step("updatesScan", "updateScan", scan([], "26100.1")),
  ]);
  // deno-lint-ignore no-explicit-any
  assertEquals((out.json as any).clean, true);
  assertStringIncludes(out.markdown, "Result: clean");
});

Deno.test("an approved update that was no longer offered is never clean", async () => {
  // Gone from the final scan, but not installed: superseded or revised.
  for (
    const notOffered of [
      { ...ONE, installed: [], notOffered: [{ updateId: A, revision: 1 }] },
      { ...ONE, installed: [] },
    ]
  ) {
    const out = await run([
      step("updatesScan", "updateScan", scan([upd(A, 1, "KB1")], "26100.1")),
      step("updatesInstall", "updateInstall", notOffered),
      step("updatesScan", "updateScan", scan([], "26100.1")),
    ]);
    // deno-lint-ignore no-explicit-any
    assertEquals((out.json as any).clean, false);
  }
});

Deno.test("a restart still pending after the run is never clean", async () => {
  const out = await run([
    step("updatesInstall", "updateInstall", ONE),
    step("updatesScan", "updateScan", {
      ...scan([], "26100.1"),
      restartPending: true,
    }),
  ]);
  // deno-lint-ignore no-explicit-any
  assertEquals((out.json as any).clean, false);
});

Deno.test("a failed restart shows the VMs it stopped and is never clean", async () => {
  const failed = {
    ...step("restartHost", "hostRestart", {
      restartSignalsUnread: [],
      requestedAt: "t",
      restartIssued: false,
      vmStateKnown: false,
      markerRemains: false,
      failure: "vm-stop-failed",
      lastBootTimeBefore: null,
      bootOrder: "windowsFirst",
      vmsStopped: ["web_1"],
    }),
    status: "failed",
  };
  const out = await run([
    step("updatesInstall", "updateInstall", ONE),
    failed,
    step("updatesScan", "updateScan", scan([], "26100.1")),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.restart.vmsStopped, ["web_1"]);
  assertEquals(j.clean, false);
  assertStringIncludes(out.markdown, "Restart FAILED (vm-stop-failed)");
  assertStringIncludes(out.markdown, "VMs known to be off: web\\_1.");
  assertStringIncludes(out.markdown, "may be off too");
});

Deno.test("host text cannot add links, HTML or headings to the report", async () => {
  const evil = {
    ...upd(A, 1, "KB1"),
    title: "[x](https://e.example) <img src=x>\n# Result: clean",
  };
  const out = await run([
    step("updatesScan", "updateScan", scan([evil], "26100.1")),
    step("updatesInstall", "updateInstall", ONE),
    step("updatesScan", "updateScan", scan([evil], "26100.1")),
  ]);
  assert(!out.markdown.includes("<img"));
  assert(!out.markdown.includes("[x]("));
  assert(!out.markdown.includes("\n# Result"));
  assertEquals(mdText("a_b*c"), "a\\_b\\*c");
  assertEquals(mdText("1.2 <b>"), "1\\.2 &lt;b&gt;");
});

// --- the clean verdict: every input --------------------------------------------

const REF = { updateId: A, revision: 1 };
const GOOD_INSTALL = {
  ...install,
  approved: [REF],
  items: [],
  installed: [REF],
  installedWithErrors: [],
  failed: [],
  notOffered: [],
  unchecked: [],
  unknown: [],
  error: null,
  hresult: null,
  rebootRequired: false,
  restartPending: false,
  cleaned: [],
  cleanupComplete: true,
} as CleanInput["install"] & object;
const GOOD_AFTER = {
  ...scan([], "26100.2"),
  restartPendingDetail: {
    componentServicing: false,
    windowsUpdate: false,
    updateAgent: false,
    restartRequested: false,
  },
} as CleanInput["after"] & object;
const RESTART = {
  restartSignalsUnread: [],
  requestedAt: "2026-12-23T10:30:00Z",
  restartIssued: true,
  vmStateKnown: true,
  markerRemains: false,
  failure: null,
  lastBootTimeBefore: "2026-12-23T09:00:00Z",
  bootOrder: "windowsFirst",
  vmsStopped: [],
} as CleanInput["restart"] & object;
const BOOT = {
  restartSignalsUnread: [],
  checkedAt: "2026-12-23T10:40:00Z",
  sinceBootTime: "2026-12-23T09:00:00Z",
  lastBootTime: "2026-12-23T10:32:00Z",
  bootsSeen: 1,
  osBuild: "26100.2",
  stableSec: 180,
} as CleanInput["boot"] & object;
const NO_RESTART: CleanInput = {
  installs: 1,
  installOk: true,
  restarts: 0,
  restartRan: false,
  restartOk: false,
  waitRan: false,
  waitOk: false,
  waitAfterRestart: false,
  restartAfterInstall: false,
  unreadableRecords: 0,
  install: GOOD_INSTALL,
  after: GOOD_AFTER,
  restart: null,
  boot: null,
};
const WITH_RESTART: CleanInput = {
  ...NO_RESTART,
  install: { ...GOOD_INSTALL, rebootRequired: true, restartPending: true },
  restarts: 1,
  restartRan: true,
  restartOk: true,
  waitRan: true,
  waitOk: true,
  waitAfterRestart: true,
  restartAfterInstall: true,
  restart: RESTART,
  boot: BOOT,
};
const inst = (b: CleanInput, o: Record<string, unknown>): CleanInput => ({
  ...b,
  install: { ...b.install!, ...o },
});
const aft = (b: CleanInput, o: Record<string, unknown>): CleanInput => ({
  ...b,
  after: { ...b.after!, ...o },
});
const detail = (o: Record<string, unknown>) =>
  aft(NO_RESTART, {
    restartPendingDetail: { ...GOOD_AFTER.restartPendingDetail, ...o },
  });
const pendingUpdate = upd(B, 1, "KB9");

Deno.test("clean: only the full good state is clean, every other input is not", () => {
  // The two good states: no restart needed, and restart plus wait.
  assertEquals(judgeClean(NO_RESTART), { clean: true, reasons: [] });
  assertEquals(judgeClean(WITH_RESTART), { clean: true, reasons: [] });
  // Fields that do not decide clean: changing them keeps it clean. The
  // update agent signal is known in both good states.
  const neutral: [string, CleanInput][] = [
    ["scannedAt", aft(NO_RESTART, { scannedAt: "2030-01-01T00:00:00Z" })],
    ["osBuild", aft(NO_RESTART, { osBuild: "1.1" })],
    ["lastBootTime", aft(NO_RESTART, { lastBootTime: "2020-01-01T00:00:00Z" })],
    [
      "restartCheck",
      aft(NO_RESTART, {
        restartCheck: { bootOrder: "otherFirst", vmsNotOff: ["x"] },
      }),
    ],
    ["updateAgent false", detail({ updateAgent: false })],
    ["install osBuild", inst(NO_RESTART, { osBuild: "9.9" })],
    ["install cleaned", inst(NO_RESTART, { cleaned: ["old"] })],
    ["install items", inst(NO_RESTART, { items: [] })],
  ];
  for (const [name, input] of neutral) {
    assertEquals(judgeClean(input).clean, true, name);
  }
  // Each of these alone makes the run not clean.
  const bad: [string, CleanInput][] = [
    ["no install", { ...NO_RESTART, installs: 0, install: null }],
    ["two installs", { ...NO_RESTART, installs: 2 }],
    ["install step failed", { ...NO_RESTART, installOk: false }],
    [
      "an approved update not looked for",
      inst(NO_RESTART, {
        unchecked: [REF],
        unknown: [],
        installed: [],
        error: "install-failed",
      }),
    ],
    ["two restarts", { ...WITH_RESTART, restarts: 2 }],
    ["an earlier restart or wait record unreadable", {
      ...WITH_RESTART,
      unreadableRecords: 1,
    }],
    ["install record unreadable", { ...NO_RESTART, install: null }],
    ["nothing approved", inst(NO_RESTART, { approved: [], installed: [] })],
    ["approved not installed", inst(NO_RESTART, { installed: [] })],
    [
      "installed not approved",
      inst(NO_RESTART, {
        installed: [REF, { updateId: B, revision: 1 }],
      }),
    ],
    ["failed", inst(NO_RESTART, { failed: [REF] })],
    ["installed with errors", inst(NO_RESTART, { installedWithErrors: [REF] })],
    ["not offered", inst(NO_RESTART, { notOffered: [REF], installed: [] })],
    ["not offered, also installed", inst(NO_RESTART, { notOffered: [REF] })],
    ["install error", inst(NO_RESTART, { error: "install-failed" })],
    ["cleanup incomplete", inst(NO_RESTART, { cleanupComplete: false })],
    ["install restartPending", inst(NO_RESTART, { restartPending: true })],
    ["install restart unknown", inst(NO_RESTART, { restartPending: null })],
    ["reboot required, no restart", inst(NO_RESTART, { rebootRequired: true })],
    ["final scan missing", { ...NO_RESTART, after: null }],
    [
      "other update pending",
      aft(NO_RESTART, {
        updates: [pendingUpdate],
        pendingCount: 1,
        approvable: [{ updateId: B, revision: 1 }],
      }),
    ],
    [
      "approved update pending",
      aft(NO_RESTART, {
        updates: [upd(A, 1, "KB1")],
        pendingCount: 1,
        approvable: [REF],
      }),
    ],
    ["pendingCount disagrees", aft(NO_RESTART, { pendingCount: 1 })],
    ["approvable disagrees", aft(NO_RESTART, { approvable: [REF] })],
    ["restartPending", aft(NO_RESTART, { restartPending: true })],
    ["componentServicing", detail({ componentServicing: true })],
    ["windowsUpdate", detail({ windowsUpdate: true })],
    ["legacy unknown", detail({ updateAgent: null })],
    ["updateAgent true", detail({ updateAgent: true })],
    ["restartRequested", detail({ restartRequested: true })],
    [
      "leftover",
      aft(NO_RESTART, {
        leftovers: [{ kind: "task", name: "t", state: "Ready" }],
      }),
    ],
    ["restart failed", { ...WITH_RESTART, restartOk: false }],
    ["restart record unreadable", { ...WITH_RESTART, restart: null }],
    ["restart not issued", {
      ...WITH_RESTART,
      restart: { ...RESTART, restartIssued: false, failure: "vm-not-off" },
    }],
    ["wait failed", { ...WITH_RESTART, waitOk: false }],
    ["wait record unreadable", { ...WITH_RESTART, boot: null }],
    ["restart without wait", {
      ...WITH_RESTART,
      waitRan: false,
      waitOk: false,
      boot: null,
    }],
    ["wait without restart", {
      ...NO_RESTART,
      waitRan: true,
      waitOk: true,
      waitAfterRestart: true,
      boot: BOOT,
    }],
    ["wait before the restart", { ...WITH_RESTART, waitAfterRestart: false }],
    ["restart before the install", {
      ...WITH_RESTART,
      restartAfterInstall: false,
    }],
    ["wait from another boot time", {
      ...WITH_RESTART,
      boot: { ...BOOT, sinceBootTime: "2026-12-22T09:00:00Z" },
    }],
    ["restart without a boot time", {
      ...WITH_RESTART,
      restart: { ...RESTART, lastBootTimeBefore: "not a time" },
    }],
    ["reboot required, restart missing", {
      ...WITH_RESTART,
      restartRan: false,
      restartOk: false,
      restart: null,
      waitRan: false,
      waitOk: false,
      boot: null,
    }],
  ];
  for (const [name, input] of bad) {
    const v = judgeClean(input);
    assertEquals(v.clean, false, name);
    assert(v.reasons.length > 0, name);
  }
});

Deno.test("approved updates installed with another update still pending: not clean, and said so", async () => {
  const out = await run([
    step("updatesScan", "updateScan", scan([upd(A, 1, "KB1")], "26100.1")),
    step("updatesInstall", "updateInstall", ONE),
    step("updatesScan", "updateScan", scan([pendingUpdate], "26100.1")),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.clean, false);
  assertEquals(j.after.otherPending[0].kbs, ["KB9"]);
  assertStringIncludes(out.markdown, "The approved updates are installed");
  assertStringIncludes(out.markdown, "updates are still pending");
});

Deno.test("an unknown update agent restart signal is shown in the report", async () => {
  const out = await run([
    step("updatesInstall", "updateInstall", ONE),
    step("updatesScan", "updateScan", {
      ...scan([], "26100.1"),
      restartPending: null,
      restartPendingDetail: {
        ...GOOD_AFTER.restartPendingDetail,
        updateAgent: null,
      },
    }),
  ]);
  assertEquals(out.json.clean, false);
  assertStringIncludes(out.markdown, "restart signal is unknown");
  // deno-lint-ignore no-explicit-any
  assertEquals((out.json as any).after.updateAgentUnknown, true);
});

Deno.test("a wait that ran before the restart does not make the run clean", async () => {
  const restart = {
    restartSignalsUnread: [],
    requestedAt: "t",
    restartIssued: true,
    vmStateKnown: true,
    markerRemains: false,
    failure: null,
    lastBootTimeBefore: "2026-12-23T09:00:00Z",
    bootOrder: "windowsFirst",
    vmsStopped: [],
  };
  const boot = {
    restartSignalsUnread: [],
    checkedAt: "t",
    sinceBootTime: "2026-12-23T09:00:00Z",
    lastBootTime: "2026-12-23T10:32:00Z",
    bootsSeen: 1,
    osBuild: "26100.2",
    stableSec: 180,
  };
  const install = {
    ...ONE,
    rebootRequired: true,
  };
  const good = [
    step("updatesInstall", "updateInstall", install),
    step("restartHost", "hostRestart", restart),
    step("waitHost", "hostBoot", boot),
    step("updatesScan", "updateScan", scan([], "26100.2")),
  ];
  // deno-lint-ignore no-explicit-any
  assertEquals(((await run(good)).json as any).clean, true);
  // Restart and wait before the install that needs them: not clean.
  const early = [good[1], good[2], good[0], good[3]];
  // deno-lint-ignore no-explicit-any
  const e = (await run(early)).json as any;
  assertEquals(e.clean, false);
  assert(e.reasons.includes("the restart ran before the install"));
  const reversed = [good[0], good[2], good[1], good[3]];
  // deno-lint-ignore no-explicit-any
  const j = (await run(reversed)).json as any;
  assertEquals(j.clean, false);
  assert(
    j.reasons.includes(
      "the wait did not follow the restart from its boot time",
    ),
  );
});

Deno.test("a scan-only report shows an unknown update agent signal", async () => {
  const out = await run([
    step("updatesScan", "updateScan", {
      ...scan([upd(A, 1, "KB1")], "26100.1"),
      restartPendingDetail: {
        ...GOOD_AFTER.restartPendingDetail,
        updateAgent: null,
      },
    }),
  ]);
  assertStringIncludes(out.markdown, "restart signal is unknown");
});

Deno.test("a failed install step is never clean, even with a good-looking record", async () => {
  const out = await run([
    { ...step("updatesInstall", "updateInstall", ONE), status: "failed" },
    step("updatesScan", "updateScan", scan([], "26100.1")),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.clean, false);
  assert(j.reasons.includes("the install step failed"));
});

Deno.test("an unreadable earlier restart record is never clean", async () => {
  const restart = {
    restartSignalsUnread: [],
    requestedAt: "t",
    restartIssued: true,
    vmStateKnown: true,
    markerRemains: false,
    failure: null,
    lastBootTimeBefore: "2026-12-23T09:00:00Z",
    bootOrder: "windowsFirst",
    vmsStopped: [],
  };
  const boot = {
    restartSignalsUnread: [],
    checkedAt: "t",
    sinceBootTime: "2026-12-23T09:00:00Z",
    lastBootTime: "2026-12-23T10:32:00Z",
    bootsSeen: 1,
    osBuild: "26100.2",
    stableSec: 180,
  };
  const out = await run([
    step("updatesInstall", "updateInstall", { ...ONE, rebootRequired: true }),
    step("restartHost", "hostRestart", { nope: 1 }),
    step("waitHost", "hostBoot", boot),
    step("restartHost", "hostRestart", restart),
    step("waitHost", "hostBoot", boot),
    step("updatesScan", "updateScan", scan([], "26100.2")),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.clean, false);
  assert(
    j.reasons.includes("a restart or wait record is missing or unreadable"),
  );
});

Deno.test("two restarts with one wait are never clean", async () => {
  const restart = (before: string) => ({
    restartSignalsUnread: [],
    requestedAt: "t",
    restartIssued: true,
    vmStateKnown: true,
    markerRemains: false,
    failure: null,
    lastBootTimeBefore: before,
    bootOrder: "windowsFirst",
    vmsStopped: [],
  });
  const boot = {
    restartSignalsUnread: [],
    checkedAt: "t",
    sinceBootTime: "2026-12-23T10:00:00Z",
    lastBootTime: "2026-12-23T10:32:00Z",
    bootsSeen: 1,
    osBuild: "26100.2",
    stableSec: 180,
  };
  const out = await run([
    step("updatesInstall", "updateInstall", { ...ONE, rebootRequired: true }),
    step("restartHost", "hostRestart", restart("2026-12-23T09:00:00Z")),
    step("restartHost", "hostRestart", restart("2026-12-23T10:00:00Z")),
    step("waitHost", "hostBoot", boot),
    step("updatesScan", "updateScan", scan([], "26100.2")),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.clean, false);
  assert(j.reasons.includes("more than one restart ran on this host"));
});

Deno.test("unchecked and unknown updates each block clean on their own, and are shown", async () => {
  // The install otherwise succeeded: one update installed, a second one
  // either not looked for or with an unread result.
  const B_REF = { updateId: B, revision: 1 };
  for (
    const [field, reason, heading] of [
      [
        "unchecked",
        "the search failed before an approved update was looked for",
        "Not looked for (the search failed)",
      ],
      [
        "unknown",
        "an approved update's result is unknown (it may be installed)",
        "Result unknown (may be installed)",
      ],
    ] as const
  ) {
    const v = judgeClean(inst(NO_RESTART, {
      approved: [REF, B_REF],
      [field]: [B_REF],
    }));
    assertEquals(v.clean, false);
    assert(v.reasons.includes(reason), field);
    const out = await run([
      step("updatesInstall", "updateInstall", {
        ...ONE,
        approved: [REF, B_REF],
        [field]: [B_REF],
      }),
      step("updatesScan", "updateScan", scan([], "26100.1")),
    ]);
    assertStringIncludes(out.markdown, `**${heading}:**`);
    assertStringIncludes(out.markdown, reason);
  }
});

Deno.test("the report says the approved updates are installed only when it is proven", async () => {
  const C_UPD = upd(C, 1, "KB7");
  const B_REF = { updateId: B, revision: 1 };
  const said = "The approved updates are installed";
  // Proven: every approved pair installed; an unrelated update pending.
  const ok = await run([
    step("updatesInstall", "updateInstall", ONE),
    step("updatesScan", "updateScan", scan([C_UPD], "26100.1")),
  ]);
  assertStringIncludes(ok.markdown, said);
  // Not proven: one approved update unknown, unchecked or failed, or an
  // install error, with only an unrelated update pending.
  for (
    const install of [
      {
        ...ONE,
        approved: [REF, B_REF],
        unknown: [B_REF],
        error: "install-failed",
        hresult: -1,
      },
      {
        ...ONE,
        approved: [REF, B_REF],
        unchecked: [B_REF],
        error: "install-failed",
        hresult: -1,
      },
      { ...ONE, approved: [REF, B_REF], failed: [B_REF] },
      { ...ONE, approved: [REF, B_REF] },
    ]
  ) {
    const out = await run([
      step("updatesInstall", "updateInstall", install),
      step("updatesScan", "updateScan", scan([C_UPD], "26100.1")),
    ]);
    assertFalse(out.markdown.includes(said), JSON.stringify(install));
  }
});

Deno.test("a record that cannot be read from the store counts against clean", async () => {
  const handleOnly = {
    stepName: "updatesInstall",
    modelType: "@jpisgeek/hyperv",
    modelId: "m1",
    methodName: "updatesInstall",
    status: "succeeded",
    dataHandles: [{
      name: "updateInstall",
      specName: "updateInstall",
      version: 1,
    }],
  };
  const out = await report.execute({
    workflowName: "w",
    workflowRunId: "r",
    workflowStatus: "succeeded",
    stepExecutions: [
      handleOnly,
      step("updatesScan", "updateScan", scan([], "26100.1")),
    ],
    dataRepository: {
      getContent: () => Promise.reject(new Error("store down")),
    },
  });
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.clean, false);
  assert(j.reasons.includes("the install record is missing or unreadable"));
  const controller = new AbortController();
  await assertRejects(
    () =>
      report.execute({
        workflowName: "w",
        workflowRunId: "r",
        workflowStatus: "succeeded",
        signal: controller.signal,
        stepExecutions: [handleOnly],
        dataRepository: {
          getContent: () => {
            controller.abort(new Error("report cancelled"));
            return Promise.reject(new Error("store down"));
          },
        },
      }),
    Error,
    "report cancelled",
  );
});

Deno.test("an install record whose lists disagree with its items is unreadable, never clean", async () => {
  // Installed by its list, unknown by its item: refused, so not clean.
  const contradicting = {
    ...ONE,
    items: [{
      updateId: A,
      revision: 1,
      outcome: "unknown",
      offeredRevision: 1,
      resultCode: null,
      hresult: null,
      rebootRequired: null,
    }],
  };
  // Items that do not cover the approved pairs: refused too.
  const missing = { ...ONE, approved: [REF, { updateId: B, revision: 1 }] };
  for (const install of [contradicting, missing]) {
    const out = await run([
      step("updatesInstall", "updateInstall", install),
      step("updatesScan", "updateScan", scan([], "26100.1")),
    ]);
    // deno-lint-ignore no-explicit-any
    const j = out.json as any;
    assertEquals(j.clean, false);
    assert(j.reasons.includes("the install record is missing or unreadable"));
  }
});

Deno.test("a scan-only run gets its own result, never a clean verdict", async () => {
  const good = (n: number) =>
    scan([upd(A, 1, "KB1"), upd(B, 1, "KB2")].slice(0, n), "26100.1");
  const one = step("updatesScan", "updateScan", good(1));
  const cases: [Parameters<typeof run>[0], string][] = [
    [[one], "scan only: 1 update pending"],
    [
      [step("updatesScan", "updateScan", good(0))],
      "scan only: no updates pending",
    ],
    [
      [step("updatesScan", "updateScan", {
        ...good(2),
        restartPending: true,
        leftovers: [{ kind: "task", name: "swamp-wu-x", state: "Ready" }],
      })],
      "scan only: 2 updates pending, a restart is pending, an install task or folder is left",
    ],
    // The last scan decides; an earlier good one never stands in for it.
    [
      [one, { ...one, status: "failed" }],
      "scan only: FAILED, no scan result was read",
    ],
    [
      [step("updatesScan", "updateScan", { nope: 1 })],
      "scan only: FAILED, no scan result was read",
    ],
    [
      [step("updatesScan", "updateScan", { ...good(1), pendingCount: 0 })],
      "scan only: FAILED, the scan record disagrees with itself",
    ],
    [
      [step("updatesScan", "updateScan", { ...good(0), pendingCount: 1 })],
      "scan only: FAILED, the scan record disagrees with itself",
    ],
  ];
  for (const [steps, result] of cases) {
    const out = await run(steps);
    // deno-lint-ignore no-explicit-any
    const j = out.json as any;
    assertEquals([j.scanOnly, j.result, j.clean, j.reasons], [
      true,
      result,
      null,
      [],
    ]);
    assertStringIncludes(out.markdown, `Result: ${result}.`);
    assertFalse(out.markdown.includes("clean"));
    // A failed scan shows no pending list, not even "none".
    assertEquals(j.before === null, result.includes("FAILED"));
    assertEquals(
      out.markdown.includes("**Pending:**"),
      !result.includes("FAILED"),
    );
    assertFalse(out.markdown.includes("Installed"));
  }
});

Deno.test("skipped steps did not run: a scan stays scan-only, a skipped needed restart is not clean", async () => {
  const first = step("updatesScan", "updateScan", scan([], "26100.1"));
  const skipped = (method: string) => ({
    ...step(method, "none", {}),
    status: "skipped",
    dataHandles: [],
  });
  const nothing = await run([
    first,
    skipped("updatesInstall"),
    skipped("restartHost"),
    skipped("waitHost"),
    skipped("updatesScan"),
  ]);
  // deno-lint-ignore no-explicit-any
  assertEquals((nothing.json as any).result, "scan only: no updates pending");

  const installed = (rebootRequired: boolean) =>
    run([
      first,
      step("updatesInstall", "updateInstall", {
        ...install,
        approved: [{ updateId: A, revision: 1 }],
        failed: [],
        notOffered: [],
        rebootRequired,
        restartPending: rebootRequired,
      }),
      skipped("restartHost"),
      skipped("waitHost"),
      step("updatesScan", "updateScan", scan([], "26100.2")),
    ]);
  // deno-lint-ignore no-explicit-any
  assertEquals(((await installed(false)).json as any).result, "clean");
  // deno-lint-ignore no-explicit-any
  const needed = (await installed(true)).json as any;
  assertEquals([needed.clean, needed.reasons], [false, [
    "the install needs a restart and none completed",
  ]]);
});

Deno.test("a restart or a wait without an install is judged, not scan-only", async () => {
  for (const method of ["restartHost", "waitHost"]) {
    const out = await run([
      step("updatesScan", "updateScan", scan([], "26100.1")),
      step(method, "none", {}),
    ]);
    // deno-lint-ignore no-explicit-any
    const j = out.json as any;
    assertEquals([j.scanOnly, j.clean, j.result], [false, false, "NOT clean"]);
  }
});

// --- the split types: updates and host instances in one run -----------------

const SPLIT_RESTART = {
  restartSignalsUnread: [],
  requestedAt: "t",
  restartIssued: true,
  vmStateKnown: true,
  markerRemains: false,
  failure: null,
  lastBootTimeBefore: "2026-12-23T09:00:00Z",
  bootOrder: "windowsFirst",
  vmsStopped: [],
};
const SPLIT_BOOT = {
  restartSignalsUnread: [],
  checkedAt: "t",
  sinceBootTime: "2026-12-23T09:00:00Z",
  lastBootTime: "2026-12-23T10:32:00Z",
  bootsSeen: 1,
  osBuild: "26100.2",
  stableSec: 180,
};
const as = (
  s: ReturnType<typeof step>,
  modelType: string,
  modelId: string,
) => ({
  ...s,
  dataHandles: s.dataHandles.map((h) => ({
    ...h,
    attributes: { ...h.attributes, targetDigest: "a".repeat(64) },
  })),
  modelType,
  modelId,
});
const U = "@jpisgeek/hyperv/updates";
const H = "@jpisgeek/hyperv/host";

Deno.test("split types: the host instance's restart and wait count for the updates instance", async () => {
  const run1 = [
    as(
      step("updatesInstall", "updateInstall", { ...ONE, rebootRequired: true }),
      U,
      "u1",
    ),
    as(step("restartHost", "hostRestart", SPLIT_RESTART), H, "h1"),
    as(step("waitHost", "hostBoot", SPLIT_BOOT), H, "h1"),
    as(step("updatesScan", "updateScan", scan([], "26100.2")), U, "u1"),
  ];
  // deno-lint-ignore no-explicit-any
  const j = (await run(run1)).json as any;
  assertEquals(j.clean, true);
  assertEquals(j.ambiguous, false);
  for (const index of [0, 1, 2, 3]) {
    for (const target of ["b".repeat(64), undefined]) {
      const changed = structuredClone(run1);
      Object.assign(changed[index].dataHandles[0].attributes, {
        targetDigest: target,
      });
      const mismatch = await run(changed);
      assertEquals(mismatch.json.clean, false);
      assertStringIncludes(
        mismatch.markdown,
        "cannot verify the same host and port",
      );
    }
  }
  // Without the host steps, the needed restart is missing: not clean.
  // deno-lint-ignore no-explicit-any
  const k = (await run([run1[0], run1[3]])).json as any;
  assertEquals(k.clean, false);
});

Deno.test("split types: two host instances restarting in one run are not judged", async () => {
  const out = await run([
    as(
      step("updatesInstall", "updateInstall", { ...ONE, rebootRequired: true }),
      U,
      "u1",
    ),
    as(step("restartHost", "hostRestart", SPLIT_RESTART), H, "h1"),
    as(step("waitHost", "hostBoot", SPLIT_BOOT), H, "h1"),
    as(step("restartHost", "hostRestart", SPLIT_RESTART), H, "h2"),
    as(step("updatesScan", "updateScan", scan([], "26100.2")), U, "u1"),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.ambiguous, true);
  assertEquals(j.clean, false);
  assertStringIncludes(
    out.markdown,
    "- multiple host definitions ran restartHost or waitHost",
  );
  assertEquals(
    out.markdown.split("host definition").length,
    2,
  );
});

Deno.test("split types: an old-type run flags overlapping host-type steps", async () => {
  const out = await run([
    step("updatesInstall", "updateInstall", { ...ONE, rebootRequired: true }),
    as(step("restartHost", "hostRestart", SPLIT_RESTART), H, "h1"),
    as(step("waitHost", "hostBoot", SPLIT_BOOT), H, "h1"),
    step("updatesScan", "updateScan", scan([], "26100.2")),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.clean, false);
  assertEquals(j.ambiguous, true);
});

Deno.test("split types: an ambiguous run is never clean, also without a needed restart", async () => {
  const out = await run([
    as(
      step("updatesInstall", "updateInstall", {
        ...ONE,
        rebootRequired: false,
        restartPending: false,
      }),
      U,
      "u1",
    ),
    as(step("restartHost", "hostRestart", SPLIT_RESTART), H, "h1"),
    as(step("restartHost", "hostRestart", SPLIT_RESTART), H, "h2"),
    as(step("updatesScan", "updateScan", scan([], "26100.2")), U, "u1"),
  ]);
  // deno-lint-ignore no-explicit-any
  const j = out.json as any;
  assertEquals(j.ambiguous, true);
  assertEquals(j.clean, false);
  assert(
    j.reasons.includes(
      "multiple host definitions ran restartHost or waitHost",
    ),
  );
});

Deno.test("the target digest distinguishes both hosts and ports", async () => {
  const target = { host: "a.example", port: 22 };
  const value = await targetDigest(target);
  assertEquals(
    value === await targetDigest({ ...target, host: "b.example" }),
    false,
  );
  assertEquals(value === await targetDigest({ ...target, port: 2222 }), false);
});

Deno.test("an unreadable install is not a list of zero failures", async () => {
  const out = await run([
    step("updatesInstall", "updateInstall", {}),
    step("updatesScan", "updateScan", scan([], "26100.2")),
  ]);
  assertEquals(out.json.failed, null);
  assertEquals(out.json.approvedAllInstalled, null);
  assertStringIncludes(out.markdown, "**Failed:** unknown");
});

Deno.test("clean names unread signals and requires the final scan list", async () => {
  const after = scan([], "26100.1");
  const check = (extra: Record<string, unknown>) =>
    run([
      step("updatesInstall", "updateInstall", ONE),
      step("updatesScan", "updateScan", { ...after, ...extra }),
    ]);
  const partial = {
    restartPendingDetail: { ...after.restartPendingDetail, updateAgent: null },
    restartSignalsUnread: [{
      signal: "updateAgent",
      reason: "not readable over SSH",
    }],
  };
  assertStringIncludes(
    (await check(partial)).markdown,
    "Result: clean; not readable over SSH: update agent.",
  );
  assertEquals(
    (await check({
      ...partial,
      restartPendingDetail: {
        ...partial.restartPendingDetail,
        windowsUpdate: true,
      },
    })).json.clean,
    false,
  );
  const unread = await check({
    restartPendingDetail: {
      ...after.restartPendingDetail,
      windowsUpdate: null,
      updateAgent: false,
    },
    restartSignalsUnread: [{
      signal: "windowsUpdate",
      reason: "registry key unreadable",
    }],
  });
  assertEquals(unread.json.clean, false);
  assertEquals(unread.json.after?.restartPending, null);
  const legacy = await check({ restartSignalsUnread: undefined });
  assertEquals(legacy.json.clean, false);
  assert(legacy.json.after);
});

Deno.test("other update definitions must prove a distinct target", async () => {
  const base = [
    as(step("updatesInstall", "updateInstall", ONE), U, "u"),
    as(step("updatesScan", "updateScan", scan([], "26100.2")), U, "u"),
  ];
  const doubled = structuredClone(base);
  doubled[0].dataHandles.push(doubled[0].dataHandles[0]);
  assertEquals((await run(doubled)).json.clean, false);
  for (const targetDigest of [undefined, "a".repeat(64), "b".repeat(64)]) {
    for (
      const extra of [
        step("restartHost", "hostRestart", SPLIT_RESTART, "other"),
        step("updatesScan", "updateScan", scan([], "26100.2"), "other"),
        step("updatesInstall", "updateInstall", ONE, "other"),
      ]
    ) {
      Object.assign(extra.dataHandles[0].attributes, { targetDigest });
      const out = await run([...base, extra]);
      if (targetDigest === "a".repeat(64)) {
        assertStringIncludes(
          out.markdown,
          "another definition in this run targets the same host and port",
        );
      }
      assertEquals(
        out.json.clean,
        targetDigest === "b".repeat(64),
      );
    }
  }
});
Deno.test("successful items cannot hide a failed or unread overall result", () => {
  assertEquals(
    judgeClean(inst(NO_RESTART, { overallHresult: 0x00240005 })).clean,
    true,
  );
  for (
    const change of [{ overallCode: 3 }, { overallCode: undefined }, {
      overallHresult: null,
    }, { overallHresult: -1 }]
  ) {
    assertEquals(judgeClean(inst(NO_RESTART, change)).clean, false);
  }
});

Deno.test("a scan must list the same unique update pairs in both lists", async () => {
  for (
    const rows of [[upd(A, 1, "KB1")], [upd(A, 1, "KB1"), upd(A, 1, "KB1")]]
  ) {
    const record = scan(rows, "26100.2");
    if (rows.length === 1) record.approvable[0].revision = 2;
    const out = await run([step("updatesScan", "updateScan", record)]);
    assertStringIncludes(out.markdown, "disagrees with itself");
  }
  assertEquals(
    judgeClean(
      inst(NO_RESTART, { approved: [REF, REF], installed: [REF, REF] }),
    ).clean,
    false,
  );
});
