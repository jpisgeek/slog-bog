import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { mdText, report } from "./windows_updates_report.ts";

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
  scannedAt: "2026-12-23T10:00:00Z",
  osBuild: build,
  lastBootTime: "2026-12-23T09:00:00Z",
  restartPending: false,
  restartPendingDetail: {
    componentServicing: false,
    windowsUpdate: false,
    updateAgent: null,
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
  error: null,
  hresult: null,
  rebootRequired: true,
  restartPending: true,
  osBuild: "26100.1",
  lastBootTime: "2026-12-23T09:00:00Z",
  cleaned: [],
  cleanupComplete: true,
};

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
  dataHandles: [{ name: specName, specName, version: 1, attributes }],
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
  };
  const restart = {
    requestedAt: "t",
    restartIssued: true,
    vmStateKnown: true,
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
      requestedAt: "t",
      restartIssued: false,
      vmStateKnown: false,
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
  assertStringIncludes(out.markdown, "VMs stopped: web\\_1.");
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
