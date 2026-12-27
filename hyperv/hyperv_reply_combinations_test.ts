/**
 * Multi-field replies: every combination the host's script cannot produce
 * is refused, and a refused or unusable reply never reads as a good outcome.
 * One table per reply.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertStringIncludes,
} from "jsr:@std/assert@1";
import {
  HostRestartSchema,
  installResultContradiction,
  ProvisionFailure,
  provisionFailureMessage,
  provisionUnresolvedMessage,
  RestartReply,
} from "./hyperv.ts";

Deno.test("provisionWindows failure replies: only the combinations the script makes", () => {
  const ok: [string, boolean, string][] = [
    ["setup-complete", true, "none"],
    ["configure", false, "left-running"],
    ["start", false, "turned-off"],
    ["otp-login", false, "disk-left"],
    ["rotate", false, "removed"],
    ["prove", false, "removed"],
  ];
  for (const [failed, rotated, cleanup] of ok) {
    assert(
      ProvisionFailure.safeParse({ failed, rotated, cleanup }).success,
      `${failed} ${rotated} ${cleanup}`,
    );
  }
  const bad: [string, boolean, string][] = [
    ["configure", true, "none"], // rotated before rotation
    ["prove", true, "none"],
    ["setup-complete", true, "removed"], // rotated and removed
    ["setup-complete", false, "removed"], // past rotation but not rotated
    ["setup-complete", false, "none"],
    ["start", false, "none"], // before rotation, cleanup always reported
  ];
  for (const [failed, rotated, cleanup] of bad) {
    assertFalse(
      ProvisionFailure.safeParse({ failed, rotated, cleanup }).success,
      `${failed} ${rotated} ${cleanup}`,
    );
  }
});

Deno.test("only a reply that proves rotation or removal avoids the password warning", () => {
  const warning =
    "the one-time password set during setup may still be valid on that disk";
  // Proven rotated, or proven removed: no warning about the password.
  assertFalse(
    provisionFailureMessage("setup-complete", "none", true).includes(warning),
  );
  assertFalse(
    provisionFailureMessage("start", "removed", false).includes(warning),
  );
  // Everything else warns: the other cleanups, and every unusable reply.
  for (const cleanup of ["turned-off", "left-running"] as const) {
    assertStringIncludes(
      provisionFailureMessage("start", cleanup, false),
      warning,
    );
  }
  assertStringIncludes(
    provisionFailureMessage("start", "disk-left", false),
    "the one-time password set during setup may still be valid on that disk",
  );
  assertStringIncludes(
    provisionUnresolvedMessage(new Error("provisionWindows reply: bad")),
    warning,
  );
  assertStringIncludes(
    provisionUnresolvedMessage(new Error("provisionWindows reply: bad")),
    "provisionWindows reply: bad",
  );
});

Deno.test("restartHost replies and records: only consistent combinations", () => {
  const failed = {
    expiredUploadMarkers: [],
    restartIssued: false,
    failure: "vm-stop-failed",
    vmsStopped: [],
    vmStateKnown: true,
    markerRemains: false,
  };
  assert(RestartReply.safeParse(failed).success);
  assertFalse(
    RestartReply.safeParse({ ...failed, expiredUploadMarkers: undefined })
      .success,
  );
  // A requested restart carries a boot time and no failure fields.
  assertFalse(
    RestartReply.safeParse({ ...failed, restartIssued: true }).success,
  );
  assertFalse(
    RestartReply.safeParse({
      expiredUploadMarkers: [],
      restartIssued: true,
      lastBootTime: "2026-12-23T10:00:00Z",
      vmsStopped: [],
      failure: "vm-stop-failed",
    }).success,
  );
  const record = {
    restartPending: false,
    restartSignalsUnread: [],
    restartPendingDetail: {
      componentServicing: false,
      windowsUpdate: false,
      updateAgent: false,
      restartRequested: false,
    },
    requestedAt: "t",
    restartIssued: true,
    vmStateKnown: true,
    markerRemains: false,
    failure: null,
    lastBootTimeBefore: "2026-12-23T10:00:00Z",
    bootOrder: "windowsFirst",
    vmsStopped: [],
  };
  for (const markerRemains of [false, true, "unreadable"]) {
    assert(HostRestartSchema.safeParse({ ...record, markerRemains }).success);
  }
  for (
    const bad of [
      { ...record, markerRemains: "unknown" },
      { ...record, vmStateKnown: false },
      { ...record, failure: "vm-stop-failed" },
      { ...record, lastBootTimeBefore: null },
      { ...record, restartIssued: false },
    ]
  ) assertFalse(HostRestartSchema.safeParse(bad).success, JSON.stringify(bad));
});

Deno.test("install results: outcome and fields must agree", () => {
  const base = { error: null, hresult: null, rebootRequired: false };
  const item = {
    updateId: "0b8b1e4c-1d2e-4f3a-9b8c-7d6e5f4a3b2c",
    revision: 1,
    outcome: "installed",
    offeredRevision: 1,
    resultCode: 2,
    hresult: 0,
    rebootRequired: false,
  };
  assertEquals(
    installResultContradiction({ ...base, items: [item] } as never),
    null,
  );
  for (
    const bad of [
      { ...item, resultCode: 4 },
      { ...item, outcome: "failed" },
      { ...item, outcome: "notOffered" },
      { ...item, rebootRequired: true },
    ]
  ) {
    assert(
      installResultContradiction({ ...base, items: [bad] } as never) !== null,
      JSON.stringify(bad),
    );
  }
  assert(
    installResultContradiction(
      { ...base, error: "install-failed", items: [item] } as never,
    ) !== null,
    "error without an hresult",
  );
});

Deno.test("a provisioning refusal before creation gives no deletion advice", () => {
  const msg = provisionUnresolvedMessage(
    new Error("powershell over ssh failed (exit 1): vm-already-exists"),
  );
  assertFalse(msg.includes("Delete that VM"));
  assertStringIncludes(msg, "created nothing");
});
