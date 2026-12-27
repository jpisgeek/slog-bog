/**
 * updatesInstall, state by state: every point where the run can fail or lose
 * data, against what is stored and what the operator is told. The test reads
 * INSTALL_STATES: each row names the script line that makes the state (so the
 * row cannot outlive the code), the reply that state produces, and the
 * expected record, restart need, error, clean verdict and operator text. The
 * same table is in the r25 review request.
 */
import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { InstallScript, model, renderInstallTaskScript } from "./hyperv.ts";
import { judgeClean } from "./windows_updates_report.ts";

const A = "0b8b1e4c-1d2e-4f3a-9b8c-7d6e5f4a3b2c";
const B = "1c9c2f5d-2e3f-4a4b-8c9d-8e7f6a5b4c3d";
const TASK = "swamp-hyperv-updates-0123456789abcdef0123456789abcdef";
const HOST = {
  osBuild: "26100.1",
  lastBootTime: "2026-12-23T10:00:00Z",
  restartPending: {
    componentServicing: false,
    windowsUpdate: false,
    updateAgent: false,
    restartRequested: false,
  },
};

type Outcome =
  | "unchecked"
  | "unknown"
  | "notOffered"
  | "selected"
  | "installed"
  | "failed";
const item = (id: string, outcome: Outcome, rebootRequired = false) => ({
  updateId: id,
  revision: 1,
  outcome,
  offeredRevision: outcome === "unchecked" || outcome === "notOffered"
    ? null
    : 1,
  resultCode: outcome === "installed" ? 2 : outcome === "failed" ? 4 : null,
  hresult: outcome === "installed" ? 0 : outcome === "failed" ? -1 : null,
  // An unknown item's restart need was never read.
  rebootRequired: outcome === "unknown" ? null : rebootRequired,
});
const result = (
  items: ReturnType<typeof item>[],
  error: boolean,
  rebootRequired: boolean | null,
) => ({
  overallCode: error ? null : 2,
  overallHresult: error ? null : 0,
  error: error ? "install-failed" : null,
  hresult: error ? -2145124329 : null,
  rebootRequired,
  items,
});
const done = (r: unknown, cleanupComplete = true) => ({
  stillRunning: false,
  resultJson: JSON.stringify(r),
  host: HOST,
  cleaned: [],
  cleanupComplete,
  workFolderAcl: ["S-1-5-18", "S-1-5-32-544"],
});

/** What the host does in a state: a reply, or a failure with this text. */
type Host = { reply: unknown } | { fail: string };
type Row = {
  state: string;
  /** The script line that makes this state (task or install script). */
  marker: string;
  approved: string[];
  host: Host;
  /** The record write fails. */
  writeFails?: boolean;
  expect: {
    written: boolean;
    installed?: string[];
    failed?: string[];
    unknown?: string[];
    unchecked?: string[];
    rebootRequired?: boolean | null;
    restartPending?: boolean;
    error?: string | null;
    /** The method throws. */
    throws: boolean;
    /** judgeClean with a clean final scan, when a record exists. */
    clean?: boolean;
    /** Text the operator sees (error or warning). */
    text: string;
  };
};

const SCAN_AGAIN = "run updatesScan before you try again";

export const INSTALL_STATES: Row[] = [
  {
    state: "search fails (result code, COM error or missing list)",
    marker: "if ($null -eq $search.Updates) { throw 'search' }",
    approved: [A],
    host: { reply: done(result([item(A, "unchecked")], true, false)) },
    expect: {
      written: true,
      unchecked: [A],
      rebootRequired: false,
      restartPending: false,
      error: "install-failed",
      throws: true,
      clean: false,
      text: SCAN_AGAIN,
    },
  },
  {
    state: "an update in the list has no identity or revision",
    marker: "if ($null -eq $u.Identity.RevisionNumber) { throw 'revision' }",
    approved: [A],
    host: { reply: done(result([item(A, "unchecked")], true, false)) },
    expect: {
      written: true,
      unchecked: [A],
      rebootRequired: false,
      restartPending: false,
      error: "install-failed",
      throws: true,
      clean: false,
      text: SCAN_AGAIN,
    },
  },
  {
    state: "AcceptEula or Add throws (selected, install not begun)",
    marker: "if (-not $u.EulaAccepted) { $u.AcceptEula() }",
    approved: [A],
    host: { reply: done(result([item(A, "selected")], true, false)) },
    expect: {
      written: true,
      failed: [A],
      rebootRequired: false,
      restartPending: false,
      error: "install-failed",
      throws: true,
      clean: false,
      text: SCAN_AGAIN,
    },
  },
  {
    state: "download throws (selected, install not begun)",
    marker: "[void]$downloader.Download()",
    approved: [A],
    host: { reply: done(result([item(A, "selected")], true, false)) },
    expect: {
      written: true,
      failed: [A],
      rebootRequired: false,
      restartPending: false,
      error: "install-failed",
      throws: true,
      clean: false,
      text: SCAN_AGAIN,
    },
  },
  {
    state: "Install() throws (began; restart need unread)",
    marker: "$result = $installer.Install()",
    approved: [A],
    host: { reply: done(result([item(A, "unknown")], true, null)) },
    expect: {
      written: true,
      unknown: [A],
      rebootRequired: null,
      restartPending: false,
      error: "install-failed",
      throws: true,
      clean: false,
      text: SCAN_AGAIN,
    },
  },
  {
    state: "the installer's restart flag is unreadable",
    marker: "if ($null -eq $result.RebootRequired) { throw 'result' }",
    approved: [A],
    host: { reply: done(result([item(A, "unknown")], true, null)) },
    expect: {
      written: true,
      unknown: [A],
      rebootRequired: null,
      restartPending: false,
      error: "install-failed",
      throws: true,
      clean: false,
      text: SCAN_AGAIN,
    },
  },
  {
    state: "one update's result is unreadable (others read)",
    marker:
      "if ($r.ResultCode -isnot [int] -or $r.HResult -isnot [int] -or $null -eq $r.RebootRequired) { throw 'result' }",
    approved: [A, B],
    host: {
      reply: done(
        result([item(A, "installed"), item(B, "unknown")], true, false),
      ),
    },
    expect: {
      written: true,
      installed: [A],
      unknown: [B],
      rebootRequired: false,
      restartPending: false,
      error: "install-failed",
      throws: true,
      clean: false,
      text: SCAN_AGAIN,
    },
  },
  {
    state: "an update fails to install",
    marker: "default { 'failed' } }",
    approved: [A],
    host: { reply: done(result([item(A, "failed")], false, false)) },
    expect: {
      written: true,
      failed: [A],
      rebootRequired: false,
      restartPending: false,
      error: null,
      throws: true,
      clean: false,
      text: "update-item-failed",
    },
  },
  {
    state: "installed, a restart needed",
    marker: "$reply.rebootRequired = [bool]$result.RebootRequired",
    approved: [A],
    host: { reply: done(result([item(A, "installed", true)], false, true)) },
    expect: {
      written: true,
      installed: [A],
      rebootRequired: true,
      restartPending: true,
      error: null,
      throws: false,
      clean: false,
      text: "1 installed",
    },
  },
  {
    state: "installed, no restart needed",
    marker: "2 { 'installed' }",
    approved: [A],
    host: { reply: done(result([item(A, "installed")], false, false)) },
    expect: {
      written: true,
      installed: [A],
      rebootRequired: false,
      restartPending: false,
      error: null,
      throws: false,
      clean: true,
      text: "1 installed",
    },
  },
  {
    state: "cleanup of the task or folder fails",
    marker: "catch { $cleanupComplete = $false }",
    approved: [A],
    host: { reply: done(result([item(A, "installed")], false, false), false) },
    expect: {
      written: true,
      installed: [A],
      rebootRequired: false,
      restartPending: false,
      error: null,
      throws: false,
      clean: false,
      text: "could not be removed",
    },
  },
  {
    state: "the task still runs at the time limit",
    marker: "if ($active) { $stillRunning = $true; break }",
    approved: [A],
    host: { reply: { stillRunning: true, taskName: TASK } },
    expect: { written: false, throws: true, text: "install-still-running" },
  },
  {
    state: "the task ended without a result file",
    marker: 'throw "hyperv-updates:task-no-result"',
    approved: [A],
    host: { fail: "hyperv-updates:task-no-result" },
    expect: { written: false, throws: true, text: SCAN_AGAIN },
  },
  {
    state: "the reply is lost (connection drops)",
    marker: "$installLock = Enter-InstallLock",
    approved: [A],
    host: { fail: "Connection closed by remote host" },
    expect: { written: false, throws: true, text: SCAN_AGAIN },
  },
  {
    state: "the reply does not parse",
    marker: "$installLock = Enter-InstallLock",
    approved: [A],
    host: { reply: { nope: true } },
    expect: { written: false, throws: true, text: SCAN_AGAIN },
  },
  {
    state: "the record write fails",
    marker: "$installLock = Enter-InstallLock",
    approved: [A],
    host: { reply: done(result([item(A, "installed")], false, false)) },
    writeFails: true,
    expect: { written: false, throws: true, text: SCAN_AGAIN },
  },
];

async function runRow(row: Row) {
  const real = Deno.Command;
  const host = row.host;
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = class {
    spawn() {
      const failing = "fail" in host;
      return {
        stdout: new Blob([failing ? "" : JSON.stringify(host.reply)]).stream(),
        stderr: new Blob([failing ? host.fail : ""]).stream(),
        status: Promise.resolve({
          code: failing ? 1 : 0,
          success: !failing,
          signal: null,
        }),
        stdin: new WritableStream<Uint8Array>(),
        kill() {},
      };
    }
  };
  const written: Record<string, unknown>[] = [];
  const warnings: string[] = [];
  let infoText = "";
  let error: Error | null = null;
  try {
    // deno-lint-ignore no-explicit-any
    await (model.methods.updatesInstall.execute as any)(
      {
        updates: row.approved.map((updateId) => ({ updateId, revision: 1 })),
        timeoutSec: 3600,
      },
      {
        globalArgs: {
          host: "hv.example",
          sshUser: "admin",
          port: 22,
          sshTimeoutSec: 30,
        },
        signal: new AbortController().signal,
        logger: {
          info(msg: string, args?: Record<string, unknown>) {
            infoText += " " +
              msg.replace(/\{(\w+)\}/g, (_m, k) => String(args?.[k]));
          },
          warning(msg: string) {
            warnings.push(msg);
          },
        },
        writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
          if (row.writeFails) return Promise.reject(new Error("store down"));
          written.push(d);
          return Promise.resolve({});
        },
      },
    );
  } catch (e) {
    error = e as Error;
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
  return { written, warnings, infoText, error };
}

const refs = (ids: string[] = []) =>
  ids.map((updateId) => ({ updateId, revision: 1 }));

Deno.test("updatesInstall: every state gives the stored record and text the table says", async () => {
  const task = renderInstallTaskScript(TASK, refs([A]));
  for (const row of INSTALL_STATES) {
    // The row's state exists in the code.
    assert(
      task.includes(row.marker) || InstallScript.includes(row.marker),
      `${row.state}: no script line ${row.marker}`,
    );
    const { written, warnings, infoText, error } = await runRow(row);
    const e = row.expect;
    assertEquals(error !== null, e.throws, `${row.state}: throws`);
    assertEquals(written.length > 0, e.written, `${row.state}: written`);
    const text = [error?.message ?? "", ...warnings, infoText].join(" | ");
    assertStringIncludes(text, e.text, row.state);
    if (!e.written) continue;
    // deno-lint-ignore no-explicit-any
    const rec = written[0] as any;
    assertEquals(rec.installed, refs(e.installed), `${row.state}: installed`);
    assertEquals(rec.failed, refs(e.failed), `${row.state}: failed`);
    assertEquals(rec.unknown, refs(e.unknown), `${row.state}: unknown`);
    assertEquals(rec.unchecked, refs(e.unchecked), `${row.state}: unchecked`);
    assertEquals(
      rec.restartSignalsUnread.filter((r: { signal: string }) =>
        r.signal === "installResult"
      ),
      e.rebootRequired === null
        ? [{ signal: "installResult", reason: "install result unreadable" }]
        : [],
    );
    assertEquals(rec.rebootRequired, e.rebootRequired, `${row.state}: reboot`);
    assertEquals(rec.restartPending, e.restartPending, `${row.state}: pending`);
    assertEquals(rec.error, e.error, `${row.state}: error`);
    // Each unknown item's own restart need is unread, never a placeholder.
    for (const it of rec.items) {
      if (it.outcome === "unknown") {
        assertEquals(it.rebootRequired, null, `${row.state}: item reboot`);
      }
    }
    // The clean verdict, with a clean final scan and no restart.
    const verdict = judgeClean({
      installs: 1,
      installOk: error === null,
      restarts: 0,
      restartRan: false,
      restartOk: false,
      waitRan: false,
      waitOk: false,
      waitAfterRestart: false,
      restartAfterInstall: false,
      unreadableRecords: 0,
      install: rec,
      after: {
        scannedAt: "2026-12-23T11:00:00Z",
        osBuild: "26100.2",
        lastBootTime: "2026-12-23T10:00:00Z",
        restartPending: false,
        restartPendingDetail: HOST.restartPending,
        restartSignalsUnread: [],
        pendingCount: 0,
        updates: [],
        approvable: [],
        leftovers: [],
        restartCheck: { bootOrder: "windowsFirst", vmsNotOff: [] },
      },
      restart: null,
      boot: null,
    });
    assertEquals(verdict.clean, e.clean, `${row.state}: clean`);
  }
});
