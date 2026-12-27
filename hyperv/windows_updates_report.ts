/**
 * Report over one Windows update workflow run: what was pending, what was
 * installed, what failed, what was no longer offered, and what is left.
 *
 * It reads only the records this run's hyperv steps wrote. The first
 * updatesScan is "before", the last one is "after". An update counts as left
 * when the same {updateId, revision} that was approved is still pending after.
 *
 * A run that only scanned gets its own result ("scan only: 1 update
 * pending"), not a clean verdict: nothing was installed, so there is nothing
 * to call clean or not clean.
 */
import { z } from "npm:zod@4";
import {
  HistoricalHostBoot as HostBootSchema,
  HistoricalHostRestart as HostRestartSchema,
} from "./host.ts";
import {
  HistoricalUpdateInstall as UpdateInstallSchema,
  HistoricalUpdateScan as UpdateScanSchema,
} from "./updates.ts";
import {
  anyRestartPending,
  noneReadable,
  registryUnread,
  restartFacts,
} from "./_lib/host_state.ts";

type Handle = {
  name: string;
  specName?: string;
  version: number;
  attributes?: Record<string, unknown>;
};

type Step = {
  stepName: string;
  modelType: string;
  modelId: string;
  methodName: string;
  status: string;
  dataHandles: Handle[];
};

export type WorkflowContext = {
  workflowName: string;
  workflowRunId: string;
  workflowStatus: string;
  stepExecutions: Step[];
  signal?: AbortSignal;
  dataRepository: {
    getContent(
      type: unknown,
      modelId: string,
      dataName: string,
      version?: number,
    ): Promise<Uint8Array | null>;
  };
};

type Scan = z.infer<typeof UpdateScanSchema>;
type Install = z.infer<typeof UpdateInstallSchema>;
type Ref = { updateId: string; revision: number };

const TYPE = "@jpisgeek/hyperv";
/** Since the split: scan and install run on an updates instance, restart and wait on a host instance. */
const UPDATES_TYPE = "@jpisgeek/hyperv/updates";
const HOST_TYPE = "@jpisgeek/hyperv/host";
const HOST_STEPS = ["restartHost", "waitHost"];

/**
 * Read one record a step wrote, from the handle or from the store. Null means
 * missing or unreadable (not JSON, or not the schema): judgeClean names that
 * as a reason, so an unreadable record never passes as a good one. A handle
 * without specName is taken as this spec because each of these steps writes
 * exactly one record.
 */
async function readRecord<T>(
  ctx: WorkflowContext,
  step: Step,
  spec: string,
  schema: z.ZodType<T>,
): Promise<T | null> {
  const handles = step.dataHandles.filter((h) => (h.specName ?? spec) === spec);
  if (handles.length !== 1) return null;
  const [handle] = handles;
  let value: unknown = handle.attributes;
  if (value === undefined) {
    let bytes: Uint8Array | null;
    try {
      bytes = await ctx.dataRepository.getContent(
        step.modelType,
        step.modelId,
        handle.name,
        handle.version,
      );
    } catch {
      // A cancel stays a cancel; any other read failure is an unreadable
      // record, which judgeClean names as a reason.
      ctx.signal?.throwIfAborted();
      return null;
    }
    ctx.signal?.throwIfAborted();
    if (!bytes) return null;
    try {
      value = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      return null;
    }
  }
  const parsed = schema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

const key = (r: Ref) => `${r.updateId}#${r.revision}`;

/**
 * Make host text safe in Markdown: one line, HTML special characters as
 * entities, and Markdown punctuation escaped, so a title cannot add links,
 * images, emphasis, headings or HTML to the report.
 */
export function mdText(v: string): string {
  return v
    // deno-lint-ignore no-control-regex -- control characters are the target
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/[\\`*_{}\[\]()#+\-.!|~:]/g, "\\$&");
}

type Restart = z.infer<typeof HostRestartSchema>;
type Boot = z.infer<typeof HostBootSchema>;

/** What the run did, beside the records: which steps ran and how they ended. */
export type RunFacts = {
  /** updatesInstall steps of this host in the run. */
  installs: number;
  /** The install step succeeded (a failed one can still write its record). */
  installOk: boolean;
  /** restartHost steps of this host in the run. */
  restarts: number;
  /** A restartHost step ran, and whether it succeeded. */
  restartRan: boolean;
  restartOk: boolean;
  /** A waitHost step ran, and whether it succeeded. */
  waitRan: boolean;
  waitOk: boolean;
  /** The last successful wait ran after the last restart step. */
  waitAfterRestart: boolean;
  /** The last restart step ran after the install step. */
  restartAfterInstall: boolean;
  /**
   * Split types only: multiple host definitions ran restartHost or waitHost, so
   * none of their restart and wait steps can be tied to this host.
   */
  hostsAmbiguous?: boolean;
  targetUnverified?: boolean;
  sameTarget?: boolean;
  /**
   * Restart records (every restart step) and wait records (every successful
   * wait step) that were missing or unreadable. The verdict reads the last
   * of each; every one of them must still be readable.
   */
  unreadableRecords: number;
};

/** Everything the clean verdict reads. A null record is missing or unreadable. */
export type CleanInput = RunFacts & {
  install: Install | null;
  after: Scan | null;
  restart: Restart | null;
  boot: Boot | null;
};

// Check the detail too. Older scans could store false for an unknown signal.
function restartState(a: Scan): boolean | null {
  const d = a.restartPendingDetail;
  if (a.restartPending) return true;
  if (noneReadable(d)) return null;
  if (anyRestartPending(d)) return true;
  if (
    registryUnread(d) || a.restartPending === null ||
    JSON.stringify(a.restartSignalsUnread) !==
      JSON.stringify(restartFacts(d).restartSignalsUnread)
  ) return null;
  return false;
}

/** A fresh scan lists every pending update once in each of its lists. */
function countsAgree(s: Scan): boolean {
  const pairs = new Set(s.updates.map(key));
  return s.pendingCount === s.updates.length && pairs.size === s.pendingCount &&
    s.approvable.length === s.pendingCount &&
    s.approvable.every((r) => pairs.delete(key(r)));
}

/**
 * The result of a run that only scanned, from its last scan. Null means that
 * scan failed or its record is missing or unreadable: the text says so and
 * never gives a count.
 */
export function scanOnlyResult(scan: Scan | null): string {
  if (scan === null) return "scan only: FAILED, no scan result was read";
  if (!countsAgree(scan)) {
    return "scan only: FAILED, the scan record disagrees with itself";
  }
  const n = scan.updates.length;
  return [
    `scan only: ${n === 0 ? "no" : n} update${n === 1 ? "" : "s"} pending`,
    ...(restartState(scan)
      ? ["a restart is pending"]
      : restartState(scan) === null
      ? ["restart status is unknown"]
      : []),
    ...(scan.leftovers.length ? ["an install task or folder is left"] : []),
  ].join(", ");
}

/**
 * Decide whether the run is clean, and say why not. Clean is the one full
 * good state: exactly one install, read; every approved update installed
 * and nothing else wrong with the install; a final scan after every change,
 * read, with no pending update, no restart signal set and no leftover; and,
 * when a restart ran or was needed, a restart and a wait that succeeded and
 * were read. Anything missing or unreadable counts against clean.
 */
export function judgeClean(
  i: CleanInput,
): { clean: boolean; reasons: string[] } {
  const why: string[] = [];
  if (i.installs === 0) why.push("no install ran");
  if (i.installs > 1) why.push("more than one install ran on this host");
  if (i.sameTarget) {
    why.push("another definition in this run targets the same host and port");
  } else if (i.targetUnverified) {
    why.push(
      "The report cannot verify the same host and port for the updates and host steps.",
    );
  }
  if (i.hostsAmbiguous) {
    why.push(
      "multiple host definitions ran restartHost or waitHost",
    );
  }
  if (i.installs > 0 && !i.installOk) why.push("the install step failed");
  if (
    [i.install, i.restart, i.boot].some((r) => r && !r.restartSignalsUnread)
  ) {
    why.push("an older record does not say which restart signals were read");
  }
  if (
    [i.install, i.restart, i.boot].some((r) =>
      (r?.restartPendingDetail && registryUnread(r.restartPendingDetail)) ||
      r?.restartSignalsUnread?.some(({ signal }) =>
        signal !== "updateAgent" && signal !== "installResult"
      )
    )
  ) why.push("a registry restart signal was unreadable");
  const inst = i.install;
  if (i.installs > 0 && inst === null) {
    why.push("the install record is missing or unreadable");
  }
  if (inst) {
    const approved = new Set(inst.approved.map(key));
    const installed = new Set(inst.installed.map(key));
    if (
      approved.size !== inst.approved.length ||
      installed.size !== inst.installed.length
    ) why.push("duplicate update pairs");
    if (approved.size === 0) why.push("no update was approved");
    if ([...approved].some((k) => !installed.has(k))) {
      why.push("an approved update was not installed");
    }
    if ([...installed].some((k) => !approved.has(k))) {
      why.push("the install lists an update that was not approved");
    }
    if (inst.failed.length) why.push("an approved update failed");
    if (inst.installedWithErrors.length) {
      why.push("an approved update installed with errors");
    }
    if (inst.notOffered.length) {
      why.push("an approved update was no longer offered");
    }
    if (inst.unchecked.length) {
      why.push("the search failed before an approved update was looked for");
    }
    if (inst.unknown.length) {
      why.push("an approved update's result is unknown (it may be installed)");
    }
    if (inst.restartPending === null) {
      why.push("the install restart status is unknown");
    }
    if (
      inst.rebootRequired === null ||
      inst.restartSignalsUnread?.some(({ signal }) =>
        signal === "installResult"
      )
    ) {
      why.push("the install's restart need was not read");
    }
    if (
      inst.overallCode !== 2 || inst.overallHresult == null ||
      inst.overallHresult < 0
    ) {
      why.push("overall install success is unconfirmed");
    }
    if (inst.error !== null) why.push("the install reported an error");
    if (!inst.cleanupComplete) {
      why.push("the install task or work folder was not removed");
    }
  }
  const a = i.after;
  if (a === null) {
    why.push("no final scan after every change succeeded and was read");
  } else {
    if (a.updates.length) why.push("updates are still pending");
    if (a.pendingCount !== a.updates.length || a.approvable.length) {
      why.push("the final scan record disagrees with itself");
    }
    const pending = restartState(a);
    if (pending === null) why.push("restart status is unknown");
    if (pending) why.push("a restart is pending");
    if (a.leftovers.length) why.push("an install task or folder is left");
  }
  if (i.unreadableRecords > 0) {
    why.push("a restart or wait record is missing or unreadable");
  }
  // One restart, one wait: with more, a restart could lack its own wait.
  if (i.restarts > 1) why.push("more than one restart ran on this host");
  if (i.restartRan && !i.restartOk) why.push("the restart failed");
  if (i.restartRan && i.restart === null) {
    why.push("the restart record is missing or unreadable");
  }
  if (i.restart && !i.restart.restartIssued) {
    why.push("the restart was not issued");
  }
  if (i.waitRan && !i.waitOk) why.push("the wait for the restart failed");
  if (i.waitRan && i.waitOk && i.boot === null) {
    why.push("the wait record is missing or unreadable");
  }
  // A restart counts only after the install: one before it cannot apply
  // what the install changed.
  if (i.restartRan && !i.restartAfterInstall) {
    why.push("the restart ran before the install");
  }
  const restarted = i.restartRan && i.restartOk &&
    i.restart?.restartIssued && i.restartAfterInstall;
  const waited = i.waitRan && i.waitOk && i.boot !== null;
  // The wait must be for this restart: after it, and from its boot time.
  const before = Date.parse(i.restart?.lastBootTimeBefore ?? "");
  const since = Date.parse(i.boot?.sinceBootTime ?? "");
  const waitedForIt = waited && i.waitAfterRestart &&
    Number.isFinite(before) && before === since;
  if (restarted && !waited) {
    why.push("the host restarted and no wait succeeded");
  }
  if (restarted && waited && !waitedForIt) {
    why.push("the wait did not follow the restart from its boot time");
  }
  if (!restarted && i.waitRan) why.push("a wait ran without a restart");
  if (
    (inst?.rebootRequired || inst?.restartPending) &&
    !(restarted && waitedForIt)
  ) {
    why.push("the install needs a restart and none completed");
  }
  return { clean: why.length === 0, reasons: why };
}

/** Build the report data; exported for tests. */
export function summarise(
  before: Scan | null,
  install: Install | null,
  after: Scan | null,
  restart: Restart | null,
  boot: Boot | null,
  facts: RunFacts,
  scanOnly = false,
) {
  const names = new Map<string, { title: string; kbs: string[] }>();
  for (const s of [before, after]) {
    for (const u of s?.updates ?? []) {
      names.set(key(u), { title: u.title, kbs: u.kbs });
    }
  }
  const label = (r: Ref) => ({
    ...r,
    kbs: names.get(key(r))?.kbs ?? [],
    title: names.get(key(r))?.title ?? null,
  });
  const afterKeys = new Set((after?.updates ?? []).map(key));
  const approved = install?.approved ?? [];
  const leftApproved = after
    ? approved.filter((r) => afterKeys.has(key(r)))
    : [];
  const approvedKeys = new Set(approved.map(key));
  // A scan-only run is not judged: clean is null, and result says what the
  // scan found.
  const verdict = scanOnly
    ? { clean: null, reasons: [] }
    : judgeClean({ ...facts, install, after, restart, boot });
  // Proof that every approved pair installed, and nothing else went wrong
  // with the install: only then may the report say so.
  const installedKeys = new Set((install?.installed ?? []).map(key));
  const approvedAllInstalled = install !== null && approved.length > 0 &&
    approved.every((r) => installedKeys.has(key(r))) &&
    install.overallCode === 2 && install.overallHresult != null &&
    install.overallHresult >= 0 &&
    install.error === null && install.failed.length === 0 &&
    install.installedWithErrors.length === 0 &&
    install.notOffered.length === 0 && install.unchecked.length === 0 &&
    install.unknown.length === 0;
  // A scan-only record that disagrees with itself is shown as no scan at
  // all, so an empty list never reads as "nothing pending".
  const shown = scanOnly && before && !countsAgree(before) ? null : before;
  return {
    before: shown
      ? {
        osBuild: shown.osBuild,
        lastBootTime: shown.lastBootTime,
        updateAgentUnknown: shown.restartPendingDetail.updateAgent === null,
        pending: shown.updates.map(label),
      }
      : null,
    installed: install?.installed.map(label) ?? null,
    installedWithErrors: install?.installedWithErrors.map(label) ?? null,
    failed: install?.failed.map(label) ?? null,
    notOffered: install?.notOffered.map(label) ?? null,
    unchecked: install?.unchecked.map(label) ?? null,
    unknown: install?.unknown.map(label) ?? null,
    installError: install?.error ?? null,
    restart: restart
      ? {
        restartIssued: restart.restartIssued,
        vmStateKnown: restart.vmStateKnown,
        failure: restart.failure,
        vmsStopped: restart.vmsStopped,
        bootOrder: restart.bootOrder,
        bootsSeen: boot?.bootsSeen ?? null,
        lastBootTime: boot?.lastBootTime ?? null,
      }
      : null,
    after: after
      ? {
        osBuild: after.osBuild,
        restartPending: restartState(after),
        restartSignalsUnread: after.restartSignalsUnread,
        updateAgentUnknown: after.restartPendingDetail.updateAgent === null,
        leftApproved: install ? leftApproved.map(label) : null,
        otherPending: install
          ? after.updates.filter((u) => !approvedKeys.has(key(u)))
            .map(label)
          : null,
        pending: after.updates.map(label),
      }
      : null,
    scanOnly,
    result: scanOnly
      ? scanOnlyResult(before)
      : verdict.clean
      ? "clean"
      : "NOT clean",
    // The workflow's own assert decides; this repeats it for the reader.
    clean: verdict.clean,
    reasons: verdict.reasons,
    approvedAllInstalled: install ? approvedAllInstalled : null,
  };
}

const AGENT_UNKNOWN = "The update agent's restart signal is unknown: " +
  "Windows may deny it to a remote session. The scan's record holds " +
  "the other restart signals (restartPendingDetail).\n";

function lines(
  title: string,
  rows: { kbs: string[]; title: string | null; updateId: string }[] | null,
) {
  if (rows === null) return `**${title}:** unknown\n`;
  if (rows.length === 0) return `**${title}:** none\n`;
  return `**${title}:**\n\n` +
    rows.map((r) =>
      `- ${mdText(r.kbs.join(", ")) || "(no KB)"} ${
        mdText(r.title ?? r.updateId)
      }`
    ).join("\n") + "\n";
}

export function render(s: ReturnType<typeof summarise>): string {
  const out: string[] = ["# Windows updates\n"];
  if (s.scanOnly) {
    if (s.before) {
      out.push(
        `Scan: build ${mdText(s.before.osBuild)}, booted ${
          mdText(s.before.lastBootTime)
        }.\n`,
      );
      out.push(lines("Pending", s.before.pending));
      if (s.before.updateAgentUnknown) out.push(AGENT_UNKNOWN);
    }
    out.push(`Result: ${s.result}.\n`);
    return out.join("\n");
  }
  if (!s.before) {
    out.push("Before: no successful scan before the install was read.\n");
  }
  if (s.before) {
    out.push(
      `Before: build ${mdText(s.before.osBuild)}, booted ${
        mdText(s.before.lastBootTime)
      }.\n`,
    );
    out.push(lines("Pending", s.before.pending));
    // With no final scan, the first scan is the one shown: say it there.
    if (s.before.updateAgentUnknown && !s.after) out.push(AGENT_UNKNOWN);
  }
  out.push(lines("Installed", s.installed));
  out.push(lines("Installed with errors", s.installedWithErrors));
  out.push(lines("Failed", s.failed));
  out.push(lines("No longer offered", s.notOffered));
  out.push(lines("Not looked for (the search failed)", s.unchecked));
  out.push(lines("Result unknown (may be installed)", s.unknown));
  if (s.installError) out.push(`Install error: ${s.installError}.\n`);
  if (s.restart) {
    out.push(
      s.restart.restartIssued
        ? `Restart: boot order ${s.restart.bootOrder}, ` +
          `${s.restart.vmsStopped.length} VM(s) stopped, ` +
          `${s.restart.bootsSeen ?? "?"} boot(s) seen.\n`
        : `Restart FAILED (${s.restart.failure ?? "unknown"}): the host did ` +
          `not restart, and ${s.restart.vmsStopped.length} VM(s) ` +
          (s.restart.vmStateKnown
            ? "were stopped and stay off.\n"
            : "are known to be off; the VM states could not be read.\n"),
    );
    if (s.restart.vmsStopped.length) {
      out.push(
        (s.restart.vmStateKnown ? "VMs stopped: " : "VMs known to be off: ") +
          s.restart.vmsStopped.map(mdText).join(", ") + ".\n",
      );
    }
    if (!s.restart.vmStateKnown) {
      out.push(
        "The VM states could not be read after the failure: other VMs " +
          "named in shutdownVms may be off too. Check each of them.\n",
      );
    }
  }
  if (s.after) {
    out.push(
      `After: build ${mdText(s.after.osBuild)}, restart pending: ` +
        `${
          s.after.restartPending === null
            ? "unknown"
            : s.after.restartPending
            ? "yes"
            : "no"
        }.\n`,
    );
    if (s.after.updateAgentUnknown) out.push(AGENT_UNKNOWN);
    if (s.after.leftApproved === null) {
      out.push(lines("Pending", s.after.pending));
    } else {
      out.push(lines("Approved and still pending", s.after.leftApproved));
      out.push(lines("Other pending", s.after.otherPending));
    }
    if (
      s.approvedAllInstalled && s.after.leftApproved?.length === 0 &&
      s.after.otherPending?.length
    ) {
      out.push(
        "The approved updates are installed. Other updates are still " +
          "pending (listed above), so the host is not clean.\n",
      );
    }
  }
  const labels = {
    componentServicing: "component servicing",
    windowsUpdate: "Windows Update",
    updateAgent: "update agent",
    restartRequested: "restart request",
    installResult: "install result",
  };
  const unread = s.clean
    ? s.after?.restartSignalsUnread?.map(({ signal, reason }) =>
      `; ${reason}: ${labels[signal]}`
    ).join("")
    : "";
  out.push(`Result: ${s.result}${unread ?? ""}.\n`);
  if (!s.clean) {
    out.push(
      "Not clean because:\n\n" +
        s.reasons.map((r) => `- ${r}`).join("\n") + "\n",
    );
  }
  return out.join("\n");
}

export const report = {
  name: "@jpisgeek/windows-updates",
  description:
    "Windows updates in one workflow run: pending, installed, failed, not offered and left",
  scope: "workflow",
  labels: ["windows-update"],
  execute: async (ctx: WorkflowContext) => {
    ctx.signal?.throwIfAborted();
    // One host per report: the model of the install step, or of the first
    // scan. Other definitions must identify a different update target.
    // A skipped step did not run, so it is no install, restart or scan. What
    // a missing step means is still judged: a needed restart that was skipped
    // is not clean.
    const ours = ctx.stepExecutions.filter((s) =>
      [TYPE, UPDATES_TYPE, HOST_TYPE].includes(String(s.modelType)) &&
      s.status !== "skipped"
    );
    const anchor = ours.find((s) => s.methodName === "updatesInstall") ??
      ours.find((s) => s.methodName === "updatesScan");
    // With the split types, the restart and wait steps of the one host
    // instance are candidates until their targets match. Two instances in one
    // run cannot be told apart: neither is taken, and the run is not judged.
    const hostIds = [
      ...new Set(
        ours.filter((s) =>
          String(s.modelType) === HOST_TYPE &&
          HOST_STEPS.includes(s.methodName)
        ).map((s) => s.modelId),
      ),
    ];
    const split = String(anchor?.modelType) === UPDATES_TYPE;
    const mine = ours.filter((s) =>
      s.modelId === anchor?.modelId ||
      (split && hostIds.length === 1 && s.modelId === hostIds[0] &&
        HOST_STEPS.includes(s.methodName))
    );
    const hostsAmbiguous = split && hostIds.length > 1;
    // Run order matters: "before" is a scan before the install, "after" a
    // scan after it. Without an install there is no "after".
    const installAt = mine.findIndex((s) => s.methodName === "updatesInstall");
    // More than one install on one host in one run is not judged.
    const installs = mine.filter((s) => s.methodName === "updatesInstall")
      .length;
    const ok = (s: Step) => s.status === "succeeded";
    const scanAt = mine.map((s, i) => ({ s, i })).filter(({ s }) =>
      s.methodName === "updatesScan"
    );
    // Only scans ran: the last one is the result, and an earlier scan never
    // stands in for it when it failed.
    const scanOnly = scanAt.length > 0 &&
      !mine.some((s) =>
        ["updatesInstall", "restartHost", "waitHost"].includes(s.methodName)
      );
    const beforeStep = scanOnly
      ? scanAt.slice(-1).find(({ s }) => ok(s))
      : scanAt.find(({ s, i }) => ok(s) && (installAt < 0 || i < installAt));
    // "After" is the final scan of the run, and only if it succeeded: an
    // earlier scan never stands in for a final scan that failed.
    // It must also come after every install, restart and wait step.
    const changeAt = Math.max(
      -1,
      ...mine.map((s, i) =>
        ["updatesInstall", "restartHost", "waitHost"].includes(s.methodName)
          ? i
          : -1
      ),
    );
    const lastScan = installAt < 0
      ? undefined
      : scanAt.filter(({ i }) => i > changeAt).at(-1);
    const afterStep = lastScan && ok(lastScan.s) ? lastScan : undefined;
    const restartSteps = mine.filter((s) => s.methodName === "restartHost");
    const waitSteps = mine.filter((s) => s.methodName === "waitHost");
    const facts: RunFacts = {
      installs,
      installOk: installAt >= 0 && ok(mine[installAt]),
      restarts: restartSteps.length,
      restartRan: restartSteps.length > 0,
      restartOk: restartSteps.length > 0 && restartSteps.every(ok),
      waitRan: waitSteps.length > 0,
      waitOk: waitSteps.length > 0 && waitSteps.every(ok),
      hostsAmbiguous,
      restartAfterInstall: installAt >= 0 &&
        mine.findLastIndex((s) => s.methodName === "restartHost") > installAt,
      unreadableRecords: 0,
      waitAfterRestart:
        mine.findLastIndex((s) => s.methodName === "waitHost" && ok(s)) >
          mine.findLastIndex((s) => s.methodName === "restartHost"),
    };
    const before = beforeStep
      ? await readRecord(ctx, beforeStep.s, "updateScan", UpdateScanSchema)
      : null;
    const after = afterStep
      ? await readRecord(ctx, afterStep.s, "updateScan", UpdateScanSchema)
      : null;
    // A failed install still writes its record before it reports.
    const installStep = installAt < 0 ? undefined : mine[installAt];
    const install = installStep
      ? await readRecord(ctx, installStep, "updateInstall", UpdateInstallSchema)
      : null;
    // Every restart record (a failed restart still writes one when it
    // stopped VMs) and every successful wait's record is read; the last of
    // each decides, and any that cannot be read counts against clean.
    const restarts = [];
    for (const s of restartSteps) {
      restarts.push(await readRecord(ctx, s, "hostRestart", HostRestartSchema));
    }
    const boots = [];
    for (const s of waitSteps.filter(ok)) {
      boots.push(await readRecord(ctx, s, "hostBoot", HostBootSchema));
    }
    facts.unreadableRecords =
      [...restarts, ...boots].filter((r) => r === null).length;
    // Earlier wait records also need evidence of which signals were read.
    if (
      boots.slice(0, -1).some((b) =>
        b &&
        (!b.restartSignalsUnread || b.restartSignalsUnread.some(({ signal }) =>
          signal !== "updateAgent"
        ) || (b.restartPendingDetail && registryUnread(b.restartPendingDetail)))
      )
    ) {
      facts.unreadableRecords++;
    }
    // The step handles have fixed names and no connection arguments.
    // Compare the targets captured at execution, including the final scan.
    if (installStep) {
      const target = (install ?? before)?.targetDigest;
      const records: ({ targetDigest?: string } | null)[] = [
        ...restarts,
        ...boots,
      ];
      if (after) records.push(after);
      if (before) records.push(before);
      for (const step of ours) {
        if (
          step === installStep || step === beforeStep?.s ||
          step === afterStep?.s
        ) continue;
        const record = step.methodName === "updatesInstall"
          ? await readRecord(ctx, step, "updateInstall", UpdateInstallSchema)
          : step.methodName === "updatesScan"
          ? await readRecord(ctx, step, "updateScan", UpdateScanSchema)
          : !mine.includes(step) && step.methodName === "restartHost"
          ? await readRecord(ctx, step, "hostRestart", HostRestartSchema)
          : !mine.includes(step) && step.methodName === "waitHost"
          ? await readRecord(ctx, step, "hostBoot", HostBootSchema)
          : undefined;
        if (record === undefined) continue;
        if (mine.includes(step)) records.push(record);
        else if (!record?.targetDigest || record.targetDigest === target) {
          if (record?.targetDigest) facts.sameTarget = true;
          facts.targetUnverified = true;
        }
      }
      facts.targetUnverified ||= !target ||
        records.some((r) => r?.targetDigest !== target);
    }
    const restart = restarts.at(-1) ?? null;
    const boot = boots.at(-1) ?? null;
    const summary = summarise(
      before,
      install,
      after,
      facts.targetUnverified ? null : restart,
      facts.targetUnverified ? null : boot,
      facts,
      scanOnly,
    );
    const markdown = render(summary) +
      (installs > 1
        ? "\nThis run has more than one install on this host; it is not judged.\n"
        : "") +
      (hostsAmbiguous && scanOnly
        ? "\nMore than one host definition ran restartHost or waitHost. The report cannot judge this run.\n"
        : "");
    return {
      markdown,
      json: {
        workflowRunId: ctx.workflowRunId,
        workflowStatus: ctx.workflowStatus,
        ambiguous: installs > 1 || hostsAmbiguous || !!facts.targetUnverified,
        ...summary,
      },
    };
  },
};
