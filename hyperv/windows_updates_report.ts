/**
 * Report over one Windows update workflow run: what was pending, what was
 * installed, what failed, what was no longer offered, and what is left.
 *
 * It reads only the records this run's hyperv steps wrote. The first
 * updatesScan is "before", the last one is "after". An update counts as left
 * when the same {updateId, revision} that was approved is still pending after.
 */
import { z } from "npm:zod@4";
import {
  HostBootSchema,
  HostRestartSchema,
  UpdateInstallSchema,
  UpdateScanSchema,
} from "./hyperv.ts";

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

/** Read one record a step wrote, from the handle or from the store. */
async function readRecord<T>(
  ctx: WorkflowContext,
  step: Step,
  spec: string,
  schema: z.ZodType<T>,
): Promise<T | null> {
  const handle = step.dataHandles.find((h) => (h.specName ?? spec) === spec);
  if (!handle) return null;
  let value: unknown = handle.attributes;
  if (value === undefined) {
    const bytes = await ctx.dataRepository.getContent(
      step.modelType,
      step.modelId,
      handle.name,
      handle.version,
    );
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

/** Build the report data; exported for tests. */
export function summarise(
  before: Scan | null,
  install: Install | null,
  after: Scan | null,
  restart: z.infer<typeof HostRestartSchema> | null,
  boot: z.infer<typeof HostBootSchema> | null,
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
  const installedKeys = new Set((install?.installed ?? []).map(key));
  return {
    before: before
      ? {
        osBuild: before.osBuild,
        lastBootTime: before.lastBootTime,
        pending: before.updates.map(label),
      }
      : null,
    installed: (install?.installed ?? []).map(label),
    installedWithErrors: (install?.installedWithErrors ?? []).map(label),
    failed: (install?.failed ?? []).map(label),
    notOffered: (install?.notOffered ?? []).map(label),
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
        restartPending: after.restartPending,
        leftApproved: leftApproved.map(label),
        otherPending: after.updates.filter((u) => !approvedKeys.has(key(u)))
          .map(label),
      }
      : null,
    // The workflow's own assert decides; this repeats it for the reader.
    // Clean only when every approved update is installed: one that was no
    // longer offered, or offered at another revision, was not installed.
    clean: install !== null && after !== null && approved.length > 0 &&
      approved.every((r) => installedKeys.has(key(r))) &&
      leftApproved.length === 0 && install.failed.length === 0 &&
      install.installedWithErrors.length === 0 &&
      install.notOffered.length === 0 && install.error === null &&
      !after.restartPending &&
      (restart === null || restart.restartIssued),
  };
}

function lines(
  title: string,
  rows: { kbs: string[]; title: string | null; updateId: string }[],
) {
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
  if (s.before) {
    out.push(
      `Before: build ${mdText(s.before.osBuild)}, booted ${
        mdText(s.before.lastBootTime)
      }.\n`,
    );
    out.push(lines("Pending", s.before.pending));
  }
  out.push(lines("Installed", s.installed));
  out.push(lines("Installed with errors", s.installedWithErrors));
  out.push(lines("Failed", s.failed));
  out.push(lines("No longer offered", s.notOffered));
  if (s.installError) out.push(`Install error: ${s.installError}.\n`);
  if (s.restart) {
    out.push(
      s.restart.restartIssued
        ? `Restart: boot order ${s.restart.bootOrder}, ` +
          `${s.restart.vmsStopped.length} VM(s) stopped, ` +
          `${s.restart.bootsSeen ?? "?"} boot(s) seen.\n`
        : `Restart FAILED (${s.restart.failure ?? "unknown"}): the host did ` +
          `not restart, and ${s.restart.vmsStopped.length} VM(s) were ` +
          "stopped and stay off.\n",
    );
    if (s.restart.vmsStopped.length) {
      out.push(
        "VMs stopped: " + s.restart.vmsStopped.map(mdText).join(", ") + ".\n",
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
        `${s.after.restartPending ? "yes" : "no"}.\n`,
    );
    out.push(lines("Approved and still pending", s.after.leftApproved));
    out.push(lines("Other pending", s.after.otherPending));
  }
  out.push(`Result: ${s.clean ? "clean" : "NOT clean"}.\n`);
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
    // scan. Steps of any other model in the same run are left out.
    const ours = ctx.stepExecutions.filter((s) => String(s.modelType) === TYPE);
    const anchor = ours.find((s) => s.methodName === "updatesInstall") ??
      ours.find((s) => s.methodName === "updatesScan");
    const mine = ours.filter((s) => s.modelId === anchor?.modelId);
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
    const beforeStep = scanAt.find(({ s, i }) =>
      ok(s) && (installAt < 0 || i < installAt)
    );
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
    // A restart or wait that ran and did not succeed is never clean.
    const restartFailed = mine.some((s) =>
      (s.methodName === "restartHost" || s.methodName === "waitHost") &&
      !ok(s)
    );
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
    const steps = mine.filter(ok);
    const of = (m: string) => steps.filter((s) => s.methodName === m);
    // A failed restart still writes its record when it stopped VMs.
    const restartStep = mine.find((s) => s.methodName === "restartHost");
    const restart = restartStep
      ? await readRecord(ctx, restartStep, "hostRestart", HostRestartSchema)
      : null;
    const bootStep = of("waitHost")[0];
    const boot = bootStep
      ? await readRecord(ctx, bootStep, "hostBoot", HostBootSchema)
      : null;
    const summary = summarise(before, install, after, restart, boot);
    if (installs > 1 || restartFailed) {
      summary.clean = false;
    }
    const markdown = render(summary) +
      (installs > 1
        ? "\nThis run has more than one install on this host; it is not judged.\n"
        : "");
    return {
      markdown,
      json: {
        workflowRunId: ctx.workflowRunId,
        workflowStatus: ctx.workflowStatus,
        ambiguous: installs > 1,
        ...summary,
      },
    };
  },
};
