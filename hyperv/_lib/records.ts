/**
 * Records and helpers shared by the Hyper-V types: VM result records,
 * resource schemas, the VM state probe, method logging and the host check.
 */
import { z } from "npm:zod@4";
import { KNOWN_VM_STATES, oneEnvelope, parseRow, safeState } from "./parse.ts";
import {
  Measure,
  psQuote,
  PsText,
  RemoteText,
  resourceId,
  SafeName,
  sameName,
  targetKey,
  WindowsPath,
} from "./text.ts";
import type { Ctx } from "./transport.ts";
import { GlobalArgsSchema, runPowerShell } from "./transport.ts";

/**
 * The argument shape for the methods that only need to name a target:
 * `start`, and the read side of the checkpoint methods. Empty names are
 * rejected at the schema rather than passed to the host, where an empty
 * `-Name` would select nothing or, worse, everything.
 */
export const VmNameArgs = z.object({
  vmName: SafeName.describe("Name of the target virtual machine."),
});

export const VmHostSchema = z.object({
  name: z.string(),
  logicalProcessorCount: z.number().int(),
  memoryCapacityBytes: z.number(),
  // From discover since 2026.12.26.2; older records lack them.
  freeMemoryBytes: z.number().nullable().optional(),
  virtualMachinePath: z.string(),
  vmVolumeFreeBytes: z.number().nullable().optional(),
  vmCount: z.number().int(),
  switchCount: z.number().int(),
});

export const VmSchema = z.object({
  name: z.string(),
  // From discover since 2026.12.26.2: the VM's GUID and the files its drives
  // are attached to now.
  id: z.string().optional(),
  diskPaths: z.array(z.string()).optional(),
  adapters: z.array(
    z.object({
      macAddress: z.string().regex(/^[0-9A-F]{12}$/).nullable(),
      switchName: SafeName.nullable(),
      macAddressSpoofing: z.boolean().optional(),
      vlanMode: z.enum([
        "Untagged",
        "Access",
        "Trunk",
        "Private",
        "unrecognised",
      ]).optional(),
      vlanId: z.number().int().min(1).max(4094).nullable().optional(),
      ipv4: z.array(z.ipv4()).nullable(),
    }).strict(),
  ).max(128).optional(),
  /** Resolved name, e.g. Running / Off / Paused -- never the raw enum number. */
  state: z.string(),
  cpuCount: z.number().int().nullable(),
  // The setters report configuration only. They do not run discovery.
  status: z.string().optional(),
  generation: z.number().int().nullable().optional(),
  memoryAssignedBytes: z.number().nullable().optional(),
  uptimeSeconds: z.number().nullable().optional(),
  startupBytes: z.number().int().positive().optional(),
  automaticStopAction: z.enum(["TurnOff", "Save", "ShutDown"]).optional(),
  // Nullable as well as optional: VmResultRecord, which createVm and
  // provisionWindows write here, reports a VM without a disk as null.
  diskPath: z.string().nullable().optional(),
  parentPath: z.string().nullable().optional(),
  ipv4: z.ipv4().optional(),
  heartbeat: z.string().optional(),
  elapsedMs: z.number().nonnegative().optional(),
  // waitReady with addressFrom kvp-or-neighbor, when the address came from
  // the host's neighbour table.
  addressSource: z.literal("neighbor").optional(),
  // Generation 1 has no Secure Boot setting.
  secureBoot: z.enum(["On", "Off"]).nullable().optional(),
  secureBootTemplate: z.string().nullable().optional(),
  nestedVirtualization: z.boolean().optional(),
  automaticCheckpoints: z.boolean().optional(),
  seedPath: z.string().optional(),
});

export const CheckpointSchema = z.object({
  vmName: z.string(),
  name: z.string(),
  /** Standard or Production. Production checkpoints use VSS in the guest. */
  checkpointType: z.string(),
  createdAt: z.string().nullable(),
  parentName: z.string().nullable(),
});

export const VmSwitchSchema = z.object({
  name: z.string(),
  /** External / Internal / Private, resolved from the numeric SwitchType. */
  switchType: z.string(),
});

export const PsStateRow = z.object({
  state: RemoteText(64).min(1).nullable(),
}).strict();

/** Read one VM's state by name, or null when it does not exist. */
export async function vmState(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  signal: AbortSignal,
): Promise<string | null> {
  // Handle ONLY the not-found case; let everything else fail.
  //
  // This ran under $ErrorActionPreference='SilentlyContinue', which turned
  // every Get-VM failure -- no permission, provider not loaded, WMI broken --
  // into `state: null`, i.e. "that VM does not exist". `delete` verifies
  // itself by asking this exact question, so a host that had stopped
  // answering would have confirmed a deletion that never happened. Now any
  // error propagates, and only "no VM has that name" answers null.
  // List every VM and match by name here, with failures stopping. That
  // separates "no such VM" (no match) from "the host did not answer" (an
  // error), without depending on the text or identifier of a not-found error.
  // `-eq` is case-insensitive like Hyper-V, so two VMs whose names differ only
  // in case are refused instead of reporting whichever the host returned.
  const name = psQuote(vmName);
  const ps = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
${PsText}
$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name ${name} })
if ($hits.Count -gt 1) {
  throw "expected at most one VM matching the given name, found $($hits.Count)"
}
if ($hits.Count -eq 0) { '{"state":null}' } else {
  [pscustomobject]@{ state = $hits[0].State.ToString() } | ConvertTo-Json -Compress
}`.trim();
  const raw = await runPowerShell(g, ps, signal);
  // Strict: `state` must be present, and only an explicit JSON null means
  // "no such VM". The old form returned null for a malformed response too,
  // which made a broken probe indistinguishable from an absent machine --
  // and `delete` verifies its own success by asking exactly this question.
  const o = parseRow(
    PsStateRow,
    oneEnvelope(raw, "VM state probe"),
    "VM state probe",
  );
  return o.state;
}

/**
 * A VM result from createVm, provisionWindows or waitReady, held to the same
 * rules as discovery: a safe name, a known state, bounded remote text, a real
 * generation and physical measurements. Every field is parsed before any ID,
 * tag or resource is built from it, and unknown fields are refused.
 */
/** Heartbeats that mean the guest is up; waitReady stops on these. */
export const READY_HEARTBEATS = [
  "OkApplicationsHealthy",
  "OkApplicationsUnknown",
] as const;
/** Heartbeats that waiting cannot fix; waitReady fails on these. */
export const FAILED_HEARTBEATS = [
  "OkApplicationsCritical",
  "Error",
  "Paused",
  "Disabled",
] as const;

export const VmResultRecord = z.object({
  name: SafeName,
  state: RemoteText(64).refine((v) => KNOWN_VM_STATES.has(v), {
    message: "unknown VM state",
  }),
  status: RemoteText(256),
  generation: z.union([z.literal(1), z.literal(2)]),
  cpuCount: z.number().int().positive().max(4096),
  memoryAssignedBytes: Measure(0, 1.2e15),
  uptimeSeconds: Measure(0, 3.2e9),
  diskPath: WindowsPath.nullable(),
  parentPath: WindowsPath.nullable(),
  ipv4: z.ipv4().optional(),
  heartbeat: z.enum(READY_HEARTBEATS).optional(),
  elapsedMs: Measure(0, 1e7).optional(),
  addressSource: z.literal("neighbor").optional(),
}).strict();

/** createVm's and provisionWindows's success reply: no readiness fields. */
export const VmCreatedRecord = VmResultRecord.omit({
  ipv4: true,
  heartbeat: true,
  elapsedMs: true,
  addressSource: true,
}).strict();

/** waitReady's ready reply: the readiness fields are all required. */
export const VmReadyRecord = VmResultRecord.extend({
  ipv4: z.ipv4(),
  heartbeat: z.enum(READY_HEARTBEATS),
  elapsedMs: Measure(0, 1e7),
}).strict();

export const VmResultScript = String.raw`
@{
  name = $vm.Name; state = $vm.State.ToString(); status = [string]$vm.Status
  generation = $vm.Generation; cpuCount = $vm.ProcessorCount
  memoryAssignedBytes = $vm.MemoryAssigned; uptimeSeconds = $vm.Uptime.TotalSeconds
  # Get-VHD reports an empty ParentPath for a disk with no parent: null, not "".
  diskPath = if ($diskPath) { [string]$diskPath } else { $null }
  parentPath = if ($parentPath) { [string]$parentPath } else { $null }
} + $additional | ConvertTo-Json -Compress
`;

export const SettingsRecord = z.object({
  name: SafeName,
  state: z.literal("Off"),
  cpuCount: z.number().int().positive().max(4096),
  startupBytes: z.number().int().positive(),
  nestedVirtualization: z.boolean(),
  automaticStopAction: z.enum(["TurnOff", "Save", "ShutDown"]),
}).strict();

export async function writeProvisionVm(
  g: z.infer<typeof GlobalArgsSchema>,
  name: string,
  record: z.infer<typeof VmResultRecord> | z.infer<typeof SettingsRecord>,
  ctx: Ctx,
  spec: "vm" | "vmSettings" | "vmReady" = "vm",
) {
  if (!sameName(record.name, name)) {
    throw new Error("VM result target mismatch");
  }
  return [
    await ctx.writeResource(
      spec,
      await resourceId(targetKey(g), spec, record.name),
      record,
      { tags: { state: safeState(record.state) } },
    ),
  ];
}

/** One VM's name and state, as text. */
export const PsVmStateRow = z.object({
  name: SafeName,
  state: RemoteText(64),
}).strict();

/**
 * The host-answers pre-flight check: one short, read-only call. A failure
 * reports the classified reason runPowerShell gives, which carries no host
 * text, and never the host or user.
 */
export async function hostAnswersCheck(
  globalArgs: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<{ pass: boolean; errors?: string[] }> {
  const g = GlobalArgsSchema.safeParse(globalArgs);
  if (!g.success) {
    return { pass: false, errors: ["global arguments are not valid"] };
  }
  try {
    const out = await runPowerShell(
      { ...g.data, sshTimeoutSec: Math.min(g.data.sshTimeoutSec, 30) },
      "@(Get-VMHost).Count",
      // Swamp's check context has no cancel signal today (globalArgs,
      // definition, methodName, repoDir, logger, dataRepository, modelType,
      // modelId). One is used if given; otherwise a cancel does not reach
      // this call, and its own timeout (at most 30 s) ends it.
      signal ?? new AbortController().signal,
    );
    if (out.trim() === "1") return { pass: true };
    return {
      pass: false,
      errors: ["the host did not report exactly one Hyper-V host"],
    };
  } catch (e) {
    const why = e instanceof Error ? e.message : "unknown failure";
    return { pass: false, errors: [`the Hyper-V host did not answer: ${why}`] };
  }
}

/**
 * Log a method's start, its end and a failure, at info and warning.
 *
 * Only the method name and a record count are logged: never arguments, names,
 * paths or remote text, which can identify private infrastructure or carry
 * secrets. A method that has more to say logs it itself.
 */
export function logged<A>(
  method: string,
  fn: (input: A, ctx: Ctx) => Promise<unknown[]>,
): (input: A, ctx: Ctx) => Promise<unknown[]> {
  return async (input, ctx) => {
    ctx.logger.info("{method}: starting", { method });
    let handles: unknown[];
    try {
      handles = await fn(input, ctx);
    } catch (e) {
      ctx.logger.warning("{method}: failed", { method });
      throw e;
    }
    ctx.logger.info("{method}: finished, {records} record(s) written", {
      method,
      records: handles.length,
    });
    return handles;
  };
}

/** The vm record. discover (host) and the VM methods write it. */
export const VM_RESOURCE = {
  description: "One record per virtual machine. Summary only -- no " +
    "device contents, no console credentials.",
  schema: VmSchema,
  lifetime: "infinite" as const,
  garbageCollection: 20,
};

/**
 * The host-answers check before the methods named, which change the host or a
 * guest. Swamp runs it before those methods; it gets the global arguments but
 * not a method's own, so the guards on a target stay inside each method.
 */
export function hostAnswersChecks(methods: readonly string[]) {
  return {
    "host-answers": {
      description: "The Hyper-V host answers over SSH and reports exactly " +
        "one Hyper-V host, before a method that changes it starts. Skip " +
        "with --skip-check-label live.",
      labels: ["live"],
      appliesTo: [...methods],
      execute: (
        context: { globalArgs: Record<string, unknown>; signal?: AbortSignal },
      ) => hostAnswersCheck(context.globalArgs, context.signal),
    },
  };
}
