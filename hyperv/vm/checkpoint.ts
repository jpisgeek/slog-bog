import { z } from "npm:zod@4";
import { withHostWork } from "../_lib/host_state.ts";
import {
  assertUniqueIdentities,
  dotNetDate,
  oneEnvelope,
  parseRow,
  safeState,
} from "../_lib/parse.ts";
import { resolveOneVm, runMutation } from "../_lib/ps.ts";
import { VmNameArgs, vmState } from "../_lib/records.ts";
import {
  psQuote,
  RemoteText,
  resourceId,
  SafeName,
  sameName,
  targetKey,
} from "../_lib/text.ts";
import type { Ctx } from "../_lib/transport.ts";
import { GlobalArgsSchema, runPowerShell } from "../_lib/transport.ts";

/**
 * `stop`, whose danger is entirely in the `force` flag. A graceful stop needs
 * the guest's Shutdown integration service to answer; `force` does not, and
 * risks the guest filesystem exactly as pulling the plug would. It defaults
 * off and warns when set.
 */
export const StopArgsSchema = z.object({
  vmName: SafeName,
  // The default branch used to pass -Force anyway, which is not the graceful
  // stop the README promised: Microsoft documents Stop-VM -Force as forcing
  // the shutdown after five minutes, or immediately if the guest is locked,
  // with the unsaved-data loss that implies. A default that quietly does the
  // dangerous thing is worse than no default.
  force: z.boolean().default(false).describe(
    "Cut power instead of asking the guest to shut down. A graceful stop " +
      "needs the Shutdown integration service responding; force does not, " +
      "and risks the guest filesystem exactly as pulling the plug would.",
  ),
});

/**
 * `checkpoint`. The name must not already exist on the VM -- Hyper-V would
 * otherwise decide for itself what to do about the collision, and the caller
 * would not know which restore point they ended up with.
 */
export const CheckpointArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe(
    "Checkpoint name to create. Must not already exist on this VM: the " +
      "method refuses a duplicate rather than letting Hyper-V decide what to " +
      "do about the collision, because the caller would not then know which " +
      "restore point they ended up with.",
  ),
});

/**
 * `removeCheckpoint`, which is the mirror of `checkpoint` and therefore needs
 * the opposite precondition. It shared `CheckpointArgsSchema` until a review
 * pointed out that the published description then told callers of THIS method
 * that the name must not already exist -- the exact inverse of the truth. Two
 * verbs, two schemas.
 */
export const RemoveCheckpointArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe(
    "Checkpoint to remove. Must already exist on this VM; it is the " +
      "checkpoint that will be deleted.",
  ),
});

/**
 * `restoreCheckpoint`, which is the most dangerous read-shaped verb here.
 * Rolling back discards every change made since the checkpoint was taken, the
 * loss is silent -- Hyper-V neither warns nor offers an undo -- so
 * `confirmDiscardSince` must repeat the checkpoint name. A rollback that
 * quietly throws away an hour of work is worse than one that refuses.
 */
export const RestoreArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe("Checkpoint to roll back to."),
  confirmDiscardSince: SafeName.describe(
    "Must equal the checkpoint name. Restoring discards every change made " +
      "since it was taken, and that loss is silent -- Hyper-V does not warn " +
      "and there is no undo. Naming it again is the acknowledgement.",
  ),
});

export function matchCheckpoints<T extends { Name: string }>(
  rows: T[],
  name: string,
): T[] {
  return rows.filter((c) => sameName(c.Name, name));
}

export const PsCheckpointRow = z.object({
  VMName: SafeName,
  Name: SafeName,
  CheckpointType: RemoteText(64),
  // Only the two forms PowerShell actually produces. Accepting any string and
  // letting dotNetDate return null for the rest meant a malformed timestamp
  // was written as "no creation time" -- a broken response wearing the shape
  // of missing data.
  // Shape AND value. `2026-13-45T99:99:99Z` matches the pattern and is not a
  // date; letting it through meant dotNetDate returned null and the record
  // said "no creation time" for a response that was actually malformed.
  CreationTime: z.string().refine((v) => {
    const iso = dotNetDate(v);
    if (iso === null) return false;
    // `/Date(8640000000000000)/` is a real instant -- the maximum JS can
    // represent -- and decodes to the year 275760. Real is not the same as
    // plausible for a checkpoint on a running hypervisor.
    const y = Number(iso.slice(0, 4));
    return y >= 2000 && y <= 2200;
  }, {
    message:
      "CreationTime must be a .NET /Date(ms)/ or ISO-8601 value that names a " +
      "real instant",
  }),
  // Required, nullable. A root checkpoint genuinely has no parent; a
  // response that omits the field has not told us either way.
  ParentSnapshotName: SafeName.nullable(),
}).strict();

/**
 * The checkpoint response. `checkpoints` is required for the same reason
 * `vms` is: removal and restore return this list as their proof, so a
 * response missing the field must not read as "none, therefore verified".
 */
export const CheckpointEnvelope = z.object({
  checkpoints: z.array(PsCheckpointRow).max(1024),
}).strict();

/**
 * Refuse a restore whose acknowledgement does not name the checkpoint.
 *
 * Extracted so the refusal is reachable without a live host. The check itself
 * is the safety property -- restoring discards every change made since the
 * checkpoint and Hyper-V keeps no undo point -- so it is exactly the logic
 * that must not be provable only by running it against a real machine.
 * Compared with `!==`, not case-folded or trimmed: a caller that cannot
 * reproduce the name exactly has not demonstrated it knows what it is
 * discarding.
 */
export function assertRestoreConfirmed(
  name: string,
  confirmDiscardSince: string,
): void {
  if (confirmDiscardSince !== name) {
    throw new Error(
      `refusing to restore: confirmDiscardSince ${
        JSON.stringify(confirmDiscardSince)
      } does not match the checkpoint ${JSON.stringify(name)}. ` +
        `Restoring discards everything since that checkpoint, silently.`,
    );
  }
}

/**
 * Read a VM's checkpoints, and let a failed read fail.
 *
 * This query previously carried `-ErrorAction SilentlyContinue`, which made
 * "the query broke" and "this VM has no checkpoints" the same answer: an
 * empty array. That is not a cosmetic difference. `restoreCheckpoint` and
 * `removeCheckpoint` both return this list as their proof of what happened,
 * so a suppressed failure let a mutation report success while having verified
 * nothing at all. `$ErrorActionPreference='Stop'` now governs it -- a VM with
 * genuinely no checkpoints still returns empty, because that is not an error
 * in PowerShell, so the two cases are finally distinguishable.
 */
async function listCheckpoints(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  signal: AbortSignal,
): Promise<z.infer<typeof PsCheckpointRow>[]> {
  const ps = `${resolveOneVm(vmName)}
$c = @(Get-VMSnapshot -VM $vm -ErrorAction Stop |
  Select-Object VMName,Name,CreationTime,ParentSnapshotName,
    @{n='CheckpointType';e={$_.SnapshotType.ToString()}})
[pscustomobject]@{ checkpoints=$c } | ConvertTo-Json -Depth 4 -Compress`
    .trim();
  const top = parseRow(
    CheckpointEnvelope,
    oneEnvelope(await runPowerShell(g, ps, signal), "checkpoints"),
    "checkpoint envelope",
  );
  if (top.checkpoints.some((row) => !sameName(row.VMName, vmName))) {
    throw new Error("VM result target mismatch");
  }
  return top.checkpoints;
}

async function collectCheckpoints(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  ctx: Ctx,
): Promise<unknown[]> {
  const rows = await listCheckpoints(g, vmName, ctx.signal);
  try {
    assertUniqueIdentities("checkpoint", rows.map((c) => [c.VMName, c.Name]));
  } catch (e) {
    // This runs after a checkpoint method has acted: say that it did.
    throw new Error(
      "the checkpoint change itself completed, but no checkpoint records " +
        `were written: ${e instanceof Error ? e.message : "duplicate names"}`,
    );
  }
  const handles = [];
  for (const c of rows) {
    handles.push(
      await ctx.writeResource(
        "checkpoint",
        await resourceId(targetKey(g), "checkpoint", c.VMName, c.Name),
        {
          vmName: c.VMName,
          name: c.Name,
          checkpointType: c.CheckpointType,
          createdAt: dotNetDate(c.CreationTime),
          parentName: c.ParentSnapshotName ?? null,
        },
        { tags: { vm: c.VMName } },
      ),
    );
  }
  return handles;
}

export async function start(args: z.infer<typeof VmNameArgs>, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);
  if (before === "Running") {
    ctx.logger.info(`${args.vmName} already running`);
    return [];
  }
  try {
    await runMutation(
      g,
      withHostWork(`${resolveOneVm(args.vmName)}
Start-VM -VM $vm`),
      ctx.signal,
      "start",
      true,
    );
  } catch (error) {
    if (
      error instanceof Error &&
      error.message.includes("host-work-release-failed")
    ) {
      throw new Error(
        "The VM was started, but the host work slot was not released (host-work-release-failed).",
        { cause: error },
      );
    }
    throw error;
  }
  const after = await vmState(g, args.vmName, ctx.signal);
  if (after !== "Running") {
    throw new Error(
      `start did not take: ${args.vmName} is ${safeState(after)}`,
    );
  }
  ctx.logger.info(
    `${args.vmName}: ${safeState(before)} -> ${safeState(after)}`,
  );
  return [];
}

export async function stop(args: z.infer<typeof StopArgsSchema>, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);
  if (before === "Off") {
    ctx.logger.info(`${args.vmName} already off`);
    return [];
  }
  if (args.force) {
    ctx.logger.warning(
      `${args.vmName}: forcing power off -- the guest filesystem is at the ` +
        `same risk as pulling the plug`,
    );
  }
  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
Stop-VM -VM $vm${args.force ? " -TurnOff -Force" : ""}`,
    ctx.signal,
    "stop",
  );
  const after = await vmState(g, args.vmName, ctx.signal);
  if (after !== "Off") {
    throw new Error(`stop did not take: still ${safeState(after)}`);
  }
  ctx.logger.info(
    `${args.vmName}: ${safeState(before)} -> ${safeState(after)}`,
  );
  return [];
}

export async function checkpoint(
  args: z.infer<typeof CheckpointArgsSchema>,
  ctx: Ctx,
) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  if ((await vmState(g, args.vmName, ctx.signal)) === null) {
    throw new Error(`no VM named ${args.vmName}`);
  }
  // Refuse a duplicate BEFORE mutating. The uniqueness rule used to live only
  // in the argument's description, which meant Hyper-V decided what to do
  // about a collision and the caller never learned which restore point they
  // ended up holding.
  const before = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(before, args.name).length > 0) {
    throw new Error(
      `${args.vmName} already has a checkpoint named ${args.name}; ` +
        `remove it first or choose another name`,
    );
  }

  await runMutation(
    g,
    withHostWork(
      `${resolveOneVm(args.vmName)}
# Refuse a duplicate in the same call that creates, not one round trip earlier.
# Ask for the LIST and filter here, rather than asking for a name that by
# definition should not exist yet.
#
# Get-VMSnapshot -Name follows the same convention as Get-VM -Name, which this
# file already had to work around twice: it FAILS when nothing matches rather
# than returning empty. Combined with -ErrorAction Stop that made the normal
# case -- a genuinely new checkpoint name -- a terminating error, so every
# legitimate checkpoint would have failed and only an actual collision would
# have proceeded. Exactly backwards, and it would have failed on first real
# use rather than in review.
#
# Listing without -Name returns empty for a VM with no checkpoints without
# throwing, so a genuine failure still propagates while mere absence does not.
# That keeps the earlier requirement -- a suppressed error must never read as
# "no duplicate" -- without manufacturing the failure it was guarding against.
$all = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
$existing = @($all | Where-Object { Test-SameName $_.Name ${
        psQuote(args.name)
      } })
if ($existing.Count -ne 0) {
  throw "a checkpoint with that name already exists on this VM"
}
Checkpoint-VM -VM $vm -SnapshotName ${psQuote(args.name)}`,
    ),
    ctx.signal,
    "checkpoint",
    true,
  );

  // Read back, and look for THIS checkpoint. The old check was
  // `handles.length > 0`, which any pre-existing checkpoint satisfied -- so a
  // creation that silently did nothing reported success on the strength of
  // someone else's restore point.
  const after = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(after, args.name).length !== 1) {
    throw new Error(`checkpoint ${args.name} did not appear after creation`);
  }
  ctx.logger.info(`${args.vmName}: checkpoint ${args.name} created`);
  return await collectCheckpoints(g, args.vmName, ctx);
}

export async function restoreCheckpoint(
  args: z.infer<typeof RestoreArgsSchema>,
  ctx: Ctx,
) {
  assertRestoreConfirmed(args.name, args.confirmDiscardSince);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  if ((await vmState(g, args.vmName, ctx.signal)) === null) {
    throw new Error(`no VM named ${args.vmName}`);
  }

  // Restore is the least reversible verb here, so it gets the same
  // one-target requirement the other checkpoint methods have. Under
  // PowerShell's case-insensitive matching, "Nightly" and "nightly" are both
  // candidates; rolling back to whichever the host happened to pick would
  // discard a different span of work than the caller acknowledged.
  const candidates = matchCheckpoints(
    await listCheckpoints(g, args.vmName, ctx.signal),
    args.name,
  );
  if (candidates.length === 0) {
    throw new Error(`${args.vmName} has no checkpoint named ${args.name}`);
  }
  if (candidates.length > 1) {
    throw new Error(
      `${args.vmName} has ${candidates.length} checkpoints matching ` +
        `${args.name} case-insensitively; refusing to guess which span of ` +
        `work to discard`,
    );
  }
  await runMutation(
    g,
    withHostWork(
      `${resolveOneVm(args.vmName)}
# Uniqueness is settled HERE, in the call that mutates. Deciding it in an
# earlier round trip left a window in which a second case-variant checkpoint
# could appear, and Restore-VMSnapshot would then roll back to whichever it
# matched -- discarding a different span of work than was acknowledged.
$all = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
$snaps = @($all | Where-Object { Test-SameName $_.Name ${psQuote(args.name)} })
if ($snaps.Count -ne 1) {
  throw "expected exactly one checkpoint matching the given name, found $($snaps.Count)"
}
Restore-VMSnapshot -VMSnapshot $snaps[0] -Confirm:$false`,
    ),
    ctx.signal,
    "restoreCheckpoint",
    true,
  );
  ctx.logger.info(`${args.vmName}: restored to ${args.name}`);
  ctx.logger.warning(
    `${args.vmName}: everything since ${args.name} is gone. Hyper-V does not ` +
      `keep an undo point for this.`,
  );
  return await collectCheckpoints(g, args.vmName, ctx);
}

export async function removeCheckpoint(
  args: z.infer<typeof RemoveCheckpointArgsSchema>,
  ctx: Ctx,
) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);

  // Removing something that was never there is not success, it is a caller
  // working from a stale picture -- and staying quiet about it invites the
  // next call to assume the rest of that picture holds.
  // Match the way the host will. Refusing an ambiguous target matters more
  // here than anywhere else: Remove-VMSnapshot would act on whichever one it
  // picked, and the caller confirmed a name, not a choice.
  const before = await listCheckpoints(g, args.vmName, ctx.signal);
  const targets = matchCheckpoints(before, args.name);
  if (targets.length === 0) {
    throw new Error(`${args.vmName} has no checkpoint named ${args.name}`);
  }
  if (targets.length > 1) {
    throw new Error(
      `${args.vmName} has ${targets.length} checkpoints matching ${args.name} ` +
        `case-insensitively; PowerShell would pick one and this will not ` +
        `choose for you`,
    );
  }

  await runMutation(
    g,
    withHostWork(
      `${resolveOneVm(args.vmName)}
# Same reason as restore: the check and the deletion have to be one operation.
$all = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
$snaps = @($all | Where-Object { Test-SameName $_.Name ${psQuote(args.name)} })
if ($snaps.Count -ne 1) {
  throw "expected exactly one checkpoint matching the given name, found $($snaps.Count)"
}
Remove-VMSnapshot -VMSnapshot $snaps[0]`,
    ),
    ctx.signal,
    "removeCheckpoint",
    true,
  );

  // And confirm it actually went. Now that the query fails loudly instead of
  // returning empty, an absence here means absence rather than a broken read.
  const after = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(after, args.name).length > 0) {
    throw new Error(
      `checkpoint ${args.name} is still present on ${args.vmName} after removal`,
    );
  }
  ctx.logger.info(`${args.vmName}: checkpoint ${args.name} removed`);
  return await collectCheckpoints(g, args.vmName, ctx);
}
