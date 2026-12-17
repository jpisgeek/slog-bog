// @jpisgeek/host-health: small, bounded health observations of the host that
// runs it. Memory, the repository volume's free space, and whether expected
// top-level repository entries exist. No network probes, no file contents,
// no directory scans, no remediation.
//
// Every threshold and every expected entry is the adopter's own setting. The
// defaults are generic; nothing names a particular fleet.
import { z } from "npm:zod@4";
import { statfs } from "node:fs/promises";

/** The three checks; also the record name each one writes. */
export const Check = z.enum(["memory", "disk", "workspace"]);

/** One observation: when, which host, which check, healthy or not, and facts. */
export const SummarySchema = z.strictObject({
  checkedAt: z.iso.datetime(),
  host: z.string().min(1).max(160),
  check: Check,
  healthy: z.boolean(),
  facts: z.record(z.string(), z.union([z.number().finite(), z.boolean()])),
});
/** A parsed observation. */
export type Summary = z.infer<typeof SummarySchema>;

/** A top-level entry name: one path segment, no traversal, no hidden tricks. */
const EntryName = z.string().min(1).max(255).regex(
  /^[A-Za-z0-9._-]+$/,
  "one path segment of letters, digits, '.', '_' or '-'",
).refine((s) => s !== "." && s !== "..", "not . or ..");

/** The adopter's settings: host label, thresholds and expected entries. */
export const GlobalArgsSchema = z.strictObject({
  hostLabel: z.string().min(1).max(160).regex(/^[A-Za-z0-9._-]+$/).optional()
    .describe(
      "Name recorded as the host. Defaults to the executing host's hostname.",
    ),
  memoryMinAvailableBytes: z.number().int().positive().default(256 * 1024 ** 2)
    .describe("Memory is unhealthy below this many available bytes."),
  diskMinAvailableBytes: z.number().int().positive().default(10 * 1024 ** 3)
    .describe("Disk is unhealthy below this many available bytes."),
  diskMinAvailableFraction: z.number().min(0).max(1).default(0.05)
    .describe("Disk is unhealthy below this fraction available."),
  workspaceEntries: z.array(z.strictObject({
    name: EntryName,
    kind: z.enum(["file", "directory"]),
  })).min(1).max(32).default([{ name: ".swamp.yaml", kind: "file" }])
    .describe(
      "Top-level repository entries that must exist (checked with lstat; symlinks count as invalid).",
    ),
});
/** Parsed settings, with defaults applied. */
export type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

type Context = {
  repoDir: string;
  globalArgs: Partial<GlobalArgs>;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<unknown>;
  logger?: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
};

/** Healthy when at least `min` bytes are available out of a positive total. */
export function memoryHealthy(
  available: number,
  total: number,
  min: number,
): boolean {
  return Number.isFinite(available) && Number.isFinite(total) && total > 0 &&
    available >= min && available <= total;
}

/** Healthy when both the byte floor and the fraction floor are met. */
export function diskHealthy(
  available: number,
  total: number,
  minBytes: number,
  minFraction: number,
): boolean {
  return Number.isFinite(available) && Number.isFinite(total) && total > 0 &&
    available >= minBytes && available / total >= minFraction &&
    available <= total;
}

/**
 * The host readings the checks use. Tests replace them, so the memory and
 * disk methods run without system access; at runtime they are Deno's own.
 */
export const probes = {
  memory: (): { total: number; available: number } => Deno.systemMemoryInfo(),
  uptime: (): number => Deno.osUptime(),
  statfs: (
    path: string,
  ): Promise<{ blocks: number; bsize: number; bavail: number }> => statfs(path),
};

function args(ctx: Context): GlobalArgs {
  return GlobalArgsSchema.parse(ctx.globalArgs ?? {});
}

/** One record per check, named after the check, so one instance can run all three. */
async function save(ctx: Context, value: Omit<Summary, "host">) {
  const data = SummarySchema.parse({
    ...value,
    host: args(ctx).hostLabel ?? Deno.hostname(),
  });
  // Only the check name and the result: no host, path or facts in logs.
  ctx.logger?.info("Host health {check}: {result}", {
    check: data.check,
    result: data.healthy ? "healthy" : "unhealthy",
  });
  return {
    dataHandles: [await ctx.writeResource("summary", value.check, data)],
  };
}

/** The @jpisgeek/host-health model type. */
export const model = {
  type: "@jpisgeek/host-health",
  version: "2026.12.13.1",
  /** Model-scope report that runs after each method; skip with --skip-report. */
  reports: ["@jpisgeek/host-health/history"],
  description:
    "Bounded health observations of the executing host: memory, the repository volume's free space, and expected top-level repository entries. No network probes, file contents or directory scans.",
  globalArguments: GlobalArgsSchema,
  /**
   * 2026.12.12.1 changes only the method-argument schemas. Stored global
   * arguments stay valid, so this upgrade returns them unchanged.
   */
  upgrades: [
    {
      toVersion: "2026.12.12.1",
      description: "No-op: method arguments accept global arguments",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
    {
      toVersion: "2026.12.13.1",
      description:
        "No-op: adds the @jpisgeek/host-health/history report as a type default",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
  ],
  resources: {
    summary: {
      description:
        "One observation per check (record name = check): the host, the check, healthy or not, and numeric or boolean facts.",
      schema: SummarySchema,
      lifetime: "7d" as const,
      garbageCollection: 48,
    },
  },
  methods: {
    memory: {
      description:
        "Observe memory and uptime; unhealthy below memoryMinAvailableBytes available.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Context) => {
        ctx.logger?.info("Checking {check}", { check: "memory" });
        let m: { total: number; available: number };
        let uptime: number;
        try {
          m = probes.memory();
        } catch {
          throw new Error("Memory check failed: memory could not be read");
        }
        try {
          uptime = probes.uptime();
        } catch {
          throw new Error("Memory check failed: uptime could not be read");
        }
        return await save(ctx, {
          checkedAt: new Date().toISOString(),
          check: "memory",
          healthy: memoryHealthy(
            m.available,
            m.total,
            args(ctx).memoryMinAvailableBytes,
          ),
          facts: {
            totalBytes: m.total,
            availableBytes: m.available,
            uptimeSeconds: uptime,
          },
        });
      },
    },
    disk: {
      description:
        "Observe the repository volume; unhealthy below diskMinAvailableBytes or diskMinAvailableFraction available.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Context) => {
        ctx.logger?.info("Checking {check}", { check: "disk" });
        // The raw error can name the repository path: never pass it on.
        const s = await probes.statfs(ctx.repoDir).catch(() => {
          throw new Error("Disk check failed: the volume could not be read");
        });
        const total = s.blocks * s.bsize, available = s.bavail * s.bsize;
        const a = args(ctx);
        return await save(ctx, {
          checkedAt: new Date().toISOString(),
          check: "disk",
          healthy: diskHealthy(
            available,
            total,
            a.diskMinAvailableBytes,
            a.diskMinAvailableFraction,
          ),
          facts: { totalBytes: total, availableBytes: available },
        });
      },
    },
    workspace: {
      description:
        "Check that each workspaceEntries entry exists at the repository top level, without reading contents, following links or scanning directories.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Context) => {
        ctx.logger?.info("Checking {check}", { check: "workspace" });
        const expected = args(ctx).workspaceEntries;
        let present = 0, missing = 0, invalid = 0;
        for (const { name, kind } of expected) {
          try {
            const s = await Deno.lstat(`${ctx.repoDir}/${name}`);
            if (
              !s.isSymlink && (kind === "directory" ? s.isDirectory : s.isFile)
            ) {
              present++;
            } else invalid++;
          } catch (e) {
            if (e instanceof Deno.errors.NotFound) missing++;
            else throw new Error("Workspace metadata inspection failed");
          }
        }
        return await save(ctx, {
          checkedAt: new Date().toISOString(),
          check: "workspace",
          healthy: missing === 0 && invalid === 0,
          facts: { expected: expected.length, present, missing, invalid },
        });
      },
    },
  },
};
