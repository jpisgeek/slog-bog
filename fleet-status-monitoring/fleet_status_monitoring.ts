import { z } from "npm:zod@4";
import { renderFleet } from "./fleet_view.ts";
import {
  type FleetState,
  Policy,
  projectObservation,
  State,
} from "./fleet_contract.ts";
import { assess, deriveSummary } from "./fleet_assess.ts";
export { assess, reconcileState } from "./fleet_assess.ts";
import { ViewOptions } from "./view_options.ts";
export { type FleetState, Policy, State } from "./fleet_contract.ts";
import { Collected, Cycle } from "./schema.ts";
import {
  type EvidenceReader,
  evidenceRun,
  type FleetLogger,
  newestEvidence,
  ownEvidence,
} from "./evidence.ts";
const Globals = z.strictObject({
  sourceBehavior: z.string().min(1).max(100).describe(
    "Behavior holding normalized observations",
  ),
  policy: Policy.default(() => Policy.parse({})),
  view: ViewOptions.default(() => ViewOptions.parse({})),
  coverageNotes: z.array(z.string().max(160)).max(50).default([]).describe(
    "Explicit operator-supplied coverage exclusions; none are assumed",
  ),
});
type Context = EvidenceReader & {
  globalArgs: unknown;
  logger: FleetLogger;
  writeResource: (
    spec: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<unknown>;
  createFileWriter: (
    spec: string,
    name: string,
  ) => { writeText: (text: string) => Promise<unknown> };
};
/** Summarize exactly one scan cycle, counting OS observations separately from health. */
export function summarize(
  raw: unknown,
  cycle: { cycleId: string; startedAt: string },
  policy: z.infer<typeof Policy>,
  now: number,
  version: number | null,
  runId: string | null,
  coverageNotes: string[] = [],
): FleetState {
  const source = Collected.parse(raw);
  if (
    source.cycleId !== cycle.cycleId ||
    source.systems.some((s) => s.cycleId !== cycle.cycleId)
  ) {
    throw Error(
      `Collector cycles ${
        [...new Set([source.cycleId, ...source.systems.map((s) => s.cycleId)])]
          .join(", ")
      } do not match marker ${cycle.cycleId}; rerun begin, probe and collect together`,
    );
  }
  if (new Set(source.systems.map((s) => s.id)).size !== source.systems.length) {
    throw Error("Duplicate system identities");
  }
  const systems = source.systems.map((s) =>
    assess(projectObservation(s), policy, now)
  );
  return State.parse({
    schemaVersion: 1,
    title: "Fleet Status Monitoring",
    generatedAt: new Date(now).toISOString(),
    scanStartedAt: cycle.startedAt,
    cycleId: cycle.cycleId,
    sourceVersion: version,
    workflowRunId: runId,
    policy,
    systems,
    ...deriveSummary(systems, policy, now),
    exclusions: [
      ...coverageNotes,
      "Mounted disk images, installers and non-startup volumes are excluded from disk alerts.",
      "No process lists, user-file contents, credentials or automatic remediation collected.",
      "OS versions are observations, not an assessment of update or security support status.",
    ],
  });
}
/** Scan coordination, configurable health policy and versioned fleet reports. */
export function createFleetModel(renderer: typeof renderFleet = renderFleet) {
  return {
    type: "@jpisgeek/fleet-status-monitoring",
    version: "2026.12.12.1",
    description:
      "Fleet health policy, OS coverage and a readable versioned HTML dashboard snapshot",
    globalArguments: Globals,
    upgrades: [
      {
        toVersion: "2026.12.12.1",
        description:
          "No attribute changes; 2026.11.09.1 global arguments carry forward",
        upgradeAttributes: (
          old: Record<string, unknown>,
        ): Record<string, unknown> => old,
      },
    ],
    resources: {
      cycle: {
        description:
          "Start marker prevents stale transport successes being reused",
        schema: Cycle,
        lifetime: "30d",
        garbageCollection: 192,
      },
      state: {
        description:
          "Canonical fleet status with source versions, run evidence and honest coverage",
        schema: State,
        lifetime: "30d",
        garbageCollection: 192,
      },
    },
    files: {
      html: {
        description:
          "Self-contained filterable fleet snapshot for an existing dashboard host",
        contentType: "text/html",
        lifetime: "30d",
        garbageCollection: 12,
      },
    },
    methods: {
      begin: {
        description: "Start a new scan identity before transport collection",
        arguments: z.object({}),
        execute: async (_a: unknown, ctx: Context) => {
          ctx.logger.info(
            "Starting fleet scan for {behavior}",
            { behavior: ctx.definition.name },
          );
          const cycle = Cycle.parse({
            cycleId: crypto.randomUUID(),
            startedAt: new Date().toISOString(),
          });
          const handle = await ctx.writeResource("cycle", "cycle", cycle);
          ctx.logger.info("Started fleet scan {cycleId}", {
            cycleId: cycle.cycleId,
          });
          return { dataHandles: [handle] };
        },
      },
      render: {
        description:
          "Assess current scan evidence and render a human-readable fleet snapshot",
        arguments: z.object({}),
        execute: async (_a: unknown, ctx: Context) => {
          const globals = Globals.parse(ctx.globalArgs);
          ctx.logger.info(
            "Starting fleet report for {behavior}",
            { behavior: ctx.definition.name },
          );
          const cycleRecord = await ownEvidence(ctx, "cycle", Cycle);
          if (!cycleRecord) {
            throw Error(
              `No scan-start marker in ${ctx.definition.name}; run begin before render`,
            );
          }
          const cycle = Cycle.parse(cycleRecord.attributes);
          const raw = newestEvidence(
            await ctx.readModelData(globals.sourceBehavior, "observations"),
            "checkedAt",
            "observations",
          );
          if (!raw) {
            throw Error(
              `No observations in ${globals.sourceBehavior}; run begin, probe and collect before render`,
            );
          }
          if (!Collected.safeParse(raw.attributes).success) {
            throw Error(
              `Invalid observations in ${globals.sourceBehavior}; rerun the complete fleet workflow before render`,
            );
          }
          const markerRun = evidenceRun(cycleRecord, ctx.definition.name),
            observationRun = evidenceRun(raw, globals.sourceBehavior);
          if (markerRun && markerRun !== observationRun) {
            throw Error(
              `Observation workflow ${
                observationRun ?? "missing"
              } does not match marker workflow ${markerRun}; rerun the complete fleet workflow`,
            );
          }
          const state = summarize(
            raw.attributes,
            cycle,
            globals.policy,
            Date.now(),
            raw.version ?? null,
            observationRun ?? null,
            globals.coverageNotes,
          );
          // Complete rendering before either write. State is the commit record:
          // never publish fresh state before its corresponding HTML is stored.
          const text = renderer(state, globals.view);
          const html = await ctx.createFileWriter("html", "fleet-report.html")
            .writeText(text);
          const handle = await ctx.writeResource("state", "state", state);
          ctx.logger.info(
            "Completed fleet report: {scanned} scanned, {attention} attention, {gaps} gaps",
            {
              scanned: state.totals.scanned,
              attention: state.totals.attention,
              gaps: state.totals.gaps,
            },
          );
          return { dataHandles: [handle, html] };
        },
      },
    },
  };
}

/** Default behavior; tests can inject rendering failures without altering workflow inputs. */
export const model = {
  ...createFleetModel(),
  type: "@jpisgeek/fleet-status-monitoring",
  version: "2026.12.12.1",
};

/** Existing-host integration; neither export starts a server. */
export { createFleetHandler, type FleetHost } from "./fleet_host.ts";
