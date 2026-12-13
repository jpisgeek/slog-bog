import { z } from "npm:zod@4";
import {
  type FleetState,
  Observation,
  Policy,
  Row,
  State,
} from "./fleet_contract.ts";
import { knownOsVersion } from "./schema.ts";
/** Classify explicit measurements without treating missing counters as zero. */
export function assess(
  raw: z.infer<typeof Observation>,
  policy: z.infer<typeof Policy>,
  now: number,
): z.infer<typeof Row> {
  const r = Observation.parse(raw);
  let health: z.infer<typeof Row>["health"] = "unknown";
  const issues: string[] = [];
  if (r.state === "access-required") health = "access-required";
  else if (r.state === "unreachable") health = "unreachable";
  else if (r.state === "unsupported") health = "unsupported";
  else if (r.state !== "observed" || !r.sample) issues.push(r.reason);
  else {
    const s = r.sample;
    const age = now - Date.parse(s.observedAt);
    if (age < -60000) issues.push("System clock is ahead; freshness unknown");
    else if (age > policy.maxAgeSeconds * 1000) {
      health = "stale";
      issues.push("Observation is stale");
    } else {
      const capacities = [[s.memoryAvailableBytes, s.memoryTotalBytes], [
        s.diskAvailableBytes,
        s.diskTotalBytes,
      ]];
      const validCapacity = ([a, t]: Array<number | null>) =>
        a !== null && t !== null && t > 0 && a <= t;
      const memoryValid = validCapacity(capacities[0]),
        diskValid = validCapacity(capacities[1]);
      const valid = memoryValid && diskValid;
      if (
        memoryValid &&
        s.memoryAvailableBytes! / s.memoryTotalBytes! * 100 <
          policy.minMemoryPercent
      ) issues.push("Low memory headroom");
      if (
        diskValid &&
        (s.diskAvailableBytes! / s.diskTotalBytes! * 100 <
            policy.minDiskPercent ||
          s.diskAvailableBytes! < policy.minDiskBytes)
      ) issues.push("Low startup-data disk space");
      if (
        s.load1 !== null && s.logicalCores !== null &&
        s.load1 / s.logicalCores > policy.maxLoadPerCore
      ) issues.push("High one-minute load per core");
      health = issues.length
        ? "attention"
        : valid && s.load1 !== null && s.logicalCores !== null &&
            knownOsVersion(s) !== null
        ? "healthy"
        : "unknown";
      if (knownOsVersion(s) === null) issues.push("OS version unavailable");
      if (!valid) issues.push("Memory or disk counters unavailable or invalid");
      if (s.load1 === null || s.logicalCores === null) {
        issues.push("CPU load coverage incomplete");
      }
    }
  }
  if (
    health === "unreachable" || health === "access-required" ||
    health === "unsupported"
  ) {
    issues.push(r.reason);
  }
  return Row.parse({ ...r, health, issues });
}
/** A usable observation for OS coverage: observed, known version, fresh at `now`. */
function scannedAt(
  r: z.infer<typeof Row>,
  policy: z.infer<typeof Policy>,
  now: number,
): string | null {
  const version = knownOsVersion(r.sample);
  if (!r.sample || version === null || r.state !== "observed") return null;
  const age = now - Date.parse(r.sample.observedAt);
  return age <= policy.maxAgeSeconds * 1000 && age >= -60000 ? version : null;
}
/** Derive totals and OS coverage from assessed rows; never from stored counts. */
export function deriveSummary(
  systems: z.infer<typeof Row>[],
  policy: z.infer<typeof Policy>,
  now: number,
): Pick<FleetState, "totals" | "operatingSystems"> {
  const os = new Map<string, FleetState["operatingSystems"][number]>();
  let scanned = 0;
  for (const r of systems) {
    const version = scannedAt(r, policy, now);
    if (version === null || !r.sample) continue;
    scanned++;
    const key = r.sample.family + " " + version;
    os.set(key, {
      family: r.sample.family,
      version,
      count: (os.get(key)?.count ?? 0) + 1,
    });
  }
  return {
    totals: {
      configured: systems.length,
      scanned,
      healthy: systems.filter((s) => s.health === "healthy").length,
      attention: systems.filter((s) => s.health === "attention").length,
      gaps: systems.filter((s) => !["healthy", "attention"].includes(s.health))
        .length,
    },
    operatingSystems: [...os.values()],
  };
}
/**
 * Re-derive a stored snapshot before display. Stored health, issues, totals and
 * OS coverage are never trusted: each row is assessed again with the stored
 * policy at the stored generation time, so an older snapshot cannot show a
 * blank OS version as healthy or totals that disagree with its systems.
 * Snapshots that break the scan rules (mixed cycles, duplicate identities) are
 * rejected.
 */
export function reconcileState(input: unknown): FleetState {
  const state = State.parse(input);
  if (state.systems.some((s) => s.cycleId !== state.cycleId)) {
    throw Error(
      "Stored fleet state mixes scan cycles; rerun the complete fleet workflow",
    );
  }
  if (new Set(state.systems.map((s) => s.id)).size !== state.systems.length) {
    throw Error(
      "Stored fleet state has duplicate system identities; rerun the complete fleet workflow",
    );
  }
  const now = Date.parse(state.generatedAt);
  const systems = state.systems.map(({ health: _h, issues: _i, ...row }) =>
    assess(row, state.policy, now)
  );
  return State.parse({
    ...state,
    systems,
    ...deriveSummary(systems, state.policy, now),
  });
}
