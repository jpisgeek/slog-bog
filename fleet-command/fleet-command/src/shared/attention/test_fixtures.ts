// Complete, contract-valid producer records for tests. Placeholders only.

/** One fleet-status-monitoring system row (schema.ts Observation + health, issues). */
export function fleetSystem(id: string, health: string, checkedAt: string, extra: Record<string, unknown> = {}) {
  return {
    id,
    label: id,
    group: "linux",
    kind: "vm",
    collector: "ssh",
    note: "",
    checkedAt,
    cycleId: "00000000-0000-4000-8000-000000000000",
    state: "observed",
    reason: "",
    sample: null,
    sourceVersion: null,
    sourceWorkflowRunId: null,
    health,
    issues: [] as string[],
    ...extra,
  };
}

/** One fleet-status-monitoring `state` record (fleet_contract.ts State). */
export function fleetState(systems: unknown[], generatedAt: string, extra: Record<string, unknown> = {}) {
  return {
    schemaVersion: 1,
    title: "Fleet Status Monitoring",
    generatedAt,
    scanStartedAt: generatedAt,
    cycleId: "00000000-0000-4000-8000-000000000000",
    sourceVersion: null,
    workflowRunId: null,
    policy: { maxAgeSeconds: 1800, minMemoryPercent: 5, minDiskPercent: 5, minDiskBytes: 1, maxLoadPerCore: 2 },
    systems,
    totals: { configured: systems.length, scanned: systems.length, healthy: systems.length, attention: 0, gaps: 0 },
    operatingSystems: [],
    exclusions: [],
    ...extra,
  };
}

/** One host-health `summary` record (host_health.ts SummarySchema). */
export function healthSummary(host: string, check: string, healthy: boolean, checkedAt: string, extra: Record<string, unknown> = {}) {
  return { checkedAt, host, check, healthy, facts: { availableBytes: 1 }, ...extra };
}
