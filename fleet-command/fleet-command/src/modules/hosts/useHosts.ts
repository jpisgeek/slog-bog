// Hosts reads its own records: one fleet status snapshot and the host-health checks.
import { useCallback, useMemo, useState } from "react";
import { type Item, worst } from "../../shared/attention.ts";
import {
  CHECK_SOURCE,
  FLEET_SPEC,
  FLEET_TYPE,
  GAP_SOURCE,
  HEALTH_TYPE,
  HOST_SOURCE,
  hostsFromChecks,
  hostsFromFleetStatus,
} from "../../shared/attention/hosts.ts";
import { NO_RECORDS, safeId } from "../../shared/attention/common.ts";
import {
  CHECKS,
  type FleetState,
  isHostName,
  isUnusable,
  parseFleetState,
  type Unusable,
} from "../../shared/attention/contracts.ts";
import { useGuardedInterval } from "../../shared/motion.ts";
import { describeProducer, newestPerHostCheck, pickProducer, type Rec, truncatedNote } from "../../shared/records.ts";
import { useRecords } from "../../shared/reads.ts";

export interface Host {
  id: string;
  label: string;
  group: string;
  kind: string;
  state: string;
  health: string;
  reason: string;
  note: string;
  collector: string;
  checkedAt: string;
  issues: string[];
  item: Item;
}

/**
 * The host list from one snapshot, after the strict contract check. A
 * snapshot that fails it (any missing or malformed field, or a duplicate id)
 * gives no hosts at all: the view shows it as an unusable record instead.
 */
export function hostsFrom(state: FleetState | Unusable | null, fleetItems: readonly Item[]): Host[] {
  if (!state || isUnusable(state)) return [];
  const byId = new Map(fleetItems.map((i) => [i.id, i]));
  return state.systems.flatMap((s) => {
    const item = byId.get(safeId(HOST_SOURCE, s.id));
    return item ? [{ ...s, item }] : [];
  });
}

/**
 * Why there are no hosts, by cause: a failed read, no record, or a record
 * that failed the strict contract check (unusable, never healthy). An empty
 * read says "No matching records", not "not installed": an empty result does
 * not prove the producer is absent.
 */
export function noHostsText(fleet: { error: boolean; empty: boolean; unusable: string | null }): string {
  return fleet.error ? `Couldn't read ${FLEET_TYPE} ${FLEET_SPEC} records, so the host list is unavailable.`
    : fleet.empty ? `${NO_RECORDS} of type ${FLEET_TYPE} (spec ${FLEET_SPEC}).`
    : fleet.unusable ? `Unusable record: the newest ${FLEET_TYPE} ${FLEET_SPEC} record doesn't match its contract, so no hosts are shown. ${fleet.unusable}`
    : "The newest fleet status snapshot lists no systems.";
}

/** Everything the Hosts views show, from the records read; pure, for tests. */
export function hostsView(
  fleet: { records: readonly Rec[]; truncated: boolean; error: unknown },
  health: { records: readonly Rec[]; truncated: boolean; error: unknown },
  now: number,
) {
  const pick = pickProducer(fleet.records, fleet.truncated);
  const content = pick.snapshot;
  const state = fleet.error || content == null ? null : parseFleetState(content);
  const parsed = state && !isUnusable(state) ? state : null;
  const fleetItems = fleet.error ? [] : hostsFromFleetStatus(content, now);
  const hosts = hostsFrom(state, fleetItems);
  const newest = newestPerHostCheck(health.records);
  const checks = hostsFromChecks(newest.checks, now, !!health.error, newest.unkeyed);
  const errors = [fleet.error && FLEET_TYPE, health.error && HEALTH_TYPE].filter(Boolean) as string[];
  const isCheck = (i: Item) => i.id.startsWith(`${CHECK_SOURCE}:`);
  const matched = new Set(hosts.flatMap((h) => checksFor(checks, h).map((i) => i.id)));
  const t = parsed?.totals;
  return {
    hosts,
    fleetItems,
    checks,
    /** Check items for hosts the snapshot doesn't list; they must still show somewhere. */
    unmatched: checks.filter((i) => isCheck(i) && !matched.has(i.id)),
    /** Empty reads, unusable records and check kinds no host reports: stale, never green (R2). */
    gaps: checks.filter((i) => !isCheck(i) || i.id.startsWith(`${GAP_SOURCE}:`)),
    fleet: {
      error: !!fleet.error,
      empty: !pick.record,
      /** Why the shown snapshot failed the contract check, or null. */
      unusable: state && isUnusable(state) ? state.unusable : null,
    },
    /** "Showing <producer>; N other producers not shown", or null with no records. */
    producer: fleet.error ? null : describeProducer(pick),
    notes: [fleet.truncated && truncatedNote(FLEET_TYPE), health.truncated && truncatedNote(HEALTH_TYPE)]
      .filter(Boolean) as string[],
    /** Counts of the rows as shown: each host at its worst of status and checks. */
    shown: shownCounts(hosts, checks, !!health.error),
    /** The host-health read failed: no host can be shown as healthy. */
    healthFailed: !!health.error,
    totals: { healthy: t?.healthy ?? null, attention: t?.attention ?? null, gaps: t?.gaps ?? null, configured: t?.configured ?? null },
    generatedAt: parsed?.generatedAt ?? null,
    /** The scan behind the totals is older than the snapshot's own freshness limit. */
    totalsOld: !parsed || now - Date.parse(parsed.generatedAt) > parsed.maxAgeSeconds * 1000,
    errors,
  };
}

export function useHosts() {
  const fleet = useRecords("hosts", "@jpisgeek/fleet-status-monitoring", "state");
  const health = useRecords("hosts", "@jpisgeek/host-health", "summary");
  const [now, setNow] = useState(() => Date.now());
  const tick = useCallback(() => setNow(Date.now()), []);
  useGuardedInterval(tick, 30_000, true);

  return useMemo(() => ({
    ...hostsView(fleet, health, now),
    loading: [fleet, health].some((r) => r.loading && !r.records.length),
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }), [now, fleet.records, fleet.error, fleet.truncated, fleet.loading, health.records, health.error, health.truncated,
    health.loading]);
}

/**
 * Check items for one host, matched on its id or label: the exact ids
 * hostsFromChecks builds, so there is no prefix or encoding guesswork.
 */
export function checksFor(checks: readonly Item[], h: Pick<Host, "id" | "label">): Item[] {
  const ids = new Set<string>();
  for (const key of new Set([h.id, h.label])) {
    // A key no host-health record can carry (empty, too long) matches nothing.
    if (!isHostName(key)) continue;
    for (const c of CHECKS) ids.add(safeId(CHECK_SOURCE, key, c));
  }
  return checks.filter((i) => ids.has(i.id));
}

/**
 * The header counts, from the rows the page shows. Each host counts once, at
 * the worst level of its fleet status and its own host-health checks, so a
 * host with a failed check is never also counted as healthy. The producer's
 * own totals are not used here: they do not know about the checks.
 */
export function shownCounts(hosts: readonly Host[], checks: readonly Item[], healthFailed = false) {
  const c = { healthy: 0, attention: 0, noData: 0 };
  for (const h of hosts) {
    const level = hostLevel(h, checks, healthFailed);
    if (level === "act" || level === "plan") c.attention++;
    else if (level === "stale") c.noData++;
    else c.healthy++;
  }
  return c;
}

/**
 * One host's level on the page: the worst of its fleet status and its own
 * checks. When the host-health read failed, the checks are unknown, so a host
 * that would otherwise be healthy is "stale" (no fresh data), never "ok".
 */
export function hostLevel(h: Host, checks: readonly Item[], healthFailed: boolean): Item["level"] {
  const level = worst([h.item, ...checksFor(checks, h)]);
  return healthFailed && (level === "ok" || level === "fyi") ? "stale" : level;
}
