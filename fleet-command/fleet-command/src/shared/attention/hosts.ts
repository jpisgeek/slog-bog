// Hosts rules: the fleet status snapshot (one entry per system) and the
// host-health checks (memory, disk, workspace).
import type { Item } from "../attention.ts";
import { CHECKS, type Check, type CheckRec } from "../records.ts";
import { buildPath } from "../routes.ts";
import { finish, HOUR, noRecords, safeId } from "./common.ts";
import { isUnusable, parseFleetState, parseHealthSummary } from "./contracts.ts";

export const FLEET_TYPE = "@jpisgeek/fleet-status-monitoring";
export const FLEET_SPEC = "state";
export const HEALTH_TYPE = "@jpisgeek/host-health";
export const HEALTH_SPEC = "summary";

/** The id source for a system in the snapshot, and for a host check. */
export const HOST_SOURCE = "host";
export const CHECK_SOURCE = "check";
export const GAP_SOURCE = "check-gap";

/** The id source for a record a validator rejected. */
export const UNUSABLE_SOURCE = "unusable";

/** A record the strict contract check rejected: its own stale item, never healthy, never a host. */
export function unusableItem(type: string, spec: string, reason: string, facet?: string): Item {
  return {
    id: safeId(UNUSABLE_SOURCE, `${type.replace(/^@/, "").replace(/\//g, ".")}.${spec}`, facet),
    module: "hosts",
    level: "stale",
    title: `Unusable ${type} ${spec} record`,
    evidence: `${reason} The record was not used.`,
    observedAt: null,
    path: buildPath("hosts"),
  };
}

/**
 * One fleet status snapshot: one item per configured system. null means no
 * records. A snapshot that fails the strict contract check is one unusable
 * item and no hosts.
 */
export function hostsFromFleetStatus(content: unknown | null, now = Date.now()): Item[] {
  if (content == null) return [noRecords("hosts", FLEET_TYPE, FLEET_SPEC, buildPath("hosts"))];
  const c = parseFleetState(content);
  if (isUnusable(c)) return [unusableItem(FLEET_TYPE, FLEET_SPEC, c.unusable)];
  const items = c.systems.map((s): Item => {
    const { id, label, issues, health, reason } = s;
    const base = {
      id: safeId(HOST_SOURCE, id),
      module: "hosts" as const,
      observedAt: s.checkedAt,
      path: buildPath("hosts", [id]),
    };
    switch (health) {
      case "attention":
        return { ...base, level: "act", title: `${label}: ${issues[0] ?? "needs attention"}`,
          evidence: issues.slice(1).join("; ") || reason || "The fleet status snapshot marked this host for attention.",
          action: "Open the host and check the failing reading." };
      case "healthy":
        return { ...base, level: "ok", title: `${label} healthy`, evidence: s.note || "All readings within policy." };
      case "unsupported":
        return { ...base, level: "fyi", title: `${label} isn't monitored`, evidence: reason || "No collector supports this host." };
      default:
        return { ...base, level: "stale", title: `${label}: no fresh data`,
          evidence: `${health}${reason ? `: ${reason}` : ""}` };
    }
  });
  return finish(items, c.maxAgeSeconds * 1000, now);
}

/**
 * host-health checks, newest per (host, check) already (records.ts). An empty
 * read is one "No matching records" item; a check kind no host reports is
 * its own stale gap (R2), so Hosts can't read healthy without, say, memory
 * evidence. Each record is checked against the host-health contract; a
 * rejected one is an "unusable record" item, never healthy. `unkeyed` counts
 * records without a valid host or check (records.ts), shown as one unusable
 * item. A failed read reports nothing here: the caller shows the error.
 */
export function hostsFromChecks(checks: readonly CheckRec[], now = Date.now(), failed = false, unkeyed = 0): Item[] {
  if (failed) return [];
  if (!checks.length && !unkeyed) return [noRecords("hosts", HEALTH_TYPE, HEALTH_SPEC, buildPath("hosts"))];
  const seen = new Set<Check>(checks.map((c) => c.check));
  const gaps = CHECKS.filter((k) => !seen.has(k)).map((k): Item => ({
    id: safeId(GAP_SOURCE, k),
    module: "hosts",
    level: "stale",
    title: `No ${k} check data`,
    evidence: `No host-health record reports a ${k} check.`,
    observedAt: null,
    path: buildPath("hosts"),
  }));
  const items = checks.map(({ host, check, content }): Item => {
    const parsed = parseHealthSummary(content);
    const c = isUnusable(parsed) || (parsed.host === host && parsed.check === check) ? parsed
      : { unusable: "The record's host or check doesn't match where it was filed." };
    // "." and ".." are valid host names but not path segments: link to the list.
    const path = host === "." || host === ".." ? buildPath("hosts") : buildPath("hosts", [host]);
    const base = { id: safeId(CHECK_SOURCE, host, check), module: "hosts" as const, path };
    if (isUnusable(c)) {
      return { ...base, level: "stale", title: `${host} ${check}: unusable record`,
        evidence: `${c.unusable} The newest ${check} record for ${host} was not used.`, observedAt: null };
    }
    const healthy = c.healthy;
    return {
      ...base,
      observedAt: c.checkedAt,
      level: healthy ? "ok" : "act",
      title: healthy ? `${host} ${check} ok` : `${host} ${check} unhealthy`,
      evidence: healthy ? `${check} within limits.` : `The ${check} check on ${host} failed.`,
      ...(healthy ? {} : { action: `Open ${host} to see the ${check} reading.` }),
    };
  });
  const bad = unkeyed > 0
    ? [unusableItem(HEALTH_TYPE, HEALTH_SPEC,
      `${unkeyed} ${unkeyed === 1 ? "record has" : "records have"} no valid host or check, so ${unkeyed === 1 ? "it" : "they"} can't be placed.`,
      "unkeyed")]
    : [];
  return [...bad, ...gaps, ...finish(items, 2 * HOUR, now)];
}
