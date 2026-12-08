// Hosts from one producer's newest snapshot: never merged across producers.
import { describe, expect, test } from "bun:test";
import { NO_RECORDS } from "../../shared/attention/common.ts";
import type { Rec } from "../../shared/records.ts";
import { fleetState, fleetSystem, healthSummary } from "../../shared/attention/test_fixtures.ts";
import { hostsView, noHostsText } from "./useHosts.ts";

const NOW = Date.parse("2026-12-06T12:00:00Z");
const fresh = "2026-12-06T11:55:00Z";
const sys = (id: string, health: string) => fleetSystem(id, health, fresh);
const snap = (id: string, createdAt: string, modelId: string, systems: unknown[], modelName = modelId): Rec => ({
  id, createdAt, modelId, modelName,
  content: fleetState(systems, fresh),
});
const none = { records: [] as Rec[], truncated: false, error: null };
const health = (recs: Rec[] = []) => ({ records: recs, truncated: false, error: null });

describe("hostsView", () => {
  test("two producers: only the newest snapshot's hosts show; the other is counted", () => {
    const v = hostsView({
      records: [
        snap("r1", "2026-12-06T11:00:00Z", "m-a", [sys("example-host-a", "healthy")], "status-a"),
        snap("r2", "2026-12-06T11:50:00Z", "m-b", [sys("example-host-b", "healthy")], "status-b"),
      ],
      truncated: false,
      error: null,
    }, health(), NOW);
    expect(v.hosts.map((h) => h.id)).toEqual(["example-host-b"]);
    expect(v.producer).toBe("Showing status-b; 1 other producer not shown.");
  });
  test("a host id both producers use is not merged: one row, from the shown snapshot", () => {
    const v = hostsView({
      records: [
        snap("r1", "2026-12-06T11:00:00Z", "m-a", [sys("example-host", "attention")]),
        snap("r2", "2026-12-06T11:50:00Z", "m-b", [sys("example-host", "healthy")]),
      ],
      truncated: false,
      error: null,
    }, health(), NOW);
    expect(v.hosts.map((h) => [h.id, h.health])).toEqual([["example-host", "healthy"]]);
    expect(v.fleetItems.map((i) => i.level)).toEqual(["ok"]);
  });
  test("a host removed in a later snapshot is not shown", () => {
    const v = hostsView({
      records: [
        snap("r1", "2026-12-06T11:00:00Z", "m-a", [sys("example-host", "healthy"), sys("example-host-old", "healthy")]),
        snap("r2", "2026-12-06T11:50:00Z", "m-a", [sys("example-host", "healthy")]),
      ],
      truncated: false,
      error: null,
    }, health(), NOW);
    expect(v.hosts.map((h) => h.id)).toEqual(["example-host"]);
    expect(v.producer).toBe("Showing m-a.");
  });
  test("a truncated result shows the more-records note and no exact producer count", () => {
    const v = hostsView({ records: [snap("r1", "2026-12-06T11:50:00Z", "m-a", [sys("example-host", "healthy")])], truncated: true, error: null },
      health(), NOW);
    expect(v.notes.join(" ")).toContain("more records than shown");
    expect(v.producer).toContain("more records than shown");
    expect(v.producer).not.toMatch(/\d+ other/);
  });
  test("host-health checks join their host; unknown hosts go to other checks", () => {
    const hc = (id: string, at: string, host: string, check: string, healthy: boolean): Rec =>
      ({ id, createdAt: at, content: healthSummary(host, check, healthy, fresh) });
    const v = hostsView({ records: [snap("r1", "2026-12-06T11:50:00Z", "m-a", [sys("example-host", "healthy")])], truncated: false, error: null },
      health([
        hc("1", "2026-12-06T11:00:00Z", "example-host", "disk", false),
        hc("2", "2026-12-06T11:40:00Z", "example-host", "disk", true),
        hc("3", "2026-12-06T11:40:00Z", "example-host", "memory", true),
        hc("4", "2026-12-06T11:40:00Z", "example-host", "workspace", true),
        hc("5", "2026-12-06T11:40:00Z", "example-other", "disk", false),
      ]), NOW);
    expect(v.checks.filter((i) => i.id.startsWith("check:example-host:")).map((i) => [i.id, i.level]).sort())
      .toEqual([["check:example-host:disk", "ok"], ["check:example-host:memory", "ok"], ["check:example-host:workspace", "ok"]]);
    expect(v.unmatched.map((i) => i.id)).toEqual(["check:example-other:disk"]);
    expect(v.gaps).toEqual([]);
  });
  test("header counts follow the rows: a failed check moves a healthy host to attention", () => {
    const hc = (id: string, host: string, check: string, healthy: boolean): Rec =>
      ({ id, createdAt: "2026-12-06T11:40:00Z", content: healthSummary(host, check, healthy, fresh) });
    const v = hostsView({ records: [snap("r1", "2026-12-06T11:50:00Z", "m-a", [sys("example-host", "healthy"), sys("example-host-2", "healthy")])], truncated: false, error: null },
      health([hc("1", "example-host", "disk", false)]), NOW);
    expect(v.shown).toEqual({ healthy: 1, attention: 1, noData: 0 });
    expect(v.shown.healthy + v.shown.attention + v.shown.noData).toBe(v.hosts.length);
  });
  test("a failed host-health read never leaves a host counted as healthy", () => {
    const v = hostsView({ records: [snap("r1", "2026-12-06T11:50:00Z", "m-a", [sys("example-host", "healthy")])], truncated: false, error: null },
      { records: [], truncated: false, error: "timed out" }, NOW);
    expect(v.healthFailed).toBe(true);
    expect(v.shown).toEqual({ healthy: 0, attention: 0, noData: 1 });
  });
  test("empty reads say No matching records and are never green (R2)", () => {
    const v = hostsView(none, health(), NOW);
    expect(v.hosts).toEqual([]);
    expect(v.fleet.empty).toBe(true);
    expect(v.producer).toBeNull();
    expect(v.fleetItems.map((i) => [i.title, i.level])).toEqual([[NO_RECORDS, "stale"]]);
    expect(v.gaps.map((i) => [i.title, i.level])).toEqual([[NO_RECORDS, "stale"]]);
    expect([...v.fleetItems, ...v.checks].some((i) => i.level === "ok")).toBe(false);
  });
  test("a failed read names the type and never shows healthy", () => {
    const v = hostsView({ records: [], truncated: false, error: "timed out" }, { records: [], truncated: false, error: "timed out" }, NOW);
    expect(v.errors).toEqual(["@jpisgeek/fleet-status-monitoring", "@jpisgeek/host-health"]);
    expect(v.hosts).toEqual([]);
    expect(v.checks).toEqual([]);
  });
  test("an unusable snapshot shows no hosts, never healthy, and says why", () => {
    const bad = snap("r1", "2026-12-06T11:50:00Z", "m-a", [sys("example-host", "healthy"), sys("example-host", "healthy")]);
    const v = hostsView({ records: [bad], truncated: false, error: null }, health(), NOW);
    expect(v.hosts).toEqual([]);
    expect(v.fleet.unusable).toContain("more than once");
    expect(v.fleetItems.map((i) => [i.level, i.title])).toEqual([["stale", "Unusable @jpisgeek/fleet-status-monitoring state record"]]);
    expect(v.totals).toEqual({ healthy: null, attention: null, gaps: null, configured: null });
    expect(v.totalsOld).toBe(true);
    expect(noHostsText(v.fleet)).toStartWith("Unusable record:");
    expect(noHostsText(v.fleet)).toContain("more than once");
  });
  test("a system with a missing id is not an \"unknown\" host: the record is unusable", () => {
    const s = sys("example-host", "healthy") as Record<string, unknown>;
    delete s.id;
    const v = hostsView({ records: [snap("r1", "2026-12-06T11:50:00Z", "m-a", [s])], truncated: false, error: null }, health(), NOW);
    expect(v.hosts).toEqual([]);
    expect(v.fleet.unusable).toContain("id");
  });
  test("a newest malformed health record is unusable and hides the older healthy one", () => {
    const v = hostsView({ records: [snap("r1", "2026-12-06T11:50:00Z", "m-a", [sys("example-host", "healthy")])], truncated: false, error: null },
      health([
        { id: "1", createdAt: "2026-12-06T11:00:00Z", content: healthSummary("example-host", "disk", true, fresh) },
        { id: "2", createdAt: "2026-12-06T11:40:00Z", content: { ...healthSummary("example-host", "disk", true, fresh), facts: undefined } },
        { id: "3", createdAt: "2026-12-06T11:40:00Z", content: { host: "", check: "disk" } },
      ]), NOW);
    const disk = v.checks.find((i) => i.id === "check:example-host:disk")!;
    expect([disk.level, disk.title]).toEqual(["stale", "example-host disk: unusable record"]);
    expect(v.gaps.some((i) => i.title === "Unusable @jpisgeek/host-health summary record")).toBe(true);
  });
});
