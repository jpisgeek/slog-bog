import { describe, expect, test } from "bun:test";
import { hostsFromChecks, hostsFromFleetStatus } from "./hosts.ts";
import { questFromRankings } from "./quest.ts";
import { failed, idPart, MAX_ID_NAME, NO_RECORDS, safeId } from "./common.ts";
import type { CheckRec } from "../records.ts";
import { fleetState, fleetSystem as sys, healthSummary } from "./test_fixtures.ts";

const NOW = Date.parse("2026-12-06T12:00:00Z");
const fresh = "2026-12-06T11:55:00Z";
const old = "2026-12-05T01:00:00Z";
const chk = (host: string, check: CheckRec["check"], content: Record<string, unknown>): CheckRec =>
  ({ host, check, content: { ...healthSummary(host, check, true, fresh), ...content } });

describe("hosts", () => {
  test("no record at all is No matching records, stale, never healthy (R2)", () => {
    const items = hostsFromFleetStatus(null, NOW);
    expect(items.map((i) => [i.title, i.level])).toEqual([[NO_RECORDS, "stale"]]);
  });
  test("each fleet status health maps to one level", () => {
    const items = hostsFromFleetStatus(fleetState([
      sys("a", "healthy", fresh, { label: "A" }),
      sys("b", "attention", fresh, { label: "B", issues: ["disk 94% full", "load high"] }),
      sys("c", "unreachable", fresh, { state: "unreachable", reason: "ssh timeout" }),
      sys("d", "unsupported", fresh, { state: "unsupported" }),
      sys("e", "healthy", old),
    ], fresh), NOW);
    expect(items.map((i) => [i.id, i.level])).toEqual([
      ["host:a", "ok"], ["host:b", "act"], ["host:c", "stale"], ["host:d", "fyi"], ["host:e", "stale"],
    ]);
    expect(items[1].title).toBe("B: disk 94% full");
    expect(items[1].evidence).toBe("load high");
    expect(items[1].path).toBe("/hosts/b");
  });
  test("garbage content never throws and is one unusable item, never a host or healthy", () => {
    for (const c of [{ systems: [null, 3, { id: "x y" }] }, "nope", 42, []]) {
      const items = hostsFromFleetStatus(c, NOW);
      expect(items.map((i) => [i.level, i.title])).toEqual([["stale", "Unusable @jpisgeek/fleet-status-monitoring state record"]]);
      expect(items[0].id.startsWith("host:")).toBe(false);
    }
  });
  describe("strict fleet status contract", () => {
    const good = () => fleetState([sys("example-host", "healthy", fresh)], fresh);
    const withSys = (patch: Record<string, unknown>, drop?: string) => {
      const s: Record<string, unknown> = { ...sys("example-host", "healthy", fresh), ...patch };
      if (drop) delete s[drop];
      return fleetState([s], fresh);
    };
    test("a complete record parses", () => {
      expect(hostsFromFleetStatus(good(), NOW).map((i) => [i.id, i.level])).toEqual([["host:example-host", "ok"]]);
    });
    const cases: [string, unknown][] = [
      ...["id", "label", "group", "kind", "collector", "note", "checkedAt", "state", "reason", "health", "issues"]
        .map((f): [string, unknown] => [`missing ${f}`, withSys({}, f)]),
      ["id with capitals", withSys({ id: "Example-host" })],
      ["id too long", withSys({ id: "a".repeat(65) })],
      ["id not a string", withSys({ id: 7 })],
      ["empty label", withSys({ label: "" })],
      ["label over 160", withSys({ label: "a".repeat(161) })],
      ["label with a control character", withSys({ label: "a\u0007b" })],
      ["unknown group", withSys({ group: "Other" })],
      ["unknown kind", withSys({ kind: "" })],
      ["unknown collector", withSys({ collector: "agent" })],
      ["unknown state", withSys({ state: "fine" })],
      ["unknown health", withSys({ health: "green" })],
      ["checkedAt not a date", withSys({ checkedAt: "yesterday" })],
      ["checkedAt with an offset", withSys({ checkedAt: "2026-12-06T11:55:00+01:00" })],
      ["issues as objects", withSys({ issues: [{ message: "x" }] })],
      ["too many issues", withSys({ issues: Array(17).fill("x") })],
      ["no schema version", { ...good(), schemaVersion: 2 }],
      ["no generatedAt", { ...good(), generatedAt: undefined }],
      ["no policy", { ...good(), policy: undefined }],
      ["malformed totals", { ...good(), totals: { healthy: 1 } }],
      ["no systems", fleetState([], fresh)],
    ];
    for (const [name, c] of cases) {
      test(`rejects the whole record: ${name}`, () => {
        const items = hostsFromFleetStatus(c, NOW);
        expect(items).toHaveLength(1);
        expect(items[0].level).toBe("stale");
        expect(items[0].title).toContain("Unusable");
        expect(items[0].evidence).toContain("was not used");
      });
    }
    test("one bad system rejects the record: the good ones are not shown either", () => {
      const c = fleetState([sys("example-host", "healthy", fresh), { ...sys("example-host-2", "healthy", fresh), group: "Other" }], fresh);
      expect(hostsFromFleetStatus(c, NOW).map((i) => i.id)).toEqual(["unusable:jpisgeek.fleet-status-monitoring.state"]);
    });
    test("duplicate system ids reject the whole record, not keep the first", () => {
      const c = fleetState([sys("example-host", "attention", fresh), sys("example-host", "healthy", fresh)], fresh);
      const items = hostsFromFleetStatus(c, NOW);
      expect(items.map((i) => i.level)).toEqual(["stale"]);
      expect(items[0].evidence).toContain("more than once");
    });
  });
  test("a host check without a healthy flag is an unusable record: stale, not act or ok", () => {
    const i = hostsFromChecks([chk("example-host", "disk", { healthy: undefined })], NOW).at(-1)!;
    expect(i.level).toBe("stale");
    expect(i.title).toBe("example-host disk: unusable record");
  });
  test("host-health summaries are checked strictly; any bad field is unusable, never healthy", () => {
    for (const patch of [{ checkedAt: undefined }, { checkedAt: "soon" }, { healthy: "yes" }, { facts: undefined },
      { facts: [] }, { facts: { a: "1" } }, { facts: { a: Number.NaN } }, { host: "other-host" }, { check: "cpu" }]) {
      const i = hostsFromChecks([chk("example-host", "disk", patch)], NOW).at(-1)!;
      expect([i.level, i.title]).toEqual(["stale", "example-host disk: unusable record"]);
    }
    const ok = hostsFromChecks([chk("example-host", "disk", { facts: { a: 1, b: true } })], NOW).at(-1)!;
    expect(ok.level).toBe("ok");
  });
  test("records without a valid host or check show as one unusable item", () => {
    const items = hostsFromChecks([], NOW, false, 2);
    expect(items[0]).toMatchObject({ level: "stale", title: "Unusable @jpisgeek/host-health summary record" });
    expect(items[0].evidence).toContain("2 records have no valid host or check");
    expect(items.some((i) => i.title === NO_RECORDS)).toBe(false);
  });
  test("an empty host-health read is one No matching records item, never green", () => {
    const items = hostsFromChecks([], NOW);
    expect(items.map((i) => [i.title, i.level])).toEqual([[NO_RECORDS, "stale"]]);
  });
  test("a check kind no host reports is its own stale gap", () => {
    const items = hostsFromChecks([chk("example-host", "disk", { healthy: true, checkedAt: fresh })], NOW);
    expect(items.filter((i) => i.level === "stale").map((i) => i.id).sort()).toEqual(["check-gap:memory", "check-gap:workspace"]);
  });
  test("an old act item says its reading is old", () => {
    const i = hostsFromChecks([chk("example-host", "disk", { healthy: false, checkedAt: old })], NOW).at(-1)!;
    expect(i.level).toBe("act");
    expect(i.evidence).toContain("older than its freshness limit");
  });
  test("host checks: unhealthy is act, healthy-but-old is stale, fresh healthy is ok", () => {
    const items = hostsFromChecks([
      chk("example-host", "disk", { healthy: false, checkedAt: fresh }),
      chk("example-host-2", "memory", { healthy: true, checkedAt: old }),
      chk("example-host-2", "workspace", { healthy: true, checkedAt: fresh }),
    ], NOW);
    expect(items.map((i) => [i.id, i.level])).toEqual([
      ["check:example-host:disk", "act"], ["check:example-host-2:memory", "stale"], ["check:example-host-2:workspace", "ok"],
    ]);
  });
  test("a failed read is reported once, by failed(), and the rules add nothing", () => {
    expect(hostsFromChecks([], NOW, true)).toEqual([]);
    const f = failed("hosts", "@jpisgeek/host-health", "summary", { error: "timed out" });
    expect(f.map((i) => [i.level, i.evidence])).toEqual([["stale", "The read failed."]]);
    expect(failed("hosts", "@jpisgeek/host-health", "summary", { error: null })).toEqual([]);
  });
});

describe("quest", () => {
  test("quest board is never act; old, unusable and empty are stale", () => {
    const rows = [{ board: "alltime", listed: true, rank: 20, value: 344 }, { board: "week", listed: true, rank: 3, value: 14 },
      { board: "today", listed: false, rank: null, value: null }, { board: "streaks", listed: true, rank: 78, value: 2 }];
    const snap = { username: "example-user", state: "observed", observedAt: fresh, checkedAt: fresh, rows };
    expect(questFromRankings(snap, NOW)[0]).toMatchObject({ level: "ok", title: "Rank 3 this week" });
    expect(questFromRankings({ ...snap, observedAt: old }, NOW)[0].level).toBe("stale");
    expect(questFromRankings({ ...snap, state: "unavailable" }, NOW)[0]).toMatchObject({ level: "stale", evidence: "The last poll couldn't read the board." });
    expect(questFromRankings(null, NOW)[0]).toMatchObject({ level: "stale", title: NO_RECORDS });
  });
  test("safeId survives whitespace and empty names, and keeps them distinct", () => {
    expect(safeId("b", "a b")).not.toContain(" ");
    expect(safeId("b", "a b")).not.toBe(safeId("b", "a_b"));
    expect(safeId("b", "a b")).not.toBe(safeId("b", "a  b"));
    expect(safeId("b", null)).toBe(safeId("b", ""));
    expect(safeId("b", "")).not.toBe(safeId("b", "_"));
    expect(safeId("b", "%")).not.toBe(safeId("b", ""));
  });
});

describe("ids from names", () => {
  test("two long names that share their first 159 characters get distinct ids", () => {
    const a = "a".repeat(MAX_ID_NAME - 1) + "b";
    const b = "a".repeat(MAX_ID_NAME - 1) + "c";
    expect(safeId("check", a, "disk")).not.toBe(safeId("check", b, "disk"));
  });
  test("a name over the limit is refused, never truncated into a collision", () => {
    expect(() => safeId("check", "a".repeat(MAX_ID_NAME + 1))).toThrow(RangeError);
    expect(() => safeId("check", "a".repeat(250))).toThrow();
  });
  test("a name at the limit made of whitespace still fits recordId", () => {
    expect(() => safeId("check", " ".repeat(MAX_ID_NAME), "\u3000".repeat(MAX_ID_NAME))).not.toThrow();
  });
  test("idPart is one-to-one over a sample of tricky inputs", () => {
    const parts = ["", "_", "%", "%0020", " ", "  ", "\t", "a b", "a_b", "a%20b", "a%0020b", "a:b", "a%3Ab", "%25", "\u3000"];
    const seen = new Map<string, string>();
    for (const p of parts) {
      const e = idPart(p);
      expect(seen.get(e) ?? p).toBe(p);
      seen.set(e, p);
      expect(safeId("x", p)).not.toMatch(/\s/);
    }
    expect(new Set(parts.map((p) => safeId("x", p))).size).toBe(parts.length);
  });
});
