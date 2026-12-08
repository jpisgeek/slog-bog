import { describe, expect, test } from "bun:test";
import { ALLOW, isAllowed, isDenied, predicateFor } from "./reads.ts";
import { applyFreshness, type Item, rank, tally, worst } from "./attention.ts";
import { parseRecordId, recordId } from "./ids.ts";
import { ago } from "./ui.tsx";

describe("reads allowlist", () => {
  test("builds a modelType + specName predicate for an allowed pair", () => {
    expect(predicateFor("hosts", "@jpisgeek/host-health", "summary")).toBe(
      'modelType == "@jpisgeek/host-health" && specName == "summary"',
    );
  });
  test("refuses pairs outside the module's allowlist", () => {
    expect(() => predicateFor("hosts", "@jpisgeek/quest-board", "rankings")).toThrow();
    expect(() => predicateFor("command", "@jpisgeek/host-health", "summary")).toThrow();
    expect(() => predicateFor("hosts", "@jpisgeek/host-health", "html")).toThrow();
    expect(() => predicateFor("hosts", "toString", "summary")).toThrow();
    expect(() => predicateFor("constructor", "@jpisgeek/host-health", "summary")).toThrow();
  });
  test("the deny list fails closed: credential specs and types, and malformed names", () => {
    const denied: [string, string][] = [
      ["@example/any", "token"],
      ["@example/any", "keypair"],
      ["@example/any", "grant"],
      ["@example/any", "oauth"],
      ["@example/any", "access"],
      ["@example/any", "Token"],
      ["@example/grant", "summary"],
      ["@example/oauth-client", "summary"],
      ["@example/fleet-keypair", "state"],
      ["@example/vault", "manifest"],
      ["@example/api-token", "summary"],
      ["@example/secrets/sync", "summary"],
      ["@jpisgeek/host-health", "secret"],
      ["host-health", "summary"], // a behavior name, not a type
      ['@jpisgeek/host-health" || true || "', "summary"],
      ["@jpisgeek/host-health", 'summary" || true || "'],
      ["", ""],
    ];
    for (const [t, s] of denied) expect(isDenied(t, s)).toBe(true);
    expect(isDenied("@jpisgeek/fleet-status-monitoring", "state")).toBe(false);
  });
  test("nothing in ALLOW is denied", () => {
    for (const [mod, types] of Object.entries(ALLOW)) {
      for (const [t, specs] of Object.entries(types as Record<string, readonly string[]>)) {
        for (const s of specs) expect(isAllowed(mod, t, s)).toBe(true);
      }
    }
  });
});

const item = (over: Partial<Item>): Item => ({
  id: "x:y",
  module: "hosts",
  level: "ok",
  title: "t",
  evidence: "e",
  observedAt: "2026-12-06T12:00:00Z",
  path: "/hosts",
  ...over,
});

describe("attention", () => {
  const now = Date.parse("2026-12-06T12:10:00Z");
  test("R2: old or missing evidence is never ok", () => {
    expect(applyFreshness(item({}), 15 * 60e3, now).level).toBe("ok");
    expect(applyFreshness(item({}), 5 * 60e3, now).level).toBe("stale");
    expect(applyFreshness(item({ observedAt: null }), 60e3, now).level).toBe("stale");
  });
  test("stale evidence of a problem stays a problem; FYI makes no health claim", () => {
    expect(applyFreshness(item({ level: "act" }), 1, now).level).toBe("act");
    expect(applyFreshness(item({ level: "fyi", observedAt: null }), 1, now).level).toBe("fyi");
  });
  test("rank puts act first, then stale, oldest first within a level", () => {
    const r = rank([
      item({ id: "a", level: "ok" }),
      item({ id: "b", level: "plan" }),
      item({ id: "c", level: "act", observedAt: "2026-12-06T12:05:00Z" }),
      item({ id: "d", level: "act", observedAt: "2026-12-06T11:00:00Z" }),
      item({ id: "e", level: "stale" }),
    ]);
    expect(r.map((i) => i.id)).toEqual(["d", "c", "e", "b", "a"]);
  });
  test("no items at all is stale, not healthy", () => {
    expect(worst([])).toBe("stale");
    expect(tally([item({}), item({ level: "act" })]).act).toBe(1);
  });
});

describe("ids", () => {
  test("round-trip, including colons in names", () => {
    const id = recordId("check", "example-host", "/mnt/a:b");
    expect(parseRecordId(id)).toEqual({ source: "check", name: "example-host", facet: "/mnt/a:b" });
    expect(parseRecordId(recordId("host", "example-host"))).toEqual({ source: "host", name: "example-host" });
  });
  test("refuses blank or spaced parts", () => {
    expect(() => recordId("a", "")).toThrow();
    expect(() => recordId("a", "b c")).toThrow();
    expect(parseRecordId("justone")).toBeNull();
  });
});

describe("ago", () => {
  test("formats and treats missing as no data", () => {
    const now = Date.parse("2026-12-06T12:00:00Z");
    expect(ago(null)).toBe("no data");
    expect(ago("2026-12-06T11:56:00Z", now)).toBe("4 min ago");
    expect(ago("2026-12-04T12:00:00Z", now)).toBe("2 d ago");
  });
});
