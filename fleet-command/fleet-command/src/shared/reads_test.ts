// Reads by type, paging, selection and the planned-module rule.
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ALLOW, isDenied, joinPages, type Page, predicateFor } from "./reads.ts";
import {
  describeProducer,
  MORE_RECORDS,
  newestContent,
  newestPerHostCheck,
  pickProducer,
  producerName,
  type Rec,
  sortNewest,
} from "./records.ts";
import { BUILT, MODULES } from "./routes.ts";

const SRC = join(import.meta.dir, "..");
const rec = (id: string, createdAt: string, over: Partial<Rec> = {}): Rec => ({ id, createdAt, ...over });

describe("reads by type", () => {
  test("every allowed pair builds a modelType + specName predicate and nothing else", () => {
    for (const [mod, types] of Object.entries(ALLOW)) {
      for (const [t, specs] of Object.entries(types as Record<string, readonly string[]>)) {
        for (const s of specs) {
          expect(predicateFor(mod, t, s)).toBe(`modelType == "${t}" && specName == "${s}"`);
        }
      }
    }
  });
  test("the allowlist is exactly the three published types", () => {
    expect(ALLOW).toEqual({
      hosts: { "@jpisgeek/fleet-status-monitoring": ["state"], "@jpisgeek/host-health": ["summary"] },
      quest: { "@jpisgeek/quest-board": ["rankings"] },
    });
  });
  test("the deny list still fails closed for an allowlisted type with a credential spec", () => {
    expect(isDenied("@jpisgeek/fleet-status-monitoring", "token")).toBe(true);
    expect(() => predicateFor("hosts", "@jpisgeek/fleet-status-monitoring", "token")).toThrow();
  });
});

describe("paging", () => {
  const page = (ids: string[], nextCursor?: string, total?: number): Page => ({
    results: ids.map((id, i) => rec(id, `2026-12-06T1${i}:00:00Z`)),
    ...(nextCursor ? { nextCursor } : {}),
    ...(total === undefined ? {} : { total }),
  });
  test("pages join in order while each hands on a cursor; duplicates count once", () => {
    const { records, truncated } = joinPages([page(["a", "b"], "c1"), page(["b", "c"]), null]);
    expect(records.map((r) => r.id).sort()).toEqual(["a", "b", "c"]);
    expect(truncated).toBe(false);
  });
  test("a page after one without a cursor is ignored (stale from an earlier read)", () => {
    expect(joinPages([page(["a"]), page(["old"])]).records.map((r) => r.id)).toEqual(["a"]);
  });
  test("hitting the cap with a cursor left is truncated", () => {
    expect(joinPages([page(["a"], "c1"), page(["b"], "c2")]).truncated).toBe(true);
  });
  test("a known total no larger than what was read is not truncated", () => {
    expect(joinPages([page(["a"], "c1"), page(["b"], "c2", 2)]).truncated).toBe(false);
  });
  test("sorted newest first, ties broken on id", () => {
    const r = sortNewest([rec("a", "2026-12-06T10:00:00Z"), rec("c", "2026-12-06T11:00:00Z"), rec("b", "2026-12-06T11:00:00Z")]);
    expect(r.map((x) => x.id)).toEqual(["c", "b", "a"]);
  });
});

describe("one producer, never merged", () => {
  test("two producers: the newest snapshot only; the other is counted", () => {
    const p = pickProducer([
      rec("r1", "2026-12-06T11:00:00Z", { modelId: "m-a", modelName: "status-a", content: { n: "a" } }),
      rec("r2", "2026-12-06T11:30:00Z", { modelId: "m-b", modelName: "status-b", content: { n: "b" } }),
    ]);
    expect(p.snapshot).toEqual({ n: "b" });
    expect(p.producer).toEqual({ id: "m-b", name: "status-b" });
    expect(p.others).toBe(1);
    expect(describeProducer(p)).toBe("Showing status-b; 1 other producer not shown.");
  });
  test("a renamed producer (same modelId) is counted once, under its newest name", () => {
    const p = pickProducer([
      rec("r1", "2026-12-06T11:00:00Z", { modelId: "m-a", modelName: "old-name", content: 1 }),
      rec("r2", "2026-12-06T11:30:00Z", { modelId: "m-a", modelName: "new-name", content: 2 }),
    ]);
    expect(p.others).toBe(0);
    expect(describeProducer(p)).toBe("Showing new-name.");
  });
  test("a truncated read makes no exact producer claim", () => {
    const p = pickProducer([rec("r1", "2026-12-06T11:00:00Z", { modelId: "m-a", modelName: "a" })], true);
    expect(p.exact).toBe(false);
    const text = describeProducer(p)!;
    expect(text).toContain(MORE_RECORDS);
    expect(text).not.toMatch(/\d+ other/);
  });
  test("deletion markers are never a reading", () => {
    const p = pickProducer([
      rec("r1", "2026-12-06T11:00:00Z", { modelId: "m-a", content: "kept" }),
      rec("r2", "2026-12-06T11:30:00Z", { modelId: "m-b", lifecycle: "deleted", content: "gone" }),
    ]);
    expect(p.snapshot).toBe("kept");
    expect(p.others).toBe(0);
  });
  test("no records: nothing shown and nothing claimed", () => {
    expect(pickProducer([])).toMatchObject({ record: null, snapshot: null, producer: null, others: 0 });
    expect(describeProducer(pickProducer([]))).toBeNull();
    expect(newestContent([])).toBeNull();
  });
});

describe("host-health", () => {
  test("newest per (host, check); an unrecognised check or a missing host is counted as unkeyed, not dropped", () => {
    const h = (id: string, at: string, host: unknown, check: unknown, healthy: boolean) =>
      rec(id, at, { content: { host, check, healthy } });
    const out = newestPerHostCheck([
      h("1", "2026-12-06T10:00:00Z", "example-host", "disk", false),
      h("2", "2026-12-06T11:00:00Z", "example-host", "disk", true),
      h("3", "2026-12-06T09:00:00Z", "example-host", "memory", true),
      h("4", "2026-12-06T12:00:00Z", "example-host-2", "disk", false),
      h("5", "2026-12-06T12:00:00Z", "example-host", "temperature", false),
      h("6", "2026-12-06T12:00:00Z", null, "disk", false),
    ]);
    expect(out.checks.map((c) => [c.host, c.check, (c.content as { healthy: boolean }).healthy])).toEqual([
      ["example-host-2", "disk", false],
      ["example-host", "disk", true],
      ["example-host", "memory", true],
    ]);
    expect(out.unkeyed).toBe(2);
  });
});

describe("planned modules make no reads", () => {
  const planned = MODULES.filter((m) => !BUILT.has(m.id)).map((m) => m.id);
  test("seven modules are planned", () => {
    expect(planned).toEqual(["runs", "agents", "security", "services", "software", "network", "inventory"]);
  });
  test("no planned module owns a read, and a read for one throws", () => {
    for (const id of planned) {
      expect(Object.hasOwn(ALLOW, id)).toBe(false);
      expect(() => predicateFor(id, "@jpisgeek/host-health", "summary")).toThrow();
    }
    for (const id of Object.keys(ALLOW)) expect(BUILT.has(id as never)).toBe(true);
  });
  test("no planned module has code, a loader, or a read in the stub", () => {
    const folders = readdirSync(join(SRC, "modules"));
    expect(folders.sort()).toEqual(["command", "hosts", "quest"]);
    const app = readFileSync(join(SRC, "App.tsx"), "utf8");
    for (const id of planned) expect(app).not.toContain(`./modules/${id}/`);
    const stub = readFileSync(join(SRC, "shell", "Stub.tsx"), "utf8");
    expect(stub).not.toMatch(/reads\.ts|useRecords|useRequest/);
  });
});

test("producer names from records are shown only when plain", () => {
  expect(producerName("adopter-fleet", "id-1")).toBe("adopter-fleet");
  expect(producerName("bad\u0007name", "id-1")).toBe("id-1");
  expect(producerName("x".repeat(101), "id-1")).toBe("id-1");
  expect(producerName(undefined, "bad id!")).toBe("unnamed producer");
});
