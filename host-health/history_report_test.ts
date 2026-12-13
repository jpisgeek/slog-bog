import {
  assert,
  assertAlmostEquals,
  assertEquals,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { z } from "npm:zod@4";
import {
  buildHistory,
  cell,
  type HistoryContext,
  humanBytes,
  humanSeconds,
  OptionsSchema,
  OutputSchema,
  parseOptions,
  renderHistory,
  report,
  slope,
  type StoredVersion,
  unitOf,
} from "./history_report.ts";
import { model } from "./host_health.ts";

const RUN = {
  modelType: "@jpisgeek/host-health",
  modelName: "health",
  methodName: "disk",
  executionStatus: "succeeded",
  generatedAt: "2026-12-13T00:00:00.000Z",
};
const GiB = 1024 ** 3;
const HOUR = 3_600_000;
const T0 = Date.parse("2026-12-12T00:00:00.000Z");

function disk(i: number, availableGiB: number, healthy = true): StoredVersion {
  return {
    check: "disk",
    version: i,
    createdAt: new Date(T0 + i * HOUR).toISOString(),
    content: {
      checkedAt: new Date(T0 + i * HOUR).toISOString(),
      host: "example-host",
      check: "disk",
      healthy,
      facts: { totalBytes: 100 * GiB, availableBytes: availableGiB * GiB },
    },
  };
}

function memory(i: number): StoredVersion {
  return {
    check: "memory",
    version: i,
    createdAt: null,
    content: {
      checkedAt: new Date(T0 + i * HOUR).toISOString(),
      host: "example-host",
      check: "memory",
      healthy: true,
      facts: {
        totalBytes: 16 * GiB,
        availableBytes: 8 * GiB,
        uptimeSeconds: 3600 * i,
      },
    },
  };
}

function workspace(i: number, missing: number): StoredVersion {
  return {
    check: "workspace",
    version: i,
    createdAt: null,
    content: {
      checkedAt: new Date(T0 + i * HOUR).toISOString(),
      host: "example-host",
      check: "workspace",
      healthy: missing === 0,
      facts: { expected: 2, present: 2 - missing, missing, invalid: 0 },
    },
  };
}

const DEFAULTS = parseOptions({}).options;
// Disk falls 1 GiB an hour from 50 GiB; threshold 10 GiB (the default).
const FALLING = [1, 2, 3, 4, 5].map((i) => disk(i, 51 - i));

Deno.test("output parses against the published output schema", () => {
  const out = buildHistory(
    [...FALLING, memory(1), memory(2), workspace(1, 0)],
    DEFAULTS,
    RUN,
    {},
  );
  OutputSchema.parse(out);
  assertEquals(out.schema, "@jpisgeek/host-health/history");
  assertEquals(out.schemaVersion, 1);
  assertEquals(out.checks.map((c) => c.check), ["memory", "disk", "workspace"]);
  assertEquals(out.healthy, true);
});

Deno.test("trends carry units, change and change per day", () => {
  const out = buildHistory(FALLING, DEFAULTS, RUN, {});
  const d = out.checks.find((c) => c.check === "disk")!;
  assertEquals(d.samples, 5);
  assertEquals(d.span.seconds, 4 * 3600);
  const avail = d.trends.find((t) => t.fact === "availableBytes")!;
  assertEquals(avail.unit, "bytes");
  assertEquals(avail.first, 50 * GiB);
  assertEquals(avail.latest, 46 * GiB);
  assertEquals(avail.min, 46 * GiB);
  assertEquals(avail.change, -4 * GiB);
  assertAlmostEquals(avail.changePerDay!, -24 * GiB, 1);
  const frac = d.trends.find((t) => t.fact === "availableFraction")!;
  assertEquals([frac.unit, frac.derived], ["fraction", true]);
  assertAlmostEquals(frac.latest, 0.46, 1e-9);
});

Deno.test("projection reaches the configured threshold on a falling series", () => {
  const out = buildHistory(FALLING, DEFAULTS, RUN, {});
  const p = out.checks.find((c) => c.check === "disk")!.projection!;
  assertEquals(p.thresholdBytes, 10 * GiB);
  assertAlmostEquals(p.bytesPerDay, -24 * GiB, 1);
  // 46 GiB left above 10 GiB at 1 GiB/hour = 36 hours = 1.5 days.
  assertAlmostEquals(p.daysToThreshold!, 1.5, 1e-9);
  assertEquals(
    p.reachesThresholdAt,
    new Date(T0 + 5 * HOUR + 36 * HOUR).toISOString(),
  );
  assert(out.warnings.some((w) => w.includes("under 7 days")));
  const custom = buildHistory(FALLING, DEFAULTS, RUN, {
    diskMinAvailableBytes: 40 * GiB,
  });
  assertAlmostEquals(
    custom.checks.find((c) => c.check === "disk")!.projection!
      .daysToThreshold!,
    0.25,
    1e-9,
  );
});

Deno.test("a rising or flat series has no threshold date; few samples, no projection", () => {
  const rising = [1, 2, 3].map((i) => disk(i, 40 + i));
  const p = buildHistory(rising, DEFAULTS, RUN, {}).checks[1].projection!;
  assertEquals([p.reachesThresholdAt, p.daysToThreshold], [null, null]);
  assert(p.bytesPerDay > 0);
  const two = buildHistory(FALLING.slice(0, 2), DEFAULTS, RUN, {});
  assertEquals(two.checks[1].projection, null);
  const ws = buildHistory([workspace(1, 0)], DEFAULTS, RUN, {});
  assertEquals(ws.checks[2].projection, null, "workspace has no bytes");
});

Deno.test("healthy share and last times count every sample", () => {
  const series = [disk(1, 50), disk(2, 5, false), disk(3, 50)];
  const d = buildHistory(series, DEFAULTS, RUN, {}).checks[1];
  assertEquals([d.healthyCount, d.unhealthyCount], [2, 1]);
  assertAlmostEquals(d.healthyShare!, 2 / 3, 1e-12);
  assertEquals(d.lastUnhealthyAt, new Date(T0 + 2 * HOUR).toISOString());
  assertEquals(d.lastHealthyAt, new Date(T0 + 3 * HOUR).toISOString());
  assertEquals(d.current!.healthy, true);
});

Deno.test("unhealthy now, unrecorded checks and missing versions are warnings, not errors", () => {
  const out = buildHistory(
    [workspace(1, 1)],
    DEFAULTS,
    RUN,
    {},
    [],
    { workspace: { latestVersion: 1, missing: 3, readErrors: 0 } },
  );
  assertEquals(out.healthy, false);
  assertEquals(out.checks[0].recorded, false);
  assertEquals(out.checks[0].current, null);
  assertEquals(out.checks[2].missingVersions, 3);
  assert(out.warnings.some((w) => w.includes("No memory record")));
  assert(out.warnings.some((w) => w.includes("workspace is unhealthy now")));
  const none = buildHistory([], DEFAULTS, RUN, {});
  assertEquals(none.healthy, null);
  OutputSchema.parse(none);
});

Deno.test("the host is hidden unless asked for", () => {
  const hidden = buildHistory(FALLING, DEFAULTS, RUN, {});
  const text = JSON.stringify(hidden) + renderHistory(hidden);
  assert(!text.includes("example-host"));
  assertEquals(hidden.hosts, []);
  const shown = buildHistory(
    FALLING,
    parseOptions({ "host-health.report.host": "show" }).options,
    RUN,
    {},
  );
  assertEquals(shown.hosts, ["example-host"]);
  assertEquals(shown.checks[1].current!.host, "example-host");
  assertStringIncludes(renderHistory(shown), "example-host");
});

Deno.test("invalid stored versions are counted, never quoted", () => {
  const out = buildHistory(
    [...FALLING, {
      check: "disk",
      version: 9,
      createdAt: null,
      content: { token: "hunter2" },
    }, {
      check: "disk",
      version: 10,
      createdAt: null,
      content: { ...(disk(10, 1).content as object), check: "memory" },
    }],
    DEFAULTS,
    RUN,
    {},
  );
  assertEquals(out.checks[1].samples, 5);
  assert(out.warnings.some((w) => w.includes("2 stored version(s)")));
  assert(!JSON.stringify(out).includes("hunter2"));
});

Deno.test("bad options warn and fall back; inherited names are unknown", () => {
  const { options, warnings } = parseOptions({
    "host-health.report.window": "99",
    "host-health.report.host": "maybe",
    "host-health.report.sections": "series,nope",
    "host-health.report.constructor": "x",
  });
  assertEquals(options.window, 48);
  assertEquals(options.host, "hide");
  assertEquals(options.sections, "current,trend,series");
  assertEquals(warnings.length, 4);
  const ok = parseOptions({
    "host-health.report.window": "6",
    "host-health.report.sections": "trend",
  });
  assertEquals([ok.options.window, ok.options.sections], [6, "trend"]);
  assertEquals(ok.warnings, []);
});

Deno.test("thresholds come from the model's global arguments", () => {
  const out = buildHistory(FALLING, DEFAULTS, RUN, {
    memoryMinAvailableBytes: 1,
  });
  assertEquals(out.thresholds, {
    memoryMinAvailableBytes: 1,
    diskMinAvailableBytes: 10 * GiB,
    diskMinAvailableFraction: 0.05,
  });
  const bad = buildHistory(FALLING, DEFAULTS, RUN, { nope: true });
  assertEquals(bad.thresholds, null);
  assertEquals(bad.checks[1].projection, null);
  assert(bad.warnings.some((w) => w.includes("do not parse")));
});

Deno.test("another model type gives an inapplicable report", () => {
  const out = buildHistory([], DEFAULTS, { ...RUN, modelType: "x/y" }, {});
  assertEquals(out.applicable, false);
  OutputSchema.parse(out);
});

Deno.test("markdown: sections, humane units, row cap, escaping", () => {
  const out = buildHistory(
    [...FALLING, memory(1)],
    parseOptions({ "host-health.report.maxRows": "2" }).options,
    RUN,
    {},
  );
  const md = renderHistory(out);
  for (
    const h of [
      "## Current",
      "## Trend",
      "## Series: disk",
      "## Series: memory",
    ]
  ) assertStringIncludes(md, h);
  assertStringIncludes(md, "46.00 GiB");
  assertStringIncludes(md, "3 older row(s) in the JSON output");
  assertEquals(out.checks[1].series.length, 5, "JSON keeps every sample");
  assertEquals(humanBytes(512), "512 B");
  assertEquals(humanBytes(-1.5 * GiB), "−1.50 GiB");
  assertEquals(humanSeconds(90061), "1d 1h");
  assertEquals(unitOf("uptimeSeconds"), "seconds");
  assertEquals(unitOf("missing"), "count");
  assertEquals(cell("a|b [x](y)"), "a\\|b \\[x\\](y)");
  const only = renderHistory(
    buildHistory(
      FALLING,
      parseOptions({ "host-health.report.sections": "trend" }).options,
      RUN,
      {},
    ),
  );
  assert(!only.includes("## Current"));
  assertStringIncludes(only, "## Trend");
});

Deno.test("slope is least squares and null without spread", () => {
  assertEquals(slope([[0, 0], [1, 2], [2, 4]]), 2);
  assertEquals(slope([[1, 5], [1, 7]]), null);
  assertEquals(slope([[1, 5]]), null);
});

Deno.test("execute reads up to window versions per check, newest first", async () => {
  const enc = new TextEncoder();
  const store = new Map<string, Uint8Array>();
  for (const v of FALLING) {
    store.set(`disk@${v.version}`, enc.encode(JSON.stringify(v.content)));
  }
  store.set("memory@1", enc.encode(JSON.stringify(memory(1).content)));
  const reads: string[] = [];
  const ctx: HistoryContext = {
    modelType: { toString: () => "@jpisgeek/host-health" },
    modelId: "id",
    definition: {
      name: "health",
      tags: { "host-health.report.window": "3" },
    },
    globalArgs: {},
    methodName: "disk",
    executionStatus: "succeeded",
    dataRepository: {
      findAllForModel: () =>
        Promise.resolve<
          Awaited<
            ReturnType<HistoryContext["dataRepository"]["findAllForModel"]>
          >
        >([
          {
            name: "disk",
            version: 5,
            tags: { type: "resource", specName: "summary" },
          },
          {
            name: "memory",
            version: 2,
            tags: { type: "resource", specName: "summary" },
          },
          { name: "report-x", version: 1, tags: { type: "report" } },
        ]),
      findByName: (_t, _i, name, version) =>
        Promise.resolve({
          createdAt: new Date(T0 + (version ?? 0) * HOUR + (name.length)),
        }),
      getContent: (_t, _i, name, version) => {
        reads.push(`${name}@${version}`);
        if (name === "memory" && version === 2) {
          return Promise.reject(new Error("collected"));
        }
        return Promise.resolve(store.get(`${name}@${version}`) ?? null);
      },
    },
  };
  const result = await report.execute(ctx);
  OutputSchema.parse(result.json);
  assertEquals(reads, ["memory@2", "memory@1", "disk@5", "disk@4", "disk@3"]);
  const d = result.json.checks.find((c) => c.check === "disk")!;
  assertEquals(d.series.map((s) => s.version), [3, 4, 5]);
  assert(d.series[0].createdAt);
  const m = result.json.checks.find((c) => c.check === "memory")!;
  assertEquals(
    [m.samples, m.missingVersions, m.readErrors, m.latestVersion],
    [1, 0, 1, 2],
  );
  assertEquals(m.currentIsLatest, false, "memory@2 failed to read");
  assertEquals(result.json.healthy, null, "health now is unknown");
  assert(
    result.json.warnings.some((w) =>
      w.includes("latest memory version could not be read")
    ),
  );
  assertEquals(d.currentIsLatest, true);
  assertEquals(result.json.checks[2].recorded, false);
  assertStringIncludes(result.markdown, "# Host health history");
});

Deno.test("the model lists the report as a type default and versions agree", async () => {
  assertEquals(
    (model as unknown as { reports: string[] }).reports,
    [report.name],
  );
  const manifest = await Deno.readTextFile(
    new URL("./manifest.yaml", import.meta.url),
  );
  assertStringIncludes(manifest, "- history_report.ts");
  assertStringIncludes(manifest, `version: ${model.version}`);
  for (const schema of [OptionsSchema, OutputSchema]) {
    const json = z.toJSONSchema(schema, { io: "input" });
    assertEquals((json as { type?: string }).type, "object");
  }
});

Deno.test("no rate or projection over a span under an hour", () => {
  const quick = [1, 2, 3].map((i) => ({
    ...disk(i, 50 - i),
    content: {
      ...(disk(i, 50 - i).content as Record<string, unknown>),
      checkedAt: new Date(T0 + i * 1000).toISOString(),
    },
  }));
  const d = buildHistory(quick, DEFAULTS, RUN, {}).checks[1];
  assertEquals(d.projection, null);
  assertEquals(
    d.trends.find((t) => t.fact === "availableBytes")!.changePerDay,
    null,
  );
  const md = renderHistory(buildHistory(quick, DEFAULTS, RUN, {}));
  assert(!md.includes("-0.0%"));
});

Deno.test("disk projection uses the fraction threshold when it is larger", () => {
  // 1 TiB disk: 5% is 51.2 GiB, above the 10 GiB byte threshold.
  const big = [1, 2, 3].map((i) => ({
    ...disk(i, 0),
    content: {
      ...(disk(i, 0).content as Record<string, unknown>),
      facts: { totalBytes: 1024 * GiB, availableBytes: (100 - i) * GiB },
    },
  }));
  const p = buildHistory(big, DEFAULTS, RUN, {}).checks[1].projection!;
  assertEquals(p.thresholdFrom, "fraction");
  assertEquals(p.thresholdBytes, 0.05 * 1024 * GiB);
  // 97 GiB left, 51.2 GiB threshold, 1 GiB/hour: 45.8 hours.
  assertAlmostEquals(p.daysToThreshold!, 45.8 / 24, 1e-9);
  const small = buildHistory(FALLING, DEFAULTS, RUN, {}).checks[1].projection!;
  assertEquals(small.thresholdFrom, "bytes");
});

Deno.test("a projection past the Date range has no date and does not throw", () => {
  const slow = [0, 1, 2].map((d) => ({
    check: "disk",
    version: d + 1,
    createdAt: null,
    content: {
      checkedAt: new Date(T0 + d * 86_400_000).toISOString(),
      host: "example-host",
      check: "disk",
      healthy: true,
      facts: { totalBytes: 2048 * GiB, availableBytes: 1024 * GiB - d * 4096 },
    },
  }));
  const out = buildHistory(slow, DEFAULTS, RUN, {});
  const p = out.checks[1].projection!;
  assertEquals(p.reachesThresholdAt, null);
  assert(p.daysToThreshold! > 1e8);
  OutputSchema.parse(out);
});

Deno.test("records are held to the model schema; metadata times must be ISO", () => {
  const bad = { ...(disk(9, 40).content as Record<string, unknown>) };
  bad.checkedAt = "private-text";
  const out = buildHistory(
    [...FALLING, { check: "disk", version: 9, createdAt: null, content: bad }, {
      ...disk(10, 40),
      createdAt: "yesterday",
    }],
    DEFAULTS,
    RUN,
    {},
  );
  const text = JSON.stringify(out) + renderHistory(out);
  assert(!text.includes("private-text"));
  assert(!text.includes("yesterday"));
  assertEquals(out.checks[1].series.at(-1)!.createdAt, null);
  assertEquals(out.checks[1].samples, 6);
  OutputSchema.parse(out);
});

Deno.test("an unreadable latest version never reports an older sample as now", () => {
  const reads = { disk: { latestVersion: 6, missing: 0, readErrors: 1 } };
  const out = buildHistory(FALLING, DEFAULTS, RUN, {}, [], reads);
  const d = out.checks[1];
  assertEquals([d.currentIsLatest, d.current!.version], [false, 5]);
  assertEquals(out.healthy, null);
  assertStringIncludes(renderHistory(out), "Healthy now: unknown");
  // A known unhealthy check still makes the whole host unhealthy.
  const mixed = buildHistory(
    [...FALLING, workspace(1, 1)],
    DEFAULTS,
    RUN,
    {},
    [],
    {
      ...reads,
      workspace: { latestVersion: 1, missing: 0, readErrors: 0 },
    },
  );
  assertEquals(mixed.healthy, false);
  // Stored but nothing readable is not "no record".
  const none = buildHistory([], DEFAULTS, RUN, {}, [], reads);
  assertEquals(none.checks[1].recorded, false);
  assertEquals(none.checks[1].stored, true);
  assertEquals(none.checks[0].stored, false);
  assertStringIncludes(renderHistory(none), "stored, unreadable");
  assert(none.warnings.some((w) => w.includes("no version in the window")));
  assertEquals(none.healthy, null);
  OutputSchema.parse(none);
});

Deno.test("a falling slope past the date range is not called 'not falling'", () => {
  const slow = [0, 1, 2].map((d) => ({
    check: "disk",
    version: d + 1,
    createdAt: null,
    content: {
      checkedAt: new Date(T0 + d * 86_400_000).toISOString(),
      host: "example-host",
      check: "disk",
      healthy: true,
      facts: { totalBytes: 2048 * GiB, availableBytes: 1024 * GiB - d * 4096 },
    },
  }));
  const md = renderHistory(buildHistory(slow, DEFAULTS, RUN, {}));
  assertStringIncludes(md, "beyond the date range");
  assert(!md.includes("not falling"));
  const rising = [1, 2, 3].map((i) => disk(i, 40 + i));
  assertStringIncludes(
    renderHistory(buildHistory(rising, DEFAULTS, RUN, {})),
    "not falling",
  );
});

Deno.test("write order decides current, even when the host clock stepped back", () => {
  const skewed = [disk(1, 50), disk(2, 49), {
    ...disk(3, 5, false),
    content: {
      ...(disk(3, 5, false).content as Record<string, unknown>),
      checkedAt: new Date(T0).toISOString(), // clock stepped back
    },
  }];
  const d = buildHistory(skewed, DEFAULTS, RUN, {}).checks[1];
  assertEquals(d.current!.version, 3);
  assertEquals(d.current!.healthy, false);
  assertEquals(d.span.from, new Date(T0).toISOString());
  assertEquals(d.span.to, new Date(T0 + 2 * HOUR).toISOString());
  assert(d.span.seconds! >= 0);
  assertEquals(humanBytes(-23.4567), "−23 B");
});

Deno.test("after a clock step back the projection anchors on the current version", () => {
  const at = (v: number, hour: number, gib: number) => ({
    ...disk(v, gib),
    content: {
      ...(disk(v, gib).content as Record<string, unknown>),
      checkedAt: new Date(T0 + hour * HOUR).toISOString(),
    },
  });
  // Writes at 00:00, 04:00 and 02:00 (clock stepped back), 50, 9, 30 GiB.
  const d = buildHistory(
    [at(1, 0, 50), at(2, 4, 9), at(3, 2, 30)],
    DEFAULTS,
    RUN,
    {},
  ).checks[1];
  assertEquals(d.current!.version, 3);
  const p = d.projection!;
  assert(p.daysToThreshold! > 0, "30 GiB now is above the 10 GiB threshold");
  // Anchor (02:00, 30 GiB), slope from all three points.
  const k = slope([[0, 50 * GiB], [4 * HOUR, 9 * GiB], [2 * HOUR, 30 * GiB]])!;
  assertAlmostEquals(
    p.daysToThreshold!,
    (10 * GiB - 30 * GiB) / k / 86_400_000,
    1e-9,
  );
  // The span guard uses the full time range, not first and last writes.
  const short = buildHistory(
    [at(1, 0, 50), at(2, 2, 40), at(3, 0.01, 45)],
    DEFAULTS,
    RUN,
    {},
  ).checks[1];
  assert(short.projection !== null, "2 hours of range is enough");
});

Deno.test("a check whose method failed this run is not reported as healthy now", () => {
  const failed = { ...RUN, methodName: "disk", executionStatus: "failed" };
  const out = buildHistory(FALLING, DEFAULTS, failed, {});
  const d = out.checks[1];
  assertEquals([d.failedThisRun, d.current!.healthy], [true, true]);
  assertEquals(out.healthy, null);
  const md = renderHistory(out);
  assertStringIncludes(md, "Healthy now: unknown");
  assertStringIncludes(md, "(method failed this run)");
  assert(out.warnings.some((w) => w.includes("disk method failed this run")));
  // Another known unhealthy check still makes the host unhealthy.
  const mixed = buildHistory(
    [...FALLING, workspace(1, 1)],
    DEFAULTS,
    failed,
    {},
  );
  assertEquals(mixed.healthy, false);
  // A failed method that is not a check name marks no check.
  const other = buildHistory(FALLING, DEFAULTS, {
    ...RUN,
    methodName: "other",
    executionStatus: "failed",
  }, {});
  assertEquals(other.checks[1].failedThisRun, false);
  assertEquals(other.healthy, true);
});

Deno.test("a failed check with no stored record keeps health now unknown", () => {
  const failed = { ...RUN, methodName: "disk", executionStatus: "failed" };
  const out = buildHistory([memory(1)], DEFAULTS, failed, {});
  assertEquals(out.checks[1].stored, false);
  assertEquals(out.checks[1].failedThisRun, true);
  assertEquals(out.healthy, null);
  assertStringIncludes(renderHistory(out), "Healthy now: unknown");
  assertStringIncludes(renderHistory(out), "unknown (method failed this run)");
  assert(
    out.warnings.some((w) => w.includes("no disk record is stored")),
  );
});

Deno.test("the definition name is shown only with host=show", () => {
  const hidden = buildHistory(FALLING, DEFAULTS, RUN, {});
  assertEquals(hidden.source.modelName, null);
  assert(!renderHistory(hidden).includes("`health`"));
  const shown = buildHistory(
    FALLING,
    parseOptions({ "host-health.report.host": "show" }).options,
    RUN,
    {},
  );
  assertEquals(shown.source.modelName, "health");
});

Deno.test("a cancelled metadata lookup stops the report", async () => {
  const ac = new AbortController();
  const enc = new TextEncoder();
  const ctx: HistoryContext = {
    modelType: "@jpisgeek/host-health",
    modelId: "id",
    signal: ac.signal,
    dataRepository: {
      findAllForModel: () =>
        Promise.resolve([{
          name: "disk",
          version: 1,
          tags: { type: "resource", specName: "summary" },
        }]),
      getContent: () =>
        Promise.resolve(enc.encode(JSON.stringify(disk(1, 40).content))),
      findByName: () => {
        ac.abort(new Error("cancelled"));
        return Promise.reject(new Error("aborted lookup"));
      },
    },
  };
  let err: unknown = null;
  try {
    await report.execute(ctx);
  } catch (e) {
    err = e;
  }
  assertEquals((err as Error | null)?.message, "cancelled");
});
