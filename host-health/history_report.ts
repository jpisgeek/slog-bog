/**
 * `@jpisgeek/host-health/history` — host health now and over the retained window.
 *
 * `@jpisgeek/host-health` writes one `summary` record per check (`memory`,
 * `disk`, `workspace`) and keeps up to 48 versions of each for 7 days. This
 * model-scope report reads up to `window` versions of each check, latest
 * first, and shows for each check:
 *
 * - the current state and every fact, with units,
 * - the trend of every numeric fact: first, latest, minimum, maximum, mean and
 *   change over the window,
 * - the healthy share and the last healthy and unhealthy times,
 * - for disk and memory, the available fraction and a linear projection of
 *   when available bytes reach the threshold the model applies (for disk,
 *   the larger of diskMinAvailableBytes and diskMinAvailableFraction of the
 *   latest total),
 * - the full series, oldest first.
 *
 * Options come from definition tags with the prefix `host-health.report.` (see
 * {@link OptionsSchema}). A bad value gives a warning and the default; it never
 * fails the report. The JSON output follows {@link OutputSchema}; the markdown
 * can be capped, the JSON never is. The host name is hidden unless asked for.
 *
 * Cost: local datastore reads only, at most 3 × `window` records.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { GlobalArgsSchema, SummarySchema } from "./host_health.ts";

/** Registered report name. */
export const REPORT_NAME = "@jpisgeek/host-health/history";

/** Major version of the JSON output. A field is never removed or retyped within one. */
export const SCHEMA_VERSION = 1;

/** Definition tag prefix that carries the report options. */
export const OPTION_PREFIX = "host-health.report.";

/** The checks, in output order. */
export const CHECKS = ["memory", "disk", "workspace"] as const;

/** The markdown sections, in output order. */
export const SECTIONS = ["current", "trend", "series"] as const;

/** Report options, read from definition tags `host-health.report.<option>`. */
export const OptionsSchema = z.object({
  window: z.coerce.number().int().min(1).max(48).default(48).describe(
    "Versions to read per check, latest first. The model keeps at most 48 for 7 days.",
  ),
  host: z.enum(["hide", "show"]).default("hide").describe(
    "The recorded host name and the definition name. hide sets both to null in the JSON and the markdown.",
  ),
  maxRows: z.coerce.number().int().min(1).max(1000).default(48).describe(
    "Row cap for each markdown series table. The JSON is never truncated.",
  ),
  sections: z.string().default(SECTIONS.join(",")).describe(
    "Comma list of markdown sections: current, trend, series. The JSON always holds every section.",
  ),
});

/** Parsed report options. */
export type Options = z.infer<typeof OptionsSchema>;

const Unit = z.enum(["bytes", "seconds", "count", "fraction"]);

const Sample = z.object({
  version: z.number().int().describe("Stored record version."),
  createdAt: z.string().nullable().describe(
    "When this version was written (ISO 8601 UTC).",
  ),
  checkedAt: z.string().describe("When the check ran (ISO 8601 UTC)."),
  host: z.string().nullable().describe("Recorded host; null unless host=show."),
  healthy: z.boolean(),
  facts: z.record(z.string(), z.union([z.number(), z.boolean()])).describe(
    "Every fact the check recorded, as stored.",
  ),
  availableFraction: z.number().nullable().describe(
    "Derived: availableBytes / totalBytes for memory and disk; else null.",
  ),
});

const FactTrend = z.object({
  fact: z.string().describe("Fact name, or availableFraction (derived)."),
  unit: Unit,
  derived: z.boolean().describe("true when the report computed the value."),
  samples: z.number().int(),
  first: z.number(),
  latest: z.number(),
  min: z.number(),
  max: z.number(),
  mean: z.number(),
  change: z.number().describe("latest − first."),
  changePerDay: z.number().nullable().describe(
    "change divided by the window span in days; null for a span under MIN_SPAN_SECONDS.",
  ),
});

const Projection = z.object({
  fact: z.literal("availableBytes"),
  thresholdBytes: z.number().describe(
    "The threshold the model applies: memoryMinAvailableBytes; for disk the larger of diskMinAvailableBytes and diskMinAvailableFraction × the latest totalBytes.",
  ),
  thresholdFrom: z.enum(["bytes", "fraction"]).describe(
    "Which setting gives thresholdBytes.",
  ),
  bytesPerDay: z.number().describe(
    "Linear least-squares slope over the window.",
  ),
  reachesThresholdAt: z.string().nullable().describe(
    "When availableBytes reaches the threshold at this slope (ISO 8601 UTC); null when it is not falling or the date is beyond the representable range.",
  ),
  daysToThreshold: z.number().nullable(),
  method: z.literal("linear-least-squares"),
});

const CheckResult = z.object({
  check: z.enum(CHECKS),
  stored: z.boolean().describe(
    "true when a record of this check is stored, readable or not.",
  ),
  recorded: z.boolean().describe(
    "true when at least one version of the record was read.",
  ),
  samples: z.number().int(),
  missingVersions: z.number().int().describe(
    "Versions in the window that returned no content (lifetime or garbage collection).",
  ),
  readErrors: z.number().int().describe(
    "Versions in the window whose read failed with an error.",
  ),
  latestVersion: z.number().int().nullable().describe(
    "The latest stored version of the record; null when unknown.",
  ),
  currentIsLatest: z.boolean().describe(
    "false when the latest stored version could not be read or did not parse, so current is an older sample.",
  ),
  failedThisRun: z.boolean().describe(
    "true when this check's method ran and failed, so its latest record predates the run and health now is unknown.",
  ),
  span: z.object({
    from: z.string().nullable(),
    to: z.string().nullable(),
    seconds: z.number().nullable(),
  }).describe("Earliest and latest checkedAt in the series."),
  current: Sample.nullable().describe(
    "The sample with the highest version read.",
  ),
  healthyCount: z.number().int(),
  unhealthyCount: z.number().int(),
  healthyShare: z.number().nullable().describe(
    "healthyCount / samples, 0 to 1; null with no samples.",
  ),
  lastHealthyAt: z.string().nullable().describe(
    "checkedAt of the highest-version healthy sample.",
  ),
  lastUnhealthyAt: z.string().nullable().describe(
    "checkedAt of the highest-version unhealthy sample.",
  ),
  trends: z.array(FactTrend).describe("One entry per numeric fact."),
  projection: Projection.nullable().describe(
    "memory and disk only; null with fewer than 3 samples or a span under MIN_SPAN_SECONDS.",
  ),
  series: z.array(Sample).describe(
    "Every sample read, in write order (version ascending).",
  ),
});

/** The JSON output, schema version 1. */
export const OutputSchema = z.object({
  schema: z.literal(REPORT_NAME).describe("Report name."),
  schemaVersion: z.literal(SCHEMA_VERSION).describe(
    "Major version of this JSON shape.",
  ),
  generatedAt: z.string().describe("When the report ran (ISO 8601 UTC)."),
  applicable: z.boolean().describe(
    "false when the report ran on a model that is not @jpisgeek/host-health.",
  ),
  source: z.object({
    modelType: z.string(),
    modelName: z.string().nullable().describe(
      "Definition name; null unless host-health.report.host is show.",
    ),
    methodName: z.string().nullable(),
    executionStatus: z.string().nullable(),
  }),
  options: z.object({
    window: z.number().int(),
    host: z.string(),
    maxRows: z.number().int(),
    sections: z.array(z.string()),
  }).describe("Options in effect, after defaults."),
  thresholds: z.object({
    memoryMinAvailableBytes: z.number(),
    diskMinAvailableBytes: z.number(),
    diskMinAvailableFraction: z.number(),
  }).nullable().describe(
    "The model's thresholds, as configured; null when they do not parse.",
  ),
  warnings: z.array(z.string()),
  healthy: z.boolean().nullable().describe(
    "true when every stored check is healthy in its latest version; false when a known check is not; null when none is stored, a latest version could not be read, or a check's method failed this run.",
  ),
  hosts: z.array(z.string()).describe(
    "Distinct recorded hosts; empty unless host=show. More than one means the label changed.",
  ),
  checks: z.array(CheckResult),
});

/** The JSON output. */
export type Output = z.infer<typeof OutputSchema>;
type SampleT = z.infer<typeof Sample>;
type CheckT = z.infer<typeof CheckResult>;
type Thresholds = NonNullable<Output["thresholds"]>;

/** One stored record version, as the report reads it. */
export interface StoredVersion {
  /** Check name (the record name). */
  check: string;
  /** Stored record version. */
  version: number;
  /** When this version was written. */
  createdAt: string | null;
  /** Parsed JSON content, or undefined when it did not parse. */
  content: unknown;
}

/** What the loader found for one check. */
export interface ReadInfo {
  /** The latest stored version of the check record. */
  latestVersion: number;
  /** Versions in the window that returned no content (gone). */
  missing: number;
  /** Versions in the window whose read failed with an error. */
  readErrors: number;
}

/** Facts about the run that triggered the report. */
export interface RunFacts {
  /** The model type of the instance. */
  modelType: string;
  /** Definition name. */
  modelName: string | null;
  /** Method that ran. */
  methodName: string | null;
  /** succeeded or failed. */
  executionStatus: string | null;
  /** Report time, ISO 8601 UTC. */
  generatedAt: string;
}

type OptionKey = keyof Options;

function safe(s: string): string {
  return s.replace(/[^A-Za-z0-9._-]/g, "?").slice(0, 64);
}

/**
 * Read options from definition tags. An unknown `host-health.report.*` key or
 * a bad value adds a warning and keeps the default.
 */
export function parseOptions(
  tags: Record<string, string> | undefined,
): { options: Options; warnings: string[] } {
  const warnings: string[] = [];
  const shape = OptionsSchema.shape;
  const raw: Partial<Record<OptionKey, unknown>> = {};
  for (const [key, value] of Object.entries(tags ?? {})) {
    if (!key.startsWith(OPTION_PREFIX)) continue;
    const opt = key.slice(OPTION_PREFIX.length) as OptionKey;
    if (!Object.hasOwn(shape, opt)) {
      warnings.push(
        `Unknown option tag ${OPTION_PREFIX}${safe(opt)}; ignored.`,
      );
      continue;
    }
    const parsed = shape[opt].safeParse(value);
    if (!parsed.success) {
      warnings.push(
        `Option ${OPTION_PREFIX}${opt} has an invalid value; using the default.`,
      );
      continue;
    }
    raw[opt] = parsed.data;
  }
  const options = OptionsSchema.parse(raw);
  const wanted = options.sections.split(",").map((s) => s.trim()).filter(
    Boolean,
  );
  const bad = wanted.filter((s) =>
    !(SECTIONS as readonly string[]).includes(s)
  );
  if (bad.length || wanted.length === 0) {
    warnings.push(
      `Option ${OPTION_PREFIX}sections names an unknown section; using every section.`,
    );
    options.sections = SECTIONS.join(",");
  } else {
    options.sections = [...new Set(wanted)].join(",");
  }
  return { options, warnings };
}

/** The unit of a fact, from its name. */
export function unitOf(fact: string): z.infer<typeof Unit> {
  if (fact.endsWith("Bytes")) return "bytes";
  if (fact.endsWith("Seconds")) return "seconds";
  if (fact.endsWith("Fraction")) return "fraction";
  return "count";
}

/** Stored records are held to the model's own schema (ISO timestamps, finite facts). */
const RecordIn = SummarySchema;

/** An ISO 8601 timestamp, or null for anything else. */
function isoOrNull(v: unknown): string | null {
  return typeof v === "string" && z.iso.datetime().safeParse(v).success
    ? v
    : null;
}

function fractionOf(facts: SampleT["facts"]): number | null {
  const a = facts.availableBytes, t = facts.totalBytes;
  return typeof a === "number" && typeof t === "number" && t > 0 ? a / t : null;
}

const ms = (iso: string) => Date.parse(iso);

/** Least-squares slope of y over x. null with fewer than 2 distinct x. */
export function slope(points: Array<[number, number]>): number | null {
  const n = points.length;
  if (n < 2) return null;
  const mx = points.reduce((s, p) => s + p[0], 0) / n;
  const my = points.reduce((s, p) => s + p[1], 0) / n;
  let num = 0, den = 0;
  for (const [x, y] of points) {
    num += (x - mx) * (y - my);
    den += (x - mx) ** 2;
  }
  return den === 0 ? null : num / den;
}

const DAY = 86_400_000;

/** Shortest window, in seconds, over which a rate or projection is given. */
export const MIN_SPAN_SECONDS = 3600;

function trendsOf(series: SampleT[], spanMs: number | null): CheckT["trends"] {
  const names = new Set<string>();
  for (const s of series) {
    for (const [k, v] of Object.entries(s.facts)) {
      if (typeof v === "number") names.add(k);
    }
  }
  const all: Array<[string, boolean, number[]]> = [...names].sort().map((
    k,
  ) => [
    k,
    false,
    series.map((s) => s.facts[k]).filter((v): v is number =>
      typeof v === "number" && Number.isFinite(v)
    ),
  ]);
  const fr = series.map((s) => s.availableFraction).filter((v): v is number =>
    v !== null
  );
  if (fr.length) all.push(["availableFraction", true, fr]);
  return all.filter(([, , v]) => v.length > 0).map(([fact, derived, v]) => {
    const change = v[v.length - 1] - v[0];
    return {
      fact,
      unit: unitOf(fact),
      derived,
      samples: v.length,
      first: v[0],
      latest: v[v.length - 1],
      min: Math.min(...v),
      max: Math.max(...v),
      mean: v.reduce((a, b) => a + b, 0) / v.length,
      change,
      changePerDay: spanMs !== null && spanMs >= MIN_SPAN_SECONDS * 1000
        ? change / (spanMs / DAY)
        : null,
    };
  });
}

function projectionOf(
  check: string,
  series: SampleT[],
  thresholds: Thresholds | null,
): CheckT["projection"] {
  if (!thresholds || (check !== "memory" && check !== "disk")) return null;
  const pts: Array<[number, number]> = series.flatMap((s) => {
    const a = s.facts.availableBytes;
    return typeof a === "number"
      ? [[ms(s.checkedAt), a] as [number, number]]
      : [];
  });
  if (pts.length < 3) return null;
  const xs = pts.map((p) => p[0]);
  if (Math.max(...xs) - Math.min(...xs) < MIN_SPAN_SECONDS * 1000) {
    return null;
  }
  const k = slope(pts);
  if (k === null) return null;
  let threshold = check === "memory"
    ? thresholds.memoryMinAvailableBytes
    : thresholds.diskMinAvailableBytes;
  let thresholdFrom: "bytes" | "fraction" = "bytes";
  const total = series.at(-1)?.facts.totalBytes;
  if (check === "disk" && typeof total === "number" && total > 0) {
    const byFraction = thresholds.diskMinAvailableFraction * total;
    if (byFraction > threshold) {
      threshold = byFraction;
      thresholdFrom = "fraction";
    }
  }
  const bytesPerDay = k * DAY;
  // Anchor on the current sample (highest version), not the latest clock
  // time: after a clock step back, an older write can carry a later time.
  const [lastX, lastY] = pts[pts.length - 1];
  let at: string | null = null, days: number | null = null;
  if (k < 0) {
    const t = lastX + (threshold - lastY) / k;
    days = Math.max(0, (t - lastX) / DAY);
    const when = Math.max(t, lastX);
    // Date holds ±8.64e15 ms; a shallow slope can project past that.
    at = Number.isFinite(when) && Math.abs(when) <= 8.64e15
      ? new Date(when).toISOString()
      : null;
  }
  return {
    fact: "availableBytes",
    thresholdBytes: threshold,
    thresholdFrom,
    bytesPerDay,
    reachesThresholdAt: at,
    daysToThreshold: days,
    method: "linear-least-squares",
  };
}

/** Build the report output from stored versions. Pure: no I/O, no clock. */
export function buildHistory(
  versions: StoredVersion[],
  options: Options,
  run: RunFacts,
  globalArgs: unknown,
  warnings: string[] = [],
  reads: Partial<Record<string, ReadInfo>> = {},
): Output {
  const parsedArgs = GlobalArgsSchema.safeParse(globalArgs ?? {});
  const thresholds = parsedArgs.success
    ? {
      memoryMinAvailableBytes: parsedArgs.data.memoryMinAvailableBytes,
      diskMinAvailableBytes: parsedArgs.data.diskMinAvailableBytes,
      diskMinAvailableFraction: parsedArgs.data.diskMinAvailableFraction,
    }
    : null;
  const out: Output = {
    schema: REPORT_NAME,
    schemaVersion: SCHEMA_VERSION,
    generatedAt: run.generatedAt,
    applicable: run.modelType === "@jpisgeek/host-health",
    source: {
      modelType: run.modelType,
      // The definition name is the operator's own label; it is shown only
      // with host=show, like the host name.
      modelName: options.host === "show" ? run.modelName : null,
      methodName: run.methodName,
      executionStatus: run.executionStatus,
    },
    options: { ...options, sections: options.sections.split(",") },
    thresholds,
    warnings: [...warnings],
    healthy: null,
    hosts: [],
    checks: [],
  };
  if (!out.applicable) {
    out.warnings.push(
      "This report reads @jpisgeek/host-health records; the model is another type.",
    );
    return out;
  }
  if (!thresholds) {
    out.warnings.push(
      "The model's thresholds do not parse; no projection is made.",
    );
  }
  if (run.executionStatus === "failed") {
    out.warnings.push(
      "The method failed. Samples come from earlier runs; read their times.",
    );
  }
  let invalid = 0;
  const hosts = new Set<string>();
  for (const check of CHECKS) {
    const series: SampleT[] = [];
    for (const v of versions.filter((x) => x.check === check)) {
      const p = RecordIn.safeParse(v.content);
      if (!p.success || p.data.check !== check) {
        invalid++;
        continue;
      }
      if (options.host === "show") hosts.add(p.data.host);
      series.push({
        version: v.version,
        createdAt: isoOrNull(v.createdAt),
        checkedAt: p.data.checkedAt,
        host: options.host === "show" ? p.data.host : null,
        healthy: p.data.healthy,
        facts: p.data.facts,
        availableFraction: fractionOf(p.data.facts),
      });
    }
    // Write order (version) decides first, latest and current; a host clock
    // that stepped back cannot make an older version look current.
    series.sort((a, b) => a.version - b.version);
    const last = series[series.length - 1];
    const times = series.map((x) => ms(x.checkedAt));
    const spanMs = series.length
      ? Math.max(...times) - Math.min(...times)
      : null;
    const fromAt = series.length
      ? new Date(Math.min(...times)).toISOString()
      : null;
    const toAt = series.length
      ? new Date(Math.max(...times)).toISOString()
      : null;
    const healthy = series.filter((s) => s.healthy);
    const unhealthy = series.filter((s) => !s.healthy);
    out.checks.push({
      check,
      stored: series.length > 0 || reads[check] !== undefined,
      recorded: series.length > 0,
      samples: series.length,
      missingVersions: reads[check]?.missing ?? 0,
      readErrors: reads[check]?.readErrors ?? 0,
      latestVersion: reads[check]?.latestVersion ?? null,
      currentIsLatest: reads[check] === undefined
        ? series.length > 0
        : last?.version === reads[check]!.latestVersion,
      failedThisRun: run.executionStatus === "failed" &&
        run.methodName === check,
      span: {
        from: fromAt,
        to: toAt,
        seconds: spanMs === null ? null : spanMs / 1000,
      },
      current: last ?? null,
      healthyCount: healthy.length,
      unhealthyCount: unhealthy.length,
      healthyShare: series.length ? healthy.length / series.length : null,
      lastHealthyAt: healthy.at(-1)?.checkedAt ?? null,
      lastUnhealthyAt: unhealthy.at(-1)?.checkedAt ?? null,
      trends: trendsOf(series, spanMs),
      projection: projectionOf(check, series, thresholds),
      series,
    });
  }
  out.hosts = [...hosts].sort();
  // A check is known when its latest stored version was read. An older
  // sample never stands in for "now".
  const stored = out.checks.filter((c) => c.stored);
  const known = stored.filter((c) => c.currentIsLatest && !c.failedThisRun);
  // A check whose method failed this run counts as unknown even when it has
  // no stored record at all.
  const anyFailed = out.checks.some((c) => c.failedThisRun);
  out.healthy = known.some((c) => !c.current!.healthy)
    ? false
    : stored.length && known.length === stored.length && !anyFailed
    ? true
    : null;
  for (const c of out.checks) {
    if (!c.stored && c.failedThisRun) {
      out.warnings.push(
        `The ${c.check} method failed this run and no ${c.check} record is stored; health now is unknown.`,
      );
    } else if (!c.stored) {
      out.warnings.push(
        `No ${c.check} record is stored. Run the ${c.check} method to record one.`,
      );
    } else if (!c.recorded) {
      out.warnings.push(
        `A ${c.check} record is stored, but no version in the window could be read.`,
      );
    } else if (c.failedThisRun) {
      out.warnings.push(
        `The ${c.check} method failed this run; its latest record predates the run and health now is unknown.`,
      );
    } else if (!c.currentIsLatest) {
      out.warnings.push(
        `The latest ${c.check} version could not be read; current shows an older sample and health now is unknown.`,
      );
    } else if (!c.current!.healthy) {
      out.warnings.push(`${c.check} is unhealthy now.`);
    }
    if (c.readErrors) {
      out.warnings.push(
        `${c.readErrors} ${c.check} version(s) failed to read.`,
      );
    }
    if (c.projection?.daysToThreshold !== null && c.projection !== null) {
      if (c.projection.daysToThreshold! < 7) {
        out.warnings.push(
          `${c.check} available bytes reach the threshold in under 7 days at the current slope.`,
        );
      }
    }
  }
  if (out.hosts.length > 1) {
    out.warnings.push(
      "More than one host name is recorded; the series mixes hosts.",
    );
  }
  if (invalid) {
    out.warnings.push(
      `${invalid} stored version(s) did not parse and are left out.`,
    );
  }
  return out;
}

/** Bytes in binary units for people; the JSON keeps raw integers. */
export function humanBytes(n: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = Math.abs(n), i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${n < 0 ? "−" : ""}${i === 0 ? Math.round(v) : v.toFixed(2)} ${
    units[i]
  }`;
}

/** Seconds as d h m for people. */
export function humanSeconds(n: number): string {
  const s = Math.round(Math.abs(n));
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const txt = d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
  return n < 0 ? `−${txt}` : txt;
}

function fmt(v: number, unit: string): string {
  if (Object.is(v, -0) || Math.abs(v) < 1e-12) v = 0;
  if (unit === "bytes") return humanBytes(v);
  if (unit === "seconds") return humanSeconds(v);
  if (unit === "fraction") {
    const pct = (v * 100).toFixed(1);
    return `${pct === "-0.0" ? "0.0" : pct}%`;
  }
  return Number.isInteger(v) ? String(v) : v.toFixed(2);
}

/** Escape a value for a markdown table cell. */
export function cell(v: unknown): string {
  if (v === null || v === undefined) return "—";
  return String(v).replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(
    /[\r\n]+/g,
    " ",
  ).replace(/</g, "&lt;").replace(/[`\[\]]/g, (m) => `\\${m}`);
}

function table(header: string[], rows: unknown[][], maxRows: number): string {
  if (rows.length === 0) return "_none_\n";
  const shown = rows.slice(-maxRows);
  const lines = [
    `| ${header.map(cell).join(" | ")} |`,
    `| ${header.map(() => "---").join(" | ")} |`,
    ...shown.map((r) => `| ${r.map(cell).join(" | ")} |`),
  ];
  if (rows.length > shown.length) {
    lines.push(
      "",
      `_${rows.length - shown.length} older row(s) in the JSON output._`,
    );
  }
  return lines.join("\n") + "\n";
}

const yesNo = (b: boolean | null) => b === null ? "unknown" : b ? "yes" : "no";

/** Render the output as markdown. */
export function renderHistory(out: Output): string {
  const s = new Set(out.options.sections);
  const parts: string[] = ["# Host health history\n"];
  parts.push(
    `Generated ${out.generatedAt}` +
      (out.source.modelName ? ` for \`${cell(out.source.modelName)}\`` : "") +
      (out.hosts.length ? ` (host ${out.hosts.map(cell).join(", ")})` : "") +
      `. Healthy now: ${yesNo(out.healthy)}.\n`,
  );
  if (out.warnings.length) {
    parts.push(out.warnings.map((w) => `> ${cell(w)}`).join("\n>\n") + "\n");
  }
  if (!out.applicable) return parts.join("\n");

  if (s.has("current")) {
    parts.push("## Current\n");
    parts.push(table(
      [
        "check",
        "healthy",
        "checked at",
        "facts",
        "healthy share",
        "last unhealthy",
      ],
      out.checks.map((c) => [
        c.check,
        c.current
          ? yesNo(c.current.healthy) +
            (c.failedThisRun
              ? " (method failed this run)"
              : c.currentIsLatest
              ? ""
              : " (older sample)")
          : c.failedThisRun
          ? "unknown (method failed this run)"
          : c.stored
          ? "stored, unreadable"
          : "not recorded",
        c.current?.checkedAt ?? null,
        c.current
          ? Object.entries(c.current.facts).map(([k, v]) =>
            `${k} ${typeof v === "number" ? fmt(v, unitOf(k)) : v}`
          ).join(", ")
          : null,
        c.healthyShare === null
          ? null
          : `${(c.healthyShare * 100).toFixed(0)}% of ${c.samples}`,
        c.lastUnhealthyAt,
      ]),
      100,
    ));
  }
  if (s.has("trend")) {
    parts.push("## Trend\n");
    const rows = out.checks.flatMap((c) =>
      c.trends.map((t) => [
        c.check,
        t.derived ? `${t.fact} (derived)` : t.fact,
        fmt(t.first, t.unit),
        fmt(t.latest, t.unit),
        fmt(t.min, t.unit),
        fmt(t.max, t.unit),
        fmt(t.change, t.unit),
        t.changePerDay === null ? null : `${fmt(t.changePerDay, t.unit)}/day`,
      ])
    );
    parts.push(table(
      ["check", "fact", "first", "latest", "min", "max", "change", "per day"],
      rows,
      1000,
    ));
    const proj = out.checks.filter((c) => c.projection);
    if (proj.length) {
      parts.push(table(
        ["check", "threshold", "slope", "reaches threshold", "days"],
        proj.map((c) => {
          const p = c.projection!;
          return [
            c.check,
            humanBytes(p.thresholdBytes),
            `${humanBytes(p.bytesPerDay)}/day`,
            p.reachesThresholdAt ??
              (p.bytesPerDay < 0 ? "beyond the date range" : "not falling"),
            p.daysToThreshold === null ? null : p.daysToThreshold.toFixed(1),
          ];
        }),
        100,
      ));
      parts.push("Projection: linear least squares over the window.\n");
    }
  }
  if (s.has("series")) {
    for (const c of out.checks) {
      if (!c.recorded) continue;
      parts.push(`## Series: ${c.check}\n`);
      const facts = [
        ...new Set(c.series.flatMap((x) => Object.keys(x.facts))),
      ].sort();
      parts.push(table(
        ["checked at", "version", "healthy", ...facts],
        c.series.map((x) => [
          x.checkedAt,
          x.version,
          yesNo(x.healthy),
          ...facts.map((f) => {
            const v = x.facts[f];
            return typeof v === "number" ? fmt(v, unitOf(f)) : v;
          }),
        ]),
        out.options.maxRows,
      ));
    }
  }
  return parts.join("\n");
}

/** The parts of the swamp report context this report reads. */
export interface HistoryContext {
  /** The model type of the instance. */
  modelType: unknown;
  /** The model instance id. */
  modelId: string;
  /** The definition the method ran on. */
  definition?: { name?: string; tags?: Record<string, string> };
  /** The model's global arguments (thresholds). */
  globalArgs?: Record<string, unknown>;
  /** Method that ran. */
  methodName?: string;
  /** succeeded or failed. */
  executionStatus?: string;
  /** Cancellation signal. */
  signal?: AbortSignal;
  /** Read access to stored data. */
  dataRepository: {
    findAllForModel(
      type: unknown,
      modelId: string,
    ): Promise<
      Array<{
        name: string;
        version: number;
        lifecycle?: string;
        tags?: Record<string, string>;
      }>
    >;
    findByName?(
      type: unknown,
      modelId: string,
      dataName: string,
      version?: number,
    ): Promise<{ createdAt?: string | Date } | null>;
    getContent(
      type: unknown,
      modelId: string,
      dataName: string,
      version?: number,
    ): Promise<Uint8Array | null>;
  };
}

/** Read the latest `window` versions of each check record. */
export async function loadVersions(
  ctx: HistoryContext,
  window: number,
): Promise<{ versions: StoredVersion[]; reads: Record<string, ReadInfo> }> {
  const all = await ctx.dataRepository.findAllForModel(
    ctx.modelType,
    ctx.modelId,
  );
  const versions: StoredVersion[] = [];
  const reads: Record<string, ReadInfo> = {};
  const decoder = new TextDecoder();
  for (const check of CHECKS) {
    const head = all.find((d) =>
      d.name === check && (d.lifecycle ?? "active") === "active" &&
      d.tags?.type === "resource" && d.tags?.specName === "summary"
    );
    if (!head || !Number.isSafeInteger(head.version) || head.version < 1) {
      continue;
    }
    const info: ReadInfo = {
      latestVersion: head.version,
      missing: 0,
      readErrors: 0,
    };
    reads[check] = info;
    for (
      let v = head.version;
      v >= Math.max(1, head.version - window + 1);
      v--
    ) {
      ctx.signal?.throwIfAborted();
      let bytes: Uint8Array | null = null;
      try {
        bytes = await ctx.dataRepository.getContent(
          ctx.modelType,
          ctx.modelId,
          check,
          v,
        );
      } catch {
        ctx.signal?.throwIfAborted();
        info.readErrors++;
        continue;
      }
      if (!bytes) {
        info.missing++;
        continue;
      }
      let content: unknown = undefined;
      try {
        content = JSON.parse(decoder.decode(bytes));
      } catch { /* reported as invalid */ }
      let createdAt: string | null = null;
      try {
        const meta = await ctx.dataRepository.findByName?.(
          ctx.modelType,
          ctx.modelId,
          check,
          v,
        );
        const c = meta?.createdAt;
        createdAt = c instanceof Date ? c.toISOString() : c ?? null;
      } catch {
        // Metadata is optional, but a cancellation is not a missing value.
        ctx.signal?.throwIfAborted();
      }
      versions.push({ check, version: v, createdAt, content });
    }
  }
  return { versions, reads };
}

/** The `@jpisgeek/host-health/history` report. */
export const report = {
  name: REPORT_NAME,
  description:
    "Host health now and over the retained window: every fact with units, trends, healthy share, a linear projection to the disk and memory thresholds, and the full series. Options: definition tags host-health.report.*.",
  scope: "model" as const,
  labels: ["health", "history", "host"],
  execute: async (
    ctx: HistoryContext,
  ): Promise<{ markdown: string; json: Output }> => {
    const { options, warnings } = parseOptions(ctx.definition?.tags);
    const modelType = String(ctx.modelType);
    const { versions, reads } = modelType === "@jpisgeek/host-health"
      ? await loadVersions(ctx, options.window)
      : { versions: [], reads: {} };
    const json = buildHistory(
      versions,
      options,
      {
        modelType,
        modelName: ctx.definition?.name ?? null,
        methodName: ctx.methodName ?? null,
        executionStatus: ctx.executionStatus ?? null,
        generatedAt: new Date().toISOString(),
      },
      ctx.globalArgs,
      warnings,
      reads,
    );
    return { markdown: renderHistory(json), json };
  },
};
