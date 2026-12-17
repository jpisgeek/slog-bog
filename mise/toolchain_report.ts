/**
 * `@jpisgeek/mise/toolchain` — one view of a mise fleet.
 *
 * The `@jpisgeek/mise` model stores one record per host, per tool on each host,
 * per config file, and one fleet summary. Nothing in the model joins them. This
 * model-scope report reads the latest version of every stored record of the
 * instance and joins them into:
 *
 * - a host table (every field of every `node` record),
 * - a tool-by-host version matrix that marks version skew,
 * - a drift worklist, most severe class first,
 * - the configs whose declared tools never took effect,
 * - the retained rows that the last sweep could not refresh (`stale`).
 *
 * It reads stored records, not only the records of this run, so a single-node
 * diagnostic run still shows the whole fleet. Each row keeps its own `stale`
 * flag and its record version and creation time.
 *
 * Options come from definition tags with the prefix `mise.report.` (see
 * {@link OptionsSchema}). A bad option value gives a warning and the default; it
 * never fails the report. The JSON output follows {@link OutputSchema}. The
 * markdown can be capped with `maxRows`; the JSON is not. Past
 * {@link MAX_RECORDS} stored records the report stops reading and says so in
 * `completeness.truncated`.
 *
 * Cost: local datastore reads only. No network, no host access.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { safeRemoteString, UNSAFE_TEXT_RE } from "./screen.ts";

/** Registered report name. */
export const REPORT_NAME = "@jpisgeek/mise/toolchain";

/** Major version of the JSON output. A field is never removed or retyped within one. */
export const SCHEMA_VERSION = 1;

/** Definition tag prefix that carries the report options. */
export const OPTION_PREFIX = "mise.report.";

/** The markdown sections, in output order. */
export const SECTIONS = [
  "hosts",
  "matrix",
  "drift",
  "configs",
  "stale",
] as const;

/** Drift classes, most severe first. The order of the worklist. */
export const DRIFT_ORDER = [
  "unmeasured",
  "notinstalled",
  "notineffect",
  "notactive",
  "expected",
  "outdated",
] as const;

/** Report options, read from definition tags `mise.report.<option>`. */
export const OptionsSchema = z.object({
  paths: z.enum(["home", "full", "omit"]).default("home").describe(
    "Path fields (dir, installPath, sourcePath, config path): home normalizes an absolute path and replaces the account home directory (macOS, Linux, Windows) with ~; full keeps paths as stored; omit sets every path field to null, relative paths included.",
  ),
  errorDetail: z.enum(["hide", "show"]).default("hide").describe(
    "Host error excerpts stored when the model's errorDetail option is on. hide sets them to null.",
  ),
  stale: z.enum(["include", "exclude"]).default("include").describe(
    "Retained rows the last sweep could not refresh. include keeps them, flagged stale; exclude leaves them out of the tables, the matrix and the worklist.",
  ),
  maxRows: z.coerce.number().int().min(1).max(10000).default(200).describe(
    "Row cap for each markdown list table (hosts, matrix, drift, configs, stale). The fixed Sweep table is not capped. The JSON is not capped.",
  ),
  sections: z.string().default(SECTIONS.join(",")).describe(
    "Comma list of markdown sections: hosts, matrix, drift, configs, stale. The JSON always holds every section.",
  ),
});

/** Parsed report options. */
export type Options = z.infer<typeof OptionsSchema>;

const Drift = z.string();

const RecordMeta = z.object({
  dataName: z.string().describe(
    "Stored record name. A config record name embeds its path, so unless paths=full it is shortened to config-…-<digest>.",
  ),
  version: z.number().int().describe("Stored record version."),
  createdAt: z.string().nullable().describe(
    "When this record version was written (ISO 8601 UTC).",
  ),
});

const HostRow = z.object({
  name: z.string().describe("Host label from the model's nodes list."),
  measured: z.boolean().describe("mise answered on this host."),
  degraded: z.boolean().describe(
    "mise answered, but a follow-up subcommand did not. Counts are a floor.",
  ),
  failedSubcommands: z.array(z.string()).describe(
    "Unanswered subcommands: config, outdated, trust, version.",
  ),
  droppedEntries: z.number().int().nullable().describe(
    "Entries no parser accepted. null when the host was not measured.",
  ),
  failureKind: z.string().nullable().describe(
    "notfound, failed or unparseable for an unmeasured host; else null.",
  ),
  transport: z.string().describe("local or ssh; anything else is <withheld>."),
  error: z.string().nullable().describe(
    "Closed-set error code (ERROR_CODES). Any other stored value is <withheld>.",
  ),
  errorDetail: z.string().nullable().describe(
    "Host error excerpt. null unless the model stored one and errorDetail=show.",
  ),
  miseVersion: z.string().nullable().describe("mise version on the host."),
  dir: z.string().nullable().describe(
    "Directory the reading came from, after the paths option.",
  ),
  configCount: z.number().int().nullable().describe(
    "Config files in scope. null when not measured.",
  ),
  toolCount: z.number().int().nullable().describe(
    "Tools in effect. null when not measured.",
  ),
  drift: z.array(Drift).describe("Host-level drift classes."),
  record: RecordMeta,
});

const ToolRow = z.object({
  node: z.string().describe("Host label."),
  tool: z.string().describe("Tool name, for example node or python."),
  stale: z.boolean().describe(
    "Stored flag: retained from an earlier sweep; not a current reading.",
  ),
  superseded: z.boolean().describe(
    "Not current: the host was swept later without rewriting this row (a targeted run), or the host has no stored record. Treated as stale.",
  ),
  requestedVersion: z.string().nullable().describe(
    "Version the config asks for.",
  ),
  resolvedVersion: z.string().nullable().describe(
    "Version the host resolved.",
  ),
  installPath: z.string().nullable().describe(
    "Install directory, after the paths option.",
  ),
  sourceType: z.string().nullable().describe(
    "Where the request came from, for example mise.toml.",
  ),
  sourcePath: z.string().nullable().describe(
    "Config file path (after the paths option) or registry source.",
  ),
  installed: z.boolean(),
  active: z.boolean(),
  outdated: z.boolean().nullable().describe("null means not measured."),
  latestVersion: z.string().nullable().describe(
    "Latest version the outdated probe found.",
  ),
  drift: z.array(Drift).describe(
    "Drift classes: notinstalled, notactive, notineffect, outdated, expected, unmeasured.",
  ),
  record: RecordMeta,
});

const ConfigRow = z.object({
  node: z.string().describe("Host label."),
  stale: z.boolean().describe(
    "Stored flag: retained from an earlier sweep; not a current reading.",
  ),
  superseded: z.boolean().describe(
    "Not current: the host was swept later without rewriting this row, or the host has no stored record. Treated as stale.",
  ),
  degraded: z.boolean().describe("The host answered in part."),
  path: z.string().nullable().describe(
    "Config file path, after the paths option.",
  ),
  trusted: z.boolean().nullable().describe(
    "mise trust state. Recorded, never treated as drift.",
  ),
  toolsDeclared: z.array(z.string()),
  toolsInEffect: z.array(z.string()),
  toolsNotInEffect: z.array(z.string()).describe(
    "Declared tools that never took effect.",
  ),
  record: RecordMeta,
});

const MatrixCell = z.object({
  node: z.string(),
  requestedVersion: z.string().nullable(),
  resolvedVersion: z.string().nullable(),
  installed: z.boolean(),
  active: z.boolean(),
  outdated: z.boolean().nullable(),
  latestVersion: z.string().nullable(),
  stale: z.boolean().describe("Stored stale flag or superseded."),
});

const MatrixRow = z.object({
  tool: z.string(),
  hosts: z.array(MatrixCell).describe("One cell per host that has the tool."),
  resolvedVersions: z.array(z.string()).describe(
    "Distinct resolved versions on fresh rows, sorted.",
  ),
  requestedVersions: z.array(z.string()).describe(
    "Distinct requested versions on fresh rows, sorted.",
  ),
  latestVersions: z.array(z.string()),
  skew: z.boolean().describe(
    "true when fresh rows resolve to more than one version.",
  ),
  hostsOutdated: z.number().int(),
  hostsOutdatedUnknown: z.number().int().describe(
    "Hosts where the outdated probe did not answer.",
  ),
});

const DriftItem = z.object({
  node: z.string(),
  tool: z.string().nullable().describe("null for a host-level item."),
  drift: z.array(Drift),
  worst: z.string().describe("Most severe class in drift."),
  stale: z.boolean().describe("Stored stale flag or superseded."),
  config: z.string().nullable().describe(
    "Config path for a notineffect item, after the paths option; else null.",
  ),
  resolvedVersion: z.string().nullable(),
  latestVersion: z.string().nullable(),
});

const Summary = z.object({
  nodes: z.number().int(),
  nodesMeasured: z.number().int(),
  nodesUnmeasured: z.number().int(),
  nodesDegraded: z.number().int(),
  tools: z.number().int().nullable(),
  notinstalled: z.number().int().nullable(),
  notactive: z.number().int().nullable(),
  configsNotInEffect: z.number().int().nullable(),
  outdated: z.number().int().nullable(),
  expected: z.number().int().nullable(),
  sweptAt: z.string(),
  record: RecordMeta,
});

/** The JSON output, schema version 1. */
export const OutputSchema = z.object({
  schema: z.literal(REPORT_NAME).describe("Report name."),
  schemaVersion: z.literal(SCHEMA_VERSION).describe(
    "Major version of this JSON shape.",
  ),
  generatedAt: z.string().describe("When the report ran (ISO 8601 UTC)."),
  applicable: z.boolean().describe(
    "false when the report ran on a model that is not @jpisgeek/mise.",
  ),
  source: z.object({
    modelType: z.string(),
    modelName: z.string().nullable(),
    methodName: z.string().nullable(),
    executionStatus: z.string().nullable(),
  }),
  options: z.object({
    paths: z.string(),
    errorDetail: z.string(),
    stale: z.string(),
    maxRows: z.number().int(),
    sections: z.array(z.string()),
  }).describe("Options in effect, after defaults."),
  warnings: z.array(z.string()).describe(
    "Plain-language cautions: unmeasured, degraded or stale data, bad options.",
  ),
  completeness: z.object({
    hosts: z.number().int(),
    hostsMeasured: z.number().int(),
    hostsUnmeasured: z.number().int(),
    hostsDegraded: z.number().int(),
    staleRows: z.number().int().describe("Stale or superseded rows."),
    invalidRecords: z.number().int(),
    orphanRows: z.number().int().describe(
      "Tool and config rows whose host has no stored host record. Treated as stale.",
    ),
    missingHosts: z.number().int().describe(
      "Hosts the fleet summary counts beyond the stored host records.",
    ),
    missingRows: z.number().int().describe(
      "Tool and config rows a fully measured host counts (toolCount, configCount) but that are not stored as current rows.",
    ),
    recordsStored: z.number().int().describe(
      "Inventory records stored for the instance.",
    ),
    truncated: z.boolean().describe(
      "true when more records are stored than the report reads (MAX_RECORDS).",
    ),
    complete: z.boolean().describe(
      "true when every host answered in full, every counted host and row is stored and current, nothing is orphaned or invalid, and nothing was left unread.",
    ),
  }),
  summary: Summary.nullable().describe(
    "The model's fleet summary record, as stored. null when none is stored.",
  ),
  newestRecordAt: z.string().nullable().describe(
    "Creation time of the newest record read. Later than summary.sweptAt after a single-node run.",
  ),
  hosts: z.array(HostRow),
  tools: z.array(ToolRow),
  configs: z.array(ConfigRow),
  matrix: z.array(MatrixRow).describe("One row per tool."),
  drift: z.array(DriftItem).describe("Worklist, most severe class first."),
  invalidRecords: z.array(z.object({
    dataName: z.string(),
    version: z.number().int(),
    specName: z.string(),
  })).describe("Records whose content did not parse. Never quoted."),
});

/** The JSON output. */
export type Output = z.infer<typeof OutputSchema>;

/** One stored record, as the report reads it. */
export interface StoredRecord {
  /** Resource spec: node, tool, config or summary. */
  specName: string;
  /** Stored record name. */
  dataName: string;
  /** Stored record version. */
  version: number;
  /** When this version was written. */
  createdAt: string | null;
  /** Parsed JSON content, or undefined when the content did not parse. */
  content: unknown;
  /** Stored record tags (sweptAt is read). */
  tags?: Record<string, string>;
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
  /** Inventory records stored; defaults to the number passed in. */
  recordsStored?: number;
}

type OptionKey = keyof Options;

/**
 * Read options from definition tags. An unknown `mise.report.*` key or a bad
 * value adds a warning and keeps the default.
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

/** Make an operator-supplied string safe to echo in a warning. */
function safe(s: string): string {
  return s.replace(/[^A-Za-z0-9._-]/g, "?").slice(0, 64);
}

const HOME_PATTERNS: RegExp[] = [
  /^\/users\/[^/]+(?=\/|$)/i,
  /^\/home\/[^/]+(?=\/|$)/,
  /^\/var\/home\/[^/]+(?=\/|$)/,
  /^\/root(?=\/|$)/,
  /^[A-Za-z]:[\\/]Users[\\/][^\\/]+(?=[\\/]|$)/i,
];

/** True for a local file path; false for a URL or a registry name. */
function isFilePath(p: string): boolean {
  return p.startsWith("/") || p.startsWith("~") || /^[A-Za-z]:[\\/]/.test(p);
}

/**
 * Lexical normalization: collapse repeated separators and resolve `.` and
 * `..`, so that a doubled separator or a `..` segment cannot hide the home
 * directory from the home patterns. A Windows path keeps its first separator style.
 */
export function normalizePath(p: string): string {
  const win = /^[A-Za-z]:[\\/]/.test(p);
  const sep = win ? p[2] : "/";
  const head = win ? p.slice(0, 2) : p.startsWith("~") ? "~" : "";
  const rest = win ? p.slice(3) : head ? p.slice(1) : p.slice(1);
  const out: string[] = [];
  for (const part of rest.split(win ? /[\\/]+/ : /\/+/)) {
    if (part === "" || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return `${head}${sep}${out.join(sep)}`;
}

/** Apply the `paths` option to one path value. */
export function shapePath(
  p: string | null | undefined,
  mode: Options["paths"],
): string | null {
  if (p === null || p === undefined) return null;
  if (mode === "full") return p;
  // omit drops every value of a path field, relative paths included.
  if (mode === "omit") return null;
  if (!isFilePath(p)) return p;
  p = normalizePath(p);
  for (const re of HOME_PATTERNS) {
    if (re.test(p)) return p.replace(re, "~");
  }
  return p;
}

/** sourcePath is a file path for a config source and a URL or name for a registry. */
function shapeSource(
  p: string | null | undefined,
  mode: Options["paths"],
): string | null {
  if (p === null || p === undefined) return null;
  // mise reports the config file that asked for the tool here, so omit
  // drops it like every other path field.
  if (mode === "omit") return null;
  return shapePath(p, mode);
}

/**
 * Apply the paths option to a record name. Config record names embed the
 * config path, and an invalid record's name is unvetted, so unless paths=full
 * they keep only the trailing digest.
 */
export function shapeName(
  name: string,
  specName: string,
  mode: Options["paths"],
  vetted: boolean,
): string {
  if (mode === "full" || (vetted && specName !== "config")) return name;
  const digest = /-([0-9a-f]{16,})$/.exec(name)?.[1];
  return digest ? `${safe(specName)}-…-${digest}` : "<withheld>";
}

/**
 * The error codes `@jpisgeek/mise` writes: its RemoteErrorCode values plus
 * the two it sets directly. Anything else is withheld.
 */
export const ERROR_CODES = new Set([
  "binary-missing",
  "transport-missing",
  "permission-denied",
  "host-key-unknown",
  "connection-failed",
  "config-error",
  "timed-out",
  "nonzero-exit",
  "unclassified",
  "unparseable-output",
  "partially-measured",
]);
const code = (v: string | null): string | null =>
  v === null ? null : ERROR_CODES.has(v) ? v : "<withheld>";
const FAILURE_KINDS = new Set(["notfound", "failed", "unparseable"]);
const SUBCOMMANDS = new Set(["config", "outdated", "trust", "version"]);
const TRANSPORTS = new Set(["local", "ssh"]);

// Input schemas are strict copies of the model's own resource schemas. A
// stored record that does not match, or that is missing a field, is invalid:
// no field is filled with a default that could read as healthy. The one
// default is the model's own: a row without a stale marker is stale.
const DriftIn = z.enum(DRIFT_ORDER);

const NodeIn = z.strictObject({
  name: z.string(),
  measured: z.boolean(),
  degraded: z.boolean(),
  failedSubcommands: z.array(z.string()),
  droppedEntries: z.number().int().nullable(),
  failureKind: z.string().nullable(),
  transport: z.string(),
  error: z.string().nullable(),
  errorDetail: z.string().nullable(),
  miseVersion: z.string().nullable(),
  dir: z.string().nullable(),
  configCount: z.number().int().nullable(),
  toolCount: z.number().int().nullable(),
  drift: z.array(DriftIn),
});

const ToolIn = z.strictObject({
  node: z.string(),
  stale: z.boolean().default(true),
  tool: z.string(),
  requestedVersion: z.string().nullable(),
  resolvedVersion: z.string().nullable(),
  installPath: z.string().nullable(),
  sourceType: z.string().nullable(),
  sourcePath: z.string().nullable(),
  installed: z.boolean(),
  active: z.boolean(),
  outdated: z.boolean().nullable(),
  latestVersion: z.string().nullable(),
  drift: z.array(DriftIn),
});

const ConfigIn = z.strictObject({
  node: z.string(),
  stale: z.boolean().default(true),
  degraded: z.boolean(),
  path: z.string(),
  trusted: z.boolean().nullable(),
  toolsDeclared: z.array(z.string()),
  toolsInEffect: z.array(z.string()),
  toolsNotInEffect: z.array(z.string()),
});

/**
 * Screen every string in stored content the way the model screens what it
 * writes: no control characters, and nothing credential-shaped (the model's
 * own safeRemoteString). A record with any value that fails is invalid and
 * is never quoted.
 */
export function screened(content: unknown): boolean {
  if (typeof content === "string") {
    return !UNSAFE_TEXT_RE.test(content) && safeRemoteString(content) !== null;
  }
  if (Array.isArray(content)) return content.every(screened);
  if (content && typeof content === "object") {
    return Object.entries(content).every(([k, v]) =>
      screened(k) && screened(v)
    );
  }
  return true;
}

const SummaryIn = Summary.omit({ record: true }).strict();

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function rank(d: string): number {
  const i = (DRIFT_ORDER as readonly string[]).indexOf(d);
  return i === -1 ? DRIFT_ORDER.length : i;
}

function worstOf(drift: string[]): string {
  return [...drift].sort((a, b) => rank(a) - rank(b))[0] ?? "";
}

function distinct(values: (string | null)[]): string[] {
  return [...new Set(values.filter((v): v is string => v !== null))].sort(
    byText,
  );
}

/** Join stored records into the report output. Pure: no I/O, no clock. */
export function buildToolchain(
  records: StoredRecord[],
  options: Options,
  run: RunFacts,
  warnings: string[] = [],
): Output {
  const out: Output = {
    schema: REPORT_NAME,
    schemaVersion: SCHEMA_VERSION,
    generatedAt: run.generatedAt,
    applicable: run.modelType === "@jpisgeek/mise",
    source: {
      modelType: run.modelType,
      modelName: run.modelName,
      methodName: run.methodName,
      executionStatus: run.executionStatus,
    },
    options: { ...options, sections: options.sections.split(",") },
    warnings: [...warnings],
    completeness: {
      hosts: 0,
      hostsMeasured: 0,
      hostsUnmeasured: 0,
      hostsDegraded: 0,
      staleRows: 0,
      invalidRecords: 0,
      orphanRows: 0,
      missingHosts: 0,
      missingRows: 0,
      recordsStored: run.recordsStored ?? records.length,
      truncated: (run.recordsStored ?? records.length) > records.length,
      complete: false,
    },
    summary: null,
    newestRecordAt: null,
    hosts: [],
    tools: [],
    configs: [],
    matrix: [],
    drift: [],
    invalidRecords: [],
  };
  if (!out.applicable) {
    out.warnings.push(
      "This report reads @jpisgeek/mise records; the model is another type.",
    );
    return out;
  }
  if (run.executionStatus === "failed") {
    out.warnings.push(
      "The method failed. Rows come from earlier runs; read their record times.",
    );
  }

  // Record times come from datastore metadata, not record content, so every
  // record read counts, screened out or not. Only ISO 8601 passes, and times
  // compare as instants: text order is wrong for mixed fractional precision.
  const isoTime = (v: unknown): string | null =>
    typeof v === "string" && z.iso.datetime().safeParse(v).success ? v : null;
  let newestMs = -Infinity;
  for (const r of records) {
    const t = isoTime(r.createdAt);
    const ms = t === null ? NaN : Date.parse(t);
    if (Number.isFinite(ms) && ms > newestMs) {
      newestMs = ms;
      out.newestRecordAt = new Date(ms).toISOString();
    }
  }

  // Screen before anything reads a record content: an unscreened record is
  // invalid and only its (shortened) name is reported.
  const usable: StoredRecord[] = [];
  for (const r of records) {
    if (screened(r.content) && screened(r.dataName)) usable.push(r);
    else {
      out.invalidRecords.push({
        dataName: shapeName(r.dataName, r.specName, options.paths, false),
        version: r.version,
        specName: safe(r.specName),
      });
    }
  }

  const keepStale = options.stale === "include";
  let staleRows = 0;
  // Fresh rows per host, counted before the stale option filters anything,
  // to compare with the counts on each host's node record.
  const freshTools = new Map<string, number>();
  const freshConfigs = new Map<string, number>();
  const bump = (m: Map<string, number>, k: string) =>
    m.set(k, (m.get(k) ?? 0) + 1);
  // A host's latest sweep, from its node record's sweptAt tag. A tool or
  // config row tagged with an older sweep was not rewritten when the host was
  // last swept (a targeted run deletes nothing), so it is not current.
  const hostSwept = new Map<string, string>();
  const hostNames = new Set<string>();
  for (const r of usable) {
    if (r.specName !== "node") continue;
    const p = NodeIn.safeParse(r.content);
    if (!p.success) continue;
    hostNames.add(p.data.name);
    if (r.tags?.sweptAt) hostSwept.set(p.data.name, r.tags.sweptAt);
  }
  // A row is not current when its host has no stored record (an orphan) or
  // when its host was swept later without rewriting it.
  let orphanRows = 0;
  const supersededRow = (r: StoredRecord, node: string, stale: boolean) => {
    if (!hostNames.has(node)) {
      orphanRows++;
      return !stale;
    }
    const host = hostSwept.get(node), row = r.tags?.sweptAt;
    return !stale && host !== undefined && row !== undefined && row !== host;
  };
  for (const r of usable) {
    const record = {
      dataName: shapeName(r.dataName, r.specName, options.paths, true),
      version: r.version,
      createdAt: isoTime(r.createdAt),
    };
    const invalid = () =>
      out.invalidRecords.push({
        dataName: shapeName(r.dataName, r.specName, options.paths, false),
        version: r.version,
        specName: r.specName,
      });
    if (r.specName === "node") {
      const p = NodeIn.safeParse(r.content);
      if (!p.success) {
        invalid();
        continue;
      }
      const n = p.data;
      out.hosts.push({
        name: n.name,
        measured: n.measured,
        degraded: n.degraded,
        failedSubcommands: n.failedSubcommands.map((x) =>
          SUBCOMMANDS.has(x) ? x : "<withheld>"
        ),
        droppedEntries: n.droppedEntries,
        failureKind: n.failureKind === null || FAILURE_KINDS.has(n.failureKind)
          ? n.failureKind
          : "<withheld>",
        transport: TRANSPORTS.has(n.transport) ? n.transport : "<withheld>",
        error: code(n.error),
        errorDetail: options.errorDetail === "show" ? n.errorDetail : null,
        miseVersion: n.miseVersion,
        dir: shapePath(n.dir, options.paths),
        configCount: n.configCount,
        toolCount: n.toolCount,
        drift: n.drift,
        record,
      });
    } else if (r.specName === "tool") {
      const p = ToolIn.safeParse(r.content);
      if (!p.success) {
        invalid();
        continue;
      }
      const t = p.data;
      const superseded = supersededRow(r, t.node, t.stale);
      if (t.stale || superseded) staleRows++;
      else bump(freshTools, t.node);
      if ((t.stale || superseded) && !keepStale) continue;
      out.tools.push({
        node: t.node,
        tool: t.tool,
        stale: t.stale,
        superseded,
        requestedVersion: t.requestedVersion,
        resolvedVersion: t.resolvedVersion,
        installPath: shapePath(t.installPath, options.paths),
        sourceType: t.sourceType,
        sourcePath: shapeSource(t.sourcePath, options.paths),
        installed: t.installed,
        active: t.active,
        outdated: t.outdated,
        latestVersion: t.latestVersion,
        drift: t.drift,
        record,
      });
    } else if (r.specName === "config") {
      const p = ConfigIn.safeParse(r.content);
      if (!p.success) {
        invalid();
        continue;
      }
      const c = p.data;
      const superseded = supersededRow(r, c.node, c.stale);
      if (c.stale || superseded) staleRows++;
      else bump(freshConfigs, c.node);
      if ((c.stale || superseded) && !keepStale) continue;
      out.configs.push({
        node: c.node,
        stale: c.stale,
        superseded,
        degraded: c.degraded,
        path: shapePath(c.path, options.paths),
        trusted: c.trusted,
        toolsDeclared: c.toolsDeclared,
        toolsInEffect: c.toolsInEffect,
        toolsNotInEffect: c.toolsNotInEffect,
        record,
      });
    } else if (r.specName === "summary") {
      const p = SummaryIn.safeParse(r.content);
      if (!p.success) {
        invalid();
        continue;
      }
      out.summary = { ...p.data, record };
    }
  }

  out.hosts.sort((a, b) => byText(a.name, b.name));
  out.tools.sort((a, b) => byText(a.tool, b.tool) || byText(a.node, b.node));
  out.configs.sort((a, b) =>
    byText(a.node, b.node) || byText(a.path ?? "", b.path ?? "")
  );
  out.invalidRecords.sort((a, b) => byText(a.dataName, b.dataName));

  // Version matrix: one row per tool, one cell per host.
  const byTool = new Map<string, typeof out.tools>();
  for (const t of out.tools) {
    byTool.set(t.tool, [...(byTool.get(t.tool) ?? []), t]);
  }
  for (const [tool, rows] of [...byTool].sort((a, b) => byText(a[0], b[0]))) {
    const fresh = rows.filter((r) => !r.stale && !r.superseded);
    const resolvedVersions = distinct(fresh.map((r) => r.resolvedVersion));
    out.matrix.push({
      tool,
      hosts: rows.map((r) => ({
        node: r.node,
        requestedVersion: r.requestedVersion,
        resolvedVersion: r.resolvedVersion,
        installed: r.installed,
        active: r.active,
        outdated: r.outdated,
        latestVersion: r.latestVersion,
        stale: r.stale || r.superseded,
      })),
      resolvedVersions,
      requestedVersions: distinct(fresh.map((r) => r.requestedVersion)),
      latestVersions: distinct(fresh.map((r) => r.latestVersion)),
      skew: resolvedVersions.length > 1,
      hostsOutdated: fresh.filter((r) => r.outdated === true).length,
      hostsOutdatedUnknown: fresh.filter((r) => r.outdated === null).length,
    });
  }

  // Drift worklist: host-level items, then tool rows with drift.
  for (const h of out.hosts) {
    if (!h.measured) {
      out.drift.push({
        node: h.name,
        tool: null,
        drift: h.drift.length ? h.drift : ["unmeasured"],
        worst: "unmeasured",
        stale: false,
        resolvedVersion: null,
        latestVersion: null,
        config: null,
      });
    }
  }
  for (const t of out.tools) {
    if (t.drift.length === 0) continue;
    out.drift.push({
      node: t.node,
      tool: t.tool,
      drift: t.drift,
      worst: worstOf(t.drift),
      stale: t.stale || t.superseded,
      resolvedVersion: t.resolvedVersion,
      latestVersion: t.latestVersion,
      config: null,
    });
  }
  // Config drift: a declared tool that never took effect has no tool row,
  // so it is listed from the config record, once per host and tool.
  // Current configs first, so a historical path never hides a current one.
  const byCurrency = [...out.configs].sort((a, b) =>
    Number(a.stale || a.superseded) - Number(b.stale || b.superseded)
  );
  for (const cf of byCurrency) {
    for (const tool of cf.toolsNotInEffect) {
      const dup = out.drift.some((d) =>
        d.node === cf.node && d.tool === tool && d.drift.includes("notineffect")
      );
      if (dup) continue;
      out.drift.push({
        node: cf.node,
        tool,
        drift: ["notineffect"],
        worst: "notineffect",
        stale: cf.stale || cf.superseded,
        resolvedVersion: null,
        latestVersion: null,
        config: cf.path,
      });
    }
  }
  out.drift.sort((a, b) =>
    rank(a.worst) - rank(b.worst) || Number(a.stale) - Number(b.stale) ||
    byText(a.node, b.node) || byText(a.tool ?? "", b.tool ?? "")
  );

  const c = out.completeness;
  c.hosts = out.hosts.length;
  c.hostsMeasured = out.hosts.filter((h) => h.measured).length;
  c.hostsUnmeasured = c.hosts - c.hostsMeasured;
  c.hostsDegraded = out.hosts.filter((h) => h.measured && h.degraded).length;
  c.staleRows = staleRows;
  c.invalidRecords = out.invalidRecords.length;
  c.missingRows = out.hosts.filter((h) => h.measured && !h.degraded).reduce(
    (sum, h) =>
      sum + Math.max(0, (h.toolCount ?? 0) - (freshTools.get(h.name) ?? 0)) +
      Math.max(0, (h.configCount ?? 0) - (freshConfigs.get(h.name) ?? 0)),
    0,
  );
  c.orphanRows = orphanRows;
  c.missingHosts = Math.max(0, (out.summary?.nodes ?? 0) - c.hosts);
  c.complete = c.hosts > 0 && c.hostsUnmeasured === 0 &&
    c.orphanRows === 0 && c.missingHosts === 0 &&
    c.hostsDegraded === 0 && staleRows === 0 && c.invalidRecords === 0 &&
    c.missingRows === 0 && !c.truncated;

  if (c.hosts === 0) {
    out.warnings.push("No host records are stored. Run discover first.");
  }
  if (!out.summary) {
    out.warnings.push(
      "No fleet summary is stored. A full discover run writes one.",
    );
  }
  if (c.hostsUnmeasured) {
    out.warnings.push(
      `${c.hostsUnmeasured} host(s) did not answer. Their counts are unknown, not zero.`,
    );
  }
  if (c.hostsDegraded) {
    out.warnings.push(
      `${c.hostsDegraded} host(s) answered in part. Drift counts are a floor.`,
    );
  }
  if (staleRows) {
    out.warnings.push(
      `${staleRows} row(s) are stale or superseded: historical values, not current readings.`,
    );
  }
  if (c.orphanRows) {
    out.warnings.push(
      `${c.orphanRows} row(s) belong to a host with no stored host record.`,
    );
  }
  if (c.missingHosts) {
    out.warnings.push(
      `The fleet summary counts ${c.missingHosts} more host(s) than are stored.`,
    );
  }
  if (c.missingRows) {
    out.warnings.push(
      `${c.missingRows} tool or config row(s) that host records count are not stored as current rows.`,
    );
  }
  if (c.truncated) {
    out.warnings.push(
      `${c.recordsStored} records are stored; the report read ${records.length}. The output is incomplete.`,
    );
  }
  if (c.invalidRecords) {
    out.warnings.push(
      `${c.invalidRecords} stored record(s) did not parse and are left out.`,
    );
  }
  return out;
}

/** Escape a value for a markdown table cell. */
export function cell(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (Array.isArray(v)) return v.length ? v.map(cell).join(", ") : "—";
  return String(v).replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(
    /[\r\n]+/g,
    " ",
  ).replace(/</g, "&lt;").replace(/[`\[\]]/g, (m) => `\\${m}`);
}

function table(
  header: string[],
  rows: unknown[][],
  maxRows: number,
): string {
  if (rows.length === 0) return "_none_\n";
  const shown = rows.slice(0, maxRows);
  const line = (r: unknown[]) => `| ${r.map(cell).join(" | ")} |`;
  const lines = [
    `| ${header.map(cell).join(" | ")} |`,
    `| ${header.map(() => "---").join(" | ")} |`,
    ...shown.map(line),
  ];
  if (rows.length > shown.length) {
    lines.push(
      "",
      `_${rows.length - shown.length} more row(s) in the JSON output._`,
    );
  }
  return lines.join("\n") + "\n";
}

const yesNo = (b: boolean | null) => b === null ? "unknown" : b ? "yes" : "no";

/** Render the output as markdown. */
export function renderToolchain(out: Output): string {
  const s = new Set(out.options.sections);
  const max = out.options.maxRows;
  const c = out.completeness;
  const parts: string[] = [`# mise toolchain\n`];
  parts.push(
    `Generated ${out.generatedAt}` +
      (out.source.modelName ? ` for \`${cell(out.source.modelName)}\`` : "") +
      (out.source.methodName
        ? ` after \`${cell(out.source.methodName)}\` (${
          cell(out.source.executionStatus)
        })`
        : "") +
      ".\n",
  );
  if (out.warnings.length) {
    parts.push(out.warnings.map((w) => `> ${cell(w)}`).join("\n>\n") + "\n");
  }
  if (!out.applicable) return parts.join("\n");

  const sum = out.summary;
  parts.push(`## Sweep\n`);
  parts.push(table(["fact", "value"], [
    ["complete", yesNo(c.complete)],
    ["hosts", c.hosts],
    ["hosts measured", c.hostsMeasured],
    ["hosts unmeasured", c.hostsUnmeasured],
    ["hosts degraded", c.hostsDegraded],
    ["stale rows", c.staleRows],
    ["invalid records", c.invalidRecords],
    ["summary swept at", sum?.sweptAt ?? null],
    ["newest record at", out.newestRecordAt],
    ["tools (summary)", sum?.tools ?? null],
    ["not installed (summary)", sum?.notinstalled ?? null],
    ["not active (summary)", sum?.notactive ?? null],
    ["configs not in effect (summary)", sum?.configsNotInEffect ?? null],
    ["outdated (summary)", sum?.outdated ?? null],
    ["expected (summary)", sum?.expected ?? null],
  ], 100));

  if (s.has("hosts")) {
    parts.push(`## Hosts\n`);
    parts.push(table(
      [
        "host",
        "measured",
        "degraded",
        "mise",
        "transport",
        "tools",
        "configs",
        "failed",
        "error",
        "dir",
        "recorded",
      ],
      out.hosts.map((h) => [
        h.name,
        yesNo(h.measured),
        yesNo(h.degraded),
        h.miseVersion,
        h.transport,
        h.toolCount,
        h.configCount,
        h.failedSubcommands,
        h.failureKind ? `${h.failureKind}: ${h.error ?? ""}` : h.error,
        h.dir,
        h.record.createdAt,
      ]),
      max,
    ));
  }
  if (s.has("matrix")) {
    parts.push(`## Version matrix\n`);
    const hosts = out.hosts.map((h) => h.name);
    parts.push(table(
      ["tool", "skew", ...hosts, "latest"],
      out.matrix.map((m) => [
        m.tool,
        m.skew ? "yes" : "no",
        ...hosts.map((h) => {
          const cellv = m.hosts.find((x) => x.node === h);
          if (!cellv) return null;
          let v = cellv.resolvedVersion ?? "?";
          if (!cellv.installed) v += " (not installed)";
          else if (!cellv.active) v += " (not active)";
          if (cellv.outdated) v += " ↑";
          if (cellv.stale) v += " (stale)";
          return v;
        }),
        m.latestVersions,
      ]),
      max,
    ));
    parts.push("↑ = behind the latest version.\n");
  }
  if (s.has("drift")) {
    parts.push(`## Drift worklist\n`);
    parts.push(table(
      ["worst", "host", "tool", "drift", "resolved", "latest", "stale"],
      out.drift.map((d) => [
        d.worst,
        d.node,
        d.tool,
        d.drift,
        d.resolvedVersion,
        d.latestVersion,
        yesNo(d.stale),
      ]),
      max,
    ));
  }
  if (s.has("configs")) {
    parts.push(`## Configs\n`);
    parts.push(table(
      ["host", "path", "trusted", "declared", "not in effect", "stale"],
      out.configs.map((cf) => [
        cf.node,
        cf.path,
        yesNo(cf.trusted),
        cf.toolsDeclared,
        cf.toolsNotInEffect,
        yesNo(cf.stale || cf.superseded),
      ]),
      max,
    ));
  }
  if (s.has("stale")) {
    parts.push(`## Stale rows\n`);
    const hostNames = new Set(out.hosts.map((h) => h.name));
    const stale = [
      ...out.tools.filter((t) => t.stale || t.superseded).map((t) => [
        "tool",
        t.node,
        t.tool,
        t.stale ? "stale" : hostNames.has(t.node) ? "superseded" : "orphan",
        t.record.createdAt,
      ]),
      ...out.configs.filter((cf) => cf.stale || cf.superseded).map((cf) => [
        "config",
        cf.node,
        cf.path,
        cf.stale ? "stale" : hostNames.has(cf.node) ? "superseded" : "orphan",
        cf.record.createdAt,
      ]),
    ];
    parts.push(table(["kind", "host", "item", "why", "recorded"], stale, max));
  }
  return parts.join("\n");
}

/** The parts of the swamp report context this report reads. */
export interface ToolchainContext {
  /** The model type of the instance. */
  modelType: unknown;
  /** The model instance id. */
  modelId: string;
  /** The definition the method ran on. */
  definition?: { name?: string; tags?: Record<string, string> };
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
        createdAt?: string | Date;
        lifecycle?: string;
        tags?: Record<string, string>;
      }>
    >;
    getContent(
      type: unknown,
      modelId: string,
      dataName: string,
      version?: number,
    ): Promise<Uint8Array | null>;
  };
}

/** The most records one run reads. Beyond this the report stops reading and marks the output truncated. */
export const MAX_RECORDS = 20000;

const SPECS = new Set(["node", "tool", "config", "summary"]);

/** Read every active resource record of the instance. */
export async function loadRecords(
  ctx: ToolchainContext,
): Promise<{ records: StoredRecord[]; stored: number }> {
  const all = await ctx.dataRepository.findAllForModel(
    ctx.modelType,
    ctx.modelId,
  );
  const wanted = all.filter((d) =>
    (d.lifecycle ?? "active") === "active" &&
    d.tags?.type === "resource" && SPECS.has(d.tags?.specName ?? "")
  );
  const out: StoredRecord[] = [];
  const decoder = new TextDecoder();
  for (const d of wanted.slice(0, MAX_RECORDS)) {
    ctx.signal?.throwIfAborted();
    const bytes = await ctx.dataRepository.getContent(
      ctx.modelType,
      ctx.modelId,
      d.name,
      d.version,
    );
    let content: unknown = undefined;
    if (bytes) {
      try {
        content = JSON.parse(decoder.decode(bytes));
      } catch { /* left undefined: reported as invalid */ }
    }
    const created = d.createdAt instanceof Date
      ? d.createdAt.toISOString()
      : d.createdAt ?? null;
    out.push({
      specName: d.tags!.specName!,
      dataName: d.name,
      version: d.version,
      createdAt: created,
      content,
      tags: d.tags,
    });
  }
  return { records: out, stored: wanted.length };
}

/** The `@jpisgeek/mise/toolchain` report. */
export const report = {
  name: REPORT_NAME,
  description:
    "Fleet view of stored mise records: hosts, a tool-by-host version matrix with skew, a drift worklist, configs not in effect and stale rows. Options: definition tags mise.report.*. The output is infrastructure inventory. Paths are home-masked by default; mise.report.paths: omit removes paths only.",
  scope: "model" as const,
  labels: ["toolchain", "drift", "mise"],
  execute: async (
    ctx: ToolchainContext,
  ): Promise<{ markdown: string; json: Output }> => {
    const { options, warnings } = parseOptions(ctx.definition?.tags);
    const modelType = String(ctx.modelType);
    const { records, stored } = modelType === "@jpisgeek/mise"
      ? await loadRecords(ctx)
      : { records: [], stored: 0 };
    const json = buildToolchain(records, options, {
      modelType,
      modelName: ctx.definition?.name ?? null,
      methodName: ctx.methodName ?? null,
      executionStatus: ctx.executionStatus ?? null,
      generatedAt: new Date().toISOString(),
      recordsStored: stored,
    }, warnings);
    return { markdown: renderToolchain(json), json };
  },
};
