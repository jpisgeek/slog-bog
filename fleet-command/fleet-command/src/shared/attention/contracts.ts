// Strict validators for the producer records the app reads. Each one checks
// every field the app uses against the producer's own contract and rejects
// the whole record on any missing field, wrong type or unknown enum value.
// There are no defaults: a rejected record is "unusable", never healthy and
// never a host.
//   fleet-status-monitoring `state`: fleet_contract.ts State, schema.ts Observation
//   host-health `summary`: host_health.ts SummarySchema

/** The checks a host-health record may carry. */
export const CHECKS = ["memory", "disk", "workspace"] as const;
export type Check = (typeof CHECKS)[number];

export type Unusable = { unusable: string };
export const isUnusable = (x: object): x is Unusable => "unusable" in x;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

/** A record's content as an object, from an object or a JSON string. */
export function asObject(content: unknown): Obj | null {
  if (typeof content === "string") {
    try {
      content = JSON.parse(content);
    } catch {
      return null;
    }
  }
  return isObj(content) ? content : null;
}

/** zod's z.iso.datetime() with no offset: UTC "Z" only, and a real date. */
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?Z$/;
export const isIsoUtc = (v: unknown): v is string => typeof v === "string" && ISO_UTC.test(v) && Number.isFinite(Date.parse(v));

/** The producers' Text: at most 160 UTF-16 units, no control characters. */
export const isText = (v: unknown): v is string =>
  typeof v === "string" && v.length <= 160 && ![...v].some((c) => {
    const n = c.charCodeAt(0);
    return n < 32 || (n >= 127 && n <= 159);
  });

const isInt = (v: unknown, min: number, max: number): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;
const oneOf = <T extends string>(v: unknown, values: readonly T[]): v is T =>
  typeof v === "string" && (values as readonly string[]).includes(v);

/** System ids as fleet-status-monitoring's Target allows them. */
export const SYSTEM_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
export const GROUPS = ["macos", "linux", "windows", "appliances"] as const;
export const KINDS = ["physical", "vm", "appliance", "unknown"] as const;
export const COLLECTORS = ["local", "ssh", "unconfigured"] as const;
export const STATES = ["observed", "unreachable", "access-required", "unsupported", "unavailable"] as const;
export const HEALTHS = ["healthy", "attention", "unknown", "stale", "unreachable", "access-required", "unsupported"] as const;

export interface FleetSystem {
  id: string;
  label: string;
  group: (typeof GROUPS)[number];
  kind: (typeof KINDS)[number];
  collector: (typeof COLLECTORS)[number];
  note: string;
  checkedAt: string;
  state: (typeof STATES)[number];
  reason: string;
  health: (typeof HEALTHS)[number];
  issues: string[];
}

export interface FleetState {
  generatedAt: string;
  maxAgeSeconds: number;
  totals: { configured: number; scanned: number; healthy: number; attention: number; gaps: number };
  systems: FleetSystem[];
}

function system(raw: unknown, n: number): FleetSystem | Unusable {
  const at = `System ${n + 1}`;
  if (!isObj(raw)) return { unusable: `${at} isn't an object.` };
  const s = raw;
  if (typeof s.id !== "string" || !SYSTEM_ID.test(s.id)) return { unusable: `${at} has a missing or malformed id.` };
  const bad = (field: string) => ({ unusable: `System ${s.id} has a missing or malformed ${field}.` });
  if (!isText(s.label) || !s.label) return bad("label");
  if (!oneOf(s.group, GROUPS)) return bad("group");
  if (!oneOf(s.kind, KINDS)) return bad("kind");
  if (!oneOf(s.collector, COLLECTORS)) return bad("collector");
  if (!isText(s.note)) return bad("note");
  if (!isIsoUtc(s.checkedAt)) return bad("checkedAt");
  if (!oneOf(s.state, STATES)) return bad("state");
  if (!isText(s.reason)) return bad("reason");
  if (!oneOf(s.health, HEALTHS)) return bad("health");
  if (!Array.isArray(s.issues) || s.issues.length > 16 || !s.issues.every(isText)) return bad("issues list");
  return {
    id: s.id, label: s.label, group: s.group, kind: s.kind, collector: s.collector, note: s.note,
    checkedAt: s.checkedAt, state: s.state, reason: s.reason, health: s.health, issues: [...s.issues] as string[],
  };
}

/** A fleet-status-monitoring `state` record, or why it is unusable. */
export function parseFleetState(content: unknown): FleetState | Unusable {
  const c = asObject(content);
  if (!c) return { unusable: "The record isn't a fleet status snapshot." };
  if (c.schemaVersion !== 1) return { unusable: "The record has an unknown schema version." };
  if (!isIsoUtc(c.generatedAt)) return { unusable: "The record has a missing or malformed generatedAt." };
  const policy = isObj(c.policy) ? c.policy : null;
  if (!policy || !isInt(policy.maxAgeSeconds, 60, 86400)) return { unusable: "The record has a missing or malformed policy." };
  const t = isObj(c.totals) ? c.totals : null;
  const keys = ["configured", "scanned", "healthy", "attention", "gaps"] as const;
  if (!t || !keys.every((k) => isInt(t[k], 0, 100))) return { unusable: "The record has missing or malformed totals." };
  if (!Array.isArray(c.systems) || c.systems.length < 1 || c.systems.length > 100) {
    return { unusable: "The record doesn't list between 1 and 100 systems." };
  }
  const systems: FleetSystem[] = [];
  const ids = new Set<string>();
  for (const [n, raw] of c.systems.entries()) {
    const s = system(raw, n);
    if (isUnusable(s)) return s;
    if (ids.has(s.id)) return { unusable: `The record lists system ${s.id} more than once.` };
    ids.add(s.id);
    systems.push(s);
  }
  return {
    generatedAt: c.generatedAt,
    maxAgeSeconds: policy.maxAgeSeconds as number,
    totals: Object.fromEntries(keys.map((k) => [k, t[k] as number])) as FleetState["totals"],
    systems,
  };
}

/** host-health host names: 1 to 160 characters, no control characters. */
export const isHostName = (v: unknown): v is string => isText(v) && v.length >= 1;
export const isCheck = (v: unknown): v is Check => oneOf(v, CHECKS);

export interface HealthSummary {
  checkedAt: string;
  host: string;
  check: Check;
  healthy: boolean;
  facts: Record<string, number | boolean>;
}

/** A host-health `summary` record, or why it is unusable. */
export function parseHealthSummary(content: unknown): HealthSummary | Unusable {
  const c = asObject(content);
  if (!c) return { unusable: "The record isn't a host-health summary." };
  if (!isIsoUtc(c.checkedAt)) return { unusable: "The record has a missing or malformed checkedAt." };
  if (!isHostName(c.host)) return { unusable: "The record has a missing or malformed host." };
  if (!isCheck(c.check)) return { unusable: "The record has a missing or unknown check." };
  if (typeof c.healthy !== "boolean") return { unusable: "The record doesn't say whether the check passed." };
  const facts = isObj(c.facts) ? c.facts : null;
  if (!facts || !Object.values(facts).every((v) => typeof v === "boolean" || (typeof v === "number" && Number.isFinite(v)))) {
    return { unusable: "The record has missing or malformed facts." };
  }
  return { checkedAt: c.checkedAt, host: c.host, check: c.check, healthy: c.healthy, facts: { ...facts } as HealthSummary["facts"] };
}
