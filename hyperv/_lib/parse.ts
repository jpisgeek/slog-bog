/**
 * Parsing of host replies shared by every Hyper-V type: one JSON
 * envelope, closed schemas, dates, VM states and identity checks.
 */
import { z } from "npm:zod@4";
import { frameParts } from "./text.ts";

/** Parse JSON that may be a single object, an array, or empty. */
export function asArray(raw: string): Record<string, unknown>[] {
  if (!raw) return [];
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    // Deliberately no sample of `raw`. Malformed stdout is still remote
    // output and can carry the same infrastructure detail stderr does; the
    // byte count is enough to tell "empty" from "something came back wrong".
    throw new Error(
      `expected JSON from PowerShell, got ${raw.length} byte(s) that did not parse`,
    );
  }
  if (v === null) return [];
  // Narrowed, not asserted. A cast here would let a JSON array of numbers or
  // strings through as if it were a list of records, and every field read
  // downstream would then be undefined rather than an error.
  const rows = Array.isArray(v) ? v : [v];
  return rows.map((row, i) => {
    if (typeof row !== "object" || row === null || Array.isArray(row)) {
      throw new Error(
        `expected a JSON object at position ${i}, got ${
          row === null ? "null" : Array.isArray(row) ? "an array" : typeof row
        }`,
      );
    }
    return row as Record<string, unknown>;
  });
}

/**
 * The states Hyper-V reports. Remote strings are interpolated into logs and
 * errors, so the set they can come from is closed rather than "whatever the
 * host said" -- an unrecognised value is rendered as a fixed token instead of
 * echoed. This governs messages, tags and the state that discover stores.
 */
export const KNOWN_VM_STATES = new Set([
  "Other",
  "Running",
  "Off",
  "Stopping",
  "Saved",
  "Paused",
  "Starting",
  "Reset",
  "Saving",
  "Pausing",
  "Resuming",
  "FastSaved",
  "FastSaving",
  "ForceShutdown",
  "ForceReboot",
  "Hibernated",
  "ComponentServicing",
  "RunningCritical",
  "OffCritical",
  "StoppingCritical",
  "SavedCritical",
  "PausedCritical",
  "StartingCritical",
  "ResetCritical",
  "SavingCritical",
  "PausingCritical",
  "ResumingCritical",
  "FastSavedCritical",
  "FastSavingCritical",
]);

/** Render a state for a human without letting the host choose the text. */
export function safeState(v: string | null): string {
  if (v === null) return "absent";
  return KNOWN_VM_STATES.has(v) ? v : "unrecognised-state";
}

/**
 * ISO-8601 as PowerShell emits it, anchored so a prefix cannot pass -- and
 * with the zone REQUIRED.
 *
 * It was optional, and `new Date("2026-01-01T23:30:00")` parses a zone-less
 * string as the executing process's LOCAL time. The stored `createdAt` then
 * silently depended on where the sweep happened to run and whether it was
 * daylight saving, while reading like authoritative UTC to anyone looking at
 * the datastore. A five-hour shift that rolls the calendar day is not a
 * rounding difference.
 */
export const ISO_DATE =
  /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/;

/**
 * True only for an ISO_DATE string that names a real instant: month 1-12, a
 * day that exists in that month, hour 0-23, minute and second 0-59, and a
 * zone offset of at most 14:00. The regex alone accepts 2026-13-45T99:99:99Z.
 */
export function isRealInstant(v: string): boolean {
  const m =
    /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):?(\d{2}))$/
      .exec(v);
  if (!m) return false;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  const days = new Date(Date.UTC(y, mo, 0)).getUTCDate();
  if (mo < 1 || mo > 12 || d < 1 || d > days) return false;
  if (h > 23 || mi > 59 || s > 59) return false;
  if (m[7] !== undefined) {
    const oh = Number(m[7]);
    const om = Number(m[8]);
    if (om > 59 || oh > 14 || (oh === 14 && om > 0)) return false;
  }
  return Number.isFinite(Date.parse(v.replace(" ", "T")));
}

/** A host or caller date: ISO-8601 with a zone, and a real instant. */
export const RealInstant = z.string().regex(ISO_DATE).refine(isRealInstant, {
  message: "not a real date and time",
});

/**
 * Take the single top-level object a call is supposed to return.
 *
 * `asArray(raw)[0]` accepted an array of any length and silently used the
 * first element, so a response carrying extra objects -- a stray Write-Output,
 * a cmdlet that emitted more than intended -- was treated as valid and the
 * remainder discarded unseen. One envelope means one.
 */
export function oneEnvelope(
  raw: string,
  what: string,
): Record<string, unknown> {
  const rows = asArray(raw);
  if (rows.length !== 1) {
    throw new Error(
      `${what}: expected exactly one top-level object from the host, got ${rows.length}`,
    );
  }
  return rows[0];
}

/**
 * Parse one PowerShell row, and fail with the field path rather than the
 * value. A zod message would otherwise quote the offending input straight
 * into an error that gets written to a resource and a log.
 */
export function parseRow<T>(
  schema: z.ZodType<T>,
  row: unknown,
  what: string,
): T {
  const r = schema.safeParse(row);
  if (r.success) return r.data;
  const where = r.error.issues
    .map((i) => `${i.path.join(".") || "<root>"}: ${i.code}`)
    .join("; ");
  throw new Error(
    `${what} from the host did not match the expected shape (${where})`,
  );
}

/**
 * Narrow an unknown to a finite number, or null. PowerShell's JSON puts
 * nulls, strings, and occasionally NaN where a count belongs, and every one of
 * those coerces to something plausible if you let it. Null here means "not
 * measured", which the schemas distinguish from zero.
 */
export function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

/**
 * Refuse, before any write, when two objects of one kind have the same
 * identity (the exact parts their resource ID is built from). Hyper-V allows
 * two VMs, switches or checkpoints with one name; both would get one ID, and
 * the second write would silently replace the first. The error gives the
 * kind and counts only: names are host data.
 */
export function assertUniqueIdentities(kind: string, ids: string[][]): void {
  const seen = new Map<string, number>();
  for (const id of ids) {
    const k = frameParts(id);
    seen.set(k, (seen.get(k) ?? 0) + 1);
  }
  const shared = [...seen.values()].filter((n) => n > 1);
  if (shared.length) {
    const objects = shared.reduce((a, b) => a + b, 0);
    throw new Error(
      `${objects} ${kind}(s) share a name with another ${kind} ` +
        `(${shared.length} name(s) used more than once), so they would get ` +
        `one record. Nothing was written. Rename one of each so every ` +
        `${kind} has its own name.`,
    );
  }
}

/** PowerShell serialises DateTime as /Date(epochMillis)/. Nothing else does. */
export function dotNetDate(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const m = /^\/Date\((-?\d+)\)\/$/.exec(v);
  if (m) {
    const n = Number(m[1]);
    if (!Number.isFinite(n)) return null;
    const d = new Date(n);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  // Already ISO-8601? Accept it. The schema now rejects anything that is
  // neither form before this is reached, so a null from here means the value
  // was structurally a date and still unrepresentable -- not that the host
  // sent something else entirely.
  if (isRealInstant(v)) {
    const d = new Date(v);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return null;
}
