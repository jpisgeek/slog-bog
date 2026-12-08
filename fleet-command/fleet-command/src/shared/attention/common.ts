// Helpers for the per-domain rule tables. Record content arrives untyped, so
// every rule reads it through these narrowing helpers and never trusts shape.
import { applyFreshness, type Item } from "../attention.ts";
import { recordId } from "../ids.ts";
import { buildPath } from "../routes.ts";

export type Obj = Record<string, unknown>;

export const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
export const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
export const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
export const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** The longest name or facet safeId takes; the producers cap their names at 160. */
export const MAX_ID_NAME = 160;

/**
 * One id part, encoded so that distinct inputs always give distinct parts:
 * "%" and each whitespace character become "%" and four hex digits, and the
 * empty string becomes a lone "%" (no encoded string ends in a bare "%").
 * Nothing is cut short: a part over MAX_ID_NAME is refused, not truncated.
 */
export function idPart(s: string): string {
  if (s.length > MAX_ID_NAME) throw new RangeError(`id part over ${MAX_ID_NAME} characters`);
  if (s === "") return "%";
  return s.replace(/[%\s]/g, (c) => "%" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/**
 * recordId over idPart: whitespace and empty parts are safe and distinct
 * inputs never share an id. A null name is the empty name. Callers validate
 * names first, so an over-length name throws instead of colliding.
 */
export function safeId(source: string, name: string | null, facet?: string | null): string {
  return recordId(source, idPart(name ?? ""), facet == null ? undefined : idPart(facet));
}

export const HOUR = 3_600_000;

/**
 * What a failed read says. Raw error text can carry URLs, ids or other
 * diagnostics, so it is never shown: only a fixed sentence, plus the error
 * code when the platform gives a bare code (lowercase letters and "_").
 */
const ERROR_CODE = /^[a-z][a-z_]{0,63}$/;
export const readErrorText = (e: unknown): string => {
  const raw = e instanceof Error ? e.message : typeof e === "string" ? e.trim() : "";
  return ERROR_CODE.test(raw) ? `The read failed (${raw}).` : "The read failed.";
};

/** Freshness for every item (R2). */
export function finish(items: Item[], maxAgeMs: number, now: number): Item[] {
  return items.map((i) => applyFreshness(i, maxAgeMs, now));
}

export const NO_RECORDS = "No matching records";

/**
 * An empty read (R2): stale, never green. It says "No matching records", not
 * "not installed": an empty result does not prove the producer is absent.
 */
export function noRecords(module: Item["module"], type: string, spec: string, path: string): Item {
  return {
    id: safeId("empty", type.replace(/^@/, "").replace(/\//g, "."), spec),
    module,
    level: "stale",
    title: NO_RECORDS,
    evidence: `No ${spec} records of type ${type} are readable here.`,
    observedAt: null,
    path,
  };
}

/** A read that failed is its own stale item: an error never looks healthy (R2). */
export function failed(module: Item["module"], type: string, spec: string, r: { error: unknown }): Item[] {
  if (!r.error) return [];
  return [{
    id: safeId("read-error", type.replace(/^@/, "").replace(/\//g, "."), spec),
    module,
    level: "stale",
    title: `Couldn't read ${type} ${spec}`,
    evidence: readErrorText(r.error),
    observedAt: null,
    path: buildPath(module),
  }];
}
