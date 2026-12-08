// Shared attention rules (R1/R2). Each module turns its
// own records into Items; Command only ranks and routes them.
//
// Levels follow a small, specific scheme (PagerDuty severity guidance: few
// levels, each defined by what to do). Items describe symptoms first and carry
// the cause as evidence (Google SRE book ch. 6). Missing or old data is its own
// state and never reads as healthy (R2; Grafana's separate No Data state).
import type { ModuleId } from "./routes.ts";

export type Level =
  | "act" // something is broken or will be soon: act now
  | "stale" // evidence is missing or too old to trust: never green (R2)
  | "plan" // needs attention this week
  | "fyi" // changed, worth a look, no action; never ranks as needing you (R1)
  | "ok"; // evidence is fresh and healthy

export const LEVEL_ORDER: readonly Level[] = ["act", "stale", "plan", "fyi", "ok"];

export const LEVEL_LABEL: Record<Level, string> = {
  act: "Act now",
  stale: "No fresh data",
  plan: "Plan",
  fyi: "FYI",
  ok: "Healthy",
};

export interface Item {
  /** Stable record ID from shared/ids, shared with links and any future push. */
  id: string;
  module: ModuleId;
  level: Level;
  /** The symptom, in plain words: "example-host disk 94% full". */
  title: string;
  /** Evidence: the cause or the reading behind the title. */
  evidence: string;
  /** When the evidence was observed (ISO), or null when there is none. */
  observedAt: string | null;
  /** In-app path to the owning module's view of this item. */
  path: string;
  /** R1: the next action, if there is one ("Free space or grow the pool"). */
  action?: string;
}

/**
 * R2: a reading older than maxAgeMs, or with no time at all, cannot be "ok".
 * Act and plan are kept, because stale evidence of a problem is still a
 * problem, but their evidence line says the reading is old. FYI and stale
 * make no health claim and are left alone.
 */
export const OLD_NOTE = "This reading is older than its freshness limit.";
export function applyFreshness(item: Item, maxAgeMs: number, now = Date.now()): Item {
  if (item.level === "fyi" || item.level === "stale") return item;
  const t = item.observedAt ? Date.parse(item.observedAt) : NaN;
  const old = Number.isNaN(t) || now - t > maxAgeMs;
  if (!old) return item;
  if (item.level === "ok") return { ...item, level: "stale" };
  return { ...item, evidence: item.evidence ? `${item.evidence} ${OLD_NOTE}` : OLD_NOTE };
}

/** Worst first; within a level, the oldest evidence first (it has waited longest). */
export function rank(items: readonly Item[]): Item[] {
  const idx = (l: Level) => LEVEL_ORDER.indexOf(l);
  return [...items].sort((a, b) => {
    const d = idx(a.level) - idx(b.level);
    if (d) return d;
    const ta = a.observedAt ? Date.parse(a.observedAt) : 0;
    const tb = b.observedAt ? Date.parse(b.observedAt) : 0;
    return ta - tb || a.id.localeCompare(b.id);
  });
}

/** The worst level present; "stale" when there are no items at all (R2). */
export function worst(items: readonly Item[]): Level {
  if (!items.length) return "stale";
  return rank(items)[0].level;
}

/** Counts per level, for the module bar and tiles. */
export function tally(items: readonly Item[]): Record<Level, number> {
  const t: Record<Level, number> = { act: 0, stale: 0, plan: 0, fyi: 0, ok: 0 };
  for (const i of items) t[i.level]++;
  return t;
}
