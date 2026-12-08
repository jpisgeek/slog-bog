// Pure selection over records the reads layer returned. No SDK here, so the
// rules are testable on their own. Producers are identified by modelId: a
// behavior rename keeps its modelId but can leave the old modelName on data.
import { asObject, type Check, isCheck, isHostName } from "./attention/contracts.ts";

/** The fields of a data record the app uses. */
export interface Rec {
  id: string;
  modelId?: string;
  modelName?: string;
  createdAt?: string;
  lifecycle?: string;
  content?: unknown;
}

/** Newest first: createdAt descending, then id descending, so the order is total. */
export function sortNewest<R extends Rec>(recs: readonly R[]): R[] {
  return [...recs].sort((a, b) =>
    String(b.createdAt ?? "").localeCompare(String(a.createdAt ?? "")) || String(b.id).localeCompare(String(a.id))
  );
}

/** Deletion markers say an item is gone; they are never a reading. */
const live = <R extends Rec>(recs: readonly R[]) => recs.filter((r) => r.lifecycle !== "deleted");

export interface ProducerPick {
  /** The record shown, or null when there is none. */
  record: Rec | null;
  /** Its content: the whole snapshot shown, never merged with another. */
  snapshot: unknown | null;
  /** The producer shown: its modelId and the name on its newest record. */
  producer: { id: string; name: string } | null;
  /** Other producers seen in the records read (by modelId). */
  others: number;
  /** False when the read hit its cap: `others` is then a lower bound, not a count. */
  exact: boolean;
}

/**
 * One producer, never merged: the producer whose newest record is newest
 * overall, and only that record. Hosts from other producers never mix in, so
 * a host id another producer reuses cannot merge, and a host dropped from the
 * newest snapshot cannot come back from an older one.
 */
export function pickProducer(recs: readonly Rec[], truncated = false): ProducerPick {
  const sorted = sortNewest(live(recs));
  const head = sorted[0];
  if (!head) return { record: null, snapshot: null, producer: null, others: 0, exact: !truncated };
  const ids = new Set(sorted.map((r) => r.modelId ?? ""));
  const pid = head.modelId ?? "";
  return {
    record: head,
    snapshot: head.content ?? null,
    producer: { id: pid, name: producerName(head.modelName, pid) },
    others: ids.size - 1,
    exact: !truncated,
  };
}

/** The newest record, whoever wrote it, or null. */
export function newestContent(recs: readonly Rec[]): unknown | null {
  return sortNewest(live(recs))[0]?.content ?? null;
}

export { CHECKS, type Check } from "./attention/contracts.ts";

export interface CheckRec { host: string; check: Check; content: unknown }

/**
 * host-health summaries: the newest record per (content.host, content.check).
 * The content itself is checked later, strictly (attention/hosts.ts), so a
 * newest record that is malformed shows as unusable and never lets an older
 * healthy one stand in. A record without a valid host or check can't be
 * placed: it is counted in `unkeyed`, never dropped in silence.
 */
export function newestPerHostCheck(recs: readonly Rec[]): { checks: CheckRec[]; unkeyed: number } {
  const out = new Map<string, CheckRec>();
  let unkeyed = 0;
  for (const r of sortNewest(live(recs))) {
    const c = asObject(r.content);
    const host = c?.host;
    const check = c?.check;
    if (!isHostName(host) || !isCheck(check)) {
      unkeyed++;
      continue;
    }
    const key = JSON.stringify([host, check]);
    if (!out.has(key)) out.set(key, { host, check, content: r.content });
  }
  return { checks: [...out.values()], unkeyed };
}

/** What the UI says when a read hit its cap: no exact claim about what else exists. */
export const MORE_RECORDS = "more records than shown";
export const truncatedNote = (type: string): string =>
  `${type}: there are ${MORE_RECORDS}; the newest are used, and older records were not read.`;

/**
 * Names the producer shown and how many others are not shown. When the read
 * hit its cap it says so instead of giving a count.
 */
export function describeProducer(p: ProducerPick): string | null {
  if (!p.producer) return null;
  const shown = `Showing ${p.producer.name}`;
  if (!p.exact) return `${shown}; there are ${MORE_RECORDS}, so other producers may not be counted.`;
  if (!p.others) return `${shown}.`;
  return `${shown}; ${p.others} other ${p.others === 1 ? "producer" : "producers"} not shown.`;
}

/** For Command: only worth a line when something isn't shown. */
export function producerNote(p: ProducerPick): string | null {
  return p.producer && (p.others > 0 || !p.exact) ? `Hosts: ${describeProducer(p)}` : null;
}

/**
 * A behavior name is shown only if it is a plain name (letters, digits, ".",
 * "_", "-", 1 to 100 characters); otherwise the record's id, then a fixed
 * label. Names come from records, so they are untrusted text.
 */
const PRODUCER_NAME = /^[A-Za-z0-9._-]{1,100}$/;
const PRODUCER_ID = /^[A-Za-z0-9-]{1,64}$/;
export function producerName(name: unknown, id: unknown): string {
  if (typeof name === "string" && PRODUCER_NAME.test(name)) return name;
  if (typeof id === "string" && PRODUCER_ID.test(id)) return id;
  return "unnamed producer";
}
