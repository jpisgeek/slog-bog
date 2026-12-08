// The only module that talks to Swamp. Every read goes through an allowlist of
// (modelType, specName) pairs; modules never write a predicate or call
// useRequest themselves (the source-scan test enforces that). The platform's
// data:read is app-wide, so this file is the control that keeps each module to
// its own records.
//
// Reads are by TYPE, never by behavior name: an adopter names their own
// behaviors, and the app must find their data whatever they called it.
import { useCallback, useEffect } from "react";
import { useDataChanges, useRequest } from "@swamp-club/app-sdk/react";
import { type Rec, sortNewest } from "./records.ts";

/**
 * Records the app may read, by behavior type and specName, grouped by the
 * module that owns them. Command owns none: it reads through the other
 * modules' attention rules. Planned modules own none and make no reads.
 * Add a pair only in a reviewed commit.
 */
export const ALLOW = {
  hosts: {
    "@jpisgeek/fleet-status-monitoring": ["state"],
    "@jpisgeek/host-health": ["summary"],
  },
  quest: {
    "@jpisgeek/quest-board": ["rankings"],
  },
} as const satisfies Record<string, Record<string, readonly string[]>>;

type Owners = typeof ALLOW;
export type OwnerModule = keyof Owners;
type TypeOf<M extends OwnerModule> = keyof Owners[M] & string;
type SpecOf<M extends OwnerModule, T extends TypeOf<M>> = Owners[M][T] extends readonly (infer S)[] ? S & string
  : never;

/** A scoped type name: @collective/name, lower case, optional sub-paths. */
const TYPE = /^@[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*(\/[a-z0-9][a-z0-9-]*)*$/;
const SPEC = /^[a-z][a-zA-Z0-9-]{0,63}$/;
/** Specs that carry credentials or access state. */
const DENY_SPECS = new Set([
  "token", "keypair", "grant", "oauth", "access", "secret", "secrets", "credential", "credentials", "password",
]);
/** A type whose any path segment names credentials (…/oauth-client, @x/grant). */
const DENY_TYPE_PART = /(^|[-/])(grant|grants|oauth|vault|vaults|keypair|keypairs|token|tokens|secret|secrets|credential|credentials|password|passwords)($|[-/])/;

/**
 * Never read, even if a later edit adds them to ALLOW. Checked on every
 * predicate, so a mistake in ALLOW fails closed. Anything that isn't a
 * well-formed type or spec name is denied too.
 */
export function isDenied(type: string, spec: string): boolean {
  if (!TYPE.test(type) || !SPEC.test(spec)) return true;
  if (DENY_SPECS.has(spec.toLowerCase())) return true;
  if (DENY_TYPE_PART.test(type.slice(1))) return true;
  return false;
}

export function isAllowed(module: string, type: string, spec: string): boolean {
  if (!Object.hasOwn(ALLOW, module)) return false;
  const byType = (ALLOW as Record<string, Record<string, readonly string[]>>)[module];
  const specs = Object.hasOwn(byType, type) ? byType[type] : undefined;
  return !!specs && specs.includes(spec) && !isDenied(type, spec);
}

/** Builds the CEL predicate: modelType and specName only. Throws for anything not allowlisted. */
export function predicateFor(module: string, type: string, spec: string): string {
  if (!isAllowed(module, type, spec)) {
    throw new Error(`read not allowed: ${module} ${type}/${spec}`);
  }
  // type and spec come from the allowlist literal and match TYPE/SPEC, so they need no escaping
  return `modelType == "${type}" && specName == "${spec}"`;
}

/** Records per page, and the most pages read: at most PAGE_SIZE * MAX_PAGES records. */
export const PAGE_SIZE = 100;
export const MAX_PAGES = 5;
export const RECORD_CAP = PAGE_SIZE * MAX_PAGES;

/** One page as the reads layer sees it; mirrors the fields of a data.query reply it uses. */
export interface Page {
  results: readonly Rec[];
  nextCursor?: string;
  total?: number;
}

/**
 * Joins the pages of one sorted query in order. A page counts only while the
 * page before it handed on a cursor. `truncated` is true when the last page
 * the cap allows still had a cursor and the total (when known) is larger than
 * what was read: the caller must then say "more records than shown" and make
 * no exact claim about producers.
 */
export function joinPages(pages: readonly (Page | null | undefined)[]): { records: Rec[]; truncated: boolean } {
  const out: Rec[] = [];
  const seen = new Set<string>();
  let last = -1;
  for (let i = 0; i < pages.length; i++) {
    const p = pages[i];
    if (!p || (i > 0 && !pages[i - 1]?.nextCursor)) break;
    for (const r of p.results) {
      if (seen.has(r.id)) continue;
      seen.add(r.id);
      out.push(r);
    }
    last = i;
  }
  const end = last >= 0 ? pages[last]! : null;
  const capped = last === pages.length - 1 && !!end?.nextCursor;
  const truncated = capped && !(typeof end?.total === "number" && end.total <= out.length);
  return { records: sortNewest(out), truncated };
}

const PAGES = Array.from({ length: MAX_PAGES }, (_, i) => i);

/**
 * Live records for one allowlisted pair, newest first (createdAt descending,
 * then id). Pages with the query's cursor up to RECORD_CAP; refetches when any
 * behavior of that type writes.
 */
export function useRecords<M extends OwnerModule, T extends TypeOf<M>>(module: M, type: T, spec: SpecOf<M, T>) {
  const predicate = predicateFor(module, type, spec);
  const sort = { field: "createdAt", direction: "desc" as const };
  // A fixed number of page hooks, each held until the page before hands on a cursor.
  const reqs: ReturnType<typeof useRequest<"data.query">>[] = [];
  for (const i of PAGES) {
    const cursor = i === 0 ? undefined : reqs[i - 1].data?.data.nextCursor;
    // eslint-disable-next-line react-hooks/rules-of-hooks -- fixed count, fixed order
    reqs.push(useRequest("data.query", { predicate, limit: PAGE_SIZE, sort, ...(cursor ? { cursor } : {}) }, {
      enabled: i === 0 || !!cursor,
    }));
  }
  const { version } = useDataChanges({ types: [type] });
  const refetches = reqs.map((r) => r.refetch);
  // refetch is stable per hook, so this list only changes identity, not content
  const refetch = useCallback(() => {
    for (const f of refetches) f();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, refetches);
  useEffect(() => {
    // every page: a page whose cursor didn't change would otherwise keep old results
    if (version > 0) refetch();
  }, [version, refetch]);
  const { records, truncated } = joinPages(reqs.map((r) => (r.data ? r.data.data : null)));
  const error = reqs.find((r) => r.error)?.error ?? null;
  return {
    records,
    truncated,
    loading: reqs.some((r) => r.loading) && !records.length,
    error,
    refetch,
  };
}
