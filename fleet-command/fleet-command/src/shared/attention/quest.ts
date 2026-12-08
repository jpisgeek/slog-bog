import { isIsoUtc } from "./contracts.ts";
// Quest rules and the board parse, shared by Command and the Quest module (one
// code path, one answer). It accepts only a complete, attributed, observed
// snapshot that isn't from the future. The username is whatever the adopter
// configured on their @jpisgeek/quest-board behavior; none is assumed here. Ranks are
// never "act" (R1); old or unusable snapshots are stale (R2).
import type { Item } from "../attention.ts";
import { buildPath } from "../routes.ts";
import { noRecords, obj, safeId, str } from "./common.ts";

export const QUEST_TYPE = "@jpisgeek/quest-board";
export const QUEST_SPEC = "rankings";

export const BOARDS = { alltime: "All time", week: "This week", today: "Today", streaks: "Streak" } as const;
export type Board = keyof typeof BOARDS;
export interface BoardRow { board: Board; listed: boolean; rank: number | null; value: number | null }
export interface Standing { username: string; observedAt: string; stale: boolean; rows: BoardRow[] }

const ORDER = Object.keys(BOARDS) as Board[];
/** The board is polled hourly; 90 minutes allows one late poll. */
export const QUEST_MAX_AGE_MS = 90 * 60_000;
/** A Swamp Club username as the board shows it; anything else is not attributed. */
const USERNAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/**
 * One board row, as quest-board's Row allows it: `listed` is a boolean, a
 * listed row has both rank and value, and an unlisted row has neither.
 */
function row(raw: unknown, board: Board): BoardRow | undefined {
  const r = obj(raw);
  if (r.board !== board) return;
  const { listed, rank, value } = r;
  if (typeof listed !== "boolean") return;
  if (rank !== null && (typeof rank !== "number" || !Number.isSafeInteger(rank) || rank < 1)) return;
  if (value !== null && (typeof value !== "number" || !Number.isFinite(value) || value < 0)) return;
  if ((rank === null) !== (value === null)) return;
  if (listed !== (rank !== null && value !== null)) return;
  return { board, listed, rank: rank as number | null, value: value as number | null };
}

/** Why a snapshot can't be shown, or the standing itself. */
export function standing(content: unknown, now: number): Standing | { unusable: string } {
  if (typeof content === "string") {
    try {
      content = JSON.parse(content);
    } catch {
      return { unusable: "The record isn't valid JSON." };
    }
  }
  if (!content || typeof content !== "object" || Array.isArray(content)) return { unusable: "The record isn't a board snapshot." };
  const s = obj(content);
  const username = typeof s.username === "string" && USERNAME.test(s.username) ? s.username : null;
  if (!username) return { unusable: "The record doesn't name a user." };
  if (s.state === "unavailable") return { unusable: "The last poll couldn't read the board." };
  if (s.state !== "observed" || typeof s.observedAt !== "string") return { unusable: "The record has no observed snapshot." };
  const rowsRaw = Array.isArray(s.rows) ? s.rows : [];
  if (rowsRaw.length !== ORDER.length) return { unusable: "The record doesn't have exactly four boards." };
  if (!isIsoUtc(s.observedAt)) return { unusable: "The observed time isn't a UTC date." };
  const observed = Date.parse(s.observedAt);
  if (observed > now + 60_000) return { unusable: "The observed time is in the future." };
  const rows: BoardRow[] = [];
  for (const b of ORDER) {
    const r = row(rowsRaw.find((x) => obj(x).board === b), b);
    if (!r) return { unusable: `The ${BOARDS[b]} board row is missing or malformed.` };
    rows.push(r);
  }
  return { username, observedAt: s.observedAt, stale: now - observed > QUEST_MAX_AGE_MS, rows };
}

export const isStanding = (x: Standing | { unusable: string }): x is Standing => !("unusable" in x);

export function questFromRankings(content: unknown | null, now = Date.now()): Item[] {
  const base = { id: safeId("quest", QUEST_SPEC), module: "quest" as const, path: buildPath("quest") };
  if (content == null) return [noRecords("quest", QUEST_TYPE, QUEST_SPEC, buildPath("quest"))];
  const s = standing(content, now);
  const checkedAt = str(obj(content).checkedAt);
  if (!isStanding(s)) return [{ ...base, level: "stale", title: "Quest board unavailable", evidence: s.unusable, observedAt: checkedAt }];
  const week = s.rows.find((r) => r.board === "week");
  return [{
    ...base,
    level: s.stale ? "stale" : "ok",
    title: week?.rank != null ? `Rank ${week.rank} this week` : "Unranked this week",
    evidence: s.stale ? "The newest snapshot is older than 90 minutes." : "All four boards read.",
    observedAt: s.observedAt,
  }];
}
