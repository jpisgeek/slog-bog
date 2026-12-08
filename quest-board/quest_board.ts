// @jpisgeek/quest-board: where a Swamp Club user stands on the four public
// leaderboards (all time, this week, today, streaks).
//
// The username is the adopter's own setting and has no default. The lookup
// is one public, unauthenticated request; no credentials or cookies are sent.
// A failed lookup is recorded as "unavailable", never as a zero.
import { z } from "npm:zod@4";

/** The four public boards, in display order. */
export const BOARDS = ["alltime", "week", "today", "streaks"] as const;
const LOCATE = "https://swamp-club.com/api/v1/leaderboard/locate";
const MAX_BYTES = 65536;

/** A Swamp Club username: letters, digits, '-', '_' or '.'. */
export const Username = z.string().min(1).max(64).regex(/^[A-Za-z0-9._-]+$/);

// "listed" says the board answered and the user is not on it: an explicit
// observation. A listed row always has a rank and a value; an unlisted row
// never has either.
const Row = z.strictObject({
  board: z.enum(BOARDS),
  listed: z.boolean(),
  rank: z.number().int().positive().nullable(),
  value: z.number().finite().nonnegative().nullable(),
}).refine((r) => r.listed === (r.rank !== null && r.value !== null), {
  message: "listed must match rank and value",
}).refine((r) => (r.rank === null) === (r.value === null), {
  message: "rank and value are both set or both null",
});
/** One lookup result for the configured user. */
export const RankingsSchema = z.strictObject({
  checkedAt: z.iso.datetime(),
  observedAt: z.iso.datetime().nullable(),
  username: Username,
  state: z.enum(["observed", "unavailable"]),
  rows: z.array(Row).max(4),
});
/** A parsed rankings record. */
export type Rankings = z.infer<typeof RankingsSchema>;

/** The adopter's settings: the username (required). */
export const GlobalArgsSchema = z.strictObject({
  username: Username.describe(
    "Your Swamp Club username. Required; there is no default.",
  ),
});

type Context = {
  globalArgs: unknown;
  signal?: AbortSignal;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<unknown>;
};

const Tier = z.strictObject({
  tier: z.number().int().nonnegative().max(1000),
  tierName: z.string().max(80),
  ordinal: z.number().int().nonnegative().max(1000),
  isAdmin: z.boolean(),
});
const ApiRow = z.strictObject({
  username: z.string(),
  rank: z.number().int().positive(),
  score: z.number().finite().nonnegative().optional(),
  streak: z.number().finite().nonnegative().optional(),
  tier: Tier.nullable().optional(),
  isMatch: z.boolean().optional(),
});
const ApiBoard = z.strictObject({
  found: z.boolean(),
  rows: z.array(ApiRow).max(200),
});
/** The public locate response, strict at every level: unknown fields fail. */
export const LocateResponse = z.strictObject({
  query: z.string(),
  found: z.boolean(),
  target: z.string().nullable(),
  boards: z.strictObject({
    alltime: ApiBoard,
    week: ApiBoard,
    today: ApiBoard,
    streaks: ApiBoard,
  }),
});

/** Parse a locate response for `username`; throws on any mismatch or gap. */
export function parseRanks(
  raw: unknown,
  username: string,
  at: string,
): Rankings {
  const d = LocateResponse.parse(raw);
  if (d.target !== username) throw new Error("Leaderboard identity mismatch");
  return RankingsSchema.parse({
    checkedAt: at,
    observedAt: at,
    username,
    state: "observed",
    rows: BOARDS.map((board) => {
      const b = d.boards[board];
      const row = b.rows.find((r) => r.username === username);
      if (b.found && !row) throw new Error("Leaderboard match missing");
      if (!row) return { board, listed: false, rank: null, value: null };
      // A found row must carry its value: a missing value is a failed
      // observation (recorded as unavailable), never a null rank or score.
      const value = board === "streaks" ? row.streak ?? row.score : row.score;
      if (value === undefined) throw new Error("Leaderboard value missing");
      return { board, listed: true, rank: row.rank, value };
    }),
  });
}

async function readCapped(
  res: Response,
  signal?: AbortSignal,
): Promise<string> {
  if (!res.body) throw new Error("No body");
  const reader = res.body.getReader(), decoder = new TextDecoder();
  let text = "", size = 0;
  try {
    while (true) {
      signal?.throwIfAborted();
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > MAX_BYTES) throw new Error("Leaderboard response too large");
      text += decoder.decode(chunk.value, { stream: true });
    }
    return text + decoder.decode();
  } finally {
    await reader.cancel().catch(() => {});
  }
}

/** The @jpisgeek/quest-board model type. */
export const model = {
  type: "@jpisgeek/quest-board",
  version: "2026.12.08.1",
  description:
    "Where one Swamp Club user stands on the four public leaderboards. One unauthenticated lookup; a failure is recorded as unavailable.",
  globalArguments: GlobalArgsSchema,
  resources: {
    rankings: {
      description:
        "The configured user's rank and value on each board, or an explicit unavailable result.",
      schema: RankingsSchema,
      lifetime: "30d" as const,
      garbageCollection: 48,
    },
  },
  methods: {
    ranks: {
      description:
        "Look up the configured username on the public leaderboards; no credentials are sent.",
      arguments: z.strictObject({}),
      execute: async (_args: Record<string, never>, ctx: Context) => {
        const { username } = GlobalArgsSchema.parse(ctx.globalArgs);
        const at = new Date().toISOString();
        // The caller's cancel is honoured: it throws and writes nothing. A
        // timeout or a remote failure is an observation: "unavailable".
        const timeout = AbortSignal.timeout(10000);
        const signal = ctx.signal
          ? AbortSignal.any([ctx.signal, timeout])
          : timeout;
        let value: Rankings;
        try {
          const res = await fetch(
            `${LOCATE}?q=${encodeURIComponent(username)}`,
            {
              signal,
              redirect: "error",
              credentials: "omit",
            },
          );
          if (!res.ok) throw new Error("Public board unavailable");
          value = parseRanks(
            JSON.parse(await readCapped(res, signal)),
            username,
            at,
          );
        } catch (e) {
          if (ctx.signal?.aborted) throw e;
          value = {
            checkedAt: at,
            observedAt: null,
            username,
            state: "unavailable",
            rows: [],
          };
        }
        return {
          dataHandles: [await ctx.writeResource("rankings", "rankings", value)],
        };
      },
    },
  },
};
