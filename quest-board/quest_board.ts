// @jpisgeek/quest-board: where a Swamp Club user stands on the four public
// leaderboards (all time, this week, today, streaks).
//
// The username is the adopter's own setting and has no default. The lookup
// is one public, unauthenticated request; no credentials or cookies are sent.
// A failed lookup is recorded as "unavailable", never as a zero. A name that
// is on no board is recorded as "not-found", which is not a failed lookup.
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
  state: z.enum(["observed", "unavailable", "not-found"]),
  rows: z.array(Row).max(4),
}).refine(
  (r) =>
    r.state !== "not-found" || (r.observedAt !== null && r.rows.length === 0),
  { message: "not-found has an observed time and no rows" },
);
/** A parsed rankings record. */
export type Rankings = z.infer<typeof RankingsSchema>;

/** The adopter's settings: the username (required). */
export const GlobalArgsSchema = z.strictObject({
  username: Username.describe(
    "Your own Swamp Club username, in its exact spelling and case. Required; there is no default.",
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
  logger?: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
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
const EmptyBoard = z.strictObject({
  found: z.literal(false),
  rows: z.array(z.never()).max(0),
});
/**
 * The public locate response, strict at every level: unknown fields fail. For
 * a name on no board the server sends no target and four empty boards; a
 * "not found" answer with anything else contradicts itself and fails.
 */
export const LocateResponse = z.discriminatedUnion("found", [
  z.strictObject({
    query: z.string(),
    found: z.literal(true),
    target: z.string(),
    boards: z.strictObject({
      alltime: ApiBoard,
      week: ApiBoard,
      today: ApiBoard,
      streaks: ApiBoard,
    }),
  }),
  z.strictObject({
    query: z.string(),
    found: z.literal(false),
    boards: z.strictObject({
      alltime: EmptyBoard,
      week: EmptyBoard,
      today: EmptyBoard,
      streaks: EmptyBoard,
    }),
  }),
]);

/** Parse a locate response for `username`; throws on any mismatch or gap. */
export function parseRanks(
  raw: unknown,
  username: string,
  at: string,
): Rankings {
  const d = LocateResponse.parse(raw);
  const notFound = () =>
    RankingsSchema.parse({
      checkedAt: at,
      observedAt: at,
      username,
      state: "not-found",
      rows: [],
    });
  // Identity and consistency: the answer is for the query we sent, and each
  // board's found flag agrees with its rows.
  if (d.query !== username) throw new Error("Leaderboard query mismatch");
  if (!d.found) return notFound();
  const { target } = d;
  if (target !== username) {
    // The server also matches parts of names: for a name on no board it can
    // answer with a longer name that contains ours. Only that is "not found".
    // Our name in another case, in the target or in a row, is a user that
    // exists; an unrelated target is a wrong answer. Both fail.
    const ours = username.toLowerCase(), theirs = target.toLowerCase();
    if (
      theirs === ours || !theirs.includes(ours) ||
      BOARDS.some((board) =>
        d.boards[board].rows.some((r) => r.username.toLowerCase() === ours)
      )
    ) throw new Error("Leaderboard identity mismatch");
  }
  if (!BOARDS.some((board) => d.boards[board].found)) {
    throw new Error("Leaderboard found flag mismatch");
  }
  const rows = BOARDS.map((board) => {
    const b = d.boards[board];
    const match = b.rows.filter((r) => r.username === target);
    if (match.length > 1) throw new Error("Leaderboard duplicate match");
    const row = match[0];
    if (b.found !== !!row) throw new Error("Leaderboard found flag mismatch");
    if (
      row?.isMatch === false ||
      b.rows.some((r) => r.isMatch && r.username !== target)
    ) {
      throw new Error("Leaderboard match flag mismatch");
    }
    if (!row) return { board, listed: false, rank: null, value: null };
    // A found row must carry its value: a missing value is a failed
    // observation (recorded as unavailable), never a null rank or score.
    const value = board === "streaks" ? row.streak ?? row.score : row.score;
    if (value === undefined) throw new Error("Leaderboard value missing");
    return { board, listed: true, rank: row.rank, value };
  });
  // The rows of another user are checked above, and never kept.
  if (target !== username) return notFound();
  return RankingsSchema.parse({
    checkedAt: at,
    observedAt: at,
    username,
    state: "observed",
    rows,
  });
}

/** A failure whose message is a fixed class, safe to log. */
class Failure extends Error {}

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
  version: "2026.12.29.1",
  description:
    "Where one Swamp Club user stands on the four public leaderboards. One unauthenticated lookup; a name on no board is recorded as not-found, a failure as unavailable.",
  globalArguments: GlobalArgsSchema,
  /**
   * 2026.12.12.1 changes only the method-argument schemas, 2026.12.29.1 only
   * the result. Stored global arguments stay valid, so both return them
   * unchanged.
   */
  upgrades: [
    {
      toVersion: "2026.12.12.1",
      description: "No-op: method arguments accept global arguments",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
    {
      toVersion: "2026.12.29.1",
      description: "No-op: a name on no board is recorded as not-found",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
  ],
  resources: {
    rankings: {
      description:
        "The configured user's rank and value on each board, or an explicit not-found or unavailable result.",
      schema: RankingsSchema,
      lifetime: "30d" as const,
      garbageCollection: 48,
    },
  },
  methods: {
    ranks: {
      description:
        "Look up the configured username on the public leaderboards; no credentials are sent.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Context) => {
        const { username } = GlobalArgsSchema.parse(ctx.globalArgs);
        const at = new Date().toISOString();
        ctx.logger?.info("Looking up the configured user on the public boards");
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
          // Exactly 200: a partial or pending answer (202, 206) is no answer.
          if (res.status !== 200) {
            await res.body?.cancel().catch(() => {});
            throw new Failure(`http-${res.status}`);
          }
          const body = await readCapped(res, signal);
          // The record carries the time of the answer, not of the question.
          value = parseRanks(
            JSON.parse(body),
            username,
            new Date().toISOString(),
          );
        } catch (e) {
          // On a cancel, throw the caller's own reason and not the caught
          // error, which can quote the response.
          ctx.signal?.throwIfAborted();
          // A failure class only, never the raw error: timeout, an HTTP
          // status, or a response that did not match the contract.
          const reason = e instanceof Failure
            ? e.message
            : e instanceof DOMException && e.name === "TimeoutError"
            ? "timeout"
            : e instanceof SyntaxError || e instanceof z.ZodError ||
                e instanceof Error && /^Leaderboard /.test(e.message)
            ? "bad-response"
            : "network";
          ctx.logger?.warning("Boards unavailable: {reason}", { reason });
          value = {
            checkedAt: at,
            observedAt: null,
            username,
            state: "unavailable",
            rows: [],
          };
        }
        // A cancel that lands after the lookup still writes nothing.
        ctx.signal?.throwIfAborted();
        if (value.state === "observed") {
          ctx.logger?.info("Recorded: listed on {listed} of 4 boards", {
            listed: value.rows.filter((r) => r.listed).length,
          });
        } else if (value.state === "not-found") {
          ctx.logger?.warning(
            "User not found: the configured username is on no board. Check its spelling and case",
          );
        }
        return {
          dataHandles: [await ctx.writeResource("rankings", "rankings", value)],
        };
      },
    },
  },
};
