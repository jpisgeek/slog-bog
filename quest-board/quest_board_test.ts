import { assertEquals, assertThrows } from "jsr:@std/assert@1.0.13";
import {
  GlobalArgsSchema,
  model,
  parseRanks,
  RankingsSchema,
} from "./quest_board.ts";

const AT = "2026-12-08T12:00:00.000Z";
const reply = (user: string) => ({
  query: user,
  found: true,
  target: user,
  boards: {
    alltime: {
      found: true,
      rows: [{
        username: user,
        rank: 3,
        score: 120,
        isMatch: true,
        tier: { tier: 1, tierName: "Example", ordinal: 1, isAdmin: false },
      }],
    },
    week: { found: true, rows: [{ username: user, rank: 1, score: 40 }] },
    today: { found: false, rows: [] },
    streaks: { found: true, rows: [{ username: user, rank: 7, streak: 5 }] },
  },
});

Deno.test("the username is required and has no default", () => {
  assertThrows(() => GlobalArgsSchema.parse({}));
  assertThrows(() => GlobalArgsSchema.parse({ username: "a b" }));
  assertThrows(() => GlobalArgsSchema.parse({ username: "x/../y" }));
  assertEquals(
    GlobalArgsSchema.parse({ username: "example-user" }).username,
    "example-user",
  );
});

Deno.test("parseRanks reads the configured user's four boards", () => {
  const r = parseRanks(reply("example-user"), "example-user", AT);
  assertEquals(r.state, "observed");
  assertEquals(r.username, "example-user");
  assertEquals(r.rows, [
    { board: "alltime", listed: true, rank: 3, value: 120 },
    { board: "week", listed: true, rank: 1, value: 40 },
    { board: "today", listed: false, rank: null, value: null },
    { board: "streaks", listed: true, rank: 7, value: 5 },
  ]);
});

Deno.test("parseRanks refuses another user's answer", () => {
  assertThrows(() => parseRanks(reply("someone-else"), "example-user", AT));
});

Deno.test("parseRanks is strict: unknown fields and missing boards fail", () => {
  const extra = reply("example-user") as Record<string, unknown>;
  assertThrows(() => parseRanks({ ...extra, surprise: 1 }, "example-user", AT));
  const r = reply("example-user");
  assertThrows(() =>
    parseRanks(
      {
        ...r,
        boards: {
          ...r.boards,
          week: { found: true, rows: [], extra: 1 },
        },
      },
      "example-user",
      AT,
    )
  );
  const { streaks: _s, ...three } = r.boards;
  assertThrows(() => parseRanks({ ...r, boards: three }, "example-user", AT));
});

Deno.test("a found row without its value is a failure, not a null", () => {
  const r = reply("example-user");
  r.boards.week.rows = [{ username: "example-user", rank: 1 }] as never;
  assertThrows(() => parseRanks(r, "example-user", AT));
});

async function runWith(fetchImpl: typeof fetch, signal?: AbortSignal) {
  const orig = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  const written: unknown[] = [];
  let url = "";
  try {
    await model.methods.ranks.execute({} as Record<string, never>, {
      globalArgs: { username: "example-user" },
      signal,
      writeResource: (_s: string, _n: string, d: unknown) => {
        written.push(d);
        return Promise.resolve({});
      },
    });
  } finally {
    globalThis.fetch = orig;
  }
  return { written, url };
}

Deno.test("ranks asks for the configured user and records the result", async () => {
  let asked = "";
  const { written } = await runWith((input) => {
    asked = String(input);
    return Promise.resolve(new Response(JSON.stringify(reply("example-user"))));
  });
  assertEquals(
    asked,
    "https://swamp-club.com/api/v1/leaderboard/locate?q=example-user",
  );
  assertEquals(RankingsSchema.parse(written[0]).state, "observed");
});

Deno.test("a failed lookup is recorded as unavailable, never as zero", async () => {
  const { written } = await runWith(() =>
    Promise.resolve(new Response("nope", { status: 503 }))
  );
  const r = RankingsSchema.parse(written[0]);
  assertEquals([r.state, r.observedAt, r.rows], ["unavailable", null, []]);
});

Deno.test("the caller's cancel throws and writes nothing", async () => {
  const ac = new AbortController();
  ac.abort();
  let threw = false, wrote = 0;
  try {
    const r = await runWith(
      (_i, init) =>
        init?.signal?.aborted
          ? Promise.reject(new DOMException("aborted", "AbortError"))
          : Promise.resolve(new Response("{}")),
      ac.signal,
    );
    wrote = r.written.length;
  } catch {
    threw = true;
  }
  assertEquals([threw, wrote], [true, 0]);
});

Deno.test("a stored row cannot mix a rank with a missing value", () => {
  const base = {
    checkedAt: AT,
    observedAt: AT,
    username: "example-user",
    state: "observed",
  };
  for (
    const bad of [
      { board: "week", listed: true, rank: null, value: null },
      { board: "week", listed: false, rank: 2, value: 9 },
      { board: "week", listed: true, rank: 2, value: null },
    ]
  ) assertThrows(() => RankingsSchema.parse({ ...base, rows: [bad] }));
});

Deno.test("a tier with an unexpected shape fails the response", () => {
  const r = reply("example-user");
  (r.boards.alltime.rows[0] as Record<string, unknown>).tier = { tier: "x" };
  assertThrows(() => parseRanks(r, "example-user", AT));
});
