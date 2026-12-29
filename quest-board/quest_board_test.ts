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
          today: { found: false, rows: [], extra: 1 },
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

// The server's real answer for a name on no board (2026-12-29): HTTP 200, no
// target, four empty boards.
const unknown = (user: string) => ({
  query: user,
  found: false,
  boards: {
    alltime: { found: false, rows: [] as unknown[] },
    week: { found: false, rows: [] as unknown[] },
    today: { found: false, rows: [] as unknown[] },
    streaks: { found: false, rows: [] as unknown[] },
  },
});

Deno.test("a name on no board is not-found, with no rows", () => {
  assertEquals(parseRanks(unknown("example-user"), "example-user", AT), {
    checkedAt: AT,
    observedAt: AT,
    username: "example-user",
    state: "not-found",
    rows: [],
  });
});

Deno.test("a not-found answer that contradicts itself is refused", () => {
  const u = unknown("example-user");
  const row = { username: "example-user", rank: 1, score: 4 };
  const { streaks: _s, ...three } = u.boards;
  const bad: Record<string, unknown> = {
    "a target": { ...u, target: "example-user" },
    "a null target": { ...u, target: null },
    "another query": { ...u, query: "someone-else" },
    "a found board": {
      ...u,
      boards: { ...u.boards, week: { found: true, rows: [] } },
    },
    "a row": {
      ...u,
      boards: { ...u.boards, week: { found: false, rows: [row] } },
    },
    "a found board with its row": {
      ...u,
      boards: { ...u.boards, week: { found: true, rows: [row] } },
    },
    "a missing board": { ...u, boards: three },
    "an unknown field": { ...u, surprise: 1 },
    "an unknown board field": {
      ...u,
      boards: { ...u.boards, week: { found: false, rows: [], extra: 1 } },
    },
    "no found flag": { query: u.query, boards: u.boards },
  };
  for (const [what, answer] of Object.entries(bad)) {
    assertThrows(
      () => parseRanks(answer, "example-user", AT),
      Error,
      undefined,
      what,
    );
  }
});

Deno.test("a found answer needs the target", () => {
  const { target: _t, ...none } = reply("example-user");
  assertThrows(() => parseRanks(none, "example-user", AT));
  assertThrows(() => parseRanks({ ...none, target: null }, "example-user", AT));
});

Deno.test("records of the published version still parse; not-found is strict", () => {
  const base = { checkedAt: AT, username: "example-user" };
  const row = { board: "week", listed: false, rank: null, value: null };
  RankingsSchema.parse({
    ...base,
    observedAt: AT,
    state: "observed",
    rows: [row],
  });
  RankingsSchema.parse({
    ...base,
    observedAt: null,
    state: "unavailable",
    rows: [],
  });
  const nf = { ...base, observedAt: AT, state: "not-found", rows: [] };
  RankingsSchema.parse(nf);
  assertThrows(() => RankingsSchema.parse({ ...nf, observedAt: null }));
  assertThrows(() => RankingsSchema.parse({ ...nf, rows: [row] }));
});

/** The one record of a run: a second write fails the test. */
function only(written: unknown[]) {
  assertEquals(written.length, 1);
  return RankingsSchema.parse(written[0]);
}

const logs: string[] = [];
async function runWith(
  fetchImpl: typeof fetch,
  signal?: AbortSignal,
  written: unknown[] = [],
) {
  const orig = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  try {
    await model.methods.ranks.execute({} as Record<string, never>, {
      globalArgs: { username: "example-user" },
      signal,
      logger: {
        info: (m: string, p?: Record<string, unknown>) =>
          logs.push(`info ${m} ${JSON.stringify(p)}`),
        warning: (m: string, p?: Record<string, unknown>) =>
          logs.push(`warning ${m} ${JSON.stringify(p)}`),
      },
      writeResource: (_s: string, _n: string, d: unknown) => {
        written.push(d);
        return Promise.resolve({});
      },
    });
  } finally {
    globalThis.fetch = orig;
  }
  return { written };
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
  assertEquals(only(written).state, "observed");
});

Deno.test("a failed lookup is recorded as unavailable, never as zero", async () => {
  const { written } = await runWith(() =>
    Promise.resolve(new Response("nope", { status: 503 }))
  );
  const r = only(written);
  assertEquals([r.state, r.observedAt, r.rows], ["unavailable", null, []]);
});

Deno.test("the caller's cancel throws and writes nothing", async () => {
  const ac = new AbortController();
  ac.abort();
  let threw = false;
  const written: unknown[] = [];
  try {
    await runWith(
      (_i, init) =>
        init?.signal?.aborted
          ? Promise.reject(new DOMException("aborted", "AbortError"))
          : Promise.resolve(new Response("{}")),
      ac.signal,
      written,
    );
  } catch {
    threw = true;
  }
  assertEquals([threw, written.length], [true, 0]);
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

Deno.test("a non-OK reply cancels the body and logs only a failure class", async () => {
  logs.length = 0;
  let cancelled = false;
  const body = new ReadableStream({
    cancel() {
      cancelled = true;
    },
  });
  const { written } = await runWith(() =>
    Promise.resolve(new Response(body, { status: 503 }))
  );
  assertEquals(only(written).state, "unavailable");
  assertEquals(cancelled, true);
  assertEquals(logs.some((l) => l.includes('"reason":"http-503"')), true);
});

Deno.test("a malformed reply is logged as bad-response", async () => {
  logs.length = 0;
  await runWith(() => Promise.resolve(new Response('{"query":"x"}')));
  assertEquals(logs.some((l) => l.includes('"reason":"bad-response"')), true);
});

Deno.test("a cancel after a successful lookup still writes nothing", async () => {
  const ac = new AbortController();
  const written: unknown[] = [];
  let threw = false, sent = false;
  // The cancel lands when the whole answer is read: the last read ends well.
  const body = new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent) {
        c.close();
        ac.abort();
      } else {
        sent = true;
        c.enqueue(
          new TextEncoder().encode(JSON.stringify(reply("example-user"))),
        );
      }
    },
  }, { highWaterMark: 0 });
  try {
    await runWith(
      () => Promise.resolve(new Response(body)),
      ac.signal,
      written,
    );
  } catch {
    threw = true;
  }
  assertEquals([sent, threw, written.length], [true, true, 0]);
});

Deno.test("the answer must agree with itself and with the query", () => {
  const ok = reply("example-user");
  assertThrows(() =>
    parseRanks({ ...ok, query: "someone-else" }, "example-user", AT)
  );
  assertThrows(() => parseRanks({ ...ok, found: false }, "example-user", AT));
  const r1 = reply("example-user");
  r1.boards.today = {
    found: false,
    rows: [{ username: "example-user", rank: 2, score: 5 }],
  } as never;
  assertThrows(() => parseRanks(r1, "example-user", AT));
  const r2 = reply("example-user");
  r2.boards.week.rows = [
    { username: "example-user", rank: 1, score: 40 },
    { username: "example-user", rank: 2, score: 30 },
  ] as never;
  assertThrows(() => parseRanks(r2, "example-user", AT));
  // Found, but on none of the four boards.
  assertThrows(() =>
    parseRanks(
      { ...ok, boards: unknown("example-user").boards },
      "example-user",
      AT,
    )
  );
  // The match flag is on another user's row, with and without our own row.
  const other = { username: "other", rank: 2, score: 4, isMatch: true };
  const r3 = reply("example-user");
  r3.boards.today = { found: false, rows: [other] } as never;
  assertThrows(() => parseRanks(r3, "example-user", AT));
  const r4 = reply("example-user");
  r4.boards.week.rows.push(other);
  assertThrows(() => parseRanks(r4, "example-user", AT));
  const r5 = reply("example-user");
  r5.boards.week.rows.push({ ...other, isMatch: false } as never);
  assertEquals(parseRanks(r5, "example-user", AT).rows[1].rank, 1);
});

Deno.test("logs never carry the username", async () => {
  logs.length = 0;
  await runWith(() =>
    Promise.resolve(new Response(JSON.stringify(reply("example-user"))))
  );
  assertEquals(logs.length > 0, true);
  assertEquals(logs.some((l) => l.includes("example-user")), false);
});

Deno.test("method arguments accept the global arguments swamp passes with them", () => {
  // swamp validates method arguments together with the definition's global
  // arguments, so a strict empty schema rejects every run.
  const globals = GlobalArgsSchema.parse({ username: "example-user" });
  assertEquals(model.methods.ranks.arguments.safeParse(globals).success, true);
});

Deno.test("the last upgrade targets the model version and changes nothing", () => {
  const last = model.upgrades.at(-1)!;
  assertEquals(last.toVersion, model.version);
  const old = { username: "example-user" };
  assertEquals(last.upgradeAttributes({ ...old }), old);
});

Deno.test("ranks records an unknown name as not-found and logs no name", async () => {
  logs.length = 0;
  const { written } = await runWith(() =>
    Promise.resolve(new Response(JSON.stringify(unknown("example-user"))))
  );
  const r = only(written);
  assertEquals([written.length, r.state, r.rows], [1, "not-found", []]);
  assertEquals(r.observedAt, r.checkedAt);
  assertEquals(logs.filter((l) => l.startsWith("warning")), [
    "warning User not found: the configured username is on no board. Check its spelling and case undefined",
  ]);
  assertEquals(logs.some((l) => l.includes("example-user")), false);
});

Deno.test("only HTTP 200 can say not-found", async () => {
  for (const status of [202, 206, 404]) {
    logs.length = 0;
    const { written } = await runWith(() =>
      Promise.resolve(
        new Response(JSON.stringify(unknown("example-user")), { status }),
      )
    );
    assertEquals(only(written).state, "unavailable");
    assertEquals(logs.some((l) => l.includes(`"http-${status}"`)), true);
  }
});

Deno.test("the observed time is when the answer came, not when it was asked", async () => {
  for (const answer of [unknown("example-user"), reply("example-user")]) {
    let came = "";
    const { written } = await runWith(async () => {
      await new Promise((done) => setTimeout(done, 30));
      came = new Date().toISOString();
      return new Response(JSON.stringify(answer));
    });
    const r = only(written);
    assertEquals(r.observedAt! >= came && r.checkedAt >= came, true);
  }
});

Deno.test("a timeout is recorded as unavailable", async () => {
  logs.length = 0;
  const orig = AbortSignal.timeout;
  let asked = 0;
  AbortSignal.timeout = (ms: number) => {
    asked = ms;
    return orig.call(AbortSignal, 5);
  };
  try {
    const { written } = await runWith((_i, init) =>
      new Promise((_, reject) =>
        init!.signal!.addEventListener(
          "abort",
          () => reject(init!.signal!.reason),
        )
      )
    );
    assertEquals(only(written).state, "unavailable");
  } finally {
    AbortSignal.timeout = orig;
  }
  assertEquals(asked, 10000);
  assertEquals(logs.some((l) => l.includes('"reason":"timeout"')), true);
});

// The server matches parts of names (2026-12-29): the query as sent, and the
// longer name as the target with its rows.
const partial = (query: string, target: string) => ({
  ...reply(target),
  query,
});

Deno.test("a match on a part of another user's name is not-found", () => {
  const notFound = (query: string, target: string) =>
    assertEquals(parseRanks(partial(query, target), query, AT), {
      checkedAt: AT,
      observedAt: AT,
      username: query,
      state: "not-found",
      rows: [],
    });
  notFound("example-use", "example-user");
  notFound("xample", "example-user");
  notFound("EXAMPLE-USE", "example-user");
  notFound("example-use", "My-Example-User");
});

Deno.test("another target is refused unless it is a clean partial match", () => {
  const q = "example-use";
  const refuse = (what: string, answer: unknown, query = q) =>
    assertThrows(
      () => parseRanks(answer, query, AT),
      Error,
      "Leaderboard ",
      what,
    );
  refuse("an unrelated target", partial(q, "someone-else"));
  refuse("a target that is a part of ours", partial(q, "example"));
  refuse(
    "our name in another case",
    partial("EXAMPLE-USER", "example-user"),
    "EXAMPLE-USER",
  );
  for (const username of [q, "Example-Use"]) {
    const a = partial(q, "example-user");
    a.boards.week.rows.push({ username, rank: 9, score: 1 });
    refuse(`a row with ${username}`, a);
  }
  refuse("no board at all", {
    ...partial(q, "example-user"),
    boards: unknown(q).boards,
  });
  const flag = partial(q, "example-user");
  flag.boards.today.found = true;
  refuse("a found board without the target", flag);
  const twice = partial(q, "example-user");
  twice.boards.week.rows.push({ username: "example-user", rank: 9, score: 1 });
  refuse("the target twice", twice);
  const match = partial(q, "example-user");
  match.boards.week.rows.push(
    { username: "other", rank: 9, score: 1, isMatch: true } as never,
  );
  refuse("the match flag on another row", match);
  const value = partial(q, "example-user");
  value.boards.week.rows = [{ username: "example-user", rank: 1 }] as never;
  refuse("the target without a value", value);
});

Deno.test("a partial match keeps nothing of the other user", async () => {
  logs.length = 0;
  const { written } = await runWith(() =>
    Promise.resolve(
      new Response(
        JSON.stringify(partial("example-user", "my-example-user-2")),
      ),
    )
  );
  const r = only(written);
  assertEquals([r.state, r.username, r.rows], [
    "not-found",
    "example-user",
    [],
  ]);
  // Neither the name nor a score, a streak or a rank of the other user.
  assertEquals(Object.keys(r).sort(), [
    "checkedAt",
    "observedAt",
    "rows",
    "state",
    "username",
  ]);
  assertEquals(logs, [
    "info Looking up the configured user on the public boards undefined",
    "warning User not found: the configured username is on no board. Check its spelling and case undefined",
  ]);
});

Deno.test("a cancel during a malformed answer throws no text of the answer", async () => {
  logs.length = 0;
  const written: unknown[] = [];
  const ac = new AbortController();
  let sent = false;
  const body = new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent) {
        c.close();
        ac.abort();
      } else {
        sent = true;
        c.enqueue(
          new TextEncoder().encode(
            JSON.stringify({ ...reply("example-user"), "remote-text": 1 }),
          ),
        );
      }
    },
  }, { highWaterMark: 0 });
  let thrown: unknown;
  try {
    await runWith(
      () => Promise.resolve(new Response(body)),
      ac.signal,
      written,
    );
  } catch (e) {
    thrown = e;
  }
  assertEquals([sent, thrown === ac.signal.reason, written.length], [
    true,
    true,
    0,
  ]);
  assertEquals(logs.some((l) => l.includes("remote-text")), false);
});
