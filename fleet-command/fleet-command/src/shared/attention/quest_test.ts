// The shared board parse.
import { expect, test } from "bun:test";
import { readErrorText } from "./common.ts";
import { isStanding, standing } from "./quest.ts";

const observedAt = "2026-12-06T21:11:00Z";
const at = Date.parse(observedAt);
const fixture = {
  username: "example-user",
  observedAt,
  state: "observed",
  rows: [
    { board: "alltime", listed: true, rank: 20, value: 344 },
    { board: "week", listed: true, rank: 12, value: 14 },
    { board: "today", listed: false, rank: null, value: null },
    { board: "streaks", listed: true, rank: 78, value: 2 },
  ],
};

test("a complete snapshot parses, from an object or a JSON string; old is stale after 90 min", () => {
  expect(standing(JSON.stringify(fixture), at) as unknown).toEqual({ username: "example-user", observedAt, stale: false, rows: fixture.rows });
  const later = standing(fixture, at + 91 * 60_000);
  expect(isStanding(later) && later.stale).toBe(true);
});

test("unavailable, future, misattributed and incomplete snapshots are unusable, with a reason", () => {
  for (const r of [
    undefined,
    "malformed",
    { ...fixture, state: "unavailable" },
    { ...fixture, username: "" },
    { ...fixture, username: 42 },
    { ...fixture, username: "a b" },
    { ...fixture, rows: fixture.rows.slice(1) },
    { ...fixture, rows: [fixture.rows[0], ...fixture.rows.slice(0, 3)] },
    { ...fixture, rows: [{ board: "alltime", listed: true, rank: -1, value: 1 }, ...fixture.rows.slice(1)] },
  ]) {
    const s = standing(r, at);
    expect(isStanding(s)).toBe(false);
    expect(isStanding(s) ? "" : s.unusable).not.toBe("");
  }
  expect(isStanding(standing(fixture, at - 61_000))).toBe(false);
  const reason = (r: unknown) => { const s = standing(r, at); return isStanding(s) ? "" : s.unusable; };
  expect(reason(42)).toBe("The record isn't a board snapshot.");
  expect(reason({ ...fixture, username: undefined, state: "unavailable" })).toBe("The record doesn't name a user.");
});

test("no username is assumed: any configured user parses", () => {
  for (const u of ["example-user", "someone.else", "A_b-9"]) {
    const s = standing({ ...fixture, username: u }, at);
    expect(isStanding(s) && s.username).toBe(u);
  }
});

test("a failed read shows its message (a string from useRequest, or an Error's), or a plain line", () => {
  expect(readErrorText(new Error("read timed out"))).toBe("The read failed.");
  expect(readErrorText("app_capability_denied")).toBe("The read failed (app_capability_denied).");
  expect(readErrorText("GET https://example.com/x?id=1 failed")).toBe("The read failed.");
  expect(readErrorText("  ")).toBe("The read failed.");
  expect(readErrorText({ message: "not an Error" })).toBe("The read failed.");
  expect(readErrorText(undefined)).toBe("The read failed.");
});

test("listed must agree with rank and value; a row without listed is unusable", () => {
  const withRow = (r: Record<string, unknown>) => ({ ...fixture, rows: [r, ...fixture.rows.slice(1)] });
  for (const r of [
    { board: "alltime", rank: 20, value: 344 },
    { board: "alltime", listed: "yes", rank: 20, value: 344 },
    { board: "alltime", listed: false, rank: 20, value: 344 },
    { board: "alltime", listed: true, rank: null, value: null },
    { board: "alltime", listed: true, rank: 20, value: null },
    { board: "alltime", listed: false, rank: 20, value: null },
    { board: "alltime", listed: false, rank: null, value: 3 },
  ]) {
    const s = standing(withRow(r), at);
    expect(isStanding(s) ? "" : s.unusable).toBe("The All time board row is missing or malformed.");
  }
  const unlisted = standing(withRow({ board: "alltime", listed: false, rank: null, value: null }), at);
  expect(isStanding(unlisted) && unlisted.rows[0]).toEqual({ board: "alltime", listed: false, rank: null, value: null });
});
