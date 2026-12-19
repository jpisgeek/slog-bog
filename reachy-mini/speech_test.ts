// Offline tests for the speak method and its helpers.
// Run: deno test --allow-read --allow-write reachy-mini/
import { deepStrictEqual as equal, rejects, throws } from "node:assert/strict";
import {
  GateError,
  model,
  speakDeps,
  speakKey,
  WriteKey,
} from "./reachy_mini.ts";
import {
  checkWav,
  inQuietHours,
  nextBudget,
  sha256Hex,
  SpeakLimits,
  speechDeps,
  SpeechLimits,
  voiceListed,
} from "./speech.ts";

const base = "http://127.0.0.1:8000/";
const hardwareId = "SYNTHETIC-HWID-0000";
// The app-lock reply when nothing holds the robot.
const freeLock = { state: "free", holder_name: null };
const daemon = JSON.parse(
  await Deno.readTextFile(
    new URL("./fixtures/daemon-status.json", import.meta.url),
  ),
);
const TEXT = "Backup finished.";
// The real macOS listing format (Samantha appears only with a locale suffix).
const listing =
  "Samantha (English (US)) en_US    # Hello! My name is Samantha.\nDaniel              en_GB    # Hello! My name is Daniel.\nAva (Premium)       en_US    # Hello! My name is Ava.\n";

/** A 16-bit mono PCM WAV with a sine tone (or silence). */
function wav(seconds = 1, rate = 22050, amplitude = 8000): Uint8Array {
  const frames = Math.round(seconds * rate);
  const buf = new ArrayBuffer(44 + frames * 2);
  const v = new DataView(buf);
  const w = (o: number, s: string) =>
    [...s].forEach((c, i) => v.setUint8(o + i, c.charCodeAt(0)));
  w(0, "RIFF");
  v.setUint32(4, 36 + frames * 2, true);
  w(8, "WAVE");
  w(12, "fmt ");
  v.setUint32(16, 16, true);
  v.setUint16(20, 1, true);
  v.setUint16(22, 1, true);
  v.setUint32(24, rate, true);
  v.setUint32(28, rate * 2, true);
  v.setUint16(32, 2, true);
  v.setUint16(34, 16, true);
  w(36, "data");
  v.setUint32(40, frames * 2, true);
  for (let i = 0; i < frames; i++) {
    v.setInt16(44 + i * 2, Math.round(amplitude * Math.sin(i / 10)), true);
  }
  return new Uint8Array(buf);
}

type Call = { method: string; path: string; body?: string; fileName?: string };

/** Fake say: records calls, writes the given WAV, checks the text file. */
function fakeSay(audio: Uint8Array = wav()) {
  const calls: { voice: string; text: string; mode: number }[] = [];
  speechDeps.os = () => "darwin";
  speechDeps.listVoices = () => Promise.resolve(listing);
  speechDeps.runSay = async (voice, textPath, outPath) => {
    const info = await Deno.stat(textPath);
    calls.push({
      voice,
      text: await Deno.readTextFile(textPath),
      mode: (info.mode ?? 0) & 0o777,
    });
    await Deno.writeFile(outPath, audio);
  };
  return calls;
}

function context(
  config: Record<string, unknown> = {},
  stored: Record<string, Record<string, unknown>> = {},
  signal?: AbortSignal,
) {
  const writes: {
    spec: string;
    name: string;
    data: Record<string, unknown>;
  }[] = [];
  const store: Record<string, Record<string, unknown>> = { ...stored };
  let failLedgerWrites = false;
  // Fail ledger writes from this 1-based write number on (0 = never).
  let failLedgerFrom = 0;
  let ledgerWrites = 0;
  const ctx = {
    globalArgs: model.globalArguments.parse({
      baseUrl: base,
      writesEnabled: true,
      expectedHardwareId: hardwareId,
      allowedWrites: ["speak:backup_done", "speak:backup_done:quiet-hours"],
      phrases: { backup_done: TEXT },
      ...config,
    }),
    signal,
    logger: { warning: () => {} },
    writeResource: (spec: string, name: string, data: unknown) => {
      if (spec === "soundLedger") {
        ledgerWrites++;
        if (
          failLedgerWrites ||
          (failLedgerFrom > 0 && ledgerWrites >= failLedgerFrom)
        ) {
          return Promise.reject(new Error("store full"));
        }
      }
      writes.push({ spec, name, data: data as Record<string, unknown> });
      store[name] = data as Record<string, unknown>;
      return Promise.resolve(name);
    },
    readResource: (name: string): Promise<Record<string, unknown> | null> =>
      Promise.resolve(store[name] ?? null),
  };
  return {
    ctx,
    writes,
    store,
    failLedger: () => (failLedgerWrites = true),
    failLedgerFrom: (n: number) => (failLedgerFrom = n),
  };
}

type Reply = Response | ((call: Call) => Response | Promise<Response>);

async function withDaemon<T>(
  replies: Record<string, Reply>,
  run: () => Promise<T>,
) {
  const original = globalThis.fetch;
  const calls: Call[] = [];
  globalThis.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const call: Call = {
      method: init?.method ?? "GET",
      path: url.pathname,
      body: typeof init?.body === "string" ? init.body : undefined,
    };
    if (init?.body instanceof FormData) {
      const file = init.body.get("file");
      call.fileName = file instanceof File ? file.name : undefined;
    }
    calls.push(call);
    const all: Record<string, Reply> = {
      "GET /api/daemon/status": Response.json(daemon),
      "GET /api/daemon/robot-app-lock-status": Response.json(freeLock),
      "GET /api/media/status": Response.json({
        available: true,
        released: false,
        no_media: false,
      }),
      "GET /api/media/sounds": Response.json({ files: [] }),
      "POST /api/media/sounds/upload": Response.json({ status: "ok" }),
      "POST /api/media/wobbling/disable": Response.json({ status: "ok" }),
      "POST /api/media/play_sound": Response.json({ status: "ok" }),
      ...replies,
    };
    const key = `${call.method} ${call.path}`;
    const found = all[key] ??
      (call.method === "DELETE" ? Response.json({ status: "ok" }) : undefined);
    if (found === undefined) return new Response("not found", { status: 404 });
    const r = typeof found === "function" ? await found(call) : found.clone();
    return r;
  };
  try {
    return { result: await run(), calls };
  } catch (error) {
    throw Object.assign(error as Error, { calls });
  } finally {
    globalThis.fetch = original;
  }
}

const speak = (ctx: unknown, args: Record<string, unknown>) =>
  model.methods.speak.execute(
    model.methods.speak.arguments.parse(args),
    ctx as Parameters<typeof model.methods.speak.execute>[1],
  );
const approve = { phrase: "backup_done", approved: "speak:backup_done" };
const writesOf = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

Deno.test("checkWav accepts PCM speech and refuses silence, wrong formats and limits", () => {
  equal(checkWav(wav()).sampleRate, 22050);
  throws(() => checkWav(wav(1, 22050, 0)), /silent/);
  throws(() => checkWav(wav(31)), /too long/);
  throws(() => checkWav(wav(1, 8000)), /sample rate/);
  throws(() => checkWav(new TextEncoder().encode("FORM....AIFF")), /not a WAV/);
  throws(
    () => checkWav(new Uint8Array(SpeechLimits.maxBytes + 1)),
    /too large/,
  );
});

Deno.test("quiet hours: across midnight, in the given time zone, start == end is off", () => {
  const q = { start: "22:00", end: "08:00", timeZone: "America/New_York" };
  // 2026-12-13 03:30 UTC = 22:30 New York (EST).
  equal(inQuietHours(q, new Date("2026-12-13T03:30:00Z")), true);
  // 13:00 UTC = 08:00 New York: end is exclusive.
  equal(inQuietHours(q, new Date("2026-12-13T13:00:00Z")), false);
  equal(inQuietHours(q, new Date("2026-12-13T17:00:00Z")), false);
  equal(
    inQuietHours({ ...q, end: "22:00" }, new Date("2026-12-13T03:30:00Z")),
    false,
  );
  equal(inQuietHours(undefined, new Date()), false);
  equal(
    model.globalArguments.safeParse({
      baseUrl: base,
      quietHours: { ...q, timeZone: "Mars/Olympus" },
    }).success,
    false,
  );
});

Deno.test("voiceListed matches an exact installed name only", () => {
  equal(voiceListed(listing, "Daniel"), true);
  equal(voiceListed(listing, "Ava (Premium)"), true);
  equal(voiceListed(listing, "Ava"), false);
  // Listed only as "Samantha (English (US))": not selectable by exact name.
  equal(voiceListed(listing, "Samantha"), false);
  equal(voiceListed(listing, "Sam"), false);
  equal(voiceListed(listing, "Nonexistent"), false);
});

Deno.test("phrases, voices and speak keys are validated", () => {
  const parse = (extra: Record<string, unknown>) =>
    model.globalArguments.safeParse({ baseUrl: base, ...extra }).success;
  equal(parse({ phrases: { backup_done: TEXT } }), true);
  for (const key of ["Backup", "backup-done", "a:b", "", "x".repeat(33)]) {
    equal(parse({ phrases: { [key]: TEXT } }), false, key);
  }
  for (
    const text of ["", "x".repeat(201), "line\nbreak", "bidi‮", "zero​width"]
  ) {
    equal(parse({ phrases: { k: text } }), false, JSON.stringify(text));
  }
  equal(parse({ speechVoice: "Karen" }), false);
  equal(parse({ speechVoices: ["Karen"], speechVoice: "Karen" }), true);
  equal(
    parse({
      speechVoices: ["Ava (Premium)", "Zoe (Premium)"],
      speechVoice: "Ava (Premium)",
    }),
    true,
  );
  equal(WriteKey.safeParse("speak:backup_done").success, true);
  equal(WriteKey.safeParse("speak:backup_done:quiet-hours").success, true);
  equal(WriteKey.safeParse("speak:Backup").success, false);
  equal(speakKey("x", true), "speak:x:quiet-hours");
});

Deno.test("speak refuses before any write: gate, phrase, quiet hours, approval", async () => {
  fakeSay();
  const night = new Date("2026-12-13T03:30:00Z");
  const day = new Date("2026-12-13T17:00:00Z");
  const quietHours = {
    start: "22:00",
    end: "08:00",
    timeZone: "America/New_York",
  };
  const cases: [Record<string, unknown>, Record<string, unknown>, Date][] = [
    [{ writesEnabled: false }, approve, day],
    [{}, { phrase: "unknown", approved: "speak:unknown" }, day],
    // An inherited name is not a phrase, even when allowlisted.
    [{ allowedWrites: ["speak:constructor"] }, {
      phrase: "constructor",
      approved: "speak:constructor",
    }, day],
    [{}, { ...approve, approved: "speak:other" }, day],
    [{ quietHours }, approve, night],
    [{ quietHours }, { ...approve, quietHoursOverride: true }, night],
    [{ quietHours }, { ...approve, quietHoursOverride: true }, day],
    [{ allowedWrites: ["speak:backup_done"], quietHours }, {
      phrase: "backup_done",
      approved: "speak:backup_done:quiet-hours",
      quietHoursOverride: true,
    }, night],
  ];
  for (const [config, args, when] of cases) {
    speakDeps.now = () => when;
    const { ctx, writes } = context(config);
    let calls: Call[] = [];
    await rejects(
      withDaemon({}, () => speak(ctx, args)).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
      (error: Error) =>
        error instanceof GateError || /writesEnabled/.test(String(error)),
      JSON.stringify(args),
    );
    equal([writesOf(calls), writes], [[], []], JSON.stringify(args));
  }
});

Deno.test("speak in quiet hours works with the override and its own approval", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T03:30:00Z");
  const { ctx, writes } = context({
    quietHours: { start: "22:00", end: "08:00", timeZone: "America/New_York" },
  });
  await withDaemon({}, () =>
    speak(ctx, {
      phrase: "backup_done",
      approved: "speak:backup_done:quiet-hours",
      quietHoursOverride: true,
    }));
  const last = writes.filter((w) => w.spec === "speech").at(-1)?.data;
  equal([last?.outcome, last?.quietHoursOverride], ["played", true]);
});

Deno.test("speak, cache miss: budget then pending, private text file, upload our name, wobble off, play, no text stored", async () => {
  const sayCalls = fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const { ctx, writes, store } = context();
  const { calls } = await withDaemon({}, () => speak(ctx, approve));
  equal(sayCalls.length, 1);
  equal([sayCalls[0].voice, sayCalls[0].text, sayCalls[0].mode], [
    "Daniel",
    TEXT,
    0o600,
  ]);
  const sequence = writesOf(calls).map((c) => `${c.method} ${c.path}`);
  equal(sequence, [
    "POST /api/media/sounds/upload",
    "POST /api/media/wobbling/disable",
    "POST /api/media/play_sound",
  ]);
  const upload = writesOf(calls)[0];
  const play = writesOf(calls)[2];
  equal(/^swamp-[0-9a-f]{16}-00000000\.wav$/.test(upload.fileName ?? ""), true);
  equal(JSON.parse(play.body ?? "{}"), { file: upload.fileName });
  // Budget and pending record come before any robot write.
  equal(writes.slice(0, 2).map((w) => [w.spec, w.data.outcome ?? "budget"]), [
    ["speakBudget", "budget"],
    ["speech", "pending"],
  ]);
  const last = writes.filter((w) => w.spec === "speech").at(-1)!.data;
  equal([last.outcome, last.requestSent, last.uploadedName], [
    "played",
    true,
    upload.fileName,
  ]);
  for (const w of writes) {
    equal(JSON.stringify(w.data).includes(TEXT), false, w.spec);
    equal(JSON.stringify(w.data).includes(hardwareId), false, w.spec);
  }
  const ledger = store["sound-ledger"] as {
    salt: string;
    entries: Record<string, unknown>[];
  };
  // Nothing derived from the hardware_id, the phrase text or the audio.
  equal(Object.keys(ledger).sort(), [
    "entries",
    "nextSeq",
    "retired",
    "retiredTruncated",
    "salt",
  ]);
  equal(ledger.entries.map((e) => Object.keys(e).sort()), [
    ["name", "phraseKey", "uploadedAt"],
  ]);
  equal(ledger.entries.map((e) => e.name), [upload.fileName]);
});

Deno.test("no audio cache: the same phrase again synthesizes and uploads a new file", async () => {
  const sayCalls = fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const first = context();
  const { calls: firstCalls } = await withDaemon(
    {},
    () => speak(first.ctx, approve),
  );
  const name = writesOf(firstCalls)[0].fileName!;
  speakDeps.now = () => new Date("2026-12-13T17:01:00Z");
  const second = context({}, first.store);
  const { calls } = await withDaemon({
    "GET /api/media/sounds": Response.json({ files: [name] }),
  }, () => speak(second.ctx, approve));
  equal(sayCalls.length, 2);
  equal(writesOf(calls).map((c) => c.path), [
    "/api/media/sounds/upload",
    "/api/media/wobbling/disable",
    "/api/media/play_sound",
  ]);
  const next = writesOf(calls)[0].fileName!;
  equal(next === name, false);
  equal(JSON.parse(writesOf(calls)[2].body ?? "{}"), { file: next });
});

Deno.test("a ledger entry the daemon no longer lists is removed durably and re-uploaded under a fresh name", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const first = context();
  const { calls: c1 } = await withDaemon({}, () => speak(first.ctx, approve));
  const oldName = writesOf(c1)[0].fileName!;
  speakDeps.now = () => new Date("2026-12-13T17:01:00Z");
  const second = context({}, first.store);
  const { calls } = await withDaemon({}, () => speak(second.ctx, approve));
  const newName = writesOf(calls)[0].fileName!;
  equal(newName === oldName, false);
  equal(/^swamp-[0-9a-f]{16}-[0-9a-f]{8}\.wav$/.test(newName), true);
  // The removal ledger write comes before the upload's ledger write.
  const ledgers = second.writes.filter((w) => w.spec === "soundLedger")
    .map((w) => (w.data.entries as { name: string }[]).map((e) => e.name));
  equal(ledgers[0], []);
  equal(ledgers.at(-1), [newName]);
});

Deno.test("an unowned listed name is never replaced: a fresh name is used", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const probe = context();
  const { calls: c1 } = await withDaemon({}, () => speak(probe.ctx, approve));
  const contentName = writesOf(c1)[0].fileName!;
  const { ctx } = context();
  const { calls } = await withDaemon({
    "GET /api/media/sounds": Response.json({ files: [contentName] }),
  }, () => speak(ctx, approve));
  const used = writesOf(calls)[0].fileName!;
  equal(used === contentName, false);
  equal(/^swamp-[0-9a-f]{16}-[0-9a-f]{8}\.wav$/.test(used), true);
  equal(calls.some((c) => c.method === "DELETE"), false);
});

Deno.test("a ledger from an earlier version or another robot: unlisted names are retired, nothing is deleted, old fields are dropped", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const salt = "00".repeat(16);
  // The form earlier versions stored: robotTag, cacheKey and wavSha256.
  const stale = {
    salt,
    robotTag: await sha256Hex("old-tag"),
    retired: [],
    nextSeq: 0,
    entries: await Promise.all(Array.from({ length: 25 }, async (_, i) => ({
      name: `swamp-${(i + 1).toString(16).padStart(16, "0")}.wav`,
      phraseKey: "backup_done",
      cacheKey: await sha256Hex(`x${i}`),
      wavSha256: await sha256Hex(`y${i}`),
      uploadedAt: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(),
    }))),
  };
  const { ctx, store, writes } = context({}, { "sound-ledger": stale });
  const { calls } = await withDaemon({}, () => speak(ctx, approve));
  equal(calls.some((c) => c.method === "DELETE"), false);
  const ledger = store["sound-ledger"] as {
    entries: Record<string, unknown>[];
    retired: string[];
  };
  equal(ledger.entries.length, 1);
  equal(ledger.retired.length, 25);
  equal((ledger as { retiredTruncated?: boolean }).retiredTruncated, false);
  for (const w of writes.filter((w) => w.spec === "soundLedger")) {
    const text = JSON.stringify(w.data);
    for (const field of ["robotTag", "cacheKey", "wavSha256"]) {
      equal(text.includes(field), false, field);
    }
  }
});

Deno.test("cleanup deletes only the oldest ledger-owned files beyond the limit", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const salt = "11".repeat(16);
  const entries = await Promise.all(
    Array.from({ length: SpeakLimits.maxOwnedFiles }, async (_, i) => ({
      name: `swamp-${(i + 1).toString(16).padStart(16, "0")}.wav`,
      phraseKey: "other",
      cacheKey: await sha256Hex(`x${i}`),
      wavSha256: await sha256Hex(`y${i}`),
      uploadedAt: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(),
    })),
  );
  const ledger = {
    salt,
    entries,
    retired: [],
    nextSeq: 0,
  };
  const { ctx, store } = context({}, { "sound-ledger": ledger });
  const { calls } = await withDaemon({
    "GET /api/media/sounds": Response.json({
      files: [...entries.map((e) => e.name), "someone-else.wav"],
    }),
  }, () => speak(ctx, approve));
  const deletes = calls.filter((c) => c.method === "DELETE").map((c) => c.path);
  equal(deletes, [`/api/media/sounds/${entries[0].name}`]);
  equal(
    (store["sound-ledger"] as { entries: unknown[] }).entries.length,
    SpeakLimits.maxOwnedFiles,
  );
});

Deno.test("failures record the right outcome and never replay", async () => {
  const day = new Date("2026-12-13T17:00:00Z");
  const run = async (
    replies: Record<string, Reply>,
    setup: (c: ReturnType<typeof context>) => void = () => {},
    audio?: Uint8Array,
  ) => {
    fakeSay(audio);
    speakDeps.now = () => day;
    const c = context();
    setup(c);
    let calls: Call[] = [];
    await rejects(
      withDaemon(replies, () => speak(c.ctx, approve)).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
    );
    const last = c.writes.filter((w) => w.spec === "speech").at(-1)?.data;
    return { last, calls, c };
  };
  const neverAnswers = () => Promise.reject(new TypeError("connection reset"));
  let r = await run({}, () => {}, wav(1, 22050, 0));
  equal([r.last?.outcome, r.last?.requestSent], ["synthesis-failed", false]);
  equal(writesOf(r.calls), []);
  r = await run({}, () => {
    speechDeps.listVoices = () => Promise.resolve("Karen en_AU # hi\n");
  });
  equal(r.last?.outcome, "synthesis-failed");
  r = await run({
    "POST /api/media/sounds/upload": new Response("x", { status: 500 }),
  });
  equal([r.last?.outcome, r.last?.requestSent, r.last?.httpStatuses], [
    "upload-failed",
    true,
    [500],
  ]);
  r = await run({
    "POST /api/media/sounds/upload": neverAnswers as unknown as Reply,
  });
  equal([r.last?.outcome, r.last?.requestSent], ["uncertain", null]);
  // The name reservation cannot be stored: nothing is uploaded.
  r = await run({}, (c) => c.failLedger());
  equal(r.last?.outcome, "ledger-write-failed");
  equal(writesOf(r.calls), []);
  // Reserved, uploaded, then the ownership write fails: the file is an orphan.
  r = await run({}, (c) => c.failLedgerFrom(2));
  equal(r.last?.outcome, "ledger-write-failed");
  equal(writesOf(r.calls).map((c) => c.path), ["/api/media/sounds/upload"]);
  // The record names the uploaded file, so the orphan can be traced.
  equal(r.last?.uploadedName, writesOf(r.calls)[0].fileName);
  r = await run({
    "POST /api/media/wobbling/disable": new Response("x", { status: 503 }),
  });
  equal(r.last?.outcome, "wobble-disable-failed");
  equal(r.calls.some((c) => c.path === "/api/media/play_sound"), false);
  r = await run({
    "POST /api/media/play_sound": new Response("x", { status: 500 }),
  });
  equal(r.last?.outcome, "uploaded-not-played");
  // No answer after earlier requests of this run were answered (upload,
  // wobble): requestSent stays true, not unknown.
  r = await run({
    "POST /api/media/play_sound": neverAnswers as unknown as Reply,
  });
  equal([r.last?.outcome, r.last?.requestSent], ["uncertain", true]);
  r = await run({
    "POST /api/media/wobbling/disable": neverAnswers as unknown as Reply,
  });
  equal([r.last?.outcome, r.last?.requestSent], [
    "wobble-disable-failed",
    true,
  ]);
  // Every failure kept its budget charge.
  equal(r.c.writes[0].spec, "speakBudget");
});

Deno.test("a play answered 404 is uploaded-not-played and drops the new entry durably", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const first = context();
  const { calls: c1 } = await withDaemon({}, () => speak(first.ctx, approve));
  const name = writesOf(c1)[0].fileName!;
  speakDeps.now = () => new Date("2026-12-13T17:01:00Z");
  const second = context({}, first.store);
  await rejects(withDaemon({
    "GET /api/media/sounds": Response.json({ files: [name] }),
    "POST /api/media/play_sound": new Response("gone", { status: 404 }),
  }, () => speak(second.ctx, approve)));
  equal(
    second.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
    "uploaded-not-played",
  );
  const left = second.store["sound-ledger"] as {
    entries: { name: string }[];
    retired: string[];
  };
  equal(left.entries.map((e) => e.name), [name]);
  equal(left.retired.length, 1);
});

Deno.test("rate limit, hourly budget and media state are checked before any write", async () => {
  fakeSay();
  const now = new Date("2026-12-13T17:00:00Z");
  speakDeps.now = () => now;
  const refuse = (m: string): never => {
    throw new GateError(m);
  };
  throws(
    () =>
      nextBudget(
        {
          windowStart: now.toISOString(),
          count: 1,
          lastStartedAt: new Date(now.getTime() - 5000).toISOString(),
        },
        now,
        refuse,
      ),
    /Too soon/,
  );
  throws(
    () =>
      nextBudget(
        {
          windowStart: new Date(now.getTime() - 60_000).toISOString(),
          count: 30,
          lastStartedAt: new Date(now.getTime() - 20_000).toISOString(),
        },
        now,
        refuse,
      ),
    /Hourly/,
  );
  throws(() => nextBudget({ count: "x" }, now, refuse), /invalid/);
  equal(
    nextBudget(
      {
        windowStart: new Date(now.getTime() - 3_700_000).toISOString(),
        count: 30,
        lastStartedAt: new Date(now.getTime() - 20_000).toISOString(),
      },
      now,
      refuse,
    ).count,
    1,
  );
  for (
    const media of [
      { available: false, released: false, no_media: false },
      { available: true, released: true, no_media: false },
      { available: true, released: false, no_media: true },
    ]
  ) {
    const { ctx, writes } = context();
    let calls: Call[] = [];
    await rejects(
      withDaemon(
        { "GET /api/media/status": Response.json(media) },
        () => speak(ctx, approve),
      )
        .catch((e) => {
          calls = (e as { calls?: Call[] }).calls ?? [];
          throw e;
        }),
      (error: Error) => error instanceof GateError,
    );
    equal([writesOf(calls), writes], [[], []]);
  }
});

Deno.test("only owned generated names are ever sent to play_sound or DELETE", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const { ctx } = context();
  const { calls } = await withDaemon({}, () => speak(ctx, approve));
  for (const c of calls) {
    if (c.path === "/api/media/play_sound") {
      equal(
        /^swamp-[0-9a-f]{16}(-[0-9a-f]{8})?\.wav$/.test(
          JSON.parse(c.body!).file,
        ),
        true,
      );
    }
    if (c.method === "DELETE") {
      equal(
        /\/api\/media\/sounds\/swamp-[0-9a-f]{16}(-[0-9a-f]{8})?\.wav$/.test(
          c.path,
        ),
        true,
      );
    }
  }
});

Deno.test("in quiet hours the override is required even with the quiet-hours approval", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T03:30:00Z");
  const { ctx, writes } = context({
    quietHours: { start: "22:00", end: "08:00", timeZone: "America/New_York" },
  });
  await rejects(
    withDaemon({}, () =>
      speak(ctx, {
        phrase: "backup_done",
        approved: "speak:backup_done:quiet-hours",
      })),
    /Quiet hours/,
  );
  equal(writes, []);
});

Deno.test("WAV check refuses an inconsistent RIFF length, a truncated chunk and an incomplete frame", () => {
  const good = wav();
  const badRiff = good.slice();
  new DataView(badRiff.buffer).setUint32(4, good.byteLength, true);
  throws(() => checkWav(badRiff), /RIFF length/);
  const truncated = good.slice(0, good.byteLength - 100);
  new DataView(truncated.buffer).setUint32(4, truncated.byteLength - 8, true);
  throws(() => checkWav(truncated), /truncated chunk/);
  const odd = new Uint8Array(good.byteLength + 1);
  odd.set(good);
  const v = new DataView(odd.buffer);
  v.setUint32(4, odd.byteLength - 8, true);
  v.setUint32(40, good.byteLength - 44 + 1, true);
  throws(() => checkWav(odd), /incomplete PCM frame/);
});

Deno.test("a name retired after a 404 is never reused in a later run", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const first = context();
  const { calls: c1 } = await withDaemon({}, () => speak(first.ctx, approve));
  const name = writesOf(c1)[0].fileName!;
  speakDeps.now = () => new Date("2026-12-13T17:01:00Z");
  const second = context({}, first.store);
  let c2: Call[] = [];
  await rejects(
    withDaemon({
      "GET /api/media/sounds": Response.json({ files: [name] }),
      "POST /api/media/play_sound": new Response("gone", { status: 404 }),
    }, () => speak(second.ctx, approve)).catch((error) => {
      c2 = (error as { calls: Call[] }).calls;
      throw error;
    }),
  );
  const gone = writesOf(c2)[0].fileName!;
  equal((second.store["sound-ledger"] as { retired: string[] }).retired, [
    gone,
  ]);
  speakDeps.now = () => new Date("2026-12-13T17:02:00Z");
  const third = context({}, second.store);
  const { calls } = await withDaemon({}, () => speak(third.ctx, approve));
  const used = writesOf(calls)[0].fileName!;
  equal(used === name || used === gone, false);
  equal(/^swamp-[0-9a-f]{16}-[0-9a-f]{8}\.wav$/.test(used), true);
});

Deno.test("a failed ledger removal after a 404 fails closed", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const first = context();
  const { calls: c1 } = await withDaemon({}, () => speak(first.ctx, approve));
  const name = writesOf(c1)[0].fileName!;
  speakDeps.now = () => new Date("2026-12-13T17:01:00Z");
  const second = context({}, first.store);
  second.failLedger();
  await rejects(withDaemon({
    "GET /api/media/sounds": Response.json({ files: [name] }),
    "POST /api/media/play_sound": new Response("gone", { status: 404 }),
  }, () => speak(second.ctx, approve)));
  equal(
    second.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
    "ledger-write-failed",
  );
});

Deno.test("listed names are skipped: the next free sequence number is used and stored before upload", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const probe = context();
  const { calls: c1 } = await withDaemon({}, () => speak(probe.ctx, approve));
  const first = writesOf(c1)[0].fileName!;
  const stem = first.slice(0, -"-00000000.wav".length);
  speakDeps.now = () => new Date("2026-12-13T17:01:00Z");
  const { ctx, writes } = context({}, probe.store);
  const { calls } = await withDaemon({
    // The first file is gone (retired); seq 1 and 2 are taken by other files.
    "GET /api/media/sounds": Response.json({
      files: [`${stem}-00000001.wav`, `${stem}-00000002.wav`],
    }),
  }, () => speak(ctx, approve));
  equal(writesOf(calls)[0].fileName, `${stem}-00000003.wav`);
  // The reservation (nextSeq 4) was stored before the upload's ownership write.
  const seqs = writes.filter((w) => w.spec === "soundLedger").map((w) =>
    w.data.nextSeq
  );
  equal(seqs.slice(-2), [4, 4]);
});

Deno.test("two definitions never generate the same name, even after the robot's files are cleared", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const a = context();
  const { calls: ca } = await withDaemon({}, () => speak(a.ctx, approve));
  const nameA = writesOf(ca)[0].fileName!;
  // The robot reboots (list cleared); definition B says the same phrase.
  const b = context();
  const { calls: cb } = await withDaemon({}, () => speak(b.ctx, approve));
  const nameB = writesOf(cb)[0].fileName!;
  equal(nameA === nameB, false);
  // A runs again: its own file is gone, B's is listed. A never touches B's file.
  speakDeps.now = () => new Date("2026-12-13T17:01:00Z");
  const a2 = context({}, a.store);
  const { calls } = await withDaemon({
    "GET /api/media/sounds": Response.json({ files: [nameB] }),
  }, () => speak(a2.ctx, approve));
  const used = writesOf(calls)[0].fileName!;
  equal(used === nameB, false);
  equal(calls.some((c) => c.method === "DELETE"), false);
  equal(
    (a2.store["sound-ledger"] as { entries: { name: string }[] }).entries.some((
      e,
    ) => e.name === nameB),
    false,
  );
});

Deno.test("capacity is enforced before upload; missing owned files are reconciled, a DELETE 404 is already gone, other errors stop", async () => {
  const salt = "22".repeat(16);
  const mk = async () => {
    const entries = await Promise.all(
      Array.from({ length: SpeakLimits.maxOwnedFiles }, async (_, i) => ({
        name: `swamp-${(i + 1).toString(16).padStart(16, "0")}.wav`,
        phraseKey: "other",
        cacheKey: await sha256Hex(`x${i}`),
        wavSha256: await sha256Hex(`y${i}`),
        uploadedAt: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(),
      })),
    );
    return {
      salt,
      entries,
      retired: [],
      nextSeq: 0,
    };
  };
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  // Oldest owned file is missing from the robot: reconciled, no DELETE needed.
  let ledger = await mk();
  let c = context({}, { "sound-ledger": ledger });
  let r = await withDaemon({
    "GET /api/media/sounds": Response.json({
      files: ledger.entries.slice(1).map((e) => e.name),
    }),
  }, () => speak(c.ctx, approve));
  equal(r.calls.filter((x) => x.method === "DELETE").length, 0);
  equal((c.store["sound-ledger"] as { retired: string[] }).retired, [
    ledger.entries[0].name,
  ]);
  // Listed but DELETE answers 404: treated as gone, upload goes on.
  ledger = await mk();
  c = context({}, { "sound-ledger": ledger });
  r = await withDaemon({
    "GET /api/media/sounds": Response.json({
      files: ledger.entries.map((e) => e.name),
    }),
    [`DELETE /api/media/sounds/${ledger.entries[0].name}`]: new Response(
      "gone",
      { status: 404 },
    ),
  }, () => speak(c.ctx, approve));
  equal(writesOf(r.calls).map((x) => x.method), [
    "DELETE",
    "POST",
    "POST",
    "POST",
  ]);
  // DELETE answers 500: cleanup-failed, nothing uploaded.
  ledger = await mk();
  c = context({}, { "sound-ledger": ledger });
  let calls: Call[] = [];
  await rejects(
    withDaemon({
      "GET /api/media/sounds": Response.json({
        files: ledger.entries.map((e) => e.name),
      }),
      [`DELETE /api/media/sounds/${ledger.entries[0].name}`]: new Response(
        "x",
        { status: 500 },
      ),
    }, () => speak(c.ctx, approve)).catch((e) => {
      calls = (e as { calls?: Call[] }).calls ?? [];
      throw e;
    }),
  );
  equal(
    c.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
    "cleanup-failed",
  );
  equal(calls.some((x) => x.path === "/api/media/sounds/upload"), false);
  // DELETE answers 204: only 200 counts as deleted, so cleanup-failed.
  ledger = await mk();
  c = context({}, { "sound-ledger": ledger });
  calls = [];
  await rejects(
    withDaemon({
      "GET /api/media/sounds": Response.json({
        files: ledger.entries.map((e) => e.name),
      }),
      [`DELETE /api/media/sounds/${ledger.entries[0].name}`]: new Response(
        null,
        { status: 204 },
      ),
    }, () => speak(c.ctx, approve)).catch((e) => {
      calls = (e as { calls?: Call[] }).calls ?? [];
      throw e;
    }),
  );
  const last = c.writes.filter((w) => w.spec === "speech").at(-1)?.data;
  equal([last?.outcome, last?.httpStatuses, last?.deletedOwnedFiles], [
    "cleanup-failed",
    [204],
    0,
  ]);
  equal(calls.some((x) => x.path === "/api/media/sounds/upload"), false);
});

Deno.test("cancellation during the sound list is cancelled, and nothing is synthesized", async () => {
  const sayCalls = fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const controller = new AbortController();
  const c = context({}, {}, controller.signal);
  let calls: Call[] = [];
  await rejects(
    withDaemon({
      "GET /api/media/sounds": () => {
        controller.abort();
        return Response.json({ files: [] });
      },
    }, () => speak(c.ctx, approve)).catch((e) => {
      calls = (e as { calls?: Call[] }).calls ?? [];
      throw e;
    }),
  );
  equal(
    c.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
    "cancelled",
  );
  equal(sayCalls.length, 0);
  equal(writesOf(calls), []);
});

Deno.test("only HTTP 200 counts: a 202 play answer is not played", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const c = context();
  await rejects(withDaemon({
    "POST /api/media/play_sound": new Response(null, { status: 202 }),
  }, () => speak(c.ctx, approve)));
  const last = c.writes.filter((w) => w.spec === "speech").at(-1)?.data;
  equal([last?.outcome, (last?.httpStatuses as number[]).at(-1)], [
    "uploaded-not-played",
    202,
  ]);
});

Deno.test("a sound-list request that fails after a cancellation is cancelled, not play-failed", async () => {
  const sayCalls = fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const controller = new AbortController();
  const c = context({}, {}, controller.signal);
  await rejects(
    withDaemon({
      "GET /api/media/sounds": () => {
        controller.abort();
        return Promise.reject(new DOMException("aborted", "AbortError"));
      },
    }, () => speak(c.ctx, approve)),
  );
  equal(
    c.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
    "cancelled",
  );
  equal(sayCalls.length, 0);
});

Deno.test("an unreadable or invalid ledger refuses before any write", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  for (const setup of ["invalid", "unreadable"]) {
    const c = context(
      {},
      setup === "invalid" ? { "sound-ledger": { salt: "x" } } : {},
    );
    if (setup === "unreadable") {
      c.ctx.readResource = (name: string) =>
        name === "sound-ledger"
          ? Promise.reject(new Error("io"))
          : Promise.resolve(null);
    }
    let calls: Call[] = [];
    await rejects(
      withDaemon({}, () => speak(c.ctx, approve)).catch((e) => {
        calls = (e as { calls?: Call[] }).calls ?? [];
        throw e;
      }),
      (error: Error) => error instanceof GateError,
    );
    equal([writesOf(calls), c.writes], [[], []], setup);
  }
});

Deno.test("a cancellation during the voice lookup does not start say", async () => {
  const sayCalls = fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const controller = new AbortController();
  speechDeps.listVoices = () => {
    controller.abort();
    return Promise.resolve(listing);
  };
  const c = context({}, {}, controller.signal);
  await rejects(withDaemon({}, () => speak(c.ctx, approve)));
  equal(sayCalls.length, 0);
  equal(
    c.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
    "cancelled",
  );
});

Deno.test("WAV check walks every chunk: a truncated chunk after the data chunk is refused", () => {
  const good = wav();
  const extra = new Uint8Array(good.byteLength + 12);
  extra.set(good);
  const v = new DataView(extra.buffer);
  // A LIST chunk header claiming 100 bytes, with only 4 present.
  [..."LIST"].forEach((ch, i) =>
    v.setUint8(good.byteLength + i, ch.charCodeAt(0))
  );
  v.setUint32(good.byteLength + 4, 100, true);
  v.setUint32(4, extra.byteLength - 8, true);
  throws(() => checkWav(extra), /truncated chunk/);
});

Deno.test("WAV check refuses stray bytes after the last chunk", () => {
  const good = wav();
  const extra = new Uint8Array(good.byteLength + 4);
  extra.set(good);
  new DataView(extra.buffer).setUint32(4, extra.byteLength - 8, true);
  throws(() => checkWav(extra), /trailing bytes/);
});

Deno.test("a stored ledger without nextSeq or retired is invalid and refuses", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const salt = "33".repeat(16);
  for (
    const ledger of [
      { salt, entries: [], retired: [] },
      { salt, entries: [], nextSeq: 5 },
    ]
  ) {
    const c = context({}, { "sound-ledger": ledger });
    await rejects(
      withDaemon({}, () => speak(c.ctx, approve)),
      (error: Error) => error instanceof GateError,
    );
    equal(c.writes, []);
  }
});

Deno.test("WAV check refuses a second fmt chunk and data before fmt", () => {
  const good = wav();
  // Insert a second 16-byte fmt chunk (rate 48000) after the data chunk.
  const second = new Uint8Array(good.byteLength + 24);
  second.set(good);
  const v = new DataView(second.buffer);
  const o = good.byteLength;
  [..."fmt "].forEach((ch, i) => v.setUint8(o + i, ch.charCodeAt(0)));
  v.setUint32(o + 4, 16, true);
  v.setUint16(o + 8, 1, true);
  v.setUint16(o + 10, 1, true);
  v.setUint32(o + 12, 48000, true);
  v.setUint32(o + 16, 96000, true);
  v.setUint16(o + 20, 2, true);
  v.setUint16(o + 22, 16, true);
  v.setUint32(4, second.byteLength - 8, true);
  throws(() => checkWav(second), /two fmt chunks/);
  // Swap the order: data first, then fmt.
  const dataLen = good.byteLength - 44;
  const swapped = new Uint8Array(good.byteLength);
  swapped.set(good.subarray(0, 12), 0);
  swapped.set(good.subarray(36), 12);
  swapped.set(good.subarray(12, 36), 12 + 8 + dataLen);
  throws(() => checkWav(swapped), /data before fmt/);
});

Deno.test("a DELETE answered 404 counts as answered: a later cancellation records requestSent true", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const salt = "44".repeat(16);
  const entries = await Promise.all(
    Array.from({ length: SpeakLimits.maxOwnedFiles }, async (_, i) => ({
      name: `swamp-${(i + 1).toString(16).padStart(16, "0")}.wav`,
      phraseKey: "other",
      cacheKey: await sha256Hex(`x${i}`),
      wavSha256: await sha256Hex(`y${i}`),
      uploadedAt: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(),
    })),
  );
  const ledger = {
    salt,
    entries,
    retired: [],
    nextSeq: 0,
  };
  const controller = new AbortController();
  const c = context({}, { "sound-ledger": ledger }, controller.signal);
  await rejects(withDaemon({
    "GET /api/media/sounds": Response.json({
      files: entries.map((e) => e.name),
    }),
    [`DELETE /api/media/sounds/${entries[0].name}`]: () => {
      controller.abort();
      return new Response("gone", { status: 404 });
    },
  }, () => speak(c.ctx, approve)));
  const last = c.writes.filter((w) => w.spec === "speech").at(-1)?.data;
  equal([last?.outcome, last?.requestSent, last?.deletedOwnedFiles], [
    "cancelled",
    true,
    0,
  ]);
});

Deno.test("speak refuses unless the app lock is free: no synthesis, no upload, no record", async () => {
  for (
    const lock of [
      Response.json({ state: "local_app", holder_name: "some_app" }),
      Response.json({ state: "remote_session", holder_name: null }),
      Response.json({ state: "paused", holder_name: null }),
      Response.json({ mode: "enabled" }),
      new Response("boom", { status: 500 }),
    ]
  ) {
    const sayCalls = fakeSay();
    speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
    const { ctx, writes } = context();
    let calls: Call[] = [];
    await rejects(
      withDaemon(
        { "GET /api/daemon/robot-app-lock-status": lock },
        () => speak(ctx, approve),
      ).catch((error) => {
        calls = (error as { calls: Call[] }).calls;
        throw error;
      }),
      (e: Error) =>
        e instanceof GateError && /in use|App lock status/.test(e.message),
    );
    equal(sayCalls.length, 0);
    equal(writesOf(calls), []);
    equal(writes, []);
  }
});

Deno.test("speak stops with lock-held when an app takes the robot during the run", async () => {
  for (
    const [freeReads, sent, said] of [
      // Held after synthesis: no delete, no upload.
      [1, [], 1],
      // Held before wobble: uploaded, not played.
      [2, ["/api/media/sounds/upload"], 1],
      // Held before play: wobble off, no play.
      [3, ["/api/media/sounds/upload", "/api/media/wobbling/disable"], 1],
    ] as const
  ) {
    const sayCalls = fakeSay();
    speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
    const { ctx, writes } = context();
    let reads = 0;
    let calls: Call[] = [];
    await rejects(
      withDaemon({
        "GET /api/daemon/robot-app-lock-status": () =>
          Response.json(
            reads++ < freeReads
              ? freeLock
              : { state: "local_app", holder_name: "some_app" },
          ),
      }, () => speak(ctx, approve)).catch((error) => {
        calls = (error as { calls: Call[] }).calls;
        throw error;
      }),
      /taken during this run \(lock local_app\); not playing/,
    );
    equal(sayCalls.length, said);
    equal(writesOf(calls).map((c) => c.path), [...sent]);
    const last = writes.filter((w) => w.spec === "speech").at(-1)!.data;
    equal(last.outcome, "lock-held");
  }
});

Deno.test("full ledger: a lock taken after the DELETE stops before the upload", async () => {
  const sayCalls = fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const salt = "11".repeat(16);
  const entries = await Promise.all(
    Array.from({ length: SpeakLimits.maxOwnedFiles }, async (_, i) => ({
      name: `swamp-${(i + 1).toString(16).padStart(16, "0")}.wav`,
      phraseKey: "other",
      cacheKey: await sha256Hex(`x${i}`),
      wavSha256: await sha256Hex(`y${i}`),
      uploadedAt: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(),
    })),
  );
  const ledger = {
    salt,
    entries,
    retired: [],
    nextSeq: 0,
  };
  const { ctx, writes } = context({}, { "sound-ledger": ledger });
  // Reads: entry check, before the DELETE (free), before the upload (held).
  let reads = 0;
  let calls: Call[] = [];
  await rejects(
    withDaemon({
      "GET /api/daemon/robot-app-lock-status": () =>
        Response.json(
          reads++ < 2
            ? freeLock
            : { state: "local_app", holder_name: "some_app" },
        ),
      "GET /api/media/sounds": Response.json({
        files: entries.map((e) => e.name),
      }),
    }, () => speak(ctx, approve)).catch((error) => {
      calls = (error as { calls: Call[] }).calls;
      throw error;
    }),
    /taken during this run \(lock local_app\); not playing/,
  );
  equal(sayCalls.length, 1);
  equal(writesOf(calls).map((c) => `${c.method} ${c.path}`), [
    `DELETE /api/media/sounds/${entries[0].name}`,
  ]);
  const records = writes.filter((w) => w.spec === "speech").map((w) => w.data);
  equal(records.map((r) => r.outcome), ["pending", "lock-held"]);
  equal(records[1].requestSent, true);
});

Deno.test("speak: quiet hours that begin during synthesis or upload stop play", async () => {
  const sayCalls = fakeSay();
  const quietHours = {
    start: "22:00",
    end: "08:00",
    timeZone: "America/New_York",
  };
  // 21:59:59 New York at the start; quiet hours begin at the lock read
  // before play (entry, before upload, before wobble, before play).
  let quiet = false;
  speakDeps.now = () =>
    quiet ? new Date("2026-12-14T03:00:01Z") : new Date("2026-12-14T02:59:59Z");
  const { ctx, writes } = context({ quietHours });
  let reads = 0;
  let calls: Call[] = [];
  await rejects(
    withDaemon({
      "GET /api/daemon/robot-app-lock-status": () => {
        if (++reads === 4) quiet = true;
        return Response.json(freeLock);
      },
    }, () => speak(ctx, approve)).catch((error) => {
      calls = (error as { calls: Call[] }).calls;
      throw error;
    }),
    /Quiet hours began during this run; not playing/,
  );
  equal(reads, 4);
  equal(sayCalls.length, 1);
  equal(
    writesOf(calls).some((c) => c.path === "/api/media/play_sound"),
    false,
  );
  const records = writes.filter((w) => w.spec === "speech").map((w) => w.data);
  equal(records.at(-1)!.outcome, "quiet-hours-started");
  equal(records.at(-1)!.requestSent, true);
});

Deno.test("nothing stored or sent as a name is derived from the hardware_id, the phrase text or the audio", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const c = context();
  const { calls } = await withDaemon({}, () => speak(c.ctx, approve));
  const audio = wav();
  const derived = [
    await sha256Hex(hardwareId),
    await sha256Hex(`say\nDaniel\nLEI16@22050\n${TEXT}`),
    await sha256Hex(audio),
  ];
  const stored = JSON.stringify(c.writes.map((w) => w.data));
  const fileName = writesOf(calls)[0].fileName!;
  for (const d of derived) {
    equal(stored.includes(d.slice(0, 8)), false);
    equal(fileName.includes(d.slice(0, 8)), false);
  }
  equal(stored.includes(hardwareId), false);
  equal(stored.includes(TEXT), false);
});

Deno.test("retired names past 256 are dropped oldest first and retiredTruncated is set", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const name = (i: number) => `swamp-${i.toString(16).padStart(16, "0")}.wav`;
  const stored = {
    salt: "00".repeat(16),
    retired: Array.from({ length: 250 }, (_, i) => name(1000 + i)),
    nextSeq: 0,
    entries: Array.from({ length: 10 }, (_, i) => ({
      name: name(i + 1),
      phraseKey: "backup_done",
      uploadedAt: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(),
    })),
  };
  const { ctx, store } = context({}, { "sound-ledger": stored });
  await withDaemon({}, () => speak(ctx, approve));
  const ledger = store["sound-ledger"] as {
    retired: string[];
    retiredTruncated: boolean;
  };
  equal(ledger.retired.length, 256);
  equal(ledger.retired[0], name(1004));
  equal(ledger.retired.at(-1), name(10));
  equal(ledger.retiredTruncated, true);
});

Deno.test("the caller's cancel signal reaches both say calls; a cancel during say is cancelled", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const controller = new AbortController();
  const seen: (AbortSignal | undefined)[] = [];
  speechDeps.listVoices = (signal) => {
    seen.push(signal);
    return Promise.resolve(listing);
  };
  speechDeps.runSay = (_voice, _text, _out, signal) => {
    seen.push(signal);
    controller.abort();
    return Promise.reject(new DOMException("aborted", "AbortError"));
  };
  const c = context({}, {}, controller.signal);
  let calls: Call[] = [];
  await rejects(
    withDaemon({}, () => speak(c.ctx, approve)).catch((e) => {
      calls = (e as { calls?: Call[] }).calls ?? [];
      throw e;
    }),
    /Speak cancelled/,
  );
  equal(seen, [controller.signal, controller.signal]);
  equal(
    c.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
    "cancelled",
  );
  equal(writesOf(calls), []);
});

Deno.test("a temp folder that cannot be removed gives a warning, and speak goes on", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  let dir = "";
  speechDeps.runSay = async (_voice, textPath, outPath) => {
    await Deno.writeFile(outPath, wav());
    dir = textPath.slice(0, textPath.lastIndexOf("/"));
    await Deno.chmod(dir, 0o500); // the folder's files cannot be removed
  };
  const c = context();
  const warnings: string[] = [];
  Object.assign(c.ctx.logger, {
    warning: (message: string) => warnings.push(message),
  });
  try {
    await withDaemon({}, () => speak(c.ctx, approve));
    equal(warnings, ["Could not remove the speech temp folder"]);
    equal(
      c.writes.filter((w) => w.spec === "speech").at(-1)?.data.outcome,
      "played",
    );
  } finally {
    await Deno.chmod(dir, 0o700);
    await Deno.remove(dir, { recursive: true });
  }
});

Deno.test("speak logs its start, finish and failure at info level (the wrapper all methods use)", async () => {
  fakeSay();
  speakDeps.now = () => new Date("2026-12-13T17:00:00Z");
  const c = context();
  const infos: string[] = [];
  Object.assign(c.ctx.logger, {
    info: (message: string, { method }: Record<string, string>) =>
      infos.push(message.replace("{method}", method)),
  });
  await withDaemon({}, () => speak(c.ctx, approve));
  equal(infos, ["Reachy Mini speak started", "Reachy Mini speak finished"]);
  infos.length = 0;
  await rejects(speak(c.ctx, { phrase: "backup_done", approved: "speak:x" }));
  equal(infos, ["Reachy Mini speak started", "Reachy Mini speak failed"]);
});
