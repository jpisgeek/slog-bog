// Speech helpers for the `speak` method: phrase and voice checks, quiet hours,
// macOS `say` synthesis, WAV checks, and the robot-side ownership ledger.
// Design: speech-packet.md revision 5 (fixed phrases only; no free text; no
// wobble). Nothing here talks to the robot; reachy_mini.ts does that.
import { z } from "npm:zod@4";

/** A phrase key. No `:` or `-`, so approvals cannot collide. */
export const PhraseKey = z.string().regex(/^[a-z0-9_]{1,32}$/);

// Printable text: letters, digits, spaces and common punctuation. No control,
// bidi or zero-width characters.
const PhraseTextPattern = /^[\p{L}\p{N} .,;:!?'"()&%+\/-]{1,200}$/u;

/** A phrase text: 1 to 200 printable characters. */
export const PhraseText = z.string().regex(PhraseTextPattern);

/** Phrase map: key to text, at most 64 phrases. */
export const Phrases = z.record(PhraseKey, PhraseText).refine(
  (map) => Object.keys(map).length <= 64,
  "At most 64 phrases",
);

/** A macOS voice name, for example `Samantha` or `Ava (Premium)`. */
export const VoiceName = z.string().regex(/^[A-Za-z][A-Za-z0-9 ()._-]{0,63}$/);

const HourMinute = z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/);

/** Quiet hours in an IANA time zone. start == end means no quiet hours. */
export const QuietHours = z.strictObject({
  start: HourMinute,
  end: HourMinute,
  timeZone: z.string().min(1).max(64).refine((zone) => {
    try {
      new Intl.DateTimeFormat("en-US", { timeZone: zone });
      return true;
    } catch {
      return false;
    }
  }, "Unknown IANA time zone"),
});
export type QuietHours = z.infer<typeof QuietHours>;

/** True when `now` falls inside the quiet-hours window (end exclusive). */
export function inQuietHours(
  quiet: QuietHours | undefined,
  now: Date,
): boolean {
  if (!quiet || quiet.start === quiet.end) return false;
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: quiet.timeZone,
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  }).formatToParts(now);
  const hour = Number(parts.find((p) => p.type === "hour")?.value);
  const minute = Number(parts.find((p) => p.type === "minute")?.value);
  const at = hour * 60 + minute;
  const toMinutes = (hm: string) => {
    const [h, m] = hm.split(":").map(Number);
    return h * 60 + m;
  };
  const start = toMinutes(quiet.start);
  const end = toMinutes(quiet.end);
  return start < end ? at >= start && at < end : at >= start || at < end;
}

/** Our generated upload names, in both forms. Nothing else is ever sent. */
export const OwnedName = z.string().regex(
  /^swamp-[0-9a-f]{16}(-[0-9a-f]{8})?\.wav$/,
);

/** Limits for synthesized audio (our cap; the daemon does not enforce one). */
export const SpeechLimits = Object.freeze({
  maxBytes: 2 * 1024 * 1024,
  maxSeconds: 30,
  minRate: 16_000,
  maxRate: 48_000,
  // Root-mean-square floor (16-bit PCM units) under which audio is "silent".
  minRms: 50,
  sayTimeoutMs: 10_000,
});

/** Facts about a checked WAV. */
export type WavInfo = {
  sampleRate: number;
  channels: number;
  seconds: number;
};

/**
 * Check a WAV before upload: RIFF/WAVE, PCM 16-bit, mono or stereo, rate in
 * range, at most maxSeconds and maxBytes, and not silent. Throws on failure.
 */
export function checkWav(bytes: Uint8Array): WavInfo {
  if (bytes.byteLength > SpeechLimits.maxBytes) {
    throw new Error("Synthesized audio is too large");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const tag = (offset: number) =>
    String.fromCharCode(...bytes.subarray(offset, offset + 4));
  if (bytes.byteLength < 44 || tag(0) !== "RIFF" || tag(8) !== "WAVE") {
    throw new Error("Synthesized audio is not a WAV file");
  }
  // The RIFF length must match the file exactly.
  if (view.getUint32(4, true) !== bytes.byteLength - 8) {
    throw new Error("Synthesized audio has an inconsistent RIFF length");
  }
  let offset = 12;
  let fmt:
    | { channels: number; rate: number; bits: number; format: number }
    | null = null;
  let data: { start: number; size: number } | null = null;
  while (offset + 8 <= bytes.byteLength) {
    const id = tag(offset);
    const size = view.getUint32(offset + 4, true);
    const body = offset + 8;
    // Every chunk must fit inside the file; nothing is clamped.
    if (body + size > bytes.byteLength) {
      throw new Error("Synthesized audio has a truncated chunk");
    }
    if (id === "fmt ") {
      // Exactly one format chunk, before the data chunk.
      if (fmt) throw new Error("Synthesized audio has two fmt chunks");
      if (data) throw new Error("Synthesized audio has fmt after data");
      if (size < 16) throw new Error("Synthesized audio has a short fmt chunk");
      fmt = {
        format: view.getUint16(body, true),
        channels: view.getUint16(body + 2, true),
        rate: view.getUint32(body + 4, true),
        bits: view.getUint16(body + 14, true),
      };
    } else if (id === "data") {
      if (!fmt) throw new Error("Synthesized audio has data before fmt");
      if (data) throw new Error("Synthesized audio has two data chunks");
      data = { start: body, size };
    }
    offset = body + size + (size % 2);
  }
  // Every chunk was walked to the end of the file; nothing may be left over
  // (a trailing pad byte is allowed).
  if (offset !== bytes.byteLength && offset !== bytes.byteLength + 1) {
    throw new Error("Synthesized audio has trailing bytes after its chunks");
  }
  if (!fmt || !data) {
    throw new Error("Synthesized audio has no fmt or data chunk");
  }
  if (fmt.format !== 1 || fmt.bits !== 16) {
    throw new Error("Synthesized audio is not 16-bit PCM");
  }
  if (fmt.channels < 1 || fmt.channels > 2) {
    throw new Error("Synthesized audio is not mono or stereo");
  }
  if (fmt.rate < SpeechLimits.minRate || fmt.rate > SpeechLimits.maxRate) {
    throw new Error("Synthesized audio has an unsupported sample rate");
  }
  if (data.size % (2 * fmt.channels) !== 0) {
    throw new Error("Synthesized audio has an incomplete PCM frame");
  }
  const frames = data.size / (2 * fmt.channels);
  const seconds = frames / fmt.rate;
  if (seconds <= 0 || seconds > SpeechLimits.maxSeconds) {
    throw new Error("Synthesized audio is empty or too long");
  }
  let sum = 0;
  const samples = Math.floor(data.size / 2);
  for (let i = 0; i < samples; i++) {
    const v = view.getInt16(data.start + i * 2, true);
    sum += v * v;
  }
  if (Math.sqrt(sum / samples) < SpeechLimits.minRms) {
    throw new Error("Synthesized audio is silent");
  }
  return { sampleRate: fmt.rate, channels: fmt.channels, seconds };
}

/** Lowercase hex SHA-256. */
export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string"
    ? new TextEncoder().encode(data)
    : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Random lowercase hex of `bytes` bytes. */
export function randomHex(bytes: number): string {
  return [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

const HexString = (length: number) =>
  z.string().regex(new RegExp(`^[0-9a-f]{${length}}$`));

/** One file this definition uploaded to the pinned robot. */
export const LedgerEntry = z.strictObject({
  name: OwnedName,
  phraseKey: PhraseKey,
  uploadedAt: z.iso.datetime(),
});

/**
 * Ownership ledger. It stores nothing derived from the hardware_id, the phrase
 * text or the audio. `salt` is random; upload names start with an id derived
 * from it, so two definitions never make the same name.
 */
export const Ledger = z.strictObject({
  salt: HexString(32),
  entries: z.array(LedgerEntry).max(64),
  // Names dropped from the ledger (newest kept). A second guard: names are
  // unique by nextSeq.
  retired: z.array(OwnedName).max(256),
  // True once older retired names were dropped to keep the list at 256.
  retiredTruncated: z.boolean(),
  // The next upload sequence number; it only goes up.
  // Required on a stored ledger (no default), so a damaged record can never
  // restart the counter; only a missing ledger starts at 0.
  nextSeq: z.number().int().min(0).max(0xffffffff),
});
export type Ledger = z.infer<typeof Ledger>;

/**
 * A stored ledger in the current form. Fields that earlier versions stored
 * (robotTag; per-entry cacheKey and wavSha256) are dropped, so they are not
 * written again; a missing retiredTruncated becomes false. Anything else is
 * left for Ledger to check.
 */
export function upgradeLedger(stored: unknown): unknown {
  if (stored === null || typeof stored !== "object" || Array.isArray(stored)) {
    return stored;
  }
  const { robotTag: _tag, ...rest } = stored as Record<string, unknown>;
  // Earlier versions did not store retiredTruncated: they never dropped names.
  if (!("retiredTruncated" in rest)) rest.retiredTruncated = false;
  if (Array.isArray(rest.entries)) {
    rest.entries = rest.entries.map((e: unknown) => {
      if (e === null || typeof e !== "object" || Array.isArray(e)) return e;
      const { cacheKey: _c, wavSha256: _w, ...entry } = e as Record<
        string,
        unknown
      >;
      return entry;
    });
  }
  return rest;
}

/** Durable rate limit and hourly budget for speak. */
export const SpeakBudget = z.strictObject({
  windowStart: z.iso.datetime(),
  count: z.number().int().min(0),
  lastStartedAt: z.iso.datetime(),
});
export type SpeakBudget = z.infer<typeof SpeakBudget>;

/** Speak limits from the design. */
export const SpeakLimits = Object.freeze({
  minIntervalSeconds: 15,
  perHour: 30,
  maxOwnedFiles: 20,
  maxRetired: 256,
});

/** Check the budget at `now`; returns the budget to store, or throws. */
export function nextBudget(
  stored: unknown,
  now: Date,
  refuse: (message: string) => never,
): SpeakBudget {
  if (stored === null || stored === undefined) {
    return {
      windowStart: now.toISOString(),
      count: 1,
      lastStartedAt: now.toISOString(),
    };
  }
  const parsed = SpeakBudget.safeParse(stored);
  if (!parsed.success) refuse("The speak budget record is invalid");
  const budget = parsed.data;
  const last = Date.parse(budget.lastStartedAt);
  if (now.getTime() - last < SpeakLimits.minIntervalSeconds * 1000) {
    refuse(
      `Too soon: wait ${SpeakLimits.minIntervalSeconds} s between speak runs`,
    );
  }
  const windowStart = Date.parse(budget.windowStart);
  const fresh = now.getTime() - windowStart >= 3600 * 1000;
  const count = fresh ? 0 : budget.count;
  if (count >= SpeakLimits.perHour) {
    refuse(`Hourly speak budget used (${SpeakLimits.perHour} per hour)`);
  }
  return {
    windowStart: fresh ? now.toISOString() : budget.windowStart,
    count: count + 1,
    lastStartedAt: now.toISOString(),
  };
}

/** The say timeout, plus the caller's cancel signal when there is one. */
function withCaller(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(SpeechLimits.sayTimeoutMs);
  return signal ? AbortSignal.any([timeout, signal]) : timeout;
}

/** Side effects of synthesis, replaceable in tests. */
export const speechDeps = {
  os: () => Deno.build.os as string,
  /** Output of `say -v ?`. */
  listVoices: async (signal?: AbortSignal): Promise<string> => {
    // Fixed path and arguments, empty environment, timeout (see README).
    // swamp-quality-ignore deno-command
    const out = await new Deno.Command("/usr/bin/say", {
      args: ["-v", "?"],
      env: {},
      clearEnv: true,
      stdout: "piped",
      stderr: "null",
      signal: withCaller(signal),
    }).output();
    if (!out.success) throw new Error("say -v ? failed");
    return new TextDecoder().decode(out.stdout);
  },
  /** Run say, reading text from `textPath`, writing WAV to `outPath`. */
  runSay: async (
    voice: string,
    textPath: string,
    outPath: string,
    signal?: AbortSignal,
  ) => {
    // Fixed path, checked voice, text from a private file, empty environment,
    // timeout (see README).
    // swamp-quality-ignore deno-command
    const out = await new Deno.Command("/usr/bin/say", {
      args: [
        "-v",
        voice,
        "--file-format=WAVE",
        "--data-format=LEI16@22050",
        "-o",
        outPath,
        "-f",
        textPath,
      ],
      env: {},
      clearEnv: true,
      stdout: "null",
      stderr: "null",
      signal: withCaller(signal),
    }).output();
    if (!out.success) throw new Error("say failed");
  },
};

/** True when `say -v ?` lists exactly this voice name. */
export function voiceListed(listing: string, voice: string): boolean {
  return listing.split("\n").some((line) => {
    if (!line.startsWith(voice)) return false;
    // The name is followed by spaces and a locale such as en_US.
    return /^\s+[a-z]{2,3}_[A-Z0-9]{2,3}\b/.test(line.slice(voice.length));
  });
}

/**
 * Synthesize a phrase with macOS say. The text goes through a 0600 file in a
 * 0700 temp folder (never through process arguments); both are removed.
 */
/** Thrown when the caller cancels before say starts. */
export class SpeechCancelled extends Error {
  constructor() {
    super("Speech synthesis cancelled");
  }
}

export async function synthesizeSay(
  voice: string,
  text: string,
  signal?: AbortSignal,
  onCleanupError?: () => void,
): Promise<Uint8Array> {
  if (speechDeps.os() !== "darwin") {
    throw new Error("The say engine needs macOS");
  }
  const dir = await Deno.makeTempDir({ prefix: "reachy-speak-" });
  try {
    await Deno.chmod(dir, 0o700);
    const textPath = `${dir}/text.txt`;
    const outPath = `${dir}/out.wav`;
    await Deno.writeTextFile(textPath, text, { mode: 0o600 });
    // Last point before say starts.
    if (signal?.aborted) throw new SpeechCancelled();
    await speechDeps.runSay(voice, textPath, outPath, signal);
    return await Deno.readFile(outPath);
  } catch (error) {
    // say was stopped by the caller's cancel signal.
    if (signal?.aborted) throw new SpeechCancelled();
    throw error;
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => onCleanupError?.());
  }
}
