/**
 * Choosing: which entries become candidates, how they rank, and the brief.
 * Pure functions over data, with no network and no storage.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { cleanText, firstText } from "./feed.ts";
import { addressHash, hasCredential } from "./net.ts";

const Id = z.string().regex(/^[a-z0-9][a-z0-9-]{0,39}$/);

/** One feed in the settings. */
export const FeedSettings = z.object({
  id: Id.describe("Short name, used in the stored data"),
  name: z.string().min(1).max(60).describe("Name to show in the brief"),
  url: z.url({ protocol: /^https$/ }).max(500).refine(
    (url) => !hasCredential(url),
    "only public feeds: no user name, password, token or key in the address",
  ).describe(
    "RSS or Atom address of a public feed: https only, without a password, token or key",
  ),
  kind: z.enum(["articles", "releases", "links"]).default("articles").describe(
    "articles: a site's own posts. releases: versions of one project, best a feed with a tag in each link, as on GitHub. links: a collection of other sites' pages, such as Hacker News",
  ),
  topics: z.array(Id).max(10).default([]).describe(
    "Topics that every entry of this feed has",
  ),
  prereleases: z.boolean().default(false).describe(
    "Keep alpha, beta, rc and nightly versions",
  ),
  maxAgeDays: z.number().positive().max(60).optional().describe(
    "Age limit for this feed, in place of the general one",
  ),
});

/** One topic in the settings. */
export const TopicSettings = z.object({
  id: Id.describe("Short name"),
  level: z.enum(["top", "high", "some"]).describe("How much it matters"),
  words: z.array(z.string().min(2).max(60)).max(50).default([]).describe(
    "Whole words or phrases that show the topic",
  ),
});

/** 0 to 5. Steps of a hundredth, so no two values differ by less. */
const Points = z.number().min(0).max(5).refine(
  (n) => Math.round(n * 100) / 100 === n,
  "at most two decimals",
).describe("0 to 5, with at most two decimals");

/** All settings. They live in the definition, never in the code. */
export const Settings = z.object({
  feeds: z.array(FeedSettings).min(1).max(50).refine(
    (feeds) => new Set(feeds.map((f) => f.id)).size === feeds.length,
    "feed ids must be different",
  ).describe("The feeds to read"),
  topics: z.array(TopicSettings).max(50).default([]).refine(
    (topics) => new Set(topics.map((t) => t.id)).size === topics.length,
    "topic ids must be different",
  ).describe("What matters to the reader"),
  blockedWords: z.array(z.string().min(2).max(60)).max(200).default([])
    .describe(
      "Whole words or phrases. An entry with one in its title or categories is dropped",
    ),
  maxAgeDays: z.number().positive().max(60).default(3).describe(
    "Older entries are dropped",
  ),
  maxCandidates: z.number().int().min(1).max(200).default(40).describe(
    "Most candidates to give to the scorer",
  ),
  maxItems: z.number().int().min(1).max(5).default(5).describe(
    "Most items in a brief",
  ),
  minScore: Points.default(3).describe(
    "Lowest rank that gets into a brief: the score plus the effect of marks. At most two decimals",
  ),
  timeoutSeconds: z.number().int().min(1).max(120).default(20).describe(
    "Time limit for one feed",
  ),
  maxFeedBytes: z.number().int().min(1000).max(20_000_000).default(3_000_000)
    .describe("Size limit for one feed"),
  staleAfterHours: z.number().positive().max(1000).default(26).describe(
    "status reports a problem when the last good run is older",
  ),
});
/** Settings with all defaults filled in. */
export type SettingsType = z.infer<typeof Settings>;

const Time = z.iso.datetime();

/** One stored feed entry. */
export const StoredEntry = z.object({
  title: z.string(),
  link: z.string(),
  text: z.string(),
  published: Time.nullable(),
  categories: z.array(z.string()),
  firstSeen: Time.describe("When this extension first saw the entry"),
});
/** One stored feed entry. */
export type StoredEntryType = z.infer<typeof StoredEntry>;

/** What is remembered of an entry, also after it left the feed. */
export const Known = z.object({
  key: z.string().describe("The page, or the version in a feed of releases"),
  published: Time.nullable(),
  firstSeen: Time,
});

/** What is stored for one feed. */
export const FeedRecord = z.object({
  id: z.string(),
  runId: z.string().describe("The collect that wrote this record"),
  urlHash: z.string().describe("SHA-256 of the address in the settings"),
  kind: FeedSettings.shape.kind.unwrap(),
  startedAt: Time.describe("First good answer from this address").nullable(),
  lastAttemptAt: Time,
  lastGoodAt: Time.nullable(),
  outcome: z.enum(["changed", "unchanged", "failed"]),
  error: z.string().nullable().describe("Fixed code of the last failure"),
  failures: z.number().int().describe("Failures in a row"),
  validatorsFromHash: z.string().nullable().describe(
    "SHA-256 of the address that gave etag and lastModified",
  ),
  etag: z.string().nullable(),
  lastModified: z.string().nullable(),
  entries: z.array(StoredEntry),
  history: z.array(Known).describe("First dates of the entries seen lately"),
  historyTruncated: z.boolean().describe("Older first dates were forgotten"),
  truncated: z.boolean().describe(
    "The feed had more entries, or an entry more categories, than are kept, or an entry without a usable link had more links than are read",
  ),
  skipped: z.number().int().describe("Entries without a usable link"),
  repeated: z.number().int().describe(
    "Entries left out, because another one in the feed has the same page or version",
  ),
});
/** What is stored for one feed. */
export type FeedRecordType = z.infer<typeof FeedRecord>;

/** What one feed entry says about a story. Used to find repeats. */
export const Part = z.object({
  id: z.string(),
  feed: z.string(),
  published: Time,
  page: z.string().describe("The link, for comparing"),
  title: z.string().nullable().describe(
    "The title, for comparing. Null when it is not long enough, and for a release",
  ),
  release: z.boolean().describe("From a feed of releases"),
  tag: z.string().nullable(),
});
/** What one feed entry says about a story. */
export type PartType = z.infer<typeof Part>;

/** One candidate for the scorer. Its text comes from outside: data, never instructions. */
export const Candidate = z.object({
  id: z.string().describe("ID of its first part"),
  source: z.string().describe("Name of the feed it is credited to"),
  feeds: z.array(z.string()).describe("All feeds that carry the story"),
  published: Time.describe("UTC"),
  dateKnown: z.boolean().describe(
    "False: the feed gave no date, so this is when it was first seen",
  ),
  title: z.string(),
  text: z.string(),
  link: z.string(),
  version: z.string().nullable(),
  topics: z.array(z.string()),
  parts: z.array(Part).min(1).describe("The entries that tell this story"),
  credits: z.array(z.string()).describe("What a mark on it can change"),
});
/** One candidate. */
export type CandidateType = z.infer<typeof Candidate>;

/** The ID of an item. A const of its own, so that Swamp can read it for the listing. */
export const ItemId = z.string().regex(/^[0-9a-f]{32}$/);

/** True if something is left to read when the text is cleaned. */
export function hasText(text: string): boolean {
  return cleanText(text, 80) !== "";
}

/** The fixed format for one score, the same for every scorer. */
export const Score = z.strictObject({
  id: ItemId.describe("ID of a candidate"),
  score: Points,
  reason: z.string().trim().min(1).max(500).refine(
    hasText,
    "no visible text",
  ).describe(
    "Why it matters to the reader, in one sentence",
  ),
  action: z.enum(["test", "watch", "ignore"]).describe("What to do with it"),
  read: z.enum(["full", "snippet", "blocked"]).describe(
    "full: the page was read. snippet: only the feed text. blocked: the page did not open",
  ),
});
/** One score. */
export type ScoreType = z.infer<typeof Score>;

/** One item that was sent. */
export const SentItem = z.object({
  id: z.string(),
  title: z.string(),
  link: z.string(),
  version: z.string().nullable(),
  published: Time,
  sentAt: Time,
  feeds: z.array(z.string()),
  topics: z.array(z.string()),
  parts: z.array(Part).min(1),
  credits: z.array(z.string()),
});
/** One item that was sent. */
export type SentItemType = z.infer<typeof SentItem>;

/** One mark by the reader. */
export const Mark = z.object({
  id: z.string(),
  value: z.enum(["useful", "noise"]),
  credits: z.array(z.string()),
  markedAt: Time,
});
/** One mark. */
export type MarkType = z.infer<typeof Mark>;

const DAY_MS = 86_400_000;
const LEVELS = { top: 0, high: 1, some: 2 } as const;

/** True if the record belongs to the feed as it is in the settings now. */
export function isRecordOf(
  record: FeedRecordType | null | undefined,
  feed: SettingsType["feeds"][number],
): record is FeedRecordType {
  return record?.urlHash === addressHash(feed.url) && record.kind === feed.kind;
}

/** Name of a page for comparing: no scheme, no "www.", no final slash. */
export function linkKey(link: string): string {
  const url = new URL(link);
  url.searchParams.sort();
  const path = url.pathname.replace(/\/+$/, "");
  return `${url.host.replace(/^www\./, "")}${path}${url.search}${url.hash}`;
}

/**
 * The tag in a release link, for GitHub, GitLab and Forgejo, as it is in the
 * link: whole, and with braces encoded.
 */
export function tagOf(link: string): string | null {
  return /^\/.+?\/(?:releases\/tag|-\/releases)\/(.+?)\/*$/
    .exec(new URL(link).pathname)?.[1] ?? null;
}

/** A tag as people write it, such as "pkg@1.2.0" for "pkg%401.2.0". */
function readTag(tag: string): string {
  let text = tag;
  try {
    text = decodeURIComponent(tag);
  } catch {
    // Keep the encoded form.
  }
  return cleanText(text, 500) || tag;
}

/**
 * The name of an entry in its feed. For a release it is the tag, or the page
 * with the title when there is no tag. For all others it is the page.
 */
export function entryKey(
  kind: SettingsType["feeds"][number]["kind"],
  entry: { link: string; title: string },
): string {
  const page = linkKey(entry.link);
  if (kind !== "releases") return page;
  const tag = tagOf(entry.link);
  return tag ? `tag ${tag}` : `${page} ${entry.title}`;
}

/** The project page that a link belongs to, on a site that hosts projects. */
function projectOf(link: string): string | null {
  const url = new URL(link);
  if (!/^(?:www\.)?(?:github\.com|gitlab\.com|codeberg\.org)$/.test(url.host)) {
    return null;
  }
  // GitLab has groups in groups, so there the whole path up to "/-/" counts.
  const parts = url.pathname.split("/-/")[0].split("/").filter(Boolean);
  const path = /gitlab/.test(url.host) ? parts : parts.slice(0, 2);
  return path.length >= 2
    ? `${url.host.replace(/^www\./, "")}/${path.join("/")}`.toLowerCase()
    : null;
}

const EARLY = "alpha|beta|rc|release[ -]?candidate|nightly|canary|snapshot" +
  "|insiders?|preview|pre-?release";

/**
 * True for alpha, beta, rc, nightly and similar versions. In a title one of the
 * words is enough. In a tag it counts only after the version number, or right
 * before a number at the start or after another number, as in "v2-rc.1.2". So
 * "dev-server-v1.2.0" is a stable version. A "/" or "@" ends a name, so
 * "v2/preview/v1.0.0" is a stable version of "v2/preview".
 */
export function isPrerelease(version: string, isTag: boolean): boolean {
  if (!isTag) {
    return new RegExp(`(?<![a-z])(?:${EARLY})(?![a-z])`, "i").test(version);
  }
  const words = `(?:${EARLY}|pre|dev)`;
  // From the version number on. Without one, the whole tag.
  const dotted = version.search(/\d+\.\d/);
  const rest = version.slice(
    Math.max(0, dotted < 0 ? version.search(/\d/) : dotted),
  );
  return new RegExp(
    `(?:^|(?<![a-z0-9])v?\\d+[-_.]?)${words}[-_.]?v?\\d`,
    "i",
  ).test(version) ||
    new RegExp(`(?<![a-z])${words}(?![a-z])`, "i").test(rest) ||
    /\d\.\d+[-.]?[ab][-.]?\d+(?!\w)/i.test(version);
}

const PLAIN_TAG =
  /^(\D*?)v?(\d+(?:\.\d+)+)(?:[-.]?(alpha|beta|rc|[ab](?=[-.]?\d))[-.]?(\d*))?$/i;

/**
 * Compares two plain version tags by number: a name without digits, the
 * number, and at most one of alpha, beta and rc, as in "rust-v1.2.0-alpha.3".
 * "1.0b2" is a beta. "3.5a" is not: some projects name a later release so.
 * Null for all other tags and for two different names. Then the date decides.
 */
export function compareTags(a: string, b: string): number | null {
  const left = PLAIN_TAG.exec(a);
  const right = PLAIN_TAG.exec(b);
  if (!left || !right || left[1] !== right[1]) return null;
  const read = ([, , numbers, stage, count]: RegExpExecArray) => ({
    numbers: numbers.split(".").map(BigInt),
    // The order of the letters is the order of the stages. A release is last.
    stage: [stage ? "abr".indexOf(stage[0].toLowerCase()) : 3, count || 0]
      .map(BigInt),
  });
  const x = read(left);
  const y = read(right);
  const compare = (one: bigint[], two: bigint[]) => {
    for (let i = 0; i < Math.max(one.length, two.length); i++) {
      const [p, q] = [one[i] ?? 0n, two[i] ?? 0n];
      if (p !== q) return p < q ? -1 : 1;
    }
    return 0;
  };
  return compare(x.numbers, y.numbers) || compare(x.stage, y.stage);
}

/** Makes a test for whole words, in any case and any script. */
export function wordTest(words: string[]): (text: string) => boolean {
  const clean = words.map((w) => w.normalize("NFC").trim()).filter(Boolean);
  if (clean.length === 0) return () => false;
  const any = clean.map((w) =>
    w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s+")
  ).join("|");
  const pattern = new RegExp(
    `(?<![\\p{L}\\p{N}\\p{M}])(?:${any})(?![\\p{L}\\p{N}\\p{M}])`,
    "iu",
  );
  return (text) => pattern.test(text);
}

/**
 * A title for comparing, or null when it is too short to name one story, or so
 * long that its end may be cut.
 */
function titleKey(title: string): string | null {
  const key = title.toLowerCase();
  const words = key.split(" ").filter((w) => /[\p{L}\p{N}]/u.test(w));
  return words.length >= 4 && key.length >= 20 && key.length < 199 ? key : null;
}

// 128 bits: with fewer, a hostile feed could make two entries with one ID.
async function idOf(text: string): Promise<string> {
  const bytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(bytes).slice(0, 16)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Why entries were left out, by number. */
export const Dropped = z.object({
  old: z.number().int(),
  undated: z.number().int().describe(
    "No date, and already there when the feed was first read",
  ),
  blocked: z.number().int(),
  prerelease: z.number().int(),
  sent: z.number().int(),
  merged: z.number().int().describe("Same story in another entry"),
  sameId: z.number().int().describe("Another candidate has the same ID"),
  overLimit: z.number().int(),
});

/** One title in two feeds within six days. A release has no title here. */
function sameTitle(a: PartType, b: PartType): boolean {
  return a.title !== null && a.title === b.title && a.feed !== b.feed &&
    Math.abs(Date.parse(a.published) - Date.parse(b.published)) < 6 * DAY_MS;
}

/**
 * True if the story of this entry was sent before. A release is compared only
 * with the releases of its own feed, so nothing in another feed can hide it. It
 * was sent if that version or a newer one was. All other entries were sent if
 * their page or their title was.
 */
export function wasSent(part: PartType, sent: SentItemType[]): boolean {
  return sent.some((item) =>
    item.parts.some((old) => {
      if (!part.release) return part.page === old.page || sameTitle(part, old);
      if (!old.release || part.feed !== old.feed) return false;
      if (part.id === old.id) return true;
      const order = part.tag && old.tag ? compareTags(part.tag, old.tag) : null;
      return order === null
        ? Date.parse(part.published) < Date.parse(old.published)
        : order <= 0;
    })
  );
}

/**
 * Cuts a sorted list. The feed with the most items loses its lowest one, again
 * and again, so one busy or hostile feed cannot push out the others. Of feeds
 * with equal numbers, the one with the lowest item in the list loses it.
 */
function fairShare(items: CandidateType[], limit: number): CandidateType[] {
  const byFeed = new Map<string, number[]>();
  items.forEach((item, place) => {
    const own = byFeed.get(item.feeds[0]);
    if (own) own.push(place);
    else byFeed.set(item.feeds[0], [place]);
  });
  const out = new Set<number>();
  while (items.length - out.size > limit) {
    const most = [...byFeed.values()].reduce((a, b) =>
      (b.length - a.length || b.at(-1)! - a.at(-1)!) > 0 ? b : a
    );
    out.add(most.pop()!);
  }
  return items.filter((_, place) => !out.has(place));
}

/** Turns the stored feeds into a short list for the scorer. */
export async function selectCandidates(
  settings: SettingsType,
  records: Map<string, FeedRecordType>,
  sent: SentItemType[],
  now: Date,
): Promise<{
  items: CandidateType[];
  truncated: boolean;
  dropped: z.infer<typeof Dropped>;
}> {
  const dropped = {
    old: 0,
    undated: 0,
    blocked: 0,
    prerelease: 0,
    sent: 0,
    merged: 0,
    sameId: 0,
    overLimit: 0,
  };
  const blocked = wordTest(settings.blockedWords);
  const topics = settings.topics.map((topic) => ({
    ...topic,
    test: wordTest(topic.words),
  }));
  // Releases first, because other entries can point to them. Collections last,
  // so that the original sources get the credit.
  const place = { releases: 0, articles: 1, links: 2 };
  const feeds = [...settings.feeds].sort((a, b) =>
    place[a.kind] - place[b.kind]
  );
  const items: CandidateType[] = [];
  const ids = new Set<string>();
  const byPage = new Map<string, CandidateType>();
  const byTitle = new Map<string, CandidateType[]>();
  for (const feed of feeds) {
    const record = records.get(feed.id);
    if (!isRecordOf(record, feed)) continue;
    const maxAge = (feed.maxAgeDays ?? settings.maxAgeDays) * DAY_MS;
    for (const entry of record.entries) {
      if (!entry.published && entry.firstSeen === record.startedAt) {
        dropped.undated++;
        continue;
      }
      const published = entry.published ?? entry.firstSeen;
      if (now.getTime() - Date.parse(published) > maxAge) {
        dropped.old++;
        continue;
      }
      if ([entry.title, ...entry.categories].some(blocked)) {
        dropped.blocked++;
        continue;
      }
      const release = feed.kind === "releases";
      const linked = tagOf(entry.link);
      const tag = release && linked ? readTag(linked) : null;
      const version = release ? tag ?? entry.title : null;
      if (!feed.prereleases && version && isPrerelease(version, tag !== null)) {
        dropped.prerelease++;
        continue;
      }
      const found = [
        ...feed.topics,
        ...topics.filter((t) => t.test(entry.title) || t.test(entry.text))
          .map((t) => t.id),
      ];
      const project = projectOf(entry.link);
      // A mark never reaches a whole site: a project counts alone, and a link
      // collection gets no credit at all.
      const credits = [
        ...found.map((t) => `topic:${t}`),
        ...(project
          ? [`project:${project}`]
          : feed.kind === "links"
          ? []
          : [`feed:${feed.id}`]),
      ];
      const join = (a: string[], b: string[]) => [...new Set([...a, ...b])];
      const page = linkKey(entry.link);
      const part: PartType = {
        id: await idOf(
          `${release ? feed.id : ""}\n${entryKey(feed.kind, entry)}`,
        ),
        feed: feed.id,
        published,
        page,
        // A link to a release names one version, and a title does not.
        title: release || linked ? null : titleKey(entry.title),
        release,
        tag,
      };
      const named = release && !wordTest([feed.name])(entry.title);
      const item: CandidateType = {
        id: part.id,
        source: feed.name,
        feeds: [feed.id],
        published,
        dateKnown: entry.published !== null,
        title: named ? `${feed.name} ${entry.title}` : entry.title,
        text: entry.text,
        link: entry.link,
        version: version && cleanText(version, 80),
        topics: join(found, []),
        parts: [part],
        credits: join(credits, []),
      };
      // Each entry is judged alone, before it joins another one. So an entry of
      // a sent story cannot take a new story with it.
      if (wasSent(part, sent)) {
        dropped.sent++;
        continue;
      }
      const twin = release ? undefined : byPage.get(page) ??
        byTitle.get(part.title ?? "")?.find((o) =>
          o.parts.some((p) => sameTitle(p, part))
        );
      const kept = twin ?? item;
      if (!twin) {
        // One score must never count for two entries.
        if (ids.has(item.id)) {
          dropped.sameId++;
          continue;
        }
        ids.add(item.id);
        items.push(item);
      } else {
        dropped.merged++;
        twin.feeds = join(twin.feeds, item.feeds);
        // A release is never joined with another entry. Only its list of feeds
        // grows.
        if (twin.parts[0].release) continue;
        twin.parts.push(part);
        // Strangers write in a collection, so it changes nothing else.
        if (feed.kind !== "links") {
          twin.topics = join(twin.topics, item.topics);
          twin.credits = join(twin.credits, item.credits);
          twin.text = firstText(twin.text, item.text);
        }
      }
      if (!byPage.has(page)) byPage.set(page, kept);
      if (part.title) {
        const list = byTitle.get(part.title);
        if (!list) byTitle.set(part.title, [kept]);
        else if (!list.includes(kept)) list.push(kept);
      }
    }
  }
  const level = (item: CandidateType) =>
    Math.min(
      3,
      ...topics.filter((t) => item.topics.includes(t.id))
        .map((t) => LEVELS[t.level]),
    );
  items.sort((a, b) =>
    level(a) - level(b) || b.published.localeCompare(a.published) ||
    a.id.localeCompare(b.id)
  );
  dropped.overLimit = Math.max(0, items.length - settings.maxCandidates);
  return {
    items: fairShare(items, settings.maxCandidates),
    truncated: dropped.overLimit > 0,
    dropped,
  };
}

/**
 * The effect of all marks on one item. One mark moves a topic by 0.25 and a
 * feed or project by 0.1. A topic stops at 1 point and a feed at 0.5, so marks
 * can move an item over the limit but never replace the score.
 */
export function markEffect(credits: string[], marks: MarkType[]): number {
  const net = (credit: string) =>
    marks.reduce(
      (sum, mark) =>
        mark.credits.includes(credit)
          ? sum + (mark.value === "useful" ? 1 : -1)
          : sum,
      0,
    );
  const part = (topic: boolean, step: number, max: number) => {
    const values = credits.filter((c) => c.startsWith("topic:") === topic)
      .map((c) => Math.max(-max, Math.min(max, net(c) * step)));
    return values.length
      ? values.reduce((a, b) => a + b, 0) / values.length
      : 0;
  };
  return Math.round((part(true, 0.25, 1) + part(false, 0.1, 0.5)) * 100) / 100;
}

/** One item of a brief. */
export const BriefItem = SentItem.omit({ sentAt: true }).extend({
  rank: z.number().describe("Score plus the effect of marks"),
  action: Score.shape.action,
  read: Score.shape.read,
});
/** One item of a brief. */
export type BriefItemType = z.infer<typeof BriefItem>;

/** Longest Discord message. */
export const MAX_MESSAGE = 2000;

/**
 * Makes outside text plain in Discord: no formatting, mention or link. A
 * scheme becomes a space, never nothing, so its neighbours cannot join into a
 * new scheme. cleanText runs last, on the text as it will be, so no change
 * here can form a Swamp expression. A domain without a
 * scheme gets an invisible space after each dot before a letter, and a number
 * address or a port one before its slash.
 */
function plain(text: string, maxChars: number, empty = ""): string {
  const unlinked = cleanText(text, 1000)
    .replace(/\s*[\u2013\u2014]\s*/g, " - ")
    .replace(/[\w+.-]*:\/\//g, " ");
  return (cleanText(unlinked, maxChars) || empty)
    .replace(/[\\*_~`|>#[\]<]/g, "\\$&")
    .replace(/@/g, "@\u200b")
    .replace(/([.\u3002\uff0e\uff61])(?=\p{L})/gu, "$1\u200b")
    .replace(/(\.[\p{L}\p{N}-]+\.*)(?=(?::\d*)?\/)/gu, "$1\u200b");
}

/** Picks the best items and writes them as one Discord message. */
export function writeBrief(
  settings: SettingsType,
  candidates: CandidateType[],
  scores: ScoreType[],
  marks: MarkType[],
  failedFeeds: number,
): {
  markdown: string;
  items: BriefItemType[];
  truncated: boolean;
  omitted: number;
} {
  const byId = new Map(scores.map((s) => [s.id, s]));
  const ranked = candidates.flatMap((item) => {
    const score = byId.get(item.id);
    if (!score || score.action === "ignore") return [];
    // Both have two decimals, so this takes away only the computer's error.
    const rank =
      Math.round((score.score + markEffect(item.credits, marks)) * 100) / 100;
    return rank >= settings.minScore ? [{ item, score, rank }] : [];
  }).sort((a, b) =>
    b.rank - a.rank || b.item.published.localeCompare(a.item.published) ||
    a.item.id.localeCompare(b.item.id)
  );
  // One item for each project, the best one. The candidates have equal pages
  // and titles merged already.
  const seen = new Set<string>();
  const picked = ranked.filter(({ item }) => {
    const { release, feed } = item.parts[0];
    if (!release) return true;
    return !seen.has(feed) && seen.add(feed);
  }).slice(0, settings.maxItems);

  const render = (count: number, titleChars: number, reasonChars: number) =>
    picked.slice(0, count).map(({ item, score }, i) => {
      const note = score.read === "full"
        ? ""
        : score.read === "snippet"
        ? " (read: snippet only)"
        : " (read: page blocked)";
      const action = score.action === "test" ? "Test" : "Watch";
      const date = item.published.slice(0, 10);
      return `**${i + 1}. ${plain(item.title, titleChars, "(no title)")}** (${
        plain(item.source, 60)
      }, ${item.dateKnown ? "" : "seen "}${date})\n` +
        `${action}: ${
          plain(score.reason, reasonChars, "(no reason)")
        }${note} <${item.link}>`;
    }).join("\n");

  let count = picked.length;
  let markdown = "";
  // Shorter text first, fewer items only when that is not enough.
  while (count > 0) {
    const fit = [[120, 240], [100, 160], [80, 100], [60, 60]]
      .map(([title, reason]) => render(count, title, reason))
      .find((text) => text.length <= MAX_MESSAGE);
    if (fit) {
      markdown = fit;
      break;
    }
    count--;
  }
  if (count === 0) {
    markdown = `Nothing worth your time today (${candidates.length} checked).` +
      (failedFeeds
        ? ` ${failedFeeds} of ${settings.feeds.length} feeds did not answer.`
        : "");
  }
  const omitted = ranked.length - count;
  return {
    markdown,
    truncated: omitted > 0,
    omitted,
    items: picked.slice(0, count).map(({ item, score, rank }) => ({
      id: item.id,
      title: item.title,
      link: item.link,
      version: item.version,
      published: item.published,
      feeds: item.feeds,
      topics: item.topics,
      parts: item.parts,
      credits: item.credits,
      rank,
      action: score.action,
      read: score.read,
    })),
  };
}
