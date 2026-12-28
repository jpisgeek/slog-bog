/**
 * Choosing: which entries become candidates, how they rank, and the brief.
 * Pure functions over data, with no network and no storage.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { cleanText } from "./feed.ts";

const Id = z.string().regex(/^[a-z0-9][a-z0-9-]{0,39}$/);

/** One feed in the settings. */
export const FeedSettings = z.object({
  id: Id.describe("Short name, used in the stored data"),
  name: z.string().min(1).max(60).describe("Name to show in the brief"),
  url: z.url({ protocol: /^https?$/ }).max(500).describe("RSS or Atom address"),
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
  minScore: z.number().min(0).max(5).default(3).describe(
    "Lowest rank that gets into a brief: the score plus the effect of marks",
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
  url: z.string(),
  kind: FeedSettings.shape.kind.unwrap(),
  startedAt: Time.describe("First good answer from this address").nullable(),
  lastAttemptAt: Time,
  lastGoodAt: Time.nullable(),
  outcome: z.enum(["changed", "unchanged", "failed"]),
  error: z.string().nullable().describe("Fixed code of the last failure"),
  failures: z.number().int().describe("Failures in a row"),
  validatorsFrom: z.string().nullable().describe(
    "The address that gave etag and lastModified",
  ),
  etag: z.string().nullable(),
  lastModified: z.string().nullable(),
  entries: z.array(StoredEntry),
  history: z.array(Known).describe("First dates of the entries seen lately"),
  truncated: z.boolean().describe("The feed had more entries than are kept"),
  skipped: z.number().int().describe("Entries without a usable link"),
});
/** What is stored for one feed. */
export type FeedRecordType = z.infer<typeof FeedRecord>;

/** What one feed entry says about a story. Used to find repeats. */
export const Part = z.object({
  id: z.string().describe("Stable for one link and version"),
  feed: z.string(),
  version: z.string().nullable(),
  published: Time,
  keys: z.array(z.string()).describe("Names of the story"),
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

/** The fixed format for one score, the same for every scorer. */
export const Score = z.strictObject({
  id: z.string().regex(/^[0-9a-f]{12}$/).describe("ID of a candidate"),
  score: z.number().min(0).max(5).describe("0 to 5"),
  reason: z.string().trim().min(1).max(500).describe(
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
  return record?.url === feed.url && record.kind === feed.kind;
}

/** Name of a page for comparing: no scheme, no "www.", no final slash. */
export function linkKey(link: string): string {
  const url = new URL(link);
  url.searchParams.sort();
  const path = url.pathname.replace(/\/+$/, "");
  return `${url.host.replace(/^www\./, "")}${path}${url.search}${url.hash}`;
}

/** The tag in a release link, for GitHub, GitLab and Forgejo. */
export function tagOf(link: string): string | null {
  const url = new URL(link);
  const match = /^\/.+?\/(?:releases\/tag|-\/releases)\/(.+?)\/*$/
    .exec(url.pathname);
  if (!match) return null;
  let tag = match[1];
  try {
    tag = decodeURIComponent(tag);
  } catch {
    // Keep the encoded form.
  }
  return cleanText(tag, 80) || null;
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
/** In a sentence these have other meanings: "pre-commit", "a dev server". */
const EARLY_IN_TAG = `${EARLY}|pre|dev`;

/** The version numbers in a tag, each with its pre-release and build. */
function numbersIn(tag: string): string[] {
  return tag.match(
    new RegExp(
      `\\d+(?:\\.\\d+)+(?:[-._]?(?:${EARLY_IN_TAG}|a|b)(?![a-z])` +
        `[-.]?\\d*(?:\\.\\d+)*)?(?:\\+[\\w.-]+)?`,
      "gi",
    ),
  ) ?? [];
}

/**
 * The version that an entry is about, or null when it is not a release. It is
 * the tag in the link. In a feed of releases without tags it is the whole
 * title. Nothing is guessed from the words or numbers in a title.
 */
export function versionOf(
  kind: SettingsType["feeds"][number]["kind"],
  entry: { link: string; title: string },
): string | null {
  return tagOf(entry.link) ?? (kind === "releases" ? entry.title : null);
}

/** True for alpha, beta, rc, nightly and similar versions. */
export function isPrerelease(version: string): boolean {
  const words = /\s/.test(version) ? EARLY : EARLY_IN_TAG;
  return new RegExp(`(?:^|[^a-z])(?:${words})(?![a-z])`, "i").test(version) ||
    /\d\.\d+(?:\.\d+)?(?:a|b|rc)\d+(?!\w)/i.test(version);
}

const STAGES: Record<string, number> = {
  dev: 0,
  a: 1,
  alpha: 1,
  b: 2,
  beta: 2,
  pre: 3,
  preview: 3,
  rc: 4,
};

/** Compares the ends of two pre-releases, such as "-rc.1" and "-rc.2". */
function compareStages(a: string, b: string): number | null {
  const read = (v: string) => v.toLowerCase().match(/\d+|[a-z]+/g) ?? [];
  const x = read(a);
  const y = read(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === y[i]) continue;
    if (x[i] === undefined || y[i] === undefined) return x[i] ? 1 : -1;
    const [left, right] = [x[i], y[i]].map((part) =>
      /^\d/.test(part) ? Number(part) : STAGES[part]
    );
    // A number against a word, or a word that has no known place.
    if (
      left === undefined || right === undefined ||
      /^\d/.test(x[i]) !== /^\d/.test(y[i])
    ) return null;
    if (left !== right) return Math.sign(left - right);
  }
  return 0;
}

/**
 * Compares two versions by their numbers. With equal numbers a pre-release is
 * the older one. Null when a comparison is not possible: a title with several
 * words, more than one version number in one of them, or other names before the
 * numbers, as in "pkg-a@1.2.0" and "pkg-b@0.9.0".
 */
export function compareVersions(a: string, b: string): number | null {
  const read = (v: string) =>
    !/\s/.test(v) && numbersIn(v).length === 1
      ? /^(.*?)v?(\d+(?:\.\d+)+)(.*)$/i.exec(v)
      : null;
  const left = read(a);
  const right = read(b);
  if (!left || !right || left[1] !== right[1]) return null;
  const x = left[2].split(".").map(Number);
  const y = right[2].split(".").map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const step = (x[i] ?? 0) - (y[i] ?? 0);
    if (step) return Math.sign(step);
  }
  if (left[3] === right[3]) return 0;
  const early = [isPrerelease(a), isPrerelease(b)];
  if (early[0] !== early[1]) return early[0] ? -1 : 1;
  return early[0] ? compareStages(left[3], right[3]) : null;
}

/** Makes a test for whole words, in any case and any script. */
export function wordTest(words: string[]): (text: string) => boolean {
  if (words.length === 0) return () => false;
  const any = words.map((w) =>
    w.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s+")
  ).join("|");
  const pattern = new RegExp(
    `(?<![\\p{L}\\p{N}])(?:${any})(?![\\p{L}\\p{N}])`,
    "iu",
  );
  return (text) => pattern.test(text);
}

/** A title for comparing, or null when it is too short to name one story. */
function titleKey(title: string): string | null {
  const words = title.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
  const key = words.join(" ");
  return words.length >= 4 && key.length >= 20 ? `title:${key}` : null;
}

async function shortHash(text: string): Promise<string> {
  const bytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(bytes).slice(0, 6)]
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
  overLimit: z.number().int(),
});

/**
 * What two entries have in common. An item keeps the facts of each entry apart:
 * the link of one with the date or version of another would be a false story.
 */
function compareParts(a: PartType, b: PartType) {
  const shared = a.keys.filter((k) => b.keys.includes(k));
  const has = (keys: string[], kind: string) =>
    keys.some((k) => k.startsWith(kind));
  const sameVersion = a.version === b.version;
  const close =
    Math.abs(Date.parse(a.published) - Date.parse(b.published)) < 6 * DAY_MS;
  return {
    sameVersion,
    close,
    project: has(shared, "release:"),
    page: has(shared, "link:"),
    // One feed can use a title again for another story, such as a daily post.
    // Two projects can both write "Stable release now available", and a stranger
    // can write what he wants. So a title counts only between different feeds,
    // close in time, for one version, and never for a release.
    title: has(shared, "title:") && close && sameVersion &&
      a.feed !== b.feed &&
      !has(a.keys, "release:") && !has(b.keys, "release:"),
  };
}

/** True if two entries of today's feeds tell the same story. */
function sameStory(a: PartType, b: PartType): boolean {
  if (a.id === b.id) return true;
  const { sameVersion, close, page, title } = compareParts(a, b);
  // One page can serve every version. An entry that names no version means the
  // version that is new at that time.
  return title ||
    page &&
      (sameVersion || close && (a.version === null || b.version === null));
}

/** True for two versions from one feed of releases. They are never one item. */
function otherRelease(a: PartType, b: PartType): boolean {
  const { project, sameVersion } = compareParts(a, b);
  return project && !sameVersion;
}

/**
 * True if the story of this entry, in this version or a newer one, was sent
 * before. A version is hidden only by itself or by a newer one, never by an
 * entry that named no version.
 */
export function wasSent(part: PartType, sent: SentItemType[]): boolean {
  return sent.some((item) =>
    item.parts.some((old) => {
      if (part.id === old.id) return true;
      const { sameVersion, close, project, page, title } = compareParts(
        part,
        old,
      );
      if (title || page && (sameVersion || close && part.version === null)) {
        return true;
      }
      if (!project || part.version === null || old.version === null) {
        return false;
      }
      const order = compareVersions(part.version, old.version);
      return order === null
        ? Date.parse(part.published) <= Date.parse(old.published)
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
  dropped: z.infer<typeof Dropped>;
}> {
  const dropped = {
    old: 0,
    undated: 0,
    blocked: 0,
    prerelease: 0,
    sent: 0,
    merged: 0,
    overLimit: 0,
  };
  const blocked = wordTest(settings.blockedWords);
  const topics = settings.topics.map((topic) => ({
    ...topic,
    test: wordTest(topic.words),
  }));
  // Original sources come before link collections, so they get the credit.
  const feeds = [...settings.feeds].sort((a, b) =>
    Number(a.kind === "links") - Number(b.kind === "links")
  );
  const items: CandidateType[] = [];
  const byKey = new Map<string, CandidateType[]>();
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
      const version = versionOf(feed.kind, entry);
      if (!feed.prereleases && version && isPrerelease(version)) {
        dropped.prerelease++;
        continue;
      }
      // Only a project's own feed of releases speaks for its versions. In
      // another feed, a link to a release is a link like any other. So nobody
      // else can hide a real version behind a false one.
      const page = linkKey(entry.link);
      const heading = titleKey(entry.title);
      const keys = [
        ...(feed.kind === "releases" ? [`release:${feed.id}`] : []),
        `link:${page}`,
        ...(heading ? [heading] : []),
      ];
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
      const named = version !== null && !wordTest([feed.name])(entry.title) &&
        feed.kind === "releases";
      const part: PartType = {
        // A tag names a release alone. Two titles can be equal, so there the
        // page counts too.
        id: await shortHash(
          feed.kind === "releases" && tagOf(entry.link)
            ? `release:${feed.id}\n${version}`
            : `${page}\n${version ?? ""}`,
        ),
        feed: feed.id,
        version,
        published,
        keys,
      };
      const item: CandidateType = {
        id: part.id,
        source: feed.name,
        feeds: [feed.id],
        published,
        dateKnown: entry.published !== null,
        title: named ? `${feed.name} ${entry.title}` : entry.title,
        text: entry.text,
        link: entry.link,
        version,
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
      const others = [...new Set(keys.flatMap((k) => byKey.get(k) ?? []))];
      const twin = others.find((o) => o.parts.some((p) => p.id === part.id)) ??
        others.find((o) =>
          o.parts.some((p) => sameStory(p, part)) &&
          !o.parts.some((p) => otherRelease(p, part))
        );
      if (twin) {
        dropped.merged++;
        twin.feeds = join(twin.feeds, item.feeds);
        twin.parts.push(part);
        // Strangers write in a collection, so it changes nothing else.
        if (feed.kind !== "links") {
          twin.topics = join(twin.topics, item.topics);
          twin.credits = join(twin.credits, item.credits);
          twin.version ??= version;
          twin.text ||= item.text;
        }
      } else items.push(item);
      const kept = twin ?? item;
      for (const key of keys) {
        const list = byKey.get(key);
        if (!list) byKey.set(key, [kept]);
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
  return { items: fairShare(items, settings.maxCandidates), dropped };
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
 * here can form a Swamp expression. An address without a scheme, such as an
 * invite, gets an invisible space before its slash.
 */
function plain(text: string, maxChars: number, empty = ""): string {
  const unlinked = cleanText(text, 1000)
    .replace(/\s*[\u2013\u2014]\s*/g, " - ")
    .replace(/[\w+.-]*:\/\//g, " ");
  return (cleanText(unlinked, maxChars) || empty)
    .replace(/[\\*_~`|>#[\]<]/g, "\\$&")
    .replace(/@/g, "@\u200b")
    .replace(/(\.[\p{L}\p{N}-]{2,}\.*)(?=(?::\d*)?\/)/gu, "$1\u200b");
}

/** Picks the best items and writes them as one Discord message. */
export function writeBrief(
  settings: SettingsType,
  candidates: CandidateType[],
  scores: ScoreType[],
  marks: MarkType[],
  failedFeeds: number,
): { markdown: string; items: BriefItemType[]; omitted: number } {
  const byId = new Map(scores.map((s) => [s.id, s]));
  const ranked = candidates.flatMap((item) => {
    const score = byId.get(item.id);
    if (!score || score.action === "ignore") return [];
    const sum = score.score + markEffect(item.credits, marks);
    const rank = Math.round(sum * 100) / 100;
    return rank >= settings.minScore ? [{ item, score, rank }] : [];
  }).sort((a, b) =>
    b.rank - a.rank || b.item.published.localeCompare(a.item.published) ||
    a.item.id.localeCompare(b.item.id)
  );
  // One item for each project, the best one. The candidates have equal pages
  // and titles merged already.
  const seen = new Set<string>();
  const picked = ranked.filter(({ item }) => {
    const projects = item.parts.flatMap((p) => p.keys)
      .filter((k) => k.startsWith("release:"));
    if (projects.some((k) => seen.has(k))) return false;
    projects.forEach((k) => seen.add(k));
    return true;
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
  return {
    markdown,
    omitted: picked.length - count,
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
