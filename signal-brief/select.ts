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
    "articles: a site's own posts. releases: versions of one project. links: a collection of other sites' pages, such as Hacker News",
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

/** What is stored for one feed. */
export const FeedRecord = z.object({
  id: z.string(),
  url: z.string(),
  startedAt: Time.describe("First good answer from this address").nullable(),
  lastAttemptAt: Time,
  lastGoodAt: Time.nullable(),
  outcome: z.enum(["changed", "unchanged", "failed"]),
  error: z.string().nullable().describe("Fixed code of the last failure"),
  failures: z.number().int().describe("Failures in a row"),
  etag: z.string().nullable(),
  lastModified: z.string().nullable(),
  entries: z.array(StoredEntry),
  truncated: z.boolean().describe("The feed had more entries than are kept"),
  skipped: z.number().int().describe("Entries without a usable link"),
});
/** What is stored for one feed. */
export type FeedRecordType = z.infer<typeof FeedRecord>;

/** One candidate for the scorer. Its text comes from outside: data, never instructions. */
export const Candidate = z.object({
  id: z.string().describe("Stable for one link and version"),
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
  keys: z.array(z.string()).describe("Names of the story, to find repeats"),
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
  keys: z.array(z.string()),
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

/** Name of a page for comparing: no scheme, no "www.", no final slash. */
export function linkKey(link: string): string {
  const url = new URL(link);
  url.searchParams.sort();
  const path = url.pathname.replace(/\/+$/, "");
  return `${url.host.replace(/^www\./, "")}${path}${url.search}`;
}

/** The project and version in a release link, for GitHub, GitLab and Forgejo. */
function releaseOf(link: string): { project: string; version: string } | null {
  const url = new URL(link);
  const match = /^(\/.+?)(?:\/-)?\/releases\/(?:tag\/)?([^/]+)\/?$/.exec(
    url.pathname,
  );
  if (!match || match[2] === "latest") return null;
  let version = match[2];
  try {
    version = decodeURIComponent(version);
  } catch {
    // Keep the encoded form.
  }
  return {
    project: `${url.host}${match[1]}`.toLowerCase(),
    version: cleanText(version, 80),
  };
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

/** The version that an entry is about, or null when it is not a release. */
export function versionOf(
  kind: SettingsType["feeds"][number]["kind"],
  entry: { link: string; title: string },
): string | null {
  return releaseOf(entry.link)?.version ??
    (kind === "releases"
      ? /\bv?\d+(?:\.\d+)+[\w.+-]*/i.exec(entry.title)?.[0] ?? null
      : null);
}

/** True for alpha, beta, rc, nightly and similar versions. */
export function isPrerelease(version: string): boolean {
  return /(?:^|[^a-z])(?:alpha|beta|rc|nightly|preview|pre|canary|dev|snapshot|insiders?)(?![a-z])/i
    .test(version) || /\d\.\d+(?:\.\d+)?(?:a|b|rc)\d+$/i.test(version);
}

/** Compares two versions by their numbers. Null when that is not possible. */
export function compareVersions(a: string, b: string): number | null {
  const read = (v: string) => /(\d+(?:\.\d+)+)(.*)$/.exec(v);
  const left = read(a);
  const right = read(b);
  if (!left || !right) return null;
  const x = left[1].split(".").map(Number);
  const y = right[1].split(".").map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const step = (x[i] ?? 0) - (y[i] ?? 0);
    if (step) return Math.sign(step);
  }
  return left[2] === right[2] ? 0 : null;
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

/** True if this story, in this version or a newer one, was sent before. */
function wasSent(item: CandidateType, sent: SentItemType[]): boolean {
  const at = Date.parse(item.published);
  return sent.some((old) => {
    if (old.id === item.id) return true;
    const shared = item.keys.filter((k) => old.keys.includes(k));
    if (shared.length === 0) return false;
    // One feed can use a title again for another story, such as a daily post.
    // So a title alone counts only between different feeds, close in time.
    if (shared.every((k) => k.startsWith("title:"))) {
      return !item.feeds.some((f) => old.feeds.includes(f)) &&
        Math.abs(at - Date.parse(old.published)) < 6 * DAY_MS;
    }
    if (item.version === old.version) return true;
    if (item.version === null || old.version === null) return false;
    const order = compareVersions(item.version, old.version);
    return order === null ? at <= Date.parse(old.published) : order <= 0;
  });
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
  const byKey = new Map<string, CandidateType>();
  for (const feed of feeds) {
    const record = records.get(feed.id);
    if (!record || record.url !== feed.url) continue;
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
      if (blocked([entry.title, ...entry.categories].join("\n"))) {
        dropped.blocked++;
        continue;
      }
      const release = releaseOf(entry.link);
      const version = versionOf(feed.kind, entry);
      if (
        !feed.prereleases &&
        (version && isPrerelease(version) ||
          (release || feed.kind === "releases") && isPrerelease(entry.title))
      ) {
        dropped.prerelease++;
        continue;
      }
      const story = release
        ? `release:${release.project}`
        : feed.kind === "releases" && version
        ? `release:${feed.id}`
        : `link:${linkKey(entry.link)}`;
      const heading = titleKey(entry.title);
      const exact = `${story}\n${version ?? ""}`;
      // One feed can use one title for two entries, so a title joins only
      // entries of different feeds, close in time.
      const sameTitle = heading ? byKey.get(heading) : undefined;
      const twin = byKey.get(exact) ??
        (sameTitle && !sameTitle.feeds.includes(feed.id) &&
            sameTitle.version === version &&
            Math.abs(Date.parse(sameTitle.published) - Date.parse(published)) <
              6 * DAY_MS
          ? sameTitle
          : undefined);
      const found = [
        ...feed.topics,
        ...topics.filter((t) => t.test(`${entry.title}\n${entry.text}`))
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
      if (twin) {
        dropped.merged++;
        twin.feeds = join(twin.feeds, [feed.id]);
        twin.topics = join(twin.topics, found);
        twin.keys = join(twin.keys, heading ? [story, heading] : [story]);
        twin.credits = join(twin.credits, credits);
        if (!twin.text) twin.text = entry.text;
        byKey.set(exact, twin);
        continue;
      }
      const named = version !== null && !wordTest([feed.name])(entry.title) &&
        feed.kind === "releases";
      const item: CandidateType = {
        id: await shortHash(exact),
        source: feed.name,
        feeds: [feed.id],
        published,
        dateKnown: entry.published !== null,
        title: named ? `${feed.name} ${entry.title}` : entry.title,
        text: entry.text,
        link: entry.link,
        version,
        topics: join(found, []),
        keys: heading ? [story, heading] : [story],
        credits: join(credits, []),
      };
      items.push(item);
      byKey.set(exact, item);
      if (heading && !byKey.has(heading)) byKey.set(heading, item);
    }
  }
  const fresh = items.filter((item) => !wasSent(item, sent));
  dropped.sent = items.length - fresh.length;
  const level = (item: CandidateType) =>
    Math.min(
      3,
      ...topics.filter((t) => item.topics.includes(t.id))
        .map((t) => LEVELS[t.level]),
    );
  fresh.sort((a, b) =>
    level(a) - level(b) || b.published.localeCompare(a.published) ||
    a.id.localeCompare(b.id)
  );
  dropped.overLimit = Math.max(0, fresh.length - settings.maxCandidates);
  return { items: fresh.slice(0, settings.maxCandidates), dropped };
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
    .replace(/(\.[\p{L}\p{N}-]{2,}\.*)\//gu, "$1\u200b/");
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
    const rank = score.score + markEffect(item.credits, marks);
    return rank >= settings.minScore ? [{ item, score, rank }] : [];
  }).sort((a, b) =>
    b.rank - a.rank || b.item.published.localeCompare(a.item.published) ||
    a.item.id.localeCompare(b.item.id)
  );
  // One item for each story or project, the best one. Titles do not count
  // here: the candidates already have equal titles of different feeds merged.
  const seen = new Set<string>();
  const picked = ranked.filter(({ item }) => {
    const stories = item.keys.filter((k) => !k.startsWith("title:"));
    if (stories.some((k) => seen.has(k))) return false;
    stories.forEach((k) => seen.add(k));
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
      keys: item.keys,
      credits: item.credits,
      rank: Math.round(rank * 100) / 100,
      action: score.action,
      read: score.read,
    })),
  };
}
