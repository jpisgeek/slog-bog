/**
 * Reading RSS and Atom, and cleaning the text in them.
 *
 * A feed is hostile input. The reader is one forward scan with no regular
 * expression over the whole document, no document types, no entities of the
 * feed's own and a limit for the number of parts.
 *
 * @module
 */
import { parseWebUrl } from "./net.ts";

/** A feed that cannot be read, with a fixed code as the reason. */
export class ParseError extends Error {
  /** Creates the error for one code. */
  constructor(
    /** The fixed reason. */
    readonly code: "bad_xml" | "not_a_feed" | "too_complex",
  ) {
    super(code);
    this.name = "ParseError";
  }
}

/** One entry of a feed, cleaned. */
export interface FeedEntry {
  /** Title as plain text. */
  title: string;
  /** Web address of the entry, without tracking parts. */
  link: string;
  /** Short plain text. */
  text: string;
  /** Publication time in UTC, or null when the feed gives none we can trust. */
  published: string | null;
  /** Category names as plain text. */
  categories: string[];
}

interface Node {
  name: string;
  attributes: Record<string, string>;
  children: (Node | string)[];
}

const MAX_DEPTH = 100;
/** Most elements, attributes and pieces of text in one document. */
const MAX_PARTS = 100_000;
const DAY_MS = 86_400_000;

const NAMED: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "\u2013",
  mdash: "\u2014",
  hellip: "\u2026",
  lsquo: "\u2018",
  rsquo: "\u2019",
  ldquo: "\u201c",
  rdquo: "\u201d",
  rarr: "\u2192",
  larr: "\u2190",
  bull: "\u2022",
  middot: "\u00b7",
  copy: "\u00a9",
  reg: "\u00ae",
  trade: "\u2122",
  euro: "\u20ac",
  pound: "\u00a3",
  times: "\u00d7",
  eacute: "\u00e9",
  egrave: "\u00e8",
  agrave: "\u00e0",
  ccedil: "\u00e7",
  auml: "\u00e4",
  ouml: "\u00f6",
  uuml: "\u00fc",
  szlig: "\u00df",
  ntilde: "\u00f1",
};

/** HTML reads the references 128 to 159 as characters of Windows. */
const WINDOWS = new TextDecoder("windows-1252").decode(
  Uint8Array.from({ length: 32 }, (_, i) => i + 128),
);

function decodeEntities(text: string): string {
  return text.replace(
    /&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([a-zA-Z]{2,8}));/g,
    (whole, decimal, hex, name) => {
      if (name) return Object.hasOwn(NAMED, name) ? NAMED[name] : whole;
      const code = decimal ? parseInt(decimal, 10) : parseInt(hex, 16);
      if (code >= 128 && code < 160) return WINDOWS[code - 128];
      return code > 0 && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff)
        ? String.fromCodePoint(code)
        : "";
    },
  );
}

const NAME = /[A-Za-z_][\w.:-]*/y;
const ATTRIBUTE = /\s+([A-Za-z_:][\w.:-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/y;

/** Reads XML into a small tree. Any structural error refuses the document. */
function parseXml(xml: string): Node {
  const top: Node = { name: "", attributes: {}, children: [] };
  const stack: Node[] = [top];
  let at = 0;
  let parts = 0;
  const count = () => {
    if (++parts > MAX_PARTS) throw new ParseError("too_complex");
  };
  const skipTo = (mark: string, from: number): number => {
    const end = xml.indexOf(mark, from);
    if (end < 0) throw new ParseError("bad_xml");
    return end;
  };
  while (at < xml.length) {
    const parent = stack[stack.length - 1];
    const open = xml.indexOf("<", at);
    const text = xml.slice(at, open < 0 ? xml.length : open);
    if (stack.length > 1) {
      if (text) {
        count();
        parent.children.push(decodeEntities(text));
      }
    } else if (text.trim()) throw new ParseError("bad_xml");
    if (open < 0) break;
    if (xml.startsWith("<!--", open)) at = skipTo("-->", open + 4) + 3;
    else if (xml.startsWith("<![CDATA[", open)) {
      if (stack.length === 1) throw new ParseError("bad_xml");
      const end = skipTo("]]>", open + 9);
      count();
      parent.children.push(xml.slice(open + 9, end));
      at = end + 3;
    } else if (xml.startsWith("<?", open)) at = skipTo("?>", open + 2) + 2;
    else if (xml.startsWith("<!", open)) {
      // A document type before the first element is skipped. One that declares
      // things is refused, and so is every other declaration.
      const end = skipTo(">", open);
      if (
        !/^<!doctype\s/i.test(xml.slice(open, open + 10)) ||
        stack.length > 1 || top.children.length > 0 ||
        xml.slice(open, end).includes("[")
      ) throw new ParseError("bad_xml");
      at = end + 1;
    } else if (xml[open + 1] === "/") {
      const end = skipTo(">", open);
      if (
        stack.length === 1 ||
        xml.slice(open + 2, end).trimEnd() !== parent.name
      ) throw new ParseError("bad_xml");
      stack.pop();
      at = end + 1;
    } else {
      NAME.lastIndex = open + 1;
      const name = NAME.exec(xml)?.[0];
      if (!name || stack.length > MAX_DEPTH) throw new ParseError("bad_xml");
      // No prototype, so every attribute name is an ordinary one.
      const node: Node = {
        name,
        attributes: Object.create(null),
        children: [],
      };
      at = open + 1 + name.length;
      ATTRIBUTE.lastIndex = at;
      for (let m = ATTRIBUTE.exec(xml); m; m = ATTRIBUTE.exec(xml)) {
        count();
        if (Object.hasOwn(node.attributes, m[1])) {
          throw new ParseError("bad_xml");
        }
        node.attributes[m[1]] = decodeEntities(m[2] ?? m[3]);
        at = ATTRIBUTE.lastIndex;
      }
      while (/\s/.test(xml[at] ?? "")) at++;
      count();
      parent.children.push(node);
      if (xml.startsWith("/>", at)) at += 2;
      else if (xml[at] === ">") {
        stack.push(node);
        at++;
      } else throw new ParseError("bad_xml");
    }
  }
  const roots = top.children.filter((c): c is Node => typeof c !== "string");
  if (stack.length !== 1 || roots.length !== 1) throw new ParseError("bad_xml");
  return roots[0];
}

function elements(node: Node, name: string): Node[] {
  return node.children.filter((c): c is Node =>
    typeof c !== "string" && c.name === name
  );
}

/** Tags inside a sentence. Every other tag separates words. */
const INLINE = new RegExp(
  "^(?:a|abbr|acronym|b|bdi|bdo|big|cite|code|data|del|dfn|em|font|i|ins|kbd" +
    "|label|mark|q|rp|rt|ruby|s|samp|small|span|strike|strong|sub|sup|time|tt" +
    "|u|var|wbr)$",
  "i",
);

/** The text in an element, without the inside of a script or a style. */
function textOf(node: Node): string {
  return node.children.map((child) => {
    if (typeof child === "string") return child;
    const name = child.name.replace(/^.*:/, "");
    if (/^(?:script|style)$/i.test(name)) return "";
    return INLINE.test(name) ? textOf(child) : ` ${textOf(child)} `;
  }).join("");
}

/** The first of these elements that has text. */
function firstNode(node: Node, ...names: string[]): Node | undefined {
  return names.flatMap((name) => elements(node, name))
    .find((child) => textOf(child).trim());
}

/**
 * The address that relative links in these elements start from. Undefined when
 * it is not a web address: then only complete links can be used.
 */
function baseOf(
  base: string | undefined,
  ...nodes: Node[]
): string | undefined {
  return nodes.reduce((from, node) => {
    const own = node.attributes["xml:base"];
    return own ? parseWebUrl(own, from)?.href : from;
  }, base);
}

/** Where a tag ends. A ">" in a quoted value does not end it. */
function endOfTag(html: string, from: number): number {
  const next = /=\s*(["'])|>/g;
  next.lastIndex = from;
  for (let m = next.exec(html); m; m = next.exec(html)) {
    if (!m[1]) return m.index;
    const quote = html.indexOf(m[1], next.lastIndex);
    if (quote < 0) return -1;
    next.lastIndex = quote + 1;
  }
  return -1;
}

/** Removes HTML tags, and all that is inside a script or a style. */
function stripHtml(html: string): string {
  const out: string[] = [];
  // ASCII only: a full lower-casing can change the length of the text.
  const lower = html.replace(/[A-Z]+/g, (c) => c.toLowerCase());
  let at = 0;
  while (at < html.length) {
    const open = html.indexOf("<", at);
    if (open < 0) {
      out.push(html.slice(at));
      break;
    }
    out.push(html.slice(at, open));
    if (!/[a-zA-Z/!?]/.test(html[open + 1] ?? "")) {
      out.push("<");
      at = open + 1;
      continue;
    }
    let close: number;
    if (html.startsWith("<!--", open)) {
      close = html.indexOf("-->", open + 1);
      if (close >= 0) close += 2;
    } else {
      close = /[!?]/.test(html[open + 1])
        ? html.indexOf(">", open)
        : endOfTag(html, open);
      const skipped = /^<(script|style)(?![\w-])/
        .exec(lower.slice(open, open + 8))?.[1];
      if (skipped && close >= 0) {
        const mark = `</${skipped}`;
        let end = lower.indexOf(mark, close);
        // "</scripture>" does not end a script.
        while (end >= 0 && !/[\s/>]/.test(lower[end + mark.length] ?? "")) {
          end = lower.indexOf(mark, end + 1);
        }
        close = end < 0 ? -1 : endOfTag(html, end);
      }
    }
    if (close < 0) break;
    const name = /^<\/?([a-z][\w:-]*)/.exec(lower.slice(open, open + 20))?.[1];
    if (name && !INLINE.test(name)) out.push(" ");
    at = close + 1;
  }
  return out.join("");
}

/**
 * Makes text from outside safe to store and to show: no control characters,
 * no invisible or direction-changing characters, one line, a fixed length. Text
 * that was cut ends in "...", also when `cut` says that the caller cut it.
 *
 * `${` and `{{` are split, because Swamp evaluates expressions such as a vault
 * reference in stored text. A feed must never be able to read a secret.
 */
export function cleanText(text: string, maxChars: number, cut = false): string {
  // Far more than any limit here, and it bounds the work below.
  const most = maxChars * 20 + 2000;
  const plain = text.slice(0, most).normalize("NFC")
    .replace(/[\p{Cc}\p{Zl}\p{Zp}\p{Zs}]+/gu, " ")
    .replace(
      /[\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Default_Ignorable_Code_Point}\u2800]/gu,
      "",
    )
    .replace(/\$(?=\{)/g, "$ ")
    .replace(/\{(?=\{)/g, "{ ")
    .replace(/ +/g, " ")
    .trim();
  const chars = [...plain];
  const whole = !cut && text.length <= most && chars.length <= maxChars;
  return whole
    ? plain
    : chars.slice(0, maxChars - 3).join("").trimEnd() + "...";
}

/** The first of two texts that has a word, or else the first with anything. */
export function firstText(one: string, two: string): string {
  const word = /[\p{L}\p{N}]/u;
  return one && (word.test(one) || !word.test(two)) ? one : two;
}

/** Cleans a piece of HTML into plain text. */
export function cleanHtml(html: string, maxChars: number): string {
  // Enough input for the limit, even when the HTML is mostly tags.
  const most = 100_000;
  return cleanText(
    decodeEntities(stripHtml(html.slice(0, most))),
    maxChars,
    html.length > most,
  );
}

const TRACKING =
  /^(?:utm_.*|fbclid|gclid|mc_cid|mc_eid|ref|ref_src|cmpid|igshid)$/i;
/** Marks that say where a reader came from, and name no part of the page. */
const TRACKING_PART = /^#(?:(?:atom|rss)(?:-everything|-feed)?|utm_.*)?$/i;

// Stands for the query of the feed, which can hold a key. No feed can know it.
const FEED_QUERY = `?${crypto.randomUUID()}`;

/** The base for relative links: the address of the feed without its query. */
function feedBase(address: string): string {
  const url = new URL(address);
  url.search = url.search && FEED_QUERY;
  return url.href;
}

/**
 * Cleans a link: web addresses only, no tracking parts. A fragment stays when
 * it can name a part of the page, such as one entry of a changelog. Braces and
 * "@" are encoded, so a link holds no Swamp expression and no mention.
 */
export function cleanLink(value: string, base?: string): string | null {
  const url = parseWebUrl(value, base);
  if (!url) return null;
  // A final dot does not change which host a name means. A name without an
  // inner dot is a local one.
  const host = url.hostname.replace(/\.+$/, "");
  if (
    !host.includes(".") || /^(?:\[|[\d.]+$)/.test(host) ||
    /(?:^|\.)(?:localhost|localdomain|local|internal|lan|home|corp|home\.arpa)$/
      .test(host)
  ) return null;
  const all = [...url.searchParams];
  const kept = all.filter(([key]) => !TRACKING.test(key));
  if (kept.length < all.length) url.search = `${new URLSearchParams(kept)}`;
  // ":~:" and what follows is for the browser, such as words to highlight.
  const part = url.hash.replace(/:~:.*$/, "");
  url.hash = TRACKING_PART.test(part) ? "" : part;
  const href = url.href.replace(
    /[{}@|`]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return href.length <= 500 ? href : null;
}

const ZONES: Record<string, string> = {
  UT: "+0000",
  UTC: "+0000",
  GMT: "+0000",
  Z: "+0000",
  EST: "-0500",
  EDT: "-0400",
  CST: "-0600",
  CDT: "-0500",
  MST: "-0700",
  MDT: "-0600",
  PST: "-0800",
  PDT: "-0700",
};
const MONTHS = ("january february march april may june july august september " +
  "october november december").split(" ");

/**
 * Reads a feed date into UTC. A date without a zone counts as UTC, never as
 * the zone of this computer. A date more than a day in the future is refused,
 * because it would keep its entry on top.
 */
export function parseDate(value: string, now: Date): string | null {
  // A date in a mail can end with a comment, such as "(UTC)".
  const text = value.trim().slice(0, 80).replace(/\s*\([^()]*\)$/, "");
  let match =
    /^(\d{4})-(\d\d)-(\d\d)(?:[Tt ](\d\d):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?\s*(Z|z|[+-]\d\d:?\d\d)?)?$/
      .exec(text);
  let parts: number[];
  let zone: string;
  if (match) {
    parts = [+match[1], +match[2] - 1, +match[3]];
    parts.push(+(match[4] ?? 0), +(match[5] ?? 0), +(match[6] ?? 0));
    parts.push(+(match[7] ?? "").slice(0, 3).padEnd(3, "0"));
    zone = match[8] ?? "Z";
  } else {
    match =
      /^(?:[A-Za-z]{3,9}(?:,\s*|\s+))?(\d{1,2})[\s-]+([A-Za-z]{3,9})[\s-]+(\d{4}|\d\d)(?:\s+(\d{1,2}):(\d\d)(?::(\d\d))?\s*([A-Za-z]{1,3}|[+-]\d\d:?\d\d)?)?$/
        .exec(text);
    if (!match) return null;
    const name = match[2].toLowerCase().replace(/^sept$/, "sep");
    const month = MONTHS.findIndex((m) => m === name || m.slice(0, 3) === name);
    if (month < 0) return null;
    const year = +match[3];
    parts = [
      match[3].length === 2 ? year + (year < 70 ? 2000 : 1900) : year,
      month,
      +match[1],
      +(match[4] ?? 0),
      +(match[5] ?? 0),
      +(match[6] ?? 0),
      0,
    ];
    zone = match[7] ?? "Z";
  }
  const offset = /^[+-]/.test(zone)
    ? zone.replace(":", "")
    : ZONES[zone.toUpperCase()];
  if (!offset || +offset.slice(3) > 59) return null;
  const [year, month, day, hour, minute, second, thousandth] = parts;
  if (hour > 23 || minute > 59 || second > 60) return null;
  const local = new Date(Date.UTC(year, month, day));
  if (local.getUTCMonth() !== month || local.getUTCDate() !== day) return null;
  const shift = (+offset.slice(1, 3) * 60 + +offset.slice(3)) *
    (offset[0] === "-" ? -1 : 1);
  if (Math.abs(shift) > 14 * 60) return null;
  const ms = Date.UTC(year, month, day, hour, minute, second, thousandth) -
    shift * 60_000;
  if (ms > now.getTime() + DAY_MS || ms < 0) return null;
  return new Date(ms).toISOString();
}

/** Decodes the bytes with the character set that the feed names. */
function decodeBody(body: Uint8Array, contentType: string): string {
  // The mark at the start is more certain than any name.
  const marks: [string, number[]][] = [
    ["utf-8", [0xef, 0xbb, 0xbf]],
    ["utf-16le", [0xff, 0xfe]],
    ["utf-16be", [0xfe, 0xff]],
    // No mark, but the first character of XML, "<", in two bytes.
    ["utf-16le", [0x3c, 0]],
    ["utf-16be", [0, 0x3c]],
  ];
  const marked = marks.find(([, mark]) => mark.every((b, i) => body[i] === b));
  if (marked) return new TextDecoder(marked[0]).decode(body);
  const head = new TextDecoder("latin1").decode(body.subarray(0, 200));
  const names = [
    /charset=["']?([\w-]{1,40})/i.exec(contentType)?.[1],
    /^[^<]*<\?xml[^>]*\bencoding=["']([\w-]{1,40})["']/.exec(head)?.[1],
  ];
  // Text that was read up to here has one byte for "<", so it is no UTF-16.
  for (const name of names) {
    if (!name || /^utf-?16/i.test(name)) continue;
    try {
      return new TextDecoder(name).decode(body);
    } catch {
      // Not a known name. Try the next one.
    }
  }
  return new TextDecoder().decode(body);
}

/** Cleans an Atom text. Only the type "html" has tags in its characters. */
function atomText(node: Node, maxChars: number): string {
  const html = /^(?:text\/)?html$/i.test(node.attributes.type?.trim() ?? "");
  return (html ? cleanHtml : cleanText)(textOf(node), maxChars);
}

const MAX_NODES = 2000;
const MAX_CATEGORIES = 10;
const MAX_LINKS = 10;

/** What is read of every entry in a feed. */
export type Head = Pick<FeedEntry, "title" | "link" | "published">;

/** One entry for each link and title. */
function withoutCopies(heads: Head[]): Head[] {
  const seen = new Set<string>();
  return heads.filter(({ link, title }) => {
    const key = `${link} ${title}`;
    return !seen.has(key) && seen.add(key);
  });
}

/**
 * Reads a fetched feed into cleaned entries. `arrange` gets all entries that
 * have a usable link, the newest first, and gives back those to keep, in its
 * own order. Only then is the list cut, so copies and edited entries cannot use
 * up the limit. `skipped` counts the entries without a link that we can use, and
 * `truncated` says that entries, or categories of a kept entry, were left out, or
 * that an entry had more links than we look at, and none of those was usable.
 */
export function parseFeed(
  body: Uint8Array,
  contentType: string,
  feedUrl: string,
  limits: { maxEntries: number; maxTextChars: number },
  now: Date,
  arrange: (heads: Head[]) => Head[] = withoutCopies,
): { entries: FeedEntry[]; truncated: boolean; skipped: number } {
  const text = decodeBody(body, contentType).replace(/^\ufeff/, "").trimStart();
  if (/^<(?:!doctype\s+html|html)\b/i.test(text.slice(0, 40))) {
    throw new ParseError("not_a_feed");
  }
  const root = parseXml(text);
  const atom = root.name === "feed";
  let nodes: Node[];
  let base = baseOf(feedBase(feedUrl), root);
  if (atom) nodes = elements(root, "entry");
  else if (root.name === "rdf:RDF") nodes = elements(root, "item");
  else if (root.name === "rss") {
    const channel = elements(root, "channel")[0];
    if (!channel) throw new ParseError("not_a_feed");
    nodes = elements(channel, "item");
    base = baseOf(base, channel);
  } else throw new ParseError("not_a_feed");

  let truncated = false;
  // The first link that we can use, of the first ten.
  const linkOf = (node: Node): string | null => {
    const from = baseOf(base, node);
    const own = (page: Node, href: string) => {
      const url = href.trim() && parseWebUrl(href, baseOf(from, page));
      // A link such as "#one" takes over the query of the feed.
      return url && url.search !== FEED_QUERY ? cleanLink(url.href) : null;
    };
    // Only the page of the entry: not a sound file, a comment feed or the
    // entry's own address in the feed.
    const links = elements(node, "link").filter((l) =>
      !atom || (l.attributes.rel ?? "alternate") === "alternate"
    );
    for (const page of links.slice(0, MAX_LINKS)) {
      const link = own(page, atom ? page.attributes.href ?? "" : textOf(page));
      if (link) return link;
    }
    truncated ||= links.length > MAX_LINKS;
    if (atom) return null;
    // A guid can be any text, so only a complete address is a link.
    const guid = elements(node, "guid")[0];
    return guid && guid.attributes.isPermaLink !== "false"
      ? cleanLink(textOf(guid))
      : null;
  };
  const dateOf = (node: Node): string | null => {
    const names = atom ? ["published", "updated"] : ["pubDate", "dc:date"];
    for (const date of names.flatMap((name) => elements(node, name))) {
      const found = parseDate(textOf(date), now);
      if (found) return found;
    }
    return null;
  };

  // More than any real feed has. Every entry is remembered, so there is a limit.
  if (nodes.length > MAX_NODES) throw new ParseError("too_complex");
  const heads = new Map<Head, Node>();
  let skipped = 0;
  for (const node of nodes) {
    const link = linkOf(node);
    if (!link) {
      skipped++;
      continue;
    }
    const heading = firstNode(node, "title");
    const title = !heading
      ? ""
      : atom
      ? atomText(heading, 200)
      : cleanHtml(textOf(heading), 200);
    heads.set(
      { title: title || "(no title)", link, published: dateOf(node) },
      node,
    );
  }
  // Entries without a date come last, in the order of the feed.
  const kept = arrange(
    [...heads.keys()].sort((a, b) =>
      (b.published ?? "").localeCompare(a.published ?? "")
    ),
  );
  truncated ||= kept.length > limits.maxEntries;
  const entries = kept.slice(0, limits.maxEntries).map((head): FeedEntry => {
    const node = heads.get(head)!;
    const categories = elements(node, "category");
    truncated ||= categories.length > MAX_CATEGORIES;
    const names = atom
      ? ["summary", "content"]
      : ["description", "content:encoded"];
    const clean = atom
      ? atomText
      : (n: Node, max: number) => cleanHtml(textOf(n), max);
    // An image alone has no text, and one that was cut early is only "...".
    let text = "";
    for (const summary of names.flatMap((name) => elements(node, name))) {
      text = firstText(text, clean(summary, limits.maxTextChars));
    }
    // In the order of the stored entry, so that equal entries compare equal.
    return {
      title: head.title,
      link: head.link,
      text,
      published: head.published,
      categories: categories.slice(0, MAX_CATEGORIES)
        .map((c) =>
          atom
            ? cleanText(c.attributes.term ?? "", 60)
            : cleanHtml(textOf(c), 60)
        ).filter(Boolean),
    };
  });
  return { entries, truncated, skipped };
}
