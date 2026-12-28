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

function decodeEntities(text: string): string {
  return text.replace(
    /&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([a-zA-Z]{2,8}));/g,
    (whole, decimal, hex, name) => {
      if (name) return Object.hasOwn(NAMED, name) ? NAMED[name] : whole;
      const code = decimal ? parseInt(decimal, 10) : parseInt(hex, 16);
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

const BLOCK = "p|div|br|li|ul|ol|h\\d|tr|td|blockquote|pre|img|figure";
const BLOCK_NAME = new RegExp(`^(?:${BLOCK})$`, "i");
const BLOCK_TAG = new RegExp(`^</?(?:${BLOCK})(?![\\w-])`);

/** The text in an element, without the inside of a script or a style. */
function textOf(node: Node): string {
  return node.children.map((child) => {
    if (typeof child === "string") return child;
    const name = child.name.replace(/^.*:/, "");
    if (/^(?:script|style)$/i.test(name)) return "";
    return BLOCK_NAME.test(name) ? ` ${textOf(child)} ` : textOf(child);
  }).join("");
}

/** The first of these elements that has text. */
function firstNode(node: Node, ...names: string[]): Node | undefined {
  return names.flatMap((name) => elements(node, name))
    .find((child) => textOf(child).trim());
}

function first(node: Node, ...names: string[]): string {
  const found = firstNode(node, ...names);
  return found ? textOf(found) : "";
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
    const comment = html.startsWith("<!--", open);
    const skipped = /^<(script|style)(?![\w-])/
      .exec(lower.slice(open, open + 8))?.[1];
    const mark = comment ? "-->" : skipped ? `</${skipped}` : ">";
    let end = lower.indexOf(mark, open + 1);
    // "</scripture>" does not end a script.
    while (
      skipped && end >= 0 && !/[\s/>]/.test(lower[end + mark.length] ?? "")
    ) end = lower.indexOf(mark, end + 1);
    if (end < 0) break;
    const close = skipped ? lower.indexOf(">", end) : end + mark.length - 1;
    if (close < 0) break;
    if (BLOCK_TAG.test(lower.slice(open, open + 14))) out.push(" ");
    at = close + 1;
  }
  return out.join("");
}

/**
 * Makes text from outside safe to store and to show: no control characters,
 * no invisible or direction-changing characters, one line, a fixed length.
 *
 * `${` and `{{` are split, because Swamp evaluates expressions such as a vault
 * reference in stored text. A feed must never be able to read a secret.
 */
export function cleanText(text: string, maxChars: number): string {
  // Far more than any limit here, and it bounds the work below.
  const plain = text.slice(0, maxChars * 20 + 2000).normalize("NFC")
    .replace(/[\p{Cc}\p{Zl}\p{Zp}\p{Zs}]+/gu, " ")
    .replace(/[\p{Cf}\p{Co}\p{Cn}\p{Cs}\u034f\u115f\u1160\u3164\uffa0]/gu, "")
    .replace(/\$(?=\{)/g, "$ ")
    .replace(/\{(?=\{)/g, "{ ")
    .replace(/ +/g, " ")
    .trim();
  const chars = [...plain];
  return chars.length <= maxChars
    ? plain
    : chars.slice(0, maxChars - 3).join("").trimEnd() + "...";
}

/** Cleans a piece of HTML into plain text. */
export function cleanHtml(html: string, maxChars: number): string {
  // Enough input for the limit, even when the HTML is mostly tags.
  return cleanText(
    decodeEntities(stripHtml(html.slice(0, 100_000))),
    maxChars,
  );
}

const TRACKING =
  /^(?:utm_.*|fbclid|gclid|mc_cid|mc_eid|ref|ref_src|cmpid|igshid)$/i;

/**
 * Cleans a link: web addresses only, no tracking parts, no fragment. Braces
 * and "@" are encoded, so a link holds no Swamp expression and no mention.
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
  for (const key of [...url.searchParams.keys()]) {
    if (TRACKING.test(key)) url.searchParams.delete(key);
  }
  url.hash = "";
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
const MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split(" ");

/**
 * Reads a feed date into UTC. A date without a zone counts as UTC, never as
 * the zone of this computer. A date more than a day in the future is refused,
 * because it would keep its entry on top.
 */
export function parseDate(value: string, now: Date): string | null {
  const text = value.trim().slice(0, 80);
  let match =
    /^(\d{4})-(\d\d)-(\d\d)(?:[Tt ](\d\d):(\d\d)(?::(\d\d)(?:[.,]\d+)?)?\s*(Z|z|[+-]\d\d:?\d\d)?)?$/
      .exec(text);
  let parts: number[];
  let zone: string;
  if (match) {
    parts = [+match[1], +match[2] - 1, +match[3]];
    parts.push(+(match[4] ?? 0), +(match[5] ?? 0), +(match[6] ?? 0));
    zone = match[7] ?? "Z";
  } else {
    match =
      /^(?:[A-Za-z]{3,9},?\s+)?(\d{1,2})[\s-]+([A-Za-z]{3,9})[\s-]+(\d{4}|\d\d)(?:\s+(\d{1,2}):(\d\d)(?::(\d\d))?\s*([A-Za-z]{1,3}|[+-]\d\d:?\d\d)?)?$/
        .exec(text);
    if (!match) return null;
    const month = MONTHS.indexOf(match[2].slice(0, 3).toLowerCase());
    if (month < 0) return null;
    const year = +match[3];
    parts = [
      match[3].length === 2 ? year + (year < 70 ? 2000 : 1900) : year,
      month,
      +match[1],
      +(match[4] ?? 0),
      +(match[5] ?? 0),
      +(match[6] ?? 0),
    ];
    zone = match[7] ?? "Z";
  }
  const offset = /^[+-]/.test(zone)
    ? zone.replace(":", "")
    : ZONES[zone.toUpperCase()];
  if (!offset || +offset.slice(3) > 59) return null;
  const [year, month, day, hour, minute, second] = parts;
  if (hour > 23 || minute > 59 || second > 60) return null;
  const local = new Date(Date.UTC(year, month, day));
  if (local.getUTCMonth() !== month || local.getUTCDate() !== day) return null;
  const shift = (+offset.slice(1, 3) * 60 + +offset.slice(3)) *
    (offset[0] === "-" ? -1 : 1);
  if (Math.abs(shift) > 14 * 60) return null;
  const ms = Date.UTC(year, month, day, hour, minute, second) - shift * 60_000;
  if (ms > now.getTime() + DAY_MS || ms < 0) return null;
  return new Date(ms).toISOString();
}

/** Decodes the bytes with the character set that the feed names. */
function decodeBody(body: Uint8Array, contentType: string): string {
  const head = new TextDecoder("latin1").decode(body.subarray(0, 200));
  const label = /charset=["']?([\w-]{1,40})/i.exec(contentType)?.[1] ??
    /^[^<]*<\?xml[^>]*\bencoding=["']([\w-]{1,40})["']/.exec(head)?.[1] ??
    "utf-8";
  try {
    return new TextDecoder(label).decode(body);
  } catch {
    return new TextDecoder().decode(body);
  }
}

/**
 * Reads a fetched feed into cleaned entries, the newest first.
 * `skipped` counts the entries without a link that we can use. Of entries with
 * the same key only the newest is read, so copies cannot use up the limit.
 */
export function parseFeed(
  body: Uint8Array,
  contentType: string,
  feedUrl: string,
  limits: { maxEntries: number; maxTextChars: number },
  now: Date,
  keyOf: (entry: { link: string; title: string }) => string = (e) =>
    `${e.link} ${e.title}`,
): { entries: FeedEntry[]; truncated: boolean; skipped: number } {
  const text = decodeBody(body, contentType).replace(/^\ufeff/, "").trimStart();
  if (/^<(?:!doctype\s+html|html)\b/i.test(text.slice(0, 40))) {
    throw new ParseError("not_a_feed");
  }
  const root = parseXml(text);
  const atom = root.name === "feed";
  let nodes: Node[];
  let base = baseOf(feedUrl, root);
  if (atom) nodes = elements(root, "entry");
  else if (root.name === "rdf:RDF") nodes = elements(root, "item");
  else if (root.name === "rss") {
    const channel = elements(root, "channel")[0];
    if (!channel) throw new ParseError("not_a_feed");
    nodes = elements(channel, "item");
    base = baseOf(base, channel);
  } else throw new ParseError("not_a_feed");

  // The newest entries, whatever their order in the feed. Entries without a
  // date come last, in the order of the feed.
  const dated = nodes.map((node) => ({
    node,
    published: parseDate(
      atom
        ? first(node, "published", "updated")
        : first(node, "pubDate", "dc:date"),
      now,
    ),
  })).sort((a, b) => (b.published ?? "").localeCompare(a.published ?? ""));
  const entries: FeedEntry[] = [];
  const seen = new Set<string>();
  let truncated = false;
  let skipped = 0;
  for (const { node, published } of dated) {
    if (entries.length >= limits.maxEntries) {
      truncated = true;
      break;
    }
    let link: string | null;
    let title: string;
    if (atom) {
      // Only the page of the entry: not a sound file, a comment feed or the
      // entry's own address in the feed.
      const page = elements(node, "link").find((l) =>
        (l.attributes.rel ?? "alternate") === "alternate" &&
        l.attributes.href?.trim()
      );
      link = page
        ? cleanLink(page.attributes.href, baseOf(base, node, page))
        : null;
      const heading = elements(node, "title")[0];
      const raw = heading ? textOf(heading) : "";
      // Only a title that says it is HTML loses its tags: "Use <dialog>".
      title = heading?.attributes.type === "html"
        ? cleanHtml(raw, 200)
        : cleanText(raw, 200);
    } else {
      const page = firstNode(node, "link") ??
        elements(node, "guid").find((g) =>
          g.attributes.isPermaLink !== "false" && textOf(g).trim()
        );
      link = page ? cleanLink(textOf(page), baseOf(base, node, page)) : null;
      title = cleanHtml(first(node, "title"), 200);
    }
    if (!link) {
      skipped++;
      continue;
    }
    title ||= "(no title)";
    const key = keyOf({ link, title });
    if (seen.has(key)) continue;
    seen.add(key);
    const summary = atom
      ? firstNode(node, "summary", "content")
      : firstNode(node, "description", "content:encoded");
    // Atom says when "<" is only a character. RSS never does.
    const clean =
      atom && /^(?:text|xhtml)$/.test(summary?.attributes.type ?? "")
        ? cleanText
        : cleanHtml;
    entries.push({
      title,
      link,
      text: summary ? clean(textOf(summary), limits.maxTextChars) : "",
      published,
      categories: elements(node, "category").slice(0, 10)
        .map((c) => cleanHtml(c.attributes.term ?? textOf(c), 60))
        .filter(Boolean),
    });
  }
  return { entries, truncated, skipped };
}
