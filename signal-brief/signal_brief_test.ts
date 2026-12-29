import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  assert,
  assertEquals,
  assertFalse,
  assertNotEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  addressHash,
  feedAddress,
  FetchError,
  fetchFeed,
  hasCredential,
  isPublicAddress,
  type NetDeps,
  parseWebUrl,
  publicNet,
  safeEtag,
} from "./net.ts";
import {
  cleanHtml,
  cleanLink,
  cleanText,
  parseDate,
  ParseError,
  parseFeed,
} from "./feed.ts";
import {
  compareTags,
  entryKey,
  isPrerelease,
  linkKey,
  markEffect,
  MAX_MESSAGE,
  Score,
  Settings,
  tagOf,
  wordTest,
} from "./select.ts";
import { collect, type Context, model } from "./signal_brief.ts";

// All tests are offline: the feeds come from a server on this computer.

const NOW = new Date();
const HOUR = 3_600_000;
const ago = (hours: number) => new Date(NOW.getTime() - hours * HOUR);
const bytes = (text: string) => new TextEncoder().encode(text);
const LIMITS = { maxEntries: 50, maxTextChars: 400 };

const rssItem = (
  title: string,
  link: string,
  date: string | null = ago(2).toUTCString(),
  description = "Some text",
) =>
  `<item><title><![CDATA[${title}]]></title><link>${link}</link>` +
  (date ? `<pubDate>${date}</pubDate>` : "") +
  `<description><![CDATA[${description}]]></description></item>`;
const rss = (...items: string[]) =>
  `<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>${
    items.join("")
  }</channel></rss>`;
const release = (project: string, tag: string, hours = 2) =>
  `<entry><id>${tag}</id><updated>${ago(hours).toISOString()}</updated>` +
  `<link rel="alternate" href="https://github.com/${project}/releases/tag/${tag}"/>` +
  `<title>${tag}</title><content type="html">&lt;p&gt;Release ${tag}&lt;/p&gt;</content></entry>`;
const atom = (...entries: string[]) =>
  `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">${
    entries.join("")
  }</feed>`;
const parse = (xml: string, limits = LIMITS) =>
  parseFeed(bytes(xml), "text/xml", "https://feed.example.com/x", limits, NOW);

type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;

/** A web server on this computer, and a network that may reach only it. */
async function withServer(
  handler: Handler,
  run: (
    base: string,
    net: NetDeps,
    port: number,
    server: http.Server,
  ) => Promise<void>,
) {
  const server = http.createServer(handler);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  const net: NetDeps = {
    ...publicNet,
    resolve: (host) =>
      Promise.resolve(
        host === "private.example.com" ? ["10.0.0.7"] : ["127.0.0.1"],
      ),
    allow: (address) => address === "127.0.0.1" || isPublicAddress(address),
    // This server has no certificate, so the last step is plain http.
    request: (url, options) =>
      http.request(new URL(url.href.replace(/^https:/, "http:")), options),
  };
  try {
    await run(`https://feeds.example.com:${port}`, net, port, server);
  } finally {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  }
}

const OPTIONS = { timeoutMs: 3000, maxBytes: 100_000 };
const code = async (work: Promise<unknown>) =>
  (await assertRejects(() => work, FetchError)).code;

/** Swamp's context, kept in memory. Each write is checked by its schema. */
function memory(settings: Record<string, unknown>) {
  const store = new Map<string, Record<string, unknown>>();
  const context: Context = {
    globalArgs: Settings.parse(settings),
    logger: { info() {}, warning() {} },
    writeResource(spec, name, data) {
      const { schema } = model.resources[spec as keyof typeof model.resources];
      const checked = schema.strict().parse(data) as Record<string, unknown>;
      store.set(name, structuredClone(checked));
      return Promise.resolve({ name });
    },
    readResource: (name) =>
      Promise.resolve(structuredClone(store.get(name) ?? null)),
  };
  // deno-lint-ignore no-explicit-any
  const read = (name: string) => store.get(name) as any;
  return { context, store, read };
}

const score = (id: string, value = 4, extra = {}) => ({
  id,
  score: value,
  reason: "It changes the way you work",
  action: "test" as const,
  read: "full" as const,
  ...extra,
});

// ---- network ---------------------------------------------------------------

Deno.test("only public addresses are allowed", () => {
  for (
    const address of [
      "127.0.0.1",
      "10.1.2.3",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "198.18.0.1",
      "224.0.0.1",
      "255.255.255.255",
      "::1",
      "::",
      "fe80::1",
      "fe80::1%en0",
      "fd00::1",
      "::ffff:127.0.0.1",
      "::ffff:8.8.8.8",
      "64:ff9b::a00:1",
      "2002:a00:1::",
      "2001:db8::1",
      "ff02::1",
      "2001::1",
      "3fff::1",
      "192.0.0.1",
      "192.0.2.1",
      "240.0.0.1",
      "not an address",
    ]
  ) assertFalse(isPublicAddress(address), address);
  for (
    const address of ["8.8.8.8", "172.32.0.1", "2606:4700::1111"]
  ) assert(isPublicAddress(address), address);
});

Deno.test("only http and https without a user name", () => {
  for (
    const url of [
      "file:///etc/passwd",
      "ftp://example.com/",
      "javascript:alert(1)",
      "data:text/xml,x",
      "https://user:pass@example.com/",
      "nonsense",
      "https://${{vault.get(a,b)}}.example.com/",
      "https://{a}.example.com/",
    ]
  ) assertEquals(parseWebUrl(url), null, url);
  const from = "https://a.example/x";
  assertEquals(feedAddress("http://a.example/x"), null);
  assertEquals(feedAddress("http://a.example/x", from), null);
  assertEquals(feedAddress("/y", from)?.href, "https://a.example/y");
  assert(parseWebUrl("https://example.com/feed"));
});

Deno.test("the default network refuses this computer, by address and by name", async () => {
  await withServer((_q, r) => r.end(rss()), async (_base, _net, port) => {
    for (const host of ["127.0.0.1", "[::1]", "localhost", "2130706433"]) {
      assertEquals(
        await code(fetchFeed(`https://${host}:${port}/`, OPTIONS)),
        "private_address",
        host,
      );
    }
  });
});

Deno.test("only https is used, also after a redirect", async () => {
  let hits = 0;
  await withServer((_q, r) => {
    hits++;
    r.writeHead(302, { location: "http://b.example.com/f" }).end();
  }, async (base, net) => {
    const open = base.replace("https:", "http:");
    assertEquals(await code(fetchFeed(open, OPTIONS, net)), "bad_url");
    assertEquals(hits, 0);
    assertEquals(await code(fetchFeed(base, OPTIONS, net)), "bad_redirect");
    assertEquals(hits, 1);
    // The real request asks for a certificate, and this server has none.
    const real = { ...net, request: publicNet.request };
    assertEquals(
      await code(fetchFeed(base, OPTIONS, real)),
      "connection_failed",
    );
    assertEquals(hits, 1);
  });
});

Deno.test("a redirect to a private address is refused and never contacted", async () => {
  const hits: string[] = [];
  await withServer((q, r) => {
    hits.push(q.url ?? "");
    const target = q.url === "/ip"
      ? "https://10.0.0.7/secret"
      : q.url === "/name"
      ? "https://private.example.com/secret"
      : q.url === "/metadata"
      ? "https://169.254.169.254/latest"
      : "file:///etc/passwd";
    r.writeHead(302, { location: target }).end();
  }, async (base, net) => {
    for (const path of ["/ip", "/name", "/metadata"]) {
      assertEquals(
        await code(fetchFeed(base + path, OPTIONS, net)),
        "private_address",
      );
    }
    assertEquals(
      await code(fetchFeed(base + "/file", OPTIONS, net)),
      "bad_redirect",
    );
    assertEquals(hits, ["/ip", "/name", "/metadata", "/file"]);
  });
});

Deno.test("one private address among several refuses the host", async () => {
  const net: NetDeps = {
    ...publicNet,
    resolve: () => Promise.resolve(["8.8.8.8", "192.168.1.1"]),
    allow: isPublicAddress,
  };
  assertEquals(
    await code(fetchFeed("https://mixed.example.com/", OPTIONS, net)),
    "private_address",
  );
});

Deno.test("redirects are followed, but not for ever", async () => {
  await withServer((q, r) => {
    if (q.url === "/ok") r.end("done");
    else if (q.url === "/start") r.writeHead(301, { location: "/ok" }).end();
    else if (/^\/[1-9]$/.test(q.url ?? "")) {
      const left = Number(q.url!.slice(1)) - 1;
      r.writeHead(302, { location: left ? `/${left}` : "/ok" }).end();
    } else r.writeHead(302, { location: "/loop" }).end();
  }, async (base, net) => {
    const answer = await fetchFeed(base + "/start", OPTIONS, net);
    assert(!answer.notModified);
    assertEquals(new TextDecoder().decode(answer.body), "done");
    assertFalse((await fetchFeed(base + "/5", OPTIONS, net)).notModified);
    for (const path of ["/6", "/loop"]) {
      assertEquals(
        await code(fetchFeed(base + path, OPTIONS, net)),
        "too_many_redirects",
      );
    }
  });
});

Deno.test("size, time, status and encoding limits", async () => {
  await withServer((q, r) => {
    if (q.url === "/declared") {
      r.writeHead(200, { "content-length": "900000" });
      r.write("x");
    } else if (q.url === "/endless") {
      const more = () => {
        while (!r.destroyed && r.write("x".repeat(50_000)));
      };
      r.on("drain", more);
      more();
    } else if (q.url === "/slow") {
      const drip = setInterval(() => r.write("x"), 50);
      r.on("close", () => clearInterval(drip));
    } else if (q.url === "/gzip") {
      r.writeHead(200, { "content-encoding": "gzip" }).end("x");
    } else r.writeHead(503).end("secret text of the server");
  }, async (base, net) => {
    const get = (path: string, timeoutMs = 3000) =>
      code(fetchFeed(base + path, { ...OPTIONS, timeoutMs }, net));
    assertEquals(await get("/declared"), "too_large");
    assertEquals(await get("/endless"), "too_large");
    assertEquals(await get("/slow", 300), "timeout");
    assertEquals(await get("/gzip"), "unsupported_encoding");
    assertEquals(await get("/down"), "http_503");
  });
});

Deno.test("a DNS answer that never comes hits the time limit", async () => {
  const net: NetDeps = {
    ...publicNet,
    resolve: () => new Promise(() => {}),
    allow: isPublicAddress,
  };
  assertEquals(
    await code(
      fetchFeed("https://x.example.com/", { ...OPTIONS, timeoutMs: 100 }, net),
    ),
    "timeout",
  );
});

Deno.test("a DNS answer after the time limit starts no request", async () => {
  let connections = 0;
  await withServer((_q, r) => r.end(rss()), async (base, net, _p, server) => {
    server.on("connection", () => connections++);
    const late: NetDeps = {
      ...net,
      resolve: (host) =>
        new Promise((done) => setTimeout(() => done(net.resolve(host)), 150)),
    };
    for (const url of [base, base.replace("http:", "https:")]) {
      assertEquals(
        await code(fetchFeed(url, { ...OPTIONS, timeoutMs: 50 }, late)),
        "timeout",
      );
    }
    // An error without a listener would end the test run here.
    await new Promise((done) => setTimeout(done, 300));
    assertEquals(connections, 0);
  });
});

Deno.test("an ETag with a Swamp expression is not kept", () => {
  const tag = (length: number) => `"${"a".repeat(length - 2)}"`;
  assertEquals(safeEtag(tag(200)), tag(200));
  assertEquals(safeEtag(tag(201)), null);
  assertEquals(safeEtag('W/"abc-123"'), 'W/"abc-123"');
  assertEquals(safeEtag('"${{ vault.get(a, b) }}"'), null);
  assertEquals(safeEtag('"${{vault.get(a,b)}}"'), null);
  assertEquals(safeEtag("abc"), null);
});

// ---- reading feeds ---------------------------------------------------------

Deno.test("dates in several formats become UTC", () => {
  const now = new Date("2026-12-28T12:00:00Z");
  const cases: [string, string | null][] = [
    ["Mon, 28 Dec 2026 10:00:00 GMT", "2026-12-28T10:00:00.000Z"],
    ["Sat, 26 Dec 2026 08:17:47 -0500", "2026-12-26T13:17:47.000Z"],
    ["26 Dec 2026 08:17 EST", "2026-12-26T13:17:00.000Z"],
    ["Sat, 26 Dec 26 08:17:47 +0100", "2026-12-26T07:17:47.000Z"],
    ["2026-12-24T03:55:01Z", "2026-12-24T03:55:01.000Z"],
    ["2026-12-27T12:25:25.123+05:30", "2026-12-27T06:55:25.123Z"],
    ["2026-12-27T12:25:25.1Z", "2026-12-27T12:25:25.100Z"],
    ["2026-12-27T12:25:25.123456Z", "2026-12-27T12:25:25.123Z"],
    ["2026-12-27T12:25:25", "2026-12-27T12:25:25.000Z"],
    ["2026-12-27", "2026-12-27T00:00:00.000Z"],
    ["2026-02-30", null],
    ["2026-12-20T12:00:00+0060", null],
    ["2026-12-20T12:00:00+05:45", "2026-12-20T06:15:00.000Z"],
    ["Mon, 28 Dec 2026 10:00:00 XYZ", null],
    ["Mon, 28 Dec 2026 10:00:00 +0000 (UTC)", "2026-12-28T10:00:00.000Z"],
    ["Mon,28 Dec 2026 10:00:00 GMT", "2026-12-28T10:00:00.000Z"],
    ["2026-12-20T24:00:00Z", null],
    ["2026-12-20T12:60:00Z", null],
    ["2026-12-20T12:00:61Z", null],
    ["2026-12-20T12:00:00+15:00", null],
    ["28 December 2020 10:00 GMT", "2020-12-28T10:00:00.000Z"],
    ["28 Sept 2020 10:00 GMT", "2020-09-28T10:00:00.000Z"],
    ["28 Decemberx 2020 10:00 GMT", null],
    ["yesterday", null],
    ["", null],
    ["2031-01-01T00:00:00Z", null],
  ];
  for (const [text, want] of cases) {
    assertEquals(parseDate(text, now), want, text);
  }
});

Deno.test("RSS, Atom and RDF are read", () => {
  const { entries } = parse(rss(rssItem("A &amp; B", "https://a.example/1")));
  assertEquals(entries[0].title, "A & B");
  assertEquals(entries[0].link, "https://a.example/1");
  assertEquals(
    parse(atom(release("o/r", "v1.2.3"))).entries[0].text,
    "Release v1.2.3",
  );
  const rdf = parse(
    `<rdf:RDF><channel/><item><title>R</title><link>https://a.example/r</link><dc:date>2026-01-02</dc:date></item></rdf:RDF>`,
  );
  assertEquals(rdf.entries[0].published, "2026-01-02T00:00:00.000Z");
  const plain = parse(
    `<feed><entry><title>Use &lt;dialog&gt; now</title><link href="/p"/></entry></feed>`,
  );
  assertEquals(plain.entries[0].title, "Use <dialog> now");
  assertEquals(plain.entries[0].link, "https://feed.example.com/p");
});

Deno.test("an Atom entry links to its page, from the right base", () => {
  const { entries, skipped } = parse(
    `<feed xml:base="https://articles.example/blog/">
      <entry><title>only a sound</title><link rel="enclosure" href="https://a.example/a.mp3"/></entry>
      <entry><title>only itself</title><link rel="self" href="https://a.example/self"/></entry>
      <entry><title>one</title><link rel="related" href="https://a.example/no"/><link rel="alternate" href="one"/></entry>
      <entry xml:base="2026/"><title>two</title><link href="two"/></entry>
      <entry><title>three</title><link xml:base="https://other.example/" href="three"/></entry>
    </feed>`,
  );
  assertEquals(skipped, 2);
  assertEquals(entries.map((e) => e.link), [
    "https://articles.example/blog/one",
    "https://articles.example/blog/2026/two",
    "https://other.example/three",
  ]);
  // A base that is no web address: only complete links are left.
  const odd = parse(
    `<feed xml:base="ftp://files.example/">
      <entry><title>a</title><link href="tool"/></entry>
      <entry><title>b</title><link href="https://a.example/b"/></entry>
      <entry xml:base="https://c.example/"><title>c</title><link href="c"/></entry>
    </feed>`,
  );
  assertEquals(odd.skipped, 1);
  assertEquals(odd.entries.map((e) => e.link), [
    "https://a.example/b",
    "https://c.example/c",
  ]);
  const onLink = parse(
    `<rss><channel><item><title>r</title><link xml:base="https://articles.example/">story</link></item></channel></rss>`,
  );
  assertEquals(onLink.entries[0].link, "https://articles.example/story");
  const inChannel = parse(
    `<rss xml:base="https://r.example/"><channel xml:base="c/"><item><title>r</title><link>x</link></item></channel></rss>`,
  );
  assertEquals(inChannel.entries[0].link, "https://r.example/c/x");
});

Deno.test("Atom text keeps its characters, and scripts are left out", () => {
  const { entries } = parse(
    `<feed><entry><title>a</title><link href="/1"/><summary type="xhtml"><div><p>One</p><p>two</p><script>hidden</script><style>s</style></div></summary></entry>
     <entry><title>b</title><link href="/2"/><summary type="text">Use &lt;dialog&gt; now</summary></entry>
     <entry><title>c</title><link href="/3"/><summary type="html">Use &lt;b&gt;this&lt;/b&gt;</summary></entry>
     <entry><title>d</title><link href="/4"/><summary>Use &lt;dialog&gt; too</summary><category term="Map&lt;K&gt;"/></entry></feed>`,
  );
  assertEquals(entries[3].categories, ["Map<K>"]);
  assertEquals(entries.map((e) => e.text), [
    "One two",
    "Use <dialog> now",
    "Use this",
    "Use <dialog> too",
  ]);
});

Deno.test("the cleaners read a fixed amount, and no deep tree", () => {
  assertEquals(cleanText("\u200b".repeat(3000) + "x", 10), "...");
  assertEquals(cleanHtml("<b></b>".repeat(20_000) + "x", 10), "...");
  const deep = (levels: number) => () =>
    parse(`<feed>${"<a>".repeat(levels)}${"</a>".repeat(levels)}</feed>`);
  assertEquals(deep(99)().entries, []);
  assertThrows(deep(100), ParseError);
  // Old references for characters of Windows.
  assertEquals(
    cleanHtml("It&#146;s Google&#151;now", 99),
    "It\u2019s Google\u2014now",
  );
});

Deno.test("a quoted value in an HTML tag is no text", () => {
  for (
    const [html, text] of [
      [`<p title="a > hidden">Visible</p>`, "Visible"],
      [`<p title = 'a > "hidden'>Visible</p>`, "Visible"],
      [`<script x="</script>">hidden</script>Visible`, "Visible"],
      [`<p don't>It's visible</p>`, "It's visible"],
      [`1 < 2 and "x" > 'y'`, `1 < 2 and "x" > 'y'`],
      [`Seen<p title="never closed > hidden`, "Seen"],
    ]
  ) assertEquals(cleanHtml(html, 400), text);
});

Deno.test("the first usable link and date count", () => {
  const { entries, skipped } = parse(
    `<feed><entry><title>a</title><link href="ftp://f.example/a"/><link href="https://a.example/a"/>
      <published>soon</published><updated>2026-01-02T03:04:05Z</updated></entry></feed>`,
  );
  assertEquals(skipped, 0);
  assertEquals(entries[0].link, "https://a.example/a");
  assertEquals(entries[0].published, "2026-01-02T03:04:05.000Z");
  const item = parse(
    `<rss><channel><item><title>r</title><link>ftp://f.example/r</link><guid>https://a.example/r</guid></item></channel></rss>`,
  );
  assertEquals(item.entries[0].link, "https://a.example/r");
  const guid = parse(
    `<rss><channel><item><title>r</title><guid>abc-123</guid></item></channel></rss>`,
  );
  assertEquals([guid.entries.length, guid.skipped], [0, 1]);
  const noLink = parse(
    `<rss><channel><item><title>r</title><guid isPermaLink="false">https://a.example/r</guid></item></channel></rss>`,
  );
  assertEquals(noLink.skipped, 1);
});

Deno.test("many tracking parts in a long address cost little time", () => {
  const base = `https://a.example/?${"ref&amp;".repeat(365)}k=${
    "x".repeat(510)
  }`;
  const entry = `<entry><title>a</title>${
    '<link href="#"/>'.repeat(10)
  }</entry>`;
  const start = performance.now();
  const { skipped } = parse(
    `<feed xml:base="${base}">${entry.repeat(2000)}</feed>`,
  );
  assertEquals(skipped, 2000);
  assert(performance.now() - start < 8000);
});

Deno.test("a body in tiny chunks does not use up the memory", async () => {
  const size = 200_000;
  await withServer((_q, r) => {
    r.socket!.write("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
    r.socket!.end("1\r\nx\r\n".repeat(size) + "0\r\n\r\n");
  }, async (base, net) => {
    const options = { ...OPTIONS, maxBytes: size };
    const answer = await fetchFeed(base, options, net);
    assert(!answer.notModified);
    assertEquals(answer.body.length, size);
    assert(answer.body.every((b) => b === 120));
    assert(answer.body.buffer.byteLength <= size * 2);
    assertEquals(
      await code(fetchFeed(base, { ...options, maxBytes: size - 1 }, net)),
      "too_large",
    );
  });
});

Deno.test("a long base address does not use up the memory", () => {
  const links = '<link href="x"/>'.repeat(49_000);
  const start = performance.now();
  const { skipped } = parse(
    `<feed><entry xml:base="https://a.example/${
      "\u4e2d".repeat(1900)
    }/"><title>a</title>${links}</entry></feed>`,
  );
  assertEquals(skipped, 1);
  assert(performance.now() - start < 3000);
  assertEquals(parseWebUrl(`https://a.example/${"\u4e2d".repeat(500)}`), null);
  const at = (link: string, count: number) =>
    parse(
      `<feed><entry><title>a</title>${
        link.repeat(count)
      }<link href="https://a.example/"/></entry></feed>`,
    ).entries.length;
  const page = '<link href="ftp://a.example/"/>';
  assertEquals([at(page, 9), at(page, 5000)], [1, 1]);
  // A sound file is no link to a page, so it does not count.
  assertEquals(at('<link rel="enclosure" href="a.mp3"/>', 10), 1);
});

Deno.test("the first summary with text counts, and blocks keep words apart", () => {
  const { entries } = parse(
    `<rss xmlns:content="c"><channel><item><title>r</title><link>https://a.example/r</link>
      <description>&lt;img src="a.png"&gt;</description>
      <content:encoded>&lt;dt&gt;Fix&lt;/dt&gt;&lt;dd&gt;OpenSSH&lt;/dd&gt;&lt;section&gt;New&lt;/section&gt;</content:encoded>
    </item></channel></rss>`,
  );
  assertEquals(entries[0].text, "Fix OpenSSH New");
  const menu = parse(
    `<feed><entry><title>a</title><link href="https://a.example/1"/><summary type="xhtml"><div><menu>Fix</menu><menu>Open<b>SSH</b></menu></div></summary></entry></feed>`,
  );
  assertEquals(menu.entries[0].text, "Fix OpenSSH");
  assertEquals(
    cleanHtml("<menu>Fix</menu><x-y>Open<b>SSH</b></x-y>", 99),
    "Fix OpenSSH",
  );
});

Deno.test("a feed is read by the mark at its start", () => {
  const xml = rss(rssItem("Größe", "https://a.example/1"));
  const titleOf = (body: Uint8Array, type = "text/xml") =>
    parseFeed(body, type, "https://feed.example.com/x", LIMITS, NOW).entries[0]
      .title;
  // "При" in windows-1251, named in the header, in the document, or in both.
  const russian = (head: string) =>
    Uint8Array.from(
      head + rss(rssItem("\xcf\xf0\xe8", "https://a.example/1"))
        .replace(/^<\?xml.*?\?>/, ""),
      (c) => c.charCodeAt(0),
    );
  const named = '<?xml version="1.0" encoding="windows-1251"?>';
  assertEquals(titleOf(russian(named)), "При");
  assertEquals(titleOf(russian(named), "text/xml; charset=none"), "При");
  assertEquals(titleOf(russian(""), "text/xml; charset=windows-1251"), "При");
  // A name that cannot be right.
  assertEquals(
    titleOf(bytes(xml.replace("?>", ' encoding="utf-16"?>'))),
    "Größe",
  );
  const marked = parseFeed(
    bytes(`\ufeff${xml}`),
    "text/xml; charset=iso-8859-1",
    "https://feed.example.com/x",
    LIMITS,
    NOW,
  );
  assertEquals(marked.entries[0].title, "Größe");
  for (
    const [little, start] of [[true, 0], [false, 0], [true, 2], [
      false,
      2,
    ]] as const
  ) {
    const view = new DataView(new ArrayBuffer(xml.length * 2 + 2));
    view.setUint16(0, 0xfeff, little);
    [...xml].forEach((c, i) =>
      view.setUint16(i * 2 + 2, c.charCodeAt(0), little)
    );
    const { entries } = parseFeed(
      new Uint8Array(view.buffer).subarray(start),
      "text/xml",
      "https://feed.example.com/x",
      LIMITS,
      NOW,
    );
    assertEquals(entries[0].title, "Größe");
  }
});

Deno.test("bad XML is refused, and a web page is not a feed", () => {
  for (
    const xml of [
      "",
      "text",
      "<rss><channel><item></channel></rss>",
      "<rss><channel>",
      "<rss a=b></rss>",
      "<rss/><rss/>",
      '<!DOCTYPE r [<!ENTITY a "b">]><rss><channel/></rss>',
      "<a>".repeat(5000),
      '<feed><entry><link href="https://a.example/1" href="https://b.example/2"/></entry></feed>',
      "<rss><!bogus><channel/></rss>",
      "<!bogus><rss><channel/></rss>",
      "<rss><!DOCTYPE rss><channel/></rss>",
      "<rss><channel/></rss><!DOCTYPE rss>",
      "<feed></ feed>",
      '<feed __proto__="a" __proto__="b"/>',
    ]
  ) {
    assertEquals(
      assertThrows(() => parse(xml), ParseError).code,
      "bad_xml",
      xml.slice(0, 40),
    );
  }
  for (const xml of ["<!DOCTYPE html><html><p>", "<opml/>", "<rss/>"]) {
    assertEquals(assertThrows(() => parse(xml), ParseError).code, "not_a_feed");
  }
});

Deno.test("a long feed is cut and says so; unusable links are counted", () => {
  const many = Array.from(
    { length: 80 },
    (_, i) => rssItem(`T${i}`, `https://a.example/${i}`),
  );
  const cut = parse(rss(...many));
  assertEquals([cut.entries.length, cut.truncated], [50, true]);
  const long = "x".repeat(600);
  const wide = parse(
    `<rss><channel><item><title>${long}</title><link>https://a.example/1</link><description>${long}</description>${
      "<category>c</category>".repeat(12)
    }</item><item><title>b</title><link>https://a.example/${long}</link></item></channel></rss>`,
  );
  const [entry] = wide.entries;
  assertEquals(wide.skipped, 1);
  assertEquals(
    [entry.title.length, entry.text.length, entry.categories.length],
    [200, 400, 10],
  );
  assertEquals(
    assertThrows(
      () =>
        parse(rss(...Array(2001).fill(rssItem("a", "https://a.example/1")))),
      ParseError,
    ).code,
    "too_complex",
  );
  const full = parse(rss(...many.slice(0, 50), many[49]));
  assertEquals([full.entries.length, full.truncated], [50, false]);
  const bad = parse(rss(
    rssItem("a", "javascript:alert(1)"),
    rssItem("b", "http://192.168.1.1/x"),
    rssItem("c", "http://nas.local/x"),
    rssItem("d", "https://ok.example/x"),
  ));
  assertEquals([bad.entries.length, bad.skipped], [1, 3]);
});

Deno.test("three million characters of hostile markup are read in time", () => {
  const size = 3_000_000;
  const item = (inside: string) =>
    `<rss><channel><item><title>x</title><link>https://a.example/</link>` +
    `<description>${inside}</description></item></channel></rss>`;
  const fill = (part: string) => part.repeat(Math.ceil(size / part.length));
  const documents = [
    item(fill("&lt;script")),
    item(fill("&lt;script&gt;x&lt;/scripture&gt;")),
    item(fill("&#")),
    item(fill(" ")),
    item(`<![CDATA[${fill("<![CDATA[")}]]>`),
    item(fill("<!-- -->")),
    item(fill("<a ")),
    item(fill("<b x='")),
    `<rss>${fill("<!--")}`,
    `<rss ${fill(" ")}`,
    `<rss ${fill("a='1' ")}>`,
  ];
  const cleaners = [
    (t: string) => cleanHtml(t, 400),
    (t: string) => cleanText(t, 400),
  ];
  // Quadratic work on this size takes minutes, and a good reader needs parts of
  // a second. The next test measures how the time grows.
  const limit = 5000;
  documents.forEach((xml, i) => {
    const start = performance.now();
    try {
      parse(xml);
    } catch (error) {
      assert(error instanceof ParseError, `${i}: ${error}`);
    }
    assert(performance.now() - start < limit, `document ${i}`);
  });
  for (const clean of cleaners) {
    for (const part of ["<", "<script>", "</scripture>", " ", "&#", "{"]) {
      const start = performance.now();
      clean(fill(part));
      assert(performance.now() - start < limit, part);
    }
  }
});

Deno.test("four times the input does not take sixteen times the time", () => {
  const item = (inside: string) =>
    `<rss><channel><item><title>x</title><link>https://a.example/</link>` +
    `<description>${inside}</description></item></channel></rss>`;
  // Read to the end: valid, and under every limit.
  const whole: [string, (n: number) => string][] = [
    ["text", (n) => item("word ".repeat(n * 100))],
    ["entities", (n) => item("&amp;".repeat(n * 100))],
    ["comments", (n) => item("<!-- - -->".repeat(n * 10))],
    ["CDATA", (n) => item("<![CDATA[<]]>".repeat(n * 10))],
    ["elements", (n) => item("<b/>".repeat(n * 10))],
    ["attribute", (n) => item(`<b x="${"= > ' ".repeat(n * 100)}"/>`)],
    ["entries", (n) =>
      rss(
        ...Array.from(
          { length: n / 2 },
          (_, i) => rssItem(`T${i}`, `https://a.example/${i}`),
        ),
      )],
  ];
  const html = (part: string) => (n: number) => part.repeat(n * 10);
  const work: [string, (n: number) => () => unknown][] = [
    ...whole.map(([name, make]): [string, (n: number) => () => unknown] => [
      name,
      (n) => {
        const xml = make(n);
        return () => parse(xml);
      },
    ]),
    // cleanHtml reads 100,000 characters at most.
    ...["<", "<b>", "<b x=' > '>", "= '", "<!---->", "<script></script>"].map((
      part,
    ): [string, (n: number) => () => unknown] => [part, (n) => {
      const text = html(part)(n).slice(0, 100_000);
      return () => cleanHtml(text, 400);
    }]),
  ];
  const fastest = (run: () => unknown) =>
    Math.min(...[1, 2, 3].map(() => {
      const start = performance.now();
      run();
      return performance.now() - start;
    }));
  for (const [name, make] of work) {
    const large = name.startsWith("<") || name.startsWith("=") ? 1000 : 4000;
    const small = fastest(make(large / 4));
    const big = fastest(make(large));
    // Twice the linear time, and room for a busy computer.
    assert(big < small * 8 + 50, `${name}: ${small} ms, then ${big} ms`);
  }
});

Deno.test("a feed with too many parts is refused", () => {
  for (
    const inside of [
      "<a/>".repeat(100_001),
      `<a ${
        Array.from({ length: 100_001 }, (_, i) => `a${i}="1"`).join(" ")
      }/>`,
      "x<!-- -->".repeat(100_001),
      "<![CDATA[x]]>".repeat(100_001),
    ]
  ) {
    assertEquals(
      assertThrows(
        () => parse(`<rss><channel>${inside}</channel></rss>`),
        ParseError,
      ).code,
      "too_complex",
    );
  }
  const large = parse(rss(
    `<x>${"<a/>".repeat(90_000)}</x>`,
    rssItem("Still read", "https://a.example/1"),
  ));
  assertEquals(large.entries.length, 1);
});

Deno.test("the newest entries are kept, whatever the order of the feed", () => {
  const oldestFirst = Array.from(
    { length: 51 },
    (_, i) =>
      rssItem(`T${i}`, `https://a.example/${i}`, ago(60 - i).toUTCString()),
  );
  const { entries, truncated } = parse(rss(...oldestFirst));
  assertEquals([entries.length, truncated], [50, true]);
  assertEquals([entries[0].title, entries[49].title], ["T50", "T1"]);
});

Deno.test("hostile text is made plain", () => {
  assertEquals(
    cleanHtml("<p>Hi<script>steal()</script><b>there</b></p>", 100),
    "Hi there",
  );
  assertEquals(
    cleanHtml("a<script>one</scripture>two</script >b<script-x>c", 100),
    "a b c",
  );
  assertEquals(cleanText("a\u202eb\u200bc\u{e0041}\x07d\ne", 100), "abc d e");
  // Swamp evaluates expressions in stored text, so none may survive.
  for (
    const text of [
      "${{ vault.get('a', 'b') }}",
      "$\u200b{\u200b{ vault.get('a', 'b') }}",
      "&#36;{{ vault.get('a', 'b') }}",
      "$<b></b>{<i></i>{ vault.get('a', 'b') }}",
      "${{{{",
    ]
  ) {
    const clean = cleanHtml(text, 200);
    assertFalse(clean.includes("${") || clean.includes("{{"), clean);
  }
  assertEquals([...cleanText("\u{1f600}".repeat(50), 10)].length, 10);
});

Deno.test("links are cleaned", () => {
  const base = "https://a.example/";
  for (
    const [part, kept] of [
      ["#atom-everything", ""],
      ["#rss", ""],
      ["#utm_source=x", ""],
      ["#:~:text=x", ""],
      ["#csv:~:text=x", "#csv"],
      ["#atomic-writes", "#atomic-writes"],
      ["#rss-export", "#rss-export"],
    ]
  ) assertEquals(cleanLink(`/p${part}`, base), `https://a.example/p${kept}`);
  assertEquals(cleanText("a\u{e0100}b\ufe01c\u2800d\u3164e", 10), "abcde");
  assertEquals(
    cleanLink("https://b.example/p?utm_source=x&id=1&ref=y#part", base),
    "https://b.example/p?id=1#part",
  );
  const odd = cleanLink("https://b.example/@everyone?q=${{vault.x}}", base)!;
  assertFalse(/[{}@]/.test(odd), odd);
  for (
    const host of [
      "localhost",
      "localhost.",
      "nas.local",
      "nas.local.",
      "a.lan.",
      ".",
      "..",
      "nas",
      "nas.",
      "router.home",
      "x.corp",
      "localhost.localdomain",
      "home.arpa",
      "nas.home.arpa",
    ]
  ) assertEquals(cleanLink(`https://${host}/x`, base), null, host);
  assertEquals(
    linkKey("https://www.b.example/p/?b=2&a=1"),
    linkKey("http://b.example/p?a=1&b=2"),
  );
});

// ---- choosing --------------------------------------------------------------

Deno.test("pre-releases and versions", () => {
  for (
    const v of [
      "rust-v0.181.0-alpha.34",
      "v2.0.0-beta",
      "1.0rc1",
      "1.2.0b2",
      "v2.0.0-a.1",
      "v2.0.0-b.2",
      "2.0.b3",
      "nightly-2026-12-01",
      "nightly-2026.12.01",
      "nightly",
      "spring-beta",
      "v2-beta",
      "dev-server-v1.2.0-dev.3",
      "v2-rc.1.2",
      "tool-2-beta-1.2",
      "tool-v2.dev1.2",
      "3.0.0-canary.4",
    ]
  ) assert(isPrerelease(v, true), v);
  for (
    const v of [
      "v2.1.358",
      "b5234",
      "1.0.0",
      "v1.0-arch",
      "prerelude-1.0",
      "3.5a",
      "1.0.2b",
      "@changesets/pre@2.0.2",
      "dev-server-v1.2.0",
      "@storybook/preview@8.0.0",
      "k8s-dev-server-v1.2.0",
      "k8-dev-1.0",
      "dev/v1.2.0",
      "api/v2/preview/v1.0.0",
    ]
  ) {
    assertFalse(isPrerelease(v, true), v);
  }
  assertEquals(compareTags("v2.1.9", "v2.1.10"), -1);
  assertEquals(compareTags("rust-v0.18.0", "rust-v0.18"), 0);
  assertEquals(compareTags("pkg-a@1.2.0", "pkg-b@0.9.0"), null);
  assertEquals(compareTags("spring", "v1.0"), null);
  assertEquals(compareTags("v2.0.0-rc.1", "v2.0.0"), -1);
  assertEquals(compareTags("v2.0.0", "v2.0.0-rc.1"), 1);
  for (
    const [older, newer] of [
      ["v2.0.0-rc.1", "v2.0.0-rc.2"],
      ["v2.0.0-rc.9", "v2.0.0-rc.10"],
      ["1.0.0-alpha", "1.0.0-alpha.1"],
      ["1.0.0-alpha.7", "1.0.0-beta.2"],
      ["1.0b2", "1.0rc1"],
      ["v1.9007199254740992", "v1.9007199254740993"],
      ["1.0a9007199254740992", "1.0a9007199254740993"],
    ]
  ) {
    assertEquals(compareTags(older, newer), -1, older);
    assertEquals(compareTags(newer, older), 1, older);
  }
  // Everything else is not plain, and the date decides.
  for (
    const tag of [
      "v2.0.0-rc.1.2",
      "v2.0.0-rc.1.linux.2.3",
      "v2.0.0-insiders.1",
      "v2.0.0+build.1",
      "2.0.0a",
      "2.4-python3.13",
      "log4j-2.1",
      "v2",
      "spring",
    ]
  ) {
    assertEquals(compareTags(tag, "v2.0.0"), null, tag);
    assertEquals(compareTags("v2.0.0", tag), null, tag);
  }
  // Nothing is read from a title, except these words.
  for (
    const title of [
      "Tool 11.0 Preview 3 is now available",
      "Tool nightly-2026.12.01",
      "Tool beta-2.0",
      "Tool release candidate 2",
      "Tool 2.0rc1 is out",
      "v2.0.0-prerelease.1",
      "v2.0.0-release-candidate.1",
    ]
  ) assert(isPrerelease(title, false), title);
  for (
    const title of [
      "v2.1.0: pre-commit hooks",
      "Our new dev server",
      "dev-tools-2.4",
      "Tool 2.4 supports Python 3.14b1",
      "Tool 2.0",
    ]
  ) assertFalse(isPrerelease(title, false), title);
  assertEquals(tagOf("https://hospital.example/news/releases/beta"), null);
  assertEquals(tagOf("https://github.com/o/t/releases/latest"), null);
  assertEquals(tagOf("https://gitlab.com/o/t/-/releases/v1.0"), "v1.0");
  assertEquals(
    tagOf("https://codeberg.org/o/t/releases/tag/core/v2.0-beta.1/"),
    "core/v2.0-beta.1",
  );
  // The whole tag names the release, also a very long one.
  const long = (end: string) => ({
    link: `https://github.com/o/t/releases/tag/${"a".repeat(80)}${end}`,
    title: "x",
  });
  assertNotEquals(
    entryKey("releases", long("1")),
    entryKey("releases", long("2")),
  );
});

Deno.test("words match whole words in any case", () => {
  const test = wordTest(["Oracle", "tool wars", "C++"]);
  assert(test("New ORACLE database"));
  assert(test("The tool  wars go on"));
  assert(test("Modern C++, again"));
  assertFalse(test("Oracles and coracles"));
  assertFalse(wordTest(["  "])("Hello, world"));
  assert(wordTest(["cafe\u0301"])("At the Caf\u00e9"));
  assertFalse(wordTest(["\u0915\u092e"])("\u0915\u092e\u0940"));
});

const FEEDS = [
  { id: "links", name: "Links", kind: "links", url: "https://l.example/f" },
  { id: "blog", name: "Blog", url: "https://b.example/f" },
  {
    id: "tool",
    name: "Tool",
    kind: "releases",
    url: "https://t.example/f",
    topics: ["tools"],
  },
];
const SETTINGS = {
  feeds: FEEDS,
  topics: [{ id: "tools", level: "top" }, {
    id: "ssh",
    level: "high",
    words: ["openssh"],
  }],
  blockedWords: ["horoscope"],
};

/** Runs collect against one body for each feed host. */
async function collectFrom(
  context: Context,
  feeds: Record<string, string | number>,
) {
  await withServer((q, r) => {
    const body = feeds[(q.headers.host ?? "").split(".")[0]];
    if (typeof body === "number") return r.writeHead(body).end();
    r.end(body ?? rss());
  }, async (_base, net, port) => {
    // The feeds have no port in their address, so requests go through a map.
    const settings = context.globalArgs;
    const local = settings.feeds.map((f) => ({
      ...f,
      url: f.url.replace(".example/", `.example:${port}/`),
    }));
    const hashes = settings.feeds.map((f, i) => [
      addressHash(f.url),
      addressHash(local[i].url),
    ]);
    // Stored records keep the hash of the plain address, as with a real server.
    const plain: Context = {
      ...context,
      globalArgs: { ...settings, feeds: local },
      readResource: async (name) => {
        const data = await context.readResource(name);
        const at = hashes.findIndex(([plain]) => plain === data?.urlHash);
        return at < 0 ? data : { ...data, urlHash: hashes[at][1] };
      },
      writeResource: (spec, name, data) =>
        context.writeResource(
          spec,
          name,
          "urlHash" in data
            ? {
              ...data,
              urlHash: hashes.find(([, local]) => local === data.urlHash)![0],
            }
            : data,
        ),
    };
    await collect(plain, net);
  });
}

/** Puts these candidates in a brief, and records them as sent. */
async function send(
  context: Context,
  // deno-lint-ignore no-explicit-any
  read: (name: string) => any,
  ids: string[],
) {
  const { listId, items } = read("candidates");
  await model.methods.score.execute({
    listId,
    scorer: "m",
    // deno-lint-ignore no-explicit-any
    scores: items.map((i: any) =>
      ids.includes(i.id) ? score(i.id, 5) : score(i.id, 1, { action: "ignore" })
    ),
  }, context);
  await run("brief", context);
  await model.methods.sent.execute({ ids }, context);
}

const run = (name: "candidates" | "brief" | "status", context: Context) =>
  model.methods[name].execute({}, context);

Deno.test("one full round, then a second one with nothing new", async () => {
  const { context, read } = memory(SETTINGS);
  const feeds = {
    l: rss(
      rssItem(
        "Blog: a long story about one thing",
        "https://www.blog.example/story/?utm_source=hn",
      ),
      rssItem("OpenSSH 10.7 is out", "https://openssh.example/10.7"),
      rssItem("Your horoscope for today", "https://h.example/1"),
      rssItem("Old news", "https://o.example/1", ago(200).toUTCString()),
      rssItem("No date at all", "https://n.example/1", null),
    ),
    b: rss(
      rssItem(
        "A long story about one thing",
        "https://blog.example/story",
        ago(2.5).toUTCString(),
      ),
    ),
    t: atom(
      release("o/tool", "v1.3.0-alpha.1", 1),
      release("o/tool", "v1.2.0", 3),
      release("o/tool", "v1.1.0", 5),
    ),
  };
  await collectFrom(context, feeds);
  await run("candidates", context);
  const list = read("candidates");
  assertEquals(list.dropped, {
    old: 1,
    undated: 1,
    blocked: 1,
    prerelease: 1,
    sent: 0,
    merged: 1,
    sameId: 0,
    overLimit: 0,
  });
  // The story is credited to the site that wrote it, not to the collection.
  // deno-lint-ignore no-explicit-any
  const story = list.items.find((i: any) => i.link.includes("story"));
  assertEquals(story.source, "Blog");
  assertEquals(story.feeds, ["blog", "links"]);
  // deno-lint-ignore no-explicit-any
  assertEquals(list.items.map((i: any) => i.title), [
    "Tool v1.2.0",
    "Tool v1.1.0",
    "OpenSSH 10.7 is out",
    "A long story about one thing",
  ]);

  await assertRejects(() => run("brief", context), Error, "no scores");
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "test",
    // deno-lint-ignore no-explicit-any
    scores: list.items.map((i: any) => score(i.id)),
  }, context);
  await run("brief", context);
  const brief = read("brief");
  // One item for each project: the newest of the two versions.
  // deno-lint-ignore no-explicit-any
  assertEquals(brief.items.map((i: any) => i.title), [
    "OpenSSH 10.7 is out",
    "A long story about one thing",
    "Tool v1.2.0",
  ]);
  await model.methods.sent.execute({
    // deno-lint-ignore no-explicit-any
    ids: brief.items.map((i: any) => i.id),
  }, context);

  await collectFrom(context, feeds);
  assertEquals(read("collection").unchanged, 3);
  await run("candidates", context);
  // v1.1.0 is older than what was sent, so it is no news either.
  assertEquals(read("candidates").items, []);
  // The story counts twice, because two feeds have it.
  assertEquals(read("candidates").dropped.sent, 5);
  await run("brief", context);
  assertEquals(
    read("brief").markdown,
    "Nothing worth your time today (0 checked).",
  );

  // Only a new version brings the project back.
  await collectFrom(context, {
    ...feeds,
    t: atom(release("o/tool", "v1.2.1", 0), release("o/tool", "v1.1.0", 0)),
  });
  await run("candidates", context);
  assertEquals(
    // deno-lint-ignore no-explicit-any
    read("candidates").items.map((i: any) => i.version),
    ["v1.2.1"],
  );
});

Deno.test("a dead feed is reported, keeps its entries, and stops nobody", async () => {
  const { context, read } = memory(SETTINGS);
  const good = {
    l: rss(rssItem("From the links", "https://x.example/1")),
    b: rss(rssItem("From the blog", "https://y.example/1")),
    t: atom(release("o/tool", "v1.0.0")),
  };
  await collectFrom(context, good);
  const started = read("feed-links").startedAt;
  assertEquals(read("feed-links").lastGoodAt, started);
  await new Promise((done) => setTimeout(done, 5));
  await collectFrom(context, { ...good, l: 500, b: "<rss><broken" });
  assertEquals(read("collection").failed, [
    { feed: "blog", error: "bad_xml" },
    { feed: "links", error: "http_500" },
  ]);
  await run("candidates", context);
  assertEquals(read("candidates").items.length, 3);
  await run("status", context);
  const health = read("health");
  assertFalse(health.healthy);
  assertStringIncludes(health.problems.join("\n"), "Feed links failed 1 times");
  assertStringIncludes(health.problems.join("\n"), "Brief sent: never");
  assertStringIncludes(health.problems.join("\n"), "Brief written: never");
  assertEquals(
    health.feeds[0].newest,
    read("feed-links").entries[0].published,
  );
  // deno-lint-ignore no-explicit-any
  assertEquals(health.feeds.map((f: any) => f.ok), [false, false, true]);

  const lastGood = read("collection").lastGoodAt;
  const linksGood = read("feed-links").lastGoodAt;
  await new Promise((done) => setTimeout(done, 5));
  await assertRejects(
    () => collectFrom(context, { l: 500, b: 500, t: 500 }),
    Error,
    "No feed answered",
  );
  assertEquals(read("collection").lastGoodAt, lastGood);
  const failed = read("feed-links");
  assertEquals([failed.startedAt, failed.lastGoodAt], [started, linksGood]);
  assertEquals(read("feed-links").failures, 2);
  await collectFrom(context, { ...good, l: rss() });
  await run("status", context);
  assertStringIncludes(
    read("health").problems.join("\n"),
    "Feed links has no entries",
  );
});

Deno.test("an unchanged feed is not sent again by the server", async () => {
  const seen: (string | undefined)[] = [];
  await withServer((q, r) => {
    seen.push(q.headers["if-none-match"]);
    if (q.headers["if-none-match"] === '"one"') r.writeHead(304).end();
    else {
      r.writeHead(200, { etag: '"one"' });
      r.end(rss(rssItem("Hello", "https://x.example/1")));
    }
  }, async (base, net) => {
    const { context, read } = memory({
      feeds: [{ id: "a", name: "A", url: `${base}/f` }],
    });
    await collect(context, net);
    await collect(context, net);
    assertEquals(seen, [undefined, '"one"']);
    assertEquals(read("feed-a").outcome, "unchanged");
    assertEquals(read("feed-a").entries.length, 1);
  });
});

Deno.test("an ETag goes only to the address that gave it", async () => {
  const seen: string[] = [];
  let target = "/a";
  await withServer((q, r) => {
    const tag = q.headers["if-none-match"];
    const path = q.url!.split("?")[0];
    seen.push(
      `${q.url} ${tag ?? "-"} ${q.headers["if-modified-since"] ?? "-"}`,
    );
    if (q.url === "/feed") return r.writeHead(302, { location: target }).end();
    if (tag === '"1"' || q.url === "/always") return r.writeHead(304).end();
    r.writeHead(200, {
      etag: '"1"',
      "last-modified": "Mon, 28 Dec 2026 10:00:00 GMT",
    });
    r.end(rss(rssItem(`Story of ${path}`, `https://x.example${path}`)));
  }, async (base, net) => {
    const { context, read } = memory({
      feeds: [{ id: "a", name: "A", url: `${base}/feed` }],
    });
    await collect(context, net);
    await collect(context, net);
    assertEquals(read("feed-a").outcome, "unchanged");
    target = "/b";
    await collect(context, net);
    assertEquals(read("feed-a").entries[0].title, "Story of /b");
    const date = "Mon, 28 Dec 2026 10:00:00 GMT";
    assertEquals(seen, [
      "/feed - -",
      "/a - -",
      "/feed - -",
      `/a "1" ${date}`,
      "/feed - -",
      "/b - -",
    ]);
    // Nobody asked this address if something changed, so "no" is no answer.
    target = "/always";
    await assertRejects(() => collect(context, net), Error, "http_304");
    // The address after a redirect can hold an expression or a key. Only its
    // hash is stored, and that is enough for the ETag.
    target = "/c?q=${{vault.get(a,b)}}&sig=hunter2";
    await collect(context, net);
    const record = read("feed-a");
    assertEquals([record.etag, record.urlHash], [
      '"1"',
      addressHash(`${base}/feed`),
    ]);
    assertFalse(
      /\{\{|hunter2|127\.0\.0\.1|\/feed/.test(JSON.stringify(record)),
    );
    await collect(context, net);
    assertEquals(read("feed-a").outcome, "unchanged");
    assertStringIncludes(seen.at(-1)!, ' "1" ');
  });
});

Deno.test("a cancelled or broken collect does not mix two runs", async () => {
  const { context, store, read } = memory(SETTINGS);
  const feeds = (word: string) => ({
    l: rss(rssItem(`${word} links`, `https://x.example/${word}1`)),
    b: rss(rssItem(`${word} blog`, `https://x.example/${word}2`)),
  });
  await collectFrom(context, feeds("old"));
  const before = JSON.stringify([read("feed-links"), read("feed-blog")]);
  // Cancelled when the last feed is asked: nothing is stored.
  const stop = new AbortController();
  await withServer((q, r) => {
    if (q.url === "/slow") return stop.abort();
    r.end(feeds("new").l);
  }, async (base, net) => {
    const cancelled: Context = {
      ...context,
      signal: stop.signal,
      globalArgs: Settings.parse({
        feeds: [
          { id: "links", name: "L", url: `${base}/fast` },
          { id: "blog", name: "B", url: `${base}/slow` },
        ],
      }),
    };
    await assertRejects(() => collect(cancelled, net));
  });
  assertEquals(
    JSON.stringify([read("feed-links"), read("feed-blog")]),
    before,
  );
  // A write that fails in the middle: the half run is not used, also when the
  // clock of this computer was set back.
  const future = new Date(Date.now() + HOUR).toISOString();
  store.set("collection", { ...read("collection"), collectedAt: future });
  let writes = 0;
  const broken: Context = {
    ...context,
    writeResource: (spec, name, data) =>
      ++writes === 2
        ? Promise.reject(new Error("disk full"))
        : context.writeResource(spec, name, data),
  };
  await assertRejects(
    () => collectFrom(broken, feeds("new")),
    Error,
    "disk full",
  );
  await new Promise((done) => setTimeout(done, 50));
  assertEquals(writes, 2);
  await assertRejects(
    () => run("candidates", context),
    Error,
    "did not finish",
  );
  await run("status", context);
  assertStringIncludes(read("health").problems.join("\n"), "did not finish");
  await collectFrom(context, feeds("new"));
  await run("candidates", context);
  assertEquals(read("candidates").items.length, 2);
});

Deno.test("an edited release keeps its first date", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, { t: atom(release("o/tool", "v1.0.0", 50)) });
  const first = read("feed-tool").entries[0].published;
  await collectFrom(context, { t: atom(release("o/tool", "v1.0.0", 1)) });
  assertEquals(read("feed-tool").entries[0].published, first);
});

Deno.test("a new version behind the same link is a new entry", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://tool.example/download";
  await collectFrom(context, {
    t: rss(rssItem("Tool v1.0", page, ago(240).toUTCString())),
  });
  await collectFrom(context, { t: rss(rssItem("Tool v2.0", page)) });
  await run("candidates", context);
  assertEquals(
    // deno-lint-ignore no-explicit-any
    read("candidates").items.map((i: any) => i.version),
    ["Tool v2.0"],
  );
});

Deno.test("two versions behind one link both keep their first date", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://tool.example/download";
  const feed = (hours: number) =>
    rss(
      rssItem("Tool v2.0", page, ago(hours).toUTCString()),
      rssItem("Tool v1.0", page, ago(60).toUTCString()),
    );
  await collectFrom(context, { t: feed(50) });
  const dates = () =>
    // deno-lint-ignore no-explicit-any
    read("feed-tool").entries.map((e: any) => [e.title, e.published]);
  const first = dates();
  await collectFrom(context, { t: feed(1) });
  assertEquals(dates(), first);
});

Deno.test("an old entry without a date does not come back as new", async () => {
  const { context, read } = memory(SETTINGS);
  const old = Array.from(
    { length: 60 },
    (_, i) => rssItem(`Old ${i}`, `https://x.example/${i}`, null),
  );
  await collectFrom(context, { b: rss(...old) });
  assertEquals(read("feed-blog").entries.length, 50);
  assert(read("feed-blog").truncated);
  await new Promise((done) => setTimeout(done, 5));
  await collectFrom(context, { b: rss(...old.slice(1, 30)) });
  // One that was away, and ones that were beyond the first 50.
  await collectFrom(context, { b: rss(old[0], ...old.slice(50)) });
  await run("candidates", context);
  assertEquals(read("candidates").items, []);
  assertEquals(read("candidates").dropped.undated, 11);
});

Deno.test("a date that comes later does not make an old entry new", async () => {
  const { context, read } = memory(SETTINGS);
  const link = "https://x.example/1";
  await collectFrom(context, { b: rss(rssItem("Old", link, null)) });
  await collectFrom(context, { b: rss(rssItem("Old", link)) });
  await run("candidates", context);
  assertEquals(read("candidates").items, []);
  assertEquals(read("candidates").dropped.undated, 1);
});

Deno.test("no feed can put a Swamp expression into the stored data", async () => {
  const { context, store, read } = memory(SETTINGS);
  const bad = "${{vault.get(a,b)}}";
  const link = (part: string) => `https://${part}`;
  const items = [
    link(`${bad}.example.com/x`),
    link(`{{a}}.example.com/x`),
    link(`a.example/${bad}`),
    link(`b.example/?q=${bad}&amp;${bad}=1`),
    link(`c.example/#${bad}`),
    link(`github.com/o/t/releases/tag/${bad}`),
    link(`github.com/o/t/releases/tag/%24%7B%7Bvault.get(a,b)%7D%7D`),
  ].map((l) =>
    `<item><title>New ${bad} and $\u200b{{x}}</title><link>${l}</link>` +
    `<pubDate>${ago(1).toUTCString()}</pubDate><category>${bad}</category>` +
    `<description>${bad}</description></item>`
  );
  const list = await listOf(context, read, {
    b: rss(...items),
    l: rss(...items),
  });
  assert(list.length > 3);
  // deno-lint-ignore no-explicit-any
  await send(context, read, list.slice(0, 5).map((i: any) => i.id));
  const check = (value: unknown, path: string): void => {
    if (typeof value === "string") {
      assertFalse(/\$\{|\{\{/.test(value), `${path}: ${value}`);
    } else if (value && typeof value === "object") {
      for (const [k, v] of Object.entries(value)) check(v, `${path}.${k}`);
    }
  };
  for (const [name, data] of store) check(data, name);
});

Deno.test("a page and its parts are different stories", async () => {
  const { context, read } = memory(SETTINGS);
  const at = (part: string) =>
    rssItem(`Part ${part}`, `https://x.example/log${part}`);
  const parts = ["", "#csv", "#atomic-writes", "#rss-export"];
  for (const [first, second] of [["b", "l"], ["l", "b"]]) {
    const items = await listOf(context, read, {
      [first]: rss(at("")),
      [second]: rss(...parts.slice(1).map(at)),
    });
    assertEquals(items.length, 4);
  }
});

Deno.test("a later part of a page is news", async () => {
  const { context, read } = memory(SETTINGS);
  const at = (part: string) =>
    rssItem(`Part ${part}`, `https://x.example/log${part}`);
  const [first] = await listOf(context, read, { b: rss(at("#csv")) });
  await send(context, read, [first.id]);
  const next = await listOf(context, read, { b: rss(at("#sso"), at("#csv")) });
  assertEquals(next.map((i) => i.title), ["Part #sso"]);
});

Deno.test("a stranger's title does not hide a release", async () => {
  const { context, read } = memory(SETTINGS);
  const title = "Tool 1.2.0: faster garden planning";
  const tag = (project: string) =>
    `https://github.com/${project}/releases/tag/v1.2.0`;
  const [fake] = await listOf(context, read, {
    l: rss(rssItem(title, tag("evil/x"))),
  });
  await send(context, read, [fake.id]);
  const items = await listOf(context, read, {
    t: rss(rssItem(title, tag("o/tool"))),
  });
  assertEquals(items.map((i) => i.link), [tag("o/tool")]);
});

Deno.test("each condition of the title rule is needed", async () => {
  const title = "One long title about a thing";
  const entry = (text: string, link: string, hours = 2) =>
    rss(rssItem(text, `https://${link}`, ago(hours).toUTCString()));
  const two = async (blog: string, links: string) => {
    const { context, read } = memory({ ...SETTINGS, maxAgeDays: 14 });
    return (await listOf(context, read, { b: blog, l: links })).length;
  };
  assertEquals(
    await two(entry(title, "a.example/1"), entry(title, "b.example/1")),
    1,
  );
  // Seven days apart.
  assertEquals(
    await two(entry(title, "a.example/1"), entry(title, "b.example/1", 170)),
    2,
  );
  // Links to two versions.
  const tag = (v: string) => `github.com/o/t${v}/releases/tag/${v}`;
  assertEquals(
    await two(entry(title, tag("v1.0")), entry(title, tag("v2.0"))),
    2,
  );
  // Too short: three words, or 19 characters. With 20 it is long enough.
  for (
    const short of [
      "Extraordinarily important announcement",
      "a b c d e f g h i j",
    ]
  ) {
    assertEquals(
      await two(entry(short, "a.example/1"), entry(short, "b.example/1")),
      2,
      short,
    );
  }
  assertEquals("a b c d e f g h i j".length, 19);
  const enough = "aa b c d e f g h i j";
  assertEquals(
    await two(entry(enough, "a.example/1"), entry(enough, "b.example/1")),
    1,
  );
});

Deno.test("the settings of one feed count", async () => {
  const { context, read } = memory({
    feeds: [
      { ...FEEDS[2], prereleases: true, maxAgeDays: 20 },
      ...FEEDS.slice(0, 2),
    ],
    maxAgeDays: 3,
  });
  const old = ago(240).toUTCString();
  const items = await listOf(context, read, {
    t: atom(release("o/tool", "v1.0.0-beta.1", 240)),
    b: rss(rssItem("Old", "https://x.example/1", old)),
  });
  assertEquals(items.map((i) => i.version), ["v1.0.0-beta.1"]);
});

Deno.test("a blocked phrase does not go over two fields", async () => {
  const { context, read } = memory({
    ...SETTINGS,
    blockedWords: ["apple watch"],
  });
  const item = (title: string, category: string) =>
    rssItem(title, `https://x.example/${title.length}`)
      .replace("</item>", `<category>${category}</category></item>`);
  const items = await listOf(context, read, {
    b: rss(item("How to peel an apple", "Watch"), item("Time", "Apple Watch")),
  });
  assertEquals(items.map((i) => i.title), ["How to peel an apple"]);
});

Deno.test("a feed waits for the next collect after its settings change", async () => {
  const { context, store, read } = memory(SETTINGS);
  const feeds = {
    b: rss(rssItem("From the blog", "https://x.example/1")),
    l: rss(rssItem("From the links", "https://x.example/2")),
    t: atom(release("o/tool", "v1.0.0")),
  };
  const all = context.globalArgs;
  const without = { ...all, feeds: all.feeds.filter((f) => f.id !== "blog") };
  const names = async () => {
    await run("candidates", context);
    // deno-lint-ignore no-explicit-any
    return read("candidates").items.map((i: any) => i.source).sort();
  };
  const problems = async () => {
    await run("status", context);
    return read("health").problems.join("\n");
  };
  await collectFrom(context, feeds);
  context.globalArgs = without;
  await collectFrom(context, feeds);
  // Back again: its record is from an older run, and that is no broken run.
  context.globalArgs = all;
  assertEquals(await names(), ["Links", "Tool"]);
  assertStringIncludes(
    await problems(),
    "Feed blog is not in the last collect",
  );
  assertFalse((await problems()).includes("did not finish"));
  await collectFrom(context, feeds);
  assertEquals(await names(), ["Blog", "Links", "Tool"]);
  // Another address or kind: the old record does not belong to it.
  for (const change of [{ url: "https://b.example/new" }, { kind: "links" }]) {
    context.globalArgs = Settings.parse({
      ...SETTINGS,
      feeds: FEEDS.map((f) => f.id === "blog" ? { ...f, ...change } : f),
    });
    assertEquals(await names(), ["Links", "Tool"]);
    assertStringIncludes(await problems(), "Feed blog is not in");
  }
  // A run that is too old.
  context.globalArgs = all;
  assertFalse((await problems()).includes("Good collect"));
  store.set("collection", {
    ...read("collection"),
    lastGoodAt: ago(27).toISOString(),
  });
  assertStringIncludes(await problems(), "Good collect: last one at");
});

Deno.test("another kind makes a new feed", async () => {
  const { context, read } = memory(SETTINGS);
  const old = rssItem("Tool v1.0", "https://x.example/1", null);
  await collectFrom(context, { b: rss(old) });
  const feeds = FEEDS.map((f) =>
    f.id === "blog" ? { ...f, kind: "releases" } : f
  );
  context.globalArgs = Settings.parse({ ...SETTINGS, feeds });
  assertEquals(await listOf(context, read, { b: rss(old) }), []);
  assertEquals(read("candidates").dropped.undated, 1);
});

Deno.test("on the first run, entries without a date come last", async () => {
  const { context, read } = memory(SETTINGS);
  const dated = Array.from(
    { length: 50 },
    (_, i) => rssItem(`Dated ${i}`, `https://x.example/${i}`),
  );
  const undated = Array.from(
    { length: 5 },
    (_, i) => rssItem(`Undated ${i}`, `https://y.example/${i}`, null),
  );
  await listOf(context, read, { b: rss(...undated, ...dated) });
  assertEquals(read("candidates").dropped.undated, 0);
  assertEquals(read("feed-blog").entries.length, 50);
});

Deno.test("the lists that are remembered have a limit", async () => {
  const { context, store, read } = memory(SETTINGS);
  const [item] = await listOf(context, read, {
    b: rss(
      rssItem("New", "https://x.example/new", undefined, "x".repeat(900)),
    ),
    l: rss(
      ...Array.from(
        { length: 600 },
        (_, i) =>
          rssItem(`T${i}`, `https://y.example/${i}`, ago(200).toUTCString()),
      ),
    ),
  });
  assertEquals(item.text.length, 400);
  // All that are in the feed, and the last 500 that left it.
  assertEquals(read("feed-links").history.length, 600);
  assertFalse(read("feed-links").historyTruncated);
  await collectFrom(context, {
    b: rss(rssItem("New", "https://x.example/new")),
    l: rss(rssItem("One", "https://y.example/one", ago(200).toUTCString())),
  });
  assertEquals(read("feed-links").history.length, 501);
  assert(read("feed-links").historyTruncated);
  await collectFrom(context, {
    l: rss(rssItem("One", "https://y.example/one", ago(200).toUTCString())),
  });
  assert(read("feed-links").historyTruncated);
  // What was forgotten stays forgotten, also when nothing more goes.
  await collectFrom(context, { l: 503 });
  assert(read("feed-links").historyTruncated);
  await send(context, read, [item.id]);
  const [one] = read("sent").items;
  assertFalse(read("sent").truncated);
  const copies = <T extends object>(from: T, count: number) =>
    Array.from({ length: count }, (_, i) => ({
      ...from,
      id: i.toString(16).padStart(12, "0"),
    }));
  store.set("sent", { ...read("sent"), items: copies(one, 5000) });
  await model.methods.sent.execute({ ids: [item.id] }, context);
  assertEquals(read("sent").items.length, 5000);
  assert(read("sent").truncated);
  await model.methods.sent.execute({ ids: [item.id] }, context);
  assert(read("sent").truncated);
  assertEquals(read("sent").items.at(-1).id, item.id);
  await model.methods.mark.execute({ id: item.id, value: "useful" }, context);
  assertFalse(read("marks").truncated);
  const [mark] = read("marks").marks;
  store.set("marks", { marks: copies(mark, 2000), truncated: false });
  await model.methods.mark.execute({ id: item.id, value: "noise" }, context);
  assertEquals(read("marks").marks.length, 2000);
  assertEquals(read("marks").marks.at(-1).value, "noise");
  assert(read("marks").truncated);
  await model.methods.mark.execute({ id: item.id, value: "clear" }, context);
  assert(read("marks").truncated);
});

Deno.test("an item exactly on the limit gets into the brief", async () => {
  const { context, store, read } = memory(SETTINGS);
  const [item] = await listOf(context, read, {
    b: rss(rssItem("OpenSSH news", "https://x.example/1")),
  });
  assertEquals(item.credits, ["topic:ssh", "feed:blog"]);
  const noise = (id: string, credits: string[]) => ({
    id: id.padStart(12, "0"),
    value: "noise",
    credits,
    markedAt: ago(1).toISOString(),
  });
  // Topic -1 and feed -0.1: the sum is 2.9999999999999996 without rounding.
  store.set("marks", {
    marks: [
      ...["1", "2", "3", "4"].map((id) => noise(id, ["topic:ssh"])),
      noise("5", ["feed:blog"]),
    ],
    truncated: false,
  });
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(item.id, 4.1)],
  }, context);
  await run("brief", context);
  assertEquals(read("brief").items[0].rank, 3);
});

Deno.test("another spelling of a link does not make an old entry new", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    b: rss(
      rssItem("Old", "https://www.a.example/story/", null),
      rssItem(
        "Older",
        "https://a.example/q?a=1&amp;b=2",
        ago(400).toUTCString(),
      ),
    ),
  });
  await collectFrom(context, {
    b: rss(
      rssItem("Old", "https://a.example/story"),
      rssItem("Older", "https://a.example/q?b=2&amp;a=1"),
    ),
  });
  await run("candidates", context);
  assertEquals(read("candidates").items, []);
});

Deno.test("500 edited entries do not push out a new one", async () => {
  const { context, read } = memory(SETTINGS);
  const old = (date: string) =>
    Array.from(
      { length: 500 },
      (_, i) => rssItem(`Old ${i}`, `https://y.example/${i}`, date),
    );
  await collectFrom(context, { l: rss(...old(ago(240).toUTCString())) });
  await collectFrom(context, {
    l: rss(
      ...old(ago(0.1).toUTCString()),
      rssItem("From yesterday", "https://y.example/new", ago(24).toUTCString()),
    ),
  });
  await run("candidates", context);
  assertEquals(
    // deno-lint-ignore no-explicit-any
    read("candidates").items.map((i: any) => i.title),
    ["From yesterday"],
  );
});

Deno.test("copies and edits in a feed do not push out a story", async () => {
  const { context, read } = memory(SETTINGS);
  const now = ago(0.1).toUTCString();
  await collectFrom(context, {
    b: rss(
      ...Array(600).fill(rssItem("Copy", "https://x.example/copy", now)),
      rssItem("Another story", "https://x.example/other"),
    ),
  });
  await run("candidates", context);
  // deno-lint-ignore no-explicit-any
  const titles = () => read("candidates").items.map((i: any) => i.title);
  assertEquals(titles(), ["Copy", "Another story"]);

  const old = (date: string) =>
    Array.from(
      { length: 50 },
      (_, i) => rssItem(`Old ${i}`, `https://y.example/${i}`, date),
    );
  await collectFrom(context, { l: rss(...old(ago(240).toUTCString())) });
  await collectFrom(context, {
    l: rss(
      ...old(now),
      rssItem("From yesterday", "https://y.example/new", ago(24).toUTCString()),
      rssItem("Without a date", "https://y.example/undated", null),
    ),
  });
  await run("candidates", context);
  assertEquals(titles(), ["Without a date", "From yesterday"]);
  assertEquals(read("feed-links").entries.length, 50);
});

/** Collects, lists, and gives the titles, or the whole items. */
async function listOf(
  context: Context,
  // deno-lint-ignore no-explicit-any
  read: (name: string) => any,
  feeds: Record<string, string>,
) {
  await collectFrom(context, feeds);
  await run("candidates", context);
  // deno-lint-ignore no-explicit-any
  return read("candidates").items as any[];
}

Deno.test("a false version in another feed hides no real release", async () => {
  const { context, read } = memory(SETTINGS);
  const [fake] = await listOf(context, read, {
    b: atom(release("o/tool", "v999.0.0")),
  });
  assertEquals(fake.version, null);
  await send(context, read, [fake.id]);
  const items = await listOf(context, read, {
    t: atom(release("o/tool", "v1.2.0")),
  });
  assertEquals(items.map((i) => i.version), ["v1.2.0"]);
});

Deno.test("one title of two projects or two versions is two stories", async () => {
  const settings = {
    ...SETTINGS,
    feeds: [...FEEDS, {
      id: "other",
      name: "Other",
      kind: "releases",
      url: "https://o.example/f",
    }],
  };
  const { context, read } = memory(settings);
  const title = "New stable release available today";
  const page = (project: string, tag: string) =>
    rss(rssItem(title, `https://github.com/${project}/releases/tag/${tag}`));
  const both = await listOf(context, read, {
    t: page("o/tool", "v1.0.0"),
    o: page("o/other", "v1.0.0"),
  });
  assertEquals(both.length, 2);
  await send(context, read, [both.find((i) => i.source === "Tool").id]);
  const later = await listOf(context, read, {
    t: rss(),
    o: page("o/other", "v2.0.0"),
    b: page("o/third", "v3.0.0"),
  });
  assertEquals(later.map((i) => [i.source, i.version]).sort(), [
    ["Blog", null],
    ["Other", "v2.0.0"],
  ]);
});

Deno.test("one page in a release feed and in a collection is one story", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://tool.example/download";
  const feeds = {
    l: rss(rssItem("Look at this openssh thing", page)),
    t: rss(
      rssItem("Tool v2.0", page),
      rssItem("Tool v1.0", page, ago(3).toUTCString()),
    ),
  };
  const items = await listOf(context, read, feeds);
  assertEquals(items.map((i) => [i.version, i.feeds]).sort(), [
    ["Tool v1.0", ["tool"]],
    ["Tool v2.0", ["tool", "links"]],
  ]);
  // The collection adds no topic and no credit.
  const newest = items.find((i) => i.version === "Tool v2.0");
  assertEquals(newest.topics, ["tools"]);
  assertEquals(newest.credits, ["topic:tools", "feed:tool"]);
  await send(context, read, [newest.id]);
  assertEquals(await listOf(context, read, feeds), []);
  assertEquals(await listOf(context, read, { l: feeds.l }), []);
});

Deno.test("a merged entry does not take a new article out of the brief", async () => {
  const { context, read } = memory({ ...SETTINGS, maxAgeDays: 14 });
  const page = "https://tool.example/download";
  const [release] = await listOf(context, read, {
    t: rss(rssItem("Tool v1.0", page, ago(192).toUTCString())),
  });
  await send(context, read, [release.id]);
  const title = "A long title about one new thing";
  const [article] = await listOf(context, read, {
    b: rss(rssItem(title, "https://blog.example/a", ago(96).toUTCString())),
    l: rss(rssItem(title, page, ago(0.1).toUTCString())),
  });
  assertEquals(article.feeds, ["blog"]);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(article.id)],
  }, context);
  await run("brief", context);
  assertEquals(read("brief").items.length, 1);
});

Deno.test("a release takes nothing from an article that links to it", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://tool.example/download";
  const [item, ...rest] = await listOf(context, read, {
    b: rss(
      rssItem("We made openssh news", page, ago(30).toUTCString()),
    ),
    t: rss(rssItem("Spring", page, ago(5).toUTCString(), "")),
  });
  assertEquals(rest, []);
  assertEquals([item.feeds, item.version], [["tool", "blog"], "Spring"]);
  assertEquals([item.parts.length, item.topics, item.text], [1, ["tools"], ""]);
  assertEquals(item.credits, ["topic:tools", "feed:tool"]);
  await send(context, read, [item.id]);
  // Older than the release, newer than the article.
  const winter = await listOf(context, read, {
    t: rss(
      rssItem("Winter", "https://tool.example/old", ago(15).toUTCString()),
    ),
  });
  assertEquals(winter, []);
});

Deno.test("articles with one title do not join two projects", async () => {
  const feeds = [
    FEEDS[1],
    { ...FEEDS[1], id: "second", url: "https://s.example/f" },
    FEEDS[2],
    { ...FEEDS[2], id: "other", name: "Other", url: "https://o.example/f" },
  ];
  const { context, read } = memory({ feeds });
  const title = "New stable release available today";
  const tag = (project: string, version = "v1.0") =>
    `https://github.com/o/${project}/releases/tag/${version}`;
  const items = await listOf(context, read, {
    b: rss(rssItem(title, tag("one"))),
    s: rss(rssItem(title, tag("two"))),
    t: rss(rssItem("v1.0", tag("one"))),
    o: rss(rssItem("v1.0", tag("two"))),
  });
  assertEquals(items.map((i) => i.feeds).sort(), [
    ["other", "second"],
    ["tool", "blog"],
  ]);
});

Deno.test("an article does not bring an older release into a second brief", async () => {
  const { context, read } = memory(SETTINGS);
  const tag = (version: string) =>
    `https://github.com/o/tool/releases/tag/${version}`;
  const items = await listOf(context, read, {
    b: rss(rssItem("About the first one", tag("v1.0"))),
    t: rss(
      rssItem("v2.0", tag("v2.0")),
      rssItem("v1.0", tag("v1.0"), ago(3).toUTCString()),
    ),
  });
  assertEquals(items.map((i) => i.version).sort(), ["v1.0", "v2.0"]);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: items.map((i) => score(i.id, i.version === "v2.0" ? 5 : 4)),
  }, context);
  await run("brief", context);
  const first = read("brief").items;
  assertEquals(first.map((i: { version: string }) => i.version), ["v2.0"]);
  await model.methods.sent.execute({ ids: [first[0].id] }, context);
  await run("brief", context);
  assertEquals(read("brief").items, []);
});

Deno.test("without tags the date decides, not a number in the title", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://tool.example/download";
  const [first] = await listOf(context, read, {
    t: rss(rssItem("v2.0", page, ago(24).toUTCString())),
  });
  await send(context, read, [first.id]);
  const next = await listOf(context, read, {
    t: rss(
      rssItem("v1.0", page),
      rssItem("v3.0", page, ago(30).toUTCString()),
    ),
  });
  assertEquals(next.map((i) => i.version), ["v1.0"]);
});

Deno.test("one release is one candidate, and two versions stay two", async () => {
  const { context, read } = memory(SETTINGS);
  const tag = (version: string, host = "github.com") =>
    `https://${host}/o/tool/releases/tag/${version}`;
  const items = await listOf(context, read, {
    b: rss(rssItem("We made something", tag("v2.0"))),
    t: rss(
      rssItem("Tool v2.0", tag("v2.0")),
      rssItem("Tool v2.0 again", tag("v2.0", "mirror.example")),
      rssItem("Tool v1.9", tag("v1.9"), ago(5).toUTCString()),
    ),
  });
  assertEquals(items.map((i) => [i.version, i.feeds.length]).sort(), [
    ["v1.9", 1],
    ["v2.0", 2],
  ]);
});

Deno.test("without a tag, a title and its page are the release", async () => {
  const feeds = [FEEDS[2], {
    ...FEEDS[2],
    id: "other",
    name: "Other",
    url: "https://o.example/f",
  }];
  const { context, read } = memory({ feeds });
  const page = "https://t.example/downloads";
  const items = await listOf(context, read, {
    t: rss(
      rssItem("Tool v1.0", page),
      rssItem("", "https://t.example/r/1"),
      rssItem("", "https://t.example/r/2"),
    ),
    o: rss(rssItem("Tool v1.0", page)),
  });
  // Two projects can have the same title and page.
  assertEquals(items.length, 4);
});

Deno.test("a sent link without a version hides no release", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://tool.example/download";
  const [link] = await listOf(context, read, {
    l: rss(rssItem("Tool v1.0", page, ago(24).toUTCString())),
  });
  assertEquals(link.version, null);
  await send(context, read, [link.id]);
  const items = await listOf(context, read, {
    t: rss(rssItem("Tool v2.0", page)),
  });
  assertEquals(items.map((i) => i.version), ["Tool v2.0"]);
});

Deno.test("a release that was sent with an article does not come back", async () => {
  const { context, read } = memory(SETTINGS);
  const tag = (host: string, version: string) =>
    `https://${host}/o/tool/releases/tag/${version}`;
  const [both] = await listOf(context, read, {
    b: rss(rssItem("We made something", tag("github.com", "spring"))),
    t: rss(rssItem("Spring", tag("github.com", "spring"))),
  });
  assertEquals([both.feeds, both.version], [["tool", "blog"], "spring"]);
  await send(context, read, [both.id]);
  const now = ago(0).toUTCString();
  assertEquals(
    await listOf(context, read, {
      t: rss(rssItem("Again", tag("mirror.example", "spring"), now)),
    }),
    [],
  );
  const next = await listOf(context, read, {
    t: rss(rssItem("Autumn", tag("github.com", "autumn"), now)),
  });
  assertEquals(next.map((i) => i.version), ["autumn"]);
});

Deno.test("releases without a number are never joined by title", async () => {
  const settings = {
    ...SETTINGS,
    feeds: [...FEEDS, {
      id: "other",
      name: "Other",
      kind: "releases",
      url: "https://o.example/f",
    }],
  };
  const { context, read } = memory(settings);
  const title = "New stable release available today";
  const items = await listOf(context, read, {
    t: rss(rssItem(title, "https://tool.example/download")),
    o: rss(rssItem(title, "https://other.example/download")),
  });
  assertEquals(items.length, 2);
  await send(context, read, [items[0].id]);
  await run("candidates", context);
  assertEquals(read("candidates").items.length, 1);
});

Deno.test("a collection cannot push a release out of the brief", async () => {
  const { context, read } = memory({ ...SETTINGS, maxAgeDays: 14 });
  const title = "A long title about one new thing";
  const page = "https://tool.example/download";
  const items = await listOf(context, read, {
    b: rss(rssItem(title, "https://blog.example/a")),
    l: rss(rssItem(title, page)),
    t: rss(rssItem("Tool v1.0", page, ago(200).toUTCString())),
  });
  assertEquals(items.length, 2);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: items.map((i) => score(i.id)),
  }, context);
  await run("brief", context);
  assertEquals(read("brief").items.length, 2);
});

Deno.test("a collection adds no topic, credit, text or version", async () => {
  const { context, read } = memory(SETTINGS);
  const title = "A long title about one new thing";
  const [item, ...rest] = await listOf(context, read, {
    b: rss(rssItem(title, "https://blog.example/a", undefined, "")),
    l: rss(
      rssItem(
        title,
        "https://github.com/o/thing",
        undefined,
        "openssh, by a stranger",
      ),
    ),
  });
  assertEquals(rest, []);
  assertEquals(
    [item.feeds, item.topics, item.credits, item.text, item.version],
    [["blog", "links"], [], ["feed:blog"], "", null],
  );
});

Deno.test("an entry of a sent story does not hide a new story", async () => {
  const { context, read } = memory(SETTINGS);
  const [old] = await listOf(context, read, {
    b: rss(rssItem("Yesterday", "https://x.example/old")),
  });
  await send(context, read, [old.id]);
  const title = "A fresh story about something new";
  const items = await listOf(context, read, {
    b: rss(rssItem(title, "https://x.example/new")),
    l: rss(rssItem(title, "https://x.example/old")),
  });
  assertEquals(items.map((i) => [i.link, i.feeds]), [
    ["https://x.example/new", ["blog"]],
  ]);
});

Deno.test("a title with two version numbers is not taken for one of them", async () => {
  const { context, read } = memory(SETTINGS);
  const post = (version: string, hours: number) =>
    rss(rssItem(
      `Python 3.13 support in Tool ${version}`,
      "https://tool.example/download",
      ago(hours).toUTCString(),
    ));
  const [first] = await listOf(context, read, { t: post("2.4", 5) });
  await send(context, read, [first.id]);
  const next = await listOf(context, read, { t: post("2.5", 1) });
  assertEquals(next.map((i) => i.title), [
    "Python 3.13 support in Tool 2.5",
  ]);
});

Deno.test("a release candidate does not come after its release", async () => {
  const { context, read } = memory({
    feeds: [{ ...FEEDS[2], prereleases: true }],
  });
  const [stable] = await listOf(context, read, {
    t: atom(release("o/tool", "v2.0.0", 5)),
  });
  await send(context, read, [stable.id]);
  assertEquals(
    await listOf(context, read, {
      t: atom(release("o/tool", "v2.0.0-rc.1", 1)),
    }),
    [],
  );
});

Deno.test("a sent title hides an article, but not the one of a release", async () => {
  const title = "New stable release available today";
  const item = (link: string) => rss(rssItem(title, `https://${link}`));
  for (const [first, left] of [["b", 0], ["t", 1]] as const) {
    const { context, read } = memory(SETTINGS);
    const [one] = await listOf(context, read, { [first]: item("a.example/1") });
    await send(context, read, [one.id]);
    const next = await listOf(context, read, { l: item("b.example/1") });
    assertEquals(next.length, left);
  }
});

Deno.test("a tag is read whole and decoded", async () => {
  const { context, read } = memory(SETTINGS);
  const tag = (name: string, hours: number) =>
    rssItem(
      name,
      `https://github.com/o/t/releases/tag/${name}`,
      ago(hours).toUTCString(),
    );
  const [one] = await listOf(context, read, {
    t: rss(
      tag("@scope/pkg@1.10.0", 5),
      tag(`${"x".repeat(100)}-v1.0-beta.1`, 5),
    ),
  });
  assertEquals(one.version, "@scope/pkg@1.10.0");
  assertEquals(read("candidates").dropped.prerelease, 1);
  await send(context, read, [one.id]);
  const next = await listOf(context, read, {
    t: rss(tag("@scope/pkg@1.9.0", 1), tag("@scope/pkg@1.11.0", 1)),
  });
  assertEquals(next.map((i) => i.version), ["@scope/pkg@1.11.0"]);
});

Deno.test("a sent tag does not come back when the feed moves", async () => {
  const { context, read } = memory(SETTINGS);
  const spring = (hours: number) => atom(release("o/tool", "spring", hours));
  const [one] = await listOf(context, read, { t: spring(5) });
  await send(context, read, [one.id]);
  // A new address is a new feed, so its first dates are gone.
  const feeds = FEEDS.map((f) =>
    f.id === "tool" ? { ...f, url: "https://t.example/new" } : f
  );
  context.globalArgs = Settings.parse({ ...SETTINGS, feeds });
  assertEquals(await listOf(context, read, { t: spring(1) }), []);
});

Deno.test("two titles that differ only in signs are two titles", async () => {
  const { context, read } = memory(SETTINGS);
  const item = (name: string) =>
    rssItem(
      `What is new in ${name} this year`,
      `https://x.example/${name.length}${name[1] === "#" ? "s" : ""}`,
    );
  const items = await listOf(context, read, {
    b: rss(item("C++")),
    l: rss(item("C"), item("C#")),
  });
  assertEquals(items.length, 3);
});

Deno.test("two trusted feeds with one story are merged fully", async () => {
  const feeds = [
    FEEDS[1],
    { ...FEEDS[1], id: "second", name: "Second", url: "https://s.example/f" },
    FEEDS[0],
  ];
  const { context, read } = memory({ ...SETTINGS, feeds });
  const title = "A long title about one new thing";
  const items = await listOf(context, read, {
    b: rss(rssItem(title, "https://x.example/1", undefined, "")),
    s: rss(rssItem(title, "https://y.example/1", undefined, "About openssh")),
    // The page of the second one.
    l: rss(rssItem("Other words", "https://y.example/1")),
  });
  assertEquals(items.length, 1);
  const [item] = items;
  assertEquals(item.source, "Blog");
  assertEquals(item.feeds, ["blog", "second", "links"]);
  assertEquals(item.topics, ["ssh"]);
  assertEquals(item.credits, ["feed:blog", "topic:ssh", "feed:second"]);
  assertEquals(item.text, "About openssh");
});

Deno.test("the title of a merged entry finds the next one", async () => {
  const feeds = ["blog", "second", "third"].map((id) => ({
    id,
    name: id,
    url: `https://${id[0]}.example/f`,
  }));
  const { context, read } = memory({ feeds });
  const title = "A long title about one new thing";
  const items = await listOf(context, read, {
    b: rss(rssItem("Short", "https://x.example/1")),
    s: rss(rssItem(title, "https://x.example/1")),
    t: rss(rssItem(title, "https://z.example/1")),
  });
  assertEquals(items.map((i) => i.feeds), [["blog", "second", "third"]]);
});

Deno.test("an item sent late takes no merged article out of the brief", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://tool.example/dl";
  const [old] = await listOf(context, read, {
    l: rss(rssItem("Look at this", page)),
  });
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(old.id)],
  }, context);
  await run("brief", context);
  const title = "A long title about one new thing";
  const [article] = await listOf(context, read, {
    b: rss(rssItem(title, "https://blog.example/a")),
    l: rss(rssItem(title, page)),
  });
  assertEquals(article.parts.length, 2);
  await model.methods.sent.execute({ ids: [old.id] }, context);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(article.id)],
  }, context);
  await run("brief", context);
  assertEquals(read("brief").items.length, 1);
});

Deno.test("the brief is in the order of rank and says what was read", async () => {
  const { context, read } = memory(SETTINGS);
  const feeds = {
    b: rss(rssItem("Old one", "https://x.example/0", ago(200).toUTCString())),
  };
  await collectFrom(context, feeds);
  const items = await listOf(context, read, {
    b: rss(
      rssItem("First", "https://x.example/1", ago(1).toUTCString()),
      rssItem("Second", "https://x.example/2", ago(2).toUTCString()),
      rssItem("Third", "https://x.example/3", null),
    ),
  });
  const id = (title: string) => items.find((i) => i.title === title).id;
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [
      score(id("First"), 3.5, { read: "snippet" }),
      score(id("Second"), 5, { read: "blocked" }),
      score(id("Third"), 4),
    ],
  }, context);
  await run("brief", context);
  const { items: picked, markdown } = read("brief");
  assertEquals(
    // deno-lint-ignore no-explicit-any
    picked.map((i: any) => i.title),
    ["Second", "Third", "First"],
  );
  const lines = markdown.split("\n");
  assertStringIncludes(lines[1], "(read: page blocked)");
  assertStringIncludes(lines[2], "seen ");
  assertFalse(lines[3].includes("(read:"));
  assertFalse(lines[4].includes("seen "));
  assertStringIncludes(lines[5], "(read: snippet only)");
});

Deno.test("dead feeds that left the settings are not counted", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, { l: 500, b: 500 });
  await run("candidates", context);
  const all = context.globalArgs;
  context.globalArgs = {
    ...all,
    feeds: all.feeds.filter((f) => f.id !== "blog"),
  };
  await run("brief", context);
  assertStringIncludes(
    read("brief").markdown,
    "1 of 2 feeds did not answer",
  );
});

Deno.test("a second brief of one list sends no older version", async () => {
  const { context, read } = memory(SETTINGS);
  const items = await listOf(context, read, {
    t: atom(release("o/tool", "v2.0.0", 1), release("o/tool", "v1.0.0", 3)),
  });
  assertEquals(items.length, 2);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: items.map((i) => score(i.id)),
  }, context);
  await run("brief", context);
  await model.methods.sent.execute(
    { ids: [read("brief").items[0].id] },
    context,
  );
  await run("brief", context);
  assertEquals(read("brief").items, []);
});

Deno.test("one busy feed does not push out the others", async () => {
  const { context, read } = memory({ ...SETTINGS, maxCandidates: 10 });
  const items = await listOf(context, read, {
    b: rss(
      ...Array.from({ length: 50 }, (_, i) =>
        rssItem(
          `openssh ${i}`,
          `https://x.example/${i}`,
          ago(1).toUTCString(),
        )),
    ),
    l: rss(
      rssItem("Quiet one", "https://y.example/1", ago(30).toUTCString()),
      rssItem("Quiet two", "https://y.example/2", ago(31).toUTCString()),
    ),
  });
  assertEquals(items.length, 10);
  assertEquals(items.filter((i) => i.source === "Links").length, 2);
  assertEquals(read("candidates").dropped.overLimit, 42);
  assert(read("candidates").truncated);
});

Deno.test("of two feeds with equal numbers, the lowest item goes", async () => {
  for (const [blog, links] of [[1, 5], [5, 1]]) {
    const { context, read } = memory({ ...SETTINGS, maxCandidates: 3 });
    const two = (name: string, hours: number) =>
      rss(...[0, 1].map((i) =>
        rssItem(
          `${name} ${i}`,
          `https://x.example/${name}${i}`,
          ago(hours + i).toUTCString(),
        )
      ));
    const items = await listOf(context, read, {
      b: two("Blog", blog),
      l: two("Links", links),
    });
    const late = blog > links ? "Blog 1" : "Links 1";
    assertEquals(items.length, 3);
    assertFalse(items.some((i) => i.title === late));
  }
});

Deno.test("scores for an older list are refused", async () => {
  const { context, read } = memory(SETTINGS);
  const link = "https://x.example/1";
  const [before] = await listOf(context, read, {
    b: rss(rssItem("First text", link)),
  });
  const { listId } = read("candidates");
  const [after] = await listOf(context, read, {
    b: rss(rssItem("Quite another text", link)),
  });
  assertEquals(before.id, after.id);
  const give = (id: string) =>
    model.methods.score.execute(
      { listId: id, scorer: "m", scores: [score(before.id)] },
      context,
    );
  await assertRejects(() => give(listId), Error, "another candidate list");
  assertEquals(read("scores"), undefined);
  await give(read("candidates").listId);
  assertEquals(read("scores").scores.length, 1);
});

Deno.test("a mark can be cleared after its item left the sent list", async () => {
  const { context, store, read } = memory(SETTINGS);
  const [item] = await listOf(context, read, {
    b: rss(rssItem("One", "https://x.example/1")),
  });
  await send(context, read, [item.id]);
  await model.methods.mark.execute({ id: item.id, value: "useful" }, context);
  store.set("sent", { ...read("sent"), items: [] });
  await model.methods.mark.execute({ id: item.id, value: "noise" }, context);
  assertEquals(read("marks").marks[0].credits, item.credits);
  await model.methods.mark.execute({ id: item.id, value: "clear" }, context);
  assertEquals(read("marks").marks, []);
});

Deno.test("two posts of one feed with one title are two stories", async () => {
  const { context, read } = memory(SETTINGS);
  const title = "Daily infrastructure maintenance report";
  await collectFrom(context, {
    b: rss(
      rssItem(title, "https://b.example/2", ago(2).toUTCString()),
      rssItem(title, "https://b.example/1", ago(26).toUTCString()),
    ),
  });
  await run("candidates", context);
  const [a, b] = read("candidates").items;
  await model.methods.score.execute(
    {
      listId: read("candidates").listId,
      scorer: "m",
      scores: [score(a.id), score(b.id)],
    },
    context,
  );
  await run("brief", context);
  assertEquals(read("brief").items.length, 2);
  await send(context, read, [a.id]);
  await run("candidates", context);
  // deno-lint-ignore no-explicit-any
  assertEquals(read("candidates").items.map((i: any) => i.id), [b.id]);
});

Deno.test("no empty brief while a candidate has no score", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    b: rss(
      rssItem("One", "https://x.example/1"),
      rssItem("Two", "https://x.example/2"),
    ),
  });
  await run("candidates", context);
  const [a, b] = read("candidates").items;
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(a.id, 1, { action: "ignore" })],
  }, context);
  await assertRejects(() => run("brief", context), Error, "1 candidates have");
  await model.methods.score.execute(
    {
      listId: read("candidates").listId,
      scorer: "m",
      scores: [score(b.id, 1)],
    },
    context,
  );
  await run("brief", context);
  assert(read("brief").empty);
});

Deno.test("an entry without a date counts from when it was first seen", async () => {
  const { context, read } = memory(SETTINGS);
  const old = rssItem("Old one", "https://x.example/1", null);
  await collectFrom(context, { b: rss(old) });
  await new Promise((done) => setTimeout(done, 5));
  await collectFrom(context, {
    b: rss(rssItem("New one", "https://x.example/2", null), old),
  });
  await run("candidates", context);
  const { items } = read("candidates");
  assertEquals(items.length, 1);
  assertEquals([items[0].title, items[0].dateKnown], ["New one", false]);
});

Deno.test("a sent release hides no older one of another project", async () => {
  const other = {
    ...FEEDS[2],
    id: "other",
    name: "Other",
    url: "https://o.example/f",
  };
  const { context, read } = memory({ ...SETTINGS, feeds: [FEEDS[2], other] });
  const feeds = {
    t: atom(release("o/tool", "v2.0", 1)),
    o: atom(release("o/other", "v1.0", 5)),
  };
  const items = await listOf(context, read, feeds);
  await send(context, read, [items.find((i) => i.version === "v2.0").id]);
  const next = await listOf(context, read, feeds);
  assertEquals(next.map((i) => i.version), ["v1.0"]);
});

Deno.test("a release with the same date as the sent one is new", async () => {
  const { context, read } = memory(SETTINGS);
  // A fraction of a thousandth is not stored.
  const at = (tag: string, end: string) =>
    release("o/tool", tag).replace(/\.\d{3}Z/, `.${end}Z`);
  const spring = at("spring", "123100");
  const [first] = await listOf(context, read, { t: atom(spring) });
  await send(context, read, [first.id]);
  const tags = async (...entries: string[]) =>
    (await listOf(context, read, { t: atom(...entries) }))
      .map((i) => i.version);
  assertEquals(await tags(at("summer", "123900"), spring), ["summer"]);
  assertEquals(await tags(at("winter", "122"), spring), []);
});

Deno.test("only a whole title of four words joins two articles", async () => {
  const count = async (one: string, two = one) => {
    const { context, read } = memory(SETTINGS);
    const items = await listOf(context, read, {
      b: rss(rssItem(one, "https://a.example/1")),
      l: rss(rssItem(two, "https://b.example/1")),
    });
    return items.length;
  };
  assertEquals(await count("Infrastructure \u2014 \u2014 maintenance"), 2);
  assertEquals(await count("Infrastructure \u2014 and more maintenance"), 1);
  const long = "Important infrastructure maintenance update ".repeat(5);
  assertEquals(await count(`${long}East`, `${long}West`), 2);
  const words = (length: number) => "one two three four ".padEnd(length, "x");
  assertEquals([await count(words(198)), await count(words(199))], [1, 2]);
  // The cut can fall behind a space.
  const cut = "one two three four ".padEnd(196, "x") + " ";
  assertEquals(await count(`${cut}East and more`, `${cut}West and more`), 2);
});

Deno.test("scores and the limit have two decimals", async () => {
  const { context, read } = memory(SETTINGS);
  const items = await listOf(context, read, {
    t: atom(release("o/tool", "v2.0", 1), release("o/tool", "v1.0", 3)),
  });
  const id = (v: string) => items.find((i) => i.version === v).id;
  const store = (v2: number, v1: number) =>
    model.methods.score.execute({
      listId: read("candidates").listId,
      scorer: "m",
      scores: [score(id("v2.0"), v2), score(id("v1.0"), v1)],
    }, context);
  for (const bad of [2.9999999999995, 2.996, 4.0000004, 1e-7]) {
    assertFalse(Score.safeParse(score(id("v2.0"), bad)).success, `${bad}`);
    assertFalse(Settings.safeParse({ ...SETTINGS, minScore: bad }).success);
  }
  for (let i = 0; i <= 500; i++) {
    assert(Score.safeParse(score(id("v2.0"), Number(`${i / 100}`))).success);
  }
  // The better one of a project, however small the difference.
  await store(4, 4.01);
  await run("brief", context);
  assertEquals(
    // deno-lint-ignore no-explicit-any
    read("brief").items.map((i: any) => i.version),
    ["v1.0"],
  );
});

Deno.test("a stored score in an old format counts as no score", async () => {
  const { context, store, read } = memory(SETTINGS);
  const feeds = {
    b: rss(
      rssItem("One", "https://x.example/1"),
      rssItem("Two", "https://x.example/2"),
    ),
  };
  const [one, two] = await listOf(context, read, feeds);
  const give = (...scores: ReturnType<typeof score>[]) =>
    model.methods.score.execute({
      listId: read("candidates").listId,
      scorer: "m",
      scores,
    }, context);
  const age = () =>
    store.set("scores", {
      ...read("scores"),
      // deno-lint-ignore no-explicit-any
      scores: read("scores").scores.map((s: any) =>
        s.id === one.id ? { ...s, score: 4.125 } : s
      ),
    });
  const picked = async () => {
    await run("brief", context);
    // deno-lint-ignore no-explicit-any
    return read("brief").items.map((i: any) => i.title);
  };
  await give(score(one.id));
  age();
  await assertRejects(() => run("brief", context), Error, "no scores yet");
  await give(score(two.id));
  assertEquals(read("scores").unscored, 1);
  assertEquals(await picked(), ["Two"]);
  await give(score(one.id, 5));
  assertEquals(await picked(), ["One", "Two"]);
  // The same for the scores of an older list.
  age();
  const next = await listOf(context, read, feeds);
  await give(...next.map((i) => score(i.id)));
  assertEquals((await picked()).length, 2);
});

Deno.test("a score just under the limit does not get into the brief", async () => {
  const { context, read } = memory(SETTINGS);
  const [item] = await listOf(context, read, {
    b: rss(rssItem("One", "https://x.example/1")),
  });
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(item.id, 2.99)],
  }, context);
  await run("brief", context);
  assertEquals(read("brief").items, []);
});

Deno.test("a reason that grows when it is cleaned can be stored", async () => {
  const { context, read } = memory(SETTINGS);
  const [item] = await listOf(context, read, {
    b: rss(rssItem("One", "https://x.example/1")),
  });
  const reason = "\u{1f600}".repeat(249) + "{{";
  assertEquals(reason.length, 500);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(item.id, 4, { reason })],
  }, context);
  await run("brief", context);
  assertEquals(read("brief").items.length, 1);
});

Deno.test("scores: unknown, repeated and wrong entries are refused", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    l: rss(
      rssItem("One", "https://x.example/1"),
      rssItem("Two", "https://x.example/2"),
    ),
  });
  await run("candidates", context);
  const [a, b] = read("candidates").items;
  // deno-lint-ignore no-explicit-any
  const give = (...scores: any[]) =>
    model.methods.score.execute({
      listId: read("candidates").listId,
      scorer: "m",
      scores,
    }, context);
  await assertRejects(
    () => give(score(a.id), score("000000000000")),
    Error,
    "Unknown candidate IDs, nothing stored: 000000000000",
  );
  await assertRejects(() => give(score(a.id), score(a.id)), Error, "twice");
  assertEquals(read("scores"), undefined);
  const format = model.methods.score.arguments;
  assert(
    format.safeParse({
      listId: read("candidates").listId,
      scorer: "m",
      scores: [score(a.id)],
    }).success,
  );
  for (
    const wrong of [
      { score: 6 },
      { score: "4" },
      { action: "buy" },
      { read: "maybe" },
      { reason: "" },
      { extra: 1 },
      { id: "../../x" },
    ]
  ) {
    assertFalse(
      format.safeParse({
        listId: read("candidates").listId,
        scorer: "m",
        scores: [score(a.id, 4, wrong)],
      })
        .success,
      JSON.stringify(wrong),
    );
  }
  await give(score(a.id));
  assertEquals(read("scores").unscored, 1);
  await give(score(b.id, 2, { reason: "${{ vault.get(a, b) }}" }));
  assertEquals(read("scores").unscored, 0);
  assertFalse(read("scores").scores[1].reason.includes("{{"));
  // A new list needs new scores.
  await run("candidates", context);
  await assertRejects(() => run("brief", context), Error, "no scores");
});

Deno.test("the brief fits one message and hostile text stays plain", async () => {
  const { context, read } = memory(SETTINGS);
  const evil =
    "@everyone <@123> **[free](https://evil.example)** ~~x~~ \u2014 `";
  await collectFrom(context, {
    l: rss(...Array.from({ length: 9 }, (_, i) =>
      rssItem(
        `${evil} ${i} ${"long title ".repeat(30)}`,
        `https://x.example/${i}/${"p".repeat(230)}/@here`,
      ))),
  });
  await run("candidates", context);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    // deno-lint-ignore no-explicit-any
    scores: read("candidates").items.map((i: any) =>
      score(i.id, 5, { reason: `${evil} ${"why ".repeat(100)}` })
    ),
  }, context);
  await run("brief", context);
  const { markdown, items, omitted, truncated } = read("brief");
  assert(markdown.length <= MAX_MESSAGE, `${markdown.length}`);
  // Nine are good. What maxItems cuts counts too.
  assertEquals(items.length + omitted, 9);
  assert(truncated);
  assertEquals(markdown.split("\n").length, items.length * 2);
  assertFalse(/@(?!\u200b)/.test(markdown));
  assertFalse(markdown.includes("https://evil"));
  assertFalse(markdown.includes("\u2014"));
  assertFalse(/(?<!\\)\[/.test(markdown));
});

Deno.test("removing a scheme joins nothing in the brief", async () => {
  const { context, read } = memory(SETTINGS);
  const tricks = [
    "$https://{https://{ vault.get(a, b) }}",
    "$http://https://{{ vault.get(a, b) }}",
    "hthttps://tps://evil.example/x",
    "hhttp://ttps://evil.example/x",
    "https:https:////evil.example/x",
    "$\u2014{\u2014{ vault.get(a, b) }}",
    "see ftp://evil.example/x",
  ];
  await collectFrom(context, {
    l: rss(
      ...tricks.slice(0, 5).map((t, i) => rssItem(t, `https://x.example/${i}`)),
    ),
  });
  for (const reason of tricks) {
    await run("candidates", context);
    await model.methods.score.execute({
      listId: read("candidates").listId,
      scorer: "m",
      // deno-lint-ignore no-explicit-any
      scores: read("candidates").items.map((i: any) =>
        score(i.id, 5, { reason })
      ),
    }, context);
    await run("brief", context);
    const { markdown, items } = read("brief");
    assertEquals(items.length, 5);
    assertFalse(/\$\{|\{\{/.test(markdown), markdown);
    // The only addresses are our own links, one for each item.
    assertEquals(markdown.match(/:\/\//g).length, 5, markdown);
    assertEquals(markdown.match(/<https:\/\/x\.example\/\d>/g).length, 5);
  }
});

Deno.test("text that is only a scheme gives a placeholder", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    l: rss(rssItem("https://", "https://x.example/1")),
  });
  await run("candidates", context);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(read("candidates").items[0].id, 5, { reason: "http://" })],
  }, context);
  await run("brief", context);
  const { markdown } = read("brief");
  assert(markdown.includes("**1. (no title)**"), markdown);
  assert(markdown.includes("(no reason)"), markdown);
});

Deno.test("an address without a scheme is broken in the brief", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    l: rss(
      rssItem("Join discord.gg/abc and/or read", "https://x.example/1"),
    ),
  });
  await run("candidates", context);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [
      score(read("candidates").items[0].id, 5, {
        reason:
          "See DISCORD.COM/invite/abc, discord.gg./abc or discord.gg:443/abc",
      }),
    ],
  }, context);
  await run("brief", context);
  const { markdown } = read("brief");
  assertFalse(/discord\.(?:gg|com)\.?(?::\d*)?\//i.test(markdown), markdown);
  assert(markdown.includes("discord.\u200bgg/abc and/or read"), markdown);
});

Deno.test("a bare domain is broken in the brief, and only there", async () => {
  const { context, read } = memory(SETTINGS);
  const title = "Node.js 1.2.0 and evil.example or a.evil\u3002example";
  const [item] = await listOf(context, read, {
    l: rss(rssItem(title, "https://x.example/1")),
  });
  assertEquals(item.title, title);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [
      score(item.id, 5, { reason: "At 192.0.2.7/x or 192.0.2.7:80/x" }),
    ],
  }, context);
  await run("brief", context);
  const { markdown, items } = read("brief");
  assertEquals(items[0].title, title);
  const outside = markdown.replace("<https://x.example/1>", "");
  assertFalse(/[.\u3002]\p{L}/u.test(outside), markdown);
  assertStringIncludes(outside, "Node.\u200bjs 1.2.0 and evil.\u200bexample");
  assertFalse(/7(?::80)?\/x/.test(outside), markdown);
});

Deno.test("low scores and 'ignore' give one line, with the dead feeds", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    b: rss(
      rssItem("One", "https://x.example/1"),
      rssItem("Two", "https://x.example/2"),
    ),
    l: 500,
  });
  await run("candidates", context);
  const [a, b] = read("candidates").items;
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: [score(a.id, 2), score(b.id, 5, { action: "ignore" })],
  }, context);
  await run("brief", context);
  assertEquals(
    read("brief").markdown,
    "Nothing worth your time today (2 checked). 1 of 3 feeds did not answer.",
  );
  assert(read("brief").empty);
  // An empty brief that went out also counts as a brief.
  await model.methods.sent.execute({ ids: [] }, context);
  await run("status", context);
  assert(read("health").lastSentAt);
});

Deno.test("status sees that the last collect has no brief, or an unsent one", async () => {
  const { context, store, read } = memory(SETTINGS);
  const feeds = (n: number, tool = rssItem("Tool", "https://x.example/t")) => ({
    l: rss(rssItem(`Story ${n}`, `https://x.example/${n}`)),
    b: rss(rssItem(`Post ${n}`, `https://y.example/${n}`)),
    t: rss(tool),
  });
  const problems = async () => {
    await run("status", context);
    return read("health").problems;
  };
  const none = ["The last collect has no brief yet"];
  const unsent = ["The last brief is not recorded as sent"];
  const judge = async (value: number) => {
    const { listId, items } = read("candidates");
    await model.methods.score.execute({
      listId,
      scorer: "m",
      // deno-lint-ignore no-explicit-any
      scores: items.map((i: any) => score(i.id, value)),
    }, context);
    await run("brief", context);
  };
  const [item] = await listOf(context, read, feeds(1));
  await send(context, read, [item.id]);
  assertEquals(await problems(), []);
  // Each open step of the next round.
  await collectFrom(context, feeds(2));
  assertEquals(await problems(), none);
  await run("candidates", context);
  assertEquals(await problems(), none);
  await judge(5);
  assertEquals(await problems(), unsent);
  const ids = [read("brief").items[0].id];
  await model.methods.sent.execute({ ids }, context);
  assertEquals(await problems(), []);
  // The same call again changes nothing. A second brief has the rest.
  await model.methods.sent.execute({ ids }, context);
  assertEquals(await problems(), []);
  await run("brief", context);
  await model.methods.sent.execute({ ids }, context);
  assertEquals(await problems(), unsent);
  // An empty brief has to go out too.
  await collectFrom(context, feeds(3));
  await run("candidates", context);
  await judge(1);
  assertEquals(await problems(), unsent);
  await model.methods.sent.execute({ ids: [] }, context);
  assertEquals(await problems(), []);
  // Another brief at the same time is another brief.
  const { createdAt } = read("brief");
  await run("brief", context);
  store.set("brief", { ...read("brief"), createdAt });
  assertEquals(await problems(), unsent);
  await model.methods.sent.execute({ ids: [] }, context);
  assertEquals(await problems(), []);
  // A collect without an answer is a new round, also at the same time.
  await assertRejects(() => collectFrom(context, { l: 500, b: 500, t: 500 }));
  assertStringIncludes((await problems()).join(), none[0]);
});

Deno.test("a mark does not touch other items of the same site", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    l: rss(
      rssItem("OpenSSH 10.7 is out", "https://github.com/openssh/portable"),
      rssItem("NetHack is back again", "https://github.com/nethack/nethack"),
      rssItem("Other OpenSSH news", "https://x.example/ssh"),
    ),
  });
  await run("candidates", context);
  // deno-lint-ignore no-explicit-any
  const items = read("candidates").items as any[];
  const find = (word: string) => items.find((i) => i.title.includes(word));
  const ssh = find("10.7");
  const mark = (value: "useful" | "noise" | "clear", id = ssh.id) =>
    model.methods.mark.execute({ id, value }, context);
  await assertRejects(() => mark("useful"), Error, "No sent item");
  await send(context, read, [ssh.id]);
  await mark("useful");
  await mark("useful"); // the same mark twice counts once
  const effect = (item: { credits: string[] }) =>
    markEffect(item.credits, read("marks").marks);
  assertEquals(effect(ssh), 0.35);
  assertEquals(effect(find("NetHack")), 0);
  assertEquals(effect(find("Other")), 0.25);
  await mark("noise");
  assertEquals(effect(ssh), -0.35);
  await mark("clear");
  assertEquals(effect(ssh), 0);
});

Deno.test("projects in one GitLab group are separate", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    l: rss(
      rssItem("Alpha", "https://gitlab.com/team/group/alpha"),
      rssItem("Beta", "https://gitlab.com/team/group/beta/-/issues/4"),
    ),
  });
  await run("candidates", context);
  // deno-lint-ignore no-explicit-any
  assertEquals(read("candidates").items.map((i: any) => i.credits).sort(), [
    ["project:gitlab.com/team/group/alpha"],
    ["project:gitlab.com/team/group/beta"],
  ]);
});

Deno.test("many marks stop at a limit", () => {
  const marks = Array.from({ length: 30 }, (_, i) => ({
    id: `${i}`,
    value: "useful" as const,
    credits: ["topic:a", "feed:b"],
    markedAt: NOW.toISOString(),
  }));
  assertEquals(markEffect(["topic:a", "feed:b"], marks), 1.5);
  assertEquals(markEffect(["topic:c", "feed:d"], marks), 0);
  // The mean of the topics, not their sum.
  assertEquals(markEffect(["topic:a", "topic:c"], marks), 0.5);
});

Deno.test("sent refuses unknown IDs and keeps the first time", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    l: rss(rssItem("One", "https://x.example/1")),
  });
  await run("candidates", context);
  const [item] = read("candidates").items;
  const empty = () => model.methods.sent.execute({ ids: [] }, context);
  await assertRejects(empty, Error, "no brief");
  // A candidate that was in no brief was in no message.
  await assertRejects(
    () => model.methods.sent.execute({ ids: [item.id] }, context),
    Error,
    "nothing stored",
  );
  await assertRejects(
    () => model.methods.sent.execute({ ids: ["ffffffffffff"] }, context),
    Error,
    "nothing stored",
  );
  await send(context, read, [item.id]);
  const { sentAt } = read("sent").items[0];
  await new Promise((done) => setTimeout(done, 5));
  await model.methods.sent.execute({ ids: [item.id] }, context);
  assertEquals(read("sent").items.length, 1);
  assertEquals(read("sent").items[0].sentAt, sentAt);
  // A repeat is no new delivery, also when a newer brief waits.
  const { lastSentAt } = read("sent");
  assertEquals(lastSentAt, sentAt);
  await assertRejects(empty, Error, "The brief has items");
  await run("candidates", context);
  await run("brief", context);
  assert(read("brief").empty);
  await model.methods.sent.execute({ ids: [item.id] }, context);
  assertEquals(read("sent").lastSentAt, lastSentAt);
  // The empty brief counts one time.
  await empty();
  const second = read("sent").lastSentAt;
  assert(second > lastSentAt);
  await new Promise((done) => setTimeout(done, 5));
  await empty();
  assertEquals(read("sent").lastSentAt, second);
});

Deno.test("settings are checked", () => {
  const feed = { id: "a", name: "A", url: "https://a.example/f" };
  assert(Settings.safeParse({ feeds: [feed] }).success);
  assertFalse(Settings.safeParse({ feeds: [feed, feed] }).success);
  for (const url of ["file:///x", "http://a.example/f"]) {
    assertFalse(Settings.safeParse({ feeds: [{ ...feed, url }] }).success, url);
  }
  assertFalse(Settings.safeParse({ feeds: [] }).success);
});

Deno.test("an address with a credential is refused, and not repeated", () => {
  const base = "a.example/f";
  const bad = [
    `https://hunter2@${base}`,
    `https://me:hunter2@${base}`,
    `https://:hunter2@${base}`,
    ...[
      "token",
      "feed_token",
      "accessToken",
      "key",
      "api_key",
      "APIKEY",
      "auth",
      "authorization",
      "client-secret",
      "password",
      "passwd",
      "pass",
      "pwd",
      "X-Amz-Credential",
      "X-Amz-Signature",
      "sig",
      "jwt",
      "to%6ben",
      "keys",
    ].map((name) => `https://${base}?page=1&${name}=hunter2`),
  ];
  for (const url of bad) {
    const { error } = Settings.safeParse({
      feeds: [{ id: "a", name: "A", url }],
    });
    assert(error, url);
    assertStringIncludes(error.message, "only public feeds");
    assertFalse(error.message.includes("hunter2"), url);
    assertFalse(error.message.includes(base), url);
  }
  // Ordinary names that only begin like one, and a path, which nobody can judge.
  for (
    const rest of [
      "?keyword=a&author=b&design=c&page=2",
      "/token/x",
      "#token=1",
    ]
  ) assertFalse(hasCredential(`https://${base}${rest}`), rest);
  const broken = Settings.safeParse({
    feeds: [{ id: "a", name: "A", url: "hunter2?token=1" }],
  });
  assertFalse(broken.error!.message.includes("hunter2"));
});

Deno.test("a link without a page of its own does not take over a key", async () => {
  await withServer((q, r) => {
    const [path, query] = q.url!.split("?");
    if (path === "/feed") {
      return r.writeHead(302, { location: "/real?sig=hunter2" }).end();
    }
    if (path === "/moved") {
      return r.writeHead(302, { location: `/real?${query}` }).end();
    }
    if (path === "/empty") {
      return r.writeHead(302, { location: "/real?" }).end();
    }
    r.end(rss(rssItem("One", "#one"), rssItem("Two", "?p=2")));
  }, async (base, net) => {
    const links = async (address: string) => {
      const { context, read } = memory({
        feeds: [{ id: "a", name: "A", url: `${base}${address}` }],
      });
      await collect(context, net);
      // deno-lint-ignore no-explicit-any
      return read("feed-a").entries.map((e: any) => e.link).sort();
    };
    const two = `${base}/real?p=2`;
    const one = `${base}/real#one`;
    assertEquals(await links("/real"), [one, two]);
    assertEquals(await links("/empty"), [one, two]);
    // The page of "#one" is not known without the query, and that can be a key.
    for (
      const feed of ["/feed", "/real?session=x", "/moved?a=1", "/real?ref=x"]
    ) {
      assertEquals(await links(feed), [two], feed);
    }
  });
  const from = (xml: string) => {
    const { entries, skipped } = parseFeed(
      bytes(xml),
      "text/xml",
      "https://a.example/f?session=hunter2",
      LIMITS,
      NOW,
    );
    return [entries[0]?.link ?? "none", skipped];
  };
  const entry = (attributes: string, link: string) =>
    `<feed ${attributes}><entry><title>a</title>${link}</entry></feed>`;
  const part = '<link href="#one"/>';
  assertEquals(from(entry("", part)), ["none", 1]);
  assertEquals(from(entry('xml:base="#x"', part)), ["none", 1]);
  // The entry's own query is no query of the feed.
  const own = "https://b.example/s?the-query-of-the-feed";
  assertEquals(from(entry("", `<link href="${own}"/>`)), [own, 0]);
  // A base of the feed's own, or a second link, gives a page.
  assertEquals(from(entry('xml:base="/p"', part)), [
    "https://a.example/p#one",
    0,
  ]);
  assertEquals(
    from(entry("", `${part}<link href="https://b.example/2"/>`)),
    ["https://b.example/2", 0],
  );
});

Deno.test("two candidates never have the same ID", async () => {
  const { context, store, read } = memory(SETTINGS);
  const [item] = await listOf(context, read, {
    t: atom(release("o/tool", "v1.0.0")),
  });
  assert(/^[0-9a-f]{32}$/.test(item.id), item.id);
  const feed = read("feed-tool");
  store.set("feed-tool", {
    ...feed,
    entries: [...feed.entries, ...feed.entries],
  });
  await run("candidates", context);
  const { items, dropped } = read("candidates");
  assertEquals([items.length, dropped.sameId], [1, 1]);
});

Deno.test("each list says if something was cut", async () => {
  const { context, read } = memory(SETTINGS);
  const page = "https://x.example/1";
  const [item] = await listOf(context, read, {
    b: rss(rssItem("New", page), rssItem("The same page again", page)),
  });
  const feed = read("feed-blog");
  assertEquals([feed.entries.length, feed.repeated], [1, 1]);
  assertFalse(feed.truncated);
  assertFalse(read("candidates").truncated);
  await send(context, read, [item.id]);
  assertEquals([read("brief").truncated, read("brief").omitted], [false, 0]);
  const entry = (count: number) =>
    parse(rss(
      rssItem("New", page).replace(
        "</item>",
        "<category>c</category>".repeat(count) + "</item>",
      ),
    ));
  assertFalse(entry(10).truncated);
  const many = entry(11);
  assertEquals([many.entries[0].categories.length, many.truncated], [10, true]);
});

Deno.test("a second version of a project counts as left out", async () => {
  const { context, read } = memory(SETTINGS);
  const list = await listOf(context, read, {
    t: atom(
      release("example/tool", "v2.0.0"),
      release("example/tool", "v1.0.0"),
    ),
  });
  assertEquals(list.length, 2);
  await model.methods.score.execute({
    listId: read("candidates").listId,
    scorer: "m",
    scores: list.map((i: { id: string }) => score(i.id, 5)),
  }, context);
  await run("brief", context);
  const { items, omitted, truncated } = read("brief");
  assertEquals([items.length, omitted, truncated], [1, 1, true]);
});

Deno.test("text that was cut says so, also when little is left", () => {
  assertEquals(cleanText("a" + " ".repeat(9000) + "b", 10), "a...");
  assertEquals(cleanHtml(`Fix ${"<b>".repeat(40_000)} more`, 99), "Fix...");
  assertEquals(cleanHtml(`Fix ${"<b>".repeat(30_000)} more`, 99), "Fix more");
  // Nothing readable before the cut: there can be more, and it says so.
  assertEquals(cleanText("\u200b".repeat(9000), 10), "...");
  assertEquals(cleanText("\u200b".repeat(9), 10), "");
  const spaces = " ".repeat(20_000);
  const item = (second: string) =>
    parse(rss(
      rssItem(
        `${spaces}Important update`,
        "https://a.example/1",
        undefined,
        `${spaces}first`,
      ).replace(
        "</item>",
        `<category>${spaces}c</category>${second}</item>`,
      ),
    )).entries[0];
  const { title, text, categories } = item("");
  assertEquals([title, text, categories], ["...", "...", ["..."]]);
  const more = "<content:encoded>Second</content:encoded>";
  assertEquals(item(more).text, "Second");
  assertEquals(item("<content:encoded> </content:encoded>").text, "...");
  assertEquals(item("<content:encoded>\u2605</content:encoded>").text, "...");
});

Deno.test("a merged story takes the first text that has a word", async () => {
  const long = `${" ".repeat(20_000)}Important update`;
  for (
    const [one, two, want] of [
      [long, "Security update available", "Security update available"],
      ["", "Security update available", "Security update available"],
      ["First", "Second", "First"],
      [long, "", "..."],
    ]
  ) {
    const { context, read } = memory({
      feeds: ["one", "two"].map((id) => ({
        id,
        name: id,
        url: `https://${id}.example/feed`,
      })),
    });
    const page = "https://x.example/1";
    const [item] = await listOf(context, read, {
      one: rss(rssItem("A", page, undefined, one)),
      two: rss(rssItem("B", page, undefined, two)),
    });
    assertEquals([item.feeds, item.text], [["one", "two"], want]);
  }
});

Deno.test("a reason or a scorer without visible text is refused", () => {
  const id = "0123456789abcdef0123456789abcdef";
  const { shape } = model.methods.score.arguments;
  for (const text of ["\u200b", "\u200b\u2060 \u00ad", "\u2800"]) {
    assertFalse(Score.safeParse(score(id, 4, { reason: text })).success);
    assertFalse(shape.scorer.safeParse(text).success);
  }
  assert(Score.safeParse(score(id, 4, { reason: "\u200bNew" })).success);
  assert(shape.scorer.safeParse("model").success);
});

Deno.test("a cancelled fetch is no timeout", async () => {
  // Cancelled before the DNS answer, after it, and while the server is slow.
  for (const [dns, stopAfter] of [[9000, 30], [60, 30], [0, 100]]) {
    await withServer(() => {}, async (base, net) => {
      const stop = new AbortController();
      const timers = [setTimeout(() => stop.abort(), stopAfter)];
      const slow: NetDeps = {
        ...net,
        resolve: (host) =>
          new Promise((done) => {
            timers.push(setTimeout(() => done(net.resolve(host)), dns));
          }),
      };
      const options = { ...OPTIONS, signal: stop.signal };
      assertEquals(await code(fetchFeed(base, options, slow)), "cancelled");
      timers.forEach(clearTimeout);
    });
  }
});
