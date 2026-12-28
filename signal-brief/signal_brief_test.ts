import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  FetchError,
  fetchFeed,
  isPublicAddress,
  type NetDeps,
  parseWebUrl,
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
  compareVersions,
  isPrerelease,
  linkKey,
  markEffect,
  MAX_MESSAGE,
  Settings,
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
  run: (base: string, net: NetDeps, port: number) => Promise<void>,
) {
  const server = http.createServer(handler);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  const net: NetDeps = {
    resolve: (host) =>
      Promise.resolve(
        host === "private.example.com" ? ["10.0.0.7"] : ["127.0.0.1"],
      ),
    allow: (address) => address === "127.0.0.1" || isPublicAddress(address),
  };
  try {
    await run(`http://feeds.example.com:${port}`, net, port);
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
    ]
  ) assertEquals(parseWebUrl(url), null, url);
  assert(parseWebUrl("https://example.com/feed"));
});

Deno.test("the default network refuses this computer, by address and by name", async () => {
  await withServer((_q, r) => r.end(rss()), async (_base, _net, port) => {
    for (const host of ["127.0.0.1", "[::1]", "localhost", "2130706433"]) {
      assertEquals(
        await code(fetchFeed(`http://${host}:${port}/`, OPTIONS)),
        "private_address",
        host,
      );
    }
  });
});

Deno.test("a redirect to a private address is refused and never contacted", async () => {
  const hits: string[] = [];
  await withServer((q, r) => {
    hits.push(q.url ?? "");
    const target = q.url === "/ip"
      ? "http://10.0.0.7/secret"
      : q.url === "/name"
      ? "http://private.example.com/secret"
      : q.url === "/metadata"
      ? "http://169.254.169.254/latest"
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
    else r.writeHead(302, { location: "/loop" }).end();
  }, async (base, net) => {
    const answer = await fetchFeed(base + "/start", OPTIONS, net);
    assert(!answer.notModified);
    assertEquals(new TextDecoder().decode(answer.body), "done");
    assertEquals(
      await code(fetchFeed(base + "/loop", OPTIONS, net)),
      "too_many_redirects",
    );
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

Deno.test("a DNS answer after the time limit does no harm", async () => {
  await withServer((_q, r) => r.end(rss()), async (base, net) => {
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
  });
});

Deno.test("an ETag with a Swamp expression is not kept", () => {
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
    ["2026-12-27T12:25:25.123+05:30", "2026-12-27T06:55:25.000Z"],
    ["2026-12-27T12:25:25", "2026-12-27T12:25:25.000Z"],
    ["2026-12-27", "2026-12-27T00:00:00.000Z"],
    ["2026-02-30", null],
    ["Mon, 28 Dec 2026 10:00:00 XYZ", null],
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
  const bad = parse(rss(
    rssItem("a", "javascript:alert(1)"),
    rssItem("b", "http://192.168.1.1/x"),
    rssItem("c", "http://nas.local/x"),
    rssItem("d", "https://ok.example/x"),
  ));
  assertEquals([bad.entries.length, bad.skipped], [1, 3]);
});

Deno.test("the time for hostile markup grows with its size, not faster", () => {
  const parts = ["<a ", "<!--", "&lt;script", " ", "<![CDATA[", "<b x='", "&#"];
  const measure = (part: string) => {
    const start = performance.now();
    const xml = rss(
      `<item><title>x</title><link>https://a.example/</link><description>${part}</description></item>`,
    );
    try {
      parse(xml);
    } catch (error) {
      assert(error instanceof ParseError);
    }
    cleanHtml(part, 400);
    return performance.now() - start;
  };
  for (const part of parts) {
    measure(part.repeat(1000)); // warm up
    const small = measure(part.repeat(100_000));
    const large = measure(part.repeat(400_000));
    // Four times the size: 4 times the time, or 16 times if quadratic.
    assert(large < small * 10 + 100, `${part}: ${small} ms, ${large} ms`);
  }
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
    "Hithere",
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
  assertEquals(
    cleanLink("https://b.example/p?utm_source=x&id=1&ref=y#part", base),
    "https://b.example/p?id=1",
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
      "nightly-2026-12-01",
      "3.0.0-canary.4",
    ]
  ) assert(isPrerelease(v), v);
  for (
    const v of ["v2.1.358", "b5234", "1.0.0", "v1.0-arch", "prerelude-1.0"]
  ) {
    assertFalse(isPrerelease(v), v);
  }
  assertEquals(compareVersions("v2.1.9", "v2.1.10"), -1);
  assertEquals(compareVersions("rust-v0.18.0", "0.18"), 0);
  assertEquals(compareVersions("spring", "v1.0"), null);
});

Deno.test("words match whole words in any case", () => {
  const test = wordTest(["Oracle", "tool wars", "C++"]);
  assert(test("New ORACLE database"));
  assert(test("The tool  wars go on"));
  assert(test("Modern C++, again"));
  assertFalse(test("Oracles and coracles"));
});

const FEEDS = [
  { id: "links", name: "Links", kind: "links", url: "http://l.example/f" },
  { id: "blog", name: "Blog", url: "http://b.example/f" },
  {
    id: "tool",
    name: "Tool",
    kind: "releases",
    url: "http://t.example/f",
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
    // Stored records keep the plain address, as with a real server.
    const plain: Context = {
      ...context,
      globalArgs: { ...settings, feeds: local },
      readResource: async (name) => {
        const data = await context.readResource(name);
        return data && typeof data.url === "string"
          ? { ...data, url: data.url.replace(".example/", `.example:${port}/`) }
          : data;
      },
      writeResource: (spec, name, data) =>
        context.writeResource(
          spec,
          name,
          typeof data.url === "string"
            ? { ...data, url: data.url.replace(`:${port}/`, "/") }
            : data,
        ),
    };
    await collect(plain, net);
  });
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
      rssItem("A long story about one thing", "https://blog.example/story"),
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
  assertEquals(read("candidates").dropped.sent, 4);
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
  // deno-lint-ignore no-explicit-any
  assertEquals(health.feeds.map((f: any) => f.ok), [false, false, true]);

  const lastGood = read("collection").lastGoodAt;
  await assertRejects(
    () => collectFrom(context, { l: 500, b: 500, t: 500 }),
    Error,
    "No feed answered",
  );
  assertEquals(read("collection").lastGoodAt, lastGood);
  assertEquals(read("feed-links").failures, 2);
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
    ["v2.0"],
  );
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
    { scorer: "m", scores: [score(a.id), score(b.id)] },
    context,
  );
  await run("brief", context);
  assertEquals(read("brief").items.length, 2);
  await model.methods.sent.execute({ ids: [a.id] }, context);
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
    scorer: "m",
    scores: [score(a.id, 1, { action: "ignore" })],
  }, context);
  await assertRejects(() => run("brief", context), Error, "1 candidates have");
  await model.methods.score.execute(
    { scorer: "m", scores: [score(b.id, 1)] },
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
    model.methods.score.execute({ scorer: "m", scores }, context);
  await assertRejects(
    () => give(score(a.id), score("000000000000")),
    Error,
    "Unknown candidate IDs, nothing stored: 000000000000",
  );
  await assertRejects(() => give(score(a.id), score(a.id)), Error, "twice");
  assertEquals(read("scores"), undefined);
  const format = model.methods.score.arguments;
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
      format.safeParse({ scorer: "m", scores: [score(a.id, 4, wrong)] })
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
    scorer: "m",
    // deno-lint-ignore no-explicit-any
    scores: read("candidates").items.map((i: any) =>
      score(i.id, 5, { reason: `${evil} ${"why ".repeat(100)}` })
    ),
  }, context);
  await run("brief", context);
  const { markdown, items, omitted } = read("brief");
  assert(markdown.length <= MAX_MESSAGE, `${markdown.length}`);
  assertEquals(items.length + omitted, 5);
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
    scorer: "m",
    scores: [
      score(read("candidates").items[0].id, 5, {
        reason: "See DISCORD.COM/invite/abc or discord.gg./abc",
      }),
    ],
  }, context);
  await run("brief", context);
  const { markdown } = read("brief");
  assertFalse(/discord\.(?:gg|com)\.?\//i.test(markdown), markdown);
  assert(markdown.includes("discord.gg\u200b/abc and/or read"), markdown);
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
  await model.methods.sent.execute({ ids: [ssh.id] }, context);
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
});

Deno.test("sent refuses unknown IDs and keeps the first time", async () => {
  const { context, read } = memory(SETTINGS);
  await collectFrom(context, {
    l: rss(rssItem("One", "https://x.example/1")),
  });
  await run("candidates", context);
  const [item] = read("candidates").items;
  await assertRejects(
    () => model.methods.sent.execute({ ids: ["ffffffffffff"] }, context),
    Error,
    "nothing stored",
  );
  await model.methods.sent.execute({ ids: [item.id] }, context);
  const { sentAt } = read("sent").items[0];
  await new Promise((done) => setTimeout(done, 5));
  await model.methods.sent.execute({ ids: [item.id] }, context);
  assertEquals(read("sent").items.length, 1);
  assertEquals(read("sent").items[0].sentAt, sentAt);
});

Deno.test("settings are checked", () => {
  const feed = { id: "a", name: "A", url: "https://a.example/f" };
  assert(Settings.safeParse({ feeds: [feed] }).success);
  assertFalse(Settings.safeParse({ feeds: [feed, feed] }).success);
  assertFalse(
    Settings.safeParse({ feeds: [{ ...feed, url: "file:///x" }] }).success,
  );
  assertFalse(Settings.safeParse({ feeds: [] }).success);
});
