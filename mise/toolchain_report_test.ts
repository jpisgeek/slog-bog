import {
  assert,
  assertEquals,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { z } from "npm:zod@4";
import {
  buildToolchain,
  cell,
  ERROR_CODES,
  normalizePath,
  OptionsSchema,
  OutputSchema,
  parseOptions,
  renderToolchain,
  report,
  shapePath,
  type StoredRecord,
  type ToolchainContext,
} from "./toolchain_report.ts";
import { model } from "./mise.ts";

const RUN = {
  modelType: "@jpisgeek/mise",
  modelName: "fleet",
  methodName: "discover",
  executionStatus: "succeeded",
  generatedAt: "2026-12-13T00:00:00.000Z",
};

function node(name: string, extra: Record<string, unknown> = {}) {
  return {
    name,
    measured: true,
    degraded: false,
    failedSubcommands: [],
    droppedEntries: 0,
    failureKind: null,
    transport: "local",
    error: null,
    errorDetail: null,
    miseVersion: "2026.12.0",
    dir: "/home/demo/project",
    configCount: 1,
    toolCount: 2,
    drift: [],
    ...extra,
  };
}

function tool(
  nodeName: string,
  name: string,
  resolved: string,
  extra: Record<string, unknown> = {},
) {
  return {
    node: nodeName,
    stale: false,
    tool: name,
    requestedVersion: resolved.split(".")[0],
    resolvedVersion: resolved,
    installPath: `/Users/demo/.local/share/mise/installs/${name}/${resolved}`,
    sourceType: "mise.toml",
    sourcePath: "/home/demo/project/mise.toml",
    installed: true,
    active: true,
    outdated: false,
    latestVersion: resolved,
    drift: [],
    ...extra,
  };
}

let seq = 0;
function rec(
  specName: string,
  content: unknown,
  tags?: Record<string, string>,
): StoredRecord {
  seq++;
  return {
    specName,
    tags,
    dataName: `${specName}-${seq}`,
    version: 1,
    createdAt: `2026-12-12T23:00:${String(seq % 60).padStart(2, "0")}.000Z`,
    content,
  };
}

const SUMMARY = {
  nodes: 3,
  nodesMeasured: 2,
  nodesUnmeasured: 1,
  nodesDegraded: 0,
  tools: 4,
  notinstalled: 1,
  notactive: 0,
  configsNotInEffect: null,
  outdated: null,
  expected: null,
  sweptAt: "2026-12-12T23:00:00.000Z",
};

function fleet(): StoredRecord[] {
  return [
    rec("node", node("alpha")),
    rec("node", node("beta")),
    rec(
      "node",
      node("gamma", {
        measured: false,
        failureKind: "notfound",
        error: "mise-not-found",
        errorDetail: "secret-ish host text",
        configCount: null,
        toolCount: null,
        miseVersion: null,
        drift: ["unmeasured"],
      }),
    ),
    rec("tool", tool("alpha", "node", "22.23.2")),
    rec(
      "tool",
      tool("beta", "node", "20.11.0", {
        outdated: true,
        latestVersion: "22.23.2",
        drift: ["outdated"],
      }),
    ),
    rec("tool", tool("alpha", "python", "3.12.14")),
    rec(
      "tool",
      tool("beta", "python", "3.12.14", {
        installed: false,
        active: false,
        outdated: null,
        drift: ["notinstalled"],
      }),
    ),
    rec(
      "tool",
      tool("gamma", "go", "1.22.0", { stale: true, drift: ["outdated"] }),
    ),
    rec("config", {
      node: "alpha",
      stale: false,
      degraded: false,
      path: "/home/demo/project/mise.toml",
      trusted: true,
      toolsDeclared: ["node", "python", "go"],
      toolsInEffect: ["node", "python"],
      toolsNotInEffect: ["go"],
    }),
    rec("summary", SUMMARY),
  ];
}

const DEFAULTS = parseOptions({}).options;

Deno.test("output parses against the published output schema", () => {
  const out = buildToolchain(fleet(), DEFAULTS, RUN);
  OutputSchema.parse(out);
  assertEquals(out.schema, "@jpisgeek/mise/toolchain");
  assertEquals(out.schemaVersion, 1);
});

Deno.test("every host and tool field is carried, with record metadata", () => {
  const out = buildToolchain(fleet(), DEFAULTS, RUN);
  assertEquals(out.hosts.map((h) => h.name), ["alpha", "beta", "gamma"]);
  const gamma = out.hosts.find((h) => h.name === "gamma")!;
  assertEquals(gamma.failureKind, "notfound");
  assertEquals(gamma.toolCount, null, "unmeasured stays null, never zero");
  assert(gamma.record.dataName.startsWith("node-"));
  assertEquals(gamma.record.version, 1);
  const keys = Object.keys(out.tools[0]).sort();
  assertEquals(keys, [
    "active",
    "drift",
    "installPath",
    "installed",
    "latestVersion",
    "node",
    "outdated",
    "record",
    "requestedVersion",
    "resolvedVersion",
    "sourcePath",
    "sourceType",
    "stale",
    "superseded",
    "tool",
  ]);
});

Deno.test("matrix marks skew only across fresh rows", () => {
  const out = buildToolchain(fleet(), DEFAULTS, RUN);
  const nodeRow = out.matrix.find((m) => m.tool === "node")!;
  assertEquals(nodeRow.skew, true);
  assertEquals(nodeRow.resolvedVersions, ["20.11.0", "22.23.2"]);
  assertEquals(nodeRow.hostsOutdated, 1);
  const py = out.matrix.find((m) => m.tool === "python")!;
  assertEquals(py.skew, false);
  assertEquals(py.hostsOutdatedUnknown, 1);
  const go = out.matrix.find((m) => m.tool === "go")!;
  assertEquals(go.resolvedVersions, [], "a stale row is not a reading");
  assertEquals(go.hosts[0].stale, true);
});

Deno.test("drift worklist orders by severity, stale last within a class", () => {
  const out = buildToolchain(fleet(), DEFAULTS, RUN);
  assertEquals(
    out.drift.map((d) => [d.worst, d.node, d.tool, d.stale]),
    [
      ["unmeasured", "gamma", null, false],
      ["notinstalled", "beta", "python", false],
      ["notineffect", "alpha", "go", false],
      ["outdated", "beta", "node", false],
      ["outdated", "gamma", "go", true],
    ],
  );
});

Deno.test("completeness and warnings never present unknowns as clean", () => {
  const out = buildToolchain(fleet(), DEFAULTS, RUN);
  assertEquals(out.completeness.complete, false);
  assertEquals(out.completeness.hostsUnmeasured, 1);
  assertEquals(out.completeness.staleRows, 1);
  assert(out.warnings.some((w) => w.includes("unknown, not zero")));
  assert(out.warnings.some((w) => w.includes("stale")));
  assertEquals(out.summary?.outdated, null);
});

Deno.test("a clean fleet is complete with no warnings", () => {
  const out = buildToolchain(
    [
      rec("node", node("alpha", { toolCount: 1, configCount: 0 })),
      rec("tool", tool("alpha", "node", "22.23.2")),
      rec("summary", { ...SUMMARY, nodes: 1, nodesUnmeasured: 0 }),
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.completeness.missingRows, 0);
  assertEquals(out.completeness.complete, true);
  assertEquals(out.warnings, []);
});

Deno.test("paths default to home-relative; full and omit are honored", () => {
  assertEquals(
    shapePath("/Users/demo/.local/x", "home"),
    "~/.local/x",
  );
  assertEquals(shapePath("/home/demo", "home"), "~");
  assertEquals(shapePath("/root/.cache", "home"), "~/.cache");
  assertEquals(shapePath("C:\\Users\\demo\\x", "home"), "~\\x");
  assertEquals(shapePath("/srv/project", "home"), "/srv/project");
  assertEquals(shapePath("/Users/demo/x", "full"), "/Users/demo/x");
  assertEquals(shapePath("/Users/demo/x", "omit"), null);
  assertEquals(
    shapePath("https://github.com/example/tool", "home"),
    "https://github.com/example/tool",
    "a URL is not a file path",
  );
  const out = buildToolchain(fleet(), DEFAULTS, RUN);
  const json = JSON.stringify(out);
  assert(!json.includes("/Users/demo"), "no account name by default");
  assert(!json.includes("/home/demo"), "no account name by default");
  const omit = buildToolchain(
    fleet(),
    parseOptions({ "mise.report.paths": "omit" }).options,
    RUN,
  );
  assertEquals(omit.hosts[0].dir, null);
  assertEquals(omit.tools[0].installPath, null);
});

Deno.test("errorDetail is hidden unless asked for", () => {
  const hidden = buildToolchain(fleet(), DEFAULTS, RUN);
  assert(!JSON.stringify(hidden).includes("secret-ish"));
  const shown = buildToolchain(
    fleet(),
    parseOptions({ "mise.report.errorDetail": "show" }).options,
    RUN,
  );
  assertEquals(
    shown.hosts.find((h) => h.name === "gamma")!.errorDetail,
    "secret-ish host text",
  );
});

Deno.test("stale=exclude drops retained rows from tables, matrix and worklist", () => {
  const out = buildToolchain(
    fleet(),
    parseOptions({ "mise.report.stale": "exclude" }).options,
    RUN,
  );
  assertEquals(out.tools.some((t) => t.stale), false);
  assertEquals(out.matrix.some((m) => m.tool === "go"), false);
  assertEquals(out.completeness.staleRows, 1, "still counted");
});

Deno.test("bad option values warn and fall back; they never throw", () => {
  const { options, warnings } = parseOptions({
    "mise.report.paths": "everything",
    "mise.report.maxRows": "-3",
    "mise.report.sections": "hosts,bogus",
    "mise.report.colour|x": "red",
    "unrelated": "kept out",
  });
  assertEquals(options.paths, "home");
  assertEquals(options.maxRows, 200);
  assertEquals(options.sections, "hosts,matrix,drift,configs,stale");
  assertEquals(warnings.length, 4);
  assert(warnings.every((w) => !w.includes("|")), "tag text is sanitized");
  const ok = parseOptions({
    "mise.report.maxRows": "5",
    "mise.report.sections": " drift , hosts ",
  });
  assertEquals(ok.options.maxRows, 5);
  assertEquals(ok.options.sections, "drift,hosts");
  assertEquals(ok.warnings, []);
});

Deno.test("invalid records are listed by name, never quoted", () => {
  const out = buildToolchain(
    [...fleet(), rec("tool", { nonsense: "token=hunter2" })],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.invalidRecords.length, 1);
  assert(!JSON.stringify(out).includes("hunter2"));
  assert(!renderToolchain(out).includes("hunter2"));
});

Deno.test("another model type gives an inapplicable report, not an error", () => {
  const out = buildToolchain([], DEFAULTS, { ...RUN, modelType: "other/x" });
  assertEquals(out.applicable, false);
  OutputSchema.parse(out);
  assertStringIncludes(renderToolchain(out), "another type");
});

Deno.test("markdown has every section, caps rows, escapes cells", () => {
  const out = buildToolchain(
    fleet(),
    parseOptions({ "mise.report.maxRows": "1" }).options,
    RUN,
  );
  const md = renderToolchain(out);
  for (
    const h of [
      "## Sweep",
      "## Hosts",
      "## Version matrix",
      "## Drift worklist",
      "## Configs",
      "## Stale rows",
    ]
  ) assertStringIncludes(md, h);
  assertStringIncludes(md, "more row(s) in the JSON output");
  assertEquals(out.hosts.length, 3, "JSON is never truncated");
  assertEquals(cell("a|b\nc<d`"), "a\\|b c&lt;d\\`");
  assertEquals(cell(null), "—");
  const only = renderToolchain(
    buildToolchain(
      fleet(),
      parseOptions({ "mise.report.sections": "drift" }).options,
      RUN,
    ),
  );
  assert(!only.includes("## Hosts"));
  assertStringIncludes(only, "## Drift worklist");
});

Deno.test("execute reads stored records through the data repository", async () => {
  const records = fleet();
  const enc = new TextEncoder();
  const store = new Map(
    records.map((r) => [r.dataName, enc.encode(JSON.stringify(r.content))]),
  );
  const calls: Array<[string, number | undefined]> = [];
  const ctx: ToolchainContext = {
    modelType: { toString: () => "@jpisgeek/mise" },
    modelId: "id-1",
    definition: { name: "fleet", tags: { "mise.report.maxRows": "50" } },
    methodName: "discover",
    executionStatus: "succeeded",
    dataRepository: {
      findAllForModel: () =>
        Promise.resolve<
          Awaited<
            ReturnType<ToolchainContext["dataRepository"]["findAllForModel"]>
          >
        >([
          ...records.map((r) => ({
            name: r.dataName,
            version: r.version,
            createdAt: new Date(r.createdAt!),
            lifecycle: "active",
            tags: { type: "resource", specName: r.specName },
          })),
          {
            name: "report-x",
            version: 1,
            tags: { type: "report" },
          },
          {
            name: "gone",
            version: 2,
            lifecycle: "deleted",
            tags: { type: "resource", specName: "tool" },
          },
        ]),
      getContent: (_t, _id, name, version) => {
        calls.push([name, version]);
        return Promise.resolve(store.get(name) ?? null);
      },
    },
  };
  const result = await report.execute(ctx);
  OutputSchema.parse(result.json);
  assertEquals(
    calls.length,
    records.length,
    "reports and deleted rows skipped",
  );
  assert(calls.every(([, v]) => v === 1), "reads the listed version");
  assertEquals(result.json.options.maxRows, 50);
  assertEquals(result.json.hosts.length, 3);
  assertStringIncludes(result.markdown, "# mise toolchain");
});

Deno.test("the model lists the report as a type default and versions agree", async () => {
  assertEquals(
    (model as unknown as { reports: string[] }).reports,
    [report.name],
  );
  const manifest = await Deno.readTextFile(
    new URL("./manifest.yaml", import.meta.url),
  );
  assertStringIncludes(manifest, "- toolchain_report.ts");
  assertStringIncludes(manifest, `version: ${model.version}`);
});

Deno.test("option and output schemas convert to JSON Schema for the README", () => {
  for (const schema of [OptionsSchema, OutputSchema]) {
    const json = z.toJSONSchema(schema, { io: "input" });
    assertEquals((json as { type?: string }).type, "object");
  }
});

Deno.test("config drift appears in the worklist with its config path", () => {
  const out = buildToolchain(fleet(), DEFAULTS, RUN);
  const item = out.drift.find((d) => d.worst === "notineffect")!;
  assertEquals(item.tool, "go");
  assertEquals(item.config, "~/project/mise.toml");
});

Deno.test("config and invalid record names keep only their digest unless paths=full", () => {
  const digest = "ab".repeat(32);
  const name = `config-alpha--home-demo-project-mise-toml-${digest}`;
  const records = [
    rec("node", node("alpha")),
    {
      ...rec("config", {
        node: "alpha",
        stale: false,
        degraded: false,
        path: "/home/demo/project/mise.toml",
        trusted: true,
        toolsDeclared: [],
        toolsInEffect: [],
        toolsNotInEffect: [],
      }),
      dataName: name,
    },
    { ...rec("tool", { bad: true }), dataName: "tool-/home/demo/x" },
  ];
  for (const paths of ["home", "omit"]) {
    const out = buildToolchain(
      records,
      parseOptions({ "mise.report.paths": paths }).options,
      RUN,
    );
    const json = JSON.stringify(out) + renderToolchain(out);
    assert(!json.includes("home-demo"), `no path slug with paths=${paths}`);
    assert(!json.includes("/home/demo"), `no path with paths=${paths}`);
    assertEquals(out.configs[0].record.dataName, `config-…-${digest}`);
    assertEquals(out.invalidRecords[0].dataName, "<withheld>");
  }
  const full = buildToolchain(
    records,
    parseOptions({ "mise.report.paths": "full" }).options,
    RUN,
  );
  assertEquals(full.configs[0].record.dataName, name);
});

Deno.test("a row the host's latest sweep did not rewrite is superseded and treated as stale", () => {
  const records = [
    rec("node", node("alpha"), { sweptAt: "2026-12-13T02:00:00.000Z" }),
    rec("tool", tool("alpha", "node", "22.23.2"), {
      sweptAt: "2026-12-13T02:00:00.000Z",
    }),
    rec("tool", tool("alpha", "ruby", "3.3.0", { drift: ["outdated"] }), {
      sweptAt: "2026-12-13T01:00:00.000Z",
    }),
  ];
  const out = buildToolchain(records, DEFAULTS, RUN);
  const ruby = out.tools.find((t) => t.tool === "ruby")!;
  assertEquals([ruby.stale, ruby.superseded], [false, true]);
  assertEquals(out.tools.find((t) => t.tool === "node")!.superseded, false);
  assertEquals(out.matrix.find((m) => m.tool === "ruby")!.resolvedVersions, []);
  assertEquals(out.drift.find((d) => d.tool === "ruby")!.stale, true);
  assertEquals(out.completeness.staleRows, 1);
  assertEquals(out.completeness.complete, false);
  const excluded = buildToolchain(
    records,
    parseOptions({ "mise.report.stale": "exclude" }).options,
    RUN,
  );
  assertEquals(excluded.tools.map((t) => t.tool), ["node"]);
  // Without sweep tags (older records) nothing is marked superseded.
  const legacy = buildToolchain(
    records.map((r) => ({ ...r, tags: undefined })),
    DEFAULTS,
    RUN,
  );
  assertEquals(legacy.tools.some((t) => t.superseded), false);
});

Deno.test("records left unread make the output incomplete and say so", () => {
  const out = buildToolchain(
    [
      rec("node", node("alpha")),
      rec("summary", { ...SUMMARY, nodes: 1, nodesUnmeasured: 0 }),
    ],
    DEFAULTS,
    { ...RUN, recordsStored: 30000 },
  );
  assertEquals(out.completeness.truncated, true);
  assertEquals(out.completeness.recordsStored, 30000);
  assertEquals(out.completeness.complete, false);
  assert(out.warnings.some((w) => w.includes("incomplete")));
});

Deno.test("inherited property names are unknown options", () => {
  const { warnings } = parseOptions({
    "mise.report.constructor": "x",
    "mise.report.toString": "y",
    "mise.report.__proto__": "z",
  });
  assertEquals(warnings.length, 3);
});

Deno.test("non-integer counts make a record invalid", () => {
  const out = buildToolchain(
    [rec("node", node("alpha", { toolCount: 1.5 }))],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.hosts, []);
  assertEquals(out.invalidRecords.length, 1);
  OutputSchema.parse(out);
});

Deno.test("host names are escaped in matrix headers; link syntax is inert", () => {
  const out = buildToolchain(
    [
      rec("node", node("east|west")),
      rec("tool", tool("east|west", "node", "22.0.0")),
      rec("node", node("[x](https://example.com)")),
    ],
    DEFAULTS,
    RUN,
  );
  const md = renderToolchain(out);
  const header = md.split("\n").find((l) => l.startsWith("| tool | skew"))!;
  assertEquals(header.split(" | ").length, 5, "one column per host");
  assertStringIncludes(header, "east\\|west");
  assertStringIncludes(md, "\\[x\\](https://example.com)");
  assertEquals(md.includes("[x](https"), false);
});

Deno.test("rows a host counts but that are not stored make the output incomplete", () => {
  const out = buildToolchain(
    [
      rec("node", node("alpha", { toolCount: 2, configCount: 1 })),
      rec("tool", tool("alpha", "node", "22.23.2")),
      rec("summary", { ...SUMMARY, nodes: 1, nodesUnmeasured: 0 }),
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.completeness.missingRows, 2);
  assertEquals(out.completeness.complete, false);
  assert(out.warnings.some((w) => w.includes("not stored as current rows")));
  const excluded = buildToolchain(
    [
      rec("node", node("alpha", { toolCount: 1, configCount: 0 })),
      rec("tool", tool("alpha", "node", "22.23.2")),
      rec("tool", tool("alpha", "go", "1.0.0", { stale: true })),
    ],
    parseOptions({ "mise.report.stale": "exclude" }).options,
    RUN,
  );
  assertEquals(
    excluded.completeness.missingRows,
    0,
    "counted before filtering",
  );
});

Deno.test("superseded rows show as stale in every markdown table", () => {
  const cfg = (path: string, missing: string[]) => ({
    node: "alpha",
    stale: false,
    degraded: false,
    path,
    trusted: true,
    toolsDeclared: missing,
    toolsInEffect: [],
    toolsNotInEffect: missing,
  });
  const records = [
    rec("node", node("alpha"), { sweptAt: "2026-12-13T02:00:00.000Z" }),
    rec("config", cfg("/srv/a/mise.toml", ["go"]), {
      sweptAt: "2026-12-13T01:00:00.000Z",
    }),
    rec("config", cfg("/srv/b/mise.toml", ["go"]), {
      sweptAt: "2026-12-13T02:00:00.000Z",
    }),
  ];
  const out = buildToolchain(records, DEFAULTS, RUN);
  const md = renderToolchain(out);
  const staleSection = md.slice(md.indexOf("## Stale rows"));
  assertStringIncludes(staleSection, "/srv/a/mise.toml");
  assertStringIncludes(staleSection, "superseded");
  const cfgRow = md.split("\n").find((l) => l.startsWith("| alpha | /srv/a"))!;
  assert(cfgRow.trimEnd().endsWith("| yes |"), cfgRow);
  // The current config wins the worklist item, though the old one sorts first.
  const item = out.drift.find((d) => d.tool === "go")!;
  assertEquals([item.config, item.stale], ["/srv/b/mise.toml", false]);
});

Deno.test("Windows paths with forward slashes are masked too", () => {
  assertEquals(shapePath("C:/Users/demo/project", "home"), "~/project");
  assertEquals(shapePath("c:/users/demo", "home"), "~");
  assertEquals(shapePath("C:/Users/demo/project", "omit"), null);
  assertEquals(shapePath("D:/srv/x", "home"), "D:/srv/x");
});

Deno.test("paths are normalized before masking", () => {
  assertEquals(shapePath("/home//demo/project", "home"), "~/project");
  assertEquals(shapePath("/home/x/../demo/p", "home"), "~/p");
  assertEquals(shapePath("/Users/./demo", "home"), "~");
  assertEquals(shapePath("C:\\Users\\\\demo\\x", "home"), "~\\x");
  assertEquals(normalizePath("/a/./b//c/"), "/a/b/c");
  const out = buildToolchain(
    [rec("node", node("alpha", { dir: "/home//demo/project" }))],
    DEFAULTS,
    RUN,
  );
  assert(!JSON.stringify(out).includes("demo"));
});

Deno.test("rows of a host with no stored record are orphans, not current", () => {
  const out = buildToolchain(
    [
      rec("node", node("alpha", { toolCount: 1, configCount: 0 })),
      rec("tool", tool("alpha", "node", "22.0.0")),
      rec("tool", tool("ghost", "node", "20.0.0")),
      rec("summary", { ...SUMMARY, nodes: 2, nodesUnmeasured: 0 }),
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.completeness.orphanRows, 1);
  assertEquals(out.completeness.missingHosts, 1);
  assertEquals(out.completeness.complete, false);
  const m = out.matrix.find((x) => x.tool === "node")!;
  assertEquals([m.skew, m.resolvedVersions], [false, ["22.0.0"]]);
  assertEquals(out.tools.find((t) => t.node === "ghost")!.superseded, true);
  assertStringIncludes(renderToolchain(out), "| orphan |");
  assert(out.warnings.some((w) => w.includes("no stored host record")));
  assert(out.warnings.some((w) => w.includes("more host(s) than are stored")));
});

Deno.test("closed-set node fields withhold anything outside the set", () => {
  const out = buildToolchain(
    [
      rec(
        "node",
        node("alpha", {
          measured: false,
          error: "failed at /home/demo/project",
          failureKind: "weird /home/demo",
          transport: "/home/demo",
          failedSubcommands: ["config", "/home/demo"],
        }),
      ),
      rec("node", node("beta", { error: "timed-out", failureKind: "failed" })),
    ],
    DEFAULTS,
    RUN,
  );
  assert(!JSON.stringify(out).includes("/home/demo"));
  const a = out.hosts.find((h) => h.name === "alpha")!;
  assertEquals(
    [a.error, a.failureKind, a.transport, a.failedSubcommands],
    ["<withheld>", "<withheld>", "<withheld>", ["config", "<withheld>"]],
  );
  const b = out.hosts.find((h) => h.name === "beta")!;
  assertEquals([b.error, b.failureKind], ["timed-out", "failed"]);
});

Deno.test("omit drops every path value, relative and scheme-like ones too", () => {
  const out = buildToolchain(
    [
      rec("node", node("alpha", { dir: "projects/private" })),
      rec(
        "tool",
        tool("alpha", "node", "22.0.0", {
          installPath: "relative/install",
          sourcePath: "projects/private/mise.toml",
        }),
      ),
      rec(
        "tool",
        tool("alpha", "go", "1.0.0", {
          sourcePath: "aqua:golang/go",
        }),
      ),
      rec(
        "tool",
        tool("alpha", "ruby", "3.3.0", {
          sourcePath: "https://example.com/ruby",
        }),
      ),
      rec("config", {
        node: "alpha",
        stale: false,
        degraded: false,
        path: "projects/private/mise.toml",
        trusted: true,
        toolsDeclared: [],
        toolsInEffect: [],
        toolsNotInEffect: [],
      }),
    ],
    parseOptions({ "mise.report.paths": "omit" }).options,
    RUN,
  );
  const text = JSON.stringify(out) + renderToolchain(out);
  assert(!text.includes("projects/private"), "no relative path survives");
  assert(!text.includes("relative/install"));
  const src = Object.fromEntries(out.tools.map((t) => [t.tool, t.sourcePath]));
  assertEquals(src, { go: null, node: null, ruby: null });
  const colon = buildToolchain(
    [rec(
      "tool",
      tool("alpha", "x", "1", {
        sourcePath: "projects:private/mise.toml",
      }),
    )],
    parseOptions({ "mise.report.paths": "omit" }).options,
    RUN,
  );
  assertEquals(colon.tools[0].sourcePath, null);
  // C: is a drive, not a registry scheme.
  const win = buildToolchain(
    [rec("tool", tool("alpha", "x", "1", { sourcePath: "C:\\p\\mise.toml" }))],
    parseOptions({ "mise.report.paths": "omit" }).options,
    RUN,
  );
  assertEquals(win.tools[0].sourcePath, null);
});

Deno.test("macOS home is masked whatever the case of Users", () => {
  assertEquals(shapePath("/users/demo/project", "home"), "~/project");
  assertEquals(shapePath("/USERS/demo", "home"), "~");
});

Deno.test("error codes outside the model's closed set are withheld", () => {
  const out = buildToolchain(
    [
      rec("node", node("alpha", { measured: false, error: "account-demo" })),
      rec("node", node("beta", { measured: false, error: "timed-out" })),
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.hosts.map((h) => h.error), ["<withheld>", "timed-out"]);
  assert(!renderToolchain(out).includes("account-demo"));
});

Deno.test("ERROR_CODES matches the codes mise.ts can write", async () => {
  const src = await Deno.readTextFile(new URL("./mise.ts", import.meta.url));
  const block = /export type RemoteErrorCode =([^;]+);/.exec(src)![1];
  const codes = new Set([...block.matchAll(/"([a-z-]+)"/g)].map((m) => m[1]));
  for (const extra of ["unparseable-output", "partially-measured"]) {
    assert(src.includes(`"${extra}"`), extra);
    codes.add(extra);
  }
  assertEquals([...ERROR_CODES].sort(), [...codes].sort());
});

Deno.test("records missing a field or carrying extra ones are invalid, never defaulted", () => {
  const partial = { ...node("alpha") } as Record<string, unknown>;
  delete partial.degraded;
  const out = buildToolchain(
    [
      rec("node", partial),
      rec("node", { ...node("beta"), injected: "x" }),
      rec("tool", { ...tool("alpha", "node", "22.0.0"), drift: ["bogus"] }),
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.hosts, []);
  assertEquals(out.tools, []);
  assertEquals(out.invalidRecords.length, 3);
});

Deno.test("credential-shaped or control-character values make a record invalid and unquoted", () => {
  const out = buildToolchain(
    [
      rec("node", node("alpha")),
      rec(
        "tool",
        tool("alpha", "node", "22.0.0", {
          sourcePath: "https://reader:fixture-password@example.com/x",
        }),
      ),
      rec("tool", tool("alpha", "evil\u001b[31m", "1.0.0")),
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.tools, []);
  assertEquals(out.invalidRecords.length, 2);
  const text = JSON.stringify(out) + renderToolchain(out);
  assert(!text.includes("fixture-password"));
  assert(!text.includes("\u001b"));
});

Deno.test("record times that are not ISO 8601 become null", () => {
  const out = buildToolchain(
    [{ ...rec("node", node("alpha")), createdAt: "yesterday" }],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.hosts[0].record.createdAt, null);
  assertEquals(out.newestRecordAt, null);
});

Deno.test("newest record time compares instants across fractional precision", () => {
  const out = buildToolchain(
    [
      { ...rec("node", node("alpha")), createdAt: "2026-01-01T12:00:00Z" },
      {
        ...rec("tool", tool("alpha", "node", "22.0.0")),
        createdAt: "2026-01-01T12:00:00.500Z",
      },
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.newestRecordAt, "2026-01-01T12:00:00.500Z");
});

Deno.test("newest record time counts a record that screening rejects", () => {
  const out = buildToolchain(
    [
      { ...rec("node", node("alpha")), createdAt: "2026-01-01T12:00:00Z" },
      {
        ...rec("tool", tool("alpha", "evil\u001b[31m", "1.0.0")),
        createdAt: "2026-01-02T08:00:00Z",
      },
    ],
    DEFAULTS,
    RUN,
  );
  assertEquals(out.invalidRecords.length, 1);
  assertEquals(out.newestRecordAt, "2026-01-02T08:00:00.000Z");
});
