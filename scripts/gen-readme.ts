#!/usr/bin/env -S deno run --allow-read --allow-write --allow-run --allow-env
// gen-readme.ts — renders <name>/README.md (per-extension dir) from:
//   templates/README.md.tmpl     the one template
//   <name>/readme.vars.yaml      the only hand-written input
//   <name>/manifest.yaml         version, repository, which source files publish
//   the source itself            model/vault exports, read by importing the
//                                module and converting its zod schemas with
//                                z.toJSONSchema — no swamp CLI involved, so this
//                                runs in CI as well as locally
// and stamps the extensions table in the root README between markers.
//
// Usage:
//   scripts/gen-readme.ts [--check] [<name> ...]     (no names = every manifest)
//
// --check renders in memory and exits 1 if any committed README differs.
// Nothing in the README is typed by hand except what readme.vars.yaml holds:
//
//   package:   "@jpisgeek/hyperv"           registry package name
//   purpose:   one sentence
//   example:   |                            a model YAML using PLACEHOLDERS only
//     ...
//   caveats:   optional markdown
//   install:   optional install Markdown (defaults to fenced registry pull)
//   firstUse:  optional markdown, the steps to a first result. The template puts
//              the sign-in, repo init, the pull and the exact-version line
//              before it, so write only what comes after them
//   publicationNote: optional distribution-specific security footer
//   security:  markdown — transport, what is sensitive, what is written
//   pages:     optional, default off. true: README.md is an index (install,
//              a table of types, reports, example, caveats, security) and
//              each model type gets its own README-<name>.md, listed in the
//              manifest's additionalFiles. <name> is the type's last path
//              part after the package ("host" for <package>/host), or the
//              package's last part for a type named like the package.
//   typeSummaries: with pages, one line per type for the index table
//   typeCaveats:   with pages, optional markdown per type for its page
//
// Write every text after the rules of ASD-STE100 (Simplified Technical English):
//   - at most 20 words in an instruction, 25 in a description
//   - one instruction in a sentence, active voice, present tense
//   - one word for one meaning, and a warning before the step it belongs to
//   - leave commands, code, product names and quoted output as they are
//   - a fact, a limit or a security statement comes first: if a shorter sentence
//     loses a part of it, keep the longer one
// Swamp has no check for this, so do not claim conformance.
//
// A report listed under `reports:` gets a section when its module exports
// `report`, `OptionsSchema`, `OutputSchema` and `OPTION_PREFIX`.
//
// (`types:` in older vars files is ignored — types are discovered from the
// manifest's model/vault files.)

import { parse } from "jsr:@std/yaml@1.0.5";
import { join, resolve, toFileUrl } from "jsr:@std/path@1.0.8";
import { z } from "npm:zod@4";

type Json = Record<string, unknown>;

const argv = [...Deno.args];
const check = argv.includes("--check");
const names = argv.filter((a) => !a.startsWith("--"));
if (names.length === 0) {
  // Every top-level directory holding a manifest.yaml is an extension.
  for await (const e of Deno.readDir(".")) {
    if (!e.isDirectory || e.name.startsWith(".")) continue;
    try {
      await Deno.stat(join(e.name, "manifest.yaml"));
      names.push(e.name);
    } catch { /* not an extension dir */ }
  }
  names.sort();
}

const template = await Deno.readTextFile("templates/README.md.tmpl");
// Read only for a package with pages: true, so a checkout or fixture without
// these two templates works as before.
let pageTemplates: { index: string; type: string } | null = null;
async function readPageTemplates() {
  pageTemplates ??= {
    index: await Deno.readTextFile("templates/README.index.md.tmpl"),
    type: await Deno.readTextFile("templates/README.type.md.tmpl"),
  };
  return pageTemplates;
}

function md(s: unknown): string {
  return String(s ?? "").replace(/\|/g, "\\|").replace(/\n+/g, " ").trim();
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
}

/** zod schema → JSON Schema (draft 2020-12), tolerant of non-zod input. */
function toJson(schema: unknown): Json | undefined {
  if (!schema || typeof schema !== "object") return undefined;
  try {
    // deno-lint-ignore no-explicit-any
    return z.toJSONSchema(schema as any, { io: "input" }) as Json;
  } catch {
    return undefined;
  }
}

function schemaType(p: Json, rich = false): string {
  if (rich && p.const !== undefined) return `\`${JSON.stringify(p.const)}\``;
  if (Array.isArray(p.enum)) return p.enum.map((e) => `\`${e}\``).join(" \\| ");
  // zod emits anyOf for unions and oneOf for discriminated unions.
  const union = p.anyOf ?? p.oneOf;
  if (Array.isArray(union)) {
    return (union as Json[]).map((x) => schemaType(x)).join(" \\| ");
  }
  const t = Array.isArray(p.type) ? p.type.join("\\|") : p.type;
  if (t === "array") {
    const items = (p.items ?? {}) as Json;
    return `array of ${items.type === "object" ? "object" : schemaType(items)}`;
  }
  return String(t ?? "any");
}

/** Flatten a JSON-schema object into rows: name, type, required, default, description. */
function schemaRows(
  schema: Json | undefined,
  prefix = "",
  rich = false,
): string[][] {
  if (!schema || schema.type !== "object") return [];
  const props = (schema.properties ?? {}) as Record<string, Json>;
  const required = new Set((schema.required as string[]) ?? []);
  const rows: string[][] = [];
  for (const [k, p] of Object.entries(props)) {
    if (p.not && Object.keys(p.not).length === 0) continue;
    const name = prefix + k;
    rows.push([
      `\`${name}\``,
      schemaType(p, rich),
      // JSON Schema lists defaulted fields as required (the output always has
      // them); for a reader, "required" means "you must supply it".
      required.has(k) && p.default === undefined ? "yes" : "no",
      p.default === undefined ? "" : `\`${JSON.stringify(p.default)}\``,
      md(p.description),
    ]);
    if (p.type === "object") rows.push(...schemaRows(p, name + ".", rich));
    // Report sections only (rich): a nullable object still documents its
    // fields. Off for models and vaults, so their READMEs do not change.
    const member = rich
      ? ((p.anyOf ?? []) as Json[]).find((x) => x.type === "object")
      : undefined;
    if (member) rows.push(...schemaRows(member, name + ".", rich));
    if (
      p.type === "array" && (p.items as Json | undefined)?.type === "object"
    ) {
      rows.push(...schemaRows(p.items as Json, name + "[].", rich));
    }
  }
  return rows;
}

function table(header: string[], rows: string[][]): string {
  if (rows.length === 0) return "_none_";
  const line = (r: string[]) => `| ${r.join(" | ")} |`;
  return [line(header), line(header.map(() => "---")), ...rows.map(line)].join(
    "\n",
  );
}

const ARG_HEADER = ["argument", "type", "required", "default", "description"];

/** Render one `export const model = {...}` into template context. */
function renderModel(m: Json): Json {
  const methods = (m.methods ?? {}) as Record<string, Json>;
  const resources = (m.resources ?? {}) as Record<string, Json>;
  return {
    type: String(m.type ?? ""),
    kind: "model",
    description: "",
    arguments: table(ARG_HEADER, schemaRows(toJson(m.globalArguments))),
    methods: Object.keys(methods).length === 0
      ? "_none_"
      : Object.entries(methods).map(
        ([name, def]) => {
          const rows = schemaRows(toJson(def.arguments));
          const args = rows.length === 0
            ? "No arguments."
            : table(ARG_HEADER, rows);
          return `#### \`${name}\`\n\n${md(def.description)}\n\n${args}`;
        },
      ).join("\n\n"),
    outputs: table(
      ["resource", "lifetime", "fields", "description"],
      Object.entries(resources).map(([name, def]) => [
        `\`${name}\``,
        String(def.lifetime ?? ""),
        Object.entries(
          ((toJson(def.schema) ?? {}).properties ?? {}) as Record<string, Json>,
        ).filter(([, p]) => !(p.not && Object.keys(p.not).length === 0))
          .map(([f]) => `\`${f}\``).join(", "),
        md(def.description),
      ]),
    ),
  };
}

/** Inspect a vault provider's supported methods using required placeholder config. */
function vaultMethods(v: Json): string {
  const signatures: Record<string, string> = {
    get: "`get(key)` — resolve a secret",
    put: "`put(key, value)` — store one",
    list: "`list()` — item names",
  };
  const schema = toJson(v.configSchema);
  const config: Record<string, unknown> = {};
  const required = new Set((schema?.required as string[] | undefined) ?? []);
  for (const [key, value] of Object.entries(schema?.properties ?? {})) {
    if (!required.has(key)) continue;
    const spec = value as { type?: string; default?: unknown };
    config[key] = spec.default ??
      (spec.type === "number" || spec.type === "integer"
        ? 1
        : spec.type === "boolean"
        ? true
        : "placeholder");
  }
  let provider: Record<string, unknown>;
  try {
    provider = (v as {
      createProvider: (
        name: string,
        config: Record<string, unknown>,
      ) => Record<string, unknown>;
    }).createProvider("readme", config);
  } catch {
    throw new Error(
      "Cannot inspect vault methods with placeholder configuration",
    );
  }
  const methods = Object.keys(signatures).filter((name) =>
    typeof provider[name] === "function"
  );
  if (!methods.length) {
    throw new Error("Vault exposes no recognized provider methods");
  }
  return methods.map((name) => signatures[name]).join(" · ") +
    " (vault provider contract)";
}

/** Render one `export const vault = {...}` into template context. */
function renderVault(v: Json): Json {
  return {
    type: String(v.type ?? ""),
    kind: "vault",
    description: md(v.description),
    arguments: table(
      ["config", "type", "required", "default", "description"],
      schemaRows(toJson(v.configSchema)),
    ),
    methods: vaultMethods(v),
    outputs: "_none — a vault writes no resources_",
  };
}

/**
 * Render one report module into template context, or undefined when the
 * module does not document itself. A report is documented when it exports
 * `report`, `OptionsSchema`, `OutputSchema` and `OPTION_PREFIX`; older report
 * modules render nothing, so their READMEs do not change.
 */
function renderReport(
  mod: Json,
  defaults: Set<string>,
  firstMethod: string,
): Json | undefined {
  const r = mod.report as Json | undefined;
  const prefix = mod.OPTION_PREFIX;
  if (
    !r || !mod.OptionsSchema || !mod.OutputSchema || typeof prefix !== "string"
  ) {
    return undefined;
  }
  const name = String(r.name ?? "");
  const options = toJson(mod.OptionsSchema);
  const optionRows = Object.entries(
    (options?.properties ?? {}) as Record<string, Json>,
  ).map(([k, p]) => [
    `\`${prefix}${k}\``,
    schemaType(p),
    p.default === undefined ? "" : `\`${JSON.stringify(p.default)}\``,
    md(p.description),
  ]);
  const tagLines = Object.entries(
    (options?.properties ?? {}) as Record<string, Json>,
  ).map(([k, p]) => `    ${prefix}${k}: "${String(p.default ?? "")}"`);
  const usage = [
    defaults.has(name)
      ? "# Runs after every method of the model. Skip it with --skip-report."
      : "# Add it to a definition's reports.require to run it.",
    `swamp model method run <your-model> ${firstMethod}`,
    `swamp report get ${name} --model <your-model> --markdown`,
    `swamp report get ${name} --model <your-model> --json`,
  ].join("\n");
  const labels = strings(r.labels);
  return {
    reportName: name,
    reportDescription: md(r.description),
    reportScope: String(r.scope ?? ""),
    reportLabels: labels.length
      ? labels.map((l) => `\`${l}\``).join(", ")
      : "none",
    reportDefault: defaults.has(name)
      ? "yes: it runs after every method"
      : "no: add it to `reports.require`",
    reportSchemaVersion: String(mod.SCHEMA_VERSION ?? ""),
    reportOptions: table(["tag", "type", "default", "description"], optionRows),
    reportTags: [
      "# In the model definition. Tag values are strings.",
      "tags:",
      ...tagLines,
    ].join("\n"),
    reportUsage: usage,
    reportOutput: table(
      ["field", "type", "required", "default", "description"],
      schemaRows(toJson(mod.OutputSchema), "", true),
    ),
  };
}

/**
 * Run the rendered Markdown through `deno fmt` so the committed README is
 * byte-stable under both CI's `deno fmt --check` and swamp's own format check
 * (README.md is an additionalFile). Rendering straight from the template
 * would otherwise drift on table alignment and wrapping.
 */
async function fmtMarkdown(text: string): Promise<string> {
  const p = new Deno.Command(Deno.execPath(), {
    args: ["fmt", "--ext", "md", "-"],
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  const w = p.stdin.getWriter();
  await w.write(new TextEncoder().encode(text));
  await w.close();
  const out = await p.output();
  if (!out.success) {
    throw new Error(
      `deno fmt failed on generated README: ${
        new TextDecoder().decode(out.stderr)
      }`,
    );
  }
  return new TextDecoder().decode(out.stdout);
}

/** Minimal mustache: {{var}}, {{#list}}…{{/list}} (array → repeat, truthy → once, falsy → skip). */
function render(tpl: string, ctx: Json): string {
  tpl = tpl.replace(
    /\{\{#(\w+)\}\}([\s\S]*?)\{\{\/\1\}\}/g,
    (_, key: string, body: string) => {
      const v = ctx[key];
      if (Array.isArray(v)) {
        return v.map((item) => render(body, { ...ctx, ...(item as Json) }))
          .join("");
      }
      return v ? render(body, ctx) : "";
    },
  );
  return tpl.replace(
    /\{\{(\w+)\}\}/g,
    (_, key: string) => String(ctx[key] ?? ""),
  );
}

let drift = 0;
/** Write one generated file, or with --check compare it and count drift. */
async function emit(target: string, out: string, name: string) {
  let current = "";
  try {
    current = await Deno.readTextFile(target);
  } catch { /* new */ }
  if (check) {
    if (current !== out) {
      console.error(
        `DRIFT  ${target} differs from generated output — run scripts/gen-readme.ts ${name}`,
      );
      drift++;
    } else {
      console.log(`ok     ${target}`);
    }
  } else {
    await Deno.writeTextFile(target, out);
    console.log(`wrote  ${target}`);
  }
}

/** The page file name of a type under pages: true. */
function pageName(pkg: string, type: string): string {
  const name = type === pkg
    ? pkg.split("/").at(-1)!
    : type.startsWith(pkg + "/")
    ? type.slice(pkg.length + 1)
    : "";
  if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) {
    throw new Error(`type ${type} has no page name under package ${pkg}`);
  }
  return `README-${name}.md`;
}

for (const name of names) {
  const dir = name;
  const manifest = parse(
    await Deno.readTextFile(join(dir, "manifest.yaml")),
  ) as Json;
  const vars = parse(
    await Deno.readTextFile(join(dir, "readme.vars.yaml")),
  ) as Json;
  for (const req of ["package", "purpose", "example", "security"]) {
    if (vars[req] === undefined) {
      throw new Error(`${name}: readme.vars.yaml missing '${req}'`);
    }
  }
  const base =
    ((manifest.paths as Json | undefined)?.base ?? "typedDir") as string;
  const src = (kind: string, rel: string) =>
    base === "manifest" ? join(dir, rel) : join("extensions", kind, rel);

  const types: Json[] = [];
  for (const f of strings(manifest.models)) {
    const mod = await import(toFileUrl(resolve(src("models", f))).href);
    if (mod.model) types.push(renderModel(mod.model as Json));
    // Some files export several models under other names.
    for (const [k, v] of Object.entries(mod)) {
      if (
        k !== "model" && v && typeof v === "object" && (v as Json).type &&
        (v as Json).methods
      ) {
        types.push(renderModel(v as Json));
      }
    }
  }
  for (const f of strings(manifest.vaults)) {
    const mod = await import(toFileUrl(resolve(src("vaults", f))).href);
    if (mod.vault) types.push(renderVault(mod.vault as Json));
  }
  // Reports that document themselves. A report listed on a model's
  // `reports:` runs by default; the usage block says so.
  const defaults = new Set<string>();
  let firstMethod = "<method>";
  for (const f of strings(manifest.models)) {
    const mod = await import(toFileUrl(resolve(src("models", f))).href);
    const m = mod.model as Json | undefined;
    for (const r of strings(m?.reports)) defaults.add(r);
    const methods = Object.keys((m?.methods ?? {}) as Json);
    if (firstMethod === "<method>" && methods.length) firstMethod = methods[0];
  }
  const reports: Json[] = [];
  for (const f of strings(manifest.reports)) {
    const mod = await import(toFileUrl(resolve(src("reports", f))).href);
    const r = renderReport(mod as Json, defaults, firstMethod);
    if (r) reports.push(r);
  }
  // In-code model.version must match the manifest; fail loudly if not.
  for (const f of strings(manifest.models)) {
    const mod = await import(toFileUrl(resolve(src("models", f))).href);
    const v = (mod.model as Json | undefined)?.version;
    if (v && String(v) !== String(manifest.version)) {
      throw new Error(
        `${name}: ${f} model.version ${v} != manifest version ${manifest.version}`,
      );
    }
  }

  // Apps: the facts a reader needs before approving one (from app.yaml, the
  // same file swamp reads), so they cannot drift from what ships.
  const apps: Json[] = [];
  for (const a of strings(manifest.apps)) {
    const appDir = base === "manifest"
      ? join(dir, a)
      : join("extensions", "apps", a);
    const app = parse(
      await Deno.readTextFile(join(appDir, "app.yaml")),
    ) as Json;
    const list = (v: unknown) =>
      Array.isArray(v) && v.length
        ? v.map((x) => `\`${typeof x === "string" ? x : JSON.stringify(x)}\``)
          .join(", ")
        : "none";
    const methods = Array.isArray(app.methods)
      ? (app.methods as Json[]).map((m) =>
        `\`${m.type}\` (${strings(m.methods).join(", ")})`
      )
      : [];
    apps.push({
      appName: String(app.name ?? a),
      appTitle: String(app.title ?? app.name ?? a),
      platform: String(app.platform ?? ""),
      capabilities: list(app.capabilities),
      runs: list(app.run),
      methodCalls: methods.length ? methods.join(", ") : "none",
    });
  }

  const repository = String(manifest.repository ?? vars.repository ?? "");
  // Repo root for links to repo-root files (SECURITY.md): strip the
  // /tree/main/<dir> suffix a per-extension `repository:` carries, else a link
  // like `${repository}/blob/main/SECURITY.md` 404s (tree/…/blob/… is invalid).
  const repoRoot = repository.replace(/\/tree\/[^/]+\/.*$/, "");
  const ctx: Json = {
    package: vars.package,
    install: vars.install === undefined
      ? `\`\`\`\nswamp extension pull ${vars.package}\n\`\`\``
      : String(vars.install).trim(),
    publicationNote: vars.publicationNote === undefined
      ? "for the release gates every version passes before it reaches the registry."
      : String(vars.publicationNote).trim(),
    firstUse: vars.firstUse ? String(vars.firstUse).trim() : "",
    purpose: String(vars.purpose).trim(),
    version: manifest.version ?? "",
    repository,
    repoRoot,
    types,
    apps,
    reports,
    example: String(vars.example).trimEnd(),
    caveats: vars.caveats ? String(vars.caveats).trim() : "",
    security: String(vars.security).trim(),
  };
  if (vars.pages !== true) {
    const out = await fmtMarkdown(
      render(template, ctx).replace(/\n{3,}/g, "\n\n"),
    );
    await emit(join(dir, "README.md"), out, name);
    continue;
  }
  // pages: true. Full links: the registry may show README.md alone, where a
  // relative link to another file would not resolve.
  const summaries = (vars.typeSummaries ?? {}) as Json;
  const notes = (vars.typeCaveats ?? {}) as Json;
  const extra = new Set(strings(manifest.additionalFiles));
  const pageTypes = types.filter((t) => t.kind === "model").map((t) => {
    const file = pageName(String(vars.package), String(t.type));
    if (!extra.has(file)) {
      throw new Error(`${name}: manifest additionalFiles must list ${file}`);
    }
    if (summaries[String(t.type)] === undefined) {
      throw new Error(
        `${name}: readme.vars.yaml typeSummaries misses ${t.type}`,
      );
    }
    return {
      ...t,
      file,
      pageUrl: `${repoRoot}/blob/main/${dir}/${file}`,
      summary: md(summaries[String(t.type)]),
      typeCaveats: notes[String(t.type)]
        ? String(notes[String(t.type)]).trim()
        : "",
    };
  });
  const { index: indexTemplate, type: typeTemplate } =
    await readPageTemplates();
  const indexUrl = `${repoRoot}/blob/main/${dir}/README.md`;
  const index = await fmtMarkdown(
    render(indexTemplate, { ...ctx, types: pageTypes })
      .replace(/\n{3,}/g, "\n\n"),
  );
  await emit(join(dir, "README.md"), index, name);
  for (const t of pageTypes) {
    const page = await fmtMarkdown(
      render(typeTemplate, { ...ctx, ...t, indexUrl })
        .replace(/\n{3,}/g, "\n\n"),
    );
    await emit(join(dir, t.file), page, name);
  }
}

// ---- root README: the extensions table is generated too ----------------
// Always built from EVERY extension dir, not just the `names` passed for
// README regeneration — otherwise `gen-readme.ts truenas` would rewrite the
// root table with a single row.
// Yanked from the registry: the source stays here, the table does not offer it.
const retired = new Set(["lmstudio"]);
const allNames: string[] = [];
for await (const e of Deno.readDir(".")) {
  if (!e.isDirectory || e.name.startsWith(".")) continue;
  if (retired.has(e.name)) continue;
  try {
    await Deno.stat(join(e.name, "manifest.yaml"));
    allNames.push(e.name);
  } catch { /* not an extension dir */ }
}
allNames.sort();
const rows: string[] = [];
for (const name of allNames) {
  const m = parse(await Deno.readTextFile(join(name, "manifest.yaml"))) as Json;
  const desc = String(m.description ?? "").replace(/\s+/g, " ").trim();
  const first = desc.split(/(?<=\.)\s/)[0] ?? desc;
  rows.push(
    `| \`${m.name}\` | \`${m.version}\` | [\`${name}/\`](${name}/) | ${first} |`,
  );
}
const tableMd = [
  "| Extension | Version | Source | What it is |",
  "| --- | --- | --- | --- |",
  ...rows,
].join("\n");
const rootPath = "README.md";
const root = await Deno.readTextFile(rootPath);
const start = "<!-- extensions:start -->", end = "<!-- extensions:end -->";
const a = root.indexOf(start), b = root.indexOf(end);
if (a === -1 || b === -1) {
  console.error(`README.md is missing the ${start}/${end} markers`);
  Deno.exit(1);
}
const stamped = await fmtMarkdown(
  root.slice(0, a + start.length) + "\n" + tableMd + "\n" + root.slice(b),
);
if (check) {
  if (stamped !== root) {
    console.error(
      "DRIFT  README.md extensions table differs — run scripts/gen-readme.ts",
    );
    drift++;
  } else console.log("ok     README.md (extensions table)");
} else {
  await Deno.writeTextFile(rootPath, stamped);
  console.log("wrote  README.md (extensions table)");
}
if (check && drift > 0) Deno.exit(1);
