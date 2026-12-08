// The boundary rules for the one-app design, checked on the
// TypeScript syntax tree. Test-only: never imported by app code (the scan
// enforces that), so it is never bundled.
//
// WHAT THIS IS: a guard against accidental misuse, not a security boundary. It stops an ordinary module edit from talking to
// Swamp or the network outside shared/reads.ts. Where cheap, rules are
// allowlists: only reads.ts imports SDK request APIs; modules import only
// from shared/ and their own folder; bare imports come from a fixed package
// list; useSwamp() yields only navigate/path/visible/theme/connected/app.
// Denylists (globals, DOM sinks) cover the routes found in six review rounds.
// They err toward refusing: a local named `parent` is refused too; rename it.
//
// THE REAL BOUNDARIES, at runtime:
// - the frame's CSP from serve (script, style and font from the app and the
//   platform only; img-src https: data:), and the iframe sandbox (no
//   same-origin, no top navigation). NOTE: connect-src https: wss: and
//   img-src https: allow ANY https host, so for network egress this scan and
//   human review are the only controls;
// - the platform's capability checks on every request (app.yaml: data:read
//   only; no run:, no methods:), on top of the viewer's own grants;
// - a read-only grant: the app holds no write capability;
// - human review of every module diff.
//
// KNOWN LIMITS (not closed here; bounded by the above):
// - deliberately obfuscated code: Reflect/Object with computed keys, Function
//   via .constructor, setTimeout(stringVariable);
// - globals and DOM properties not on the denylists; a newer browser API could
//   add a route that a plain call reaches (this does NOT need obfuscation);
// - URL sinks inside third-party code (the kit, d3) called with data values,
//   beyond the d3 .attr/.style/.append and style-object checks here;
// - a style object built in one place and passed to style= elsewhere without a
//   CSSProperties type on its binding (computed background/cursor/content/src
//   keys in it), including useMemo<CSSProperties>(…) type arguments and
//   aliased types (type S = CSSProperties);
// - browser APIs that take a URL or stylesheet text and aren't named here:
//   FontFace, CSSStyleSheet/adoptedStyleSheets, WebTransport, SVG <set>/
//   <animate attributeName="href">, CSS image-set() built from data;
// - CSS is not scanned (index.css is the only stylesheet, reviewed by hand).
import ts from "typescript";

export interface SourceFile {
  /** Path relative to src/, e.g. "modules/hosts/index.tsx". */
  rel: string;
  text: string;
}

export const READS = "shared/reads.ts";
export const SCAN = "shared/scan.ts";

/** The only request types reads.ts may send, as a literal first argument. */
export const READS_REQUESTS = new Set(["data.query"]);

/** Bare packages app code may import, and from the SDK, which names (per file). */
const PACKAGES = new Set(["react", "react-dom/client", "@swamp-club/ui", "@swamp-club/app-sdk/react", "@swamp-club/app-sdk"]);
const D3 = /^d3-(array|scale|shape|hierarchy|selection|zoom|brush|drag|format|time-format|interpolate|force)$/;
const SDK = new Set(["@swamp-club/app-sdk/react", "@swamp-club/app-sdk"]);
/**
 * Build-time virtual modules, per file. "virtual:fleet-command-fonts" is the
 * optional font module from vite.config.ts: empty unless FLEET_COMMAND_FONTS=1,
 * and then only CSS from fonts/fonts.css.
 */
const VIRTUAL: Record<string, readonly string[]> = {
  "main.tsx": ["virtual:fleet-command-fonts"],
};
const SDK_IMPORTS: Record<string, readonly string[]> = {
  [READS]: ["useRequest", "useDataChanges"],
  "main.tsx": ["SwampAppProvider", "useSwamp"],
  "*": ["useSwamp"],
};
/** Bare packages tests may also import. */
const TEST_PACKAGES = new Set(["bun:test", "node:fs", "node:path", "typescript"]);

/** Fields of useSwamp() that code may read: none of them talk to Swamp. */
const SWAMP_FIELDS = new Set(["navigate", "path", "visible", "theme", "connected", "app"]);

/** Globals, and the only member paths allowed off each. */
const GLOBAL_PATHS_OBJ: Record<string, readonly string[]> = {
  // exact paths: nothing may be read further along them
  document: ["documentElement", "getElementById()"],
  globalThis: ["location.reload"],
  window: ["location.reload"],
  location: ["reload"],
  navigator: [],
  self: [],
  localStorage: [],
  sessionStorage: [],
  indexedDB: [],
  caches: [],
  cookieStore: [],
  history: [],
  Reflect: [],
  parent: [],
  top: [],
  opener: [],
  frames: [],
  navigation: [],
  CSS: [],
  frameElement: [],
  DOMParser: [],
  Range: [],
  Document: [],
};
const GLOBAL_PATHS = new Map(Object.entries(GLOBAL_PATHS_OBJ));
/** Global names that are also refused as property names (e.view.location, x.parentNode.history). */
const GLOBAL_PROPS = new Set([
  "location", "localStorage", "sessionStorage", "history", "navigator", "indexedDB", "caches", "cookieStore",
  "parent", "top", "opener", "frames", "frameElement", "document", "navigation", "view", "parentNode",
  "parentElement", "self", "window", "globalThis",
]);

/** Identifiers that load code or reach the network, other frames or storage. */
const BANNED = new Set([
  "fetch", "fetchLater", "XMLHttpRequest", "WebSocket", "EventSource", "Image", "Audio", "sendBeacon",
  "postMessage", "importScripts", "Worker", "SharedWorker", "BroadcastChannel", "RTCPeerConnection",
  "eval", "Function", "createElement", "createElementNS", "open", "innerHTML", "outerHTML",
  "insertAdjacentHTML", "dangerouslySetInnerHTML", "serviceWorker", "srcdoc", "write", "writeln",
  // escapes from an element back to the window or document
  "ownerDocument", "defaultView", "contentWindow", "contentDocument", "cookie", "getRootNode",
  "cloneElement", "html",
  // HTML-parsing sinks
  "setHTMLUnsafe", "parseHTMLUnsafe", "createContextualFragment", "parseFromString", "DOMParser",
  // property writers that can carry a URL
  "assign", "setProperty", "defineProperty", "defineProperties",
]);

/** Element or d3 attribute names that load a URL. */
const URL_ATTR_NAME = /^(xlink:)?(src|srcset|href|action|formaction|poster|data|background|ping|manifest)$/i;
/** CSS properties (camelCase, any vendor prefix) that can load a URL. */
const CSS_URL_KEY = /^(Webkit|Moz|ms)?(background|backgroundImage|mask|maskImage|maskBorder|maskBorderSource|cursor|content|listStyle|listStyleImage|borderImage|borderImageSource|filter|shapeOutside|offsetPath|clipPath|src)$/i;
const CSS_ONLY_KEY = /^(Webkit|Moz|ms)?(backgroundImage|maskImage|maskBorder|maskBorderSource|listStyleImage|borderImage|borderImageSource|shapeOutside|offsetPath|clipPath)$/i;
/**
 * True when an object-literal property is anywhere inside a JSX style={…}
 * expression (conditionals and spreads included), or its object is typed or
 * asserted as CSSProperties.
 */
function inStyleAttr(prop: ts.Node): boolean {
  const o = prop.parent;
  if (!o || !ts.isObjectLiteralExpression(o)) return false;
  const typed = (t: ts.TypeNode | undefined) => !!t && /CSSProperties/.test(t.getText());
  // walk every ancestor (conditionals, arrow bodies, IIFEs included) up to the
  // nearest JSX attribute, element or CSSProperties-typed binding
  for (let n: ts.Node | undefined = o.parent; n; n = n.parent) {
    if (ts.isJsxAttribute(n)) return ts.isIdentifier(n.name) && n.name.text === "style";
    if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) return false;
    if ((ts.isVariableDeclaration(n) || ts.isAsExpression(n) || ts.isSatisfiesExpression(n) || ts.isParameter(n) ||
      ts.isPropertyDeclaration(n)) && typed(n.type)) return true;
    if ((ts.isFunctionDeclaration(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isMethodDeclaration(n)) && typed(n.type)) return true;
  }
  return false;
}
/** Properties that load a URL when assigned. */
const URL_PROPS = new Set(["src", "srcset", "srcSet", "href", "action", "formAction", "poster", "background", "cssText"]);

/** JSX attributes that make the browser load a URL. */
const URL_ATTRS = new Set(["src", "srcSet", "href", "xlinkHref", "action", "formAction", "poster", "data", "background", "ping", "manifest"]);
/** Intrinsic JSX elements whose only purpose is loading something. */
const LOADING_TAGS = new Set(["img", "script", "iframe", "object", "embed", "link", "form", "video", "audio", "source", "track", "image", "use", "base", "meta", "portal", "frame", "style", "foreignObject", "a"]);

const REQUEST_TYPE = /^(data|workflow|model|run|runs|worker|catalog|app|access|vault|audit|federation|health)\.[A-Za-z.]+$/;
const isTestPath = (rel: string) => /_test\.tsx?$/.test(rel);
const URLISH = (s: string) => s.includes("://") || /^\/\/[^/]/.test(s) || /url\s*\(/i.test(s);

/** Resolves a relative specifier from a src/-relative file; null if it leaves src/. */
function resolveRel(from: string, spec: string): string | null {
  const parts = from.split("/").slice(0, -1);
  for (const seg of spec.split("/")) {
    if (seg === "." || seg === "") continue;
    if (seg === "..") {
      if (!parts.length) return null;
      parts.pop();
    } else parts.push(seg);
  }
  return parts.join("/");
}

export function scan(files: readonly SourceFile[]): string[] {
  const problems: string[] = [];
  const known = new Set(files.map((f) => f.rel));

  // Only .ts/.tsx (and the one stylesheet) may live under src/.
  for (const f of files) {
    if (!/\.(ts|tsx)$/.test(f.rel) && f.rel !== "index.css") problems.push(`${f.rel}: file type not allowed under src/`);
  }

  for (const f of files) {
    if (f.rel === SCAN || !/\.(ts|tsx)$/.test(f.rel)) continue;
    const isReads = f.rel === READS;
    const isTest = isTestPath(f.rel);
    const sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, true,
      f.rel.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
    const say = (node: ts.Node, msg: string) => {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
      problems.push(`${f.rel}:${line}: ${msg}`);
    };
    const mine = f.rel.startsWith("modules/") ? f.rel.split("/")[1] : null;
    const allowedSdk = new Set([...(SDK_IMPORTS["*"] ?? []), ...(SDK_IMPORTS[f.rel] ?? [])]);

    const checkSpecifier = (node: ts.Node, spec: string, names: { name: string; renamed: boolean }[] | "namespace" | "dynamic") => {
      if (spec.includes("?")) return say(node, `import with a query: ${spec}`);
      if (spec.startsWith(".")) {
        const target = resolveRel(f.rel, spec);
        if (target === null) return say(node, `import leaves src/: ${spec}`);
        if (f.rel === "main.tsx" && target === "index.css") return;
        if (!/\.(ts|tsx)$/.test(target) || !known.has(target)) return say(node, `import is not a scanned source file: ${spec}`);
        if (!isTest && (isTestPath(target) || target === SCAN)) return say(node, `app code imports test-only file ${spec}`);
        // only App.tsx imports modules/ (its lazy loaders); shared/ and shell/ never do
        if (!mine && f.rel !== "App.tsx" && target.startsWith("modules/")) say(node, `${f.rel} imports ${target}`);
        // allowlist: a module imports only from shared/ and its own folder
        if (mine && !target.startsWith("shared/") && !target.startsWith(`modules/${mine}/`)) {
          say(node, `module ${mine} imports ${target} (only shared/ and its own folder)`);
        }
        return;
      }
      if (isTest && TEST_PACKAGES.has(spec)) return;
      if (VIRTUAL[f.rel]?.includes(spec)) {
        if (names !== "namespace" && names !== "dynamic" && names.length === 0) return;
        return say(node, `${spec} may only be imported for its side effect`);
      }
      if (!PACKAGES.has(spec) && !D3.test(spec)) return say(node, `package not allowed: ${spec}`);
      if (spec === "d3-selection" && !isTest && names !== "namespace" && names !== "dynamic" &&
        names.some((n) => n.name === "window")) {
        say(node, "imports window from d3-selection");
      }
      if (spec.startsWith("d3-") && !isTest && (names === "namespace")) say(node, `namespace import of ${spec}`);
      if (SDK.has(spec) && !isTest) {
        if (names === "namespace" || names === "dynamic") return say(node, `${names} import of ${spec}`);
        for (const n of names) {
          if (!allowedSdk.has(n.name)) say(node, `imports ${n.name} from ${spec}`);
          else if (n.renamed) say(node, `renames ${n.name} on import`);
        }
      }
    };

    const memberPath = (node: ts.Node): { path: string[]; top: ts.Node } => {
      const path: string[] = [];
      let cur: ts.Node = node;
      while (ts.isPropertyAccessExpression(cur.parent) && cur.parent.expression === cur) {
        path.push(cur.parent.name.text);
        cur = cur.parent;
      }
      return { path, top: cur };
    };

    const visit = (node: ts.Node): void => {
      if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier &&
        ts.isStringLiteral(node.moduleSpecifier)) {
        let names: { name: string; renamed: boolean }[] | "namespace" = [];
        if (ts.isImportDeclaration(node)) {
          const c = node.importClause;
          const b = c?.namedBindings;
          if (c?.name) names.push({ name: "default", renamed: false });
          if (b && ts.isNamespaceImport(b)) names = "namespace";
          else if (b && ts.isNamedImports(b)) {
            for (const e of b.elements) {
              if (!(e.isTypeOnly || c?.isTypeOnly)) names.push({ name: (e.propertyName ?? e.name).text, renamed: !!e.propertyName });
            }
          }
        } else names = "namespace";
        checkSpecifier(node, node.moduleSpecifier.text, names);
      }

      // import.meta (glob, url, env) is never needed and can pull in unscanned files
      if (ts.isMetaProperty(node) && node.keywordToken === ts.SyntaxKind.ImportKeyword && !isTest) {
        say(node, "import.meta");
      }

      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const arg = node.arguments[0];
        if (!arg || !ts.isStringLiteral(arg)) say(node, "dynamic import with a computed specifier");
        else {
          checkSpecifier(node, arg.text, "dynamic");
          if (!isTest && !(f.rel === "App.tsx" && /^\.\/modules\/[a-z]+\/index\.tsx$/.test(arg.text))) {
            say(node, `dynamic import of ${arg.text} outside the module loaders`);
          }
        }
      }

      if (ts.isIdentifier(node) && !isTest) {
        const p = node.parent;
        const isDeclOrKey = ((ts.isPropertyAssignment(p) || ts.isPropertySignature(p) || ts.isMethodDeclaration(p) ||
          ts.isPropertyDeclaration(p) || ts.isVariableDeclaration(p) || ts.isParameter(p) || ts.isBindingElement(p) ||
          ts.isFunctionDeclaration(p) || ts.isClassDeclaration(p) || ts.isInterfaceDeclaration(p) ||
          ts.isTypeAliasDeclaration(p)) && (p as { name?: ts.Node }).name === node) ||
          (ts.isBindingElement(p) && p.propertyName === node && !BANNED.has(node.text)) || ts.isImportSpecifier(p) ||
          ts.isJsxAttribute(p) || (ts.isPropertyAccessExpression(p) && p.name === node && !BANNED.has(node.text));

        // useSwamp: only ever called directly, then destructured into allowed fields
        if (node.text === "useSwamp" && !ts.isImportSpecifier(p)) {
          const call = p;
          if (!ts.isCallExpression(call) || call.expression !== node) say(node, "useSwamp used other than as a direct call");
          else {
            const q = call.parent;
            if (ts.isVariableDeclaration(q) && ts.isObjectBindingPattern(q.name)) {
              for (const el of q.name.elements) {
                const key = el.propertyName ?? el.name;
                if (el.dotDotDotToken || !ts.isIdentifier(key) || !SWAMP_FIELDS.has(key.text)) {
                  say(el, `takes ${el.dotDotDotToken ? "...rest" : key.getText(sf)} off useSwamp()`);
                }
              }
            } else if (ts.isPropertyAccessExpression(q) && q.expression === call) {
              if (!SWAMP_FIELDS.has(q.name.text)) say(q, `reads useSwamp().${q.name.text}`);
            } else say(node, "useSwamp() must be destructured into allowed fields");
          }
        }

        // globals: only listed member paths, never aliased or indexed
        if (GLOBAL_PATHS.has(node.text) && !isDeclOrKey && !(ts.isPropertyAccessExpression(p) && p.name === node)) {
          const { path, top } = memberPath(node);
          const allowed = GLOBAL_PATHS.get(node.text)!;
          const called = ts.isCallExpression(top.parent) && top.parent.expression === top;
          const ok = allowed.some((a) => {
            const mustCall = a.endsWith("()") || a.endsWith("reload");
            const want = a.replace(/\(\)$/, "").split(".");
            // exact path: nothing further along it, and called when it must be
            if (path.length !== want.length || !want.every((w, i) => path[i] === w)) return false;
            if (mustCall && !called) return false;
            if (!mustCall && called) return false;
            // the call's result may only be passed on, never read from
            if (mustCall && ts.isPropertyAccessExpression(top.parent.parent) && top.parent.parent.expression === top.parent) return false;
            return true;
          });
          if (!ok) say(node, `uses ${[node.text, ...path].join(".")}`);
        }

        if (ts.isPropertyAccessExpression(p) && p.name === node && GLOBAL_PROPS.has(node.text)) {
          const base = p.expression;
          const reloadOk = node.text === "location" && ts.isIdentifier(base) && ["globalThis", "window"].includes(base.text) &&
            ts.isPropertyAccessExpression(p.parent) && p.parent.name.text === "reload";
          if (!reloadOk) say(node, `reads .${node.text}`);
        }
        if ((ts.isBindingElement(p) && (p.propertyName ?? p.name) === node) && GLOBAL_PROPS.has(node.text)) {
          say(node, `destructures ${node.text}`);
        }
        const destructuredBanned = ts.isBindingElement(p) && !p.propertyName && p.name === node && BANNED.has(node.text);
        if (BANNED.has(node.text) && (!isDeclOrKey || destructuredBanned)) say(node, `uses ${node.text}`);
      }

      // computed access: a literal key naming a banned or global identifier
      if (!isTest && ts.isElementAccessExpression(node)) {
        const k = node.argumentExpression;
        if (ts.isStringLiteralLike(k) && (BANNED.has(k.text) || GLOBAL_PATHS.has(k.text) || GLOBAL_PROPS.has(k.text) || URL_PROPS.has(k.text))) {
          say(node, `indexes ${k.text}`);
        }
      }

      // style objects: URL-capable CSS properties need literal values
      if (!isTest && ts.isPropertyAssignment(node) && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) &&
        CSS_URL_KEY.test(node.name.text) && !ts.isStringLiteralLike(node.initializer) &&
        // keys that are only CSS (backgroundImage, WebkitMaskImage) count anywhere;
        // ordinary data keys (content, src, filter) count only inside style={{…}}
        (CSS_ONLY_KEY.test(node.name.text) || inStyleAttr(node))) {
        say(node, `style ${node.name.text} with a computed value`);
      }

      // JSX that loads URLs
      if (!isTest && (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node))) {
        const tag = node.tagName.getText(sf);
        if (LOADING_TAGS.has(tag)) say(node, `<${tag}> loads a URL`);
        for (const a of node.attributes.properties) {
          if (ts.isJsxAttribute(a) && ts.isIdentifier(a.name) && URL_ATTRS.has(a.name.text)) {
            say(a, `${a.name.text}= on <${tag}>`);
          }
          if (ts.isJsxAttribute(a) && ts.isIdentifier(a.name) && BANNED.has(a.name.text)) say(a, `${a.name.text}= on <${tag}>`);
          if (ts.isJsxSpreadAttribute(a) && /^[a-z]/.test(tag)) say(a, `spread props on <${tag}>`);
        }
      }

      // strings and templates: external URLs; request types only in reads.ts
      if (ts.isStringLiteralLike(node) && !isTest) {
        if (URLISH(node.text)) say(node, `external URL ${node.text}`);
        if (REQUEST_TYPE.test(node.text)) {
          if (!isReads) say(node, `names request type ${node.text}`);
          else if (!READS_REQUESTS.has(node.text)) say(node, `request type ${node.text} is not allowed`);
        }
      }
      if (ts.isTemplateExpression(node) && !isTest) {
        const text = [node.head.text, ...node.templateSpans.map((s) => s.literal.text)].join("\u0000");
        if (URLISH(node.head.text) || URLISH(text)) say(node, "external URL in a template");
      }

      // d3 and DOM attribute sinks: .attr/.setAttribute with a URL attribute or
      // a computed name; .append/.insert of a loading tag
      if (!isTest && ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const m = node.expression.name.text;
        const a0 = node.arguments[0];
        if (["attr", "attrs", "property", "setAttribute", "setAttributeNS"].includes(m)) {
          const nameArg = m === "setAttributeNS" ? node.arguments[1] : a0;
          if (!nameArg || !ts.isStringLiteralLike(nameArg)) say(node, `.${m}() with a computed name`);
          else if (URL_ATTR_NAME.test(nameArg.text) || /^(on|style$|srcdoc$)/i.test(nameArg.text)) say(node, `.${m}("${nameArg.text}")`);
        }
        if (["append", "insert", "join", "create", "creator"].includes(m) && a0 && ts.isStringLiteralLike(a0)) {
          const tag = a0.text.replace(/^(svg|xhtml):/i, "").toLowerCase();
          if ([...LOADING_TAGS].some((t) => t.toLowerCase() === tag)) say(node, `.${m}("${a0.text}")`);
        }
        if (["append", "insert"].includes(m) && a0 && !ts.isStringLiteralLike(a0)) say(node, `.${m}() with a computed tag`);
        // d3 .style(name, value): a URL-capable property needs a literal value
        if (m === "style" && a0 && ts.isStringLiteralLike(a0) &&
          /image|background|mask|cursor|content|src|filter|list-style|border-image/i.test(a0.text)) {
          const v = node.arguments[1];
          if (!v || !ts.isStringLiteralLike(v)) say(node, `.style("${a0.text}") with a computed value`);
        }
      }
      if (!isTest && ts.isBinaryExpression(node) &&
        node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        const l = node.left;
        const key = ts.isPropertyAccessExpression(l) ? l.name.text
          : ts.isElementAccessExpression(l) && ts.isStringLiteralLike(l.argumentExpression) ? l.argumentExpression.text : null;
        if (key && URL_PROPS.has(key)) say(node, `assigns .${key}`);
        // el.style.<url-capable> = value from data
        if (key && CSS_URL_KEY.test(key) && ts.isPropertyAccessExpression(l) && ts.isPropertyAccessExpression(l.expression) &&
          l.expression.name.text === "style" && !ts.isStringLiteralLike(node.right)) {
          say(node, `assigns style.${key} a computed value`);
        }
        if (ts.isElementAccessExpression(l) && !ts.isStringLiteralLike(l.argumentExpression) && !ts.isNumericLiteral(l.argumentExpression)) {
          say(node, "assigns through a computed key");
        }
      }

      // d3's bare create("tag") / creator("tag")
      if (!isTest && ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
        ["create", "creator"].includes(node.expression.text)) {
        const a0 = node.arguments[0];
        const tag = a0 && ts.isStringLiteralLike(a0) ? a0.text.replace(/^(svg|xhtml):/i, "").toLowerCase() : null;
        if (tag === null) say(node, `${node.expression.text}() with a computed tag`);
        else if ([...LOADING_TAGS].some((t) => t.toLowerCase() === tag)) say(node, `${node.expression.text}("${a0!.getText().slice(1, -1)}")`);
      }

      // a module reads only its own records (Command reads everyone's for attention)
      if (!isTest && mine && mine !== "command" && ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
        node.expression.text === "useRecords") {
        const a0 = node.arguments[0];
        if (!a0 || !ts.isStringLiteralLike(a0) || a0.text !== mine) say(node, `module ${mine} reads records owned by another module`);
      }

      // timers with code strings
      if (!isTest && ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
        ["setTimeout", "setInterval"].includes(node.expression.text) && node.arguments[0] &&
        !ts.isArrowFunction(node.arguments[0]) && !ts.isFunctionExpression(node.arguments[0]) &&
        !ts.isIdentifier(node.arguments[0])) {
        say(node, `${node.expression.text} with a non-function first argument`);
      }

      // reads.ts: useRequest only with a literal, allowed request type
      if (isReads && ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "useRequest") {
        const a = node.arguments[0];
        if (!a || !ts.isStringLiteral(a) || !READS_REQUESTS.has(a.text)) say(node, "useRequest needs a literal, allowed request type");
      }

      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return problems;
}
