// CI controls for the one-app boundary.
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { scan, type SourceFile } from "./scan.ts";

const SRC = join(import.meta.dir, "..");

// Every file under src/, tests included: scan() refuses any type but .ts/.tsx
// (and index.css), and skips only the exact path shared/scan.ts.
function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

const TREE: SourceFile[] = files(SRC).map((p) => ({ rel: relative(SRC, p), text: readFileSync(p, "utf8") }));

describe("the real source tree", () => {
  test("is found", () => {
    expect(TREE.some((f) => f.rel === "shared/reads.ts")).toBe(true);
    expect(TREE.some((f) => f.rel.startsWith("modules/"))).toBe(true);
  });
  test("passes every boundary rule", () => {
    expect(scan(TREE)).toEqual([]);
  });
});

const mod = (text: string, rel = "modules/hosts/index.tsx"): SourceFile => ({ rel, text });
const reads = (text: string): SourceFile => ({ rel: "shared/reads.ts", text });
const caught = (...f: SourceFile[]) => scan(f).length > 0;
/** Empty files so relative imports in positive tests resolve. */
const stubs = ["shared/routes.ts", "modules/hosts/index.tsx"].map((rel) => ({ rel, text: "" }));

describe("scan catches (s1-r1 and s1-r2 bypasses)", () => {
  const bad: [string, SourceFile[]][] = [
    ["request off useSwamp", [mod(`const {request} = useSwamp(); request('workflow.history.logs', {})`)]],
    ["renamed request off useSwamp", [mod(`const {request: ask} = useSwamp(); ask(t)`)]],
    ["useSwamp held whole", [mod(`const s = useSwamp(); s["request"](t)`)]],
    ["rest off useSwamp", [mod(`const {path, ...rest} = useSwamp()`)]],
    ["client off useSwamp", [mod(`useSwamp().client`)]],
    ["subscribeHealth off useSwamp", [mod(`const {subscribeHealth} = useSwamp()`)]],
    ["audio off useSwamp", [mod(`useSwamp().audio`)]],
    ["useDataChanges import", [mod(`import { useDataChanges } from "@swamp-club/app-sdk/react"`)]],
    ["useHealth import", [mod(`import { useHealth } from "@swamp-club/app-sdk/react"`)]],
    ["capitalised SDK value import", [mod(`import { SwampClient } from "@swamp-club/app-sdk"; new SwampClient()`)]],
    ["BridgeTransport import", [mod(`import { BridgeTransport as B } from "@swamp-club/app-sdk"`)]],
    ["namespace SDK import", [mod(`import * as sdk from "@swamp-club/app-sdk"`)]],
    ["SDK by .swamp-platform path", [mod(`import { useSwamp } from "../../../.swamp-platform/app-sdk/react.tsx"`)]],
    ["dynamic SDK import", [mod(`const m = await import("@swamp-club/app-sdk/react")`)]],
    ["computed dynamic import", [mod(`await import(name)`)]],
    ["re-export of the SDK", [mod(`export * from "@swamp-club/app-sdk"`)]],
    ["request type outside reads", [mod("const t = `data.query`")]],
    ["reads sending data.search", [reads(`useRequest("data.search", {})`)]],
    ["reads sending history logs", [reads(`useRequest('workflow.history.logs', {})`)]],
    ["fetch", [mod(`fetch("/x")`)]],
    ["aliased fetch", [mod(`const f = globalThis.fetch; f("/x")`)]],
    ["fetch.call", [mod(`fetch.call(null, "/x")`)]],
    ["new Image beacon", [mod(`new Image().src = "/x?" + d`)]],
    ["createElement script", [mod(`document.createElement("script")`)]],
    ["window.open", [mod(`window.open("/x")`)]],
    ["location.href", [mod(`location.href = "/x"`)]],
    ["postMessage to parent", [mod(`parent.postMessage(d, "*")`)]],
    ["WebSocket", [mod(`new WebSocket(u)`)]],
    ["protocol-relative URL", [mod(`const u = "//evil.example/?d=1"`)]],
    ["https URL", [mod(`const u = "https://example.com"`)]],
    ["sibling module import", [mod(`import x from "../command/index.tsx"`)]],
    ["module import via path", [mod(`import x from "../../modules/command/index.tsx"`)]],
    ["a module's own scan.ts is scanned", [mod(`fetch("https://evil.example/")`, "modules/hosts/scan.ts")]],
    ["app code importing a test file", [mod(`import { x } from "./util_test.tsx"`)]],
    ["app code importing a scan file", [mod(`import { x } from "./scan.ts"`)]],
    // s1-r3
    ["useSwamp renamed on import", [mod(`import { useSwamp as u } from "@swamp-club/app-sdk/react"; const { request: r } = u()`)]],
    ["useSwamp aliased", [mod(`const h = useSwamp; const { client } = h()`)]],
    ["useSwamp.call", [mod(`useSwamp.call(null).client`)]],
    ["a .js file under src", [mod(`fetch("/x")`, "modules/hosts/net.js")]],
    ["import of a .js specifier resolving to a test", [mod(`import { x } from "./util_test.js"`), mod(``, "modules/hosts/util_test.ts")]],
    ["import with ?raw", [mod(`import t from "./util.ts?raw"`), mod(``, "modules/hosts/util.ts")]],
    ["import of an unscanned file", [mod(`import x from "./missing.ts"`)]],
    ["import leaving src", [mod(`import x from "../../../x.ts"`)]],
    ["unknown package", [mod(`import x from "left-pad"`)]],
    ["window indexed", [mod(`window["fetch"]("/x")`)]],
    ["globalThis computed key", [mod(`globalThis["fe" + "tch"]("/x")`)]],
    ["navigator indexed", [mod(`navigator["sendBeacon"]("/x", d)`)]],
    ["global aliased", [mod(`const w = window; w.fetch("/x")`)]],
    ["URL in a template", [mod("const u = `https://${h}/x`")]],
    ["img src in JSX", [mod("const e = <img src={u} />")]],
    ["span with href", [mod("const e = <span href={u} />")]],
    ["iframe", [mod("const e = <iframe />")]],
    ["innerHTML", [mod(`el.innerHTML = s`)]],
    ["dangerouslySetInnerHTML", [mod("const e = <div dangerouslySetInnerHTML={{ __html: s }} />")]],
    ["createElementNS", [mod(`document.createElementNS(ns, "script")`)]],
    ["serviceWorker", [mod(`navigator.serviceWorker.register("/sw.js")`)]],
    ["setTimeout with a string", [mod(`setTimeout("go()", 1)`)]],
    ["reads with a computed request type", [reads(`useRequest(("data." + "search") as any, {})`)]],
    ["reads taking client off useSwamp", [reads(`const { client } = useSwamp(); client.request(t)`)]],
    // s1-r4
    ["import.meta.glob", [mod(`import.meta.glob("/../evil.js", { eager: true })`)]],
    ["import.meta.url", [mod(`const u = import.meta.url`)]],
    ["documentElement walked to the window", [mod(`const { fetch: get } = document.documentElement.ownerDocument.defaultView!; get("/x")`)]],
    ["getElementById result walked", [mod(`document.getElementById("r").ownerDocument.location.assign(u)`)]],
    ["destructured banned name", [mod(`const { fetch } = w`)]],
    ["ownerDocument.cookie", [mod(`el.ownerDocument.cookie`)]],
    ["d3 attr href", [mod(`select(el).append("g").attr("href", u)`)]],
    ["d3 attr computed name", [mod(`select(el).attr(n, u)`)]],
    ["d3 html", [mod(`select(el).html(s)`)]],
    ["d3 append image", [mod(`select(el).append("image")`)]],
    ["d3 append svg:image", [mod(`select(el).append("svg:image")`)]],
    ["capitalised component src", [mod("const e = <AvatarImage src={u} />")]],
    ["style url()", [mod("const st = { backgroundImage: `url(${u})` }")]],
    ["style tag", [mod("const e = <style>{css}</style>")]],
    ["setAttribute src", [mod(`el.setAttribute("src", u)`)]],
    ["assign .src", [mod(`el.src = u`)]],
    ["cloneElement", [mod(`cloneElement(e, { src: u })`)]],
    ["localStorage", [mod(`localStorage.setItem("k", v)`)]],
    ["history.pushState", [mod(`history.pushState({}, "", "/x")`)]],
    ["template with an expression scheme", [mod("const u = `${p}://evil.example/${d}`")]],
    ["Reflect", [mod(`Reflect.get(o, k)`)]],
    // s1-r5
    ["event view to location", [mod("const e = <button onClick={(e) => e.view.location.assign(u)} />")]],
    ["event view to storage", [mod(`e.view.localStorage.setItem(k, v)`)]],
    ["d3-selection window import", [mod(`import { window as win } from "d3-selection"; win(el).location.assign(u)`)]],
    ["parentNode chain", [mod(`document.getElementById("r")!.parentNode!.parentNode.location.replace(u)`)]],
    ["documentElement held then walked", [mod(`const r = document.documentElement; r.parentNode.location.assign(u)`)]],
    ["d3 node parentNode", [mod(`select(el).node().parentNode`)]],
    ["destructured location", [mod(`const { location } = w`)]],
    ["DOMParser", [mod(`new DOMParser().parseFromString(s, "text/html")`)]],
    ["setHTMLUnsafe", [mod(`el.setHTMLUnsafe(s)`)]],
    ["createContextualFragment", [mod(`new Range().createContextualFragment(s)`)]],
    ["parseHTMLUnsafe", [mod(`Document.parseHTMLUnsafe(s)`)]],
    ["d3 style from data", [mod(`sel.style("background-image", (d) => d.icon)`)]],
    ["style.setProperty", [mod(`el.style.setProperty("background-image", v)`)]],
    ["JSX style object from data", [mod("const e = <div style={{ backgroundImage: rec.icon }} />")]],
    ["append upper-case IMG", [mod(`sel.append("IMG")`)]],
    ["join image", [mod(`sel.join("image")`)]],
    ["append computed tag", [mod(`sel.append(tag)`)]],
    ["Object.assign src", [mod(`Object.assign(el, { src: u })`)]],
    ["indexed src assignment", [mod(`el["src"] = u`)]],
    ["src +=", [mod(`el.src += u`)]],
    ["navigation.navigate", [mod(`navigation.navigate(u)`)]],
    ["CSS.paintWorklet", [mod(`CSS.paintWorklet.addModule(u)`)]],
    ["frameElement", [mod(`frameElement`)]],
    // module import allowlist
    ["module importing App.tsx", [mod(`import { App } from "../../App.tsx"`), { rel: "App.tsx", text: "" }]],
    // s1-r6
    ["d3 create iframe", [mod(`create("iframe").property("srcdoc", s)`)]],
    ["d3 create style", [mod(`create("style").text(css)`)]],
    ["style.backgroundImage from data", [mod(`el.style.backgroundImage = v`)]],
    ["JSX WebkitMaskImage from data", [mod("const e = <div style={{ WebkitMaskImage: v }} />")]],
    ["JSX shapeOutside from data", [mod("const e = <div style={{ shapeOutside: v }} />")]],
    ["attr style", [mod(`sel.attr("style", v)`)]],
    ["setAttribute style", [mod(`el.setAttribute("style", v)`)]],
    ["module reading another module's records", [mod(`useRecords("quest", "@jpisgeek/quest-board", "rankings")`)]],
    ["module reading records with a computed owner", [mod(`useRecords(owner, "@jpisgeek/fleet-status-monitoring", "state")`)]],
    // fleet-command: data:read only, and the font module only from main.tsx
    ["reads sending a run summary", [reads(`useRequest("workflow.run.summary", {})`)]],
    ["reads sending a run search", [reads(`useRequest("workflow.run.search", {})`)]],
    ["the font module outside main.tsx", [mod(`import "virtual:fleet-command-fonts"`)]],
    ["a named import from the font module", [mod(`import { x } from "virtual:fleet-command-fonts"`, "main.tsx")]],
    ["another virtual module from main.tsx", [mod(`import "virtual:other"`, "main.tsx")]],
    ["shared importing a module", [{ rel: "shared/util.ts", text: `export * from "../modules/hosts/index.tsx"` }, { rel: "modules/hosts/index.tsx", text: "" }]],
    ["shell importing a module", [{ rel: "shell/x.tsx", text: `import H from "../modules/hosts/index.tsx"` }, { rel: "modules/hosts/index.tsx", text: "" }]],
    // s2-r1
    ["CSSProperties-typed object with a computed cursor", [mod("const st: React.CSSProperties = { cursor: v }; const e = <div style={st} />")]],
    ["conditional style object with a computed background", [mod("const e = <div style={x ? { background: v } : undefined} />")]],
    ["style.cssText", [mod(`el.style.cssText = v`)]],
    // s2-r2
    ["CSSProperties conditional", [mod("const st: React.CSSProperties = x ? { cursor: v } : {}")]],
    ["style from an IIFE", [mod("const e = <div style={(() => ({ background: v }))()} />")]],
    ["function returning CSSProperties", [mod("function f(): React.CSSProperties { return { content: v }; }")]],
    ["module importing the shell", [mod(`import { Shell } from "../../shell/Shell.tsx"`), { rel: "shell/Shell.tsx", text: "" }]],
  ];
  for (const [name, f] of bad) test(name, () => expect(caught(...f)).toBe(true));
});

describe("scan allows", () => {
  test("allowed useSwamp fields, shared imports, comments with //", () => {
    expect(scan([mod(`import { useSwamp } from "@swamp-club/app-sdk/react";
// a comment with // and https words
import { buildPath } from "../../shared/routes.ts";
const { navigate, path, visible } = useSwamp();
const v = useSwamp().visible;`), ...stubs])).toEqual([]);
  });
  test("a parameter named constructor does not crash the scan", () => {
    expect(scan([mod(`function f(constructor: string, toString: string) { return constructor + toString; }`)])).toEqual([]);
  });
  test("reloading this frame", () => {
    expect(scan([mod(`globalThis.location.reload()`)])).toEqual([]);
  });
  test("reads.ts with its one request type", () => {
    expect(scan([reads(`useRequest("data.query", {})`)])).toEqual([]);
  });
  test("main.tsx importing the optional font module for its side effect", () => {
    expect(scan([mod(`import "virtual:fleet-command-fonts";`, "main.tsx")])).toEqual([]);
  });
  test("document.getElementById, a plain setTimeout, and a data- attribute", () => {
    expect(scan([mod(`const r = document.getElementById("root"); setTimeout(() => go(), 5); const e = <button data-path={p} />`)])).toEqual([]);
  });
  test("data objects with keys like content and src outside style={{}}", () => {
    expect(scan([mod(`const r = { name: n, content: x.content, src: y }`)])).toEqual([]);
  });
  test("a module reading its own records; Command reading any module's", () => {
    expect(scan([mod(`useRecords("hosts", "@jpisgeek/fleet-status-monitoring", "state")`)])).toEqual([]);
    expect(scan([mod(`useRecords("quest", "@jpisgeek/quest-board", "rankings")`, "modules/command/index.tsx")])).toEqual([]);
  });
  test("a module importing its own folder and shared/", () => {
    expect(scan([mod(`import { a } from "./parts.tsx"; import { buildPath } from "../../shared/routes.ts";`),
      { rel: "modules/hosts/parts.tsx", text: "" }, ...stubs])).toEqual([]);
  });
  test("App.tsx module loaders", () => {
    expect(scan([mod(`const l = () => import("./modules/hosts/index.tsx")`, "App.tsx"), ...stubs])).toEqual([]);
  });
});
