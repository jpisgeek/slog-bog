import { describe, expect, test } from "bun:test";
import { BUILT, buildPath, isSafePath, MODULES, parseRoute } from "./routes.ts";

describe("parseRoute", () => {
  test("root and unknown paths go to Command", () => {
    expect(parseRoute("/").module).toBe("command");
    expect(parseRoute("").module).toBe("command");
    expect(parseRoute("/nope").module).toBe("command");
  });
  test("module, rest and query", () => {
    const r = parseRoute("/hosts/example-host?alert=a1");
    expect(r.module).toBe("hosts");
    expect(r.rest).toEqual(["example-host"]);
    expect(r.query.get("alert")).toBe("a1");
  });
  test("every registered module round-trips", () => {
    for (const m of MODULES) expect(parseRoute(buildPath(m.id)).module).toBe(m.id);
  });
});

describe("buildPath", () => {
  test("encodes segments and query", () => {
    expect(buildPath("hosts", ["a b"], { host: "x" })).toBe("/hosts/a%20b?host=x");
    expect(buildPath("command")).toBe("/");
  });
  test("Command sub-paths round-trip and never collide with a module", () => {
    expect(buildPath("command", ["hosts"])).toBe("/command/hosts");
    const r = parseRoute(buildPath("command", ["hosts"]));
    expect(r.module).toBe("command");
    expect(r.rest).toEqual(["hosts"]);
  });
  test("refuses what the host's decoded check would drop (r1 finding 1)", () => {
    expect(() => buildPath("hosts", ["x/.."])).toThrow();
    expect(() => buildPath("hosts", ["../etc"])).toThrow();
    expect(() => buildPath("hosts", ["a\\b"])).toThrow();
    expect(() => buildPath("hosts", [], { q: "a/../b" })).toThrow();
    expect(() => buildPath("hosts", [], { q: "a\\b" })).toThrow();
    expect(() => buildPath("hosts", [], { r: "/.." })).toThrow();
  });
  test("ordinary data values still build", () => {
    expect(buildPath("hosts", ["example-host"], { alert: "check:example-host:disk" }))
      .toBe("/hosts/example-host?alert=check%3Aexample-host%3Adisk");
    expect(buildPath("runs", ["2f1c-9a"])).toBe("/runs/2f1c-9a");
  });
  test("refuses unsafe segments", () => {
    for (const bad of ["..", ".", "", "a\\b"]) {
      expect(() => buildPath("hosts", [bad])).toThrow();
    }
  });
  test("isSafePath follows the host's rules", () => {
    expect(isSafePath("/hosts")).toBe(true);
    expect(isSafePath("hosts")).toBe(false);
    expect(isSafePath("//evil")).toBe(false);
    expect(isSafePath("/a/../b")).toBe(false);
    expect(isSafePath("/" + "a".repeat(2000))).toBe(false);
    expect(isSafePath("/hosts/%5C")).toBe(false); // encoded backslash
    expect(isSafePath("/hosts/x%2F..")).toBe(false); // encoded dot segment
    expect(isSafePath("/hosts?q=%2F..")).toBe(false); // query is checked too
    expect(isSafePath("/%E0%A4%A")).toBe(false); // bad encoding
    expect(isSafePath("/%2Fevil")).toBe(false); // decodes to a leading //
  });
});

describe("module map", () => {
  test("keeps all ten modules; this release builds Command, Hosts and Quest", () => {
    expect(MODULES.map((m) => m.id)).toEqual([
      "command", "hosts", "runs", "agents", "security", "services", "software", "quest", "network", "inventory",
    ]);
    expect([...BUILT].sort()).toEqual(["command", "hosts", "quest"]);
  });
});
