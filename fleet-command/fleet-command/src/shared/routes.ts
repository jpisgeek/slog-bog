// Module registry and the route switch on useSwamp().path (no router: app guide).
// The full ten-module map. Modules not built in this release are "planned":
// they show on the map and tiles with a one-line description, and make no reads.
export const MODULES = [
  { id: "command", n: "01", title: "Command", path: "/", built: true },
  { id: "hosts", n: "02", title: "Hosts", path: "/hosts", built: true },
  { id: "runs", n: "03", title: "Runs and Schedules", path: "/runs", built: false },
  { id: "agents", n: "04", title: "Agents", path: "/agents", built: false },
  { id: "security", n: "05", title: "Security", path: "/security", built: false },
  { id: "services", n: "06", title: "Services", path: "/services", built: false },
  { id: "software", n: "07", title: "Software", path: "/software", built: false },
  { id: "quest", n: "08", title: "Quest", path: "/quest", built: true },
  { id: "network", n: "09", title: "Network", path: "/network", built: false },
  { id: "inventory", n: "10", title: "Inventory", path: "/inventory", built: false },
] as const;

export type ModuleId = (typeof MODULES)[number]["id"];

/** Modules this release builds; every other module is planned. */
export const BUILT: ReadonlySet<ModuleId> = new Set(MODULES.filter((m) => m.built).map((m) => m.id));
export const isBuilt = (id: ModuleId): boolean => BUILT.has(id);

/** What every module's default export receives. */
export interface ModuleProps {
  rest: string[];
  query: URLSearchParams;
}

export interface Route {
  module: ModuleId;
  /** Segments after the module, e.g. ["example-host"] for /hosts/example-host. */
  rest: string[];
  query: URLSearchParams;
}

const IDS = new Set<string>(MODULES.map((m) => m.id));

export function parseRoute(path: string): Route {
  const raw = path || "/";
  const q = raw.indexOf("?");
  const pathname = q === -1 ? raw : raw.slice(0, q);
  const search = q === -1 ? "" : raw.slice(q + 1);
  const segs = pathname.split("/").filter(Boolean).map(safeDecode);
  const first = segs[0];
  const query = new URLSearchParams(search);
  if (first && IDS.has(first) && first !== "command") {
    return { module: first as ModuleId, rest: segs.slice(1), query };
  }
  return { module: "command", rest: first === "command" ? segs.slice(1) : segs, query };
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/**
 * Builds a path the host's navigate() accepts (see isSafePath). Command's own
 * sub-paths are emitted as /command/<rest> so they never collide with a module.
 * Throws rather than return a path the host would silently drop.
 */
export function buildPath(
  module: ModuleId,
  rest: string[] = [],
  query?: Record<string, string>,
): string {
  const segs = rest.map((s) => {
    if (s === "" || s === "." || s === "..") {
      throw new Error(`unsafe path segment: ${JSON.stringify(s)}`);
    }
    return encodeURIComponent(s);
  });
  const base = module === "command" ? (segs.length ? "/command" : "") : `/${module}`;
  let p = base + (segs.length ? "/" + segs.join("/") : "");
  if (p === "") p = "/";
  if (query && Object.keys(query).length) {
    p += "?" + new URLSearchParams(query).toString();
  }
  if (!isSafePath(p)) throw new Error(`unsafe path: ${p}`);
  return p;
}

/**
 * The host's own check on navigate(), ported from the dashboard bundle
 * (index-LtbccgCg.js, `tD`): at most 2000 characters; the WHOLE string,
 * query included, is decoded first (a decode error fails); the decoded
 * string must start with one "/", contain no backslash, and have no "." or
 * ".." segment anywhere.
 */
export function isSafePath(p: string): boolean {
  if (p.length > 2000) return false;
  let d: string;
  try {
    d = decodeURIComponent(p);
  } catch {
    return false;
  }
  return /^\/[^\\]*$/.test(d) && !d.startsWith("//") &&
    !d.split("/").some((n) => n === "." || n === "..");
}
