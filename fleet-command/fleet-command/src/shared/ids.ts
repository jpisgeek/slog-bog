// Stable record IDs shared by attention items, links and (later) pushes:
// "<source>:<name>[:<facet>]", e.g. "check:example-host:disk".
// One ID names one thing everywhere.

// Long enough for any part safeId builds (160 characters, each at most 7 once encoded).
const PART = /^[^\s]{1,1200}$/;

export function recordId(source: string, name: string, facet?: string): string {
  for (const p of [source, name, ...(facet === undefined ? [] : [facet])]) {
    if (!PART.test(p)) throw new Error(`bad id part: ${JSON.stringify(p)}`);
  }
  const enc = (s: string) => s.replace(/%/g, "%25").replace(/:/g, "%3A");
  return [source, name, facet].filter((p) => p !== undefined).map((p) => enc(p!)).join(":");
}

export function parseRecordId(id: string): { source: string; name: string; facet?: string } | null {
  const parts = id.split(":");
  if (parts.length < 2 || parts.length > 3 || parts.some((p) => !p)) return null;
  const dec = (s: string) => s.replace(/%3A/g, ":").replace(/%25/g, "%");
  const [source, name, facet] = parts.map(dec);
  return facet === undefined ? { source, name } : { source, name, facet };
}
