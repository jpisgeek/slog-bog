// Shared visual pieces. Status is always a mark plus a word in body text, never
// coloured body text; colour meaning is fixed app-wide
// (Grafana dashboard guidance: consistent colour meaning).
import type { ReactNode } from "react";
import { useSwamp } from "@swamp-club/app-sdk/react";
import { type Level, LEVEL_LABEL } from "./attention.ts";
import { buildPath, type ModuleId } from "./routes.ts";

export const LEVEL_VAR: Record<Level, string> = {
  act: "var(--cc-bad)",
  stale: "var(--cc-warn)",
  plan: "var(--cc-warn)",
  fyi: "var(--cc-text3)",
  ok: "var(--cc-ok)",
};

export function StatusMark({ level, label }: { level: Level; label?: string }) {
  return (
    <span className="cc-status">
      <span
        className={level === "stale" ? "cc-dot cc-dot-hollow" : "cc-dot"}
        style={{ "--dot": LEVEL_VAR[level] } as React.CSSProperties}
        aria-hidden="true"
      />
      {label ?? LEVEL_LABEL[level]}
    </span>
  );
}

/** "4 min ago", from an ISO time; "no data" when absent. */
export function ago(iso: string | null, now = Date.now()): string {
  if (!iso) return "no data";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "no data";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} d ago`;
}

export function Freshness({ at }: { at: string | null }) {
  return (
    <time className="cc-fresh" dateTime={at ?? undefined} title={at ?? "no data"}>
      {ago(at)}
    </time>
  );
}

/** In-app link between modules: always navigate(), never a new tab. */
export function ModuleLink(
  { module, rest, query, children }: {
    module: ModuleId;
    rest?: string[];
    query?: Record<string, string>;
    children: ReactNode;
  },
) {
  const { navigate } = useSwamp();
  const path = buildPath(module, rest, query);
  return (
    <button type="button" className="cc-link" onClick={() => navigate(path)} data-path={path}>
      {children}
    </button>
  );
}

/**
 * Dark only: the host toggles html.dark from its own theme, which
 * would switch the kit's dark: variants under a light host.
 * Keep the class on.
 */
export function forceDark(root: HTMLElement = document.documentElement): () => void {
  const fix = () => {
    if (!root.classList.contains("dark")) root.classList.add("dark");
  };
  fix();
  const obs = new MutationObserver(fix);
  obs.observe(root, { attributes: true, attributeFilter: ["class"] });
  return () => obs.disconnect();
}
