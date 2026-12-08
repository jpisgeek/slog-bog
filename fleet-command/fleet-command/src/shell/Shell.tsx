import { Component, type ReactNode, Suspense } from "react";
import { useSwamp } from "@swamp-club/app-sdk/react";
import { buildPath, MODULES, type Route } from "../shared/routes.ts";

interface BoundaryProps {
  id: string;
  retryKey: number;
  onRetry: () => void;
  children: ReactNode;
}

/**
 * A failed chunk download can be cached by the browser for that URL, so a
 * fresh lazy() would fail again; for those, "Try again" reloads the app frame.
 */
export function isChunkLoadError(e: Error): boolean {
  return /Failed to fetch dynamically imported module|Importing a module script failed|error loading dynamically imported module/i
    .test(e.message);
}

/** One module failing shows its own card; the shell and other modules keep working. */
class ModuleBoundary extends Component<BoundaryProps, { error: Error | null }> {
  override state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  override componentDidUpdate(prev: BoundaryProps) {
    const moved = prev.id !== this.props.id || prev.retryKey !== this.props.retryKey;
    if (moved && this.state.error) this.setState({ error: null });
  }
  override render() {
    if (this.state.error) {
      return (
        <section className="cc-card" role="alert">
          <p className="cc-kicker">Module error</p>
          <p>This module failed to load. Other modules still work.</p>
          <button
            type="button"
            className="cc-link"
            onClick={() => (isChunkLoadError(this.state.error!) ? globalThis.location.reload() : this.props.onRetry())}
          >
            Try again
          </button>
        </section>
      );
    }
    return this.props.children;
  }
}

export function Shell(
  { route, onRetry, retryKey, children }: {
    route: Route;
    onRetry: () => void;
    retryKey: number;
    children: ReactNode;
  },
) {
  const { navigate } = useSwamp();
  const current = MODULES.find((m) => m.id === route.module)!;
  // Command has no sub-views yet, so an unknown path just shows Command.
  const crumbs = route.module === "command" ? [] : route.rest;
  return (
    <div className="cc">
      <nav className="cc-bar" aria-label="Modules">
        {MODULES.map((m) => (
          <button
            key={m.id}
            type="button"
            className="cc-tab"
            aria-current={m.id === route.module ? "page" : undefined}
            onClick={() => navigate(buildPath(m.id))}
          >
            <span className="cc-num">{m.n}</span>
            {m.title}
          </button>
        ))}
      </nav>
      <header className="cc-head">
        <p className="cc-kicker">
          {current.n} · {current.title}
          {crumbs.length ? ` / ${crumbs.join(" / ")}` : ""}
        </p>
        {crumbs.length > 0 && (
          <button type="button" className="cc-back" onClick={() => navigate(buildPath(route.module))}>
            Back to {current.title}
          </button>
        )}
      </header>
      <main className="cc-main">
        <ModuleBoundary id={route.module} retryKey={retryKey} onRetry={onRetry}>
          <Suspense fallback={<p className="cc-dim">Loading {current.title}…</p>}>{children}</Suspense>
        </ModuleBoundary>
      </main>
    </div>
  );
}
