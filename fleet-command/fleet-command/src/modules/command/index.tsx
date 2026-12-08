// Command: what needs you, across every built module, worst first.
import { useSwamp } from "@swamp-club/app-sdk/react";
import { type Item, type Level, LEVEL_LABEL, tally, worst } from "../../shared/attention.ts";
import { Freshness, StatusMark } from "../../shared/ui.tsx";
import { isBuilt, MODULES, type ModuleId, type ModuleProps } from "../../shared/routes.ts";
import { type NodeState, SystemMap } from "./SystemMap.tsx";
import { useAttention } from "./useAttention.ts";

const NEEDS_YOU: readonly Level[] = ["act", "stale", "plan"];

function states(items: readonly Item[]): Record<ModuleId, NodeState> {
  return Object.fromEntries(MODULES.map((m) => {
    const mine = items.filter((i) => i.module === m.id);
    // planned modules have no rules and no reads: they show as planned, never a level
    const level = isBuilt(m.id) && m.id !== "command" ? worst(mine) : null;
    return [m.id, { level, count: level ? tally(mine)[level] : 0 }];
  })) as Record<ModuleId, NodeState>;
}

function Row({ item }: { item: Item }) {
  const { navigate } = useSwamp();
  return (
    <li className="cc-row">
      <button type="button" className="cc-row-btn" onClick={() => navigate(item.path)}>
        <span className="cc-row-mark"><StatusMark level={item.level} /></span>
        <span className="cc-row-body">
          <span className="cc-row-title">{item.title}</span>
          <span className="cc-row-ev">{item.evidence}</span>
          {item.action && <span className="cc-row-act">{item.action}</span>}
        </span>
        <span className="cc-row-meta">
          <span className="cc-row-mod">{MODULES.find((m) => m.id === item.module)?.title}</span>
          <Freshness at={item.observedAt} />
        </span>
      </button>
    </li>
  );
}

function Tiles({ st }: { st: Record<ModuleId, NodeState> }) {
  const { navigate } = useSwamp();
  return (
    <ul className="cc-tiles" aria-label="Modules">
      {MODULES.filter((m) => m.id !== "command").map((m) => {
        const s = st[m.id];
        return (
          <li key={m.id}>
            <button type="button" className={`cc-tile cc-tile-${s.level ?? "idle"}`} onClick={() => navigate(m.path)}>
              <span className="cc-tile-title">{m.title}</span>
              {s.level ? <StatusMark level={s.level} label={`${LEVEL_LABEL[s.level]}${s.count > 1 ? ` (${s.count})` : ""}`} />
                : <span className="cc-dim">Planned</span>}
            </button>
          </li>
        );
      })}
    </ul>
  );
}

export default function CommandModule(_: ModuleProps) {
  const { items, loading, notes } = useAttention();
  const st = states(items);
  const queue = items.filter((i) => NEEDS_YOU.includes(i.level));
  const rest = items.filter((i) => !NEEDS_YOU.includes(i.level));
  const t = tally(items);
  const focus = queue.find((i) => i.level === "act")?.module ?? null;
  const newest = items.map((i) => i.observedAt).filter(Boolean).sort().at(-1) ?? null;

  return (
    <div className="cc-command">
      <header className="cc-command-head">
        <h1 className="cc-h1">
          {loading ? "Reading the fleet" : queue.length ? `${queue.length} ${queue.length === 1 ? "thing needs" : "things need"} you` : "Nothing needs you"}
        </h1>
        <p className="cc-dim">
          {t.act} act now, {t.stale} without fresh data, {t.plan} to plan. Newest reading <Freshness at={newest} />.
        </p>
      </header>

      {notes.length > 0 && <p className="cc-note" role="status">{notes.join(" ")}</p>}

      <SystemMap states={st} focus={focus} />
      <Tiles st={st} />

      <section aria-labelledby="cc-queue-h">
        <h2 id="cc-queue-h" className="cc-h2">Needs you</h2>
        {loading ? <p className="cc-dim">Reading records…</p>
          : queue.length ? <ol className="cc-rows">{queue.map((i) => <Row key={i.id} item={i} />)}</ol>
          : <p className="cc-dim">Every built module has fresh, healthy data. Open a module to look closer.</p>}
      </section>

      {rest.length > 0 && (
        <details className="cc-more">
          <summary>{t.ok} healthy, {t.fyi} for your information</summary>
          <ol className="cc-rows">{rest.map((i) => <Row key={i.id} item={i} />)}</ol>
        </details>
      )}
    </div>
  );
}
