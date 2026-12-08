// Hosts: is every machine up and within capacity, and what has each one raised?
// The list groups hosts from ONE fleet status snapshot (never merged across
// producers); a host opens its own view.
import { useSwamp } from "@swamp-club/app-sdk/react";
import { type Item, LEVEL_ORDER, rank, worst } from "../../shared/attention.ts";
import { Freshness, StatusMark } from "../../shared/ui.tsx";
import { buildPath, type ModuleProps } from "../../shared/routes.ts";
import { checksFor, type Host, hostLevel, noHostsText, useHosts } from "./useHosts.ts";

function Problems({ errors, notes = [] }: { errors: string[]; notes?: string[] }) {
  return (
    <>
      {errors.length > 0 && <p className="cc-note" role="status">Couldn't read {errors.join(", ")}. Hosts below may be incomplete.</p>}
      {notes.map((n) => <p key={n} className="cc-note" role="status">{n}</p>)}
    </>
  );
}

function HostRow({ h, checks, healthFailed }: { h: Host; checks: Item[]; healthFailed: boolean }) {
  const { navigate } = useSwamp();
  const level = hostLevel(h, checks, healthFailed);
  return (
    <li>
      <button type="button" className="cc-row-btn" onClick={() => navigate(buildPath("hosts", [h.id]))}>
        <span className="cc-row-mark"><StatusMark level={level} /></span>
        <span className="cc-row-body">
          <span className="cc-row-title">{h.label}</span>
          <span className="cc-row-ev">{h.item.level === "ok" ? [h.kind, h.collector].filter(Boolean).join(", ") || "Healthy" : h.item.title.replace(`${h.label}: `, "")}</span>
        </span>
        <span className="cc-row-meta">
          {h.issues.length > 0 && <span>{h.issues.length} {h.issues.length === 1 ? "issue" : "issues"}</span>}
          <Freshness at={h.checkedAt} />
        </span>
      </button>
    </li>
  );
}

const n = (v: number | null) => (v === null ? "?" : String(v));

function ItemList({ items }: { items: Item[] }) {
  const { navigate } = useSwamp();
  return (
    <ol className="cc-rows">
      {items.map((i) => (
        <li key={i.id}>
          <button type="button" className="cc-row-btn" onClick={() => navigate(i.path)}>
            <span className="cc-row-mark"><StatusMark level={i.level} /></span>
            <span className="cc-row-body">
              <span className="cc-row-title">{i.title}</span>
              <span className="cc-row-ev">{i.evidence}</span>
            </span>
            <span className="cc-row-meta"><Freshness at={i.observedAt} /></span>
          </button>
        </li>
      ))}
    </ol>
  );
}

/** The no-hosts card: its text says which cause (see noHostsText). */
function NoHosts({ fleet }: { fleet: { error: boolean; empty: boolean; unusable: string | null } }) {
  return <section className="cc-card"><StatusMark level="stale" /><p>{noHostsText(fleet)}</p></section>;
}

const DEFERRED = "Trends and more host sources arrive in a later version of Hosts.";

function FleetList() {
  const { hosts, checks, shown, healthFailed, totals, totalsOld, generatedAt, errors, loading, fleet, unmatched, gaps, producer, notes } = useHosts();
  if (loading) return <p className="cc-dim">Reading hosts…</p>;
  const groups = [...new Set(hosts.map((h) => h.group))].sort();
  return (
    <div className="cc-stack">
      <header>
        <h1 className="cc-h1">Hosts</h1>
        {hosts.length > 0 && (
          <p className="cc-dim">
            {shown.healthy} healthy, {shown.attention} need attention, {shown.noData} without data,
            of {totals.configured === null ? String(hosts.length) : n(totals.configured)} configured. Scanned <Freshness at={generatedAt} />.
            {totalsOld && " These totals come from an old scan; rows show no fresh data."}
          </p>
        )}
        {producer && <p className="cc-dim">{producer}</p>}
      </header>
      <Problems errors={errors} notes={notes} />
      {!hosts.length && <NoHosts fleet={fleet} />}
      {gaps.length > 0 && <ItemList items={gaps} />}
      {groups.map((g) => {
        const inGroup = hosts.filter((h) => h.group === g)
          .sort((a, b) => LEVEL_ORDER.indexOf(hostLevel(a, checks, healthFailed)) - LEVEL_ORDER.indexOf(hostLevel(b, checks, healthFailed)) || a.label.localeCompare(b.label));
        return (
          <section key={g} aria-label={g}>
            <h2 className="cc-h2">{g}</h2>
            <ol className="cc-rows">{inGroup.map((h) => <HostRow key={h.id} h={h} checks={checksFor(checks, h)} healthFailed={healthFailed} />)}</ol>
          </section>
        );
      })}
      {unmatched.length > 0 && (
        <section aria-labelledby="h-other">
          <h2 id="h-other" className="cc-h2">Other checks</h2>
          <p className="cc-dim">Checks for hosts the fleet status snapshot doesn't list.</p>
          <ItemList items={rank(unmatched)} />
        </section>
      )}
      <p className="cc-dim">{DEFERRED}</p>
    </div>
  );
}

function HostDetail({ id }: { id: string }) {
  const { hosts, checks, errors, loading, fleet, notes } = useHosts();
  if (loading) return <p className="cc-dim">Reading {id}…</p>;
  const h = hosts.find((x) => x.id === id);
  if (!h) {
    const own = rank(checksFor(checks, { id, label: id }));
    return (
      <div className="cc-stack">
        <h1 className="cc-h1">{id}</h1>
        <Problems errors={errors} notes={notes} />
        {fleet.error || fleet.unusable ? <NoHosts fleet={fleet} />
          : <p className="cc-dim">The fleet status snapshot shown doesn't list a host with this id{own.length ? ", but these checks name it" : ". It may have been renamed or removed from the fleet"}.</p>}
        {own.length > 0 && <ItemList items={own} />}
      </div>
    );
  }
  const mine = rank([h.item, ...checksFor(checks, h)]);
  return (
    <div className="cc-stack">
      <header>
        <h1 className="cc-h1">{h.label}</h1>
        <p className="cc-dim">{[h.group, h.kind, h.collector && `collected by ${h.collector}`].filter(Boolean).join(", ")}. Checked <Freshness at={h.checkedAt} />.</p>
      </header>
      <Problems errors={errors} notes={notes} />
      <section aria-labelledby="h-state">
        <h2 id="h-state" className="cc-h2">State</h2>
        <ol className="cc-rows">
          {mine.map((i) => (
            <li key={i.id} className="cc-row-static">
              <span className="cc-row-mark"><StatusMark level={i.level} /></span>
              <span className="cc-row-body">
                <span className="cc-row-title">{i.title}</span>
                <span className="cc-row-ev">{i.evidence}</span>
                {i.action && <span className="cc-row-act">{i.action}</span>}
              </span>
              <span className="cc-row-meta"><Freshness at={i.observedAt} /></span>
            </li>
          ))}
        </ol>
      </section>
      <section aria-labelledby="h-events">
        <h2 id="h-events" className="cc-h2">Events this cycle</h2>
        {h.issues.length || h.reason ? (
          <ul className="cc-list">
            {h.reason && <li>Collector: {h.reason}</li>}
            {h.issues.map((x, n) => <li key={n}>{x}</li>)}
          </ul>
        ) : <p className="cc-dim">No issues or collector reasons in the latest cycle.</p>}
        {h.note && <p className="cc-dim">{h.note}</p>}
      </section>
      <p className="cc-dim">{DEFERRED}</p>
    </div>
  );
}

export default function HostsModule({ rest }: ModuleProps) {
  return rest[0] ? <HostDetail id={rest[0]} /> : <FleetList />;
}
