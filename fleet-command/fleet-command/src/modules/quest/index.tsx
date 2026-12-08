// Quest: where do you rank on each board, and how fresh is that? The parse is
// shared with Command. The user is whoever the adopter's @jpisgeek/quest-board behavior
// is configured for; the app assumes no username.
import { useCallback, useState } from "react";
import { readErrorText } from "../../shared/attention/common.ts";
import { BOARDS, isStanding, QUEST_SPEC, QUEST_TYPE, questFromRankings, standing } from "../../shared/attention/quest.ts";
import { useGuardedInterval } from "../../shared/motion.ts";
import { Freshness, StatusMark } from "../../shared/ui.tsx";
import type { ModuleProps } from "../../shared/routes.ts";
import { useRecords } from "../../shared/reads.ts";
import { newestContent, truncatedNote } from "../../shared/records.ts";

const fmt = (n: number) => n.toLocaleString("en-US");

export default function QuestModule(_: ModuleProps) {
  const q = useRecords("quest", "@jpisgeek/quest-board", "rankings");
  const [now, setNow] = useState(() => Date.now());
  const tick = useCallback(() => setNow(Date.now()), []);
  useGuardedInterval(tick, 60_000, true);

  if (q.loading && !q.records.length) return <p className="cc-dim">Reading the Quest board…</p>;
  // newest by createdAt, then id, as Command reads it
  const content = newestContent(q.records);
  const s = q.error ? null : content == null ? null : standing(content, now);
  const [item] = questFromRankings(q.error ? null : content, now);

  return (
    <div className="cc-stack">
      <header>
        <h1 className="cc-h1">Quest</h1>
        <p className="cc-dim">
          {s && isStanding(s) ? <>{s.username} on the Swamp Club Quest boards. Observed <Freshness at={s.observedAt} />.</>
            : "Your standing on the Swamp Club Quest boards, for the user set in your @jpisgeek/quest-board behavior."}
        </p>
        {q.truncated && <p className="cc-note" role="status">{truncatedNote(QUEST_TYPE)}</p>}
      </header>

      {q.error ? (
        <p className="cc-note">
          <StatusMark level="stale" /> Couldn't read {QUEST_TYPE} {QUEST_SPEC} records, so there is no standing to show.{" "}
          {readErrorText(q.error)}
        </p>
      ) : !s || !isStanding(s) ? (
        <p className="cc-note"><StatusMark level="stale" /> {s ? s.unusable : item.evidence}</p>
      ) : (
        <>
          {s.stale && <p className="cc-note"><StatusMark level="stale" /> {item.evidence} The ranks below may have changed.</p>}
          <div className="cc-table-wrap">
            <table className="cc-table">
              <thead><tr><th scope="col">Board</th><th scope="col">Rank</th><th scope="col">Standing</th></tr></thead>
              <tbody>
                {s.rows.map(({ board, rank, value }) => (
                  <tr key={board}>
                    <th scope="row">{BOARDS[board]}</th>
                    <td className="cc-num-cell">{rank === null ? "Unranked" : `#${fmt(rank)}`}</td>
                    <td className="cc-num-cell">
                      {value === null ? "Not on this board" : `${fmt(value)} ${board === "streaks" ? (value === 1 ? "day" : "days") : "points"}`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <p className="cc-dim">The board is polled hourly. A snapshot older than 90 minutes shows as no fresh data.</p>
    </div>
  );
}
