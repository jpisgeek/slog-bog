// Command reads every built module's records through the shared rule tables
// (one code path means one answer) and ranks the result. Planned modules have
// no rules and make no reads.
import { useCallback, useMemo, useState } from "react";
import { type Item, rank } from "../../shared/attention.ts";
import {
  FLEET_SPEC,
  FLEET_TYPE,
  HEALTH_SPEC,
  HEALTH_TYPE,
  hostsFromChecks,
  hostsFromFleetStatus,
} from "../../shared/attention/hosts.ts";
import { QUEST_SPEC, QUEST_TYPE, questFromRankings } from "../../shared/attention/quest.ts";
import { failed } from "../../shared/attention/common.ts";
import { useGuardedInterval } from "../../shared/motion.ts";
import { newestContent, newestPerHostCheck, pickProducer, producerNote, truncatedNote } from "../../shared/records.ts";
import { useRecords } from "../../shared/reads.ts";

export function useAttention() {
  const fleet = useRecords("hosts", "@jpisgeek/fleet-status-monitoring", "state");
  const health = useRecords("hosts", "@jpisgeek/host-health", "summary");
  const quest = useRecords("quest", "@jpisgeek/quest-board", "rankings");

  // Re-judge freshness every 30 s while visible, without refetching.
  const [now, setNow] = useState(() => Date.now());
  const tick = useCallback(() => setNow(Date.now()), []);
  useGuardedInterval(tick, 30_000, true);

  const reads = [fleet, health, quest];
  const loading = reads.some((r) => r.loading && !r.records.length);

  return useMemo(() => {
    const pick = pickProducer(fleet.records, fleet.truncated);
    const newest = newestPerHostCheck(health.records);
    const all: Item[] = [
      ...(fleet.error ? failed("hosts", FLEET_TYPE, FLEET_SPEC, fleet) : hostsFromFleetStatus(pick.snapshot, now)),
      ...(health.error ? failed("hosts", HEALTH_TYPE, HEALTH_SPEC, health)
        : hostsFromChecks(newest.checks, now, false, newest.unkeyed)),
      ...(quest.error ? failed("quest", QUEST_TYPE, QUEST_SPEC, quest) : questFromRankings(newestContent(quest.records), now)),
    ];
    const notes = [
      fleet.error ? null : producerNote(pick),
      ...[fleet, health, quest].map((r, i) => (r.truncated ? truncatedNote([FLEET_TYPE, HEALTH_TYPE, QUEST_TYPE][i]) : null)),
    ].filter((n): n is string => !!n);
    return { items: rank(all), loading, now, notes };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [now, loading, ...reads.map((r) => r.records), ...reads.map((r) => r.error), ...reads.map((r) => r.truncated)]);
}
