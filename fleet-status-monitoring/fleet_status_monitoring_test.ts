import {
  assess,
  type FleetState,
  model as behavior,
  Policy,
  reconcileState,
  summarize,
} from "./fleet_status_monitoring.ts";
import { createFleetHandler } from "./fleet_host.ts";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261105.71";
import { projectObservation } from "./fleet_contract.ts";
import { renderFleet } from "./fleet_view.ts";
import { latestResult, normalize } from "./fleet_system_stats.ts";
import {
  Observation as CollectorObservation,
  Sample,
  Target,
} from "./schema.ts";
import { Observation as ProjectedObservation } from "./fleet_contract.ts";
const check = (ok: unknown) => {
  if (!ok) throw Error("Assertion failed");
};
const now = Date.parse("2026-11-09T12:00:00.000Z");
const cycle = {
  cycleId: "00000000-0000-4000-8000-000000000001",
  startedAt: new Date(now - 2000).toISOString(),
};
const sample = Sample.parse({
  schemaVersion: 1,
  observedAt: new Date(now - 1000).toISOString(),
  family: "macos",
  osName: "macOS",
  osVersion: "test-version",
  kernel: "test-kernel",
  architecture: "arm64",
  logicalCores: 8,
  uptimeSeconds: 500,
  memoryTotalBytes: 16 * 1024 ** 3,
  memoryAvailableBytes: 8 * 1024 ** 3,
  memoryAvailableKind: "estimate",
  diskTotalBytes: 500 * 1024 ** 3,
  diskAvailableBytes: 100 * 1024 ** 3,
  load1: 2,
});
const target = Target.parse({
  id: "example-host",
  label: "Mac Air",
  group: "macos",
  kind: "physical",
  collector: "ssh",
  sourceHost: "example-host",
});
const transport = (
  stdout = JSON.stringify(sample),
  exitCode: number | null = 0,
) => ({
  version: 3,
  workflowRunId: "run-proof",
  attributes: {
    host: "example-host",
    startedAt: cycle.startedAt,
    finishedAt: new Date(now).toISOString(),
    exitCode,
    stdout,
  },
});
const row = () => normalize(target, transport(), cycle, now);
const policy = Policy.parse({});
Deno.test("collector and report projection enforce the same workflow evidence ID limit", () => {
  for (const schema of [CollectorObservation, ProjectedObservation]) {
    const evidence = schema === ProjectedObservation
      ? projectObservation(row())
      : row();
    check(
      schema.safeParse({ ...evidence, sourceWorkflowRunId: "r".repeat(100) })
        .success,
    );
    check(
      !schema.safeParse({ ...evidence, sourceWorkflowRunId: "r".repeat(101) })
        .success,
    );
    check(schema.safeParse({ ...evidence, sourceWorkflowRunId: null }).success);
  }
});
Deno.test("fresh counters normalize with source evidence and assess healthy", () => {
  const r = row();
  check(
    r.sample?.osVersion === "test-version" && r.sourceVersion === 3 &&
      r.sourceWorkflowRunId === "run-proof",
  );
  check(assess(projectObservation(r), policy, now).health === "healthy");
});
Deno.test("ranking validates attempt identity and cannot revive success after a newer malformed payload", () => {
  const good = transport();
  check(
    latestResult([
      { attributes: null },
      { attributes: { host: "example-host", startedAt: 123 } },
      good,
    ], "example-host") === good,
  );
  const malformed = {
    ...transport(),
    attributes: {
      ...transport().attributes,
      startedAt: new Date(now - 1000).toISOString(),
      stdout: 123,
    },
  };
  const latest = latestResult([good, malformed], "example-host");
  check(latest === malformed);
  const result = normalize(target, latest, cycle, now);
  check(result.state === "unavailable" && result.sample === null);
});
Deno.test("an old transport success cannot become a fresh successful scan", () => {
  const raw = transport();
  raw.attributes.startedAt = new Date(now - 5000).toISOString();
  check(normalize(target, raw, cycle, now).state === "unavailable");
});
Deno.test("failed SSH drops old counters instead of reusing them", () => {
  const r = normalize(
    target,
    transport(JSON.stringify(sample), 255),
    cycle,
    now,
  );
  check(r.state === "unreachable" && r.sample === null);
});
Deno.test("unexpected target, malformed output and future clocks fail closed", () => {
  const bad = transport();
  bad.attributes.host = "other";
  check(normalize(target, bad, cycle, now).sample === null);
  check(normalize(target, transport("not json"), cycle, now).sample === null);
  check(
    normalize(
      target,
      transport(
        JSON.stringify({
          ...sample,
          observedAt: new Date(now + 120000).toISOString(),
        }),
      ),
      cycle,
      now,
    ).sample === null,
  );
});
Deno.test("zero headroom is a real alert; null counters are unknown", () => {
  const r = row();
  r.sample = { ...sample, memoryAvailableBytes: 0 };
  check(assess(projectObservation(r), policy, now).health === "attention");
  r.sample = { ...sample, memoryAvailableBytes: null };
  check(assess(projectObservation(r), policy, now).health === "unknown");
});
Deno.test("stale observations are separated from unhealthy or healthy", () => {
  check(
    assess(projectObservation(row()), policy, now + 1900000).health === "stale",
  );
});
Deno.test("unsupported targets remain a coverage gap and are never called offline", () => {
  const r = normalize(
    { ...target, collector: "unconfigured", note: "Collector not configured" },
    undefined,
    cycle,
    now,
  );
  check(assess(projectObservation(r), policy, now).health === "unsupported");
});
Deno.test("OS coverage counts real observations independently of partial health counters", () => {
  const r = row();
  r.sample = { ...sample, memoryAvailableBytes: null };
  const state = summarize(
    {
      cycleId: cycle.cycleId,
      checkedAt: new Date(now).toISOString(),
      systems: [r],
    },
    cycle,
    policy,
    now,
    4,
    "run-proof",
  );
  check(
    state.totals.scanned === 1 && state.totals.healthy === 0 &&
      state.operatingSystems[0].count === 1,
  );
});
Deno.test("different cycles and duplicate identities reject a misleading fleet summary", () => {
  for (
    const raw of [{
      cycleId: crypto.randomUUID(),
      checkedAt: new Date(now).toISOString(),
      systems: [row()],
    }, {
      cycleId: cycle.cycleId,
      checkedAt: new Date(now).toISOString(),
      systems: [row(), row()],
    }]
  ) {
    let failed = false;
    try {
      summarize(raw, cycle, policy, now, 4, null);
    } catch {
      failed = true;
    }
    check(failed);
  }
});
Deno.test("readable HTML escapes labels and embeds exactly the canonical state", () => {
  const r = row();
  r.label = "<img src=x onerror=alert(1)>";
  const state = summarize(
    {
      cycleId: cycle.cycleId,
      checkedAt: new Date(now).toISOString(),
      systems: [r],
    },
    cycle,
    policy,
    now,
    4,
    "run-proof",
  );
  const html = renderFleet(state);
  check(!html.includes("<img src=x"));
  check(html.includes("8.0 GiB / 16.0 GiB"));
  check(
    html.includes('href="/dashboard"') && html.includes('id="filter"') &&
      html.includes("fetch(settings.refreshPath"),
  );
  const embedded = html.match(
    /<script id="fleet-state" type="application\/json">(.*?)<\/script>/s,
  )![1];
  check(JSON.stringify(JSON.parse(embedded)) === JSON.stringify(state));
});
Deno.test("capacity contract rejects free exceeding total and extra private fields", () => {
  check(
    !Sample.safeParse({
      ...sample,
      diskAvailableBytes: sample.diskTotalBytes! + 1,
    }).success,
  );
  check(!Sample.safeParse({ ...sample, username: "unwanted" }).success);
});
Deno.test("begin creates persisted scan identity rather than performing transport", async () => {
  const t = createModelTestContext({ definition: { name: "fleet-health" } });
  const result = await behavior.methods.begin.execute({}, t.context);
  const [write] = t.getWrittenResources();
  check(
    t.getWrittenResources().length === 1 && write.specName === "cycle" &&
      write.name === "cycle",
  );
  check(behavior.resources.cycle.schema.safeParse(write.data).success);
  check(
    result.dataHandles[0] === write.handle &&
      t.getLogsByLevel("info").length === 2,
  );
});

Deno.test("authentication failure is an access gap, not a claim that the system is offline", () => {
  const raw = {
    ...transport("", 255),
    attributes: {
      ...transport("", 255).attributes,
      stderr: "Permission denied (publickey).",
    },
  };
  const r = normalize(target, raw, cycle, now);
  check(
    r.state === "access-required" &&
      assess(projectObservation(r), policy, now).health === "access-required" &&
      r.sample === null,
  );
});

import vm from "node:vm";
function controlsFixture(
  versionMissing = false,
  version: string | null = null,
  stored: (state: FleetState) => unknown = (state) => state,
) {
  const good = row();
  if (versionMissing) good.sample = { ...sample, osVersion: version };
  const access = normalize(
    { ...target, id: "mac-studio", label: "Mac Studio" },
    {
      ...transport("", 255),
      attributes: {
        ...transport("", 255).attributes,
        stderr: "Permission denied",
      },
    },
    cycle,
    now,
  );
  const state = summarize(
    {
      cycleId: cycle.cycleId,
      checkedAt: new Date(now).toISOString(),
      systems: [good, access],
    },
    cycle,
    policy,
    now,
    5,
    "run-proof",
  );
  const html = renderFleet(stored(state) as FleetState);
  // Drive the controls from what the page actually embeds, not from the input.
  const shown: FleetState = JSON.parse(
    html.match(
      /<script id="fleet-state" type="application\/json">([\s\S]*?)<\/script>/,
    )![1],
  );
  const badges = [
    ...html.matchAll(/<article class="system"[^>]*data-health="([^"]+)"/g),
  ]
    .map((m) => m[1]);
  check(
    badges.length === shown.systems.length &&
      badges.every((h, i) => h === shown.systems[i].health),
  );
  const elements = new Map<string, any>();
  for (
    const id of [
      "fleet-state",
      "fleet-view-settings",
      "state-report",
      "query",
      "group",
      "status",
      "filter",
      "refresh",
      "visible-count",
      "empty",
      "scanned",
      "healthy",
      "attention",
      "gaps",
      "action-status",
    ]
  ) {
    elements.set(id, {
      value: ["group", "status"].includes(id) ? "all" : "",
      textContent: id === "fleet-state"
        ? JSON.stringify(shown)
        : id === "fleet-view-settings"
        ? JSON.stringify({ refreshPath: "/fleet/refresh" })
        : "",
      hidden: false,
      disabled: false,
    });
  }
  const cards = shown.systems.map((s) => ({
    dataset: {
      name: s.label.toLowerCase(),
      group: s.group,
      health: s.health,
      observed: s.sample?.observedAt ?? "",
    },
    hidden: false,
    badge: { textContent: s.health, className: s.health },
    querySelector() {
      return this.badge;
    },
  }));
  let clock = now;
  const intervals: Array<() => void> = [];
  let reloads = 0;
  const requests: unknown[] = [];
  class Clock extends Date {
    static override now() {
      return clock;
    }
  }
  const context = {
    document: {
      getElementById: (id: string) => elements.get(id),
      querySelectorAll: () => cards,
    },
    Date: Clock,
    setInterval: (fn: () => void) => intervals.push(fn),
    location: { reload: () => reloads++ },
    fetch: async (...args: unknown[]) => {
      requests.push(args);
      return { ok: true, json: async () => ({ ok: true }) };
    },
  };
  vm.runInNewContext(html.match(/<script>([\s\S]*)<\/script>/)![1], context);
  return {
    state: shown,
    html,
    elements,
    cards,
    intervals,
    advance: (ms: number) => clock += ms,
    requests,
    reloads: () => reloads,
  };
}
Deno.test("actual filter controls narrow systems by name and access status without a request", () => {
  const f = controlsFixture();
  f.elements.get("query").value = "studio";
  f.elements.get("query").oninput();
  check(f.cards[0].hidden && !f.cards[1].hidden);
  f.elements.get("status").value = "healthy";
  f.elements.get("status").onchange();
  check(f.cards.every((c) => c.hidden) && !f.elements.get("empty").hidden);
  check(f.requests.length === 0);
});
Deno.test("actual age timer marks stale counters and updates totals without running checks", () => {
  const f = controlsFixture();
  f.advance(1900000);
  f.intervals[0]();
  check(f.cards[0].dataset.health === "stale");
  check(
    f.elements.get("healthy").textContent === 0 &&
      f.elements.get("scanned").textContent === 0,
  );
  check(f.requests.length === 0);
});
Deno.test("actual refresh button invokes one fixed input-free route and reloads after completion", async () => {
  const f = controlsFixture();
  await f.elements.get("refresh").onclick();
  check(f.requests.length === 1 && f.reloads() === 1);
  const [url, request] = f.requests[0] as [
    string,
    { method: string; body: string },
  ];
  check(
    url === "/fleet/refresh" && request.method === "POST" &&
      request.body === undefined,
  );
});

Deno.test("switching transport methods uses the latest attempt rather than unrelated resource versions", () => {
  const old = {
    ...transport(),
    name: "run-script-example-host",
    version: 99,
    attributes: {
      ...transport().attributes,
      startedAt: new Date(now - 10000).toISOString(),
    },
  };
  const fresh = { ...transport(), name: "run-exec-example-host", version: 1 };
  check(latestResult([old, fresh], "example-host") === fresh);
  check(
    normalize(target, latestResult([old, fresh], "example-host"), cycle, now)
      .state === "observed",
  );
});

Deno.test("missing memory counters cannot hide known disk exhaustion", () => {
  const r = row();
  r.sample = { ...sample, memoryAvailableBytes: null, diskAvailableBytes: 0 };
  const result = assess(projectObservation(r), policy, now);
  check(
    result.health === "attention" &&
      result.issues.includes("Low startup-data disk space"),
  );
});
Deno.test("concurrent workflow evidence cannot be attributed to the latest unrelated scan", () => {
  const r = normalize(target, transport(), {
    ...cycle,
    workflowRunId: "different-run",
  }, now);
  check(r.state === "unavailable" && r.sample === null);
});

Deno.test("an unavailable product version remains a coverage gap in both state and the actual age controls", () => {
  const f = controlsFixture(true);
  check(
    f.elements.get("scanned").textContent === 0 &&
      f.elements.get("healthy").textContent === 0,
  );
});

Deno.test("an empty or whitespace-only OS version is a coverage gap in state and the actual controls", () => {
  for (const version of ["", " ", "\u3000"]) {
    const r = row();
    r.sample = { ...sample, osVersion: version };
    const assessed = assess(projectObservation(r), policy, now);
    check(
      assessed.health === "unknown" &&
        assessed.issues.includes("OS version unavailable"),
    );
    const f = controlsFixture(true, version);
    check(
      f.state.totals.scanned === 0 && f.state.totals.healthy === 0 &&
        f.state.operatingSystems.length === 0,
    );
    check(
      f.elements.get("scanned").textContent === 0 &&
        f.elements.get("healthy").textContent === 0,
    );
  }
  const f = controlsFixture(true, "test-version");
  check(
    f.state.totals.scanned === 1 && f.state.totals.healthy === 1 &&
      f.elements.get("scanned").textContent === 1 &&
      f.elements.get("healthy").textContent === 1,
  );
});

/** An older-style stored snapshot: blank version, stored as healthy, totals inflated. */
function olderSnapshot(state: FleetState, version: string): FleetState {
  return {
    ...state,
    systems: state.systems.map((r, i) =>
      i === 0
        ? {
          ...r,
          health: "healthy" as const,
          issues: [],
          sample: r.sample && { ...r.sample, osVersion: version },
        }
        : r
    ),
    totals: { ...state.totals, scanned: 2, healthy: 2, gaps: 0 },
    operatingSystems: [{ family: "macos", version: version, count: 2 }],
  };
}

Deno.test("an older stored snapshot with a blank OS version marked healthy is re-derived before display", async () => {
  for (const version of ["", " ", "\u3000"]) {
    const f = controlsFixture(false, null, (s) => olderSnapshot(s, version));
    // State embedded in the page: classification and totals agree with systems.
    check(
      f.state.systems[0].health === "unknown" &&
        f.state.systems[0].issues.includes("OS version unavailable"),
    );
    check(
      f.state.totals.configured === 2 && f.state.totals.scanned === 0 &&
        f.state.totals.healthy === 0 && f.state.totals.attention === 0 &&
        f.state.totals.gaps === 2 && f.state.operatingSystems.length === 0,
    );
    // Server-rendered counters and badges.
    check(
      f.html.includes('<strong id="healthy">0</strong>') &&
        f.html.includes('<strong id="scanned">0</strong>') &&
        f.html.includes('<strong id="gaps">2</strong>') &&
        !f.html.includes('class="badge healthy"'),
    );
    // Client-side controls after they run.
    check(
      f.elements.get("scanned").textContent === 0 &&
        f.elements.get("healthy").textContent === 0 &&
        f.elements.get("gaps").textContent === 2,
    );
    // The authenticated host path re-derives the same stored record.
    const h = createFleetHandler({
      reportUrl: "https://example.test/fleet",
      authorize: async () => true,
      readState: async () => olderSnapshot(controlsFixture().state, version),
      refresh: async () => ({ workflowRunId: crypto.randomUUID() }),
    });
    const page = await (await h(new Request("https://example.test/fleet")))
      .text();
    check(
      page.includes('<strong id="healthy">0</strong>') &&
        page.includes('<strong id="scanned">0</strong>') &&
        !page.includes('class="badge healthy"'),
    );
  }
});

Deno.test("stored totals and OS coverage never override the stored systems", () => {
  const fresh = controlsFixture().state;
  const forged = reconcileState({
    ...fresh,
    totals: { configured: 9, scanned: 9, healthy: 9, attention: 0, gaps: 0 },
    operatingSystems: [{ family: "linux", version: "forged", count: 9 }],
  });
  check(JSON.stringify(forged) === JSON.stringify(fresh));
  // A stored attention row with healthy counters is re-assessed as healthy,
  // and a stored healthy row with low disk is re-assessed as attention.
  const lowDisk = reconcileState({
    ...fresh,
    systems: fresh.systems.map((r, i) =>
      i === 0 && r.sample
        ? { ...r, sample: { ...r.sample, diskAvailableBytes: 0 } }
        : r
    ),
  });
  check(
    lowDisk.systems[0].health === "attention" &&
      lowDisk.totals.attention === 1 && lowDisk.totals.healthy === 0,
  );
});

Deno.test("reconciling a freshly written snapshot changes nothing", () => {
  for (const f of [controlsFixture(), controlsFixture(true, "")]) {
    check(JSON.stringify(reconcileState(f.state)) === JSON.stringify(f.state));
  }
});

Deno.test("stored snapshots that break scan rules are rejected, not displayed", () => {
  const fresh = controlsFixture().state;
  const rejects = (input: unknown, text: string) => {
    try {
      reconcileState(input);
    } catch (e) {
      return String(e).includes(text);
    }
    return false;
  };
  check(rejects({
    ...fresh,
    systems: [fresh.systems[0], {
      ...fresh.systems[1],
      id: fresh.systems[0].id,
    }],
  }, "duplicate system identities"));
  check(rejects({
    ...fresh,
    systems: [fresh.systems[0], {
      ...fresh.systems[1],
      cycleId: "00000000-0000-4000-8000-00000000000f",
    }],
  }, "mixes scan cycles"));
});
