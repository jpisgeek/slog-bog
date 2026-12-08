# Fleet Command (`@jpisgeek/fleet-command`)

One read-only Swamp app with a ten-module map as routes. Dark only.

This release builds three modules: **Command** (home), **Hosts** and
**Quest**. The other seven (Runs and Schedules, Agents, Security, Services,
Software, Network, Inventory) show on the map and tiles as **Planned**, with a
one-line description. They make no reads and need no capabilities.

The app reads only your own data, by behavior **type**, so it finds your
records whatever you named your behaviors:

| Module | Type | Spec |
|---|---|---|
| Hosts | `@jpisgeek/fleet-status-monitoring` | `state` |
| Hosts | `@jpisgeek/host-health` | `summary` |
| Quest | `@jpisgeek/quest-board` | `rankings` |

`app.yaml` asks for `data:read` only, with no `run:` and no `methods:`.

## How it chooses what to show

- Every query is `modelType == "<type>" && specName == "<spec>"`, sorted by
  `createdAt` descending (the server breaks ties on the item; the app then on
  `id`), and paged with the query cursor up to a fixed cap (500 records). If
  the cap is reached the app says "more records than shown" and makes no exact
  claim about how many producers exist.
- **Fleet status, one producer, never merged.** Producers are told apart by
  `modelId` (a rename keeps it). The app shows the producer whose newest
  `state` record is newest, and only that snapshot. It names that producer and
  says how many others are not shown. Hosts from other producers never mix in,
  so a host ID that two producers use cannot merge, and a host dropped from
  the newest snapshot does not come back from an older one.
- **Host health.** Each record carries `content.host` and `content.check`
  (`memory`, `disk` or `workspace`). The app keeps the newest record per
  (host, check) and shows the checks under their host. A record without a
  valid host or check cannot be placed, so the app counts it and shows it as
  an unusable record.
- **Quest.** The newest `rankings` record. `content.username` is whatever you
  configured on your `@jpisgeek/quest-board` behavior; the app assumes no username.
- **Strict contracts.** Every record is checked against its producer's
  contract before use: the complete fleet status snapshot (every system's
  id, label, group, kind, collector, note, checkedAt, state, reason, health
  and issues, plus the policy and totals), each host-health summary
  (checkedAt, host, check, healthy, facts) and each Quest board row (listed,
  rank, value). There are no default values. A record with a missing field,
  a wrong type, an unknown value or a duplicate system id is rejected whole.
  It shows as an **unusable record** (No fresh data), never as healthy and
  never as a host.

## Data use

The app reads and shows these fields from your own records:

- Hosts: host ids, labels, groups, kinds, collector names, health and state,
  issue text, collector reasons, notes and check times, from
  `@jpisgeek/fleet-status-monitoring`.
- Host checks: host names, check names, healthy or not, and when each check
  ran (the check facts are validated but not shown),
  from `@jpisgeek/host-health`.
- The names of the behaviors (producers) that wrote the records.
- Quest: the configured Swamp Club username and its ranks and values on each
  board, from `@jpisgeek/quest-board`.

It reads only records in the viewer's own Swamp, through the platform's
`data:read` grant. It sends nothing elsewhere and stores nothing. Anyone who
can open the app in your Swamp can see all of these fields. Host names,
labels, collector names and issue text can identify private infrastructure,
so give access to the app only to people who may see that.
- **Empty reads** say "No matching records" and are never green (R2). That is
  not "not installed": an empty result does not prove a producer is absent.

## Layout

- `src/shared/routes.ts`: the ten-module registry (with `built`), the route switch on `useSwamp().path`, `buildPath` and `isSafePath` (a port of the host's navigate check).
- `src/shared/reads.ts`: **the only file that talks to Swamp.** It holds an allowlist of (type, spec) pairs per owning module and a deny list that fails closed, and it pages each query.
- `src/shared/records.ts`: pure selection: newest first, one producer, newest per (host, check).
- `src/shared/attention.ts`: levels, freshness (R2), ranking.
- `src/shared/attention/<module>.ts`: each built module's attention rules. They live in `shared/` so Command can rank every module's items without importing module folders.
- `src/shared/ids.ts`: stable record IDs shared by items and links.
- `src/shared/ui.tsx`, `motion.ts`, `charters.ts`: status marks, freshness, in-app links, dark-only guard, motion guards and one-line charters.
- `src/shell/`: module bar, breadcrumb, per-module error boundary with retry, and the Planned stub.
- `src/modules/<id>/`: one folder per built module. A module never imports another module's files.

`src/shared/source_scan_test.ts` enforces the boundary rules in CI:
- only `reads.ts` talks to Swamp, and only with `data.query`;
- a module reads only its own records (Command reads all);
- modules import only `shared/` and their own folder, and only `App.tsx` imports modules;
- no `fetch`, external URLs or URL-loading DOM.

The scan is a **guard against accidental misuse, not a security boundary**. The real boundaries are the frame's CSP and sandbox, the platform's capability checks, the read-only grant, and human review of every module diff. The CSP still allows `connect-src https:` to any host, so for network egress the scan and review are the only controls. The known limits are listed at the top of `src/shared/scan.ts`.

## Build

Bun is pinned in `mise.toml`.

```sh
bun install --frozen-lockfile
swamp app build .               # first: it writes .swamp-platform (git-ignored), which tests and tsc need
bun test
bun x tsc --noEmit
```

## Optional fonts

The published build ships no font files and no font packages: text uses the
Swamp UI kit's fonts. If you build from source and want the original
typefaces, Inter and Space Grotesk, turn on the build option:

```sh
bun add @fontsource/inter@5.2.8 @fontsource/space-grotesk@5.2.10
FLEET_COMMAND_FONTS=1 swamp app build .
```

`src/main.tsx` imports the virtual module `virtual:fleet-command-fonts`. A
small plugin in `vite.config.ts` makes it empty by default. With
`FLEET_COMMAND_FONTS=1` it imports `fonts/fonts.css`, which loads the latin
subsets and sets `--cc-font-body` and `--cc-font-display`. Without the two
packages installed, that build stops and says what to run. The option is off
by default, so a plain build never needs the packages.

## Design notes and references

| Rule here | Where it comes from |
|---|---|
| Items lead with the symptom ("disk 94% full") and carry the cause as evidence; only clear, actionable failures rank as **Act now** (R1) | Google SRE book, ch. 6 "Monitoring Distributed Systems": alert on symptoms, put cause-based information on dashboards, and make every page actionable. https://sre.google/sre-book/monitoring-distributed-systems/ |
| Five levels only, each defined by what to do (Act now, No fresh data, Plan, FYI, Healthy) | PagerDuty Incident Response, "Severity Levels": keep definitions specific, and fewer levels make triage faster. https://response.pagerduty.com/before/severity_levels/ ; https://support.pagerduty.com/docs/incident-priority |
| Missing or old evidence is its own state, **No fresh data**, and never shows green (R2) | Grafana Alerting, "No Data and Error states": no-data is a distinct rule state, not Normal. https://grafana.com/docs/grafana/latest/alerting/fundamentals/alert-rule-evaluation/nodata-and-error-states/ |
| Command at the top, drilling down to a module and then a record; general to specific; one fixed colour meaning app-wide | Grafana, "Dashboard best practices": hierarchical dashboards with drill-downs, a logical progression from general to specific, and meaningful, consistent colour. https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/best-practices/ |
| Views tailored to one reader (you), with the same kinds of data shown the same way across modules | Google SRE Workbook, ch. 4 "Monitoring". https://sre.google/workbook/monitoring/ |
