# @jpisgeek/reachy-mini: design

## Scope

A Swamp model for the Reachy Mini robot (Pollen Robotics / Hugging Face). It
talks to the daemon HTTP API on port 8000. Version 2026.12.12.1 had one
read-only method, `status`. Version 2026.12.12.2 adds the gated write methods
`move`, `moveStop` and `setMotorMode`, each off by default. One package covers
both (decision 2026-12-13 UTC: no second extension).

## Source of truth

The daemon's own OpenAPI (`GET /openapi.json`), pinned as
`fixtures/openapi-1.16.0.json`. Tests check each route this model calls against
it.

## Safety rules

1. One configured target, `baseUrl`: canonical `http(s)://<ip>[:port]`. Only
   loopback, private (RFC 1918), CGNAT and IPv6 unique-local addresses. No host
   names, so no DNS lookup and no DNS rebinding. Link-local and public addresses
   are refused.
2. Fixed routes in code. No route or path segment comes from a free-text
   argument.
3. Transport: no redirects, no credentials, 5-second timeout, 64 KiB body cap,
   JSON only, caller cancellation honoured. A cancelled run writes nothing.
4. Data: named scalar fields only. Camera-derived data, robot name, network
   identity, backend detail and error text are dropped.
5. Never called: camera, microphone, Wi-Fi, NFC, Hugging Face auth, install and
   update routes.

## Operator decisions

Operator decision, 2026-12-12 US Eastern time, 2026-12-13 UTC (Jason): both
trade-offs below are accepted.

1. **Plain HTTP opt-in.** The daemon serves HTTP only. `allowInsecureHttp`
   (default `false`) allows plain HTTP to a private address that is not
   loopback. The README warns that replies can be read or altered on that
   network.
2. **Partial reply checks.** Each reply must have the fields the daemon's
   OpenAPI requires for its route, with the right types. Extra fields are
   allowed and dropped. `backend_status` is checked as an object or null only;
   its contents are not read or stored. A reply meant for another route is
   refused.

## Write methods

Built in 2026.12.12.2: `move` (wake_up, goto_sleep, allowlisted recorded moves),
`moveStop`, `setMotorMode`. Planned later: app start and stop, and daemon
restart. Each write is checked inside the method, before any request:

- `writesEnabled: false` by default;
- an exact `allowedWrites` entry for the method and target;
- a per-run `approved` input equal to that entry;
- live preconditions (daemon running; no running move for `move` and
  `setMotorMode`);
- one write per method per 60 seconds.

`moveStop` has a lighter gate and no rate limit, so a stop is never blocked. App
start uses the daemon's atomic `no-evict` route. Every write stores an action
record: pending before the request, then sent or failed.
