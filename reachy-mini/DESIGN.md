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
   JSON only, caller cancellation honoured. A cancelled `status` run writes
   nothing; a write cancelled before its request sends nothing, and a request
   already sent finishes within its timeout.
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
   its contents are not read or stored. A reply meant for another status route
   is refused. For the write routes, see "Write methods": the set_mode and stop
   replies share one shape.
3. **A sent write finishes** (operator decision, 2026-12-13 UTC). Once a write
   request is sent, cancellation does not abandon it; it finishes within its
   5-second timeout.
4. **Address plus hardware_id pin, no cryptographic identity** (operator
   decision, 2026-12-13 UTC). Writes need `expectedHardwareId` (a sensitive,
   vault-sourced argument); every write checks that the daemon status is
   `type: daemon_status` with that `hardware_id`. It guards against address
   drift, not against a spoofing device on the LAN. Records keep only
   `identityPinned: true`. The value is never stored, and nothing derived from
   it is stored. The hardware_id is not a secret (the daemon serves it without
   authentication); the pin stops mistakes, not attackers.

## Write methods

Built in 2026.12.12.2: `move` (wake_up, goto_sleep, allowlisted recorded moves),
`moveStop`, `setMotorMode`. Planned later: app start and stop, and daemon
restart. Each write is checked inside the method, before any request:

- `writesEnabled: false` by default;
- an exact `allowedWrites` entry for the method and target;
- a per-run `approved` input equal to that entry;
- live preconditions (daemon running; no running move for `move` and
  `setMotorMode`; motors `enabled` for `move`; the app lock `free` for every
  write except `moveStop` and `setMotorMode mode=disabled`);
- one write per method per 60 seconds.

`move` refuses unless the motor status reads `enabled`: in daemon 1.16.0
`wake_up` does not turn the motors on, and a move sent with the motors off is
accepted and does nothing (live run 1, 2026-12-13). `setMotorMode` with
`mode=disabled` is the off switch: no rate limit and no running-move check.

Known limit: a `move` record with `outcome: sent` means the daemon accepted the
move (it answers at once with a task UUID); completion is reported only over the
daemon's WebSocket.

The app-lock precondition was added after the 2026-12-16 live run, when an app
started on the robot right after a write sequence. A write checks
`GET /api/daemon/robot-app-lock-status` before its first request and refuses
unless it reads `free`; an unreadable reply or an unknown state also refuses.
That entry check is an early refusal only. Every robot write request goes
through one helper, `guardedWrite`. The caller does all its other waits first
(status reads, the pending record, ledger saves). Then the helper checks for a
cancellation, reads the lock, checks for a cancellation again (and, for express
play, quiet hours), and sends the request at once, with no other wait between. A
held, unreadable or unknown lock stops the write with outcome `lock-held`; that
includes the first request of a write, so a lock taken while the pending record
was written is seen. The only gap left is from the lock read to the request: the
daemon has no compare-and-set, so a lock taken in that gap is not seen. The two
off switches use the same helper but never read the lock, so a stop is never
held back by an app.

The rate limit fails closed (an unreadable store or an invalid last record
refuses). `moveStop` has a lighter gate: no rate limit and no daemon-state
check, but it still needs the gate, a successful read of the running moves and a
stored pending record. App start (later) uses the daemon's atomic `no-evict`
route. A write refused by its gate or a precondition stores nothing. A write
that passes them stores an action record: pending before the request, then sent,
failed, cancelled or lock-held, with `requestSent` telling whether the robot may
have acted; a `moveStop` with nothing running stores `nothing-to-stop` directly.
Failed-write errors name the cause: an HTTP status, a timeout (also during the
reply body) or a failed connection. A reply without the expected shape is a
failed write. The set_mode and stop replies share one shape (an object of
strings), so their check cannot tell those two routes apart; a move UUID is read
only from a move reply.

## Speak

Built in 2026.12.12.3, from the speech design (revision 5). Fixed phrases only
(no free text, no head wobble); macOS `say` engine on the Swamp host; WAV
checked before upload; upload under a generated name and play by name; wobble
disabled before every playback; an ownership ledger that stores only upload
names, phrase keys and times; durable 15 s rate limit and 30-per-hour budget
written before any upload; quiet hours with a separate override approval. Since
2026.12.12.6 there is no audio cache: every speak synthesizes (about 0.5 s) and
uploads, and the ledger stores nothing derived from the hardware_id, the phrase
text or the audio. Planned: an `http` engine for a loopback OpenAI-compatible
TTS service (Kokoro via mlx-audio); head wobble and free text, each with its own
design.

## Express

Built in 2026.12.12.4. `express` plays one move from a fixed table of Pollen
recorded moves (`expressions.ts`).

- **Why a fixed table.** The `move action=recorded` path takes one path segment
  for the dataset, so it cannot name the Pollen datasets
  (`pollen-robotics/<name>`). A table pinned in code keeps every dataset and
  move name out of input and lets each move be checked before it is listed.
- **Selection.** From the emotions library (85 moves) and the dances library (20
  moves), at the pinned revisions in `expressions.ts`: at most 7 s; start pose
  within 10 degrees and 25 mm of neutral; body yaw within 10 degrees for the
  whole move; no anger, fear, sleep, shutdown or internal app moves. Thirteen
  moves remain. The table stores each move's start pose and the SHA-256 of its
  JSON.
- **No jump.** Daemon 1.16.0's HTTP play route calls `play_move(move)` with
  `initial_goto_duration=0`, so the first frame is commanded at once from
  wherever the head is. The official example uses a 1-second initial goto.
  `express` sends `POST /api/move/goto` to the recorded start pose (head,
  antennas, body yaw, 1 s), waits until `/api/move/running` is empty (at most 3
  s; each read is bounded by the time left and a late answer does not count),
  checks cancellation and quiet hours again, and only then plays.
- **Sound.** Emotion moves play a sound file beside the move. Quiet hours apply
  to them (override with its own approval, as for `speak`); the head wobble is
  turned off first (HTTP 200 only), so audio never adds motion. Dance moves are
  silent and need no override.
- **Residual risk.** An empty `/api/move/running` list shows the goto ended, not
  that it reached the pose: a goto that fails inside the daemon is reported only
  on `/api/move/ws/updates`, so the move could then start away from its first
  frame (the same jump the goto is meant to avoid). The daemon refreshes the
  default datasets every 24 hours and downloads one on first use; a Pollen edit
  could change a move's first frame, so the goto would no longer match it
  exactly. A first play can block on the download and time out (`uncertain`). A
  move another client starts between the idle check and the play makes the
  daemon refuse the play inside its task; the reply is still a UUID (`sent`
  means accepted).
- **Fleet signals (suggested mapping):** backup_done → success1, backup_failed →
  downcast1, approval_waiting → inquiring2, agent_blocked → uncertain1,
  good_morning → welcoming1, agent_needs_you → come1, agent_finished → yes1.

## Look and antennas

Built in 2026.12.12.5. `look` and `antennas` send one `POST /api/move/goto`
each, to a fixed preset in `poses.ts`, through the shared gated write (gate,
identity pin, daemon running, motors enabled, no running move, 60 s per method,
pending then final record).

- **Presets, not angles.** Seven head presets (neutral; yaw 25 degrees left or
  right; pitch 15 degrees up or down; roll 15 degrees either side) and three
  antenna presets (neutral = the daemon's wake-up position, half, folded = its
  sleep position). Each needs its own allowlist entry. All head presets keep
  body yaw 0 and stay far inside the documented limits (pitch and roll 40
  degrees, head-body yaw difference 65 degrees).
- **Directions.** From Pollen's world-frame diagram: x forward, y to the robot's
  left, z up. A positive yaw turns left, a positive pitch tips the nose down, a
  positive roll tilts toward the robot's right. The combined live test confirms
  each direction by sight before release.
- **Residual risk.** `sent` means the daemon accepted the goto; a failure inside
  the daemon is reported only on `/api/move/ws/updates`.

## Health

Built in 2026.12.12.6. `health` is a read-only method for a daily schedule (item
4 of the 2026-12-13 list). It reads six GET routes once and writes one `health`
record with scalar fields and fixed reason codes (`health.ts`).

- **Update drift.** `versionDrift` compares the daemon version with the version
  this extension was tested against (1.16.0). A newer daemon may change routes
  or reply shapes, so drift means: re-check the extension. `/update/available`
  reports whether a newer `reachy_mini` release exists (the robot asks PyPI with
  its own 5 s timeout, so this read gets 15 s). Offline it answers `unknown`:
  stored as null with `update-unknown`. Only plain release versions are stored;
  anything else raises `version-unknown`. An incomplete check is never `ok`.
- **Apps.** `/api/apps/check-updates` makes the daemon check installed apps
  against Hugging Face (rate limited); it gives counts only (checked, skipped,
  with updates), and app names are not stored. Skipped apps raise
  `apps-skipped`. `force` is never sent, so the daemon's 5-minute cache applies.
  This read also gets 15 s.
- **Privacy.** No git ref, commit, app name, robot name or error text is stored.
  The install source is reduced to `pypi`, `git`, `editable` or `unknown`.
- **Not done here.** No update is started, and no volume or media setting is
  changed. Scheduling belongs to the operator (a Swamp workflow).
