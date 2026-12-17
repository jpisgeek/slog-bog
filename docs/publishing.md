# Publishing history and rulings

`scripts/publish.sh` is the release sequence. This file keeps the history that
used to sit in its header comment.

## Retirement and reopening

- **2026-09-01, retired.** Most of what had been published was agent-driven
  exploration nobody actually ran, wrapped in gates heavier than the work they
  guarded, so the repo was frozen to reference-only.
- **2026-09-10, reopened (Jason's decision).** The repo now grows extensions
  built against real backends: caddy manages live systemd Caddy routes with
  drift checks and rollback; others wrap real fleet services. Freezing the
  whole repo to stop the exploration junk was too blunt. The retirement's real
  lesson, do not ship things nobody verified, is carried by the per-extension
  gates, and by gate 6 in particular: nothing publishes without a security
  verdict bound to its exact current bytes
  (`reviews/<name>/<contenthash>.md`, `verdict: PASS`). Stale verdicts (the
  bytes changed) and self-authored verdicts do not admit a push.
- The kill-switch is retained, inverted: publishing is open by default; set
  `SLOG_BOG_PUBLISH_STOPPED=1` to re-close the repo instantly.

## Verdicts stand for their bytes

A verdict is keyed on the content hash, so an unchanged extension keeps the
verdict it already has. That is deliberate policy, not only a saved API call.

- **2026-08-28.** The security reviewer changed from claude-fable-5 to
  gpt-daybreak-blue-latest. Ruling: existing verdicts stand for the versions
  they were bound to. Those exact bytes were reviewed by the gate of record at
  the time, and re-reviewing already-published code changes nothing about what
  is already public.
- **2026-12-14.** OpenAI told headless CLI users to stop using the
  `gpt-daybreak-*-latest` aliases. The gate now names a specific Daybreak model
  (gpt-6-sol) and passes `-c daybreak=true`. The same ruling applies.
- **2026-12-17, publish-refactor.** The review also fills Swamp's adversarial
  report, and a stop rule makes low findings non-failing follow-ups. Verdicts
  made before this change stand for their bytes. A PASS verdict without an
  adversarial report for the current code refuses: delete the verdict to
  review again.

Any new content hash gets the current reviewer. Change one byte of a published
extension and it is reviewed afresh. That is the property that matters, and it
is why the cache is keyed on content rather than on version.

## Why the 2026-12-17 refactor

reachy-mini 2026.12.12.6 used 6 security-review runs and 2 adversarial reviews.
Each found new low items; the first runs found real defects. The one PASS was
lost because the push dry run then needed two safety acceptance comments,
which changed the hash. So the dry run now runs before the review, the review
blocks only on concrete in-model findings at medium severity or higher (plus a
fixed baseline), and one review per hash fills both records.
