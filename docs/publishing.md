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

## Updates and republishing

**2026-12-25 (Jason's decision: "Yes for slog-bog").** Two rules.

- **Update of a live version.** The review compares the new version with the live
  one, which it takes from the registry. An older fault that the live version
  already has, and that the new version does not make worse, is an `old-fault`:
  it goes to the task list and does not block. New or worse faults, a leak of a
  secret, wrong data, and the fixed baseline still block. If the live version is
  not available or the reviewer is not sure, the full rule applies. Reason: the
  lmstudio update had 4 reviews that found 7, 2, 1 and 4 faults, almost all of
  them in code that was already public. Each round kept the worse version live.
- **Republish.** If every version of one of our names was withdrawn, the name can
  be published again. The registry must confirm that the name is ours and has no
  version in any channel. The new version must be higher than every version in
  the Git history, or equal to one that was committed after the withdrawal. The
  full rule applies, because nobody can install the old version.

Line 1 of each verdict names its rule. A PASS under the update rule holds only
while that version is live. An extension with apps always gets the full rule.

## The reviewer sees only its prompt

**2026-12-25.** The reviewer ran in this repo, so it followed AGENTS.md and could
read files outside the repo. Its verdict is public. It now runs in an empty
folder with no shell, file, app or plugin access, and its text is scanned for
private names before it is kept.

## The prompt must fit, and an incomplete input is no verdict

**2026-12-26.** The update rule sent the whole live version beside the new one. A pull
holds `hyperv.ts` twice, so the hyperv prompt was about 960 KB, near the 272,000-token
window of the reviewer. One run said PASS. The next one, after a small fix, said that
its input was cut, and that FAIL then blocked the content for good. Three rules now:

- The live version goes in as changes from the live files to the new files. The new
  file and the changes give back the live file exactly, so no evidence is lost.
- `publish.sh` measures the prompt before the call. It refuses one that does not fit
  the model, and names the size and the limit. The estimate is high on purpose (2 bytes
  for each token, 1 for base64 and the like; real runs used 3.6 to 3.9). The window comes from Codex's own model
  list. A model that the list does not offer Daybreak for is refused too.
- A review that says only "incomplete input" is no verdict. It stays in
  `reviews/<name>/` as `<hash>.incomplete-<time>.md`, never counts as a PASS, and
  the same content can be reviewed again. Every line of it must be
  the fixed text of the review format; else it is a real FAIL, which is never rerun.
  The one hyperv review above is older than that text. `release-rules.py` names it by
  file name and SHA-256 as the only exception (claude-studio, 2026-12-26).

## Why the 2026-12-17 refactor

reachy-mini 2026.12.12.6 used 6 security-review runs and 2 adversarial reviews.
Each found new low items; the first runs found real defects. The one PASS was
lost because the push dry run then needed two safety acceptance comments,
which changed the hash. So the dry run now runs before the review, the review
blocks only on concrete in-model findings at medium severity or higher (plus a
fixed baseline), and one review per hash fills both records.
