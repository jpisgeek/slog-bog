# Publishing history and rulings

`scripts/publish.sh` is the release sequence. This file keeps the history that
used to sit in its header comment.

## Release order (decision, 2026-12-27)

The final security review stays as strict as before. Rehearsals are optional.

1. Limit each release to one group of features.
2. Before you write code, prepare an attack note for each new method that
   writes, deletes or runs something on a host. Say who could misuse the
   method and what stops them. Have a different model family review the note.
3. Have one reviewer check the new and changed code. Include the complete
   functions, their callers and the shared code. Fix all known faults in
   the new code.
4. Run new host code on the real system. Record the version, what you tested,
   what you did not test and which changes require another test.
5. Run `scripts/publish.sh <name> --before-review`. It runs every gate before
   the security review, with Swamp's dry run and the README threat model, and
   calls no model. It has the same public scans and tests as GitHub, with the test
   data.
   `scripts/public-checks.sh` holds these checks. CI and `publish.sh` both
   call it, and `publish.sh` calls it before the security review. See
   `docs/public-checks.md`. The `--allow-untested` option is removed: every
   extension must have tests.
6. Review the whole release for security. Require one PASS for the exact
   code. Every part must pass in the same review.
7. Get the maintainer's approval. Then publish.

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

Decision, 2026-12-26 (operator):
"I guess it's fine. Is there no way to fix the fault in the extension?"

The question was whether an existing fault that reports wrong information can
stop blocking an update if the update does not make it worse and no secret leaks.
Under the update rule, a fault that stores or reports wrong data as true can now
qualify as an `old-fault`. All other conditions still apply. We fix every known
fault. This rule covers old faults that a later review finds. New or worse faults
still block.

**2026-12-25 (Jason's decision: "Yes for slog-bog").** Two rules.

- **Update of a live version.** The review compares the new version with the live
  one, which it takes from the registry. An older fault that the live version
  already has, and that the new version does not make worse, is an `old-fault`:
  it goes to the task list and does not block. New or worse faults, a leak of a
  secret, and the fixed baseline still block. If the live version is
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

## The prompt must fit the reviewer

**2026-12-26.** The update rule sent the whole live version beside the new one. A pull
holds `hyperv.ts` twice, so the hyperv prompt was about 960 KB, near the 272,000-token
window of the reviewer. One run said PASS. The next one, after a small fix, said that
its input was cut, and that FAIL then blocked the content for good. Two rules now:

- The live version goes in as changes from the live files to the new files. The new
  file and the changes give back the live file exactly, so no evidence is lost.
- `publish.sh` measures the prompt before the call. It refuses one that does not fit
  the model, and names the size and the limit. The estimate is high on purpose (2 bytes
  for each token, 1 for base64 and the like; real runs used 3.6 to 3.9).
  The window comes from Codex's own model list. The gate also refuses a model
  if the list does not offer Daybreak for it.

The prompt is measured, so an incomplete input should not happen again. If it does, that
review is a FAIL like any other. The hyperv review above is the one exception:
`release-rules.py` names it by path and SHA-256 (claude-studio, 2026-12-26) and keeps it
as a record. Another exception needs its own line there, in a reviewed diff.

## Why the 2026-12-17 refactor

reachy-mini 2026.12.12.6 used 6 security-review runs and 2 adversarial reviews.
Each found new low items; the first runs found real defects. The one PASS was
lost because the push dry run then needed two safety acceptance comments,
which changed the hash. So the dry run now runs before the review, the review
blocks only on concrete in-model findings at medium severity or higher (plus a
fixed baseline), and one review per hash fills both records.

## Review in parts

**Decision, 2026-12-26**

Gate 6 applies these six rules.

1. The gate checks every file against the copy scanned for secrets. It checks
   the complete file block in each assigned prompt. The verdict lists each path,
   byte count, SHA-256 and part numbers. Missing bytes stop the review. Each
   live change travels with its new file. Deleted files go to the cross part.
   For large live files, a keyed COPY line can refer to identical lines in a new
   file in that prompt. The gate checks the reconstruction.
2. Each model gets its own part with its local imports, the manifest, all `_lib`
   files and its published `README-<stem>.md`. Imports stop at other model
   roots. A report whose name contains the model stem as a word goes with that
   model. Other files, including `README.md` and `readme.vars.yaml` when
   published, get a separate part. Each part names its index, hash, files and
   the paths reviewed elsewhere, and asks reviewers to flag relevant calls
   into unseen code without treating absent files as findings. All prompts
   must fit before the first call.
3. The cross part checks public types and arguments, host-wide locks,
   credentials, the upload path and the upgrade step. The public adversarial report
   comes from the cross part only. That part saw the type roots, shared code,
   manifest and argument excerpts. See `reviews/<name>/<hash>.md` for the other
   parts and their verdicts. The skeleton checks and second dry run still apply.
4. Each call starts with a fresh output path and a check of the package hash.
   The gate checks the hash again before filing the verdict. The review file
   holds a JSON record with each part's index, files, file bytes, verdict and
   complete answer. A failed, missing, unreadable or wrong-hash answer makes the
   whole review FAIL. Each part must pass the findings checks.
5. Only an oversized prompt triggers parts. A fitting prompt goes to the
   reviewer unchanged in one call. Missing model information still stops the
   gate.
6. Every prompt starts with the unchanged `review/secrets-security-pass.md`. The
   scope note follows those rules. The release gate and CI check the multipart
   record against the package. Existing single reviews still stand for their
   exact bytes.

The checks guard against mistakes but cannot stop the operator from assembling
the parts record by hand or deleting a FAIL as they can today.

## Live code in each part

**2026-12-26.** When an update adds code paths, a review by file name alone
can hide the live code from the part that now contains it. Each file in a
model or other part gets a LIVE ORIGIN map. SAME gives matching line numbers
in both files. CHANGED shows the live lines that the new lines replace.
NEW has no assigned live lines. The cross part lists the share of SAME lines
per file and shows the remaining live lines. It identifies duplicate live
files by path. Shared files use the same map in each part that needs them.

The gate rebuilds the live files from the maps and the new bytes. It refuses
gaps, overlaps, changed bytes, a wrong live version or a part that does not
fit before the first review call. Each mapped prompt names the live version
and the SHA-256 digest of the source paths and text. The gate checks the pull
again before each call. Updates with unchanged paths keep the previous prompt
format. The cross part shows and checks maps only for its own files. It
also shows the summary and deleted lines.

For a single prompt or any part, cite one new code file as `path:line`.
Use one line number without backticks or a span. The line must be in a
SAME range. Quote a full live code line from that range, including its
spaces. The quote must contain a letter or digit and at least 12 characters
after you remove outer whitespace. In a moved file, SAME needs at least
three consecutive lines. At least two must each have 12 or more characters
after you remove outer whitespace. The reviewer still decides whether the
fault got worse.

A line that the new version changed or added is in no SAME range. So no quote can
prove an old fault at such a line. The gate refuses an `old-fault` there, also if
the live version has the same fault. The sure way on is to repair the fault.

## An answer that the gate cannot use

The gate can refuse the text of a review: a quote that is no full live line, a
row that it cannot read, a private name, a bad report, or an error of Codex.
These rules are for a review in one call. For a review in parts, the last list of
this section says what is different.

- If the answer says FAIL, it stays the verdict of this content. The kept file
  says `verdict: FAIL`, gives the reason and quotes the answer. The content is
  not reviewed again. Without this, a new try could turn a FAIL into a PASS.
- One verdict line (a line that starts with "verdict:") with the whole word FAIL
  or FAILED is enough, in any quotes, case or line end, also beside a PASS.
- A PASS needs exactly one verdict line, exactly `verdict: PASS`, and exactly one
  line with the right content hash. No other line may have "verdict" and "FAIL"
  together. Two texts do not count: the JSON report, and the sentence of our own
  form that says when a verdict is FAIL. `scripts/verdict_line.py` reads the
  verdict for new, kept and committed reviews.
- Any other answer is no verdict. It is not kept, and the review must run again.
  The same is true for a PASS that the gate cannot use: a wrong quote means that
  nobody showed that the fault is old.
- An answer that is not kept leaves a trace. `publish.sh` first prints all of it,
  so it is in the log of the factory. Then it saves it in the Git folder of the
  checkout, under `refused-reviews/<name>/`. If that file cannot be made, the
  answer also stays in its `.tmp` file. The next review of this content says how
  many answers were refused before.

Known rare spellings. None of them can become a PASS in the same run:

- "Verdict is FAIL" or "The verdict: overall FAIL", in a sentence and not in a
  verdict line, is no verdict. The answer is refused with a trace, and the
  content can be reviewed again.
- "verdict: PASS | FAIL", or "verdict: PASS, no check may FAIL", is a FAIL,
  because the word stands in a verdict line. The content must change.
- A good review with "verdict" and "FAIL" in one sentence is refused and must
  run again.
- A second hash line in quotes, with the same hash, is not seen in a part of a
  review in parts. The part still names the right hash.
- A private name is never kept. The file then has the FAIL and the reason only.

This happened two times with `lima` on 2026-12-29.

### A review in parts is stricter

- Each part needs a PASS that the gate can use. One part without it makes the
  whole review a FAIL. This is also true if that part says PASS but has a wrong
  quote or a wrong hash, if its answer is empty, or if Codex ends with an error.
- That FAIL is kept, and the content is not reviewed again. The file has the
  answer of each part, word for word, but not if a text has a private name. A part
  can say PASS in its own text and have the verdict FAIL in the record. If the
  script gives a reason for that, it is in the output of `publish.sh`, not in the
  file.
- If each part has a usable PASS, but the report is bad or the text has a private
  name, the review is no verdict. It leaves a trace and must run again, as above.

## Approval by file

Run `scripts/publish.sh <name> --prepare <facts.json> [--channel beta|rc]`. It
runs both dry runs and writes a new file. It never pushes. Use a new path
outside the checkout. The default channel is stable.

Have the approver review the facts and record the SHA-256 of those exact bytes.
Pass the digest from that trusted record to
`scripts/publish.sh <name> --approved <facts.json> --approved-sha256 <digest>`.
The command repeats the gates with the stored PASS and the approved channel. It
refuses ambiguous reports and warnings it cannot match on screen. The
first-publish drift warning must appear on both dry run 2 and the push screen or
on neither. The helper checks the content hash again before consent. Keep the
checkout exclusive until the command exits.

Exit 0 confirms publication in approved mode. Exit 3 means the helper stopped
before final consent. Exit 4 means the result is uncertain. Check the registry
before taking further action. Never retry automatically. The interactive command
still requires `JP-GO`.
