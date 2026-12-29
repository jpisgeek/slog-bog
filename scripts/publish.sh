#!/usr/bin/env bash
# publish.sh — the whole release sequence for one extension, in order, stopping
# at the first failure. The only human step is the approval prompt at the end.
#
# Usage:
#   scripts/publish.sh <name> [--before-review | --review-only] [--skip-review] [--channel beta|rc]
#
#   scripts/publish.sh <name> --prepare <facts.json> [--channel stable|beta|rc]
#   scripts/publish.sh <name> --approved <facts.json> --approved-sha256 <digest>
#
#   <name>          extension directory at the repo root (holds manifest.yaml)
#   --before-review run every gate before the security review and stop: public
#                   checks, scans, dry run 1, README threat model. No model call.
#   --review-only   run gates 1–6 (through the security review) and stop
#   --skip-review   reuse an existing PASS verdict for the current hash; do
#                   not call the model. Fails if none exists.
#   --channel       registry prerelease channel (default: stable)
#
# Environment:
#   SLOG_BOG_DENYLIST   path to the private identifier denylist (outside the
#                       repo). Strongly recommended; warns if unset. REQUIRED
#                       (with a usable pattern) for an extension with apps.
#   REVIEW_MODEL        model for the security review
#                       (default gpt-6-sol, run with -c daybreak=true via
#                       `codex exec`; the model must support Daybreak)
#
# Gates, in order:
#   1 swamp extension fmt --check
#   2 public checks and app builds
#   3 swamp extension quality
#   4 gen-readme.ts --check           README equals the generated one
#   5 scan-identifiers.sh, gitleaks   generic rules + private denylist; credentials
#   7 swamp extension push --dry-run  run 1, before the review (warnings rule)
#   6 security review                 codex pass → reviews/<name>/<hash>.md, must be
#                                     PASS; the same call fills Swamp's adversarial
#                                     report (reviews/<name>/swamp-extension-review/)
#   7 swamp extension push --dry-run  run 2, after the review
#   8 STOP for operator approval, recheck the hash, then an interactive push
#
# Review rule (gate 6): full for a new name, for a republish after a withdrawal
# and for an extension with apps. For an update of a live version, an older fault
# that the live version already has does not block. Details: docs/publishing.md.
#
# Warnings rule (both dry runs): refuse unless status is dry_run, registryChecks
# is a non-empty list of passed checks, and every warning and unresolved warning
# is allowed. Run 1 allows adversarial-review-report (no report yet) and
# adversarial-review-dimension-issue (a completed report with issues). Run 2
# allows only adversarial-review-dimension-issue. Swamp's own push prompt then
# asks the operator to confirm those issues; its summary records the waiver.
# Both runs also allow one versionDrift warning with the cause never-published,
# if `swamp extension info` says that the registry does not have the extension.
# Any other answer, or no clear answer, refuses. Gate 8 then says FIRST PUBLISH,
# and asks the registry again after JP-GO.
#
# An extension that lists `apps:` gets more (the plain path is unchanged):
#   2 deno fmt and deno test leave the app folders out; in each app folder:
#     bun install --frozen-lockfile, swamp app build, bun test, bun x tsc
#     --noEmit; then the rebuilt dist/ must equal the committed dist/
#   5 the scan covers app-inventory.sh (all public source, tests and fixtures
#     included, plus the payload's text files) with --require-denylist; then
#     gitleaks on those files and the payload; then app-binaries.ts (each
#     binary must come from a locked dependency)
#   6 the prompt gets the text files as gitleaks scanned them and the binary
#     inventory, never binary bytes; the verdict is still keyed to the full
#     content hash
set -euo pipefail

# ---------------------------------------------------------------------------
# Kill-switch: publishing is open by default. Set SLOG_BOG_PUBLISH_STOPPED=1 to
# re-close the repo instantly if that is ever the right call again. NOTHING
# publishes without a security verdict bound to its exact current bytes
# (reviews/<name>/<contenthash>.md, verdict: PASS). History of the 2026-09-01
# retirement and the 2026-09-10 reopening: docs/publishing.md.
# ---------------------------------------------------------------------------
if [ "${SLOG_BOG_PUBLISH_STOPPED:-}" = "1" ]; then
  echo "publish.sh: publishing is manually re-closed (SLOG_BOG_PUBLISH_STOPPED=1). Unset it to reopen." >&2
  exit 1
fi
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
cd "$root"
# deno: on PATH, or the copy swamp ships with
if ! command -v deno >/dev/null 2>&1; then
  if [ -x "$HOME/.swamp/deno/deno" ]; then PATH="$HOME/.swamp/deno:$PATH"; export PATH
  else echo "deno not found (install deno or swamp)" >&2; exit 1; fi
fi

name="${1:-}"; shift || true
[ -n "$name" ] || { sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 2; }
before_review=0; review_only=0; skip_review=0; channel=""
prepare=""; approved=""; digest=""; factory=0
# Reserve status 4 for an uncertain upload, even when an earlier tool exits 4.
cleanup() {
  local rc=$?
  if [ "$#" = 2 ]; then rm -rf "$1" "$2" || true; fi
  # Without a review, leave no empty folder: the next run refuses an untracked one.
  rmdir "$root/reviews/$name/swamp-extension-review" "$root/reviews/$name" "$root/reviews" 2>/dev/null || true
  if [ -n "$approved" ] && [ "$rc" = 4 ]; then exit 1; fi
  exit "$rc"
}
refuse() {
  echo "REFUSING: $2" >&2
  exit "$1"
}
while [ $# -gt 0 ]; do
  case "$1" in
    --before-review) before_review=1 ;;
    --review-only) review_only=1 ;;
    --skip-review) skip_review=1 ;;
    --channel)
      [ "$#" -ge 2 ] || refuse 2 "missing channel"
      channel="${2:-stable}"
      shift ;;
    --prepare|--approved|--approved-sha256)
      [ -n "${2:-}" ] || refuse 2 "missing value for $1"
      case "$1" in
        --prepare) [ -z "$prepare" ] || refuse 2 "duplicate --prepare"; prepare="$2" ;;
        --approved) [ -z "$approved" ] || refuse 2 "duplicate --approved"; approved="$2" ;;
        --approved-sha256) [ -z "$digest" ] || refuse 2 "duplicate --approved-sha256"; digest="$2" ;;
      esac
      shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -n "$approved$digest$prepare" ]; then
  factory=1
  [[ "$name" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || refuse 2 "invalid extension name"
  [ "$review_only$before_review" = 00 ] || refuse 2 "review-only and before-review cannot be used with approval files"
  if [ -n "$approved$digest" ]; then
    [ -n "$approved" ] && [ -n "$digest" ] && [ -z "$prepare" ] || refuse 2 "use --approved with --approved-sha256 and without --prepare"
    trap cleanup EXIT
    skip_review=1
    snapshot="$(python3 scripts/push-approved.py read "$approved" "$digest")"
    selected="${snapshot%% *}"
    [ -z "$channel" ] || [ "$channel" = "$selected" ] || refuse 2 "channel differs from approval"
    channel="$selected"
  else
    [ ! -e "$prepare" ] && [ ! -L "$prepare" ] || refuse 2 "prepare output already exists"
    channel="${channel:-stable}"
  fi
  case "$channel" in stable|beta|rc) ;; *) refuse 2 "invalid channel" ;; esac
fi
manifest="$name/manifest.yaml"
[ -f "$manifest" ] || { echo "no manifest at $manifest" >&2; exit 2; }
model="${REVIEW_MODEL:-gpt-6-sol}"
# Read once, up front: the publish summary (gate 8) needs these even when the
# review branch is skipped because a PASS verdict is already on file.
version="$(grep -m1 -E '^version:' "$manifest" | sed 's/version:[[:space:]]*//' | tr -d '"'"'"'')"
pkg="$(grep -m1 -E '^name:' "$manifest" | sed -E 's/^name:[[:space:]]*//' | tr -d '"'"'"'')"

step() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

# A producer's output is captured and its status checked before use: a list
# that failed must stop the release, not become a shorter list.
apps_out="$(deno run -q --allow-read scripts/content-hash.ts "$manifest" --apps)" ||
  { echo "cannot resolve the apps of $manifest" >&2; exit 1; }
apps=()
while IFS= read -r a; do [ -n "$a" ] && apps+=("$a"); done <<< "$apps_out"
if [ ${#apps[@]} -gt 0 ]; then
  command -v bun >/dev/null || { echo "bun not found (an app needs it)" >&2; exit 1; }
fi

# The hash comes before the gate 2 tests, so a test that changes a published
# file is caught. An app's dist/ is rebuilt in gate 2, so for an app the inputs
# without dist/ are hashed now and the full payload after the build.
if [ ${#apps[@]} -eq 0 ]; then
  hash="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest")" ||
    { echo "cannot compute the content hash of $manifest" >&2; exit 1; }
else
  inputs_hash="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest" --no-dist)" ||
    { echo "cannot compute the input hash of $manifest" >&2; exit 1; }
fi

step "1/8 swamp extension fmt --check"
swamp extension fmt "$manifest" --check

step "2/8 public checks and app builds"
for a in ${apps[@]+"${apps[@]}"}; do
  echo "-- app $a"
  # The committed dist/ is the reviewed payload (CI cannot rebuild it). Build
  # from an empty dist/, then require the result to equal dist/ at HEAD:
  # no changed, deleted or new file (ignored files count too).
  rm -rf "$a/dist"
  ( cd "$a"
    bun install --frozen-lockfile
    swamp app build . --no-telemetry
    bun test
    bun x tsc --noEmit )
done
# App inventories need the rebuilt payload. Check dist against HEAD after
# the shared tests so a test cannot change the payload undetected.
# The factory keeps the review files outside Git, so its own checkout may have
# new ones (--kept). With an approval, --prepare has run the full set on these
# bytes. Only the checks that judge the published files run again.
kept=()
[ "$factory" = 0 ] || kept=(--kept)
if [ -n "$approved" ]; then
  for c in identifiers fmt tests coverage readmes; do scripts/public-checks.sh "$c"; done
else
  scripts/public-checks.sh all --pending "$name" ${kept[@]+"${kept[@]}"}
fi
for a in ${apps[@]+"${apps[@]}"}; do
  deno run -q --allow-read --allow-run=git scripts/dist-matches-head.ts "$a" ||
    { echo "REFUSING: rebuilt $a/dist differs from the committed dist/." >&2; exit 1; }
done

# For an app: the inputs must be unchanged by gate 2, then the full hash (with
# the rebuilt dist/) is taken before the gate 5 scans. Every extension: the
# scans and the review see bytes at least as new as the hash, and the check
# before the model call refuses any change.
if [ ${#apps[@]} -gt 0 ]; then
  inputs_now="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest" --no-dist)" ||
    { echo "cannot recompute the input hash of $manifest" >&2; exit 1; }
  [ "$inputs_now" = "$inputs_hash" ] ||
    { echo "REFUSING: a published file changed during gate 2. Rerun." >&2; exit 1; }
  hash="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest")" ||
    { echo "cannot compute the content hash of $manifest" >&2; exit 1; }
fi

step "3/8 swamp extension quality"
swamp extension quality "$manifest"

step "4/8 README is generated and current"
deno run --allow-read --allow-run --allow-env scripts/gen-readme.ts --check "$name"

step "5/8 identifier scan and gitleaks"
published_out="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest" --list)" ||
  { echo "cannot list the published files of $manifest" >&2; exit 1; }
published=()
while IFS= read -r f; do [ -n "$f" ] && published+=("$f"); done <<< "$published_out"
if [ ${#apps[@]} -eq 0 ]; then
  if [ -z "${SLOG_BOG_DENYLIST:-}" ]; then
    echo "WARNING: SLOG_BOG_DENYLIST is not set — only generic rules will run." >&2
  fi
  scripts/scan-identifiers.sh "${published[@]}"
  review_files=("${published[@]}")
  inventory=()
  binaries=""
else
  inventory_out="$(scripts/app-inventory.sh "$name")" ||
    { echo "cannot make the app inventory of $name" >&2; exit 1; }
  inventory=()
  while IFS= read -r f; do [ -n "$f" ] && inventory+=("$f"); done <<< "$inventory_out"
  [ ${#inventory[@]} -gt 0 ] || { echo "empty app inventory" >&2; exit 1; }
  scripts/scan-identifiers.sh --require-denylist "${inventory[@]}"
  # Binaries are not text-scanned and not sent to the reviewer: each must be
  # byte-identical to a file in a locked runtime dependency.
  binaries="$(deno run -q --allow-read --allow-run --allow-net=registry.npmjs.org scripts/app-binaries.ts "$manifest")"
  printf '%s\n' "$binaries"
  review_files=("${inventory[@]}")
fi
# Credentials, for every extension: gitleaks on the public source (and an app's
# whole payload) before gate 6 sends any content off this machine. A copy keeps
# node_modules and other ignored files out. The review prompt reads this same
# copy, so the reviewer gets exactly the bytes gitleaks scanned.
command -v gitleaks >/dev/null || { echo "gitleaks not found" >&2; exit 1; }
leakdir="$(mktemp -d)"; livedir="$(mktemp -d)"
trap 'cleanup "$leakdir" "$livedir"' EXIT
for f in ${inventory[@]+"${inventory[@]}"} "${published[@]}"; do
  mkdir -p "$leakdir/$(dirname "$f")"; cp "$f" "$leakdir/$f"
done
gitleaks dir --no-banner --redact "$leakdir" || { echo "gitleaks found something" >&2; exit 1; }

verdict="reviews/$name/$hash.md"
mkdir -p "reviews/$name"
# Swamp keeps its adversarial report beside the verdicts, so it is committed
# with them and a retry finds it. Its file name uses Swamp's own content hash.
export SWAMP_EXTENSION_REVIEW_DIR="$root/reviews/$name"
# One old review is no verdict (NOT_A_VERDICT in release-rules.py). It becomes a record.
if [ -f "$verdict" ]; then
  python3 scripts/release-rules.py set-aside "$verdict" ||
    { echo "REFUSING: cannot set aside $verdict." >&2; exit 1; }
fi

# The warnings rule. Arguments: the review ruleIds this dry run allows.
warnings_rule='
import json, sys
allowed = set(sys.argv[1:])
r = json.load(sys.stdin)
bad = []
if r.get("status") != "dry_run":
    bad.append("status is %r, not dry_run" % r.get("status"))
checks = r.get("registryChecks")
if not isinstance(checks, list) or not checks:
    bad.append("registryChecks is missing or empty")
else:
    bad += ["registry check %s is %s" % (c.get("name") or c.get("id"), c.get("status"))
            for c in checks if c.get("status") != "passed"]
first = 0
for key, items in (r.get("warnings") or {}).items():
    for w in (items if isinstance(items, list) else [items] if items else []):
        if key == "versionDrift" and isinstance(w, dict) and w.get("cause") == "never-published" and "ruleId" not in w:
            first += 1
            continue
        rule = w.get("ruleId") if isinstance(w, dict) else None
        if key != "review" or rule not in allowed:
            bad.append("warning %s: %s" % (key, rule or (w.get("cause") if isinstance(w, dict) else w)))
for w in r.get("unresolvedWarnings") or []:
    if not isinstance(w, dict) or w.get("ruleId") not in allowed:
        bad.append("unresolved warning: %s" % (w.get("ruleId") if isinstance(w, dict) else w))
if r.get("acceptedWarnings"):
    bad.append("acceptedWarnings is not empty")
if first > 1:
    bad.append("warning versionDrift: never-published appears %d times" % first)
for b in bad:
    print("  " + b, file=sys.stderr)
if first and not bad:
    print("first-publish")
sys.exit(1 if bad else 0)
'
# registry_state: what the registry says about $pkg now, as one line: missing,
# "withdrawn <time>" or "live <version>". Fails on any other answer.
registry_state() { python3 scripts/release-rules.py state "$pkg"; }
# dry_run <allowed ruleId>...: one push dry run, then the warnings rule. If the
# registry has no version, first_publish becomes 1 and no_version holds the
# registry state: "missing" (a new name) or "withdrawn <time>" (our name, and
# every version was withdrawn; the new version must be newer than all of them).
first_publish=0; no_version=""
dry_run() {
  local rule_result
  first_publish=0; no_version=""
  local cmd=(swamp extension push "$manifest" --dry-run --json)
  [ -n "$channel" ] && cmd+=(--channel "$channel")
  dry_result="$("${cmd[@]}")" || { echo "dry run failed — not pushing." >&2; exit 1; }
  printf '%s\n' "$dry_result"
  rule_result="$(printf '%s\n' "$dry_result" | python3 -c "$warnings_rule" "$@")" ||
    { echo "REFUSING: resolve the warnings or registry checks listed above, then rerun." >&2; exit 1; }
  if [ "$rule_result" = "first-publish" ]; then
    no_version="$(registry_state)" || no_version=""
    case "$no_version" in
      missing) ;;
      "withdrawn "*)
        python3 scripts/release-rules.py republish "$pkg" "$version" "${no_version#withdrawn }" ||
          { echo "REFUSING: every version of $pkg was withdrawn, and $version is not a new version." >&2; exit 1; } ;;
      *) echo "REFUSING: the dry run says never published, but the registry lookup does not confirm it." >&2; exit 1 ;;
    esac
    first_publish=1
  fi
}

step "7/8 swamp extension push --dry-run (run 1, before the review)"
# Comments that accept a safety finding change the hash, so they must land
# before the review, not after it.
dry_run adversarial-review-report adversarial-review-dimension-issue
# A missing, stale or incomplete adversarial report names its path and carries
# a fill-in skeleton. The review below fills it.
skeleton="$(mktemp)"
report_path="$(printf '%s\n' "$dry_result" | python3 -c '
import json, sys
r = json.load(sys.stdin)
for w in (r.get("warnings") or {}).get("review") or []:
    if w.get("ruleId") == "adversarial-review-report":
        if not w.get("file") or not isinstance(w.get("skeleton"), dict):
            sys.exit("the dry run asks for an adversarial report but gives no path or skeleton")
        json.dump(w["skeleton"], open(sys.argv[1], "w"))
        print(w["file"])
        break
' "$skeleton")" || { rm -f "$skeleton"; exit 1; }

# The review's stop rule judges findings against the extension's threat model:
# a "Threat model" heading with text before the next heading, or a
# "**Threat model.** text" paragraph. HTML comments are not text. A comment
# still open at the next heading line refuses (it would hide that heading).
awk '
  inside && comment && /^#+[[:space:]]/ { bad = 1; exit }
  {
    rest = $0; line = ""
    while (rest != "") {
      if (comment) {
        i = index(rest, "-->"); if (!i) break
        rest = substr(rest, i + 3); comment = 0
      } else {
        i = index(rest, "<!--"); if (!i) { line = line rest; break }
        line = line substr(rest, 1, i - 1); rest = substr(rest, i + 4); comment = 1
      }
    }
  }
  line ~ /^#+[[:space:]]+Threat model[[:space:]]*$/ { inside = 1; next }
  inside && line ~ /^#+[[:space:]]/ { inside = 0 }
  inside && line ~ /[^[:space:]]/ { ok = 1 }
  line ~ /^\*\*Threat model\.?\*\*[[:space:]]+[^[:space:]]/ { ok = 1 }
  END { exit bad || !ok }' "$name/README.md" ||
  { rm -f "$skeleton"; echo "REFUSING: $name/README.md has no Threat model section with text." >&2; exit 1; }
if [ "$before_review" = 1 ]; then
  rm -f "$skeleton"
  echo "--before-review: every gate before the review passed. Nothing was sent to the reviewer."
  exit 0
fi

step "6/8 secrets & security review ($model)"
# The review rule. Full: every fault that meets the stop rule blocks. Update of a
# live version: an older fault that people already have is an old-fault row, not
# a block (review/secrets-security-pass.md, "Update rule"). The live source comes
# from the registry. If it is not available, the full rule applies. Line 1 of
# each verdict names its rule; a verdict without that line used the full rule.
says() { python3 -B scripts/verdict_line.py "$1"; } # PASS, FAIL or nothing
# rule_holds <verdict>: the line and the findings agree, and a PASS under the
# update rule is good only while that version is live.
rule_holds() {
  local used now
  used="$(python3 -B scripts/release-rules.py rule "$1")" ||
    { echo "REFUSING: cannot trust the rule of this verdict. Delete it to review again: rm $1" >&2; return 1; }
  [ "$used" = "full" ] && return 0
  now="$(registry_state)" || now="unknown"
  [ "$now" = "live ${used#update }" ] && return 0
  echo "REFUSING: this PASS is for an update of live version ${used#update }, and the registry state is now: $now." >&2
  echo "Delete the verdict to review again: rm $1" >&2
  return 1
}
# One review per content hash. An unchanged extension keeps its verdict, and a
# FAIL verdict is never rerun. Why existing verdicts stand after a reviewer
# change: docs/publishing.md.
if [ -f "$verdict" ]; then
  echo "verdict already on file for ${hash:0:12}…: $verdict"
  if [ -n "$report_path" ] && [ "$(says "$verdict")" = PASS ]; then
    rm -f "$skeleton"
    echo "REFUSING: this PASS verdict has no adversarial report for the current code." >&2
    echo "Delete the verdict to review again: rm $verdict" >&2
    exit 1
  fi
elif [ "$skip_review" -eq 1 ]; then
  rm -f "$skeleton"
  echo "--skip-review given but no verdict exists for ${hash:0:12}…" >&2; exit 1
else
  command -v codex >/dev/null || { rm -f "$skeleton"; echo "codex CLI not found" >&2; exit 1; }
  rule="full"; live_source=""
  if [ "$first_publish" -eq 0 ] && [ ${#apps[@]} -eq 0 ]; then
    live="$(registry_state)" || live=""
    if [ "${live#live }" != "$live" ] && [ "${live#live }" != "$version" ]; then
      mkdir "$livedir/repo"
      if live_source="$(python3 scripts/release-rules.py live-source "$pkg" "${live#live }" "$livedir/repo")"; then
        rule="update of live version ${live#live }"
      elif [ "$?" = 3 ]; then
        echo "REFUSING: wrong live package or version." >&2
        exit 1
      else live_source=""; fi
    fi
  fi
  echo "review rule: $rule"
  refused="$(git rev-parse --path-format=absolute --git-common-dir)/refused-reviews/$name"
  earlier="$({ find "$refused" -type f -name "$hash.*" 2>/dev/null || true; } | wc -l | tr -d ' ')"
  [ "$earlier" = 0 ] || echo "NOTE: $earlier earlier answer(s) for this content were refused: $refused/$hash.*"
  # A random key in each border line, so no file can end its own block or add a
  # false one.
  key="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  [ ${#key} -eq 32 ] || { rm -f "$skeleton"; echo "cannot make a border key" >&2; exit 1; }
  prompt="$(mktemp)"
  {
    cat review/secrets-security-pass.md
    printf '\n\n# INPUT\nextension: %s\nversion: %s\ncontent-hash: %s\ndate: %s\nreview-rule: %s\nborder-key: %s\n\n' \
      "$name" "$version" "$hash" "$(date +%F)" "$rule" "$key"
    for f in "${review_files[@]}"; do
      printf '=== %s FILE: %s ===\n' "$key" "$f"; cat "$leakdir/$f"; printf '\n=== %s END FILE ===\n\n' "$key"
    done
    if [ -n "$binaries" ]; then
      printf '=== %s BINARY INVENTORY (bytes not sent; each is byte-identical to the named file of a dependency at its bun.lock version; all are in the content hash) ===\n%s\n=== %s END BINARY INVENTORY ===\n\n' "$key" "$binaries" "$key"
    fi
    if [ -n "$live_source" ]; then
      python3 scripts/release-rules.py live-blocks "$key" "$live_source" "$leakdir" "${review_files[@]}" ||
        echo failed > "$prompt.failed"
    fi
    if [ -n "$report_path" ]; then
      printf '=== %s ADVERSARIAL SKELETON ===\n' "$key"; cat "$skeleton"; printf '\n=== %s END ADVERSARIAL SKELETON ===\n' "$key"
    fi
  } > "$prompt"
  if [ -e "$prompt.failed" ]; then
    rm -f "$prompt" "$prompt.failed" "$skeleton"
    echo "REFUSING: cannot write the live version into the review prompt." >&2; exit 1
  fi
  # A prompt that does not fit is cut without a word, and the reviewer then
  # judges code that it did not see. So measure it before the call.
  fits=0
  python3 scripts/release-rules.py whole-fits "$model" "$prompt" || fits=$?
  # keep_fail <what is wrong> <reason> [--no-text]: the gate cannot use this answer.
  # A FAIL stays the verdict of this content, or a new try could turn it into a PASS.
  # Any other answer is no verdict, and the review can run again. It leaves a trace: the
  # whole answer goes to the output (the factory's log) and to a file in the Git folder.
  keep_fail() {
    local rc=0 what="$1"; shift
    python3 -B scripts/release-rules.py keep-fail "$verdict.tmp" "$@" || rc=$?
    report_path=""
    # Print first: no error after this line can lose the answer.
    [ "$rc" = 0 ] ||
      { echo "== REFUSED ANSWER, word for word =="; cat "$verdict.tmp"; printf '\n== END OF THE REFUSED ANSWER ==\n'; } >&2
    case "$rc" in
      0) echo "KEPT AS FAIL: $what. The answer says FAIL, so this content is not reviewed again." >&2 ;;
      3)
        rm -f "$skeleton"
        mkdir -p "$refused" && trace="$(mktemp "$refused/$hash.$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")" &&
          { printf 'refused: %s\n' "$what"; cat "$verdict.tmp"; } > "$trace" ||
          { echo "REFUSING: $what, and its trace file could not be made. The answer is printed above and is in $verdict.tmp." >&2; exit 1; }
        rm -f "$verdict.tmp"
        echo "Trace: $trace" >&2
        echo "REFUSING: $what. The answer is not a FAIL and is not kept. Rerun." >&2; exit 1 ;;
      *) rm -f "$skeleton"; echo "REFUSING: $what, and the answer could not be kept. Read $verdict.tmp first." >&2; exit 1 ;;
    esac
  }
  report_input="$verdict.tmp"
  scan_inputs=("$verdict.tmp")
  if [ "$fits" -eq 2 ]; then
    python3 -B scripts/review_parts.py "$model" "$manifest" "$hash" "$rule" "$key" \
      "$prompt" "$leakdir" "$live_source" "$verdict.tmp" "$livedir" "${review_files[@]}" ||
      { rm -f "$prompt" "$skeleton"; echo "REFUSING: cannot review in parts." >&2; exit 1; }
    rm -f "$prompt"
    old_faults="$(cat "$livedir/old")"
    report_input="$livedir/cross"
    scan_inputs+=("$livedir/answers")
    if [ "$(says "$verdict.tmp")" != PASS ]; then report_path=""; fi
  elif [ "$fits" -ne 0 ]; then
    rm -f "$prompt" "$skeleton"; echo "REFUSING: the reviewer cannot take this prompt. Nothing was sent." >&2; exit 1
  else
    # The verdict is filed under $hash, so the prompt must hold exactly those
    # bytes: a file that changed since the hash refuses before the model call.
    hash_prompt="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest")" ||
      { rm -f "$prompt" "$skeleton"; echo "cannot recompute the content hash" >&2; exit 1; }
    [ "$hash_prompt" = "$hash" ] || {
      rm -f "$prompt" "$skeleton"
      echo "REFUSING: content hash changed before the review (${hash:0:12}… → ${hash_prompt:0:12}…). Rerun." >&2
      exit 1
    }
    # -o writes ONLY the model's final message, so the verdict file holds no
    # transcript decoration. The reviewer gets the prompt and nothing else: an empty
    # Git folder, no project instructions, no user config, and no shell, file, app
    # or plugin access. Its verdict becomes public, so it must not see private files.
    emptydir="$leakdir.empty"; mkdir "$emptydir"; git init -q "$emptydir"
    review_rc=0
    codex exec --model "$model" -c daybreak=true -c project_doc_max_bytes=0 \
      --ignore-user-config --ephemeral -s read-only \
      --disable shell_tool --disable unified_exec --disable apps --disable plugins \
      --disable remote_plugin --disable memories \
      --cd "$emptydir" -o "$root/$verdict.tmp" - < "$prompt" >/dev/null || review_rc=$?
    rm -rf "$prompt" "$emptydir"
    [ -s "$verdict.tmp" ] ||
      { rm -f "$verdict.tmp" "$skeleton"; echo "the review failed (codex exit $review_rc): no output" >&2; exit 1; }
    # Separate commands: set -e does not stop a failure on the left of &&.
    printf 'review-rule: %s\n' "$rule" > "$verdict.part"
    cat "$verdict.tmp" >> "$verdict.part"
    mv "$verdict.part" "$verdict.tmp"
    [ "$(head -n 1 "$verdict.tmp")" = "review-rule: $rule" ] ||
      { rm -f "$verdict.tmp" "$skeleton"; echo "cannot write the rule line of the verdict" >&2; exit 1; }
    old_faults=""
    if [ "$review_rc" -ne 0 ]; then
      keep_fail "the review failed (codex exit $review_rc)" "Codex ended with exit $review_rc."
    elif ! old_faults="$(python3 scripts/release-rules.py old-faults "$verdict.tmp" ${live_source:+"$live_source"} 2> "$livedir/why")"; then
      cat "$verdict.tmp" "$livedir/why" >&2
      old_faults=""
      keep_fail "the findings of this review are not usable (printed above)" "$(cat "$livedir/why")"
    elif ! python3 -B scripts/release-rules.py clear "$verdict.tmp" "$hash" 2> "$livedir/why"; then
      cat "$verdict.tmp" "$livedir/why" >&2
      old_faults=""
      keep_fail "this review has no clear verdict for this content hash" "$(cat "$livedir/why")"
    fi
  fi
  # The verdict and its report are committed to a public repo. A name from the
  # private denylist stops; a generic hit (for example a quoted URL) is shown.
  if ! names="$(scripts/scan-identifiers.sh "${scan_inputs[@]}" 2>&1)"; then
    printf '%s\n' "$names" >&2
    if printf '%s\n' "$names" | grep -q '^denylist' || ! printf '%s\n' "$names" | grep -q 'hit(s)'; then
      old_faults=""
      keep_fail "the review text has a private name, or the scan failed. Its text is not kept" \
        "The text has a private name, or the scan of it failed." --no-text
    fi
  fi
  if [ -n "$report_path" ]; then
    mkdir -p "$(dirname "$report_path")"
    # The report is the last ```json block of the review. It must match the
    # skeleton: same extension and version, every dimension, no pending.
    python3 -c '
import datetime, json, re, sys
review, skeleton, dest = sys.argv[1:4]
def fail(m):
    sys.exit("REFUSING: the review gave no usable adversarial report: " + m)
blocks = re.findall(r"```json[ \t]*\n(.*?)\n```", open(review).read(), re.S)
if not blocks:
    fail("no json block")
try:
    rep = json.loads(blocks[-1])
except ValueError as e:
    fail("invalid JSON (%s)" % e)
skel = json.load(open(skeleton))
if not isinstance(rep, dict) or not isinstance(rep.get("dimensions"), list):
    fail("no dimensions list")
if rep.get("extension") != skel["extension"] or rep.get("version") != skel["version"]:
    fail("wrong extension or version")
got = {}
for d in rep["dimensions"]:
    if not isinstance(d, dict):
        fail("a dimension is not an object")
    v = {"n/a": "na"}.get(d.get("verdict"), d.get("verdict"))
    note = d.get("note") or ""
    if v not in ("pass", "issue", "na"):
        fail("dimension %s has verdict %r" % (d.get("id"), d.get("verdict")))
    if v == "issue" and not note.strip():
        fail("dimension %s is an issue with no note" % d.get("id"))
    if d.get("id") in got:
        fail("dimension %s appears twice" % d.get("id"))
    got[d.get("id")] = (v, note)
want = [d["id"] for d in skel["dimensions"]]
if set(got) != set(want):
    fail("dimensions differ from the skeleton (missing %s, extra %s)"
         % (sorted(set(want) - set(got)), sorted(set(got) - set(want), key=str)))
out = {"extension": skel["extension"], "version": skel["version"],
       "reviewedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "dimensions": [{"id": i, "verdict": got[i][0], "note": got[i][1]} for i in want]}
if sys.argv[4] == "2":
    scope = ("This report comes from the cross part only. It saw the type roots, shared code "
             "and argument excerpts. See " + sys.argv[5] + " for the other parts and their verdicts.")
    first = out["dimensions"][0]
    first["note"] = scope + ("\n" + first["note"] if first["note"] else "")
with open(dest, "w") as f:
    json.dump(out, f, indent=2)
    f.write("\n")
' "$report_input" "$skeleton" "$report_path.part" "$fits" "$verdict" ||
      { rm -f "$report_path.part"; keep_fail "the adversarial report is not usable" "The adversarial report is not usable."; }
  fi
  if [ "$fits" -eq 2 ]; then
    if [ "$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest")" != "$hash" ]; then
      [ -z "$report_path" ] || rm -f "$report_path.part"
      rm -f "$verdict.tmp" "$skeleton"
      echo "REFUSING: content hash changed before verdict." >&2
      exit 1
    fi
  fi
  if [ -n "$report_path" ]; then
    mv "$report_path.part" "$report_path"
    echo "wrote $report_path"
  fi
  mv "$verdict.tmp" "$verdict"
  echo "wrote $verdict"
  if [ -n "$old_faults" ]; then
    echo "OLD FAULTS, already in the live version. Add each one to TASKS.md:"
    printf '%s\n' "$old_faults"
  fi
fi
rm -f "$skeleton"
# The verdict covers $hash only. Recheck it for a cached verdict too: a gate 2
# test can change a published file after the hash was taken.
hash_review="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest")" ||
  { echo "cannot recompute the content hash" >&2; exit 1; }
[ "$hash_review" = "$hash" ] || {
  echo "REFUSING: content hash changed since ${hash:0:12}… (the verdict covers that hash). Rerun." >&2
  exit 1
}
if [ "$(says "$verdict")" = PASS ]; then
  rule_holds "$verdict" || exit 1
  echo "review: PASS ($(sed -n '1s/^review-rule: //p' "$verdict"))"
else
  echo "review did not PASS — see $verdict" >&2
  echo "verdict: $(says "$verdict")" >&2
  exit 1
fi
[ "$review_only" -eq 1 ] && { echo "--review-only: stopping after the review."; exit 0; }

if [ "$factory" = 1 ]; then scripts/public-checks.sh verdicts --pending "$name" --kept
else scripts/public-checks.sh verdicts; fi

step "7/8 swamp extension push --dry-run (run 2, after the review)"
dry_run adversarial-review-dimension-issue

if [ "$factory" = 1 ]; then
  [ "$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest")" = "$hash" ] || refuse 1 "content hash changed after dry run 2"
  [ "$(says "$verdict")" = PASS ] || refuse 1 "missing PASS after dry run 2"
  rule_holds "$verdict" || exit 1
  [ "${SLOG_BOG_PUBLISH_STOPPED:-}" != 1 ] || refuse 1 "publishing stopped"
  result=0
  python3 scripts/push-approved.py finish "$prepare" "$name" "$pkg" "$version" "$channel" "$hash" \
    "$no_version" "${published[@]}" <<< "$dry_result" 3<<< "${snapshot:-}" || result=$?
  trap 'rm -rf "$leakdir" "$livedir" || true' EXIT
  exit "$result"
fi

step "8/8 operator approval"
case "$no_version" in
  missing) echo "FIRST PUBLISH: this name becomes public ($pkg)" ;;
  "withdrawn "*) echo "REPUBLISH: every earlier version of $pkg was withdrawn (${no_version#withdrawn }); the name becomes public again" ;;
esac
echo "About to publish:"
echo "  extension : $name  (version $version)"
echo "  hash      : $hash"
echo "  verdict   : $verdict (PASS)"
echo "  channel   : ${channel:-stable}"
echo "  files     :"; printf '    %s\n' "${published[@]}"
issues="$(printf '%s\n' "$dry_result" | python3 -c '
import json, sys
for w in (json.load(sys.stdin).get("warnings") or {}).get("review") or []:
    print("    " + (w.get("message") or w.get("ruleId") or "").replace("\n", " "))
')"
if [ -n "$issues" ]; then
  echo "  review issues (follow-ups; Swamp asks you to confirm them at the push):"
  printf '%s\n' "$issues"
fi
echo
# New packages inherit collective visibility; existing packages preserve their
# visibility. A private release is not a staging gate for a public release.
echo "  visibility: registry default; confirm the applied visibility after push."
echo "  reversal  : yank/deprecate only (the artifact was still public)."
[ -n "$channel" ] || echo "  tip       : --channel beta publishes as a prerelease instead of stable."
echo
read -r -p "Type JP-GO to push, anything else to abort: " answer
[ "$answer" = "JP-GO" ] || { echo "aborted."; exit 1; }
# The PASS covers one content hash. Recheck it right after JP-GO: a file that
# changed after the review, or while the operator decided, must not ship.
hash_now="$(deno run --allow-read --allow-run scripts/content-hash.ts "$manifest")" ||
  { echo "cannot recompute the content hash — not pushing." >&2; exit 1; }
[ "$hash_now" = "$hash" ] || {
  echo "content hash changed since the review (${hash:0:12}… → ${hash_now:0:12}…) — not pushing." >&2
  exit 1
}
# JP-GO was for this registry state. It can change while the operator decides.
if [ "$first_publish" -eq 1 ]; then
  state_now="$(registry_state)" || state_now=""
  [ "$state_now" = "$no_version" ] ||
    { echo "the registry no longer confirms a first publish — not pushing." >&2; exit 1; }
fi
rule_holds "$verdict" || exit 1
# Interactive push: no --json and no --yes. Swamp asks the operator to confirm
# any remaining review issues, and its summary records what was accepted. A
# warning that appears only now is never waived by a flag.
push=(swamp extension push "$manifest")
[ -n "$channel" ] && push+=(--channel "$channel")
"${push[@]}"
echo
echo "Published $pkg (public). Verify the registry copy resolves for a consumer:"
echo "  cd \$(mktemp -d) && swamp repo init --tool none"
echo "  swamp extension pull $pkg && swamp model type search jpisgeek"
echo "If it is wrong: swamp extension yank $pkg <version>   (reversible: unyank)"
