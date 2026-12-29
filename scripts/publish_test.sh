#!/usr/bin/env bash
# publish_test.sh — tests for publish.sh with stub swamp, codex and gitleaks on
# PATH. The stubs log their arguments and never contact a registry or a model.
# Each case runs publish.sh on a small fixture extension in a temp git repo.
#
# Usage: scripts/publish_test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
if ! command -v deno >/dev/null 2>&1; then
  if [ -x "$HOME/.swamp/deno/deno" ]; then PATH="$HOME/.swamp/deno:$PATH"; export PATH
  else echo "deno not found" >&2; exit 1; fi
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# --- stubs -------------------------------------------------------------------
mkdir -p "$work/bin"
cat > "$work/bin/swamp" <<'STUB'
#!/usr/bin/env bash
# Stub swamp. Emulates the push dry run's review warnings from the report file.
set -euo pipefail
echo "$*" >> "$STUB_STATE/swamp.log"
[ "${STUB_EARLY_EXIT:-}" != 4 ] || exit 4
# "swamp app build" (run in the app folder): restore the committed dist/.
[ "$1 $2" = "app build" ] && { git checkout -q HEAD -- dist; exit 0; }
# "swamp extension info": the registry lookup, as the real command answers it.
# STUB_INFO_LATE replaces STUB_INFO from the third lookup on, which is after JP-GO.
if [ "$1 $2" = "extension info" ]; then
  i=$(( $(cat "$STUB_STATE/info.count" 2>/dev/null || echo 0) + 1 )); echo "$i" > "$STUB_STATE/info.count"
  [ "$i" -ge 3 ] && STUB_INFO="${STUB_INFO_LATE:-${STUB_INFO:-}}"
  case "${STUB_INFO:-missing}" in
    missing) printf '{\n  "error": "Extension %s not found in the registry."\n}\n' "$3" >&2; exit 1 ;;
    live) printf '{ "name": "%s", "author": { "username": "t" }, "latestVersion": "2026.1.1.0", "latestRc": null, "latestBeta": null }\n' "$3"; exit 0 ;;
    live-next) printf '{ "name": "%s", "author": { "username": "t" }, "latestVersion": "2026.1.1.9", "latestRc": null, "latestBeta": null }\n' "$3"; exit 0 ;;
    withdrawn|withdrawn-other|withdrawn-beta|withdrawn-late)
      who=t; beta=null; at=2020-01-01T00:00:00.000Z
      [ "$STUB_INFO" = withdrawn-other ] && who=someone
      [ "$STUB_INFO" = withdrawn-beta ] && beta='"2026.1.1.0"'
      [ "$STUB_INFO" = withdrawn-late ] && at=2099-01-01T00:00:00.000Z
      printf '{ "name": "%s", "author": { "username": "%s" }, "latestVersion": null, "latestRc": null, "latestBeta": %s, "updatedAt": "%s" }\n' "$3" "$who" "$beta" "$at"; exit 0 ;;
    exists) printf '{ "name": "%s", "latestVersion": "2026.1.1.0" }\n' "$3"; exit 0 ;;
    offline) printf '{ "error": "Failed to look up info for %s: fetch failed" }\n' "$3" >&2; exit 1 ;;
    other-name) echo '{ "error": "Extension @t/other not found in the registry." }' >&2; exit 1 ;;
    zero) printf '{ "error": "Extension %s not found in the registry." }\n' "$3"; exit 0 ;;
    text) echo "not found" >&2; exit 1 ;;
    empty) exit 1 ;;
  esac
fi
# "swamp extension pull <name>@<version>": the live version, into this folder.
if [ "$1 $2" = "extension pull" ]; then
  [ "${STUB_PULL:-ok}" = fail ] && exit 1
  n="${3%@*}"; v="${3##*@}"; d=".swamp/pulled-extensions/$n"; mkdir -p "$d/models"
  [ "${STUB_PULL:-ok}" = wrong-version ] && v=2026.1.1.8
  printf 'name: "%s"\nversion: %s\n' "$n" "$v" > "$d/manifest.yaml"
  printf 'export const live = "code people have now";\n' > "$d/models/pubtest.ts"
  if [ -n "${STUB_PART:-}" ]; then
    printf 'export const adjacent = true;\n// end\n' >> "$d/models/pubtest.ts"
  fi
  case "${STUB_PART:-}" in
    cross-*) printf 'export const first = true;\nexport const before = true;\n// middle anchor\nexport const removed = true;\n// final anchor\n' > "$d/models/pubtest.ts" ;;
  esac
  mkdir -p "$d/files"; printf '# Live README\n\nThe live README has this line.\n' > "$d/files/README.md"
  if [ "${STUB_PULL:-ok}" = near ]; then # the new files, with one line changed, and a second copy
    mkdir -p "$d/reports" "$d/files"; sed 's/Return ok/Return fine/' "$STUB_NEW"/pubtest.ts > "$d/models/pubtest.ts"
    cp "$d/models/pubtest.ts" "$d/reports/pubtest.ts"; cp "$STUB_NEW"/LICENSE "$d/files/LICENSE"
  fi
  [ "${STUB_PULL:-ok}" = binary ] && printf '\377\376' > "$d/models/x.bin"
  [ "${STUB_PULL:-ok}" = unverified ] || printf '{ "integrity": "verified", "name": "%s", "version": "%s" }\n' "$n" "${3##*@}"
  exit 0
fi
[ "$1 $2" = "extension push" ] || exit 0
case " $* " in
  *" --dry-run "*) ;;
  *" --yes "*|*" --json "*) exit 9 ;;
  *)
    echo "$*" >> "$STUB_STATE/push.args"
    [ -t 0 ] || exit 0
    ref=@t/pubtest@2026.1.1.1
    channel="$5"
    log() { printf '2026-01-01T00:00:00.000Z [%s] extension·push: %s\n' "$1" "$2"; }
    ask() { printf '%s [y/N] ' "$1"; read -r answer && [ "$answer" = y ] || exit 9; }
    log INF "Extension: \"$ref\""
    case "${STUB_SCREEN:-}" in
      issue|extra|reword|duplicate)
        log WRN "Extension review warnings:"
        row='  ["medium"] "Adversarial review" — "reviews/pubtest/swamp-extension-review/_t_pubtest-STUBHASH.json": "error-handling: x.ts:1 a low item"'
        [ "$STUB_SCREEN" != reword ] || row="$row changed"
        log WRN "$row"
        [ "$STUB_SCREEN" != duplicate ] || log WRN "$row"
        ask "Continue with push despite warnings?" ;;
      bump) ask "Bump to 2026.1.1.2 and publish it to 'beta'?" ;;
      drift)
        log WRN "Version drift warnings (non-blocking):"
        log WRN "  unable to check for version drift — no previously published version found in the registry (this is expected on first publish)" ;;
      license) log WRN "License missing" ;;
      wrong) channel=rc ;;
    esac
    echo "  y = publish $ref to $channel now"
    echo "  N = exit; nothing is pushed"
    case "${STUB_SCREEN:-}" in
      question) channel=rc ;;
      edit) echo "// changed" >> pubtest/pubtest.ts ;;
    esac
    ask "Push $ref to registry (channel: $channel)?"
    echo yes >> "$STUB_STATE/upload"
    [ "${STUB_SCREEN:-}" != die ] || exit 1
    [ "${STUB_SCREEN:-}" != silent ] || exit 0
    log INF "Pushed \"$ref\""
    log INF "Channel: \"$channel\""
    exit 0 ;;
esac
n=$(( $(cat "$STUB_STATE/dry.count" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$STUB_STATE/dry.count"
[ "${STUB_EDIT_ON_DRY:-}" = "$n" ] && echo "// changed" >> pubtest/pubtest.ts
exec python3 - "$n" <<'PY'
import json, os, sys
n = sys.argv[1]
env = os.environ.get
ext = os.path.basename(env("SWAMP_EXTENSION_REVIEW_DIR"))
path = os.path.join(env("SWAMP_EXTENSION_REVIEW_DIR"), "swamp-extension-review", "_t_%s-STUBHASH.json" % ext)
ids = ["credentials-secrets", "error-handling", "schema-strictness"]
review = []
if not os.path.exists(path):
    review.append({"ruleId": "adversarial-review-report", "file": path, "message": "No adversarial review recorded",
                   "skeleton": {"extension": "@t/" + ext, "version": "2026.1.1.1", "reviewedAt": "<ISO-8601 timestamp>",
                                "dimensions": [{"id": i, "verdict": "pending", "note": ""} for i in ids]}})
else:
    for d in json.load(open(path))["dimensions"]:
        if d["verdict"] == "issue":
            review.append({"ruleId": "adversarial-review-dimension-issue", "file": path, "message": d["id"] + ": " + d["note"]})
if env("STUB_CHANGE") == "removed":
    review.clear()
elif env("STUB_CHANGE") == "reword":
    review[0]["message"] += " changed"
elif env("STUB_CHANGE") == "duplicate":
    review *= 2
r = {"status": "dry_run", "name": "@t/" + ext, "version": "2026.1.1.1",
     "contentHash": "STUBHASH", "warnings": {"review": review} if review else {},
     "registryChecks": [{"name": "authentication", "status": "passed"}],
     "unresolvedWarnings": [{"ruleId": w["ruleId"], "file": w["file"]} for w in review]}
if env("STUB_DRY_ON", n) == n:
    for key, value in json.loads(env("STUB_DRY_MERGE", "{}")).items():
        if key == "warnings":
            for k, v in value.items():
                r["warnings"].setdefault(k, []).extend(v)
        else:
            r[key] = value
print(json.dumps(r))
PY
STUB
cat > "$work/bin/codex" <<'STUB'
#!/usr/bin/env bash
# Stub codex exec: writes a verdict (and a filled skeleton) to the -o file.
set -euo pipefail
# "codex debug models": the model list, as the real command prints it.
if [ "$1 $2" = "debug models" ]; then
  [ "${STUB_MODELS:-}" = none ] && { echo '{"models":[]}'; exit 0; }
  [ "${STUB_MODELS:-}" = fail ] && exit 1
  printf '{"models":[{"slug":"gpt-6-sol","context_window":%s,"available_access_programs":{"daybreak_availability":"%s"}}]}\n' \
    "${STUB_WINDOW:-272000}" "${STUB_DAYBREAK:-available}"
  exit 0
fi
echo call >> "$STUB_STATE/codex.calls"
echo "$*" > "$STUB_STATE/codex.args"
for a in "$@"; do [ "${prev:-}" = "--cd" ] && ls -A "$a" > "$STUB_STATE/codex.dir"; prev="$a"; done
[ "${STUB_CODEX_RC:-0}" = 0 ] || [ -n "${STUB_CODEX_TEXT:-}" ] || exit "$STUB_CODEX_RC"
out=""; while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done
cat > "$out.prompt"
cp "$out.prompt" "$STUB_STATE/prompt.txt"
exec python3 - "$out" <<'PY'
import json, os, re, sys
prompt = open(sys.argv[1] + ".prompt").read()
os.remove(sys.argv[1] + ".prompt")
env = os.environ.get
text = "# Secrets & Security Review\nverdict: %s\n\n## Findings\n%s\n" % (env("STUB_VERDICT", "PASS"), env("STUB_FINDING", "none"))
part = re.search(r"^Part (\d+) of (\d+)\.", prompt, re.M)
if part:
    from pathlib import Path
    assert prompt.encode().startswith(Path("review/secrets-security-pass.md").read_bytes() + b"\n\n# INPUT")
    assert bool(re.search(r"^=== \w{32} ADVERSARIAL SKELETON ===", prompt, re.M)) == (part[1] == part[2])
    if part[1] == part[2]:
        assert "host-wide locks" in prompt and "upgrade step" in prompt
    digest = re.search(r"^content-hash: ([0-9a-f]{64})$", prompt, re.M)[1]
    published = {"pubtest/" + name for name in
                 ("manifest.yaml", "pubtest.ts", "README.md", "LICENSE", "readme.vars.yaml", "pubtest_test.ts")}
    here = sorted(re.findall(r"^=== \w{32} FILE: (.+) ===$", prompt, re.M))
    other = sorted(published - set(here))
    assert here and set(here) <= published
    assert f"This input is part {part[1]} of {part[2]} of one review of content hash {digest}." in prompt
    assert f"These files are the whole scope of this part: {json.dumps(here)}." in prompt
    assert f"Every other published file is reviewed in another part of this same review: {json.dumps(other)}." in prompt
    assert "Do not report other files as missing. A file absent from this part's list is not a finding." in prompt
    assert "Judge only the files here. Use the other paths only to understand imports." in prompt
    assert "If a call to code not shown here matters for this part, name the call in a finding or a note." in prompt
    assert "LIVE ORIGIN shows which lines of these files are unchanged from the live version." in prompt
    assert "For an old-fault row, file:line is one line number of the new file inside a SAME range, written as path:line with no backticks and no line span, and the evidence quotes a full line from that same range." in prompt
    assert sorted(re.findall(r"^=== \w{32} LIVE ORIGIN: (.+) ===$", prompt, re.M)) == here
    assert re.search(r"Live version 2026\.1\.1\.0, source SHA-256 [a-f0-9]{64}", prompt)
    mode = env("STUB_PART")
    if mode.startswith("cross-") and part[1] == part[2]:
        assert "LIVE ORIGIN SUMMARY" in prompt and "DELETED: models/pubtest.ts 4-4" in prompt
        assert "CHANGED 2-2" in prompt and "NEW 5-" in prompt
        line = {"cross-same": 1, "cross-new": 5, "cross-changed": 2, "cross-before": 2, "cross-deleted": 1}[mode]
        quote = "export const removed = true;" if mode == "cross-deleted" else "export const first = true;"
        if mode == "cross-before":
            quote = "export const before = true;"
        text = text.replace("none", f"| 1 | old-fault | pubtest/pubtest.ts:{line} | {mode} | `{quote}` | fix |")
    if mode in ("moved", "false", "new", "worse", "leak") and part[1] == "2":
        assert "LIVE ORIGIN: pubtest/pubtest_test.ts" in prompt
        assert "SAME 8-10 = live models/pubtest.ts 1-3" in prompt
        assert "NEW 11-11" in prompt
        quote = 'export const live = "code people have now";'
        if mode == "false":
            quote = " " + quote
        if mode == "new":
            quote = "export const newlyWrong = true;"
        severity = "block" if mode in ("worse", "leak") else "old-fault"
        text = text.replace("none", f"| 1 | {severity} | pubtest_test.ts:8 | {mode} | `{quote}` | fix |")
    if part[1] == "1":
        assert "LIVE ORIGIN: pubtest/pubtest.ts" in prompt
        mode = env("STUB_PART")
        if mode == "edit":
            with open("pubtest/LICENSE", "a") as f:
                f.write("x")
        if mode == "stale":
            digest = "0" * 64
        if mode == "missing":
            sys.exit(0)
        if mode == "fail":
            text = text.replace("PASS", "FAIL")
        if mode == "invalid":
            text = text.replace("none", "unreadable")
    text = "content-hash: " + digest + "\n" + text
elif env("STUB_HASH") != "none":
    digest = re.search(r"^content-hash: ([0-9a-f]{64})$", prompt, re.M)[1]
    text = "content-hash: " + {None: digest, "CRLF": digest + "\r"}.get(env("STUB_HASH"), env("STUB_HASH")) + "\n" + text
m = re.search(r"=== \w{32} ADVERSARIAL SKELETON ===\n(.*?)\n=== \w{32} END ADVERSARIAL SKELETON ===", prompt, re.S)
if m:
    rep = json.loads(m.group(1))
    for d in rep["dimensions"]:
        d["verdict"] = "pass"
    mode = env("STUB_REPORT", "pass")
    if mode == "prior-note":
        rep["dimensions"][0]["note"] = "Keep this review note."
    if mode == "issue":
        rep["dimensions"][1].update(verdict="issue", note="x.ts:1 a low item")
    elif mode == "pending":
        rep["dimensions"][0]["verdict"] = "pending"
    elif mode == "missing-id":
        rep["dimensions"].pop()
    elif mode == "dup-id":
        rep["dimensions"][1].update(verdict="issue", note="x.ts:1 a low item")
        rep["dimensions"].append({"id": rep["dimensions"][1]["id"], "verdict": "pass", "note": ""})
    elif mode == "wrong-version":
        rep["version"] = "2000.1.1.1"
    elif mode == "no-note":
        rep["dimensions"][1].update(verdict="issue", note=" ")
    text += "\n## Adversarial report\n```json\n" + json.dumps(rep, indent=2) + "\n```\n"
open(sys.argv[1], "w", newline="").write(text)
sys.exit(int(env("STUB_CODEX_RC") or 0))
PY
STUB
cat > "$work/bin/gitleaks" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB_STATE/gitleaks.log"
[ "${STUB_EDIT_ON_GITLEAKS:-0}" = "1" ] && echo "// changed" >> "${STUB_EDIT_FILE:-pubtest/pubtest.ts}"
[ "${STUB_LEAK:-0}" = "1" ] && { echo "leak found"; exit 1; }
exit 0
STUB
cat > "$work/bin/bun" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB_STATE/bun.log"
exit 0
STUB
chmod +x "$work/bin/"*

# --- fixture repo ------------------------------------------------------------
base="$work/base"
mkdir -p "$base/pubtest"
cp -R "$root/scripts" "$root/review" "$root/templates" "$base/"
printf '# fixture\n\n<!-- extensions:start -->\n<!-- extensions:end -->\n' > "$base/README.md"
# Never recurse into this suite. Keep real fixture tests for mutation cases.
cat > "$base/scripts/public-checks.sh" <<'STUB'
#!/usr/bin/env bash
set -eu
echo "$*" >> "$STUB_STATE/public.log"
if [ "$1" = verdicts ]; then
  if [ -n "${STUB_REAL_VERDICTS:-}" ]; then shift; exec scripts/check-review-verdicts.sh "$@"; fi
  [ -f "$STUB_STATE/public.log" ] && [ "${STUB_PUBLIC_FAIL:-}" != verdicts ]
  exit
fi
if [ "$#" = 1 ]; then # one check, after an approval
  case "$1" in identifiers|fmt|coverage|readmes) exit ;; tests) set -- all --pending pubtest --kept ;; *) exit 64 ;; esac
fi
case "$*" in "all --pending $3"|"all --pending $3 --kept") ;; *) exit 64 ;; esac
[ "${STUB_PUBLIC_FAIL:-}" != all ]
deno test --allow-read --allow-write --allow-env --allow-run --allow-net --ignore=pubapp/pubapp "$3/"
STUB
cp "$root/LICENSE" "$base/LICENSE"; cp "$root/LICENSE" "$base/pubtest/LICENSE"
cat > "$base/pubtest/manifest.yaml" <<'EOF'
manifestVersion: 1
name: "@t/pubtest"
version: 2026.1.1.1
license: MIT
description: Fixture for the publish.sh tests.
repository: https://example.com/pubtest
paths:
  base: manifest
models:
  - pubtest.ts
workflows: []
vaults: []
drivers: []
datastores: []
reports: []
additionalFiles:
  - README.md
  - readme.vars.yaml
  - LICENSE
  - pubtest_test.ts
dependencies: []
EOF
cat > "$base/pubtest/pubtest.ts" <<'EOF'
/** Fixture model for the publish.sh tests. */
import { z } from "npm:zod@4";

/** No global arguments. */
export const GlobalArgsSchema = z.object({});
/** One read-only method. */
export const model = {
  type: "@t/pubtest",
  version: "2026.1.1.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    echo: {
      description: "Echo",
      schema: z.object({ ok: z.boolean() }),
      lifetime: "1d" as const,
      garbageCollection: 1,
    },
  },
  methods: {
    ping: {
      description: "Return ok",
      arguments: z.object({}),
      execute: () => ({ dataHandles: [] }),
    },
  },
};
EOF
cat > "$base/pubtest/pubtest_test.ts" <<'EOF'
import { model } from "./pubtest.ts";
Deno.test("fixture model has one method", () => {
  if (Object.keys(model.methods).length !== 1) throw new Error("methods");
  // STUB_EDIT_IN_TEST: a test that changes a published file, then passes.
  const f = Deno.env.get("STUB_EDIT_IN_TEST");
  if (f) Deno.writeTextFileSync(f, "// changed\n", { append: true });
});
EOF
cat > "$base/pubtest/readme.vars.yaml" <<'EOF'
package: "@t/pubtest"
purpose: Fixture for the publish.sh tests.
example: |
  type: "@t/pubtest"
  name: pubtest
security: |
  **Threat model.** One operator on a home network.
EOF
# A second fixture with an app. Its source (src/) is public but not in the
# content hash; its dist/ is committed and the stub build restores it.
mkdir -p "$base/pubapp/pubapp/src" "$base/pubapp/pubapp/dist"
cp "$root/LICENSE" "$base/pubapp/LICENSE"
sed -e 's/pubtest/pubapp/g' -e '/^models:/,/^  - pubapp.ts$/d' -e 's/^workflows: \[\]/apps:\n  - pubapp\nworkflows: []/' \
  -e '/pubapp_test.ts/d' -e 's/^  - LICENSE$/  - LICENSE\n  - pubapp_test.ts/' \
  "$base/pubtest/manifest.yaml" > "$base/pubapp/manifest.yaml"
cat > "$base/pubapp/pubapp_test.ts" <<'EOF'
Deno.test("fixture app", () => {
  // STUB_EDIT_IN_TEST: a test that changes a published file, then passes.
  const f = Deno.env.get("STUB_EDIT_IN_TEST");
  if (f) Deno.writeTextFileSync(f, "# changed\n", { append: true });
});
EOF
sed 's/pubtest/pubapp/g' "$base/pubtest/readme.vars.yaml" > "$base/pubapp/readme.vars.yaml"
printf 'name: "@t/pubapp"\ntitle: "Pubapp"\nentry: dist/index.html\nbridge: 1\nplatform: "1.7"\ncapabilities: []\nrun: []\nmethods: []\n' \
  > "$base/pubapp/pubapp/app.yaml"
printf '{ "name": "pubapp", "private": true }\n' > "$base/pubapp/pubapp/package.json"
printf '{ "lockfileVersion": 1, "workspaces": { "": { "name": "pubapp" } }, "packages": {} }\n' > "$base/pubapp/pubapp/bun.lock"
printf '<!doctype html><title>pubapp</title>\n' > "$base/pubapp/pubapp/dist/index.html"
printf 'export const App = () => "source as scanned";\n' > "$base/pubapp/pubapp/src/App.tsx"
echo "no-such-private-name-zq7" > "$work/denylist.txt"
( cd "$base"
  deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null
  deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubapp >/dev/null
  git init -q && git add -A && git -c user.name=t -c user.email=t@example.com commit -q -m fixture )

# --- harness -----------------------------------------------------------------
pass=0; fail=0
# new_case: a fresh copy of the fixture repo and stub state.
new_case() {
  case_dir="$work/case$((pass + fail))"
  rm -rf "$case_dir"; cp -R "$base" "$case_dir"
  export STUB_STATE="$case_dir/.stub"; mkdir -p "$STUB_STATE"
  unset STUB_REAL_VERDICTS STUB_HASH STUB_PUBLIC_FAIL STUB_PART STUB_VERDICT STUB_REPORT STUB_LEAK STUB_DRY_ON STUB_DRY_MERGE STUB_EDIT_ON_DRY STUB_EDIT_ON_GITLEAKS STUB_EDIT_FILE STUB_EDIT_IN_TEST STUB_INFO STUB_INFO_LATE STUB_PULL STUB_FINDING STUB_CODEX_RC STUB_CODEX_TEXT STUB_MODELS STUB_WINDOW STUB_DAYBREAK
  export STUB_NEW="$case_dir/pubtest"
  ext=pubtest
}
# run_publish <answer> <args...>: sets rc and out.
run_publish() {
  local answer="$1"; shift
  set +e
  out="$(cd "$case_dir" && printf '%s\n' "$answer" |
    PATH="$work/bin:$PATH" SLOG_BOG_DENYLIST="$work/denylist.txt" scripts/publish.sh "$ext" "$@" 2>&1)"
  rc=$?
  set -e
}
codex_calls() { if [ -f "$STUB_STATE/codex.calls" ]; then wc -l < "$STUB_STATE/codex.calls" | tr -d ' '; else echo 0; fi; }
dry_runs() { cat "$STUB_STATE/dry.count" 2>/dev/null || echo 0; }
check() { # check <description> <condition...>
  local what="$1"; shift
  if "$@"; then pass=$((pass + 1)); echo "ok   $what"
  else fail=$((fail + 1)); echo "FAIL $what (rc=$rc)"; printf '%s\n' "$out" | tail -15 | sed 's/^/     /'; fi
}
has() { printf '%s\n' "$out" | grep -q -F -- "$1"; }
pushed() { [ -f "$STUB_STATE/push.args" ]; }
# An answer that the gate cannot use: a FAIL stays the verdict of this content. A later
# PASS of the reviewer cannot replace it, because the reviewer is not asked again.
kept_fail() {
  [ "$(sed -n 2p "$(verdict_file)")" = "verdict: FAIL" ] && [ "$(grep -c '^verdict:' "$(verdict_file)")" = 1 ] &&
    ! ls "$case_dir"/reviews/pubtest/*.tmp >/dev/null 2>&1 && ! ls "$case_dir"/reviews/pubtest/*.part >/dev/null 2>&1
}
bad_quote="$(printf '| 1 | block | x.ts:1 | f | `x` | fix |\n| 2 | old-fault | pubtest/pubtest.ts:1 | f | `no such line in the live code` | fix |')"
report() { ls "$case_dir"/reviews/pubtest/swamp-extension-review/*.json >/dev/null 2>&1; }
verdict_file() { ls "$case_dir"/reviews/pubtest/*.md 2>/dev/null | head -1; }

# --- approval files ----------------------------------------------------------
new_case
run_publish "" --prepare facts --channel beta
facts="$case_dir/facts"
check "prepare writes facts without pushing" eval '[ $rc = 0 ] && [ -s "$facts" ] && [ "$(dry_runs)" = 2 ] && ! pushed'
digest_of() { shasum -a 256 "$1" | cut -d " " -f1; }
digest="$(digest_of "$facts")"
run_publish "" --prepare facts
check "prepare never replaces a file" eval '[ $rc != 0 ] && [ "$(digest_of "$facts")" = "$digest" ] && ! pushed'
approve() { run_publish "" --approved facts --approved-sha256 "$digest" "$@"; }
approve
check "approved pushes once on approved channel" eval '[ $rc = 0 ] && [ "$(wc -l < "$STUB_STATE/push.args")" -eq 1 ] && grep -q -- "--channel beta" "$STUB_STATE/push.args" && [ "$(codex_calls)" = 1 ]'
rm -f "$STUB_STATE/push.args" "$STUB_STATE/upload"
run_publish "" --approved facts --approved-sha256 "$(printf '%064d' 0)"
check "wrong digest refuses" eval '[ $rc = 1 ] && ! pushed'
approve --channel stable
check "channel override refuses" eval '[ $rc = 2 ] && ! pushed'
SLOG_BOG_PUBLISH_STOPPED=1 approve
check "kill switch stops approval" eval '[ $rc = 1 ] && ! pushed'
cp "$facts" "$facts.orig"
for key in schema name package version channel contentHash registryState verdictSha256 reportSha256 files warnings extra missing; do
  python3 - "$facts" "$key" <<'PY'
import json, sys
path, key = sys.argv[1:]
facts = json.load(open(path + ".orig"))
if key == "missing":
    del facts["files"]
else:
    facts[key] = dict(schema=True, files=[], warnings=[dict(ruleId="x", message="x")],
                      channel="rc").get(key, "changed")
json.dump(facts, open(path, "w"))
PY
  digest="$(digest_of "$facts")"
  approve --channel beta
  check "changed approval field $key refuses" eval '[ $rc != 0 ] && [ $rc != 4 ] && ! pushed'
done
mv "$facts.orig" "$facts"
digest="$(digest_of "$facts")"
STUB_EARLY_EXIT=4 approve
check "early tool failure cannot report uncertain upload" eval '[ $rc = 1 ] && ! pushed'
STUB_INFO=live approve
check "fresh registry state must match" eval '[ $rc != 0 ] && ! pushed'
for screen in extra bump wrong license die; do
  STUB_SCREEN="$screen" approve
  if [ "$screen" = die ]; then
    check "failure after consent is unclear" eval '[ $rc = 4 ] && [ -s "$STUB_STATE/upload" ]'
  else
    check "unexpected screen $screen refuses" eval '[ $rc = 3 ] && ! [ -e "$STUB_STATE/upload" ]'
  fi
done
rm -f "$STUB_STATE/upload"
STUB_SCREEN=silent approve
check "zero without publication is unclear" eval '[ $rc = 4 ] && [ -s "$STUB_STATE/upload" ]'
rm -f "$STUB_STATE/upload"
STUB_SCREEN=question approve
check "wrong final question alone refuses" eval '[ $rc = 3 ] && ! [ -e "$STUB_STATE/upload" ]'
STUB_SCREEN=drift approve
check "unexpected first publish drift refuses" eval '[ $rc = 3 ] && ! [ -e "$STUB_STATE/upload" ]'
never='{"check":"version-drift","output":"no previously published version found","cause":"never-published"}'
drift="{\"warnings\":{\"versionDrift\":[$never]}}"
STUB_DRY_MERGE="$drift" approve
check "missing screen drift refuses" eval '[ $rc = 3 ] && ! [ -e "$STUB_STATE/upload" ]'
STUB_DRY_MERGE="$drift" STUB_SCREEN=drift approve
check "first publish drift is allowed for missing package" eval '[ $rc = 0 ]'
rm -f "$(verdict_file)"
approve
check "missing verdict never calls the model" eval '[ $rc != 0 ] && [ "$(codex_calls)" = 1 ]'

new_case
run_publish "" --prepare facts
digest="$(digest_of "$case_dir/facts")"
STUB_EDIT_ON_DRY=4 approve
check "edit during approved dry run 2 stops before push" eval '[ $rc = 1 ] && ! pushed && has "content hash changed"'

new_case
export STUB_INFO=live
run_publish "" --prepare facts
digest="$(digest_of "$case_dir/facts")"
STUB_SCREEN=drift approve
check "live state forbids drift" eval '[ $rc = 3 ] && has "unexpected warning for registry state" && ! [ -e "$STUB_STATE/upload" ]'
STUB_SCREEN=edit approve
check "edit before final prompt refuses consent" eval '[ $rc = 3 ] && has "content changed before consent" && ! [ -e "$STUB_STATE/upload" ]'

new_case
run_publish "" --prepare facts
digest="$(digest_of "$case_dir/facts")"
reports="$case_dir/reviews/pubtest/swamp-extension-review"
cp "$reports/_t_pubtest-STUBHASH.json" "$reports/second.json"
approve
check "two reports for one version refuse" eval '[ $rc = 1 ] && has "need exactly one report" && ! pushed'

new_case
run_publish JP-GO --channel ""
check "empty channel means stable" eval '[ $rc = 0 ] && pushed && has "channel   : stable"'

new_case
export STUB_REPORT=issue
run_publish "" --prepare facts
check "prepare preserves review issues" eval '[ $rc = 0 ] && ! pushed'
digest="$(digest_of "$case_dir/facts")"
for change in removed reword duplicate; do
  STUB_CHANGE="$change" approve
  check "dry run warning $change refuses" eval '[ $rc != 0 ] && [ $rc != 4 ] && ! pushed'
done
for screen in removed reword duplicate issue; do
  STUB_SCREEN="$screen" approve
  if [ "$screen" = issue ]; then
    check "exact warning accepted" eval '[ $rc = 0 ] && [ -s "$STUB_STATE/upload" ]'
  else
    check "warning $screen refuses" eval '[ $rc = 3 ] && ! [ -e "$STUB_STATE/upload" ]'
  fi
done

# --- cases -------------------------------------------------------------------
new_case
export STUB_PUBLIC_FAIL=all
run_publish JP-GO
check "public failure stops before review" \
  eval '[ $rc -ne 0 ] && [ "$(cat "$STUB_STATE/public.log")" = "all --pending pubtest" ] && [ "$(codex_calls)" = 0 ] && ! pushed'

new_case
export STUB_PUBLIC_FAIL=verdicts
run_publish JP-GO
check "full verdict failure stops after review before second dry run" \
  eval '[ $rc -ne 0 ] && [ "$(tail -1 "$STUB_STATE/public.log")" = verdicts ] && [ "$(codex_calls)" = 1 ] && [ "$(dry_runs)" = 1 ] && ! pushed'

new_case
run_publish JP-GO
check "PASS reaches JP-GO and pushes interactively (no --yes, no --json)" \
  eval '[ $rc -eq 0 ] && pushed && ! grep -q -E -- "--yes|--json" "$STUB_STATE/push.args" && [ "$(codex_calls)" = 1 ] && report && [ "$(dry_runs)" = 2 ]'

check "the reviewer runs in an empty Git folder, with no file, shell or app access" \
  eval '[ "$(cat "$STUB_STATE/codex.dir")" = .git ] && ! grep -q -F -- "--cd $case_dir " "$STUB_STATE/codex.args" && grep -q -F -- "-c project_doc_max_bytes=0 --ignore-user-config --ephemeral -s read-only --disable shell_tool --disable unified_exec --disable apps --disable plugins" "$STUB_STATE/codex.args"'

check "the single report has no cross-part statement" \
  eval 'report && ! grep -Fq "cross part" "$case_dir"/reviews/pubtest/swamp-extension-review/*.json'

# Compare the complete single prompt with the original wire format.
single_prompt() {
  (cd "$case_dir" && python3 - "$STUB_STATE/prompt.txt" <<'PY'
from pathlib import Path
import re, subprocess, sys
raw = Path(sys.argv[1]).read_bytes()
run = lambda *args: subprocess.check_output(["deno", "run", "--allow-read", "--allow-run",
                                            "scripts/content-hash.ts", "pubtest/manifest.yaml", *args]).decode().strip()
key = re.search(rb"^border-key: ([a-f0-9]{32})$", raw, re.M)[1].decode()
date = re.search(rb"^date: (\d+-\d+-\d+)$", raw, re.M)[1].decode()
expected = Path("review/secrets-security-pass.md").read_bytes()
expected += f"\n\n# INPUT\nextension: pubtest\nversion: 2026.1.1.1\ncontent-hash: {run()}\ndate: {date}\nreview-rule: full\nborder-key: {key}\n\n".encode()
for f in run("--list").splitlines():
    expected += f"=== {key} FILE: {f} ===\n".encode() + Path(f).read_bytes() + f"\n=== {key} END FILE ===\n\n".encode()
import json
skel = {"extension": "@t/pubtest", "version": "2026.1.1.1", "reviewedAt": "<ISO-8601 timestamp>",
        "dimensions": [{"id": i, "verdict": "pending", "note": ""}
                       for i in ["credentials-secrets", "error-handling", "schema-strictness"]]}
expected += f"=== {key} ADVERSARIAL SKELETON ===\n{json.dumps(skel)}\n=== {key} END ADVERSARIAL SKELETON ===\n".encode()
assert expected == raw
PY
  )
}
check "the fitting prompt is byte-identical to the original format" single_prompt

# Update the same-path prompt pin to include the old-fault location and quote rule.
python3 -B - "$here" "$work" <<'PY'
import hashlib, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from review_parts import prompts, origins, origin_blocks
root = Path(sys.argv[2]) / "same"
source = root / "live"
(source / "models").mkdir(parents=True)
(root / "p").mkdir()
(source / "models/a.ts").write_bytes(b"code\n")
(root / "p/a.ts").write_bytes(b"code\n")
plan = {"a": ["p/a.ts"], "cross": ["p/a.ts"]}
raw = b"".join(buf for buf, _ in prompts(b"H", "K", plan, root, {"p/a.ts": b"code\n"}, source, b"T", "D", set(), None))
assert hashlib.sha256(raw).hexdigest() == "9cc72a37f250ad0625ecf51824dc9e233f9a04f34e71ddd09cccccaf15a3a822"

from review_parts import rules
first = "export const first = 1;"
second = "export const second = 2;"
third = "export const third = 3;"
changed = "export const replaced = 4;"
gone = "export const deleted = 5;"
last = "export const last = 6;"
moved = second + "\n" + third + "\n}\n"
live = {"models/a.ts": f"{first}\n{changed}\n{last}\n{moved}{gone}\n"}
data = {"p/a.ts": f"{first}\nreplacement\n{last}\n".encode(),
        "p/b.ts": (moved + "addition\n").encode()}
targets = {"models/a.ts": {"p/a.ts"}}
maps, deleted, copies = origins(live, data, targets)
blocks, cross = origin_blocks("K", live, data, maps, deleted, copies)
assert "SAME 1-3" in blocks["p/b.ts"] and "NEW 4-4" in blocks["p/b.ts"]
assert changed in blocks["p/a.ts"] and gone in cross
for short in [second+"\n", second+"\n"+third+"\n", second+"\n}\n}\n"]:
    before = {"models/a.ts": short}
    after = {"p/b.ts": short.encode()}
    result = origin_blocks("K", before, after, *origins(before, after, targets))
    assert "NEW " in result[0]["p/b.ts"]
# The target claims two lines, leaving a one-line fragment in the moved file.
after = {"p/a.ts": (third+"\n}\nextra\nmore\n").encode(), "p/b.ts": moved.encode()}
before = {"models/a.ts": moved+"extra\nmore\n"}
assert "NEW 1-3" in origin_blocks("K", before, after, *origins(before, after, targets))[0]["p/b.ts"]

def check_quote(location, quote, evidence, accepted=False):
    verdict = root / "answer"
    verdict.write_text(f"verdict: PASS\n## Findings\n| 1 | old-fault | {location} | fault | `{quote}` | fix |\n")
    try:
        rules["old_faults"](verdict, source, evidence)
    except SystemExit as error:
        assert not accepted and "quotes no full line" in str(error), error
    else:
        assert accepted, (location, quote)

from review_parts import schema_context
schema = b"export const Args = z.string().transform(x => {\n  const y = x.trim();\n  return y;\n});"
assert schema_context(b"// header\n" + schema + b"\nconst unrelated = true;") == schema

def test_place(path):
    folder = root / path
    old = folder / "live"
    old.mkdir(parents=True)
    (folder / "p").mkdir()
    (old / "manifest.yaml").write_text("version: 1.0.0\n")
    (old / "a.ts").write_text(first + "\nold\n" + last + "\n")
    (old / "other.ts").write_text(second + "\n")
    files = {"p/a.ts": (first + "\nnew\n" + last + "\n").encode()}
    if path == "mapped":
        files["p/b.ts"] = b"unmatched\n"
    for name, raw in files.items():
        (folder / name).write_bytes(raw)
    if path == "single":
        buf = rules["single_prompt"]("K", old, folder, list(files)).encode()
        proof = rules["single_evidence"](old)
    else:
        pin = folder / "digest"
        pin.write_text(rules["source_digest"](rules["read_source"](old)))
        buf, proof = next(prompts(b"H", "K", {"a": list(files)}, folder, files, old, b"T", "D", set(), pin))
        assert (b"LIVE ORIGIN:" in buf) == (path == "mapped")
    if path == "mapped":
        assert (b"For an old-fault row, file:line is one line number of the new file inside a SAME range, "
                b"written as path:line with no backticks and no line span, and the evidence quotes a full line from that same range.") in buf
    else:
        assert (b"For old-fault use new path:line without backticks or a span. "
                b"Quote a full live code line from the same unchanged range.") in buf
    check_quote("p/a.ts:1", first, proof, True)
    check_quote("p/a.ts:1", second, proof)
    check_quote("p/a.ts:1", last, proof)
    for loc in ("a.ts:2", "`a.ts:1`", "a.ts:1-2", "other.ts:1"):
        check_quote(loc, first, proof)

for path in ("single", "same", "mapped"):
    test_place(path)

weak = ["          });", "            }", "      } catch {", "............"]
(source / "models/a.ts").write_text("\n".join(weak))
for q in weak:
    check_quote("a.ts:1", q, ({"a.ts": [("SAME", 0, 4, "models/a.ts", 0, 4, None)]}, {"models/a.ts": weak}))
(source / "models/a.ts").write_text(live["models/a.ts"])
(source / "manifest.yaml").write_text("version: 1.0.0\n")
pin = root / "live.sha256"
pin.write_text("wrong")
def mapped():
    return next(prompts(b"H", "K", {"a": list(data)}, root, data, source, b"T", "D", set(), pin))
try:
    mapped()
except SystemExit as error:
    assert "live source changed" in str(error)
else:
    raise AssertionError("accepted wrong snapshot digest")
pin.write_text(rules["source_digest"](rules["read_source"](source)))
_, evidence = mapped()
check_quote("p/b.ts:3", second, evidence, True)
for location, quote in [("p/a.ts:1", changed), ("p/a.ts:1", gone), ("p/a.ts:1", second),
                        ("p/a.ts:1", last), ("p/a.ts:2", first), ("p/b.ts:4", second)]:
    check_quote(location, quote, evidence)
check_quote("p/b.ts:1", second, ({"p/a.ts": evidence[0]["p/a.ts"]}, evidence[1]))
for files, gaps in [(data, deleted[:-1]), ({**data, "p/b.ts": data["p/b.ts"].replace(b"2;", b"9;")}, deleted)]:
    try:
        origin_blocks("K", live, files, maps, gaps, copies)
    except SystemExit as error:
        assert "live reconstruction mismatch" in str(error)
    else:
        raise AssertionError("accepted incomplete or changed live code")
PY

parts_case() {
  new_case
  export STUB_WINDOW=66000 STUB_PART="$1" STUB_INFO=live
  python3 - "$STUB_NEW" <<'PY'
from pathlib import Path
import sys
for name in ("pubtest.ts", "LICENSE"):
    with (Path(sys.argv[1]) / name).open("a") as f:
        f.write("// padding for this review only\n" * 900)
PY
}
for kind in cross-same cross-new cross-changed cross-before cross-deleted; do
  parts_case "$kind"
  sed -i.bak '1i\
export const first = true;\
export const after = true;\
// middle anchor\
// final anchor\
export const added = true;
' "$STUB_NEW/pubtest.ts"
  rm "$STUB_NEW/pubtest.ts.bak"
  run_publish "" --review-only
  if [ "$kind" = cross-same ]; then
    check "cross accepts a SAME line" eval '[ "$rc" = 0 ] && has "old-fault" && [ "$(codex_calls)" = 3 ]'
  else
    check "cross rejects $kind" eval '[ "$rc" != 0 ] && grep -qx "verdict: FAIL" "$(verdict_file)" && grep -q "$kind" "$(verdict_file)"'
  fi
done
for kind in moved false new worse leak; do
  parts_case "$kind"
  printf 'export const live = "code people have now";\nexport const adjacent = true;\n// end\nexport const newlyWrong = true;\n' >> "$STUB_NEW/pubtest_test.ts"
  run_publish "" --review-only
  if [ "$kind" = moved ]; then
    check "a moved live line passes in another part" eval '[ "$rc" = 0 ] && has "old-fault" && [ "$(codex_calls)" = 3 ]'
  else
    check "multipart rejects $kind" eval '[ "$rc" != 0 ] && grep -qx "verdict: FAIL" "$(verdict_file)" && grep -q "$kind" "$(verdict_file)"'
  fi
done
parts_case pass
export STUB_REPORT=prior-note
run_publish JP-GO
check "scope preserves the original note" python3 - "$case_dir"/reviews/pubtest/swamp-extension-review/*.json <<'PYNOTE'
import json, sys
note = json.load(open(sys.argv[1]))["dimensions"][0]["note"]
assert note.startswith("This report comes from the cross part only.") and note.endswith("\nKeep this review note.")
PYNOTE
parts_case pass
run_publish JP-GO
check "parts fit, include unchanged rules and live blocks, and pass both dry runs" \
  eval '[ "$rc" = 0 ] && pushed && report && [ "$(dry_runs)" = 2 ] && [ "$(codex_calls)" = 3 ] && has "coverage"'
cross_scope() {
  python3 - "${1#"$case_dir"/}" "$case_dir"/reviews/pubtest/swamp-extension-review/*.json <<'PY'
import json, sys
note = json.load(open(sys.argv[2]))["dimensions"][0]["note"]
assert note.startswith("This report comes from the cross part only. It saw the type roots, shared code "
                       f"and argument excerpts. See {sys.argv[1]} for the other parts and their verdicts.")
PY
}
check "the cross report names its scope and verdict file" cross_scope "$(verdict_file)"
check_parts() {
  (cd "$case_dir" && git add pubtest reviews && git -c user.name=t -c user.email=t@example.com commit -qm parts &&
    scripts/check-review-verdicts.sh pubtest/manifest.yaml)
}
check "CI accepts the committed multipart receipt" check_parts
run_publish JP-GO --skip-review
check "cached parts pass without new calls" eval '[ "$rc" = 0 ] && [ "$(codex_calls)" = 3 ]'
if [ -n "$(verdict_file)" ]; then
  python3 - "$(verdict_file)" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
p.write_text(p.read_text().replace('"partIndex": 1', '"partIndex": 9'))
PY
  run_publish JP-GO --skip-review
  check "cached parts require every index" eval '[ "$rc" != 0 ] && has "cannot trust the rule" && [ "$(codex_calls)" = 3 ]'
  if check_parts; then rejected=no; else rejected=yes; fi
  check "CI refuses a missing part even with a PASS line" test "$rejected" = yes
fi
parts_case pass
# Change a covered file after the report is staged, before the final hash check.
sed -i.bak '/^    if .*content-hash.ts.*!= "$hash"/i\
    echo changed >> pubtest/LICENSE
' "$case_dir/scripts/publish.sh"
run_publish JP-GO
check "a final hash change leaves no report, verdict or temporary file" \
  eval '[ "$rc" != 0 ] && has "content hash changed before verdict" && [ -z "$(find "$case_dir/reviews/pubtest" -type f)" ] && ! pushed'

for mode in stale fail missing invalid edit drop; do
  parts_case "$mode"
  if [ "$mode" = drop ]; then
    sed -i.bak '/^    return result$/i\
    result["other"].remove("pubtest/LICENSE")
' "$case_dir/scripts/review_parts.py"
  fi
  run_publish JP-GO
  case "$mode" in
    edit) check "change after part one stops the next call" eval '[ "$rc" != 0 ] && has "content hash changed" && [ "$(codex_calls)" = 1 ]' ;;
    drop) check "a dropped file refuses before the first call" eval '[ "$rc" != 0 ] && has "no part covers" && [ "$(codex_calls)" = 0 ]' ;;
    *) check "part $mode gives a permanent FAIL" eval '[ "$rc" != 0 ] && ! pushed && grep -qx "verdict: FAIL" "$(verdict_file)"' ;;
  esac
done
new_case
export STUB_CODEX_RC=3
run_publish JP-GO
check "a failed review call stops; no verdict is kept" \
  eval '[ $rc -ne 0 ] && has "the review failed (codex exit 3)" && [ -z "$(verdict_file)" ] && ! pushed'

new_case
export STUB_FINDING='| 1 | note | x.ts:1 | seen on No-Such-Private-Name-zq7 | e | fix |'
run_publish JP-GO
check "a review with a private name stops; no verdict is kept" \
  eval '[ $rc -ne 0 ] && has "has a private name" && [ -z "$(verdict_file)" ] && ! report && ! pushed'

new_case
export STUB_FINDING='| 1 | note | x.ts:1 | f | `file:///x` | fix |'
run_publish JP-GO
check "a review with a generic hit is shown and passes" eval '[ $rc -eq 0 ] && has "path-local" && pushed'

new_case
export STUB_REPORT=issue
run_publish "" --review-only
check "--review-only writes a verdict and a report with an issue" \
  eval '[ $rc -eq 0 ] && report && [ -n "$(verdict_file)" ] && ! pushed'
run_publish JP-GO --skip-review
check "retry reuses the cached verdict and the report with issues; no model call" \
  eval '[ $rc -eq 0 ] && pushed && [ "$(codex_calls)" = 1 ] && has "review issues" && has "error-handling"'

new_case
( # At the prompt: once dry run 2 has run, change a file, then answer JP-GO.
  for _ in $(seq 300); do
    [ "$(cat "$STUB_STATE/dry.count" 2>/dev/null || echo 0)" = 2 ] && break; sleep 0.2
  done
  echo "// changed" >> "$case_dir/pubtest/pubtest.ts"
  echo JP-GO
) > "$work/answer.fifo.txt" &
feeder=$!
set +e
out="$(cd "$case_dir" && { while kill -0 "$feeder" 2>/dev/null; do sleep 0.2; done; cat "$work/answer.fifo.txt"; } |
  PATH="$work/bin:$PATH" scripts/publish.sh pubtest 2>&1)"; rc=$?
set -e
check "a file changed at the JP-GO prompt refuses after JP-GO" \
  eval '[ $rc -ne 0 ] && has "content hash changed since the review" && ! pushed'

new_case
export STUB_DRY_ON=1 STUB_DRY_MERGE='{"warnings":{"safety":[{"ruleId":"deno-command"}]}}'
run_publish JP-GO
check "a safety warning refuses in dry run 1, before any model call" \
  eval '[ $rc -ne 0 ] && has "REFUSING: resolve the warnings" && [ "$(codex_calls)" = 0 ]'

new_case
export STUB_DRY_ON=2 STUB_DRY_MERGE='{"warnings":{"review":[{"ruleId":"adversarial-review-report"}]}}'
run_publish JP-GO
check "adversarial-review-report refuses in dry run 2" \
  eval '[ $rc -ne 0 ] && has "warning review: adversarial-review-report" && ! pushed'

new_case
export STUB_DRY_ON=1 STUB_DRY_MERGE='{"registryChecks":[{"name":"authentication","status":"not-run"}]}'
run_publish JP-GO
check "a not-run registry check refuses" eval '[ $rc -ne 0 ] && has "is not-run" && [ "$(codex_calls)" = 0 ]'

new_case
export STUB_DRY_ON=2 STUB_DRY_MERGE='{"registryChecks":[{"name":"version-exists","status":"failed"}]}'
run_publish JP-GO
check "a failed registry check refuses in dry run 2" eval '[ $rc -ne 0 ] && has "is failed" && ! pushed'

new_case
export STUB_DRY_ON=1 STUB_DRY_MERGE='{"registryChecks":[]}'
run_publish JP-GO
check "an empty registryChecks list refuses" eval '[ $rc -ne 0 ] && has "registryChecks is missing or empty"'

new_case
export STUB_DRY_ON=1 STUB_DRY_MERGE='{"warnings":{"dependencyTrust":[{"cause":"not-audited"}]}}'
run_publish JP-GO
check "a not-audited dependency refuses" eval '[ $rc -ne 0 ] && has "dependencyTrust: not-audited"'

new_case
export STUB_DRY_ON=2 STUB_DRY_MERGE='{"acceptedWarnings":[{"ruleId":"deno-command"}]}'
run_publish JP-GO
check "acceptedWarnings refuses" eval '[ $rc -ne 0 ] && has "acceptedWarnings is not empty" && ! pushed'

new_case
hash="$(cd "$case_dir" && deno run -q --allow-read --allow-run scripts/content-hash.ts pubtest/manifest.yaml)"
mkdir -p "$case_dir/reviews/pubtest"
printf 'verdict: PASS\n' > "$case_dir/reviews/pubtest/$hash.md"
run_publish JP-GO
check "a cached PASS without its report refuses; no model call" \
  eval '[ $rc -ne 0 ] && has "Delete the verdict to review again" && [ "$(codex_calls)" = 0 ]'
run_publish JP-GO --skip-review
check "the same with --skip-review" \
  eval '[ $rc -ne 0 ] && has "Delete the verdict to review again" && [ "$(codex_calls)" = 0 ]'

new_case
export STUB_VERDICT=FAIL
run_publish JP-GO
check "a FAIL verdict exits at the review" eval '[ $rc -ne 0 ] && has "review did not PASS" && [ "$(dry_runs)" = 1 ]'
run_publish JP-GO
check "a FAIL verdict is never rerun" eval '[ $rc -ne 0 ] && has "review did not PASS" && [ "$(codex_calls)" = 1 ]'

new_case
export STUB_REPORT=pending
run_publish JP-GO
check "a report with pending refuses; no verdict is kept" \
  eval '[ $rc -ne 0 ] && has "verdict '"'"'pending'"'"'" && [ -z "$(verdict_file)" ] && ! report'

new_case
export STUB_REPORT=missing-id
run_publish JP-GO
check "a report with a missing id refuses" eval '[ $rc -ne 0 ] && has "dimensions differ from the skeleton" && [ -z "$(verdict_file)" ]'

for mode in dup-id:"appears twice" wrong-version:"wrong extension or version" no-note:"is an issue with no note"; do
  new_case
  export STUB_REPORT="${mode%%:*}"
  run_publish JP-GO
  check "a report with ${mode%%:*} refuses; no verdict is kept" \
    eval '[ $rc -ne 0 ] && has "${mode#*:}" && [ -z "$(verdict_file)" ] && ! report'
done

new_case
export STUB_EDIT_ON_DRY=1
run_publish "" --review-only
check "a file changed before the review refuses; no model call, no verdict" \
  eval '[ $rc -ne 0 ] && has "content hash changed before the review" && [ "$(codex_calls)" = 0 ] && [ -z "$(verdict_file)" ]'

new_case
export STUB_EDIT_ON_GITLEAKS=1
run_publish "" --review-only
check "a file changed during the gitleaks scan refuses before the model call" \
  eval '[ $rc -ne 0 ] && has "content hash changed before the review" && [ "$(codex_calls)" = 0 ] && [ -z "$(verdict_file)" ]'

new_case
export STUB_DRY_ON=1 STUB_DRY_MERGE='{"unresolvedWarnings":[{"ruleId":"deno-command"}]}'
run_publish JP-GO
check "a disallowed unresolved warning refuses" eval '[ $rc -ne 0 ] && has "unresolved warning: deno-command"'

new_case
sed -i.bak 's/\*\*Threat model\.\*\*/**Threat modeling.**/' "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
run_publish JP-GO
check "a 'Threat modeling' paragraph is not a Threat model section" eval '[ $rc -ne 0 ] && has "has no Threat model section"'

new_case
sed -i.bak 's/\*\*Threat model\.\*\* /### Threat modeling\n\n  /' "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
run_publish JP-GO
check "a 'Threat modeling' heading is not a Threat model section" eval '[ $rc -ne 0 ] && has "has no Threat model section"'

new_case
export STUB_LEAK=1
run_publish JP-GO
check "a gitleaks hit refuses for an extension without apps" \
  eval '[ $rc -ne 0 ] && has "gitleaks found something" && [ "$(dry_runs)" = 0 ]'

new_case
run_publish JP-GO --skip-review
check "--skip-review without a verdict exits 1" eval '[ $rc -eq 1 ] && has "no verdict exists" && [ "$(codex_calls)" = 0 ]'

new_case
sed -i.bak '/Threat model/d' "$case_dir/pubtest/README.md"; rm -f "$case_dir/pubtest/README.md.bak"
sed -i.bak '/Threat model/d' "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
run_publish JP-GO
check "a README without a Threat model refuses before the review" \
  eval '[ $rc -ne 0 ] && has "has no Threat model section" && [ "$(codex_calls)" = 0 ]'

new_case
ext=pubapp
rm -rf "$case_dir/pubapp/pubapp/dist"
run_publish JP-GO
check "an app with no dist/ is rebuilt before the hash and pushes" \
  eval '[ $rc -eq 0 ] && pushed && [ -f "$case_dir/pubapp/pubapp/dist/index.html" ]'

new_case
ext=pubapp
export STUB_EDIT_ON_GITLEAKS=1 STUB_EDIT_FILE=pubapp/pubapp/src/App.tsx
run_publish "" --review-only
check "the review reads the bytes gitleaks scanned (an app source file outside the hash)" \
  eval '[ $rc -eq 0 ] && grep -q -F "source as scanned" "$STUB_STATE/prompt.txt" && ! grep -q -F "// changed" "$STUB_STATE/prompt.txt"'

new_case
export STUB_EDIT_IN_TEST=pubtest/pubtest.ts
run_publish "" --review-only
check "a published file changed by a gate 2 test refuses before the review" \
  eval '[ $rc -ne 0 ] && has "content hash changed before the review" && [ "$(codex_calls)" = 0 ] && [ -z "$(verdict_file)" ]'

new_case
ext=pubapp
export STUB_EDIT_IN_TEST=pubapp/pubapp/app.yaml
run_publish "" --review-only
check "an app input changed by a gate 2 test refuses before the scans" \
  eval '[ $rc -ne 0 ] && has "a published file changed during gate 2" && [ "$(codex_calls)" = 0 ] && ! grep -q . "$STUB_STATE/gitleaks.log" 2>/dev/null'

new_case
sed -i.bak 's/\*\*Threat model\.\*\* One operator on a home network\./### Threat model\n\n  ### Next/' "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
run_publish JP-GO
check "an empty Threat model heading refuses before the review" \
  eval 'grep -q "^### Threat model" "$case_dir/pubtest/README.md" && [ $rc -ne 0 ] && has "has no Threat model section with text" && [ "$(codex_calls)" = 0 ]'

for body in '<!-- TODO -->' '<!--\n  TODO\n  -->'; do
  new_case
  sed -i.bak "s/\*\*Threat model\.\*\* One operator on a home network\./### Threat model\n\n  $body\n\n  ### Next/" "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
  ( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
  run_publish JP-GO
  check "a Threat model heading with only an HTML comment refuses ($body)" \
    eval 'grep -q "^<!--" "$case_dir/pubtest/README.md" && [ $rc -ne 0 ] && has "has no Threat model section with text" && [ "$(codex_calls)" = 0 ]'
done

new_case
sed -i.bak 's/\*\*Threat model\.\*\* One operator on a home network\./### Threat model\n\n  <!-- TODO\n\n  ### Next\n\n  <!-- note -->\n\n  Unrelated text./' "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
run_publish JP-GO
check "an unclosed comment that crosses the next heading refuses" \
  eval 'grep -q "^### Next" "$case_dir/pubtest/README.md" && grep -q "^Unrelated text" "$case_dir/pubtest/README.md" && [ $rc -ne 0 ] && has "has no Threat model section with text" && [ "$(codex_calls)" = 0 ]'

new_case
sed -i.bak 's/\*\*Threat model\.\*\* /### Threat model\n\n  /' "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
run_publish "" --review-only
check "a Threat model heading with text passes" \
  eval 'grep -q "^### Threat model" "$case_dir/pubtest/README.md" && [ $rc -eq 0 ]'

new_case
run_publish "" --review-only
export STUB_EDIT_IN_TEST=pubtest/pubtest.ts
run_publish "" --review-only
check "a cached PASS refuses when a gate 2 test changes a published file" \
  eval '[ $rc -ne 0 ] && has "content hash changed since" && ! has "stopping after the review" && [ "$(codex_calls)" = 1 ]'

# First publish: allowed only on never-published alone, confirmed by the registry.
never='{"check":"version-drift","output":"no previously published version found","cause":"never-published"}'
new_case
export STUB_DRY_MERGE="{\"warnings\":{\"versionDrift\":[$never]}}"
run_publish JP-GO
# One letter for each call: d dry run, i lookup, p push.
calls="$(sed -n -e 's/^extension push .*--dry-run.*/d/p;t' -e 's/^extension push .*/p/p;t' \
  -e 's/^extension info @t\/pubtest --json$/i/p' "$STUB_STATE/swamp.log" | tr -d '\n')"
check "a first publish passes: a lookup after each dry run and one before the push" \
  eval '[ $rc -eq 0 ] && pushed && [ "$calls" = didiip ]'
check "a first publish is named at the approval step, before the question" \
  eval 'printf "%s\n" "$out" | sed -n "/8\/8 operator approval/,/reversal/p" | grep -qF "FIRST PUBLISH: this name becomes public (@t/pubtest)"'

for late in exists offline; do
  new_case
  export STUB_INFO_LATE="$late" STUB_DRY_MERGE="{\"warnings\":{\"versionDrift\":[$never]}}"
  run_publish JP-GO
  check "a first publish refuses when the lookup after JP-GO answers '$late'" \
    eval '[ $rc -ne 0 ] && has "no longer confirms a first publish" && ! pushed'
done

new_case
run_publish JP-GO
check "a later publish does not say FIRST PUBLISH or REPUBLISH" \
  eval '[ $rc -eq 0 ] && pushed && ! has "FIRST PUBLISH" && ! has "REPUBLISH"'

# Each of these refuses in dry run 1, before the model call.
while IFS='|' read -r what merge want; do
  new_case
  export STUB_DRY_ON=1 STUB_DRY_MERGE="$merge"
  run_publish JP-GO
  check "$what refuses" eval '[ $rc -ne 0 ] && has "$want" && [ "$(codex_calls)" = 0 ] && ! pushed'
done <<CASES
never-published with another warning|{"warnings":{"versionDrift":[$never],"safety":[{"ruleId":"deno-command"}]}}|warning safety: deno-command
never-published with a failed registry check|{"warnings":{"versionDrift":[$never]},"registryChecks":[{"name":"authentication","status":"failed"}]}|is failed
another drift cause|{"warnings":{"versionDrift":[{"cause":"behind-registry"}]}}|versionDrift: behind-registry
two drift warnings|{"warnings":{"versionDrift":[$never,{"cause":"lookup-failed"}]}}|versionDrift: lookup-failed
never-published twice|{"warnings":{"versionDrift":[$never,$never]}}|appears 2 times
never-published under another key|{"warnings":{"dependencyTrust":[$never]}}|dependencyTrust: never-published
never-published with a rule|{"warnings":{"versionDrift":[{"ruleId":"x","cause":"never-published"}]}}|versionDrift: x
CASES

for info in exists offline other-name zero text empty; do
  new_case
  export STUB_INFO="$info" STUB_DRY_ON=1 STUB_DRY_MERGE="{\"warnings\":{\"versionDrift\":[$never]}}"
  run_publish JP-GO
  check "never-published with registry answer '$info' refuses" \
    eval '[ $rc -ne 0 ] && has "does not confirm it" && [ "$(codex_calls)" = 0 ] && ! pushed'
done

new_case
export STUB_DRY_ON=2 STUB_INFO=exists STUB_DRY_MERGE="{\"warnings\":{\"versionDrift\":[$never]}}"
run_publish JP-GO
check "an unconfirmed never-published in dry run 2 refuses" \
  eval '[ $rc -ne 0 ] && has "does not confirm it" && ! pushed'

# Republish: our name, every version withdrawn, and a new version.
withdrawn_merge="{\"warnings\":{\"versionDrift\":[$never]}}"
new_case
export STUB_INFO=withdrawn STUB_DRY_MERGE="$withdrawn_merge"
run_publish JP-GO
check "a republish after a withdrawal passes with the full rule" \
  eval '[ $rc -eq 0 ] && pushed && has "REPUBLISH: every earlier version" && has "review: PASS (full)" && ! grep -q "extension pull" "$STUB_STATE/swamp.log"'

for info in withdrawn-other withdrawn-beta; do
  new_case
  export STUB_INFO="$info" STUB_DRY_MERGE="$withdrawn_merge"
  run_publish JP-GO
  check "a republish with registry answer '$info' refuses" \
    eval '[ $rc -ne 0 ] && has "does not confirm it" && [ "$(codex_calls)" = 0 ] && ! pushed'
done

new_case
export STUB_INFO=withdrawn-late STUB_DRY_MERGE="$withdrawn_merge"
run_publish JP-GO
check "a republish of a version from before the withdrawal refuses" \
  eval '[ $rc -ne 0 ] && has "older than the withdrawal" && [ "$(codex_calls)" = 0 ] && ! pushed'

new_case
export STUB_INFO=withdrawn STUB_DRY_MERGE="$withdrawn_merge"
( cd "$case_dir" && git checkout -q -b old && mkdir moved && sed 's/2026.1.1.1/2026.1.2.1/' pubtest/manifest.yaml > moved/manifest.yaml &&
  git add moved && git -c user.name=t -c user.email=t@example.com commit -q -m old && git checkout -q - )
run_publish JP-GO
check "a republish refuses when another branch and folder has a higher version" \
  eval '[ $rc -ne 0 ] && has "Git has version 2026.1.2.1" && [ "$(codex_calls)" = 0 ] && ! pushed'

for late in missing live withdrawn-late; do
  new_case
  export STUB_INFO=withdrawn STUB_INFO_LATE="$late" STUB_DRY_MERGE="$withdrawn_merge"
  run_publish JP-GO
  check "a republish refuses when the lookup after JP-GO answers '$late'" \
    eval '[ $rc -ne 0 ] && has "no longer confirms a first publish" && ! pushed'
done

# Update rule: the live version is in the prompt, and old faults do not block.
old_row='| 1 | old-fault | pubtest.ts:1 | same fault | `export const live = "code people have now";` | later |'
old_case() {
  new_case
  # The live line must still exist at the cited location in the new file.
  sed -i.bak '1i\
export const live = "code people have now";
' "$STUB_NEW/pubtest.ts"
  rm "$STUB_NEW/pubtest.ts.bak"
  export STUB_INFO=live STUB_FINDING="$old_row"
}
old_case
run_publish JP-GO
check "an update passes with an old fault, and prints it for TASKS.md" \
  eval '[ $rc -eq 0 ] && pushed && has "review: PASS (update of live version 2026.1.1.0)" && has "Add each one to TASKS.md" && has "$old_row"'
check "the update prompt names the rule and holds the live source" \
  eval 'grep -q "^review-rule: update of live version 2026.1.1.0$" "$STUB_STATE/prompt.txt" && grep -Eq "^=== [0-9a-f]{32} LIVE FILE: models/pubtest.ts ===$" "$STUB_STATE/prompt.txt" && grep -q "code people have now" "$STUB_STATE/prompt.txt"'
check "line 1 of the verdict names the rule" \
  eval '[ "$(head -1 "$(verdict_file)")" = "review-rule: update of live version 2026.1.1.0" ]'

new_case
export STUB_INFO=live STUB_VERDICT=FAIL
run_publish JP-GO
check "a FAIL under the update rule exits at the review" eval '[ $rc -ne 0 ] && has "review did not PASS" && ! pushed'

new_case
export STUB_INFO=live STUB_PULL=wrong-version
run_publish "" --review-only
check "a wrong live version refuses before review" eval '[ "$rc" != 0 ] && has "wrong live package" && [ "$(codex_calls)" = 0 ]'

for pull in fail unverified binary; do
  new_case
  export STUB_INFO=live STUB_PULL="$pull"
  run_publish "" --review-only
  check "the full rule applies when the live version is not usable ($pull)" \
    eval '[ $rc -eq 0 ] && has "review: PASS (full)" && ! grep -q "LIVE FILE" <(sed -n "/^# INPUT/,\$p" "$STUB_STATE/prompt.txt")'
done

new_case
export STUB_INFO=offline
run_publish "" --review-only
check "the full rule applies when the registry does not answer" eval '[ $rc -eq 0 ] && has "review: PASS (full)"'

new_case
ext=pubapp
export STUB_INFO=live
run_publish "" --review-only
check "an extension with apps gets the full rule" eval '[ $rc -eq 0 ] && has "review: PASS (full)"'

new_case
export STUB_INFO=offline STUB_FINDING="$old_row"
run_publish JP-GO
check "an old fault under the full rule refuses; no verdict is kept" \
  eval '[ $rc -ne 0 ] && has "the full rule applies" && [ -z "$(verdict_file)" ] && ! pushed'

while IFS='~' read -r what row want; do
  new_case
  export STUB_INFO=live STUB_FINDING="$row"
  run_publish JP-GO
  check "an old fault $what refuses; no verdict is kept" \
    eval '[ $rc -ne 0 ] && has "$want" && [ -z "$(verdict_file)" ] && ! pushed'
done <<'CASES'
that quotes code the live version does not have~| 1 | old-fault | x.ts:1 | f | `const invented = "not there";` | later |~quotes no full line of the live code
with no quote~| 1 | old-fault | x.ts:1 | f | see the live file | later |~quotes no full line of the live code
with a quote that is too short~| 1 | old-fault | x.ts:1 | f | `const` | later |~quotes no full line of the live code
with the quote in another cell~| 1 | old-fault | `export const live = "code people have now";` | f | new code | later |~quotes no full line of the live code
with a quote of a part of a line~| 1 | old-fault | x.ts:1 | f | `const live = "code people` | later |~quotes no full line of the live code
with one more space inside the quote~| 1 | old-fault | x.ts:1 | f | `export const live = "code  people have now";` | later |~quotes no full line of the live code
that quotes the live README~| 1 | old-fault | x.ts:1 | f | `The live README has this line.` | later |~quotes no full line of the live code
that quotes the live manifest~| 1 | old-fault | x.ts:1 | f | `version: 2026.1.1.0` | later |~quotes no full line of the live code
with no first pipe~1 | old-fault | x.ts:1 | f | new code | later~quotes no full line of the live code
with another spelling~| 1 | old_fault | x.ts:1 | f | `export const live = "code people have now";` | later |~cannot read this row
with a missing cell~| 1 | old-fault | x.ts:1 | `export const live = "code people have now";` | later |~cannot read this row
that is a mechanical failure~| 1 | **old-fault** | x.ts:1 | MECHANICAL: f | `export const live = "code people have now";` | later |~always blocks
CASES

new_case
export STUB_INFO=live
run_publish "" --review-only
for now in live-next withdrawn offline; do
  export STUB_INFO="$now" STUB_INFO_LATE="$now"
  run_publish JP-GO
  check "a cached update PASS refuses when the registry now answers '$now'" \
    eval '[ $rc -ne 0 ] && has "this PASS is for an update of live version 2026.1.1.0" && [ "$(codex_calls)" = 1 ] && ! pushed'
done

# The rule line of a cached PASS cannot be removed or changed to skip that check.
for edit in '1d' '1s/.*/review-rule: full/' '1s/.*/review-rule: update/'; do
  old_case
  run_publish "" --review-only
  sed -i.bak "$edit" "$(verdict_file)"; rm -f "$case_dir"/reviews/pubtest/*.bak
  run_publish JP-GO
  check "a cached PASS with a changed rule line refuses ($edit)" \
    eval '[ $rc -ne 0 ] && has "cannot trust the rule" && [ "$(codex_calls)" = 1 ] && ! pushed'
done

new_case
run_publish "" --review-only
sed -i.bak 1d "$(verdict_file)"; rm -f "$case_dir"/reviews/pubtest/*.bak
run_publish JP-GO
check "a cached PASS from before the rules still holds as a full review" eval '[ $rc -eq 0 ] && pushed'

new_case
export STUB_FINDING='| 1 | block | x.ts:1 | f | `x` | fix |'
run_publish JP-GO
check "a PASS that has a block row refuses" eval '[ $rc -ne 0 ] && has "says PASS but has a block" && [ -z "$(verdict_file)" ] && ! pushed'

while IFS='~' read -r what text want; do
  new_case
  export STUB_FINDING="$(printf '%b' "$text")"
  run_publish JP-GO
  check "findings $what refuse; no verdict is kept" \
    eval '[ $rc -ne 0 ] && has "$want" && [ -z "$(verdict_file)" ] && ! pushed'
done <<'CASES'
as a list~- block: the new code logs a password.~cannot read this line of the findings
as a list beside a table~| 1 | note | x.ts:1 | f | e | fix |\n- block: the new code logs a password.~cannot read this line of the findings
as one short word~block~cannot read this line of the findings
that are empty~~a table with rows, or the one word none
that say none beside a row~none\n| 1 | note | x.ts:1 | f | e | fix |~a table with rows, or the one word none
under another heading~none\n\n## More findings\n- block: the new code logs a password.~a heading that is not in its format
CASES

new_case
export STUB_FINDING="$(printf '| 1 | note | x.ts:1 | f | e | fix |\n\nverdict is FAIL if any finding is block, or if input was incomplete.')"
run_publish JP-GO
check "findings that repeat the format text pass" eval '[ $rc -eq 0 ] && pushed'

new_case
export STUB_VERDICT=FAIL STUB_FINDING='verdict: PASS'
run_publish JP-GO
check "a FAIL beside a second verdict line is kept" eval '[ $rc -ne 0 ] && has "exactly one verdict line" && kept_fail && ! pushed'

while IFS='~' read -r what setting; do
  for mode in "" "--prepare"; do
    new_case
    export STUB_VERDICT=FAIL
    case "$what" in
      "with a wrong quote") export STUB_INFO=live STUB_FINDING="$bad_quote" ;;
      "from a Codex that ended with an error") export STUB_CODEX_TEXT=1 STUB_CODEX_RC=3 ;;
      *) export "${setting?}" ;;
    esac
    run_publish JP-GO ${mode:+"$mode" facts}
    check "a FAIL $what is kept ($mode)" eval '[ $rc -ne 0 ] && has "KEPT AS FAIL" && has "review did not PASS" && kept_fail && ! pushed'
    unset STUB_FINDING STUB_CODEX_RC STUB_CODEX_TEXT STUB_REPORT; export STUB_VERDICT=PASS
    run_publish JP-GO ${mode:+"$mode" facts}
    check "and a new run does not ask again" eval '[ $rc -ne 0 ] && has "review did not PASS" && [ "$(codex_calls)" = 1 ] && ! pushed'
  done
done <<'CASES'
with a wrong quote~
from a Codex that ended with an error~
with an unusable report~STUB_REPORT=missing-id
with findings that cannot be read~STUB_FINDING=block
with a private name~STUB_FINDING=| 1 | block | x.ts:1 | no-such-private-name-zq7 | `x` | fix |
CASES
check "the text with a private name is not in the kept file" eval '! grep -q "no-such-private-name" "$(verdict_file)"'

new_case
export STUB_INFO=live STUB_FINDING='| 1 | old-fault | pubtest/pubtest.ts:1 | f | `no such line in the live code` | fix |'
run_publish JP-GO
check "a PASS with a wrong quote is no verdict" eval '[ $rc -ne 0 ] && has "is not a FAIL and is not kept" && [ -z "$(verdict_file)" ] && ! pushed'
new_case
export STUB_REPORT=missing-id
run_publish JP-GO
check "an unusable report of a PASS leaves no folder behind" eval '[ $rc -ne 0 ] && has "is not a FAIL and is not kept" && [ ! -e "$case_dir/reviews" ]'

# The answers that were refused, in the Git folder of the case.
refused() { find "$(git -C "$case_dir" rev-parse --path-format=absolute --git-common-dir)/refused-reviews/pubtest" -type f 2>/dev/null; }
for wrong in none "$(printf 'a%.0s' $(seq 64))" CRLF; do
  new_case
  export STUB_HASH="$wrong"
  run_publish "" --review-only
  check "a PASS with content hash '${wrong:0:4}' is not saved" eval '[ $rc -ne 0 ] && has "does not name the content hash" && [ ! -e "$case_dir/reviews" ]'
  unset STUB_HASH
  run_publish "" --review-only
  check "and another review can follow in the same checkout" eval '[ $rc = 0 ] && [ "$(codex_calls)" = 2 ] && report'
  check "and says that an answer was refused before" eval 'has "NOTE: 1 earlier answer(s) for this content were refused" && [ "$(refused | wc -l)" -eq 1 ]'
  new_case
  export STUB_HASH="$wrong" STUB_VERDICT=FAIL
  run_publish "" --review-only
  check "a FAIL with content hash '${wrong:0:4}' is kept" eval '[ $rc -ne 0 ] && has "KEPT AS FAIL" && kept_fail'
done

# A FAIL beside a PASS, on the whole way of the factory and with the real check of the verdicts.
both_case() {
  new_case
  ( cd "$case_dir" && git rm -rq pubapp &&
    deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null &&
    cp "$root/deno.lock" . && git add README.md pubtest deno.lock &&
    git -c user.name=t -c user.email=t@example.com commit -q -m "One extension" )
  export STUB_REAL_VERDICTS=1
}
new_case
export STUB_FINDING="$(printf 'none\n\n## Checked and clean\nThe previous FAIL verdict is repaired.')"
run_publish "" --review-only
check "a PASS beside text with verdict and FAIL is no verdict" eval '[ $rc -ne 0 ] && has "neither PASS nor FAIL clearly" && [ ! -e "$case_dir/reviews" ]'
check "and its whole answer is in the output and in a file" eval 'has "The previous FAIL verdict is repaired." && has "== REFUSED ANSWER" && grep -q "The previous FAIL verdict" "$(refused)" && grep -qx "verdict: PASS" "$(refused)"'
run_publish "" --review-only
check "a second one leaves a second trace" eval '[ $rc -ne 0 ] && [ "$(codex_calls)" = 2 ] && [ "$(refused | wc -l)" -eq 2 ]'

new_case
export STUB_HASH=none
echo "in the way" > "$(git -C "$case_dir" rev-parse --path-format=absolute --git-common-dir)/refused-reviews"
run_publish "" --review-only
check "without a trace file the answer is printed and stays" eval '[ $rc -ne 0 ] && has "trace file could not be made" && has "== REFUSED ANSWER" && has "verdict: PASS" && [ -z "$(verdict_file)" ] && grep -qx "verdict: PASS" "$case_dir"/reviews/pubtest/*.tmp'

for line in 'Verdict: overall FAIL (authentication bypass)' '"verdict": FAIL' '`verdict: FAIL`' '**Verdict: FAIL**' '> verdict: FAIL (one block)'; do
  both_case
  export STUB_VERDICT="$(printf 'PASS\n%s' "$line")"
  run_publish "" --prepare facts
  check "a new answer with PASS and $line is a FAIL" eval '[ $rc -ne 0 ] && kept_fail && [ ! -e "$case_dir/facts" ]'
done
both_case
run_publish "" --prepare facts
check "the real check of the verdicts accepts a kept PASS" eval '[ $rc = 0 ] && [ -s "$case_dir/facts" ]'
digest="$(digest_of "$case_dir/facts")"; good_verdict="$(cat "$(verdict_file)")"
printf '\n`verdict: FAIL`\n' >> "$(verdict_file)"
approve
check "an approval does not push a kept verdict with PASS and FAIL" eval '[ $rc = 1 ] && has "review did not PASS" && ! pushed && ! [ -e "$STUB_STATE/upload" ]'
run_publish "" --prepare facts2
check "and it cannot be prepared again" eval '[ $rc = 1 ] && has "verdict: FAIL" && [ ! -e "$case_dir/facts2" ]'
printf '%s\n' "$good_verdict" > "$(verdict_file)"
approve
check "the unchanged verdict is pushed with the same approval" eval '[ $rc = 0 ] && [ -s "$STUB_STATE/upload" ]'

# --before-review: what the factory runs first.
new_case
run_publish "" --before-review
check "--before-review stops before the reviewer" \
  eval '[ $rc = 0 ] && has "every gate before the review passed" && [ "$(codex_calls)" = 0 ] && [ "$(dry_runs)" = 1 ] && [ -z "$(verdict_file)" ] && ! pushed'
check "--before-review leaves nothing in the checkout, not even an empty folder" \
  eval '[ ! -e "$case_dir/reviews" ] && [ -z "$(git -C "$case_dir" status --porcelain --ignored | grep -v "\.stub/")" ]'
run_publish JP-GO
check "and the review can follow in the same checkout" eval '[ $rc = 0 ] && [ "$(codex_calls)" = 1 ] && pushed'
new_case
export STUB_DRY_ON=1 STUB_DRY_MERGE='{"warnings":{"safety":[{"ruleId":"deno-command"}]}}'
run_publish "" --before-review
check "a refused early check leaves no empty folder" eval '[ $rc = 1 ] && [ ! -e "$case_dir/reviews" ]'
check "--before-review refuses an open Swamp warning" eval '[ $rc = 1 ] && has "deno-command"'
new_case
sed -i.bak '/Threat model/d' "$case_dir/pubtest/readme.vars.yaml"; rm -f "$case_dir/pubtest/readme.vars.yaml.bak"
( cd "$case_dir" && deno run -q --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts pubtest >/dev/null )
run_publish "" --before-review
check "--before-review refuses a README without a threat model" eval '[ $rc = 1 ] && has "has no Threat model section"'
new_case
run_publish "" --before-review --prepare facts
check "--before-review cannot be used with an approval file" eval '[ $rc = 2 ] && [ ! -e "$case_dir/facts" ]'

# Which public checks run in the factory's two modes.
new_case
run_publish "" --prepare facts
check "--prepare runs all checks and accepts kept review files" eval '[ $rc = 0 ] &&
  [ "$(paste -sd" " "$STUB_STATE/public.log")" = "all --pending pubtest --kept verdicts --pending pubtest --kept" ]'
digest="$(digest_of "$case_dir/facts")"; : > "$STUB_STATE/public.log"
approve
check "--approved judges the published files again" eval '[ $rc = 0 ] &&
  [ "$(paste -sd" " "$STUB_STATE/public.log")" = "identifiers fmt tests coverage readmes verdicts --pending pubtest --kept" ]'

for old in '{ "name": "@t/pubtest", "version": "2026.9.9.9" }\n' 'name: !!str "@t/pubtest"\nversion: 2026.9.9.9\n' 'name: >-\n  @t/pubtest\nversion: 2026.9.9.9\n' 'name: "\\x40t/pubtest"\nversion: 2026.9.9.9\n'; do
new_case
export STUB_INFO=withdrawn STUB_DRY_MERGE="$withdrawn_merge"
( cd "$case_dir" && mkdir moved && printf "$old" > moved/manifest.yaml &&
  git add moved && git -c user.name=t -c user.email=t@example.com commit -q -m old && git rm -rq moved && git -c user.name=t -c user.email=t@example.com commit -q -m gone )
run_publish JP-GO
check "a republish refuses when an old manifest cannot be read (${old%%2026*})" \
  eval '[ $rc -ne 0 ] && has "cannot read the name in an old manifest" && [ "$(codex_calls)" = 0 ] && ! pushed'
done

new_case
export STUB_INFO=withdrawn STUB_DRY_MERGE="$withdrawn_merge"
( cd "$case_dir" && mkdir moved && printf '"name": "@t/pubtest"\n"version": 2026.9.9.9\n' > moved/manifest.yaml &&
  git add moved && git -c user.name=t -c user.email=t@example.com commit -q -m old && git rm -rq moved && git -c user.name=t -c user.email=t@example.com commit -q -m gone )
run_publish JP-GO
check "a republish reads an old manifest with quoted keys" \
  eval '[ $rc -ne 0 ] && has "Git has version 2026.9.9.9" && [ "$(codex_calls)" = 0 ] && ! pushed'

new_case
export STUB_INFO=live STUB_INFO_LATE=live-next
run_publish JP-GO
check "an update PASS refuses when the live version changes at the JP-GO question" \
  eval '[ $rc -ne 0 ] && has "operator approval" && has "the registry state is now: live 2026.1.1.9" && ! pushed'

# The prompt size, and the live version as changes.
new_case
export STUB_WINDOW=36000
run_publish JP-GO
check "an oversized part refuses before any call, with the size and the limit" \
  eval '[ $rc -ne 0 ] && has "the prompt is too big" && has "the limit for gpt-6-sol is 400 tokens" && [ "$(codex_calls)" = 0 ] && [ -z "$(verdict_file)" ] && ! pushed'

while IFS='|' read -r var value want; do
  new_case
  export "$var=$value"
  run_publish JP-GO
  check "a reviewer model with $var=$value refuses before the call" \
    eval '[ $rc -ne 0 ] && has "$want" && [ "$(codex_calls)" = 0 ] && ! pushed'
done <<'CASES'
STUB_DAYBREAK|unavailable_for_model|must support Daybreak
STUB_MODELS|none|gives no context window
STUB_MODELS|fail|gives no context window
STUB_WINDOW|null|gives no usable context window
CASES

near_row='| 1 | old-fault | pubtest.ts:1 | same fault | `/** Fixture model for the publish.sh tests. */` | later |'
new_case
export STUB_INFO=live STUB_PULL=near STUB_FINDING="$near_row"
run_publish JP-GO
check "a live file near the new one goes in as changes, a second copy and an equal file as one line" \
  eval '[ $rc -eq 0 ] && pushed && grep -Eq "^=== [0-9a-f]{32} LIVE DIFF: models/pubtest.ts -> pubtest/pubtest.ts ===$" "$STUB_STATE/prompt.txt" && grep -q "^-      description: \"Return fine\",$" "$STUB_STATE/prompt.txt" && grep -Eq "^=== [0-9a-f]{32} LIVE COPY: reports/pubtest.ts .* models/pubtest.ts ===$" "$STUB_STATE/prompt.txt" && grep -Eq "^=== [0-9a-f]{32} LIVE SAME: files/LICENSE .* pubtest/LICENSE ===$" "$STUB_STATE/prompt.txt" && [ "$(grep -c "export const GlobalArgsSchema" "$STUB_STATE/prompt.txt")" = 1 ]'

new_case
python3 -c 'import sys; open(sys.argv[1], "w").write("word " * 80000); open(sys.argv[2], "w").write("aB3" * 80000)' "$work/plain.txt" "$work/dense.txt"
fits() { PATH="$work/bin:$PATH" python3 "$root/scripts/release-rules.py" prompt-fits gpt-6-sol "$1" >/dev/null 2>&1; }
check "400,000 bytes of words fit, 240,000 bytes with no space do not" eval 'fits "$work/plain.txt" && ! fits "$work/dense.txt"'

# An incomplete input is a FAIL like any other, but for one named review.
new_case
export STUB_VERDICT="FAIL (incomplete input)"
run_publish JP-GO
run_publish JP-GO
check "an incomplete input is a FAIL, never rerun" \
  eval '[ $rc -ne 0 ] && has "review did not PASS" && [ "$(codex_calls)" = 1 ] && ! pushed'

# name_it <what>: name the review of this case in its own copy of NOT_A_VERDICT.
name_it() {
  ( cd "$case_dir" && python3 - "$1" reviews/pubtest/*.md reviews/pubtest/swamp-extension-review/*.json <<'PY'
import hashlib, re, sys
what, verdict, report = sys.argv[1:]
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
entry = [verdict, sha(verdict), report, sha(report)]
if what == "path":
    entry[0] = "reviews/other/" + verdict.rsplit("/", 1)[1]
text = open("scripts/release-rules.py").read()
text, n = re.subn(r"NOT_A_VERDICT = \[\n.*?\n\]\n", lambda _: "NOT_A_VERDICT = [%r]\n" % (tuple(entry),), text, flags=re.S)
assert n == 1
open("scripts/release-rules.py", "w").write(text)
if what in ("verdict", "report"):
    open(verdict if what == "verdict" else report, "a").write("\n")
PY
  )
}
new_case
export STUB_VERDICT="FAIL (incomplete input)"
run_publish JP-GO
name_it exact
unset STUB_VERDICT
run_publish JP-GO --skip-review
check "the named review is a record, not a verdict" \
  eval '[ $rc -ne 0 ] && has "NO VERDICT" && has "no verdict exists" && [ "$(ls "$case_dir"/reviews/pubtest/*.incomplete.* | wc -l | tr -d " ")" = 2 ] && ! pushed'
run_publish JP-GO
check "the content of the named review is then reviewed again" eval '[ $rc -eq 0 ] && pushed && [ "$(codex_calls)" = 2 ] && report'

for what in path verdict report; do
  new_case
  export STUB_VERDICT="FAIL (incomplete input)"
  run_publish JP-GO
  name_it "$what"
  run_publish JP-GO
  check "a review with another $what than the named one is not set aside" \
    eval '[ $rc -ne 0 ] && [ "$(codex_calls)" = 1 ] && [ -f "$(verdict_file)" ] && ! ls "$case_dir"/reviews/pubtest/*.incomplete.* 2>/dev/null && ! pushed'
done

# The changes give back each live file exactly.
new_case
check "the live changes give back the live file, for each kind of file end" python3 - "$root/scripts/release-rules.py" "$work" <<'PY'
import importlib.util, os, subprocess, sys, tempfile
spec = importlib.util.spec_from_file_location("rules", sys.argv[1])
rules = importlib.util.module_from_spec(spec); spec.loader.exec_module(rules)
long = "".join("line %d\n" % i for i in range(200))
cases = [(long, long.replace("line 50\n", "line fifty\nmore\n")), (long + "end", long + "end\n"), (long + "end\n", long + "end"),
         (long + "a\r\nb\x0cc\u2028d\n", long + "a\nb\x0cc\u2028e\n"), (long, "new first\n" + long), (long + "\n\n", long)]
for old, new in cases:
    d = tempfile.mkdtemp(dir=sys.argv[2])
    os.makedirs(d + "/live/models"); os.makedirs(d + "/new/e")
    open(d + "/live/models/a.ts", "wb").write(old.encode()); open(d + "/new/e/a.ts", "wb").write(new.encode())
    lines = rules.live_blocks("K", d + "/live", d + "/new", ["e/a.ts"]).split("\n")
    assert lines[0] == "=== K LIVE DIFF: models/a.ts -> e/a.ts ===", lines[0]
    diff = lines[1:lines.index("=== K END LIVE DIFF ===")]
    # Undo the changes on the new file, as a reader does.
    source, out, at = new.split("\n"), [], 0
    for line in diff:
        if line.startswith("@@"):
            first = line.split("+")[1].split(" ")[0].split(",")
            start = int(first[0]) - (0 if first[1:] == ["0"] else 1)
            out += source[at:start]; at = start
        elif line[0] == "-": out.append(line[1:])
        else:
            assert source[at] == line[1:]; at += 1
            if line[0] == " ": out.append(line[1:])
    assert "\n".join(out + source[at:]) == old, (old[-20:], new[-20:])
PY

new_case
run_publish no
check "an answer other than JP-GO aborts without a push" eval '[ $rc -ne 0 ] && has "aborted." && ! pushed'

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
