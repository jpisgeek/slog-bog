#!/usr/bin/env bash
# Shared CI and release checks. Run with no arguments for the full suite.
set -euo pipefail
cd "$(dirname "$0")/.."
# Every check gets a temp folder without symlinks in its path. On macOS the
# default TMPDIR is under /var, a symlink, and an extension can refuse symlinked
# paths on purpose. Resolve it here; do not loosen such a rule in an extension.
# The trailing "x" keeps any newline at the end of the resolved path; a
# symlink can point to such a name, so the resolved path is checked too.
TMPDIR="$(CDPATH= cd -P -- "${TMPDIR:-/tmp}" && pwd -P && echo x)" ||
  { echo "cannot resolve TMPDIR" >&2; exit 1; }
TMPDIR=${TMPDIR%x}
TMPDIR=${TMPDIR%$'\n'}
case "$TMPDIR" in
  *[[:cntrl:]]*) echo "TMPDIR resolves to a path with a control character" >&2; exit 1 ;;
esac
[ -d "$TMPDIR" ] && [ -r "$TMPDIR" ] && [ -w "$TMPDIR" ] && [ -x "$TMPDIR" ] ||
  { echo "TMPDIR is not a readable, writable folder: $TMPDIR" >&2; exit 1; }
export TMPDIR
checks=(scanner identifiers apps fmt tests schema evidence publish coverage readmes verdicts)
usage() {
  echo "usage: $0 [all|${checks[*]}] [--pending extension [--kept]]" >&2
  exit 2
}
selected=${1-all}
pending=""; kept=""
if [ "$#" -gt 1 ]; then
  { [ "$#" = 3 ] || { [ "$#" = 4 ] && [ "$4" = --kept ]; }; } && [ "$2" = --pending ] && [[ $3 =~ ^[a-zA-Z0-9_-]+$ ]] &&
    [ -f "$3/manifest.yaml" ] || usage
  pending=$3; kept=${4-}
fi
lock=(--lock=deno.lock --frozen)
[ -s deno.lock ] || { echo "missing deno.lock" >&2; exit 1; }

# Keep each app extension in its own Deno invocation. Multiple paths can
# cause Deno to drop --ignore. Never hide a failed inventory in a pipeline.
discover() {
  plain=(); app_dirs=(); ignores=()
  for m in */manifest.yaml; do
    d=${m%manifest.yaml}
    paths="$(deno run "${lock[@]}" -q --allow-read scripts/content-hash.ts "$m" --apps)"
    if [ -n "$paths" ]; then
      app_dirs+=("$d")
      ignores+=("--ignore=${paths//$'\n'/,}")
    else
      plain+=("$d")
    fi
  done
}

identifiers() {
  discover
  files=()
  for d in ${app_dirs[@]+"${app_dirs[@]}"}; do
    inv="$(scripts/app-inventory.sh "${d%/}")"
    [ -n "$inv" ] || { echo "empty inventory: $d" >&2; exit 1; }
    while IFS= read -r f; do files+=("$f"); done <<< "$inv"
  done
  scripts/scan-identifiers.sh ${plain[@]+"${plain[@]}"} ${files[@]+"${files[@]}"} \
    templates/ README.md CONTRIBUTING.md SECURITY.md
}

deno_check() {
  discover
  if [ "$1" = fmt ]; then
    args=(fmt --check)
    deno "${args[@]}" ${plain[@]+"${plain[@]}"} scripts/
  else
    args=(test "${lock[@]}" --allow-read --allow-write --allow-env --allow-net --allow-run)
    dirs=()
    for d in */; do
      case " ${app_dirs[*]-} " in *" $d "*) continue ;; esac
      if compgen -G "${d}*_test.ts" >/dev/null; then dirs+=("$d"); fi
    done
    if [ "${#dirs[@]}" -gt 0 ]; then deno "${args[@]}" "${dirs[@]}"; fi
  fi
  for i in "${!app_dirs[@]}"; do
    deno "${args[@]}" "${ignores[i]}" "${app_dirs[i]}"
  done
}

schema() (
  map="$(mktemp)"
  trap 'rm -f "$map"' EXIT
  printf '{"imports":{"npm:zod@4":"npm:zod@4.4.3"}}\n' > "$map"
  deno test "${lock[@]}" --import-map "$map" documentation-evidence/ inventory-coverage/
  deno test "${lock[@]}" --unsafe-proto documentation-evidence/ inventory-coverage/
)

verdicts() {
  if [ -n "$pending" ]; then
    scripts/check-review-verdicts.sh --pending "$pending" ${kept:+"$kept"}
  else
    scripts/check-review-verdicts.sh
  fi
}

run_check() {
  echo "== public check: $1 =="
  case "$1" in
    scanner) scripts/test-scan.sh ;;
    identifiers) identifiers ;;
    apps) discover ;;
    fmt|tests) deno_check "$1" ;;
    schema) schema ;;
    evidence)
      deno cache "${lock[@]}" scripts/content-hash.ts
      python3 -B -m unittest discover -s tests -p verdict_line_test.py
      python3 -B -m unittest discover -s tests -p committed_reviews_test.py ;;
    publish)
      scripts/public-checks_test.sh
      scripts/publish_test.sh ;;
    coverage)
      for d in */; do
        [ -f "${d}manifest.yaml" ] || continue
        compgen -G "${d}*_test.ts" >/dev/null || { echo "no tests in $d" >&2; exit 1; }
      done ;;
    readmes) deno run "${lock[@]}" --allow-read --allow-write --allow-run --allow-env scripts/gen-readme.ts --check ;;
    verdicts) verdicts ;;
    *) usage ;;
  esac
}

if [ "$selected" = all ]; then
  # All checks at the same time, each in its own process and with its own log. Every
  # check runs to its end, so one run shows every failure. The helper's modules come first:
  # some checks read them from the cache only.
  deno cache -q "${lock[@]}" scripts/content-hash.ts
  logs="$(mktemp -d)"
  trap 'rm -rf "$logs"' EXIT
  pids=()
  for check in "${checks[@]}"; do
    scripts/public-checks.sh "$check" ${pending:+--pending "$pending"} ${kept:+"$kept"} > "$logs/$check" 2>&1 & pids+=($!)
  done
  failed=()
  for i in "${!checks[@]}"; do
    rc=0; wait "${pids[$i]}" || rc=$?
    cat "$logs/${checks[$i]}"
    [ "$rc" = 0 ] || failed+=("${checks[$i]}")
  done
  for check in ${failed[@]+"${failed[@]}"}; do echo "FAILED $check"; done
  [ "${#failed[@]}" = 0 ]
else
  run_check "$selected"
fi
