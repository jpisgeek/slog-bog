#!/usr/bin/env bash
# Shared CI and release checks. Run with no arguments for the full suite.
set -euo pipefail
cd "$(dirname "$0")/.."
checks=(scanner identifiers apps fmt tests schema evidence publish coverage readmes verdicts)
usage() {
  echo "usage: $0 [all|${checks[*]}] [--pending extension]" >&2
  exit 2
}
selected=${1-all}
pending=""
if [ "$#" -gt 1 ]; then
  [ "$#" = 3 ] && [ "$2" = --pending ] && [[ $3 =~ ^[a-zA-Z0-9_-]+$ ]] &&
    [ -f "$3/manifest.yaml" ] || usage
  pending=$3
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
    hash="$(deno run "${lock[@]}" --allow-read --allow-run=deno scripts/content-hash.ts "$pending/manifest.yaml")"
    [[ $hash =~ ^[0-9a-f]{64}$ ]] || exit 1
    record="reviews/$pending/$hash.md"
    if [ ! -e "$record" ] && [ ! -L "$record" ]; then
      echo "Awaiting first review of $pending at $hash"
      # A disk glob alone would silently omit a deleted extension.
      git diff --quiet HEAD -- ':(top,glob)*/manifest.yaml' ":(exclude)$pending/manifest.yaml" ||
        { echo "another manifest differs from HEAD" >&2; exit 1; }
      others=()
      for m in */manifest.yaml; do
        if [ "$m" != "$pending/manifest.yaml" ]; then others+=("$m"); fi
      done
      if [ "${#others[@]}" -gt 0 ]; then scripts/check-review-verdicts.sh "${others[@]}"; fi
      return
    fi
    # The committed checker validates multipart records against their paths.
    # Also bind a single review's header to the candidate hash.
    if ! grep -q '^review-parts:' "$record"; then
      [ "$(grep '^content-hash:' "$record")" = "content-hash: $hash" ] ||
        { echo "wrong content hash in $record" >&2; exit 1; }
    fi
    [ "$(grep '^verdict:' "$record")" = "verdict: PASS" ] ||
      { echo "review did not PASS: $record" >&2; exit 1; }
  fi
  scripts/check-review-verdicts.sh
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
  for check in "${checks[@]}"; do run_check "$check"; done
else
  run_check "$selected"
fi
