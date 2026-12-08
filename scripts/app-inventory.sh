#!/usr/bin/env bash
# app-inventory.sh — every public TEXT file of an extension that ships an app.
#
# For an app, the public surface is larger than the published payload: the
# sources, tests and fixtures are in this public repo too. Gate 5 (and CI)
# scans this explicit list, so nothing is skipped the way a directory walk
# skips *_test.ts and fixtures.
#
# Usage: scripts/app-inventory.sh <name>
#
# Prints, sorted and unique:
#   - every file under <name>/ that git tracks, or that is new and not ignored
#     (node_modules/ and .swamp-platform/ are ignored);
#   - every text file of the published payload (content-hash.ts --list-text).
# Binary files are left out. A binary in the source tree outside an app's
# dist/ fails (exit 1): only dist/ binaries get a provenance check
# (app-binaries.ts), so any other binary would be unchecked.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
cd "$root"
if ! command -v deno >/dev/null 2>&1; then
  if [ -x "$HOME/.swamp/deno/deno" ]; then PATH="$HOME/.swamp/deno:$PATH"; export PATH
  else echo "deno not found (install deno or swamp)" >&2; exit 1; fi
fi

name="${1:-}"
[ -n "$name" ] && [ -f "$name/manifest.yaml" ] || { echo "usage: $0 <name>" >&2; exit 2; }
manifest="$name/manifest.yaml"

# Every producer's output is captured first and its status checked: a failed
# list must stop the gate, not turn into a shorter list.
apps_out="$(deno run -q --allow-read scripts/content-hash.ts "$manifest" --apps)" ||
  { echo "app-inventory: cannot resolve apps for $name" >&2; exit 1; }
apps=()
while IFS= read -r a; do [ -n "$a" ] && apps+=("$a"); done <<< "$apps_out"

in_dist() {
  local a
  for a in ${apps[@]+"${apps[@]}"}; do
    case "$1" in "$a"/dist/*) return 0 ;; esac
  done
  return 1
}

# The public source: what git tracks, or what is new and not ignored, under
# the extension folder and every app folder (with paths.base "typedDir" an app
# lives outside <name>/). NUL-separated, so no path is quoted or lost.
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
git ls-files -z -- "$name" ${apps[@]+"${apps[@]}"} > "$tmp/tracked" ||
  { echo "app-inventory: git ls-files failed" >&2; exit 1; }
git ls-files -z --others --exclude-standard -- "$name" ${apps[@]+"${apps[@]}"} > "$tmp/new" ||
  { echo "app-inventory: git ls-files failed" >&2; exit 1; }
classes="$(cat "$tmp/tracked" "$tmp/new" | deno run -q --allow-read scripts/classify.ts)" ||
  { echo "app-inventory: classify failed" >&2; exit 1; }
text_out="$(deno run -q --allow-read --allow-run scripts/content-hash.ts "$manifest" --list-text)" ||
  { echo "app-inventory: cannot list the payload for $name" >&2; exit 1; }

bad=0
: > "$tmp/out"
while IFS= read -r line; do
  [ -n "$line" ] || continue
  kind="${line%%$'\t'*}"; f="${line#*$'\t'}"
  if [ "$kind" = B ]; then
    if ! in_dist "$f"; then
      echo "binary outside an app's dist/ has no provenance check: $f" >&2
      bad=1
    fi
    continue
  fi
  printf '%s\n' "$f" >> "$tmp/out"
done <<< "$classes"
printf '%s\n' "$text_out" >> "$tmp/out"
[ "$bad" -eq 0 ] || exit 1
grep -v '^$' "$tmp/out" | sort -u
