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

apps=()
while IFS= read -r a; do [ -n "$a" ] && apps+=("$a"); done \
  < <(deno run -q --allow-read scripts/content-hash.ts "$manifest" --apps)

binary_ext='\.(woff2?|ttf|otf|eot|png|jpe?g|gif|webp|avif|ico|wasm|pdf|zip|gz)$'
is_binary() { # same rule as content-hash.ts: binary extension or a NUL byte
  printf '%s' "$1" | grep -q -i -E "$binary_ext" && return 0
  ! LC_ALL=C tr -d '\000' < "$1" | cmp -s - "$1"
}
in_dist() {
  local a
  for a in ${apps[@]+"${apps[@]}"}; do
    case "$1" in "$a"/dist/*) return 0 ;; esac
  done
  return 1
}

out="$(mktemp)"; trap 'rm -f "$out"' EXIT
bad=0
while IFS= read -r f; do
  [ -f "$f" ] || continue
  if is_binary "$f"; then
    if ! in_dist "$f"; then
      echo "binary outside an app's dist/ has no provenance check: $f" >&2
      bad=1
    fi
    continue
  fi
  printf '%s\n' "$f" >> "$out"
done < <({ git ls-files -- "$name"; git ls-files --others --exclude-standard -- "$name"; })

deno run -q --allow-read scripts/content-hash.ts "$manifest" --list-text >> "$out"
[ "$bad" -eq 0 ] || exit 1
sort -u "$out"
