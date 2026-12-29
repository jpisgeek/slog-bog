#!/usr/bin/env bash
# Exercise the pending exception separately from the publisher's stub suite.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/scripts" "$tmp/new"
cp scripts/public-checks.sh "$tmp/scripts/"
cp deno.lock "$tmp/"
cd "$tmp"
cat > scripts/check-review-verdicts.sh <<'STUB'
#!/usr/bin/env bash
printf "%s" "$*" > checked
printf "%s" "$TMPDIR" > tmpdir
exit "${CHECK_RC:-0}"
STUB
chmod +x scripts/check-review-verdicts.sh
touch new/manifest.yaml
pending() { scripts/public-checks.sh verdicts --pending new; }
pending
[ "$(cat checked)" = "--pending new" ]
if CHECK_RC=1 pending; then echo "ignored checker failure" >&2; exit 1; fi
scripts/public-checks.sh verdicts
[ ! -s checked ]
scripts/public-checks.sh verdicts --pending new --kept
[ "$(cat checked)" = "--pending new --kept" ]
for wrong in "--pending new --other" "--kept" "--pending new --kept more"; do
  if scripts/public-checks.sh verdicts $wrong 2>/dev/null; then echo "accepted $wrong" >&2; exit 1; fi
done
# "all" runs every check to its end, names each failure, and fails if one failed.
mkdir -p "$tmp/bin" "$tmp/tests"
for tool in deno python3; do printf '#!/usr/bin/env bash\nexit 0\n' > "$tmp/bin/$tool"; done
for script in test-scan.sh scan-identifiers.sh public-checks_test.sh publish_test.sh; do
  printf '#!/usr/bin/env bash\necho "ran %s"\ncase " ${BREAK:-} " in *" %s "*) exit 1 ;; esac\n' "$script" "$script" > "scripts/$script"
done
chmod +x "$tmp"/bin/* scripts/*.sh
touch new/new_test.ts
all() { PATH="$tmp/bin:$PATH" scripts/public-checks.sh all --pending new; }
out="$(all)"
for c in scanner identifiers apps fmt tests schema evidence publish coverage readmes verdicts; do
  grep -qx "== public check: $c ==" <<< "$out" || { echo "all left out $c" >&2; exit 1; }
done
if grep -q '^FAILED' <<< "$out"; then echo "all named a failure" >&2; exit 1; fi
if out="$(BREAK="test-scan.sh publish_test.sh" all)"; then echo "all ignored a failure" >&2; exit 1; fi
[ "$(grep '^FAILED' <<< "$out" | paste -sd, -)" = "FAILED scanner,FAILED publish" ]
grep -qx "== public check: verdicts ==" <<< "$out"
# A symlinked TMPDIR reaches every check as its resolved path.
mkdir -p "$tmp/real-tmp"
ln -s "$tmp/real-tmp" "$tmp/link-tmp"
TMPDIR="$tmp/link-tmp" scripts/public-checks.sh verdicts
[ "$(cat tmpdir)" = "$(cd "$tmp/real-tmp" && pwd -P)" ] ||
  { echo "TMPDIR not resolved: $(cat tmpdir)" >&2; exit 1; }
# A missing, unreadable or read-only TMPDIR stops the run before any check.
mkdir -p "$tmp/noread-tmp" "$tmp/nowrite-tmp"
chmod 300 "$tmp/noread-tmp"
chmod 500 "$tmp/nowrite-tmp"
# Command substitution drops a trailing newline: "ro<newline>" must not
# become its writable sibling "ro".
mkdir -p "$tmp/ro" "$tmp/ro"$'\n'
chmod 500 "$tmp/ro"$'\n'
ln -s "$tmp/ro"$'\n' "$tmp/ro-link"
for bad in missing-tmp noread-tmp nowrite-tmp ro$'\n' ro-link; do
  rm -f tmpdir checked
  if TMPDIR="$tmp/$bad" scripts/public-checks.sh verdicts 2>/dev/null; then
    echo "accepted TMPDIR $bad" >&2; exit 1
  fi
  [ ! -e tmpdir ] && [ ! -e checked ] ||
    { echo "a check ran with TMPDIR $bad" >&2; exit 1; }
done
chmod 700 "$tmp/noread-tmp" "$tmp/nowrite-tmp" "$tmp/ro"$'\n'
# "link/.." must follow the physical parent, not the logical one.
mkdir -p "$tmp/phys/sub" "$tmp/logical"
ln -s "$tmp/phys/sub" "$tmp/logical/link"
TMPDIR="$tmp/logical/link/.." scripts/public-checks.sh verdicts
[ "$(cat tmpdir)" = "$(cd -P "$tmp/phys" && pwd -P)" ] ||
  { echo "TMPDIR followed the logical parent: $(cat tmpdir)" >&2; exit 1; }
echo "pending review checks passed"
