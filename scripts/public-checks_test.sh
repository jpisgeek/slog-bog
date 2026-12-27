#!/usr/bin/env bash
# Exercise the pending exception separately from the publisher's stub suite.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/scripts" "$tmp/reviews/new" "$tmp/new" "$tmp/other"
cp scripts/public-checks.sh "$tmp/scripts/"
cp deno.lock "$tmp/"
cd "$tmp"
hash="$(printf '%064d' 1)"
echo "console.log('$hash');" > scripts/content-hash.ts
cat > scripts/check-review-verdicts.sh <<'STUB'
#!/usr/bin/env bash
printf "%s" "$*" > checked
exit "${CHECK_RC:-0}"
STUB
chmod +x scripts/check-review-verdicts.sh
touch new/manifest.yaml other/manifest.yaml
git init -q
git add new other
git -c user.name=test -c user.email=test@example.com commit -qm fixture

pending() { scripts/public-checks.sh verdicts --pending new; }
refuses() {
  if pending; then echo "unexpected success: $1" >&2; exit 1; fi
}
pending
[ "$(cat checked)" = other/manifest.yaml ]
CHECK_RC=1 refuses "other extension failed"
mv other/manifest.yaml other/missing
refuses "deleted manifest"
mv other/missing other/manifest.yaml
record="reviews/new/$hash.md"
printf 'content-hash: %s\nverdict: FAIL\n' "$hash" > "$record"
refuses "failed verdict"
printf 'content-hash: wrong\nverdict: PASS\n' > "$record"
refuses "wrong hash"
printf 'content-hash: %s\nverdict: PASS\n' "$hash" > "$record"
pending
[ ! -s checked ]
CHECK_RC=1 refuses "committed checker rejected candidate"
echo "pending review checks passed"
