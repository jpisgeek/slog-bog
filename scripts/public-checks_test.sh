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
echo "pending review checks passed"
