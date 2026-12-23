#!/usr/bin/env bash
# Decides what a govulncheck report of the canary means for the daily run.
#
#   vulncheck.sh <govulncheck -format json output> <true|false: a new build follows>
#
# Prints true when vulnerable code in the binary has a fixed release, else
# false. Fails when such a fix exists but no new build follows: only a module
# update can bring it then, and the message names the smallest one.
set -euo pipefail

report="$1"
build="$2"
[[ "$build" = true || "$build" = false ]] || { echo "usage: $0 <report> <true|false>" >&2; exit 2; }
jq -es 'any(.[]; .config)' "$report" > /dev/null ||
  { echo "::error::$report is not a govulncheck report" >&2; exit 1; }

# Reachable means a finding names a function. This is decided per advisory:
# govulncheck may credit a package to the parent of its module (otel instead
# of otel/sdk/log), and only the module's own finding carries the fix.
reachable='[.[].finding | select(.)] | group_by(.osv)[] | select(any(.[]; .trace[0].function))'
fixable="$(jq -rs "$reachable"' | .[] | select((.fixed_version // "") != "") |
  "\(.trace[0].module) \(.fixed_version) \(.trace[0].version) \(.osv)"' "$report" | sort -u)"
unfixed="$(jq -rs "$reachable"' | select(all(.[]; (.fixed_version // "") == "")) | .[0].osv' "$report" | paste -sd ' ')"

if [ -n "$unfixed" ]; then
  echo "::warning::known vulnerabilities without a fixed version: $unfixed" >&2
fi
if [ -z "$fixable" ]; then
  echo false
  exit 0
fi

while read -r module fixed version osv; do
  echo "$osv $module@$version, fixed in $fixed" >&2
done <<< "$fixable"
if [ "$build" = false ]; then
  # Minimum versions, not go get: that takes them as exact and fails when one
  # fixed module needs a newer release of another.
  updates="$(sort -k1,1 -k2,2Vr <<< "$fixable" | awk '$1 != "stdlib" && !seen[$1]++ {printf " -require=%s@%s", $1, $2}')"
  echo "::error::the canary image has vulnerabilities with fixed releases and no newer Caddy or Go patch exists; build/go.mod needs a module update${updates:+: go mod edit$updates && go mod tidy}" >&2
  exit 1
fi
echo true
