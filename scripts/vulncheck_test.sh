#!/usr/bin/env bash
# testdata/vulnerable.json is a real report: Caddy 2.11.9 with the indirect
# modules at the versions its own go.mod requires.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failed=0

# check <name> <report> <build> <exit code> <stdout> [text in stderr]
check() {
  local rc=0 out
  out="$(./vulncheck.sh "$2" "$3" 2> "$tmp/err")" || rc=$?
  if [ "$rc" = "$4" ] && [ "$out" = "$5" ] && { [ -z "${6:-}" ] || grep -qF -- "$6" "$tmp/err"; }; then
    echo "ok   $1"
  else
    echo "FAIL $1: exit $rc, printed '$out'"
    cat "$tmp/err"
    failed=1
  fi
}

report=testdata/vulnerable.json
jq 'select(.finding == null or .finding.fixed_version == null)' "$report" > "$tmp/unfixed.json"
jq 'if .finding then del(.finding.trace[0].function) else . end' "$report" > "$tmp/unreachable.json"
jq 'select(.config)' "$report" > "$tmp/clean.json"
jq 'if .finding.fixed_version then del(.finding.trace[0].function) else . end' "$report" > "$tmp/parent.json"
: > "$tmp/empty.json"

check "fix exists, nothing to build: red" "$report" false 1 "" "::error::the canary image has vulnerabilities"
check "names the highest fixed release per module" "$report" false 1 "" "-require=golang.org/x/net@v0.64.0"
check "fix exists, new build: security build" "$report" true 0 true "GO-2026-7051"
check "no fixed release: warning" "$tmp/unfixed.json" false 0 false "::warning::known vulnerabilities"
check "code credited to a parent module without a fix: red" "$tmp/parent.json" false 1 "" "-require=go.opentelemetry.io/otel/sdk/log@v1.47.0"
check "code not in the binary: ignored" "$tmp/unreachable.json" false 0 false
check "no findings" "$tmp/clean.json" false 0 false
check "empty report: red" "$tmp/empty.json" false 1 "" "not a govulncheck report"
exit "$failed"
