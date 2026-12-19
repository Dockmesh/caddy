#!/usr/bin/env bash
# Pipeline tests for a Caddy image. Nothing is published unless this passes.
#
#   test/run.sh --image REF [--expect-version 2.11.9] [--expect-go go1.27.5] [--official]
#
# --official tests the upstream caddy image: no DNS modules, so only the
# config, HTTP-01 and TLS-ALPN-01 checks run.
set -euo pipefail

image=""
expect_version=""
expect_go=""
official=0
while [ $# -gt 0 ]; do
	case "$1" in
	--image) image="$2"; shift 2 ;;
	--expect-version) expect_version="$2"; shift 2 ;;
	--expect-go) expect_go="$2"; shift 2 ;;
	--official) official=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
[ -n "$image" ] || { echo "--image is required" >&2; exit 2; }

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
project="caddytest$$"
modules=(cloudflare duckdns googleclouddns hetzner ovh route53)

compose() {
	CADDY_IMAGE="$image" CERTS_DIR="$work/certs" CADDYFILE="$work/Caddyfile" \
		COMPOSE_PROJECT_NAME="$project" docker compose -f "$here/compose.yaml" "$@"
}

cleanup() {
	status=$?
	if [ "$status" -ne 0 ]; then
		echo "--- service logs ---"
		compose logs --no-color 2>/dev/null | tail -n 200 || true
	fi
	compose --profile client down -v --remove-orphans >/dev/null 2>&1 || true
	rm -rf "$work"
	exit "$status"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

caddy_offline() {
	docker run --rm --network none --entrypoint caddy "$@"
}

docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null || fail "image $image not found"

if [ -n "$expect_version" ]; then
	got="$(caddy_offline "$image" version | awk '{print $1}')"
	[ "$got" = "v$expect_version" ] || fail "caddy version is $got, want v$expect_version"
	pass "caddy version $got"
fi

if [ -n "$expect_go" ]; then
	got="$(caddy_offline "$image" build-info | awk '$1 == "go" {print $2}')"
	[ "$got" = "$expect_go" ] || fail "built with $got, want $expect_go"
	pass "built with $got"
fi

if [ "$official" -eq 0 ]; then
	listed="$(caddy_offline "$image" list-modules)"
	for m in "${modules[@]}"; do
		grep -qx "dns.providers.$m" <<<"$listed" || fail "module dns.providers.$m missing"
	done
	pass "all ${#modules[@]} DNS modules present"

	# Dockmesh's OVH module signs in with a service account; the community
	# module registered under the same ID can't. Caddy prints no package
	# for modules of the main module, which build/ovh is part of.
	caddy_offline "$image" list-modules --packages | grep -qx 'dns\.providers\.ovh' ||
		fail "dns.providers.ovh is not the Dockmesh module"
	pass "dns.providers.ovh is the Dockmesh module with OAuth2"

	caddy_offline -v "$here/modules.Caddyfile:/etc/caddy/Caddyfile:ro" "$image" \
		validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>"$work/validate.log" ||
		{ cat "$work/validate.log" >&2; fail "config with every DNS module does not load"; }
	pass "config with every DNS module loads"
fi

caddy_offline -v "$here/acme.Caddyfile:/etc/caddy/Caddyfile:ro" "$image" \
	validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>"$work/validate.log" ||
	{ cat "$work/validate.log" >&2; fail "ACME test config does not load"; }
pass "ACME config loads"

mkdir -p "$work/certs"
chmod 755 "$work" "$work/certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj "/CN=pipeline test CA" -keyout "$work/ca.key" -out "$work/certs/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-subj "/CN=pebble" -keyout "$work/certs/server.key" -out "$work/server.csr" 2>/dev/null
openssl x509 -req -in "$work/server.csr" -CA "$work/certs/ca.pem" -CAkey "$work/ca.key" \
	-CAcreateserial -days 2 -out "$work/certs/server.pem" \
	-extfile <(printf 'subjectAltName=DNS:pebble,DNS:www.duckdns.org\nextendedKeyUsage=serverAuth\n') 2>/dev/null
chmod 644 "$work/certs/"*

cp "$here/acme.Caddyfile" "$work/Caddyfile"
sites=(http01.example.com tlsalpn01.example.com)
if [ "$official" -eq 0 ]; then
	printf '\n' >>"$work/Caddyfile"
	cat "$here/dns.Caddyfile" >>"$work/Caddyfile"
	sites+=(dns01.duckdns.org)
fi
chmod 644 "$work/Caddyfile"

compose pull -q 2>/dev/null || true
compose up -d --quiet-pull

client() {
	compose run --rm -T --no-deps client "$@"
}

# Pebble makes a new root on every start.
root=""
for _ in $(seq 1 30); do
	root="$(client -sf --cacert /certs/ca.pem https://pebble:15000/roots/0 2>/dev/null)" && break
	sleep 1
done
[ -n "$root" ] || fail "Pebble did not come up"
printf '%s\n' "$root" >"$work/certs/pebble-root.pem"
chmod 644 "$work/certs/pebble-root.pem"

declare -A want=(
	[http01.example.com]="http-01 ok"
	[tlsalpn01.example.com]="tls-alpn-01 ok"
	[dns01.duckdns.org]="dns-01 ok"
)
for site in "${sites[@]}"; do
	body=""
	for _ in $(seq 1 60); do
		body="$(client -sf --max-time 5 --cacert /certs/pebble-root.pem \
			--resolve "$site:443:10.231.0.10" "https://$site/" 2>/dev/null)" && break
		body=""
		sleep 2
	done
	[ "$body" = "${want[$site]}" ] || fail "$site: no certificate from Pebble (got '$body')"
	pass "$site served with a certificate issued by Pebble"
done

logs="$(compose logs --no-color caddy)"
for site in "${sites[@]}"; do
	case "$site" in
	http01.*) challenge="http-01" ;;
	tlsalpn01.*) challenge="tls-alpn-01" ;;
	dns01.*) challenge="dns-01" ;;
	esac
	grep -F "\"identifier\":\"$site\"" <<<"$logs" | grep -qF "\"challenge_type\":\"$challenge\"" ||
		fail "$site: no $challenge challenge in the Caddy log"
	pass "$site solved $challenge"
done

if [ "$official" -eq 0 ]; then
	compose logs --no-color fakedns | grep -q "set TXT _acme-challenge.dns01.duckdns.org." ||
		fail "the DuckDNS module never set the TXT record"
	pass "DuckDNS module set the TXT record through the provider API"
fi

echo "all pipeline tests passed for $image"
