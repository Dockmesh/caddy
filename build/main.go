// Command caddy is Caddy with the DNS provider modules Dockmesh supports.
// It is the same program xcaddy generates; keeping it as a module lets
// go.sum pin every dependency and Dependabot update them.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "github.com/caddy-dns/cloudflare"
	_ "github.com/caddy-dns/duckdns"
	_ "github.com/caddy-dns/googleclouddns"
	_ "github.com/caddy-dns/hetzner/v2"
	_ "github.com/caddy-dns/ovh"
	_ "github.com/caddy-dns/route53"
)

func main() {
	caddycmd.Main()
}
