// Command caddy is Caddy with the DNS provider modules Dockmesh supports.
// It is the program xcaddy would generate; keeping it as a module lets
// go.sum pin every dependency and Dependabot update them.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "github.com/caddy-dns/cloudflare"
	_ "github.com/caddy-dns/googleclouddns"
	_ "github.com/caddy-dns/hetzner/v2"
	_ "github.com/caddy-dns/route53"

	_ "github.com/dockmesh/caddy/build/duckdns"
	_ "github.com/dockmesh/caddy/build/ovh"
)

func main() {
	caddycmd.Main()
}
