// Package duckdns registers the DuckDNS provider of libdns as the Caddy
// module dns.providers.duckdns. The Caddyfile syntax matches the
// community module, which carries no license and so can't be shipped.
package duckdns

import (
	"errors"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/duckdns"
)

// Provider wraps the libdns DuckDNS provider.
type Provider struct{ *duckdns.Provider }

func init() {
	caddy.RegisterModule(Provider{})
}

func (Provider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "dns.providers.duckdns",
		New: func() caddy.Module { return &Provider{new(duckdns.Provider)} },
	}
}

// Provision resolves placeholders such as {env.DUCKDNS_TOKEN} or
// {file./run/secrets/duckdns}.
func (p *Provider) Provision(caddy.Context) error {
	repl := caddy.NewReplacer()
	p.Provider.APIToken = repl.ReplaceAll(p.Provider.APIToken, "")
	p.Provider.OverrideDomain = repl.ReplaceAll(p.Provider.OverrideDomain, "")
	p.Provider.Resolver = repl.ReplaceAll(p.Provider.Resolver, "")
	if p.Provider.APIToken == "" {
		return errors.New("duckdns: api_token is required")
	}
	return nil
}

// UnmarshalCaddyfile sets up the provider from Caddyfile tokens:
//
//	duckdns [<api_token>] {
//	    api_token <api_token>
//	    override_domain <duckdns_domain>
//	    resolver <host:port>
//	}
func (p *Provider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		p.Provider.APIToken = d.Val()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		var target *string
		switch d.Val() {
		case "api_token":
			target = &p.Provider.APIToken
		case "override_domain":
			target = &p.Provider.OverrideDomain
		case "resolver":
			target = &p.Provider.Resolver
		default:
			return d.Errf("unrecognized subdirective '%s'", d.Val())
		}
		if *target != "" {
			return d.Errf("%s already set", d.Val())
		}
		if !d.NextArg() {
			return d.ArgErr()
		}
		*target = d.Val()
		if d.NextArg() {
			return d.ArgErr()
		}
	}
	if p.Provider.APIToken == "" {
		return d.Err("missing API token")
	}
	return nil
}

var (
	_ caddyfile.Unmarshaler = (*Provider)(nil)
	_ caddy.Provisioner     = (*Provider)(nil)
)
