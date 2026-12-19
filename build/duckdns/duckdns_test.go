package duckdns

import (
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/duckdns"
)

type fields struct{ token, domain, resolver string }

func TestUnmarshalCaddyfile(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    fields
		wantErr bool
	}{
		{"token as argument", "duckdns abc", fields{token: "abc"}, false},
		{"token in block", "duckdns {\n api_token abc\n}", fields{token: "abc"}, false},
		{
			"all options",
			"duckdns abc {\n override_domain me.duckdns.org\n resolver 9.9.9.9:53\n}",
			fields{"abc", "me.duckdns.org", "9.9.9.9:53"},
			false,
		},
		{"placeholder kept for provisioning", "duckdns {file./run/secrets/duckdns}", fields{token: "{file./run/secrets/duckdns}"}, false},
		{"no token", "duckdns", fields{}, true},
		{"two arguments", "duckdns abc def", fields{}, true},
		{"token twice", "duckdns abc {\n api_token def\n}", fields{}, true},
		{"unknown option", "duckdns abc {\n zone example.com\n}", fields{}, true},
		{"option without value", "duckdns abc {\n resolver\n}", fields{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Provider{new(duckdns.Provider)}
			err := p.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %t", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			got := fields{p.Provider.APIToken, p.Provider.OverrideDomain, p.Provider.Resolver}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestProvisionResolvesPlaceholders(t *testing.T) {
	t.Setenv("DUCKDNS_TEST_TOKEN", "from-env")
	p := &Provider{&duckdns.Provider{APIToken: "{env.DUCKDNS_TEST_TOKEN}"}}
	if err := p.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if p.Provider.APIToken != "from-env" {
		t.Fatalf("token = %q, want from-env", p.Provider.APIToken)
	}

	empty := &Provider{&duckdns.Provider{APIToken: "{env.DUCKDNS_TEST_UNSET}"}}
	if err := empty.Provision(caddy.Context{}); err == nil {
		t.Fatal("a token that resolves to nothing was accepted")
	}
}
