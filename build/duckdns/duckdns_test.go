package duckdns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/duckdns"
	"github.com/libdns/libdns"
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
	t.Setenv("DUCKDNS_TEST_TOKEN", testToken)
	p := &Provider{&duckdns.Provider{APIToken: "{env.DUCKDNS_TEST_TOKEN}"}}
	if err := p.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if p.Provider.APIToken != testToken {
		t.Fatalf("token = %q, want the one from the environment", p.Provider.APIToken)
	}

	for _, tok := range []string{"{env.DUCKDNS_TEST_UNSET}", "too-short-secret"} {
		bad := &Provider{&duckdns.Provider{APIToken: tok}}
		err := bad.Provision(caddy.Context{})
		if err == nil {
			t.Fatalf("token %q was accepted", tok)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("error shows the token: %v", err)
		}
	}
}

const testToken = "0b9e8d1c-1111-4222-8333-944455556666"

func TestErrorsDoNotShowTheToken(t *testing.T) {
	// libdns checks the token length before any request and puts the
	// token into that error, which makes it a network-free probe.
	short := "s3cr3t-token-of-the-wrong-length"
	p := &Provider{&duckdns.Provider{APIToken: short}}
	rec := []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "x"}}
	for name, call := range map[string]func() error{
		"append": func() error { _, err := p.AppendRecords(context.Background(), "me.duckdns.org.", rec); return err },
		"set":    func() error { _, err := p.SetRecords(context.Background(), "me.duckdns.org.", rec); return err },
		"delete": func() error { _, err := p.DeleteRecords(context.Background(), "me.duckdns.org.", rec); return err },
	} {
		err := call()
		if err == nil {
			t.Fatalf("%s: no error for a bad token", name)
		}
		if strings.Contains(err.Error(), short) {
			t.Fatalf("%s: error shows the token: %v", name, err)
		}
	}

	q := &Provider{&duckdns.Provider{APIToken: "a+b/c"}}
	err := q.redact(errors.New(`Get "https://www.duckdns.org/update?token=a%2Bb%2Fc": refused (a+b/c)`))
	if strings.Contains(err.Error(), "a%2Bb%2Fc") || strings.Contains(err.Error(), "a+b/c") {
		t.Fatalf("token left in %v", err)
	}
	if err := q.redact(fmt.Errorf("a+b/c: %w", context.Canceled)); !errors.Is(err, context.Canceled) {
		t.Fatalf("redacted error lost its cause: %v", err)
	}
}
