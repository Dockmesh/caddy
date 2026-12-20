package ovh

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/libdns"
)

func TestUnmarshalCaddyfile(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    [6]string
		wantErr bool
	}{
		{
			"service account",
			"ovh {\n endpoint ovh-eu\n client_id id\n client_secret {file./run/secrets/ovh}\n}",
			[6]string{"ovh-eu", "id", "{file./run/secrets/ovh}"},
			false,
		},
		{
			"application key",
			"ovh {\n endpoint ovh-ca\n application_key ak\n application_secret as\n consumer_key ck\n}",
			[6]string{"ovh-ca", "", "", "ak", "as", "ck"},
			false,
		},
		{"argument", "ovh abc", [6]string{}, true},
		{"unknown option", "ovh {\n zone example.com\n}", [6]string{}, true},
		{"option twice", "ovh {\n client_id a\n client_id b\n}", [6]string{}, true},
		{"option without value", "ovh {\n client_id\n}", [6]string{}, true},
		{"two values", "ovh {\n client_id a b\n}", [6]string{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := new(Provider)
			err := p.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %t", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			got := [6]string{p.Endpoint, p.ClientID, p.ClientSecret, p.ApplicationKey, p.ApplicationSecret, p.ConsumerKey}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProvision(t *testing.T) {
	t.Setenv("OVH_TEST_SECRET", "service-account-secret")
	tests := []struct {
		name    string
		p       func() *Provider
		wantErr string
	}{
		{"service account", func() *Provider {
			return &Provider{Endpoint: "ovh-eu", ClientID: "id", ClientSecret: "{env.OVH_TEST_SECRET}"}
		}, ""},
		{"application key", func() *Provider {
			return &Provider{Endpoint: "ovh-us", ApplicationKey: "ak", ApplicationSecret: "as", ConsumerKey: "ck"}
		}, ""},
		{"no endpoint", func() *Provider { return &Provider{ClientID: "id", ClientSecret: "s"} }, "endpoint is required"},
		{"endpoint URL", func() *Provider {
			return &Provider{Endpoint: "https://evil.example/1.0", ClientID: "id", ClientSecret: "s"}
		}, "unknown endpoint"},
		{"no credentials", func() *Provider { return &Provider{Endpoint: "ovh-eu"} }, "client_id and client_secret"},
		{"secret placeholder empty", func() *Provider {
			return &Provider{Endpoint: "ovh-eu", ClientID: "id", ClientSecret: "{env.OVH_TEST_UNSET}"}
		}, "both required"},
		{"both methods", func() *Provider {
			return &Provider{Endpoint: "ovh-eu", ClientID: "id", ClientSecret: "s", ApplicationKey: "ak"}
		}, "not both"},
		{"application key incomplete", func() *Provider { return &Provider{Endpoint: "ovh-eu", ApplicationKey: "ak", ApplicationSecret: "as"} }, "all required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.p()
			err := p.Provision(caddy.Context{})
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if p.client == nil {
					t.Fatal("no client after provisioning")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
	p := Provider{Endpoint: "ovh-eu", ClientID: "id", ClientSecret: "{env.OVH_TEST_SECRET}"}
	if err := p.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if p.ClientSecret != "service-account-secret" {
		t.Fatalf("client_secret = %q, want the value from the environment", p.ClientSecret)
	}

	// Only secret fields read files or the environment.
	p2 := Provider{Endpoint: "ovh-eu", ClientID: "{env.OVH_TEST_SECRET}", ClientSecret: "s"}
	if err := p2.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if p2.ClientID != "{env.OVH_TEST_SECRET}" {
		t.Fatalf("client_id = %q, want the placeholder left as is", p2.ClientID)
	}
	if p2.http.Timeout != requestTimeout {
		t.Fatalf("timeout = %v", p2.http.Timeout)
	}
}

func TestTXTQuoting(t *testing.T) {
	for _, s := range []string{"", "abc-_DEF123", `with "quotes" and \`, strings.Repeat("x", 300), "tab\there"} {
		if got := unquoteTXT(quoteTXT(s)); got != s {
			t.Errorf("round trip of %q gave %q", s, got)
		}
	}
	if got := quoteTXT("abc"); got != `"abc"` {
		t.Errorf("quoteTXT(abc) = %s", got)
	}
	if got := unquoteTXT("plain"); got != "plain" {
		t.Errorf("unquoted content changed to %q", got)
	}
}

// fakeOVH is the OAuth2 token endpoint and the DNS zone API of OVHcloud.
type fakeOVH struct {
	mu        sync.Mutex
	records   map[int64]record
	next      int64
	refreshes int
	tokens    int
	authFail  bool
}

func (f *fakeOVH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/oauth2/token" {
		_ = r.ParseForm()
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		if f.authFail || id != "sa-id" || secret != "sa-secret" || r.PostForm.Get("grant_type") != "client_credentials" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"bad client sa-secret"}`)
			return
		}
		f.tokens++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		http.Error(w, `{"message":"not authenticated"}`, http.StatusUnauthorized)
		return
	}
	const base = "/1.0/domain/zone/example.com"
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && path == base+"/record":
		var rec record
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.next++
		rec.ID = f.next
		f.records[rec.ID] = rec
		_ = json.NewEncoder(w).Encode(rec)
	case r.Method == http.MethodPost && path == base+"/refresh":
		f.refreshes++
		_, _ = io.WriteString(w, "null")
	case r.Method == http.MethodGet && path == base+"/record":
		ids := []int64{}
		for id, rec := range f.records {
			if rec.SubDomain == r.URL.Query().Get("subDomain") && rec.FieldType == r.URL.Query().Get("fieldType") {
				ids = append(ids, id)
			}
		}
		_ = json.NewEncoder(w).Encode(ids)
	case strings.HasPrefix(path, base+"/record/"):
		var id int64
		if err := json.Unmarshal([]byte(strings.TrimPrefix(path, base+"/record/")), &id); err != nil {
			http.NotFound(w, r)
			return
		}
		rec, ok := f.records[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodDelete {
			delete(f.records, id)
			_, _ = io.WriteString(w, "null")
			return
		}
		_ = json.NewEncoder(w).Encode(rec)
	default:
		http.NotFound(w, r)
	}
}

// redirect sends every request to the fake server, so the module talks to
// it through the real OVHcloud endpoint and token URL.
type redirect struct{ to *url.URL }

func (rt redirect) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rt.to.Scheme, rt.to.Host
	return http.DefaultTransport.RoundTrip(r)
}

func withFake(t *testing.T) (*fakeOVH, *url.URL) {
	t.Helper()
	f := &fakeOVH{records: map[int64]record{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return f, u
}

// provisioned is a service account provider whose token and API requests
// all go to the fake.
func provisioned(t *testing.T, fake *url.URL, secret string) *Provider {
	t.Helper()
	p := &Provider{Endpoint: "ovh-eu", ClientID: "sa-id", ClientSecret: secret}
	if err := p.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	p.http.Transport = redirect{fake}
	return p
}

func TestServiceAccountAppendAndDelete(t *testing.T) {
	f, u := withFake(t)
	p := provisioned(t, u, "sa-secret")
	ctx := context.Background()
	txt := libdns.TXT{Name: "_acme-challenge.www", TTL: 2 * time.Minute, Text: "tOkEn-value_123"}

	added, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{txt})
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0].RR().Data != txt.Text {
		t.Fatalf("added = %+v", added)
	}
	if rec := f.records[1]; rec.Target != `"tOkEn-value_123"` || rec.SubDomain != "_acme-challenge.www" || rec.TTL != 120 {
		t.Fatalf("stored record = %+v", rec)
	}
	other := libdns.TXT{Name: "_acme-challenge.www", Text: "other"}
	if _, err := p.AppendRecords(ctx, "example.com", []libdns.Record{other}); err != nil {
		t.Fatal(err)
	}

	deleted, err := p.DeleteRecords(ctx, "example.com", []libdns.Record{txt})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 || deleted[0].RR().Data != txt.Text {
		t.Fatalf("deleted = %+v", deleted)
	}
	if len(f.records) != 1 || unquoteTXT(f.records[2].Target) != "other" {
		t.Fatalf("records left = %+v, want only the other value", f.records)
	}
	if f.refreshes != 3 {
		t.Fatalf("zone refreshed %d times, want 3", f.refreshes)
	}
	if f.tokens != 1 {
		t.Fatalf("token fetched %d times, want 1", f.tokens)
	}
}

func TestErrorsHideTheSecret(t *testing.T) {
	f, u := withFake(t)
	f.authFail = true
	p := provisioned(t, u, "sa-secret")
	_, err := p.AppendRecords(context.Background(), "example.com", []libdns.Record{libdns.TXT{Name: "x", Text: "y"}})
	if err == nil {
		t.Fatal("a refused token was accepted")
	}
	if strings.Contains(err.Error(), "sa-secret") {
		t.Fatalf("error shows the secret: %v", err)
	}
	if !strings.Contains(err.Error(), "REDACTED") {
		t.Fatalf("error = %v, want the secret replaced", err)
	}
}
