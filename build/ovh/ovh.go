// Package ovh registers an OVHcloud DNS provider as the Caddy module
// dns.providers.ovh. Besides the application key method of the community
// module it signs in with an OAuth2 service account (client_id and
// client_secret), which OVHcloud's IAM can limit to one DNS zone.
package ovh

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/libdns"
	"github.com/ovh/go-ovh/ovh"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// tokenURLs are the OAuth2 token endpoints of the API endpoints a service
// account can use.
var tokenURLs = map[string]string{
	"ovh-eu": "https://auth.eu.ovhcloud.com/oauth2/token",
	"ovh-ca": "https://auth.ca.ovhcloud.com/oauth2/token",
	"ovh-us": "https://auth.us.ovhcloud.com/oauth2/token",
}

const requestTimeout = 30 * time.Second

// Provider manages TXT records in an OVHcloud DNS zone. The JSON fields of
// the application key method are those of caddy-dns/ovh, so existing
// configs keep loading.
type Provider struct {
	Endpoint          string `json:"endpoint,omitempty"`
	ClientID          string `json:"client_id,omitempty"`
	ClientSecret      string `json:"client_secret,omitempty"`
	ApplicationKey    string `json:"application_key,omitempty"`
	ApplicationSecret string `json:"application_secret,omitempty"`
	ConsumerKey       string `json:"consumer_key,omitempty"`

	mu     sync.Mutex
	client *ovh.Client
	http   *http.Client
	// tokens is set for a service account; its token goes into client
	// before every call.
	tokens oauth2.TokenSource
}

func init() {
	caddy.RegisterModule(&Provider{})
}

func (*Provider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "dns.providers.ovh",
		New: func() caddy.Module { return new(Provider) },
	}
}

// Provision resolves placeholders such as {file./run/secrets/ovh} in the
// secret fields and creates the API client for the one sign-in method
// that is configured.
func (p *Provider) Provision(caddy.Context) error {
	repl := caddy.NewReplacer()
	for _, f := range []*string{&p.ClientSecret, &p.ApplicationSecret, &p.ConsumerKey} {
		*f = repl.ReplaceAll(*f, "")
	}
	for _, f := range []*string{&p.Endpoint, &p.ClientID, &p.ClientSecret, &p.ApplicationKey, &p.ApplicationSecret, &p.ConsumerKey} {
		*f = strings.TrimSpace(*f)
	}
	if p.Endpoint == "" {
		return errors.New("ovh: endpoint is required")
	}
	if _, ok := tokenURLs[p.Endpoint]; !ok {
		return fmt.Errorf("ovh: unknown endpoint %q (ovh-eu, ovh-ca or ovh-us)", p.Endpoint)
	}
	p.http = &http.Client{Timeout: requestTimeout}
	oauth := p.ClientID != "" || p.ClientSecret != ""
	appKey := p.ApplicationKey != "" || p.ApplicationSecret != "" || p.ConsumerKey != ""
	var (
		c   *ovh.Client
		err error
	)
	switch {
	case oauth && appKey:
		return errors.New("ovh: set either client_id and client_secret or the application key, not both")
	case oauth:
		if p.ClientID == "" || p.ClientSecret == "" {
			return errors.New("ovh: client_id and client_secret are both required")
		}
		// go-ovh's own token source has no timeout; this one shares the
		// client's.
		cc := clientcredentials.Config{ClientID: p.ClientID, ClientSecret: p.ClientSecret, TokenURL: tokenURLs[p.Endpoint], Scopes: []string{"all"}}
		p.tokens = oauth2.ReuseTokenSource(nil, cc.TokenSource(context.WithValue(context.Background(), oauth2.HTTPClient, p.http)))
		c, err = ovh.NewAccessTokenClient(p.Endpoint, "unset")
	case appKey:
		if p.ApplicationKey == "" || p.ApplicationSecret == "" || p.ConsumerKey == "" {
			return errors.New("ovh: application_key, application_secret and consumer_key are all required")
		}
		c, err = ovh.NewClient(p.Endpoint, p.ApplicationKey, p.ApplicationSecret, p.ConsumerKey)
	default:
		return errors.New("ovh: set client_id and client_secret of a service account")
	}
	if err != nil {
		return p.redact(fmt.Errorf("ovh: %w", err))
	}
	c.UserAgent = "dockmesh-caddy"
	c.Client = p.http
	c.Timeout = requestTimeout
	p.client = c
	return nil
}

// ready checks the provider was provisioned and puts a current access
// token into the client of a service account. Callers hold mu.
func (p *Provider) ready() error {
	if p.client == nil {
		return errors.New("ovh: provider not provisioned")
	}
	if p.tokens == nil {
		return nil
	}
	tok, err := p.tokens.Token()
	if err != nil {
		return p.redact(fmt.Errorf("ovh: service account sign-in: %w", err))
	}
	p.client.AccessToken = tok.AccessToken
	return nil
}

type record struct {
	ID        int64  `json:"id,omitempty"`
	FieldType string `json:"fieldType"`
	SubDomain string `json:"subDomain"`
	TTL       int64  `json:"ttl"`
	Target    string `json:"target"`
}

func toOVH(r libdns.Record) (record, error) {
	rr := r.RR()
	name := subDomain(rr.Name)
	if rr.Type == "" {
		return record{}, errors.New("ovh: record has no type")
	}
	data := rr.Data
	if rr.Type == "TXT" {
		data = quoteTXT(data)
	}
	return record{FieldType: rr.Type, SubDomain: name, TTL: max(int64(rr.TTL.Seconds()), 60), Target: data}, nil
}

// subDomain is a libdns record name as OVHcloud names it: the zone apex
// is empty instead of "@".
func subDomain(name string) string {
	if name == "@" {
		return ""
	}
	return name
}

func (r record) libdns() (libdns.Record, error) {
	name := r.SubDomain
	if name == "" {
		name = "@"
	}
	data := r.Target
	if r.FieldType == "TXT" {
		data = unquoteTXT(data)
	}
	return libdns.RR{Name: name, Type: r.FieldType, TTL: time.Duration(r.TTL) * time.Second, Data: data}.Parse()
}

// quoteTXT writes a TXT value the way OVHcloud stores it: quoted
// character-strings of at most 255 bytes.
func quoteTXT(s string) string {
	if s == "" {
		return `""`
	}
	var b strings.Builder
	for len(s) > 0 {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		n := min(len(s), 255)
		b.WriteByte('"')
		for i := 0; i < n; i++ {
			switch c := s[i]; {
			case c == '"' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c < 0x20 || c > 0x7e:
				fmt.Fprintf(&b, `\%03d`, c)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
		s = s[n:]
	}
	return b.String()
}

// unquoteTXT reverses quoteTXT. Unquoted content is returned as is, which
// is how OVHcloud returns records created without quotes.
func unquoteTXT(s string) string {
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var out []byte
	in := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case !in:
			if c == '"' {
				in = true
			}
		case c == '"':
			in = false
		case c == '\\' && i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]):
			out = append(out, (s[i+1]-'0')*100+(s[i+2]-'0')*10+(s[i+3]-'0'))
			i += 3
		case c == '\\' && i+1 < len(s):
			out = append(out, s[i+1])
			i++
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func zonePath(zone string) string {
	return "/domain/zone/" + url.PathEscape(strings.TrimSuffix(zone, "."))
}

// AppendRecords adds the records and refreshes the zone so OVHcloud
// publishes them.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ready(); err != nil {
		return nil, err
	}
	var added []libdns.Record
	for _, r := range recs {
		in, err := toOVH(r)
		if err != nil {
			return added, err
		}
		var out record
		if err := p.client.PostWithContext(ctx, zonePath(zone)+"/record", in, &out); err != nil {
			return added, p.redact(err)
		}
		lr, err := out.libdns()
		if err != nil {
			return added, err
		}
		added = append(added, lr)
	}
	if len(added) > 0 {
		if err := p.client.PostWithContext(ctx, zonePath(zone)+"/refresh", nil, nil); err != nil {
			return added, p.redact(err)
		}
	}
	return added, nil
}

// DeleteRecords removes the records that match by name, type and data; an
// empty type or data matches any.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ready(); err != nil {
		return nil, err
	}
	var deleted []libdns.Record
	for _, r := range recs {
		want := r.RR()
		q := url.Values{"subDomain": {subDomain(want.Name)}}
		if want.Type != "" {
			q.Set("fieldType", want.Type)
		}
		var ids []int64
		if err := p.client.GetWithContext(ctx, zonePath(zone)+"/record?"+q.Encode(), &ids); err != nil {
			return deleted, p.redact(err)
		}
		for _, id := range ids {
			path := fmt.Sprintf("%s/record/%d", zonePath(zone), id)
			var cur record
			if err := p.client.GetWithContext(ctx, path, &cur); err != nil {
				return deleted, p.redact(err)
			}
			got, err := cur.libdns()
			if err != nil {
				return deleted, err
			}
			if want.Data != "" && got.RR().Data != want.Data {
				continue
			}
			if err := p.client.DeleteWithContext(ctx, path, nil); err != nil {
				return deleted, p.redact(err)
			}
			deleted = append(deleted, got)
		}
	}
	if len(deleted) > 0 {
		if err := p.client.PostWithContext(ctx, zonePath(zone)+"/refresh", nil, nil); err != nil {
			return deleted, p.redact(err)
		}
	}
	return deleted, nil
}

// redact hides the secrets in errors, which Caddy logs on every failed
// issuance or renewal.
func (p *Provider) redact(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	clean := msg
	for _, s := range []string{p.ClientSecret, p.ApplicationSecret, p.ConsumerKey} {
		if len(s) >= 4 {
			clean = strings.ReplaceAll(clean, s, "REDACTED")
			clean = strings.ReplaceAll(clean, url.QueryEscape(s), "REDACTED")
		}
	}
	if clean == msg {
		return err
	}
	return redactedError{msg: clean, err: err}
}

// redactedError keeps the original chain for errors.Is (context.Canceled)
// while its text hides the secrets.
type redactedError struct {
	msg string
	err error
}

func (e redactedError) Error() string { return e.msg }
func (e redactedError) Unwrap() error { return e.err }

// UnmarshalCaddyfile sets up the provider from Caddyfile tokens:
//
//	ovh {
//	    endpoint <ovh-eu|ovh-ca|ovh-us>
//	    client_id <id>
//	    client_secret <secret>
//	}
//
// or, for an existing application, application_key, application_secret
// and consumer_key instead of client_id and client_secret.
func (p *Provider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		var target *string
		switch d.Val() {
		case "endpoint":
			target = &p.Endpoint
		case "client_id":
			target = &p.ClientID
		case "client_secret":
			target = &p.ClientSecret
		case "application_key":
			target = &p.ApplicationKey
		case "application_secret":
			target = &p.ApplicationSecret
		case "consumer_key":
			target = &p.ConsumerKey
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
	return nil
}

var (
	_ caddyfile.Unmarshaler = (*Provider)(nil)
	_ caddy.Provisioner     = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
