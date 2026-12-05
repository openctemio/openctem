package oidc

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

type countingTransport struct {
	base      http.RoundTripper
	discovery atomic.Int32
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
		c.discovery.Add(1)
	}
	return c.base.RoundTrip(r)
}

// A token's iss may name the configured issuer with one trailing slash; any
// other spelling is refused. Whatever a token claims, the discovery cache
// holds one entry for the configured issuer and the issuer is fetched once:
// a caller cycling iss spellings neither grows the cache nor makes the
// platform fetch.
func TestWorkloadIssuerSlashVariantsBounded(t *testing.T) {
	p := newTestIdP(t)
	tr := &countingTransport{base: p.srv.Client().Transport}
	c := NewClient(&http.Client{Transport: tr}, func(string) error { return nil })
	for n := 0; n <= 50; n++ {
		claims := p.workloadClaims()
		claims["iss"] = p.issuer + strings.Repeat("/", n)
		_, err := c.VerifyWorkloadToken(context.Background(), p.sign(t, claims), p.workloadExpect())
		if ok := n <= 1; (err == nil) != ok {
			t.Fatalf("iss with %d trailing slashes: err=%v, want accepted=%v", n, err, ok)
		}
	}
	c.mu.Lock()
	entries := len(c.discovery)
	c.mu.Unlock()
	if entries > 1 || tr.discovery.Load() > 1 {
		t.Fatalf("discovery cache entries=%d fetches=%d, want at most 1 each", entries, tr.discovery.Load())
	}
}

// A discovery document that spells the issuer with one trailing slash
// matches a configuration stored without it; two slashes do not.
func TestWorkloadDiscoveryIssuerOneSlash(t *testing.T) {
	p := newTestIdP(t)
	configured := p.issuer
	p.issuer = configured + "/"
	claims := p.workloadClaims()
	if _, err := p.client().VerifyWorkloadToken(context.Background(), p.sign(t, claims),
		WorkloadExpectations{Issuer: configured, Audience: "openctem:tenant:t1"}); err != nil {
		t.Fatalf("issuer with one trailing slash refused: %v", err)
	}
	p.issuer = configured + "//"
	if _, err := p.client().VerifyWorkloadToken(context.Background(), p.sign(t, p.workloadClaims()),
		WorkloadExpectations{Issuer: configured, Audience: "openctem:tenant:t1"}); err == nil {
		t.Fatal("issuer with two trailing slashes accepted")
	}
}

func TestWorkloadIssuerMatches(t *testing.T) {
	for _, tc := range []struct {
		configured, iss string
		want            bool
	}{
		{"https://g.example.com", "https://g.example.com", true},
		{"https://g.example.com", "https://g.example.com/", true},
		{"https://g.example.com", "https://g.example.com//", false},
		{"https://g.example.com", "https://G.example.com", false},
		{"https://g.example.com", "https://g.example.com/x", false},
		{"https://g.example.com/", "https://g.example.com//", false},
	} {
		if got := workloadIssuerMatches(tc.configured, tc.iss); got != tc.want {
			t.Errorf("workloadIssuerMatches(%q, %q) = %v, want %v", tc.configured, tc.iss, got, tc.want)
		}
	}
}
