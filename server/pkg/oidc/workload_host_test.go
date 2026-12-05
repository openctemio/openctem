package oidc

import (
	"net/url"
	"testing"
)

// A self-managed issuer written with its default port publishes its keys
// without it (and the other way round): same host. Another port or host is
// not.
func TestSameHTTPSHost(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://gitlab.example.com", "https://gitlab.example.com/oauth/discovery/keys", true},
		{"https://gitlab.example.com:443", "https://gitlab.example.com/oauth/discovery/keys", true},
		{"https://GitLab.example.com", "https://gitlab.example.com:443/-/jwks", true},
		{"https://gitlab.example.com:8443/gitlab", "https://gitlab.example.com:8443/gitlab/oauth/discovery/keys", true},
		{"https://gitlab.example.com:8443", "https://gitlab.example.com/oauth/discovery/keys", false},
		{"https://gitlab.example.com", "https://keys.example.com/jwks", false},
		{"https://gitlab.example.com", "https://gitlab.example.com.evil.example/jwks", false},
	} {
		a, _ := url.Parse(tc.a)
		b, _ := url.Parse(tc.b)
		if got := sameHTTPSHost(a, b); got != tc.want {
			t.Errorf("sameHTTPSHost(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
