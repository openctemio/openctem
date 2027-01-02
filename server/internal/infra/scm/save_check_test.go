package scm

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// The client is built for an address only the proxy can resolve, when the
// request itself would be sent.
func TestNewGitLabClient_NameOnlyTheProxyResolves(t *testing.T) {
	preferGo, dial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no DNS in this test")
	}
	routes, err := httpsec.CompileRoutes(httpsec.RouteSettings{
		Proxies: []httpsec.RouteProxy{{ID: "main", URL: "http://10.255.255.1:3128"}}, Default: "main"})
	if err != nil {
		t.Fatal(err)
	}
	previous := httpsec.CurrentRoutes()
	httpsec.SetRoutes(routes)
	t.Cleanup(func() {
		net.DefaultResolver.PreferGo, net.DefaultResolver.Dial = preferGo, dial
		httpsec.SetRoutes(previous)
	})

	if _, err := NewGitLabClient(Config{BaseURL: "https://gitlab.com/", AccessToken: "t"}); err != nil {
		t.Fatalf("known service: %v", err)
	}
	if _, err := NewGitHubClient(Config{BaseURL: "https://api.github.com", AccessToken: "t"}); err != nil {
		t.Fatalf("known service: %v", err)
	}
	if _, err := NewGitLabClient(Config{BaseURL: "https://git.unknown.example", AccessToken: "t"}); err == nil {
		t.Fatal("a name nobody allows was accepted")
	}
}
