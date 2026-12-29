package mcpoauth

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// insideNames are the names a server inside a network can look up. It keeps
// what it was asked for.
type insideNames struct {
	mu    sync.Mutex
	known map[string]string
	asked []string
}

func (n *insideNames) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked = append(n.asked, host)
	if ip := n.known[host]; ip != "" {
		return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

const proxyName = "proxy.example"

// fetchThroughProxy asks for a document where only the proxy can look up
// public names. The proxy's own name has no answer, so nothing leaves the
// test: asked says whether the server went to the proxy.
func fetchThroughProxy(t *testing.T, id string, known map[string]string) (asked bool, err error) {
	t.Helper()
	routes, err := httpsec.CompileRoutes(httpsec.RouteSettings{
		Proxies: []httpsec.RouteProxy{{ID: "main", URL: "http://" + proxyName + ":3128"}}, Default: "main",
		ProxyLookup: []string{"apps.example.net", "*.internal.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	names := &insideNames{known: known}
	f := newMetadataFetcherWithClient(httpsec.RequestPolicyHTTPClientWithResolver(5*time.Second, names,
		httpsec.ForClass(httpsec.ClassIdentity), httpsec.UsingRoutes(routes)), time.Now)
	_, err = f.Fetch(context.Background(), id)
	if err == nil {
		t.Fatalf("%s: read without a proxy", id)
	}
	return slices.Contains(names.asked, proxyName), err
}

// Where only the proxy looks up public names, it is asked for the documents of
// the release and for names the administrator listed.
func TestTheProxyIsAskedForKnownApplications(t *testing.T) {
	copies, err := shippedDocuments()
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"https://apps.example.net/client.json"}
	for id := range copies {
		ids = append(ids, id)
	}
	for _, id := range ids {
		if asked, err := fetchThroughProxy(t, id, nil); !asked || !errors.Is(err, errDocumentUnreachable) {
			t.Errorf("%s: proxy asked %v, %v; want the proxy asked", id, asked, err)
		}
	}
}

// The proxy is no way around the guard.
func TestTheProxyIsNotAskedForTheRest(t *testing.T) {
	inside := map[string]string{"apps.example.net": "10.0.0.9", "claude.ai": "192.168.1.5", "vscode.dev": "169.254.169.254",
		"a.internal.example": "127.0.0.1"}
	for id, want := range map[string]error{
		"https://apps.example.net/client.json":                   errDocumentAddress,
		"https://claude.ai/oauth/claude-code-client-metadata":    errDocumentAddress,
		"https://vscode.dev/oauth/client-metadata.json":          errDocumentAddress,
		"https://a.internal.example/client.json":                 errDocumentAddress,
		"https://localhost/client.json":                          errDocumentAddress,
		"https://metadata.google.internal/computeMetadata/v1/x":  errDocumentAddress,
		"https://metadata.google.internal./computeMetadata/v1/x": errDocumentAddress,
		"https://10.0.0.9/client.json":                           errDocumentAddress,
		"https://unknown.example/client.json":                    errDocumentUnreachable,
		"https://claude.ai.unknown.example/client.json":          errDocumentUnreachable,
		"https://git.internal/client.json":                       errDocumentUnreachable,
	} {
		if asked, err := fetchThroughProxy(t, id, inside); asked || !errors.Is(err, want) {
			t.Errorf("%s: proxy asked %v, %v; want %v and no proxy", id, asked, err, want)
		}
	}
}

// Without a proxy the guard answers alone.
func TestADirectReadStaysGuarded(t *testing.T) {
	names := &insideNames{known: map[string]string{"apps.example.net": "10.0.0.9"}}
	f := newMetadataFetcherWithClient(httpsec.RequestPolicyHTTPClientWithResolver(5*time.Second, names,
		httpsec.ForClass(httpsec.ClassIdentity), httpsec.UsingRoutes(nil)), time.Now)
	for id, want := range map[string]error{
		"https://apps.example.net/client.json": errDocumentAddress,
		"https://localhost/client.json":        errDocumentAddress,
		"https://unknown.example/client.json":  errDocumentUnreachable,
	} {
		if _, err := f.Fetch(context.Background(), id); !errors.Is(err, want) || !errors.Is(err, ErrInvalidClientMetadata) {
			t.Errorf("%s: %v, want %v", id, err, want)
		}
	}
	if slices.ContainsFunc(names.asked, func(h string) bool { return strings.HasPrefix(h, "localhost") }) {
		t.Error("a special name was looked up")
	}
}
