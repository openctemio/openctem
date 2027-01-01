package httpsec

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ruleProxy answers each CONNECT with the status line its rule gives for the
// target, and answers the request inside an opened tunnel with 200.
type ruleProxy struct {
	ln       net.Listener
	rule     func(target string) string
	mu       sync.Mutex
	connects []string
}

func newRuleProxy(t *testing.T, rule func(target string) string) *ruleProxy {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &ruleProxy{ln: ln, rule: rule}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *ruleProxy) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.connects = append(p.connects, req.Host)
	p.mu.Unlock()
	status := p.rule(req.Host)
	_, _ = c.Write([]byte("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n"))
	if !strings.HasPrefix(status, "200") {
		return
	}
	if _, err := http.ReadRequest(br); err != nil {
		return
	}
	_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
}

func (p *ruleProxy) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.connects
	p.connects = nil
	return out
}

func refusalDialer(proxy *ruleProxy) guardedDialer {
	res := &tableResolver{answers: map[string][]string{
		"api.github.com":       {"203.0.113.10"},
		"git.unlisted.example": {"203.0.113.11"},
		"feed.example.com":     {"203.0.113.12"},
		"blocked.example.com":  {"127.0.0.1"},
	}}
	return guardedDialer{resolver: res, dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "10.1.2.3:3128" {
			return (&net.Dialer{}).DialContext(ctx, network, proxy.ln.Addr().String())
		}
		return nil, errors.New("no direct network in this test")
	}}
}

func get(t *testing.T, d guardedDialer, url string, opts ...ClientOption) error {
	t.Helper()
	client := newSafeHTTPClient(2*time.Second, d, opts...)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestProxyRefusalProblems(t *testing.T) {
	for _, row := range []struct {
		name    string
		schemes []string
		status  int
		want    EgressProblem
	}{
		{name: "basic", status: 407, schemes: []string{"Basic"}, want: EgressProxyAuth},
		{name: "no header", status: 407, want: EgressProxyAuth},
		{name: "windows sign-in", status: 407, schemes: []string{"Negotiate", "NTLM"}, want: EgressProxyAuthWindows},
		{name: "windows or basic", status: 407, schemes: []string{"NTLM", "Basic"}, want: EgressProxyAuth},
		{name: "refused", status: 403, want: EgressProxyRefused},
	} {
		if got := ClassifyEgress(&ProxyRefusedError{Status: row.status, Schemes: row.schemes}); got != row.want {
			t.Errorf("%s: %s, want %s", row.name, got, row.want)
		}
	}
	// A proxy's answer never reads as the service refusing a credential.
	for _, err := range []error{&ProxyRefusedError{Status: 403}, &ProxyRefusedError{Status: 407},
		&ProxyUnreachableError{Err: errors.New("x")}} {
		if k := ClassifyOutbound(err).Kind; k != OutboundUnreachable {
			t.Errorf("%v: %s", err, k)
		}
	}
}

// The schemes of a 407 are read from a fixed list of names, never as text.
func TestProxyRefusalSchemes(t *testing.T) {
	proxy := newRuleProxy(t, func(string) string {
		return "407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\n" +
			"Proxy-Authenticate: NTLM, Internal-Thing realm=\"corp\""
	})
	routes := mainProxy(t, "http://10.1.2.3:3128")
	err := get(t, refusalDialer(proxy), "https://api.github.com/", UsingRoutes(routes), ForClass(ClassSourceControl))
	var refused *ProxyRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("got %v", err)
	}
	if want := []string{"Negotiate", "NTLM"}; !slices.Equal(refused.Schemes, want) {
		t.Fatalf("schemes %v, want %v", refused.Schemes, want)
	}
}
