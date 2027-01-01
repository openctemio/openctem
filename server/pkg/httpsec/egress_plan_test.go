package httpsec

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// recordingProxy records every tunnel it is asked for. It opens each one and
// answers the first request inside it with redirect, when set.
type recordingProxy struct {
	ln       net.Listener
	mu       sync.Mutex
	connects []string
}

func newRecordingProxy(t *testing.T) *recordingProxy {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &recordingProxy{ln: ln}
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

func (p *recordingProxy) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.connects = append(p.connects, req.Method+" "+req.Host)
	p.mu.Unlock()
	_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	// A plain-http destination: one redirect to the name in the path.
	inner, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if to := inner.URL.Query().Get("to"); to != "" {
		_, _ = c.Write([]byte("HTTP/1.1 302 Found\r\nLocation: " + to + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}
}

func (p *recordingProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...)
}

func (p *recordingProxy) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.connects = nil
}

type planRow struct {
	name   string
	url    string
	opts   []ClientOption
	public bool // the dialer of PublicOnlyHTTPClient
	// want: "name" or "addr" (through the proxy), "direct", "blocked" or
	// "unresolvable".
	want    string
	connect string
}

// The save check and a real request must decide the same about every
// destination.
func TestCheckDestinationAgreesWithTheRequest(t *testing.T) {
	proxy := newRecordingProxy(t)
	routes := mainProxy(t, "http://10.1.2.3:3128", func(s *RouteSettings) {
		s.ProxyLookup = []string{"*.listed.example", "inside.listed.example", "2130706433"}
		s.NoProxy = []string{".direct.example"}
		s.Routes = map[Class]string{ClassTicketing: RouteDirect}
	})
	res := &tableResolver{answers: map[string][]string{
		"public.example.com":   {"203.0.113.10"},
		"mixed.listed.example": {"203.0.113.11", "127.0.0.1"},
		"open.example.com":     {"10.20.0.5"},
		"closed.example.com":   {"10.99.0.5"},
	}}
	prevPolicy := policy.Load()
	_, opened, err := net.ParseCIDR("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	policy.Store(&egressPolicy{env: []*net.IPNet{opened}})
	t.Cleanup(func() { policy.Store(prevPolicy) })

	var direct []string
	var directMu sync.Mutex
	dialer := guardedDialer{resolver: res, dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "10.1.2.3:3128" {
			return (&net.Dialer{}).DialContext(ctx, network, proxy.ln.Addr().String())
		}
		directMu.Lock()
		direct = append(direct, addr)
		directMu.Unlock()
		return nil, errors.New("no direct network in this test")
	}}

	sc, ai, other := ForClass(ClassSourceControl), ForClass(ClassAI), ForClass(ClassOther)
	rows := []planRow{
		{name: "known service by name", url: "https://api.github.com/", opts: []ClientOption{sc}, want: "name", connect: "api.github.com:443"},
		{name: "known service with a port", url: "https://acme.visualstudio.com:8443/", opts: []ClientOption{sc}, want: "name", connect: "acme.visualstudio.com:8443"},
		{name: "listed name", url: "https://git.listed.example/", opts: []ClientOption{sc}, want: "name", connect: "git.listed.example:443"},
		{name: "resolved name goes by address", url: "https://public.example.com/", opts: []ClientOption{sc}, want: "addr", connect: "203.0.113.10:443"},
		{name: "other unresolvable name", url: "https://unknown.example.com/", opts: []ClientOption{sc}, want: "unresolvable"},
		{name: "direct route, known service not found", url: "https://acme.atlassian.net/", opts: []ClientOption{ForClass(ClassTicketing)}, want: "unresolvable"},
		{name: "known service of another class", url: "https://api.github.com/", opts: []ClientOption{ai}, want: "unresolvable"},
		{name: "one blocked answer", url: "https://mixed.listed.example/", opts: []ClientOption{sc}, want: "blocked"},
		{name: "blocked literal", url: "https://169.254.169.254/", opts: []ClientOption{sc}, want: "blocked"},
		{name: "private literal", url: "https://10.99.0.5/", opts: []ClientOption{sc}, want: "blocked"},
		{name: "loopback alias", url: "https://localhost/", opts: []ClientOption{sc}, want: "blocked"},
		{name: "literal in another spelling, listed", url: "https://2130706433/", opts: []ClientOption{sc}, want: "blocked"},
		{name: "private answer, opened range", url: "https://open.example.com/", opts: []ClientOption{sc}, want: "direct"},
		{name: "private answer, closed range", url: "https://closed.example.com/", opts: []ClientOption{sc}, want: "blocked"},
		{name: "public only, listed name", url: "https://git.listed.example/", opts: []ClientOption{sc}, public: true, want: "unresolvable"},
		{name: "plain http by name", url: "http://api.github.com/", opts: []ClientOption{sc}, want: "unresolvable"},
		{name: "plain http by name, platform", url: "http://feed.unknown.example/", opts: []ClientOption{sc, PlatformChosen()}, want: "name", connect: "feed.unknown.example:80"},
		{name: "S3 host", url: "https://bucket.s3.eu-west-1.amazonaws.com/", opts: []ClientOption{other}, want: "name", connect: "bucket.s3.eu-west-1.amazonaws.com:443"},
		{name: "S3 regional", url: "https://s3.ap-southeast-1.amazonaws.com/", opts: []ClientOption{other}, want: "name", connect: "s3.ap-southeast-1.amazonaws.com:443"},
		{name: "S3 dualstack China", url: "https://b.s3.dualstack.cn-north-1.amazonaws.com.cn/", opts: []ClientOption{other}, want: "name", connect: "b.s3.dualstack.cn-north-1.amazonaws.com.cn:443"},
		{name: "S3 global", url: "https://s3.amazonaws.com/", opts: []ClientOption{other}, want: "name", connect: "s3.amazonaws.com:443"},
		{name: "other AWS host", url: "https://lb-1.eu-west-1.elb.amazonaws.com/", opts: []ClientOption{other}, want: "unresolvable"},
		{name: "other AWS host named s3", url: "https://s3.eu-west-1.elb.amazonaws.com/", opts: []ClientOption{other}, want: "unresolvable"},
		{name: "reach directly, not found", url: "https://git.direct.example/", opts: []ClientOption{sc}, want: "unresolvable"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			d := dialer
			if row.public {
				d = publicOnlyDialer(d)
			}
			opts := append([]ClientOption{UsingRoutes(routes)}, row.opts...)

			got, checkErr := checkDestination(t.Context(), row.url, d, opts...)

			proxy.forget()
			directMu.Lock()
			direct = nil
			directMu.Unlock()
			client := newSafeHTTPClient(2*time.Second, d, opts...)
			defer client.CloseIdleConnections()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, row.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, reqErr := client.Do(req)
			if reqErr == nil {
				_ = resp.Body.Close()
			}
			connects := proxy.seen()
			directMu.Lock()
			directCount := len(direct)
			directMu.Unlock()

			switch row.want {
			case "name", "addr":
				if checkErr != nil || got.ByName != (row.want == "name") {
					t.Fatalf("check: %+v %v", got, checkErr)
				}
				if len(connects) != 1 || connects[0] != "CONNECT "+row.connect || directCount != 0 {
					t.Fatalf("request: proxy saw %v, direct dials %d (%v)", connects, directCount, reqErr)
				}
			case "direct":
				if checkErr != nil || got.ByName {
					t.Fatalf("check: %+v %v", got, checkErr)
				}
				if len(connects) != 0 || directCount == 0 {
					t.Fatalf("request: proxy saw %v, direct dials %d (%v)", connects, directCount, reqErr)
				}
			default:
				sentinel := ErrBlockedDestination
				if row.want == "unresolvable" {
					sentinel = ErrUnresolvable
				}
				if !errors.Is(checkErr, sentinel) {
					t.Errorf("check: want %v, got %v", sentinel, checkErr)
				}
				if !errors.Is(reqErr, sentinel) {
					t.Errorf("request: want %v, got %v", sentinel, reqErr)
				}
				if len(connects) != 0 || directCount != 0 {
					t.Errorf("request went out: proxy %v, direct dials %d", connects, directCount)
				}
			}
		})
	}
}

// A redirect is judged like any destination.
func TestRedirectToARefusedNameNeverReachesTheProxy(t *testing.T) {
	proxy := newRecordingProxy(t)
	routes := mainProxy(t, "http://10.1.2.3:3128")
	d := guardedDialer{resolver: &tableResolver{answers: map[string][]string{"public.example.com": {"203.0.113.10"}}},
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, proxy.ln.Addr().String())
		}}
	client := newSafeHTTPClient(2*time.Second, d, UsingRoutes(routes), ForClass(ClassSourceControl))
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://public.example.com/?to=http://unknown.example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrUnresolvable) {
		t.Fatalf("redirect: %v", err)
	}
	if got := proxy.seen(); len(got) != 1 || got[0] != "CONNECT 203.0.113.10:80" {
		t.Fatalf("proxy saw %v", got)
	}
}
