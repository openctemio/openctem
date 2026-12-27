package httpsec

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A model that does not stream sends its headers with the whole answer. An AI
// client waits for them as long as its own timeout, directly, on a private
// network and through the platform's proxy; it never waits longer, and every
// other class keeps the short wait.
func TestAIClientWaitsForTheAnswer(t *testing.T) {
	wait, dialer := headerWait, defaultDialer
	t.Cleanup(func() { headerWait, defaultDialer = wait, dialer })
	headerWait = 100 * time.Millisecond

	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := 500 * time.Millisecond
		if r.URL.Path == "/never" {
			after = time.Minute
		}
		select {
		case <-time.After(after):
			w.WriteHeader(http.StatusNoContent)
		case <-stop:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(stop) })
	fp, targets := tunnelProxy(t, srv.Listener.Addr().String())
	defaultDialer = guardedDialer{
		resolver: &tableResolver{answers: map[string][]string{"ai.example.com": {"203.0.113.70"}, "own.example.com": {"10.0.0.9"}}},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			to := srv.Listener.Addr().String()
			if addr == "10.1.2.3:3128" {
				to = fp.ln.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, to)
		},
	}
	get := func(t *testing.T, c *http.Client, url string) error {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	proxied := mainProxy(t, "http://10.1.2.3:3128")
	public := func(d time.Duration) *http.Client { return SafeHTTPClient(d, ForClass(ClassAI)) }
	private := func(d time.Duration) *http.Client {
		return PrivateAllowedHTTPClient(d, ForClass(ClassAI), PlatformChosen())
	}
	for name, tc := range map[string]struct {
		routes *Routes
		client func(time.Duration) *http.Client
		url    string
	}{
		"direct":    {nil, public, "http://ai.example.com"},
		"private":   {nil, private, "http://own.example.com"},
		"via proxy": {proxied, public, "http://ai.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			withRoutes(t, tc.routes)
			before := len(targets())
			if err := get(t, tc.client(20*time.Second), tc.url+"/late"); err != nil {
				t.Errorf("a late answer is given up: %v", err)
			}
			began := time.Now()
			err := get(t, tc.client(300*time.Millisecond), tc.url+"/never")
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() || time.Since(began) > 10*time.Second {
				t.Errorf("no end at the client's timeout: %v after %s", err, time.Since(began))
			}
			if used := len(targets()) > before; used != (tc.routes != nil) {
				t.Errorf("through the proxy: %v", used)
			}
		})
	}
	t.Run("another class", func(t *testing.T) {
		withRoutes(t, nil)
		err := get(t, SafeHTTPClient(20*time.Second, ForClass(ClassTicketing)), "http://ai.example.com/late")
		if err == nil || !strings.Contains(err.Error(), "awaiting response headers") {
			t.Errorf("waits longer than before: %v", err)
		}
	})
	t.Run("no timeout of its own", func(t *testing.T) {
		if d := mustBase(t, SafeHTTPClient(0, ForClass(ClassAI))).ResponseHeaderTimeout; d != headerWait {
			t.Errorf("waits %s", d)
		}
	})
}
