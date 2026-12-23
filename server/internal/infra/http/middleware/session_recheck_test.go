package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type recheckTestKey string

// A recheck runs the same chain again on the request's original context: it
// sees the person's rights now, not the ones the first pass stored.
func TestRecheckSession(t *testing.T) {
	right, status, passes := "all", 0, 0
	chain := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			passes++
			if old := r.Context().Value(recheckTestKey("right")); old != nil {
				t.Errorf("the chain ran on a context that already carries %v", old)
			}
			if r.Header.Get("Authorization") != "Bearer x" {
				t.Error("the recheck lost the credentials")
			}
			if passes > 1 && r.Method != http.MethodGet {
				t.Errorf("rechecked as %s", r.Method)
			}
			if status != 0 {
				w.WriteHeader(status)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), recheckTestKey("right"), right)))
		})
	}
	h := WithSessionRecheck(chain)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if got := ctx.Value(recheckTestKey("right")); got != "all" {
			t.Fatalf("first pass: %v", got)
		}
		right = "none"
		fresh, cancel, err := RecheckSession(ctx)
		if err != nil || fresh.Value(recheckTestKey("right")) != "none" {
			t.Fatalf("fresh right %v, err %v", fresh.Value(recheckTestKey("right")), err)
		}
		cancel()
		if fresh.Err() == nil {
			t.Error("cancel must end the fresh context")
		}

		// The run's own end reaches the fresh context.
		run, stop := context.WithCancel(ctx)
		fresh, cancel, err = RecheckSession(run)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		stop()
		select {
		case <-fresh.Done():
		case <-time.After(time.Second):
			t.Error("the fresh context outlives the run")
		}

		for code, want := range map[int]error{
			http.StatusUnauthorized: ErrSessionRecheck, http.StatusForbidden: ErrSessionRecheck, http.StatusConflict: ErrSessionRecheck,
			http.StatusServiceUnavailable: ErrSessionRecheckUnavailable, http.StatusTooManyRequests: ErrSessionRecheckUnavailable,
		} {
			status = code
			if _, _, err := RecheckSession(ctx); !errors.Is(err, want) {
				t.Errorf("%d: %v, want %v", code, err, want)
			}
		}
	}))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer x")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if passes == 0 {
		t.Fatal("the chain did not run")
	}
	if _, _, err := RecheckSession(context.Background()); !errors.Is(err, ErrSessionRecheckUnavailable) {
		t.Errorf("a route without the recheck: %v", err)
	}
}

// A streamed answer passes the request timeout and reaches the client event
// by event; every other request keeps the ordinary limit.
func TestTimeoutWithStreams(t *testing.T) {
	limit := 60 * time.Millisecond
	mw := TimeoutWithStreams(limit, func(r *http.Request) time.Duration {
		if r.URL.Path == "/stream" {
			return 5 * time.Second
		}
		return 0
	}, nil)
	srv := httptest.NewServer(Metrics()(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if r.URL.Path == "/stream" {
			if err := rc.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Errorf("write deadline: %v", err)
			}
			_, _ = w.Write([]byte("one"))
			if err := rc.Flush(); err != nil {
				t.Errorf("flush: %v", err)
			}
		}
		select {
		case <-r.Context().Done():
		case <-time.After(4 * limit):
			_, _ = w.Write([]byte("two"))
		}
	}))))
	defer srv.Close()

	get := func(path string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+path, nil)
		return http.DefaultClient.Do(req)
	}
	begin := time.Now()
	resp, err := get("/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 16)
	n, _ := resp.Body.Read(buf)
	if string(buf[:n]) != "one" || time.Since(begin) > 3*limit {
		t.Errorf("first event %q after %v", buf[:n], time.Since(begin))
	}
	n, _ = resp.Body.Read(buf)
	if string(buf[:n]) != "two" {
		t.Errorf("the stream was cut: %q", buf[:n])
	}
	other, err := get("/other")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Body.Close()
	if other.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("an ordinary request = %d, want 504", other.StatusCode)
	}
}
