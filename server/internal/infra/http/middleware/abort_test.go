package middleware

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// A client must be able to tell a response that broke off from a whole one:
// the read of the body fails. Behind the server's own middleware order.
func TestAbortResponse_ClientSeesABrokenTransfer(t *testing.T) {
	const part = "id,title\n1,first\n"
	cutByLimit := func(r *http.Request) { <-r.Context().Done(); time.Sleep(50 * time.Millisecond) }
	for _, c := range []struct {
		name   string
		before func(context.Context)
		after  func(*http.Request)
		broken bool
	}{
		{"a finished response", WholeOrBroken, func(*http.Request) {}, false},
		{"the handler gave up", func(context.Context) {}, func(r *http.Request) { AbortResponse(r.Context()) }, true},
		{"cut by the time limit, whole or broken", WholeOrBroken, cutByLimit, true},
		{"cut by the time limit, any other response", func(context.Context) {}, cutByLimit, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			recorded := make(chan struct{})
			var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(recorded)
				c.before(r.Context())
				_, _ = io.WriteString(w, part)
				_ = http.NewResponseController(w).Flush()
				c.after(r)
			})
			h = TimeoutWithLogger(200*time.Millisecond, logger.NewNop())(h)
			srv := httptest.NewServer(Recovery(logger.NewNop())(Metrics()(h)))
			defer srv.Close()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			body, err := io.ReadAll(res.Body)
			if (err != nil) != c.broken || string(body) != part {
				t.Errorf("read %q, error %v; broken want %v", body, err, c.broken)
			}
			<-recorded // the handler ran to its end
		})
	}
}

// A trailer gets its value after the first write, when the handler's headers
// are already copied to the response. It has to arrive all the same.
func TestTimeout_TrailersReachTheClient(t *testing.T) {
	h := TimeoutWithLogger(time.Minute, logger.NewNop())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Rows, X-Truncated")
		_, _ = io.WriteString(w, "a row\n")
		w.Header().Set("X-Rows", "1")
		w.Header().Set("X-Truncated", "false")
		w.Header().Set("X-Undeclared", "late")
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Fatal(err)
	}
	if res.Trailer.Get("X-Rows") != "1" || res.Trailer.Get("X-Truncated") != "false" || res.Trailer.Get("X-Undeclared") != "" {
		t.Errorf("trailers %v", res.Trailer)
	}
}

// A streamed answer reaches the client piece by piece, also with trailers.
func TestTimeout_StreamArrivesBeforeTheHandlerEnds(t *testing.T) {
	read := make(chan struct{})
	h := TimeoutWithLogger(10*time.Second, logger.NewNop())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WholeOrBroken(r.Context())
		w.Header().Set("Trailer", "X-Rows")
		_, _ = io.WriteString(w, "one\n")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-read:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "two\n")
		w.Header().Set("X-Rows", "2")
	}))
	srv := httptest.NewServer(Recovery(logger.NewNop())(Metrics()(h)))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	first := make([]byte, 4)
	if _, err := io.ReadFull(res.Body, first); err != nil || string(first) != "one\n" {
		t.Fatalf("first piece %q, error %v", first, err)
	}
	close(read)
	rest, err := io.ReadAll(res.Body)
	if err != nil || string(rest) != "two\n" || res.Trailer.Get("X-Rows") != "2" {
		t.Errorf("rest %q, error %v, trailers %v", rest, err, res.Trailer)
	}
}
