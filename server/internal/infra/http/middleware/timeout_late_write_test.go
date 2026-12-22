package middleware

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A response ends with its request: a handler that is still running then gets an
// error for every later write.
func TestTimeout_NoWriteAfterTheRequestEnded(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit time.Duration
		leave bool
	}{{"the client leaves", time.Minute, true}, {"the time limit passes", 50 * time.Millisecond, false}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			started, ended := make(chan struct{}), make(chan struct{})
			type result struct {
				n   int
				err error
			}
			late := make(chan result, 1)
			rec := httptest.NewRecorder()
			h := TimeoutWithLogger(tc.limit, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "first")
				close(started)
				<-ended
				w.WriteHeader(http.StatusTeapot)
				n, err := io.WriteString(w, "late")
				late <- result{n, err}
			}))
			go func() {
				<-started
				if tc.leave {
					cancel()
				}
			}()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
			close(ended)
			if r := <-late; r.err == nil || r.n != 0 {
				t.Errorf("a write after the end of the request returned %d, %v", r.n, r.err)
			}
			if got := rec.Body.String(); got != "first" {
				t.Errorf("the response is %q", got)
			}
		})
	}
}
