package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// deadlineRecorder is a response that notes flushes and deadline changes.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	flushes, deadlines int
}

func (d *deadlineRecorder) FlushError() error                { d.flushes++; return nil }
func (d *deadlineRecorder) SetWriteDeadline(time.Time) error { d.deadlines++; return nil }

// A stream controls its response only while its request lasts.
func TestTimeoutWithStreams_ControlEndsWithTheRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended, late := make(chan struct{}), make(chan [2]error, 1)
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	streams := func(*http.Request) time.Duration { return time.Minute }
	h := TimeoutWithStreams(time.Second, streams, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Errorf("deadline while the request lasts: %v", err)
		}
		if err := rc.Flush(); err != nil {
			t.Errorf("flush while the request lasts: %v", err)
		}
		cancel()
		<-ended
		late <- [2]error{rc.Flush(), rc.SetWriteDeadline(time.Now())}
	}))
	h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
	close(ended)
	errs := <-late
	if errs[0] == nil || errs[1] == nil {
		t.Errorf("after the request: flush %v, deadline %v", errs[0], errs[1])
	}
	if rec.flushes != 1 || rec.deadlines != 1 {
		t.Errorf("the response saw %d flushes and %d deadline changes, want 1 and 1", rec.flushes, rec.deadlines)
	}
}
