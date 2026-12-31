package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// slotRig runs requests that hold their slots until the test ends.
type slotRig struct {
	t       *testing.T
	started chan struct{}
	release chan struct{}
}

func newSlotRig(t *testing.T) *slotRig {
	g := &slotRig{t: t, started: make(chan struct{}, 256), release: make(chan struct{})}
	t.Cleanup(func() { close(g.release) })
	return g
}

func slotRequest(tenant string, wait time.Duration) (*http.Request, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), TenantIDKey, tenant), wait)
	return httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx), cancel
}

// ask sends n requests of tenant that stay in the handler, and does not wait.
func (g *slotRig) ask(l *TenantWaitLimiter, tenant string, n int) {
	h := l.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { g.started <- struct{}{}; <-g.release }))
	for range n {
		go func() {
			r, cancel := slotRequest(tenant, 10*time.Second)
			defer cancel()
			h.ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
}

// running counts the requests that got into the handler.
func (g *slotRig) running() int {
	n := 0
	for {
		select {
		case <-g.started:
			n++
		case <-time.After(150 * time.Millisecond):
			return n
		}
	}
}

func slotStatus(l *TenantWaitLimiter, tenant string) *httptest.ResponseRecorder {
	r, cancel := slotRequest(tenant, 100*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	l.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(rec, r)
	return rec
}

// However many organizations ask, no more requests run together than the
// server's slots, and a refused one gets the usual answer.
func TestTenantWaitLimiter_ServerSlots(t *testing.T) {
	g, server := newSlotRig(t), &ServerSlots{}
	server.SetSize(5)
	l := NewTenantWaitLimiter(4, server)
	for _, tenant := range []string{"a", "b", "c", "d", "e"} {
		g.ask(l, tenant, 4)
	}
	if n := g.running(); n != 5 {
		t.Fatalf("running together: %d, want 5", n)
	}
	rec := slotStatus(l, "f")
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("beyond the server's slots: %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// A request that gives up while it waits leaves no slot taken, of its
// organization or of the server.
func TestTenantWaitLimiter_GivingUpLeavesNoSlotTaken(t *testing.T) {
	outer, inner := &ServerSlots{}, &ServerSlots{}
	outer.SetSize(3)
	inner.SetSize(1)
	l := NewTenantWaitLimiter(2, outer, inner)
	hold, held := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, cancel := slotRequest("a", 10*time.Second)
		defer cancel()
		l.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { close(held); <-hold })).ServeHTTP(httptest.NewRecorder(), r)
	}()
	<-held
	for range 6 {
		if rec := slotStatus(l, "b"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("no slot was free, got %d", rec.Code)
		}
	}
	close(hold)
	<-done
	for range 6 {
		if rec := slotStatus(l, "b"); rec.Code != http.StatusOK {
			t.Fatalf("every slot is free, got %d", rec.Code)
		}
	}
}

// A size of 0 sets no limit; a new size counts for new requests, and those
// already running give back the slot they took.
func TestServerSlots_SetSize(t *testing.T) {
	g, server := newSlotRig(t), &ServerSlots{}
	l := NewTenantWaitLimiter(4, server)
	g.ask(l, "a", 4)
	g.ask(l, "b", 4)
	if n := g.running(); n != 8 {
		t.Fatalf("without a limit: %d running, want 8", n)
	}
	server.SetSize(1)
	g.ask(l, "c", 2)
	if n := g.running(); n != 1 {
		t.Fatalf("one slot: %d running, want 1", n)
	}
}
