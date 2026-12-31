package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

type readRig struct {
	t       *testing.T
	started chan struct{}
	release chan struct{}
	asked   sync.WaitGroup
}

func newReadRig(t *testing.T, maxOpenConns int) *readRig {
	setReadSlots(maxOpenConns)
	g := &readRig{t: t, started: make(chan struct{}, 256), release: make(chan struct{})}
	// The limiters are shared by all tests: the next one starts when every
	// request of this one has given its slots back.
	t.Cleanup(func() { close(g.release); g.asked.Wait(); setReadSlots(0) })
	return g
}

func readRequest(tenant string, wait time.Duration) (*http.Request, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), middleware.TenantIDKey, tenant), wait)
	return httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx), cancel
}

// ask sends n requests that stay in the handler and returns how many got in.
func (g *readRig) ask(l *middleware.TenantWaitLimiter, tenant string, n int) int {
	h := l.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { g.started <- struct{}{}; <-g.release }))
	for range n {
		g.asked.Go(func() {
			r, cancel := readRequest(tenant, 10*time.Second)
			defer cancel()
			h.ServeHTTP(httptest.NewRecorder(), r)
		})
	}
	in := 0
	for {
		select {
		case <-g.started:
			in++
		case <-time.After(150 * time.Millisecond):
			return in
		}
	}
}

func (g *readRig) status(l *middleware.TenantWaitLimiter, tenant string) int {
	r, cancel := readRequest(tenant, 100*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	l.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(rec, r)
	return rec.Code
}

// Figures that take seconds, of any number of organizations, leave room for
// the findings list of every one of them.
func TestReadSlots_FiguresDoNotStarveLists(t *testing.T) {
	g := newReadRig(t, 25)
	figures := 0
	for _, tenant := range []string{"rs-a", "rs-b", "rs-c", "rs-d", "rs-e"} {
		figures += g.ask(heavyReads, tenant, 20)
	}
	if figures != 7 {
		t.Fatalf("figures running together: %d, want 7 (half of the 15 slots)", figures)
	}
	for _, tenant := range []string{"rs-a", "rs-e", "rs-f"} {
		if got := g.status(listReads, tenant); got != http.StatusOK {
			t.Fatalf("list of %s beside the figures: %d, want 200", tenant, got)
		}
	}
}

// One organization that asks for everything at once leaves slots of both
// kinds to the others.
func TestReadSlots_OneOrganizationDoesNotStarveAnother(t *testing.T) {
	g := newReadRig(t, 25)
	if n := g.ask(heavyReads, "rs-big", 50) + g.ask(listReads, "rs-big", 50); n != heavyReadSlots+listReadSlots {
		t.Fatalf("one organization holds %d slots, want %d", n, heavyReadSlots+listReadSlots)
	}
	if got := g.status(heavyReads, "rs-small"); got != http.StatusOK {
		t.Fatalf("figures of another organization: %d, want 200", got)
	}
	if got := g.status(listReads, "rs-small"); got != http.StatusOK {
		t.Fatalf("list of another organization: %d, want 200", got)
	}
}

// All organizations together never hold more than about 60 % of the
// connection pool: the rest of the product keeps connections.
func TestReadSlots_NeverTakeThePool(t *testing.T) {
	for _, pool := range []struct{ conns, want int }{{25, 15}, {50, 30}, {10, 6}, {4, 2}} {
		t.Run(strconv.Itoa(pool.conns), func(t *testing.T) {
			g := newReadRig(t, pool.conns)
			n := 0
			for i := range 12 {
				tenant := "rs-pool-" + string(rune('a'+i))
				n += g.ask(heavyReads, tenant, 6) + g.ask(listReads, tenant, 6)
			}
			if n != pool.want {
				t.Errorf("%d reads together, want %d", n, pool.want)
			}
			if got := g.status(listReads, "rs-late"); got != http.StatusServiceUnavailable {
				t.Errorf("all slots taken: %d, want 503", got)
			}
		})
	}
}
