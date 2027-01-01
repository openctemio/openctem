package middleware

import (
	"context"
	"net/http"
	"sync"

	"github.com/openctemio/openctem/server/pkg/apierror"
)

// TenantWaitLimiter caps how many requests of one tenant run a guarded
// handler at the same time. Unlike TenantConcurrencyLimiter it queues the
// extra requests (until their context ends) instead of refusing them: it
// guards tenant-wide aggregate reads, which a dashboard fires in bursts, so
// that one tenant's burst cannot take every database connection from the
// others. Requests may also need a slot of the whole server (ServerSlots), so
// that many tenants together cannot do it either.
type TenantWaitLimiter struct {
	max    int
	server []*ServerSlots
	mu     sync.Mutex
	slots  map[string]chan struct{}
}

// NewTenantWaitLimiter returns a limiter allowing maxInFlight requests per
// tenant; maxInFlight <= 0 disables it. A request then also takes a slot of
// each of server, in the order given. Every limiter must name shared slots in
// the same order, or two requests could wait for each other.
func NewTenantWaitLimiter(maxInFlight int, server ...*ServerSlots) *TenantWaitLimiter {
	return &TenantWaitLimiter{max: maxInFlight, server: server, slots: map[string]chan struct{}{}}
}

func (l *TenantWaitLimiter) tenantSlots(tenantID string) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.slots[tenantID]
	if !ok {
		s = make(chan struct{}, l.max)
		l.slots[tenantID] = s
	}
	return s
}

// acquire waits for a slot of the tenant, then for the server's. The tenant's
// comes first: a burst of one tenant then holds only its own few places in
// the server's queue. release gives back every slot taken; when ctx ends
// first, acquire has done so already.
func (l *TenantWaitLimiter) acquire(ctx context.Context, tid string) (release func(), ok bool) {
	taken := make([]chan struct{}, 0, 1+len(l.server))
	release = func() {
		for i := len(taken) - 1; i >= 0; i-- {
			<-taken[i]
		}
	}
	own := l.tenantSlots(tid)
	select {
	case own <- struct{}{}:
		taken = append(taken, own)
	case <-ctx.Done():
		return nil, false
	}
	for _, s := range l.server {
		slot, got := s.acquire(ctx)
		if !got {
			release()
			return nil, false
		}
		if slot != nil {
			taken = append(taken, slot)
		}
	}
	return release, true
}

// Middleware runs next once the tenant, and the server, have a free slot. A
// request whose context ends while it waits gets 503 with Retry-After.
func (l *TenantWaitLimiter) Middleware() func(http.Handler) http.Handler {
	if l == nil || l.max <= 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tid := GetTenantID(r.Context())
			if tid == "" {
				next.ServeHTTP(w, r)
				return
			}
			release, ok := l.acquire(r.Context(), tid)
			if !ok {
				w.Header().Set("Retry-After", "5")
				apierror.New(http.StatusServiceUnavailable, "BUSY", "Too many concurrent reports for this organization; try again shortly").WriteJSON(w)
				return
			}
			defer release()
			next.ServeHTTP(w, r)
		})
	}
}
