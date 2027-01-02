package middleware

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// A sign-in over its budget is checked in a small bounded lane instead of
// being refused outright: first a look-up that makes no network request,
// then, only for a registered issuer and a key already held, the signature
// check. Both stages admit a few at once, fewer per organization, and a
// bounded number wait a short time for a place.
const (
	signInLanePlaces        = 8
	signInLanePlacesPerOrg  = 4
	signInLaneWaiting       = 200
	signInLaneWaitingPerOrg = 150
	signInLaneWait          = 2 * time.Second

	// Bodies read at once for sign-ins over the address budget.
	signInBodyReads      = signInLaneWaiting
	signInBodyReadsPerIP = signInLaneWaitingPerOrg
	signInBodyWait       = 3 * time.Second
)

// bodyReads bounds the body reads of sign-ins over the address budget.
type bodyReads struct {
	mu    sync.Mutex
	total int
	byIP  map[string]int
}

func (b *bodyReads) enter(ip string) (leave func(), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total >= signInBodyReads || b.byIP[ip] >= signInBodyReadsPerIP {
		return nil, false
	}
	b.total++
	b.byIP[ip]++
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.total--
		drop(b.byIP, ip)
	}, true
}

// readOverBudget reads the sign-in of a request over the address budget, or
// nothing when no read place is free or the body does not arrive in time. The
// connection of a request whose body was not read through is closed, so the
// server does not go on waiting for it.
func (l *CIExchangeRateLimiter) readOverBudget(w http.ResponseWriter, r *http.Request, ip string) CISignIn {
	leave, ok := l.reads.enter(ip)
	if !ok {
		w.Header().Set("Connection", "close")
		return CISignIn{}
	}
	defer leave()
	conn := http.NewResponseController(w)
	// Without deadline support the server's own read timeout applies.
	bounded := conn.SetReadDeadline(time.Now().Add(l.bodyWait)) == nil
	in, _, whole := readSignIn(r)
	if !whole || in.IDToken == "" {
		w.Header().Set("Connection", "close")
		return CISignIn{}
	}
	if bounded {
		// The whole body is here; the deadline must not outlive the read.
		_ = conn.SetReadDeadline(time.Time{})
	}
	return in
}

type signInLane struct {
	mu           sync.Mutex
	busy         int
	busyByOrg    map[string]int
	waiting      int
	waitingByOrg map[string]int
	// freed is closed and replaced when a place is given back.
	freed chan struct{}
}

func newSignInLane() *signInLane {
	return &signInLane{busyByOrg: map[string]int{}, waitingByOrg: map[string]int{}, freed: make(chan struct{})}
}

// enter takes a place for the organization, waiting at most wait.
func (l *signInLane) enter(ctx context.Context, org string, wait time.Duration) (leave func(), ok bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	l.mu.Lock()
	defer l.mu.Unlock()
	queued := false
	defer func() {
		if queued {
			l.waiting--
			drop(l.waitingByOrg, org)
		}
	}()
	for l.busy >= signInLanePlaces || l.busyByOrg[org] >= signInLanePlacesPerOrg {
		if !queued {
			if l.waiting >= signInLaneWaiting || l.waitingByOrg[org] >= signInLaneWaitingPerOrg {
				return nil, false
			}
			queued = true
			l.waiting++
			l.waitingByOrg[org]++
		}
		freed := l.freed
		l.mu.Unlock()
		expired := false
		select {
		case <-freed:
		case <-timer.C:
			expired = true
		case <-ctx.Done():
			expired = true
		}
		l.mu.Lock()
		if expired {
			return nil, false
		}
	}
	l.busy++
	l.busyByOrg[org]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.busy--
		drop(l.busyByOrg, org)
		close(l.freed)
		l.freed = make(chan struct{})
	}, true
}

func drop(m map[string]int, k string) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}

// admitOverBudget reports whether a sign-in over its budget is valid.
func (l *CIExchangeRateLimiter) admitOverBudget(ctx context.Context, in CISignIn) bool {
	if l.precheck == nil || in.IDToken == "" {
		return false
	}
	leave, ok := l.lookups.enter(ctx, in.TenantID, l.laneWait)
	if !ok {
		return false
	}
	verify := func() func(context.Context) bool {
		defer leave()
		return l.precheck(ctx, in)
	}()
	if verify == nil {
		return false
	}
	leave, ok = l.checks.enter(ctx, in.TenantID, l.laneWait)
	if !ok {
		return false
	}
	defer leave()
	return verify(ctx)
}
