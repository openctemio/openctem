package lookupjob

import (
	"slices"
	"sync"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// line is who waits for a place: per capability, the organization served
// longest ago goes first, and within one the asker that came first. The
// places themselves are counted in the database, for all replicas.
type line struct {
	mu      sync.Mutex
	waiting []*waiter
	turn    uint64
	last    map[lineKey]uint64 // the turn an organization was served last
}

type lineKey struct {
	capability string
	tenant     shared.ID
}

type waiter struct{ key lineKey }

func (l *line) join(capability string, tenant shared.ID) *waiter {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := &waiter{key: lineKey{capability, tenant}}
	l.waiting = append(l.waiting, w)
	return w
}

func (l *line) leave(w *waiter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waiting = slices.DeleteFunc(l.waiting, func(x *waiter) bool { return x == w })
	if len(l.waiting) == 0 { // nobody to compare with: forget who was served
		l.last = nil
	}
}

// first reports whether it is w's turn.
func (l *line) first(w *waiter) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	var next *waiter
	for _, x := range l.waiting {
		if x.key.capability == w.key.capability && (next == nil || l.last[x.key] < l.last[next.key]) {
			next = x
		}
	}
	return next == w
}

func (l *line) served(w *waiter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last = map[lineKey]uint64{}
	}
	l.turn++
	l.last[w.key] = l.turn
}

// waits reports whether anybody waits for a place.
func (l *line) waits() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.waiting) > 0
}
