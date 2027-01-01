package middleware

import (
	"context"
	"sync/atomic"
)

// ServerSlots caps how many guarded requests of all tenants together run at
// the same time in this process. The zero value sets no limit.
type ServerSlots struct {
	slots atomic.Pointer[chan struct{}]
}

// SetSize sets the number of slots; n <= 0 sets no limit. Requests already
// running keep the slot they took.
func (s *ServerSlots) SetSize(n int) {
	if n <= 0 {
		s.slots.Store(nil)
		return
	}
	c := make(chan struct{}, n)
	s.slots.Store(&c)
}

// acquire waits for a slot until ctx ends. It returns the slot's channel, to
// give the slot back to (nil when there is no limit), and whether it got one.
func (s *ServerSlots) acquire(ctx context.Context) (chan struct{}, bool) {
	p := s.slots.Load()
	if p == nil {
		return nil, true
	}
	select {
	case *p <- struct{}{}:
		return *p, true
	case <-ctx.Done():
		return nil, false
	}
}
