// Package answerfloor gives the answers of a sign-in or a sign-up a common
// shortest time.
//
// What such a request does after the password check depends on what the
// installation knows about the address (a counter to write, an audit entry, or
// nothing), and that work takes time. Waiting until a fixed time after the check
// makes the work invisible as long as it is shorter than the floor. When it is
// longer (a slow or overloaded database), the answer comes when the work is done
// and the difference shows again: this narrows what the time tells, it does not
// promise that nothing can be measured.
package answerfloor

import (
	"context"
	"time"
)

// SignIn is the floor of refused sign-ins and of sign-ups, counted from the end
// of the password check: well above the few short statements that follow it.
const SignIn = 100 * time.Millisecond

// Floor holds an answer back until its shortest time has passed. A nil Floor
// holds nothing back.
type Floor struct {
	min  time.Duration
	now  func() time.Time
	wait func(ctx context.Context, d time.Duration)
}

// New returns a floor of min on the system clock.
func New(min time.Duration) *Floor { return NewWithClock(min, time.Now, sleep) }

// NewWithClock returns a floor of min with the given clock and wait; tests use it.
func NewWithClock(min time.Duration, now func() time.Time, wait func(context.Context, time.Duration)) *Floor {
	return &Floor{min: min, now: now, wait: wait}
}

// Now is the moment to pass to Hold.
func (f *Floor) Now() time.Time {
	if f == nil {
		return time.Time{}
	}
	return f.now()
}

// Hold returns when the floor has passed since the given moment, or at once
// when it already has, when the moment is zero (no password was checked), or
// when ctx ends. The caller must hold no database connection, transaction or
// lock: a waiting request costs one timer.
func (f *Floor) Hold(ctx context.Context, since time.Time) {
	if f == nil || since.IsZero() {
		return
	}
	if d := f.min - f.now().Sub(since); d > 0 {
		f.wait(ctx, d)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}
