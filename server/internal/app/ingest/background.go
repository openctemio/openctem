package ingest

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/safego"
)

// backgroundWork is what the service does beside the ingest that started it:
// audit events, the totals of a sensor, notices, the release of held results.
// The zero value is ready.
type backgroundWork struct {
	mu      sync.Mutex
	running map[string]int // by name
	total   int
	// idle is closed when total falls back to 0.
	idle chan struct{}
	// stopped: nothing more is started beside its caller.
	stopped bool
	// cancels end the work that need not finish.
	cancels map[*context.CancelFunc]struct{}
}

// begin counts a piece of work and reports whether it may run beside its caller.
func (b *backgroundWork) begin(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total == 0 {
		b.running, b.idle = map[string]int{}, make(chan struct{})
	}
	b.total++
	b.running[name]++
	return !b.stopped
}

func (b *backgroundWork) end(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total--
	if b.running[name]--; b.running[name] == 0 {
		delete(b.running, name)
	}
	if b.total == 0 {
		close(b.idle)
	}
}

// wait returns when nothing runs, or with the error of ctx.
func (b *backgroundWork) wait(ctx context.Context) error {
	b.mu.Lock()
	total, idle := b.total, b.idle
	b.mu.Unlock()
	if total == 0 {
		return nil
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// stop ends what need not finish and starts nothing more.
func (b *backgroundWork) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
	for cancel := range b.cancels {
		(*cancel)()
	}
}

// left is how much still runs, and "name=count" of each kind.
func (b *backgroundWork) left() (int, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	kinds := make([]string, 0, len(b.running))
	for name, n := range b.running {
		kinds = append(kinds, fmt.Sprintf("%s=%d", name, n))
	}
	slices.Sort(kinds)
	return b.total, strings.Join(kinds, ",")
}

// background runs fn beside its caller. Once the service stops, the caller does it
// itself: nothing is lost and nothing starts behind the wait.
func (s *Service) background(name string, fn func()) {
	run := func() {
		defer s.inBackground.end(name)
		fn()
	}
	if s.inBackground.begin(name) {
		safego.Go(s.logger, name, run)
		return
	}
	_ = safego.Run(s.logger, name, run)
}

// backgroundUntilStop is background for work that something else does again later:
// it has at most this long, and StopBackground cancels it.
func (s *Service) backgroundUntilStop(name string, limit time.Duration, fn func(context.Context)) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	b := &s.inBackground
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		cancel()
		return
	}
	if b.cancels == nil {
		b.cancels = map[*context.CancelFunc]struct{}{}
	}
	b.cancels[&cancel] = struct{}{}
	b.mu.Unlock()
	s.background(name, func() {
		defer func() {
			b.mu.Lock()
			delete(b.cancels, &cancel)
			b.mu.Unlock()
			cancel()
		}()
		fn(ctx)
	})
}

// WaitBackground returns when nothing runs beside an ingest any more, or with the
// error of ctx.
func (s *Service) WaitBackground(ctx context.Context) error {
	return s.inBackground.wait(ctx)
}

// StopBackground lets the writes under way finish before the process ends. Call it
// when nothing sends results any more and before the database closes. It returns
// with ctx at the latest and logs what is dropped then.
func (s *Service) StopBackground(ctx context.Context) {
	if s == nil {
		return
	}
	s.inBackground.stop()
	if s.inBackground.wait(ctx) == nil {
		return
	}
	if n, kinds := s.inBackground.left(); n > 0 {
		s.logger.Error("the process stops before these background writes ended; they are dropped", "dropped", n, "kinds", kinds)
	}
}
