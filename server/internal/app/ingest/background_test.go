package ingest

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

func loggedService() (*Service, *bytes.Buffer) {
	var out bytes.Buffer
	return &Service{logger: logger.New(logger.Config{Level: "debug", Format: "json", Output: &out})}, &out
}

func ended(t *testing.T) context.Context {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}

func TestBackground_WaitedFor(t *testing.T) {
	s, out := loggedService()
	if err := s.WaitBackground(ended(t)); err != nil {
		t.Fatalf("nothing runs: %v", err)
	}
	release := make(chan struct{})
	var wrote atomic.Bool
	s.background("ingest:test", func() {
		<-release
		wrote.Store(true)
	})
	if err := s.WaitBackground(ended(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("it still runs: %v", err)
	}
	time.AfterFunc(20*time.Millisecond, func() { close(release) })
	s.StopBackground(t.Context())
	if !wrote.Load() || strings.Contains(out.String(), "dropped") {
		t.Fatalf("wrote %v, log %s", wrote.Load(), out)
	}
}

// A write that hangs holds the stop as long as allowed, and one line says what is lost.
func TestBackground_HangingWriteIsLogged(t *testing.T) {
	s, out := loggedService()
	release := make(chan struct{})
	hang := func() { <-release }
	s.background("ingest:audit-log", hang)
	s.background("ingest:audit-log", hang)
	s.background("ingest:sensor-stats", hang)
	s.background("ingest:done", func() {})
	s.background("ingest:broken", func() { panic("boom") })
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	s.StopBackground(ctx)
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("held the stop for %s", took)
	}
	log := out.String()
	if strings.Count(log, "they are dropped") != 1 || !strings.Contains(log, `"dropped":3`) ||
		!strings.Contains(log, `"kinds":"ingest:audit-log=2,ingest:sensor-stats=1"`) {
		t.Errorf("log: %s", log)
	}
	close(release)
	if err := s.WaitBackground(t.Context()); err != nil {
		t.Error(err)
	}
}

// Once stopped, the caller does the work itself.
func TestBackground_AfterTheStop(t *testing.T) {
	s, _ := loggedService()
	s.StopBackground(t.Context())
	wrote := false
	s.background("ingest:test", func() { wrote = true })
	if !wrote {
		t.Error("the write is lost")
	}
	s.backgroundUntilStop("ingest:test", time.Minute, func(context.Context) { t.Error("started after the stop") })
}

// What something else does again later is ended, not waited for.
func TestBackground_StopEndsTheRelease(t *testing.T) {
	s, out := loggedService()
	started := make(chan struct{})
	s.backgroundUntilStop("ingest:release-held", 2*time.Minute, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		s.background("ingest:audit-log", func() {}) // what it had begun is still written
	})
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s.StopBackground(ctx)
	if ctx.Err() != nil || out.Len() != 0 {
		t.Errorf("%v, log %s", ctx.Err(), out)
	}
	if len(s.inBackground.cancels) != 0 {
		t.Error("it is still listed")
	}
}

// Work arrives while the service stops: every piece runs once (race detector).
func TestBackground_StartsDuringTheStop(t *testing.T) {
	s, _ := loggedService()
	const callers, each = 8, 200
	var ran atomic.Int32
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			for range each {
				s.background("ingest:test", func() { ran.Add(1) })
			}
		})
	}
	s.StopBackground(t.Context())
	wg.Wait()
	if err := s.WaitBackground(t.Context()); err != nil || ran.Load() != callers*each {
		t.Errorf("%v, %d ran", err, ran.Load())
	}
}
