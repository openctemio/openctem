package safego

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestRun_RecoversAndCounts(t *testing.T) {
	before := testutil.ToFloat64(metrics.PanicsRecoveredTotal.WithLabelValues("safego-test"))
	err := Run(logger.NewNop(), "safego-test", func() { panic("boom") })
	if !errors.Is(err, ErrPanic) || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("Run = %v, want an ErrPanic naming the value", err)
	}
	if got := testutil.ToFloat64(metrics.PanicsRecoveredTotal.WithLabelValues("safego-test")) - before; got != 1 {
		t.Fatalf("panics recovered = %v, want 1", got)
	}
	if err := Run(nil, "safego-test", func() {}); err != nil {
		t.Fatalf("Run without a panic = %v", err)
	}
}

func TestRun_CapsTheValueOnACharacterBoundary(t *testing.T) {
	err := Run(nil, "safego-test", func() { panic(strings.Repeat("ệ", 400)) })
	msg := err.Error()
	if !utf8.ValidString(msg) || len(msg) > maxPanicValue+64 {
		t.Fatalf("capped panic value: %d bytes, valid=%v", len(msg), utf8.ValidString(msg))
	}
}

func TestGo_PanicDoesNotKillTheProcess(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	Go(logger.NewNop(), "safego-test", func() {
		defer wg.Done()
		panic(errors.New("boom"))
	})
	wg.Wait()
}

// A loop that wraps each tick in Run logs a panicking tick with its stack and
// keeps running the next ticks.
func TestRun_PerTickLoopKeepsRunning(t *testing.T) {
	var buf bytes.Buffer
	log := logger.New(logger.Config{Level: "debug", Format: "json", Output: &buf})
	ran := 0
	for tick := 0; tick < 3; tick++ {
		_ = Run(log, "safego-test", func() {
			ran++
			if tick == 1 {
				panic("tick failed")
			}
		})
	}
	if ran != 3 {
		t.Fatalf("ticks run = %d, want 3: the loop stopped at the panic", ran)
	}
	out := buf.String()
	if !strings.Contains(out, `"task":"safego-test"`) || !strings.Contains(out, "tick failed") {
		t.Fatalf("panic not logged with its task and value: %s", out)
	}
	if !strings.Contains(out, "TestRun_PerTickLoopKeepsRunning") {
		t.Fatalf("log carries no stack naming the panic site: %s", out)
	}
}

func TestWith_NilLoggerStaysNil(t *testing.T) {
	if With(nil, "k", "v") != nil {
		t.Fatal("With(nil) must stay nil")
	}
	if With(logger.NewNop(), "k", "v") == nil {
		t.Fatal("With(log) must return a logger")
	}
}
