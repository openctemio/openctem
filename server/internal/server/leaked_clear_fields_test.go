package server

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/leakedsecretpolicy"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A count that never ends is given up after the limit and said in the log.
func TestLogLeakedClearFields(t *testing.T) {
	run := func(count func(context.Context) (leakedsecretpolicy.ClearFields, error)) string {
		t.Helper()
		var out bytes.Buffer
		done := make(chan struct{})
		go func() {
			defer close(done)
			logLeakedClearFields(t.Context(), count, 20*time.Millisecond, logger.New(logger.Config{Level: "info", Format: "json", Output: &out}))
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the count holds up the start")
		}
		return out.String()
	}
	if got := run(func(ctx context.Context) (leakedsecretpolicy.ClearFields, error) {
		<-ctx.Done()
		return leakedsecretpolicy.ClearFields{}, ctx.Err()
	}); !strings.Contains(got, "could not be counted") {
		t.Errorf("a count without an end: %q", got)
	}
	if got := run(func(context.Context) (leakedsecretpolicy.ClearFields, error) {
		return leakedsecretpolicy.ClearFields{Accounts: 3, Organizations: 2}, nil
	}); !strings.Contains(got, `"accounts":3`) || !strings.Contains(got, `"organizations":2`) {
		t.Errorf("three accounts: %q", got)
	}
	if got := run(func(context.Context) (leakedsecretpolicy.ClearFields, error) {
		return leakedsecretpolicy.ClearFields{}, nil
	}); got != "" {
		t.Errorf("nothing to say: %q", got)
	}
}
