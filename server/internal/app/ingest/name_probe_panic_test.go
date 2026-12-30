package ingest

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// panicProber classifies every name as resolving, except one it panics on.
type panicProber struct{ bad string }

func (p panicProber) Probe(_ context.Context, name string) NameClass {
	if name == p.bad {
		panic("probe failed on " + name)
	}
	return NameResolves
}

// A probe that panics on one name of a sensor report is recovered and
// counted: that name stays unknown (as after a resolver error), the other
// names are still classified, and the process keeps running.
func TestProbeNames_PanicInOneProbeIsRecovered(t *testing.T) {
	counter := metrics.PanicsRecoveredTotal.WithLabelValues("ingest_name_probe")
	before := testutil.ToFloat64(counter)

	names := []string{"a.example.com", "bad.example.com", "c.example.com"}
	got := probeNames(context.Background(), logger.NewNop(), panicProber{bad: "bad.example.com"}, names)

	if got["a.example.com"] != NameResolves || got["c.example.com"] != NameResolves {
		t.Fatalf("classes = %v: the other names must still be classified", got)
	}
	if c, ok := got["bad.example.com"]; ok && c != NameUnknown {
		t.Fatalf("the panicking name is %v, want unknown", c)
	}
	if n := testutil.ToFloat64(counter) - before; n != 1 {
		t.Fatalf("panics recovered = %v, want 1", n)
	}
}
