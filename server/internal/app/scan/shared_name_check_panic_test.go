package scan

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// panicResolver panics on every lookup.
type panicResolver struct{}

func (panicResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	panic("resolver failed")
}

// A lookup that panics during the shared-sensor name check is recovered and
// fails the check: the name is never let through as public, and the process
// keeps running.
func TestNamesResolvingInternal_PanicFailsClosed(t *testing.T) {
	counter := metrics.PanicsRecoveredTotal.WithLabelValues("scan_shared_name_check")
	before := testutil.ToFloat64(counter)

	svc := &Service{logger: logger.NewNop(), zoneResolver: panicResolver{}}
	got, err := svc.namesResolvingInternal(context.Background(), []string{"www.example.com"})
	if !errors.Is(err, safego.ErrPanic) {
		t.Fatalf("namesResolvingInternal = %v, %v; want an error wrapping safego.ErrPanic", got, err)
	}
	if n := testutil.ToFloat64(counter) - before; n != 1 {
		t.Fatalf("panics recovered = %v, want 1", n)
	}
}
