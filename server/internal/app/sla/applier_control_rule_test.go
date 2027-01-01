package sla

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// windowCalc is due a fixed window after the start it is given.
type windowCalc struct{ window time.Duration }

func (c windowCalc) CalculateSLADeadlineForPriority(_ context.Context, _, _, _ string,
	_ vulnerability.Severity, from time.Time) (time.Time, error) {
	return from.Add(c.window), nil
}

// A finding that moves up because controls stopped lowering gets its window
// counted from today, never from a first detection long ago.
func TestApplier_ControlRiseNeverOverdue(t *testing.T) {
	now := time.Now().UTC()
	window := 15 * 24 * time.Hour
	far, near := now.Add(90*24*time.Hour), now.Add(24*time.Hour)
	for name, tc := range map[string]struct {
		old  *time.Time
		want time.Time
	}{
		"no date yet": {nil, now.Add(window)},
		"later date":  {&far, now.Add(window)},
		"date kept":   {&near, near},
	} {
		f := vulnerability.ReconstituteFinding(vulnerability.FindingData{
			ID: shared.NewID(), TenantID: shared.NewID(), AssetID: shared.NewID(),
			Severity: vulnerability.SeverityCritical, Status: vulnerability.FindingStatusNew,
			FirstDetectedAt: now.Add(-365 * 24 * time.Hour), CreatedAt: now.Add(-365 * 24 * time.Hour),
			SLADeadline: tc.old,
		})
		ctx := scoring.WithControlRule(context.Background())
		if err := NewApplier(windowCalc{window}).ApplyBatch(ctx, shared.NewID(), []*vulnerability.Finding{f}); err != nil {
			t.Fatal(err)
		}
		got := f.SLADeadline()
		if got == nil || got.Sub(tc.want).Abs() > time.Minute {
			t.Errorf("%s: due %v, want %v", name, got, tc.want)
		}
	}
}
