package handler

import (
	"testing"
	"time"

	slaapp "github.com/openctemio/openctem/server/internal/app/sla"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	sladom "github.com/openctemio/openctem/server/pkg/domain/sla"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A date later than clock start plus the window is flagged, so the page does
// not name a number of days that does not lead to it.
func TestSLABasis_LaterThanWindow(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour)
	for name, tc := range map[string]struct {
		after          time.Duration
		later, earlier bool
	}{
		"on the window": {after: 5 * 24 * time.Hour},
		"later":         {after: 8 * 24 * time.Hour, later: true},
		"earlier":       {after: 3 * 24 * time.Hour, earlier: true},
	} {
		deadline := start.Add(tc.after)
		f := vulnerability.ReconstituteFinding(vulnerability.FindingData{
			ID: shared.NewID(), TenantID: shared.NewID(), Status: vulnerability.FindingStatusNew,
			Severity: vulnerability.SeverityHigh, FirstDetectedAt: start, SLADeadline: &deadline,
		})
		got := slaBasisResponse(&slaapp.Explanation{Basis: slaapp.BasisSeverity, Days: 5}, f, sladom.Clock{})
		if got.Later != tc.later || got.Earlier != tc.earlier {
			t.Errorf("%s: later = %v, earlier = %v, want %v, %v", name, got.Later, got.Earlier, tc.later, tc.earlier)
		}
	}
}
