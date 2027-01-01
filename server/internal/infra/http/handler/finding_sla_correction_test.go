package handler

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	sladom "github.com/openctemio/openctem/server/pkg/domain/sla"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A correction is told only while the finding still carries the date it put back.
func TestSLACorrectionResponse(t *testing.T) {
	to := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	clock := sladom.Clock{Correction: &sladom.Correction{Bug: "b", From: to.AddDate(0, 0, -10), To: to}}
	for name, tc := range map[string]struct {
		deadline time.Time
		told     bool
	}{
		"the corrected date": {to.Add(400 * time.Millisecond), true},
		"changed since":      {to.AddDate(0, 0, -1), false},
	} {
		f := vulnerability.ReconstituteFinding(vulnerability.FindingData{
			ID: shared.NewID(), TenantID: shared.NewID(), Status: vulnerability.FindingStatusNew,
			Severity: vulnerability.SeverityHigh, SLADeadline: &tc.deadline,
		})
		if got := slaCorrectionResponse(clock, f); (got != nil) != tc.told {
			t.Errorf("%s: correction = %+v, want told %v", name, got, tc.told)
		}
	}
}
