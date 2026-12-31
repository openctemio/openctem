package handler

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The escalation job leaves a held finding alone, so its stored SLA status can
// still say on track after the date passed. What is reported follows the date.
func TestEscalation_HeldFindingPastDeadline(t *testing.T) {
	past, ahead := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for name, tc := range map[string]struct {
		status   vulnerability.FindingStatus
		deadline time.Time
		stored   vulnerability.SLAStatus
		want     string
	}{
		"held, date passed":   {vulnerability.FindingStatusNew, past, vulnerability.SLAStatusOnTrack, "overdue"},
		"warned, date passed": {vulnerability.FindingStatusInProgress, past, vulnerability.SLAStatusWarning, "overdue"},
		"date ahead":          {vulnerability.FindingStatusNew, ahead, vulnerability.SLAStatusOnTrack, "on_track"},
		"closed in time":      {vulnerability.FindingStatusResolved, past, vulnerability.SLAStatusOnTrack, "on_track"},
	} {
		f := vulnerability.ReconstituteFinding(vulnerability.FindingData{
			ID: shared.NewID(), TenantID: shared.NewID(), Status: tc.status, Severity: vulnerability.SeverityHigh,
			SLADeadline: &tc.deadline, SLAStatus: tc.stored,
		})
		if got := toFindingResponse(f, noSecrets(t, f)).SLAStatus; got != tc.want {
			t.Errorf("%s: sla_status = %q, want %q", name, got, tc.want)
		}
	}
}
