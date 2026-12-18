package securityoverview

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func switchByID(t *testing.T, list []Switch, id string) Switch {
	t.Helper()
	for _, s := range list {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("switch %s missing from %+v", id, list)
	return Switch{}
}

// An organization that never chose anything has no tightened switch; one
// that turned rules on sees them tightened with who changed the setting.
func TestSwitches_DefaultsAndTightened(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	defaults := tenant.DefaultSettings()
	for _, s := range Switches(defaults, false, "quarantine", nil, now) {
		if s.Tightened {
			t.Errorf("never chosen: %s is tightened (%s)", s.ID, s.State)
		}
		if s.Link == "" || s.Group == "" {
			t.Errorf("%s has no link or group", s.ID)
		}
		if s.ChangedBy != "" || s.ChangedAt != nil {
			t.Errorf("%s names a change nobody made", s.ID)
		}
	}

	tight := tenant.DefaultSettings()
	tight.FindingApprovals.FPApproval = "all"
	tight.Closure.Mode = tenant.ClosingModeReview
	tight.Closure.ProofToClose = tenant.ProofCritical
	tight.Security.AllowSensorCustomTemplates = false
	tight.Scope.ReviewBeforeInventory = true
	tight.APIKeys.MaxLifetimeDays = 90
	tight.Security.HighRiskSecondApprover = true
	at := now.Add(-time.Hour)
	changes := map[string]LastChange{
		string(audit.ActionFindingApprovalSettingsChanged): {Actor: "owner@example.com", At: at},
	}
	list := Switches(tight, true, "quarantine", changes, now)
	for _, id := range []string{SwitchFPLevel, SwitchClosingMode, SwitchProofToClose, SwitchReviewBeforeInv, SwitchAPIKeyLifetime, SwitchSecondApprover, SwitchResultsQuarantine} {
		if !switchByID(t, list, id).Tightened {
			t.Errorf("%s: want tightened", id)
		}
	}
	fp := switchByID(t, list, SwitchFPLevel)
	if fp.State != "all" || fp.ChangedBy != "owner@example.com" || fp.ChangedAt == nil || !fp.ChangedAt.Equal(at) {
		t.Errorf("fp level = %+v, want all, changed by the owner", fp)
	}
	if switchByID(t, list, SwitchAcceptLevel).Tightened {
		t.Error("accept level untouched must not read tightened")
	}
}
