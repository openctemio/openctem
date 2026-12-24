package finding

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The plan tells the fixer what the status engine will answer: whether a
// second person is needed, and never that a note is enough when it is not.
func TestBuildVerificationPlan_Fixer(t *testing.T) {
	lan, minh := shared.NewID(), shared.NewID()
	done := resolveEvidence{ChecklistComplete: true, ChecklistFresh: true}
	by := func(ev resolveEvidence, who shared.ID) resolveEvidence { ev.ChecklistCompletedBy = who; return ev }
	for name, c := range map[string]struct {
		caller shared.ID
		sev    vulnerability.Severity
		level  string
		other  bool
		ev     resolveEvidence
		want   bool
		proof  bool
	}{
		"none: a note is enough":           {lan, vulnerability.SeverityHigh, "none", true, resolveEvidence{}, false, true},
		"every: medium":                    {lan, vulnerability.SeverityMedium, "every", true, resolveEvidence{}, true, false},
		"every: someone else":              {minh, vulnerability.SeverityMedium, "every", true, resolveEvidence{}, false, true},
		"every: nobody else can":           {lan, vulnerability.SeverityMedium, "every", false, resolveEvidence{}, false, true},
		"high: own checklist":              {lan, vulnerability.SeverityHigh, "high", true, by(done, lan), true, false},
		"high: the other person's":         {lan, vulnerability.SeverityHigh, "high", true, by(done, minh), false, true},
		"high: a retest confirmed the fix": {lan, vulnerability.SeverityHigh, "high", true, resolveEvidence{RetestOutcome: "confirmed_fixed", RetestFresh: true}, false, true},
	} {
		p := buildVerificationPlan(verificationPlanInput{Status: vulnerability.FindingStatusFixApplied, Severity: c.sev,
			CallerID: c.caller, ProofToClose: c.level, Evidence: c.ev, Fixer: Fixer{UserID: lan, OtherVerifier: c.other}})
		if p.SecondPersonRequired != c.want || p.ProofPresent != c.proof {
			t.Errorf("%s: second person %v (want %v), proof %v (want %v)", name, p.SecondPersonRequired, c.want, p.ProofPresent, c.proof)
		}
	}
}
