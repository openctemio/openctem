package retest

import (
	"strconv"
	"testing"
)

// A refusal answer can be a block rather than a fix, so it is a weak fix that
// a person confirms. A successful answer, or a removed exposed page, is not.
func TestWeakConfirmedFix(t *testing.T) {
	other := Class{}
	exposed := Class{Exposure: true}
	deniedBefore := Class{Exposure: true, PriorAccessDenied: true}
	cases := []struct {
		name   string
		status int
		cls    Class
		weak   bool
	}{
		{"200", 200, other, false},
		{"204", 204, other, false},
		{"exposure 200", 200, exposed, false},
		{"exposure 404 is a removed page", 404, exposed, false},
		{"exposure 410 is a removed page", 410, exposed, false},
		{"404", 404, other, true},
		{"410", 410, other, true},
		{"400", 400, other, true},
		{"406", 406, other, true},
		{"451", 451, other, true},
		{"exposure 400", 400, exposed, true},
		{"exposure 406", 406, exposed, true},
		{"exposure denied twice, 403", 403, deniedBefore, true},
		{"exposure denied twice, 401", 401, deniedBefore, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := decideNotMatched(AnalyzeAttempt(attempt(matchedAt, c.status), matchedAt), matchedAt, true, "", c.cls)
			if v.Outcome != OutcomeConfirmedFixed {
				t.Fatalf("status %s: outcome = %s (%s)", strconv.Itoa(c.status), v.Outcome, v.Reason)
			}
			if v.Weak != c.weak {
				t.Errorf("weak = %v, want %v (%s)", v.Weak, c.weak, v.Reason)
			}
		})
	}
}

// The template and custom-check gates keep the mark on a fix they let through.
func TestWeakSurvivesDriftAndCalibration(t *testing.T) {
	v := decideNotMatched(AnalyzeAttempt(attempt(matchedAt, 404), matchedAt), matchedAt, true, "", Class{})
	const d = "sha256:0123456789abcdef"
	if got := ApplyTemplateDrift(v, d, d, true); got.Outcome != OutcomeConfirmedFixed || !got.Weak {
		t.Errorf("after drift: %+v", got)
	}
	if got := ApplyCheckCalibration(v, d, d, d); got.Outcome != OutcomeConfirmedFixed || !got.Weak {
		t.Errorf("after calibration: %+v", got)
	}
}
