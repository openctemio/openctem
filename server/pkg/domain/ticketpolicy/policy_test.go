package ticketpolicy

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestEvaluate(t *testing.T) {
	def := Default()
	off := Policy{MinSeverity: vulnerability.SeverityInfo}
	strict := Policy{MinSeverity: vulnerability.SeverityCritical, MinPriorityClass: "P0"}
	triaged := def
	triaged.CreateFromStatus = vulnerability.FindingStatusConfirmed
	fixing := def
	fixing.CreateFromStatus = vulnerability.FindingStatusInProgress
	cases := []struct {
		name   string
		p      Policy
		s      Signals
		pass   bool
		reason string
	}{
		{"medium passes the default", def, Signals{Severity: "medium", Open: true}, true, "severity"},
		{"low P3 is held", def, Signals{Severity: "low", PriorityClass: "P3", Open: true}, false, ReasonBelowThreshold},
		{"info is held", def, Signals{Severity: "info", Open: true}, false, ReasonBelowThreshold},
		{"low P1 passes by class", def, Signals{Severity: "low", PriorityClass: "P1", Open: true}, true, "priority_class"},
		{"low P2 passes by class (inclusive)", def, Signals{Severity: "low", PriorityClass: "p2", Open: true}, true, "priority_class"},
		{"low KEV passes", def, Signals{Severity: "low", InKEV: true, Open: true}, true, "kev"},
		{"KEV not always", Policy{MinSeverity: "high"}, Signals{Severity: "low", InKEV: true, Open: true}, false, ReasonBelowThreshold},
		{"closed critical is not ticketed", def, Signals{Severity: "critical", Open: false}, false, "not_open"},
		{"info floor lets none through", off, Signals{Severity: "none", Open: true}, true, "severity"},
		{"strict holds high P1", strict, Signals{Severity: "high", PriorityClass: "P1", Open: true}, false, ReasonBelowThreshold},
		{"strict passes P0", strict, Signals{Severity: "low", PriorityClass: "P0", Open: true}, true, "priority_class"},
		{"no class floor ignores class", Policy{MinSeverity: "high"}, Signals{Severity: "low", PriorityClass: "P0", Open: true}, false, ReasonBelowThreshold},
		// A held finding waits until it is checked, whatever it would pass on.
		{"held critical waits", def, Signals{Severity: "critical", InKEV: true, Open: true, Held: true}, false, VerdictHeld},
		{"held and closed is not ticketed", def, Signals{Severity: "critical", Open: false, Held: true}, false, "not_open"},
		// Create from a later status: a finding that passes waits until it
		// gets there; one below the thresholds stays below_threshold.
		{"default creates from new", def, Signals{Severity: "high", Open: true, Status: "new"}, true, "severity"},
		{"default ignores a missing status", def, Signals{Severity: "high", Open: true}, true, "severity"},
		{"default passes a pentest draft (as today)", def, Signals{Severity: "high", Open: true, Status: "draft"}, true, "severity"},
		{"triage first: new waits", triaged, Signals{Severity: "high", Open: true, Status: "new"}, false, ReasonWaitingStatus},
		{"triage first: confirmed passes", triaged, Signals{Severity: "high", Open: true, Status: "confirmed"}, true, "severity"},
		{"triage first: in progress is past it", triaged, Signals{Severity: "high", Open: true, Status: "in_progress"}, true, "severity"},
		{"triage first: fix applied is past it", triaged, Signals{Severity: "high", Open: true, Status: "fix_applied"}, true, "severity"},
		{"triage first: a draft waits", triaged, Signals{Severity: "high", Open: true, Status: "draft"}, false, ReasonWaitingStatus},
		{"triage first: KEV waits too", triaged, Signals{Severity: "low", InKEV: true, Open: true, Status: "new"}, false, ReasonWaitingStatus},
		{"triage first: below stays below", triaged, Signals{Severity: "info", Open: true, Status: "new"}, false, ReasonBelowThreshold},
		{"triage first: closed is not ticketed", triaged, Signals{Severity: "high", Open: false, Status: "resolved"}, false, "not_open"},
		{"triage first: held waits on the hold", triaged, Signals{Severity: "high", Open: true, Held: true, Status: "new"}, false, VerdictHeld},
		{"in progress: confirmed waits", fixing, Signals{Severity: "critical", Open: true, Status: "confirmed"}, false, ReasonWaitingStatus},
		{"in progress: in progress passes", fixing, Signals{Severity: "critical", Open: true, Status: "In_Progress"}, true, "severity"},
	}
	for _, c := range cases {
		v := c.p.Evaluate(c.s)
		if v.Pass != c.pass || v.Reason != c.reason {
			t.Errorf("%s: got %+v, want pass=%v reason=%s", c.name, v, c.pass, c.reason)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := []Policy{Default(), {MinSeverity: "info"}, {MinSeverity: "critical", MinPriorityClass: "P3", DailyCap: MaxDailyCap}}
	for _, p := range ok {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	bad := []Policy{{MinSeverity: ""}, {MinSeverity: "none"}, {MinSeverity: "high", MinPriorityClass: "P4"},
		{MinSeverity: "high", DailyCap: -1}, {MinSeverity: "high", DailyCap: MaxDailyCap + 1},
		{MinSeverity: "high", CreateFromStatus: "triaged"}, {MinSeverity: "high", CreateFromStatus: "fix_applied"},
		{MinSeverity: "high", CreateFromStatus: "resolved"}, {MinSeverity: "high", CreateFromStatus: "draft"}}
	for _, p := range bad {
		if err := p.Validate(); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%+v: want validation error, got %v", p, err)
		}
	}
	if n := (Policy{MinSeverity: " HIGH ", MinPriorityClass: " p1 "}).Normalize(); n.MinSeverity != "high" || n.MinPriorityClass != "P1" {
		t.Errorf("normalize: %+v", n)
	}
	if n := (Policy{MinSeverity: "high"}).Normalize(); n.CreateFromStatus != vulnerability.FindingStatusNew {
		t.Errorf("empty create_from_status must read as new: %+v", n)
	}
	if n := (Policy{MinSeverity: "high", CreateFromStatus: " Confirmed "}).Normalize(); n.CreateFromStatus != vulnerability.FindingStatusConfirmed || n.Validate() != nil {
		t.Errorf("normalize create_from_status: %+v", n)
	}
	if Default().CreateFromStatus != vulnerability.FindingStatusNew {
		t.Error("the default must create as soon as found")
	}
}

func TestAllowedLists(t *testing.T) {
	if got := (Policy{MinSeverity: "medium"}).AllowedSeverities(); len(got) != 3 || got[2] != "medium" {
		t.Errorf("medium: %v", got)
	}
	if got := (Policy{MinSeverity: "info"}).AllowedSeverities(); len(got) != 6 {
		t.Errorf("info: %v", got)
	}
	if got := (Policy{MinPriorityClass: "P1"}).AllowedClasses(); len(got) != 2 || got[1] != "P1" {
		t.Errorf("P1: %v", got)
	}
	if got := (Policy{}).AllowedClasses(); got != nil {
		t.Errorf("none: %v", got)
	}
}

func TestAllowedStatusesAndHoldFor(t *testing.T) {
	if got := Default().AllowedStatuses(); got != nil {
		t.Errorf("new: %v", got)
	}
	p := Policy{MinSeverity: "high", CreateFromStatus: vulnerability.FindingStatusConfirmed}
	if got := p.AllowedStatuses(); len(got) != 3 || got[0] != "confirmed" || got[2] != "fix_applied" {
		t.Errorf("confirmed: %v", got)
	}
	if r, d := p.HoldFor(Verdict{Reason: ReasonWaitingStatus}); r != ReasonWaitingStatus || d != "confirmed" {
		t.Errorf("waiting hold: %s %s", r, d)
	}
	if r, d := p.HoldFor(Verdict{Reason: ReasonBelowThreshold}); r != ReasonBelowThreshold || d != ReasonBelowThreshold {
		t.Errorf("below hold: %s %s", r, d)
	}
	if r, d := p.HoldFor(Verdict{Reason: VerdictHeld}); r != ReasonBelowThreshold || d != VerdictHeld {
		t.Errorf("held hold: %s %s", r, d)
	}
}
