package tenant

import (
	"testing"
	"time"
)

// Raising the false-positive level is immediate; lowering waits 24 hours and
// is canceled by choosing a level at or above the one in force.
func TestFindingApprovalSettings_SetFPApproval(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	s := FindingApprovalSettings{FPApproval: "all"}
	if got := s.EffectiveFPApproval(now); got != "all" {
		t.Fatalf("saved all: %s", got)
	}
	if err := s.SetFPApproval("off", now); err != nil {
		t.Fatal(err)
	}
	if s.EffectiveFPApproval(now) != "all" || s.PendingFPApproval != "off" || !s.PendingFPApprovalAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("lowering applied at once: %+v", s)
	}
	if got := s.EffectiveFPApproval(now.Add(24 * time.Hour)); got != "off" {
		t.Fatalf("after 24 hours: %s", got)
	}
	// From off (in force) up to high_and_above: immediate.
	later := now.Add(25 * time.Hour)
	if err := s.SetFPApproval("high_and_above", later); err != nil {
		t.Fatal(err)
	}
	if s.EffectiveFPApproval(later) != "high_and_above" || s.PendingFPApproval != "" {
		t.Fatalf("raising: %+v", s)
	}
	if err := s.SetFPApproval("sometimes", later); err == nil {
		t.Fatal("unknown level accepted")
	}
	s.SecondLookPercent = 11
	if _, err := s.Normalized(); err == nil {
		t.Fatal("second_look_percent above 10 accepted")
	}
}

// Lowering the second-look share waits 24 hours; raising it is immediate.
func TestFindingApprovalSettings_SetSecondLookPercent(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	var s FindingApprovalSettings
	if err := s.SetSecondLookPercent(5, now); err != nil || s.EffectiveSecondLookPercent(now) != 5 {
		t.Fatalf("raise: %v %+v", err, s)
	}
	if err := s.SetSecondLookPercent(0, now); err != nil {
		t.Fatal(err)
	}
	if s.EffectiveSecondLookPercent(now) != 5 || s.EffectiveSecondLookPercent(now.Add(24*time.Hour)) != 0 {
		t.Fatalf("lowering applied too early or never: %+v", s)
	}
	if err := s.SetSecondLookPercent(11, now); err == nil {
		t.Fatal("11 accepted")
	}
}

// An organization that never saved a level gets the default (off: one
// person decides) for false positives and accepted risks; a saved level,
// "all" included, is kept exactly; raising from the default is immediate
// and lowering a saved level still waits 24 hours.
func TestFindingApprovalSettings_DefaultIsOnePerson(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var unset FindingApprovalSettings
	if got := unset.EffectiveFPApproval(now); got != FPApprovalOff {
		t.Fatalf("unset false-positive level: %s, want off", got)
	}
	if got := unset.EffectiveAcceptApproval(now); got != FPApprovalOff {
		t.Fatalf("unset risk acceptance level: %s, want off", got)
	}
	if unset.FPApprovalChosen() || unset.AcceptApprovalChosen() {
		t.Fatal("an unset level reads as chosen")
	}
	if FPApprovalDefault != FPApprovalOff {
		t.Fatalf("default level %s", FPApprovalDefault)
	}

	for _, saved := range []string{FPApprovalAll, FPApprovalHighAndAbove, FPApprovalOff} {
		s := FindingApprovalSettings{FPApproval: saved, AcceptApproval: saved}
		if s.EffectiveFPApproval(now) != saved || s.EffectiveAcceptApproval(now) != saved {
			t.Fatalf("saved %s not kept: %+v", saved, s)
		}
		if !s.FPApprovalChosen() || !s.AcceptApprovalChosen() {
			t.Fatalf("saved %s reads as unset", saved)
		}
	}

	// Raising from the default applies at once.
	s := unset
	if err := s.SetFPApproval(FPApprovalAll, now); err != nil {
		t.Fatal(err)
	}
	if s.EffectiveFPApproval(now) != FPApprovalAll || s.PendingFPApproval != "" {
		t.Fatalf("raising from the default: %+v", s)
	}
	// Lowering the saved level back waits 24 hours, as before.
	if err := s.SetFPApproval(FPApprovalOff, now); err != nil {
		t.Fatal(err)
	}
	if s.EffectiveFPApproval(now) != FPApprovalAll || s.EffectiveFPApproval(now.Add(FPApprovalLoweringDelay)) != FPApprovalOff {
		t.Fatalf("lowering a saved level: %+v", s)
	}
	// An empty value chosen reads as the default level.
	if got, err := ParseFPApprovalLevel(""); err != nil || got != FPApprovalDefault {
		t.Fatalf("empty level: %q %v", got, err)
	}
	// CancelPending leaves a never-chosen level unset.
	c := unset
	c.CancelPending(now)
	if c.FPApprovalChosen() || c.AcceptApprovalChosen() {
		t.Fatalf("cancel wrote the default down: %+v", c)
	}
}
