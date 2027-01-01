package tenant

import (
	"encoding/json"
	"testing"
	"time"
)

var spNow = time.Date(2026, 12, 30, 7, 20, 0, 0, time.UTC)

func TestSecondPersonSwitch_OnAtOnceOffAfterADay(t *testing.T) {
	var s SecondPersonSettings
	if s.Saved(SecondPersonAssetOwner) != nil || s.EffectiveAt(SecondPersonAssetOwner, spNow) {
		t.Fatalf("never chosen: saved %v, want nil and off", s.Saved(SecondPersonAssetOwner))
	}
	if err := s.Set(SecondPersonAssetOwner, true, spNow); err != nil {
		t.Fatal(err)
	}
	if !s.EffectiveAt(SecondPersonAssetOwner, spNow) {
		t.Fatal("turning on must apply at once")
	}
	if err := s.Set(SecondPersonAssetOwner, false, spNow); err != nil {
		t.Fatal(err)
	}
	at := spNow.Add(24 * time.Hour)
	if got := s.PendingOffIn(SecondPersonAssetOwner, spNow); got == nil || !got.Equal(at) {
		t.Fatalf("pending at %v, want %v", got, at)
	}
	if !s.EffectiveAt(SecondPersonAssetOwner, at.Add(-time.Minute)) {
		t.Error("23:59 after turning off: still on")
	}
	if s.EffectiveAt(SecondPersonAssetOwner, at) {
		t.Error("24:00 after turning off: off")
	}

	// Saving again neither extends nor shortens the wait.
	if err := s.Set(SecondPersonAssetOwner, false, spNow.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := s.PendingOffIn(SecondPersonAssetOwner, spNow.Add(5*time.Hour)); got == nil || !got.Equal(at) {
		t.Errorf("re-save moved the time to %v, want %v", got, at)
	}

	// Keep on.
	if !s.CancelPending(SecondPersonAssetOwner, spNow.Add(6*time.Hour)) {
		t.Fatal("cancel of a waiting turn-off must report true")
	}
	if !s.EffectiveAt(SecondPersonAssetOwner, at.Add(time.Hour)) {
		t.Error("canceled turn-off: stays on")
	}
}

func TestSecondPersonSwitch_CancelAfterItsTimeKeepsItOff(t *testing.T) {
	var s SecondPersonSettings
	_ = s.Set(SecondPersonVerifyFix, true, spNow)
	_ = s.Set(SecondPersonVerifyFix, false, spNow)
	later := spNow.Add(25 * time.Hour)
	if s.CancelPending(SecondPersonVerifyFix, later) {
		t.Error("a matured turn-off cannot be canceled")
	}
	if s.EffectiveAt(SecondPersonVerifyFix, later) {
		t.Error("stays off")
	}
}

func TestSecondPersonSwitch_OffThatWasNeverOnNeedsNoWait(t *testing.T) {
	var s SecondPersonSettings
	if err := s.Set(SecondPersonBulkLimit, false, spNow); err != nil {
		t.Fatal(err)
	}
	if v := s.Saved(SecondPersonBulkLimit); v == nil || *v {
		t.Fatalf("saved %v, want explicit false", v)
	}
	if s.PendingOffIn(SecondPersonBulkLimit, spNow) != nil {
		t.Error("nothing was required, nothing waits")
	}
}

func TestSecondPersonSwitch_SettleWritesMaturedOnly(t *testing.T) {
	var s SecondPersonSettings
	for _, k := range []string{SecondPersonAssetOwner, SecondPersonVerifyFix} {
		_ = s.Set(k, true, spNow)
	}
	_ = s.Set(SecondPersonAssetOwner, false, spNow)
	_ = s.Set(SecondPersonVerifyFix, false, spNow.Add(time.Hour))
	got := s.Settle(spNow.Add(24 * time.Hour))
	if len(got) != 1 || got[0] != SecondPersonAssetOwner {
		t.Fatalf("settled %v, want asset_owner only", got)
	}
	if v := s.Saved(SecondPersonAssetOwner); v == nil || *v {
		t.Errorf("asset_owner saved %v, want false", v)
	}
	if v := s.Saved(SecondPersonVerifyFix); v == nil || !*v {
		t.Errorf("verify_fix saved %v, want still true", v)
	}
	if again := s.Settle(spNow.Add(24 * time.Hour)); len(again) != 0 {
		t.Errorf("settle twice: %v", again)
	}
}

func TestSecondPersonSwitch_RefusesAKeyStoredElsewhere(t *testing.T) {
	var s SecondPersonSettings
	for _, k := range []string{SecondPersonFPApproval, SecondPersonContentInstall, "nonsense"} {
		if err := s.Set(k, true, spNow); err == nil {
			t.Errorf("%s: want an error", k)
		}
	}
}

func TestProofToCloseLoweringWaitsADay(t *testing.T) {
	s := ClosureSettings{ProofToClose: ProofEvery}
	lower := ClosureSettings{ProofToClose: ProofCritical}
	if _, err := s.Choose(lower, spNow); err != nil {
		t.Fatal(err)
	}
	day := spNow.Add(24 * time.Hour)
	if got := s.EffectiveAt(day.Add(-time.Minute)).EffectiveProofToClose(); got != ProofEvery {
		t.Errorf("23:59: %s, want every", got)
	}
	if got := s.EffectiveAt(day).EffectiveProofToClose(); got != ProofCritical {
		t.Errorf("24:00: %s, want critical", got)
	}
	view := s.ViewAt(spNow)
	if view.PendingProofToClose != ProofCritical || view.PendingProofAt == nil || !view.PendingProofAt.Equal(day) {
		t.Errorf("view pending %q at %v", view.PendingProofToClose, view.PendingProofAt)
	}

	// The same lowering saved again keeps the time.
	if _, err := s.Choose(lower, spNow.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if s.PendingProofAt == nil || !s.PendingProofAt.Equal(day) {
		t.Errorf("re-save moved the time to %v", s.PendingProofAt)
	}

	// Choosing the level in force keeps it.
	if !s.CancelPending(spNow.Add(4 * time.Hour)) {
		t.Fatal("cancel must report a waiting change")
	}
	if got := s.EffectiveAt(day.Add(time.Hour)).EffectiveProofToClose(); got != ProofEvery {
		t.Errorf("after cancel: %s", got)
	}

	// Raising applies at once and drops a waiting lowering.
	s = ClosureSettings{ProofToClose: ProofCritical}
	_, _ = s.Choose(ClosureSettings{ProofToClose: ProofNone}, spNow)
	if _, err := s.Choose(ClosureSettings{ProofToClose: ProofHigh}, spNow); err != nil {
		t.Fatal(err)
	}
	if s.ProofToClose != ProofHigh || s.PendingProofAt != nil {
		t.Errorf("raise: %q pending %v", s.ProofToClose, s.PendingProofAt)
	}
}

func TestHighRiskSecondApproverOffWaitsADay(t *testing.T) {
	s := SecuritySettings{HighRiskSecondApprover: true}
	s.SetHighRiskSecondApprover(false, spNow)
	day := spNow.Add(24 * time.Hour)
	if !s.HighRiskSecondApproverAt(day.Add(-time.Minute)) {
		t.Error("23:59: still required")
	}
	if s.HighRiskSecondApproverAt(day) {
		t.Error("24:00: not required")
	}
	s.SetHighRiskSecondApprover(false, spNow.Add(2*time.Hour))
	if s.HighRiskSecondApproverOffAt == nil || !s.HighRiskSecondApproverOffAt.Equal(day) {
		t.Errorf("re-save moved the time to %v", s.HighRiskSecondApproverOffAt)
	}
	s.SetHighRiskSecondApprover(true, spNow.Add(3*time.Hour))
	if s.HighRiskSecondApproverOffAt != nil || !s.HighRiskSecondApproverAt(day.Add(time.Hour)) {
		t.Error("turning on again cancels the turn-off")
	}
}

func TestApprovalLevelSameLoweringKeepsItsTime(t *testing.T) {
	s := FindingApprovalSettings{FPApproval: FPApprovalAll, AcceptApproval: FPApprovalAll}
	if err := s.SetFPApproval(FPApprovalOff, spNow); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAcceptApproval(FPApprovalOff, spNow); err != nil {
		t.Fatal(err)
	}
	later := spNow.Add(7 * time.Hour)
	_ = s.SetFPApproval(FPApprovalOff, later)
	_ = s.SetAcceptApproval(FPApprovalOff, later)
	day := spNow.Add(24 * time.Hour)
	for name, at := range map[string]*time.Time{"fp": s.PendingFPApprovalAt, "accept": s.PendingAcceptApprovalAt} {
		if at == nil || !at.Equal(day) {
			t.Errorf("%s: re-save moved the time to %v, want %v", name, at, day)
		}
	}
}

func TestSecondPersonSectionKeepsAbsentAbsent(t *testing.T) {
	raw, _ := json.Marshal(SecondPersonSettings{})
	if string(raw) != "{}" {
		t.Errorf("empty section marshals %s", raw)
	}
}
