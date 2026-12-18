package tenant

import (
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestClosureSettings_ValidateAndEffectiveMode(t *testing.T) {
	for _, m := range []ClosingMode{"", ClosingModeAuto, ClosingModeReview, ClosingModeOff} {
		if err := (ClosureSettings{Mode: m}).Validate(); err != nil {
			t.Errorf("mode %q: %v", m, err)
		}
	}
	if err := (ClosureSettings{Mode: "enforce"}).Validate(); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("unknown mode: err = %v", err)
	}
	// Never saved reads auto, for older organizations too (research note
	// 549 OD-10); a saved review is kept.
	if got := (ClosureSettings{}).EffectiveMode(); got != ClosingModeAuto {
		t.Fatalf("unset mode = %q, want auto", got)
	}
	if got := (ClosureSettings{Mode: ClosingModeReview}).EffectiveMode(); got != ClosingModeReview {
		t.Fatalf("saved review = %q, want review", got)
	}
}

func TestClosureSettings_Loosens(t *testing.T) {
	off, review, auto := ClosureSettings{Mode: ClosingModeOff}, ClosureSettings{Mode: ClosingModeReview}, ClosureSettings{Mode: ClosingModeAuto}
	autoCrit := ClosureSettings{Mode: ClosingModeAuto, CriticalAutoClose: true}
	cases := []struct {
		name       string
		from, to   ClosureSettings
		wantLooser bool
	}{
		{"off to review", off, review, true},
		{"off to auto", off, auto, true},
		{"review to auto", review, auto, true},
		{"critical out of review", auto, autoCrit, true},
		{"critical flag set while going to off", off, ClosureSettings{Mode: ClosingModeOff, CriticalAutoClose: true}, true},
		{"auto to review", auto, review, false},
		{"review to off", review, off, false},
		{"critical back to review", autoCrit, auto, false},
		{"unchanged", auto, auto, false},
		{"unset equals auto", ClosureSettings{}, auto, false},
		{"unset to review tightens", ClosureSettings{}, review, false},
	}
	for _, c := range cases {
		if got := c.from.Loosens(c.to); got != c.wantLooser {
			t.Errorf("%s: Loosens = %v, want %v", c.name, got, c.wantLooser)
		}
	}
}

// A new organization starts in auto; one whose settings carry no closure
// section (created before) reads as review.
func TestClosureSettings_Defaults(t *testing.T) {
	nt, err := NewTenant("Acme", "acme", "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if got := nt.TypedSettings().Closure.EffectiveMode(); got != ClosingModeAuto {
		t.Fatalf("new organization mode = %q, want auto", got)
	}
	if nt.TypedSettings().Closure.CriticalAutoClose {
		t.Fatal("new organization must keep critical findings in review")
	}
	old, _ := SettingsFromMapChecked(map[string]any{"general": map[string]any{"timezone": "UTC"}})
	// Organizations created before the setting, which never saved it, read
	// auto too (research note 549 OD-10).
	if got := old.Closure.EffectiveMode(); got != ClosingModeAuto {
		t.Fatalf("existing organization mode = %q, want auto", got)
	}
	if got := DefaultSettings().Closure.EffectiveMode(); got != ClosingModeAuto {
		t.Fatalf("empty settings mode = %q, want auto", got)
	}
	if old.Closure.CriticalAutoClose {
		t.Fatal("existing organization must keep critical findings waiting for a person")
	}
	if err := nt.UpdateClosureSettings(ClosureSettings{Mode: "bogus"}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("UpdateClosureSettings accepted a bad mode: %v", err)
	}
}

// "Proof needed to close": never saved is none; it validates; lowering it is
// reported; Choose and a canceled loosening keep it (it never waits).
func TestClosureSettings_ProofToClose(t *testing.T) {
	if got := (ClosureSettings{}).EffectiveProofToClose(); got != ProofNone {
		t.Fatalf("never saved = %q, want none", got)
	}
	if err := (ClosureSettings{ProofToClose: "always"}).Validate(); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("unknown level: %v", err)
	}
	high, crit, none := ClosureSettings{ProofToClose: ProofHigh}, ClosureSettings{ProofToClose: ProofCritical}, ClosureSettings{}
	if !high.LowersProof(crit) || !crit.LowersProof(none) || none.LowersProof(high) || high.LowersProof(high) {
		t.Fatal("LowersProof order: high > critical > none")
	}
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	s := ClosureSettings{Mode: ClosingModeReview}
	waits, err := s.Choose(ClosureSettings{Mode: ClosingModeAuto, ProofToClose: ProofHigh}, now)
	if err != nil || !waits || s.ProofToClose != ProofHigh {
		t.Fatalf("a mode loosening must wait but the proof level applies at once: waits=%v err=%v %+v", waits, err, s)
	}
	s.CancelPending(now)
	if s.ProofToClose != ProofHigh {
		t.Fatalf("canceling the waiting mode dropped the proof level: %+v", s)
	}
	if _, err := s.Choose(ClosureSettings{Mode: ClosingModeReview, ProofToClose: "x"}, now); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("an unknown level must be refused: %v", err)
	}
}
