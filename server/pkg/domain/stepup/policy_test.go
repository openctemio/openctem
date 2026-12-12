package stepup

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestValidate_CriticalFloor(t *testing.T) {
	ok := []Rule{{Mode: ModeEveryTime}, {Mode: ModeWindow, Window: Window10m}}
	for _, r := range ok {
		p := DefaultPolicy()
		p.Critical = r
		if err := p.Validate(); err != nil {
			t.Errorf("critical %+v: %v", r, err)
		}
	}
	below := []Rule{{Mode: ModeOff}, {Mode: ModeWindow, Window: Window1h}, {Mode: ModeWindow, Window: Window4h},
		{Mode: ModeWindow, Window: Window8h}, {Mode: ModeWindow, Window: WindowSession}}
	for _, r := range below {
		p := DefaultPolicy()
		p.Critical = r
		if err := p.Validate(); !errors.Is(err, ErrBelowFloor) {
			t.Errorf("critical %+v: got %v, want ErrBelowFloor", r, err)
		}
	}
}

func TestValidate_SensitiveAndRoutineMayBeOff(t *testing.T) {
	p := Policy{Critical: Rule{Mode: ModeEveryTime}, Sensitive: Rule{Mode: ModeOff}, Routine: Rule{Mode: ModeWindow, Window: WindowSession}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidate_RefusesUnknownValues(t *testing.T) {
	for _, r := range []Rule{{Mode: "sometimes"}, {Mode: ModeWindow, Window: "2h"}, {Mode: ModeWindow}, {Mode: ModeOff, Window: Window1h}, {}} {
		p := DefaultPolicy()
		p.Sensitive = r
		if err := p.Validate(); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("sensitive %+v: got %v, want a validation error", r, err)
		}
	}
}

func TestEffective(t *testing.T) {
	if got := Effective(nil); got != LegacyPolicy() {
		t.Errorf("no stored policy: got %+v, want the legacy policy", got)
	}
	stored := Policy{Critical: Rule{Mode: ModeOff}, Sensitive: Rule{Mode: "bogus"}, Routine: Rule{Mode: ModeEveryTime}}
	got := Effective(&stored)
	if got.Critical != (Rule{Mode: ModeWindow, Window: Window10m}) {
		t.Errorf("a stored critical below the floor must be clamped, got %+v", got.Critical)
	}
	// A damaged sensitive value never turns the tier off.
	if got.Sensitive != (Rule{Mode: ModeWindow, Window: Window10m}) || got.Routine != (Rule{Mode: ModeEveryTime}) {
		t.Errorf("got %+v", got)
	}
	if got := Effective(&Policy{Critical: Rule{Mode: ModeEveryTime}, Sensitive: Rule{Mode: ModeEveryTime}, Routine: Rule{Mode: "bogus"}}); got.Routine != (Rule{Mode: ModeOff}) {
		t.Errorf("a damaged routine value is off, got %+v", got.Routine)
	}
}

// Owner decision 2026-12-12: the critical core always asks; sensitive and
// routine are off for a new organization and for one without a saved
// policy.
func TestDefaults(t *testing.T) {
	for name, p := range map[string]Policy{"new organization": DefaultPolicy(), "no saved policy": LegacyPolicy(), "nil stored": Effective(nil)} {
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := Policy{
			Critical:  Rule{Mode: ModeWindow, Window: Window10m},
			Sensitive: Rule{Mode: ModeOff},
			Routine:   Rule{Mode: ModeOff},
		}
		if p != want {
			t.Errorf("%s: got %+v, want %+v", name, p, want)
		}
	}
}

// The critical floor is unchanged by the new defaults: every time or once per
// 10 minutes, nothing longer, never off.
func TestCriticalFloorUnchanged(t *testing.T) {
	if CriticalMaxWindow != 15*time.Minute {
		t.Errorf("CriticalMaxWindow = %v", CriticalMaxWindow)
	}
	for _, w := range WindowNames {
		r := Rule{Mode: ModeWindow, Window: w}
		if want := w == Window10m; r.withinCriticalFloor() != want {
			t.Errorf("critical %s: within floor = %v, want %v", w, !want, want)
		}
	}
	if !(Rule{Mode: ModeEveryTime}).withinCriticalFloor() || (Rule{Mode: ModeOff}).withinCriticalFloor() {
		t.Error("critical: every time is allowed, off is not")
	}
}

// A stored policy is returned exactly as stored, whatever the defaults: an
// organization that saved sensitive once per hour (the earlier default for a
// new organization) keeps it.
func TestEffective_StoredPolicyAsStored(t *testing.T) {
	for _, stored := range []Policy{
		{Critical: Rule{Mode: ModeWindow, Window: Window10m}, Sensitive: Rule{Mode: ModeWindow, Window: Window1h}, Routine: Rule{Mode: ModeOff}},
		{Critical: Rule{Mode: ModeWindow, Window: Window10m}, Sensitive: Rule{Mode: ModeWindow, Window: Window10m}, Routine: Rule{Mode: ModeOff}},
		{Critical: Rule{Mode: ModeEveryTime}, Sensitive: Rule{Mode: ModeEveryTime}, Routine: Rule{Mode: ModeWindow, Window: WindowSession}},
		{Critical: Rule{Mode: ModeEveryTime}, Sensitive: Rule{Mode: ModeOff}, Routine: Rule{Mode: ModeOff}},
	} {
		p := stored
		if got := Effective(&p); got != stored {
			t.Errorf("stored %+v: got %+v", stored, got)
		}
	}
}

func TestLooser(t *testing.T) {
	a := LegacyPolicy()
	a.Sensitive = Rule{Mode: ModeWindow, Window: Window10m}
	b := a
	b.Sensitive = Rule{Mode: ModeWindow, Window: Window1h}
	if !Looser(a, b) || Looser(b, a) {
		t.Error("a longer window is looser")
	}
	c := a
	c.Critical = Rule{Mode: ModeEveryTime}
	if Looser(a, c) || !Looser(c, a) {
		t.Error("every_time is stricter than a window")
	}
	d := a
	d.Routine = Rule{Mode: ModeWindow, Window: WindowSession}
	if Looser(a, d) || !Looser(d, a) {
		t.Error("off is the loosest")
	}
}

func TestRequestState(t *testing.T) {
	var nilState *RequestState
	nilState.MarkSpent()
	nilState.Record(Applied{})
	if nilState.Spent() {
		t.Error("nil state")
	}
	ctx := WithRequestState(context.Background())
	s := StateFrom(ctx)
	if _, ok := s.Strictest(); ok {
		t.Error("nothing recorded yet")
	}
	s.Record(Applied{Tier: TierRoutine, Mode: ModeOff})
	s.Record(Applied{Tier: TierCritical, Mode: ModeEveryTime})
	s.Record(Applied{Tier: TierSensitive, Mode: ModeOff})
	if a, _ := s.Strictest(); a.Tier != TierCritical {
		t.Errorf("strictest = %+v", a)
	}
	s.MarkSpent()
	if !s.Spent() {
		t.Error("spent")
	}
}

type plainGate struct{ called string }

func (g *plainGate) RequireRecentAuth(context.Context, string) error { g.called = "plain"; return nil }

type tieredGate struct{ plainGate }

func (g *tieredGate) RequireRecentAuthTier(_ context.Context, _ string, t Tier) error {
	g.called = string(t)
	return nil
}

func TestRequire_FallsBackToCritical(t *testing.T) {
	p := &plainGate{}
	_ = Require(context.Background(), p, "u", TierRoutine)
	if p.called != "plain" {
		t.Error("a plain gate checks as critical")
	}
	tg := &tieredGate{}
	_ = Require(context.Background(), tg, "u", TierSensitive)
	if tg.called != "sensitive" {
		t.Errorf("got %q", tg.called)
	}
}
