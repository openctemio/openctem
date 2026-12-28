package vex

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A finding a person keeps open is not closed by a fixed statement; a not
// affected statement still asks a person.
func TestDecide_KeptOpen(t *testing.T) {
	st := func(s Status) *Statement { return &Statement{ID: shared.NewID(), Status: s, UpdatedAt: time.Now()} }
	f := &FindingRef{ID: shared.NewID(), Status: "new", Source: "sca", KeptOpen: true}
	if e := Decide(f, st(StatusFixed)); e == nil || e.Changes() || !e.HeldByKeepOpen {
		t.Errorf("fixed on a kept finding: %+v", e)
	}
	if e := Decide(f, st(StatusNotAffected)); e == nil || e.Changes() || !e.RequestFalsePositive || e.HeldByKeepOpen {
		t.Errorf("not affected on a kept finding: %+v", e)
	}
	f.KeptOpen = false
	if e := Decide(f, st(StatusFixed)); e == nil || e.NewStatus != "resolved" || e.HeldByKeepOpen {
		t.Errorf("fixed on another finding: %+v", e)
	}
}
