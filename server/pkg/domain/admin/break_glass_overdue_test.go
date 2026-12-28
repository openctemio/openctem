package admin

import (
	"testing"
	"time"
)

// An account that was never tested is due one interval after it was created:
// a new installation does not open with an overdue test. One that stays
// untested still becomes overdue.
func TestBreakGlassTestOverdue_NeverTested(t *testing.T) {
	a, err := NewAdminUser("root@example.com", "Root", AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetBreakGlass(true); err != nil {
		t.Fatal(err)
	}
	created := a.CreatedAt()
	if a.BreakGlassTestOverdue(created.Add(time.Hour)) {
		t.Error("overdue in its first hour")
	}
	if !a.BreakGlassTestOverdue(created.Add(BreakGlassTestInterval + time.Minute)) {
		t.Error("never tested in a whole interval: must be overdue")
	}
}
