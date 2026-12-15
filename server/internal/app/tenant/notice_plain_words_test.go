package tenant

import "testing"

func TestSuspendedMembersBody(t *testing.T) {
	if got := suspendedMembersBody(1); got != "1 member from an organization you no longer trust was suspended. Open Members to review them." {
		t.Errorf("one: %q", got)
	}
	if got := suspendedMembersBody(1200); got != "1,200 members from an organization you no longer trust were suspended. Open Members to review them." {
		t.Errorf("many: %q", got)
	}
}
