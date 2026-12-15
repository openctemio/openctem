package scangov

import "testing"

func TestApprovalNeededBody(t *testing.T) {
	got := approvalNeededBody("nightly", "active", 1, 1, []string{"big scan"})
	if got != "\"nightly\" (active, 1 target) needs 1 approval: big scan." {
		t.Errorf("one: %q", got)
	}
	got = approvalNeededBody("nightly", "active", 2500, 2, []string{"a", "b"})
	if got != "\"nightly\" (active, 2,500 targets) needs 2 approvals: a; b." {
		t.Errorf("many: %q", got)
	}
}
