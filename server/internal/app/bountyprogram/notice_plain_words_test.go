package bountyprogram

import "testing"

func TestNewTargetsBody(t *testing.T) {
	if got := newTargetsBody("Acme", 1, ""); got != "Acme lists 1 new in-scope target; a member must accept the new terms before they are scanned" {
		t.Errorf("%q", got)
	}
	if got := newTargetsBody("Acme", 1200, " actively"); got != "Acme lists 1,200 new in-scope targets; a member must accept the new terms before they are scanned actively" {
		t.Errorf("%q", got)
	}
}
