package querylang

import "testing"

// owned_by = me in query text (server/docs/specs/assets-i-own.md, R2, R3):
// the asset entity takes it, and only the value me.
func TestAssetsOwnedByMeInQueryText(t *testing.T) {
	p := mustBuild(t, "assets where owned_by = me", memberAll())
	var found bool
	for _, l := range p.UserFilter().Leaves() {
		if l.Field == "owned_by" {
			found = true
		}
	}
	if !found {
		t.Fatal("owned_by is not in the user filter")
	}
	for _, src := range []string{
		"assets where owned_by = someone",
		`assets where owned_by = "00000000-0000-0000-0000-000000000001"`,
	} {
		if _, err := build(t, src, memberAll()); err == nil {
			t.Errorf("%q must be refused", src)
		}
	}
}
